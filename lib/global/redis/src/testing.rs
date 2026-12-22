// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A Redis stand-in for tests of the stores that use [`Connection`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use redis::Client;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};

use crate::Connection;

/// How a [`StandIn`] answers. Connection `n` (from 0) refuses AUTH while
/// `n < refuse_auth` and SELECT while `n < refuse_select`. With `hold`,
/// each SELECT waits until the test sends `true` on `release`.
#[derive(Default)]
pub struct Plan {
    pub refuse_auth: usize,
    pub refuse_select: usize,
    pub hold: bool,
}

/// A Redis stand-in that counts its connections. It speaks enough of the
/// protocol for the connection setup (AUTH, SELECT), GET, MGET and EVALSHA.
pub struct StandIn {
    pub url: String,
    accepted: Arc<AtomicUsize>,
    /// The next GET or EVALSHA fails with WRONGTYPE, once.
    pub fail_next: Arc<AtomicBool>,
    /// The value of each key. GET and MGET answer from this map.
    pub values: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    /// Each command that arrived, with its arguments.
    commands: Arc<Mutex<Vec<Vec<String>>>>,
    /// Notified when a SELECT arrives.
    pub selected: Arc<Notify>,
    pub release: watch::Sender<bool>,
}

impl StandIn {
    pub async fn start(plan: Plan) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://user:secret@{}/1", listener.local_addr().unwrap());
        let accepted = Arc::new(AtomicUsize::new(0));
        let fail_next = Arc::new(AtomicBool::new(false));
        let selected = Arc::new(Notify::new());
        let (release, released) = watch::channel(!plan.hold);
        let plan = Arc::new(plan);
        let values = Arc::new(Mutex::new(HashMap::<String, Vec<u8>>::new()));
        let commands = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let (counter, fail, seen) = (accepted.clone(), fail_next.clone(), selected.clone());
        let (stored, log) = (values.clone(), commands.clone());
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let number = counter.fetch_add(1, Ordering::SeqCst);
                let (plan, fail, seen) = (plan.clone(), fail.clone(), seen.clone());
                let (stored, log) = (stored.clone(), log.clone());
                let mut released = released.clone();
                tokio::spawn(async move {
                    let mut socket = BufReader::new(socket);
                    let mut line = String::new();
                    while socket.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let arguments: usize = line[1..].trim().parse().unwrap();
                        // Each argument is a length line, then a value line.
                        let mut words = Vec::with_capacity(arguments);
                        for index in 0..arguments * 2 {
                            line.clear();
                            socket.read_line(&mut line).await.unwrap();
                            if index % 2 == 1 {
                                words.push(line.trim().to_owned());
                            }
                        }
                        let command = words[0].to_uppercase();
                        log.lock().unwrap().push(words.clone());
                        let bulk = |key: &String| match stored.lock().unwrap().get(key) {
                            Some(value) => {
                                let mut reply = format!("${}\r\n", value.len()).into_bytes();
                                reply.extend_from_slice(value);
                                reply.extend_from_slice(b"\r\n");
                                reply
                            }
                            None => b"$-1\r\n".to_vec(),
                        };
                        let reply = match command.as_str() {
                            "AUTH" if number < plan.refuse_auth => {
                                b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"
                                    .to_vec()
                            }
                            "SELECT" => {
                                seen.notify_one();
                                let _ = released.wait_for(|open| *open).await;
                                if number < plan.refuse_select {
                                    b"-NOPERM this user has no permissions to run the 'select' command\r\n"
                                        .to_vec()
                                } else {
                                    b"+OK\r\n".to_vec()
                                }
                            }
                            "GET" | "EVALSHA" if fail.swap(false, Ordering::SeqCst) => {
                                b"-WRONGTYPE Operation against a key holding the wrong kind of value\r\n"
                                    .to_vec()
                            }
                            "GET" => bulk(&words[1]),
                            "MGET" => {
                                let mut reply = format!("*{}\r\n", words.len() - 1).into_bytes();
                                words[1..].iter().for_each(|key| reply.extend(bulk(key)));
                                reply
                            }
                            "EVALSHA" => b"*0\r\n".to_vec(),
                            _ => b"+OK\r\n".to_vec(),
                        };
                        if socket.get_mut().write_all(&reply).await.is_err() {
                            break;
                        }
                        line.clear();
                    }
                });
            }
        });
        Self {
            url,
            accepted,
            fail_next,
            values,
            commands,
            selected,
            release,
        }
    }

    pub fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    /// The commands that arrived, without the connection setup.
    pub fn commands(&self) -> Vec<Vec<String>> {
        let setup = ["AUTH", "SELECT", "CLIENT", "HELLO"];
        let log = self.commands.lock().unwrap();
        log.iter()
            .filter(|words| !setup.contains(&words[0].to_uppercase().as_str()))
            .cloned()
            .collect()
    }

    pub fn connection(&self) -> Connection {
        Connection::new(
            Client::open(self.url.as_str()).unwrap(),
            Duration::from_secs(2),
        )
    }
}
