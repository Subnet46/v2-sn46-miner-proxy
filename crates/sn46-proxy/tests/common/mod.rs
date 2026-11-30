//! Shared by the integration tests: the fake provider as a child process on a free port.
#![allow(dead_code)]

use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// A running fake provider; killed on drop.
pub struct Fake {
    pub child: Child,
    pub url: String,
    pub port: u16,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Starts the fake provider with `vars` and waits until it accepts connections.
pub fn fake(vars: &[(&str, &str)]) -> Fake {
    let port = free_port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_sn46-fake-provider"));
    command.env("SN46_FAKE_LISTEN", format!("127.0.0.1:{port}")).stdout(Stdio::null());
    for (k, v) in vars {
        command.env(k, v);
    }
    let child = command.spawn().unwrap();
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Fake { child, url: format!("http://127.0.0.1:{port}/v1/chat/completions"), port }
}
