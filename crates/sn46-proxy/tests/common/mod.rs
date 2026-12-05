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

/// A port no other child of this test run is given: a counter below the OS's ephemeral range
/// (32768-60999), offset by the process id so two test processes rarely meet, and checked free.
/// (Ports from `bind(0)` are released before the child binds them, and two tests running in
/// parallel were handed the same one.)
pub fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let base = 20_000 + u16::try_from(std::process::id() % 120).unwrap() * 100;
    loop {
        let port = base + NEXT.fetch_add(1, Ordering::Relaxed) % 100;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// Waits until the child accepts connections on `port`, then checks it still runs: a port another
/// test took between `free_port` and the child's bind leaves the child exited. True when the child
/// serves; false when it exited (try another port). Start-up under a busy test run can take
/// seconds, so it waits up to 30.
pub fn settled(child: &mut Child, port: u16) -> bool {
    // Three connects in a row, 50 ms apart, from a child that still runs: listening, and staying.
    let mut in_a_row = 0;
    for _ in 0..1_500 {
        if !matches!(child.try_wait(), Ok(None)) {
            return false;
        }
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            in_a_row += 1;
            if in_a_row == 3 {
                return matches!(child.try_wait(), Ok(None));
            }
            std::thread::sleep(Duration::from_millis(50));
        } else {
            in_a_row = 0;
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    false
}

/// Starts the fake provider with `vars` and waits until it accepts connections.
pub fn fake(vars: &[(&str, &str)]) -> Fake {
    for _ in 0..5 {
        let mut fake = fake_once(vars);
        if settled(&mut fake.child, fake.port) {
            return fake;
        }
    }
    panic!("the fake provider did not start");
}

fn fake_once(vars: &[(&str, &str)]) -> Fake {
    let port = free_port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_sn46-fake-provider"));
    command.env("SN46_FAKE_LISTEN", format!("127.0.0.1:{port}")).stdout(Stdio::null());
    for (k, v) in vars {
        command.env(k, v);
    }
    let child = command.spawn().unwrap();
    Fake { child, url: format!("http://127.0.0.1:{port}/v1/chat/completions"), port }
}

/// A running dev proxy; killed on drop. Its log lines go to `log`, removed on drop.
pub struct Proxy {
    pub child: Child,
    pub addr: std::net::SocketAddr,
    pub log: std::path::PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.log);
    }
}

impl Proxy {
    /// The first log line with `event=<name>`, waiting up to three seconds for it.
    pub fn logged(&self, name: &str) -> Option<String> {
        let field = format!("event={name} ");
        for _ in 0..300 {
            let text = std::fs::read_to_string(&self.log).unwrap_or_default();
            if let Some(line) = text.lines().find(|l| l.contains(&field)) {
                return Some(line.to_owned());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }
}

pub const HOTKEY: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

/// The simulator's socket, when it runs.
pub fn simulator() -> Option<String> {
    let dir = std::env::var("XDG_RUNTIME_DIR").ok()?;
    let socket = format!("{dir}/sn46-dstack-sim/dstack.sock");
    std::path::Path::new(&socket).exists().then_some(socket)
}

/// Starts the dev proxy trusting `root_hex`, with `vars` added (keys, fake URL), and waits for it.
pub fn proxy(root_hex: &str, vars: &[(&str, String)]) -> Proxy {
    for _ in 0..5 {
        let mut proxy = proxy_once(root_hex, vars);
        if settled(&mut proxy.child, proxy.addr.port()) {
            return proxy;
        }
    }
    panic!("the proxy did not start");
}

fn proxy_once(root_hex: &str, vars: &[(&str, String)]) -> Proxy {
    let port = free_port();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let log =
        std::env::temp_dir().join(format!("sn46-proxy-test-{}-{port}.log", std::process::id()));
    let mut command = Command::new(env!("CARGO_BIN_EXE_sn46-proxy"));
    command
        .env_clear()
        .env("SN46_HOTKEY", HOTKEY)
        .env("SN46_LISTEN", addr.to_string())
        .env("SN46_DEV_ROOT", root_hex)
        .env("SN46_DSTACK_SOCKET", simulator().unwrap_or_else(|| "/nonexistent".into()))
        .stdout(std::fs::File::create(&log).unwrap())
        .stderr(Stdio::null());
    for (k, v) in vars {
        command.env(k, v);
    }
    let child = command.spawn().unwrap();
    Proxy { child, addr, log }
}

/// One plain HTTP/1.1 exchange with the fake provider, the whole answer as text (head, chunk
/// framing and body).
pub fn http(port: u16, method: &str, path: &str, body: &str) -> String {
    use std::io::{Read, Write};
    let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nhost: fake\r\nconnection: close\r\n\
         content-length: {}\r\n\r\n",
        body.len()
    );
    tcp.write_all(head.as_bytes()).unwrap();
    tcp.write_all(body.as_bytes()).unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).unwrap();
    answer
}

/// How many chat requests the fake provider has had.
pub fn requests(fake: &Fake) -> u64 {
    let answer = http(fake.port, "GET", "/requests", "");
    answer.split("\r\n\r\n").nth(1).unwrap().trim().parse().unwrap()
}

/// The rate version of `model`'s card in [`four_models`]: its code.
pub fn rate_of(model: sn46_types::ids::Model) -> sn46_types::ids::RateVersion {
    sn46_types::ids::RateVersion::new(u32::from(model.code()))
}

/// A house snapshot of `version` with one rate card per model, each at [`rate_of`] (the kit's
/// snapshot carries the launch model's only), signed by the kit's control key.
pub fn four_models(kit: &sn46_hop::kit::Kit, version: u64) -> Vec<u8> {
    use sn46_types::ids::Model;
    use sn46_types::snapshot::SnapshotParts;
    use sn46_types::snapshot::{Endpoint, Policy, PolicyId, ProxyEntry, RateEntry, Snapshot};
    use sn46_types::units::{PerToken, Rate, RateCard};
    let price = Rate::new(PerToken { prompt: 3_300, cached: 66, completion: 13_200 }).unwrap();
    let payout = Rate::new(PerToken { prompt: 3_000, cached: 60, completion: 12_000 }).unwrap();
    let card = |model: Model| RateCard::new(rate_of(model), model, price, payout).unwrap();
    let endpoint = Endpoint::new("https://127.0.0.1:8443").unwrap();
    let parts = SnapshotParts {
        version,
        issued_at: sn46_proxy::clock::now_secs(),
        proxies: vec![ProxyEntry::House { endpoint, policy: PolicyId::new(1) }],
        policies: vec![Policy {
            id: PolicyId::new(1),
            dev: true,
            os: vec![sn46_hop::kit::sample_os(1)],
            images: vec![[2; 32]],
            accept_out_of_date_for_secs: 0,
            reattest_every_secs: 300,
        }],
        whitelist: Vec::new(),
        excluded: Vec::new(),
        rates: Model::ALL.map(|m| RateEntry { card: card(m), provider_costs: Vec::new() }).into(),
        speed: Vec::new(),
        revocations: kit.revocations.clone(),
    };
    let bytes = Snapshot::new(parts).unwrap().to_bytes();
    let signed = sn46_hop::signed::SignedSnapshot {
        issuer: kit.issuer,
        control: kit.control,
        signature: kit.control_key.sign(&bytes),
        bytes,
    };
    signed.to_bytes()
}
