//! `sn46-proxy`. Reads its keys and hotkey, makes its boot key, and serves on :8443.

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;

use sn46_log::events::ProxyEvent;
use sn46_proxy::app::App;
use sn46_proxy::config::Config;
use sn46_proxy::{dstack, server, tls};

/// Lines the log queue holds before it drops and counts.
const LOG_QUEUE: usize = 100_000;

fn main() -> ExitCode {
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(error) => return fail(&format!("configuration: {error}")),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("runtime: {error}")),
    };
    match runtime.block_on(start(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(&error),
    }
}

/// A start-up failure, before the logger exists: one line on standard error, no secrets in it.
fn fail(why: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "sn46-proxy: {why}");
    ExitCode::from(2)
}

async fn start(config: Config) -> Result<(), String> {
    let (log, _writer) =
        sn46_log::sink::Logger::start(std::io::stdout(), sn46_log::Level::Info, LOG_QUEUE)
            .map_err(|e| format!("logger: {e}"))?;
    let key = tls::boot_key().map_err(|e| format!("boot key: {e}"))?;
    let boot = sn46_hop::crypto::random_32().map_err(|_| "boot id: no randomness".to_owned())?;
    let mut boot_id = [0u8; 8];
    boot_id.copy_from_slice(boot.get(..8).unwrap_or(&[0; 8]));
    let root = sn46_proxy::trust::root(&config).map_err(|e| format!("trust: {e}"))?;
    let acceptor =
        sn46_proxy::trust::acceptor(key.identity, root).map_err(|e| format!("trust: {e}"))?;
    let upstreams =
        sn46_proxy::upstream::upstreams(&config).map_err(|e| format!("providers: {e}"))?;
    let egress = sn46_proxy::egress::Egress::new().map_err(|e| format!("egress: {e}"))?;
    let recall = sn46_recall::Recall::new(sn46_proxy::app::RECALL_ENTRIES)
        .map_err(|e| format!("completion memory: {e}"))?;
    let app = Arc::new(App {
        upstreams,
        egress,
        recall: std::sync::Mutex::new(recall),
        counters: sn46_proxy::app::Counters::default(),
        root,
        acceptor,
        snapshot_version: std::sync::Mutex::new(0),
        rates: std::sync::Mutex::default(),
        budget: sn46_proxy::budget::Budget::new(sn46_proxy::budget::TOTAL_KIB),
        identity: key.identity,
        hotkey: config.hotkey,
        boot_id: u64::from_le_bytes(boot_id),
        dstack: dstack::Dstack::new(dstack_socket(&config)),
        log,
    });
    let slots: u32 =
        config.providers.iter().map(|p| u32::try_from(p.keys.len()).unwrap_or(0)).sum();
    app.log(&ProxyEvent::Started { identity: app.identity, slots });
    tokio::spawn(sn46_proxy::memory::heartbeat(app.clone()));
    tokio::spawn(sn46_proxy::balance::poll(app.clone()));
    tokio::spawn(sn46_proxy::probe::probe_all(app.clone()));
    server::run(app, server::listen_addr(&config), key.server)
        .await
        .map_err(|e| format!("listener: {e}"))
}

fn dstack_socket(config: &Config) -> String {
    #[cfg(feature = "dev")]
    if let Some(socket) = &config.dev.dstack_socket {
        return socket.clone();
    }
    let _ = config;
    dstack::SOCKET.to_owned()
}
