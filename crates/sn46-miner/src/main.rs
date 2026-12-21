//! `sn46-miner register [--control <url>] --endpoint <proxy url> --wallet <hotkey file>`
//! `sn46-miner deregister [--control <url>] --wallet <hotkey file>`
//! `sn46-miner status [--control <url>] --wallet <hotkey file>`
//! `sn46-miner autoupdate [--control <url>] [--root <hex>] --cvm <id> --compose <template>
//!     --state <file> [--phala <cli>] [--every <secs>] [--once]`
//! `sn46-miner watch [--control <url>] (--wallet <hotkey file> | --hotkey <ss58>) [--ntfy <url>]
//!     [--every 5m] [--alert-after 2] [--clear-after 30m] [--remind-every 24h]
//!     [--control-down-after 3] [--min-level warning] [--test]`
//! `sn46-miner watch --new-topic`
//!
//! `--control` defaults to [`DEFAULT_CONTROL`] and `--root` to [`DEFAULT_ROOT`].

use std::io::Write;
use std::process::ExitCode;

use sn46_miner::control::Control;
use sn46_miner::{DEFAULT_CONTROL, DEFAULT_ROOT, Wallet, flag};

fn usage() -> String {
    format!(
        "usage:
  sn46-miner register   [--control <url>] --endpoint <proxy url> --wallet <hotkey file>
  sn46-miner deregister [--control <url>] --wallet <hotkey file>
  sn46-miner status     [--control <url>] --wallet <hotkey file>
  sn46-miner autoupdate [--control <url>] [--root <fleet root hex>] --cvm <cvm id>
                        --compose <template> --state <file> [--phala <cli>] [--every <secs>]
                        [--once]
  sn46-miner watch      [--control <url>] (--wallet <hotkey file> | --hotkey <ss58>)
                        [--ntfy <topic url>] [--every 5m] [--alert-after 2] [--clear-after 30m]
                        [--remind-every 24h] [--control-down-after 3]
                        [--min-level urgent|warning|info] [--test]
  sn46-miner watch      --new-topic
watch's environment:
  SN46_NTFY_URL    the ntfy topic URL (https) when --ntfy is not given; with neither, the
                   topic --new-topic saved
  SN46_NTFY_TOKEN  an ntfy access token (optional), sent as a bearer token
defaults (override for testing):
  --control {DEFAULT_CONTROL}
  --root    {DEFAULT_ROOT}"
    )
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|c| c == "watch") {
        return watch(&args).await;
    }
    if args.get(1).is_some_and(|c| c == "autoupdate") {
        return match autoupdate_args(&args) {
            Some(a) => run_autoupdate(a).await,
            None => say(&usage(), 2),
        };
    }
    let control = flag(&args, "--control").unwrap_or_else(|| DEFAULT_CONTROL.into());
    let (Some(command), Some(wallet)) = (args.get(1), flag(&args, "--wallet")) else {
        return say(&usage(), 2);
    };
    let wallet = match Wallet::from_file(std::path::Path::new(&wallet)) {
        Ok(wallet) => wallet,
        Err(error) => return say(&format!("wallet: {error}"), 1),
    };
    let control = match Control::new(&control) {
        Ok(control) => control,
        Err(error) => return say(&format!("control: {error}"), 1),
    };
    let answer = match command.as_str() {
        "register" => match flag(&args, "--endpoint") {
            Some(endpoint) => control.register(&wallet, &endpoint).await,
            None => return say(&usage(), 2),
        },
        "deregister" => control.deregister(&wallet).await,
        "status" => control.status(&wallet.hotkey.to_string()).await,
        _ => return say(&usage(), 2),
    };
    match answer {
        Ok(body) => say(&String::from_utf8_lossy(&body), 0),
        Err(error) => say(&format!("{command}: {error}"), 1),
    }
}

async fn watch(args: &[String]) -> ExitCode {
    use sn46_miner::watch::{new_topic, parse_args, run};
    if args.iter().any(|a| a == "--new-topic") {
        // Alone, so a mistyped command never replaces the saved topic.
        if args.len() != 3 {
            return say(&format!("watch: --new-topic takes no other flags\n{}", usage()), 2);
        }
        return match new_topic() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => say(&format!("watch: {error}"), 1),
        };
    }
    let ntfy_env = std::env::var("SN46_NTFY_URL").ok();
    let a = match parse_args(args, ntfy_env.as_deref()) {
        Ok(a) => a,
        Err(error) => return say(&format!("watch: {error}\n{}", usage()), 2),
    };
    match run(a).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => say(&format!("watch: {error}"), 1),
    }
}

fn say(text: &str, code: u8) -> ExitCode {
    let _ = writeln!(std::io::stdout(), "{text}");
    ExitCode::from(code)
}

/// `autoupdate`'s flags.
#[derive(Debug)]
struct AutoArgs {
    control: String,
    root: sn46_types::trust::PublicKey,
    cvm: String,
    compose: String,
    state: String,
    phala: String,
    every: u64,
    once: bool,
}

fn autoupdate_args(args: &[String]) -> Option<AutoArgs> {
    let root = flag(args, "--root").unwrap_or_else(|| DEFAULT_ROOT.into());
    let root = sn46_hop::http::unhex::<32>(root.trim().as_bytes())?;
    Some(AutoArgs {
        control: flag(args, "--control").unwrap_or_else(|| DEFAULT_CONTROL.into()),
        root,
        cvm: flag(args, "--cvm")?,
        compose: flag(args, "--compose")?,
        state: flag(args, "--state")?,
        phala: flag(args, "--phala").unwrap_or_else(|| "phala".into()),
        every: flag(args, "--every").and_then(|e| e.parse().ok()).unwrap_or(300).max(30),
        once: args.iter().any(|a| a == "--once"),
    })
}

async fn run_autoupdate(a: AutoArgs) -> ExitCode {
    let Ok((log, writer)) =
        sn46_log::sink::Logger::start(std::io::stdout(), sn46_log::Level::Info, 64)
    else {
        return ExitCode::FAILURE;
    };
    let control = match Control::new(&a.control) {
        Ok(c) => c,
        Err(e) => return say(&format!("control: {e}"), 1),
    };
    let code = loop {
        let result = autoupdate_round(&a, &control, &log).await;
        if let Err(e) = &result {
            let _ = writeln!(std::io::stderr(), "autoupdate: {e}");
        }
        if a.once {
            break if result.is_ok() { 0 } else { 1 };
        }
        tokio::time::sleep(std::time::Duration::from_secs(a.every)).await;
    };
    drop(log);
    let _ = writer.join();
    ExitCode::from(code)
}

/// One round: read control's snapshot, decide, and deploy when a release is due.
async fn autoupdate_round(
    a: &AutoArgs,
    control: &Control,
    log: &sn46_log::sink::Logger,
) -> Result<(), String> {
    use sn46_miner::autoupdate::{Memory, Step, decide, releases, remember_revoked, seen_after};
    use sn46_types::release::{Component, Want};
    let wire = control.snapshot().await.map_err(|e| e.to_string())?;
    let now = now_secs();
    let (version, records) =
        releases(&wire, &a.root, sn46_types::ids::UnixSecs::new(now)).map_err(|e| e.to_string())?;
    let memory =
        std::fs::read_to_string(&a.state).ok().and_then(|t| Memory::parse(&t)).unwrap_or_default();
    // Only a version control signed is compared or remembered.
    let seen_snapshot = seen_after(&memory, version)
        .map_err(|v| format!("snapshot v{v} is older than v{} seen", memory.seen_snapshot))?;
    let dev = cfg!(feature = "dev");
    let revoked = remember_revoked(&memory, &records, &a.root, dev);
    let running = memory.running;
    let mut memory = Memory { seen_snapshot, revoked, ..memory };
    std::fs::write(&a.state, memory.to_text()).map_err(|e| e.to_string())?;
    let want = Want { component: Component::Proxy, dev, root: &a.root };
    let step =
        decide(&records, running, &memory.revoked, &want, sn46_types::ids::UnixSecs::new(now));
    let Step::Deploy { release, why } = step else {
        return Ok(());
    };
    let to = release.version();
    let at = sn46_types::ids::UnixMillis::new(u64::from(now).saturating_mul(1_000));
    if let Err(e) = deploy(a, &release) {
        let event = sn46_log::events::UpdateEvent::UpdateRefused {
            component: "proxy",
            version: to,
            why: "phala deploy failed",
        };
        log.log(at, &event);
        return Err(e);
    }
    memory.running = to;
    std::fs::write(&a.state, memory.to_text()).map_err(|e| e.to_string())?;
    let event = if why == "revoked" {
        sn46_log::events::UpdateEvent::UpdateRolledBack {
            component: "proxy",
            from: running,
            to,
            why,
        }
    } else {
        sn46_log::events::UpdateEvent::UpdateInstalled { component: "proxy", from: running, to }
    };
    log.log(at, &event);
    Ok(())
}

/// Renders the compose for `release` and runs `phala deploy --cvm-id` on it.
fn deploy(a: &AutoArgs, release: &sn46_types::release::ReleaseRecord) -> Result<(), String> {
    use sn46_miner::autoupdate::{deploy_argv, render};
    let template =
        std::fs::read_to_string(&a.compose).map_err(|e| format!("{}: {e}", a.compose))?;
    let rendered = render(&template, release).map_err(|e| e.to_string())?;
    let out = std::path::absolute(format!("{}.compose.yml", a.state)).map_err(|e| e.to_string())?;
    std::fs::write(&out, rendered).map_err(|e| e.to_string())?;
    let argv = deploy_argv(&a.phala, &a.cvm, &out);
    let (program, rest) = argv.split_first().ok_or("an empty command")?;
    // An empty working directory: a `phala.toml` with an `env_file` where the miner happens to
    // run this would otherwise be read, encrypted and sent, overwriting the CVM's keys (Codex
    // pass 1). The compose path is absolute.
    let cwd = std::env::temp_dir().join(format!("sn46-autoupdate-{}", std::process::id()));
    std::fs::create_dir_all(&cwd).map_err(|e| e.to_string())?;
    let status = std::process::Command::new(program).args(rest).current_dir(&cwd).status();
    let _ = std::fs::remove_dir(&cwd);
    if status.is_ok_and(|s| s.success()) { Ok(()) } else { Err("phala deploy failed".into()) }
}

fn now_secs() -> u32 {
    let since =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    u32::try_from(since.as_secs()).unwrap_or(u32::MAX)
}
