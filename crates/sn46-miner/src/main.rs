//! `sn46-miner register --control <url> --endpoint <proxy url> --wallet <hotkey file>`
//! `sn46-miner deregister --control <url> --wallet <hotkey file>`
//! `sn46-miner status --control <url> --wallet <hotkey file>`

use std::io::Write;
use std::process::ExitCode;

use sn46_miner::Wallet;
use sn46_miner::control::Control;

const USAGE: &str = "usage:
  sn46-miner register   --control <url> --endpoint <proxy url> --wallet <hotkey file>
  sn46-miner deregister --control <url> --wallet <hotkey file>
  sn46-miner status     --control <url> --wallet <hotkey file>";

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i.saturating_add(1)).cloned())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let (Some(command), Some(control), Some(wallet)) =
        (args.get(1), flag(&args, "--control"), flag(&args, "--wallet"))
    else {
        return say(USAGE, 2);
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
            None => return say(USAGE, 2),
        },
        "deregister" => control.deregister(&wallet).await,
        "status" => control.status(&wallet.hotkey.to_string()).await,
        _ => return say(USAGE, 2),
    };
    match answer {
        Ok(body) => say(&String::from_utf8_lossy(&body), 0),
        Err(error) => say(&format!("{command}: {error}"), 1),
    }
}

fn say(text: &str, code: u8) -> ExitCode {
    let _ = writeln!(std::io::stdout(), "{text}");
    ExitCode::from(code)
}
