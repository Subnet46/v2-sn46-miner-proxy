//! `sn46-miner watch`: polls control's `GET /v1/miner/<hotkey>`, posts what [`Watch`] decides to
//! an ntfy topic and prints one line per message or failed poll. A long-running process (a
//! systemd unit); its state is in memory only.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;

use sn46_types::ids::Hotkey;

use crate::alert::{Level, Message, Observation, Timing, Watch};
use crate::control::{Control, ControlError};
use crate::ntfy::{Ntfy, NtfyError, Token, TopicUrl, load, random_topic, save, saved_path};
use crate::wallet::{Wallet, WalletError};

/// The shortest and longest `--every`, in seconds.
pub const EVERY_SECS: std::ops::RangeInclusive<u64> = 60..=86_400;
/// The longest `--clear-after` and `--remind-every`, in seconds (30 days).
pub const SPAN_SECS_MAX: u64 = 30 * 86_400;
/// The largest `--alert-after` and `--control-down-after`.
pub const POLLS_MAX: u32 = 1_000;

#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    #[error("give one of --wallet <hotkey file> and --hotkey <ss58>")]
    Identity,
    #[error("--hotkey is not an ss58 hotkey")]
    Hotkey,
    #[error("{flag}: {why}")]
    Flag { flag: &'static str, why: &'static str },
    /// The flag's name only (before any `=`): never a value, which may be a topic URL.
    #[error("{0}: not a watch flag")]
    Unknown(String),
    #[error("an argument that follows no flag")]
    Stray,
    #[error("wallet: {0}")]
    Wallet(#[from] WalletError),
    #[error("ntfy: {0}")]
    Ntfy(#[from] NtfyError),
    #[error("control: {0}")]
    Control(#[from] ControlError),
}

/// `watch`'s flags, checked.
#[derive(Debug)]
pub struct WatchArgs {
    pub control: String,
    pub hotkey: Hotkey,
    /// `--ntfy`, else `SN46_NTFY_URL`; neither is the topic `--new-topic` saved.
    pub ntfy: Option<TopicUrl>,
    pub test: bool,
    pub every_secs: u64,
    pub timing: Timing,
}

/// `90`, `90s`, `5m`, `24h` or `2d`, in seconds.
pub fn span_secs(text: &str) -> Option<u64> {
    let split = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let unit = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(unit)
}

/// The flags `watch` takes with a value, given as `--flag <value>`.
const VALUED: [&str; 10] = [
    "--control",
    "--wallet",
    "--hotkey",
    "--ntfy",
    "--every",
    "--alert-after",
    "--clear-after",
    "--remind-every",
    "--control-down-after",
    "--min-level",
];
/// The longest unknown flag name an error shows, in characters.
const UNKNOWN_CHARS_MAX: usize = 40;

/// The command line after `watch`: each flag once, with its value; `--test` takes none. Anything
/// else (an unknown flag, `--flag=value`, a stray argument) is refused, never ignored.
struct Flags {
    values: BTreeMap<&'static str, String>,
    test: bool,
}

impl Flags {
    fn read(args: &[String]) -> Result<Self, WatchError> {
        let mut flags = Self { values: BTreeMap::new(), test: false };
        let mut rest = args.iter().skip(2);
        while let Some(arg) = rest.next() {
            let (name, inline) =
                arg.split_once('=').map_or((arg.as_str(), false), |(n, _)| (n, true));
            if name == "--test" {
                let why = if inline { "takes no value" } else { "given twice" };
                if inline || std::mem::replace(&mut flags.test, true) {
                    return Err(WatchError::Flag { flag: "--test", why });
                }
                continue;
            }
            let Some(flag) = VALUED.into_iter().find(|f| *f == name) else {
                return Err(if name.starts_with('-') {
                    WatchError::Unknown(name.chars().take(UNKNOWN_CHARS_MAX).collect())
                } else {
                    WatchError::Stray
                });
            };
            if inline {
                return Err(WatchError::Flag { flag, why: "give its value after a space, not =" });
            }
            let value = match rest.next() {
                Some(text) if !text.starts_with("--") => text.clone(),
                _ => return Err(WatchError::Flag { flag, why: "needs a value" }),
            };
            if flags.values.insert(flag, value).is_some() {
                return Err(WatchError::Flag { flag, why: "given twice" });
            }
        }
        Ok(flags)
    }

    fn value(&self, name: &'static str) -> Option<String> {
        debug_assert!(VALUED.contains(&name));
        self.values.get(name).cloned()
    }
}

fn span(
    args: &Flags,
    name: &'static str,
    default: u64,
    range: (std::ops::RangeInclusive<u64>, &'static str),
) -> Result<u64, WatchError> {
    let Some(text) = args.value(name) else { return Ok(default) };
    let why = "not a duration (90s, 5m, 24h, 2d)";
    let secs = span_secs(&text).ok_or(WatchError::Flag { flag: name, why })?;
    if !range.0.contains(&secs) {
        return Err(WatchError::Flag { flag: name, why: range.1 });
    }
    Ok(secs)
}

fn polls(args: &Flags, name: &'static str, default: u32) -> Result<u32, WatchError> {
    let Some(text) = args.value(name) else { return Ok(default) };
    match text.parse::<u32>() {
        Ok(n) if (1..=POLLS_MAX).contains(&n) => Ok(n),
        _ => Err(WatchError::Flag { flag: name, why: "a count of polls from 1 to 1000" }),
    }
}

fn identity(args: &Flags) -> Result<Hotkey, WatchError> {
    match (args.value("--wallet"), args.value("--hotkey")) {
        (Some(wallet), None) => Ok(Wallet::from_file(std::path::Path::new(&wallet))?.hotkey),
        (None, Some(hotkey)) => hotkey.trim().parse().map_err(|_| WatchError::Hotkey),
        _ => Err(WatchError::Identity),
    }
}

/// `args` (the whole command line) and `SN46_NTFY_URL`'s value.
pub fn parse_args(args: &[String], ntfy_env: Option<&str>) -> Result<WatchArgs, WatchError> {
    let ms = |secs: u64| secs.saturating_mul(1_000);
    let args = &Flags::read(args)?;
    let ntfy = args.value("--ntfy").or_else(|| ntfy_env.map(str::to_owned));
    let min_level = match args.value("--min-level") {
        None => Level::Warning,
        Some(text) => text.parse().map_err(|()| WatchError::Flag {
            flag: "--min-level",
            why: "one of urgent, warning, info",
        })?,
    };
    let timing = Timing {
        alert_after: polls(args, "--alert-after", 2)?,
        clear_after_ms: ms(span(args, "--clear-after", 1_800, (0..=SPAN_SECS_MAX, "at most 30d"))?),
        remind_every_ms: ms(span(
            args,
            "--remind-every",
            86_400,
            (60..=SPAN_SECS_MAX, "from 60s to 30d"),
        )?),
        control_down_after: polls(args, "--control-down-after", 3)?,
        min_level,
    };
    Ok(WatchArgs {
        control: args.value("--control").unwrap_or_else(|| crate::DEFAULT_CONTROL.into()),
        hotkey: identity(args)?,
        ntfy: ntfy.as_deref().map(TopicUrl::parse).transpose()?,
        test: args.test,
        every_secs: span(args, "--every", 300, (EVERY_SECS, "from 60s to 1d"))?,
        timing,
    })
}

fn line(text: &str) {
    let _ = writeln!(std::io::stdout(), "{text}");
}

/// Where `--new-topic` saves the topic and `watch` reads it, from this process's environment.
fn saved_topic_path() -> Option<PathBuf> {
    saved_path(std::env::var_os("XDG_CONFIG_HOME").as_deref(), std::env::var_os("HOME").as_deref())
}

/// `--new-topic`: makes a topic on ntfy.sh, saves it and prints how to subscribe, the one place
/// the URL is shown.
pub fn new_topic() -> Result<(), WatchError> {
    let path = saved_topic_path()
        .ok_or_else(|| NtfyError::Saved(std::io::Error::other("set HOME or XDG_CONFIG_HOME")))?;
    let url = random_topic()?;
    save(&path, &url)?;
    let topic = url.reveal().rsplit('/').next().unwrap_or_default();
    line(&format!(
        "New ntfy topic, saved to {}:\n  {}\nIn the ntfy app, subscribe to topic {topic} \
         (server ntfy.sh), or open the URL in a browser. Then check with\n  sn46-miner watch \
         --hotkey <your hotkey ss58> --test\nAnyone holding this URL can read your alerts: keep \
         it private.",
        path.display(),
        url.reveal(),
    ));
    Ok(())
}

/// Watches until killed; with `--test`, posts one message and returns.
pub async fn run(a: WatchArgs) -> Result<(), WatchError> {
    let url = match a.ntfy {
        Some(url) => url,
        None => load(&saved_topic_path().ok_or(NtfyError::NoTopic)?)?,
    };
    let token = match std::env::var("SN46_NTFY_TOKEN") {
        Ok(text) => Token::parse(&text)?,
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => return Err(NtfyError::Token.into()),
    };
    let ntfy = Ntfy::new(url, token)?;
    let control = Control::new(&a.control)?;
    let hotkey = a.hotkey.to_string();
    let mut watch = Watch::new(a.timing, &hotkey);
    if a.test {
        // Best effort, for the uid in the title.
        let _start = watch.observe(0, poll(&control, &hotkey).await);
        send(&ntfy, &watch.test_message()).await?;
        return Ok(());
    }
    let clock = tokio::time::Instant::now();
    loop {
        let observation = poll(&control, &hotkey).await;
        let now_ms = u64::try_from(clock.elapsed().as_millis()).unwrap_or(u64::MAX);
        // What is not delivered stays due in `watch` and goes out with the next poll; after an
        // unreachable server the rest wait for it too.
        for out in watch.observe(now_ms, observation) {
            match send(&ntfy, &out.message).await {
                Ok(_) => watch.delivered(out.receipt),
                Err(NtfyError::Unreachable) => break,
                Err(_) => {}
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(a.every_secs)).await;
    }
}

/// One poll: a 404 is an unknown miner; no answer, another status or an answer that does not
/// parse is an unknown observation.
async fn poll(control: &Control, hotkey: &str) -> Observation {
    match control.status(hotkey).await {
        Ok(body) => {
            let observation = Observation::parse(&body);
            if observation == Observation::Unknown {
                line("poll: SN46 control's answer does not parse or has no problems list");
            }
            observation
        }
        Err(ControlError::Refused { status: 404, .. }) => Observation::NotRegistered,
        Err(ControlError::Refused { status, .. }) => {
            line(&format!("poll: SN46 control answered {status}"));
            Observation::Unknown
        }
        Err(error) => {
            line(&format!("poll: {error}"));
            Observation::Unknown
        }
    }
}

/// Posts `message` (with its one retry) and prints the outcome.
async fn send(ntfy: &Ntfy, message: &Message) -> Result<u16, NtfyError> {
    let sent = ntfy.post(message).await;
    match &sent {
        Ok(status) => line(&format!("alert: {} (sent, {status})", message.title)),
        Err(error) => line(&format!("alert: {} (not sent: {error})", message.title)),
    }
    sent
}
