//! `sn46-miner watch`'s flags, and the binary's `--new-topic` and missing-topic paths.
// Tests index, unwrap and panic freely (STYLE.md); the workspace lints guard production code.
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use sn46_miner::alert::{Level, Timing};
use sn46_miner::watch::{WatchError, parse_args, span_secs};

const HOTKEY: &str = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty";

fn args(text: &str) -> Vec<String> {
    std::iter::once("sn46-miner").chain(text.split_whitespace()).map(String::from).collect()
}

fn refused(text: &str) -> String {
    parse_args(&args(text), None).unwrap_err().to_string()
}

#[test]
fn defaults_are_5m_polls_2_in_a_row_30m_clear_24h_reminders_3_failures_and_warnings() {
    let a = parse_args(&args(&format!("watch --hotkey {HOTKEY}")), None).unwrap();
    assert_eq!(a.control, sn46_miner::DEFAULT_CONTROL);
    assert_eq!(a.hotkey.to_string(), HOTKEY);
    assert_eq!(a.every_secs, 300);
    let expected = Timing {
        alert_after: 2,
        clear_after_ms: 1_800_000,
        remind_every_ms: 86_400_000,
        control_down_after: 3,
        min_level: Level::Warning,
    };
    assert_eq!(a.timing, expected);
    assert!(a.ntfy.is_none() && !a.test);
}

#[test]
fn flags_are_checked_against_their_limits() {
    let line = format!(
        "watch --hotkey {HOTKEY} --every 1m --alert-after 1 --clear-after 0 --remind-every 2h \
         --control-down-after 1000 --min-level urgent --test --control http://127.0.0.1:9"
    );
    let a = parse_args(&args(&line), None).unwrap();
    assert_eq!((a.every_secs, a.test, a.control.as_str()), (60, true, "http://127.0.0.1:9"));
    assert_eq!(a.timing.alert_after, 1);
    assert_eq!(a.timing.clear_after_ms, 0);
    assert_eq!(a.timing.remind_every_ms, 7_200_000);
    assert_eq!(a.timing.control_down_after, 1000);
    assert_eq!(a.timing.min_level, Level::Urgent);
    for (bad, named) in [
        ("--every 59s", "--every"),
        ("--every 2d", "--every"),
        ("--every soon", "--every"),
        ("--alert-after 0", "--alert-after"),
        ("--control-down-after 1001", "--control-down-after"),
        ("--clear-after 31d", "--clear-after"),
        ("--remind-every 30s", "--remind-every"),
        ("--min-level loud", "--min-level"),
    ] {
        let error = refused(&format!("watch --hotkey {HOTKEY} {bad}"));
        assert!(error.starts_with(named), "{bad}: {error}");
    }
}

#[test]
fn a_flag_given_without_its_value_is_refused_not_taken_as_absent() {
    for name in [
        "--ntfy",
        "--control",
        "--every",
        "--alert-after",
        "--clear-after",
        "--remind-every",
        "--control-down-after",
        "--min-level",
    ] {
        for line in [
            format!("watch --hotkey {HOTKEY} --test {name}"),
            format!("watch --hotkey {HOTKEY} {name} --test"),
        ] {
            let error = refused(&line);
            assert_eq!(error, format!("{name}: needs a value"), "{line}");
        }
    }
    assert_eq!(refused("watch --test --hotkey"), "--hotkey: needs a value");
    assert_eq!(refused(&format!("watch --wallet --hotkey {HOTKEY}")), "--wallet: needs a value");
}

#[test]
fn durations_take_seconds_minutes_hours_and_days() {
    for (text, secs) in [("90", 90), ("90s", 90), ("5m", 300), ("24h", 86_400), ("2d", 172_800)] {
        assert_eq!(span_secs(text), Some(secs), "{text}");
    }
    for bad in ["", "m", "5 m", "-5m", "5w", "1.5h", "99999999999999999999d"] {
        assert_eq!(span_secs(bad), None, "{bad}");
    }
}

#[test]
fn the_miner_is_named_by_wallet_or_hotkey_never_both() {
    assert!(matches!(parse_args(&args("watch"), None), Err(WatchError::Identity)));
    let both = format!("watch --hotkey {HOTKEY} --wallet /nonexistent");
    assert!(matches!(parse_args(&args(&both), None), Err(WatchError::Identity)));
    assert!(matches!(parse_args(&args("watch --hotkey 5abc"), None), Err(WatchError::Hotkey)));
    assert!(refused("watch --wallet /nonexistent/hotkey").starts_with("wallet:"));
}

#[test]
fn ntfy_comes_from_the_flag_before_the_environment_and_is_checked_without_showing_it() {
    let watch = format!("watch --hotkey {HOTKEY}");
    let from_env = parse_args(&args(&watch), Some("https://ntfy.sh/from-env")).unwrap();
    assert_eq!(from_env.ntfy.unwrap().reveal(), "https://ntfy.sh/from-env");
    let line = format!("{watch} --ntfy https://ntfy.example/flag");
    let from_flag = parse_args(&args(&line), Some("https://ntfy.sh/from-env")).unwrap();
    assert_eq!(from_flag.ntfy.unwrap().reveal(), "https://ntfy.example/flag");
    let error = parse_args(&args(&watch), Some("http://ntfy.sh/sEcReT")).unwrap_err();
    assert!(error.to_string().starts_with("ntfy: "), "{error}");
    assert!(!format!("{error} {error:?}").contains("sEcReT"));
    let shown = format!("{:?}", parse_args(&args(&line), None).unwrap());
    assert!(!shown.contains("ntfy.example"), "{shown}");
}

#[test]
fn unknown_arguments_and_equals_forms_are_refused_never_ignored() {
    let watch = format!("watch --hotkey {HOTKEY}");
    for (extra, expected) in [
        ("--ntfy=https://ntfy.example/sEcReT", "--ntfy: give its value after a space, not ="),
        ("--min-level=urgent", "--min-level: give its value after a space, not ="),
        ("--test=yes", "--test: takes no value"),
        ("--test --test", "--test: given twice"),
        ("--every 5m --every 10m", "--every: given twice"),
        ("--min-levle urgent", "--min-levle: not a watch flag"),
        ("-x=sEcReT", "-x: not a watch flag"),
        ("--new-topic", "--new-topic: not a watch flag"),
        ("https://ntfy.example/sEcReT", "an argument that follows no flag"),
        ("--test urgent", "an argument that follows no flag"),
    ] {
        assert_eq!(refused(&format!("{watch} {extra}")), expected, "{extra}");
    }
}

fn binary(xdg: &std::path::Path, line: &str) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_sn46-miner"))
        .args(line.split_whitespace())
        .env("XDG_CONFIG_HOME", xdg)
        .env_remove("SN46_NTFY_URL")
        .env_remove("SN46_NTFY_TOKEN")
        .output()
        .unwrap()
}

#[test]
fn new_topic_saves_a_private_topic_and_prints_it_once_and_watch_without_one_says_so() {
    use std::os::unix::fs::PermissionsExt;
    let xdg = std::env::temp_dir().join(format!("sn46-watch-test-{}", std::process::id()));
    let none = binary(&xdg, &format!("watch --hotkey {HOTKEY} --test"));
    assert_eq!(none.status.code(), Some(1));
    let said = String::from_utf8(none.stdout).unwrap();
    assert!(said.contains("no ntfy topic") && said.contains("--new-topic"), "{said}");

    let made = binary(&xdg, "watch --new-topic");
    assert_eq!(made.status.code(), Some(0));
    let said = String::from_utf8(made.stdout).unwrap();
    let path = xdg.join("sn46-miner/ntfy.url");
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.trim().starts_with("https://ntfy.sh/sn46-"), "{saved}");
    assert_eq!(said.matches(saved.trim()).count(), 1, "{said}");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    std::fs::remove_dir_all(&xdg).unwrap();
}

#[test]
fn new_topic_with_any_other_argument_is_refused_before_anything_is_written() {
    let xdg = std::env::temp_dir().join(format!("sn46-watch-mixed-{}", std::process::id()));
    for line in [
        format!("watch --hotkey {HOTKEY} --test --new-topic"),
        "watch --ntfy --new-topic".into(),
        "watch --new-topic --new-topic".into(),
        "watch --new-topic now".into(),
    ] {
        let out = binary(&xdg, &line);
        assert_eq!(out.status.code(), Some(2), "{line}");
        let said = String::from_utf8(out.stdout).unwrap();
        assert!(said.starts_with("watch: --new-topic takes no other flags\n"), "{said}");
        assert!(!xdg.exists(), "{line}");
    }
}
