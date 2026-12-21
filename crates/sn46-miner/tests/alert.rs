//! `sn46-miner watch`'s decisions, from scripted sequences of control's answers.
// Tests index, unwrap and panic freely (STYLE.md); the workspace lints guard production code.
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use sn46_miner::alert::{
    BODY_BYTES_MAX, Level, MESSAGES_MAX, Message, Observation, Outgoing, PROBLEMS_MAX,
    TITLE_CHARS_MAX, TRACKED_MAX, Timing, Watch,
};

const MIN: u64 = 60_000;
const HOTKEY: &str = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty";

const UNREACHABLE: &str = r#"{"kind":"unreachable","severity":"urgent","since_ms":null,
    "provider":null,"model":null,"group":null,"detail":"no answer for 12 min"}"#;
const SOME_DEAD: &str = r#"{"kind":"keys_dead","severity":"warning","since_ms":1,
    "provider":"deepinfra","model":null,"group":3,"detail":"2 of 3 keys dead","later":true}"#;
const ALL_DEAD: &str = r#"{"kind":"keys_dead","severity":"urgent","since_ms":1,
    "provider":"deepinfra","model":null,"group":3,"detail":"3 of 3 keys dead"}"#;

fn timing() -> Timing {
    Timing {
        alert_after: 2,
        clear_after_ms: 30 * MIN,
        remind_every_ms: 24 * 60 * MIN,
        control_down_after: 3,
        min_level: Level::Warning,
    }
}

fn seen(problems: &[&str]) -> Observation {
    let body = format!(r#"{{"uid":7,"live":true,"tcb":"x","problems":[{}]}}"#, problems.join(","));
    Observation::parse(body.as_bytes())
}

/// Polls every 5 minutes, and delivers every message but for `undelivered`; the first poll's
/// start line is checked and dropped.
struct Script {
    watch: Watch,
    now: u64,
}

impl Script {
    fn new(timing: Timing) -> Self {
        Self { watch: Watch::new(timing, HOTKEY), now: 0 }
    }

    fn started(timing: Timing, first: Observation) -> Self {
        let mut s = Self::new(timing);
        let out = s.poll_messages(first);
        assert!(out[0].title.starts_with("watching "), "{out:?}");
        assert_eq!((out[0].priority, out[0].tag), (3, "information_source"));
        s
    }

    fn poll_messages(&mut self, observation: Observation) -> Vec<Message> {
        let out = self.undelivered_messages(observation);
        out.into_iter()
            .map(|o| {
                self.watch.delivered(o.receipt);
                o.message
            })
            .collect()
    }

    /// A poll whose messages the ntfy server never took.
    fn undelivered_messages(&mut self, observation: Observation) -> Vec<Outgoing> {
        self.now += 5 * MIN;
        self.watch.observe(self.now, observation)
    }

    fn undelivered(&mut self, observation: Observation) -> Vec<String> {
        self.undelivered_messages(observation).into_iter().map(|o| o.message.title).collect()
    }

    fn poll(&mut self, observation: Observation) -> Vec<String> {
        self.poll_messages(observation).into_iter().map(|m| m.title).collect()
    }

    fn polls(&mut self, count: usize, observation: Observation) -> Vec<String> {
        (0..count).flat_map(|_| self.poll(observation.clone())).collect()
    }
}

#[test]
fn the_start_line_goes_out_first_and_counts_the_problems() {
    let mut s = Script::new(timing());
    let out = s.poll_messages(seen(&[]));
    assert_eq!(out[0].title, "watching uid 7: 0 problems");
    assert_eq!(out[0].body, "Nothing to fix right now.");
    let mut s = Script::new(timing());
    let out = s.poll_messages(seen(&[UNREACHABLE]));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].title, "watching uid 7: 1 problem");
    assert!(out[0].body.contains("proxy unreachable: no answer for 12 min"), "{}", out[0].body);
    let mut s = Script::new(timing());
    assert_eq!(
        s.poll(Observation::Unknown),
        ["watching miner 5FHneW46: SN46 control not answering yet"]
    );
}

#[test]
fn a_problem_alerts_only_after_alert_after_polls_in_a_row() {
    let mut s = Script::started(timing(), seen(&[]));
    assert!(s.poll(seen(&[UNREACHABLE])).is_empty());
    assert!(s.poll(seen(&[])).is_empty(), "the streak broke");
    assert!(s.poll(seen(&[UNREACHABLE])).is_empty());
    let out = s.poll_messages(seen(&[UNREACHABLE]));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].title, "URGENT uid 7: proxy unreachable");
    assert_eq!((out[0].priority, out[0].tag), (5, "rotating_light"));
    assert!(out[0].body.contains("restart it"), "{}", out[0].body);
    assert!(s.polls(10, seen(&[UNREACHABLE])).is_empty(), "alerted once");
}

#[test]
fn a_flicker_inside_clear_after_does_not_alert_again_and_the_all_clear_follows_30_minutes_absent() {
    let mut s = Script::started(timing(), seen(&[UNREACHABLE]));
    assert_eq!(s.poll(seen(&[UNREACHABLE])), ["URGENT uid 7: proxy unreachable"]);
    assert!(s.polls(5, seen(&[])).is_empty(), "25 min absent");
    assert!(s.polls(3, seen(&[UNREACHABLE])).is_empty(), "back inside the window: no new alert");
    assert!(s.polls(5, seen(&[])).is_empty());
    let out = s.poll_messages(seen(&[]));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].title, "uid 7: all clear: proxy unreachable");
    assert_eq!((out[0].priority, out[0].tag), (3, "white_check_mark"));
    assert!(s.polls(10, seen(&[])).is_empty());
    assert!(s.poll(seen(&[UNREACHABLE])).is_empty(), "a new onset holds again");
    assert_eq!(s.poll(seen(&[UNREACHABLE])), ["URGENT uid 7: proxy unreachable"]);
}

#[test]
fn a_problem_still_there_is_reminded_every_remind_every_at_priority_3_with_its_tag() {
    let t = Timing { remind_every_ms: 20 * MIN, ..timing() };
    let mut s = Script::started(t, seen(&[UNREACHABLE]));
    assert_eq!(s.poll(seen(&[UNREACHABLE])).len(), 1);
    assert!(s.polls(3, seen(&[UNREACHABLE])).is_empty(), "15 min");
    let out = s.poll_messages(seen(&[UNREACHABLE]));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].title, "uid 7: still proxy unreachable");
    assert_eq!((out[0].priority, out[0].tag), (3, "rotating_light"));
    assert!(s.polls(3, seen(&[UNREACHABLE])).is_empty());
    assert_eq!(s.poll(seen(&[UNREACHABLE])), ["uid 7: still proxy unreachable"]);
}

#[test]
fn a_severity_change_is_a_new_alert_at_the_new_level() {
    let mut s = Script::started(timing(), seen(&[SOME_DEAD]));
    let out = s.poll_messages(seen(&[SOME_DEAD]));
    assert_eq!(out[0].title, "Warning uid 7: keys refused at deepinfra");
    assert_eq!((out[0].priority, out[0].tag), (4, "warning"));
    assert!(out[0].body.contains("(group 3): 2 of 3 keys dead"), "{}", out[0].body);
    assert!(out[0].body.contains("Top up the provider account"), "{}", out[0].body);
    assert_eq!(s.poll(seen(&[ALL_DEAD])), ["URGENT uid 7: keys refused at deepinfra"]);
    assert!(s.poll(seen(&[ALL_DEAD])).is_empty());
    assert_eq!(s.poll(seen(&[SOME_DEAD])), ["Warning uid 7: keys refused at deepinfra"]);
}

#[test]
fn unknown_polls_move_neither_the_hold_nor_the_clear() {
    let mut s = Script::started(timing(), seen(&[UNREACHABLE]));
    assert!(s.poll(Observation::Unknown).is_empty(), "the hold does not advance");
    assert!(s.poll(Observation::Unknown).is_empty());
    assert_eq!(s.poll(seen(&[UNREACHABLE])), ["URGENT uid 7: proxy unreachable"], "nor reset");
    assert!(s.polls(4, seen(&[])).is_empty(), "20 min absent");
    assert!(s.polls(2, Observation::Unknown).is_empty(), "10 min unknown");
    assert!(s.poll(seen(&[])).is_empty(), "the gap after unknown polls is not counted");
    assert!(s.poll(seen(&[])).is_empty(), "25 min");
    assert_eq!(s.poll(seen(&[])), ["uid 7: all clear: proxy unreachable"]);
}

#[test]
fn failed_polls_in_a_row_alert_cannot_reach_control_once_and_clear_when_it_answers() {
    let mut s = Script::started(timing(), seen(&[]));
    assert!(s.polls(2, Observation::Unknown).is_empty());
    assert!(s.poll(seen(&[])).is_empty(), "the count resets");
    assert!(s.polls(2, Observation::Unknown).is_empty());
    let out = s.poll_messages(Observation::Unknown);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].title, "Warning uid 7: cannot reach SN46 control");
    assert_eq!((out[0].priority, out[0].tag), (4, "warning"));
    assert!(s.polls(5, Observation::Unknown).is_empty(), "once");
    let out = s.poll_messages(seen(&[]));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].title, "uid 7: SN46 control answers again");
    assert_eq!((out[0].priority, out[0].tag), (3, "white_check_mark"));
}

#[test]
fn min_level_urgent_mutes_warnings_but_an_alerted_problem_still_gets_its_all_clear() {
    let t = Timing { min_level: Level::Urgent, remind_every_ms: 10 * MIN, ..timing() };
    let mut s = Script::started(t, seen(&[SOME_DEAD]));
    assert!(s.polls(5, seen(&[SOME_DEAD])).is_empty(), "warning muted, no reminders");
    assert_eq!(s.poll(seen(&[ALL_DEAD])), ["URGENT uid 7: keys refused at deepinfra"]);
    assert!(s.poll(seen(&[SOME_DEAD])).is_empty(), "back to warning: muted");
    assert!(s.polls(4, seen(&[SOME_DEAD])).is_empty(), "no reminder of a muted level");
    assert!(s.polls(5, seen(&[])).is_empty());
    assert_eq!(s.poll(seen(&[])), ["uid 7: all clear: keys refused at deepinfra"]);
    assert!(s.polls(3, Observation::Unknown).is_empty(), "control down is a warning: muted");
    assert!(s.poll(seen(&[])).is_empty(), "and so is its clear");

    let mut s = Script::started(t, seen(&[SOME_DEAD]));
    assert!(s.polls(3, seen(&[SOME_DEAD])).is_empty());
    assert!(s.polls(10, seen(&[])).is_empty(), "never told, never cleared");
}

#[test]
fn an_unknown_miner_is_urgent_and_named_by_its_hotkey_until_control_gives_the_uid() {
    let mut s = Script::started(timing(), Observation::NotRegistered);
    let out = s.poll_messages(Observation::NotRegistered);
    assert_eq!(out[0].title, "URGENT miner 5FHneW46: not registered at SN46 control");
    assert!(out[0].body.contains("sn46-miner register"), "{}", out[0].body);
    assert!(s.polls(5, seen(&[])).is_empty());
    assert_eq!(s.poll(seen(&[])), ["uid 7: all clear: not registered at SN46 control"]);
}

#[test]
fn a_kind_or_severity_from_a_newer_control_alerts_generically() {
    let new = r#"{"kind":"brand_new","severity":"urgent","detail":"something\nnew","x":[1]}"#;
    let odd = r#"{"kind":"deregistered","severity":"critical","detail":""}"#;
    let mut s = Script::started(timing(), seen(&[new, odd]));
    let out = s.poll_messages(seen(&[new, odd]));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].title, "URGENT uid 7: something new (+1 more)");
    assert!(out[0].body.contains("- deregistered\n  Register again"), "{}", out[0].body);
    let first_line = out[0].body.lines().next().unwrap();
    assert!(first_line.contains("something new"), "the most severe first: {first_line}");
    assert!(Level::Info < Level::Warning && Level::Warning < Level::Urgent);
    for odd in ["critical", "info"] {
        let one = format!(r#"{{"problems":[{{"kind":"deregistered","severity":"{odd}"}}]}}"#);
        let Observation::Seen { problems, .. } = Observation::parse(one.as_bytes()) else {
            panic!("{one}")
        };
        assert_eq!(problems[0].severity, Level::Warning, "{odd} is a warning");
    }
}

#[test]
fn control_answers_parse_leniently_and_are_bounded() {
    let empty = Observation::parse(br#"{"uid":9,"hotkey":"x","problems":[]}"#);
    assert_eq!(empty, Observation::Seen { uid: Some(9), problems: vec![], complete: true });
    assert_eq!(Observation::parse(b"<html>"), Observation::Unknown);
    let bad = r#"{"kind":"keys_dead","severity":"urgent","group":70000}"#;
    assert_eq!(
        Observation::parse(format!(r#"{{"problems":[{bad}]}}"#).as_bytes()),
        Observation::Unknown
    );
    let long = "\u{e9}".repeat(5000);
    let one = format!(
        r#"{{"kind":"canary_excluded","severity":"warning","provider":"pr\u00e9\n{long}",
        "model":"m","detail":"{long}"}}"#
    );
    let all: Vec<String> = (0..100).map(|i| one.replace(r#""m""#, &format!(r#""m{i}""#))).collect();
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    let Observation::Seen { problems, complete, .. } = seen(&all) else { panic!() };
    assert_eq!((problems.len(), complete), (PROBLEMS_MAX, false));
    let t = Timing { alert_after: 1, ..timing() };
    let mut s = Script::new(t);
    let out = s.poll_messages(seen(&all));
    assert_eq!(out.len(), MESSAGES_MAX, "the rest wait for the next poll");
    for m in &out {
        assert!(m.body.len() <= BODY_BYTES_MAX, "{}", m.body.len());
        assert!(m.title.chars().count() <= TITLE_CHARS_MAX);
        assert!(m.title.chars().all(|c| c.is_ascii_graphic() || c == ' '), "{}", m.title);
    }
    assert!(out[1].title.starts_with("Warning uid 7: m0 excluded at pr? "), "{}", out[1].title);
    let mut alerted = alerted_models(&out[1..]);
    for _ in 0..5 {
        let out = s.poll_messages(seen(&all));
        assert!(out.len() <= MESSAGES_MAX);
        alerted.extend(alerted_models(&out));
    }
    let expected: std::collections::BTreeSet<String> =
        (0..PROBLEMS_MAX).map(|i| format!("m{i}")).collect();
    assert_eq!(alerted.len(), PROBLEMS_MAX, "each alerted once");
    assert_eq!(alerted.into_iter().collect::<std::collections::BTreeSet<_>>(), expected);
}

/// The model of each problem paragraph in `out`'s bodies.
fn alerted_models(out: &[Message]) -> Vec<String> {
    let lines = out.iter().flat_map(|m| m.body.lines());
    let models = lines.filter_map(|l| l.strip_prefix("- ")?.split(' ').next().map(String::from));
    models.collect()
}

#[test]
fn the_same_problem_twice_in_one_answer_counts_once_at_its_highest_severity() {
    let mut s = Script::started(timing(), seen(&[SOME_DEAD, ALL_DEAD, SOME_DEAD]));
    assert_eq!(s.poll(seen(&[ALL_DEAD, SOME_DEAD])), ["URGENT uid 7: keys refused at deepinfra"]);
}

#[test]
fn the_test_message_is_info() {
    let mut watch = Watch::new(timing(), HOTKEY);
    let m = watch.test_message();
    assert_eq!((m.priority, m.tag), (3, "information_source"));
    assert_eq!(m.title, "miner 5FHneW46: test from sn46-miner watch");
    watch.observe(1, seen(&[]));
    assert_eq!(watch.test_message().title, "uid 7: test from sn46-miner watch");
}

#[test]
fn at_most_tracked_max_problems_are_held_at_once() {
    let t = Timing { alert_after: 1, clear_after_ms: 24 * 60 * MIN, ..timing() };
    let mut s = Script::new(t);
    let rounds = TRACKED_MAX / PROBLEMS_MAX;
    for round in 0..=rounds {
        let made: Vec<String> = (0..PROBLEMS_MAX)
            .map(|i| {
                format!(
                    r#"{{"kind":"canary_excluded","severity":"warning","model":"m{round}-{i}"}}"#
                )
            })
            .collect();
        let made: Vec<&str> = made.iter().map(String::as_str).collect();
        let alerts: Vec<Message> =
            s.poll_messages(seen(&made)).into_iter().filter(|m| m.priority == 4).collect();
        let expected = if round < rounds { PROBLEMS_MAX } else { 0 };
        assert_eq!(alerted_models(&alerts).len(), expected, "round {round}");
    }
}

#[test]
fn a_message_not_delivered_goes_out_again_with_the_next_poll_until_it_is() {
    let mut s = Script::new(timing());
    assert_eq!(s.undelivered(seen(&[])), ["watching uid 7: 0 problems"]);
    assert_eq!(s.poll(seen(&[])), ["watching uid 7: 0 problems"], "the start line again");
    assert!(s.poll(seen(&[])).is_empty());

    assert!(s.poll(seen(&[UNREACHABLE])).is_empty());
    assert_eq!(s.undelivered(seen(&[UNREACHABLE])), ["URGENT uid 7: proxy unreachable"]);
    assert_eq!(s.undelivered(seen(&[UNREACHABLE])), ["URGENT uid 7: proxy unreachable"]);
    let out = s.poll_messages(seen(&[UNREACHABLE]));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!((out[0].title.as_str(), out[0].priority), ("URGENT uid 7: proxy unreachable", 5));
    assert!(s.polls(3, seen(&[UNREACHABLE])).is_empty(), "delivered once");

    assert!(s.polls(5, seen(&[])).is_empty());
    assert_eq!(s.undelivered(seen(&[])), ["uid 7: all clear: proxy unreachable"]);
    assert_eq!(s.poll(seen(&[])), ["uid 7: all clear: proxy unreachable"], "the all-clear again");
    assert!(s.polls(3, seen(&[])).is_empty());
}

#[test]
fn a_reminder_not_delivered_goes_out_again_with_the_next_poll() {
    let t = Timing { remind_every_ms: 10 * MIN, ..timing() };
    let mut s = Script::started(t, seen(&[UNREACHABLE]));
    assert_eq!(s.poll(seen(&[UNREACHABLE])).len(), 1);
    assert!(s.poll(seen(&[UNREACHABLE])).is_empty());
    assert_eq!(s.undelivered(seen(&[UNREACHABLE])), ["uid 7: still proxy unreachable"]);
    assert_eq!(s.poll(seen(&[UNREACHABLE])), ["uid 7: still proxy unreachable"]);
    assert!(s.poll(seen(&[UNREACHABLE])).is_empty(), "10 minutes from the delivered one");
}

#[test]
fn an_alert_never_delivered_gets_no_all_clear() {
    let mut s = Script::started(timing(), seen(&[UNREACHABLE]));
    assert_eq!(s.undelivered(seen(&[UNREACHABLE])), ["URGENT uid 7: proxy unreachable"]);
    for _ in 0..5 {
        let out = s.undelivered(seen(&[]));
        assert_eq!(out, ["URGENT uid 7: proxy unreachable"], "held inside clear-after");
    }
    assert!(s.undelivered(seen(&[])).is_empty(), "cleared: neither the alert nor an all-clear");
    assert!(s.polls(10, seen(&[])).is_empty());
}

#[test]
fn cannot_reach_control_goes_out_again_until_delivered_and_answers_again_only_after_it() {
    let mut s = Script::started(timing(), seen(&[]));
    assert!(s.polls(2, Observation::Unknown).is_empty());
    let down = "Warning uid 7: cannot reach SN46 control";
    assert_eq!(s.undelivered(Observation::Unknown), [down]);
    assert_eq!(s.undelivered(Observation::Unknown), [down]);
    assert!(s.poll(seen(&[])).is_empty(), "never told it was down: nothing came back");

    assert!(s.polls(2, Observation::Unknown).is_empty());
    assert_eq!(s.poll(Observation::Unknown), [down]);
    let back = "uid 7: SN46 control answers again";
    assert_eq!(s.undelivered(seen(&[])), [back]);
    assert!(s.polls(3, Observation::Unknown).is_empty(), "down again, as last told");
    assert_eq!(s.poll(seen(&[])), [back]);
    assert!(s.poll(seen(&[])).is_empty());
}

#[test]
fn an_answer_without_problems_from_an_older_control_is_unknown_and_clears_nothing() {
    let old = br#"{"uid":7,"live":false,"attestation_failed":true}"#;
    assert_eq!(Observation::parse(old), Observation::Unknown);
    assert_eq!(Observation::parse(br#"{"uid":7,"problems":null}"#), Observation::Unknown);
    let mut s = Script::started(timing(), seen(&[UNREACHABLE]));
    assert_eq!(s.poll(seen(&[UNREACHABLE])).len(), 1);
    let out = s.polls(12, Observation::parse(old));
    assert_eq!(out, ["Warning uid 7: cannot reach SN46 control"], "and no all-clear");
}

#[test]
fn a_truncated_answer_counts_what_it_names_but_clears_nothing() {
    let others: Vec<String> = (0..PROBLEMS_MAX)
        .map(|i| format!(r#"{{"kind":"canary_excluded","severity":"warning","model":"m{i}"}}"#))
        .collect();
    let mut long: Vec<&str> = others.iter().map(String::as_str).collect();
    long.push(UNREACHABLE);
    let Observation::Seen { problems, complete, .. } = seen(&long) else { panic!() };
    assert_eq!((problems.len(), complete), (PROBLEMS_MAX, false), "the unreachable one cut");

    let mut s = Script::started(timing(), seen(&[UNREACHABLE]));
    assert_eq!(s.poll(seen(&[UNREACHABLE])), ["URGENT uid 7: proxy unreachable"]);
    let out = s.polls(10, seen(&long));
    assert!(out.iter().all(|t| !t.contains("all clear")), "{out:?}");
    assert!(out.iter().any(|t| t.starts_with("Warning uid 7: m0 excluded")), "{out:?}");
    assert!(s.polls(5, seen(&[UNREACHABLE])).is_empty(), "never cleared, never alerted again");
    let cleared = |s: &mut Script| {
        let out = s.poll_messages(seen(&[]));
        out.iter().any(|m| m.title.contains("all clear") && m.body.contains("- proxy unreachable"))
    };
    assert!(!(0..5).any(|_| cleared(&mut s)), "absent from complete answers for 25 min");
    assert!(cleared(&mut s), "and cleared at 30");
}

#[test]
fn a_batch_too_big_for_one_message_is_split_between_problems_and_every_one_is_sent() {
    let groups: Vec<String> =
        (0..16).map(|g| SOME_DEAD.replace(r#""group":3"#, &format!(r#""group":{g}"#))).collect();
    let groups: Vec<&str> = groups.iter().map(String::as_str).collect();
    let mut s = Script::started(timing(), seen(&groups));
    let out = s.poll_messages(seen(&groups));
    assert!(out.len() > 1, "{out:?}");
    let mut named = 0;
    for m in &out {
        assert!(m.body.len() <= BODY_BYTES_MAX && !m.body.ends_with("..."), "{}", m.body);
        let count = m.body.matches("\n  Top up the provider account").count();
        named += count;
        let more = if count == 1 { String::new() } else { format!(" (+{} more)", count - 1) };
        assert_eq!(m.title, format!("Warning uid 7: keys refused at deepinfra{more}"));
    }
    assert_eq!(named, 16);
    for g in 0..16 {
        let line = format!("(group {g}): 2 of 3 keys dead");
        assert_eq!(out.iter().filter(|m| m.body.contains(&line)).count(), 1, "group {g}");
    }
}

#[test]
fn two_new_kinds_control_sends_stay_two_problems() {
    let a = r#"{"kind":"brand_new","severity":"warning","provider":"p","detail":"first"}"#;
    let b = r#"{"kind":"other_new","severity":"warning","provider":"p","detail":"second"}"#;
    let mut s = Script::started(timing(), seen(&[a]));
    assert!(s.poll(seen(&[b])).is_empty(), "one does not hold the other's streak");
    assert!(s.poll(seen(&[a])).is_empty());
    assert!(s.poll(seen(&[b])).is_empty());
    let mut s = Script::started(timing(), seen(&[a, b]));
    let out = s.poll_messages(seen(&[a, b]));
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].title.ends_with("(+1 more)"), "{}", out[0].title);
    assert!(out[0].body.contains("first") && out[0].body.contains("second"), "{}", out[0].body);
}

#[test]
fn a_problem_back_before_its_all_clear_was_delivered_still_gets_its_all_clear() {
    let mut s = Script::started(timing(), seen(&[UNREACHABLE]));
    assert_eq!(s.poll(seen(&[UNREACHABLE])), ["URGENT uid 7: proxy unreachable"]);
    assert!(s.polls(5, seen(&[])).is_empty());
    assert_eq!(s.undelivered(seen(&[])), ["uid 7: all clear: proxy unreachable"]);
    assert!(s.poll(seen(&[UNREACHABLE])).is_empty(), "back for one poll: told already");
    assert!(s.polls(5, seen(&[])).is_empty());
    assert_eq!(s.poll(seen(&[])), ["uid 7: all clear: proxy unreachable"], "still owed");

    let mut s = Script::started(timing(), seen(&[UNREACHABLE]));
    assert_eq!(s.poll(seen(&[UNREACHABLE])), ["URGENT uid 7: proxy unreachable"]);
    assert!(s.polls(5, seen(&[])).is_empty());
    assert_eq!(s.undelivered(seen(&[])), ["uid 7: all clear: proxy unreachable"]);
    assert!(s.polls(4, seen(&[UNREACHABLE])).is_empty(), "the problem the miner was told of");
    assert!(s.polls(5, seen(&[])).is_empty());
    assert_eq!(s.poll(seen(&[])), ["uid 7: all clear: proxy unreachable"]);
    assert!(s.polls(3, seen(&[])).is_empty());
}

#[test]
fn a_severity_change_after_a_gap_replaces_the_pending_alert_at_once() {
    let urgent = "URGENT uid 7: keys refused at deepinfra";
    let t = Timing { min_level: Level::Urgent, ..timing() };
    let mut s = Script::started(t, seen(&[ALL_DEAD]));
    assert_eq!(s.undelivered(seen(&[ALL_DEAD])), [urgent]);
    assert_eq!(s.undelivered(seen(&[])), [urgent], "held inside clear-after");
    assert!(s.polls(3, seen(&[SOME_DEAD])).is_empty(), "now a warning: muted");
    assert!(s.polls(10, seen(&[])).is_empty(), "never told, never cleared");

    let mut s = Script::started(timing(), seen(&[ALL_DEAD]));
    assert_eq!(s.undelivered(seen(&[ALL_DEAD])), [urgent]);
    assert_eq!(s.undelivered(seen(&[])), [urgent]);
    assert_eq!(s.poll(seen(&[SOME_DEAD])), ["Warning uid 7: keys refused at deepinfra"]);
    assert!(s.polls(5, seen(&[])).is_empty(), "its receipt counted: sent once");
    assert_eq!(s.poll(seen(&[])), ["uid 7: all clear: keys refused at deepinfra"]);
}

#[test]
fn titles_name_the_failure_and_leave_the_counts_to_the_detail() {
    let some = ALL_DEAD.replace("3 of 3 keys dead", "1 of 2 keys refused");
    let runway = |severity: &str| {
        format!(
            r#"{{"kind":"runway_low","severity":"{severity}","provider":"chutes","group":1,
            "detail":"9 min of provider credit left"}}"#
        )
    };
    let t = Timing { alert_after: 1, ..timing() };
    let mut s = Script::started(t, seen(&[]));
    let out = s.poll_messages(seen(&[&some, &runway("urgent")]));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].title, "URGENT uid 7: keys refused at deepinfra (+1 more)");
    assert!(out[0].body.contains("- keys refused at deepinfra (group 3): 1 of 2 keys refused"));
    let credit = "- credit low at chutes (group 1): 9 min of provider credit left";
    assert!(out[0].body.contains(credit), "{}", out[0].body);
    let mut s = Script::started(t, seen(&[]));
    assert_eq!(s.poll(seen(&[&runway("warning")])), ["Warning uid 7: credit low at chutes"]);
}

#[test]
fn reminders_a_full_poll_deferred_go_first_next_time_so_none_starves() {
    // Each problem's paragraph fills most of a message: one reminder per message.
    let wide = "\u{1F600}".repeat(200);
    let made: Vec<String> = (0..12)
        .map(|i| {
            format!(
                r#"{{"kind":"canary_excluded","severity":"warning","provider":"{wide}",
                "model":"m{i}","detail":"{wide}"}}"#
            )
        })
        .collect();
    let made: Vec<&str> = made.iter().map(String::as_str).collect();
    let t = Timing { alert_after: 1, remind_every_ms: 5 * MIN, ..timing() };
    let mut s = Script::started(t, seen(&[]));
    s.polls(2, seen(&made));
    let mut reminded: Vec<std::collections::BTreeSet<String>> = Vec::new();
    for _ in 0..6 {
        let out = s.poll_messages(seen(&made));
        assert_eq!(out.len(), MESSAGES_MAX);
        assert!(out.iter().all(|m| m.title.starts_with("uid 7: still m")), "{out:?}");
        reminded.push(alerted_models(&out).into_iter().collect());
    }
    for pair in reminded.windows(2) {
        let both: std::collections::BTreeSet<&String> = pair[0].iter().chain(&pair[1]).collect();
        assert_eq!(both.len(), 12, "every problem reminded within two polls: {pair:?}");
    }
}
