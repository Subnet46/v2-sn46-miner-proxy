//! What `sn46-miner watch` tells the miner. Each poll of control's `GET /v1/miner/<hotkey>` is
//! one [`Observation`], fed to [`Watch::observe`] at the watcher's own clock; it answers the
//! messages due. Pure: no I/O and no clock here, `ntfy` sends what this decides and hands back
//! the [`Receipt`] of each message the server took ([`Watch::delivered`]); a message not
//! delivered stays due and goes out again with the next poll.
//!
//! A problem is identified by (kind, provider, model, group). It is alerted once seen
//! `alert_after` polls in a row, and cleared once absent for `clear_after` of known polls, so a
//! flicker inside that window never alerts twice. A poll control could not answer (503, timeout)
//! moves neither; it counts toward "cannot reach SN46 control". A problem whose severity changes
//! is alerted again at its new level, at once: the hold is for its onset only. An all-clear goes
//! out only for what the miner was told; a problem back before its all-clear was delivered is
//! still the one the miner was told of.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Deserialize;

/// The most problems read from one answer; an answer with more clears nothing.
pub const PROBLEMS_MAX: usize = 64;
/// The most problems tracked at once (seen lately, or alerted and not yet cleared); a new one
/// past it is not tracked until others clear. Also the most all-clears held undelivered.
pub const TRACKED_MAX: usize = 4 * PROBLEMS_MAX;
/// The most messages one poll answers; the rest stay due for the next.
pub const MESSAGES_MAX: usize = 8;
/// The largest message body, in bytes.
pub const BODY_BYTES_MAX: usize = 2048;
/// The longest title, in characters.
pub const TITLE_CHARS_MAX: usize = 120;
/// The longest provider, model or detail text shown, in characters.
const FIELD_CHARS_MAX: usize = 200;
/// The longest kind a newer control sends that is kept to tell problems apart, in characters.
const KIND_CHARS_MAX: usize = 64;

/// A problem control reports. Kinds a newer control adds are [`Kind::Unknown`] and alert with
/// their severity and detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Deregistered,
    AttestationFailed,
    LeftOutOfSnapshot,
    Unreachable,
    KeysDead,
    RunwayLow,
    CanaryExcluded,
    /// Control does not know the hotkey (its 404); never a kind control sends.
    NotRegistered,
    Unknown,
}

impl Kind {
    fn of_wire(text: &str) -> Self {
        match text {
            "deregistered" => Self::Deregistered,
            "attestation_failed" => Self::AttestationFailed,
            "left_out_of_snapshot" => Self::LeftOutOfSnapshot,
            "unreachable" => Self::Unreachable,
            "keys_dead" => Self::KeysDead,
            "runway_low" => Self::RunwayLow,
            "canary_excluded" => Self::CanaryExcluded,
            _ => Self::Unknown,
        }
    }
}

/// A message's level, ordered by discriminant; `--min-level` mutes those below it. Also control's
/// severity of a problem: one it does not name yet, or `info`, is a warning (serde's `other` must
/// be the last variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    #[serde(skip_deserializing)]
    Info = 0,
    Urgent = 2,
    #[serde(other)]
    Warning = 1,
}

impl std::str::FromStr for Level {
    type Err = ();
    fn from_str(text: &str) -> Result<Self, ()> {
        match text {
            "info" => Ok(Self::Info),
            "warning" => Ok(Self::Warning),
            "urgent" => Ok(Self::Urgent),
            _ => Err(()),
        }
    }
}

/// One entry of the answer's `problems`; fields control adds later are ignored.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(from = "WireProblem")]
pub struct Problem {
    pub kind: Kind,
    pub severity: Level,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub group: Option<u16>,
    pub detail: String,
    /// An [`Kind::Unknown`]'s kind as control sent it, so two new kinds stay two problems.
    unknown_kind: Option<String>,
}

#[derive(Deserialize)]
struct WireProblem {
    kind: String,
    severity: Level,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    group: Option<u16>,
    #[serde(default)]
    detail: String,
}

impl From<WireProblem> for Problem {
    fn from(wire: WireProblem) -> Self {
        let kind = Kind::of_wire(&wire.kind);
        Self {
            kind,
            severity: wire.severity,
            provider: wire.provider,
            model: wire.model,
            group: wire.group,
            detail: wire.detail,
            unknown_kind: (kind == Kind::Unknown).then(|| clean(&wire.kind, KIND_CHARS_MAX)),
        }
    }
}

type Key = (Kind, Option<String>, Option<String>, Option<String>, Option<u16>);

impl Problem {
    fn key(&self) -> Key {
        let (provider, model) = (self.provider.clone(), self.model.clone());
        (self.kind, self.unknown_kind.clone(), provider, model, self.group)
    }

    fn not_registered() -> Self {
        Self {
            kind: Kind::NotRegistered,
            severity: Level::Urgent,
            provider: None,
            model: None,
            group: None,
            detail: "SN46 control does not know this hotkey".into(),
            unknown_kind: None,
        }
    }
}

/// One poll's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    /// Control answered for the miner. Not `complete` when it named more than [`PROBLEMS_MAX`]
    /// problems: those read count as seen, and none counts as gone.
    Seen { uid: Option<u16>, problems: Vec<Problem>, complete: bool },
    /// Control answered 404: it does not know the hotkey.
    NotRegistered,
    /// No usable answer (503, a timeout, no connection, an answer that does not parse or has no
    /// `problems`, as an older control's).
    Unknown,
}

#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    uid: Option<u16>,
    problems: Option<Vec<Problem>>,
}

impl Observation {
    /// Control's 200 answer; one that does not parse or lacks `problems` is
    /// [`Observation::Unknown`].
    pub fn parse(body: &[u8]) -> Self {
        match serde_json::from_slice::<Answer>(body) {
            Ok(Answer { uid, problems: Some(mut problems) }) => {
                let complete = problems.len() <= PROBLEMS_MAX;
                problems.truncate(PROBLEMS_MAX);
                Self::Seen { uid, problems, complete }
            }
            Ok(Answer { problems: None, .. }) | Err(_) => Self::Unknown,
        }
    }
}

/// How the watcher times its alerts (the `watch` flags).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    pub alert_after: u32,
    pub clear_after_ms: u64,
    pub remind_every_ms: u64,
    pub control_down_after: u32,
    pub min_level: Level,
}

/// A message to post: ntfy's priority (1-5) and tag, a one-line title, a plain-text body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub priority: u8,
    pub tag: &'static str,
    pub title: String,
    pub body: String,
}

/// A message due, and the receipt to hand back once the server took it.
#[derive(Debug)]
pub struct Outgoing {
    pub message: Message,
    pub receipt: Receipt,
}

/// What one message tells; [`Watch::delivered`] marks it told.
#[derive(Debug)]
pub struct Receipt(Covers);

#[derive(Debug)]
enum Covers {
    Start,
    Down,
    Back,
    Alerts(Vec<(Key, Level)>),
    Clears(Vec<Key>),
    Reminders(Vec<Key>),
}

/// What the miner is still to be told of a problem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Due {
    Alert,
    Reminder,
}

/// "Cannot reach SN46 control".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Down {
    No,
    /// Alerted, not yet delivered.
    Due,
    Told,
    Muted,
}

#[derive(Debug)]
struct Tracked {
    problem: Problem,
    /// Known polls in a row that saw it.
    streak: u32,
    /// Time between known polls it has been absent, since last seen.
    absent_ms: u64,
    /// The level it was last alerted at, sent or muted.
    alerted: Option<Level>,
    /// An alert of it was delivered at some level (so the all-clear goes out).
    told: bool,
    /// When an alert or reminder of it was last delivered.
    told_ms: u64,
    due: Option<Due>,
}

impl Tracked {
    fn new(problem: Problem, now_ms: u64) -> Self {
        Self {
            problem,
            streak: 0,
            absent_ms: 0,
            alerted: None,
            told: false,
            told_ms: now_ms,
            due: None,
        }
    }
}

/// The watcher's memory, in memory only.
#[derive(Debug)]
pub struct Watch {
    timing: Timing,
    hotkey: String,
    uid: Option<u16>,
    tracked: BTreeMap<Key, Tracked>,
    /// Cleared problems whose all-clear is not delivered yet.
    clearing: BTreeMap<Key, Tracked>,
    /// Failed polls in a row.
    failed: u32,
    down: Down,
    /// "SN46 control answers again" is not delivered yet.
    back_due: bool,
    /// The time of the previous poll, when it was known.
    previous_known_ms: Option<u64>,
    /// The time of the latest poll.
    now_ms: u64,
    /// The start line was delivered.
    started: bool,
}

impl Watch {
    pub fn new(timing: Timing, hotkey: &str) -> Self {
        debug_assert!(timing.alert_after >= 1 && timing.control_down_after >= 1);
        Self {
            timing,
            hotkey: hotkey.chars().take(8).collect(),
            uid: None,
            tracked: BTreeMap::new(),
            clearing: BTreeMap::new(),
            failed: 0,
            down: Down::No,
            back_due: false,
            previous_known_ms: None,
            now_ms: 0,
            started: false,
        }
    }

    /// Takes one poll at `now_ms` (the watcher's monotonic clock); answers the messages due, at
    /// most [`MESSAGES_MAX`]: those this poll calls for and those not delivered before.
    pub fn observe(&mut self, now_ms: u64, observation: Observation) -> Vec<Outgoing> {
        self.now_ms = now_ms;
        let seen = match observation {
            Observation::Unknown => {
                self.unknown();
                None
            }
            Observation::NotRegistered => Some((vec![Problem::not_registered()], true)),
            Observation::Seen { uid, problems, complete } => {
                self.uid = uid.or(self.uid);
                Some((problems, complete))
            }
        };
        let mut out = Vec::new();
        if !self.started {
            let start = self.start_line(seen.as_ref().map(|(problems, _)| problems.as_slice()));
            out.push(Outgoing { message: start, receipt: Receipt(Covers::Start) });
        }
        if let Some((problems, complete)) = seen {
            self.known(now_ms, problems, complete);
        }
        self.due(&mut out);
        out.truncate(MESSAGES_MAX);
        debug_assert!(out.iter().all(|o| o.message.body.len() <= BODY_BYTES_MAX));
        out
    }

    /// The server took the message of `receipt`: what it tells is told.
    pub fn delivered(&mut self, receipt: Receipt) {
        let now_ms = self.now_ms;
        match receipt.0 {
            Covers::Start => self.started = true,
            Covers::Down if self.down == Down::Due => self.down = Down::Told,
            Covers::Down => {}
            Covers::Back => self.back_due = false,
            Covers::Alerts(keys) => {
                for (key, level) in keys {
                    if let Some(t) = self.tracked.get_mut(&key)
                        && t.due == Some(Due::Alert)
                        && t.alerted == Some(level)
                    {
                        (t.told, t.told_ms, t.due) = (true, now_ms, None);
                    }
                }
            }
            Covers::Reminders(keys) => {
                for key in keys {
                    if let Some(t) = self.tracked.get_mut(&key)
                        && t.due == Some(Due::Reminder)
                    {
                        (t.told_ms, t.due) = (now_ms, None);
                    }
                }
            }
            Covers::Clears(keys) => {
                for key in keys {
                    self.clearing.remove(&key);
                }
            }
        }
    }

    /// The `--test` message.
    pub fn test_message(&self) -> Message {
        let title = format!("{}: test from sn46-miner watch", self.label());
        let body = "Alerts for this miner arrive here.".into();
        message(Level::Info, INFO_TAG, &title, body)
    }

    fn label(&self) -> String {
        match self.uid {
            Some(uid) => format!("uid {uid}"),
            None => format!("miner {}", self.hotkey),
        }
    }

    fn start_line(&self, problems: Option<&[Problem]>) -> Message {
        let Some(problems) = problems else {
            let title = format!("watching {}: SN46 control not answering yet", self.label());
            let body = "Alerts start once SN46 control answers.".into();
            return message(Level::Info, INFO_TAG, &title, body);
        };
        let count = problems.len();
        let plural = if count == 1 { "" } else { "s" };
        let title = format!("watching {}: {count} problem{plural}", self.label());
        let first = batches(problems.iter().map(|p| ((), p)).collect(), true).into_iter().next();
        let body = first.map_or_else(|| "Nothing to fix right now.".into(), |b| b.body);
        message(Level::Info, INFO_TAG, &title, body)
    }

    fn unknown(&mut self) {
        self.previous_known_ms = None;
        self.failed = self.failed.saturating_add(1);
        if self.failed < self.timing.control_down_after || self.down != Down::No {
            return;
        }
        self.down = if Level::Warning < self.timing.min_level {
            Down::Muted
        } else if std::mem::take(&mut self.back_due) {
            // Told it was down and not yet that it came back: nothing new to say.
            Down::Told
        } else {
            Down::Due
        };
    }

    fn known(&mut self, now_ms: u64, problems: Vec<Problem>, complete: bool) {
        self.failed = 0;
        if std::mem::replace(&mut self.down, Down::No) == Down::Told {
            self.back_due = true;
        }
        let step = self.previous_known_ms.map_or(0, |p| now_ms.saturating_sub(p));
        self.previous_known_ms = Some(now_ms);
        let seen = dedupe(problems);
        if complete {
            self.absent(&seen, step);
        }
        self.present(now_ms, seen);
    }

    /// Ages the tracked problems this known poll did not see; those cleared now that the miner
    /// was told of await their all-clear.
    fn absent(&mut self, seen: &BTreeMap<Key, Problem>, step: u64) {
        let clear_after = self.timing.clear_after_ms;
        let mut gone = Vec::new();
        for (key, t) in self.tracked.iter_mut().filter(|(key, _)| !seen.contains_key(*key)) {
            t.streak = 0;
            t.absent_ms = t.absent_ms.saturating_add(step);
            if t.alerted.is_none() || t.absent_ms >= clear_after {
                gone.push(key.clone());
            }
        }
        for key in gone {
            let Some(t) = self.tracked.remove(&key) else { continue };
            if t.told && self.clearing.len() < TRACKED_MAX {
                self.clearing.insert(key, t);
            }
        }
    }

    /// Counts the problems seen; marks those to alert now and those to remind of. One back before
    /// its all-clear was delivered resumes as it was: told, and alerted at its level.
    fn present(&mut self, now_ms: u64, seen: BTreeMap<Key, Problem>) {
        let timing = self.timing;
        for (key, problem) in seen {
            let resumed = self.clearing.remove(&key);
            if self.tracked.len() >= TRACKED_MAX && !self.tracked.contains_key(&key) {
                continue;
            }
            let t = self.tracked.entry(key).or_insert_with(|| {
                resumed.unwrap_or_else(|| Tracked::new(problem.clone(), now_ms))
            });
            t.problem = problem;
            t.streak = t.streak.saturating_add(1);
            t.absent_ms = 0;
            let level = t.problem.severity;
            let loud = level >= timing.min_level;
            // Once alerted, a new severity is alerted (or muted) at once, so what is due always
            // matches the level recorded.
            let held = t.streak >= timing.alert_after || t.alerted.is_some();
            if held && t.alerted != Some(level) {
                t.alerted = Some(level);
                t.due = loud.then_some(Due::Alert);
            } else if loud
                && t.told
                && t.due.is_none()
                && t.alerted == Some(level)
                && now_ms.saturating_sub(t.told_ms) >= timing.remind_every_ms
            {
                t.due = Some(Due::Reminder);
            }
            debug_assert!(t.due != Some(Due::Alert) || t.alerted == Some(level));
        }
        debug_assert!(self.tracked.len() <= TRACKED_MAX);
    }

    /// Every message due, in order: control back, control down, alerts, all-clears, reminders.
    fn due(&self, out: &mut Vec<Outgoing>) {
        let label = self.label();
        // Not while control fails again: it may go down again, as the miner was last told.
        if self.back_due && self.failed == 0 {
            let title = format!("{label}: SN46 control answers again");
            let body = "Polls of SN46 control succeed again; alerts resume.".into();
            let message = message(Level::Info, CLEAR_TAG, &title, body);
            out.push(Outgoing { message, receipt: Receipt(Covers::Back) });
        }
        if self.down == Down::Due {
            let title = format!("Warning {label}: cannot reach SN46 control");
            let body = format!(
                "The last {} polls of SN46 control failed. The miner may be fine; alerts resume \
                 when control answers again.",
                self.failed
            );
            let message = message(Level::Warning, level_tag(Level::Warning), &title, body);
            out.push(Outgoing { message, receipt: Receipt(Covers::Down) });
        }
        let alerts = self.tracked.iter().filter(|(_, t)| t.due == Some(Due::Alert));
        for b in batches(alerts.map(|(key, t)| (key, &t.problem)).collect(), true) {
            let level = b.top.severity;
            let title = format!("{}{label}: {}{}", prefix(level), short(b.top), more(b.keys.len()));
            let keys = b.keys.into_iter().map(|(key, p)| (key.clone(), p.severity)).collect();
            let message = message(level, level_tag(level), &title, b.body);
            out.push(Outgoing { message, receipt: Receipt(Covers::Alerts(keys)) });
        }
        let clearing = self.clearing.iter().map(|(key, t)| (key, &t.problem)).collect();
        for b in batches(clearing, false) {
            let title = format!("{label}: all clear: {}{}", short(b.top), more(b.keys.len()));
            let keys = b.keys.into_iter().map(|(key, _)| key.clone()).collect();
            let message = message(Level::Info, CLEAR_TAG, &title, b.body);
            out.push(Outgoing { message, receipt: Receipt(Covers::Clears(keys)) });
        }
        // Reminders go out at priority 3 with their problem's tag, the longest untold first: those
        // a full poll deferred go before those due again since.
        let mut reminders: Vec<_> =
            self.tracked.iter().filter(|(_, t)| t.due == Some(Due::Reminder)).collect();
        reminders.sort_by_key(|(_, t)| (t.told_ms, std::cmp::Reverse(t.problem.severity)));
        let reminders = reminders.into_iter().map(|(key, t)| (key, &t.problem)).collect();
        for b in in_order(reminders, true) {
            let title = format!("{label}: still {}{}", short(b.top), more(b.keys.len()));
            let keys = b.keys.into_iter().map(|(key, _)| key.clone()).collect();
            let message = message(Level::Info, level_tag(b.top.severity), &title, b.body);
            out.push(Outgoing { message, receipt: Receipt(Covers::Reminders(keys)) });
        }
    }
}

const INFO_TAG: &str = "information_source";
const CLEAR_TAG: &str = "white_check_mark";

fn level_tag(level: Level) -> &'static str {
    match level {
        Level::Urgent => "rotating_light",
        Level::Warning => "warning",
        Level::Info => INFO_TAG,
    }
}

fn priority(level: Level) -> u8 {
    match level {
        Level::Urgent => 5,
        Level::Warning => 4,
        Level::Info => 3,
    }
}

fn prefix(level: Level) -> &'static str {
    match level {
        Level::Urgent => "URGENT ",
        Level::Warning => "Warning ",
        Level::Info => "",
    }
}

/// One problem per key, the most severe when control names one twice.
fn dedupe(problems: Vec<Problem>) -> BTreeMap<Key, Problem> {
    let mut seen: BTreeMap<Key, Problem> = BTreeMap::new();
    for p in problems {
        match seen.get(&p.key()) {
            Some(held) if held.severity >= p.severity => {}
            _ => {
                seen.insert(p.key(), p);
            }
        }
    }
    seen
}

fn more(count: usize) -> String {
    match count.saturating_sub(1) {
        0 => String::new(),
        n => format!(" (+{n} more)"),
    }
}

/// Problems for one message: the most severe first, their paragraphs within
/// [`BODY_BYTES_MAX`].
struct Batch<'a, K> {
    top: &'a Problem,
    keys: Vec<(K, &'a Problem)>,
    body: String,
}

/// `items`, the most severe first, in as many messages as their paragraphs need; one paragraph
/// per problem and with `advice` what to do about it, split only between problems.
fn batches<K>(mut items: Vec<(K, &Problem)>, advice: bool) -> Vec<Batch<'_, K>> {
    items.sort_by_key(|(_, p)| std::cmp::Reverse(p.severity));
    in_order(items, advice)
}

/// [`batches`] of `items` in the order given.
fn in_order<K>(items: Vec<(K, &Problem)>, advice: bool) -> Vec<Batch<'_, K>> {
    let mut out: Vec<Batch<'_, K>> = Vec::new();
    for (key, p) in items {
        let text = paragraph(p, advice);
        match out.last_mut() {
            Some(b) if b.body.len().saturating_add(text.len()) <= BODY_BYTES_MAX => {
                b.body.push_str(&text);
                b.keys.push((key, p));
            }
            _ => out.push(Batch { top: p, keys: vec![(key, p)], body: text }),
        }
    }
    out
}

/// One problem's lines: at most about 1,500 bytes, as its fields are cut.
fn paragraph(p: &Problem, advice: bool) -> String {
    let mut text = format!("- {}", short(p));
    if let Some(group) = p.group {
        let _ = write!(text, " (group {group})");
    }
    let detail = clean(&p.detail, FIELD_CHARS_MAX);
    if !detail.is_empty() {
        let _ = write!(text, ": {detail}");
    }
    text.push('\n');
    if advice {
        let _ = writeln!(text, "  {}", what_to_do(p.kind));
    }
    text
}

fn message(level: Level, tag: &'static str, title: &str, body: String) -> Message {
    let title: String = title
        .chars()
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
        .take(TITLE_CHARS_MAX)
        .collect();
    debug_assert!(!title.is_empty() && !body.is_empty());
    Message { priority: priority(level), tag, title, body: bounded(body) }
}

/// At most [`BODY_BYTES_MAX`] bytes, cut at a character boundary.
fn bounded(mut body: String) -> String {
    if body.len() <= BODY_BYTES_MAX {
        return body;
    }
    let mut end = BODY_BYTES_MAX.saturating_sub(3);
    while !body.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    body.truncate(end);
    body.push_str("...");
    body
}

/// Control's text on one line, at most `max` characters.
fn clean(text: &str, max: usize) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(max).collect()
}

fn short(p: &Problem) -> String {
    let at = p.provider.as_deref().map(|x| format!(" at {}", clean(x, 40))).unwrap_or_default();
    match p.kind {
        Kind::Deregistered => "deregistered".into(),
        Kind::NotRegistered => "not registered at SN46 control".into(),
        Kind::AttestationFailed => "attestation failing".into(),
        Kind::LeftOutOfSnapshot => "left out of the snapshot".into(),
        Kind::Unreachable => "proxy unreachable".into(),
        // Severity does not tell how many keys or how much credit: the detail does.
        Kind::KeysDead => format!("keys refused{at}"),
        Kind::RunwayLow => format!("credit low{at}"),
        Kind::CanaryExcluded => {
            let model = p.model.as_deref().map_or_else(|| "a model".into(), |m| clean(m, 60));
            format!("{model} excluded{at}")
        }
        Kind::Unknown if p.detail.trim().is_empty() => "a problem SN46 control reports".into(),
        Kind::Unknown => clean(p.detail.trim(), 60),
    }
}

fn what_to_do(kind: Kind) -> &'static str {
    match kind {
        Kind::KeysDead | Kind::RunwayLow => {
            "Top up the provider account, or replace the key in .env and redeploy the CVM."
        }
        Kind::Unreachable | Kind::AttestationFailed => {
            "Check the CVM (phala cvms get) and restart it; if its endpoint changed, run \
             sn46-miner register again."
        }
        Kind::LeftOutOfSnapshot => {
            "Fix the attestation or reachability problem; the miner returns within minutes of \
             passing again."
        }
        Kind::CanaryExcluded => {
            "Check that the provider serves this model with your key; it returns once a canary \
             passes."
        }
        Kind::Deregistered | Kind::NotRegistered => {
            "Register again: sn46-miner register --endpoint <proxy url> --wallet <hotkey file>."
        }
        Kind::Unknown => "Read the detail above; ask on the SN46 Discord if it is unclear.",
    }
}
