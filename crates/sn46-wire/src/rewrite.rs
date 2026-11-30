//! The one body rewrite: the customer's request, made the provider's, as a byte-range splice.
//!
//! Only members of the top-level object are looked at. A member that stays keeps its bytes: key
//! order, number spelling, whitespace and escapes (experiment M6: a `Value` round trip turns
//! `12345678901234567890123` into `1.2345678901234568e+22` and sorts the keys).
//!
//! What the provider must read the way we mean it is written by us, exactly once:
//!
//! - **Forced keys** (`model`, `reasoning`, `max_tokens`, `max_completion_tokens`, `stream`,
//!   `stream_options`): every member the customer sent under one of them is dropped, however often
//!   it occurs, and ours is written once. A first-wins and a last-wins parser then read the same
//!   value, because there is only one.
//! - **Removed keys** (every other reasoning switch of experiment J, and the provider's routing and
//!   policy keys): every occurrence is dropped.
//! - **Guarded keys** (`messages`, `n`, `prompt_cache_key`: read by the router, not rewritten): a
//!   second occurrence refuses the body, as the router's `ChatView` does.
//! - **Look-alikes**: a key that is none of the above as written but equals one of them once case
//!   is folded and `_`, `-` and other ASCII punctuation are dropped (`Model`, `maxTokens`,
//!   `rea\u017foning`) is dropped. Go's `encoding/json` matches keys without regard to case. So is
//!   every key with a control character in it: a reader that compares keys as C strings stops at a
//!   NUL, and no client sends such a key.
//!
//! Keys are compared decoded, so `"\u006dodel"` is `model` here as it is to every parser.
//!
//! Besides those, per provider (P4, decided 26 Nov):
//!
//! - **Allow list (S2)**: with one given, a member under any other key is dropped silently and
//!   counted. Every provider in the table has one.
//! - **Field limits (S7)**: more than [`TOP_FIELDS_MAX`] top-level members, or more than
//!   [`FIELDS_MAX`] members in all, refuses the body.
//! - **Size (O13)**: a body above the provider's limit, as received or as rewritten, is refused as
//!   too large, so the router retries it on another provider (C4).
//! - **One choice (S1, W6)**: an `n` other than 1 or null refuses the body; the router refuses it
//!   first, the proxy is the second line.

use sn46_types::request::{BODY_BYTES_MAX, MAX_DEPTH, OutputLimit, ServingMode};
use sn46_types::upstream::PrepareError;

use crate::clean::json_plain;
use sn46_types::json::{self, KeyBuf, Member, Members, Scalars, Step};

/// Most keys a provider's remove list may hold.
pub const REMOVE_KEYS_MAX: usize = 64;
/// Most keys an allow list may hold.
pub const ALLOW_KEYS_MAX: usize = 64;
/// Most top-level members a body may have (S7).
pub const TOP_FIELDS_MAX: u32 = 256;
/// Most object members a body may have at every depth together (S7).
pub const FIELDS_MAX: u32 = 100_000;

/// The standard chat parameters a provider gets (S2), besides the keys the rewrite writes
/// (`model`, `reasoning`, the output limit, `stream`, `stream_options`) and guards (`messages`,
/// `n`, `prompt_cache_key`). Not here, so dropped: vendor and gateway switches (`plugins`,
/// `service_tier`, `web_search_options`, `best_of`, `min_tokens`, `ignore_eos`, ...).
pub const CHAT_FIELDS: &[&str] = &[
    "temperature",
    "top_p",
    "top_k",
    "min_p",
    "repetition_penalty",
    "presence_penalty",
    "frequency_penalty",
    "seed",
    "stop",
    "logit_bias",
    "logprobs",
    "top_logprobs",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "functions",
    "function_call",
    "response_format",
];

sn46_types::static_check!(MAX_DEPTH <= json::DEPTH_BITS, "one bit per level in a u64");
sn46_types::static_check!(MAX_DEPTH >= 2, "an object with a value in it");
sn46_types::static_check!(BODY_BYTES_MAX < usize::MAX / 2, "body plus tail cannot overflow");

/// Every way experiment J found (or that a gateway documents) to switch reasoning besides
/// `reasoning` itself, which is forced. Always removed. `extra_body` is here because gateways
/// built on LiteLLM merge it into the upstream body (not verified on our providers).
pub const REASONING_KEYS: &[&str] = &[
    "reasoning_effort",
    "thinking",
    "enable_thinking",
    "chat_template_kwargs",
    "include_reasoning",
    "extra_body",
];

/// Routing, policy and diagnostic keys of the launch providers (v1 `strict.rs`, experiment M6): a
/// remove list to start from.
pub const ROUTING_KEYS: &[&str] = &[
    "provider",
    "providers",
    "provider_order",
    "providers_blocked",
    "route",
    "models",
    "transforms",
    "zdr",
    "min_privacy",
    "min_discount",
    "si_route",
    "objective",
    "base_url",
    "api_base",
    "user",
    "perf_metrics_in_response",
    "return_token_ids",
    "raw_output",
    "echo",
];

const FORCED_KEYS: &[&str] =
    &["reasoning", "max_tokens", "max_completion_tokens", "stream", "stream_options"];
const GUARDED_KEYS: &[&str] = &["messages", "n", "prompt_cache_key"];

/// Which key carries the output limit for a provider. The other spelling is always dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitKey {
    MaxTokens,
    MaxCompletionTokens,
    /// Both, with the same value.
    Both,
}

/// What a rewrite is built from, per provider. Compiled into the image, never configuration.
#[derive(Debug, Clone, Copy)]
pub struct RewriteConfig<'a> {
    /// The provider's own name for the model.
    pub upstream_model: &'a str,
    pub limit_key: LimitKey,
    /// Top-level keys to drop besides [`REASONING_KEYS`].
    pub remove: &'a [&'a str],
    /// When given (S2), the only other top-level keys kept: see [`CHAT_FIELDS`].
    pub allow: Option<&'a [&'a str]>,
    /// The provider's largest body, in bytes (O13); never above `BODY_BYTES_MAX`.
    pub body_bytes_max: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RewriteConfigError {
    #[error("a model id that is empty, too long, or not plain printable ASCII")]
    UnsafeModelId,
    #[error("a remove key that is empty, too long, not ASCII letters, digits, `_` or `-`")]
    BadRemoveKey,
    #[error("a remove key that is, or looks like, a key the rewrite writes or guards")]
    ReservedRemoveKey,
    #[error("too many remove keys")]
    TooManyKeys,
    #[error("an allow key that is empty, too long, or one the rewrite writes, guards or removes")]
    BadAllowKey,
    #[error("a body limit of zero or above the router's")]
    BadBodyLimit,
}

/// Why a body is not rewritten. Nothing is sent to the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RewriteError {
    #[error("the body is above the size limit")]
    TooLarge,
    #[error("the body is not one strict JSON object in UTF-8, or nests too deep")]
    Malformed,
    #[error("no top-level model")]
    MissingModel,
    #[error("a key the router reads occurs twice")]
    DuplicateKey,
    #[error("more members than the field limits allow")]
    TooManyFields,
    #[error("an `n` other than 1 or null")]
    NotOneChoice,
}

impl From<RewriteError> for PrepareError {
    fn from(_: RewriteError) -> Self {
        Self::Untranslatable
    }
}

/// What the request must say when it reaches the provider. From the router's `Dispatch`.
#[derive(Debug, Clone, Copy)]
pub struct Outgoing {
    pub mode: ServingMode,
    pub limit: OutputLimit,
    pub stream: bool,
}

/// What the rewrite did to the customer's members. All zero for an ordinary request, except
/// `forced_dropped` (the customer's own `max_tokens`, `stream`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rewritten {
    /// `model` members the customer sent. More than one means the router let a duplicate pass.
    pub model_members: u32,
    /// Members under a forced key that were dropped.
    pub forced_dropped: u32,
    /// Members under a removed key.
    pub removed: u32,
    /// Members dropped because their key only looks like one we write, remove or guard.
    pub lookalikes_dropped: u32,
    /// Members dropped because the allow list does not name their key (S2).
    pub not_allowed: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    Keep,
    Model,
    Forced,
    Remove,
    /// A guarded key, with its bit in the seen mask.
    Guarded(u8),
    Lookalike,
    /// Not named by the allow list (S2).
    NotAllowed,
}

#[derive(Debug)]
struct Known {
    name: String,
    folded: Vec<u8>,
    rule: Rule,
}

/// A key folded: what it could be read as, and whether it holds a control character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Folded {
    /// This many bytes in the buffer.
    Text(usize),
    /// A control character: dropped whatever the rest says.
    Control,
    /// A character that never folds to ASCII, or too long: no look-alike of anything we know.
    Unlike,
}

/// The character `c` as a parser that ignores case could read it: an ASCII letter or digit in
/// lower case. `None` in the option: an ASCII character such parsers may ignore (`_`, `-`, ...).
/// `Err`: a character that cannot be part of a look-alike of an ASCII key.
#[inline]
fn fold_char(c: char) -> Result<Option<u8>, ()> {
    match c {
        // The only non-ASCII characters whose upper or lower case is an ASCII letter.
        '\u{17F}' => Ok(Some(b's')),
        '\u{212A}' => Ok(Some(b'k')),
        '\u{130}' | '\u{131}' => Ok(Some(b'i')),
        c if c.is_ascii_alphanumeric() => Ok(u8::try_from(c.to_ascii_lowercase()).ok()),
        c if c.is_ascii() => Ok(None),
        _ => Err(()),
    }
}

/// Folds the key body `inner` (validated, as written) into `buffer`. A control character anywhere
/// in the key outranks everything else about it.
fn fold(inner: &[u8], buffer: &mut KeyBuf) -> Folded {
    debug_assert!(inner.iter().all(|&byte| byte >= 0x20), "a validated string body");
    let mut length: usize = 0;
    let mut unlike = false;
    for character in Scalars::new(inner) {
        if character.is_ascii_control() {
            return Folded::Control;
        }
        match fold_char(character) {
            Ok(None) => {}
            Ok(Some(byte)) => match buffer.get_mut(length) {
                Some(slot) => {
                    *slot = byte;
                    length = length.saturating_add(1);
                }
                None => unlike = true,
            },
            Err(()) => unlike = true,
        }
    }
    debug_assert!(length <= buffer.len());
    if unlike { Folded::Unlike } else { Folded::Text(length) }
}

fn folded(name: &str) -> Vec<u8> {
    let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
    match fold(name.as_bytes(), &mut buffer) {
        Folded::Text(length) => buffer.get(..length).unwrap_or(&[]).to_vec(),
        Folded::Control | Folded::Unlike => Vec::new(),
    }
}

/// The bit for a folded key in the quick filter: by its first byte and its length.
fn filter_bit(folded: &[u8]) -> u64 {
    let first = u32::from(folded.first().copied().unwrap_or(0));
    let length = u32::try_from(folded.len()).unwrap_or(u32::MAX);
    1u64.checked_shl(first.wrapping_mul(7).wrapping_add(length) % 64).unwrap_or(1)
}

fn remove_key_ok(key: &str) -> bool {
    !key.is_empty()
        && key.len() < json::KEY_BYTES_MAX
        && key.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        && key.bytes().any(|byte| byte.is_ascii_alphanumeric())
}

/// The rewrite for one provider. Built once at start-up; [`Rewrite::apply`] allocates nothing
/// beyond the output buffer it is given.
#[derive(Debug)]
pub struct Rewrite {
    /// `"model":"<upstream id>"`.
    model_member: Vec<u8>,
    limit_key: LimitKey,
    known: Vec<Known>,
    /// One bit per (first byte, length) of the folded known keys: a key whose bit is not set is
    /// kept without a search. Most keys of a request are.
    filter: u64,
    /// The allow list (S2), as given.
    allow: Option<Vec<String>>,
    body_bytes_max: usize,
}

impl Rewrite {
    pub fn new(config: RewriteConfig<'_>) -> Result<Self, RewriteConfigError> {
        if !json_plain(config.upstream_model) {
            return Err(RewriteConfigError::UnsafeModelId);
        }
        if config.remove.len() > REMOVE_KEYS_MAX
            || config.allow.is_some_and(|allow| allow.len() > ALLOW_KEYS_MAX)
        {
            return Err(RewriteConfigError::TooManyKeys);
        }
        if config.body_bytes_max == 0 || config.body_bytes_max > BODY_BYTES_MAX {
            return Err(RewriteConfigError::BadBodyLimit);
        }
        let mut known = Vec::new();
        let mut add = |name: &str, rule: Rule| {
            known.push(Known { name: name.to_owned(), folded: folded(name), rule });
        };
        add("model", Rule::Model);
        FORCED_KEYS.iter().for_each(|name| add(name, Rule::Forced));
        for (bit, name) in GUARDED_KEYS.iter().enumerate() {
            add(name, Rule::Guarded(1u8.checked_shl(u32::try_from(bit).unwrap_or(7)).unwrap_or(0)));
        }
        REASONING_KEYS.iter().for_each(|name| add(name, Rule::Remove));
        let mut rewrite = Self {
            model_member: [b"\"model\":\"", config.upstream_model.as_bytes(), b"\""].concat(),
            limit_key: config.limit_key,
            known,
            filter: 0,
            allow: None,
            body_bytes_max: config.body_bytes_max,
        };
        for key in config.remove {
            rewrite.add_remove_key(key)?;
        }
        if let Some(allow) = config.allow {
            rewrite.set_allow(allow)?;
        }
        rewrite.filter =
            rewrite.known.iter().fold(0, |bits, known| bits | filter_bit(&known.folded));
        rewrite.debug_check();
        Ok(rewrite)
    }

    fn add_remove_key(&mut self, key: &str) -> Result<(), RewriteConfigError> {
        if !remove_key_ok(key) {
            return Err(RewriteConfigError::BadRemoveKey);
        }
        let folded = folded(key);
        let twin = self.known.iter().find(|known| known.folded == folded);
        match twin {
            // Listed twice, or already a reasoning key, in this or another spelling: nothing to
            // add. Another spelling of a remove key is dropped already, as a look-alike.
            Some(known) if known.rule == Rule::Remove => Ok(()),
            Some(_) => Err(RewriteConfigError::ReservedRemoveKey),
            None => {
                self.known.push(Known { name: key.to_owned(), folded, rule: Rule::Remove });
                Ok(())
            }
        }
    }

    /// An allowed key is a plain key the rewrite has no rule for: allowing one it writes, guards
    /// or removes, or a look-alike of one, would be a contradiction.
    fn set_allow(&mut self, allow: &[&str]) -> Result<(), RewriteConfigError> {
        for key in allow {
            let folded = folded(key);
            let known = self.known.iter().any(|known| known.folded == folded);
            if !remove_key_ok(key) || known {
                return Err(RewriteConfigError::BadAllowKey);
            }
        }
        self.allow = Some(allow.iter().map(|key| (*key).to_owned()).collect());
        Ok(())
    }

    pub fn debug_check(&self) {
        debug_assert!(self.model_member.starts_with(b"\"model\":\""));
        debug_assert!((1..=BODY_BYTES_MAX).contains(&self.body_bytes_max));
        debug_assert!(self.allow.as_ref().is_none_or(|allow| allow.len() <= ALLOW_KEYS_MAX));
        debug_assert!(self.known.len() <= REMOVE_KEYS_MAX.saturating_add(16));
        for known in &self.known {
            debug_assert!(self.filter & filter_bit(&known.folded) != 0);
            debug_assert!(!known.folded.is_empty());
            debug_assert!(known.name.len() < json::KEY_BYTES_MAX);
            debug_assert!(known.rule != Rule::Keep);
            debug_assert!(known.rule != Rule::Lookalike);
            debug_assert!(known.rule != Rule::NotAllowed);
        }
    }

    /// A key that no rule names: kept, unless an allow list leaves it out.
    #[inline]
    fn plain_rule(&self, body: &[u8], member: &Member) -> Rule {
        let Some(allow) = &self.allow else {
            return Rule::Keep;
        };
        let mut decoded: KeyBuf = [0; json::KEY_BYTES_MAX];
        let name = json::key_name(body, member, &mut decoded);
        if allow.iter().any(|key| key.as_bytes() == name) { Rule::Keep } else { Rule::NotAllowed }
    }

    /// What to do with a top-level member, by its decoded key.
    #[inline]
    fn rule_of(&self, body: &[u8], member: &Member) -> Rule {
        let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
        let inner = body.get(member.key.clone()).unwrap_or(&[]);
        let length = match fold(inner, &mut buffer) {
            Folded::Text(length) => length,
            Folded::Control => return Rule::Lookalike,
            Folded::Unlike => return self.plain_rule(body, member),
        };
        let folded = buffer.get(..length).unwrap_or(&[]);
        if self.filter & filter_bit(folded) == 0 {
            return self.plain_rule(body, member);
        }
        // A key we know is its own fold-alike, so the search by fold finds exact matches too.
        let Some(twin) = self.known.iter().find(|known| known.folded == folded) else {
            return self.plain_rule(body, member);
        };
        let mut decoded: KeyBuf = [0; json::KEY_BYTES_MAX];
        let name = json::key_name(body, member, &mut decoded);
        match self.known.iter().find(|known| known.name.as_bytes() == name) {
            Some(known) => known.rule,
            None => {
                debug_assert!(twin.name.as_bytes() != name);
                Rule::Lookalike
            }
        }
    }

    /// The most bytes the rewrite adds to a body.
    fn tail_len_max(&self) -> usize {
        // model member, reasoning, both limit keys with ten digits, stream, stream_options.
        self.model_member.len().saturating_add(160)
    }

    /// Rewrites `body` into `out` (cleared first). On an error `out` is left empty: a body is
    /// sent whole and rewritten, or not at all.
    pub fn apply(
        &self,
        body: &[u8],
        outgoing: Outgoing,
        out: &mut Vec<u8>,
    ) -> Result<Rewritten, RewriteError> {
        self.debug_check();
        out.clear();
        if body.len() > self.body_bytes_max {
            return Err(RewriteError::TooLarge);
        }
        if simdutf8::basic::from_utf8(body).is_err() {
            return Err(RewriteError::Malformed);
        }
        out.reserve(body.len().saturating_add(self.tail_len_max()));
        let mut splice = Splice { out, first: true, run: None };
        let result = self.members(body, &mut splice);
        match result {
            Ok(rewritten) => {
                self.tail(outgoing, &mut splice);
                // What the provider reads is ours: the members we wrote count against its limit.
                if out.len() > self.body_bytes_max {
                    out.clear();
                    return Err(RewriteError::TooLarge);
                }
                debug_assert!(out.len() <= body.len().saturating_add(self.tail_len_max()));
                debug_assert!(rewritten.model_members >= 1);
                Ok(rewritten)
            }
            Err(error) => {
                out.clear();
                Err(error)
            }
        }
    }

    /// Walks the top-level members, copying the kept ones and writing `model` in place.
    fn members(&self, body: &[u8], splice: &mut Splice<'_>) -> Result<Rewritten, RewriteError> {
        let start = json::ws(body, 0);
        let mut members = Members::open(body, start).ok_or(RewriteError::Malformed)?;
        splice.out.push(b'{');
        let mut rewritten = Rewritten::default();
        let mut guarded_seen: u8 = 0;
        let mut duplicate = false;
        let mut top_fields: u32 = 0;
        let mut one_choice = true;
        // Bounded by the body: every member consumes bytes of it.
        loop {
            let member = match members.next().ok_or(RewriteError::Malformed)? {
                Step::End(after) if json::ws(body, after) == body.len() => break,
                Step::End(_) => return Err(RewriteError::Malformed),
                Step::Member(member) => member,
            };
            let end = json::skip(body, member.value, MAX_DEPTH.saturating_sub(1))
                .ok_or(RewriteError::Malformed)?;
            members.keep(end);
            top_fields = top_fields.saturating_add(1);
            let rule = self.rule_of(body, &member);
            if let Rule::Guarded(bit) = rule {
                // Not refused here: the rest of the body is still to be validated, and a body
                // that is not JSON at all is `Malformed` whatever else is wrong with it.
                duplicate |= guarded_seen & bit != 0;
                guarded_seen |= bit;
                one_choice &= bit != N_BIT || is_one_or_null(body, member.value);
            }
            if matches!(rule, Rule::Keep | Rule::Guarded(_)) {
                splice.keep(member.start, end);
                continue;
            }
            splice.flush(body);
            match rule {
                Rule::Model if rewritten.model_members == 0 => {
                    splice.write(&self.model_member);
                    rewritten.model_members = 1;
                }
                Rule::Model => rewritten.model_members = rewritten.model_members.saturating_add(1),
                Rule::Forced => {
                    rewritten.forced_dropped = rewritten.forced_dropped.saturating_add(1)
                }
                Rule::Remove => rewritten.removed = rewritten.removed.saturating_add(1),
                Rule::NotAllowed => rewritten.not_allowed = rewritten.not_allowed.saturating_add(1),
                _ => {
                    rewritten.lookalikes_dropped = rewritten.lookalikes_dropped.saturating_add(1);
                }
            }
        }
        splice.flush(body);
        if duplicate {
            return Err(RewriteError::DuplicateKey);
        }
        if top_fields > TOP_FIELDS_MAX || members_in(body) > FIELDS_MAX {
            return Err(RewriteError::TooManyFields);
        }
        if rewritten.model_members == 0 {
            return Err(RewriteError::MissingModel);
        }
        if !one_choice {
            return Err(RewriteError::NotOneChoice);
        }
        Ok(rewritten)
    }

    /// The members we write ourselves, after everything the customer's body keeps.
    fn tail(&self, outgoing: Outgoing, splice: &mut Splice<'_>) {
        debug_assert!(outgoing.limit.tokens() >= 1);
        match outgoing.mode {
            ServingMode::ThinkingOff => splice.write(b"\"reasoning\":{\"enabled\":false}"),
        }
        let mut digits = [0u8; 10];
        let limit = decimal(outgoing.limit.tokens(), &mut digits);
        if matches!(self.limit_key, LimitKey::MaxTokens | LimitKey::Both) {
            splice.write(b"\"max_tokens\":");
            splice.out.extend_from_slice(limit);
        }
        if matches!(self.limit_key, LimitKey::MaxCompletionTokens | LimitKey::Both) {
            splice.write(b"\"max_completion_tokens\":");
            splice.out.extend_from_slice(limit);
        }
        if outgoing.stream {
            // Usage is forced on: without it most outcomes are estimates (experiment D).
            splice.write(b"\"stream\":true");
            splice.write(b"\"stream_options\":{\"include_usage\":true}");
        } else {
            // `stream_options` without `stream` is a 400 at OpenAI-compatible providers.
            splice.write(b"\"stream\":false");
        }
        splice.out.push(b'}');
    }
}

/// The bit of `n` among the guarded keys: the second (a test checks the list).
const N_BIT: u8 = 2;

/// Whether the (validated) value at `at` is the number 1 or null: one choice (S1, W6).
fn is_one_or_null(body: &[u8], at: usize) -> bool {
    json::null(body, at).is_some() || json::count(body, at) == Some(1)
}

/// Object members in a strict JSON document: one name separator (`:`) outside strings each.
fn members_in(body: &[u8]) -> u32 {
    let (mut count, mut in_string, mut escaped) = (0u32, false, false);
    for &byte in body {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else if byte == b'"' {
            in_string = true;
        } else if byte == b':' {
            count = count.saturating_add(1);
        }
    }
    debug_assert!(!in_string, "a validated document closes its strings");
    count
}

/// `value` in decimal, written at the end of `buffer`.
fn decimal(value: u32, buffer: &mut [u8; 10]) -> &[u8] {
    let mut rest = value;
    let mut at = buffer.len();
    // Bounded: a u32 has at most ten digits.
    loop {
        at = at.saturating_sub(1);
        let digit = u8::try_from(rest.checked_rem(10).unwrap_or(0)).unwrap_or(0);
        if let Some(slot) = buffer.get_mut(at) {
            *slot = b'0'.saturating_add(digit);
        }
        rest = rest.checked_div(10).unwrap_or(0);
        if rest == 0 {
            break;
        }
    }
    debug_assert!(at < buffer.len());
    buffer.get(at..).unwrap_or(&[])
}

/// The output being built: `{`, then members separated by commas.
struct Splice<'o> {
    out: &'o mut Vec<u8>,
    /// Nothing has been written after the `{` yet.
    first: bool,
    /// Kept members not yet copied: one byte range of the body, separators included.
    run: Option<(usize, usize)>,
}

impl Splice<'_> {
    /// The member `start..end` of the body stays. Consecutive kept members are copied in one go.
    #[inline]
    fn keep(&mut self, start: usize, end: usize) {
        debug_assert!(start < end);
        let from = self.run.map_or(start, |(from, _)| from);
        debug_assert!(from <= start);
        self.run = Some((from, end));
    }

    /// Copies the pending run of kept members.
    #[inline]
    fn flush(&mut self, body: &[u8]) {
        if let Some((from, to)) = self.run.take() {
            self.separate();
            self.out.extend_from_slice(body.get(from..to).unwrap_or(&[]));
        }
    }

    /// Writes one member of our own.
    #[inline]
    fn write(&mut self, member: &[u8]) {
        debug_assert!(self.run.is_none(), "kept members are flushed first");
        debug_assert_eq!(member.first(), Some(&b'"'));
        self.separate();
        self.out.extend_from_slice(member);
    }

    #[inline]
    fn separate(&mut self) {
        if !self.first {
            self.out.push(b',');
        }
        self.first = false;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn n_bit_is_the_bit_of_n() {
        assert_eq!(super::GUARDED_KEYS[1], "n");
        assert_eq!(super::N_BIT, 1 << 1);
    }
}
