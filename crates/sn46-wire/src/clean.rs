//! The response cleaner: what a customer may see of a provider's event.
//!
//! Every top-level `model` value becomes the public id, the top-level `id` becomes ours when one
//! is set, and listed vendor fields are cut. The edits are byte ranges found by the strict walker
//! of [`crate::classify`], so they sit where a JSON parser finds those members and nowhere else:
//! text inside a string value is never touched, and a key written with escapes is still found.
//! v1's cleaner is a regex over the line (experiment M3), which rewrites `"model":"..."` at any
//! depth and misses `"\u006dodel"`.
//!
//! With `force_shape` (every provider in the table has it, overnight review W2 and W3) the
//! cleaner also writes the shape a customer's parser expects: `object` is ours
//! (`chat.completion.chunk`, or `chat.completion` for a whole document), a finish reason outside
//! [`FINISH_REASONS`] becomes `stop`, and a top-level key that only looks like `model`, `id`,
//! `error` or `object` (`Model`, `ID`, `e_rror`) is cut, whatever the allow list says.
//!
//! What cannot be read cannot be cleaned, so it is not forwarded: an event whose data is not a
//! strict JSON object is dropped, and an event carrying a provider `error` is withheld for the
//! caller to replace with its own (`sn46_types::error`).

use std::ops::Range;

use crate::classify::{self, Editor, Scope, Signal, Verdict};
use crate::sse::Event;

/// Most vendor fields one cleaner strips.
pub const STRIP_RULES_MAX: usize = 32;
/// Longest model id or completion id written into a response.
pub const ID_BYTES_MAX: usize = 128;

sn46_types::static_check!(ID_BYTES_MAX <= u8::MAX as usize, "an id length fits a byte");

/// The finish reasons a customer may read (W3). Any other becomes `stop`: a provider's own word
/// for it (`eos`, `end_turn`, `abort`) can name the provider.
pub const FINISH_REASONS: &[&str] =
    &["stop", "length", "tool_calls", "content_filter", "function_call"];
/// The `object` of a streamed chunk.
const OBJECT_CHUNK: &[u8] = b"\"chat.completion.chunk\"";
/// The `object` of a whole answer.
const OBJECT_DOCUMENT: &[u8] = b"\"chat.completion\"";
/// What an unknown finish reason becomes.
const FINISH_OTHER: &[u8] = b"\"stop\"";
/// Top-level keys whose look-alikes are cut when the shape is forced.
const SHAPE_KEYS: &[&str] = &["model", "id", "error", "object"];

/// One vendor field to cut: the member `key` of every object in `scope`, whatever its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StripRule {
    pub scope: Scope,
    pub key: &'static str,
}

/// What a cleaner is built from. Compiled into the image per provider, never configuration.
#[derive(Debug, Clone, Copy)]
pub struct CleanConfig<'a> {
    /// The id every response `model` member gets.
    pub public_model: &'a str,
    pub strip: &'static [StripRule],
    /// When given, the only members that pass in the six scopes: every other member of the
    /// chunk, of `usage` and its two details objects, of a choice, of a delta or message and of a
    /// tool call is cut, whatever a provider adds tomorrow. (v1's strict decoder for Cheaper
    /// Inference and Surplus is such an allowlist.) What sits below a kept member passes
    /// whole.
    pub keep_only: Option<&'static [StripRule]>,
    /// Forward blocks that hold nothing but comment lines, as received. `false` drops them: a
    /// provider's comment can name it (`:x-ci-model-ttft-ms=923`). Blocks without data that
    /// hold any other line (`id:`, `retry:`, an unknown field) are always dropped, and so is a
    /// comment with a byte outside printable ASCII: see [`comment_block_plain`].
    pub keep_comments: bool,
    /// Write the shape a customer's parser expects: `object`, the finish reasons, no look-alikes
    /// of the top-level keys we write (W2, W3).
    pub force_shape: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CleanConfigError {
    #[error(
        "an id that is empty, too long, or not plain printable ASCII without quote or backslash"
    )]
    UnsafeId,
    #[error("a strip rule with an empty or overlong key, or too many rules")]
    BadRule,
}

/// Why nothing was forwarded for a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// A block without data: comments the cleaner does not keep, or lines it never forwards.
    NoData,
    /// Data that is neither `[DONE]` nor a strict JSON object: it cannot be cleaned.
    Unreadable,
    /// A provider error: its text can name the provider. The caller sends its own.
    ErrorWithheld,
    /// Tokens or a finish after the stream was cut at the customer's output limit (ADR 0005).
    PastLimit,
}

/// What became of one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Emitted {
    /// Cleaned bytes were appended to the output: a whole event.
    Forwarded,
    /// Nothing was appended.
    Dropped(Dropped),
}

/// Whether a block of comment lines reads as comments to every line splitter. Ours ends lines
/// at LF, CR and CRLF; a reader built on Unicode line breaking (Python's `str.splitlines`) also
/// ends them at VT, FF, FS, GS, RS, U+0085, U+2028 and U+2029, and would read what follows one of
/// those inside a comment as a line of its own: a `data:` line we never classified or cleaned.
fn comment_block_plain(raw: &[u8]) -> bool {
    raw.iter().all(|&byte| matches!(byte, 0x20..=0x7E | b'\t' | b'\r' | b'\n')) && !has_bare_cr(raw)
}

/// Whether `bytes` holds a CR that is not the first half of a CRLF. Nothing we forward does: a
/// reader that ends lines at LF only (v1 is one) and a reader that follows the event-stream
/// format then find the same lines in our output.
fn has_bare_cr(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    // Bounded: every turn drops at least one byte of `rest`.
    while let Some(at) = memchr::memchr(b'\r', rest) {
        let after = rest.get(at.saturating_add(1)..).unwrap_or(&[]);
        if after.first() != Some(&b'\n') {
            return true;
        }
        rest = after;
    }
    false
}

/// Whether `text` can be written between JSON quotes as it is.
pub(crate) fn json_plain(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= ID_BYTES_MAX
        && text.bytes().all(|byte| matches!(byte, 0x20..=0x7E) && byte != b'"' && byte != b'\\')
}

/// `"text"` into `value`, cleared first.
fn quote_into(text: &str, value: &mut Vec<u8>) {
    debug_assert!(json_plain(text));
    value.clear();
    value.push(b'"');
    value.extend_from_slice(text.as_bytes());
    value.push(b'"');
    debug_assert_eq!(value.len(), text.len().saturating_add(2));
}

/// The fields of an OpenAI chat completion and its chunks, by scope: a `keep_only` list to start
/// from. The same schema as v1's strict decoder, less `reasoning` (a second spelling of
/// `reasoning_content` that providers send beside it).
pub const OPENAI_FIELDS: &[StripRule] = &[
    StripRule { scope: Scope::Top, key: "id" },
    StripRule { scope: Scope::Top, key: "object" },
    StripRule { scope: Scope::Top, key: "created" },
    StripRule { scope: Scope::Top, key: "model" },
    StripRule { scope: Scope::Top, key: "choices" },
    StripRule { scope: Scope::Top, key: "usage" },
    StripRule { scope: Scope::Top, key: "error" },
    StripRule { scope: Scope::Choice, key: "index" },
    StripRule { scope: Scope::Choice, key: "delta" },
    StripRule { scope: Scope::Choice, key: "message" },
    StripRule { scope: Scope::Choice, key: "finish_reason" },
    StripRule { scope: Scope::Delta, key: "role" },
    StripRule { scope: Scope::Delta, key: "content" },
    StripRule { scope: Scope::Delta, key: "reasoning_content" },
    StripRule { scope: Scope::Delta, key: "tool_calls" },
    // The legacy single call: requests may still send `functions` (Codex gate pass 7).
    StripRule { scope: Scope::Delta, key: "function_call" },
    StripRule { scope: Scope::Delta, key: "refusal" },
    StripRule { scope: Scope::Usage, key: "prompt_tokens" },
    StripRule { scope: Scope::Usage, key: "completion_tokens" },
    StripRule { scope: Scope::Usage, key: "total_tokens" },
    StripRule { scope: Scope::Usage, key: "prompt_tokens_details" },
    StripRule { scope: Scope::Usage, key: "completion_tokens_details" },
    StripRule { scope: Scope::UsageDetails, key: "cached_tokens" },
    StripRule { scope: Scope::UsageDetails, key: "reasoning_tokens" },
    StripRule { scope: Scope::ToolCall, key: "index" },
    StripRule { scope: Scope::ToolCall, key: "id" },
    StripRule { scope: Scope::ToolCall, key: "type" },
    StripRule { scope: Scope::ToolCall, key: "function" },
];

sn46_types::static_check!(
    OPENAI_FIELDS.len() <= STRIP_RULES_MAX,
    "the stock allowlist is a valid one"
);

/// The response allow list for thinking off (ADR 0005), the one every provider in the table
/// gets: [`OPENAI_FIELDS`] less `reasoning_content`. `reasoning` is in neither. A provider that
/// sends reasoning text anyway never gets it to a customer.
pub const THINKING_OFF_FIELDS: &[StripRule] = &[
    StripRule { scope: Scope::Top, key: "id" },
    StripRule { scope: Scope::Top, key: "object" },
    StripRule { scope: Scope::Top, key: "created" },
    StripRule { scope: Scope::Top, key: "model" },
    StripRule { scope: Scope::Top, key: "choices" },
    StripRule { scope: Scope::Top, key: "usage" },
    StripRule { scope: Scope::Top, key: "error" },
    StripRule { scope: Scope::Choice, key: "index" },
    StripRule { scope: Scope::Choice, key: "delta" },
    StripRule { scope: Scope::Choice, key: "message" },
    StripRule { scope: Scope::Choice, key: "finish_reason" },
    StripRule { scope: Scope::Delta, key: "role" },
    StripRule { scope: Scope::Delta, key: "content" },
    StripRule { scope: Scope::Delta, key: "tool_calls" },
    // The legacy single call: requests may still send `functions` (Codex gate pass 7).
    StripRule { scope: Scope::Delta, key: "function_call" },
    StripRule { scope: Scope::Delta, key: "refusal" },
    StripRule { scope: Scope::Usage, key: "prompt_tokens" },
    StripRule { scope: Scope::Usage, key: "completion_tokens" },
    StripRule { scope: Scope::Usage, key: "total_tokens" },
    StripRule { scope: Scope::Usage, key: "prompt_tokens_details" },
    StripRule { scope: Scope::Usage, key: "completion_tokens_details" },
    StripRule { scope: Scope::UsageDetails, key: "cached_tokens" },
    StripRule { scope: Scope::UsageDetails, key: "reasoning_tokens" },
    StripRule { scope: Scope::ToolCall, key: "index" },
    StripRule { scope: Scope::ToolCall, key: "id" },
    StripRule { scope: Scope::ToolCall, key: "type" },
    StripRule { scope: Scope::ToolCall, key: "function" },
];

fn listed(rules: &[StripRule], scope: Scope, key: &[u8]) -> bool {
    rules.iter().any(|rule| rule.scope == scope && rule.key.as_bytes() == key)
}

/// Whether the (decoded) top-level key reads as one of [`SHAPE_KEYS`] to a parser that ignores
/// case and ASCII punctuation, without being it.
fn shape_lookalike(key: &[u8]) -> bool {
    if SHAPE_KEYS.iter().any(|shape| shape.as_bytes() == key) {
        return false;
    }
    SHAPE_KEYS.iter().any(|shape| {
        let mut letters = key.iter().filter(|byte| !byte.is_ascii_punctuation());
        let same = shape
            .bytes()
            .all(|want| letters.next().is_some_and(|got| got.to_ascii_lowercase() == want));
        same && letters.next().is_none()
    })
}

/// Where the value of the top-level `choices` member of the strict JSON object `json` is.
fn choices_value(json: &[u8]) -> Option<Range<usize>> {
    let mut members = sn46_types::json::Members::open(json, 0)?;
    let mut buffer: sn46_types::json::KeyBuf = [0; sn46_types::json::KEY_BYTES_MAX];
    // Bounded by the event: every member consumes bytes of it.
    while let Some(sn46_types::json::Step::Member(member)) = members.next() {
        let depth = classify::EVENT_DEPTH_MAX.saturating_sub(1);
        let end = sn46_types::json::skip(json, member.value, depth)?;
        if sn46_types::json::key_name(json, &member, &mut buffer) == b"choices" {
            return Some(member.value..end);
        }
        members.keep(end);
    }
    None
}

/// Whether the JSON string token `quoted` (quotes included) decodes to an allowed finish reason.
fn allowed_reason(quoted: &[u8]) -> bool {
    let inner = quoted.get(1..quoted.len().saturating_sub(1)).unwrap_or(&[]);
    let escaped = inner.contains(&b'\\');
    FINISH_REASONS
        .iter()
        .any(|reason| sn46_types::json::text_equals(inner, escaped, reason.as_bytes()))
}

/// Longest finish reason kept (the hop's `sn46-meta` limit).
pub const FINISH_BYTES_MAX: usize = 32;

/// The last `finish_reason` a provider wrote, as written, when it is one plain lower-case word:
/// what `sn46-meta` reports, so the router sees a provider's `"error"` (C8) that the customer,
/// under a forced shape, gets as `"stop"`.
#[derive(Debug, Default)]
struct LastFinish {
    bytes: std::cell::Cell<[u8; FINISH_BYTES_MAX]>,
    len: std::cell::Cell<u8>,
    /// What the event being read says, kept apart until the event proves readable: the walker
    /// reports a finish reason before it has judged the rest of the event (Codex pass 2).
    staged: std::cell::Cell<Option<([u8; FINISH_BYTES_MAX], u8)>>,
}

impl LastFinish {
    /// `written` is the JSON value, quotes included. Decoded first, so `"er\u0072or"` is
    /// `error` (Codex pass 2); kept only as one plain lower-case word.
    fn note(&self, written: &[u8]) {
        let inner = written.strip_prefix(b"\"").and_then(|w| w.strip_suffix(b"\"")).unwrap_or(&[]);
        let mut word = [0u8; FINISH_BYTES_MAX];
        let len = decode_word(inner, &mut word).unwrap_or(0);
        self.staged.set(Some((word, u8::try_from(len).unwrap_or(0))));
    }

    /// The event was readable: what it said becomes the last finish reason.
    fn commit(&self) {
        if let Some((bytes, len)) = self.staged.take() {
            self.bytes.set(bytes);
            self.len.set(len);
        }
    }

    /// The event was dropped as unreadable: what it said is forgotten.
    fn discard(&self) {
        self.staged.set(None);
    }

    fn get(&self) -> Option<String> {
        let len = usize::from(self.len.get());
        let bytes = self.bytes.get();
        let word = bytes.get(..len).filter(|w| !w.is_empty())?;
        std::str::from_utf8(word).ok().map(str::to_owned)
    }
}

/// A JSON string's content decoded into `out` when it is one plain word of lower-case ASCII
/// letters and `_` (escapes `\uXXXX` included); its length, or `None` for anything else.
fn decode_word(inner: &[u8], out: &mut [u8; FINISH_BYTES_MAX]) -> Option<usize> {
    let mut len = 0usize;
    let mut at = 0usize;
    while at < inner.len() {
        let byte = *inner.get(at)?;
        let (decoded, step) = if byte == b'\\' {
            if inner.get(at.checked_add(1)?) != Some(&b'u') {
                return None;
            }
            let hex = inner.get(at.checked_add(2)?..at.checked_add(6)?)?;
            let code = u32::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
            (u8::try_from(code).ok()?, 6)
        } else {
            (byte, 1)
        };
        if !(decoded.is_ascii_lowercase() || decoded == b'_') {
            return None;
        }
        *out.get_mut(len)? = decoded;
        len = len.checked_add(1)?;
        at = at.checked_add(step)?;
    }
    (len > 0).then_some(len)
}

/// Copies the source to the output, leaving out or replacing the ranges the walker reports.
struct Writer<'a> {
    rules: &'static [StripRule],
    keep_only: Option<&'static [StripRule]>,
    model_value: &'a [u8],
    id_value: &'a [u8],
    /// The `object` value to write, or empty: the shape is not forced.
    object_value: &'a [u8],
    source: &'a [u8],
    /// Where the walked data starts in `source`.
    base: usize,
    /// How much of `source` has been written.
    done: usize,
    out: &'a mut Vec<u8>,
    last_finish: &'a LastFinish,
}

impl Writer<'_> {
    fn replace(&mut self, span: Range<usize>, with: &[u8]) {
        let start = self.base.saturating_add(span.start);
        let end = self.base.saturating_add(span.end);
        debug_assert!(start >= self.done, "edits arrive in ascending order");
        debug_assert!(end <= self.source.len());
        self.out.extend_from_slice(self.source.get(self.done..start).unwrap_or(&[]));
        self.out.extend_from_slice(with);
        self.done = end;
    }
    fn finish(&mut self) {
        debug_assert!(self.done <= self.source.len());
        self.out.extend_from_slice(self.source.get(self.done..).unwrap_or(&[]));
        self.done = self.source.len();
    }
}

impl Editor for Writer<'_> {
    #[inline]
    fn strips(&self, scope: Scope, key: &[u8]) -> bool {
        if listed(self.rules, scope, key) {
            return true;
        }
        if !self.object_value.is_empty() && scope == Scope::Top && shape_lookalike(key) {
            return true;
        }
        self.keep_only.is_some_and(|kept| !listed(kept, scope, key))
    }
    fn model(&mut self, value: Range<usize>) {
        let with = self.model_value;
        self.replace(value, with);
    }
    fn id(&mut self, value: Range<usize>) {
        if !self.id_value.is_empty() {
            let with = self.id_value;
            self.replace(value, with);
        }
    }
    fn cut(&mut self, span: Range<usize>) {
        self.replace(span, &[]);
    }
    fn object(&mut self, value: Range<usize>) {
        if !self.object_value.is_empty() {
            let with = self.object_value;
            self.replace(value, with);
        }
    }
    fn finish_reason(&mut self, value: Range<usize>) {
        let start = self.base.saturating_add(value.start);
        let end = self.base.saturating_add(value.end);
        self.last_finish.note(self.source.get(start..end).unwrap_or(&[]));
        if self.object_value.is_empty() {
            return;
        }
        if !allowed_reason(self.source.get(start..end).unwrap_or(&[])) {
            self.replace(value, FINISH_OTHER);
        }
    }
}

/// The cleaner of one provider. Holds one scratch buffer, reused: no allocation per event. Its
/// `Debug` shows the scratch buffer's length only: it holds customer text.
pub struct Cleaner {
    rules: &'static [StripRule],
    keep_only: Option<&'static [StripRule]>,
    keep_comments: bool,
    force_shape: bool,
    /// The provider's `created` as written (a number), from the first chunk that had one: our
    /// own `length` chunk carries it (Codex gate pass 6). Empty until seen.
    created: Vec<u8>,
    /// Whether a delta's `content` and `tool_calls` reach the customer under these rules: what
    /// counts as answer text for a cut (reasoning the allow list strips does not).
    keeps_content: bool,
    keeps_tool_calls: bool,
    keeps_refusal: bool,
    /// `"public-id"`, quotes included.
    model_value: Vec<u8>,
    /// `"our-completion-id"`, quotes included; empty: the provider's id stays.
    id_value: Vec<u8>,
    scratch: Vec<u8>,
    last_finish: LastFinish,
}

impl std::fmt::Debug for Cleaner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cleaner")
            .field("rules", &self.rules.len())
            .field("keep_only", &self.keep_only.map(<[StripRule]>::len))
            .field("keep_comments", &self.keep_comments)
            .field("force_shape", &self.force_shape)
            .field("id_set", &!self.id_value.is_empty())
            .field("scratch_bytes", &self.scratch.len())
            .finish_non_exhaustive()
    }
}

impl Cleaner {
    pub fn new(config: CleanConfig<'_>) -> Result<Self, CleanConfigError> {
        if !json_plain(config.public_model) {
            return Err(CleanConfigError::UnsafeId);
        }
        let kept = config.keep_only.unwrap_or(&[]);
        if config.strip.len() > STRIP_RULES_MAX || kept.len() > STRIP_RULES_MAX {
            return Err(CleanConfigError::BadRule);
        }
        for rule in config.strip.iter().chain(kept) {
            if rule.key.is_empty() || rule.key.len() >= sn46_types::json::KEY_BYTES_MAX {
                return Err(CleanConfigError::BadRule);
            }
        }
        let mut model_value = Vec::with_capacity(config.public_model.len().saturating_add(2));
        quote_into(config.public_model, &mut model_value);
        let mut cleaner = Self {
            rules: config.strip,
            keep_only: config.keep_only,
            keep_comments: config.keep_comments,
            force_shape: config.force_shape,
            created: Vec::new(),
            keeps_content: false,
            keeps_tool_calls: false,
            keeps_refusal: false,
            model_value,
            id_value: Vec::new(),
            scratch: Vec::new(),
            last_finish: LastFinish::default(),
        };
        let cut = |scope, key: &str| {
            listed(config.strip, scope, key.as_bytes())
                || config.keep_only.is_some_and(|kept| !listed(kept, scope, key.as_bytes()))
        };
        let delta_kept = !cut(Scope::Top, "choices") && !cut(Scope::Choice, "delta");
        cleaner.keeps_content = delta_kept && !cut(Scope::Delta, "content");
        cleaner.keeps_tool_calls = delta_kept && !cut(Scope::Delta, "tool_calls");
        cleaner.keeps_refusal = delta_kept && !cut(Scope::Delta, "refusal");
        cleaner.debug_check();
        Ok(cleaner)
    }

    /// The completion id every top-level `id` gets from now on: one per answer, the same in all
    /// its events, until the stream is reset. Until one is set the provider's id passes.
    pub fn set_completion_id(&mut self, id: &str) -> Result<(), CleanConfigError> {
        if !json_plain(id) {
            return Err(CleanConfigError::UnsafeId);
        }
        quote_into(id, &mut self.id_value);
        self.debug_check();
        Ok(())
    }

    /// The next answer has no completion id until one is set: the provider's passes.
    pub(crate) fn clear_completion_id(&mut self) {
        self.id_value.clear();
        self.created.clear();
    }

    /// Keeps the top-level `created` of the event data `data` when none is kept yet. One pass
    /// over the top-level members, done only until the first chunk that has it.
    pub(crate) fn note_created(&mut self, data: &[u8]) {
        if !self.created.is_empty() {
            return;
        }
        let (_, d) = classify::trim_json(data);
        let Some(mut members) = sn46_types::json::Members::open(d, 0) else { return };
        let mut buffer: sn46_types::json::KeyBuf = [0; sn46_types::json::KEY_BYTES_MAX];
        // Bounded by the event: every member consumes bytes of it.
        while let Some(sn46_types::json::Step::Member(member)) = members.next() {
            let depth = classify::EVENT_DEPTH_MAX.saturating_sub(1);
            let Some(end) = sn46_types::json::skip(d, member.value, depth) else { return };
            let named = sn46_types::json::key_name(d, &member, &mut buffer) == b"created";
            if named && sn46_types::json::count(d, member.value).is_some() {
                self.created = d.get(member.value..end).unwrap_or(&[]).to_vec();
                return;
            }
            members.keep(end);
        }
    }

    /// The last `finish_reason` the provider wrote in this answer, as written, when it is a plain
    /// lower-case word (at most [`FINISH_BYTES_MAX`] bytes); `None` before one or for any other.
    pub fn last_finish(&self) -> Option<String> {
        self.last_finish.get()
    }

    /// The next answer starts without a finish reason.
    pub(crate) fn clear_finish(&mut self) {
        self.last_finish.len.set(0);
        self.last_finish.discard();
    }

    pub fn debug_check(&self) {
        debug_assert!(self.model_value.len() >= 3);
        debug_assert_eq!(self.model_value.first(), Some(&b'"'));
        debug_assert_eq!(self.model_value.last(), Some(&b'"'));
        debug_assert!(self.id_value.is_empty() || self.id_value.len() >= 3);
        debug_assert!(self.rules.len() <= STRIP_RULES_MAX);
    }

    /// Reads and cleans the JSON `source[data]`, appending all of `source` with the edits made.
    /// On data that cannot be forwarded, nothing stays appended.
    fn splice<'d>(
        &self,
        source: &'d [u8],
        data: Range<usize>,
        object: &[u8],
        out: &mut Vec<u8>,
    ) -> (Verdict<'d>, Emitted) {
        let text = source.get(data.clone()).unwrap_or(&[]);
        let (lead, _) = classify::trim_json(text);
        let mark = out.len();
        let mut writer = Writer {
            rules: self.rules,
            keep_only: self.keep_only,
            model_value: &self.model_value,
            id_value: &self.id_value,
            object_value: if self.force_shape { object } else { &[] },
            source,
            base: data.start.saturating_add(lead),
            done: 0,
            out,
            last_finish: &self.last_finish,
        };
        self.last_finish.discard();
        let (verdict, offset) = classify::read(text, &mut writer);
        debug_assert_eq!(offset, lead);
        writer.finish();
        if verdict.unreadable {
            self.last_finish.discard();
        } else {
            self.last_finish.commit();
        }
        let dropped = if verdict.unreadable {
            Some(Dropped::Unreadable)
        } else if verdict.signal == Signal::Error {
            Some(Dropped::ErrorWithheld)
        } else {
            None
        };
        match dropped {
            Some(why) => {
                out.truncate(mark);
                (verdict, Emitted::Dropped(why))
            }
            None => (verdict, Emitted::Forwarded),
        }
    }

    /// Cleans one block of a stream, appending what the customer gets to `out`. The verdict is on
    /// the provider's own bytes, before cleaning.
    ///
    /// A block that is one `data:` line, ended by LF or CRLF, keeps its bytes outside the edits.
    /// Any other block with data (several data lines, comments or other fields beside the data,
    /// a bare CR as a line end) is written anew as `data: ...` lines and a blank line, without
    /// the other lines.
    pub fn event<'e>(&mut self, event: &Event<'e>, out: &mut Vec<u8>) -> (Verdict<'e>, Emitted) {
        self.debug_check();
        let Some(data) = event.data else {
            let comments_only = event.lines.fields == 0 && comment_block_plain(event.raw);
            if !(self.keep_comments && comments_only) {
                return (Verdict::silent(), Emitted::Dropped(Dropped::NoData));
            }
            out.extend_from_slice(event.raw);
            return (Verdict::silent(), Emitted::Forwarded);
        };
        let single_line = event.lines.data == 1 && event.lines.comments == 0;
        if let (true, 0, Some(span)) = (single_line, event.lines.fields, event.data_span.clone()) {
            // The data cannot hold a CR (it would have ended the line), so only the line ends can.
            if !has_bare_cr(event.raw.get(span.end..).unwrap_or(&[])) {
                return self.splice(event.raw, span, OBJECT_CHUNK, out);
            }
        }
        // The cleaned data goes through the scratch buffer, then out line by line.
        let mut scratch = std::mem::take(&mut self.scratch);
        scratch.clear();
        let (verdict, emitted) = self.splice(data, 0..data.len(), OBJECT_CHUNK, &mut scratch);
        if emitted == Emitted::Forwarded {
            for line in scratch.trim_ascii().split(|&byte| byte == b'\n') {
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(line);
                out.push(b'\n');
            }
            out.push(b'\n');
        }
        self.scratch = scratch;
        (verdict, emitted)
    }

    /// Whether the event `verdict` was read from carried answer text that these rules let
    /// through: content, tool calls or a refusal, not reasoning the allow list strips (Codex gate
    /// passes 3 and 4).
    pub fn retains_answer(&self, verdict: &Verdict<'_>) -> bool {
        (self.keeps_content && verdict.visible_chars > 0)
            || (self.keeps_tool_calls && verdict.tool_calls_bytes > 0)
            || (self.keeps_refusal && verdict.refusal_chars > 0)
    }

    /// Cleans `event` as [`Cleaner::event`] does, with its top-level `choices` cut: what is left
    /// of an event past the customer's limit, so its usage still reaches the customer.
    pub(crate) fn event_without_choices<'e>(
        &mut self,
        event: &Event<'e>,
        out: &mut Vec<u8>,
    ) -> (Verdict<'e>, Emitted) {
        let Some(data) = event.data else {
            return self.event(event, out);
        };
        let mut cleaned = Vec::with_capacity(data.len());
        let (verdict, emitted) = self.splice(data, 0..data.len(), OBJECT_CHUNK, &mut cleaned);
        if emitted != Emitted::Forwarded {
            return (verdict, emitted);
        }
        // An OpenAI usage chunk keeps `"choices":[]` (Codex gate pass 6).
        let (_, json) = classify::trim_json(&cleaned);
        let edited = match choices_value(json) {
            Some(value) => [
                json.get(..value.start).unwrap_or(&[]),
                b"[]",
                json.get(value.end..).unwrap_or(&[]),
            ]
            .concat(),
            None => json.to_vec(),
        };
        // Line by line, as `event` writes data it re-encodes: the data of a multi-line event
        // keeps its newlines, and every line needs its own `data:` (Codex gate pass 8).
        for line in edited.split(|&byte| byte == b'\n') {
            out.extend_from_slice(b"data: ");
            out.extend_from_slice(line);
            out.push(b'\n');
        }
        out.push(b'\n');
        (verdict, emitted)
    }

    /// Appends our own last event of an answer cut at the customer's limit: a chunk with no
    /// delta and `finish_reason` `length`, under the public model and our completion id.
    pub fn cut_event(&self, out: &mut Vec<u8>) {
        self.debug_check();
        let before = out.len();
        out.extend_from_slice(b"data: {");
        if !self.id_value.is_empty() {
            out.extend_from_slice(b"\"id\":");
            out.extend_from_slice(&self.id_value);
            out.push(b',');
        }
        out.extend_from_slice(b"\"object\":");
        out.extend_from_slice(OBJECT_CHUNK);
        if !self.created.is_empty() {
            out.extend_from_slice(b",\"created\":");
            out.extend_from_slice(&self.created);
        }
        out.extend_from_slice(b",\"model\":");
        out.extend_from_slice(&self.model_value);
        out.extend_from_slice(
            b",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"length\"}]}\n\n",
        );
        debug_assert!(out.len() > before);
    }

    /// Cleans a whole JSON body (a non-streaming answer), appending it to `out`.
    pub fn document<'d>(&self, body: &'d [u8], out: &mut Vec<u8>) -> (Verdict<'d>, Emitted) {
        self.debug_check();
        let (verdict, emitted) = self.splice(body, 0..body.len(), OBJECT_DOCUMENT, out);
        debug_assert!(emitted != Emitted::Dropped(Dropped::NoData));
        (verdict, emitted)
    }
}
