//! The response cleaner: what a customer may see of a provider's event.
//!
//! Every top-level `model` value becomes the public id, the top-level `id` becomes ours when one
//! is set, and listed vendor fields are cut. The edits are byte ranges found by the strict walker
//! of [`crate::classify`], so they sit where a JSON parser finds those members and nowhere else:
//! text inside a string value is never touched, and a key written with escapes is still found.
//! v1's cleaner is a regex over the line (experiment M3), which rewrites `"model":"..."` at any
//! depth and misses `"\u006dodel"`.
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

fn listed(rules: &[StripRule], scope: Scope, key: &[u8]) -> bool {
    rules.iter().any(|rule| rule.scope == scope && rule.key.as_bytes() == key)
}

/// Copies the source to the output, leaving out or replacing the ranges the walker reports.
struct Writer<'a> {
    rules: &'static [StripRule],
    keep_only: Option<&'static [StripRule]>,
    model_value: &'a [u8],
    id_value: &'a [u8],
    source: &'a [u8],
    /// Where the walked data starts in `source`.
    base: usize,
    /// How much of `source` has been written.
    done: usize,
    out: &'a mut Vec<u8>,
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
}

/// The cleaner of one provider. Holds one scratch buffer, reused: no allocation per event.
#[derive(Debug)]
pub struct Cleaner {
    rules: &'static [StripRule],
    keep_only: Option<&'static [StripRule]>,
    keep_comments: bool,
    /// `"public-id"`, quotes included.
    model_value: Vec<u8>,
    /// `"our-completion-id"`, quotes included; empty: the provider's id stays.
    id_value: Vec<u8>,
    scratch: Vec<u8>,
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
        let cleaner = Self {
            rules: config.strip,
            keep_only: config.keep_only,
            keep_comments: config.keep_comments,
            model_value,
            id_value: Vec::new(),
            scratch: Vec::new(),
        };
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
            source,
            base: data.start.saturating_add(lead),
            done: 0,
            out,
        };
        let (verdict, offset) = classify::read(text, &mut writer);
        debug_assert_eq!(offset, lead);
        writer.finish();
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
                return self.splice(event.raw, span, out);
            }
        }
        // The cleaned data goes through the scratch buffer, then out line by line.
        let mut scratch = std::mem::take(&mut self.scratch);
        scratch.clear();
        let (verdict, emitted) = self.splice(data, 0..data.len(), &mut scratch);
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

    /// Cleans a whole JSON body (a non-streaming answer), appending it to `out`.
    pub fn document<'d>(&self, body: &'d [u8], out: &mut Vec<u8>) -> (Verdict<'d>, Emitted) {
        self.debug_check();
        let (verdict, emitted) = self.splice(body, 0..body.len(), out);
        debug_assert!(emitted != Emitted::Dropped(Dropped::NoData));
        (verdict, emitted)
    }
}
