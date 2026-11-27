//! What one event of an OpenAI-compatible stream means: one strict pass, nothing allocated.
//!
//! The walker knows the path of every key it acts on (`choices[].delta.content`, top-level
//! `usage`, ...), validates everything it skips and gives up on anything that is not a chat chunk.
//! An event it gives up on is [`Signal::Other`] with `unreadable` set. A plain search for
//! `"finish_reason"` is 2.5 times faster and wrong on nested keys and on broken events
//! (experiment M2: 193,638 of 300,000 mutated events).
//!
//! The same pass reads the usage counts, the model id and the text lengths, and tells an
//! [`Editor`] which byte ranges the response cleaner must cut or replace.

use std::ops::Range;

use sn46_types::units::{TokenCounts, Tokens};

use crate::json::{self, Elements, Item, KeyBuf, Member, Members, Step};

/// Deepest nesting accepted in one event. Recorded events nest 5 deep (a tool-call delta).
pub const EVENT_DEPTH_MAX: u32 = 64;

sn46_types::static_check!(EVENT_DEPTH_MAX <= json::DEPTH_BITS, "one bit per level in a u64");
sn46_types::static_check!(EVENT_DEPTH_MAX >= 8, "the walker itself goes four levels down");
sn46_types::static_check!(
    json::KEY_BYTES_MAX > "completion_tokens_details".len(),
    "an overlong key must be longer than every key the walker knows"
);

/// What an event means for the attempt that received it. The same six cases as v1's
/// `relaycore::sse::Signal`, decided the same way for every well-formed event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Signal {
    /// Non-empty `content`, `reasoning_content` (or `reasoning`) or `tool_calls` in a delta: the
    /// model has started answering.
    Token,
    /// A token in the same event as a non-null `finish_reason` or `usage`.
    TokenTerminal,
    /// A non-null `finish_reason`, or a non-null `usage`, without a token.
    Terminal,
    /// A non-null top-level `error`: the attempt failed, whatever else the event carries.
    Error,
    /// `[DONE]`.
    Done,
    /// Anything else: role-only and empty deltas, and data that is not a chat chunk.
    Other,
}

/// Why a usage object gives no token counts. Each carries what was read, so nothing is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UsageError {
    /// `prompt_tokens` or `completion_tokens` is absent or null.
    #[error("usage without prompt_tokens or completion_tokens")]
    Missing,
    /// A count that is not a plain non-negative integer below 2^64 (negative, fractional,
    /// exponent, string), or a details member that is not an object.
    #[error("a usage count that is not a non-negative integer")]
    NotACount,
    /// The same count twice in one usage object: first-wins and last-wins readers disagree.
    #[error("a usage count given twice")]
    Duplicate,
    /// `prompt_tokens_details.cached_tokens` and `prompt_cache_hit_tokens` are both present and
    /// differ.
    #[error("the two spellings of cached tokens disagree")]
    CachedDisagree { standard: u64, vendor: u64 },
    /// Cached above prompt, or reasoning above completion.
    #[error("impossible token counts")]
    Impossible(TokenCounts),
}

/// What the event's top-level `usage` member was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UsageSeen {
    /// No `usage` member, or `null`.
    #[default]
    Absent,
    /// Present, not null and not an object.
    NotAnObject,
    /// A usage object: its counts, or why it has none.
    Object(Result<Tokens, UsageError>),
}

/// A model id as the provider wrote it, between its quotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelId<'a> {
    inner: &'a [u8],
    escaped: bool,
}

impl<'a> ModelId<'a> {
    /// The bytes between the quotes, escapes not decoded.
    pub fn as_written(&self) -> &'a [u8] {
        self.inner
    }
    /// Whether it names `expected` once escapes are decoded (`accounts\/x` is `accounts/x`).
    pub fn is(&self, expected: &str) -> bool {
        json::text_equals(self.inner, self.escaped, expected.as_bytes())
    }
}

/// Everything read from one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict<'a> {
    pub signal: Signal,
    /// The data is neither `[DONE]` nor a strict JSON object in the chat-chunk shape.
    pub unreadable: bool,
    pub usage: UsageSeen,
    /// A choice carried a non-null `finish_reason`: the generation itself ended. Narrower than a
    /// terminal signal, which a `usage` object alone also gives (a provider that reports usage
    /// with every chunk makes every chunk terminal).
    pub finished: bool,
    /// The first top-level `model` member that is a string.
    pub model: Option<ModelId<'a>>,
    /// Characters of `content` in the event's deltas.
    pub visible_chars: u32,
    /// Characters of reasoning text: `reasoning_content`, or `reasoning` where a delta has no
    /// `reasoning_content` (providers that send both repeat the same text).
    pub reasoning_chars: u32,
    /// Bytes of JSON in non-empty `tool_calls` arrays.
    pub tool_calls_bytes: u32,
}

impl Verdict<'_> {
    /// The verdict on a block without data: it says nothing.
    pub(crate) const fn silent() -> Self {
        Self::plain(Signal::Other, false)
    }

    const fn plain(signal: Signal, unreadable: bool) -> Self {
        Self {
            signal,
            unreadable,
            usage: UsageSeen::Absent,
            finished: false,
            model: None,
            visible_chars: 0,
            reasoning_chars: 0,
            tool_calls_bytes: 0,
        }
    }
}

/// Which object of a chunk a vendor field sits in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The chunk itself.
    Top,
    /// The top-level `usage` object.
    Usage,
    /// An element of `choices`.
    Choice,
    /// A choice's `delta` or `message`.
    Delta,
}

/// What the response cleaner wants to know while the walker passes. Ranges are offsets into the
/// walked data and arrive in ascending order, never overlapping.
pub(crate) trait Editor {
    /// Whether the member `key` of an object in `scope` is to be cut.
    fn strips(&self, scope: Scope, key: &[u8]) -> bool;
    /// The value of a top-level `model` member.
    fn model(&mut self, value: Range<usize>);
    /// The value of a top-level `id` member.
    fn id(&mut self, value: Range<usize>);
    /// A member to cut, with the comma that goes with it.
    fn cut(&mut self, span: Range<usize>);
}

/// Classification only: nothing is cut or replaced.
#[derive(Debug)]
pub(crate) struct NoEdit;

impl Editor for NoEdit {
    #[inline]
    fn strips(&self, _: Scope, _: &[u8]) -> bool {
        false
    }
    #[inline]
    fn model(&mut self, _: Range<usize>) {}
    #[inline]
    fn id(&mut self, _: Range<usize>) {}
    #[inline]
    fn cut(&mut self, _: Range<usize>) {}
}

/// What the walker collects.
#[derive(Debug, Default)]
struct Walk {
    token: bool,
    terminal: bool,
    finished: bool,
    error: bool,
    usage: UsageSeen,
    model: Option<(Range<usize>, bool)>,
    visible_chars: u32,
    reasoning_chars: u32,
    tool_calls_bytes: u32,
}

/// A member with its key decoded.
#[derive(Debug, Clone, Copy)]
struct Named<'a> {
    member: &'a Member,
    name: &'a [u8],
}

/// Marks `bit` in `seen`; `None` when it was already there: a key the chunk schema names came
/// twice, which serde refuses and first-wins and last-wins readers resolve differently.
#[inline]
fn once(seen: &mut u8, bit: u8) -> Option<()> {
    debug_assert_eq!(bit.count_ones(), 1);
    if *seen & bit != 0 {
        return None;
    }
    *seen |= bit;
    Some(())
}

/// Tells the cursor, and the editor, what became of the member whose value ended at `end`.
#[inline]
fn settle<E: Editor>(
    members: &mut Members<'_>,
    member: &Member,
    end: usize,
    strip: bool,
    editor: &mut E,
) {
    debug_assert!(end > member.value);
    if strip {
        editor.cut(members.remove(member, end));
    } else {
        members.keep(end);
    }
}

/// The counts of one usage object as they are read.
#[derive(Debug, Default)]
struct Counting {
    seen: u8,
    not_a_count: bool,
    duplicate: bool,
    prompt: Option<u64>,
    completion: Option<u64>,
    cached: Option<u64>,
    cached_vendor: Option<u64>,
    reasoning: Option<u64>,
}

const PROMPT: u8 = 1;
const COMPLETION: u8 = 2;
const CACHED_VENDOR: u8 = 4;
const PROMPT_DETAILS: u8 = 8;
const CACHED: u8 = 16;
const COMPLETION_DETAILS: u8 = 32;
const REASONING: u8 = 64;

impl Counting {
    /// Reads the count at `at` (a value already validated) for the key `bit`.
    fn read(&mut self, d: &[u8], at: usize, bit: u8) {
        debug_assert_eq!(bit.count_ones(), 1);
        if self.seen & bit != 0 {
            self.duplicate = true;
            return;
        }
        self.seen |= bit;
        if json::null(d, at).is_some() {
            return;
        }
        let Some(value) = json::count(d, at) else {
            self.not_a_count = true;
            return;
        };
        match bit {
            PROMPT => self.prompt = Some(value),
            COMPLETION => self.completion = Some(value),
            CACHED_VENDOR => self.cached_vendor = Some(value),
            CACHED => self.cached = Some(value),
            REASONING => self.reasoning = Some(value),
            _ => debug_assert!(false, "not a count key"),
        }
    }

    /// The verdict on the whole object. Flaws are reported most basic first.
    fn finish(&self) -> Result<Tokens, UsageError> {
        if self.duplicate {
            return Err(UsageError::Duplicate);
        }
        if self.not_a_count {
            return Err(UsageError::NotACount);
        }
        let (Some(prompt), Some(completion)) = (self.prompt, self.completion) else {
            return Err(UsageError::Missing);
        };
        let cached = match (self.cached, self.cached_vendor) {
            (Some(standard), Some(vendor)) if standard != vendor => {
                return Err(UsageError::CachedDisagree { standard, vendor });
            }
            (Some(standard), _) => standard,
            (None, vendor) => vendor.unwrap_or(0),
        };
        let counts =
            TokenCounts { prompt, cached, completion, reasoning: self.reasoning.unwrap_or(0) };
        let tokens = Tokens::new(counts).map_err(|_| UsageError::Impossible(counts))?;
        debug_assert!(tokens.cached() <= tokens.prompt());
        debug_assert!(tokens.reasoning() <= tokens.completion());
        Ok(tokens)
    }
}

/// A details object inside usage (`prompt_tokens_details`, `completion_tokens_details`): one
/// count is read from it. `at` is the value; returns its end.
fn usage_details(
    d: &[u8],
    at: usize,
    wanted: (&[u8], u8),
    counting: &mut Counting,
) -> Option<usize> {
    let end = json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(2))?;
    if json::null(d, at).is_some() {
        return Some(end);
    }
    let Some(mut members) = Members::open(d, at) else {
        counting.not_a_count = true;
        return Some(end);
    };
    let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
    // Bounded by the object, which `skip` has just validated.
    while let Step::Member(member) = members.next()? {
        let value_end = json::skip(d, member.value, EVENT_DEPTH_MAX.saturating_sub(3))?;
        if json::key_name(d, &member, &mut buffer) == wanted.0 {
            counting.read(d, member.value, wanted.1);
        }
        members.keep(value_end);
    }
    debug_assert!(end > at);
    Some(end)
}

/// One member of the usage object. Returns the end of its value.
fn usage_member(d: &[u8], member: &Member, name: &[u8], counting: &mut Counting) -> Option<usize> {
    let at = member.value;
    let bit = match name {
        b"prompt_tokens" => PROMPT,
        b"completion_tokens" => COMPLETION,
        b"prompt_cache_hit_tokens" => CACHED_VENDOR,
        b"prompt_tokens_details" => {
            if once(&mut counting.seen, PROMPT_DETAILS).is_none() {
                counting.duplicate = true;
                return json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(2));
            }
            return usage_details(d, at, (b"cached_tokens", CACHED), counting);
        }
        b"completion_tokens_details" => {
            if once(&mut counting.seen, COMPLETION_DETAILS).is_none() {
                counting.duplicate = true;
                return json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(2));
            }
            return usage_details(d, at, (b"reasoning_tokens", REASONING), counting);
        }
        _ => return json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(2)),
    };
    let end = json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(2))?;
    counting.read(d, at, bit);
    Some(end)
}

/// The top-level usage object at `at`. Returns its end.
fn usage<E: Editor>(d: &[u8], at: usize, walk: &mut Walk, editor: &mut E) -> Option<usize> {
    let mut members = Members::open(d, at)?;
    let mut counting = Counting::default();
    let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
    // Bounded by the event: every member consumes bytes of it.
    loop {
        let member = match members.next()? {
            Step::End(after) => {
                walk.usage = UsageSeen::Object(counting.finish());
                debug_assert!(after > at);
                return Some(after);
            }
            Step::Member(member) => member,
        };
        let name = json::key_name(d, &member, &mut buffer);
        let end = usage_member(d, &member, name, &mut counting)?;
        let strip = editor.strips(Scope::Usage, name);
        settle(&mut members, &member, end, strip, editor);
    }
}

/// The text lengths of one delta.
#[derive(Debug, Default)]
struct DeltaText {
    seen: u8,
    content: u32,
    reasoning_content: Option<u32>,
    reasoning: Option<u32>,
}

const CONTENT: u8 = 1;
const REASONING_CONTENT: u8 = 2;
const REASONING_ALIAS: u8 = 4;
const TOOL_CALLS: u8 = 8;

/// `tool_calls` in a delta: null, or an array, non-empty for a token.
fn tool_calls(d: &[u8], at: usize, text: &mut DeltaText, walk: &mut Walk) -> Option<usize> {
    once(&mut text.seen, TOOL_CALLS)?;
    if let Some(end) = json::null(d, at) {
        return Some(end);
    }
    if d.get(at) != Some(&b'[') {
        return None;
    }
    let end = json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(4))?;
    let first = json::ws(d, at.checked_add(1)?);
    if d.get(first) != Some(&b']') {
        walk.token = true;
        let bytes = u32::try_from(end.saturating_sub(at)).unwrap_or(u32::MAX);
        walk.tool_calls_bytes = walk.tool_calls_bytes.saturating_add(bytes);
    }
    debug_assert!(end > at);
    Some(end)
}

/// One member of a delta. Returns the end of its value.
fn delta_member(
    d: &[u8],
    member: &Member,
    name: &[u8],
    text: &mut DeltaText,
    walk: &mut Walk,
) -> Option<usize> {
    let at = member.value;
    let bit = match name {
        b"content" => CONTENT,
        b"reasoning_content" => REASONING_CONTENT,
        b"reasoning" => REASONING_ALIAS,
        b"tool_calls" => return tool_calls(d, at, text, walk),
        _ => return json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(4)),
    };
    once(&mut text.seen, bit)?;
    if let Some(end) = json::null(d, at) {
        return Some(end);
    }
    let quoted = json::string(d, at)?;
    let inner = d.get(at.checked_add(1)?..quoted.end.checked_sub(1)?)?;
    let chars = json::char_count(inner, quoted.escaped);
    walk.token |= !inner.is_empty();
    match bit {
        CONTENT => text.content = chars,
        REASONING_CONTENT => text.reasoning_content = Some(chars),
        _ => text.reasoning = Some(chars),
    }
    debug_assert!(chars as usize <= inner.len());
    Some(quoted.end)
}

/// A delta object at `at`. Returns its end.
fn delta<E: Editor>(d: &[u8], at: usize, walk: &mut Walk, editor: &mut E) -> Option<usize> {
    let mut members = Members::open(d, at)?;
    let mut text = DeltaText::default();
    let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
    // Bounded by the event: every member consumes bytes of it.
    loop {
        let member = match members.next()? {
            Step::End(after) => {
                let reasoning = text.reasoning_content.or(text.reasoning).unwrap_or(0);
                walk.visible_chars = walk.visible_chars.saturating_add(text.content);
                walk.reasoning_chars = walk.reasoning_chars.saturating_add(reasoning);
                debug_assert!(after > at);
                return Some(after);
            }
            Step::Member(member) => member,
        };
        let name = json::key_name(d, &member, &mut buffer);
        let end = delta_member(d, &member, name, &mut text, walk)?;
        let strip = editor.strips(Scope::Delta, name);
        settle(&mut members, &member, end, strip, editor);
    }
}

/// A `message` (the non-streaming twin of `delta`): nothing is classified from it, vendor fields
/// are cut from it. Any value is accepted, as v1 accepts it.
fn message<E: Editor>(d: &[u8], at: usize, editor: &mut E) -> Option<usize> {
    let end = json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(3))?;
    let Some(mut members) = Members::open(d, at) else {
        return Some(end);
    };
    let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
    // Bounded by the object, which `skip` has just validated.
    while let Step::Member(member) = members.next()? {
        let value_end = json::skip(d, member.value, EVENT_DEPTH_MAX.saturating_sub(4))?;
        let strip = editor.strips(Scope::Delta, json::key_name(d, &member, &mut buffer));
        settle(&mut members, &member, value_end, strip, editor);
    }
    debug_assert!(end > at);
    Some(end)
}

const DELTA: u8 = 1;
const FINISH_REASON: u8 = 2;

/// One member of a choice. Returns the end of its value.
fn choice_member<E: Editor>(
    d: &[u8],
    named: Named<'_>,
    seen: &mut u8,
    walk: &mut Walk,
    editor: &mut E,
) -> Option<usize> {
    let at = named.member.value;
    match named.name {
        b"finish_reason" => {
            once(seen, FINISH_REASON)?;
            if let Some(end) = json::null(d, at) {
                return Some(end);
            }
            let quoted = json::string(d, at)?;
            walk.terminal = true;
            walk.finished = true;
            Some(quoted.end)
        }
        b"delta" => {
            once(seen, DELTA)?;
            match json::null(d, at) {
                Some(end) => Some(end),
                None => delta(d, at, walk, editor),
            }
        }
        b"message" => message(d, at, editor),
        _ => json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(3)),
    }
}

/// One element of `choices`: must be an object. Returns its end.
fn choice<E: Editor>(d: &[u8], at: usize, walk: &mut Walk, editor: &mut E) -> Option<usize> {
    let mut members = Members::open(d, at)?;
    let mut seen: u8 = 0;
    let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
    // Bounded by the event: every member consumes bytes of it.
    loop {
        let member = match members.next()? {
            Step::End(after) => return Some(after),
            Step::Member(member) => member,
        };
        let name = json::key_name(d, &member, &mut buffer);
        let strip = editor.strips(Scope::Choice, name);
        let named = Named { member: &member, name };
        let end = if strip {
            choice_member(d, named, &mut seen, walk, &mut NoEdit)?
        } else {
            choice_member(d, named, &mut seen, walk, editor)?
        };
        debug_assert!(end > member.value);
        settle(&mut members, &member, end, strip, editor);
    }
}

/// The `choices` array at `at`. Returns its end.
fn choices<E: Editor>(d: &[u8], at: usize, walk: &mut Walk, editor: &mut E) -> Option<usize> {
    let mut elements = Elements::open(d, at)?;
    // Bounded by the event: every element consumes bytes of it.
    loop {
        match elements.next()? {
            Item::End(after) => {
                debug_assert!(after > at);
                return Some(after);
            }
            Item::At(element) => {
                let end = choice(d, element, walk, editor)?;
                debug_assert!(end > element);
                elements.advance(end);
            }
        }
    }
}

const CHOICES: u8 = 1;
const ERROR: u8 = 2;
const USAGE: u8 = 4;

/// The top-level `usage` member at `at`. Returns its end.
fn usage_value<E: Editor>(d: &[u8], at: usize, walk: &mut Walk, editor: &mut E) -> Option<usize> {
    if d.get(at) == Some(&b'{') {
        walk.terminal = true;
        return usage(d, at, walk, editor);
    }
    let end = json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(1))?;
    if json::null(d, at).is_none() {
        walk.terminal = true;
        walk.usage = UsageSeen::NotAnObject;
    }
    Some(end)
}

/// One member of the chunk. Returns the end of its value.
fn top_member<E: Editor>(
    d: &[u8],
    named: Named<'_>,
    seen: &mut u8,
    walk: &mut Walk,
    editor: &mut E,
) -> Option<usize> {
    let at = named.member.value;
    match named.name {
        b"choices" => {
            once(seen, CHOICES)?;
            choices(d, at, walk, editor)
        }
        b"error" => {
            once(seen, ERROR)?;
            let end = json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(1))?;
            walk.error = json::null(d, at).is_none();
            Some(end)
        }
        b"usage" => {
            once(seen, USAGE)?;
            usage_value(d, at, walk, editor)
        }
        b"model" => {
            let end = json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(1))?;
            if let (None, Some(quoted)) = (&walk.model, json::string(d, at)) {
                let inner = at.checked_add(1)?..quoted.end.checked_sub(1)?;
                walk.model = Some((inner, quoted.escaped));
            }
            editor.model(at..end);
            Some(end)
        }
        b"id" => {
            let end = json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(1))?;
            editor.id(at..end);
            Some(end)
        }
        _ => json::skip(d, at, EVENT_DEPTH_MAX.saturating_sub(1)),
    }
}

/// Walks the chunk `d` (no surrounding whitespace). `None`: not a chat chunk.
fn walk_chunk<E: Editor>(d: &[u8], editor: &mut E) -> Option<Walk> {
    // Keys and text are decoded as UTF-8: one SIMD check for the whole event (experiment M7).
    simdutf8::basic::from_utf8(d).ok()?;
    let mut members = Members::open(d, 0)?;
    let mut walk = Walk::default();
    let mut seen: u8 = 0;
    let mut buffer: KeyBuf = [0; json::KEY_BYTES_MAX];
    // Bounded by the event: every member consumes bytes of it.
    loop {
        let member = match members.next()? {
            Step::End(after) => {
                return if after == d.len() { Some(walk) } else { None };
            }
            Step::Member(member) => member,
        };
        let name = json::key_name(d, &member, &mut buffer);
        let strip = editor.strips(Scope::Top, name);
        let named = Named { member: &member, name };
        let end = if strip {
            top_member(d, named, &mut seen, &mut walk, &mut NoEdit)?
        } else {
            top_member(d, named, &mut seen, &mut walk, editor)?
        };
        debug_assert!(end > member.value);
        settle(&mut members, &member, end, strip, editor);
    }
}

/// Reads the data of one event (its `data:` lines joined), telling `editor` what to change.
/// Returns the verdict and where the trimmed data starts in `data`: the editor's ranges are
/// relative to that.
pub(crate) fn read<'a, E: Editor>(data: &'a [u8], editor: &mut E) -> (Verdict<'a>, usize) {
    let trimmed = data.trim_ascii();
    let offset = data.len().saturating_sub(data.trim_ascii_start().len());
    debug_assert!(offset <= data.len());
    if trimmed == b"[DONE]" {
        return (Verdict::plain(Signal::Done, false), offset);
    }
    let Some(walk) = walk_chunk(trimmed, editor) else {
        return (Verdict::plain(Signal::Other, true), offset);
    };
    let signal = match (walk.error, walk.token, walk.terminal) {
        (true, _, _) => Signal::Error,
        (false, true, true) => Signal::TokenTerminal,
        (false, true, false) => Signal::Token,
        (false, false, true) => Signal::Terminal,
        (false, false, false) => Signal::Other,
    };
    let model = walk
        .model
        .and_then(|(inner, escaped)| trimmed.get(inner).map(|inner| ModelId { inner, escaped }));
    let verdict = Verdict {
        signal,
        unreadable: false,
        usage: walk.usage,
        finished: walk.finished,
        model,
        visible_chars: walk.visible_chars,
        reasoning_chars: walk.reasoning_chars,
        tool_calls_bytes: walk.tool_calls_bytes,
    };
    (verdict, offset)
}

/// Classifies the data of one event and reads its usage, model id and text lengths.
pub fn classify(data: &[u8]) -> Verdict<'_> {
    read(data, &mut NoEdit).0
}
