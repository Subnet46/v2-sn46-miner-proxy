//! Strict JSON scanning on byte slices: where a value ends, what a key says, nothing built.
//!
//! Everything skipped is validated against the whole RFC 8259 grammar, so a document accepted here
//! is accepted, and read the same way, by any strict parser (experiment M1: a lax scanner accepted
//! 15,180 bodies serde rejects). Three rules are stricter than `serde_json` skipping a value: a
//! `\u` escape must be a scalar value or a surrogate pair, nesting is bounded, and the caller
//! checks UTF-8 once for the whole document before scanning.
//!
//! No recursion: nesting is tracked in one `u64`, one bit per open container.

use std::ops::Range;

use memchr::memchr2;

/// The deepest nesting any scan here can follow: one bit per level in a `u64`.
pub(crate) const DEPTH_BITS: u32 = 64;

/// Longest decoded key that can match a key this crate knows. Longer keys match nothing.
pub(crate) const KEY_BYTES_MAX: usize = 64;

/// A scratch buffer for one decoded key. Lives on the stack: no allocation per key.
pub(crate) type KeyBuf = [u8; KEY_BYTES_MAX];

/// A JSON string that was scanned: where it ends and whether it has escapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Quoted {
    /// Index after the closing quote.
    pub end: usize,
    pub escaped: bool,
}

/// The index of the first byte at or after `at` that is not JSON whitespace.
#[inline]
pub(crate) fn ws(s: &[u8], at: usize) -> usize {
    debug_assert!(at <= s.len());
    // Compact JSON has no whitespace at all: one comparison settles it.
    if s.get(at).is_some_and(|byte| !matches!(byte, b' ' | b'\n' | b'\t' | b'\r')) {
        return at;
    }
    let rest = s.get(at..).unwrap_or(&[]);
    let skipped =
        rest.iter().position(|b| !matches!(b, b' ' | b'\n' | b'\t' | b'\r')).unwrap_or(rest.len());
    let after = at.saturating_add(skipped);
    debug_assert!(after <= s.len().max(at));
    after
}

/// Four hex digits at `at`, as a number.
#[inline]
fn hex4(s: &[u8], at: usize) -> Option<u32> {
    let digits = s.get(at..at.checked_add(4)?)?;
    let mut value: u32 = 0;
    for &digit in digits {
        value = value.checked_mul(16)?.checked_add(char::from(digit).to_digit(16)?)?;
    }
    debug_assert!(value <= 0xFFFF);
    Some(value)
}

/// The length of the escape sequence at `at` (`s[at]` is the backslash) and the scalar value it
/// stands for. A high surrogate must be followed at once by a low one; a lone surrogate is refused,
/// because parsers disagree on it (serde refuses, Python accepts).
#[inline]
fn escape(s: &[u8], at: usize) -> Option<(usize, u32)> {
    debug_assert_eq!(s.get(at), Some(&b'\\'));
    let simple = match *s.get(at.checked_add(1)?)? {
        b'"' => 0x22,
        b'\\' => 0x5C,
        b'/' => 0x2F,
        b'b' => 0x08,
        b'f' => 0x0C,
        b'n' => 0x0A,
        b'r' => 0x0D,
        b't' => 0x09,
        b'u' => return unicode_escape(s, at),
        _ => return None,
    };
    Some((2, simple))
}

#[inline]
fn unicode_escape(s: &[u8], at: usize) -> Option<(usize, u32)> {
    let first = hex4(s, at.checked_add(2)?)?;
    if (0xDC00..=0xDFFF).contains(&first) {
        return None;
    }
    if !(0xD800..=0xDBFF).contains(&first) {
        return Some((6, first));
    }
    if s.get(at.checked_add(6)?..at.checked_add(8)?)? != b"\\u" {
        return None;
    }
    let second = hex4(s, at.checked_add(8)?)?;
    if !(0xDC00..=0xDFFF).contains(&second) {
        return None;
    }
    let high = first.checked_sub(0xD800)?;
    let low = second.checked_sub(0xDC00)?;
    let scalar = high.checked_mul(0x400)?.checked_add(low)?.checked_add(0x1_0000)?;
    debug_assert!(char::from_u32(scalar).is_some());
    Some((12, scalar))
}

/// Bit 7 of each byte of the result is set where the byte of `word` is a quote, a backslash or
/// a control character (below 0x20). The lowest set bit is exact; higher ones may be borrows.
/// Eight bytes per step without SIMD, as `serde_json` scans strings.
#[inline]
fn special_mask(word: u64) -> u64 {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let quote = word ^ ONES.wrapping_mul(0x22);
    let backslash = word ^ ONES.wrapping_mul(0x5C);
    let zero_in = |value: u64| value.wrapping_sub(ONES) & !value & HIGH;
    let control = word.wrapping_sub(ONES.wrapping_mul(0x20)) & !word & HIGH;
    zero_in(quote) | zero_in(backslash) | control
}

/// The offset in `rest` of the first quote or backslash, or `None` when a raw control character
/// comes first or the string never ends. The first 32 bytes are scanned a word at a time (keys
/// and short values end there); a longer run goes to `memchr2` (experiment M1).
#[inline]
fn string_stop(rest: &[u8]) -> Option<usize> {
    const WORDS: usize = 4;
    let mut offset: usize = 0;
    // Bounded: at most `WORDS` turns.
    while offset < WORDS.saturating_mul(8) {
        let Some(bytes) = rest.get(offset..).and_then(|tail| tail.first_chunk::<8>()) else {
            return string_stop_bytewise(rest, offset);
        };
        let mask = special_mask(u64::from_le_bytes(*bytes));
        if mask != 0 {
            let within = usize::try_from(mask.trailing_zeros().checked_div(8)?).ok()?;
            let stop = offset.checked_add(within)?;
            // A control character ends the scan as much as a quote does, and refuses the string.
            return if rest.get(stop).is_some_and(|&byte| byte >= 0x20) {
                Some(stop)
            } else {
                None
            };
        }
        offset = offset.saturating_add(8);
    }
    let tail = rest.get(offset..)?;
    let hit = memchr2(b'"', b'\\', tail)?;
    let run = tail.get(..hit)?;
    // No early exit, so it vectorises.
    let control = run.iter().fold(0u8, |seen, &byte| seen | u8::from(byte < 0x20));
    if control != 0 {
        return None;
    }
    debug_assert!(hit < tail.len());
    offset.checked_add(hit)
}

/// The last few bytes of the input, one at a time.
#[inline]
fn string_stop_bytewise(rest: &[u8], from: usize) -> Option<usize> {
    let tail = rest.get(from..)?;
    debug_assert!(tail.len() < 8);
    for (offset, &byte) in tail.iter().enumerate() {
        if byte == b'"' || byte == b'\\' {
            return from.checked_add(offset);
        }
        if byte < 0x20 {
            return None;
        }
    }
    None
}

/// Scans the string whose opening quote is at `open`.
#[inline]
pub(crate) fn string(s: &[u8], open: usize) -> Option<Quoted> {
    if s.get(open) != Some(&b'"') {
        return None;
    }
    let mut at = open.checked_add(1)?;
    let mut escaped = false;
    // Bounded: every turn moves `at` forward by at least one byte of `s`.
    loop {
        let stop = at.checked_add(string_stop(s.get(at..)?)?)?;
        if s.get(stop) == Some(&b'"') {
            let end = stop.checked_add(1)?;
            debug_assert!(end <= s.len());
            debug_assert!(end >= open.saturating_add(2));
            return Some(Quoted { end, escaped });
        }
        debug_assert_eq!(s.get(stop), Some(&b'\\'));
        let (length, _) = escape(s, stop)?;
        escaped = true;
        at = stop.checked_add(length)?;
    }
}

#[inline]
fn literal(s: &[u8], at: usize, word: &[u8]) -> Option<usize> {
    debug_assert!(!word.is_empty());
    let end = at.checked_add(word.len())?;
    if s.get(at..end)? == word { Some(end) } else { None }
}

/// The end of `null` at `at`, if that is what is there.
#[inline]
pub(crate) fn null(s: &[u8], at: usize) -> Option<usize> {
    literal(s, at, b"null")
}

#[inline]
fn digits(s: &[u8], at: usize) -> usize {
    let rest = s.get(at..).unwrap_or(&[]);
    let count = rest.iter().position(|b| !b.is_ascii_digit()).unwrap_or(rest.len());
    at.saturating_add(count)
}

/// The JSON number grammar: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`. The value is never
/// computed, so `1e999` and a 30-digit integer pass and keep their spelling.
#[inline]
pub(crate) fn number(s: &[u8], start: usize) -> Option<usize> {
    let mut at = start;
    if s.get(at) == Some(&b'-') {
        at = at.checked_add(1)?;
    }
    match *s.get(at)? {
        b'0' => at = at.checked_add(1)?,
        b'1'..=b'9' => at = digits(s, at),
        _ => return None,
    }
    if s.get(at) == Some(&b'.') {
        let from = at.checked_add(1)?;
        let end = digits(s, from);
        if end == from {
            return None;
        }
        at = end;
    }
    if matches!(s.get(at), Some(b'e' | b'E')) {
        let mut from = at.checked_add(1)?;
        if matches!(s.get(from), Some(b'+' | b'-')) {
            from = from.checked_add(1)?;
        }
        let end = digits(s, from);
        if end == from {
            return None;
        }
        at = end;
    }
    debug_assert!(at > start);
    debug_assert!(at <= s.len());
    Some(at)
}

/// A plain non-negative integer below 2^64 at `at`: what a token count must be. `1.0`, `1e2`,
/// `-0` and `18446744073709551616` are numbers but not counts.
#[inline]
pub(crate) fn count(s: &[u8], at: usize) -> Option<u64> {
    let end = number(s, at)?;
    let text = s.get(at..end)?;
    let mut value: u64 = 0;
    for &byte in text {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte.wrapping_sub(b'0')))?;
    }
    debug_assert!(!text.is_empty());
    Some(value)
}

/// The end of the scalar (string, number, `true`, `false`, `null`) at `at`.
#[inline]
fn scalar(s: &[u8], at: usize) -> Option<usize> {
    match *s.get(at)? {
        b'"' => string(s, at).map(|quoted| quoted.end),
        b't' => literal(s, at, b"true"),
        b'f' => literal(s, at, b"false"),
        b'n' => literal(s, at, b"null"),
        b'-' | b'0'..=b'9' => number(s, at),
        _ => None,
    }
}

/// A key and its colon at `at`; returns where the value starts.
#[inline]
fn key_colon(s: &[u8], at: usize) -> Option<usize> {
    let key = string(s, at)?;
    let colon = ws(s, key.end);
    if s.get(colon) != Some(&b':') {
        return None;
    }
    Some(ws(s, colon.checked_add(1)?))
}

/// The containers open during a skip: bit `depth - 1` is set when that level is an object.
#[derive(Debug, Clone, Copy)]
struct Nest {
    objects: u64,
    depth: u32,
    depth_max: u32,
}

impl Nest {
    #[inline]
    fn push(&mut self, object: bool) -> Option<()> {
        if self.depth >= self.depth_max {
            return None;
        }
        debug_assert!(self.depth < DEPTH_BITS);
        let bit = 1u64.checked_shl(self.depth)?;
        self.objects = if object { self.objects | bit } else { self.objects & !bit };
        self.depth = self.depth.checked_add(1)?;
        Some(())
    }
    #[inline]
    fn pop(&mut self) -> Option<()> {
        self.depth = self.depth.checked_sub(1)?;
        Some(())
    }
    #[inline]
    fn top_is_object(&self) -> bool {
        debug_assert!(self.depth >= 1);
        let bit = 1u64.checked_shl(self.depth.saturating_sub(1)).unwrap_or(0);
        self.objects & bit != 0
    }
}

/// Opens the container at `at`. Returns where its first value starts, or `None` in the option when
/// it closed at once (`{}` or `[]`), with the index after what was consumed.
#[inline]
fn open(s: &[u8], at: usize, nest: &mut Nest) -> Option<(usize, bool)> {
    let object = s.get(at) == Some(&b'{');
    debug_assert!(object || s.get(at) == Some(&b'['));
    nest.push(object)?;
    let inside = ws(s, at.checked_add(1)?);
    let close = if object { b'}' } else { b']' };
    if s.get(inside) == Some(&close) {
        nest.pop()?;
        return Some((inside.checked_add(1)?, false));
    }
    let value = if object { key_colon(s, inside)? } else { inside };
    Some((value, true))
}

/// After a value inside a container: a comma (then the next value starts) or the closing bracket.
/// Returns the new position and whether a value is expected there.
#[inline]
fn after_value(s: &[u8], at: usize, nest: &mut Nest) -> Option<(usize, bool)> {
    let next = ws(s, at);
    let object = nest.top_is_object();
    match *s.get(next)? {
        b',' => {
            let inside = ws(s, next.checked_add(1)?);
            let value = if object { key_colon(s, inside)? } else { inside };
            Some((value, true))
        }
        b'}' if object => {
            nest.pop()?;
            Some((next.checked_add(1)?, false))
        }
        b']' if !object => {
            nest.pop()?;
            Some((next.checked_add(1)?, false))
        }
        _ => None,
    }
}

/// The index after the value that starts at `start`, validating all of it. `depth_left` is how
/// many containers may be open at once inside it (0: scalars only).
pub(crate) fn skip(s: &[u8], start: usize, depth_left: u32) -> Option<usize> {
    debug_assert!(depth_left <= DEPTH_BITS);
    // Most values are scalars: no nesting to track.
    if !matches!(s.get(start), Some(b'{' | b'[')) {
        return scalar(s, start);
    }
    let mut nest = Nest { objects: 0, depth: 0, depth_max: depth_left.min(DEPTH_BITS) };
    let mut at = start;
    let mut want_value = true;
    // Bounded: every turn consumes at least one byte of `s`.
    loop {
        let before = at;
        if want_value {
            (at, want_value) = match *s.get(at)? {
                b'{' | b'[' => open(s, at, &mut nest)?,
                _ => (scalar(s, at)?, false),
            };
        } else if nest.depth == 0 {
            debug_assert!(at > start);
            debug_assert!(at <= s.len());
            return Some(at);
        } else {
            (at, want_value) = after_value(s, at, &mut nest)?;
        }
        debug_assert!(at > before || nest.depth == 0, "the scan always advances");
    }
}

/// One member of an object being walked.
#[derive(Debug, Clone)]
pub(crate) struct Member {
    /// The key's opening quote: where the member starts.
    pub start: usize,
    /// The key between its quotes, as written.
    pub key: Range<usize>,
    pub key_escaped: bool,
    /// Where the value starts.
    pub value: usize,
}

#[derive(Debug, Clone)]
pub(crate) enum Step {
    Member(Member),
    /// The object closed; the index after its `}`.
    End(usize),
}

/// A cursor over the members of one object. The caller scans each value and reports where it
/// ended with [`Members::keep`] or [`Members::remove`].
#[derive(Debug)]
pub(crate) struct Members<'a> {
    s: &'a [u8],
    at: usize,
    first: bool,
    /// The comma before the current member.
    comma: Option<usize>,
    /// A member before the current one was kept, so the comma before this one still stands.
    kept_any: bool,
}

impl<'a> Members<'a> {
    /// `s[at]` must be `{`.
    #[inline]
    pub(crate) fn open(s: &'a [u8], at: usize) -> Option<Self> {
        if s.get(at) != Some(&b'{') {
            return None;
        }
        Some(Self { s, at: at.checked_add(1)?, first: true, comma: None, kept_any: false })
    }

    #[inline]
    pub(crate) fn next(&mut self) -> Option<Step> {
        let s = self.s;
        let mut at = ws(s, self.at);
        let byte = *s.get(at)?;
        if byte == b'}' {
            return Some(Step::End(at.checked_add(1)?));
        }
        if self.first {
            self.first = false;
        } else {
            if byte != b',' {
                return None;
            }
            self.comma = Some(at);
            at = ws(s, at.checked_add(1)?);
        }
        let key = string(s, at)?;
        let colon = ws(s, key.end);
        if s.get(colon) != Some(&b':') {
            return None;
        }
        let value = ws(s, colon.checked_add(1)?);
        debug_assert!(value > at);
        self.at = value;
        Some(Step::Member(Member {
            start: at,
            key: at.checked_add(1)?..key.end.checked_sub(1)?,
            key_escaped: key.escaped,
            value,
        }))
    }

    /// The current member's value ended at `value_end` and the member stays.
    #[inline]
    pub(crate) fn keep(&mut self, value_end: usize) {
        debug_assert!(value_end > self.at);
        self.at = value_end;
        self.kept_any = true;
    }

    /// The current member's value ended at `value_end` and the member goes. Returns the bytes to
    /// cut so that what is left is still an object: the comma before it when an earlier member
    /// stays, else the member with the comma after it.
    #[inline]
    pub(crate) fn remove(&mut self, member: &Member, value_end: usize) -> Range<usize> {
        debug_assert!(value_end > member.value);
        self.at = value_end;
        if let (true, Some(comma)) = (self.kept_any, self.comma) {
            debug_assert!(comma < member.start);
            return comma..value_end;
        }
        let after = ws(self.s, value_end);
        let end =
            if self.s.get(after) == Some(&b',') { after.saturating_add(1) } else { value_end };
        debug_assert!(end >= value_end);
        member.start..end
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Item {
    /// An element starts here.
    At(usize),
    /// The array closed; the index after its `]`.
    End(usize),
}

/// A cursor over the elements of one array.
#[derive(Debug)]
pub(crate) struct Elements<'a> {
    s: &'a [u8],
    at: usize,
    first: bool,
}

impl<'a> Elements<'a> {
    /// `s[at]` must be `[`.
    #[inline]
    pub(crate) fn open(s: &'a [u8], at: usize) -> Option<Self> {
        if s.get(at) != Some(&b'[') {
            return None;
        }
        Some(Self { s, at: at.checked_add(1)?, first: true })
    }

    #[inline]
    pub(crate) fn next(&mut self) -> Option<Item> {
        let mut at = ws(self.s, self.at);
        let byte = *self.s.get(at)?;
        if byte == b']' {
            return Some(Item::End(at.checked_add(1)?));
        }
        if self.first {
            self.first = false;
        } else {
            if byte != b',' {
                return None;
            }
            at = ws(self.s, at.checked_add(1)?);
            // A comma must be followed by a value, never by the closing bracket.
            if self.s.get(at) == Some(&b']') {
                return None;
            }
        }
        debug_assert!(at >= self.at);
        self.at = at;
        Some(Item::At(at))
    }

    #[inline]
    pub(crate) fn advance(&mut self, element_end: usize) {
        debug_assert!(element_end > self.at);
        self.at = element_end;
    }
}

/// Decodes the string body `inner` (between the quotes, already validated by [`string`]) into
/// `buffer`. Returns the decoded length, or `None` when it does not fit: such a key is longer than
/// every key this crate knows, so it matches none of them.
pub(crate) fn decode(inner: &[u8], buffer: &mut [u8]) -> Option<usize> {
    let mut length: usize = 0;
    let mut at: usize = 0;
    while let Some(&byte) = inner.get(at) {
        if byte != b'\\' {
            *buffer.get_mut(length)? = byte;
            length = length.checked_add(1)?;
            at = at.checked_add(1)?;
            continue;
        }
        let (consumed, scalar) = escape(inner, at)?;
        let character = char::from_u32(scalar)?;
        let end = length.checked_add(character.len_utf8())?;
        character.encode_utf8(buffer.get_mut(length..end)?);
        length = end;
        at = at.checked_add(consumed)?;
    }
    debug_assert!(length <= buffer.len());
    debug_assert!(length <= inner.len(), "decoding never makes a string longer");
    Some(length)
}

/// The key of `member` as a parser reads it: escapes decoded. A key too long to matter comes back
/// as the full buffer, which no known key equals (they are all shorter).
#[inline]
pub(crate) fn key_name<'b>(s: &'b [u8], member: &Member, buffer: &'b mut KeyBuf) -> &'b [u8] {
    let inner = s.get(member.key.clone()).unwrap_or(&[]);
    if !member.key_escaped {
        debug_assert!(!inner.contains(&b'\\'));
        return inner;
    }
    match decode(inner, buffer) {
        Some(length) => buffer.get(..length).unwrap_or(&[]),
        None => {
            // Overflow: fill so that the length alone rules out every known key.
            buffer.fill(0);
            buffer.as_slice()
        }
    }
}

/// Whether the validated string body `inner` decodes to exactly `expected`.
pub(crate) fn text_equals(inner: &[u8], escaped: bool, expected: &[u8]) -> bool {
    if !escaped {
        return inner == expected;
    }
    let mut want = expected.iter();
    let mut at: usize = 0;
    let mut utf8 = [0u8; 4];
    while let Some(&byte) = inner.get(at) {
        if byte != b'\\' {
            if want.next() != Some(&byte) {
                return false;
            }
            at = at.saturating_add(1);
            continue;
        }
        let Some((consumed, scalar)) = escape(inner, at) else { return false };
        let Some(character) = char::from_u32(scalar) else { return false };
        for encoded in character.encode_utf8(&mut utf8).bytes() {
            if want.next() != Some(&encoded) {
                return false;
            }
        }
        debug_assert!(consumed >= 2);
        at = at.saturating_add(consumed);
    }
    want.next().is_none()
}

/// The characters of a validated string body, escapes decoded. Ends early on bytes that are not
/// a validated string body.
#[derive(Debug)]
pub(crate) struct Scalars<'a> {
    inner: &'a [u8],
    at: usize,
}

impl<'a> Scalars<'a> {
    pub(crate) fn new(inner: &'a [u8]) -> Self {
        Self { inner, at: 0 }
    }
}

impl Iterator for Scalars<'_> {
    type Item = char;
    fn next(&mut self) -> Option<char> {
        let byte = *self.inner.get(self.at)?;
        if byte == b'\\' {
            let (consumed, scalar) = escape(self.inner, self.at)?;
            self.at = self.at.checked_add(consumed)?;
            return char::from_u32(scalar);
        }
        if byte < 0x80 {
            self.at = self.at.checked_add(1)?;
            return Some(char::from(byte));
        }
        let width: usize = match byte {
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            _ => 4,
        };
        let end = self.at.checked_add(width)?;
        let text = std::str::from_utf8(self.inner.get(self.at..end)?).ok()?;
        debug_assert_eq!(text.chars().count(), 1);
        self.at = end;
        text.chars().next()
    }
}

/// Unicode scalar values in the decoded text of the validated string body `inner`.
pub(crate) fn char_count(inner: &[u8], escaped: bool) -> u32 {
    // In valid UTF-8 every character has exactly one byte that is not a continuation byte.
    let lead_bytes = inner.iter().filter(|&&byte| (byte & 0xC0) != 0x80).count();
    let mut count = u32::try_from(lead_bytes).unwrap_or(u32::MAX);
    if !escaped {
        return count;
    }
    let mut at: usize = 0;
    while let Some(found) = inner.get(at..).and_then(|rest| memchr::memchr(b'\\', rest)) {
        let backslash = at.saturating_add(found);
        let Some((consumed, _)) = escape(inner, backslash) else { break };
        debug_assert!(consumed == 2 || consumed == 6 || consumed == 12);
        // The escape's bytes were all counted above and stand for one character.
        let extra = u32::try_from(consumed.saturating_sub(1)).unwrap_or(0);
        count = count.saturating_sub(extra);
        at = backslash.saturating_add(consumed);
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn skips(text: &str) -> bool {
        skip(text.as_bytes(), 0, 64) == Some(text.len())
    }

    #[test]
    fn the_word_scan_stops_where_the_obvious_loop_stops() {
        // Every special byte at every position of strings of every length up to 80, with bytes
        // around it that look like borrows (0x21, 0x23, 0x5B, 0x5D, 0x1F + 1, 0x7F, 0x80, 0xFF).
        let obvious = |rest: &[u8]| {
            let at = rest.iter().position(|&b| b == b'"' || b == b'\\' || b < 0x20)?;
            if rest[at] >= 0x20 { Some(at) } else { None }
        };
        let fillers = [b'a', 0x21, 0x23, 0x5B, 0x5D, 0x20, 0x7F, 0x80, 0xFF, 0xA2, 0xDC];
        for length in 0..80usize {
            for (turn, &filler) in fillers.iter().enumerate() {
                let plain: Vec<u8> =
                    (0..length).map(|i| fillers[(i + turn) % fillers.len()]).collect();
                assert_eq!(string_stop(&plain), None, "no end in {plain:?}");
                for special in [b'"', b'\\', 0x00, 0x09, 0x1F] {
                    for at in 0..length {
                        let mut rest = plain.clone();
                        rest[at] = special;
                        assert_eq!(
                            string_stop(&rest),
                            obvious(&rest),
                            "{special:#x} at {at} of {length}"
                        );
                        if at + 1 < length {
                            rest[at + 1] = filler ^ 0x01;
                            assert_eq!(string_stop(&rest), obvious(&rest));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn valid_values_are_skipped_whole() {
        for text in [
            "0",
            "-0",
            "1e999",
            "-1.5E-7",
            "12345678901234567890123",
            "true",
            "false",
            "null",
            r#""""#,
            r#""a\"b\\""#,
            r#""\ud83d\ude00""#,
            "[]",
            "{}",
            "[ ]",
            "{ }",
            "[1,[2,[3]]]",
            r#"{"a":{"b":[1,{"c":null}]},"d":"x"}"#,
            "[1 , 2\n,\t3\r]",
            r#"{"a" : 1 , "b" : 2}"#,
        ] {
            assert!(skips(text), "{text}");
        }
    }

    #[test]
    fn invalid_values_are_refused() {
        for text in [
            "",
            "01",
            "-",
            "1.",
            ".5",
            "1e",
            "+1",
            "NaN",
            "Infinity",
            "tru",
            "nul",
            "'a'",
            "\"a",
            "\"a\\x\"",
            "\"\\ud800\"",
            "\"\\udc00\"",
            "\"\\ud800\\u0041\"",
            "\"\\u12\"",
            "\"a\tb\"",
            "\"a\u{0}b\"",
            "[1,]",
            "[,1]",
            "[1 2]",
            "{\"a\" 1}",
            "{\"a\":1,}",
            "{,}",
            "{1:2}",
            "{\"a\":}",
            "[",
            "{",
            "[}",
            "{]",
            "/* c */1",
            "// c\n1",
            "[1]]",
        ] {
            assert!(!skips(text), "{text}");
        }
    }

    #[test]
    fn nesting_is_bounded_without_recursion() {
        let nested = |levels: usize| format!("{}1{}", "[".repeat(levels), "]".repeat(levels));
        assert!(skip(nested(64).as_bytes(), 0, 64).is_some());
        assert!(skip(nested(65).as_bytes(), 0, 64).is_none());
        assert!(skip(nested(3).as_bytes(), 0, 2).is_none());
        assert!(skip(b"1", 0, 0).is_some());
        assert!(skip(b"[]", 0, 0).is_none());
        let mixed = format!("{}{}", "{\"a\":[".repeat(32), "]}".repeat(32));
        assert!(skip(mixed.as_bytes(), 0, 64).is_some());
        assert!(skip(mixed.as_bytes(), 0, 63).is_none());
        // 100,000 levels: refused at level 65, no stack involved.
        assert!(skip("[".repeat(100_000).as_bytes(), 0, 64).is_none());
    }

    #[test]
    fn counts_are_plain_integers_only() {
        assert_eq!(count(b"0", 0), Some(0));
        assert_eq!(count(b"18446744073709551615", 0), Some(u64::MAX));
        for text in ["18446744073709551616", "-1", "-0", "1.0", "1e2", "\"5\"", "null", "[1]"] {
            assert_eq!(count(text.as_bytes(), 0), None, "{text}");
        }
    }

    #[test]
    fn escaped_keys_decode_to_what_a_parser_reads() {
        let body = br#"{"\u006dodel":1,"a\"b":2,"\ud83d\ude00":3}"#;
        let mut members = Members::open(body, 0).unwrap();
        let mut names = Vec::new();
        loop {
            match members.next().unwrap() {
                Step::End(after) => {
                    assert_eq!(after, body.len());
                    break;
                }
                Step::Member(member) => {
                    let mut buffer = [0u8; KEY_BYTES_MAX];
                    names.push(key_name(body, &member, &mut buffer).to_vec());
                    let end = skip(body, member.value, 4).unwrap();
                    members.keep(end);
                }
            }
        }
        assert_eq!(names, [b"model".to_vec(), b"a\"b".to_vec(), "\u{1F600}".as_bytes().to_vec()]);
    }

    #[test]
    fn a_key_too_long_to_matter_matches_nothing() {
        let long = format!(r#"{{"\u006dodel{}":1}}"#, "x".repeat(200));
        let mut members = Members::open(long.as_bytes(), 0).unwrap();
        let Step::Member(member) = members.next().unwrap() else { panic!("a member") };
        let mut buffer = [0u8; KEY_BYTES_MAX];
        let name = key_name(long.as_bytes(), &member, &mut buffer);
        assert_eq!(name.len(), KEY_BYTES_MAX);
        assert_ne!(name, b"model");
    }

    #[test]
    fn text_comparison_and_length_decode_escapes() {
        assert!(text_equals(br"accounts\/x", true, b"accounts/x"));
        assert!(text_equals(br"\u0061\ud83d\ude00", true, "a\u{1F600}".as_bytes()));
        assert!(!text_equals(br"\u0061", true, b"ab"));
        assert!(!text_equals(br"ab", false, b"a"));
        assert_eq!(char_count("h\u{e9}llo".as_bytes(), false), 5);
        assert_eq!(char_count(br"a\n\u00e9\ud83d\ude00\\", true), 5);
        assert_eq!(char_count(b"", false), 0);
    }

    #[test]
    fn removing_members_leaves_an_object() {
        fn without(body: &str, gone: &[&str]) -> String {
            let s = body.as_bytes();
            let mut members = Members::open(s, 0).unwrap();
            let (mut out, mut last) = (Vec::new(), 0);
            loop {
                match members.next().unwrap() {
                    Step::End(_) => break,
                    Step::Member(member) => {
                        let end = skip(s, member.value, 8).unwrap();
                        let key = std::str::from_utf8(&s[member.key.clone()]).unwrap();
                        if gone.contains(&key) {
                            let cut = members.remove(&member, end);
                            out.extend_from_slice(&s[last..cut.start]);
                            last = cut.end;
                        } else {
                            members.keep(end);
                        }
                    }
                }
            }
            out.extend_from_slice(&s[last..]);
            String::from_utf8(out).unwrap()
        }
        let body = r#"{"a":1,"b":2,"c":3}"#;
        assert_eq!(without(body, &["a"]), r#"{"b":2,"c":3}"#);
        assert_eq!(without(body, &["b"]), r#"{"a":1,"c":3}"#);
        assert_eq!(without(body, &["c"]), r#"{"a":1,"b":2}"#);
        assert_eq!(without(body, &["a", "b"]), r#"{"c":3}"#);
        assert_eq!(without(body, &["b", "c"]), r#"{"a":1}"#);
        assert_eq!(without(body, &["a", "c"]), r#"{"b":2}"#);
        assert_eq!(without(body, &["a", "b", "c"]), "{}");
        // v1's regexes: a space after a removed leading member's comma stays.
        assert_eq!(without(r#"{"a": 1.5e-4, "b":1}"#, &["a"]), r#"{ "b":1}"#);
        assert_eq!(without(r#"{"b":1 , "a":2}"#, &["a"]), r#"{"b":1 }"#);
    }
}
