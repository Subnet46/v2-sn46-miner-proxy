//! Server-sent events: bytes in, in any chunking; whole events out.
//!
//! Follows the WHATWG event-stream rules: a line ends at LF, CRLF or a bare CR; a blank line ends
//! an event; `data:` lines are joined with LF; a line starting with a colon is a comment; one
//! leading byte-order mark is dropped. Nothing is copied when a chunk holds whole events
//! (experiment M2): only an event split across chunks goes through the carry buffer.
//!
//! Every limit is on bytes held, never on bytes seen: a stream of any length passes, an event
//! larger than the limit fails the stream ([`SplitError::EventTooLarge`]) because half an event
//! cannot be classified, cleaned or forwarded.

use std::ops::Range;

use memchr::{memchr, memchr2};

/// Largest event accepted unless the caller states another limit. The largest honest event is a
/// whole answer in one event: `OutputLimit::MAX` (65,536) tokens, at most about 16 bytes each
/// when every character is a `\uXXXX` escape, three times over where a provider repeats the text
/// (`reasoning_content`, `reasoning`, `reasoning_details`): 3 MiB. Recorded streams are 230 to 420
/// bytes per event.
pub const EVENT_BYTES_MAX: usize = 4 * 1024 * 1024;

sn46_types::static_check!(
    EVENT_BYTES_MAX >= 3 * 16 * 65_536,
    "a whole answer in one event, escaped and repeated three times, fits"
);

const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// The stream cannot be split any further. Sticky: every later call returns it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SplitError {
    /// An event (or one line, or lines that never reach a blank line) grew past the limit.
    #[error("an event larger than the limit")]
    EventTooLarge,
}

/// What the lines of one block were, by count. Saturating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Lines {
    /// `data` lines.
    pub data: u32,
    /// Lines starting with a colon.
    pub comments: u32,
    /// Every other line: `event:`, `id:`, `retry:` and names nobody defined.
    pub fields: u32,
}

/// Where an event's bytes live.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// In the chunk given to [`Splitter::feed`], at this offset: `chunk.slice(at..at + raw.len())`
    /// hands it on without a copy.
    Chunk { at: usize },
    /// In the carry buffer: the event arrived split across chunks.
    Carried,
}

/// One block of the stream: everything up to and including a blank line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event<'a> {
    /// The block as received, blank line included.
    pub raw: &'a [u8],
    /// The `data` lines joined with LF; `None` for a block without one (comments, other fields,
    /// a second blank line).
    pub data: Option<&'a [u8]>,
    /// Where `data` sits in `raw`, when the block has exactly one data line: an edit of the data
    /// can then be made in place.
    pub data_span: Option<Range<usize>>,
    pub lines: Lines,
    pub origin: Origin,
    /// Bytes of `raw` that came from the stream. Less than `raw.len()` only for the last event of
    /// a stream that ended without its blank line, which [`Splitter::finish`] completes.
    pub received_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Data {
    #[default]
    None,
    /// One data line: where its value is in the buffer.
    One { start: usize, end: usize },
    /// Several data lines, joined in the scratch buffer.
    Joined,
}

/// The open event in the buffer being scanned. Positions are offsets into that buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Scan {
    /// Where the unfinished line starts.
    line_start: usize,
    /// Where the search for the line's end resumes: never before `line_start`, so a long line
    /// fed in small chunks is searched once, not once per chunk.
    scan_from: usize,
    data: Data,
    lines: Lines,
}

impl Scan {
    fn rebased(self, used: usize) -> Self {
        debug_assert!(self.line_start >= used);
        debug_assert!(self.scan_from >= self.line_start);
        let data = match self.data {
            Data::One { start, end } => {
                Data::One { start: start.saturating_sub(used), end: end.saturating_sub(used) }
            }
            other => other,
        };
        Self {
            line_start: self.line_start.saturating_sub(used),
            scan_from: self.scan_from.saturating_sub(used),
            data,
            lines: self.lines,
        }
    }
}

/// How one pass over a buffer is run.
#[derive(Debug, Clone, Copy)]
struct Pass {
    /// Largest event, in bytes.
    limit: usize,
    /// The stream is over: a CR in the last position is a whole line end.
    at_end: bool,
    /// Offset of the buffer in the caller's chunk, or `None` for the carry buffer.
    chunk_at: Option<usize>,
    /// Bytes at the end of the buffer that `finish` added.
    added_len: usize,
}

/// Where the line ending at `terminator` hands over to the next line, or `None` when that cannot
/// be known yet (a CR in the last position may be half of a CRLF).
#[inline]
fn line_next(buffer: &[u8], terminator: usize, at_end: bool) -> Option<usize> {
    let after = terminator.saturating_add(1);
    if buffer.get(terminator) == Some(&b'\n') {
        return Some(after);
    }
    debug_assert_eq!(buffer.get(terminator), Some(&b'\r'));
    match buffer.get(after) {
        Some(b'\n') => Some(after.saturating_add(1)),
        Some(_) => Some(after),
        None if at_end => Some(after),
        None => None,
    }
}

/// Records one non-blank line of the open event.
#[inline]
fn field(buffer: &[u8], line: Range<usize>, scan: &mut Scan, scratch: &mut Vec<u8>) {
    debug_assert!(line.start < line.end);
    let text = buffer.get(line.clone()).unwrap_or(&[]);
    if text.first() == Some(&b':') {
        scan.lines.comments = scan.lines.comments.saturating_add(1);
        return;
    }
    let (name, value_at) = match memchr(b':', text) {
        Some(colon) => {
            let space = usize::from(text.get(colon.saturating_add(1)) == Some(&b' '));
            (text.get(..colon).unwrap_or(&[]), colon.saturating_add(1).saturating_add(space))
        }
        None => (text, text.len()),
    };
    if name != b"data" {
        scan.lines.fields = scan.lines.fields.saturating_add(1);
        return;
    }
    scan.lines.data = scan.lines.data.saturating_add(1);
    let start = line.start.saturating_add(value_at);
    debug_assert!(start <= line.end);
    let value = buffer.get(start..line.end).unwrap_or(&[]);
    match scan.data {
        Data::None => scan.data = Data::One { start, end: line.end },
        Data::One { start: first_start, end: first_end } => {
            scratch.clear();
            scratch.extend_from_slice(buffer.get(first_start..first_end).unwrap_or(&[]));
            scratch.push(b'\n');
            scratch.extend_from_slice(value);
            scan.data = Data::Joined;
        }
        Data::Joined => {
            scratch.push(b'\n');
            scratch.extend_from_slice(value);
        }
    }
}

/// A block that just ended: where it is and what its lines were.
#[derive(Debug)]
struct Block<'a> {
    buffer: &'a [u8],
    range: Range<usize>,
    scan: &'a Scan,
    /// The joined data, when the block has several data lines.
    scratch: &'a [u8],
}

/// Hands a block to the caller.
#[inline]
fn emit(block: Block<'_>, pass: Pass, on_event: &mut impl FnMut(Event<'_>)) {
    let Block { buffer, range: block, scan, scratch } = block;
    let raw = buffer.get(block.clone()).unwrap_or(&[]);
    debug_assert!(!raw.is_empty());
    debug_assert!(raw.len() >= pass.added_len);
    let (data, data_span) = match scan.data {
        Data::None => (None, None),
        Data::One { start, end } => {
            debug_assert!(start >= block.start);
            debug_assert!(end <= block.end);
            let span = start.saturating_sub(block.start)..end.saturating_sub(block.start);
            (raw.get(span.clone()), Some(span))
        }
        Data::Joined => (Some(scratch), None),
    };
    let origin = match pass.chunk_at {
        Some(base) => Origin::Chunk { at: base.saturating_add(block.start) },
        None => Origin::Carried,
    };
    let received_len = raw.len().saturating_sub(pass.added_len);
    on_event(Event { raw, data, data_span, lines: scan.lines, origin, received_len });
}

/// Scans `buffer` from where `scan` left off, emitting every block that ends in it. Returns how
/// many bytes from the start of the buffer are done with; the rest is the open event.
fn process(
    buffer: &[u8],
    scan: &mut Scan,
    scratch: &mut Vec<u8>,
    pass: Pass,
    on_event: &mut impl FnMut(Event<'_>),
) -> Result<usize, SplitError> {
    debug_assert!(scan.scan_from >= scan.line_start);
    debug_assert!(scan.scan_from <= buffer.len());
    let mut block_start: usize = 0;
    // Bounded by the buffer: every turn moves `scan_from` past one line end.
    loop {
        let rest = buffer.get(scan.scan_from..).unwrap_or(&[]);
        let Some(found) = memchr2(b'\n', b'\r', rest) else {
            scan.scan_from = buffer.len();
            break;
        };
        let terminator = scan.scan_from.saturating_add(found);
        let Some(next) = line_next(buffer, terminator, pass.at_end) else {
            scan.scan_from = terminator;
            break;
        };
        let line = scan.line_start..terminator;
        scan.line_start = next;
        scan.scan_from = next;
        if line.start < line.end {
            field(buffer, line, scan, scratch);
            continue;
        }
        if next.saturating_sub(block_start).saturating_sub(pass.added_len) > pass.limit {
            return Err(SplitError::EventTooLarge);
        }
        emit(Block { buffer, range: block_start..next, scan, scratch }, pass, on_event);
        scan.data = Data::None;
        scan.lines = Lines::default();
        block_start = next;
    }
    if buffer.len().saturating_sub(block_start).saturating_sub(pass.added_len) > pass.limit {
        return Err(SplitError::EventTooLarge);
    }
    debug_assert!(block_start <= scan.line_start);
    Ok(block_start)
}

/// How much of a leading byte-order mark has been seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bom {
    /// This many of its three bytes matched so far and were held back.
    Matching(u8),
    /// Decided: dropped, or never there.
    Done,
}

/// The incremental splitter. One per stream; [`Splitter::reset`] makes it ready for the next
/// stream and keeps its buffers.
#[derive(Debug)]
pub struct Splitter {
    limit: usize,
    /// The open event, when it started in an earlier chunk. Never longer than `limit + 2`.
    pending: Vec<u8>,
    scan: Scan,
    /// The joined data of an event with several data lines.
    scratch: Vec<u8>,
    bom: Bom,
    failed: bool,
}

impl Default for Splitter {
    fn default() -> Self {
        Self::new(EVENT_BYTES_MAX)
    }
}

impl Splitter {
    /// A splitter that fails the stream at an event larger than `event_bytes_max`.
    pub fn new(event_bytes_max: usize) -> Self {
        debug_assert!(event_bytes_max >= 1);
        Self {
            limit: event_bytes_max.max(1),
            pending: Vec::new(),
            scan: Scan::default(),
            scratch: Vec::new(),
            bom: Bom::Matching(0),
            failed: false,
        }
    }

    /// Ready for a new stream. Buffers keep their capacity.
    pub fn reset(&mut self) {
        self.pending.clear();
        self.scratch.clear();
        self.scan = Scan::default();
        self.bom = Bom::Matching(0);
        self.failed = false;
        self.debug_check();
    }

    /// The stream broke: what is held is half an event and is dropped.
    pub fn discard(&mut self) {
        self.pending.clear();
        self.scan = Scan::default();
        self.bom = Bom::Done;
        self.debug_check();
    }

    /// Bytes of an unfinished event held back.
    pub fn held_len(&self) -> usize {
        self.pending.len()
    }

    /// The invariants between calls.
    pub fn debug_check(&self) {
        debug_assert!(self.limit >= 1);
        debug_assert!(self.pending.len() <= self.limit.saturating_add(2));
        debug_assert!(self.scan.line_start <= self.scan.scan_from);
        debug_assert!(self.scan.scan_from <= self.pending.len());
        if self.pending.is_empty() {
            debug_assert_eq!(self.scan, Scan::default(), "no open event without bytes");
        }
        if self.failed {
            debug_assert!(self.pending.is_empty());
        }
    }

    fn fail(&mut self) -> SplitError {
        self.pending = Vec::new();
        self.scratch = Vec::new();
        self.scan = Scan::default();
        self.failed = true;
        SplitError::EventTooLarge
    }

    /// Drops a leading byte-order mark, however it is split across chunks. Returns the rest of
    /// the chunk.
    fn skip_bom<'c>(&mut self, chunk: &'c [u8]) -> &'c [u8] {
        let mut rest = chunk;
        while let Bom::Matching(matched) = self.bom {
            let Some((&byte, tail)) = rest.split_first() else { break };
            if BOM.get(usize::from(matched)) == Some(&byte) {
                rest = tail;
                let now = matched.saturating_add(1);
                self.bom =
                    if usize::from(now) == BOM.len() { Bom::Done } else { Bom::Matching(now) };
            } else {
                self.release_bom_prefix();
            }
        }
        rest
    }

    /// Bytes held back as a possible byte-order mark turned out to be ordinary bytes.
    fn release_bom_prefix(&mut self) {
        if let Bom::Matching(matched) = self.bom {
            debug_assert!(self.pending.is_empty());
            self.pending.extend_from_slice(BOM.get(..usize::from(matched)).unwrap_or(&[]));
            self.scan.scan_from = self.pending.len();
        }
        self.bom = Bom::Done;
    }

    /// Scans the carry buffer and drops what is done with.
    fn process_pending(
        &mut self,
        at_end: bool,
        added_len: usize,
        on_event: &mut impl FnMut(Event<'_>),
    ) -> Result<(), SplitError> {
        let pass = Pass { limit: self.limit, at_end, chunk_at: None, added_len };
        let mut scan = self.scan;
        match process(&self.pending, &mut scan, &mut self.scratch, pass, on_event) {
            Ok(used) => {
                debug_assert!(used <= self.pending.len());
                self.pending.drain(..used);
                self.scan = scan.rebased(used);
                Ok(())
            }
            Err(_) => Err(self.fail()),
        }
    }

    /// Feeds bytes; `on_event` gets every block they complete, in order. Any chunking of the same
    /// bytes gives the same blocks. An event that ends in a bare CR is held until the next byte
    /// shows whether an LF belongs to it.
    pub fn feed(
        &mut self,
        chunk: &[u8],
        mut on_event: impl FnMut(Event<'_>),
    ) -> Result<(), SplitError> {
        if self.failed {
            return Err(SplitError::EventTooLarge);
        }
        let mut rest = self.skip_bom(chunk);
        // The open event is completed one line at a time, so that only it is copied: the rest of
        // the chunk is scanned in place. Bounded: every turn takes at least one byte of `rest`.
        while !self.pending.is_empty() && !rest.is_empty() {
            let line_len =
                memchr2(b'\n', b'\r', rest).map_or(rest.len(), |at| at.saturating_add(1));
            let room = self.limit.saturating_add(2).saturating_sub(self.pending.len()).max(1);
            let (head, tail) = rest.split_at_checked(line_len.min(room)).unwrap_or((rest, &[]));
            debug_assert!(!head.is_empty());
            self.pending.extend_from_slice(head);
            rest = tail;
            self.process_pending(false, 0, &mut on_event)?;
        }
        if rest.is_empty() {
            self.debug_check();
            return Ok(());
        }
        debug_assert!(self.pending.is_empty());
        let chunk_at = chunk.len().saturating_sub(rest.len());
        let pass =
            Pass { limit: self.limit, at_end: false, chunk_at: Some(chunk_at), added_len: 0 };
        let mut scan = Scan::default();
        match process(rest, &mut scan, &mut self.scratch, pass, &mut on_event) {
            Ok(used) => {
                self.pending.extend_from_slice(rest.get(used..).unwrap_or(&[]));
                self.scan = scan.rebased(used);
            }
            Err(_) => return Err(self.fail()),
        }
        self.debug_check();
        Ok(())
    }

    /// The stream ended cleanly. An event still open is completed with the line ends it lacks and
    /// handed over with `received_len < raw.len()`: the caller decides whether a tail without its
    /// blank line counts (see `corner-cases-wire.md`). After a broken stream call
    /// [`Splitter::discard`] instead.
    pub fn finish(&mut self, mut on_event: impl FnMut(Event<'_>)) -> Result<(), SplitError> {
        if self.failed {
            return Err(SplitError::EventTooLarge);
        }
        self.release_bom_prefix();
        if self.pending.is_empty() {
            return Ok(());
        }
        let length = self.pending.len();
        let added: &[u8] = if self.pending.last() == Some(&b'\r') {
            debug_assert_eq!(self.scan.scan_from, length.saturating_sub(1));
            // The CR ends a line. If that line is blank the event is whole as it stands; if not,
            // an LF makes the CR a CRLF and a second LF is the blank line.
            if self.scan.line_start == self.scan.scan_from { b"" } else { b"\n\n" }
        } else if self.scan.line_start < length {
            b"\n\n"
        } else {
            b"\n"
        };
        self.pending.extend_from_slice(added);
        self.process_pending(true, added.len(), &mut on_event)?;
        debug_assert!(self.pending.is_empty(), "the completed tail is one whole block");
        self.pending.clear();
        self.scan = Scan::default();
        self.debug_check();
        Ok(())
    }
}
