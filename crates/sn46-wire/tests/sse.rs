//! The splitter's corner cases, one named test each. The table in
//! `campaigns/v2-prototype-20261126/corner-cases-wire.md` points here.

use sn46_wire::sse::{EVENT_BYTES_MAX, Event, Lines, Origin, SplitError, Splitter};

/// A block as owned values, so that runs can be compared.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Block {
    raw: Vec<u8>,
    data: Option<Vec<u8>>,
    lines: Lines,
    received_len: usize,
}

fn owned(event: &Event<'_>) -> Block {
    Block {
        raw: event.raw.to_vec(),
        data: event.data.map(<[u8]>::to_vec),
        lines: event.lines,
        received_len: event.received_len,
    }
}

/// Feeds the chunks and ends the stream cleanly.
fn run(chunks: &[&[u8]], limit: usize) -> (Vec<Block>, Result<(), SplitError>) {
    let mut splitter = Splitter::new(limit);
    let mut blocks = Vec::new();
    for chunk in chunks {
        if let Err(error) = splitter.feed(chunk, |event| blocks.push(owned(&event))) {
            return (blocks, Err(error));
        }
        splitter.debug_check();
    }
    let end = splitter.finish(|event| blocks.push(owned(&event)));
    (blocks, end)
}

fn datas(stream: &[u8]) -> Vec<Option<String>> {
    let (blocks, end) = run(&[stream], EVENT_BYTES_MAX);
    assert_eq!(end, Ok(()));
    blocks.into_iter().map(|b| b.data.map(|d| String::from_utf8(d).unwrap())).collect()
}

fn some(text: &str) -> Option<String> {
    Some(text.to_owned())
}

/// Every chunking in sizes 1 to 9 and every two-way split gives what one chunk gives.
fn assert_chunk_invariant(stream: &[u8], limit: usize) -> (Vec<Block>, Result<(), SplitError>) {
    let whole = run(&[stream], limit);
    for size in 1..=9 {
        let chunks: Vec<&[u8]> = stream.chunks(size).collect();
        assert_eq!(run(&chunks, limit), whole, "chunks of {size}");
    }
    for at in 0..=stream.len() {
        assert_eq!(run(&[&stream[..at], &stream[at..]], limit), whole, "split at {at}");
    }
    whole
}

#[test]
fn lf_crlf_and_bare_cr_all_end_lines() {
    for end in ["\n", "\r\n", "\r"] {
        let stream = format!("data: a{end}{end}data: b{end}data: c{end}{end}");
        let (blocks, result) = assert_chunk_invariant(stream.as_bytes(), 1 << 10);
        assert_eq!(result, Ok(()));
        let data: Vec<_> = blocks.iter().map(|b| b.data.clone().unwrap()).collect();
        assert_eq!(data, [b"a".to_vec(), b"b\nc".to_vec()], "{end:?}");
        let raw: Vec<u8> = blocks.iter().flat_map(|b| b.raw.clone()).collect();
        assert_eq!(raw, stream.as_bytes(), "the blocks are the stream");
    }
}

#[test]
fn mixed_line_ends_in_one_stream() {
    let stream = b"data: a\r\n\ndata: b\r\rdata: c\n\r\ndata: d\n\n";
    let (blocks, _) = assert_chunk_invariant(stream, 1 << 10);
    let data: Vec<_> = blocks.iter().map(|b| b.data.clone().unwrap()).collect();
    assert_eq!(data, [b"a".to_vec(), b"b".to_vec(), b"c".to_vec(), b"d".to_vec()]);
}

#[test]
fn a_cr_at_a_chunk_end_waits_for_its_lf() {
    // The CRLF is split across chunks: one line end, not two.
    let (blocks, _) = run(&[b"data: a\r", b"\n\r", b"\ndata: b\r\n\r\n"], 1 << 10);
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].raw, b"data: a\r\n\r\n");
    assert_eq!(blocks[1].raw, b"data: b\r\n\r\n");
}

#[test]
fn an_event_ended_by_a_bare_cr_is_held_until_the_next_byte() {
    let mut splitter = Splitter::new(1 << 10);
    let mut seen = Vec::new();
    splitter.feed(b"data: a\r\r", |event| seen.push(owned(&event))).unwrap();
    assert!(seen.is_empty(), "an LF may still belong to the blank line");
    assert_eq!(splitter.held_len(), 9);
    splitter.feed(b"d", |event| seen.push(owned(&event))).unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].raw, b"data: a\r\r");
    // At the end of the stream it is whole as it stands: nothing is added.
    let (blocks, _) = run(&[b"data: a\r\r"], 1 << 10);
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].received_len, blocks[0].raw.len());
}

#[test]
fn comments_and_other_fields_are_counted_not_data() {
    let stream = b": keep-alive\n\nevent: message\nid: 7\nretry: 100\nfoo\ndata: x\n: c\n\n";
    let (blocks, _) = assert_chunk_invariant(stream, 1 << 10);
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].data, None);
    assert_eq!(blocks[0].lines, Lines { data: 0, comments: 1, fields: 0 });
    assert_eq!(blocks[1].data.as_deref(), Some(&b"x"[..]));
    assert_eq!(blocks[1].lines, Lines { data: 1, comments: 1, fields: 4 });
}

#[test]
fn data_field_spellings() {
    // One leading space is dropped, a second one is data; no colon is an empty value; the name
    // is case-sensitive and exact.
    assert_eq!(datas(b"data:x\n\n"), [some("x")]);
    assert_eq!(datas(b"data: x\n\n"), [some("x")]);
    assert_eq!(datas(b"data:  x\n\n"), [some(" x")]);
    assert_eq!(datas(b"data\n\n"), [some("")]);
    assert_eq!(datas(b"data:\n\n"), [some("")]);
    assert_eq!(datas(b"Data: x\n\n"), [None]);
    assert_eq!(datas(b" data: x\n\n"), [None]);
    assert_eq!(datas(b"data : x\n\n"), [None]);
    assert_eq!(datas(b"datax: x\n\n"), [None]);
    assert_eq!(datas(b"data: a: b\n\n"), [some("a: b")]);
}

#[test]
fn multi_line_data_is_joined_with_lf() {
    assert_eq!(datas(b"data: {\"a\":\ndata: 1}\n\n"), [some("{\"a\":\n1}")]);
    assert_eq!(datas(b"data\ndata\n\n"), [some("\n")]);
    assert_eq!(datas(b"data: a\r\ndata\r\ndata: c\r\n\r\n"), [some("a\n\nc")]);
    // The joined data of one event does not leak into the next.
    assert_eq!(datas(b"data: a\ndata: b\n\ndata: c\n\n"), [some("a\nb"), some("c")]);
}

#[test]
fn consecutive_blank_lines_are_empty_blocks() {
    let (blocks, _) = assert_chunk_invariant(b"\n\ndata: x\n\n\n", 1 << 10);
    let raws: Vec<_> = blocks.iter().map(|b| b.raw.clone()).collect();
    assert_eq!(raws, [b"\n".to_vec(), b"\n".to_vec(), b"data: x\n\n".to_vec(), b"\n".to_vec()]);
    assert!(blocks[0].data.is_none() && blocks[3].data.is_none());
}

#[test]
fn a_leading_byte_order_mark_is_dropped_however_it_is_cut() {
    let stream = b"\xEF\xBB\xBFdata: x\n\n\xEF\xBB\xBFdata: y\n\n";
    let (blocks, _) = assert_chunk_invariant(stream, 1 << 10);
    assert_eq!(blocks[0].raw, b"data: x\n\n", "not part of the first event");
    assert_eq!(blocks[0].data.as_deref(), Some(&b"x"[..]));
    // Only the first one: a later mark is part of a field name nobody knows.
    assert_eq!(blocks[1].data, None);
    assert_eq!(blocks[1].lines.fields, 1);
}

#[test]
fn a_partial_byte_order_mark_is_ordinary_bytes() {
    for stream in [&b"\xEF\xBBdata: x\n\n"[..], b"\xEFdata: x\n\n", b"\xEF\xBB", b"\xEF"] {
        let (blocks, result) = assert_chunk_invariant(stream, 1 << 10);
        assert_eq!(result, Ok(()));
        assert_eq!(blocks.len(), 1);
        assert_eq!(&blocks[0].raw[..blocks[0].received_len], stream);
        assert_eq!(blocks[0].data, None);
    }
    assert_eq!(run(&[b"\xEF\xBB\xBF"], 1 << 10).0, []);
}

#[test]
fn nul_bytes_pass_through() {
    let (blocks, _) = assert_chunk_invariant(b"data: a\0b\n\n\0\n\n", 1 << 10);
    assert_eq!(blocks[0].data.as_deref(), Some(&b"a\0b"[..]));
    assert_eq!(blocks[1].data, None);
}

#[test]
fn a_multi_byte_character_split_across_chunks_arrives_whole() {
    let stream = "data: {\"t\":\"\u{1F600}\u{e9}\"}\n\n".as_bytes();
    let (blocks, _) = assert_chunk_invariant(stream, 1 << 10);
    assert_eq!(blocks.len(), 1);
    assert!(std::str::from_utf8(blocks[0].data.as_deref().unwrap()).is_ok());
}

#[test]
fn invalid_utf8_is_not_the_splitters_business() {
    let (blocks, _) = assert_chunk_invariant(b"data: \xff\xfe\n\n", 1 << 10);
    assert_eq!(blocks[0].data.as_deref(), Some(&b"\xff\xfe"[..]));
}

#[test]
fn a_stream_that_ends_mid_event_hands_over_a_completed_tail() {
    // An open line: two line ends are added.
    let (blocks, result) = assert_chunk_invariant(b"data: a\n\ndata: [DONE]", 1 << 10);
    assert_eq!(result, Ok(()));
    assert_eq!(blocks[1].raw, b"data: [DONE]\n\n");
    assert_eq!(blocks[1].received_len, 12);
    assert_eq!(blocks[1].data.as_deref(), Some(&b"[DONE]"[..]));
    // A closed line without its blank line: one is added.
    let (blocks, _) = assert_chunk_invariant(b"data: [DONE]\n", 1 << 10);
    assert_eq!((blocks[0].raw.as_slice(), blocks[0].received_len), (&b"data: [DONE]\n\n"[..], 13));
    let (blocks, _) = assert_chunk_invariant(b"data: [DONE]\r\n", 1 << 10);
    assert_eq!(blocks[0].raw, b"data: [DONE]\r\n\n");
}

#[test]
fn a_tail_that_ends_in_cr_gets_two_lfs_not_one() {
    // One LF would only turn the CR into a CRLF and leave the event open for the next reader.
    let (blocks, _) = assert_chunk_invariant(b"data: x\r", 1 << 10);
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].raw, b"data: x\r\n\n");
    assert_eq!(blocks[0].received_len, 8);
    assert_eq!(blocks[0].data.as_deref(), Some(&b"x"[..]));
    // And what was written reads back as one whole event.
    let (again, _) = run(&[&blocks[0].raw], 1 << 10);
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].received_len, again[0].raw.len());
}

#[test]
fn an_empty_stream_has_no_blocks() {
    assert_eq!(run(&[], 1 << 10), (vec![], Ok(())));
    assert_eq!(run(&[b"", b""], 1 << 10), (vec![], Ok(())));
}

#[test]
fn a_broken_stream_drops_the_half_event() {
    let mut splitter = Splitter::new(1 << 10);
    splitter.feed(b"data: a\n\ndata: {\"half", |_| {}).unwrap();
    assert!(splitter.held_len() > 0);
    splitter.discard();
    assert_eq!(splitter.held_len(), 0);
    splitter.finish(|_| panic!("nothing is left")).unwrap();
}

#[test]
fn an_event_at_the_limit_passes_and_one_byte_more_fails_the_stream() {
    let limit = 64;
    let fits = format!("data: {}\n\n", "x".repeat(limit - 8));
    assert_eq!(fits.len(), limit);
    let (blocks, result) = assert_chunk_invariant(fits.as_bytes(), limit);
    assert_eq!((blocks.len(), result), (1, Ok(())));
    let over = format!("data: ok\n\ndata: {}\n\ndata: after\n\n", "x".repeat(limit - 7));
    let (blocks, result) = assert_chunk_invariant(over.as_bytes(), limit);
    assert_eq!(result, Err(SplitError::EventTooLarge));
    assert_eq!(blocks.len(), 1, "the events before it were handed over, none after");
}

#[test]
fn the_failure_is_sticky_and_frees_the_buffer() {
    let mut splitter = Splitter::new(16);
    assert_eq!(splitter.feed(&[b'x'; 40], |_| {}), Err(SplitError::EventTooLarge));
    assert_eq!(splitter.held_len(), 0);
    assert_eq!(
        splitter.feed(b"data: x\n\n", |_| panic!("no event")),
        Err(SplitError::EventTooLarge)
    );
    assert_eq!(splitter.finish(|_| panic!("no event")), Err(SplitError::EventTooLarge));
    splitter.reset();
    let mut count = 0;
    splitter.feed(b"data: x\n\n", |_| count += 1).unwrap();
    assert_eq!(count, 1, "a reset splitter serves the next stream");
}

#[test]
fn an_endless_stream_of_lines_without_a_blank_line_is_bounded() {
    let mut splitter = Splitter::new(4096);
    let mut failed_after = None;
    for round in 0..10_000 {
        if splitter.feed(b"data: {\"x\":1}\n", |_| panic!("no blank line, no event")).is_err() {
            failed_after = Some(round);
            break;
        }
        assert!(splitter.held_len() <= 4096 + 2);
    }
    assert_eq!(failed_after, Some(4096 / 14), "fails as soon as the open event passes the limit");
}

#[test]
fn a_single_line_of_100_mb_is_refused_without_buffering_it() {
    let line = vec![b'x'; 100 * 1024 * 1024];
    // In one piece: nothing is copied at all.
    let mut splitter = Splitter::default();
    assert_eq!(splitter.feed(&line, |_| {}), Err(SplitError::EventTooLarge));
    assert_eq!(splitter.held_len(), 0);
    // In 64 KiB reads: held bytes never pass the limit, and the stream fails at the limit.
    let mut splitter = Splitter::default();
    let mut fed = 0;
    for chunk in line.chunks(65_536) {
        if splitter.feed(chunk, |_| {}).is_err() {
            break;
        }
        fed += chunk.len();
        assert!(splitter.held_len() <= EVENT_BYTES_MAX + 2);
    }
    assert_eq!(fed, EVENT_BYTES_MAX, "refused with the first chunk past the limit");
}

#[test]
fn a_long_line_fed_byte_by_byte_is_searched_once() {
    // 1 MiB in one-byte chunks: quadratic rescanning would take minutes, linear takes none.
    let started = std::time::Instant::now();
    let mut splitter = Splitter::default();
    let mut events = 0;
    for _ in 0..(1 << 20) {
        splitter.feed(b"x", |_| events += 1).unwrap();
    }
    splitter.feed(b"\n\n", |_| events += 1).unwrap();
    assert_eq!(events, 1);
    assert!(started.elapsed().as_secs() < 20, "took {:?}", started.elapsed());
}

#[test]
fn events_in_the_chunk_are_borrowed_from_it() {
    let chunk = b"data: a\n\ndata: b\n\ndata: c";
    let mut splitter = Splitter::default();
    let mut origins = Vec::new();
    splitter
        .feed(chunk, |event| {
            let Origin::Chunk { at } = event.origin else { panic!("not carried") };
            assert_eq!(&chunk[at..at + event.raw.len()], event.raw);
            assert!(std::ptr::eq(event.raw.as_ptr(), chunk[at..].as_ptr()), "no copy");
            origins.push(at);
        })
        .unwrap();
    assert_eq!(origins, [0, 9]);
    // The event completed by the next chunk was carried; the one after it is borrowed again.
    let next = b"\n\ndata: d\n\n";
    let mut origins = Vec::new();
    splitter.feed(next, |event| origins.push(event.origin)).unwrap();
    assert_eq!(origins, [Origin::Carried, Origin::Chunk { at: 2 }]);
}

#[test]
fn the_data_span_points_into_the_block_for_one_data_line() {
    let mut splitter = Splitter::default();
    let mut spans = Vec::new();
    let stream = b"data:  {\"a\":1} \r\n\r\nid: 1\ndata: x\n\ndata: a\ndata: b\n\n";
    splitter
        .feed(stream, |event| {
            if let Some(span) = event.data_span.clone() {
                assert_eq!(&event.raw[span], event.data.unwrap());
            }
            spans.push(event.data_span.clone());
        })
        .unwrap();
    assert_eq!(spans, [Some(6..15), Some(12..13), None]);
}

#[test]
fn bytes_out_without_a_copy_when_the_event_lies_in_the_chunk() {
    let chunk = bytes::Bytes::from_static(b"data: a\n\ndata: b\n\n");
    let mut splitter = Splitter::default();
    let mut out = Vec::new();
    splitter
        .feed(&chunk, |event| out.push(sn46_wire::stream::event_bytes(&event, &chunk)))
        .unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out[1], &b"data: b\n\n"[..]);
    assert!(std::ptr::eq(out[1].as_ptr(), chunk[9..].as_ptr()), "a slice of the chunk");
}
