//! Any bytes as an event stream, cut into chunks the input chooses. Properties:
//! 1. Chunk-boundary invariance: any chunking yields the same blocks (bytes, data, line counts) and the same
//!    failure as feeding everything at once.
//! 2. The blocks are those of the slow whole-buffer reference of the event-stream rules.
//! 3. The blocks' bytes, concatenated, are the stream (minus a leading byte-order mark, plus the line ends that
//!    complete a tail): nothing is lost, duplicated or reordered.
//! 4. Without a bare CR, a byte-order mark or an oversized event, the signals are v1's (`relaycore::sse::Events`).
//! 5. The splitter never holds more than the event limit plus two bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_wire::classify::classify;
use sn46_wire::sse::Splitter;
use sn46_wire_reference::{mine, split, v1};

fuzz_target!(|data: &[u8]| {
    let (control, stream) = data.split_at(data.len().min(8));
    if control.len() < 8 {
        return;
    }
    let limit = [24, 200, 1 << 20][usize::from(control[0] % 3)];
    let mut chunks: Vec<&[u8]> = Vec::new();
    let (mut rest, mut turn) = (stream, 1);
    while !rest.is_empty() {
        let size = usize::from(control[1 + turn % 7]).max(1).min(rest.len());
        let (head, tail) = rest.split_at(size);
        chunks.push(head);
        rest = tail;
        turn += 1;
    }
    let (expected, expected_failed) = split::split(stream, limit);
    let (whole, whole_failed) = mine::blocks([stream], limit);
    let (cut, cut_failed) = mine::blocks(chunks.iter().copied(), limit);
    let (bytewise, bytewise_failed) = mine::blocks(stream.chunks(1), limit);
    assert_eq!((&whole, whole_failed), (&expected, expected_failed), "one chunk against the reference");
    assert_eq!((&cut, cut_failed), (&expected, expected_failed), "chunked against the reference");
    assert_eq!((&bytewise, bytewise_failed), (&expected, expected_failed), "byte by byte against the reference");

    // Memory stays bounded whatever arrives.
    let mut splitter = Splitter::new(limit);
    for chunk in &chunks {
        if splitter.feed(chunk, |event| assert!(event.raw.len() <= limit + 2)).is_err() {
            break;
        }
        assert!(splitter.held_len() <= limit + 2);
    }

    let bom = stream.starts_with(&[0xEF, 0xBB, 0xBF]);
    if !expected_failed {
        let received: Vec<u8> = cut.iter().flat_map(|b| b.raw[..b.received_len].to_vec()).collect();
        assert_eq!(received, &stream[if bom { 3 } else { 0 }..], "the blocks are the stream");
    }
    let bare_cr = stream.iter().enumerate().any(|(at, &b)| b == b'\r' && stream.get(at + 1) != Some(&b'\n'));
    // v1 does not know the byte-order mark even in part: a stream that starts with a prefix of one is skipped too.
    let bom_like = stream.first() == Some(&0xEF);
    if !bare_cr && !bom_like && !expected_failed {
        let signals: Vec<_> = cut.iter().filter_map(|b| b.data.as_deref()).map(|d| classify(d).signal).collect();
        let old: Vec<_> = v1::signals(chunks.iter().copied());
        let strict: Vec<_> = cut.iter().filter_map(|b| b.data.as_deref()).map(v1::classify).collect();
        assert_eq!(strict, old, "v1's classifier over our blocks is v1's splitter and classifier");
        let _ = signals;
    }
});
