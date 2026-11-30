//! The fast code driven the way the references are, so that results compare with `==`.

use sn46_wire::clean::{CleanConfig, Cleaner, StripRule};
use sn46_wire::sse::Splitter;
use sn46_wire::stream::{ProxyStream, Totals};

use crate::split::Block;

/// The blocks the fast splitter hands out for a stream fed in the given chunks and ended cleanly, and whether it
/// failed the stream.
pub fn blocks<'a>(chunks: impl IntoIterator<Item = &'a [u8]>, limit: usize) -> (Vec<Block>, bool) {
    let mut splitter = Splitter::new(limit);
    let mut out = Vec::new();
    let mut push = |event: sn46_wire::sse::Event<'_>| {
        if let (Some(span), Some(data)) = (&event.data_span, event.data) {
            assert_eq!(&event.raw[span.clone()], data, "the data span points at the data");
        }
        assert!(event.received_len <= event.raw.len());
        out.push(Block {
            raw: event.raw.to_vec(),
            data: event.data.map(<[u8]>::to_vec),
            data_lines: event.lines.data,
            comments: event.lines.comments,
            fields: event.lines.fields,
            received_len: event.received_len,
        });
    };
    for chunk in chunks {
        if splitter.feed(chunk, &mut push).is_err() {
            assert!(splitter.feed(b"x", |_| panic!("no event after a failure")).is_err(), "the failure is sticky");
            return (out, true);
        }
        splitter.debug_check();
    }
    let failed = splitter.finish(&mut push).is_err();
    (out, failed)
}

pub const PUBLIC: &str = "deepseek-ai/DeepSeek-V4.1-Flash-1017";
pub const COST: &[StripRule] = &[StripRule { scope: sn46_wire::classify::Scope::Usage, key: "estimated_cost" }];

/// The fast pipeline over a stream fed in the given chunks and ended cleanly: the client's bytes and the totals.
pub fn cleaned<'a>(
    chunks: impl IntoIterator<Item = &'a [u8]>,
    strip: &'static [StripRule],
    keep_comments: bool,
    expected_model: &'static str,
) -> (Vec<u8>, Totals) {
    let cleaner = Cleaner::new(CleanConfig { public_model: PUBLIC, strip, keep_only: None, keep_comments, force_shape: false }).unwrap();
    let mut stream = ProxyStream::new(cleaner, expected_model, sn46_wire::sse::EVENT_BYTES_MAX);
    let mut out = Vec::new();
    for chunk in chunks {
        stream.feed(chunk, &mut out).unwrap();
    }
    stream.finish(&mut out).unwrap();
    (out, *stream.totals())
}

/// Every way to cut `stream` that the experiments used: each chunk size from 1 to 64, and each split in two.
pub fn chunkings(stream: &[u8]) -> Vec<Vec<&[u8]>> {
    let mut all: Vec<Vec<&[u8]>> = (1..=64).map(|size| stream.chunks(size).collect()).collect();
    all.extend((0..=stream.len()).map(|at| vec![&stream[..at], &stream[at..]]));
    all.push(vec![stream]);
    all
}

/// Everything the `classify` fuzz targets assert about the data of one event: the fast walker reads exactly what
/// the slow serde reference reads, and decides as v1 does unless the data is unreadable for a written-down reason.
pub fn assert_classified(data: &[u8]) {
    use sn46_wire::classify::{Signal, UsageError, UsageSeen, classify};
    let fast = classify(data);
    let slow = crate::chunk::read(data);
    assert_eq!(fast.signal, slow.signal);
    assert_eq!(fast.unreadable, slow.unreadable);
    assert_eq!(fast.finished, slow.finished);
    assert!(!fast.finished || matches!(fast.signal, Signal::Terminal | Signal::TokenTerminal | Signal::Error));
    assert_eq!(fast.usage, slow.usage);
    match (&fast.model, &slow.model) {
        (Some(fast), Some(slow)) => assert!(fast.is(slow), "{:?} is not {slow:?}", fast.as_written()),
        (None, None) => {}
        other => panic!("model: {other:?}"),
    }
    assert_eq!(
        (fast.visible_chars, fast.reasoning_chars, fast.tool_calls_bytes),
        (slow.visible_chars, slow.reasoning_chars, slow.tool_calls_bytes)
    );
    if fast.unreadable {
        assert_eq!(fast.signal, Signal::Other);
        assert_eq!(fast.usage, UsageSeen::Absent);
    }
    match fast.usage {
        UsageSeen::Object(Ok(tokens)) => {
            assert!(tokens.cached() <= tokens.prompt() && tokens.reasoning() <= tokens.completion());
        }
        UsageSeen::Object(Err(UsageError::Impossible(counts))) => {
            assert!(counts.cached > counts.prompt || counts.reasoning > counts.completion);
        }
        _ => {}
    }
    let old = crate::v1::classify(data);
    if fast.signal != old {
        assert!(fast.unreadable, "a readable event read differently from v1: {:?} against {old:?}", fast.signal);
        let why = crate::chunk::v1_leniency(data);
        assert!(why.is_some(), "v1 says {old:?} for data we cannot read, and no known leniency explains it");
    }
}
