//! Any bytes as a provider's event stream, with the cleaner's rules and the chunking chosen by the input.
//! Properties:
//! 1. Per block, against the slow serde reference: the verdict is the reference's; unreadable data and provider
//!    errors are not forwarded; a forwarded chunk parses to exactly the reference's edited tree (every top-level
//!    `model` is the public id, listed vendor fields are gone, every string, number and member otherwise equal);
//!    a block that is one data line keeps its bytes before and after the data.
//! 2. The pipeline's output and totals are the same for any chunking.
//! 3. The output is itself a stream of whole events, none unreadable, and cleaning it again changes nothing.
//! 4. The output never holds a bare CR or a leading byte-order mark: a reader that ends lines at LF only and one
//!    that follows the event-stream format find the same lines in it.
//! 5. Cleaning does not change what an event means: with rules that cut no field the classifier reads, the
//!    router reading our output sees the same signal and text lengths per event as we read from the provider.
//! 6. Against v1 (`relaycore`'s cleaner, plain and with DeepInfra's cost mask), on streams with none of the
//!    differences written down in `corner-cases-wire.md`: the output bytes are identical.
//! 7. Cut at a limit (ADR 0005): the output is the same for any chunking, holds at most that many answer events
//!    (content, tool calls or a refusal; stripped reasoning is none)
//!    and ends with a finish when it reaches the limit, and every event in it is readable.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_wire::classify::{Scope, Signal};
use sn46_wire::clean::{CleanConfig, Cleaner, Dropped, Emitted, StripRule};
use sn46_wire::sse::{EVENT_BYTES_MAX, Splitter};
use sn46_wire::stream::ProxyStream;
use sn46_wire_reference::cleaned::{Outcome, Rules};
use sn46_wire_reference::tree::{self, Node};
use sn46_wire_reference::v1::{self, Mask};
use sn46_wire_reference::{chunk, cleaned, mine, split};

const RULES: &[StripRule] = &[
    StripRule { scope: Scope::Top, key: "system_fingerprint" },
    StripRule { scope: Scope::Usage, key: "estimated_cost" },
    StripRule { scope: Scope::Usage, key: "prompt_cache_hit_tokens" },
    StripRule { scope: Scope::Choice, key: "logprobs" },
    StripRule { scope: Scope::Delta, key: "reasoning_details" },
    StripRule { scope: Scope::Delta, key: "content" },
    StripRule { scope: Scope::Top, key: "usage" },
];
const ID: &str = "chatcmpl-ours";
const EXPECTED_MODEL: &str = "deepseek-v4.1-flash-1017";

fn pipeline<'a>(chunks: impl IntoIterator<Item = &'a [u8]>, config: CleanConfig<'_>, id: bool) -> (Vec<u8>, String) {
    pipeline_cut(chunks, config, id, None)
}

fn pipeline_cut<'a>(
    chunks: impl IntoIterator<Item = &'a [u8]>,
    config: CleanConfig<'_>,
    id: bool,
    cut: Option<u32>,
) -> (Vec<u8>, String) {
    let mut cleaner = Cleaner::new(config).unwrap();
    if id {
        cleaner.set_completion_id(ID).unwrap();
    }
    let mut stream = ProxyStream::new(cleaner, EXPECTED_MODEL, EVENT_BYTES_MAX);
    if let Some(limit) = cut {
        stream.cut_at(limit);
    }
    let mut out = Vec::new();
    for chunk in chunks {
        stream.feed(chunk, &mut out).unwrap();
    }
    stream.finish(&mut out).unwrap();
    let dropped = [Dropped::NoData, Dropped::Unreadable, Dropped::ErrorWithheld].map(|why| stream.dropped(why));
    (out, format!("{:?} {dropped:?}", stream.totals()))
}

/// A block without data is forwarded only when every line splitter reads it as comments: no other field, and no
/// byte that a Unicode-aware splitter would break a line at.
fn forwardable_comments(block: &split::Block) -> bool {
    block.fields == 0 && block.raw.iter().all(|&b| matches!(b, 0x20..=0x7E | b'\t' | b'\r' | b'\n')) && !bare_cr(&block.raw)
}

fn bare_cr(bytes: &[u8]) -> bool {
    bytes.iter().enumerate().any(|(at, &b)| b == b'\r' && bytes.get(at + 1) != Some(&b'\n'))
}

/// Whether v1's cost mask and our `usage.estimated_cost` rule must cut the same bytes from this block: the name
/// occurs only as a member of the top-level usage object, with a number as its value.
fn cost_same_as_v1(block: &split::Block) -> bool {
    let occurrences = block.raw.windows(14).filter(|w| w == b"estimated_cost").count();
    let Some(data) = &block.data else { return occurrences == 0 };
    let Some(Node::Obj(top)) = tree::parse(data.trim_ascii(), 64) else { return occurrences == 0 };
    let members = top
        .iter()
        .filter(|e| e.key == "usage")
        .filter_map(|e| e.value.entries())
        .flatten()
        .filter(|e| e.key == "estimated_cost" && matches!(e.value, Node::Num(_)))
        .count();
    occurrences == members
}

/// Whether v1's cleaner and ours must give the same bytes for this stream (see the differences listed in the
/// campaign document: each condition here is one of them).
fn same_as_v1(stream: &[u8], blocks: &[split::Block]) -> bool {
    let bare_cr = stream.iter().enumerate().any(|(at, &b)| b == b'\r' && stream.get(at + 1) != Some(&b'\n'));
    let tail = blocks.last().is_some_and(|b| b.received_len != b.raw.len());
    if bare_cr || tail || stream.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return false;
    }
    // v1's regex runs over all the complete lines it holds at once, and a model value that is not closed on its
    // line matches on through line ends and event boundaries up to the next quote: v1 then fuses two events.
    // Every one of its matches must lie inside one block.
    let per_block: usize = blocks.iter().map(|block| v1::model_rewrites(&block.raw).0).sum();
    if v1::model_rewrites(stream).0 != per_block {
        return false;
    }
    blocks.iter().all(|block| {
        let (rewrites, compact) = v1::model_rewrites(&block.raw);
        let Some(data) = &block.data else { return rewrites == 0 && forwardable_comments(block) };
        if block.data_lines != 1 || block.comments != 0 || block.fields != 0 {
            return false;
        }
        let read = chunk::read(data);
        if read.signal == Signal::Done {
            return rewrites == 0;
        }
        if read.unreadable || read.signal == Signal::Error {
            return false;
        }
        let Some(Node::Obj(top)) = tree::parse(data.trim_ascii(), 64) else { return false };
        let models: Vec<_> = top.iter().filter(|e| e.key == "model").collect();
        compact && rewrites == models.len() && models.iter().all(|e| matches!(e.value, Node::Str(_)))
    })
}

fuzz_target!(|data: &[u8]| {
    let (control, stream) = data.split_at(data.len().min(4));
    if control.len() < 4 {
        return;
    }
    let strip: &'static [StripRule] = &RULES[..usize::from(control[0] % 8).min(RULES.len())];
    let keep_comments = control[1] & 1 == 1;
    let id = control[1] & 2 == 2;
    let keep_only = (control[1] & 8 == 8).then_some(sn46_wire::clean::OPENAI_FIELDS);
    let force_shape = control[1] & 16 == 16;
    let config = CleanConfig { public_model: mine::PUBLIC, strip, keep_only, keep_comments, force_shape };
    let rules = Rules { public_model: mine::PUBLIC, completion_id: id.then_some(ID), strip, keep_only, force_shape };
    let (blocks, failed) = split::split(stream, EVENT_BYTES_MAX);
    assert!(!failed);

    // 1. Block by block against the reference.
    let mut cleaner = Cleaner::new(config).unwrap();
    if id {
        cleaner.set_completion_id(ID).unwrap();
    }
    let mut splitter = Splitter::new(EVENT_BYTES_MAX);
    let mut expected_blocks = blocks.iter();
    let mut concatenated = Vec::new();
    let mut check = |event: sn46_wire::sse::Event<'_>| {
        let block = expected_blocks.next().expect("as many blocks as the reference");
        let mut out = Vec::new();
        let (verdict, emitted) = cleaner.event(&event, &mut out);
        concatenated.extend_from_slice(&out);
        let Some(data) = &block.data else {
            let forward = keep_comments && forwardable_comments(block);
            assert_eq!(emitted, if forward { Emitted::Forwarded } else { Emitted::Dropped(Dropped::NoData) });
            assert_eq!(out, if forward { &block.raw[..] } else { &b""[..] });
            return;
        };
        let read = chunk::read(data);
        assert_eq!((verdict.signal, verdict.unreadable, verdict.usage), (read.signal, read.unreadable, read.usage));
        let one_line = block.data_lines == 1 && block.comments == 0 && block.fields == 0;
        let in_place = one_line && !bare_cr(&event.raw[event.data_span.clone().map_or(0, |span| span.end)..]);
        let outcome = cleaned::outcome(data, rules);
        match &outcome {
            Outcome::Unreadable => assert_eq!(emitted, Emitted::Dropped(Dropped::Unreadable)),
            Outcome::ErrorWithheld => assert_eq!(emitted, Emitted::Dropped(Dropped::ErrorWithheld)),
            Outcome::Done | Outcome::Chunk(_) => assert_eq!(emitted, Emitted::Forwarded),
        }
        if emitted != Emitted::Forwarded {
            assert!(out.is_empty());
            return;
        }
        let (written, failed) = split::split(&out, usize::MAX);
        assert!(!failed);
        assert_eq!(written.len(), 1, "one block in, one block out");
        assert_eq!(written[0].received_len, written[0].raw.len(), "a whole event");
        let got = written[0].data.as_deref().expect("data in, data out");
        match outcome {
            Outcome::Done => assert_eq!(got.trim_ascii(), b"[DONE]"),
            Outcome::Chunk(node) => assert_eq!(tree::parse(got.trim_ascii(), 64), Some(node)),
            _ => unreachable!(),
        }
        if in_place {
            let span = event.data_span.clone().expect("one data line has a span");
            assert!(out.starts_with(&event.raw[..span.start]) && out.ends_with(&event.raw[span.end..]));
        } else {
            assert!(out.starts_with(b"data: ") && out.ends_with(b"\n\n"));
            assert_eq!((written[0].comments, written[0].fields), (0, 0));
        }
        // 5. What the router reads from our bytes is what we read from the provider's.
        let reads_untouched = strip.iter().all(|rule| !matches!(rule.key, "content" | "usage" | "prompt_cache_hit_tokens"));
        if reads_untouched && keep_only.is_none() {
            let after = sn46_wire::classify::classify(got);
            assert_eq!((after.signal, after.unreadable), (verdict.signal, false));
            assert_eq!(
                (after.visible_chars, after.reasoning_chars, after.tool_calls_bytes, after.usage),
                (verdict.visible_chars, verdict.reasoning_chars, verdict.tool_calls_bytes, verdict.usage)
            );
        }
    };
    splitter.feed(stream, &mut check).unwrap();
    splitter.finish(&mut check).unwrap();
    assert!(expected_blocks.next().is_none());

    // 2. The pipeline, in one chunk and in many.
    let (whole, whole_totals) = pipeline([stream], config, id);
    let sizes = [usize::from(control[2]).max(1), usize::from(control[3]).max(1)];
    let mut chunks: Vec<&[u8]> = Vec::new();
    let mut rest = stream;
    while !rest.is_empty() {
        let (head, tail) = rest.split_at(sizes[chunks.len() % 2].min(rest.len()));
        chunks.push(head);
        rest = tail;
    }
    assert_eq!(whole, concatenated);
    assert_eq!(pipeline(chunks.iter().copied(), config, id), (whole.clone(), whole_totals));

    // 7. Cut at a limit.
    let limit = 1 + u32::from(control[2] % 8);
    let (cut, cut_totals) = pipeline_cut([stream], config, id, Some(limit));
    assert_eq!(pipeline_cut(chunks.iter().copied(), config, id, Some(limit)), (cut.clone(), cut_totals));
    let (written, failed) = split::split(&cut, usize::MAX);
    assert!(!failed);
    let (mut tokens, mut finishes) = (0, 0);
    for block in &written {
        let Some(data) = &block.data else { continue };
        let read = chunk::read(data);
        assert!(!read.unreadable, "{}", String::from_utf8_lossy(data));
        let refusal = sn46_wire::classify::classify(data).refusal_chars;
        tokens += u32::from(read.visible_chars > 0 || read.tool_calls_bytes > 0 || refusal > 0);
        finishes += u32::from(read.finished);
    }
    assert!(tokens <= limit, "{tokens} answer events past a limit of {limit}");
    if tokens == limit {
        assert!(finishes >= 1, "an answer cut at its limit ends with a finish");
    }

    // 3. Our output is clean: cleaning it again changes nothing, and nothing in it is dropped.
    let (again, _) = pipeline([&whole[..]], CleanConfig { keep_comments: true, ..config }, id);
    assert!(!whole.starts_with(&[0xEF, 0xBB, 0xBF]), "the output never starts with a byte-order mark");
    assert!(!bare_cr(&whole), "the output never holds a bare CR");
    assert_eq!(String::from_utf8_lossy(&again), String::from_utf8_lossy(&whole), "cleaning is idempotent");

    // 4. v1.
    if strip.is_empty() && keep_only.is_none() && !force_shape && keep_comments && !id && same_as_v1(stream, &blocks) {
        let old = v1::cleaned_stream([stream], Mask::None, mine::PUBLIC);
        assert_eq!(String::from_utf8_lossy(&whole), String::from_utf8_lossy(&old), "v1's cleaner");
        if blocks.iter().all(cost_same_as_v1) {
            let (ours, _) = pipeline([stream], CleanConfig { strip: mine::COST, ..config }, false);
            let old = v1::cleaned_stream([stream], Mask::DeepInfra, mine::PUBLIC);
            assert_eq!(String::from_utf8_lossy(&ours), String::from_utf8_lossy(&old), "v1's cleaner with the cost mask");
        }
    }
});
