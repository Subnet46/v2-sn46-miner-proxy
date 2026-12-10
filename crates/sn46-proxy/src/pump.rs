//! The hop stream of one attempt (P0 §2): the provider's bytes through the splitter, classifier and
//! cleaner (`ProxyStream`), `: sn46-first` before the event that carries the first token, the
//! cleaned events (or, for a customer who did not stream, one assembled document), and
//! `: sn46-meta v1` last. An answer cut at the customer's limit closes the provider's stream at
//! once (Codex plan finding 3): reading on would let a provider bill output nobody receives. A send
//! that fails means the hop is gone: the provider call is dropped, which cancels it, and the
//! attempt is remembered as `router_gone` with the usage so far ([`crate::ending`]).

use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use sn46_groups::KeyId;
use sn46_hop::format::{FIRST, GroupNow, HopUsage, Meta};
use sn46_log::events::ProxyEvent;
use sn46_log::trace::ProxyTimings;
use sn46_types::attest::Envelope;
use sn46_types::ids::{Model, Provider};
use sn46_wire::clean::{CleanConfig, Cleaner};
use sn46_wire::document::Assembler;
use sn46_wire::stream::{ProxyStream, Totals};
use tokio::sync::mpsc;

use crate::attempt::{Attempt, with_prefill};
use crate::clock;
use crate::ending::{Ending, Hop as HopEnd};
use crate::reservation::{Report, Reservation};
use crate::upstream::{ModelUpstream, group_id};

/// No provider byte for this long: the provider is gone (P0 §2).
pub const IDLE: Duration = Duration::from_secs(120);
/// The longest stream (P0 §2).
pub const LONGEST: Duration = Duration::from_secs(15 * 60);
/// No first token by then: the provider has stalled. The router's whole first-token wait (R14);
/// past it no router still waits, and the group's slot is freed.
pub const FIRST_TOKEN_MAX: Duration = Duration::from_secs(60);

/// How the provider's stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The provider closed it.
    Closed,
    /// It broke, stalled, ran too long, or sent what cannot be split.
    Broken,
    /// The hop to the router is gone.
    HopLost,
    /// We cut the answer at the customer's output limit (reasoning counted, ADR 0028) and closed
    /// the provider's stream: a whole answer, without the provider's usage.
    Cut,
}

/// The end marker of a streamed answer, ours after a cut.
const DONE: &[u8] = b"data: [DONE]\n\n";

/// What the pump measured.
#[derive(Debug, Clone, Copy, Default)]
struct Marks {
    first_token: Option<Duration>,
    last_token: Option<Duration>,
    /// Our estimate of the tokens in the frame that brought the first: they came at once, before
    /// any time could be measured.
    first_tokens: u64,
}

/// The cleaner for `model`'s answers: our model id, the response allow list of the model's serving
/// mode, our shape.
pub fn model_cleaner(model: Model) -> Option<Cleaner> {
    Cleaner::new(CleanConfig {
        public_model: model.public_id(),
        strip: &[],
        keep_only: Some(sn46_providers::response_allow(model.mode())),
        keep_comments: false,
        force_shape: true,
    })
    .ok()
}

/// The cleaner for one answer, with a completion id made from the request id.
fn cleaner(model: Model, envelope: &Envelope) -> Option<Cleaner> {
    let mut cleaner = model_cleaner(model)?;
    let id = format!("chatcmpl-{}", sn46_hop::http::hex(&envelope.request.to_bytes()));
    cleaner.set_completion_id(&id).ok()?;
    Some(cleaner)
}

/// Streams one provider answer to the hop, then ends the attempt with how it went.
pub async fn pump(
    mut reservation: Reservation,
    attempt: Attempt,
    (response, headers_at): (hyper::Response<Incoming>, Duration),
    tx: mpsc::Sender<Bytes>,
) {
    reservation.answering();
    let id = reservation.id();
    let Some((cleaner, (up, mu))) =
        cleaner(attempt.model, &attempt.envelope).zip(reservation.upstream())
    else {
        // The router gets a meta line that says the attempt failed, not a bare close.
        let group = GroupNow { id: 0, capacity: 0, in_flight: 0 };
        let failed =
            meta(&Totals::default(), (End::Broken, false), ProxyTimings::default(), group, None);
        let _ = send_within(&tx, Bytes::from(meta_line(&failed)), IDLE).await;
        reservation.end(Ending::Unrelayable, Report::default());
        return;
    };
    let mut stream =
        ProxyStream::new(cleaner, mu.entry.returned_model, sn46_hop::sse::EVENT_BYTES_MAX);
    let limit = attempt.envelope.limit_tokens;
    let cut = (mu.entry.output_floor > limit).then_some(limit);
    if let Some(limit) = cut {
        stream.cut_at(limit);
    }
    let mut assembler = (!attempt.envelope.stream).then(Assembler::new);
    let mut marks = Marks::default();
    let first_token_max = with_prefill(FIRST_TOKEN_MAX, mu.model(), &attempt);
    let first = Some(&reservation);
    let hop = Hop { tx: &tx, started: attempt.started, first_token_max, first };
    let body = response.into_body();
    let (end, cut_short) = answer(&mut stream, &mut assembler, (body, cut), hop, &mut marks).await;
    let group = group_now(up.entry.provider, mu, id);
    let timings = timings(&attempt, headers_at, &marks, stream.totals());
    let finish = stream.cleaner().last_finish();
    let meta = meta(stream.totals(), (end, cut_short), timings, group, finish);
    let meta_sent = end != End::HopLost && hop.send(Bytes::from(meta_line(&meta))).await;
    // A whole answer re-judged with the provider's own count of the prompt it had to read.
    if let Some(Ok(tokens)) = stream.totals().usage {
        reservation.judge(tokens.prompt().saturating_sub(tokens.cached()));
    }
    if end == End::Broken {
        let events = u32::try_from(stream.totals().events).unwrap_or(u32::MAX);
        let provider = up.entry.provider;
        reservation.app().log(&ProxyEvent::ProviderCut { slot: group.id, provider, events });
    }
    let hop = hop_end(end, meta.complete, meta_sent, tx.is_closed());
    let report = Report {
        usage: meta.usage,
        own_output: stream.output_tokens(),
        raw_model: meta.raw_model.clone(),
        timings,
        group: Some(group.id),
        detail: None,
    };
    reservation.end(Ending::Answered { whole: meta.complete, hop }, report);
}

/// Where an answer that ended as `end` went. A provider's failure stays the provider's when its
/// failure meta line could not be sent: the router never had a whole answer to lose, so a
/// recovering router pays none of it (Codex plan review). A whole answer whose meta line was not
/// taken is the router's loss (`closed`: it dropped the body; otherwise it stopped reading).
fn hop_end(end: End, whole: bool, meta_sent: bool, closed: bool) -> HopEnd {
    let gone = if closed { HopEnd::Closed } else { HopEnd::Stalled };
    match end {
        End::HopLost => gone,
        _ if meta_sent => HopEnd::Delivered,
        _ if whole => gone,
        _ if closed => HopEnd::Abandoned,
        _ => HopEnd::Delivered,
    }
}

/// How long the next provider read may wait: the idle limit (or what is left of the first-token
/// wait), never past the stream's lifetime; `None` when that is over (Codex pass 2).
pub fn read_wait(
    first_sent: bool,
    waited: Duration,
    first_token_max: Duration,
) -> Option<Duration> {
    let left = LONGEST.checked_sub(waited).filter(|left| !left.is_zero())?;
    // Before the first token only the first-token budget bounds the wait: a quiet provider may
    // read a long prompt for longer than [`IDLE`] (Codex, 5 Dec).
    let idle = if first_sent {
        IDLE
    } else {
        first_token_max.checked_sub(waited).filter(|w| !w.is_zero())?
    };
    Some(idle.min(left))
}

/// The group a key belongs to for the model, as the meta reports it.
fn group_now(provider: Provider, mu: &ModelUpstream, id: KeyId) -> GroupNow {
    let view = mu.pool().group_view(id, clock::now_ms());
    view.map_or(GroupNow { id: group_id(provider, id), capacity: 0, in_flight: 0 }, |v| GroupNow {
        id: crate::upstream::view_id(provider, &v),
        capacity: v.capacity,
        in_flight: v.in_flight,
    })
}

/// The hop's sending side and when the attempt started: every send is bounded by the attempt's
/// deadlines, so a router that keeps its connection open but stops reading cannot hold the key.
#[derive(Debug, Clone, Copy)]
struct Hop<'a> {
    tx: &'a mpsc::Sender<Bytes>,
    started: Instant,
    /// [`FIRST_TOKEN_MAX`] plus the prompt's prefill on the router's bound (ADR 0028).
    first_token_max: Duration,
    /// Told the first token's time, to judge at once whether the provider queued the call.
    first: Option<&'a Reservation>,
}

impl Hop<'_> {
    /// Whether `bytes` were queued before [`IDLE`] and the stream's [`LONGEST`] ran out.
    async fn send(&self, bytes: Bytes) -> bool {
        let left = LONGEST.saturating_sub(self.started.elapsed());
        send_within(self.tx, bytes, IDLE.min(left)).await
    }
}

/// Queues `bytes` within `limit`; false when the hop is gone or did not take them in time.
pub async fn send_within(tx: &mpsc::Sender<Bytes>, bytes: Bytes, limit: Duration) -> bool {
    matches!(tokio::time::timeout(limit, tx.send(bytes)).await, Ok(Ok(())))
}

/// Relays the answer to its end and finishes it: the provider's close, or our cut, after which
/// the provider's stream is closed and the end marker is ours. Also says whether it was cut.
async fn answer<B>(
    stream: &mut ProxyStream,
    assembler: &mut Option<Assembler>,
    (body, cut): (B, Option<u32>),
    hop: Hop<'_>,
    marks: &mut Marks,
) -> (End, bool)
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    // `relay` owns the body: it is dropped, closing the provider's stream, when relay returns.
    let end = relay(stream, assembler, (body, cut), hop, marks).await;
    let cut_short = end == End::Cut;
    let mut end = match end {
        End::Cut if assembler.is_none() => {
            if hop.send(Bytes::from_static(DONE)).await {
                End::Closed
            } else {
                End::HopLost
            }
        }
        End::Cut => End::Closed,
        End::Closed => finish(stream, assembler.as_mut(), hop).await,
        End::Broken | End::HopLost => end,
    };
    if end == End::Closed && assembler.is_some() {
        end = send_document(assembler.as_ref(), hop).await;
    }
    (end, cut_short)
}

/// Relays provider frames until the provider closes, breaks, stalls, the hop goes, or the answer
/// reaches its cut (`cut`, output events counted with reasoning).
async fn relay<B>(
    stream: &mut ProxyStream,
    assembler: &mut Option<Assembler>,
    (mut body, cut): (B, Option<u32>),
    hop: Hop<'_>,
    marks: &mut Marks,
) -> End
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    let (tx, started) = (hop.tx, hop.started);
    let mut out = Vec::new();
    let mut first_sent = false;
    loop {
        let Some(wait) = read_wait(first_sent, started.elapsed(), hop.first_token_max) else {
            return End::Broken;
        };
        // Still waiting for the first token: wake when the call turns late, to judge it then, not
        // only when the queued token finally comes.
        let late = hop.first.filter(|_| !first_sent).and_then(|r| r.slow_wait(started.elapsed()));
        let (wait, judging) = match late {
            Some(late) if late < wait => (late, true),
            _ => (wait, false),
        };
        // A router that gives up closes the hop: noticed at once, also while nothing is sent yet
        // (a customer who did not stream gets nothing before the end).
        let Some(frame) = next_frame(&mut body, tx, wait).await else {
            return End::HopLost;
        };
        let frame = match frame {
            Err(_) if judging => continue,
            Err(_) | Ok(Some(Err(_))) => return End::Broken,
            Ok(None) => return End::Closed,
            Ok(Some(Ok(frame))) => frame,
        };
        if started.elapsed() > LONGEST {
            return End::Broken;
        }
        let Some(data) = frame.data_ref() else { continue };
        out.clear();
        let (tokens_before, own_before) = (stream.totals().tokens, stream.totals().own_tokens);
        if stream.feed(data, &mut out).is_err() {
            return End::Broken;
        }
        // Only a frame that brought tokens moves the last-token time: a late usage frame or a
        // comment does not lower the measured rate (Codex pass 1).
        if stream.totals().tokens > tokens_before {
            marks.last_token = Some(started.elapsed());
        }
        if !first_sent && stream.totals().tokens > 0 {
            first_sent = true;
            marks.first_token = Some(started.elapsed());
            marks.first_tokens = stream.totals().own_tokens.saturating_sub(own_before);
            if let Some(reservation) = hop.first {
                reservation.first_token(started.elapsed());
            }
            if !hop.send(Bytes::from_static(FIRST)).await {
                return End::HopLost;
            }
        }
        if let Some(end) = forward(&out, assembler.as_mut(), hop).await {
            return end;
        }
        if cut.is_some_and(|limit| stream.token_events() >= limit) {
            return End::Cut;
        }
    }
}

/// A provider frame, the body's end, or how reading it failed.
type Read<E> = Result<Option<Result<hyper::body::Frame<Bytes>, E>>, tokio::time::error::Elapsed>;

/// The next provider frame within `wait`, or `None` as soon as the hop closes.
async fn next_frame<B>(
    body: &mut B,
    tx: &mpsc::Sender<Bytes>,
    wait: Duration,
) -> Option<Read<B::Error>>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    let closed = tx.closed();
    let frame = tokio::time::timeout(wait, body.frame());
    tokio::pin!(closed, frame);
    std::future::poll_fn(|cx| {
        if closed.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(None);
        }
        frame.as_mut().poll(cx).map(Some)
    })
    .await
}

/// Hands cleaned bytes on: to the hop, or into the document being assembled.
async fn forward(out: &[u8], assembler: Option<&mut Assembler>, hop: Hop<'_>) -> Option<End> {
    if out.is_empty() {
        return None;
    }
    match assembler {
        Some(assembler) => assembler.stream(out).err().map(|_| End::Broken),
        None => (!hop.send(Bytes::copy_from_slice(out)).await).then_some(End::HopLost),
    }
}

/// The provider closed cleanly: an unterminated last event is completed and handed on.
async fn finish(stream: &mut ProxyStream, assembler: Option<&mut Assembler>, hop: Hop<'_>) -> End {
    let mut out = Vec::new();
    if stream.finish(&mut out).is_err() {
        return End::Broken;
    }
    forward(&out, assembler, hop).await.unwrap_or(End::Closed)
}

/// The one `data:` event of a customer who did not stream (C9).
async fn send_document(assembler: Option<&Assembler>, hop: Hop<'_>) -> End {
    let Some(assembler) = assembler else { return End::Closed };
    let mut document = Vec::new();
    assembler.finish(&mut document);
    let mut event = Vec::with_capacity(document.len().saturating_add(8));
    event.extend_from_slice(b"data: ");
    event.extend_from_slice(&document);
    event.extend_from_slice(b"\n\n");
    if hop.send(Bytes::from(event)).await { End::Closed } else { End::HopLost }
}

fn micros(d: Duration) -> u32 {
    u32::try_from(d.as_micros()).unwrap_or(u32::MAX)
}

/// The timings of an answer. Its rate is output tokens per second after the first frame of
/// them: the provider's count when it gave one, else our estimate (a provider may pack many tokens
/// into an event; counting events read such providers several times too slow, production 8 Dec),
/// less the first frame's share, over the time from the first token to the last.
fn timings(
    attempt: &Attempt,
    headers_at: Duration,
    marks: &Marks,
    totals: &Totals,
) -> ProxyTimings {
    let ttft = marks.first_token.map(|first| first.saturating_sub(attempt.verified));
    let tokens = match totals.usage {
        Some(Ok(usage)) => usage.completion(),
        _ => totals.own_tokens,
    };
    let first = u128::from(tokens)
        .saturating_mul(u128::from(marks.first_tokens))
        .checked_div(u128::from(totals.own_tokens))
        .map_or(1, |share| u64::try_from(share).unwrap_or(u64::MAX));
    let after_first = tokens.saturating_sub(first.max(1));
    let rate = match (marks.first_token, marks.last_token) {
        (Some(first), Some(last)) if last > first && after_first > 0 => {
            let span_ms =
                u64::try_from(last.saturating_sub(first).as_millis()).unwrap_or(u64::MAX).max(1);
            u32::try_from(after_first.saturating_mul(1_000).checked_div(span_ms).unwrap_or(0))
                .unwrap_or(u32::MAX)
        }
        _ => 0,
    };
    debug_assert!(marks.first_tokens <= totals.own_tokens, "the first frame is part of the whole");
    ProxyTimings {
        verified_micros: micros(attempt.verified),
        connected_micros: 0,
        headers_micros: micros(headers_at),
        first_token_micros: marks.first_token.map_or(0, micros),
        provider_status: 200,
        reused_connection: false,
        ttft_ms: ttft.map_or(0, |d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
        tokens_per_sec: rate,
    }
}

/// The report: usage, the provider's model id, whether it ended, and its last finish reason as
/// written (C8: `"error"` tells the router the generation failed). A cut answer has no usage: the
/// router bills its own count.
fn meta(
    totals: &Totals,
    (end, cut_short): (End, bool),
    timings: ProxyTimings,
    group: GroupNow,
    finish: Option<String>,
) -> Meta {
    // A cut answer ended at the customer's limit: whole, its finish `length` (ours), and no usage,
    // since the provider's covers only what it had sent. One that had already failed stays failed
    // (Codex, 5 Dec).
    let errored = totals.errors > 0 || finish.as_deref() == Some("error");
    let cut_whole = cut_short && !errored;
    let finish = if cut_whole { Some("length".to_owned()) } else { finish };
    let ended = totals.complete() || cut_whole;
    let usage = match totals.usage {
        Some(Ok(tokens)) if !cut_short => Some(hop_usage(&tokens)),
        _ => None,
    };
    Meta {
        usage,
        raw_model: totals.raw_model.map(|m| m.as_str().to_owned()).filter(|m| model_id_ok(m)),
        // The shared test (a finish reason or [DONE], no error event), a clean close, and not a
        // generation the provider itself ended with "error" (C8).
        complete: ended && end == End::Closed && finish.as_deref() != Some("error"),
        finish,
        timings,
        group,
    }
}

/// The provider's usage as the hop carries it, reasoning included (Codex plan finding 7): the
/// router bills reasoning as output and checks it against the serving mode, and the completion
/// memory keeps it for a router recovering the attempt.
fn hop_usage(tokens: &sn46_types::units::Tokens) -> HopUsage {
    HopUsage {
        prompt: tokens.prompt(),
        cached: tokens.cached(),
        output: tokens.completion(),
        reasoning: tokens.reasoning(),
    }
}

/// A provider's model id the hop can carry: bounded, and only the characters model ids use (the
/// same rule `sn46-meta` and the completion pages check).
fn model_id_ok(model: &str) -> bool {
    model.len() <= 128
        && model.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/@+-".contains(&b))
}

/// The meta line; one without the provider's model id if that id cannot be carried.
fn meta_line(meta: &Meta) -> Vec<u8> {
    meta.to_line()
        .or_else(|_| Meta { raw_model: None, ..meta.clone() }.to_line())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests (STYLE.md)")]
    use super::*;

    #[test]
    fn the_hop_usage_carries_the_reasoning_tokens_inside_the_output() {
        let counts = sn46_types::units::TokenCounts {
            prompt: 120,
            cached: 64,
            completion: 50,
            reasoning: 30,
        };
        let tokens = sn46_types::units::Tokens::new(counts).unwrap();
        let usage = hop_usage(&tokens);
        assert_eq!((usage.output, usage.reasoning), (50, 30));
        assert_eq!(usage.tokens(), Ok(tokens), "the router reads back what the provider said");
    }

    /// One provider chunk of Kimi: reasoning for the first two, answer text after.
    fn kimi_chunk(i: u32) -> Bytes {
        let delta = if i < 2 {
            format!(r#"{{"reasoning_content":"r{i} "}}"#)
        } else {
            format!(r#"{{"content":"t{i} "}}"#)
        };
        Bytes::from(format!(
            "data: {{\"id\":\"x\",\"object\":\"chat.completion.chunk\",\"model\":\"kimi-k3.1-pro\",\
             \"choices\":[{{\"index\":0,\"delta\":{delta},\"finish_reason\":null}}]}}\n\n"
        ))
    }

    #[tokio::test]
    async fn an_answer_cut_at_its_limit_closes_the_provider_and_ends_whole_without_usage() {
        let cleaner = model_cleaner(Model::KimiK31Pro).unwrap();
        let mut stream = ProxyStream::new(cleaner, "kimi-k3.1-pro", sn46_hop::sse::EVENT_BYTES_MAX);
        stream.cut_at(3);
        let (provider, body) = crate::channel::channel();
        for i in 0..10 {
            provider.send(kimi_chunk(i)).await.unwrap();
        }
        let (tx, mut rx) = mpsc::channel(64);
        let hop =
            Hop { tx: &tx, started: Instant::now(), first_token_max: FIRST_TOKEN_MAX, first: None };
        let mut marks = Marks::default();
        let (end, cut) = answer(&mut stream, &mut None, (body, Some(3)), hop, &mut marks).await;
        assert_eq!((end, cut), (End::Closed, true));
        assert!(provider.is_closed(), "the provider's stream is closed, not read on");
        drop(tx);
        let mut sent = Vec::new();
        while let Some(bytes) = rx.recv().await {
            sent.extend_from_slice(&bytes);
        }
        let sent = String::from_utf8(sent).unwrap();
        let reasoning = sent.matches(r#""reasoning_content":"r"#).count();
        let content = sent.matches(r#""content":"t"#).count();
        assert_eq!((reasoning, content), (2, 1), "reasoning counts toward the limit: {sent}");
        assert!(
            sent.contains(r#""finish_reason":"length""#) && sent.ends_with(DONE_TEXT),
            "{sent}"
        );
        let group = GroupNow { id: 1, capacity: 1, in_flight: 0 };
        let report = meta(stream.totals(), (end, cut), ProxyTimings::default(), group, None);
        assert!(report.complete && report.usage.is_none(), "whole, billed by the router's count");
        assert_eq!(report.finish.as_deref(), Some("length"));
    }

    const DONE_TEXT: &str = "data: [DONE]\n\n";

    #[test]
    fn a_cut_drops_the_providers_partial_usage_and_never_hides_an_error() {
        let counts =
            sn46_types::units::TokenCounts { prompt: 120, cached: 0, completion: 3, reasoning: 2 };
        let usage = Some(Ok(sn46_types::units::Tokens::new(counts).unwrap()));
        let group = GroupNow { id: 1, capacity: 1, in_flight: 0 };
        let report = |totals: &Totals, finish: Option<&str>| {
            let finish = finish.map(str::to_owned);
            meta(totals, (End::Closed, true), ProxyTimings::default(), group, finish)
        };
        // A provider that reports usage on every chunk: its count stops where the cut did.
        let cut = report(&Totals { usage, ..Totals::default() }, None);
        assert!(cut.complete && cut.usage.is_none(), "{cut:?}");
        assert_eq!(cut.finish.as_deref(), Some("length"));
        // An error before the cut stays a failure, not a whole `length` answer.
        let failed = report(&Totals { errors: 1, usage, ..Totals::default() }, None);
        assert!(!failed.complete && failed.usage.is_none(), "{failed:?}");
        assert_ne!(failed.finish.as_deref(), Some("length"));
        let failed = report(&Totals::default(), Some("error"));
        assert!(!failed.complete && failed.finish.as_deref() == Some("error"), "{failed:?}");
    }

    #[test]
    fn a_broken_answer_stays_the_provider_s_failure_when_its_meta_line_is_lost() {
        assert_eq!(hop_end(End::Broken, false, false, true), HopEnd::Abandoned);
        assert_eq!(hop_end(End::Broken, false, false, false), HopEnd::Delivered);
        assert_eq!(hop_end(End::Broken, false, true, true), HopEnd::Delivered);
        assert_eq!(hop_end(End::Closed, false, false, false), HopEnd::Delivered);
        assert_eq!(hop_end(End::Closed, true, false, true), HopEnd::Closed);
        assert_eq!(hop_end(End::Cut, true, false, false), HopEnd::Stalled);
        assert_eq!(hop_end(End::Closed, true, true, false), HopEnd::Delivered);
        assert_eq!(hop_end(End::HopLost, false, false, true), HopEnd::Closed);
        assert_eq!(hop_end(End::HopLost, false, false, false), HopEnd::Stalled);
    }

    #[test]
    fn a_read_never_waits_past_the_stream_lifetime() {
        let read_wait = |sent, waited| read_wait(sent, waited, FIRST_TOKEN_MAX);
        assert_eq!(read_wait(true, Duration::ZERO), Some(IDLE));
        let near_end = LONGEST - Duration::from_secs(5);
        assert_eq!(read_wait(true, near_end), Some(Duration::from_secs(5)));
        assert_eq!(read_wait(true, LONGEST), None);
        assert_eq!(read_wait(false, FIRST_TOKEN_MAX), None);
        assert_eq!(read_wait(false, Duration::from_secs(50)), Some(Duration::from_secs(10)));
        // A long prompt's prefill lengthens the first-token wait (ADR 0028).
        let long = FIRST_TOKEN_MAX + Duration::from_secs(75);
        let waited = FIRST_TOKEN_MAX + Duration::from_secs(5);
        assert_eq!(super::read_wait(false, waited, long), Some(Duration::from_secs(70)));
        // Past IDLE too: 300,000 thinking-model tokens give 150 s of prefill.
        let longer = FIRST_TOKEN_MAX + Duration::from_secs(150);
        assert_eq!(super::read_wait(false, Duration::ZERO, longer), Some(longer));
        assert!(longer > IDLE);
    }

    #[tokio::test]
    async fn a_send_to_a_router_that_stopped_reading_gives_up_at_its_limit() {
        let (tx, _rx) = mpsc::channel(1);
        assert!(send_within(&tx, Bytes::from_static(b"one"), Duration::from_millis(50)).await);
        let started = Instant::now();
        let full = send_within(&tx, Bytes::from_static(b"two"), Duration::from_millis(50)).await;
        assert!(!full, "the queue is full and nobody reads");
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
