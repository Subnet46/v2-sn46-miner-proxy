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
use sn46_hop::format::{GroupNow, HopUsage, Meta, model_id_ok};
use sn46_hop::stream::{DocumentTooLarge, HopWriter};
use sn46_log::events::ProxyEvent;
use sn46_log::trace::ProxyTimings;
use sn46_types::ids::{Model, Provider, RequestId};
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
fn cleaner(model: Model, request: RequestId) -> Option<Cleaner> {
    let mut cleaner = model_cleaner(model)?;
    let id = format!("chatcmpl-{}", sn46_hop::http::hex(&request.to_bytes()));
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
        cleaner(attempt.model, attempt.envelope.request).zip(reservation.upstream())
    else {
        // The router gets a meta line that says the attempt failed, not a bare close.
        let _ = send_within(&tx, HopWriter::new().failed(), IDLE).await;
        reservation.end(Ending::Unrelayable { cancelled: false }, Report::default());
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
    let mut hop = Hop::new(&tx, attempt.started, first_token_max, first);
    let body = response.into_body();
    let ended = answer(&mut stream, &mut assembler, (body, cut), &mut hop, &mut marks).await;
    let end = ended.end;
    let group = group_now(up.entry.provider, mu, id);
    let timings = timings(&attempt, headers_at, &marks, stream.totals());
    let finish = stream.cleaner().last_finish();
    let meta = meta(stream.totals(), (end, ended.cut_short), timings, group, finish);
    let meta_sent = !ended.unsent && end != End::HopLost && hop.meta(&meta).await;
    // A whole answer re-judged with the provider's own count of the prompt it had to read.
    if let Some(Ok(tokens)) = stream.totals().usage {
        reservation.judge(tokens.prompt().saturating_sub(tokens.cached()));
    }
    if ended.provider_cut() {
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
    reservation.end(ended.ending(meta.complete, hop), report);
}

/// Where an answer that ended as `end` went. A provider's failure stays the provider's when its
/// failure meta line could not be sent: the router never had a whole answer to lose, so a
/// recovering router pays none of it (Codex plan review). A whole answer whose meta line was not
/// taken is the router's loss (`closed`: it dropped the body; otherwise it stopped reading). So
/// is an answer still coming when the hop went (`HopLost`): how it would have ended is not known.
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

/// The hop's sending side and when the attempt started: what is sent is framed by the hop's
/// writer, and every send is bounded by the attempt's deadlines, so a router that keeps its
/// connection open but stops reading cannot hold the key. Each send says whether it was queued.
#[derive(Debug)]
struct Hop<'a> {
    tx: &'a mpsc::Sender<Bytes>,
    writer: HopWriter,
    started: Instant,
    /// [`FIRST_TOKEN_MAX`] plus the prompt's prefill on the router's bound (ADR 0028).
    first_token_max: Duration,
    /// Told the first token's time, to judge at once whether the provider queued the call.
    first: Option<&'a Reservation>,
}

impl<'a> Hop<'a> {
    const fn new(
        tx: &'a mpsc::Sender<Bytes>,
        started: Instant,
        first_token_max: Duration,
        first: Option<&'a Reservation>,
    ) -> Self {
        Self { tx, writer: HopWriter::new(), started, first_token_max, first }
    }

    /// Whether `bytes` were queued before [`IDLE`] and the stream's [`LONGEST`] ran out.
    async fn send(&self, bytes: Bytes) -> bool {
        let left = LONGEST.saturating_sub(self.started.elapsed());
        send_within(self.tx, bytes, IDLE.min(left)).await
    }

    /// The mark before the event that carries the first token.
    async fn first(&mut self) -> bool {
        let mark = self.writer.first();
        self.send(mark).await
    }

    /// Cleaned events, as they are.
    async fn data(&mut self, events: &[u8]) -> bool {
        let events = self.writer.data(events);
        self.send(events).await
    }

    /// The one event of a customer who did not stream (C9), if it fits one.
    async fn document(&mut self, document: &[u8]) -> Result<bool, DocumentTooLarge> {
        let event = self.writer.document(document)?;
        Ok(self.send(event).await)
    }

    /// Our own end marker, after a cut.
    async fn done(&mut self) -> bool {
        let marker = self.writer.done();
        self.send(marker).await
    }

    /// The meta line, the stream's last word; one without the provider's model id if that id
    /// cannot be carried.
    async fn meta(&mut self, meta: &Meta) -> bool {
        let line = self.writer.meta(meta);
        self.send(line).await
    }
}

/// Queues `bytes` within `limit`; false when the hop is gone or did not take them in time.
pub async fn send_within(tx: &mpsc::Sender<Bytes>, bytes: Bytes, limit: Duration) -> bool {
    matches!(tokio::time::timeout(limit, tx.send(bytes)).await, Ok(Ok(())))
}

/// How an answer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ended {
    /// For the provider. `HopLost` only when the hop went while the answer was still coming.
    end: End,
    /// We cut it at the customer's limit.
    cut_short: bool,
    /// The answer had ended, and the hop went before the last of it was passed on. What the
    /// provider did is known all the same: an answer that had failed is not the router's loss
    /// (Codex pass 2).
    unsent: bool,
    /// The provider's answer was whole, and its document does not fit a hop event: the proxy's
    /// failure to relay it, not the provider's (Codex pass 3). Sent as an answer that is not
    /// whole. One that was not whole stays the provider's failure (Codex pass 4).
    unrelayable: bool,
}

impl Ended {
    /// How the attempt ends, given whether the answer was whole and where the hop went. An
    /// unrelayable answer whose failure line the router dropped is still its cancel.
    const fn ending(self, whole: bool, hop: HopEnd) -> Ending {
        if self.unrelayable {
            let cancelled = matches!(hop, HopEnd::Closed | HopEnd::Abandoned);
            Ending::Unrelayable { cancelled }
        } else {
            Ending::Answered { whole, hop }
        }
    }

    /// Whether the provider cut the answer: a break that was ours is not logged as theirs.
    fn provider_cut(self) -> bool {
        self.end == End::Broken && !self.unrelayable
    }
}

/// Relays the answer to its end and finishes it: the provider's close, or our cut, after which
/// the provider's stream is closed and the end marker is ours.
async fn answer<B>(
    stream: &mut ProxyStream,
    assembler: &mut Option<Assembler>,
    (body, cut): (B, Option<u32>),
    hop: &mut Hop<'_>,
    marks: &mut Marks,
) -> Ended
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    // `relay` owns the body: it is dropped, closing the provider's stream, when relay returns.
    let end = relay(stream, assembler, (body, cut), hop, marks).await;
    let cut_short = end == End::Cut;
    let (mut sent, mut unrelayable) = (true, false);
    let mut end = match end {
        End::Cut => {
            sent = assembler.is_some() || hop.done().await;
            End::Closed
        }
        End::Closed => match finish(stream, assembler.as_mut(), hop).await {
            End::HopLost => {
                sent = false;
                End::Closed
            }
            end => end,
        },
        End::Broken | End::HopLost => end,
    };
    if end == End::Closed && sent && assembler.is_some() {
        let finish = stream.cleaner().last_finish();
        match send_document(assembler.as_ref(), hop).await {
            Ok(taken) => sent = taken,
            // No hop event holds it: a whole generation cannot be relayed, reported as not whole.
            // One that was not whole is the provider's, and its meta line says so.
            Err(DocumentTooLarge) if whole(stream.totals(), cut_short, finish.as_deref()) => {
                (end, unrelayable) = (End::Broken, true);
            }
            Err(DocumentTooLarge) => {}
        }
    }
    Ended { end, cut_short, unsent: !sent, unrelayable }
}

/// Relays provider frames until the provider closes, breaks, stalls, the hop goes, or the answer
/// reaches its cut (`cut`, output events counted with reasoning).
async fn relay<B>(
    stream: &mut ProxyStream,
    assembler: &mut Option<Assembler>,
    (mut body, cut): (B, Option<u32>),
    hop: &mut Hop<'_>,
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
            if !hop.first().await {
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
async fn forward(out: &[u8], assembler: Option<&mut Assembler>, hop: &mut Hop<'_>) -> Option<End> {
    if out.is_empty() {
        return None;
    }
    match assembler {
        Some(assembler) => assembler.stream(out).err().map(|_| End::Broken),
        None => (!hop.data(out).await).then_some(End::HopLost),
    }
}

/// The provider closed cleanly: an unterminated last event is completed and handed on.
async fn finish(
    stream: &mut ProxyStream,
    assembler: Option<&mut Assembler>,
    hop: &mut Hop<'_>,
) -> End {
    let mut out = Vec::new();
    if stream.finish(&mut out).is_err() {
        return End::Broken;
    }
    forward(&out, assembler, hop).await.unwrap_or(End::Closed)
}

/// The one `data:` event of a customer who did not stream (C9); whether the hop took it.
async fn send_document(
    assembler: Option<&Assembler>,
    hop: &mut Hop<'_>,
) -> Result<bool, DocumentTooLarge> {
    let Some(assembler) = assembler else { return Ok(true) };
    let mut document = Vec::new();
    assembler.finish(&mut document);
    hop.document(&document).await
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
    let complete = end == End::Closed && whole(totals, cut_short, finish.as_deref());
    let finish = if cut_whole { Some("length".to_owned()) } else { finish };
    let usage = match totals.usage {
        Some(Ok(tokens)) if !cut_short => Some(hop_usage(&tokens)),
        _ => None,
    };
    Meta {
        usage,
        raw_model: totals.raw_model.map(|m| m.as_str().to_owned()).filter(|m| model_id_ok(m)),
        complete,
        finish,
        timings,
        group,
    }
}

/// Whether an answer that closed cleanly is a whole generation: the shared test (a finish reason or
/// [DONE], no error event), or cut at the customer's limit before any error, and not ended by the
/// provider with "error" (C8).
fn whole(totals: &Totals, cut_short: bool, finish: Option<&str>) -> bool {
    let errored = totals.errors > 0 || finish == Some("error");
    !errored && (totals.complete() || cut_short)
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
        let mut hop = Hop::new(&tx, Instant::now(), FIRST_TOKEN_MAX, None);
        let mut marks = Marks::default();
        let ended = answer(&mut stream, &mut None, (body, Some(3)), &mut hop, &mut marks).await;
        let cut = Ended { end: End::Closed, cut_short: true, unsent: false, unrelayable: false };
        assert_eq!(ended, cut);
        let (end, cut) = (ended.end, ended.cut_short);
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

    /// One provider chunk of DeepSeek with `rest` after its model.
    fn deepseek_chunk(rest: &str) -> Bytes {
        Bytes::from(format!(
            "data: {{\"id\":\"x\",\"object\":\"chat.completion.chunk\",\"created\":1,\
             \"model\":\"deepseek-ai/DeepSeek-V4.1-Flash\",{rest}}}\n\n"
        ))
    }

    /// A DeepSeek answer of three tokens as its provider streams it; `whole` with its finish
    /// reason, its usage and the end marker, else closed after the last token.
    fn deepseek_answer(whole: bool) -> Vec<Bytes> {
        let delta = |delta: &str, finish: &str| {
            let choice = format!(r#"{{"index":0,"delta":{delta},"finish_reason":{finish}}}"#);
            deepseek_chunk(&format!(r#""choices":[{choice}]"#))
        };
        let mut chunks = vec![delta(r#"{"role":"assistant","content":""}"#, "null")];
        for text in ["Hello", ", ", "world"] {
            chunks.push(delta(&format!(r#"{{"content":"{text}"}}"#), "null"));
        }
        if whole {
            chunks.push(delta("{}", r#""stop""#));
            chunks.push(deepseek_chunk(
                r#""choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":4}}"#,
            ));
            chunks.push(Bytes::from_static(DONE_TEXT.as_bytes()));
        }
        chunks
    }

    /// What the hop is sent for `provider`'s chunks, through the pump's own relay, report and
    /// writer: for request 1, streamed or as a document, cut at `cut` tokens or not, with the
    /// timings and the group sn46-hop's captured streams were reported with.
    async fn pumped(
        model: (Model, &'static str),
        provider: Vec<Bytes>,
        document: bool,
        cut: Option<u32>,
    ) -> Vec<u8> {
        pumped_ended(model, provider, document, cut).await.0
    }

    /// As [`pumped`], with how the answer ended.
    async fn pumped_ended(
        (model, returned): (Model, &'static str),
        provider: Vec<Bytes>,
        document: bool,
        cut: Option<u32>,
    ) -> (Vec<u8>, Ended) {
        let cleaner = cleaner(model, RequestId::from_random(1)).unwrap();
        let mut stream = ProxyStream::new(cleaner, returned, sn46_hop::sse::EVENT_BYTES_MAX);
        if let Some(limit) = cut {
            stream.cut_at(limit);
        }
        let mut assembler = document.then(Assembler::new);
        let (chunks, body) = crate::channel::channel();
        for chunk in provider {
            chunks.send(chunk).await.unwrap();
        }
        drop(chunks);
        let (tx, mut rx) = mpsc::channel(64);
        let mut hop = Hop::new(&tx, Instant::now(), FIRST_TOKEN_MAX, None);
        let mut marks = Marks::default();
        let ended = answer(&mut stream, &mut assembler, (body, cut), &mut hop, &mut marks).await;
        let timings = ProxyTimings {
            verified_micros: 1_200,
            connected_micros: 0,
            headers_micros: 250_000,
            first_token_micros: 400_000,
            provider_status: 200,
            reused_connection: false,
            ttft_ms: 398,
            tokens_per_sec: 90,
        };
        let group = GroupNow { id: 259, capacity: 20, in_flight: 4 };
        let finish = stream.cleaner().last_finish();
        let how = (ended.end, ended.cut_short);
        assert!(hop.meta(&meta(stream.totals(), how, timings, group, finish)).await);
        drop(tx);
        let mut sent = Vec::new();
        while let Some(bytes) = rx.recv().await {
            sent.extend_from_slice(&bytes);
        }
        (sent, ended)
    }

    /// The wire does not change (Part H): what the pump sends for a provider's answer is, byte
    /// for byte, the hop stream sn46-hop holds as captured before `HopWriter` wrote it. The
    /// fixtures are copies of `sn46-hop/tests/fixtures/hop/*.sse`.
    #[tokio::test]
    async fn the_pump_writes_the_captured_hop_streams_byte_for_byte() {
        macro_rules! captured {
            ($name:literal) => {
                &include_bytes!(concat!("../tests/fixtures/hop/", $name, ".sse"))[..]
            };
        }
        let deepseek = (Model::DeepSeekV41Flash, "deepseek-ai/DeepSeek-V4.1-Flash");
        let kimi = (Model::KimiK31Pro, "kimi-k3.1-pro");
        let kimi_answer = || (0..10).map(kimi_chunk).collect::<Vec<_>>();
        let cases = [
            ("stream", captured!("stream"), deepseek, deepseek_answer(true), false, None),
            ("document", captured!("document"), deepseek, deepseek_answer(true), true, None),
            ("broken", captured!("broken"), deepseek, deepseek_answer(false), false, None),
            (
                "broken-document",
                captured!("broken-document"),
                deepseek,
                deepseek_answer(false),
                true,
                None,
            ),
            ("cut", captured!("cut"), kimi, kimi_answer(), false, Some(3)),
            ("cut-document", captured!("cut-document"), kimi, kimi_answer(), true, Some(3)),
        ];
        for (name, captured, model, provider, document, cut) in cases {
            let sent = pumped(model, provider, document, cut).await;
            let (sent, captured) = (String::from_utf8(sent).unwrap(), str::from_utf8(captured));
            assert_eq!(sent, captured.unwrap(), "{name}");
        }
        assert_eq!(&HopWriter::new().failed()[..], captured!("failed"), "an unrelayable answer");
    }

    /// A provider's body that takes the hop's reading side with it when it ends: the router
    /// leaves just as the answer is over, with its document still to send.
    struct LeavingAtTheEnd<B>(B, Option<mpsc::Receiver<Bytes>>);

    impl<B: hyper::body::Body<Data = Bytes> + Unpin> hyper::body::Body for LeavingAtTheEnd<B> {
        type Data = Bytes;
        type Error = B::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, B::Error>>> {
            let frame = std::pin::Pin::new(&mut self.0).poll_frame(cx);
            if matches!(frame, std::task::Poll::Ready(None)) {
                self.1 = None;
            }
            frame
        }
    }

    /// How a document answer ends for the memory when the router leaves before its document is
    /// sent: the meta the proxy would have sent, and where the answer went.
    async fn left_before_the_document(provider: Vec<Bytes>) -> (Meta, HopEnd) {
        let cleaner = cleaner(Model::DeepSeekV41Flash, RequestId::from_random(1)).unwrap();
        let returned = "deepseek-ai/DeepSeek-V4.1-Flash";
        let mut stream = ProxyStream::new(cleaner, returned, sn46_hop::sse::EVENT_BYTES_MAX);
        let (chunks, body) = crate::channel::channel();
        for chunk in provider {
            chunks.send(chunk).await.unwrap();
        }
        drop(chunks);
        let (tx, rx) = mpsc::channel(64);
        let body = LeavingAtTheEnd(body, Some(rx));
        let mut hop = Hop::new(&tx, Instant::now(), FIRST_TOKEN_MAX, None);
        let mut assembler = Some(Assembler::new());
        let mut marks = Marks::default();
        let ended = answer(&mut stream, &mut assembler, (body, None), &mut hop, &mut marks).await;
        let left = Ended { end: End::Closed, cut_short: false, unsent: true, unrelayable: false };
        assert_eq!(ended, left);
        let group = GroupNow { id: 259, capacity: 20, in_flight: 4 };
        let finish = stream.cleaner().last_finish();
        let ended = (ended.end, ended.cut_short);
        let meta = meta(stream.totals(), ended, ProxyTimings::default(), group, finish);
        let hop = hop_end(End::Closed, meta.complete, false, tx.is_closed());
        (meta, hop)
    }

    /// It read as the router's loss, which a recovering router pays for (Codex pass 2).
    #[tokio::test]
    async fn an_answer_that_had_failed_stays_failed_when_its_document_cannot_be_sent() {
        use crate::ending::{Ending, closing};
        let (meta, hop) = left_before_the_document(deepseek_answer(false)).await;
        assert!(!meta.complete && hop == HopEnd::Abandoned, "{meta:?} {hop:?}");
        let kept = closing(Ending::Answered { whole: meta.complete, hop }, 0, false);
        assert_eq!(kept.remembered, Some(sn46_hop::format::CompletionStatus::Failed));
        // A whole one is the router's loss, with the usage a recovering router pays by.
        let (meta, hop) = left_before_the_document(deepseek_answer(true)).await;
        assert!(meta.complete && meta.usage.is_some() && hop == HopEnd::Closed, "{meta:?}");
        let kept = closing(Ending::Answered { whole: meta.complete, hop }, 0, false);
        assert_eq!(kept.remembered, Some(sn46_hop::format::CompletionStatus::RouterGone));
    }

    /// What the router reads of a document answer whose text is `text`, JSON-escaped as a
    /// provider writes it: how many documents, the bytes of the last, and whether it is whole;
    /// and whether the proxy could relay it.
    async fn document_of(text: &str) -> ((usize, usize, Option<bool>), bool) {
        let mut answer = deepseek_answer(true);
        let pieces = text.as_bytes().chunks(2 * 1024 * 1024).map(|piece| {
            let piece = str::from_utf8(piece).unwrap();
            deepseek_chunk(&format!(
                r#""choices":[{{"index":0,"delta":{{"content":"{piece}"}},"finish_reason":null}}]"#
            ))
        });
        answer.splice(1..=3, pieces);
        let deepseek = (Model::DeepSeekV41Flash, "deepseek-ai/DeepSeek-V4.1-Flash");
        let (sent, ended) = pumped_ended(deepseek, answer, true, None).await;
        let (mut documents, mut bytes, mut whole) = (0, 0, None);
        let read = sn46_hop::stream::HopReader::new().feed(&sent, |item| match item {
            sn46_hop::stream::HopItem::Data { data, .. } => {
                (documents, bytes) = (documents + 1, data.len());
            }
            sn46_hop::stream::HopItem::Meta { meta, .. } => whole = Some(meta.complete),
            sn46_hop::stream::HopItem::First => {}
        });
        assert!(read.is_ok(), "the router reads what was sent: {read:?}");
        ((documents, bytes, whole), !ended.unrelayable)
    }

    /// The text of an answer may be as large as a hop event, and its document is larger: the
    /// router's reader fails the stream at such an event, so none is sent and the answer ends as
    /// one that is not whole. Escapes count as written, two bytes for one of the customer's.
    #[tokio::test]
    async fn a_document_is_sent_up_to_the_hop_event_limit_and_ends_not_whole_beyond_it() {
        let most = sn46_hop::sse::EVENT_BYTES_MAX - 8;
        let ((_, small, _), _) = document_of("aa").await;
        // Two-byte pieces, split evenly over the provider's events: plain, then all escapes.
        for piece in ["aa", r"\n"] {
            let fits = piece.repeat((most - (small - 2)) / 2);
            let sent = (1, most - (most - small) % 2, Some(true));
            assert_eq!(document_of(&fits).await, (sent, true));
            let over = piece.repeat(fits.len() / 2 + 1);
            assert_eq!(document_of(&over).await, ((0, 0, Some(false)), false), "{piece}");
        }
    }

    /// Codex pass 3: a whole answer whose document no hop event holds was the provider's cut,
    /// counted as its error. The provider did nothing wrong: the attempt is unrelayable, and the
    /// router still reads an answer that is not whole.
    #[tokio::test]
    async fn a_document_too_large_to_relay_is_the_proxys_failure_not_the_providers() {
        use crate::ending::closing;
        let over = "a".repeat(sn46_hop::sse::EVENT_BYTES_MAX);
        let mut answer = deepseek_answer(true);
        let pieces = over.as_bytes().chunks(2 * 1024 * 1024).map(|piece| {
            let piece = str::from_utf8(piece).unwrap();
            deepseek_chunk(&format!(
                r#""choices":[{{"index":0,"delta":{{"content":"{piece}"}},"finish_reason":null}}]"#
            ))
        });
        answer.splice(1..=3, pieces);
        let deepseek = (Model::DeepSeekV41Flash, "deepseek-ai/DeepSeek-V4.1-Flash");
        let (_, ended) = pumped_ended(deepseek, answer, true, None).await;
        assert!(ended.unrelayable && ended.end == End::Broken, "{ended:?}");
        assert!(!ended.provider_cut(), "no ProviderCut is logged");
        let ending = ended.ending(false, HopEnd::Delivered);
        assert_eq!(ending, Ending::Unrelayable { cancelled: false });
        let kept = closing(ending, 0, false);
        assert_eq!(kept.count, None, "not the provider's error");
        assert_eq!(kept.remembered, Some(sn46_hop::format::CompletionStatus::Failed));
        // Codex pass 4: the router dropped the answer before its failure line; still its cancel.
        let kept = closing(ended.ending(false, HopEnd::Abandoned), 0, false);
        assert_eq!(kept.cancelled, Some(crate::ending::Stage::Answer), "{kept:?}");
        assert_eq!(
            (kept.count, kept.remembered),
            (None, Some(sn46_hop::format::CompletionStatus::Failed))
        );
    }

    /// Codex pass 4: an answer the provider closed before it was whole, whose document no hop
    /// event holds, stays the provider's failure: counted as its error, the router told it is not
    /// whole.
    #[tokio::test]
    async fn an_oversized_answer_that_was_not_whole_stays_the_providers_failure() {
        use crate::ending::closing;
        let over = "a".repeat(sn46_hop::sse::EVENT_BYTES_MAX);
        let mut answer = deepseek_answer(false);
        let pieces = over.as_bytes().chunks(2 * 1024 * 1024).map(|piece| {
            let piece = str::from_utf8(piece).unwrap();
            deepseek_chunk(&format!(
                r#""choices":[{{"index":0,"delta":{{"content":"{piece}"}},"finish_reason":null}}]"#
            ))
        });
        answer.splice(1..=3, pieces);
        let deepseek = (Model::DeepSeekV41Flash, "deepseek-ai/DeepSeek-V4.1-Flash");
        let (sent, ended) = pumped_ended(deepseek, answer, true, None).await;
        assert!(!ended.unrelayable && ended.end == End::Closed, "{ended:?}");
        let kept = closing(ended.ending(false, HopEnd::Delivered), 0, false);
        assert_eq!(kept.count, Some(crate::ending::Count::ProviderError), "{kept:?}");
        let mut whole = None;
        let read = sn46_hop::stream::HopReader::new().feed(&sent, |item| {
            if let sn46_hop::stream::HopItem::Meta { meta, .. } = item {
                whole = Some(meta.complete);
            }
        });
        assert!(read.is_ok() && whole == Some(false), "{read:?} {whole:?}");
    }

    /// The hop's writer puts `data: ` before each line, and the reader joins them again.
    #[tokio::test]
    async fn a_usage_object_split_over_data_lines_reaches_the_router_as_one_document() {
        let mut answer = deepseek_answer(true);
        answer[5] = Bytes::from_static(
            b"data: {\"id\":\"x\",\"object\":\"chat.completion.chunk\",\"choices\":[],\
              \"usage\":{\"prompt_tokens\":12,\ndata: \"completion_tokens\":3,\r\n\
              data: \"total_tokens\":15}}\n\n",
        );
        let deepseek = (Model::DeepSeekV41Flash, "deepseek-ai/DeepSeek-V4.1-Flash");
        let sent = pumped(deepseek, answer, true, None).await;
        let mut reader = sn46_hop::stream::HopReader::new();
        let mut documents = Vec::new();
        let read = reader.feed(&sent, |item| {
            if let sn46_hop::stream::HopItem::Data { data, .. } = item {
                documents.push(data.to_vec());
            }
        });
        assert!(read.is_ok() && reader.end(|_| {}).is_ok());
        assert_eq!(documents.len(), 1, "one data event");
        let document: serde_json::Value = serde_json::from_slice(&documents[0]).unwrap();
        assert_eq!(document["usage"]["prompt_tokens"], 12);
        assert_eq!(document["usage"]["total_tokens"], 15);
        assert_eq!(document["choices"][0]["message"]["content"], "Hello, world");
    }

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
