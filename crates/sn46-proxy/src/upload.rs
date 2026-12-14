//! An attempt's body, read within the upload deadline, and the line the proxy logs when the read
//! does not finish (issue 07): the deadline passed, the read failed, or the router cancelled the
//! attempt. A router that still listens is told the upload did not finish, and why
//! ([`Unread::head`]); one that reset its stream sees only that it ended. These lines say what
//! the proxy saw.

use std::error::Error;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::HeaderMap;
use sn46_hop::head::{Head, UploadEnd};
use sn46_hop::http::ENVELOPE_HEADER;
use sn46_log::Opt;
use sn46_log::events::ProxyEvent;
use sn46_types::attest::{ENVELOPE_LEN, Envelope};
use sn46_types::ids::{AttemptNo, RequestId, SlotNo};

use crate::ending::Stage;

/// The deepest error chain walked to find what ended a read (hyper wraps h2's error once).
pub const CAUSES_MAX: usize = 8;

/// Why a body read stopped before its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// The upload deadline passed.
    Deadline,
    /// More than the limit arrived.
    TooLarge,
    /// The router reset the stream with `CANCEL`: it gave the attempt up.
    Cancelled,
    /// The router reset the stream with another reason.
    Reset,
    /// The connection broke or was closed under the stream.
    ConnectionLost,
    /// Anything else hyper or h2 refused (a body longer than its `content-length`, a bad frame).
    Protocol,
}

impl Stop {
    /// The fixed word a failed read is logged with.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Deadline => "deadline",
            Self::TooLarge => "too_large",
            Self::Cancelled => "cancelled",
            Self::Reset => "stream_reset",
            Self::ConnectionLost => "connection_lost",
            Self::Protocol => "protocol",
        }
    }
}

/// A read that stopped: why, and how many body bytes had arrived by then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unread {
    pub stop: Stop,
    pub bytes: u64,
}

/// The ids an attempt's line carries: from its envelope, or before the body is read (so before
/// the envelope can be verified) from what its header claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claimed {
    pub rid: Opt<RequestId>,
    pub attempt: Opt<AttemptNo>,
    pub slot: Opt<SlotNo>,
}

impl Claimed {
    /// What the envelope header says, unverified; `-` for each id when it is missing or unreadable.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let envelope = crate::admit::header::<ENVELOPE_LEN>(headers, ENVELOPE_HEADER)
            .and_then(|bytes| Envelope::from_bytes(&bytes).ok());
        match envelope {
            Some(envelope) => Self::from_envelope(&envelope),
            None => Self { rid: Opt(None), attempt: Opt(None), slot: Opt(None) },
        }
    }

    pub const fn from_envelope(envelope: &Envelope) -> Self {
        Self {
            rid: Opt(Some(envelope.request)),
            attempt: Opt(Some(envelope.attempt)),
            slot: Opt(Some(envelope.slot)),
        }
    }

    /// The router cancelled the attempt at `stage`.
    pub fn cancelled(self, stage: Stage, bytes: u64, elapsed: Duration) -> ProxyEvent {
        let Self { rid, attempt, slot } = self;
        let stage = stage.as_str();
        ProxyEvent::AttemptCancelled { rid, attempt, slot, stage, bytes, elapsed_ms: ms(elapsed) }
    }
}

impl Unread {
    /// The head for this read, which was to take at most `max` bytes. Too large only when more
    /// arrived than any attempt may carry; a body that did not arrive whole, or was longer than
    /// it declared, is an unfinished upload, never the customer's payload (issue 04).
    pub fn head(self, max: usize) -> Head {
        let why = match self.stop {
            Stop::TooLarge if max >= sn46_types::request::BODY_BYTES_MAX => {
                return Head::TooLarge { limit: u64::try_from(max).unwrap_or(u64::MAX) };
            }
            Stop::Deadline => UploadEnd::Deadline,
            Stop::Cancelled | Stop::Reset | Stop::ConnectionLost => UploadEnd::Reset,
            Stop::TooLarge | Stop::Protocol => UploadEnd::Protocol,
        };
        Head::UploadUnfinished { why }
    }

    /// The line for this read: `elapsed` is the time since the request arrived.
    pub fn event(self, ids: Claimed, elapsed: Duration) -> ProxyEvent {
        let Claimed { rid, attempt, slot } = ids;
        let (bytes, elapsed_ms) = (self.bytes, ms(elapsed));
        match self.stop {
            Stop::Deadline => ProxyEvent::UploadTimedOut { rid, attempt, slot, bytes, elapsed_ms },
            Stop::Cancelled => ids.cancelled(Stage::Upload, bytes, elapsed),
            stop => {
                let why = stop.word();
                ProxyEvent::BodyReadFailed { rid, attempt, slot, bytes, elapsed_ms, why }
            }
        }
    }
}

/// An attempt from its arrival until its body is read or refused. Dropped before [`Watch::done`],
/// the handler was dropped: hyper does that when the router resets the stream (or the connection
/// goes) while the attempt waits for its budget share or its body, and the watch logs the cancel
/// with the stage and the bytes read so far.
#[derive(Debug)]
pub struct Watch<'a> {
    app: &'a crate::app::App,
    headers: &'a HeaderMap,
    started: Instant,
    stage: Stage,
    bytes: AtomicU64,
    open: bool,
}

impl<'a> Watch<'a> {
    /// Watching from arrival, waiting for the budget.
    pub const fn new(app: &'a crate::app::App, headers: &'a HeaderMap, started: Instant) -> Self {
        Self { app, headers, started, stage: Stage::Budget, bytes: AtomicU64::new(0), open: true }
    }

    /// The share was taken: the body is being read.
    pub fn reading(&mut self) {
        debug_assert!(self.open);
        self.stage = Stage::Upload;
    }

    /// Where the read reports its bytes.
    pub const fn progress(&self) -> &AtomicU64 {
        &self.bytes
    }

    /// The attempt went on or was refused with its own line: nothing to log on drop.
    pub fn done(mut self) {
        self.open = false;
    }
}

impl Drop for Watch<'_> {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        let bytes = self.bytes.load(Ordering::Relaxed);
        let ids = Claimed::from_headers(self.headers);
        self.app.log(&ids.cancelled(self.stage, bytes, self.started.elapsed()));
    }
}

/// Whole milliseconds, at most `u32::MAX` (49 days).
fn ms(elapsed: Duration) -> u32 {
    u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX)
}

/// The whole body, at most `max` bytes, within `deadline`; or why not and how much had come.
/// The buffer is sized once from the body's declared length when it has one.
/// `progress` follows the bytes read, for a [`Watch`] whose read is dropped half way.
pub async fn read_attempt<B>(
    body: B,
    max: usize,
    deadline: Duration,
    progress: &AtomicU64,
) -> Result<Bytes, Unread>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    let declared = body.size_hint().upper().and_then(|n| usize::try_from(n).ok());
    let mut buffer = BytesMut::with_capacity(declared.unwrap_or(0).min(max));
    let until = tokio::time::Instant::now().checked_add(deadline);
    let mut body = std::pin::pin!(body);
    // Bounded by the deadline: every turn waits for a frame no later than `until`.
    loop {
        let unread = |stop| Unread { stop, bytes: u64::try_from(buffer.len()).unwrap_or(u64::MAX) };
        let next = match until {
            Some(until) => tokio::time::timeout_at(until, body.frame()).await,
            None => Ok(body.frame().await),
        };
        let frame = match next {
            Err(_) => return Err(unread(Stop::Deadline)),
            Ok(None) => break,
            Ok(Some(Err(error))) => {
                let error: Box<dyn Error + Send + Sync> = error.into();
                return Err(unread(stop_of(&*error)));
            }
            Ok(Some(Ok(frame))) => frame,
        };
        let Ok(data) = frame.into_data() else { continue };
        if data.len() > max.saturating_sub(buffer.len()) {
            let bytes = buffer.len().saturating_add(data.len());
            let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
            return Err(Unread { stop: Stop::TooLarge, bytes });
        }
        buffer.extend_from_slice(&data);
        progress.store(u64::try_from(buffer.len()).unwrap_or(u64::MAX), Ordering::Relaxed);
    }
    debug_assert!(buffer.len() <= max);
    Ok(buffer.freeze())
}

/// What ended a read, from hyper's error and its causes.
pub fn stop_of(error: &(dyn Error + 'static)) -> Stop {
    let mut cause = Some(error);
    for _ in 0..CAUSES_MAX {
        let Some(error) = cause else { break };
        if let Some(h2) = error.downcast_ref::<h2::Error>() {
            return h2_stop(h2);
        }
        if error.downcast_ref::<std::io::Error>().is_some() {
            return Stop::ConnectionLost;
        }
        cause = error.source();
    }
    Stop::Protocol
}

fn h2_stop(error: &h2::Error) -> Stop {
    if error.is_io() || error.is_go_away() {
        return Stop::ConnectionLost;
    }
    if !(error.is_reset() && error.is_remote()) {
        return Stop::Protocol;
    }
    if error.reason() == Some(h2::Reason::CANCEL) { Stop::Cancelled } else { Stop::Reset }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests (STYLE.md)")]
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use hyper::body::{Frame, Incoming};
    use hyper::{Request, Response};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::sync::mpsc;

    use super::*;

    /// One piece, then nothing: never another byte nor an end.
    struct Stalls(Option<Bytes>);

    impl hyper::body::Body for Stalls {
        type Data = Bytes;
        type Error = Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            match self.0.take() {
                Some(piece) => Poll::Ready(Some(Ok(Frame::data(piece)))),
                None => Poll::Pending,
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_upload_stops_at_the_deadline_with_what_had_come() {
        let body = Stalls(Some(Bytes::from_static(&[b' '; 700])));
        let read = read_attempt(body, 1 << 20, Duration::from_secs(60), &AtomicU64::new(0)).await;
        assert_eq!(read, Err(Unread { stop: Stop::Deadline, bytes: 700 }));
    }

    #[tokio::test]
    async fn a_body_over_its_limit_stops_with_the_bytes_that_crossed_it() {
        let body = http_body_util::Full::new(Bytes::from_static(&[b' '; 300]));
        let read = read_attempt(body, 100, Duration::from_secs(1), &AtomicU64::new(0)).await;
        assert_eq!(read, Err(Unread { stop: Stop::TooLarge, bytes: 300 }));
        let body = http_body_util::Full::new(Bytes::from_static(&[b' '; 100]));
        let read =
            read_attempt(body, 100, Duration::from_secs(1), &AtomicU64::new(0)).await.unwrap();
        assert_eq!(read.len(), 100, "exactly the limit is read");
    }

    /// An h2 server whose every request body goes through [`read_attempt`], and an h2 client
    /// that sends `bytes` of a body and then does `then` to its stream or connection.
    async fn served(bytes: usize, then: Then) -> Result<Bytes, Unread> {
        let (client, server) = tokio::io::duplex(1 << 20);
        let (tx, mut rx) = mpsc::channel(1);
        let five = Duration::from_secs(5);
        let service = hyper::service::service_fn(move |request: Request<Incoming>| {
            let tx = tx.clone();
            async move {
                let progress = AtomicU64::new(0);
                let read = read_attempt(request.into_body(), 1 << 20, five, &progress).await;
                tx.send(read).await.unwrap();
                Ok::<_, Infallible>(Response::new(http_body_util::Empty::<Bytes>::new()))
            }
        });
        let builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        tokio::spawn(async move { builder.serve_connection(TokioIo::new(server), service).await });
        let (sender, connection) = h2::client::handshake(client).await.unwrap();
        let connection = tokio::spawn(connection);
        let mut sender = sender.ready().await.unwrap();
        let request = Request::post("http://proxy/v1/chat/completions").body(()).unwrap();
        let (_response, mut stream) = sender.send_request(request, false).unwrap();
        stream.send_data(Bytes::from(vec![b' '; bytes]), then == Then::End).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        match then {
            Then::End => {}
            Then::Reset(reason) => stream.send_reset(reason),
            Then::Close => {
                connection.abort();
                drop((sender, stream));
            }
        }
        rx.recv().await.unwrap()
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Then {
        End,
        Reset(h2::Reason),
        Close,
    }

    #[tokio::test]
    async fn a_router_cancelling_its_stream_is_told_from_a_reset_and_a_lost_connection() {
        assert_eq!(served(1_000, Then::End).await.map(|b| b.len()), Ok(1_000));
        let cancelled = served(1_000, Then::Reset(h2::Reason::CANCEL)).await;
        assert_eq!(cancelled, Err(Unread { stop: Stop::Cancelled, bytes: 1_000 }));
        let reset = served(2_000, Then::Reset(h2::Reason::INTERNAL_ERROR)).await;
        assert_eq!(reset, Err(Unread { stop: Stop::Reset, bytes: 2_000 }));
        let lost = served(3_000, Then::Close).await;
        assert_eq!(lost, Err(Unread { stop: Stop::ConnectionLost, bytes: 3_000 }));
    }

    #[test]
    fn each_stop_is_its_own_event() {
        let ids = Claimed { rid: Opt(None), attempt: Opt(Some(AttemptNo::FIRST)), slot: Opt(None) };
        let at = Duration::from_millis(1_234);
        let event = |stop| Unread { stop, bytes: 9 }.event(ids, at);
        assert!(matches!(
            event(Stop::Deadline),
            ProxyEvent::UploadTimedOut { bytes: 9, elapsed_ms: 1_234, .. }
        ));
        assert!(matches!(
            event(Stop::Cancelled),
            ProxyEvent::AttemptCancelled { stage: "upload", bytes: 9, elapsed_ms: 1_234, .. }
        ));
        for stop in [Stop::TooLarge, Stop::Reset, Stop::ConnectionLost, Stop::Protocol] {
            let failed = match event(stop) {
                ProxyEvent::BodyReadFailed {
                    why, bytes: 9, elapsed_ms: 1_234, attempt, ..
                } => Some((why, attempt)),
                _ => None,
            };
            assert_eq!(failed, Some((stop.word(), Opt(Some(AttemptNo::FIRST)))), "{stop:?}");
        }
    }

    #[test]
    fn the_claimed_ids_come_from_the_envelope_header_or_are_absent() {
        let mut headers = HeaderMap::new();
        let none = Claimed { rid: Opt(None), attempt: Opt(None), slot: Opt(None) };
        assert_eq!(Claimed::from_headers(&headers), none);
        headers.insert(ENVELOPE_HEADER, hyper::header::HeaderValue::from_static("00ff"));
        assert_eq!(Claimed::from_headers(&headers), none, "too short to be an envelope");
    }
}
