//! The boot probe (ADR 0028, decision 5): each model a provider's keys are to serve is asked once
//! per key, in the model's own serving mode and form, for at most [`PROBE_TOKENS`] tokens. A key
//! the provider answers that it does not serve the model with (a client error other than a refused
//! key or a busy account, or an answer naming another model) is left out for that model, with a
//! logged reason; a model left out for every key is not served at all. An answer that does not
//! come, or a server error, leaves nothing out: the key's pool learns from real traffic.
//!
//! The probe runs beside the listener: until it ends, every declared model is served.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use sn46_groups::KeyId;
use sn46_hop::head::Meaning;
use sn46_log::Detail;
use sn46_log::events::ProxyEvent;
use sn46_types::request::OutputLimit;
use sn46_types::upstream::ModelCheck;
use sn46_wire::rewrite::Outgoing;
use sn46_wire::stream::ProxyStream;

use crate::app::App;
use crate::upstream::{ModelUpstream, Upstream, view_id};

/// The output limit of a probe: enough for a thinking model to start.
pub const PROBE_TOKENS: u32 = 16;
/// How long one probe may take, headers and answer.
pub const PROBE_WAIT: Duration = Duration::from_secs(30);

/// What a probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// The provider served the model with the key, or did not say it cannot.
    Serves,
    /// The provider does not serve the model with the key: its status (200 for an answer naming
    /// another model) and a fixed word.
    LeftOut { status: u16, why: &'static str },
}

/// Probes every declared (provider, model, key) at once, and leaves out what fails.
pub async fn probe_all(app: Arc<App>) {
    let mut probes = tokio::task::JoinSet::new();
    for (u, up) in app.upstreams.iter().enumerate() {
        for m in 0..up.models.len() {
            for k in 0..up.keys.len() {
                probes.spawn(probe_one(Arc::clone(&app), u, m, k));
            }
        }
    }
    while probes.join_next().await.is_some() {}
}

async fn probe_one(app: Arc<App>, upstream: usize, model: usize, key: usize) {
    let Some(up) = app.upstreams.get(upstream) else { return };
    let Some(mu) = up.models.get(model) else { return };
    let Some(id) = KeyId::new(u8::try_from(key).unwrap_or(u8::MAX)) else { return };
    let found = tokio::time::timeout(PROBE_WAIT, ask(&app, up, mu, id)).await;
    let Ok(Found::LeftOut { status, why }) = found else { return };
    mu.leave_out(id);
    let group = mu.pool().group_view(id, crate::clock::now_ms());
    let slot = group.map_or(0, |view| view_id(up.entry.provider, &view));
    let detail =
        Detail::from_untrusted(&format!("probe {} {why}: left out", mu.entry.upstream_model));
    app.log(&ProxyEvent::ProviderError { slot, provider: up.entry.provider, status, detail });
}

/// One probe request through key `id`, read until its answer names a model.
async fn ask(app: &App, up: &Upstream, mu: &ModelUpstream, id: KeyId) -> Found {
    let (Some(key), Some(body)) = (up.key(id), probe_body(mu)) else { return Found::Serves };
    let Ok(response) = app.egress.send(&up.url, key, body, crate::egress::HEADERS_TIMEOUT).await
    else {
        return Found::Serves;
    };
    let status = response.status().as_u16();
    if status != 200 {
        return if cannot_serve(status) {
            Found::LeftOut { status, why: "refused" }
        } else {
            Found::Serves
        };
    }
    let Some(cleaner) = crate::pump::model_cleaner(mu.model()) else { return Found::Serves };
    let mut stream =
        ProxyStream::new(cleaner, mu.entry.returned_model, sn46_hop::sse::EVENT_BYTES_MAX);
    let mut body = response.into_body();
    let mut out = Vec::new();
    while stream.totals().raw_model.is_none() {
        let Some(Ok(frame)) = body.frame().await else { break };
        let Some(data) = frame.data_ref() else { continue };
        out.clear();
        if stream.feed(data, &mut out).is_err() {
            break;
        }
    }
    // Dropping the body closes the provider's stream: a probe is not read to its end.
    match stream.totals().model {
        ModelCheck::Other => Found::LeftOut { status, why: "another_model" },
        ModelCheck::Expected | ModelCheck::Unnamed => Found::Serves,
    }
}

/// A short question in the model's own request form, at [`PROBE_TOKENS`].
fn probe_body(mu: &ModelUpstream) -> Option<Bytes> {
    let model = mu.model();
    let asked = format!(
        r#"{{"model":"{}","messages":[{{"role":"user","content":"Say OK."}}]}}"#,
        model.public_id()
    );
    let limit = OutputLimit::new(PROBE_TOKENS, false).ok()?;
    let outgoing = Outgoing { mode: model.mode(), limit, stream: true };
    let mut body = Vec::new();
    mu.rewrite.apply(asked.as_bytes(), outgoing, &mut body).ok()?;
    Some(Bytes::from(body))
}

/// A status by which a provider says it does not serve the request: a client error, but not a
/// refused key or an unpaid account (401-403: dead for every model, the pool learns), a timeout
/// (408) or a busy account (429).
pub const fn cannot_serve(status: u16) -> bool {
    matches!(Meaning::of(status), Meaning::Request(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The status table this module held before `Meaning` (Part H).
    #[test]
    fn every_status_leaves_a_model_out_or_not_as_before_meaning() {
        for status in 0..=599 {
            let before = matches!(status, 400..=499) && !matches!(status, 401..=403 | 408 | 429);
            assert_eq!(cannot_serve(status), before, "{status}");
        }
    }
}
