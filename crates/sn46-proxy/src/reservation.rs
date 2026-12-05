//! A key chosen for an attempt, held until the call ends. The pool counted it in flight when it
//! chose it, so every way out must give it back: [`Reservation::finish`] when the call ends, and
//! `Drop` when the attempt's future is dropped half way (a router resetting its stream while the
//! provider has not answered yet). Dropped unfinished, the key is released as failed, the attempt
//! is remembered as `router_gone`, so a recovering router still finds it (Codex pass 1), and logged
//! as cancelled before the provider answered (issue 07).

use std::sync::Arc;

use sn46_groups::{KeyId, Outcome};
use sn46_hop::format::CompletionStatus;
use sn46_types::ids::{Model, Provider};

use crate::app::App;
use crate::chat::done;
use crate::clock;
use crate::pump::Attempt;
use crate::upload::Claimed;
use crate::upstream::{ModelUpstream, Upstream, group_id};

#[derive(Debug)]
pub struct Reservation {
    app: Arc<App>,
    provider: Provider,
    model: Model,
    id: KeyId,
    attempt: Attempt,
    open: bool,
}

impl Reservation {
    pub fn new(
        app: Arc<App>,
        (provider, model): (Provider, Model),
        id: KeyId,
        attempt: Attempt,
    ) -> Self {
        Self { app, provider, model, id, attempt, open: true }
    }

    pub const fn id(&self) -> KeyId {
        self.id
    }

    pub fn app(&self) -> &Arc<App> {
        &self.app
    }

    /// The upstream the key belongs to, and the model it was chosen for.
    pub fn upstream(&self) -> Option<(&Upstream, &ModelUpstream)> {
        self.app.reserved(self.provider, self.model)
    }

    /// The call ended: the pool learns from `outcome`. Remembering the attempt is the caller's.
    pub fn finish(mut self, outcome: Outcome) {
        self.open = false;
        if let Some(served) = self.app.reserved(self.provider, self.model) {
            done(&self.app, served, self.id, outcome);
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        self.open = false;
        let attempt = self.attempt;
        let ids = Claimed::from_envelope(&attempt.envelope);
        self.app.log(&ids.cancelled("provider", attempt.body_bytes, attempt.started.elapsed()));
        let Some(served) = self.app.reserved(self.provider, self.model) else { return };
        done(&self.app, served, self.id, Outcome::Failed);
        let served = sn46_recall::Served {
            provider: self.provider,
            group: group_id(self.provider, self.id),
            usage: None,
            own_output: 0,
            raw_model: None,
            status: CompletionStatus::RouterGone,
            timings: sn46_log::trace::ProxyTimings::default(),
        };
        self.app.remember(sn46_recall::entry(&attempt.envelope, served, clock::now_ms()));
    }
}
