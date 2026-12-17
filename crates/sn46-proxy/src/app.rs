//! What one boot of the proxy holds. Built once in `main`, shared by every connection.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use sn46_hop::accept::AcceptorShards;
use sn46_hop::format::Completion;
use sn46_log::events::ProxyEvent;
use sn46_log::sink::Logger;
use sn46_recall::Recall;
use sn46_types::ids::{Hotkey, Model, Provider, ProxyIdentity};
use sn46_types::trust::PublicKey;

use crate::dstack::Dstack;
use crate::egress::Egress;
use crate::upstream::{ModelUpstream, Upstream};

/// Attempts the completion memory keeps (20 minutes of RouterPlus traffic with room to spare).
pub const RECALL_ENTRIES: usize = 1 << 17;

#[derive(Debug)]
pub struct App {
    /// SHA-256 of the boot key's SPKI: what envelopes are addressed to.
    pub identity: ProxyIdentity,
    /// The miner's public hotkey (`SN46_HOTKEY`), bound into every quote.
    pub hotkey: Hotkey,
    /// Random per boot: routers see a restart in `/v1/state`.
    pub boot_id: u64,
    pub dstack: Dstack,
    pub log: std::sync::Arc<Logger>,
    /// The fleet root every chain must start at.
    pub root: PublicKey,
    pub acceptor: AcceptorShards,
    /// The newest snapshot version taken; 0 before the first. The lock is held from the version
    /// check to the version update, so two forwarded snapshots are applied one after the other
    /// (Codex pass 1).
    pub snapshot_version: Mutex<u64>,
    /// The rate cards of the snapshots taken, and the model each names (ADR 0028).
    pub rates: Mutex<crate::model::Rates>,
    /// The memory all attempt bodies may hold at once.
    pub budget: crate::budget::Budget,
    /// One per provider the miner gave keys for, in provider order.
    pub upstreams: Vec<Upstream>,
    pub egress: Egress,
    pub recall: Mutex<Recall>,
    pub counters: Counters,
}

/// What the heartbeat reports.
#[derive(Debug, Default)]
pub struct Counters {
    pub served: AtomicU64,
    pub refused: AtomicU64,
    pub provider_errors: AtomicU64,
}

impl Counters {
    pub fn served(&self) {
        self.served.fetch_add(1, Ordering::Relaxed);
    }
    pub fn refused(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
    }
    pub fn provider_error(&self) {
        self.provider_errors.fetch_add(1, Ordering::Relaxed);
    }
}

impl App {
    /// Logs `event` now.
    pub fn log(&self, event: &impl sn46_log::Event) {
        let at = sn46_types::ids::UnixMillis::new(crate::clock::now_ms());
        self.log.log(at, event);
    }

    /// What a forwarded snapshot is judged by.
    pub fn holder(&self) -> crate::trust::Holder<'_> {
        crate::trust::Holder { shards: &self.acceptor, root: &self.root, hotkey: &self.hotkey }
    }

    /// The upstream of `provider`, if the miner gave keys for it.
    pub fn upstream(&self, provider: Provider) -> Option<&Upstream> {
        self.upstreams.iter().find(|up| up.entry.provider == provider)
    }

    /// The upstream of `provider` and its `model`, if the miner gave keys for it and it serves
    /// the model here.
    pub fn served(&self, provider: Provider, model: Model) -> Option<(&Upstream, &ModelUpstream)> {
        let up = self.upstream(provider)?;
        Some((up, up.model(model)?))
    }

    /// The upstream and pool a reservation was made in, even if the model no longer serves.
    pub fn reserved(
        &self,
        provider: Provider,
        model: Model,
    ) -> Option<(&Upstream, &ModelUpstream)> {
        let up = self.upstream(provider)?;
        Some((up, up.pool(model)?))
    }

    pub fn rates(&self) -> std::sync::MutexGuard<'_, crate::model::Rates> {
        self.rates.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn recall(&self) -> std::sync::MutexGuard<'_, Recall> {
        self.recall.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Remembers a finished attempt; logs when the memory had to drop its oldest entries.
    pub fn remember(&self, completion: Completion) {
        let mut recall = self.recall();
        let before = recall.evicted();
        recall.record(completion);
        let evicted = recall.evicted();
        drop(recall);
        if evicted > before {
            self.log(&ProxyEvent::CompletionEvicted { entries: evicted });
        }
    }
}

/// A proxy for in-process tests: a fresh boot key, the given providers, its log written to `out`.
#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests (STYLE.md)")]
pub fn for_tests(
    out: impl std::io::Write + Send + 'static,
    upstreams: Vec<Upstream>,
) -> std::sync::Arc<App> {
    let (log, _writer) = Logger::start(out, sn46_log::Level::Info, 64).unwrap();
    let key = crate::tls::boot_key().unwrap();
    std::sync::Arc::new(App {
        identity: key.identity,
        hotkey: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".parse().unwrap(),
        boot_id: 1,
        dstack: Dstack::new("/nonexistent"),
        log,
        root: [1; 32],
        acceptor: crate::trust::acceptor(key.identity, [1; 32]).unwrap(),
        snapshot_version: Mutex::new(0),
        rates: Mutex::default(),
        budget: crate::budget::Budget::new(crate::budget::TOTAL_KIB),
        upstreams,
        egress: Egress::new().unwrap(),
        recall: Mutex::new(Recall::new(16).unwrap()),
        counters: Counters::default(),
    })
}
