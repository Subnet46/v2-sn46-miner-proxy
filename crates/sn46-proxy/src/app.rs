//! What one boot of the proxy holds. Built once in `main`, shared by every connection.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use sn46_hop::accept::AcceptorShards;
use sn46_log::sink::Logger;
use sn46_types::ids::{Hotkey, ProxyIdentity};
use sn46_types::trust::PublicKey;

use crate::dstack::Dstack;

#[derive(Debug)]
pub struct App {
    /// SHA-256 of the boot key's SPKI: what envelopes are addressed to.
    pub identity: ProxyIdentity,
    /// The miner's public hotkey (`SN46_HOTKEY`), bound into every quote.
    pub hotkey: Hotkey,
    /// Random per boot: routers see a restart in `/v1/state`.
    pub boot_id: u64,
    pub dstack: Dstack,
    pub log: Arc<Logger>,
    /// The fleet root every chain must start at.
    pub root: PublicKey,
    pub acceptor: AcceptorShards,
    /// The newest snapshot version taken; 0 before the first.
    pub snapshot_version: AtomicU64,
}

impl App {
    /// What a forwarded snapshot is judged by.
    pub fn holder(&self) -> crate::trust::Holder<'_> {
        crate::trust::Holder { shards: &self.acceptor, root: &self.root, hotkey: &self.hotkey }
    }

    /// Logs `event` now.
    pub fn log(&self, event: &impl sn46_log::Event) {
        let at = sn46_types::ids::UnixMillis::new(crate::clock::now_ms());
        self.log.log(at, event);
    }
}
