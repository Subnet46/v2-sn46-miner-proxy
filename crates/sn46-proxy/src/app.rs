//! What one boot of the proxy holds. Built once in `main`, shared by every connection.

use std::sync::Arc;

use sn46_log::sink::Logger;
use sn46_types::ids::{Hotkey, ProxyIdentity};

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
}

impl App {
    /// Logs `event` now.
    pub fn log(&self, event: &impl sn46_log::Event) {
        let at = sn46_types::ids::UnixMillis::new(crate::clock::now_ms());
        self.log.log(at, event);
    }
}
