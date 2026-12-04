//! Who the proxy trusts and who it is paid as. The fleet root is compiled in; a router presents its
//! delegation chain once per connection and the acceptor checks it on every envelope (C11); a
//! control-signed snapshot forwarded by any router carries the newest revocation list and says
//! whether this proxy is a miner's (paid to its uid) or ours (the house, paid nothing).

use sn46_hop::accept::{Acceptor, AcceptorShards};
use sn46_hop::crypto::{ed25519_valid, random_32};
use sn46_hop::replay::{ReplayCache, ReplayConfig};
use sn46_hop::signed::{OpenError, SignedSnapshot, Trust};
use sn46_types::ids::{Hotkey, Payee, ProxyIdentity, UnixSecs};
use sn46_types::snapshot::{ProxyEntry, Snapshot};
use sn46_types::trust::PublicKey;

/// The fleet root (P0 §6), hex, compiled in by the image build (`SN46_FLEET_ROOT`). A build
/// without one has no root: the release proxy refuses to start.
pub const FLEET_ROOT_HEX: Option<&str> = option_env!("SN46_FLEET_ROOT");

/// Acceptor shards: concurrent requests rarely wait on one another.
pub const SHARDS: usize = 16;
/// The replay cache's whole memory (P0 §1: peak rate × lifetime × 24 bytes; 64 MiB carries about
/// 39,000 envelopes a second at the 70 s [`LIFETIME_MAX_SECS`] with the cache's load limit).
pub const REPLAY_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
/// How long a router's envelope is valid: P0 §1's longest, 60 s (Niki, 1 Dec, issue 06), so
/// concurrent 12 MiB bodies over Phala's hop can upload and still be admitted.
pub const ENVELOPE_LIFE_SECS: u32 = 60;
/// How far this enclave's clock may run behind the router's. A router signs `expires_at` as its
/// now plus [`ENVELOPE_LIFE_SECS`]; without an allowance a proxy one second behind would refuse
/// every envelope as too far ahead.
pub const CLOCK_SKEW_SECS: u32 = 10;
/// The longest lifetime accepted, as seen on this clock: P0 §1's 60 s plus the skew allowance.
pub const LIFETIME_MAX_SECS: u32 = ENVELOPE_LIFE_SECS + CLOCK_SKEW_SECS;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TrustError {
    #[error("no fleet root: this build was made without SN46_FLEET_ROOT")]
    NoRoot,
    #[error("the fleet root is not 64 hex digits")]
    BadRoot,
    #[error("the replay cache could not be made")]
    Replay,
    #[error("no randomness for the replay cache's seed")]
    Random,
}

/// The root this boot trusts: compiled in, or in the dev image `SN46_DEV_ROOT`.
pub fn root(config: &crate::config::Config) -> Result<PublicKey, TrustError> {
    #[cfg(feature = "dev")]
    if let Some(hex) = &config.dev.root_hex {
        return sn46_hop::http::unhex::<32>(hex.trim().as_bytes()).ok_or(TrustError::BadRoot);
    }
    let _ = config;
    let hex = FLEET_ROOT_HEX.ok_or(TrustError::NoRoot)?;
    sn46_hop::http::unhex::<32>(hex.trim().as_bytes()).ok_or(TrustError::BadRoot)
}

/// The acceptor shards for this boot, payee unknown until a snapshot names it.
pub fn acceptor(identity: ProxyIdentity, root: PublicKey) -> Result<AcceptorShards, TrustError> {
    let seed = random_32().map_err(|_| TrustError::Random)?;
    let mut base = [0u8; 8];
    base.copy_from_slice(seed.get(..8).ok_or(TrustError::Random)?);
    let base = u64::from_le_bytes(base);
    let shards = u64::try_from(SHARDS).map_err(|_| TrustError::Replay)?;
    let per_shard = REPLAY_MEMORY_BYTES.checked_div(shards).ok_or(TrustError::Replay)?;
    let mut acceptors = Vec::with_capacity(SHARDS);
    for shard in 0..SHARDS {
        let config = ReplayConfig {
            memory_bytes: per_shard,
            lifetime_max_secs: LIFETIME_MAX_SECS,
            seed: base.wrapping_add(u64::try_from(shard).unwrap_or(0)),
        };
        let cache = ReplayCache::new(config).map_err(|_| TrustError::Replay)?;
        acceptors.push(Acceptor::new(identity, None, root, cache));
    }
    AcceptorShards::from_acceptors(acceptors).ok_or(TrustError::Replay)
}

/// Who this proxy is paid as under `snapshot`: the uid its hotkey holds; else the house, if the
/// snapshot names a house and not this hotkey; else nobody yet. A miner's proxy the snapshot does
/// not list would take only envelopes for the house, which routers address to the house's own
/// endpoint, so it is never sent paid traffic it is not listed for.
pub fn payee_in(snapshot: &Snapshot, hotkey: &Hotkey) -> Option<Payee> {
    let mut house = false;
    for entry in snapshot.proxies() {
        match entry {
            ProxyEntry::Miner { hotkey: listed, uid, .. } if listed == hotkey => {
                return Some(Payee::Uid(*uid));
            }
            ProxyEntry::House { .. } => house = true,
            ProxyEntry::Miner { .. } => {}
        }
    }
    house.then_some(Payee::House)
}

/// What a forwarded snapshot did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub version: u64,
    pub payee: Option<Payee>,
    pub revocations_taken: bool,
    /// The snapshot itself: its rate cards name the models of the envelopes signed under them.
    pub snapshot: Snapshot,
}

/// What a snapshot is judged by and applied to.
#[derive(Debug, Clone, Copy)]
pub struct Holder<'a> {
    pub shards: &'a AcceptorShards,
    pub root: &'a PublicKey,
    pub hotkey: &'a Hotkey,
}

/// Opens `bytes` as a snapshot newer than `held`, against the root and the revocations in force,
/// takes its revocation list if newer, and sets the payee it names.
pub fn apply_snapshot(
    holder: Holder<'_>,
    bytes: &[u8],
    held: u64,
    now: UnixSecs,
) -> Result<Applied, OpenError> {
    let Holder { shards, root, hotkey } = holder;
    let signed = SignedSnapshot::from_bytes(bytes)?;
    let revoked = shards.revocations();
    let trust = Trust { root, revoked: &revoked };
    let snapshot = signed.open(trust, now, held, ed25519_valid)?;
    let revocations_taken =
        shards.offer_revocations(snapshot.revocations(), &signed.issuer, now, ed25519_valid);
    // A newer snapshot that names no payee for this proxy stops it: fail closed (Codex pass 1).
    let payee = payee_in(&snapshot, hotkey);
    match payee {
        Some(payee) => shards.set_payee(payee),
        None => shards.clear_payee(),
    }
    Ok(Applied { version: snapshot.version(), payee, revocations_taken, snapshot })
}
