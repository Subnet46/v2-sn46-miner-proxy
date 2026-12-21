//! `sn46-miner`: what a miner runs beside the proxy (P4, P0 §8). Registration proves the miner
//! holds the hotkey: control issues a single-use nonce, the miner signs
//! [`RegistrationMessage::text`] with the hotkey (sr25519), and control checks it, reads the uid
//! and coldkey from the chain, and attests the proxy with the hotkey bound into the quote. Nothing
//! about providers is ever sent: the keys stay in the enclave.
#![forbid(unsafe_code)]

pub mod alert;
pub mod autoupdate;
pub mod control;
pub mod ntfy;
pub mod wallet;
pub mod watch;

pub use wallet::Wallet;

/// The production control plane's public miner routes; `--control` overrides it (tests, a local
/// control).
pub const DEFAULT_CONTROL: &str = "https://control.instantnetwork.ai";
/// The fleet root's public key (ed25519, hex) that signs proxy releases; `--root` overrides it.
pub const DEFAULT_ROOT: &str = "2b9ddb2b5b3627edb3eda35d18c7296c1170be1d88af001c576f30c88e412e32";

/// The value after flag `name` on the command line `args`.
pub fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i.saturating_add(1)).cloned())
}
