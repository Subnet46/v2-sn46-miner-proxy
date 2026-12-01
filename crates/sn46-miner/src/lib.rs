//! `sn46-miner`: what a miner runs beside the proxy (P4, P0 §8). Registration proves the miner
//! holds the hotkey: control issues a single-use nonce, the miner signs
//! [`RegistrationMessage::text`] with the hotkey (sr25519), and control checks it, reads the uid
//! and coldkey from the chain, and attests the proxy with the hotkey bound into the quote. Nothing
//! about providers is ever sent: the keys stay in the enclave.
#![forbid(unsafe_code)]

pub mod autoupdate;
pub mod control;
pub mod wallet;

pub use wallet::Wallet;
