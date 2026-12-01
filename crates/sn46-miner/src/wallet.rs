//! The miner's hotkey from a bittensor wallet file (`~/.bittensor/wallets/<w>/hotkeys/<h>`):
//! JSON with `secretSeed` (0x and 64 hex) and `ss58Address`. The seed is read, never printed.

use std::path::Path;

use serde::Deserialize;
use sn46_types::ids::Hotkey;
use subxt_signer::sr25519::Keypair;

/// The largest wallet file read.
pub const WALLET_BYTES_MAX: u64 = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[error("the wallet file cannot be read: {0}")]
    Read(#[from] std::io::Error),
    #[error("the wallet file is too large")]
    TooLarge,
    #[error("the wallet file is not a bittensor hotkey file (secretSeed, ss58Address)")]
    Shape,
    #[error("the seed does not make the key the file names")]
    Mismatch,
}

#[derive(Deserialize)]
struct File {
    #[serde(rename = "secretSeed")]
    secret_seed: String,
    #[serde(rename = "ss58Address")]
    ss58_address: String,
}

/// A hotkey that can sign. `Debug` shows the public key only.
pub struct Wallet {
    keypair: Keypair,
    pub hotkey: Hotkey,
}

impl std::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wallet").field("hotkey", &self.hotkey.to_string()).finish_non_exhaustive()
    }
}

impl Wallet {
    pub fn from_file(path: &Path) -> Result<Self, WalletError> {
        if std::fs::metadata(path)?.len() > WALLET_BYTES_MAX {
            return Err(WalletError::TooLarge);
        }
        Self::from_json(&std::fs::read(path)?)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, WalletError> {
        let file: File = serde_json::from_slice(bytes).map_err(|_| WalletError::Shape)?;
        let hex = file.secret_seed.strip_prefix("0x").unwrap_or(&file.secret_seed);
        let seed = seed(hex).ok_or(WalletError::Shape)?;
        let keypair = Keypair::from_secret_key(seed).map_err(|_| WalletError::Shape)?;
        let hotkey: Hotkey = file.ss58_address.parse().map_err(|_| WalletError::Shape)?;
        if keypair.public_key().0 != *hotkey.public_key() {
            return Err(WalletError::Mismatch);
        }
        Ok(Self { keypair, hotkey })
    }

    /// The hotkey's signature over `text`.
    pub fn sign(&self, text: &str) -> [u8; 64] {
        self.keypair.sign(text.as_bytes()).0
    }
}

fn seed(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let text = std::str::from_utf8(pair).ok()?;
        *slot = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len().saturating_mul(2)), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
