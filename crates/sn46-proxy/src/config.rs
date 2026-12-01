//! What the proxy reads from its environment: the miner's keys (`SN46_KEYS_<PROVIDER>`) and its
//! public hotkey (`SN46_HOTKEY`), and nothing else (Niki's rule, P0 §8). No endpoint, model id or
//! limit can be set: those are compiled in (`sn46-providers`). The dev image also reads the fake
//! provider's URL, the simulator socket, the listen address and a test root.
//!
//! Pure: [`Config::from_vars`] takes the variables as an iterator, so every rule is testable.

use sn46_hop::format::KEYS_PER_PROVIDER_MAX;
use sn46_providers::Entry;
use sn46_types::ids::{Hotkey, Provider};

pub const KEYS_PREFIX: &str = "SN46_KEYS_";
pub const HOTKEY_VAR: &str = "SN46_HOTKEY";
/// Keys in one variable are separated by commas.
pub const KEY_SEPARATOR: char = ',';
/// Bounds on one key: provider keys are tens of printable characters.
pub const KEY_BYTES_MIN: usize = 8;
pub const KEY_BYTES_MAX: usize = 512;
/// Most variables the proxy looks at: an environment is small, and a huge one is refused.
pub const VARS_MAX: usize = 4_096;

/// One provider key. Never printed: its `Debug` shows only the length.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ApiKey({} bytes)", self.0.len())
    }
}

impl ApiKey {
    fn parse(raw: &str) -> Option<Self> {
        let ok = (KEY_BYTES_MIN..=KEY_BYTES_MAX).contains(&raw.len())
            && raw.bytes().all(|b| b.is_ascii_graphic() && b != b',');
        ok.then(|| Self(raw.to_owned()))
    }
    /// For the `Authorization` header and for scrubbing a provider's error text, nowhere else.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// The keys of one whitelisted provider, in the order given.
#[derive(Debug, Clone)]
pub struct ProviderKeys {
    pub entry: Entry,
    pub keys: Vec<ApiKey>,
}

/// What the dev image reads besides keys and hotkey.
#[cfg(feature = "dev")]
#[derive(Debug, Clone, Default)]
pub struct DevConfig {
    /// `SN46_FAKE_URL`: the fake provider's chat completions URL.
    pub fake_url: Option<String>,
    /// `SN46_DSTACK_SOCKET`: the simulator's socket instead of `/var/run/dstack.sock`.
    pub dstack_socket: Option<String>,
    /// `SN46_LISTEN`: the address to listen on instead of `0.0.0.0:8443`.
    pub listen: Option<String>,
    /// `SN46_DEV_ROOT`: the dev key kit's root public key (hex) instead of the compiled-in one.
    pub root_hex: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub hotkey: Hotkey,
    /// Whitelisted providers with at least one key, in [`Provider::ALL`] order.
    pub providers: Vec<ProviderKeys>,
    /// Names of `SN46_KEYS_*` variables that were not used: a provider not whitelisted in this
    /// release, or not a provider at all. Logged by name only.
    pub ignored: Vec<String>,
    #[cfg(feature = "dev")]
    pub dev: DevConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("SN46_HOTKEY is missing")]
    NoHotkey,
    #[error("SN46_HOTKEY is not an SS58 hotkey")]
    BadHotkey,
    #[error("{var} holds a key that is empty, too short, too long or not printable ASCII")]
    BadKey { var: String },
    #[error("{var} holds more than {KEYS_PER_PROVIDER_MAX} keys")]
    TooManyKeys { var: String },
    #[error("no provider key at all")]
    NoKeys,
    #[error("more than {VARS_MAX} environment variables")]
    TooManyVars,
}

impl Config {
    /// From the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_vars(
            std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))),
        )
    }

    pub fn from_vars(vars: impl Iterator<Item = (String, String)>) -> Result<Self, ConfigError> {
        let mut hotkey = None;
        let mut providers: Vec<ProviderKeys> = Vec::new();
        let mut ignored = Vec::new();
        #[cfg(feature = "dev")]
        let mut dev = DevConfig::default();
        for (seen, (name, value)) in vars.enumerate() {
            if seen >= VARS_MAX {
                return Err(ConfigError::TooManyVars);
            }
            if name == HOTKEY_VAR {
                hotkey = Some(value.trim().parse().map_err(|_| ConfigError::BadHotkey)?);
            } else if let Some(upper) = name.strip_prefix(KEYS_PREFIX) {
                match entry_for(upper) {
                    Some(entry) => {
                        providers.push(ProviderKeys { entry, keys: keys(&name, &value)? })
                    }
                    None => ignored.push(name),
                }
            } else {
                #[cfg(feature = "dev")]
                dev_var(&mut dev, &name, value);
            }
        }
        let hotkey = hotkey.ok_or(ConfigError::NoHotkey)?;
        providers.retain(|p| !p.keys.is_empty());
        providers.sort_by_key(|p| position(p.entry.provider));
        providers.dedup_by_key(|p| p.entry.provider);
        if providers.is_empty() {
            return Err(ConfigError::NoKeys);
        }
        debug_assert!(providers.iter().all(|p| p.keys.len() <= KEYS_PER_PROVIDER_MAX));
        Ok(Self {
            hotkey,
            providers,
            ignored,
            #[cfg(feature = "dev")]
            dev,
        })
    }
}

#[cfg(feature = "dev")]
fn dev_var(dev: &mut DevConfig, name: &str, value: String) {
    match name {
        "SN46_FAKE_URL" => dev.fake_url = Some(value),
        "SN46_DSTACK_SOCKET" => dev.dstack_socket = Some(value),
        "SN46_LISTEN" => dev.listen = Some(value),
        "SN46_DEV_ROOT" => dev.root_hex = Some(value),
        _ => {}
    }
}

/// The position of `provider` in the walk order: real providers first, the fake last.
fn position(provider: Provider) -> usize {
    Provider::ALL.iter().position(|p| *p == provider).unwrap_or(Provider::ALL.len())
}

/// The table entry for `SN46_KEYS_<UPPER>`, if `UPPER` names a provider whitelisted here.
fn entry_for(upper: &str) -> Option<sn46_providers::Entry> {
    let lower = upper.to_ascii_lowercase();
    let provider = Provider::parse(&lower)?;
    sn46_providers::entry(provider)
}

fn keys(var: &str, value: &str) -> Result<Vec<ApiKey>, ConfigError> {
    let mut out = Vec::new();
    for raw in value.split(KEY_SEPARATOR).map(str::trim).filter(|k| !k.is_empty()) {
        if out.len() == KEYS_PER_PROVIDER_MAX {
            return Err(ConfigError::TooManyKeys { var: var.to_owned() });
        }
        out.push(ApiKey::parse(raw).ok_or_else(|| ConfigError::BadKey { var: var.to_owned() })?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

    fn vars(list: &[(&str, &str)]) -> impl Iterator<Item = (String, String)> {
        list.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect::<Vec<_>>().into_iter()
    }

    #[test]
    fn keys_and_hotkey_are_read_and_everything_else_ignored() {
        let config = Config::from_vars(vars(&[
            ("SN46_HOTKEY", ALICE),
            ("SN46_KEYS_SURPLUS", "sk-aaaaaaaa, sk-bbbbbbbb"),
            ("SN46_KEYS_DEEPINFRA", "di-cccccccc"),
            ("SN46_KEYS_TELNYX", "tx-dddddddd"),
            ("SN46_KEYS_NOPE", "zz-eeeeeeee"),
            ("PATH", "/usr/bin"),
            ("SN46_PROVIDER_URL", "https://evil.example"),
        ]))
        .unwrap();
        let names: Vec<_> = config.providers.iter().map(|p| p.entry.provider).collect();
        assert_eq!(names, [Provider::DeepInfra, Provider::Surplus]);
        assert_eq!(config.providers[1].keys.len(), 2);
        assert_eq!(config.ignored, ["SN46_KEYS_TELNYX", "SN46_KEYS_NOPE"]);
    }

    #[test]
    fn a_key_never_shows_in_debug() {
        let config = Config::from_vars(vars(&[
            ("SN46_HOTKEY", ALICE),
            ("SN46_KEYS_ENGY", "secret-key-123"),
        ]))
        .unwrap();
        let shown = format!("{config:?}");
        assert!(!shown.contains("secret-key-123"), "{shown}");
        assert!(shown.contains("ApiKey(14 bytes)"));
    }

    #[test]
    fn the_proxy_refuses_to_start_without_hotkey_keys_or_with_bad_ones() {
        assert_eq!(
            Config::from_vars(vars(&[("SN46_KEYS_ENGY", "kkkkkkkkkk")])).unwrap_err(),
            ConfigError::NoHotkey
        );
        assert_eq!(
            Config::from_vars(vars(&[("SN46_HOTKEY", "5Nope")])).unwrap_err(),
            ConfigError::BadHotkey
        );
        assert_eq!(
            Config::from_vars(vars(&[("SN46_HOTKEY", ALICE)])).unwrap_err(),
            ConfigError::NoKeys
        );
        assert!(matches!(
            Config::from_vars(vars(&[("SN46_HOTKEY", ALICE), ("SN46_KEYS_ENGY", "short")])),
            Err(ConfigError::BadKey { .. })
        ));
        let nine = ["k0000000"; 9].join(",");
        assert!(matches!(
            Config::from_vars(vars(&[("SN46_HOTKEY", ALICE), ("SN46_KEYS_ENGY", &nine)])),
            Err(ConfigError::TooManyKeys { .. })
        ));
    }

    #[cfg(not(feature = "dev"))]
    #[test]
    fn a_release_build_never_reads_the_fake_url_or_names_the_fake() {
        let config = Config::from_vars(vars(&[
            ("SN46_HOTKEY", ALICE),
            ("SN46_KEYS_ENGY", "kkkkkkkkkk"),
            ("SN46_KEYS_FAKE", "kkkkkkkkkk"),
            ("SN46_FAKE_URL", "http://127.0.0.1:1/v1/chat/completions"),
        ]))
        .unwrap();
        assert_eq!(config.ignored, ["SN46_KEYS_FAKE"]);
        assert!(!format!("{config:?}").contains("127.0.0.1"));
    }
}
