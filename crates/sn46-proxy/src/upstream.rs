//! One whitelisted provider in this proxy: its table entry, the URL it is called at, the miner's
//! keys for it, their groups and learned capacity, and the rewrite built from its entry once.
//!
//! A router names a group by its slot number: [`group_id`] packs the provider's code and the
//! group's first key, so a slot names exactly one group of one provider for this boot (P0 §3).

use std::sync::Mutex;

use sn46_groups::{GroupView, KeyId, Pool};
use sn46_providers::Entry;
use sn46_types::ids::{Provider, SlotNo};
use sn46_wire::rewrite::{Rewrite, RewriteConfig};

use crate::config::{ApiKey, ProviderKeys};

#[derive(Debug)]
pub struct Upstream {
    pub entry: Entry,
    /// The entry's URL; in the dev image the fake provider's from `SN46_FAKE_URL`.
    pub url: String,
    pub keys: Vec<ApiKey>,
    pub pool: Mutex<Pool>,
    pub rewrite: Rewrite,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpstreamError {
    #[error("{0:?}: the key groups could not be made")]
    Pool(Provider),
    #[error("{0:?}: the rewrite could not be made from the table entry")]
    Rewrite(Provider),
    /// Dev image only: a release binary never names the fake provider's variable.
    #[cfg(feature = "dev")]
    #[error("{0:?}: no URL (the fake provider needs SN46_FAKE_URL)")]
    Url(Provider),
}

impl Upstream {
    pub fn new(keys: ProviderKeys, url: String) -> Result<Self, UpstreamError> {
        let ProviderKeys { entry, keys } = keys;
        entry.debug_check();
        let pool =
            Pool::new(keys.len(), u32::from(entry.capacity_start), u32::from(entry.capacity_max))
                .map_err(|_| UpstreamError::Pool(entry.provider))?;
        let rewrite = Rewrite::new(RewriteConfig {
            upstream_model: entry.upstream_model,
            limit_key: entry.limit_key,
            remove: entry.remove,
            allow: Some(entry.request_allow),
            body_bytes_max: usize::try_from(entry.body_bytes_max).unwrap_or(0),
        })
        .map_err(|_| UpstreamError::Rewrite(entry.provider))?;
        Ok(Self { entry, url, keys, pool: Mutex::new(pool), rewrite })
    }

    pub fn key(&self, id: KeyId) -> Option<&ApiKey> {
        self.keys.get(usize::from(id.get()))
    }

    /// The pool, even after a panic elsewhere poisoned its lock: its state is checked on every use.
    pub fn pool(&self) -> std::sync::MutexGuard<'_, Pool> {
        self.pool.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Builds the upstreams for every provider the miner gave keys for.
pub fn upstreams(config: &crate::config::Config) -> Result<Vec<Upstream>, UpstreamError> {
    let mut out = Vec::with_capacity(config.providers.len());
    for keys in &config.providers {
        let url = url_for(config, keys.entry)?;
        out.push(Upstream::new(keys.clone(), url)?);
    }
    Ok(out)
}

fn url_for(config: &crate::config::Config, entry: Entry) -> Result<String, UpstreamError> {
    #[cfg(feature = "dev")]
    if entry.provider == Provider::Fake {
        return config.dev.fake_url.clone().ok_or(UpstreamError::Url(entry.provider));
    }
    let _ = config;
    Ok(entry.url.to_owned())
}

/// Group ids leave room for every key of a provider: 16 per provider code.
const GROUPS_PER_PROVIDER: u16 = 16;

/// The id of the group whose first key is `first`, of `provider`. Never 0 (a slot number).
pub fn group_id(provider: Provider, first: KeyId) -> u16 {
    u16::from(provider.code())
        .saturating_mul(GROUPS_PER_PROVIDER)
        .saturating_add(u16::from(first.get()))
        .saturating_add(1)
}

/// The provider and first key a slot names, if it names one.
pub fn group_of(slot: SlotNo) -> Option<(Provider, KeyId)> {
    let raw = slot.get().checked_sub(1)?;
    let code = u8::try_from(raw.checked_div(GROUPS_PER_PROVIDER)?).ok()?;
    let first = u8::try_from(raw.checked_rem(GROUPS_PER_PROVIDER)?).ok()?;
    Some((Provider::from_code(code)?, KeyId::new(first)?))
}

/// The id of a group as the pool shows it.
pub fn view_id(provider: Provider, view: &GroupView) -> u16 {
    group_id(provider, view.first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_id_names_its_provider_and_first_key_and_is_never_zero() {
        for provider in Provider::ALL {
            for first in 0..8u8 {
                let key = KeyId::new(first).unwrap();
                let id = group_id(provider, key);
                assert_ne!(id, 0);
                assert_eq!(group_of(SlotNo::new(id).unwrap()), Some((provider, key)));
            }
        }
        assert_eq!(group_of(SlotNo::new(1).unwrap()), None, "code 0 is no provider");
    }
}
