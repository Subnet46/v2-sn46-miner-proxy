//! One whitelisted provider in this proxy: its table entry, the URL it is called at, the miner's
//! keys for it, and per model it serves (ADR 0028) the keys' groups and learned capacity and the
//! rewrite built once from the model's row.
//!
//! A router names a group by its slot number: [`group_id`] packs the provider's code and the
//! group's first key, so a slot names exactly one group of one provider for this boot (P0 §3).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use sn46_groups::runway::Balances;
use sn46_groups::{Choice, GroupView, KEYS_MAX, KeyId, Pool};
use sn46_providers::{Entry, ModelEntry};
use sn46_types::ids::{Model, Provider, SlotNo};
use sn46_wire::rewrite::{Rewrite, RewriteConfig};

use crate::config::{ApiKey, ProviderKeys};

#[derive(Debug)]
pub struct Upstream {
    pub entry: Entry,
    /// The entry's URL; in the dev image the fake provider's from `SN46_FAKE_URL`.
    pub url: String,
    pub keys: Vec<ApiKey>,
    /// One per model served, in `Model` order: a provider's limits are per model (DeepInfra's
    /// 200 in flight are per model per account), so each has its own groups and capacity.
    pub models: Vec<ModelUpstream>,
    /// Its keys' accounts and their runway (ADR 0027); empty without a balance endpoint.
    pub balances: Mutex<Balances>,
    /// Per key, how its last balance read failed: 0 when it answered, else 1 + the status (0 for
    /// no answer). `balance_unread` is logged when this changes to a failure, not every read.
    pub unread: [AtomicU32; KEYS_MAX],
}

/// One model at one provider: its table row, its keys' groups and the rewrite made from the row.
#[derive(Debug)]
pub struct ModelUpstream {
    pub entry: &'static ModelEntry,
    pub pool: Mutex<Pool>,
    pub rewrite: Rewrite,
}

impl ModelUpstream {
    fn new(
        provider: &Entry,
        entry: &'static ModelEntry,
        keys: usize,
    ) -> Result<Self, UpstreamError> {
        entry.debug_check();
        let (start, max) = (u32::from(provider.capacity_start), u32::from(provider.capacity_max));
        let pool =
            Pool::new(keys, start, max).map_err(|_| UpstreamError::Pool(provider.provider))?;
        let rewrite = Rewrite::new(RewriteConfig {
            upstream_model: entry.upstream_model,
            limit_key: provider.limit_key,
            remove: provider.remove,
            allow: Some(entry.request_allow),
            body_bytes_max: usize::try_from(provider.body_bytes_max).unwrap_or(0),
            thinking_on: sn46_providers::thinking_on(entry.model),
        })
        .map_err(|_| UpstreamError::Rewrite(provider.provider))?;
        Ok(Self { entry, pool: Mutex::new(pool), rewrite })
    }

    pub const fn model(&self) -> Model {
        self.entry.model
    }

    /// The pool, even after a panic elsewhere poisoned its lock: its state is checked on every use.
    pub fn pool(&self) -> std::sync::MutexGuard<'_, Pool> {
        self.pool.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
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
        let models = entry
            .models
            .iter()
            .map(|row| ModelUpstream::new(&entry, row, keys.len()))
            .collect::<Result<Vec<_>, _>>()?;
        let balances = Mutex::new(Balances::new());
        let unread = std::array::from_fn(|_| AtomicU32::new(0));
        Ok(Self { entry, url, keys, models, balances, unread })
    }

    /// The model's upstream, when this provider serves it here.
    pub fn model(&self, model: Model) -> Option<&ModelUpstream> {
        self.models.iter().find(|m| m.model() == model)
    }

    /// Records how `id`'s balance read went (`None`: it answered); true when a failure is new,
    /// a different status from the last read's: only then is it logged.
    pub fn balance_unread(&self, id: KeyId, failed: Option<u16>) -> bool {
        self.unread.get(usize::from(id.get())).is_some_and(|slot| newly_failed(slot, failed))
    }

    pub fn key(&self, id: KeyId) -> Option<&ApiKey> {
        self.keys.get(usize::from(id.get()))
    }

    pub fn balances(&self) -> std::sync::MutexGuard<'_, Balances> {
        self.balances.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A key for the next request of `model`, never one whose account is about to run dry.
    pub fn choose(&self, model: &ModelUpstream, now_ms: u64) -> Choice {
        let closed = self.balances().closed(self.keys.len(), now_ms);
        model.pool().choose_skipping(now_ms, closed)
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

/// Stores how a read went in `slot`; true when it failed and the last read did not fail the
/// same way.
fn newly_failed(slot: &AtomicU32, failed: Option<u16>) -> bool {
    let now = failed.map_or(0, |status| u32::from(status).saturating_add(1));
    let before = slot.swap(now, Ordering::Relaxed);
    now != 0 && now != before
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_balance_read_failure_is_logged_when_it_starts_or_changes_not_every_round() {
        let slot = AtomicU32::new(0);
        let rounds = [Some(403), Some(403), Some(403), Some(0), None, None, Some(403)];
        let logged: Vec<bool> = rounds.iter().map(|r| newly_failed(&slot, *r)).collect();
        assert_eq!(logged, [true, false, false, true, false, false, true]);
    }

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
