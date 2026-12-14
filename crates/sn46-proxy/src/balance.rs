//! Balance awareness (ADR 0027): every two minutes each key with a balance endpoint reads its
//! account's balance; the upstream's [`sn46_groups::runway::Balances`] turns the reads into
//! runways, closes keys whose account is about to run dry and reports group runways in
//! `/v1/state`. A read that fails leaves the runway to go stale (unknown after six minutes).

use std::sync::Arc;
use std::time::Duration;

use sn46_groups::KeyId;
use sn46_hop::format::RUNWAY_WARN_SECS;
use sn46_hop::head::Meaning;
use sn46_log::events::ProxyEvent;

use crate::app::App;
use crate::clock;
use crate::upstream::Upstream;

/// How often each key's balance is read.
pub const POLL: Duration = Duration::from_secs(120);

sn46_types::static_check!(
    sn46_groups::runway::CLOSE_SECS == sn46_hop::format::RUNWAY_CLOSE_SECS
        && sn46_groups::runway::FRESH_MS == sn46_hop::format::RUNWAY_FRESH_MS,
    "the proxy closes where routers leave the group, and both call a read stale alike"
);

/// Reads every balance once a [`POLL`], for as long as the proxy runs.
pub async fn poll(app: Arc<App>) {
    let mut tick = tokio::time::interval(POLL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        read_round(&app).await;
    }
}

/// One round: every key of every provider with a balance endpoint read at once (at most
/// `KEYS_MAX` per provider), so a round lasts one read, not one per key (Codex review, pass 2:
/// eight slow keys in turn outlasted the six minutes a read stays fresh). One time for the whole
/// round: keys of one account then keep one read per round, whatever order they answer in.
async fn read_round(app: &Arc<App>) {
    let now_ms = clock::now_ms();
    let mut reads = tokio::task::JoinSet::new();
    for (u, up) in app.upstreams.iter().enumerate() {
        if up.entry.balance.is_some() {
            for k in 0..up.keys.len() {
                reads.spawn(read_one(Arc::clone(app), u, k, now_ms));
            }
        }
    }
    while reads.join_next().await.is_some() {}
    for up in &app.upstreams {
        warn_low(app, up, now_ms);
    }
}

async fn read_one(app: Arc<App>, upstream: usize, index: usize, now_ms: u64) {
    let Some(up) = app.upstreams.get(upstream) else { return };
    let (Some(api), Some(key)) = (up.entry.balance, up.keys.get(index)) else { return };
    let Some(id) = KeyId::new(u8::try_from(index).unwrap_or(u8::MAX)) else { return };
    let url = balance_url(up, api.url);
    let read = app.egress.get(&url, key, sn46_providers::BALANCE_BYTES_MAX).await;
    let failed = match read {
        Ok((200, body)) => match api.form.parse(&body) {
            Ok(b) => {
                up.balances().read(id, account_of(&b, id), b.micro_usd, now_ms);
                None
            }
            Err(_) => Some(200),
        },
        Ok((status, _)) if unpaid(status) => {
            up.balances().unpaid(id, now_ms);
            None
        }
        Ok((status, _)) => Some(status),
        Err(_) => Some(0),
    };
    // Logged when a key's reads start failing or fail differently, not on every read: a key
    // without the balance scope (Cheaper Inference without `account:read`) fails every round.
    if up.balance_unread(id, failed) {
        let (provider, group) = (up.entry.provider, group_of(up, id));
        app.log(&ProxyEvent::BalanceUnread { provider, group, status: failed.unwrap_or(0) });
    }
}

/// Whether a balance read's status says the account has nothing left.
const fn unpaid(status: u16) -> bool {
    matches!(Meaning::of(status), Meaning::Unpaid)
}

/// `runway_low` for each key of `up` whose account lasts under [`RUNWAY_WARN_SECS`].
fn warn_low(app: &App, up: &Upstream, now_ms: u64) {
    if up.entry.balance.is_none() {
        return;
    }
    for index in 0..up.keys.len() {
        let Some(id) = KeyId::new(u8::try_from(index).unwrap_or(u8::MAX)) else { continue };
        // The balances lock is let go before `group_of` takes the pool's: `/v1/state` takes the
        // pool's first, so holding both here in the other order could deadlock (Codex review).
        let runway = up.balances().runway(id, now_ms);
        if let Some(runway_secs) = runway.filter(|r| *r < RUNWAY_WARN_SECS) {
            let (provider, group) = (up.entry.provider, group_of(up, id));
            app.log(&ProxyEvent::RunwayLow { provider, group, runway_secs });
        }
    }
}

/// The account a read belongs to: the one the answer names, or the key's own when it names none
/// (Surplus). A key's own id is its index, which no FNV-1a hash of a name is in practice.
fn account_of(read: &sn46_providers::Balance, id: KeyId) -> u64 {
    read.account.unwrap_or(u64::from(id.get()))
}

/// The group `id` is in for the provider's first model: a log names the key's group, and a key's
/// account is the same for every model.
fn group_of(up: &Upstream, id: KeyId) -> u16 {
    let Some(first) = up.models.first() else { return 0 };
    let view = first.pool().group_view(id, clock::now_ms());
    view.map_or(0, |v| crate::upstream::view_id(up.entry.provider, &v))
}

/// The balance endpoint; in the dev image the fake provider's, next to its chat URL.
fn balance_url(up: &Upstream, url: &str) -> String {
    #[cfg(feature = "dev")]
    if up.entry.provider == sn46_types::ids::Provider::Fake {
        return up.url.replace("/chat/completions", "/payments/balance");
    }
    let _ = up;
    url.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one status this module read before `Meaning` (Part H).
    #[test]
    fn every_status_marks_the_account_unpaid_or_not_as_before_meaning() {
        for status in 0..=599 {
            assert_eq!(unpaid(status), status == 402, "{status}");
        }
    }
}
