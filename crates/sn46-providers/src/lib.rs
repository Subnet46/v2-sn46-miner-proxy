//! The compiled-in provider table (P4, ADR 0019, ADR 0022): for every [`Provider`], whether it is
//! whitelisted in this release and, if it is, everything the proxy needs to call it.
//!
//! Nothing here is configuration. A miner supplies keys and a hotkey, never an endpoint, a model
//! id or a limit (Niki's rule): a different table is a different image with a different compose
//! hash. Every number of a whitelisted entry comes from the provider check of 30 Nov
//! (`campaigns/providers-20261130/`, copied into `tests/`), and a test holds the two together.
//!
//! [`listing`] is a `match` over the closed provider list, so a new provider cannot be added
//! without deciding its listing here.
#![forbid(unsafe_code)]

use sn46_types::ids::Provider;
use sn46_wire::clean::{StripRule, THINKING_OFF_FIELDS};
use sn46_wire::rewrite::{CHAT_FIELDS, LimitKey, ROUTING_KEYS};

/// One mebibyte.
const MIB: u32 = 1024 * 1024;
/// The largest body the provider check sends (RouterPlus sends up to 13.5 MB); a provider that took
/// it may take more, but nothing above it has been seen to work.
pub const CHECKED_BODY_BYTES_MAX: u32 = 27 * MIB / 2;
/// Most requests in flight one key group may ever be given, whatever the proxy learns (GRILL Q1).
pub const CAPACITY_CEILING: u16 = 512;

sn46_types::static_check!(
    CHECKED_BODY_BYTES_MAX as usize <= sn46_types::request::BODY_BYTES_MAX,
    "no provider limit above what the router accepts"
);

/// How a key is presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    /// `Authorization: Bearer <key>`.
    Bearer,
}

/// How thinking is switched off. One form for every launch provider (experiment J, ADR 0005): the
/// rewrite writes it and removes every other reasoning field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThinkingOff {
    /// `"reasoning":{"enabled":false}`.
    ReasoningDisabled,
}

/// Everything the proxy needs to call one provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub provider: Provider,
    /// The chat completions URL, https only.
    pub url: &'static str,
    pub auth: Auth,
    /// The model id the provider is asked for.
    pub upstream_model: &'static str,
    /// The model id its answers name (OpenScale is asked without the date suffix and answers
    /// with it). The tap compares every answer's model with it.
    pub returned_model: &'static str,
    /// Largest request body it takes, in bytes: routing skips it for larger ones (O13).
    pub body_bytes_max: u32,
    /// Output tokens it gives for an output limit of 1; above 1, the proxy cuts the stream at the
    /// customer's limit (ADR 0005: Surplus raises anything under 16 to 16).
    pub output_floor: u32,
    pub limit_key: LimitKey,
    pub thinking_off: ThinkingOff,
    /// Top-level request keys removed besides the reasoning ones.
    pub remove: &'static [&'static str],
    /// The request allow list (S2): the only other top-level keys the provider gets.
    pub request_allow: &'static [&'static str],
    /// The response allow list (S3): the only members that reach a customer. Thinking is off
    /// (ADR 0005), so it never names `reasoning_content` or `reasoning`.
    pub keep_only: &'static [StripRule],
    /// In-flight requests a new key group starts with: the parallel streams the check saw it
    /// carry. A lower bound; the proxy learns the rest.
    pub capacity_start: u16,
    /// The most a group may ever be given.
    pub capacity_max: u16,
}

/// Whether, and how, a provider is called in this release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listing {
    Whitelisted(Entry),
    /// Known, never called: no funded key passed the check yet (ADR 0022). Keys given for it are
    /// ignored and logged by name.
    NotWhitelisted,
}

const DEEPINFRA: Entry = Entry {
    provider: Provider::DeepInfra,
    url: "https://api.deepinfra.com/v1/openai/chat/completions",
    auth: Auth::Bearer,
    upstream_model: "deepseek-ai/DeepSeek-V4.1-Flash-1017",
    returned_model: "deepseek-ai/DeepSeek-V4.1-Flash-1017",
    body_bytes_max: CHECKED_BODY_BYTES_MAX,
    output_floor: 1,
    limit_key: LimitKey::MaxTokens,
    thinking_off: ThinkingOff::ReasoningDisabled,
    remove: ROUTING_KEYS,
    request_allow: CHAT_FIELDS,
    keep_only: THINKING_OFF_FIELDS,
    capacity_start: 32,
    // Its documented limit: 200 in flight per model per account.
    capacity_max: 200,
};

const SURPLUS: Entry = Entry {
    provider: Provider::Surplus,
    url: "https://api.surplusintelligence.ai/v1/chat/completions",
    auth: Auth::Bearer,
    upstream_model: "deepseek-v4.1-flash-1017",
    returned_model: "deepseek-v4.1-flash-1017",
    // Takes 10 MiB, refuses 13.5 MiB with 413 ("10 MB").
    body_bytes_max: 10 * MIB,
    output_floor: 16,
    limit_key: LimitKey::MaxTokens,
    thinking_off: ThinkingOff::ReasoningDisabled,
    remove: ROUTING_KEYS,
    request_allow: CHAT_FIELDS,
    keep_only: THINKING_OFF_FIELDS,
    capacity_start: 32,
    capacity_max: CAPACITY_CEILING,
};

const OPENSCALE: Entry = Entry {
    provider: Provider::OpenScale,
    url: "https://api.openscale.so/v1/chat/completions",
    auth: Auth::Bearer,
    upstream_model: "deepseek/deepseek-v4.1-flash",
    returned_model: "deepseek/deepseek-v4.1-flash-1017",
    body_bytes_max: CHECKED_BODY_BYTES_MAX,
    output_floor: 1,
    limit_key: LimitKey::MaxTokens,
    thinking_off: ThinkingOff::ReasoningDisabled,
    remove: ROUTING_KEYS,
    request_allow: CHAT_FIELDS,
    keep_only: THINKING_OFF_FIELDS,
    // 14 of 16 parallel streams succeeded: 4 is the level it carried whole.
    capacity_start: 4,
    capacity_max: CAPACITY_CEILING,
};

const ENGY: Entry = Entry {
    provider: Provider::Engy,
    url: "https://api.engy.ai/v1/chat/completions",
    auth: Auth::Bearer,
    upstream_model: "deepseek-v4.1-flash-1017",
    returned_model: "deepseek-v4.1-flash-1017",
    body_bytes_max: CHECKED_BODY_BYTES_MAX,
    output_floor: 1,
    limit_key: LimitKey::MaxTokens,
    thinking_off: ThinkingOff::ReasoningDisabled,
    remove: ROUTING_KEYS,
    request_allow: CHAT_FIELDS,
    keep_only: THINKING_OFF_FIELDS,
    capacity_start: 32,
    capacity_max: CAPACITY_CEILING,
};

/// The dev image's fake provider. Its URL is a placeholder: the dev proxy reads `SN46_FAKE_URL`
/// instead. 4.5 MB, so the size scenario routes past it on the dev stack (X10).
#[cfg(feature = "dev")]
const FAKE: Entry = Entry {
    provider: Provider::Fake,
    url: "http://fake.invalid/v1/chat/completions",
    auth: Auth::Bearer,
    upstream_model: "deepseek-v4.1-flash-1017",
    returned_model: "deepseek-v4.1-flash-1017",
    body_bytes_max: 9 * MIB / 2,
    output_floor: 1,
    limit_key: LimitKey::MaxTokens,
    thinking_off: ThinkingOff::ReasoningDisabled,
    remove: ROUTING_KEYS,
    request_allow: CHAT_FIELDS,
    keep_only: THINKING_OFF_FIELDS,
    capacity_start: 64,
    capacity_max: CAPACITY_CEILING,
};

/// The release-one allowlist (ADR 0022), in the order of [`Provider::ALL`].
pub const WHITELISTED: [Provider; 4] =
    [Provider::DeepInfra, Provider::Surplus, Provider::OpenScale, Provider::Engy];

/// Whether, and how, `provider` is called.
pub const fn listing(provider: Provider) -> Listing {
    match provider {
        Provider::DeepInfra => Listing::Whitelisted(DEEPINFRA),
        Provider::Surplus => Listing::Whitelisted(SURPLUS),
        Provider::OpenScale => Listing::Whitelisted(OPENSCALE),
        Provider::Engy => Listing::Whitelisted(ENGY),
        Provider::CheaperInference
        | Provider::LibertAi
        | Provider::Fireworks
        | Provider::InferenceNet
        | Provider::Telnyx
        | Provider::NearAi
        | Provider::PrimeIntellect
        | Provider::RedPill
        | Provider::OpenCode
        | Provider::NanoGpt
        | Provider::Gm => Listing::NotWhitelisted,
        #[cfg(feature = "dev")]
        Provider::Fake => Listing::Whitelisted(FAKE),
    }
}

/// The entry of a whitelisted provider.
pub const fn entry(provider: Provider) -> Option<Entry> {
    match listing(provider) {
        Listing::Whitelisted(entry) => Some(entry),
        Listing::NotWhitelisted => None,
    }
}

impl Entry {
    /// What every entry must be. Run by the tests over the whole table, and in debug builds by
    /// whoever builds a rewrite or a cleaner from an entry.
    pub fn debug_check(&self) {
        debug_assert!(self.url.starts_with("https://") || cfg!(feature = "dev"));
        debug_assert!(self.url.ends_with("/chat/completions"));
        debug_assert!(!self.upstream_model.is_empty() && !self.returned_model.is_empty());
        debug_assert!(self.body_bytes_max >= MIB, "a provider must take 1 MiB to be usable");
        debug_assert!(self.body_bytes_max <= CHECKED_BODY_BYTES_MAX);
        debug_assert!(self.output_floor >= 1);
        debug_assert!(!self.keep_only.is_empty(), "S3: every provider has a response allow list");
        debug_assert!(
            self.keep_only.iter().all(|rule| !rule.key.starts_with("reasoning")
                || rule.scope != sn46_wire::classify::Scope::Delta),
            "ADR 0005: no reasoning text reaches a customer"
        );
        debug_assert!(
            !self.request_allow.is_empty(),
            "S2: every provider has a request allow list"
        );
        debug_assert!((1..=self.capacity_max).contains(&self.capacity_start));
        debug_assert!(self.capacity_max <= CAPACITY_CEILING);
    }
}
