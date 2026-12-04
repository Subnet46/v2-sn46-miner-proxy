//! Which model an attempt is for (ADR 0028, decision 4). The router signs the envelope; its rate
//! version names a rate card of a snapshot this proxy took, and the card names the model. The body
//! must name the same model, or the attempt is refused before any provider call: a proxy that
//! rewrote any body to whatever model it was asked for would serve, and bill, the wrong one.

use std::borrow::Cow;
use std::collections::BTreeMap;

use sn46_types::ids::{Model, RateVersion};
use sn46_types::snapshot::{RATE_CARDS_MAX, Snapshot};

/// Most rate versions remembered: four snapshots' worth of cards.
pub const RATES_MAX: usize = 4 * RATE_CARDS_MAX;

/// The rate versions of the snapshots this boot took, and the model each names. Versions are
/// unique across models and never reused, so a card a newer snapshot dropped still names its
/// model for an envelope signed under it a moment before.
#[derive(Debug, Default)]
pub struct Rates(BTreeMap<RateVersion, Model>);

impl Rates {
    /// Takes the cards of a newer snapshot. Past [`RATES_MAX`] only its own are kept.
    pub fn take(&mut self, snapshot: &Snapshot) {
        let cards = snapshot.rates().iter().map(|entry| (entry.card.version(), entry.card.model()));
        if self.0.len().saturating_add(snapshot.rates().len()) > RATES_MAX {
            self.0.clear();
        }
        self.0.extend(cards);
        debug_assert!(self.0.len() <= RATES_MAX);
    }

    pub fn model(&self, rate: RateVersion) -> Option<Model> {
        self.0.get(&rate).copied()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ModelError {
    #[error("the envelope's rate names no card of a snapshot this proxy took")]
    UnknownRate,
    #[error("the body names another model than the rate's card")]
    Mismatch,
    #[error("the body is not a JSON object naming a model")]
    Unreadable,
}

impl ModelError {
    /// A short, fixed word for the log.
    pub const fn why(self) -> &'static str {
        match self {
            Self::UnknownRate => "rate_unknown",
            Self::Mismatch => "model_mismatch",
            Self::Unreadable => "model_unreadable",
        }
    }
}

/// The body's `model` member; every other member skipped.
#[derive(serde::Deserialize)]
struct Named<'a> {
    #[serde(borrow)]
    model: Cow<'a, str>,
}

/// The model the envelope's rate names (`rated`, `None`: no card for it), when the body names it
/// too. The caller reads `rated` under the rates lock and parses after (Codex, 5 Dec).
pub fn model_of(rated: Option<Model>, body: &[u8]) -> Result<Model, ModelError> {
    let model = rated.ok_or(ModelError::UnknownRate)?;
    let named: Named<'_> = serde_json::from_slice(body).map_err(|_| ModelError::Unreadable)?;
    if Model::from_request(&named.model) != Some(model) {
        return Err(ModelError::Mismatch);
    }
    Ok(model)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rates(cards: &[(u32, Model)]) -> Rates {
        Rates(cards.iter().map(|(v, m)| (RateVersion::new(*v), *m)).collect())
    }

    #[test]
    fn the_rate_names_the_model_and_the_body_must_name_it_too() {
        let rates = rates(&[(1, Model::DeepSeekV41Flash), (7, Model::KimiK31Pro)]);
        let kimi = br#"{"messages":[],"model":"kimi-k3.1-pro","stream":true}"#;
        assert_eq!(model_of(rates.model(RateVersion::new(7)), kimi), Ok(Model::KimiK31Pro));
        let public = br#"{"model":"moonshotai/Kimi-K3.1-Pro"}"#;
        assert_eq!(model_of(rates.model(RateVersion::new(7)), public), Ok(Model::KimiK31Pro));
        assert_eq!(model_of(rates.model(RateVersion::new(1)), kimi), Err(ModelError::Mismatch));
        assert_eq!(model_of(rates.model(RateVersion::new(2)), kimi), Err(ModelError::UnknownRate));
        let unknown = br#"{"model":"gpt-9"}"#;
        assert_eq!(model_of(rates.model(RateVersion::new(7)), unknown), Err(ModelError::Mismatch));
        let twice = br#"{"model":"kimi-k3.1-pro","model":"kimi-k3.1-pro"}"#;
        assert_eq!(model_of(rates.model(RateVersion::new(7)), twice), Err(ModelError::Unreadable));
        assert_eq!(model_of(rates.model(RateVersion::new(7)), b"[]"), Err(ModelError::Unreadable));
    }
}
