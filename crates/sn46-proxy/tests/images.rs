//! The image's environment contract (GRILL Q3): `allowed_envs` and the miner's compose file name
//! exactly the hotkey, one key variable per whitelisted provider and one models variable per
//! whitelisted provider (ADR 0028), and a release build reads nothing else.

use sn46_proxy::config::{HOTKEY_VAR, KEYS_PREFIX, MODELS_PREFIX};

fn expected() -> Vec<String> {
    let mut names = vec![HOTKEY_VAR.to_owned()];
    for provider in sn46_providers::WHITELISTED {
        names.push(format!("{KEYS_PREFIX}{}", provider.as_str().to_ascii_uppercase()));
    }
    for provider in sn46_providers::WHITELISTED {
        names.push(format!("{MODELS_PREFIX}{}", provider.as_str().to_ascii_uppercase()));
    }
    names
}

#[test]
fn allowed_envs_and_the_compose_file_match_the_provider_table() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../images");
    let allowed = std::fs::read_to_string(format!("{dir}/allowed_envs.txt")).unwrap();
    let allowed: Vec<String> = allowed.lines().map(str::to_owned).collect();
    assert_eq!(allowed, expected());
    let compose = std::fs::read_to_string(format!("{dir}/compose.yml")).unwrap();
    let listed: Vec<String> = compose
        .lines()
        .filter_map(|l| l.trim().strip_prefix("- SN46_"))
        .map(|rest| format!("SN46_{rest}"))
        .collect();
    assert_eq!(listed, expected());
}
