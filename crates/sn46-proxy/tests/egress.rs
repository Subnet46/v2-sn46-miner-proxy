//! The egress client against the fake provider: an answer streams, a wrong key is refused, a dead
//! port is unreachable.
#![cfg(feature = "dev")]

mod common;

use bytes::Bytes;
use http_body_util::BodyExt;
use sn46_proxy::config::Config;
use sn46_proxy::egress::{Egress, EgressError};

const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

fn key(value: &str) -> sn46_proxy::config::ApiKey {
    let vars = [("SN46_HOTKEY", ALICE), ("SN46_KEYS_ENGY", value)];
    let config = Config::from_vars(vars.iter().map(|(k, v)| ((*k).into(), (*v).into()))).unwrap();
    config.providers[0].keys[0].clone()
}

#[tokio::test]
async fn an_answer_streams_a_wrong_key_is_refused_and_a_dead_port_is_unreachable() {
    let fake = common::fake(&[("SN46_FAKE_KEY", "right-key-1"), ("SN46_FAKE_TOKEN_MS", "1")]);
    let egress = Egress::new().unwrap();
    let body = Bytes::from_static(br#"{"model":"x","max_tokens":3,"stream":true}"#);
    let ok = egress
        .send(&fake.url, &key("right-key-1"), body.clone(), sn46_proxy::egress::HEADERS_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    let text = ok.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&text);
    assert_eq!(text.matches("\"content\"").count(), 3, "{text}");
    assert!(text.ends_with("data: [DONE]\n\n"));
    let refused = egress
        .send(&fake.url, &key("wrong-key-2"), body.clone(), sn46_proxy::egress::HEADERS_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(refused.status(), 401);
    let dead = format!("http://127.0.0.1:{}/v1/chat/completions", common::free_port());
    assert!(matches!(
        egress.send(&dead, &key("right-key-1"), body, sn46_proxy::egress::HEADERS_TIMEOUT).await,
        Err(EgressError::Unreachable)
    ));
}
