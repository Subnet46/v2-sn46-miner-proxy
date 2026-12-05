//! The wallet, the signatures, and registration against a stand-in control plane that checks
//! them as control will (P0 §8).

use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use sn46_miner::Wallet;
use sn46_miner::control::{Control, ControlError, deregister_request, register_request};
use sn46_types::registry::{
    Challenge, DeregisterRequest, DeregistrationMessage, RegisterRequest, RegistrationMessage,
};
use subxt_signer::sr25519::{Keypair, PublicKey, Signature, verify};

fn wallet_json(seed: [u8; 32]) -> Vec<u8> {
    let public = Keypair::from_secret_key(seed).unwrap().public_key().0;
    let hotkey = sn46_types::ids::Hotkey::from_public_key(public);
    let seed_hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    format!(r#"{{"secretSeed":"0x{seed_hex}","ss58Address":"{hotkey}","accountId":"x"}}"#)
        .into_bytes()
}

fn unhex64(s: &str) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn the_wallet_signs_what_control_verifies_and_shows_no_secret() {
    let wallet = Wallet::from_json(&wallet_json([5; 32])).unwrap();
    assert!(!format!("{wallet:?}").contains("0505"), "the seed never shows");
    let request = register_request(&wallet, "https://miner.example:8443", "n-1");
    let text =
        RegistrationMessage { hotkey: wallet.hotkey, proxy_url: &request.proxy, nonce: "n-1" }
            .text();
    let public = PublicKey(*wallet.hotkey.public_key());
    assert!(verify(&Signature(unhex64(&request.signature)), text.as_bytes(), &public));
    let de = deregister_request(&wallet, "n-1");
    assert!(
        !verify(&Signature(unhex64(&de.signature)), text.as_bytes(), &public),
        "domains differ"
    );
}

#[test]
fn a_wallet_whose_seed_is_not_its_address_is_refused() {
    let mut other: serde_json::Value = serde_json::from_slice(&wallet_json([6; 32])).unwrap();
    let mine: serde_json::Value = serde_json::from_slice(&wallet_json([5; 32])).unwrap();
    other["ss58Address"] = mine["ss58Address"].clone();
    let bytes = serde_json::to_vec(&other).unwrap();
    assert!(matches!(Wallet::from_json(&bytes), Err(sn46_miner::wallet::WalletError::Mismatch)));
    assert!(Wallet::from_json(b"{}").is_err());
}

/// A control plane in miniature: single-use nonces, signatures checked over the exact text.
async fn stand_in(nonces: Arc<Mutex<Vec<String>>>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let nonces = nonces.clone();
            tokio::spawn(async move {
                let service =
                    hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                        let nonces = nonces.clone();
                        async move { Ok::<_, std::convert::Infallible>(answer(req, &nonces).await) }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

async fn answer(
    req: Request<hyper::body::Incoming>,
    nonces: &Mutex<Vec<String>>,
) -> Response<Full<bytes::Bytes>> {
    let path = req.uri().path().to_owned();
    let body = req.into_body().collect().await.unwrap().to_bytes();
    let reply = |status: u16, text: String| {
        let mut r = Response::new(Full::new(bytes::Bytes::from(text)));
        *r.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
        r
    };
    let take = |nonce: &str| {
        let mut held = nonces.lock().unwrap();
        let found = held.iter().position(|n| n == nonce);
        found.map(|i| held.remove(i)).is_some()
    };
    match path.as_str() {
        "/v1/register/challenge" => {
            let nonce = format!("nonce-{}", nonces.lock().unwrap().len() + 1);
            nonces.lock().unwrap().push(nonce.clone());
            reply(200, serde_json::to_string(&Challenge { nonce, expires_at_ms: 1 }).unwrap())
        }
        "/v1/register" => {
            let r: RegisterRequest = serde_json::from_slice(&body).unwrap();
            let text =
                RegistrationMessage { hotkey: r.hotkey, proxy_url: &r.proxy, nonce: &r.nonce }
                    .text();
            let ok = verify(
                &Signature(unhex64(&r.signature)),
                text.as_bytes(),
                &PublicKey(*r.hotkey.public_key()),
            );
            if !take(&r.nonce) {
                reply(409, "challenge used".into())
            } else if ok {
                reply(200, "registered".into())
            } else {
                reply(401, "signature".into())
            }
        }
        "/v1/deregister" => {
            let r: DeregisterRequest = serde_json::from_slice(&body).unwrap();
            let text = DeregistrationMessage { hotkey: r.hotkey, nonce: &r.nonce }.text();
            let ok = verify(
                &Signature(unhex64(&r.signature)),
                text.as_bytes(),
                &PublicKey(*r.hotkey.public_key()),
            );
            if take(&r.nonce) && ok {
                reply(200, "deregistered".into())
            } else {
                reply(401, "no".into())
            }
        }
        _ => reply(404, String::new()),
    }
}

#[tokio::test]
async fn register_and_deregister_round_trip_through_a_stand_in_control() {
    let base = stand_in(Arc::new(Mutex::new(Vec::new()))).await;
    let wallet = Wallet::from_json(&wallet_json([7; 32])).unwrap();
    let control = Control::new(&base).unwrap();
    assert_eq!(
        control.register(&wallet, "https://miner.example:8443").await.unwrap(),
        b"registered"
    );
    assert_eq!(control.deregister(&wallet).await.unwrap(), b"deregistered");
    let status = control.status(&wallet.hotkey.to_string()).await;
    assert!(matches!(status, Err(ControlError::Refused { status: 404, .. })));
}

#[tokio::test]
async fn a_control_that_stalls_after_its_headers_does_not_hang_the_cli() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 4096];
        let _ = tcp.read(&mut buf).await;
        // Headers promising a body that never comes.
        tcp.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    });
    let wallet = Wallet::from_json(&wallet_json([8; 32])).unwrap();
    let control =
        Control::with_timeout(&format!("http://{addr}"), std::time::Duration::from_millis(500))
            .unwrap();
    let started = std::time::Instant::now();
    let status = control.status(&wallet.hotkey.to_string()).await;
    assert!(matches!(status, Err(ControlError::Unreachable)), "{status:?}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn with_no_arguments_the_usage_names_the_production_defaults() {
    assert_eq!(sn46_miner::DEFAULT_CONTROL, "https://control.instantnetwork.ai");
    assert_eq!(
        sn46_miner::DEFAULT_ROOT,
        "2b9ddb2b5b3627edb3eda35d18c7296c1170be1d88af001c576f30c88e412e32"
    );
    assert!(sn46_hop::http::unhex::<32>(sn46_miner::DEFAULT_ROOT.as_bytes()).is_some());
    assert!(Control::new(sn46_miner::DEFAULT_CONTROL).is_ok());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sn46-miner")).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let usage = String::from_utf8(out.stdout).unwrap();
    assert!(usage.contains(&format!("--control {}", sn46_miner::DEFAULT_CONTROL)), "{usage}");
    assert!(usage.contains(&format!("--root    {}", sn46_miner::DEFAULT_ROOT)), "{usage}");
}
