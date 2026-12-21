//! The ntfy post against a local capture server: method, headers, body, bearer, the one retry,
//! and no secret in errors or `Debug`. The topic URL's checks and where it is saved.
// Tests index, unwrap and panic freely (STYLE.md); the workspace lints guard production code.
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use sn46_miner::alert::Message;
use sn46_miner::ntfy::{
    NEW_TOPIC_BASE, Ntfy, NtfyError, TOPIC_CHARS, Token, TopicUrl, load, new_topic, random_topic,
    save, saved_path,
};

const TOPIC: &str = "sn46-sEcReTtOpIc0123456789";
const TOKEN: &str = "tk_sEcReTtOkEn";

#[derive(Debug, Clone)]
struct Captured {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Captured {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

/// An ntfy server in miniature on 127.0.0.1: records each request and answers the next status
/// of `answers` (200 once they run out), with a body that names the secrets.
async fn capture(answers: Vec<u16>) -> (String, Arc<Mutex<Vec<Captured>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let answers = Arc::new(Mutex::new(VecDeque::from(answers)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let held = seen.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (seen, answers) = (held.clone(), answers.clone());
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |req: Request<_>| {
                    let (seen, answers) = (seen.clone(), answers.clone());
                    async move {
                        let status = answers.lock().unwrap().pop_front().unwrap_or(200);
                        let captured = record(req).await;
                        seen.lock().unwrap().push(captured);
                        let text = format!("refused {TOPIC} {TOKEN}");
                        let mut r = Response::new(Full::new(bytes::Bytes::from(text)));
                        *r.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
                        Ok::<_, std::convert::Infallible>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });
    (format!("http://127.0.0.1:{}/{TOPIC}", addr.port()), seen)
}

async fn record(req: Request<hyper::body::Incoming>) -> Captured {
    let method = req.method().to_string();
    let path = req.uri().path().to_owned();
    let headers = req
        .headers()
        .iter()
        .map(|(n, v)| (n.as_str().to_owned(), v.to_str().unwrap().to_owned()))
        .collect();
    let body = req.into_body().collect().await.unwrap().to_bytes();
    Captured { method, path, headers, body: String::from_utf8(body.to_vec()).unwrap() }
}

fn alert() -> Message {
    Message {
        priority: 5,
        tag: "rotating_light",
        title: "URGENT uid 7: proxy unreachable".into(),
        body: "- proxy unreachable: no answer\n  Check the CVM.\n".into(),
    }
}

fn no_secret(text: &str) {
    assert!(!text.contains(TOPIC) && !text.contains("sEcReT"), "a secret shows: {text}");
}

#[tokio::test]
async fn a_post_carries_the_title_priority_tag_bearer_and_plain_text_body() {
    let (url, seen) = capture(vec![]).await;
    let token = Token::parse(&format!("  {TOKEN}\n")).unwrap();
    let ntfy = Ntfy::new(TopicUrl::parse(&url).unwrap(), token).unwrap();
    assert_eq!(ntfy.post(&alert()).await.unwrap(), 200);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let c = &seen[0];
    assert_eq!((c.method.as_str(), c.path.as_str()), ("POST", &*format!("/{TOPIC}")));
    assert_eq!(c.header("title"), Some("URGENT uid 7: proxy unreachable"));
    assert_eq!(c.header("priority"), Some("5"));
    assert_eq!(c.header("tags"), Some("rotating_light"));
    assert_eq!(c.header("content-type"), Some("text/plain; charset=utf-8"));
    assert_eq!(c.header("authorization"), Some(&*format!("Bearer {TOKEN}")));
    assert_eq!(c.body, alert().body);
    no_secret(&format!("{ntfy:?}"));
}

#[tokio::test]
async fn without_a_token_no_authorization_is_sent() {
    let (url, seen) = capture(vec![]).await;
    assert!(Token::parse("  ").unwrap().is_none());
    let ntfy = Ntfy::new(TopicUrl::parse(&url).unwrap(), None).unwrap();
    ntfy.post(&alert()).await.unwrap();
    assert_eq!(seen.lock().unwrap()[0].header("authorization"), None);
}

#[tokio::test]
async fn a_failed_post_is_retried_once_and_a_refusal_shows_its_status_only() {
    let (url, seen) = capture(vec![500]).await;
    let ntfy = Ntfy::new(TopicUrl::parse(&url).unwrap(), Token::parse(TOKEN).unwrap()).unwrap();
    assert_eq!(ntfy.post(&alert()).await.unwrap(), 200, "the retry went through");
    assert_eq!(seen.lock().unwrap().len(), 2);

    let (url, seen) = capture(vec![403, 403, 403]).await;
    let ntfy = Ntfy::new(TopicUrl::parse(&url).unwrap(), Token::parse(TOKEN).unwrap()).unwrap();
    let error = ntfy.post(&alert()).await.unwrap_err();
    assert!(matches!(error, NtfyError::Refused { status: 403 }), "{error:?}");
    assert_eq!(seen.lock().unwrap().len(), 2, "one retry, no more");
    no_secret(&format!("{error} {error:?}"));
    assert!(!error.to_string().contains("refused"), "the refusal text is dropped");
}

/// A server that takes each post, answers 200 with a body it then stalls on or cuts short;
/// counts the posts.
async fn half_answer(cut: bool) -> (String, Arc<Mutex<usize>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let posts = Arc::new(Mutex::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let held = posts.clone();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let posts = held.clone();
            tokio::spawn(async move {
                let mut read = Vec::new();
                let mut buf = [0u8; 4096];
                while !read.ends_with(alert().body.as_bytes()) {
                    let n = tcp.read(&mut buf).await.unwrap();
                    assert!(n > 0, "the post ended early");
                    read.extend_from_slice(&buf[..n]);
                }
                *posts.lock().unwrap() += 1;
                let head = "HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n{\"id\":";
                tcp.write_all(head.as_bytes()).await.unwrap();
                if !cut {
                    tokio::time::sleep(std::time::Duration::from_secs(120)).await;
                }
            });
        }
    });
    (format!("http://127.0.0.1:{}/{TOPIC}", addr.port()), posts)
}

#[tokio::test]
async fn a_200_whose_body_stalls_or_is_cut_counts_as_sent_and_is_not_posted_again() {
    for cut in [false, true] {
        let (url, posts) = half_answer(cut).await;
        let ntfy = Ntfy::new(TopicUrl::parse(&url).unwrap(), None).unwrap();
        let wait = std::time::Duration::from_secs(10);
        let sent = tokio::time::timeout(wait, ntfy.post(&alert())).await.expect("no wait");
        assert_eq!(sent.unwrap(), 200, "cut {cut}");
        assert_eq!(*posts.lock().unwrap(), 1, "cut {cut}: posted once");
    }
}

#[tokio::test]
async fn an_unreachable_server_names_no_secret() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let url = TopicUrl::parse(&format!("http://localhost:{port}/{TOPIC}")).unwrap();
    let ntfy = Ntfy::new(url, Token::parse(TOKEN).unwrap()).unwrap();
    let error = ntfy.post(&alert()).await.unwrap_err();
    assert!(matches!(error, NtfyError::Unreachable), "{error:?}");
    no_secret(&format!("{error} {error:?}"));
}

#[test]
fn only_https_topic_urls_are_taken_and_http_only_for_localhost() {
    for good in [
        "https://ntfy.sh/sn46-abc",
        "https://ntfy.example.org:8443/alerts/",
        " http://localhost:8080/t\n",
        "http://127.0.0.1/t",
    ] {
        assert!(TopicUrl::parse(good).is_ok(), "{good}");
    }
    let cases = [
        ("http://ntfy.sh/sn46-abc", "https"),
        ("http://127.0.0.2/t", "https"),
        ("ftp://ntfy.sh/t", "https"),
        ("https://ntfy.sh/", "topic"),
        ("https://ntfy.sh", "topic"),
        ("ntfy.sh/topic", "https"),
        ("https://user:pw@ntfy.sh/t", "credentials"),
        ("https://ntfy.sh/a b", "topic"),
    ];
    for (bad, why) in cases {
        let error = TopicUrl::parse(bad).unwrap_err().to_string();
        assert!(error.contains(why), "{bad}: {error}");
        assert!(!error.contains("ntfy.sh/"), "the URL never shows: {error}");
    }
    assert!(TopicUrl::parse(&format!("https://ntfy.sh/{}", "a".repeat(3000))).is_err());
    assert!(Token::parse("has space").is_err() && Token::parse(&"t".repeat(513)).is_err());
    no_secret(&format!("{:?}", TopicUrl::parse(&format!("https://ntfy.sh/{TOPIC}")).unwrap()));
    no_secret(&format!("{:?}", Token::parse(TOKEN).unwrap()));
}

#[test]
fn a_new_topic_is_22_url_safe_characters_on_ntfy_sh() {
    let made =
        new_topic(&[0, 63, 64, 26, 52, 255, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    assert_eq!(made.reveal(), "https://ntfy.sh/sn46-A_Aa0_BCDEFGHIJKLMNOPQ");
    let (a, b) = (random_topic().unwrap(), random_topic().unwrap());
    assert_ne!(a, b);
    let topic = a.reveal().strip_prefix(NEW_TOPIC_BASE).unwrap();
    assert_eq!(topic.len(), TOPIC_CHARS);
    assert!(topic.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    assert!(TopicUrl::parse(a.reveal()).is_ok());
}

#[test]
fn the_topic_is_saved_under_xdg_config_home_or_home_dot_config_with_mode_600() {
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt;
    let at = |x: Option<&str>, h: Option<&str>| saved_path(x.map(OsStr::new), h.map(OsStr::new));
    assert_eq!(at(Some("/x"), Some("/h")).unwrap(), std::path::Path::new("/x/sn46-miner/ntfy.url"));
    let home = std::path::Path::new("/h/.config/sn46-miner/ntfy.url");
    assert_eq!(at(Some(""), Some("/h")).unwrap(), home);
    assert_eq!(at(Some("rel"), Some("/h")).unwrap(), home);
    assert_eq!(at(None, None), None);

    let dir = std::env::temp_dir().join(format!("sn46-ntfy-test-{}", std::process::id()));
    let path = dir.join("sn46-miner").join("ntfy.url");
    assert!(matches!(load(&path), Err(NtfyError::NoTopic)));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let topic = random_topic().unwrap();
    save(&path, &topic).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(load(&path).unwrap(), topic);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn watch_test_posts_one_message_through_the_binary_and_prints_no_secret() {
    let (url, seen) = capture(vec![]).await;
    let hotkey = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty";
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_sn46-miner"))
            .args(["watch", "--hotkey", hotkey, "--control", "http://127.0.0.1:1", "--test"])
            .env("SN46_NTFY_URL", &url)
            .env("SN46_NTFY_TOKEN", TOKEN)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let said = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(
        said.contains("alert: miner 5FHneW46: test from sn46-miner watch (sent, 200)"),
        "{said}"
    );
    no_secret(&said);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].header("title"), Some("miner 5FHneW46: test from sn46-miner watch"));
    assert_eq!(seen[0].header("authorization"), Some(&*format!("Bearer {TOKEN}")));
}
