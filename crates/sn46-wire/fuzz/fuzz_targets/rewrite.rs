//! Any bytes as a request body, with the provider's settings chosen by the input. Properties:
//! 1. The splice refuses exactly what parse-edit-serialise refuses, for the same reason.
//! 2. When it rewrites, the result has the same members, byte for byte and in the same order, as
//!    parse-edit-serialise: kept members are untouched, ours are written once.
//! 3. Security: a strict parse of the result reads exactly the forced `model`, `reasoning`, output limit, `stream`
//!    and `stream_options` under BOTH first-wins and last-wins duplicate handling; each occurs once; no removed
//!    key, and no key that only looks like one of ours (case, `_`/`-`, the four non-ASCII letters that fold to
//!    ASCII), survives.
//! 4. No router/proxy differential: a body the router's `ChatView::parse` accepts is never refused, except by
//!    the checks the router makes at admission itself (the provider's size limit, S7, `n` other than 1), and the
//!    result is again accepted by it, with the forced values and the same messages.
//!
//! The allow list (S2) and a small provider size limit are chosen by the input too.
//! 5. Rewriting the result again changes nothing.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_types::request::{ChatView, OutputLimit, ServingMode};
use sn46_types::request::BODY_BYTES_MAX;
use sn46_wire::rewrite::{CHAT_FIELDS, LimitKey, Outgoing, ROUTING_KEYS, Rewrite, RewriteConfig, RewriteError};
use sn46_wire_reference::body::{self, Refused, Spec};

const UPSTREAM: &str = "deepseek:v4.1@flash-1017";

fuzz_target!(|data: &[u8]| {
    let (control, bytes) = data.split_at(data.len().min(4));
    if control.len() < 4 {
        return;
    }
    let limit_key = [LimitKey::MaxTokens, LimitKey::MaxCompletionTokens, LimitKey::Both][usize::from(control[0] % 3)];
    let stream = control[1] & 1 == 1;
    let remove: &[&str] = if control[1] & 2 == 2 { ROUTING_KEYS } else { &["user", "x-route"] };
    let max_tokens = (u32::from(control[2]) << 8 | u32::from(control[3])) + 1;
    let limit: OutputLimit = serde_json::from_str(&format!(r#"{{"tokens":{max_tokens},"defaulted":false}}"#)).unwrap();
    let allow = (control[0] & 4 == 4).then_some(CHAT_FIELDS);
    let body_bytes_max = if control[0] & 8 == 8 { 256 + usize::from(control[3]) * 8 } else { BODY_BYTES_MAX };
    let config = RewriteConfig { upstream_model: UPSTREAM, limit_key, remove, allow, body_bytes_max };
    let rewrite = Rewrite::new(config).unwrap();
    let outgoing = Outgoing { mode: ServingMode::ThinkingOff, limit, stream };
    let spec = Spec { upstream_model: UPSTREAM, limit_key, remove, max_tokens, stream, allow, body_bytes_max };

    let mut out = b"left over from the last request".to_vec();
    let fast = rewrite.apply(bytes, outgoing, &mut out);
    let slow = body::rewritten_members(bytes, spec);
    let view = ChatView::parse(bytes);
    match (&fast, &slow) {
        (Err(RewriteError::TooLarge), Err(Refused::TooLarge))
        | (Err(RewriteError::Malformed), Err(Refused::Malformed))
        | (Err(RewriteError::MissingModel), Err(Refused::MissingModel))
        | (Err(RewriteError::DuplicateKey), Err(Refused::DuplicateKey)) => {
            assert!(out.is_empty(), "a refused body leaves nothing to send");
            let admission = fast == Err(RewriteError::TooLarge) && bytes.len() <= BODY_BYTES_MAX;
            assert!(view.is_err() || admission, "the router accepted a body the proxy refuses: {fast:?}");
            return;
        }
        // The router refuses these at admission (S7, S1); the proxy is the second line.
        (Err(RewriteError::TooManyFields), Err(Refused::TooManyFields))
        | (Err(RewriteError::NotOneChoice), Err(Refused::NotOneChoice)) => {
            assert!(out.is_empty(), "a refused body leaves nothing to send");
            return;
        }
        (Ok(_), Ok(_)) => {}
        other => panic!("the splice and the reference disagree: {other:?}"),
    }
    let (report, expected) = (fast.unwrap(), slow.unwrap());
    assert_eq!(body::members(&out).expect("the result is a strict JSON object"), expected);
    assert_eq!(out.first(), Some(&b'{'));
    assert_eq!(out.last(), Some(&b'}'));
    if let Some(flaw) = body::security_flaw(&out, spec) {
        panic!("{flaw}\n{}", String::from_utf8_lossy(&out));
    }
    assert!(report.model_members >= 1);
    assert!(out.len() <= bytes.len() + 256);

    if let Ok(before) = view {
        assert_eq!(report.model_members, 1, "the router refuses a duplicate model");
        let after = ChatView::parse(&out).expect("the router accepts what the proxy sends");
        assert_eq!(after.model, UPSTREAM);
        assert_eq!(after.stream, stream);
        let wanted = Some(u64::from(max_tokens));
        assert_eq!(after.max_tokens, wanted.filter(|_| limit_key != LimitKey::MaxCompletionTokens));
        assert_eq!(after.max_completion_tokens, wanted.filter(|_| limit_key != LimitKey::MaxTokens));
        assert_eq!(after.n, before.n);
        assert_eq!(after.messages.len(), before.messages.len());
        for (a, b) in after.messages.iter().zip(&before.messages) {
            assert_eq!(a.role, b.role);
            assert_eq!(a.content.map(|c| c.get()), b.content.map(|c| c.get()));
        }
    }
    let mut again = Vec::new();
    rewrite.apply(&out, outgoing, &mut again).expect("our own output is rewritable");
    assert_eq!(again, out, "a second rewrite changes nothing");
});
