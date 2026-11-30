//! Any bytes as a provider's stream, cleaned as the table's providers are (allow list, forced shape), then
//! assembled into one document (C9). Properties:
//! 1. Assembly never finds an unreadable event in what the cleaner forwarded.
//! 2. It refuses a second choice exactly when a forwarded choice names an index other than 0.
//! 3. Otherwise the document is strict JSON, a `chat.completion`, and its content and refusal are the
//!    reference's concatenation of every forwarded delta's decoded content and refusal (absent when no delta
//!    had any).
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_wire::clean::{CleanConfig, Cleaner, OPENAI_FIELDS};
use sn46_wire::document::{AssembleError, Assembler};
use sn46_wire::sse::EVENT_BYTES_MAX;
use sn46_wire::stream::ProxyStream;
use sn46_wire_reference::tree::{self, Node};
use sn46_wire_reference::{mine, split};

/// What the reference reads from the forwarded events: the joined content, and whether a choice names
/// another index.
fn expected(cleaned: &[u8]) -> (Option<String>, Option<String>, bool) {
    let (blocks, failed) = split::split(cleaned, usize::MAX);
    assert!(!failed);
    let (mut content, mut refusal, mut second) = (None::<String>, None::<String>, false);
    for block in blocks {
        let Some(data) = block.data else { continue };
        let Some(Node::Obj(top)) = tree::parse(data.trim_ascii(), 64) else { continue };
        let choices = top.iter().filter(|e| e.key == "choices").filter_map(|e| match &e.value {
            Node::Arr(choices) => Some(choices.clone()),
            _ => None,
        });
        for choice in choices.flatten() {
            let Node::Obj(members) = choice else { continue };
            for member in &members {
                match (member.key.as_str(), &member.value) {
                    ("index", Node::Num(n)) if n.parse::<u64>().is_ok_and(|i| i != 0) => second = true,
                    ("delta", Node::Obj(delta)) => {
                        for e in delta {
                            match (e.key.as_str(), &e.value) {
                                ("content", Node::Str(text)) => content.get_or_insert_with(String::new).push_str(text),
                                ("refusal", Node::Str(text)) => refusal.get_or_insert_with(String::new).push_str(text),
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    (content, refusal, second)
}

fuzz_target!(|data: &[u8]| {
    let config = CleanConfig {
        public_model: mine::PUBLIC,
        strip: &[],
        keep_only: Some(OPENAI_FIELDS),
        keep_comments: false,
        force_shape: true,
    };
    let mut stream = ProxyStream::new(Cleaner::new(config).unwrap(), "m", EVENT_BYTES_MAX);
    let mut cleaned = Vec::new();
    if stream.feed(data, &mut cleaned).is_err() || stream.finish(&mut cleaned).is_err() {
        return;
    }
    let (content, refusal, second) = expected(&cleaned);
    let mut assembler = Assembler::new();
    match assembler.stream(&cleaned) {
        Err(AssembleError::SecondChoice) => assert!(second, "refused a second choice that is not there"),
        Err(AssembleError::TooManyToolCalls | AssembleError::TooLarge) => {}
        Err(other) => panic!("{other:?} on what the cleaner forwarded:\n{}", String::from_utf8_lossy(&cleaned)),
        Ok(()) => {
            assert!(!second, "a second choice was assembled");
            let mut out = Vec::new();
            assembler.finish(&mut out);
            let Some(Node::Obj(doc)) = tree::parse(&out, 64) else {
                panic!("not strict JSON: {}", String::from_utf8_lossy(&out))
            };
            let object = doc.iter().find(|e| e.key == "object").map(|e| e.value.clone());
            assert_eq!(object, Some(Node::Str("chat.completion".into())));
            let choice = doc.iter().find(|e| e.key == "choices").and_then(|e| match &e.value {
                Node::Arr(choices) => choices.first().cloned(),
                _ => None,
            });
            let message = choice.and_then(|c| c.first("message").cloned()).expect("a message");
            let got = match message.first("content") {
                Some(Node::Str(text)) => Some(text.clone()),
                Some(Node::Null) => None,
                other => panic!("content {other:?}"),
            };
            assert_eq!(got, content, "{}", String::from_utf8_lossy(&cleaned));
            let got_refusal = message.first("refusal").map(|r| match r {
                Node::Str(text) => text.clone(),
                other => panic!("refusal {other:?}"),
            });
            assert_eq!(got_refusal, refusal, "{}", String::from_utf8_lossy(&cleaned));
        }
    }
});
