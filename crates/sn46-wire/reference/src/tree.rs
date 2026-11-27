//! A strict JSON tree built with `serde_json`: UTF-8, the full grammar, paired surrogates only, bounded depth.
//! Object members keep their order and their duplicates; numbers keep their spelling.

use serde::Deserialize;
use serde::de::{MapAccess, Visitor};
use serde_json::value::RawValue;

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Obj(Vec<Entry>),
    Arr(Vec<Node>),
    Str(String),
    /// The number as written.
    Num(String),
    Bool(bool),
    Null,
}

/// One member of an object.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The key as a parser reads it.
    pub key: String,
    pub value: Node,
    /// Byte offsets in the document: the key's opening quote, the value's first byte, the value's end.
    pub key_at: usize,
    pub value_at: usize,
    pub value_end: usize,
}

/// Two entries are equal when a parser cannot tell them apart; where they sit does not matter.
impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.value == other.value
    }
}

struct RawMembers<'a>(Vec<(&'a RawValue, &'a RawValue)>);

impl<'de> Deserialize<'de> for RawMembers<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawMembers<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members = Vec::new();
                while let Some(key) = map.next_key::<&'de RawValue>()? {
                    members.push((key, map.next_value::<&'de RawValue>()?));
                }
                Ok(RawMembers(members))
            }
        }
        deserializer.deserialize_map(V)
    }
}

fn offset(document: &str, part: &str) -> usize {
    let at = (part.as_ptr() as usize).wrapping_sub(document.as_ptr() as usize);
    assert!(at <= document.len() && at + part.len() <= document.len(), "a part of the document");
    at
}

fn value(document: &str, text: &str, depth_left: u32) -> Option<Node> {
    match text.as_bytes().first()? {
        b'{' => {
            let depth_left = depth_left.checked_sub(1)?;
            let RawMembers(members) = serde_json::from_str(text).ok()?;
            let mut entries = Vec::with_capacity(members.len());
            for (raw_key, raw_value) in members {
                let key: String = serde_json::from_str(raw_key.get()).ok()?;
                let value_at = offset(document, raw_value.get());
                entries.push(Entry {
                    key,
                    value: value(document, raw_value.get(), depth_left)?,
                    key_at: offset(document, raw_key.get()),
                    value_at,
                    value_end: value_at + raw_value.get().len(),
                });
            }
            Some(Node::Obj(entries))
        }
        b'[' => {
            let depth_left = depth_left.checked_sub(1)?;
            let elements: Vec<&RawValue> = serde_json::from_str(text).ok()?;
            elements.into_iter().map(|e| value(document, e.get(), depth_left)).collect::<Option<_>>().map(Node::Arr)
        }
        b'"' => serde_json::from_str::<String>(text).ok().map(Node::Str),
        b't' => Some(Node::Bool(true)),
        b'f' => Some(Node::Bool(false)),
        b'n' => Some(Node::Null),
        _ => Some(Node::Num(text.to_owned())),
    }
}

/// Parses a whole document, with nothing but JSON whitespace around it. `None`: a strict parser refuses it.
pub fn parse(document: &[u8], depth_max: u32) -> Option<Node> {
    let document = std::str::from_utf8(document).ok()?;
    // The grammar of everything, trailing garbage included, is checked here; depth, escapes and UTF-8 of each
    // string as the tree is built.
    let raw: &RawValue = serde_json::from_str(document).ok()?;
    value(document, raw.get(), depth_max)
}

impl Node {
    pub fn entries(&self) -> Option<&[Entry]> {
        match self {
            Node::Obj(entries) => Some(entries),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Node::Str(text) => Some(text),
            _ => None,
        }
    }
    /// The first member named `key`: what a first-wins parser reads.
    pub fn first(&self, key: &str) -> Option<&Node> {
        self.entries()?.iter().find(|e| e.key == key).map(|e| &e.value)
    }
    /// The last member named `key`: what a last-wins parser reads.
    pub fn last(&self, key: &str) -> Option<&Node> {
        self.entries()?.iter().rev().find(|e| e.key == key).map(|e| &e.value)
    }
    pub fn count(&self, key: &str) -> usize {
        self.entries().map_or(0, |entries| entries.iter().filter(|e| e.key == key).count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_order_duplicates_spelling_and_offsets() {
        let doc = br#" {"b":1e999,"a":[true,null,{"\u0061":-0}],"b":"x\"y"} "#;
        let Node::Obj(entries) = parse(doc, 64).unwrap() else { panic!() };
        assert_eq!(entries.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(), ["b", "a", "b"]);
        assert_eq!(entries[0].value, Node::Num("1e999".into()));
        assert_eq!(entries[2].value, Node::Str("x\"y".into()));
        assert_eq!(&doc[entries[1].key_at..entries[1].value_end], br#""a":[true,null,{"\u0061":-0}]"#);
        let Node::Arr(inner) = &entries[1].value else { panic!() };
        assert_eq!(inner[2].first("a"), Some(&Node::Num("-0".into())));
    }

    #[test]
    fn refuses_what_a_strict_parser_refuses() {
        for bad in [
            &b"{} x"[..], b"{\"a\":01}", b"[1,]", b"\"\\ud800\"", b"{\"\\ud800\":1}", b"{\"a\":\"\xff\"}", b"", b"{\"a\":\"\t\"}",
            b"{\"a\":1}{\"b\":2}", b"nul",
        ] {
            assert!(parse(bad, 64).is_none(), "{}", String::from_utf8_lossy(bad));
        }
        let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(parse(deep(64).as_bytes(), 64).is_some());
        assert!(parse(deep(65).as_bytes(), 64).is_none());
    }
}
