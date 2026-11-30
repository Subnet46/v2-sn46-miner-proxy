//! The response cleaner as a tree edit: what a customer's parser must see of a provider's event.

use sn46_wire::classify::{Scope, Signal};
use sn46_wire::clean::StripRule;

use crate::chunk;
use crate::tree::{self, Entry, Node};

#[derive(Debug, Clone, Copy)]
pub struct Rules<'a> {
    pub public_model: &'a str,
    pub completion_id: Option<&'a str>,
    pub strip: &'a [StripRule],
    pub keep_only: Option<&'a [StripRule]>,
}

impl Rules<'_> {
    fn strips(&self, scope: Scope, key: &str) -> bool {
        let listed = |rules: &[StripRule]| rules.iter().any(|rule| rule.scope == scope && rule.key == key);
        listed(self.strip) || self.keep_only.is_some_and(|kept| !listed(kept))
    }
    fn object(&self, scope: Scope, entries: &[Entry], edit: impl Fn(&Entry) -> Node) -> Node {
        Node::Obj(
            entries
                .iter()
                .filter(|e| !self.strips(scope, &e.key))
                .map(|e| Entry { value: edit(e), ..e.clone() })
                .collect(),
        )
    }
    fn stripped(&self, scope: Scope, value: &Node) -> Node {
        match value {
            Node::Obj(entries) => self.object(scope, entries, |e| e.value.clone()),
            other => other.clone(),
        }
    }
    /// A delta: its members in the delta scope, and the members of each tool call that is an object.
    fn delta(&self, value: &Node) -> Node {
        let Node::Obj(entries) = value else { return value.clone() };
        self.object(Scope::Delta, entries, |e| match (e.key.as_str(), &e.value) {
            ("tool_calls", Node::Arr(calls)) => {
                Node::Arr(calls.iter().map(|call| self.stripped(Scope::ToolCall, call)).collect())
            }
            _ => e.value.clone(),
        })
    }
    /// The usage object: its members in the usage scope, and the members of its two details objects.
    fn usage(&self, value: &Node) -> Node {
        let Node::Obj(entries) = value else { return value.clone() };
        self.object(Scope::Usage, entries, |e| match e.key.as_str() {
            "prompt_tokens_details" | "completion_tokens_details" => self.stripped(Scope::UsageDetails, &e.value),
            _ => e.value.clone(),
        })
    }
    fn choice(&self, choice: &Node) -> Node {
        let Node::Obj(entries) = choice else { return choice.clone() };
        self.object(Scope::Choice, entries, |e| match e.key.as_str() {
            "delta" => self.delta(&e.value),
            "message" => self.stripped(Scope::Delta, &e.value),
            _ => e.value.clone(),
        })
    }
    /// The chunk a customer gets.
    pub fn edit(&self, top: &[Entry]) -> Node {
        self.object(Scope::Top, top, |e| match (e.key.as_str(), &e.value) {
            ("model", _) => Node::Str(self.public_model.into()),
            ("id", _) if self.completion_id.is_some() => Node::Str(self.completion_id.unwrap_or_default().into()),
            ("usage", value) => self.usage(value),
            ("choices", Node::Arr(choices)) => Node::Arr(choices.iter().map(|c| self.choice(c)).collect()),
            (_, value) => value.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Forwarded: the JSON the customer must read.
    Chunk(Node),
    /// Forwarded as it is.
    Done,
    Unreadable,
    ErrorWithheld,
}

/// What the cleaner must do with the data of one event.
pub fn outcome(data: &[u8], rules: Rules<'_>) -> Outcome {
    let read = chunk::read(data);
    if read.signal == Signal::Done {
        return Outcome::Done;
    }
    if read.unreadable {
        return Outcome::Unreadable;
    }
    if read.signal == Signal::Error {
        return Outcome::ErrorWithheld;
    }
    match tree::parse(data.trim_ascii(), chunk::DEPTH_MAX) {
        Some(Node::Obj(top)) => Outcome::Chunk(rules.edit(&top)),
        _ => Outcome::Unreadable,
    }
}
