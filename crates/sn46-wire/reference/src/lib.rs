//! References for `sn46-wire`: each one slow, short and built on a general parser, so that a disagreement with
//! the fast code is a bug in the fast code (or a rule nobody wrote down).
//!
//! - [`tree`]: a strict JSON tree on top of `serde_json`, keeping key order, duplicates, the spelling of numbers
//!   and the byte range of every member.
//! - [`split`]: the event-stream rules over a whole buffer.
//! - [`chunk`]: what an event means, read from the tree.
//! - [`body`]: the request rewrite as parse, edit, serialise.
//! - [`cleaned`]: the response cleaner as a tree edit.
//! - [`v1`]: the v1 code (`relaycore`) behind small helpers.

pub mod body;
pub mod chunk;
pub mod cleaned;
pub mod mine;
pub mod split;
pub mod tree;
pub mod v1;
