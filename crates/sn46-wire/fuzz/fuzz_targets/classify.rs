//! Any bytes as the data of one event. Properties (asserted in `sn46_wire_reference::mine::assert_classified`):
//! 1. The fast walker reads exactly what the slow serde reference reads: signal, readability, finish flag, usage
//!    counts (or the same error value), model id, text lengths.
//! 2. It decides as v1's `relaycore::sse::classify` does, except on data a strict parser refuses and v1 accepts.
//!    Every such difference must be one of the leniencies written down in `corner-cases-wire.md`; then we say
//!    `Other`, unreadable.
//! 3. Impossible usage counts are an error value, never a `Tokens`.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| sn46_wire_reference::mine::assert_classified(data));
