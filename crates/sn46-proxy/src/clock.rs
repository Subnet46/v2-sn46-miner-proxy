//! Wall time, read in one place. Before 1970 or past u64 reads as 0 and the maximum.

use std::time::{SystemTime, UNIX_EPOCH};

use sn46_types::ids::UnixSecs;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub fn now_secs() -> UnixSecs {
    UnixSecs::new(u32::try_from(now_ms() / 1_000).unwrap_or(u32::MAX))
}
