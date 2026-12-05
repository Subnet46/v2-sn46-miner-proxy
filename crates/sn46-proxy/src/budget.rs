//! The memory every attempt body may hold at once, across all connections (Codex pass 1): a peer
//! that opens many streams and sends bodies slowly cannot fill the enclave before any envelope is
//! checked. A body takes its share, rounded up to whole KiB, before it is read, as declared by its
//! `content-length` (the whole router limit when it gives none); a body longer than it declared
//! is refused while it is read. A share not granted within [`WAIT`] is a `busy`.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// All attempt bodies together: 256 MiB, in KiB.
pub const TOTAL_KIB: u32 = 256 * 1024;
/// How long a body waits for its share before the attempt is refused as busy.
pub const WAIT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct Budget {
    kib: Arc<Semaphore>,
    total_kib: u32,
}

impl Budget {
    pub fn new(total_kib: u32) -> Self {
        Self { kib: Arc::new(Semaphore::new(total_kib as usize)), total_kib }
    }

    /// The share for `bytes`, held until dropped; `None` when it is not free within `wait`.
    pub async fn take(&self, bytes: usize, wait: Duration) -> Option<OwnedSemaphorePermit> {
        let kib = u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX).clamp(1, self.total_kib);
        let permit = tokio::time::timeout(wait, self.kib.clone().acquire_many_owned(kib)).await;
        permit.ok().and_then(Result::ok)
    }

    /// KiB not taken.
    pub fn free_kib(&self) -> usize {
        self.kib.available_permits()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_body_waits_for_its_share_and_gets_it_once_another_is_released() {
        let budget = Budget::new(4);
        let a = budget.take(3 * 1024, WAIT).await.expect("three of four KiB");
        assert!(budget.take(2 * 1024, Duration::from_millis(50)).await.is_none(), "only one left");
        drop(a);
        assert!(budget.take(2 * 1024, Duration::from_millis(50)).await.is_some());
        assert!(budget.take(64 * 1024, Duration::from_millis(50)).await.is_some(), "capped at all");
        assert_eq!(budget.free_kib(), 4);
    }
}
