//! `sn46-miner autoupdate` (ADR 0024): runs on the miner's own machine, with the miner's Phala
//! CLI login. When control's snapshot carries a newer root-signed proxy release, it renders the
//! miner's compose with the release's image digest and runs `phala deploy --cvm-id <cvm>` on it,
//! which updates the CVM in place and keeps its encrypted environment: the provider keys are
//! never read, passed or printed here. A revoked running version rolls back to the newest
//! version not revoked.

use std::path::Path;

use sn46_types::ids::UnixSecs;
use sn46_types::release::{Component, ReleaseRecord, SignedRelease, Want};
use sn46_types::snapshot::Snapshot;
use sn46_types::trust::PublicKey;

/// The placeholder in the miner's compose template the image digest replaces.
pub const DIGEST_PLACEHOLDER: &str = "{{image_digest}}";
/// The largest compose template read.
pub const TEMPLATE_BYTES_MAX: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum AutoupdateError {
    #[error("the snapshot does not parse")]
    Snapshot,
    #[error("the compose template: {0}")]
    Template(String),
    #[error("{0}")]
    Io(String),
}

/// What to do this round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Nothing,
    /// Deploy this release (newer, or the target of a rollback); `why` is for the log.
    Deploy {
        release: ReleaseRecord,
        why: &'static str,
    },
}

/// The snapshot's version and its release records, from control's signed snapshot bytes.
pub fn releases(signed_snapshot: &[u8]) -> Result<(u64, Vec<SignedRelease>), AutoupdateError> {
    let signed = sn46_hop::signed::SignedSnapshot::from_bytes(signed_snapshot)
        .map_err(|_| AutoupdateError::Snapshot)?;
    let snapshot = Snapshot::parse(&signed.bytes).map_err(|_| AutoupdateError::Snapshot)?;
    Ok((snapshot.version(), snapshot.releases().to_vec()))
}

/// Most revoked versions remembered.
pub const REVOKED_MAX: usize = 64;

/// What autoupdate remembers: the version the CVM runs, the newest snapshot version seen, and
/// every revoked version seen, so a stale or replayed snapshot cannot undo a revocation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Memory {
    pub running: u32,
    pub seen_snapshot: u64,
    pub revoked: Vec<u32>,
}

impl Memory {
    pub fn to_text(&self) -> String {
        let revoked = if self.revoked.is_empty() {
            "-".to_owned()
        } else {
            self.revoked.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
        };
        format!("{} {} {revoked}\n", self.running, self.seen_snapshot)
    }
    /// The state file; an older one-number file (just the running version) still reads.
    pub fn parse(text: &str) -> Option<Self> {
        let w: Vec<&str> = text.split_whitespace().collect();
        match w.as_slice() {
            [running] => Some(Self { running: running.parse().ok()?, ..Self::default() }),
            [running, seen, revoked] => {
                let revoked: Vec<u32> = if *revoked == "-" {
                    Vec::new()
                } else {
                    revoked.split(',').map(|v| v.parse().ok()).collect::<Option<_>>()?
                };
                (revoked.len() <= REVOKED_MAX).then_some(())?;
                Some(Self {
                    running: running.parse().ok()?,
                    seen_snapshot: seen.parse().ok()?,
                    revoked,
                })
            }
            _ => None,
        }
    }
}

/// Whether a snapshot of `version` may be acted on: never one older than the newest seen.
pub const fn fresh_enough(memory: &Memory, version: u64) -> bool {
    version >= memory.seen_snapshot
}

/// The revoked versions in `records` (root-signed) added to those remembered.
pub fn remember_revoked(
    memory: &Memory,
    records: &[SignedRelease],
    root: &PublicKey,
    dev: bool,
) -> Vec<u32> {
    let want = Want { component: Component::Proxy, dev, root };
    let mut out = memory.revoked.clone();
    for r in records {
        let v = r.record.version();
        if want.is_revoked(records, v, sn46_hop::crypto::ed25519_valid) && !out.contains(&v) {
            out.push(v);
        }
    }
    let excess = out.len().saturating_sub(REVOKED_MAX);
    out.drain(..excess);
    out
}

/// `records` with releases of a remembered revoked version left out.
pub fn without_revoked(records: &[SignedRelease], revoked: &[u32]) -> Vec<SignedRelease> {
    records
        .iter()
        .filter(|r| {
            r.record.kind() != sn46_types::release::ReleaseKind::Release
                || !revoked.contains(&r.record.version())
        })
        .cloned()
        .collect()
}

/// The pure decision: `running` is the version the CVM runs (0 when unknown) and `revoked` the
/// versions known to be revoked (the snapshot's and those remembered).
pub fn decide(
    records: &[SignedRelease],
    running: u32,
    revoked: &[u32],
    want: &Want<'_>,
    now: UnixSecs,
) -> Step {
    debug_assert!(want.component == Component::Proxy);
    let dev = want.dev;
    let records = without_revoked(records, revoked);
    let records = records.as_slice();
    let verify = sn46_hop::crypto::ed25519_valid;
    let Some(chosen) = want.choose(records, now, verify) else {
        return Step::Nothing;
    };
    debug_assert!(chosen.component() == Component::Proxy && chosen.dev() == dev);
    if chosen.version() > running {
        return Step::Deploy { release: chosen.clone(), why: "newer" };
    }
    let running_revoked = revoked.contains(&running) || want.is_revoked(records, running, verify);
    if running > 0 && running_revoked && chosen.version() != running {
        return Step::Deploy { release: chosen.clone(), why: "revoked" };
    }
    Step::Nothing
}

/// The miner's compose with the release's image digest in place of [`DIGEST_PLACEHOLDER`].
pub fn render(template: &str, release: &ReleaseRecord) -> Result<String, AutoupdateError> {
    if template.len() > TEMPLATE_BYTES_MAX {
        return Err(AutoupdateError::Template("too large".into()));
    }
    if template.matches(DIGEST_PLACEHOLDER).count() != 1 {
        return Err(AutoupdateError::Template(format!("needs {DIGEST_PLACEHOLDER} exactly once")));
    }
    let digest = format!("sha256:{}", sn46_hop::http::hex(release.artifact()));
    Ok(template.replace(DIGEST_PLACEHOLDER, &digest))
}

/// The `phala` command that updates `cvm` in place to the rendered compose at `compose`. No `-e`:
/// the CVM keeps its encrypted environment (the provider keys and `SN46_HOTKEY`). No pre-launch
/// script, as the README deploys: the policy's compose hashes are measured without one, and the
/// CLI's default script would change the hash and fail attestation after the update.
pub fn deploy_argv(phala: &str, cvm: &str, compose: &Path) -> Vec<String> {
    debug_assert!(!cvm.is_empty());
    vec![
        phala.to_owned(),
        "deploy".into(),
        "--cvm-id".into(),
        cvm.to_owned(),
        "-c".into(),
        compose.display().to_string(),
        "--no-pre-launch-script".into(),
        "--wait".into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use sn46_hop::crypto::SigningKey;
    use sn46_types::release::{ReleaseKind, ReleaseParts};

    fn rec(key: &SigningKey, v: u32, kind: ReleaseKind, dev: bool) -> SignedRelease {
        let release = kind == ReleaseKind::Release;
        let record = ReleaseRecord::new(ReleaseParts {
            kind,
            component: Component::Proxy,
            dev,
            version: v,
            git_rev: [1; 20],
            not_before: UnixSecs::new(0),
            artifact: if release { [u8::try_from(v).unwrap(); 32] } else { [0; 32] },
            compose: if release { [7; 32] } else { [0; 32] },
            url: String::new(),
        })
        .unwrap();
        let signature = key.sign(&record.to_bytes());
        SignedRelease { record, signature }
    }

    #[test]
    fn newer_revoked_forged_and_dev_records() {
        let root = SigningKey::from_seed(&[1; 32]).unwrap();
        let other = SigningKey::from_seed(&[2; 32]).unwrap();
        let pk = root.public_key();
        let now = UnixSecs::new(10);
        let want = Want { component: Component::Proxy, dev: false, root: &pk };
        let v = |s: Step| match s {
            Step::Deploy { release, why } => (release.version(), why),
            Step::Nothing => (0, "nothing"),
        };
        let base = vec![
            rec(&root, 1, ReleaseKind::Release, false),
            rec(&root, 2, ReleaseKind::Release, false),
        ];
        assert_eq!(v(decide(&base, 1, &[], &want, now)), (2, "newer"));
        assert_eq!(v(decide(&base, 2, &[], &want, now)), (0, "nothing"));
        let mut revoked = base.clone();
        revoked.push(rec(&root, 2, ReleaseKind::Revoke, false));
        assert_eq!(v(decide(&revoked, 2, &[], &want, now)), (1, "revoked"));
        let forged = vec![rec(&other, 9, ReleaseKind::Release, false)];
        assert_eq!(
            v(decide(&forged, 1, &[], &want, now)),
            (0, "nothing"),
            "unsigned is never taken"
        );
        // A stale snapshot without the revocation cannot bring v2 back once v2 is remembered.
        assert_eq!(v(decide(&base, 1, &[2], &want, now)), (0, "nothing"));
        let dev = vec![rec(&root, 9, ReleaseKind::Release, true)];
        assert_eq!(v(decide(&dev, 1, &[], &want, now)), (0, "nothing"), "a dev record never");
    }

    #[test]
    fn memory_round_trips_and_refuses_an_older_snapshot() {
        let m = Memory { running: 3, seen_snapshot: 12, revoked: vec![2, 5] };
        assert_eq!(Memory::parse(&m.to_text()), Some(m.clone()));
        assert_eq!(Memory::parse("4\n"), Some(Memory { running: 4, ..Memory::default() }));
        assert!(!fresh_enough(&m, 11));
        assert!(fresh_enough(&m, 12));
    }

    #[test]
    fn the_compose_gets_the_digest_once() {
        let root = SigningKey::from_seed(&[1; 32]).unwrap();
        let r = rec(&root, 3, ReleaseKind::Release, false).record;
        let out = render("image: ghcr.io/x/proxy@{{image_digest}}\n", &r).unwrap();
        assert_eq!(out, format!("image: ghcr.io/x/proxy@sha256:{}\n", "03".repeat(32)));
        assert!(render("image: none\n", &r).is_err());
        let argv = deploy_argv("phala", "cvm-1", Path::new("/tmp/c.yml"));
        assert!(!argv.iter().any(|a| a == "-e"), "the encrypted env is kept");
        assert!(argv.iter().any(|a| a == "--no-pre-launch-script"), "the measured compose is kept");
    }
}
