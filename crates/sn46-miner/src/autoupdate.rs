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

/// The snapshot's release records, and its version only when the snapshot's own signature opens
/// at `now` (root → issuer → control, then control's signature over the bytes). Freshness is
/// judged and remembered by the version, so it is never believed from bytes nobody signed: a
/// forged snapshot naming the highest version would make every later, genuine one "older than
/// seen" (issue 07). The records need no such check here: each is taken only under the root's
/// own signature, whatever carried it (ADR 0024).
///
/// The updater holds no revocation list of its own, so a control key revoked since is not told
/// from a current one here; its delegation ends within 7 days (ADR 0016).
pub fn releases(
    signed_snapshot: &[u8],
    root: &PublicKey,
    now: UnixSecs,
) -> Result<(Option<u64>, Vec<SignedRelease>), AutoupdateError> {
    let signed = sn46_hop::signed::SignedSnapshot::from_bytes(signed_snapshot)
        .map_err(|_| AutoupdateError::Snapshot)?;
    let snapshot = Snapshot::parse(&signed.bytes).map_err(|_| AutoupdateError::Snapshot)?;
    let none_revoked = sn46_types::trust::RevocationList::default();
    let trust = sn46_hop::signed::Trust { root, revoked: &none_revoked };
    let opened = signed.open(trust, now, 0, sn46_hop::crypto::ed25519_valid).ok();
    debug_assert!(opened.as_ref().is_none_or(|s| s.version() == snapshot.version()));
    Ok((opened.map(|s| s.version()), snapshot.releases().to_vec()))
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

/// The newest signed snapshot version seen once a round read `version` ([`releases`]): a signed
/// one moves it, an unsigned one (`None`) leaves it. `Err` is a signed version older than the
/// newest seen: a stale or replayed snapshot, not acted on.
pub const fn seen_after(memory: &Memory, version: Option<u64>) -> Result<u64, u64> {
    match version {
        Some(version) if version < memory.seen_snapshot => Err(version),
        Some(version) => Ok(version),
        None => Ok(memory.seen_snapshot),
    }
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
        assert_eq!(seen_after(&m, Some(11)), Err(11));
        assert_eq!(seen_after(&m, Some(12)), Ok(12));
    }

    const NOW: UnixSecs = UnixSecs::new(1_800_000_000);

    /// The keys of one control plane: a root, its issuer, the control instance.
    fn keys(seed: u8) -> [SigningKey; 3] {
        [seed, seed + 1, seed + 2].map(|s| SigningKey::from_seed(&[s; 32]).unwrap())
    }

    /// An empty snapshot of `version` on the wire, signed root → issuer → control by `keys`.
    fn carrier(keys: &[SigningKey; 3], version: u64) -> sn46_hop::signed::SignedSnapshot {
        use sn46_types::ids::RouterInstance;
        use sn46_types::snapshot::SnapshotParts;
        use sn46_types::trust::{
            Delegation, DelegationKind, RevocationList, SignedDelegation, SignedRevocations,
        };
        let [root, issuer, control] = keys;
        let delegate = |parent: &SigningKey, kind: DelegationKind, child: &SigningKey| {
            let not_after = UnixSecs::new(NOW.get() + kind.lifetime_secs_max());
            let instance = RouterInstance::new(u16::from(kind != DelegationKind::Issuer));
            let delegation =
                Delegation::new(kind, instance, child.public_key(), NOW, not_after).unwrap();
            SignedDelegation { signature: parent.sign(&delegation.to_bytes()), delegation }
        };
        let list = RevocationList::new(1, Vec::new()).unwrap();
        let parts = SnapshotParts {
            version,
            issued_at: NOW,
            proxies: Vec::new(),
            policies: Vec::new(),
            whitelist: Vec::new(),
            excluded: Vec::new(),
            rates: Vec::new(),
            speed: Vec::new(),
            revocations: SignedRevocations { signature: issuer.sign(&list.to_bytes()), list },
        };
        let bytes = Snapshot::new(parts).unwrap().to_bytes();
        sn46_hop::signed::SignedSnapshot {
            issuer: delegate(root, DelegationKind::Issuer, issuer),
            control: delegate(issuer, DelegationKind::Control, control),
            signature: control.sign(&bytes),
            bytes,
        }
    }

    /// The version a round reads from `wire` under the root of `ours`.
    fn version_read(
        ours: &[SigningKey; 3],
        wire: &sn46_hop::signed::SignedSnapshot,
    ) -> Option<u64> {
        releases(&wire.to_bytes(), &ours[0].public_key(), NOW).unwrap().0
    }

    /// Issue 07: a forged carrier naming the highest version was remembered as seen, and every
    /// genuine snapshot after it was refused as older.
    #[test]
    fn a_snapshot_with_a_bad_signature_does_not_move_the_seen_version() {
        let (ours, forger) = (keys(1), keys(50));
        let mut memory = Memory { running: 3, seen_snapshot: 12, revoked: Vec::new() };
        let forged = version_read(&ours, &carrier(&forger, u64::MAX));
        memory.seen_snapshot = seen_after(&memory, forged).unwrap();
        assert_eq!(memory.seen_snapshot, 12, "nobody we trust signed that version");
        let genuine = version_read(&ours, &carrier(&ours, 13));
        assert_eq!(seen_after(&memory, genuine), Ok(13), "the next real snapshot is not blocked");
    }

    #[test]
    fn an_unsigned_newer_version_is_not_believed() {
        let ours = keys(1);
        let memory = Memory { running: 3, seen_snapshot: 12, revoked: Vec::new() };
        // Our chain, and bytes control never signed: a newer version under an older signature.
        let unsigned = sn46_hop::signed::SignedSnapshot {
            bytes: carrier(&ours, 99).bytes,
            ..carrier(&ours, 13)
        };
        assert_eq!(version_read(&ours, &unsigned), None);
        assert_eq!(seen_after(&memory, None), Ok(12));
        // Signed, by a control whose delegation has ended.
        let wire = carrier(&ours, 99).to_bytes();
        let later = UnixSecs::new(NOW.get() + 8 * 24 * 3_600);
        assert_eq!(releases(&wire, &ours[0].public_key(), later).unwrap().0, None);
    }

    #[test]
    fn a_signed_newer_snapshot_moves_the_seen_version_and_a_signed_older_one_is_refused() {
        let ours = keys(1);
        let memory = Memory { running: 3, seen_snapshot: 12, revoked: Vec::new() };
        assert_eq!(seen_after(&memory, version_read(&ours, &carrier(&ours, 13))), Ok(13));
        assert_eq!(seen_after(&memory, version_read(&ours, &carrier(&ours, 12))), Ok(12));
        assert_eq!(seen_after(&memory, version_read(&ours, &carrier(&ours, 11))), Err(11));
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
