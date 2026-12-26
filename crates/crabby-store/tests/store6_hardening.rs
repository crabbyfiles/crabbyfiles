//! Store sixth-pass regression tests (Remy #1317 + audits).
use crabby_store::agent::{AgentApi, AgentPermissions};
use crabby_store::bundle_depth::BundleDepthBook;
use crabby_store::channels::Channel;
use crabby_store::developer_verification::DeveloperVerificationBook;
use crabby_store::sandbox_grants::{SandboxGrant, SandboxGrantsBook};
use crabby_store::state::{load_state, save_state, StoreState};
use crabby_store::{
    gate_fetched_manifest_with_digest, signed_install_blockers, Manifest, ManifestEntry,
    SignedManifest, Version,
};

fn v(s: &str) -> Version {
    Version::parse(s).unwrap()
}

fn entry(app_id: &str) -> ManifestEntry {
    ManifestEntry {
        app_id: app_id.into(),
        version: v("1.0.0"),
        size_bytes: 100,
        sha256_hex: "ab".repeat(32),
        url: "https://example.com/a.bin".into(),
        release_notes: String::new(),
        deltas: vec![],
        security_floor: None,
        revoked: vec![],
        depends_on: vec![],
        conflicts_with: vec![],
        range_relations: vec![],
    }
}

fn manifest(generated_at: &str, notes: &str) -> Manifest {
    let mut e = entry("com.example.app");
    e.release_notes = notes.into();
    Manifest {
        channel: "stable".into(),
        generated_at: generated_at.into(),
        expires_at: None,
        rollout_percent: None,
        entries: vec![e],
    }
}

#[test]
fn try_note_refuses_rollback_and_rebind() {
    let mut state = StoreState::default();
    state
        .try_note_accepted_manifest_digest(200, &"b".repeat(64))
        .unwrap();
    assert!(state
        .try_note_accepted_manifest_digest(150, &"a".repeat(64))
        .is_err());
    assert!(state
        .try_note_accepted_manifest_digest(200, &"c".repeat(64))
        .is_err());
    assert_eq!(state.last_seen_manifest_epoch, Some(200));
    assert_eq!(
        state.last_seen_manifest_digest.as_deref(),
        Some("b".repeat(64).as_str())
    );
    // Identical re-note and legacy bind-once are fine.
    state
        .try_note_accepted_manifest_digest(200, &"b".repeat(64))
        .unwrap();
    let mut legacy = StoreState::default();
    legacy.note_accepted_manifest(200);
    legacy
        .try_note_accepted_manifest_digest(200, &"d".repeat(64))
        .unwrap();
    assert!(legacy
        .try_note_accepted_manifest_digest(200, &"e".repeat(64))
        .is_err());
}

#[test]
fn save_state_refuses_clock_regression_and_rebind() {
    let dir = std::env::temp_dir().join(format!("crabby-store6-save-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut newer = StoreState::default();
    newer
        .try_note_accepted_manifest_digest(200, &"b".repeat(64))
        .unwrap();
    save_state(&dir, &newer).unwrap();
    // Stale snapshot at 150 must not regress the clock.
    let mut stale = StoreState::default();
    stale
        .try_note_accepted_manifest_digest(150, &"a".repeat(64))
        .unwrap();
    assert!(save_state(&dir, &stale).is_err());
    // Same epoch, different digest must not rebind.
    let mut variant = StoreState::default();
    variant
        .try_note_accepted_manifest_digest(200, &"c".repeat(64))
        .unwrap();
    assert!(save_state(&dir, &variant).is_err());
    // Epoch-only save must not erase the digest.
    let mut erased = StoreState::default();
    erased.note_accepted_manifest(200);
    assert!(save_state(&dir, &erased).is_err());
    let loaded = load_state(&dir).unwrap().unwrap();
    assert_eq!(loaded.last_seen_manifest_epoch, Some(200));
    assert_eq!(
        loaded.last_seen_manifest_digest.as_deref(),
        Some("b".repeat(64).as_str())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stale_facade_refuses_rollback_and_variant() {
    let dir = std::env::temp_dir().join(format!("crabby-store6-agent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let seed = [7u8; 32];
    let pubkey = foundation::verify::ed25519_public_key(&seed);
    let perms = AgentPermissions {
        can_read: true,
        can_control: true,
        require_confirmation: true,
    };
    // Seed facade at T0.
    let t0 = "2026-12-16T00:00:00Z";
    let epoch = crabby_store::generated_at_epoch(t0).unwrap();
    let mut state = StoreState::default();
    state
        .try_note_accepted_manifest_digest(epoch, &manifest(t0, "a").digest_hex())
        .unwrap();
    save_state(&dir, &state).unwrap();
    let mut api = AgentApi::new(Some(pubkey), "stable", perms).with_store_home(dir.clone());
    // Another writer advances the clock.
    let mut advanced = load_state(&dir).unwrap().unwrap();
    advanced
        .try_note_accepted_manifest_digest(epoch + 100, &"b".repeat(64))
        .unwrap();
    save_state(&dir, &advanced).unwrap();
    // Stale facade: T0+50 preview and load both refuse.
    let mid = SignedManifest::sign(manifest("2026-12-16T00:00:50Z", "mid"), &seed).unwrap();
    let mid_path = dir.join("mid.txt");
    std::fs::write(&mid_path, mid.to_text()).unwrap();
    assert!(api.preview_manifest(&mid_path, epoch + 200).is_err());
    assert!(api.load_manifest(&mid_path, true, epoch + 200).is_err());
    // Disk unchanged.
    let loaded = load_state(&dir).unwrap().unwrap();
    assert_eq!(loaded.last_seen_manifest_epoch, Some(epoch + 100));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn born_state_gates_on_public_record() {
    // Sandbox: born granted refused, pending ok, history decodes.
    let mut book = SandboxGrantsBook::default();
    assert!(book
        .record(SandboxGrant::parse_spec("com.example.app|camera|full|granted|0").unwrap())
        .is_err());
    assert!(book.grants.is_empty());
    book.record(SandboxGrant::parse_spec("com.example.app|camera|read|pending|0").unwrap())
        .unwrap();
    assert!(SandboxGrantsBook::parse_spec("com.example.app|camera|full|granted|0").is_ok());
    // Bundle: born gift-pending refused, active ok.
    let mut bundles = BundleDepthBook::default();
    assert!(bundles
        .record_entry("x|X|USD|100|a|2|gift-pending|Alex|0")
        .is_err());
    assert!(bundles.entries.is_empty());
    bundles
        .record_entry("x|X|USD|100|a,b|2|active|-|0")
        .unwrap();
    // Developer verification: born verified refused.
    let mut dev = DeveloperVerificationBook::default();
    assert!(dev
        .record_entry("identity|label|verified|0|trust-safety")
        .is_err());
    assert!(dev.entries.is_empty());
    dev.record_entry("identity|-|missing|0|trust-safety")
        .unwrap();
    assert!(DeveloperVerificationBook::parse_spec(
        "dev",
        "22000",
        "identity|label|verified|0|trust-safety"
    )
    .is_ok());
}

#[test]
fn remote_gate_refuses_same_epoch_variant() {
    let accepted = manifest("2026-12-16T00:00:00Z", "accepted");
    let variant = manifest("2026-12-16T00:00:00Z", "variant");
    let epoch = crabby_store::generated_at_epoch(&accepted.generated_at).unwrap();
    assert!(gate_fetched_manifest_with_digest(
        &variant,
        None,
        Some(epoch),
        Some(&accepted.digest_hex()),
        &Channel::Stable,
        epoch + 60,
    )
    .is_err());
    assert!(gate_fetched_manifest_with_digest(
        &accepted,
        None,
        Some(epoch),
        Some(&accepted.digest_hex()),
        &Channel::Stable,
        epoch + 60,
    )
    .is_ok());
    // Cache variant also refused via accept path in gate.
    assert!(gate_fetched_manifest_with_digest(
        &variant,
        Some(&accepted),
        None,
        None,
        &Channel::Stable,
        epoch + 60,
    )
    .is_err());
}

#[test]
fn signed_blockers_case_insensitive() {
    let mut e = entry("com.example.app");
    e.conflicts_with = vec!["Com.Example.Bad".into()];
    let installed = vec![("com.example.bad".to_string(), v("1.0.0"))];
    assert!(!signed_install_blockers(&e, &installed).is_empty());
}
