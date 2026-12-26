//! Store fifth-pass regression tests.
use crabby_store::agent::{AgentApi, AgentPermissions};
use crabby_store::bundle_depth::BundleDepthBook;
use crabby_store::deps::{resolve_install, AppRelations, Dependency, ResolveAction};
use crabby_store::developer_verification::DeveloperVerificationBook;
use crabby_store::download_queue::DownloadQueue;
use crabby_store::offline_bundle::{
    verify_bundle_contents, BundleItem, OfflineBundlePlan, PresentArtifact,
};
use crabby_store::sandbox_grants::SandboxGrantsBook;
use crabby_store::schedule::{AutoUpdatePolicy, DeviceConditions, PendingUpdate, UpdateAction};
use crabby_store::sharing::{ShareState, Sharing};
use crabby_store::state::StoreState;
use crabby_store::version_range::{plan_from_manifest, InclusionAction, OptionalPolicy};
use crabby_store::{
    builtin_catalog, merge_remote_catalog, FailStage, InstallState, Manifest, ManifestEntry,
    RevokedVersion, Store, StoreEvent, Version,
};

fn v(s: &str) -> Version {
    Version::parse(s).unwrap()
}

fn entry(app_id: &str, version: &str) -> ManifestEntry {
    ManifestEntry {
        app_id: app_id.into(),
        version: v(version),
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

#[test]
fn queued_failure_keeps_installed_version() {
    let mut store = Store::new();
    store.set_installed("com.example.app", v("2.0.0"));
    store
        .apply(
            "com.example.app",
            StoreEvent::RequestInstall {
                target: v("3.0.0"),
                total_bytes: 100,
            },
        )
        .unwrap();
    let failed = store
        .apply(
            "com.example.app",
            StoreEvent::Failed {
                stage: FailStage::Download,
                reason: "network".into(),
                retryable: true,
            },
        )
        .unwrap();
    assert_eq!(failed.installed_version(), Some(&v("2.0.0")));
    // Downgrade retry is illegal; dismiss restores 2.0.0.
    assert!(store
        .apply(
            "com.example.app",
            StoreEvent::RequestInstall {
                target: v("1.0.0"),
                total_bytes: 100,
            },
        )
        .is_err());
    let dismissed = store
        .apply("com.example.app", StoreEvent::DismissFailure)
        .unwrap();
    assert_eq!(
        dismissed,
        InstallState::Installed {
            version: v("2.0.0")
        }
    );
}

#[test]
fn case_variant_manifest_entry_merges_into_existing_app() {
    let base = builtin_catalog();
    let manifest = Manifest {
        channel: "stable".into(),
        generated_at: "2026-12-20T00:00:00Z".into(),
        expires_at: None,
        rollout_percent: None,
        entries: vec![entry("Com.CrabbyFiles.Files", "9.0.0")],
    };
    let merged = merge_remote_catalog(&base, &manifest, "test");
    let matches: Vec<_> = merged
        .apps
        .iter()
        .filter(|a| a.id.eq_ignore_ascii_case("com.crabbyfiles.files"))
        .collect();
    assert_eq!(matches.len(), 1, "case variant split the catalog identity");
    assert_eq!(matches[0].id, "com.crabbyfiles.files");
    assert_eq!(matches[0].version, Some(v("9.0.0")));
}

#[test]
fn dependency_below_security_floor_is_not_satisfied() {
    let mut lib = entry("com.example.lib", "2.0.0");
    lib.security_floor = Some(v("1.5.0"));
    let relations = vec![AppRelations {
        app_id: "com.example.app".into(),
        depends_on: vec![Dependency {
            app_id: "com.example.lib".into(),
            min_version: None,
        }],
        conflicts_with: vec![],
    }];
    let plan = resolve_install(
        &["com.example.app".to_string()],
        &relations,
        &[entry("com.example.app", "1.0.0"), lib],
        &[("com.example.lib".to_string(), v("1.0.0"))],
    );
    let lib_plan = plan
        .ordered
        .iter()
        .find(|a| a.app_id == "com.example.lib")
        .expect("lib planned");
    assert_eq!(lib_plan.action, ResolveAction::Update);
    assert_eq!(lib_plan.version, v("2.0.0"));
}

#[test]
fn revoked_installed_dependency_updates_instead_of_satisfied() {
    let mut lib = entry("com.example.lib", "2.0.0");
    lib.revoked = vec![RevokedVersion {
        version: v("1.0.0"),
        reason: "yanked".into(),
    }];
    lib.range_relations = vec![];
    let mut app = entry("com.example.app", "1.0.0");
    app.depends_on = vec![Dependency {
        app_id: "com.example.lib".into(),
        min_version: None,
    }];
    let manifest = Manifest {
        channel: "stable".into(),
        generated_at: "2026-12-20T00:00:00Z".into(),
        expires_at: None,
        rollout_percent: None,
        entries: vec![app, lib],
    };
    let plan = plan_from_manifest(
        &["com.example.app".to_string()],
        &manifest,
        &[("com.example.lib".to_string(), v("1.0.0"))],
        &OptionalPolicy::new(),
    );
    let lib_plan = plan
        .included
        .iter()
        .find(|a| a.app_id == "com.example.lib")
        .expect("lib included");
    assert_eq!(lib_plan.action, InclusionAction::Update);
    assert_eq!(lib_plan.version, v("2.0.0"));
}

#[test]
fn queue_failure_reason_secret_shapes_refuse_everywhere() {
    let mut queue = DownloadQueue::default();
    queue
        .enqueue("com.example.app", "1.0.0", 100, 0, 3, 10)
        .unwrap();
    for reason in [
        "Authorization: Basic abc",
        "token: abc",
        "api-key=abc",
        "GET https://host/a?sig=abc failed",
        "https://user:pass@host/a",
    ] {
        assert!(queue.fail("com.example.app", reason).is_err(), "{reason}");
    }
    queue.fail("com.example.app", "network reset").unwrap();
    let encoded = queue.encode();
    let forged = encoded.replace("network reset", "token=abc");
    assert!(DownloadQueue::decode(&forged).is_err());
}

#[test]
fn born_granted_verified_gifted_shared_refuse() {
    let mut grants = SandboxGrantsBook::default();
    assert!(grants
        .apply_record("com.example.app|camera|full|granted|0")
        .is_err());
    assert!(grants.grants.is_empty());
    grants
        .apply_record("com.example.app|camera|full|pending|0")
        .unwrap();
    grants
        .apply_record("com.example.app|camera|full|granted|0")
        .unwrap();

    let mut dev = DeveloperVerificationBook::default();
    assert!(dev
        .apply_record("identity|passport|verified|22000|trust-safety")
        .is_err());
    assert!(dev.entries.is_empty());
    dev.apply_record("identity|-|missing|0|trust-safety")
        .unwrap();
    // Missing is not a dead end: evidence step submits.
    dev.apply_record("evidence:identity:passport-label")
        .unwrap();
    dev.apply_record("state:identity:verified").unwrap();

    let mut bundles = BundleDepthBook::default();
    assert!(bundles
        .apply_record("pack|Pack|USD|100|x,y|2|gifted|Sam|0")
        .is_err());
    assert!(bundles.entries.is_empty());
    bundles
        .apply_record("pack|Pack|USD|100|x,y|2|active|-|0")
        .unwrap();

    let mut sharing = Sharing::default();
    assert!(sharing
        .record(
            "com.example.app",
            "You",
            ShareState::SharedOut,
            vec!["Ada".into()],
            1
        )
        .is_err());
    assert!(sharing.entries.is_empty());
    sharing
        .record("com.example.app", "You", ShareState::Owned, vec![], 1)
        .unwrap();
    sharing
        .record(
            "com.example.app",
            "You",
            ShareState::SharedOut,
            vec!["Ada".into()],
            2,
        )
        .unwrap();
}

#[test]
fn state_digest_roundtrips_and_hold_clamps() {
    let mut state = StoreState::default();
    let digest = "a".repeat(64);
    state.note_accepted_manifest_digest(1_700_000_000, &digest);
    let decoded = StoreState::decode(&state.encode()).unwrap();
    assert_eq!(decoded.last_seen_manifest_digest, Some(digest));
    // Same-second variant does not rebind via note epoch alone.
    state.note_accepted_manifest(1_700_000_000);
    assert!(state.last_seen_manifest_digest.is_some());
    let until = state.hold_updates(i64::MAX - 10, 90);
    assert!(until <= 253_402_300_799);
    StoreState::decode(&state.encode()).unwrap();
}

#[test]
fn offline_plan_structure_must_bind() {
    let item = BundleItem {
        app_id: "com.example.app".into(),
        version: v("1.0.0"),
        size_bytes: 100,
        sha256_hex: "ab".repeat(32),
        volume: 999,
        install_order: 5,
        action: ResolveAction::Install,
    };
    let plan = OfflineBundlePlan {
        items: vec![item],
        volumes: vec![],
        total_bytes: 100,
        target_peak_bytes: 100,
        blockers: vec![],
        warnings: vec![],
        fingerprint: String::new(),
    };
    let present = vec![PresentArtifact {
        app_id: "com.example.app".into(),
        version: "1.0.0".into(),
        size_bytes: 100,
        sha256_hex: "ab".repeat(32),
    }];
    let report = verify_bundle_contents(&plan, &present).unwrap();
    assert!(!report.complete);
}

#[test]
fn schedule_duplicate_keeps_backoff() {
    let policy = AutoUpdatePolicy::default();
    let base = PendingUpdate {
        app_id: "com.example.app".into(),
        from_version: v("1.0.0"),
        to_version: v("2.0.0"),
        download_bytes: 100,
        security: true,
        released_unix: 1_000,
        attempts: 0,
        last_attempt_unix: None,
    };
    let mut failed = base.clone();
    failed.security = false;
    failed.attempts = 3;
    failed.last_attempt_unix = Some(1_999_999);
    let plan = policy.plan_queue(
        &[base, failed],
        &DeviceConditions::default(),
        2_000_000,
        0,
        None,
    );
    assert_eq!(plan.decisions.len(), 1);
    assert!(
        matches!(plan.decisions[0].action, UpdateAction::Defer(_)),
        "duplicate erased backoff: {:?}",
        plan.decisions[0].action
    );
}

#[test]
fn agent_preview_needs_read_and_is_catalogued() {
    let perms = AgentPermissions {
        can_read: false,
        can_control: true,
        require_confirmation: true,
    };
    let mut api = AgentApi::new(Some([0u8; 32]), "stable", perms);
    assert!(api
        .preview_manifest(std::path::Path::new("/nonexistent"), 100)
        .is_err());
    let reader = AgentApi::new(Some([0u8; 32]), "stable", AgentPermissions::default());
    assert!(reader
        .actions()
        .iter()
        .any(|a| a.name == "preview_manifest"));
}
