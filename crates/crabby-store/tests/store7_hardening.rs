//! Store seventh-pass regression tests.
use crabby_store::addons::{Addon, AddonsBook};
use crabby_store::channels::VersionHistory;
use crabby_store::dev_responses::DevResponsesBook;
use crabby_store::editorial::{Collection, EditorialBook};
use crabby_store::family_approvals::FamilyApprovalsBook;
use crabby_store::gift_redeem::{code_from_payload, GiftPlans};
use crabby_store::offline_bundle::{plan_offline_bundle, BundlePolicy};
use crabby_store::plan::build_install_plan;
use crabby_store::preorder::{Offer, PreorderBook};
use crabby_store::price_history::{AlertState, PriceHistory, PriceObservation, SaleAlert};
use crabby_store::ratings_histogram::RatingsHistogramBook;
use crabby_store::remote::{redact_url_for_display, require_secure_url};
use crabby_store::reviews::Reviews;
use crabby_store::schedule::{
    AutoUpdateMode, AutoUpdatePolicy, DeferReason, DeviceConditions, PendingUpdate, UpdateAction,
};
use crabby_store::subscriptions::SubscriptionsBook;
use crabby_store::{
    builtin_catalog, check_updates, InstallState, Manifest, ManifestEntry, Version,
};

fn v(s: &str) -> Version {
    Version::parse(s).unwrap()
}

#[test]
fn gift_code_cannot_ride_in_denomination() {
    let code = code_from_payload("0123456789A").unwrap();
    let mut plans = GiftPlans::default();
    assert!(plans.plan(&code, &code, 7).is_err());
    assert!(plans.entries.is_empty());
    // Respelled with spaces / lowercase is still the code.
    let respelled = code.to_ascii_lowercase().replace('-', " ");
    assert!(plans.plan(&code, &respelled, 7).is_err());
    plans.plan(&code, "USD 25", 7).unwrap();
    assert!(!plans.encode().contains(&code));
    // Decode refuses a hand-written file carrying it.
    let forged = plans.encode().replace("USD 25", &code);
    assert!(GiftPlans::decode(&forged).is_err());
}

#[test]
fn url_display_redacts_query_and_fragment_refused() {
    assert_eq!(
        redact_url_for_display("https://cdn.example/app.bin?token=SECRET"),
        "https://cdn.example/app.bin"
    );
    assert_eq!(
        redact_url_for_display("https://user:pass@cdn.example:8443/a?x=1#y"),
        "https://cdn.example:8443/a"
    );
    assert!(require_secure_url("https://cdn.example/a#frag").is_err());
    let err = require_secure_url("https://cdn.example/a?token=SECRET bad")
        .unwrap_err()
        .to_string();
    assert!(!err.contains("SECRET"), "{err}");
    // Query itself still fetches (path carries it).
    let parsed = require_secure_url("https://cdn.example/a?token=SECRET").unwrap();
    assert!(parsed.path.contains("token=SECRET"));
}

#[test]
fn schedule_deadline_never_installs_over_active_user_and_disk_overflow() {
    let policy = AutoUpdatePolicy {
        mode: AutoUpdateMode::AutoInstall,
        defer_while_active: true,
        security_defer_deadline_days: 1,
        ..Default::default()
    };
    let update = PendingUpdate {
        app_id: "com.example.app".into(),
        from_version: v("1.0.0"),
        to_version: v("1.0.1"),
        download_bytes: 10,
        security: true,
        released_unix: 0,
        attempts: 0,
        last_attempt_unix: None,
    };
    let now = 30 * 86_400;
    let active = DeviceConditions {
        user_active: true,
        ..Default::default()
    };
    let plan = policy.plan_queue(std::slice::from_ref(&update), &active, now, 0, None);
    assert_eq!(plan.decisions[0].action, UpdateAction::DownloadOnly);
    // Overflow headroom exceeds even u64::MAX free.
    let huge = PendingUpdate {
        download_bytes: u64::MAX / 2 + 1,
        ..update
    };
    let full = DeviceConditions {
        free_disk_bytes: Some(u64::MAX),
        ..Default::default()
    };
    let plan = policy.plan_queue(&[huge], &full, now, 0, None);
    assert_eq!(
        plan.decisions[0].action,
        UpdateAction::Defer(DeferReason::InsufficientDisk)
    );
}

#[test]
fn reviews_case_variant_identity() {
    let mut reviews = Reviews::default();
    reviews
        .submit("Com.Example.App", "Ada", 5, "Great", "Body", 10)
        .unwrap();
    assert!(reviews
        .submit("com.example.app", "ada", 1, "Bad", "Body", 11)
        .is_err());
    assert_eq!(reviews.summary_for("COM.EXAMPLE.APP").pending, 1);
    // Round-trips (decode already compared case-insensitively).
    assert!(Reviews::decode(&reviews.encode()).is_ok());
}

#[test]
fn addons_quote_unavailable_and_per_currency_counts() {
    let mut book = AddonsBook::default();
    for spec in [
        "a1|com.example.app|A One|dlc|100|USD|1.0|listed",
        "a2|com.example.app|A Two|dlc|200|EUR|1.0|listed",
        "a3|com.example.app|A Three|dlc|300|USD|1.0|retired",
    ] {
        book.record_addon(Addon::parse_spec(spec).unwrap()).unwrap();
    }
    let lines = book.collection_quote("com.example.app").unwrap().join("\n");
    assert!(lines.contains("for 1 addon(s)"), "{lines}");
    assert!(!lines.contains("for 2 addon(s)"), "{lines}");
    assert!(lines.contains("cannot be completed"), "{lines}");
    assert!(!lines.contains("Collection complete"), "{lines}");
}

#[test]
fn preorder_born_state_duplicate_live_and_canonical_decode() {
    let mut book = PreorderBook::default();
    assert!(book
        .record_offer(
            Offer::parse_spec("com.example.app|App|2027-01-01|100|0|USD|released").unwrap()
        )
        .is_err());
    let text = "crabby-store-preorder v1\n\
offer: com.example.app|App|2027-01-01|100|0|USD|open\n\
reservation: com.example.app|standard|yes|reserved\n\
reservation: COM.EXAMPLE.APP|deluxe|no|reserved\n";
    assert!(PreorderBook::decode(text).is_err());
    let noncanonical = text.replace("|open\n", "| OPEN \n");
    assert!(PreorderBook::decode(&noncanonical).is_err());
    // Historical released offer still decodes.
    let historical = "crabby-store-preorder v1\n\
offer: com.example.app|App|2027-01-01|100|0|USD|released\n";
    assert!(PreorderBook::decode(historical).is_ok());
}

#[test]
fn born_state_gates_across_books() {
    // Editorial: born published refused, decode historical ok.
    let mut editorial = EditorialBook::default();
    assert!(editorial
        .record(Collection::parse_spec("x|T|C|Blurb|com.example.a|no|published").unwrap())
        .is_err());
    assert!(editorial.collections.is_empty());
    assert_eq!(EditorialBook::demo().collections.len(), 2);
    // Subscriptions: born expired via apply refused, parse_spec historical ok.
    let mut subs = SubscriptionsBook::default();
    assert!(subs
        .apply_record("com.example.a|Pro|monthly|999|USD|expired|10|no|1")
        .is_err());
    assert!(subs.entries.is_empty());
    assert!(
        SubscriptionsBook::parse_spec("com.example.a|Pro|monthly|999|USD|expired|10|no|1").is_ok()
    );
    // Dev responses: born published refused.
    let mut dev = DevResponsesBook::default();
    assert!(dev
        .apply_record("rev-1|com.example.a|5|published|thanks|Hello")
        .is_err());
    assert!(dev.entries.is_empty());
    assert_eq!(DevResponsesBook::demo().entries.len(), 4);
    // Family approvals: public record_entry born approved refused.
    let mut family = FamilyApprovalsBook::default();
    assert!(family
        .record_entry("req-1|kid|com.example.a|parent|approved|1|10|999")
        .is_err());
    assert!(family.entries.is_empty());
    // Ratings: born hidden refused.
    let mut ratings = RatingsHistogramBook::default();
    assert!(ratings
        .record_entry("com.example.a|0|0|0|0|10|hidden")
        .is_err());
    assert!(ratings.entries.is_empty());
    ratings
        .record_entry("com.example.a|0|0|0|0|10|current")
        .unwrap();
}

#[test]
fn price_alert_born_state_terms_and_backdated_observation() {
    let mut history = PriceHistory::default();
    let alert = |state, target, created| SaleAlert {
        app_id: "com.example.a".into(),
        currency: "USD".into(),
        target_cents: target,
        state,
        created_unix: created,
        expires_unix: None,
    };
    assert!(history
        .record_alert(alert(AlertState::Triggered, 500, 2000))
        .is_err());
    history
        .record_alert(alert(AlertState::Armed, 500, 2000))
        .unwrap();
    // Same-state term rewrite refused.
    assert!(history
        .record_alert(alert(AlertState::Armed, 900, 2000))
        .is_err());
    let obs = |price, at| PriceObservation {
        app_id: "com.example.a".into(),
        currency: "USD".into(),
        price_cents: price,
        source: "fixture".into(),
        observed_unix: at,
    };
    // Backdated low price does not trigger.
    history.record_observation(obs(100, 1000)).unwrap();
    assert_eq!(history.alerts[0].state, AlertState::Armed);
    // Newer high, then stale low: still armed.
    history.record_observation(obs(900, 3000)).unwrap();
    history.record_observation(obs(100, 2500)).unwrap();
    assert_eq!(history.alerts[0].state, AlertState::Armed);
    // Fresh low triggers.
    history.record_observation(obs(100, 4000)).unwrap();
    assert_eq!(history.alerts[0].state, AlertState::Triggered);
}

#[test]
fn version_history_recency_and_decode_grammar() {
    let mut history = VersionHistory::default();
    history.record(v("1.0.0"), 100, true);
    history.record(v("1.1.0"), 200, true);
    history.record(v("1.0.0"), 300, true);
    assert_eq!(
        history.last_known_good_before(&v("2.0.0")).unwrap().version,
        v("1.0.0")
    );
    assert!(VersionHistory::decode("1.0.0|100|1\n1.0.0|200|1\n").is_err());
    assert!(VersionHistory::decode("1.0.0|100|1").is_err());
    assert!(VersionHistory::decode("1.0.0|100|1\n\n").is_err());
    assert!(VersionHistory::decode("1.0.0|100|1\n").is_ok());
}

#[test]
fn check_updates_duplicate_installed_rows() {
    let entry = ManifestEntry {
        app_id: "com.example.app".into(),
        version: v("2.0.0"),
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
    };
    let manifest = Manifest {
        channel: "stable".into(),
        generated_at: "2026-12-16T00:00:00Z".into(),
        expires_at: None,
        rollout_percent: None,
        entries: vec![entry],
    };
    let identical = vec![
        ("com.example.app".to_string(), v("1.0.0")),
        ("COM.EXAMPLE.APP".to_string(), v("1.0.0")),
    ];
    assert_eq!(check_updates(&identical, &manifest).len(), 1);
    let ambiguous = vec![
        ("com.example.app".to_string(), v("1.0.0")),
        ("COM.EXAMPLE.APP".to_string(), v("1.5.0")),
    ];
    assert!(check_updates(&ambiguous, &manifest).is_empty());
}

#[test]
fn install_plan_relations_block_and_failed_not_masked() {
    let catalog = builtin_catalog();
    let entry = catalog.apps[0].clone();
    let mut manifest_entry = ManifestEntry {
        app_id: entry.id.clone(),
        version: entry.version.clone().unwrap_or_else(|| v("1.0.0")),
        size_bytes: 100,
        sha256_hex: "ab".repeat(32),
        url: "https://example.com/a.bin".into(),
        release_notes: String::new(),
        deltas: vec![],
        security_floor: None,
        revoked: vec![],
        depends_on: vec![crabby_store::deps::Dependency {
            app_id: "com.example.dep".into(),
            min_version: None,
        }],
        conflicts_with: vec![],
        range_relations: vec![],
    };
    let plan = build_install_plan(
        &entry,
        &InstallState::NotInstalled,
        Some(&manifest_entry),
        true,
    );
    assert!(!plan.can_proceed_real, "{plan:?}");
    assert!(plan.blockers.iter().any(|b| b.contains("relations")));
    // Failed at target version is not "installed, up to date".
    manifest_entry.depends_on.clear();
    let failed = InstallState::Failed {
        stage: crabby_store::FailStage::Download,
        reason: "boom".into(),
        retryable: true,
        installed: Some(manifest_entry.version.clone()),
    };
    let plan = build_install_plan(&entry, &failed, Some(&manifest_entry), true);
    assert!(!plan.can_proceed_real);
    assert!(plan.blockers.iter().any(|b| b.contains("boom")), "{plan:?}");
}

#[test]
fn offline_bundle_input_caps() {
    let installed: Vec<(String, Version)> = (0..10_001)
        .map(|i| (format!("com.example.a{i}"), v("1.0.0")))
        .collect();
    assert!(plan_offline_bundle(
        &["com.example.a".to_string()],
        &[],
        &[],
        &installed,
        None,
        &BundlePolicy::default(),
        0,
    )
    .is_err());
}

#[cfg(unix)]
#[test]
fn state_lock_fifo_refuses_promptly() {
    use crabby_store::state::{save_state, StoreState};
    let dir = std::env::temp_dir().join(format!("crabby-store7-fifo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join(".store-state.lock");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());
    // Would hang forever before O_NONBLOCK.
    assert!(save_state(&dir, &StoreState::default()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
