//! Store fourth-pass regression tests.
use crabby_store::family_approvals::FamilyApprovalsBook;
use crabby_store::gift_redeem::{code_from_payload, GiftPlans, RedeemState};
use crabby_store::state::StoreState;
use crabby_store::Version;

#[test]
fn family_new_entry_must_start_pending() {
    let mut book = FamilyApprovalsBook::default();
    assert!(book
        .apply_record("r1|kid|app|parent|approved|1|9|100")
        .is_err());
    assert!(book.entries.is_empty(), "refused record left residue");
    book.apply_record("r1|kid|app|parent|pending|1|9|100")
        .unwrap();
    book.apply_record("decide:r1:approved:parent").unwrap();
    // Persisted decided states still decode.
    let decoded = FamilyApprovalsBook::decode(&book.encode()).unwrap();
    assert_eq!(decoded.entries[0].state, "approved");
}

#[test]
fn gift_move_back_to_planned_keeps_one_planned() {
    let code = code_from_payload("AB12CD34EF5").unwrap();
    let mut plans = GiftPlans::default();
    let a = plans.plan(&code, "10 USD", 100).unwrap();
    plans.move_state(&a.id, RedeemState::Cancelled).unwrap();
    let b = plans.plan(&code, "10 USD", 200).unwrap();
    assert!(plans.move_state(&a.id, RedeemState::Planned).is_err());
    assert_eq!(
        plans
            .entries
            .iter()
            .filter(|p| p.state == RedeemState::Planned)
            .count(),
        1
    );
    assert_eq!(b.state, RedeemState::Planned);
    GiftPlans::decode(&plans.encode()).unwrap();
}

#[test]
fn state_clock_and_uninstall_policy_honesty() {
    let mut state = StoreState::default();
    state.note_accepted_manifest(-5);
    assert_eq!(state.last_seen_manifest_epoch, None);
    state.note_accepted_manifest(i64::MAX);
    assert_eq!(state.last_seen_manifest_epoch, None);
    state.note_accepted_manifest(1_700_000_000);
    assert_eq!(state.last_seen_manifest_epoch, Some(1_700_000_000));
    // Uninstall of never-installed app keeps pin/skip policy.
    state.set_pin("com.example.app", Version::parse("1.0.0").unwrap());
    assert!(state.record_uninstall_at("com.example.app", 10).is_none());
    assert!(state.pinned.contains_key("com.example.app"));
}
