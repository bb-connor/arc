use super::*;
use crate::admission_operation::AdmissionIdentifier;
use crate::dpop::replay_source::{DpopReplaySourceBinding, DpopReplaySourcePort};
use crate::dpop::{sign_dpop_proof, DpopInvocation};
use chio_core_types::capability::{scope::ChioScope, token::CapabilityTokenBody};
use chio_core_types::crypto::{sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};

use crate::replay_retention::tests::TestClock;
type TestResult = Result<(), Box<dyn std::error::Error>>;

fn assert_accounting_error<T: std::fmt::Debug>(result: Result<T, KernelError>) {
    assert!(
        matches!(result, Err(KernelError::Dpop(DpopError::Accounting))),
        "{result:?}"
    );
}

#[test]
fn prune_checks_the_entire_release_before_deleting_any_marker() -> TestResult {
    let clock = Arc::new(TestClock::new(100));
    let store = clock_tests::store(clock.clone(), 8);
    for nonce in ["a", "b"] {
        assert!(store.check_and_insert_until(nonce, "cap", 110)?);
    }
    let charged = store.identity_byte_utilization()?.0;
    // Corrupt the second release's accounting to prove the first stays intact.
    store
        .inner
        .lock()
        .map_err(|_| "lock poisoned")?
        .capability_counts
        .insert("cap".into(), 1);
    clock.set(111, 11);
    assert_accounting_error(store.check_and_insert_until("new", "cap", 120));
    assert_eq!(store.utilization()?.0, 2);
    assert_eq!(store.identity_byte_utilization()?.0, charged);
    {
        let state = store.inner.lock().map_err(|_| "lock poisoned")?;
        for nonce in ["a", "b"] {
            assert!(state.cache.peek(&(nonce.into(), "cap".into())).is_some());
        }
        assert_eq!(state.capability_counts.get("cap"), Some(&1));
    }
    assert_accounting_error(store.check_and_insert("later", "different-cap"));
    assert_accounting_error(store.preview_unsealed(&DpopReplaySourceBinding {
        dpop_authority_id: AdmissionIdentifier::try_new("authority", "dpop")?,
        destination_authority_id: AdmissionIdentifier::try_new("destination", "admission")?,
    }));
    Ok(())
}

#[test]
fn prune_preserves_marker_on_byte_underflow_and_latches_refusal() -> TestResult {
    let clock = Arc::new(TestClock::new(100));
    let store = clock_tests::store(clock.clone(), 8);
    assert!(store.check_and_insert_until("nonce", "cap", 110)?);
    store
        .inner
        .lock()
        .map_err(|_| "lock poisoned")?
        .identity_bytes = 0;
    clock.set(110, 10);
    assert_accounting_error(store.check_and_insert_until("new", "cap", 120));
    {
        let state = store.inner.lock().map_err(|_| "lock poisoned")?;
        assert_eq!(state.cache.len(), 1);
        assert!(state.cache.peek(&("nonce".into(), "cap".into())).is_some());
        assert_eq!(state.capability_counts.get("cap"), Some(&1));
        assert_eq!(state.identity_bytes, 0);
    }
    assert_accounting_error(store.check_and_insert_until("later", "cap", 120));
    assert_accounting_error(store.preview_unsealed(&DpopReplaySourceBinding {
        dpop_authority_id: AdmissionIdentifier::try_new("authority", "dpop")?,
        destination_authority_id: AdmissionIdentifier::try_new("destination", "admission")?,
    }));
    Ok(())
}

#[test]
fn successful_pruning_leaves_exact_capacity_for_live_replay_markers() -> TestResult {
    let clock = Arc::new(TestClock::new(100));
    let store = clock_tests::store(clock.clone(), 3);
    for nonce in ["a", "b"] {
        assert!(store.check_and_insert_until(nonce, "expired", 110)?);
    }
    assert!(store.check_and_insert_until("live", "live-cap", 200)?);
    clock.set(111, 11);
    assert!(store.check_and_insert_until("fresh", "fresh-cap", 300)?);
    assert!(!store.check_and_insert_until("live", "live-cap", 300)?);
    assert_eq!(store.utilization()?.0, 2);
    clock.set(200, 100);
    assert!(matches!(
        store.check_and_insert_until("elapsed", "trigger", 200),
        Err(KernelError::Dpop(DpopError::Expired))
    ));
    let state = store.inner.lock().map_err(|_| "lock poisoned")?;
    assert_eq!(state.cache.len(), 1);
    assert_eq!(
        state.capability_counts,
        HashMap::from([("fresh-cap".into(), 1)])
    );
    assert_eq!(
        state.identity_bytes,
        identity::retained_bytes("fresh", "fresh-cap")?
    );
    Ok(())
}

#[test]
fn proof_deadline_overflow_is_rejected_before_nonce_reservation() -> TestResult {
    let issuer = Arc::new(Keypair::from_seed(&[31; 32]));
    let subject = Arc::new(Keypair::from_seed(&[32; 32]));
    let subject_keys =
        DisjointRoleKeys::from_pins([(AuthorityRole::Subject, subject.public_key())])?;
    let cap = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap".into(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: ChioScope::default(),
            issued_at: 0,
            expires_at: 600,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, issuer),
    )?;
    let domain = test_authority();
    let action_hash = sha256_hex(b"{}");
    let proof = sign_dpop_proof(
        DpopProofBody {
            schema: DPOP_SCHEMA.into(),
            replay_authority: domain.proof_authority(),
            capability_id: cap.id.clone(),
            tool_server: "server".into(),
            tool_name: "tool".into(),
            action_hash: action_hash.clone(),
            nonce: "accounting-nonce-001".into(),
            issued_at: 1,
            agent_key_id: cap.subject,
        },
        &RoleSigner::new(AuthorityRole::Subject, subject),
    )?;
    let store = clock_tests::store(Arc::new(TestClock::new(1)), 8);
    let verify_and_reserve = |candidate: &DpopProof| {
        let verified = verify_dpop_proof_stateless(
            candidate,
            DpopInvocation {
                capability: &cap,
                subject_keys: &subject_keys,
                tool_server: "server",
                tool_name: "tool",
                action_hash: &action_hash,
            },
            &domain,
            1,
        )?;
        store.check_and_insert_through(
            verified.nonce(),
            verified.capability_id(),
            verified.valid_through_unix_secs(),
        )
    };
    let mut overflow = proof.clone();
    overflow.body.issued_at = u64::MAX;
    assert!(matches!(
        verify_and_reserve(&overflow),
        Err(KernelError::Dpop(DpopError::WindowOverflow))
    ));
    assert_eq!(store.utilization()?.0, 0);
    assert_eq!(store.identity_byte_utilization()?.0, 0);
    assert!(verify_and_reserve(&proof)?);
    assert!(!verify_and_reserve(&proof)?);
    assert_eq!(store.utilization()?.0, 1);

    let config = DpopConfig {
        proof_ttl_secs: u64::MAX,
        ..Default::default()
    };
    assert!(dpop_freshness_admits(u64::MAX, 0, &config));
    assert!(!dpop_freshness_admits(u64::MAX, 1, &config));
    Ok(())
}
