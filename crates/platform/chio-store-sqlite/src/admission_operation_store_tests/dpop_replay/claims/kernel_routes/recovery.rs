use super::*;
use chio_kernel::admission_operation::{AdmissionOperationStoreError, AdmissionRecoveryError};

#[test]
fn committed_dpop_survives_kernel_reopen_and_rejects_a_fresh_signature_for_the_spent_nonce(
) -> AnchoredTestResult {
    let route = Route::new()?;
    let mut request = route.request("committed-restart", &[2])?;
    let response = route.kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    let (operation, history) = route.history(&request)?;
    let expires = history[0].intent.credential().valid_through_unix_secs()? + 1;
    let Route {
        fixture,
        domain,
        signer,
        agent,
        kernel: original_kernel,
        calls,
        origins,
    } = route;
    drop(original_kernel);
    let Fixture {
        _temp,
        database,
        lock_root,
        authority,
        store,
        ..
    } = fixture;
    drop(store);
    drop(authority);
    let _clock = chio_test_support::clock::scope_unix_secs(expires);
    let authority = crate::test_authority::open_serving(&database, &lock_root)?;
    let fixture = Fixture {
        store: authority.admission_operation_store(),
        fence: authority.mutation_fence(),
        authority,
        _temp,
        database,
        lock_root,
        _clock: Some(_clock),
    };
    let mut kernel = kernel(&fixture, signer, &origins)?;
    crate::test_authority::pin_capability_scope(&kernel, &policy_scope(&[2]))?;
    kernel.set_operation_owned_dpop_authority(domain)?;
    kernel.register_tool_server(Box::new(Server(calls.clone())));
    assert_eq!(kernel.reconcile_durable_admission_startup()?, 0);
    assert_eq!(
        fixture.store.load_dpop_replay_claim_history(
            operation.binding().operation_id(),
            &fixture.fence,
            expires * 1000
        )?,
        Some((operation, history))
    );
    request.request_id = "spent-nonce-after-restart".into();
    let mut body = request.dpop_proof.take().ok_or("proof missing")?.body;
    body.issued_at = expires;
    request.dpop_proof = Some(sign_dpop_proof(
        body,
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(agent)),
    )?);
    let response = kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(response.verdict, Verdict::Deny, "{:?}", response.reason);
    assert!(
        response
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("historically spent")),
        "{:?}",
        response.reason
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
/// A claim written through the store port has no retained original. Startup
/// recovery refuses it as fenced and leaves its custody untouched.
fn startup_refuses_expired_pre_dispatch_dpop_without_a_retained_original() -> AnchoredTestResult {
    for phase in [
        DpopReplayClaimPhase::NoncePreflight,
        DpopReplayClaimPhase::Dispatch,
    ] {
        let fixture = fixture_real_time();
        let source = Source::new(&fixture, true)?;
        let domain = activate(&fixture, &source)?;
        let (operation, lease, credential) = setup(
            &fixture,
            &domain,
            "recover-dpop",
            "recovery-dpop-nonce",
            phase,
        )?;
        let expires = credential.valid_through_unix_secs()? + 1;
        let intent = candidate(&operation, "owned", credential, phase)?;
        let (operation, _) =
            fixture
                .store
                .claim_dpop_replay(&operation, &lease, &intent, now_ms())?;
        let claimed = fixture.store.load_dpop_replay_claim_history(
            operation.binding().operation_id(),
            &fixture.fence,
            now_ms(),
        )?;
        drop(source);
        let Fixture {
            _temp,
            database,
            lock_root,
            authority,
            store,
            ..
        } = fixture;
        drop(store);
        drop(authority);
        let _clock = chio_test_support::clock::scope_unix_secs(expires);
        let authority = crate::test_authority::open_serving(&database, &lock_root)?;
        let fixture = Fixture {
            store: authority.admission_operation_store(),
            fence: authority.mutation_fence(),
            authority,
            _temp,
            database,
            lock_root,
            _clock: Some(_clock),
        };
        let kernel = kernel(
            &fixture,
            super::super::super::super::retained_request::original_signer()?,
            &chio_kernel::test_support::RetainedTestOrigins::new(),
        )?;
        let refusal = kernel.reconcile_durable_admission_startup();
        assert!(
            matches!(&refusal, Err(chio_kernel::KernelError::AdmissionRecovery(failure))
                if matches!(**failure, AdmissionRecoveryError::Store(AdmissionOperationStoreError::Fenced))),
            "{refusal:?}"
        );
        assert_eq!(
            fixture.store.load_dpop_replay_claim_history(
                operation.binding().operation_id(),
                &fixture.fence,
                expires * 1000,
            )?,
            claimed
        );
    }
    Ok(())
}
