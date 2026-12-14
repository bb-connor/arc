//! A free fallback still needs the original budgeted grant selection.

use super::*;
use crate::admission_operation::OriginalToolEnrollment;

fn check_free_grants(limits: &[Option<u32>], expect_plain: bool) -> TestResult {
    let mut request = Fixture::new()?.request;
    request.server_id = "durable-server".into();
    request.tool_name = "mutate".into();
    request.arguments = serde_json::json!({"path": "/app/src/main.rs"});

    let mut body = request.capability.body();
    let template = body.scope.grants.pop().ok_or("missing fixture grant")?;
    body.scope.grants = limits
        .iter()
        .map(|&max_invocations| ToolGrant {
            server_id: request.server_id.clone(),
            tool_name: request.tool_name.clone(),
            max_invocations,
            ..template.clone()
        })
        .collect();
    let original = snapshot_for_policy(11, 12, 13, &body.scope)?;
    assert_eq!(
        original.trusted_scope_hash(&body.issuer),
        Some(scope_hash(&body.scope)?)
    );
    request.capability = CapabilityToken::sign(body, original.authorities().capability())?;
    let verified = verify_capability_full(
        &request.capability,
        original.as_ref(),
        &FixedClock::new(110),
        &CapabilityNegotiation::v1_default(),
        &|id: &KeyId| original.trusted_scope_hash(id),
        &mut NoopBudgetRegistry,
    )
    .map_err(|_| "full grant verification failed")?;
    assert!(verified.matches_verified_token_body(&request.capability));

    // Run every scope under both IDs so a fixture name cannot select the path.
    for request_id in ["durable-grant-fallback", "scope-control"] {
        request.request_id = request_id.into();
        let (binding, retained) = enroll(&original, &request, "tenant-a")?;
        binding.validate()?;
        retained.validate_binding(&binding)?;
        retained.validate_request_material(&request)?;
        assert_eq!(
            binding.participant_requirements(),
            AdmissionParticipantRequirements {
                broker_attempt: true,
                budget_capture: true,
                ..AdmissionParticipantRequirements::NONE
            }
        );
        for (index, limit) in limits.iter().enumerate() {
            let grant = retained
                .retained_matching_grant(index)
                .ok_or("missing matching grant")?;
            assert_eq!(grant.max_invocations, *limit);
            assert!(grant.max_cost_per_invocation.is_none() && grant.max_total_cost.is_none());
        }
        let selected =
            OriginalToolRecovery::supports_plain_enrollment(&binding, &request, &retained);
        let captured = OriginalToolEnrollment::capture(
            &binding,
            original.clone(),
            &verified,
            &request,
            &retained,
        );
        assert_eq!(
            selected, expect_plain,
            "selection for {request_id} {limits:?}"
        );
        assert_eq!(
            captured.is_ok(),
            expect_plain,
            "capture for {request_id} {limits:?}"
        );
    }
    Ok(())
}

#[test]
fn free_matching_grant_fallback_requires_budgeted_enrollment() -> TestResult {
    check_free_grants(&[Some(1), None], false)
}

#[test]
fn plain_enrollment_accepts_only_unbounded_or_single_use_free_grants() -> TestResult {
    check_free_grants(&[None], true)?;
    check_free_grants(&[Some(1)], true)?;
    check_free_grants(&[Some(2)], false)
}
