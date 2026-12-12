use super::*;

pub(in crate::runtime_security) fn validate_attack_simulation_report(
    report: &RuntimeAttackSimulationReport,
    trusted_roots: &[&RuntimeTrustRoot],
    trusted_root_signer_keys: &[PublicKey],
) -> Result<(), TransactionPassportError> {
    if report.schema != RUNTIME_ATTACK_SIMULATION_REPORT_SCHEMA_ID {
        return Err(TransactionPassportError::RuntimeSecurityClaimFailed(
            "attack simulation report schema mismatch".to_string(),
        ));
    }
    for (field, value) in [
        ("scenario_id", &report.scenario_id),
        ("attack_class", &report.attack_class),
        ("fixture_path", &report.fixture_path),
        ("expected_denial_claim", &report.expected_denial_claim),
        (
            "actual_verifier_report_digest",
            &report.actual_verifier_report_digest,
        ),
        ("status", &report.status),
        ("simulator_version_digest", &report.simulator_version_digest),
        ("issuer", &report.issuer),
        ("signature", &report.signature),
    ] {
        require_non_empty(value, field)?;
    }
    validate_bundle_relative_path(&report.fixture_path).map_err(|_| {
        TransactionPassportError::RuntimeSecurityClaimFailed(
            "attack simulation fixture path is unsafe".to_string(),
        )
    })?;
    validate_digest_field(
        "actual_verifier_report_digest",
        &report.actual_verifier_report_digest,
    )?;
    validate_digest_field("simulator_version_digest", &report.simulator_version_digest)?;
    if !report.expected_denial_claim.starts_with("claim.runtime.") {
        return Err(TransactionPassportError::RuntimeSecurityClaimFailed(
            "attack simulation expected denial claim must be runtime-scoped".to_string(),
        ));
    }
    if report.runtime_receipt_refs.is_empty() {
        return Err(TransactionPassportError::RuntimeSecurityClaimFailed(
            "attack simulation runtime receipt refs missing".to_string(),
        ));
    }
    for receipt_ref in &report.runtime_receipt_refs {
        require_non_empty(receipt_ref, "runtime receipt ref")?;
    }
    for knob in &report.chaos_knobs {
        require_non_empty(knob, "chaos knob")?;
    }
    if !is_supported_attack_class(&report.attack_class) {
        return Err(TransactionPassportError::RuntimeSecurityClaimFailed(
            "unsupported attack simulation class".to_string(),
        ));
    }
    if report.status != "passed" {
        return Err(TransactionPassportError::RuntimeSecurityClaimFailed(
            "attack simulation did not pass".to_string(),
        ));
    }
    ensure_runtime_identity_is_trusted(
        "attack simulation issuer",
        &report.issuer,
        trusted_roots,
        trusted_root_signer_keys,
    )?;
    verify_attack_simulation_report_signature(report)?;
    Ok(())
}

pub(in crate::runtime_security) fn validate_chaos_run_report(
    report: &RuntimeChaosRunReport,
    trusted_roots: &[&RuntimeTrustRoot],
    trusted_root_signer_keys: &[PublicKey],
) -> Result<(), TransactionPassportError> {
    if report.schema != RUNTIME_CHAOS_RUN_REPORT_SCHEMA_ID {
        return Err(TransactionPassportError::RuntimeSecurityClaimFailed(
            "chaos run report schema mismatch".to_string(),
        ));
    }
    for (field, value) in [
        ("case_id", &report.case_id),
        ("failure_injected", &report.failure_injected),
        ("expected_result", &report.expected_result),
        (
            "actual_verifier_report_digest",
            &report.actual_verifier_report_digest,
        ),
        (
            "deterministic_seed_digest",
            &report.deterministic_seed_digest,
        ),
        ("status", &report.status),
        ("runner_version_digest", &report.runner_version_digest),
        ("issuer", &report.issuer),
        ("signature", &report.signature),
    ] {
        require_non_empty(value, field)?;
    }
    validate_digest_field(
        "actual_verifier_report_digest",
        &report.actual_verifier_report_digest,
    )?;
    validate_digest_field(
        "deterministic_seed_digest",
        &report.deterministic_seed_digest,
    )?;
    validate_digest_field("runner_version_digest", &report.runner_version_digest)?;
    if report.runtime_receipt_refs.is_empty() {
        return Err(TransactionPassportError::RuntimeSecurityClaimFailed(
            "chaos run runtime receipt refs missing".to_string(),
        ));
    }
    for receipt_ref in &report.runtime_receipt_refs {
        require_non_empty(receipt_ref, "runtime receipt ref")?;
    }
    if !is_supported_chaos_case(&report.case_id) {
        return Err(TransactionPassportError::RuntimeSecurityClaimFailed(
            "unsupported chaos run case".to_string(),
        ));
    }
    if report.status != "passed" {
        return Err(TransactionPassportError::RuntimeSecurityClaimFailed(
            "chaos run did not pass".to_string(),
        ));
    }
    ensure_runtime_identity_is_trusted(
        "chaos run issuer",
        &report.issuer,
        trusted_roots,
        trusted_root_signer_keys,
    )?;
    verify_chaos_run_report_signature(report)?;
    Ok(())
}

fn verify_attack_simulation_report_signature(
    report: &RuntimeAttackSimulationReport,
) -> Result<(), TransactionPassportError> {
    let public_key = self_certifying_public_key(&report.issuer, "attack simulation issuer")?;
    let signature = Signature::from_hex(&report.signature).map_err(|error| {
        TransactionPassportError::RuntimeSecuritySignatureInvalid(format!(
            "attack simulation report signature invalid: {error}"
        ))
    })?;
    let verified = verify_wrapped(
        &public_key,
        RUNTIME_ATTACK_SIMULATION_REPORT_SIGNATURE_SCHEMA,
        &attack_simulation_report_signature_body(report),
        &signature,
    )
    .is_ok();
    if verified {
        Ok(())
    } else {
        Err(TransactionPassportError::RuntimeSecuritySignatureInvalid(
            "attack simulation report signature invalid".to_string(),
        ))
    }
}

fn verify_chaos_run_report_signature(
    report: &RuntimeChaosRunReport,
) -> Result<(), TransactionPassportError> {
    let public_key = self_certifying_public_key(&report.issuer, "chaos run issuer")?;
    let signature = Signature::from_hex(&report.signature).map_err(|error| {
        TransactionPassportError::RuntimeSecuritySignatureInvalid(format!(
            "chaos run report signature invalid: {error}"
        ))
    })?;
    let verified = verify_wrapped(
        &public_key,
        RUNTIME_CHAOS_RUN_REPORT_SIGNATURE_SCHEMA,
        &chaos_run_report_signature_body(report),
        &signature,
    )
    .is_ok();
    if verified {
        Ok(())
    } else {
        Err(TransactionPassportError::RuntimeSecuritySignatureInvalid(
            "chaos run report signature invalid".to_string(),
        ))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RuntimeChaosRunReportSignatureBody<'a> {
    schema: &'static str,
    case_id: &'a str,
    failure_injected: &'a str,
    expected_result: &'a str,
    actual_verifier_report_digest: &'a str,
    runtime_receipt_refs: &'a [String],
    deterministic_seed_digest: &'a str,
    status: &'a str,
    runner_version_digest: &'a str,
    issuer: &'a str,
}

pub(super) fn chaos_run_report_signature_body(
    report: &RuntimeChaosRunReport,
) -> RuntimeChaosRunReportSignatureBody<'_> {
    RuntimeChaosRunReportSignatureBody {
        schema: RUNTIME_CHAOS_RUN_REPORT_SIGNATURE_SCHEMA,
        case_id: &report.case_id,
        failure_injected: &report.failure_injected,
        expected_result: &report.expected_result,
        actual_verifier_report_digest: &report.actual_verifier_report_digest,
        runtime_receipt_refs: &report.runtime_receipt_refs,
        deterministic_seed_digest: &report.deterministic_seed_digest,
        status: &report.status,
        runner_version_digest: &report.runner_version_digest,
        issuer: &report.issuer,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RuntimeAttackSimulationReportSignatureBody<'a> {
    schema: &'static str,
    scenario_id: &'a str,
    attack_class: &'a str,
    fixture_path: &'a str,
    expected_denial_claim: &'a str,
    actual_verifier_report_digest: &'a str,
    runtime_receipt_refs: &'a [String],
    chaos_knobs: &'a [String],
    status: &'a str,
    simulator_version_digest: &'a str,
    issuer: &'a str,
}

pub(super) fn attack_simulation_report_signature_body(
    report: &RuntimeAttackSimulationReport,
) -> RuntimeAttackSimulationReportSignatureBody<'_> {
    RuntimeAttackSimulationReportSignatureBody {
        schema: RUNTIME_ATTACK_SIMULATION_REPORT_SIGNATURE_SCHEMA,
        scenario_id: &report.scenario_id,
        attack_class: &report.attack_class,
        fixture_path: &report.fixture_path,
        expected_denial_claim: &report.expected_denial_claim,
        actual_verifier_report_digest: &report.actual_verifier_report_digest,
        runtime_receipt_refs: &report.runtime_receipt_refs,
        chaos_knobs: &report.chaos_knobs,
        status: &report.status,
        simulator_version_digest: &report.simulator_version_digest,
        issuer: &report.issuer,
    }
}

fn is_supported_attack_class(attack_class: &str) -> bool {
    matches!(
        attack_class,
        "confused-deputy-route-metadata"
            | "replayed-continuation-token"
            | "stale-revocation-epoch"
            | "policy-hot-reload-widening"
            | "advisory-evidence-laundering"
            | "external-payment-success-laundering"
            | "route-plan-registry-downgrade"
            | "tool-server-bypass-without-kernel-allow"
            | "missing-denial-receipt"
            | "sandbox-profile-mismatch"
    )
}

fn is_supported_chaos_case(case_id: &str) -> bool {
    matches!(
        case_id,
        "revocation-oracle-unavailable"
            | "receipt-log-unavailable"
            | "policy-reload-during-dispatch"
            | "duplicate-nonce-race"
            | "tool-restart-lost-lease-cache"
            | "registry-split-brain"
            | "clock-skew-expiry-bypass"
            | "sandbox-profile-drift"
    )
}
