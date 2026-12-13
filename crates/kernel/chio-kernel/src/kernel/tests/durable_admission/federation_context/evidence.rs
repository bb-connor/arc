use super::*;
use crate::kernel::verified_treaty::TreatyVerificationEvidence;

fn retained(fixture: &Fixture) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let state = fixture.store.state.lock().map_err(|_| "test lock")?;
    Ok(serde_json::from_str(
        state
            .raw_outcome
            .as_ref()
            .ok_or("raw")?
            .federation_context_json()
            .ok_or("context")?,
    )?)
}

#[test]
fn retained_treaty_evidence_reverification_checks_original_signatures_and_keys() -> TestResult {
    let fixture = completed_fixture("retained-federation-signatures")?;
    let value = retained(&fixture)?;
    let evidence: TreatyVerificationEvidence =
        serde_json::from_value(value["treaty_evidence"].clone())?;
    let now = value["admitted_at_unix_ms"]
        .as_u64()
        .ok_or("admitted time")?;
    let origin = fixture.keys.origin_dsse.public_key();
    let local = fixture.keys.local_dsse.clone();
    let material = evidence.reverify(
        &fixture.request,
        ["kernel.org-a", "kernel.org-b"],
        [&origin, &local],
        now,
    )?;
    assert_eq!(
        material.receipt_metadata()["chio_runtime"]["federation_treaty_dsse"]["treaty_binding_ref"]
            ["admission_report_sha256"],
        "3".repeat(64)
    );
    for (remote, host) in [
        (&fixture.keys.origin_identity.public_key(), &local),
        (&origin, &fixture.keys.receipt),
    ] {
        assert!(evidence
            .reverify(
                &fixture.request,
                ["kernel.org-a", "kernel.org-b"],
                [remote, host],
                now,
            )
            .is_err());
    }
    let other = make_keypair().public_key();
    assert!(evidence
        .reverify(
            &fixture.request,
            ["kernel.org-a", "kernel.org-b"],
            [&other, &local],
            now
        )
        .is_err());
    let mut changed = value["treaty_evidence"].clone();
    // Keep the full signature length and encoding so verification sees
    // changed signed bytes rather than a truncated legacy signature.
    let signature = &mut changed["envelope"]["signatures"][0]["sig"];
    let mut encoded = signature.as_str().ok_or("signature")?.to_owned();
    let first = encoded
        .as_bytes()
        .first()
        .copied()
        .ok_or("empty signature")?;
    encoded.replace_range(..1, if first == b'A' { "B" } else { "A" });
    *signature = serde_json::json!(encoded);
    let forged: TreatyVerificationEvidence = serde_json::from_value(changed)?;
    assert!(forged
        .reverify(
            &fixture.request,
            ["kernel.org-a", "kernel.org-b"],
            [&origin, &local],
            now
        )
        .is_err());
    let mut substituted = fixture.request.as_ref().clone();
    substituted.arguments = serde_json::json!({"different": true});
    assert!(evidence
        .reverify(
            &substituted,
            ["kernel.org-a", "kernel.org-b"],
            [&origin, &local],
            now
        )
        .is_err());
    // Historical verification does not extend live execution permission.
    assert!(evidence
        .reverify(
            &fixture.request,
            ["kernel.org-a", "kernel.org-b"],
            [&origin, &local],
            4_102_444_800_000
        )
        .is_err());
    Ok(())
}

#[test]
fn retained_federation_context_recovery_uses_original_pin_time() -> TestResult {
    let fixture = completed_fixture("retained-federation-expiry")?;
    let expiry = retained(&fixture)?["peer"]["rotationDue"]
        .as_u64()
        .ok_or("pin expiry")?;
    let (kernel, admissions) = recovered_kernel(&fixture)?;
    let _clock =
        chio_test_support::clock::scope_unix_secs(expiry.checked_add(1).ok_or("expiry overflow")?);
    let response = recover(&kernel, &fixture)?;
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(admissions.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn retained_federation_context_rejects_a_changed_local_identity() -> TestResult {
    let fixture = completed_fixture("retained-federation-local-key")?;
    use chio_core_types::crypto::AuthorityRole;
    let (kernel, admissions) = recovered_kernel(&fixture)?;
    for role in [
        AuthorityRole::Receipt,
        AuthorityRole::Dispatch,
        AuthorityRole::Capability,
        AuthorityRole::Checkpoint,
    ] {
        let original = fixture.kernel.key_id(role).ok_or("original slot")?;
        assert_eq!(kernel.key_id(role), Some(original));
    }
    assert_ne!(
        kernel
            .key_id(AuthorityRole::ExemptDsse)
            .ok_or("replacement DSSE slot")?,
        fixture.keys.local_dsse.id()
    );
    // Historical verification still uses the original signer. The active
    // replacement cannot co-sign or release the retained output.
    let result = recover(&kernel, &fixture);
    assert!(
        matches!(result, Err(KernelError::Internal(ref message))
        if message == "original bilateral signing authority is unavailable"),
        "{result:?}"
    );
    let state = fixture.store.state.lock().map_err(|_| "test lock")?;
    let receipt = state.receipt.as_ref().ok_or("original receipt")?;
    assert!(
        receipt.verify_signature_for_subject(&fixture.keys.receipt, &fixture.verified.subject())?
    );
    assert!(kernel.federation_dsse_envelope(&receipt.id).is_none());
    assert_eq!(admissions.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn retained_treaty_evidence_rejects_unknown_fields() -> TestResult {
    let fixture = completed_fixture("retained-federation-fields")?;
    let value = retained(&fixture)?;
    for field in ["root", "admission", "envelope"] {
        let mut changed = value["treaty_evidence"].clone();
        let object = if field == "root" {
            &mut changed
        } else {
            &mut changed[field]
        };
        object["ignored_authority"] = serde_json::json!(true);
        assert!(serde_json::from_value::<TreatyVerificationEvidence>(changed).is_err());
    }
    Ok(())
}
