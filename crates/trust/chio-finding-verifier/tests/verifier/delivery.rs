use super::*;

#[test]
fn post_purchase_delivery_requires_a_finding_specific_overlay() -> TestResult {
    let fx = fixture()?;
    let trust = trust_roots(&fx);
    let delivery = resolved_delivery(&fx, &fx.finding_payload_sha256, None)?;
    let delivery_nonces = nonce_resolver_with_delivery(&fx, &delivery)?;
    let mut evidence = bundle(&fx, clone_receipts(&fx));
    evidence.finding_delivery = Some(delivery);
    evidence.nonce_resolver = &delivery_nonces;

    let draft = verify_finding_evidence(&fx.raw_finding, &trust, &evidence)?;
    let authenticity = draft
        .facets()
        .iter()
        .find(|facet| facet.facet == FindingFacetKind::ReceiptAuthenticity)
        .ok_or("receipt-authenticity facet missing")?;
    assert_eq!(authenticity.outcome, FindingFacetOutcome::Failed);
    assert!(
        authenticity.reason.contains("Finding delivery overlay"),
        "unexpected reason: {}",
        authenticity.reason
    );
    assert!(!draft.satisfies_required_facets(&fx.profile.body));
    Ok(())
}

#[test]
fn post_purchase_delivery_is_finding_bound_and_checkpointed_in_the_report() -> TestResult {
    let fx = fixture()?;
    let trust = trust_roots(&fx);
    let finding: Finding = serde_json::from_str(&fx.raw_finding)?;
    let delivery = resolved_delivery(
        &fx,
        &fx.finding_payload_sha256,
        Some(finding_delivery_overlay(&finding.finding_id)),
    )?;
    let expected_receipt_id = delivery.receipt.receipt.id.clone();
    let delivery_nonces = nonce_resolver_with_delivery(&fx, &delivery)?;
    let mut evidence = bundle(&fx, clone_receipts(&fx));
    evidence.finding_delivery = Some(delivery);
    evidence.nonce_resolver = &delivery_nonces;

    let draft = verify_finding_evidence(&fx.raw_finding, &trust, &evidence)?;
    let checkpoint_membership = draft
        .facets()
        .iter()
        .find(|facet| facet.facet == FindingFacetKind::CheckpointMembership)
        .ok_or("checkpoint-membership facet missing")?;
    assert_eq!(
        checkpoint_membership.outcome,
        FindingFacetOutcome::Verified,
        "unexpected reason: {}",
        checkpoint_membership.reason
    );
    assert_eq!(
        draft.finding_delivery_receipt_id(),
        Some(expected_receipt_id.as_str())
    );
    let report =
        sign_finding_verifier_report(&draft, &trust, "chio-finding-verifier/0.1", &fx.verifier)?;
    assert_eq!(
        report.body.finding_delivery_receipt_id.as_deref(),
        Some(expected_receipt_id.as_str())
    );
    Ok(())
}

#[test]
fn post_purchase_delivery_requires_the_signed_execution_nonce() -> TestResult {
    let fx = fixture()?;
    let trust = trust_roots(&fx);
    let finding: Finding = serde_json::from_str(&fx.raw_finding)?;
    let mut evidence = bundle(&fx, clone_receipts(&fx));
    evidence.finding_delivery = Some(resolved_delivery(
        &fx,
        &fx.finding_payload_sha256,
        Some(finding_delivery_overlay(&finding.finding_id)),
    )?);

    let draft = verify_finding_evidence(&fx.raw_finding, &trust, &evidence)?;
    let authenticity = draft
        .facets()
        .iter()
        .find(|facet| facet.facet == FindingFacetKind::ReceiptAuthenticity)
        .ok_or("receipt-authenticity facet missing")?;
    assert_eq!(authenticity.outcome, FindingFacetOutcome::Failed);
    assert!(authenticity
        .reason
        .contains("execution nonce evidence not supplied"));
    Ok(())
}

#[test]
fn post_purchase_delivery_cannot_predate_the_finding() -> TestResult {
    let fx = fixture()?;
    let trust = trust_roots(&fx);
    let finding: Finding = serde_json::from_str(&fx.raw_finding)?;
    let delivery = resolved_delivery_with_times(
        &fx,
        &fx.finding_payload_sha256,
        Some(finding_delivery_overlay(&finding.finding_id)),
        20,
        finding.issued_at.saturating_sub(1),
        1_750_000_003,
    )?;
    let delivery_nonces = nonce_resolver_with_delivery(&fx, &delivery)?;
    let mut evidence = bundle(&fx, clone_receipts(&fx));
    evidence.finding_delivery = Some(delivery);
    evidence.nonce_resolver = &delivery_nonces;

    let draft = verify_finding_evidence(&fx.raw_finding, &trust, &evidence)?;
    let authenticity = draft
        .facets()
        .iter()
        .find(|facet| facet.facet == FindingFacetKind::ReceiptAuthenticity)
        .ok_or("receipt-authenticity facet missing")?;
    assert_eq!(authenticity.outcome, FindingFacetOutcome::Failed);
    assert!(authenticity.reason.contains("predates the Finding"));
    Ok(())
}

#[test]
fn post_purchase_delivery_rejects_a_receipt_after_report_evaluation() -> TestResult {
    let fx = fixture()?;
    let trust = trust_roots(&fx);
    let finding: Finding = serde_json::from_str(&fx.raw_finding)?;
    let delivery = resolved_delivery_at(
        &fx,
        &fx.finding_payload_sha256,
        Some(finding_delivery_overlay(&finding.finding_id)),
        20,
        1_750_000_003,
    )?;
    let delivery_nonces = nonce_resolver_with_delivery(&fx, &delivery)?;
    let mut evidence = bundle(&fx, clone_receipts(&fx));
    evidence.finding_delivery = Some(delivery);
    evidence.nonce_resolver = &delivery_nonces;

    let draft = verify_finding_evidence(&fx.raw_finding, &trust, &evidence)?;
    let authenticity = draft
        .facets()
        .iter()
        .find(|facet| facet.facet == FindingFacetKind::ReceiptAuthenticity)
        .ok_or("receipt-authenticity facet missing")?;
    assert_eq!(authenticity.outcome, FindingFacetOutcome::Failed);
    assert!(authenticity.reason.contains("after report evaluation"));
    Ok(())
}

#[test]
fn post_purchase_delivery_rejects_a_checkpoint_after_report_evaluation() -> TestResult {
    let fx = fixture()?;
    let trust = trust_roots(&fx);
    let finding: Finding = serde_json::from_str(&fx.raw_finding)?;
    let delivery = resolved_delivery_at(
        &fx,
        &fx.finding_payload_sha256,
        Some(finding_delivery_overlay(&finding.finding_id)),
        2,
        1_750_000_020,
    )?;
    let delivery_nonces = nonce_resolver_with_delivery(&fx, &delivery)?;
    let mut evidence = bundle(&fx, clone_receipts(&fx));
    evidence.finding_delivery = Some(delivery);
    evidence.nonce_resolver = &delivery_nonces;

    let draft = verify_finding_evidence(&fx.raw_finding, &trust, &evidence)?;
    let membership = draft
        .facets()
        .iter()
        .find(|facet| facet.facet == FindingFacetKind::CheckpointMembership)
        .ok_or("checkpoint-membership facet missing")?;
    assert_eq!(membership.outcome, FindingFacetOutcome::Failed);
    assert!(membership.reason.contains("after report evaluation"));
    Ok(())
}

#[test]
fn delivery_alone_does_not_verify_production_evidence_facets() -> TestResult {
    let fx = fixture()?;
    let mut finding: Finding = serde_json::from_str(&fx.raw_finding)?;
    finding.guarantee_class = FindingGuaranteeClass::Asserted;
    finding.evidence_class = FindingEvidenceClass::Asserted;
    finding.evidence_receipt_ids.clear();
    finding.signature.clear();
    finding.finding_id = compute_finding_id(&finding)?;
    let finding = sign_finding(finding, &fx.issuer)?;
    let raw_finding = String::from_utf8(canonical_json_bytes(&finding)?)?;

    let delivery = resolved_delivery(
        &fx,
        &finding.payload_sha256,
        Some(finding_delivery_overlay(&finding.finding_id)),
    )?;
    let expected_receipt_id = delivery.receipt.receipt.id.clone();
    let delivery_nonces = nonce_resolver_with_delivery(&fx, &delivery)?;
    let mut evidence = bundle(&fx, Vec::new());
    evidence.finding_delivery = Some(delivery);
    evidence.bond_snapshot = None;
    evidence.nonce_resolver = &delivery_nonces;

    let trust = trust_roots(&fx);

    let draft = verify_finding_evidence(&raw_finding, &trust, &evidence)?;
    assert_eq!(
        draft.facet_outcome(FindingFacetKind::ReceiptAuthenticity),
        Some(FindingFacetOutcome::Unavailable)
    );
    assert_eq!(
        draft.facet_outcome(FindingFacetKind::CheckpointMembership),
        Some(FindingFacetOutcome::Unavailable)
    );
    assert_eq!(
        draft.facet_outcome(FindingFacetKind::RecipeBinding),
        Some(FindingFacetOutcome::Verified)
    );
    assert_eq!(
        draft.finding_delivery_receipt_id(),
        Some(expected_receipt_id.as_str())
    );
    Ok(())
}

#[test]
fn post_purchase_delivery_rejects_an_overlay_for_another_finding() -> TestResult {
    let fx = fixture()?;
    let trust = trust_roots(&fx);
    let delivery = resolved_delivery(
        &fx,
        &fx.finding_payload_sha256,
        Some(finding_delivery_overlay(&"ab".repeat(32))),
    )?;
    let delivery_nonces = nonce_resolver_with_delivery(&fx, &delivery)?;
    let mut evidence = bundle(&fx, clone_receipts(&fx));
    evidence.finding_delivery = Some(delivery);
    evidence.nonce_resolver = &delivery_nonces;

    let draft = verify_finding_evidence(&fx.raw_finding, &trust, &evidence)?;
    assert_eq!(
        draft.facet_outcome(FindingFacetKind::ReceiptAuthenticity),
        Some(FindingFacetOutcome::Failed)
    );
    assert!(draft.finding_delivery_receipt_id().is_none());
    Ok(())
}
