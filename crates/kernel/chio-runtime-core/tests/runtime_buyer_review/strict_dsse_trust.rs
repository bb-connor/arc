use super::*;

#[test]
fn buyer_review_package_rejects_strict_dsse_signer_kernel_mismatch(
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut packet, lineage, continuation, admission, bilateral) = buyer_fixture()?;
    let lineage_bundle = ReceiptLineageBundle {
        schema: CHIO_RECEIPT_LINEAGE_BUNDLE_SCHEMA.to_string(),
        bundle_id: "lineage-bundle-1".to_string(),
        root_receipt_sha256: lineage.parent_receipt_sha256.clone(),
        leaf_receipt_sha256: lineage.child_receipt_sha256.clone(),
        statements: vec![lineage.clone()],
    };
    let mut attacker_bilateral = bilateral.clone();
    attacker_bilateral.signer_kernel_ids[0] = "kernel.attacker".to_string();
    let dsse =
        strict_dsse_fixture_with_keys(&packet, &lineage_bundle, &admission, &attacker_bilateral)?;
    let proof_package = proof_package_with_peer_keys(&bilateral, &dsse);
    let bilateral_dsse_envelope = serde_json::to_value(&dsse.envelope)?;
    let (package, sources, verifier_trust_bundle) =
        buyer_review_sources_with_strict_dsse(BuyerReviewStrictDsseSources {
            packet: &mut packet,
            lineage: &lineage,
            continuation: &continuation,
            admission: &admission,
            bilateral: &bilateral,
            lineage_bundle: &lineage_bundle,
            bilateral_dsse_envelope: &bilateral_dsse_envelope,
            proof_package: &proof_package,
        })?;

    let report = verify_review_for_test(&package, &sources, &verifier_trust_bundle)?;
    assert!(!report.accepted);
    assert_eq!(
        report.failure_code.as_deref(),
        Some("chio_buyer_review_strict_dsse_binding_mismatch")
    );
    Ok(())
}

#[test]
fn buyer_review_package_rejects_duplicate_strict_dsse_signature_keyids(
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut packet, lineage, continuation, admission, bilateral) = buyer_fixture()?;
    let lineage_bundle = ReceiptLineageBundle {
        schema: CHIO_RECEIPT_LINEAGE_BUNDLE_SCHEMA.to_string(),
        bundle_id: "lineage-bundle-1".to_string(),
        root_receipt_sha256: lineage.parent_receipt_sha256.clone(),
        leaf_receipt_sha256: lineage.child_receipt_sha256.clone(),
        statements: vec![lineage.clone()],
    };
    let mut dsse = strict_dsse_fixture_with_keys(&packet, &lineage_bundle, &admission, &bilateral)?;
    dsse.envelope.signatures[1].keyid = dsse.envelope.signatures[0].keyid.clone();
    packet.bilateral_dsse_sha256 = chio_core_types::crypto::sha256_hex(
        &chio_core_types::canonical::canonical_json_bytes(&dsse.envelope)?,
    );
    let proof_package = proof_package_with_peer_keys(&bilateral, &dsse);
    let bilateral_dsse_envelope = serde_json::to_value(&dsse.envelope)?;
    let (package, sources, verifier_trust_bundle) =
        buyer_review_sources_with_strict_dsse(BuyerReviewStrictDsseSources {
            packet: &mut packet,
            lineage: &lineage,
            continuation: &continuation,
            admission: &admission,
            bilateral: &bilateral,
            lineage_bundle: &lineage_bundle,
            bilateral_dsse_envelope: &bilateral_dsse_envelope,
            proof_package: &proof_package,
        })?;

    let report = verify_review_for_test(&package, &sources, &verifier_trust_bundle)?;
    assert!(!report.accepted);
    assert_eq!(
        report.failure_code.as_deref(),
        Some("chio_buyer_review_strict_dsse_signature_invalid")
    );
    Ok(())
}

#[test]
fn buyer_review_package_rejects_same_key_strict_dsse_trust_material(
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut packet, lineage, continuation, admission, bilateral) = buyer_fixture()?;
    let lineage_bundle = ReceiptLineageBundle {
        schema: CHIO_RECEIPT_LINEAGE_BUNDLE_SCHEMA.to_string(),
        bundle_id: "lineage-bundle-1".to_string(),
        root_receipt_sha256: lineage.parent_receipt_sha256.clone(),
        leaf_receipt_sha256: lineage.child_receipt_sha256.clone(),
        statements: vec![lineage.clone()],
    };
    let dsse = strict_dsse_fixture_with_keys(&packet, &lineage_bundle, &admission, &bilateral)?;
    let mut proof_package = proof_package_with_peer_keys(&bilateral, &dsse);
    let Some(bindings) = proof_package
        .get_mut("peerLadderBindings")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return Err(Box::new(io::Error::other(
            "proof package did not contain peer ladder bindings",
        )));
    };
    bindings[1]["publicKey"] = serde_json::json!(dsse.signer_a_public_key.to_hex());
    let bilateral_dsse_envelope = serde_json::to_value(&dsse.envelope)?;
    let (package, sources, verifier_trust_bundle) =
        buyer_review_sources_with_strict_dsse(BuyerReviewStrictDsseSources {
            packet: &mut packet,
            lineage: &lineage,
            continuation: &continuation,
            admission: &admission,
            bilateral: &bilateral,
            lineage_bundle: &lineage_bundle,
            bilateral_dsse_envelope: &bilateral_dsse_envelope,
            proof_package: &proof_package,
        })?;

    let report = verify_review_for_test(&package, &sources, &verifier_trust_bundle)?;
    assert!(!report.accepted);
    assert_eq!(
        report.failure_code.as_deref(),
        Some("chio_buyer_review_strict_dsse_signature_invalid")
    );
    Ok(())
}

#[test]
fn buyer_review_package_rejects_strict_dsse_policy_verdict_disagreement(
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut packet, lineage, continuation, admission, bilateral) = buyer_fixture()?;
    let lineage_bundle = ReceiptLineageBundle {
        schema: CHIO_RECEIPT_LINEAGE_BUNDLE_SCHEMA.to_string(),
        bundle_id: "lineage-bundle-1".to_string(),
        root_receipt_sha256: lineage.parent_receipt_sha256.clone(),
        leaf_receipt_sha256: lineage.child_receipt_sha256.clone(),
        statements: vec![lineage.clone()],
    };
    let mut dsse = strict_dsse_fixture_with_keys(&packet, &lineage_bundle, &admission, &bilateral)?;
    dsse.envelope = strict_dsse_with_policy_disagreement(&dsse)?;
    let proof_package = proof_package_with_peer_keys(&bilateral, &dsse);
    let bilateral_dsse_envelope = serde_json::to_value(&dsse.envelope)?;
    packet.bilateral_dsse_sha256 = chio_core_types::crypto::sha256_hex(
        &chio_core_types::crypto::canonical_json_bytes(&dsse.envelope)?,
    );
    let (package, sources, verifier_trust_bundle) =
        buyer_review_sources_with_strict_dsse(BuyerReviewStrictDsseSources {
            packet: &mut packet,
            lineage: &lineage,
            continuation: &continuation,
            admission: &admission,
            bilateral: &bilateral,
            lineage_bundle: &lineage_bundle,
            bilateral_dsse_envelope: &bilateral_dsse_envelope,
            proof_package: &proof_package,
        })?;

    let report = verify_review_for_test(&package, &sources, &verifier_trust_bundle)?;
    assert!(!report.accepted);
    assert_eq!(
        report.failure_code.as_deref(),
        Some("chio_buyer_review_strict_dsse_binding_mismatch")
    );
    Ok(())
}
