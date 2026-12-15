use super::*;
use crate::bilateral_dsse::test_support::{dsse_signer, host_keys, receipt_key, receipt_signer};
use chio_core_types::crypto::{sha256_hex, Keypair};
use chio_core_types::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
    kinds::TrustLevel,
};

fn emit_threat_matrix_code(code: &str) {
    if std::env::var_os("CHIO_THREAT_MATRIX_EMIT_CODE").is_some() {
        println!("CHIO_THREAT_MATRIX_CODE={code}");
    }
}

fn sample_receipt(kp: &Keypair) -> ChioReceipt {
    let body = ChioReceiptBody {
        id: "rcpt-bilateral-b4-sample".to_string(),
        timestamp: 1_734_000_000,
        capability_id: "cap-bilateral-b4".to_string(),
        tool_server: "srv-orgb-files".to_string(),
        tool_name: "file_read".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({"k":"v"})).unwrap(),
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: sha256_hex(b"{}"),
        policy_hash: "pol".to_string(),
        evidence: Vec::new(),
        metadata: None,
        trust_level: TrustLevel::default(),
        tenant_id: None,
        signer: kp.public_key().id(),
        subject: None,
    };
    ChioReceipt::sign(body, &receipt_signer(kp)).unwrap()
}

fn strict_treaty_extensions(receipt: &ChioReceipt) -> BilateralPredicateExtensions {
    BilateralPredicateExtensions {
        capability_lease_ref: Some(CapabilityLeaseRef {
            lease_id: "lease-bilateral".to_string(),
            issuer: "kernel.org-a".to_string(),
            expires_at_unix_ms: 1_734_000_060_000,
            scope_digest: None,
        }),
        policy_evaluation_summary: Some(PolicyEvaluationSummary {
            server_a_verdict: PolicyVerdict {
                verdict: "allow".to_string(),
                policy_id: "policy-a".to_string(),
                policy_version: "v1".to_string(),
                rationale_code: None,
            },
            server_b_verdict: PolicyVerdict {
                verdict: "allow".to_string(),
                policy_id: "policy-b".to_string(),
                policy_version: "v1".to_string(),
                rationale_code: None,
            },
            joint_disposition: Some("allow".to_string()),
        }),
        governance_receipt_ref: Some(GovernanceReceiptRef {
            receipt_id: "gov-receipt-1".to_string(),
            kernel_id: "kernel.org-b".to_string(),
            body_ref: chio_core_types::receipt::lineage::SignedBodyRef::from_hex(&"dd".repeat(32))
                .unwrap(),
        }),
        consistency_anchor: Some("anchor-live".to_string()),
        consistency_model: Some("totally-ordered".to_string()),
        cross_org_visibility: Some("treaty_only".to_string()),
        treaty_binding_ref: Some(TreatyBindingRef {
            treaty_id: "treaty-buyer-vendor".to_string(),
            treaty_scope_sha256: "1".repeat(64),
            ladder_intersection_sha256: "2".repeat(64),
            admission_report_sha256: "3".repeat(64),
            continuation_sha256: "4".repeat(64),
            lineage_bundle_sha256: "5".repeat(64),
            action_class_id: "workflow.destructive.vendor_call".to_string(),
            consistency_model: "totally-ordered".to_string(),
            request_sha256: receipt.action.parameter_hash.clone(),
            outcome_sha256: receipt.content_hash.clone(),
            local_receipt_sha256: "8".repeat(64),
            remote_receipt_sha256: receipt_canonical_digest_hex(receipt).unwrap(),
            lease_refs: vec!["lease-bilateral".to_string()],
            governance_refs: vec!["gov-receipt-1".to_string()],
            signer_kernel_ids: vec!["kernel.org-a".to_string(), "kernel.org-b".to_string()],
        }),
    }
}

#[test]
fn strict_cosigner_pipeline_returns_a_verified_envelope() {
    let origin = Keypair::generate();
    let host = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let cosigner = crate::bilateral::InProcessCoSigner::new(
        "kernel.org-a",
        dsse_signer(&origin),
        host.public_key(),
        receipt_key().public_key(),
    )
    .unwrap();
    let envelope = sign_chio_bilateral_dsse_envelope_with_cosigner(
        &receipt,
        &origin.public_key(),
        host_keys(&dsse_signer(&host)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
        strict_treaty_extensions(&receipt),
        &cosigner,
    )
    .expect("strict co-signing producer succeeds");
    verify_chio_bilateral_dsse_envelope(&envelope, &origin.public_key(), &host.public_key())
        .expect("producer returns a verified envelope");
}

#[cfg(feature = "typestate")]
#[test]
fn generated_typestate_calls_the_crypto_handlers_in_order() {
    let origin = Keypair::generate();
    let host = Keypair::generate();
    let origin_public_key = origin.public_key();
    let receipt = sample_receipt(receipt_key());
    let cosigner = crate::bilateral::InProcessCoSigner::new(
        "kernel.org-a",
        dsse_signer(&origin),
        host.public_key(),
        receipt_key().public_key(),
    )
    .unwrap();
    let host_signer = dsse_signer(&host);
    let drafted = typestate_handlers::draft(
        typestate_handlers::Profile::Strict,
        &receipt,
        typestate_handlers::Origin::Remote {
            public_key: &origin_public_key,
            cosigner: &cosigner,
        },
        host_keys(&host_signer),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
        strict_treaty_extensions(&receipt),
    )
    .expect("strict statement is drafted");
    let envelope = typestate::Drafted::from_data(drafted)
        .sign_host()
        .expect("host signature is created")
        .request_cosignature()
        .expect("origin co-signature is accepted")
        .verify_envelope()
        .expect("strict envelope verifies")
        .into_envelope();
    assert_eq!(envelope.signatures.len(), 2);
}

#[test]
fn pae_matches_dsse_v1_format_known_vector() {
    // Sanity: the leading bytes are literally "DSSEv1 ".
    let bytes = pae("application/x", b"hello");
    assert!(bytes.starts_with(b"DSSEv1 "));
    // "DSSEv1 13 application/x 5 hello"
    assert_eq!(
        std::str::from_utf8(&bytes).unwrap(),
        "DSSEv1 13 application/x 5 hello"
    );
}

#[test]
fn happy_path_signs_and_verifies() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let envelope = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .unwrap();
    assert_eq!(envelope.signatures.len(), 2);
    let statement = verify_dsse_envelope(
        &envelope,
        &kp_a.public_key(),
        &kp_b.public_key(),
        &receipt_key().public_key(),
    )
    .expect("envelope must verify under matching public keys");
    assert_eq!(
        statement.predicate_type, PREDICATE_TYPE_BILATERAL,
        "predicate type emitted by bilateral hot path"
    );
    assert_eq!(statement.subject.len(), 1);
    assert_eq!(statement.subject[0].name, receipt_subject_name(&receipt.id));
}

#[test]
fn strict_chio_signer_binds_treaty_runtime_refs() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let envelope = sign_chio_bilateral_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
        BilateralPredicateExtensions {
            capability_lease_ref: Some(CapabilityLeaseRef {
                lease_id: "lease-bilateral".to_string(),
                issuer: "kernel.org-a".to_string(),
                expires_at_unix_ms: 1_734_000_060_000,
                scope_digest: None,
            }),
            policy_evaluation_summary: Some(PolicyEvaluationSummary {
                server_a_verdict: PolicyVerdict {
                    verdict: "allow".to_string(),
                    policy_id: "policy-a".to_string(),
                    policy_version: "v1".to_string(),
                    rationale_code: None,
                },
                server_b_verdict: PolicyVerdict {
                    verdict: "allow".to_string(),
                    policy_id: "policy-b".to_string(),
                    policy_version: "v1".to_string(),
                    rationale_code: None,
                },
                joint_disposition: Some("allow".to_string()),
            }),
            governance_receipt_ref: Some(GovernanceReceiptRef {
                receipt_id: "gov-receipt-1".to_string(),
                kernel_id: "kernel.org-b".to_string(),
                body_ref: chio_core_types::receipt::lineage::SignedBodyRef::from_hex(
                    &"dd".repeat(32),
                )
                .unwrap(),
            }),
            consistency_anchor: Some("anchor-live".to_string()),
            consistency_model: Some("totally-ordered".to_string()),
            cross_org_visibility: Some("treaty_only".to_string()),
            treaty_binding_ref: Some(TreatyBindingRef {
                treaty_id: "treaty-buyer-vendor".to_string(),
                treaty_scope_sha256: "1".repeat(64),
                ladder_intersection_sha256: "2".repeat(64),
                admission_report_sha256: "3".repeat(64),
                continuation_sha256: "4".repeat(64),
                lineage_bundle_sha256: "5".repeat(64),
                action_class_id: "workflow.destructive.vendor_call".to_string(),
                consistency_model: "totally-ordered".to_string(),
                request_sha256: receipt.action.parameter_hash.clone(),
                outcome_sha256: receipt.content_hash.clone(),
                local_receipt_sha256: "8".repeat(64),
                remote_receipt_sha256: receipt_canonical_digest_hex(&receipt).unwrap(),
                lease_refs: vec!["lease-bilateral".to_string()],
                governance_refs: vec!["gov-receipt-1".to_string()],
                signer_kernel_ids: vec!["kernel.org-a".to_string(), "kernel.org-b".to_string()],
            }),
        },
    )
    .expect("strict Chio treaty DSSE signs");
    let statement =
        verify_chio_bilateral_dsse_envelope(&envelope, &kp_a.public_key(), &kp_b.public_key())
            .expect("strict Chio treaty DSSE verifies");
    let treaty = statement
        .predicate
        .treaty_binding_ref
        .expect("strict treaty DSSE must carry treaty binding");
    assert_eq!(treaty.treaty_id, "treaty-buyer-vendor");
    assert_eq!(
        treaty.signer_kernel_ids,
        vec!["kernel.org-a", "kernel.org-b"]
    );
}

#[test]
fn strict_chio_signer_accepts_treaty_binding_without_governance_ref() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let mut extensions = strict_treaty_extensions(&receipt);
    extensions.governance_receipt_ref = None;
    extensions
        .treaty_binding_ref
        .as_mut()
        .expect("strict treaty extension carries binding")
        .governance_refs = Vec::new();

    let envelope = sign_chio_bilateral_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
        extensions,
    )
    .expect("lease-bound treaty DSSE signs without governance receipt material");
    let statement =
        verify_chio_bilateral_dsse_envelope(&envelope, &kp_a.public_key(), &kp_b.public_key())
            .expect("lease-bound treaty DSSE verifies");
    let treaty = statement
        .predicate
        .treaty_binding_ref
        .expect("strict treaty DSSE must carry treaty binding");
    assert_eq!(treaty.lease_refs, vec!["lease-bilateral".to_string()]);
    assert!(treaty.governance_refs.is_empty());
    assert!(statement.predicate.governance_receipt_ref.is_none());
}

#[test]
fn strict_chio_signer_rejects_treaty_request_hash_mismatch() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let err = sign_chio_bilateral_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
        BilateralPredicateExtensions {
            capability_lease_ref: Some(CapabilityLeaseRef {
                lease_id: "lease-bilateral".to_string(),
                issuer: "kernel.org-a".to_string(),
                expires_at_unix_ms: 1_734_000_060_000,
                scope_digest: None,
            }),
            policy_evaluation_summary: Some(PolicyEvaluationSummary {
                server_a_verdict: PolicyVerdict {
                    verdict: "allow".to_string(),
                    policy_id: "policy-a".to_string(),
                    policy_version: "v1".to_string(),
                    rationale_code: None,
                },
                server_b_verdict: PolicyVerdict {
                    verdict: "allow".to_string(),
                    policy_id: "policy-b".to_string(),
                    policy_version: "v1".to_string(),
                    rationale_code: None,
                },
                joint_disposition: Some("allow".to_string()),
            }),
            governance_receipt_ref: Some(GovernanceReceiptRef {
                receipt_id: "gov-receipt-1".to_string(),
                kernel_id: "kernel.org-b".to_string(),
                body_ref: chio_core_types::receipt::lineage::SignedBodyRef::from_hex(
                    &"dd".repeat(32),
                )
                .unwrap(),
            }),
            consistency_anchor: Some("anchor-live".to_string()),
            consistency_model: Some("totally-ordered".to_string()),
            cross_org_visibility: Some("treaty_only".to_string()),
            treaty_binding_ref: Some(TreatyBindingRef {
                treaty_id: "treaty-buyer-vendor".to_string(),
                treaty_scope_sha256: "1".repeat(64),
                ladder_intersection_sha256: "2".repeat(64),
                admission_report_sha256: "3".repeat(64),
                continuation_sha256: "4".repeat(64),
                lineage_bundle_sha256: "5".repeat(64),
                action_class_id: "workflow.destructive.vendor_call".to_string(),
                consistency_model: "totally-ordered".to_string(),
                request_sha256: "6".repeat(64),
                outcome_sha256: receipt.content_hash.clone(),
                local_receipt_sha256: "8".repeat(64),
                remote_receipt_sha256: receipt_canonical_digest_hex(&receipt).unwrap(),
                lease_refs: vec!["lease-bilateral".to_string()],
                governance_refs: vec!["gov-receipt-1".to_string()],
                signer_kernel_ids: vec!["kernel.org-a".to_string(), "kernel.org-b".to_string()],
            }),
        },
    )
    .expect_err("strict Chio signer must reject mismatched treaty request hash");
    assert!(err.to_string().contains("request_sha256"));
}

#[test]
fn strict_chio_signer_rejects_treaty_outcome_hash_mismatch() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let mut extensions = strict_treaty_extensions(&receipt);
    extensions
        .treaty_binding_ref
        .as_mut()
        .unwrap()
        .outcome_sha256 = "7".repeat(64);

    let err = sign_chio_bilateral_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
        extensions,
    )
    .expect_err("strict Chio signer must reject mismatched treaty outcome hash");
    assert!(err.to_string().contains("outcome_sha256"));
}

#[test]
fn strict_chio_signer_rejects_treaty_remote_receipt_hash_mismatch() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let mut extensions = strict_treaty_extensions(&receipt);
    extensions
        .treaty_binding_ref
        .as_mut()
        .unwrap()
        .remote_receipt_sha256 = "9".repeat(64);

    let err = sign_chio_bilateral_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
        extensions,
    )
    .expect_err("strict Chio signer must reject mismatched treaty receipt hash");
    assert!(err.to_string().contains("remote_receipt_sha256"));
}

#[test]
fn strict_chio_signer_rejects_treaty_runtime_ref_mismatch() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let err = sign_chio_bilateral_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
        BilateralPredicateExtensions {
            capability_lease_ref: Some(CapabilityLeaseRef {
                lease_id: "lease-bilateral".to_string(),
                issuer: "kernel.org-a".to_string(),
                expires_at_unix_ms: 1_734_000_060_000,
                scope_digest: None,
            }),
            policy_evaluation_summary: Some(PolicyEvaluationSummary {
                server_a_verdict: PolicyVerdict {
                    verdict: "allow".to_string(),
                    policy_id: "policy-a".to_string(),
                    policy_version: "v1".to_string(),
                    rationale_code: None,
                },
                server_b_verdict: PolicyVerdict {
                    verdict: "allow".to_string(),
                    policy_id: "policy-b".to_string(),
                    policy_version: "v1".to_string(),
                    rationale_code: None,
                },
                joint_disposition: Some("allow".to_string()),
            }),
            governance_receipt_ref: Some(GovernanceReceiptRef {
                receipt_id: "gov-receipt-1".to_string(),
                kernel_id: "kernel.org-b".to_string(),
                body_ref: chio_core_types::receipt::lineage::SignedBodyRef::from_hex(
                    &"dd".repeat(32),
                )
                .unwrap(),
            }),
            consistency_anchor: Some("anchor-live".to_string()),
            consistency_model: Some("totally-ordered".to_string()),
            cross_org_visibility: Some("treaty_only".to_string()),
            treaty_binding_ref: Some(TreatyBindingRef {
                treaty_id: "treaty-buyer-vendor".to_string(),
                treaty_scope_sha256: "1".repeat(64),
                ladder_intersection_sha256: "2".repeat(64),
                admission_report_sha256: "3".repeat(64),
                continuation_sha256: "4".repeat(64),
                lineage_bundle_sha256: "5".repeat(64),
                action_class_id: "workflow.destructive.vendor_call".to_string(),
                consistency_model: "totally-ordered".to_string(),
                request_sha256: receipt.action.parameter_hash.clone(),
                outcome_sha256: receipt.content_hash.clone(),
                local_receipt_sha256: "8".repeat(64),
                remote_receipt_sha256: receipt_canonical_digest_hex(&receipt).unwrap(),
                lease_refs: vec!["other-lease".to_string()],
                governance_refs: vec!["gov-receipt-1".to_string()],
                signer_kernel_ids: vec!["kernel.org-a".to_string(), "kernel.org-b".to_string()],
            }),
        },
    )
    .expect_err("strict Chio signer must reject mismatched treaty refs");
    assert!(err.to_string().contains("lease_refs"));
}

#[test]
fn strict_chio_signer_rejects_identical_signer_keys() {
    let kp = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let err = sign_chio_bilateral_dsse_envelope(
        &receipt,
        &dsse_signer(&kp),
        host_keys(&dsse_signer(&kp)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
        BilateralPredicateExtensions {
            capability_lease_ref: Some(CapabilityLeaseRef {
                lease_id: "lease-bilateral".to_string(),
                issuer: "kernel.org-a".to_string(),
                expires_at_unix_ms: 1_734_000_060_000,
                scope_digest: None,
            }),
            policy_evaluation_summary: Some(PolicyEvaluationSummary {
                server_a_verdict: PolicyVerdict {
                    verdict: "allow".to_string(),
                    policy_id: "policy-a".to_string(),
                    policy_version: "v1".to_string(),
                    rationale_code: None,
                },
                server_b_verdict: PolicyVerdict {
                    verdict: "allow".to_string(),
                    policy_id: "policy-b".to_string(),
                    policy_version: "v1".to_string(),
                    rationale_code: None,
                },
                joint_disposition: Some("allow".to_string()),
            }),
            governance_receipt_ref: None,
            consistency_anchor: None,
            consistency_model: None,
            cross_org_visibility: None,
            treaty_binding_ref: None,
        },
    )
    .expect_err("strict Chio DSSE needs two independent signer keys");
    emit_threat_matrix_code(err.code());
    assert_eq!(err.code(), "signer.independence_required");
    assert!(err.to_string().contains("independent"));
}

#[test]
fn strict_chio_verifier_rejects_duplicate_signature_keyids() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let mut envelope = sign_chio_bilateral_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
        BilateralPredicateExtensions {
            capability_lease_ref: Some(CapabilityLeaseRef {
                lease_id: "lease-bilateral".to_string(),
                issuer: "kernel.org-a".to_string(),
                expires_at_unix_ms: 1_734_000_060_000,
                scope_digest: None,
            }),
            policy_evaluation_summary: Some(PolicyEvaluationSummary {
                server_a_verdict: PolicyVerdict {
                    verdict: "allow".to_string(),
                    policy_id: "policy-a".to_string(),
                    policy_version: "v1".to_string(),
                    rationale_code: None,
                },
                server_b_verdict: PolicyVerdict {
                    verdict: "allow".to_string(),
                    policy_id: "policy-b".to_string(),
                    policy_version: "v1".to_string(),
                    rationale_code: None,
                },
                joint_disposition: Some("allow".to_string()),
            }),
            governance_receipt_ref: None,
            consistency_anchor: None,
            consistency_model: None,
            cross_org_visibility: None,
            treaty_binding_ref: None,
        },
    )
    .unwrap();
    envelope.signatures[1].keyid = envelope.signatures[0].keyid;

    let err =
        verify_chio_bilateral_dsse_envelope(&envelope, &kp_a.public_key(), &kp_b.public_key())
            .expect_err("strict Chio rejects duplicate signature key IDs");
    emit_threat_matrix_code(err.code());
    assert_eq!(err.code(), "dsse.malformed");
    assert!(err.to_string().contains("duplicate signature keyid"));
}

#[test]
fn round_trip_preserves_pae_bytes() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let envelope = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .unwrap();
    let pae_a = envelope.pae_bytes().unwrap();
    // Re-decode and re-derive: the bytes are stable.
    let (_stmt, bytes) = envelope.decode_statement().unwrap();
    let pae_b = pae(&envelope.payload_type, &bytes);
    assert_eq!(pae_a, pae_b);
}

#[test]
fn payload_decode_failures_report_the_protocol_stage() {
    let invalid_base64 = DsseEnvelope {
        payload_type: PAYLOAD_TYPE_IN_TOTO.to_string(),
        payload: "%%%".to_string(),
        signatures: Vec::new(),
    };
    let error = invalid_base64
        .decode_statement()
        .expect_err("invalid payload base64 must fail");
    assert_eq!(error.code(), "dsse.malformed");

    let invalid_statement = DsseEnvelope {
        payload_type: PAYLOAD_TYPE_IN_TOTO.to_string(),
        payload: BASE64_STANDARD.encode(b"{"),
        signatures: Vec::new(),
    };
    let error = invalid_statement
        .decode_statement()
        .expect_err("malformed statement JSON must fail");
    assert_eq!(error.code(), "statement.malformed");
}

#[test]
fn payload_size_limit_applies_before_base64_decode_and_pae_allocation() {
    let envelope = DsseEnvelope {
        payload_type: PAYLOAD_TYPE_IN_TOTO.into(),
        payload: "%".repeat((4_usize * 1024 * 1024).div_ceil(3) * 4 + 1),
        signatures: Vec::new(),
    };
    for error in [
        envelope.decode_statement().unwrap_err(),
        envelope.pae_bytes().unwrap_err(),
    ] {
        assert_eq!(error.code(), "dsse.malformed");
        assert!(
            matches!(error, BilateralCoSigningError::CanonicalJson(message) if message == "dsse.malformed: payload exceeds size limit")
        );
    }
}

#[test]
fn keyid_binds_the_suite_kind_and_raw_passport_public_key() {
    let key = Keypair::generate().public_key();
    let mut digest = Sha256::new();
    digest.update(b"chio.key-id.v1\0pk1\0");
    digest.update(key.as_bytes());
    assert_eq!(key.id().to_hex(), hex::encode(digest.finalize()));
    assert_ne!(key.id().to_hex(), sha256_hex(key.as_bytes()));
    assert_ne!(key.id().to_hex(), sha256_hex(key.to_text().as_bytes()));
}

#[test]
fn signer_rejects_empty_schema_required_identifiers() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();

    let mut empty_receipt_id = sample_receipt(receipt_key());
    empty_receipt_id.id.clear();
    let err = sign_dsse_envelope(
        &empty_receipt_id,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .expect_err("empty receipt id must not sign");
    assert!(err.to_string().contains("invocation_id must be non-empty"));

    let mut empty_tool = sample_receipt(receipt_key());
    empty_tool.tool_name.clear();
    let err = sign_dsse_envelope(
        &empty_tool,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "",
        1_734_000_000_000,
    )
    .expect_err("empty tool name must not sign");
    assert!(err.to_string().contains("tool_name must be non-empty"));

    let receipt = sample_receipt(receipt_key());
    let err = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .expect_err("empty org-a kernel id must not sign");
    assert!(err
        .to_string()
        .contains("tool_server_a.kernel_id must be non-empty"));

    let err = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "",
        "file_read",
        1_734_000_000_000,
    )
    .expect_err("empty org-b kernel id must not sign");
    assert!(err
        .to_string()
        .contains("tool_server_b.kernel_id must be non-empty"));
}

#[test]
fn tampered_payload_fails_verification() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let mut envelope = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .unwrap();
    envelope.payload.push('A'); // breaks base64 + PAE preimage
    let result = verify_dsse_envelope(
        &envelope,
        &kp_a.public_key(),
        &kp_b.public_key(),
        &receipt_key().public_key(),
    );
    assert!(result.is_err());
}

#[test]
fn mismatched_payload_type_fails_verification() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let mut envelope = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .unwrap();
    envelope.payload_type = "application/json".to_string();
    let err = verify_dsse_envelope(
        &envelope,
        &kp_a.public_key(),
        &kp_b.public_key(),
        &receipt_key().public_key(),
    )
    .expect_err("unsupported DSSE payload type must fail");
    emit_threat_matrix_code(err.code());
    assert_eq!(err.code(), "dsse.malformed");
    assert!(err.to_string().contains("dsse.malformed"));
}

#[test]
fn verifier_rejects_missing_signature() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let mut envelope = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .unwrap();
    envelope.signatures.pop();

    let err = verify_dsse_envelope(
        &envelope,
        &kp_a.public_key(),
        &kp_b.public_key(),
        &receipt_key().public_key(),
    )
    .expect_err("bilateral DSSE with one signature must fail");
    emit_threat_matrix_code(err.code());
    assert_eq!(err.code(), "dsse.malformed");
    assert!(err.to_string().contains("expected exactly 2 signatures"));
}

#[test]
fn verifier_rejects_wrong_predicate_type_even_if_resigned() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let mut envelope = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .unwrap();
    let (mut statement, _) = envelope.decode_statement().unwrap();
    statement.predicate_type = "https://attacker.invalid/predicate/v1".to_string();
    let statement_bytes = statement.canonical_bytes().unwrap();
    resign_payload(&mut envelope, &kp_a, &kp_b, &statement_bytes);

    let err = verify_dsse_envelope(
        &envelope,
        &kp_a.public_key(),
        &kp_b.public_key(),
        &receipt_key().public_key(),
    )
    .expect_err("unexpected predicate type must fail");
    emit_threat_matrix_code(err.code());
    assert_eq!(err.code(), "predicate.type_unrecognised");
    assert!(err.to_string().contains("predicate.type_unrecognised"));
}

#[test]
fn verifier_accepts_reversed_signature_order_by_keyid() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let mut envelope = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .unwrap();
    envelope.signatures.swap(0, 1);
    verify_dsse_envelope(
        &envelope,
        &kp_a.public_key(),
        &kp_b.public_key(),
        &receipt_key().public_key(),
    )
    .expect("signature array order is not security-relevant");
}

#[test]
fn verifier_rejects_noncanonical_statement_payload_even_if_resigned() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let mut envelope = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .unwrap();
    let (statement, _) = envelope.decode_statement().unwrap();
    let noncanonical = serde_json::to_vec_pretty(&statement).unwrap();
    resign_payload(&mut envelope, &kp_a, &kp_b, &noncanonical);

    let err = verify_dsse_envelope(
        &envelope,
        &kp_a.public_key(),
        &kp_b.public_key(),
        &receipt_key().public_key(),
    )
    .expect_err("non-canonical payload bytes must be rejected");
    emit_threat_matrix_code(err.code());
    assert_eq!(err.code(), "statement.malformed");
    assert!(err.to_string().contains("not canonical JSON"));
}

#[test]
fn verifier_rejects_invalid_embedded_receipt_signature_even_if_dsse_resigned() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let mut envelope = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .unwrap();
    let (mut statement, _) = envelope.decode_statement().unwrap();
    let mut embedded: ChioReceipt =
        serde_json::from_str(statement.predicate.receipt_canonical_json.as_ref().unwrap()).unwrap();
    embedded.content_hash = sha256_hex(b"tampered-content");
    statement.predicate.receipt_canonical_json =
        Some(String::from_utf8(canonical_json_bytes(&embedded).unwrap()).unwrap());
    let bytes = statement.canonical_bytes().unwrap();
    resign_payload(&mut envelope, &kp_a, &kp_b, &bytes);

    let err = verify_dsse_envelope(
        &envelope,
        &kp_a.public_key(),
        &kp_b.public_key(),
        &receipt_key().public_key(),
    )
    .expect_err("embedded receipt signature must be checked");
    assert_eq!(err, BilateralCoSigningError::ReceiptMismatch);
}

#[test]
fn verifier_rejects_embedded_receipt_not_signed_by_tool_host() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let rogue_kp = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let rogue_receipt = sample_receipt(&rogue_kp);
    let mut envelope = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .unwrap();
    let (mut statement, _) = envelope.decode_statement().unwrap();
    statement.predicate.invocation_id = rogue_receipt.id.clone();
    statement.subject[0].name = receipt_subject_name(&rogue_receipt.id);
    statement.predicate.receipt_canonical_json =
        Some(String::from_utf8(canonical_json_bytes(&rogue_receipt).unwrap()).unwrap());
    statement.subject[0].digest.sha256 = receipt_body_digest_hex(&rogue_receipt).unwrap();
    let bytes = statement.canonical_bytes().unwrap();
    resign_payload(&mut envelope, &kp_a, &kp_b, &bytes);

    let err = verify_dsse_envelope(
        &envelope,
        &kp_a.public_key(),
        &kp_b.public_key(),
        &receipt_key().public_key(),
    )
    .expect_err("embedded receipt signer must equal Org B Receipt pin");
    assert_eq!(err, BilateralCoSigningError::OrgBSignatureInvalid);
}

#[test]
fn verifier_rejects_ordered_or_quorum_consistency_claims_without_anchor_metadata() {
    for unsupported in ["totally-ordered", "quorum-required"] {
        let kp_a = Keypair::generate();
        let kp_b = Keypair::generate();
        let receipt = sample_receipt(receipt_key());
        let mut envelope = sign_dsse_envelope(
            &receipt,
            &dsse_signer(&kp_a),
            host_keys(&dsse_signer(&kp_b)),
            "kernel.org-a",
            "kernel.org-b",
            "file_read",
            1_734_000_000_000,
        )
        .unwrap();
        let (mut statement, _) = envelope.decode_statement().unwrap();
        statement.predicate.consistency_model = unsupported.to_string();
        let bytes = statement.canonical_bytes().unwrap();
        resign_payload(&mut envelope, &kp_a, &kp_b, &bytes);

        let err = verify_dsse_envelope(
            &envelope,
            &kp_a.public_key(),
            &kp_b.public_key(),
            &receipt_key().public_key(),
        )
        .expect_err("signature-slice profile cannot verify ordered/quorum claims");
        assert!(err.to_string().contains(&format!(
            "consistency_model \"{unsupported}\" is not supported"
        )));
    }
}

#[test]
fn signer_rejects_tool_name_that_does_not_match_receipt() {
    let kp_a = Keypair::generate();
    let kp_b = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let err = sign_dsse_envelope(
        &receipt,
        &dsse_signer(&kp_a),
        host_keys(&dsse_signer(&kp_b)),
        "kernel.org-a",
        "kernel.org-b",
        "file_write",
        1_734_000_000_000,
    )
    .expect_err("producer must bind predicate.tool_name to receipt.tool_name");
    assert_eq!(err, BilateralCoSigningError::ReceiptMismatch);
}

fn policy_evaluation_summary_with_verdict(verdict: &str) -> PolicyEvaluationSummary {
    PolicyEvaluationSummary {
        server_a_verdict: PolicyVerdict {
            verdict: verdict.to_string(),
            policy_id: "policy-a".to_string(),
            policy_version: "v1".to_string(),
            rationale_code: None,
        },
        server_b_verdict: PolicyVerdict {
            verdict: verdict.to_string(),
            policy_id: "policy-b".to_string(),
            policy_version: "v1".to_string(),
            rationale_code: None,
        },
        joint_disposition: Some(verdict.to_string()),
    }
}

#[test]
fn require_policy_evaluation_allow_admission_accepts_unanimous_allow() {
    let summary = policy_evaluation_summary_with_verdict("allow");
    require_policy_evaluation_allow_admission(&summary).unwrap();
}

#[test]
fn require_policy_evaluation_allow_admission_rejects_deny() {
    let summary = policy_evaluation_summary_with_verdict("deny");
    let err = require_policy_evaluation_allow_admission(&summary)
        .expect_err("admission must require allow verdict");
    assert!(matches!(err, BilateralCoSigningError::CanonicalJson(_)));
    assert!(err
        .to_string()
        .contains("policy_evaluation_summary requires allow verdict for admission"));
}

#[test]
fn require_policy_evaluation_allow_admission_propagates_summary_validation() {
    let mut summary = policy_evaluation_summary_with_verdict("allow");
    summary.server_b_verdict.verdict = "deny".to_string();
    let err = require_policy_evaluation_allow_admission(&summary)
        .expect_err("mismatched server verdicts must fail before admission");
    assert!(matches!(err, BilateralCoSigningError::CanonicalJson(_)));
    assert!(err.to_string().contains("server_a=allow server_b=deny"));
}

#[test]
fn validate_policy_evaluation_summary_rejects_unsupported_verdict() {
    let mut summary = policy_evaluation_summary_with_verdict("allow");
    summary.server_a_verdict.verdict = "abstain".to_string();
    summary.server_b_verdict.verdict = "abstain".to_string();
    summary.joint_disposition = Some("abstain".to_string());
    let err = validate_policy_evaluation_summary(&summary)
        .expect_err("admission summaries must reject unknown verdict strings");
    assert!(matches!(err, BilateralCoSigningError::CanonicalJson(_)));
    assert!(err.to_string().contains("unsupported verdict"));
}

fn resign_payload(
    envelope: &mut DsseEnvelope,
    kp_a: &Keypair,
    kp_b: &Keypair,
    statement_bytes: &[u8],
) {
    envelope.payload = BASE64_STANDARD.encode(statement_bytes);
    let pae_bytes = pae(PAYLOAD_TYPE_IN_TOTO, statement_bytes);
    let sig_a =
        crate::bilateral::sign_pae(&dsse_signer(kp_a), &kp_a.public_key(), &pae_bytes).unwrap();
    let sig_b =
        crate::bilateral::sign_pae(&dsse_signer(kp_b), &kp_b.public_key(), &pae_bytes).unwrap();
    envelope.signatures[0].sig = BASE64_STANDARD.encode(sig_a.as_bytes());
    envelope.signatures[1].sig = BASE64_STANDARD.encode(sig_b.as_bytes());
}

fn signed_slice(origin: &Keypair, host: &Keypair) -> DsseEnvelope {
    sign_dsse_envelope(
        &sample_receipt(receipt_key()),
        &dsse_signer(origin),
        host_keys(&dsse_signer(host)),
        "kernel.org-a",
        "kernel.org-b",
        "file_read",
        1_734_000_000_000,
    )
    .unwrap()
}

#[test]
fn bilateral_dsse_statement_signed_by_the_kernel_receipt_key_is_refused() {
    let origin = Keypair::generate();
    let host = Keypair::generate();
    let receipt_pin = receipt_key().public_key();
    let mut envelope = signed_slice(&origin, &host);
    let mut statement = verify_dsse_envelope(
        &envelope,
        &origin.public_key(),
        &host.public_key(),
        &receipt_pin,
    )
    .unwrap();

    // Give both signatures, both key IDs and the signed fingerprint the same
    // substituted host identity. The independent Receipt pin still forbids it.
    statement.predicate.tool_server_b.passport_key_fingerprint = receipt_pin.id();
    envelope.signatures[1].keyid = receipt_pin.id();
    let bytes = statement.canonical_bytes().unwrap();
    resign_payload(&mut envelope, &origin, receipt_key(), &bytes);
    let sig = Signature::from_bytes(&BASE64_STANDARD.decode(&envelope.signatures[1].sig).unwrap())
        .unwrap();
    verify_exempt(
        &receipt_pin,
        ExemptFormat::DssePae,
        &envelope.pae_bytes().unwrap(),
        &sig,
    )
    .unwrap();

    let err = verify_dsse_envelope(&envelope, &origin.public_key(), &receipt_pin, &receipt_pin)
        .unwrap_err();
    assert_eq!(err.code(), "signer.independence_required");
    assert_eq!(
        verify_dsse_envelope(
            &envelope,
            &origin.public_key(),
            &host.public_key(),
            &receipt_pin,
        )
        .unwrap_err(),
        BilateralCoSigningError::OrgBSignatureInvalid
    );
}

#[test]
fn receipt_role_key_cannot_sign_the_bilateral_dsse_statement() {
    let origin = Keypair::generate();
    let host = Keypair::generate();
    let receipt = sample_receipt(receipt_key());
    let sign = |a: &RoleSigner, b: &RoleSigner| {
        sign_dsse_envelope(
            &receipt,
            a,
            host_keys(b),
            "kernel.org-a",
            "kernel.org-b",
            "file_read",
            1_734_000_000_000,
        )
    };
    let a = dsse_signer(&origin);
    let b = dsse_signer(&host);
    sign(&a, &b).unwrap();
    for err in [
        sign(&receipt_signer(&origin), &b).unwrap_err(),
        sign(&a, &receipt_signer(&host)).unwrap_err(),
        crate::bilateral::InProcessCoSigner::new(
            "kernel.org-a",
            receipt_signer(&origin),
            host.public_key(),
            receipt_key().public_key(),
        )
        .unwrap_err(),
    ] {
        assert_eq!(
            err,
            BilateralCoSigningError::PeerRejected(
                "bilateral signing requires ExemptDsse".to_string()
            )
        );
    }
    // Even a correctly labelled signer cannot reuse a Receipt identity.
    for err in [
        sign(&dsse_signer(receipt_key()), &b).unwrap_err(),
        sign(&a, &dsse_signer(receipt_key())).unwrap_err(),
    ] {
        assert_eq!(err.code(), "signer.independence_required");
    }
}

#[test]
fn bilateral_rejects_signing_algorithm_fields_even_on_resigned_statements() {
    let a = Keypair::generate();
    let b = Keypair::generate();
    let mut envelope = signed_slice(&a, &b);
    let (statement, _) = envelope.decode_statement().unwrap();
    let cosigner = crate::bilateral::InProcessCoSigner::new(
        "kernel.org-a",
        dsse_signer(&a),
        b.public_key(),
        receipt_key().public_key(),
    )
    .unwrap();
    for name in ["tool_server_a", "tool_server_b"] {
        let mut payload = serde_json::to_value(&statement).unwrap();
        payload["predicate"][name]["alg"] = serde_json::json!("ML-DSA-87");
        let bytes = canonical_json_bytes(&payload).unwrap();
        resign_payload(&mut envelope, &a, &b, &bytes);
        let err = verify_dsse_envelope(
            &envelope,
            &a.public_key(),
            &b.public_key(),
            &receipt_key().public_key(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "statement.malformed");
        let request = DsseCoSigningRequest::new(
            "kernel.org-a".to_string(),
            "kernel.org-b".to_string(),
            pae(PAYLOAD_TYPE_IN_TOTO, &bytes),
            Signature::from_bytes(&BASE64_STANDARD.decode(&envelope.signatures[1].sig).unwrap())
                .unwrap(),
        );
        assert_eq!(
            cosigner
                .request_dsse_cosignature(&request)
                .unwrap_err()
                .code(),
            "dsse.malformed"
        );
    }
}

#[test]
fn bilateral_dsse_requires_padded_base64_of_the_exact_suite_signature() {
    let origin = Keypair::generate();
    let host = Keypair::generate();
    let mut envelope = signed_slice(&origin, &host);
    let valid = BASE64_STANDARD.decode(&envelope.signatures[0].sig).unwrap();
    assert_eq!(valid.len(), SIGNATURE_LEN);
    assert_eq!(BASE64_STANDARD.encode(&valid), envelope.signatures[0].sig);
    for invalid in [
        BASE64_STANDARD.encode([0; 64]),
        BASE64_STANDARD.encode(vec![0; SIGNATURE_LEN - 1]),
        BASE64_STANDARD.encode(vec![0; SIGNATURE_LEN + 1]),
        envelope.signatures[0].sig.trim_end_matches('=').to_string(),
        Signature::from_bytes(&valid).unwrap().to_text(),
    ] {
        envelope.signatures[0].sig = invalid;
        let err = verify_dsse_envelope(
            &envelope,
            &origin.public_key(),
            &host.public_key(),
            &receipt_key().public_key(),
        )
        .unwrap_err();
        assert_eq!(err, BilateralCoSigningError::OrgASignatureInvalid);
    }
}

#[test]
fn bilateral_origin_refuses_a_mismatched_receipt_pin_and_tampered_request_labels() {
    let a = Keypair::generate();
    let b = Keypair::generate();
    let envelope = signed_slice(&a, &b);
    let mut request = DsseCoSigningRequest::new(
        "kernel.org-a".to_string(),
        "kernel.org-b".to_string(),
        envelope.pae_bytes().unwrap(),
        Signature::from_bytes(&BASE64_STANDARD.decode(&envelope.signatures[1].sig).unwrap())
            .unwrap(),
    );
    let cosigner = |receipt: PublicKey| {
        crate::bilateral::InProcessCoSigner::new(
            "kernel.org-a",
            dsse_signer(&a),
            b.public_key(),
            receipt,
        )
        .unwrap()
    };
    let origin = cosigner(receipt_key().public_key());
    origin.request_dsse_cosignature(&request).unwrap();
    assert_eq!(
        cosigner(Keypair::generate().public_key())
            .request_dsse_cosignature(&request)
            .unwrap_err(),
        BilateralCoSigningError::OrgBSignatureInvalid
    );
    request.org_b_kernel_id = "kernel.org-other".to_string();
    assert_eq!(
        origin.request_dsse_cosignature(&request).unwrap_err(),
        BilateralCoSigningError::OrgBSignatureInvalid
    );
}

#[test]
fn bilateral_refuses_changed_identity_and_wrong_bytes_from_a_role_signer() {
    use chio_core_types::crypto::{Signer, SigningMessage, SigningOutcome};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct SignerDouble {
        original: Keypair,
        replacement: Keypair,
        rotate: bool,
        calls: AtomicUsize,
    }

    impl Signer for SignerDouble {
        fn public_key(&self) -> chio_core_types::Result<PublicKey> {
            if self.rotate && self.calls.load(Ordering::SeqCst) != 0 {
                Ok(self.replacement.public_key())
            } else {
                Ok(self.original.public_key())
            }
        }

        fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.rotate {
                return self.replacement.sign(message);
            }
            let different = pae(PAYLOAD_TYPE_IN_TOTO, b"another statement");
            self.original
                .sign(SigningMessage::exempt(ExemptFormat::DssePae, &different)?)
        }
    }

    let a = dsse_signer(&Keypair::generate());
    let receipt = sample_receipt(receipt_key());
    for rotate in [false, true] {
        let inner = Arc::new(SignerDouble {
            original: Keypair::generate(),
            replacement: Keypair::generate(),
            rotate,
            calls: AtomicUsize::new(0),
        });
        let sign = |role| {
            sign_dsse_envelope(
                &receipt,
                &a,
                host_keys(&RoleSigner::new(role, inner.clone())),
                "kernel.org-a",
                "kernel.org-b",
                "file_read",
                1_734_000_000_000,
            )
        };
        assert!(sign(AuthorityRole::Receipt).is_err());
        assert_eq!(inner.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            sign(AuthorityRole::ExemptDsse).unwrap_err(),
            BilateralCoSigningError::PeerRejected("invalid DSSE signer outcome".to_string())
        );
        assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
    }
}
