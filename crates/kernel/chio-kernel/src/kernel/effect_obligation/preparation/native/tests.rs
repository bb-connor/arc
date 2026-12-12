//! Structural comparison only. No permit, signing or authorization is exercised.
use super::{ChioReceiptBody, Decision, DischargeBinding};
use crate::admission_operation::{AdmissionIdentifier, AuthenticatedRequestNamespace};
use chio_core_types::crypto::KeyId;
use chio_core_types::receipt::decision::ToolCallAction;
use chio_core_types::receipt::kinds::{
    BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core_types::sha256_hex;
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn namespace(tenant: &str) -> TestResult<String> {
    let coordinator = AdmissionIdentifier::try_new("coordinator_authority_id", "native-test")?;
    Ok(
        AuthenticatedRequestNamespace::from_authentication_context(coordinator, tenant)?
            .digest()
            .as_str()
            .to_owned(),
    )
}

// Freeze independent evaluation inputs before constructing any candidate.
fn ordinary() -> TestResult<(DischargeBinding, ChioReceiptBody)> {
    let binding = DischargeBinding {
        evaluation_id: "01927bba-7ca2-7543-83de-0622147d99b0".into(),
        namespace: namespace("tenant-a")?,
        request_id: "request-a".into(),
        operation_id: None,
        capability_id: "cap-a".into(),
        server_id: "documents".into(),
        tool_name: "read".into(),
        policy_hash: sha256_hex(b"policy-a"),
        parameter_hash: ToolCallAction::from_parameters(json!({"page":3}))?.parameter_hash,
        grant_index: 1,
    };
    let body = ChioReceiptBody {
        id: "rcpt-a".into(),
        timestamp: 1_728_000_000,
        capability_id: "cap-a".into(),
        tool_server: "documents".into(),
        tool_name: "read".into(),
        action: ToolCallAction::from_parameters(json!({"page":3}))?,
        decision: Some(Decision::Allow),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: sha256_hex(b"page three"),
        policy_hash: sha256_hex(b"policy-a"),
        evidence: Vec::new(),
        metadata: Some(json!({
            "receipt_context": {
                "request_id":"request-a",
                "evaluation_id":"01927bba-7ca2-7543-83de-0622147d99b0",
                "request_namespace_digest":namespace("tenant-a")?
            },
            "attribution":{
                "grant_index":1,
                "delegation_depth":0,
                "subject_key": KeyId::from_bytes([2; 32]).to_hex(),
                "issuer_key": KeyId::from_bytes([0xab; 32]).to_hex()
            },
            "custom":{"retained":true}
        })),
        trust_level: TrustLevel::Mediated,
        tenant_id: Some("tenant-a".into()),
        // Opaque body fields only. The matcher cannot authenticate these IDs.
        signer: KeyId::from_bytes([1; 32]),
        subject: Some(KeyId::from_bytes([2; 32])),
    };
    assert!(binding.matches_unsigned_allow(&body));
    Ok((binding, body))
}

#[test]
fn unsigned_allow_requires_exact_context_and_grant_paths() -> TestResult {
    let (binding, mut body) = ordinary()?;
    let original = body.metadata.take().ok_or("missing candidate metadata")?;
    assert!(!binding.matches_unsigned_allow(&body));
    let mut reject = |metadata: Value| {
        body.metadata = Some(metadata);
        assert!(
            !binding.matches_unsigned_allow(&body),
            "{:?}",
            body.metadata
        );
    };
    for block in ["receipt_context", "attribution"] {
        let mut missing = original.clone();
        missing
            .as_object_mut()
            .ok_or("metadata")?
            .remove(block)
            .ok_or("block")?;
        reject(missing);
        for invalid in [Value::Null, json!([]), json!("wrong")] {
            let mut changed = original.clone();
            changed[block] = invalid;
            reject(changed);
        }
    }
    for (block, field) in [
        ("receipt_context", "request_id"),
        ("receipt_context", "evaluation_id"),
        ("receipt_context", "request_namespace_digest"),
        ("attribution", "grant_index"),
    ] {
        let mut missing = original.clone();
        let value = missing[block]
            .as_object_mut()
            .ok_or("block")?
            .remove(field)
            .ok_or("field")?;
        reject(missing.clone());
        missing[field] = value;
        reject(missing);
        for invalid in [Value::Null, json!(false), json!(0), json!("1")] {
            let mut changed = original.clone();
            changed[block][field] = invalid;
            reject(changed);
        }
    }
    let mut swapped = original.clone();
    swapped["receipt_context"]["request_id"] = json!(binding.evaluation_id);
    swapped["receipt_context"]["evaluation_id"] = json!(binding.request_id);
    reject(swapped);
    for (field, value) in [
        ("request_id", "request-b".to_owned()),
        (
            "evaluation_id",
            "01927bba-7ca2-7543-83de-0622147d99b1".to_owned(),
        ),
        ("request_namespace_digest", namespace("tenant-b")?),
        ("request_namespace_digest", "a".repeat(63)),
        ("request_namespace_digest", "a".repeat(65)),
        ("request_namespace_digest", "g".repeat(64)),
        (
            "request_namespace_digest",
            format!(" {}", binding.namespace),
        ),
        (
            "request_namespace_digest",
            binding.namespace.to_ascii_uppercase(),
        ),
    ] {
        let mut changed = original.clone();
        changed["receipt_context"][field] = json!(value);
        reject(changed);
    }
    for index in [json!(-1), json!(1.5), json!(2), json!(4294967297_u64)] {
        let mut changed = original.clone();
        changed["attribution"]["grant_index"] = index;
        reject(changed);
    }
    Ok(())
}

#[test]
fn unsigned_allow_requires_selected_grant_in_u32_range() -> TestResult {
    let (mut binding, mut body) = ordinary()?;
    for index in [0, u32::MAX] {
        binding.grant_index = usize::try_from(index)?;
        body.metadata.as_mut().ok_or("metadata")?["attribution"]["grant_index"] = json!(index);
        assert!(binding.matches_unsigned_allow(&body));
    }
    if let Ok(overflow) = usize::try_from(u64::from(u32::MAX) + 1) {
        binding.grant_index = overflow;
        body.metadata.as_mut().ok_or("metadata")?["attribution"]["grant_index"] = json!(overflow);
        assert!(!binding.matches_unsigned_allow(&body));
    }
    Ok(())
}

#[test]
fn unsigned_allow_excludes_durable_and_protocol_evidence_even_null() -> TestResult {
    let (mut binding, body) = ordinary()?;
    for field in ["admission_operation", "protocol_admission"] {
        for value in [
            Value::Null,
            json!(false),
            json!({}),
            json!({"operation_id":"operation-a"}),
        ] {
            let mut changed = body.clone();
            changed.metadata.as_mut().ok_or("metadata")?[field] = value;
            assert!(!binding.matches_unsigned_allow(&changed), "{field}");
        }
    }
    binding.operation_id = Some("operation-a".into());
    assert!(!binding.matches_unsigned_allow(&body));
    Ok(())
}

#[test]
fn unsigned_allow_requires_mediated_allow_and_subject_presence() -> TestResult {
    let (binding, body) = ordinary()?;
    for decision in [
        None,
        Some(Decision::Deny {
            reason: "blocked".into(),
            guard: "policy".into(),
        }),
        Some(Decision::Cancelled {
            reason: "cancelled".into(),
        }),
        Some(Decision::Incomplete {
            reason: "interrupted".into(),
        }),
    ] {
        let mut changed = body.clone();
        changed.decision = decision;
        assert!(!binding.matches_unsigned_allow(&changed));
    }
    for kind in [
        ReceiptKind::AdvisoryEvaluation,
        ReceiptKind::TraceObservation,
    ] {
        let mut changed = body.clone();
        changed.receipt_kind = kind;
        assert!(!binding.matches_unsigned_allow(&changed));
    }
    let mut missing = body;
    missing.subject = None;
    assert!(!binding.matches_unsigned_allow(&missing));
    Ok(())
}

#[test]
fn unsigned_allow_binds_target_policy_and_original_parameters() -> TestResult {
    let (binding, body) = ordinary()?;
    for candidate in [
        ChioReceiptBody {
            capability_id: "cap-b".into(),
            ..body.clone()
        },
        ChioReceiptBody {
            tool_server: "other".into(),
            ..body.clone()
        },
        ChioReceiptBody {
            tool_name: "write".into(),
            ..body.clone()
        },
        ChioReceiptBody {
            policy_hash: sha256_hex(b"policy-b"),
            ..body.clone()
        },
    ] {
        assert!(!binding.matches_unsigned_allow(&candidate));
    }
    let mut changed = body;
    changed.action.parameters = json!({"page":4});
    assert_eq!(changed.action.parameter_hash, binding.parameter_hash);
    assert!(!changed.action.verify_hash()?);
    assert!(!binding.matches_unsigned_allow(&changed));
    changed.action = ToolCallAction::from_parameters(json!({"page":4}))?;
    assert!(changed.action.verify_hash()?);
    assert_ne!(changed.action.parameter_hash, binding.parameter_hash);
    assert!(!binding.matches_unsigned_allow(&changed));
    Ok(())
}

#[test]
fn unsigned_allow_requires_canonical_attribution_and_consistent_financial_index() -> TestResult {
    let (binding, mut body) = ordinary()?;
    let base = body.metadata.take().ok_or("metadata")?;
    let mut check = |value: Value, expected: bool| {
        body.metadata = Some(value);
        assert_eq!(binding.matches_unsigned_allow(&body), expected);
    };
    for (field, value) in [
        ("subject_key", json!("03".repeat(32))),
        ("subject_key", Value::Null),
        ("issuer_key", json!("AB".repeat(32))),
        ("issuer_key", json!("ab".repeat(31))),
        ("issuer_key", json!("z".repeat(64))),
        ("delegation_depth", json!(4294967296_u64)),
        ("delegation_depth", json!(-1)),
        ("delegation_depth", json!("0")),
        ("enterprise_principal_id", json!("unsupported")),
    ] {
        let mut metadata = base.clone();
        metadata["attribution"][field] = value;
        check(metadata, false);
    }
    for key in ["issuer_key", "subject_key", "delegation_depth"] {
        let mut metadata = base.clone();
        metadata["attribution"]
            .as_object_mut()
            .ok_or("attribution")?
            .remove(key)
            .ok_or("missing field")?;
        check(metadata, false);
    }
    let charge = crate::kernel::evaluation::receipt_permit::fresh_charge(
        KeyId::from_bytes([0xab; 32]),
        1,
        0,
    );
    for (field, replacement) in [
        ("root_budget_holder", json!("cd".repeat(32))),
        ("delegation_depth", json!(1)),
        ("grant_index", json!(0)),
        ("currency", json!("usd")),
        ("currency", json!("USDD")),
    ] {
        let mut candidate = base.clone();
        candidate["financial"] = charge.clone();
        candidate["financial"][field] = replacement;
        check(candidate, false);
    }
    for (value, expected) in [
        (charge, true),
        (json!({"grant_index":1}), false),
        (json!({"grant_index":0}), false),
        (json!({"grant_index":"1"}), false),
        (json!({}), false),
        (Value::Null, false),
    ] {
        let mut metadata = base.clone();
        metadata["financial"] = value;
        check(metadata, expected);
    }
    Ok(())
}
