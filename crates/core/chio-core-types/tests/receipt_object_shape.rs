//! Receipt records are JSON objects. Arrays remain valid inside caller data.

use std::{any::type_name, sync::Arc};

use chio_core_types::canonical::{UntrustedJsonError, UntrustedJsonText};
use chio_core_types::receipt::{
    body::{ChioReceipt, ChioReceiptBody, ChioReceiptIdInput},
    decision::{Decision, ToolCallAction},
    kinds::{
        BoundaryClass, ObservationOutcome, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
    },
    metadata::{ActorRef, GuardEvidence},
    signing::ChioReceiptSigningBody,
};
use chio_core_types::{sha256_hex, AuthorityRole, Keypair, RoleSigner};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn signed_receipt() -> TestResult<ChioReceipt> {
    let receipt = signed_fixture(|_| {})?;
    assert_eq!(receipt.metadata, Some(json!(["trace", 1])));
    Ok(receipt)
}

fn signed_fixture(configure: impl FnOnce(&mut ChioReceiptBody)) -> TestResult<ChioReceipt> {
    let key = Keypair::from_seed(&[71; 32]);
    let pin = key.public_key();
    let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(key));
    let mut body = ChioReceiptBody {
        // No caller nonce, so signing preserves the supplied metadata verbatim.
        id: String::new(),
        timestamp: 1_710_000_000,
        capability_id: "cap-1".into(),
        tool_server: "files".into(),
        tool_name: "read".into(),
        action: ToolCallAction::from_parameters(json!(["example.txt", {"offset": 0}]))?,
        decision: Some(Decision::Allow),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: vec![ActorRef {
            actor_id: "agent-1".into(),
            actor_kind: Some("agent".into()),
        }],
        content_hash: sha256_hex(br#"{"ok":true}"#),
        policy_hash: sha256_hex(b"policy"),
        evidence: vec![GuardEvidence {
            guard_name: "FileGuard".into(),
            verdict: true,
            details: Some("allowed".into()),
        }],
        metadata: Some(json!(["trace", 1])),
        trust_level: TrustLevel::Mediated,
        tenant_id: Some("tenant-1".into()),
        signer: pin.id(),
        subject: Some(Keypair::from_seed(&[72; 32]).public_key().id()),
    };
    configure(&mut body);
    let receipt = ChioReceipt::sign(body, &signer)?;
    assert!(receipt.verify_signature(&pin)?);
    assert!(receipt.action.parameters.is_array());
    Ok(receipt)
}

fn control<T: Serialize + DeserializeOwned>(record: &T) -> TestResult<Value> {
    let object = serde_json::to_value(record)?;
    let raw: T = serde_json::from_str(&serde_json::to_string(record)?)?;
    let mapped: T = serde_json::from_value(object.clone())?;
    assert_eq!(serde_json::to_value(raw)?, object);
    assert_eq!(serde_json::to_value(mapped)?, object);
    Ok(object)
}

fn reject<T: DeserializeOwned>(candidate: &Value, case: &str, reason: &str) -> TestResult {
    let raw = serde_json::to_string(candidate)?;
    for result in [
        serde_json::from_str::<T>(&raw),
        serde_json::from_value::<T>(candidate.clone()),
    ] {
        let Err(error) = result else {
            return Err(format!("{} accepted {case}", type_name::<T>()).into());
        };
        assert!(
            error.is_data() && error.to_string().contains(reason),
            "{} rejected {case} for a different reason: {error}",
            type_name::<T>()
        );
    }
    Ok(())
}

// A mediated decision omits observation_outcome. Its positional Option slot
// still needs a null to keep every following member at its declared index.
fn positional(object: &Value, fields: &[&str]) -> TestResult<Value> {
    let mut members = object.as_object().ok_or("expected object")?.clone();
    let mut sequence = Vec::new();
    for &name in fields {
        if name == "observation_outcome" {
            assert!(!members.contains_key(name));
            sequence.push(Value::Null);
        } else {
            sequence.push(members.remove(name).ok_or("missing fixture member")?);
        }
    }
    assert!(members.is_empty());
    Ok(Value::Array(sequence))
}

const INPUT: &[&str] = &[
    "timestamp",
    "capability_id",
    "tool_server",
    "tool_name",
    "action",
    "decision",
    "receipt_kind",
    "boundary_class",
    "observation_outcome",
    "tool_origin",
    "redaction_mode",
    "actor_chain",
    "content_hash",
    "policy_hash",
    "evidence",
    "metadata",
    "trust_level",
    "tenant_id",
    "signer",
    "subject",
];

fn reject_sequence<T: DeserializeOwned>(candidate: &Value, case: &str) -> TestResult {
    reject::<T>(candidate, case, "invalid type: sequence")
}

#[test]
fn receipt_projections_require_objects_and_distinct_id_and_signature_fields() -> TestResult {
    let receipt = signed_receipt()?;
    let body = receipt.body();
    let record = control(&receipt)?;
    let unsigned = control(&body)?;
    let input = control(&ChioReceiptIdInput::from(&body))?;
    let signed = control(&ChioReceiptSigningBody::from(&body))?;
    let mut order = vec!["id"];
    order.extend_from_slice(INPUT);
    reject_sequence::<ChioReceiptBody>(&positional(&unsigned, &order)?, "positional body")?;
    order.push("signature");
    reject_sequence::<ChioReceipt>(&positional(&record, &order)?, "positional receipt")?;
    let array = positional(&input, INPUT)?;
    reject_sequence::<ChioReceiptIdInput>(&array, "positional ID input")?;
    reject_sequence::<ChioReceiptSigningBody>(
        &positional(&signed, &["id", "body"])?,
        "positional signing body",
    )?;
    reject_sequence::<ChioReceiptSigningBody>(
        &json!({"id": receipt.id, "body": array}),
        "nested positional ID input",
    )?;

    reject::<ChioReceipt>(&unsigned, "missing signature", "missing field `signature`")?;
    reject::<ChioReceiptBody>(&record, "extra signature", "unknown field `signature`")?;
    reject::<ChioReceiptBody>(&input, "missing id", "missing field `id`")?;
    reject::<ChioReceiptIdInput>(&unsigned, "extra id", "unknown field `id`")?;
    let mut no_id = record;
    no_id
        .as_object_mut()
        .ok_or("expected receipt")?
        .remove("id");
    reject::<ChioReceipt>(&no_id, "missing id", "missing field `id`")?;
    reject::<ChioReceiptIdInput>(&no_id, "extra signature", "unknown field `signature`")?;
    reject::<ChioReceiptSigningBody>(&json!({"body": input}), "missing id", "missing field `id`")?;
    let mut extra = signed;
    extra["signature"] = json!(receipt.signature);
    reject::<ChioReceiptSigningBody>(&extra, "extra signature", "unknown field `signature`")?;
    Ok(())
}

#[test]
fn action_actor_and_evidence_must_be_objects_even_inside_receipts() -> TestResult {
    let receipt = signed_receipt()?;
    let action = positional(
        &control(&receipt.action)?,
        &["parameters", "parameter_hash"],
    )?;
    let actor = positional(
        &control(&receipt.actor_chain[0])?,
        &["actor_id", "actor_kind"],
    )?;
    let evidence = positional(
        &control(&receipt.evidence[0])?,
        &["guard_name", "verdict", "details"],
    )?;
    reject_sequence::<ToolCallAction>(&action, "positional action")?;
    reject_sequence::<ActorRef>(&actor, "positional actor")?;
    reject_sequence::<GuardEvidence>(&evidence, "positional evidence")?;
    let body = receipt.body();
    for (path, replacement) in [
        ("/action", action),
        ("/actor_chain/0", actor),
        ("/evidence/0", evidence),
    ] {
        let mut record = serde_json::to_value(&receipt)?;
        *record.pointer_mut(path).ok_or("missing nested record")? = replacement;
        reject_sequence::<ChioReceipt>(&record, path)?;
        record
            .as_object_mut()
            .ok_or("expected receipt")?
            .remove("signature");
        reject_sequence::<ChioReceiptBody>(&record, path)?;
        record.as_object_mut().ok_or("expected body")?.remove("id");
        reject_sequence::<ChioReceiptIdInput>(&record, path)?;
        reject_sequence::<ChioReceiptSigningBody>(&json!({"id": body.id, "body": record}), path)?;
    }
    Ok(())
}

fn check_identities<T: Serialize + DeserializeOwned>(projection: &T, prefix: &str) -> TestResult {
    let mut object = control(projection)?;
    let raw = serde_json::to_string(&object)?;
    for field in ["signer", "subject"] {
        let key = object
            .pointer(&format!("{prefix}/{field}"))
            .ok_or("missing key")?;
        let member = format!(r#""{field}":{key}"#);
        assert_eq!(raw.matches(&member).count(), 1);
        let repeated = raw.replacen(&member, &format!("{member},{member}"), 1);
        assert!(
            matches!(serde_json::from_str::<T>(&repeated), Err(error) if error.is_data() && error.to_string().contains(&format!("duplicate field `{field}`"))),
            "duplicate {field} in {}",
            type_name::<T>()
        );
    }
    *object
        .pointer_mut(&format!("{prefix}/subject"))
        .ok_or("missing subject")? = Value::Null;
    reject::<T>(&object, "null subject", "invalid type: null")
}

#[test]
fn duplicate_identities_and_null_subjects_are_invalid_in_every_projection() -> TestResult {
    let receipt = signed_receipt()?;
    let body = receipt.body();
    check_identities(&receipt, "")?;
    check_identities(&body, "")?;
    check_identities(&ChioReceiptIdInput::from(&body), "")?;
    check_identities(&ChioReceiptSigningBody::from(&body), "/body")
}

fn signed_control(receipt: &ChioReceipt) -> TestResult<Value> {
    let object = control(receipt)?;
    let raw = serde_json::to_string(&object)?;
    let decoded = UntrustedJsonText::new(&raw).decode_signed::<ChioReceipt>()?;
    assert_eq!(serde_json::to_value(&decoded)?, object);
    assert!(decoded.verify_signature(&Keypair::from_seed(&[71; 32]).public_key())?);
    Ok(object)
}

fn reject_signed_shape(candidate: &Value, field: &str, reason: &str) -> TestResult {
    reject::<ChioReceipt>(candidate, field, reason)?;
    let raw = serde_json::to_string(candidate)?;
    assert!(
        matches!(UntrustedJsonText::new(&raw).decode_signed::<ChioReceipt>(),
            Err(UntrustedJsonError::Decode(error)) if error.is_data() && error.to_string().contains(reason)),
        "signed decoder did not reject {field} for {reason}"
    );
    Ok(())
}

#[test]
fn receipt_enum_values_require_strings_in_all_decoders() -> TestResult {
    let mediated = signed_control(&signed_receipt()?)?;
    let observed = signed_control(&signed_fixture(|body| {
        body.receipt_kind = ReceiptKind::TraceObservation;
        body.boundary_class = BoundaryClass::DetectOnly;
        body.observation_outcome = Some(ObservationOutcome::Observed);
        body.decision = None;
        body.trust_level = TrustLevel::Verified;
        body.tool_origin = ToolOrigin::HostExecutedProviderReported;
        body.redaction_mode = RedactionMode::Summary;
    })?)?;
    for (record, field, spelling) in [
        (&mediated, "trust_level", "mediated"),
        (&mediated, "receipt_kind", "mediated_decision"),
        (&mediated, "boundary_class", "prevent"),
        (&mediated, "tool_origin", "caller_executed"),
        (&mediated, "redaction_mode", "none"),
        (&observed, "observation_outcome", "observed"),
    ] {
        assert_eq!(record[field], spelling);
        let mut changed = record.clone();
        changed[field] = json!({(spelling): null});
        reject_signed_shape(&changed, field, "invalid type: map")?;
    }
    Ok(())
}

#[test]
fn omitted_strings_reject_null_while_opaque_null_metadata_round_trips() -> TestResult {
    let receipt = signed_fixture(|body| {
        body.actor_chain[0].actor_kind = None;
        body.evidence[0].details = None;
        body.metadata = Some(Value::Null);
    })?;
    assert_eq!(receipt.metadata, Some(Value::Null));
    let object = signed_control(&receipt)?;
    assert_eq!(object.get("metadata"), Some(&Value::Null));
    for (path, field) in [("/actor_chain/0", "actor_kind"), ("/evidence/0", "details")] {
        let mut changed = object.clone();
        let member = changed.pointer_mut(path).ok_or("missing nested record")?;
        assert!(member.get(field).is_none());
        member[field] = Value::Null;
        reject_signed_shape(&changed, field, "invalid type: null")?;
    }
    Ok(())
}
