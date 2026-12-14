//! Exercise the native signing boundary with the private dispatch fixture.
//! Each signing attempt seals a fresh permit from both full verifications.

use super::super::NativeAllowPermit;
use super::{fixture, policy_snapshot, TestResult};
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::signing_task::{sign_one_admitted, SigningTaskHandle};
use crate::KernelError;
use chio_core_types::crypto::{
    canonical_json_bytes, sha256_hex, AuthorityRole, KeyId, PublicKey, RoleKeyResolver,
};
use chio_core_types::receipt::{
    body::{prepare_receipt_body_for_signing, ChioReceipt, ChioReceiptBody},
    decision::{Decision, ToolCallAction},
    kinds::{ReceiptKind, TrustLevel},
};
use serde_json::{json, Value};
use std::future::Future;
use std::pin::{pin, Pin};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

const MISMATCH: &str = "receipt body does not match verified admission";

struct Attempt {
    snapshot: Arc<KernelAuthoritySnapshot>,
    permit: NativeAllowPermit,
    subject: KeyId,
    key: PublicKey,
    body: ChioReceiptBody,
    content: Vec<u8>,
}

impl Attempt {
    fn new(nonce: &str) -> TestResult<Self> {
        let (dispatch, frozen) = fixture()?;
        let snapshot = Arc::clone(&dispatch.invocation.snapshot);
        let subject = dispatch.invocation.session.subject;
        let issuer = snapshot
            .authorities()
            .key_id(AuthorityRole::Capability)
            .ok_or("missing Capability slot")?;
        let signer = snapshot
            .authorities()
            .key_id(AuthorityRole::Receipt)
            .ok_or("missing Receipt slot")?;
        let key = snapshot
            .resolve(AuthorityRole::Receipt, &signer)
            .ok_or("missing pinned Receipt key")?;
        assert_eq!(key.id(), signer);
        assert_eq!(dispatch.verified.issuer(), issuer);
        assert_eq!(dispatch.verified.subject(), subject);
        assert_eq!(dispatch.verified.id(), frozen.capability_id);
        assert!(frozen.operation_id.is_none());
        let action = ToolCallAction::from_parameters(json!({"id": 7}))?;
        assert_eq!(action.parameter_hash, frozen.parameter_hash);
        let content = canonical_json_bytes(&json!({"document": 7, "result": nonce}))?;
        let body = ChioReceiptBody {
            id: nonce.into(),
            timestamp: dispatch.verified.evaluated_at(),
            capability_id: frozen.capability_id.clone(),
            tool_server: frozen.server_id.clone(),
            tool_name: frozen.tool_name.clone(),
            action,
            decision: Some(Decision::Allow),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: vec![],
            content_hash: sha256_hex(&content),
            policy_hash: frozen.policy_hash.clone(),
            evidence: vec![],
            metadata: Some(json!({
                "receipt_context": {
                    "request_id": frozen.request_id,
                    "request_namespace_digest": frozen.namespace,
                    "evaluation_id": frozen.evaluation_id,
                },
                "attribution": {
                    "subject_key": subject.to_hex(),
                    "issuer_key": issuer.to_hex(),
                    "delegation_depth": 0,
                    "grant_index": frozen.grant_index,
                },
            })),
            trust_level: TrustLevel::Mediated,
            tenant_id: dispatch.invocation.session.tenant_id.clone(),
            signer,
            subject: Some(subject),
        };
        let permit = NativeAllowPermit::seal_checked(dispatch, &frozen)
            .map_err(|error| format!("native permit refused: {error:?}"))?;
        Ok(Self {
            snapshot,
            permit,
            subject,
            key,
            body,
            content,
        })
    }

    fn charge(&mut self) -> TestResult {
        let issuer = self
            .snapshot
            .authorities()
            .key_id(AuthorityRole::Capability)
            .ok_or("missing Capability slot")?;
        self.metadata()?["financial"] = super::fresh_charge(issuer, 0, 0);
        Ok(())
    }

    fn metadata(&mut self) -> TestResult<&mut Value> {
        self.body
            .metadata
            .as_mut()
            .ok_or_else(|| "missing metadata".into())
    }

    fn expected(&self) -> TestResult<Expected> {
        let prepared = prepare_receipt_body_for_signing(self.body.clone())?;
        assert_ne!(prepared.id, self.body.id);
        Ok(Expected {
            subject: self.subject,
            key: self.key.clone(),
            content_hash: sha256_hex(&self.content),
            body: canonical_json_bytes(&prepared)?,
        })
    }

    fn sign(self) -> Result<ChioReceipt, KernelError> {
        sign_one_admitted(&self.snapshot, self.permit, self.body, self.content)
    }

    async fn submit(self, task: &SigningTaskHandle) -> Result<ChioReceipt, KernelError> {
        task.sign_admitted(self.snapshot, self.permit, self.body, self.content)
            .await
    }

    #[track_caller]
    fn reject(self, field: &str) {
        assert!(
            matches!(
                self.sign(),
                Err(KernelError::ReceiptSigningFailed(reason)) if reason == MISMATCH
            ),
            "expected admission mismatch for {field}"
        );
    }
}

struct Expected {
    subject: KeyId,
    key: PublicKey,
    content_hash: String,
    body: Vec<u8>,
}

impl Expected {
    fn check(&self, receipt: &ChioReceipt) -> TestResult {
        assert_eq!(receipt.signer, self.key.id());
        assert_eq!(receipt.subject, Some(self.subject));
        assert_eq!(receipt.content_hash, self.content_hash);
        assert_eq!(receipt.decision, Some(Decision::Allow));
        assert!(receipt.verify_signature_for_subject(&self.key, &self.subject)?);
        assert_eq!(canonical_json_bytes(&receipt.body())?, self.body);
        Ok(())
    }
}

#[test]
fn ordinary_allow_signs_the_exact_verified_body_with_optional_financial_index() -> TestResult {
    for financial in [false, true] {
        let mut attempt = Attempt::new("ordinary")?;
        if financial {
            attempt.charge()?;
        }
        let expected = attempt.expected()?;
        let receipt = attempt.sign()?;
        expected.check(&receipt)?;
    }
    Ok(())
}

#[test]
fn native_allow_rejects_each_changed_or_missing_context_and_attribution_field() -> TestResult {
    for (block, field, replacement) in [
        ("receipt_context", "request_id", json!("request-2")),
        ("receipt_context", "evaluation_id", json!("evaluation-2")),
        (
            "receipt_context",
            "request_namespace_digest",
            json!("b".repeat(64)),
        ),
        ("attribution", "subject_key", json!("c".repeat(64))),
        ("attribution", "issuer_key", json!("d".repeat(64))),
        ("attribution", "delegation_depth", json!(1)),
        ("attribution", "grant_index", json!(1)),
    ] {
        let mut changed = Attempt::new("changed-field")?;
        let value = &mut changed.metadata()?[block][field];
        assert_ne!(*value, replacement);
        *value = replacement;
        changed.reject(field);

        let mut missing = Attempt::new("missing-field")?;
        let object = missing.metadata()?[block]
            .as_object_mut()
            .ok_or("missing block")?;
        assert!(object.remove(field).is_some());
        missing.reject(field);
    }
    for block in ["receipt_context", "attribution"] {
        let mut missing = Attempt::new("missing-block")?;
        let metadata = missing
            .metadata()?
            .as_object_mut()
            .ok_or("missing object")?;
        assert!(metadata.remove(block).is_some());
        missing.reject(block);
    }
    let mut extra = Attempt::new("extra-member")?;
    extra.metadata()?["attribution"]["unrecognized"] = json!(true);
    extra.reject("extra attribution member");
    Ok(())
}

#[test]
fn native_allow_requires_a_complete_charge_with_verified_issuer_depth_and_grant() -> TestResult {
    for (field, replacement) in [
        ("grant_index", json!(1)),
        ("root_budget_holder", json!("ea".repeat(32))),
        ("delegation_depth", json!(1)),
        ("currency", json!("usd")),
    ] {
        let mut attempt = Attempt::new("changed-charge")?;
        attempt.charge()?;
        let value = &mut attempt.metadata()?["financial"][field];
        assert_ne!(*value, replacement);
        *value = replacement;
        attempt.reject(field);
    }
    let mut sparse = Attempt::new("sparse-charge")?;
    sparse.metadata()?["financial"] = json!({"grant_index": 0});
    sparse.reject("partial charge with a matching index");

    let mut alternate = Attempt::new("changed-depth")?;
    alternate.charge()?;
    alternate.metadata()?["financial"]["delegation_depth"] = json!(1);
    alternate.metadata()?["attribution"]["delegation_depth"] = json!(1);
    alternate.reject("agreeing projections do not establish a delegation");
    Ok(())
}

#[test]
fn native_allow_rejects_conflicting_or_malformed_grant_indices_and_operations() -> TestResult {
    for financial in [
        json!({"grant_index": 1}),
        json!({"grant_index": "0"}),
        json!({"grant_index": null}),
        json!({}),
        Value::Null,
    ] {
        let mut attempt = Attempt::new("financial")?;
        attempt.metadata()?["financial"] = financial;
        attempt.reject("financial.grant_index");
    }
    let mut conflict = Attempt::new("attribution")?;
    conflict.charge()?;
    conflict.metadata()?["attribution"]["grant_index"] = json!(1);
    conflict.reject("bad attribution beside correct financial index");

    let operation = json!({"request_id": "request-1", "operation_id": "a".repeat(64)});
    for (key, value) in [
        ("admission_operation", operation.clone()),
        ("admission_operation", Value::Null),
        (
            "protocol_admission",
            json!({"admission_operation": operation}),
        ),
    ] {
        let mut attempt = Attempt::new("operation")?;
        attempt.metadata()?[key] = value;
        attempt.reject(key);
    }
    Ok(())
}

#[test]
fn native_allow_rejects_changed_body_and_even_a_consistently_rehashed_action() -> TestResult {
    let reject = |field: &str, edit: fn(&mut ChioReceiptBody)| -> TestResult {
        let mut attempt = Attempt::new("body")?;
        edit(&mut attempt.body);
        attempt.reject(field);
        Ok(())
    };
    reject("subject", |body| body.subject = Some(body.signer))?;
    reject("missing subject", |body| body.subject = None)?;
    reject("capability_id", |body| body.capability_id.push('x'))?;
    reject("tenant_id", |body| body.tenant_id = Some("tenant-b".into()))?;
    reject("missing tenant", |body| body.tenant_id = None)?;
    reject("server", |body| body.tool_server.push('x'))?;
    reject("tool", |body| body.tool_name.push('x'))?;
    reject("policy_hash", |body| body.policy_hash = "f".repeat(64))?;
    reject("parameters", |body| {
        body.action.parameters = json!({"id": 8})
    })?;
    reject("parameter_hash", |body| {
        body.action.parameter_hash = "e".repeat(64)
    })?;
    reject("receipt_kind", |body| {
        body.receipt_kind = ReceiptKind::AdvisoryEvaluation
    })?;
    reject("missing decision", |body| body.decision = None)?;
    reject("denial", |body| {
        body.decision = Some(Decision::Deny {
            guard: "policy".into(),
            reason: "denied".into(),
        });
    })?;
    reject("cancellation", |body| {
        body.decision = Some(Decision::Cancelled {
            reason: "cancelled".into(),
        });
    })?;
    reject("incomplete", |body| {
        body.decision = Some(Decision::Incomplete {
            reason: "incomplete".into(),
        });
    })?;
    let mut changed = Attempt::new("rehash")?;
    changed.body.action = ToolCallAction::from_parameters(json!({"id": 8}))?;
    assert!(changed.body.action.verify_hash()?);
    changed.reject("rehashed action");
    Ok(())
}

#[test]
fn native_allow_rejects_another_snapshot_even_with_the_same_receipt_key() -> TestResult {
    let mut attempt = Attempt::new("replacement")?;
    let replacement = policy_snapshot(3)?;
    assert!(!Arc::ptr_eq(&attempt.snapshot, &replacement));
    assert_eq!(
        replacement.authorities().key_id(AuthorityRole::Receipt),
        Some(attempt.key.id())
    );
    attempt.snapshot = replacement;
    attempt.reject("replacement snapshot");
    Ok(())
}

#[test]
fn native_allow_preserves_distinct_signer_and_content_refusals() -> TestResult {
    let mut wrong_key = Attempt::new("signer")?;
    wrong_key.body.signer = wrong_key.snapshot.dispatch_id();
    assert_ne!(wrong_key.body.signer, wrong_key.key.id());
    assert!(matches!(
        wrong_key.sign(),
        Err(KernelError::ReceiptSigningFailed(reason))
            if reason == "receipt body signer does not match the selected Receipt key"
    ));

    let mut wrong_output = Attempt::new("content")?;
    wrong_output.content = canonical_json_bytes(&json!({"document": 8}))?;
    let claimed = &wrong_output.body.content_hash;
    let computed = sha256_hex(&wrong_output.content);
    assert_ne!(claimed, &computed);
    let expected = format!(
        "receipt content_hash mismatch: body claimed {claimed} but signer recomputed {computed} over the canonical content (WYSIWYS refused)"
    );
    assert!(matches!(
        wrong_output.sign(),
        Err(KernelError::ReceiptSigningFailed(reason)) if reason == expected
    ));
    Ok(())
}

// Poll without yielding the current thread to the worker. The first request
// must stay queued while the second completes synchronously as a fallback.
fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[tokio::test(flavor = "current_thread")]
async fn native_allow_keeps_each_permit_and_preimage_through_queue_backpressure() -> TestResult {
    for exhaust_bytes in [false, true] {
        let first = Attempt::new("queued")?;
        let second = Attempt::new("inline")?;
        assert_eq!(first.content.len(), second.content.len());
        assert!(!first.permit.belongs_to(&second.snapshot));
        assert!(!second.permit.belongs_to(&first.snapshot));
        let queued_expected = first.expected()?;
        let inline_expected = second.expected()?;
        assert_ne!(queued_expected.content_hash, inline_expected.content_hash);
        assert_ne!(queued_expected.body, inline_expected.body);
        let budget = if exhaust_bytes {
            first.content.len()
        } else {
            first.content.len() + second.content.len()
        };
        let task = SigningTaskHandle::with_capacity_max_content_and_queued_bytes(1, 0, budget);
        let mut queued = pin!(first.submit(&task));
        assert!(poll_once(queued.as_mut()).is_pending());
        let mut inline = pin!(second.submit(&task));
        let Poll::Ready(result) = poll_once(inline.as_mut()) else {
            return Err("the second request did not fall back inline".into());
        };
        inline_expected.check(&result?)?;
        assert!(poll_once(queued.as_mut()).is_pending());
        queued_expected.check(&queued.await?)?;
        task.shutdown().await;
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn native_allow_oversized_fallback_still_checks_the_permit_and_shutdown() -> TestResult {
    let task = SigningTaskHandle::with_capacity_max_content_and_queued_bytes(1, 0, 1);
    let valid = Attempt::new("oversized")?;
    assert!(valid.content.len() > 1);
    let expected = valid.expected()?;
    expected.check(&valid.submit(&task).await?)?;
    let mut changed = Attempt::new("oversized-changed")?;
    changed.metadata()?["receipt_context"]["request_id"] = json!("other-request");
    assert!(matches!(
        changed.submit(&task).await,
        Err(KernelError::ReceiptSigningFailed(reason)) if reason == MISMATCH
    ));
    assert!(!task.is_spawned());
    task.shutdown().await;
    assert!(matches!(
        Attempt::new("closed")?.submit(&task).await,
        Err(KernelError::Internal(reason)) if reason == "receipt signing task already shut down"
    ));
    Ok(())
}

#[test]
fn original_authenticated_identity_is_checked_before_permit_transfer() -> TestResult {
    let attempt = Attempt::new("custody")?;
    assert!(attempt.permit.matches_identity(&attempt.body));
    let reject = |changed: &ChioReceiptBody| assert!(!attempt.permit.matches_identity(changed));
    let mut tenant = attempt.body.clone();
    tenant.tenant_id = None;
    reject(&tenant);
    tenant.tenant_id = Some("tenant-b".into());
    reject(&tenant);
    let mut different = attempt.body.clone();
    different.subject = Some(different.signer);
    reject(&different);
    let mut signer = attempt.body.clone();
    signer.signer = attempt.subject;
    reject(&signer);
    let mut altered = attempt.body.clone();
    altered.metadata.as_mut().ok_or("metadata")?["attribution"]["issuer_key"] =
        json!(attempt.subject.to_hex());
    reject(&altered);
    // A comparison does not consume the original permit or change its body.
    let expected = attempt.expected()?;
    expected.check(&attempt.sign()?)?;
    Ok(())
}
