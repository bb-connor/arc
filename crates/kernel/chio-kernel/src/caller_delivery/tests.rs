use super::*;
use crate::admission_operation::{ProviderAttemptBindingV1, StoreMutationFence};
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use chio_core::canonical::{canonical_json_bytes, CanonicalBytes};
use chio_core_types::crypto::{AuthorityRole, KeySet, Keypair, RoleKeyResolver, RoleSigner};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

mod schema;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    snapshot: KernelAuthoritySnapshot,
    dispatch: Arc<Keypair>,
    executor_key: Arc<Keypair>,
    executor: RoleSigner,
    expected_executor: CallerExecutorIdentityV1,
    expected_invocation: CallerInvocationBindingV1,
    authorization: SignedCallerDispatchAuthorizationV1,
}

fn identifier(value: &str) -> TestResult<AdmissionIdentifier> {
    Ok(AdmissionIdentifier::try_new("test", value)?)
}

fn digest(value: &str) -> TestResult<AdmissionDigest> {
    Ok(AdmissionDigest::try_new(
        "test",
        sha256_hex(value.as_bytes()),
    )?)
}

fn slots(dispatch: Arc<Keypair>) -> TestResult<Arc<KernelAuthorities>> {
    Ok(Arc::new(KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(
                AuthorityRole::Receipt,
                Arc::new(Keypair::from_seed(&[43; 32])),
            ),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, dispatch),
            capability: RoleSigner::new(
                AuthorityRole::Capability,
                Arc::new(Keypair::from_seed(&[44; 32])),
            ),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?))
}

fn fixture() -> TestResult<Fixture> {
    let dispatch = Arc::new(Keypair::from_seed(&[41; 32]));
    let snapshot = KernelAuthoritySnapshot::new(
        slots(dispatch.clone())?,
        &BTreeMap::new(),
        &KeySet::default(),
    )?;
    let executor_key = Arc::new(Keypair::from_seed(&[42; 32]));
    let executor = RoleSigner::new(AuthorityRole::Subject, executor_key.clone());
    let operation_id = AdmissionOperationId::from_persisted(sha256_hex(b"original-operation"))?;
    let expected_executor = CallerExecutorIdentityV1 {
        executor_id: identifier("caller-worker")?,
        public_key: executor_key.public_key(),
        key_epoch: 7,
    };
    let expected_invocation = CallerInvocationBindingV1 {
        operation_id: operation_id.clone(),
        request_id: identifier("request")?,
        request_binding_hash: digest("request-binding")?,
        capability_id: identifier("capability")?,
        capability_digest: digest("capability")?,
        server_id: identifier("server")?,
        tool_name: identifier("mutate")?,
        parameters_digest: digest("parameters")?,
    };
    let body = CallerDispatchAuthorizationBodyV1 {
        schema: CALLER_DISPATCH_AUTHORIZATION_SCHEMA.into(),
        signer: snapshot.dispatch_id(),
        executor: expected_executor.clone(),
        invocation: expected_invocation.clone(),
        committed: CallerCommittedDispatchV1 {
            execution_nonce_id: identifier("nonce")?,
            budget_hold_id: identifier("hold")?,
            dispatch_commit: AdmissionDispatchCommitBindingV1 {
                committed_version: 9,
                dispatch_launch: Default::default(),
                coordinator_lease_id: identifier("coordinator")?,
                coordinator_lease_epoch: 3,
                store_fence: StoreMutationFence {
                    store_uuid: "authority".into(),
                    lease_id: "serving-owner".into(),
                    owner_epoch: 3,
                },
                provider_attempt: Some(ProviderAttemptBindingV1 {
                    operation_id: operation_id.as_str().into(),
                    attempt_id: "attempt".into(),
                    transport_id: "caller-report:server".into(),
                    transport_key_epoch: 7,
                }),
            },
            frozen_context_digest: digest("private-context")?,
        },
        not_before_unix_ms: 1_000,
        expires_at_unix_ms: 2_000,
    };
    let authorization = SignedCallerDispatchAuthorizationV1::sign(body, &snapshot)?;
    Ok(Fixture {
        snapshot,
        dispatch,
        executor_key,
        executor,
        expected_executor,
        expected_invocation,
        authorization,
    })
}

fn verify<'a>(
    fixture: &Fixture,
    signed: &'a SignedCallerDispatchAuthorizationV1,
    now: u64,
) -> Result<VerifiedCallerDispatchAuthorization<'a>, CallerDeliveryError> {
    signed.verify_for_claim(
        &fixture.snapshot,
        &fixture.expected_executor,
        &fixture.expected_invocation,
        now,
    )
}

fn report(fixture: &Fixture) -> TestResult<SignedCallerDeliveryReportV1> {
    let digest = verify(fixture, &fixture.authorization, 1_100)?
        .digest()
        .clone();
    Ok(SignedCallerDeliveryReportV1::sign(
        CallerDeliveryReportBodyV1 {
            schema: CALLER_DELIVERY_REPORT_SCHEMA.into(),
            authorization_digest: digest,
            executor: fixture.expected_executor.clone(),
            claim_id: identifier("durable-claim")?,
            execution_started_at_unix_ms: 1_100,
            completed_at_unix_ms: 3_000,
            output: serde_json::json!({"private_result": "not-for-diagnostics"}),
            realized_cost: Some(chio_core::capability::scope::MonetaryAmount {
                units: 3,
                currency: "USD".into(),
            }),
        },
        &fixture.executor,
    )?)
}

fn verify_report(
    fixture: &Fixture,
    report: &SignedCallerDeliveryReportV1,
) -> Result<(), CallerDeliveryError> {
    report.verify(
        &fixture.authorization,
        &fixture.snapshot,
        &fixture.expected_executor,
        &fixture.expected_invocation,
    )
}

fn expected_digest(body: &CallerDispatchAuthorizationBodyV1) -> TestResult<AdmissionDigest> {
    let hash = Sha256::new()
        .chain_update(b"chio.caller-authorization-digest.v2\0")
        .chain_update(canonical_json_bytes(body)?)
        .finalize();
    Ok(AdmissionDigest::try_new(
        "caller_authorization_digest",
        format!("{hash:x}"),
    )?)
}

#[test]
fn caller_authorization_digest_is_body_only() -> TestResult {
    let fixture = fixture()?;
    let first = &fixture.authorization;
    let second =
        SignedCallerDispatchAuthorizationV1::sign(first.authorization.clone(), &fixture.snapshot)?;
    assert_eq!(first.authorization, second.authorization);
    assert_ne!(first.signature, second.signature);
    let expected = expected_digest(&first.authorization)?;
    for signed in [first, &second] {
        let historical = signed.verify_historical(
            &fixture.snapshot,
            &fixture.expected_executor,
            &fixture.expected_invocation,
        )?;
        assert_eq!(historical, expected);
        assert_eq!(verify(&fixture, signed, 1_100)?.digest(), &expected);
    }
    let report = report(&fixture)?;
    report.verify(
        &second,
        &fixture.snapshot,
        &fixture.expected_executor,
        &fixture.expected_invocation,
    )?;
    let mut legacy = report.report.clone();
    legacy.authorization_digest = digest(std::str::from_utf8(&first.canonical_bytes()?)?)?;
    assert_ne!(legacy.authorization_digest, expected);
    let signed_legacy = SignedCallerDeliveryReportV1::sign(legacy, &fixture.executor)?;
    assert_eq!(
        verify_report(&fixture, &signed_legacy),
        Err(CallerDeliveryError::Binding)
    );

    let mut changed = first.authorization.clone();
    changed.expires_at_unix_ms += 1;
    let changed = SignedCallerDispatchAuthorizationV1::sign(changed, &fixture.snapshot)?;
    let changed_digest = verify(&fixture, &changed, 1_100)?.digest().clone();
    assert_eq!(changed_digest, expected_digest(&changed.authorization)?);
    assert_ne!(changed_digest, expected);
    assert_eq!(
        report.verify(
            &changed,
            &fixture.snapshot,
            &fixture.expected_executor,
            &fixture.expected_invocation
        ),
        Err(CallerDeliveryError::Binding)
    );
    Ok(())
}

#[test]
fn caller_delivery_requires_original_dispatch_and_subject_roles() -> TestResult {
    let fixture = fixture()?;
    let original = &fixture.snapshot;
    let retired = BTreeMap::from([(
        AuthorityRole::Dispatch,
        KeySet::from_untrusted_keys([fixture.dispatch.public_key()])?,
    )]);
    let replacement = original.next(
        slots(Arc::new(Keypair::from_seed(&[45; 32])))?,
        &retired,
        &KeySet::default(),
    )?;
    assert_ne!(replacement.dispatch_id(), original.dispatch_id());
    assert_eq!(
        replacement.resolve(AuthorityRole::Dispatch, &original.dispatch_id()),
        Some(fixture.dispatch.public_key())
    );
    assert_eq!(
        fixture.authorization.verify_historical(
            &replacement,
            &fixture.expected_executor,
            &fixture.expected_invocation
        ),
        Err(CallerDeliveryError::Binding)
    );
    assert!(matches!(
        fixture.authorization.verify_for_claim(
            &replacement,
            &fixture.expected_executor,
            &fixture.expected_invocation,
            1_100
        ),
        Err(CallerDeliveryError::Binding)
    ));
    let report = report(&fixture)?;
    assert_eq!(
        report.verify(
            &fixture.authorization,
            &replacement,
            &fixture.expected_executor,
            &fixture.expected_invocation
        ),
        Err(CallerDeliveryError::Binding)
    );
    verify_report(&fixture, &report)?;

    let mut other_executor = fixture.expected_executor.clone();
    other_executor.public_key = fixture.dispatch.public_key();
    assert_eq!(
        fixture.authorization.verify_historical(
            original,
            &other_executor,
            &fixture.expected_invocation
        ),
        Err(CallerDeliveryError::Binding)
    );
    let mut other_invocation = fixture.expected_invocation.clone();
    other_invocation.request_id = identifier("another-request")?;
    assert_eq!(
        fixture.authorization.verify_historical(
            original,
            &fixture.expected_executor,
            &other_invocation
        ),
        Err(CallerDeliveryError::Binding)
    );
    let mut swapped = fixture.authorization.authorization.clone();
    swapped.signer = original
        .authorities()
        .key_id(AuthorityRole::Receipt)
        .ok_or("missing receipt slot")?;
    assert_eq!(
        SignedCallerDispatchAuthorizationV1::sign(swapped, original),
        Err(CallerDeliveryError::Binding)
    );
    let wrong_role = RoleSigner::new(AuthorityRole::Dispatch, fixture.executor_key.clone());
    assert_eq!(
        SignedCallerDeliveryReportV1::sign(report.report.clone(), &wrong_role),
        Err(CallerDeliveryError::Binding)
    );
    let wrong_subject = RoleSigner::new(AuthorityRole::Subject, fixture.dispatch.clone());
    assert_eq!(
        SignedCallerDeliveryReportV1::sign(report.report, &wrong_subject),
        Err(CallerDeliveryError::Binding)
    );
    Ok(())
}

#[test]
fn signed_start_round_trips_exactly_and_has_a_half_open_execution_interval() -> TestResult {
    let fixture = fixture()?;
    let bytes = fixture.authorization.canonical_bytes()?;
    let decoded = SignedCallerDispatchAuthorizationV1::from_canonical_bytes(&bytes)?;
    assert_eq!(decoded, fixture.authorization);
    for now in [1_000, 1_999] {
        let verified = verify(&fixture, &decoded, now)?;
        assert_eq!(verified.digest(), &expected_digest(&decoded.authorization)?);
        assert_eq!(verified.authorization(), &decoded);
        assert_eq!(
            verified.require_live_at(2_000),
            Err(CallerDeliveryError::Expired)
        );
    }
    for now in [999, 2_000, 3_000] {
        assert!(verify(&fixture, &decoded, now).is_err());
    }
    Ok(())
}

#[test]
fn start_rejects_each_substituted_binding_and_unpinned_signer() -> TestResult {
    let fixture = fixture()?;
    let original = serde_json::to_value(&fixture.authorization)?;
    for (pointer, replacement) in [
        (
            "/authorization/schema",
            serde_json::json!(CALLER_DELIVERY_REPORT_SCHEMA),
        ),
        (
            "/authorization/signer",
            serde_json::json!(fixture.executor_key.public_key().id()),
        ),
        (
            "/authorization/executor/executor_id",
            serde_json::json!("other-executor"),
        ),
        (
            "/authorization/executor/public_key",
            serde_json::json!(fixture.dispatch.public_key()),
        ),
        ("/authorization/executor/key_epoch", serde_json::json!(8)),
        (
            "/authorization/invocation/request_id",
            serde_json::json!("other-request"),
        ),
        (
            "/authorization/invocation/operation_id",
            serde_json::json!(sha256_hex(b"other-operation")),
        ),
        (
            "/authorization/invocation/request_binding_hash",
            serde_json::json!(sha256_hex(b"other-request")),
        ),
        (
            "/authorization/invocation/capability_id",
            serde_json::json!("other-capability"),
        ),
        (
            "/authorization/invocation/capability_digest",
            serde_json::json!(sha256_hex(b"other-capability")),
        ),
        (
            "/authorization/invocation/server_id",
            serde_json::json!("other-server"),
        ),
        (
            "/authorization/invocation/tool_name",
            serde_json::json!("other-tool"),
        ),
        (
            "/authorization/invocation/parameters_digest",
            serde_json::json!(sha256_hex(b"other-parameters")),
        ),
        (
            "/authorization/committed/execution_nonce_id",
            serde_json::json!("other-nonce"),
        ),
        (
            "/authorization/committed/budget_hold_id",
            serde_json::json!("other-hold"),
        ),
        (
            "/authorization/committed/frozen_context_digest",
            serde_json::json!(sha256_hex(b"other-context")),
        ),
        (
            "/authorization/committed/dispatch_commit/committed_version",
            serde_json::json!(10),
        ),
        (
            "/authorization/committed/dispatch_commit/provider_attempt/attempt_id",
            serde_json::json!("other-attempt"),
        ),
        (
            "/authorization/committed/dispatch_commit/provider_attempt/transport_key_epoch",
            serde_json::json!(8),
        ),
        ("/authorization/not_before_unix_ms", serde_json::json!(900)),
        (
            "/authorization/expires_at_unix_ms",
            serde_json::json!(4_000),
        ),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(pointer).ok_or("mutation pointer")? = replacement;
        if let Ok(decoded) = SignedCallerDispatchAuthorizationV1::from_canonical_bytes(
            &canonical_json_bytes(&changed)?,
        ) {
            assert!(
                verify(&fixture, &decoded, 1_100).is_err(),
                "accepted {pointer}"
            );
        }
    }
    let mut forged = fixture.authorization.clone();
    forged.signature = fixture.executor_key.sign_wrapped(
        CALLER_DISPATCH_AUTHORIZATION_SCHEMA,
        &CanonicalBytes::from_serializable(&forged.authorization)?,
    )?;
    assert!(verify(&fixture, &forged, 1_100).is_err());
    Ok(())
}

#[test]
fn a_late_authenticated_report_does_not_renew_permission() -> TestResult {
    let fixture = fixture()?;
    let report = report(&fixture)?;
    verify_report(&fixture, &report)?;
    let decoded = SignedCallerDeliveryReportV1::from_canonical_bytes(&report.canonical_bytes()?)?;
    assert_eq!(decoded, report);
    assert!(verify(
        &fixture,
        &fixture.authorization,
        report.report.completed_at_unix_ms
    )
    .is_err());
    assert!(!format!("{report:?}").contains("not-for-diagnostics"));
    Ok(())
}

#[test]
fn reports_reject_rebinding_modified_output_cost_time_claim_and_other_executor() -> TestResult {
    let fixture = fixture()?;
    let report = report(&fixture)?;
    let original = serde_json::to_value(&report)?;
    for (pointer, replacement) in [
        (
            "/report/schema",
            serde_json::json!(CALLER_DISPATCH_AUTHORIZATION_SCHEMA),
        ),
        (
            "/report/authorization_digest",
            serde_json::json!(sha256_hex(b"other-authorization")),
        ),
        (
            "/report/executor/executor_id",
            serde_json::json!("other-executor"),
        ),
        (
            "/report/executor/public_key",
            serde_json::json!(fixture.dispatch.public_key()),
        ),
        ("/report/executor/key_epoch", serde_json::json!(8)),
        ("/report/claim_id", serde_json::json!("other-claim")),
        (
            "/report/execution_started_at_unix_ms",
            serde_json::json!(1_200),
        ),
        ("/report/completed_at_unix_ms", serde_json::json!(4_000)),
        ("/report/output", serde_json::json!({"substituted": true})),
        ("/report/realized_cost/units", serde_json::json!(4)),
        ("/report/realized_cost/currency", serde_json::json!("EUR")),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(pointer).ok_or("mutation pointer")? = replacement;
        if let Ok(decoded) =
            SignedCallerDeliveryReportV1::from_canonical_bytes(&canonical_json_bytes(&changed)?)
        {
            assert!(
                verify_report(&fixture, &decoded).is_err(),
                "accepted {pointer}"
            );
        }
    }
    for started in [999, 2_000] {
        let mut body = report.report.clone();
        body.execution_started_at_unix_ms = started;
        let signed = SignedCallerDeliveryReportV1::sign(body, &fixture.executor)?;
        assert!(verify_report(&fixture, &signed).is_err());
    }
    let mut forged = report;
    forged.signature = fixture.dispatch.sign_wrapped(
        CALLER_DELIVERY_REPORT_SCHEMA,
        &CanonicalBytes::from_serializable(&forged.report)?,
    )?;
    assert!(verify_report(&fixture, &forged).is_err());
    Ok(())
}

#[test]
fn authorization_and_report_refuse_unwrapped_and_foreign_id_signatures() -> TestResult {
    let fixture = fixture()?;
    for (label, signature) in crate::wrapper_refusals::refused_signatures(
        &fixture.dispatch,
        &fixture.authorization.authorization,
    ) {
        let mut refused = fixture.authorization.clone();
        refused.signature = signature;
        assert!(
            matches!(
                verify(&fixture, &refused, 1_100),
                Err(CallerDeliveryError::Signature)
            ),
            "{label}"
        );
    }
    let report = report(&fixture)?;
    for (label, signature) in
        crate::wrapper_refusals::refused_signatures(&fixture.executor_key, &report.report)
    {
        let mut refused = report.clone();
        refused.signature = signature;
        assert_eq!(
            verify_report(&fixture, &refused),
            Err(CallerDeliveryError::Signature),
            "{label}"
        );
    }
    Ok(())
}

#[test]
fn codecs_reject_unknown_fields_noncanonical_bytes_unsafe_numbers_and_size_overflow() -> TestResult
{
    let fixture = fixture()?;
    let bytes = fixture.authorization.canonical_bytes()?;
    let mut padded = bytes.clone();
    padded.push(b' ');
    assert!(SignedCallerDispatchAuthorizationV1::from_canonical_bytes(&padded).is_err());
    let mut wire = serde_json::to_value(&fixture.authorization)?;
    wire["unknown"] = serde_json::json!(false);
    assert!(
        SignedCallerDispatchAuthorizationV1::from_canonical_bytes(&canonical_json_bytes(&wire)?)
            .is_err()
    );
    assert!(
        SignedCallerDispatchAuthorizationV1::from_canonical_bytes(&vec![
            b' ';
            MAX_AUTHORIZATION_BYTES + 1
        ])
        .is_err()
    );
    assert!(
        SignedCallerDeliveryReportV1::from_canonical_bytes(&vec![b' '; MAX_REPORT_BYTES + 1])
            .is_err()
    );
    for invalid in [0, MAX_SAFE_INTEGER + 1, u64::MAX] {
        let mut body = fixture.authorization.authorization.clone();
        body.executor.key_epoch = invalid;
        assert!(SignedCallerDispatchAuthorizationV1::sign(body, &fixture.snapshot).is_err());
    }
    let mut body = report(&fixture)?.report;
    body.output = serde_json::json!({"too_large": "x".repeat(MAX_REPORT_BYTES)});
    assert!(SignedCallerDeliveryReportV1::sign(body, &fixture.executor).is_err());
    let mut body = fixture.authorization.authorization;
    body.schema = "reservation-is-not-start".into();
    assert!(SignedCallerDispatchAuthorizationV1::sign(body, &fixture.snapshot).is_err());
    Ok(())
}

const TEMPORAL_GOLDEN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../sdks/python/chio-temporal/tests/fixtures/caller_delivery_golden_v1.json"
);

/// The chio-temporal interceptor's golden vector: the authorization, an
/// executor report over it and a mediated receipt, each from its signer.
fn temporal_golden() -> TestResult<String> {
    let fixture = fixture()?;
    let authorization = &fixture.authorization;
    let digest = verify(&fixture, authorization, 1_100)?.digest().clone();
    let report = SignedCallerDeliveryReportV1::sign(
        CallerDeliveryReportBodyV1 {
            schema: CALLER_DELIVERY_REPORT_SCHEMA.into(),
            authorization_digest: digest.clone(),
            executor: authorization.authorization.executor.clone(),
            claim_id: identifier("temporal:claim")?,
            execution_started_at_unix_ms: 1_100,
            completed_at_unix_ms: 1_200,
            output: serde_json::json!({
                "outcome": "completed",
                "result_sha256": sha256_hex(b"result"),
            }),
            realized_cost: None,
        },
        &fixture.executor,
    )?;
    let parameters = serde_json::json!({"args": ["x", 1]});
    let body: chio_core::receipt::body::ChioReceiptBody =
        serde_json::from_value(serde_json::json!({
            "id": "temporal-golden",
            "timestamp": 1_700_000_000_u64,
            "capability_id": "capability",
            "tool_server": "server",
            "tool_name": "mutate",
            "action": {
                "parameters": parameters,
                "parameter_hash": sha256_hex(&canonical_json_bytes(&parameters)?),
            },
            "decision": {"verdict": "allow"},
            "receipt_kind": "mediated_decision",
            "boundary_class": "prevent",
            "tool_origin": "caller_executed",
            "redaction_mode": "none",
            "content_hash": sha256_hex(b"content"),
            "policy_hash": sha256_hex(b"policy"),
            "trust_level": "mediated",
            "signer": fixture.dispatch.public_key().id(),
        }))?;
    let receipt = chio_core::receipt::body::ChioReceipt::sign(body, fixture.dispatch.as_ref())?;
    let golden = serde_json::json!({
        "authorization": authorization,
        "authorization_body_canonical":
            String::from_utf8(canonical_json_bytes(&authorization.authorization)?)?,
        "authorization_canonical": String::from_utf8(authorization.canonical_bytes()?)?,
        "authorization_digest": digest.as_str(),
        "executor_seed_byte": 42,
        "generator": "chio-kernel caller_delivery fixture (seeds 0x29 kernel, 0x2a executor): \
            SignedCallerDispatchAuthorizationV1::sign, SignedCallerDeliveryReportV1::sign, \
            ChioReceipt::sign",
        "kernel_seed_byte": 41,
        "receipt": receipt,
        "report": report,
        "report_body_canonical": String::from_utf8(canonical_json_bytes(&report.report)?)?,
    });
    Ok(format!("{}\n", serde_json::to_string_pretty(&golden)?))
}

/// The golden without its hedged signatures, which differ on every run.
fn unsigned_golden(mut golden: serde_json::Value) -> TestResult<serde_json::Value> {
    let fields = golden.as_object_mut().ok_or("golden object")?;
    fields
        .remove("authorization_canonical")
        .ok_or("authorization_canonical")?;
    for signed in ["authorization", "report", "receipt"] {
        fields[signed]
            .as_object_mut()
            .ok_or(signed)?
            .remove("signature")
            .ok_or(signed)?;
    }
    Ok(golden)
}

/// Set `CHIO_WRITE_TEMPORAL_GOLDEN=1` to rewrite the committed chio-temporal
/// golden vector from this generator. The check verifies every committed
/// signature under the fixture pins, then compares everything else.
#[test]
fn temporal_golden_is_the_generator_output() -> TestResult {
    let generated = temporal_golden()?;
    if std::env::var_os("CHIO_WRITE_TEMPORAL_GOLDEN").is_some() {
        std::fs::write(TEMPORAL_GOLDEN, &generated)?;
    }
    let committed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(TEMPORAL_GOLDEN)?)?;
    let fixture = fixture()?;
    let authorization = SignedCallerDispatchAuthorizationV1::from_canonical_bytes(
        committed["authorization_canonical"]
            .as_str()
            .ok_or("authorization_canonical")?
            .as_bytes(),
    )?;
    assert_eq!(
        serde_json::to_value(&authorization)?,
        committed["authorization"]
    );
    verify(&fixture, &authorization, 1_100)?;
    SignedCallerDeliveryReportV1::from_canonical_bytes(&canonical_json_bytes(
        &committed["report"],
    )?)?
    .verify(
        &authorization,
        &fixture.snapshot,
        &fixture.expected_executor,
        &fixture.expected_invocation,
    )?;
    let receipt: chio_core::receipt::body::ChioReceipt =
        serde_json::from_value(committed["receipt"].clone())?;
    assert!(receipt.verify_signature(&fixture.dispatch.public_key())?);
    assert_eq!(
        unsigned_golden(committed)?,
        unsigned_golden(serde_json::from_str(&generated)?)?
    );
    Ok(())
}

#[test]
fn caller_frame_matches_both_original_slots_before_historical_use() -> TestResult {
    use serde_json::json;

    let Fixture {
        snapshot,
        executor_key,
        ..
    } = fixture()?;
    let dispatch = snapshot.dispatch_id();
    let receipt = snapshot.authorities().freeze(AuthorityRole::Receipt)?;
    let dispatch_slot = snapshot.authorities().freeze(AuthorityRole::Dispatch)?;
    let receipt_key = receipt
        .original_receipt_key(snapshot.authorities())
        .ok_or("missing enrolled Receipt slot")?;
    assert!(snapshot.matches_active_key(AuthorityRole::Dispatch, snapshot.dispatch_key()));
    assert!(snapshot.matches_active_key(AuthorityRole::Receipt, receipt_key));
    assert!(!snapshot.matches_active_key(AuthorityRole::Receipt, snapshot.dispatch_key()));
    assert!(!snapshot.matches_active_key(AuthorityRole::Dispatch, &executor_key.public_key()));

    let check = |value| retained::check_frozen_signers(&value, dispatch, &receipt);
    check(json!({"signer": dispatch, "receipt_signing_identity": receipt}))?;
    for other in [
        json!({"signer": dispatch}),
        json!({"signer": dispatch, "receipt_signing_identity": null}),
        json!({"receipt_signing_identity": receipt}),
        json!({"signer": receipt.key_id(), "receipt_signing_identity": receipt}),
        json!({"signer": dispatch, "receipt_signing_identity": dispatch_slot}),
        json!({"signer": dispatch, "receipt_signing_identity": {
            "role": AuthorityRole::Dispatch, "key_id": receipt.key_id()
        }}),
        json!({"signer": dispatch, "receipt_signing_identity": {
            "role": AuthorityRole::Receipt, "key_id": executor_key.public_key().id()
        }}),
    ] {
        assert!(matches!(check(other), Err(CallerDeliveryError::Binding)));
    }
    Ok(())
}
