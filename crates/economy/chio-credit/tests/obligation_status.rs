use chio_core_types::capability::scope::MonetaryAmount;
use chio_core_types::crypto::{sha256_hex, AuthorityRole, Keypair, RoleSigner};
use chio_core_types::receipt::lineage::SignedBodyRef;
use chio_credit::factor::{
    verify_assignment_agreement, verify_assignment_bind_authorization, AssignmentAgreementBodyV1,
    AssignmentAgreementTrustV1, AssignmentAgreementVerificationV1,
    AssignmentBindAuthorizationBodyV1, AssignmentBindAuthorizationInputV1,
    AssignmentBindAuthorizationTrustV1, AssignmentBindAuthorizationVerificationV1,
    AssignmentOfferV1, NormalizedAssignmentRequestInputV1, NormalizedAssignmentRequestV1,
    ReceivableClaimInputV1, ReceivableClaimV1, SignedAssignmentAgreementV1,
    SignedAssignmentBindAuthorizationV1, VerifiedAssignmentAuthorizationSetV1,
};
use chio_credit::obligation::{
    derive_obligation_payee_binding_digest, ObligationAssignmentCasInputV1,
    ObligationAssignmentCasV1, ObligationAssignmentOperationSnapshotV1, ObligationAtomInputV1,
    ObligationAtomV1, ObligationCreditElectionV1, ObligationDispositionRecordV1,
    ObligationDispositionV1, ObligationError, ObligationSettlementLifecycleV1,
    ObligationSettlementStateV1, ObligationSettlementTransitionV1,
    OBLIGATION_ASSIGNMENT_CAS_SCHEMA, OBLIGATION_SETTLEMENT_LIFECYCLE_SCHEMA,
};
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SNAPSHOT_VERSION: u64 = 7;
const RESOURCE_FENCE: u64 = 11;
const ISSUED_AT: u64 = 1_000;
const EXPIRES_AT: u64 = 1_100;

fn digest(value: &str) -> String {
    sha256_hex(value.as_bytes())
}

fn validate_schema(name: &str, artifact: &impl serde::Serialize) -> TestResult {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../spec/schemas/chio-economy")
        .join(name);
    let schema = chio_spec_validate::load_json(&path)?;
    let value = serde_json::to_value(artifact)?;
    chio_spec_validate::validate_value(
        &path,
        &schema,
        &std::path::PathBuf::from("<obligation-status-artifact>"),
        &value,
    )?;
    Ok(())
}

fn require_error<T>(result: Result<T, ObligationError>) -> ObligationError {
    match result {
        Ok(_) => panic!("operation unexpectedly succeeded"),
        Err(error) => error,
    }
}

struct Fixture {
    atom: ObligationAtomV1,
    disposition: ObligationDispositionRecordV1,
    lifecycle: ObligationSettlementLifecycleV1,
    signer: Keypair,
}

fn fixture() -> Result<Fixture, ObligationError> {
    let atom = ObligationAtomV1::new(ObligationAtomInputV1 {
        economic_intent_digest: digest("status-intent"),
        source_receipt_id: "status-receipt".to_owned(),
        source_receipt_digest: digest("status-receipt"),
        debtor_id: "did:chio:debtor".to_owned(),
        original_creditor_id: "did:chio:seller".to_owned(),
        original_settlement_destination_ref: "acct:seller".to_owned(),
        payee_binding_digest: derive_obligation_payee_binding_digest(
            "did:chio:seller",
            "acct:seller",
        )?,
        amount: MonetaryAmount {
            units: 500,
            currency: "USD".to_owned(),
        },
        credit_election: ObligationCreditElectionV1::NotCredit,
        pre_action_authority_digest: digest("status-authority"),
        created_at_unix_ms: 100,
        due_at_unix_ms: 10_000,
    })?;
    let disposition = ObligationDispositionRecordV1::produced(&atom)?;
    let lifecycle = ObligationSettlementLifecycleV1::pending(&atom)?;
    let signer = Keypair::generate();
    Ok(Fixture {
        atom,
        disposition,
        lifecycle,
        signer,
    })
}

fn subject(key: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, Arc::new(key.clone()))
}

fn assignment_input(
    operation_id: String,
    normalized_request_digest: String,
    supplemental_authorization_digest: String,
    agreement_id: &str,
) -> ObligationAssignmentCasInputV1 {
    ObligationAssignmentCasInputV1 {
        schema: OBLIGATION_ASSIGNMENT_CAS_SCHEMA.to_owned(),
        operation_id,
        normalized_request_digest,
        agreement_id: agreement_id.to_owned(),
        buyer_id: "did:chio:factor".to_owned(),
        buyer_settlement_destination_ref: "acct:factor".to_owned(),
        supplemental_authorization_digest,
        effective_at_unix_ms: 1_050,
    }
}

fn assignment_authorization(
    fixture: &Fixture,
    operation_id: &str,
    agreement_id: &str,
    action_nonce: &str,
    disposition: &ObligationDispositionRecordV1,
    lifecycle: &ObligationSettlementLifecycleV1,
    authorization_expires_at_unix_ms: u64,
) -> Result<
    (
        NormalizedAssignmentRequestV1,
        VerifiedAssignmentAuthorizationSetV1,
    ),
    Box<dyn std::error::Error>,
> {
    let claim = ReceivableClaimV1::new(ReceivableClaimInputV1 {
        obligation_id: fixture.atom.obligation_id().to_owned(),
        obligation_atom_digest: fixture.atom.digest()?,
        seller_id: fixture.atom.original_creditor_id().to_owned(),
        receipt_id: fixture.atom.source_receipt_id().to_owned(),
        receipt_digest: fixture.atom.source_receipt_digest().to_owned(),
        iou_id: "iou-status-fixture".to_owned(),
        iou_ref: SignedBodyRef::from_hex(&digest("iou-status-fixture"))?,
        payee_binding_digest: fixture.atom.payee_binding_digest().to_owned(),
        face_value: fixture.atom.amount().clone(),
        due_at_unix_ms: fixture.atom.due_at_unix_ms(),
        built_at_unix_ms: fixture.atom.created_at_unix_ms(),
    })?;
    let offer = AssignmentOfferV1::new(&claim, 0, 200, 5_000)?;
    let request = NormalizedAssignmentRequestV1::new(NormalizedAssignmentRequestInputV1 {
        obligation_id: fixture.atom.obligation_id().to_owned(),
        obligation_atom_digest: fixture.atom.digest()?,
        claim_digest: claim.digest()?,
        offer_digest: offer.digest()?,
        seller_id: fixture.atom.original_creditor_id().to_owned(),
        buyer_id: "did:chio:factor".to_owned(),
        buyer_settlement_destination_ref: "acct:factor".to_owned(),
        agreed_price: offer.minimum_price().clone(),
        agreed_discount_bps: offer.asking_discount_bps(),
        expected_disposition_version: disposition.version(),
        expected_disposition_lifecycle_fence: disposition.lifecycle_fence(),
        expected_settlement_lifecycle_version: lifecycle.version(),
        expected_settlement_lifecycle_fence: lifecycle.lifecycle_fence(),
        action_nonce: action_nonce.to_owned(),
        effective_at_unix_ms: 1_050,
        due_at_unix_ms: fixture.atom.due_at_unix_ms(),
        expires_at_unix_ms: 1_500,
    })?;
    let normalized_request_digest = request.digest()?;
    let signed = SignedAssignmentBindAuthorizationV1::sign(
        AssignmentBindAuthorizationBodyV1::new(AssignmentBindAuthorizationInputV1 {
            operation_id: operation_id.to_owned(),
            normalized_request_digest: normalized_request_digest.clone(),
            obligation_atom_digest: fixture.atom.digest()?,
            seller_id: fixture.atom.original_creditor_id().to_owned(),
            buyer_id: "did:chio:factor".to_owned(),
            agreement_id: agreement_id.to_owned(),
            buyer_settlement_destination_ref: "acct:factor".to_owned(),
            effective_at_unix_ms: 1_050,
            action_nonce: action_nonce.to_owned(),
            issued_at_unix_ms: ISSUED_AT,
            expires_at_unix_ms: authorization_expires_at_unix_ms,
            authority_id: "assignment-authority".to_owned(),
            authority_key_epoch: 5,
        })?,
        &subject(&fixture.signer),
    )?;
    let trust = AssignmentBindAuthorizationTrustV1::new(
        "assignment-authority".to_owned(),
        fixture.signer.public_key(),
        5,
        200,
    )?;
    let signed_bytes = signed.canonical_bytes()?;
    let verified_bind = verify_assignment_bind_authorization(
        &signed_bytes,
        &AssignmentBindAuthorizationVerificationV1 {
            operation_id,
            normalized_request_digest: &normalized_request_digest,
            obligation_atom_digest: &fixture.atom.digest()?,
            seller_id: fixture.atom.original_creditor_id(),
            buyer_id: "did:chio:factor",
            agreement_id,
            buyer_settlement_destination_ref: "acct:factor",
            effective_at_unix_ms: 1_050,
            action_nonce,
            trust: &trust,
            trusted_now_unix_ms: 1_050,
        },
    )?;
    let seller = Keypair::generate();
    let buyer = Keypair::generate();
    let agreement_trust = AssignmentAgreementTrustV1::new(
        fixture.atom.original_creditor_id().to_owned(),
        seller.public_key(),
        11,
        "did:chio:factor".to_owned(),
        buyer.public_key(),
        12,
    )?;
    let agreement_body = AssignmentAgreementBodyV1::new(
        agreement_id.to_owned(),
        operation_id.to_owned(),
        &request,
        &claim,
        &offer,
        &verified_bind,
        &agreement_trust,
    )?;
    let signed_agreement =
        SignedAssignmentAgreementV1::sign(agreement_body, &subject(&seller), &subject(&buyer))?;
    let agreement_bytes = signed_agreement.canonical_bytes()?;
    let verified_agreement = verify_assignment_agreement(
        &agreement_bytes,
        &AssignmentAgreementVerificationV1 {
            operation_id,
            normalized_request_digest: &normalized_request_digest,
            assignment_authority_ref: verified_bind.body_ref(),
            trust: &agreement_trust,
        },
    )?;
    Ok((
        request,
        VerifiedAssignmentAuthorizationSetV1::new(verified_bind, verified_agreement)?,
    ))
}

#[test]
fn settlement_lifecycle_is_canonical_and_exact() -> TestResult {
    let fixture = fixture()?;
    let lifecycle_json = serde_json::to_value(&fixture.lifecycle)?;
    assert_eq!(
        lifecycle_json
            .get("schema")
            .and_then(serde_json::Value::as_str),
        Some(OBLIGATION_SETTLEMENT_LIFECYCLE_SCHEMA)
    );
    validate_schema(
        "obligation-settlement-lifecycle.v1.json",
        &fixture.lifecycle,
    )?;
    let encoded = chio_core_types::canonical::canonical_json_bytes(&fixture.lifecycle)?;
    let decoded: ObligationSettlementLifecycleV1 = serde_json::from_slice(&encoded)?;
    assert_eq!(decoded, fixture.lifecycle);
    assert_eq!(
        decoded.digest(&fixture.atom)?,
        fixture.lifecycle.digest(&fixture.atom)?
    );
    let settled = fixture.lifecycle.advance(
        &fixture.atom,
        ObligationSettlementTransitionV1::Settle {
            settlement_id: "settlement-1".to_owned(),
            evidence_digest: digest("settlement-evidence"),
            authority_digest: digest("settlement-authority"),
        },
    )?;
    assert!(matches!(
        settled.state(),
        ObligationSettlementStateV1::Settled { .. }
    ));
    fixture
        .lifecycle
        .validate_successor(&fixture.atom, &settled)?;
    assert_eq!(
        fixture
            .lifecycle
            .validate_successor(&fixture.atom, &fixture.lifecycle),
        Err(ObligationError::IllegalDispositionTransition)
    );
    assert_eq!(
        require_error(settled.advance(
            &fixture.atom,
            ObligationSettlementTransitionV1::Fail {
                failure_digest: digest("late-failure"),
                authority_digest: digest("failure-authority"),
            },
        )),
        ObligationError::IllegalDispositionTransition
    );

    Ok(())
}

#[test]
fn assignment_cas_requires_exact_authorization_and_authenticated_state() -> TestResult {
    let fixture = fixture()?;
    let operation_id = digest("assignment-operation-1");
    let (request, authorization) = assignment_authorization(
        &fixture,
        &operation_id,
        "agreement-1",
        "assignment-nonce-1",
        &fixture.disposition,
        &fixture.lifecycle,
        EXPIRES_AT,
    )?;
    let request_digest = request.digest()?;
    let authorization_digest = authorization.digest().to_owned();
    let operation = ObligationAssignmentOperationSnapshotV1::new(
        operation_id.clone(),
        request_digest.clone(),
        &fixture.disposition,
        &fixture.lifecycle,
        SNAPSHOT_VERSION,
        RESOURCE_FENCE,
    )?;
    let input = assignment_input(
        operation_id.clone(),
        request_digest.clone(),
        authorization_digest.clone(),
        "agreement-1",
    );
    assert_eq!(
        require_error(ObligationAssignmentCasV1::new(
            operation.clone(),
            input.clone(),
            authorization.clone(),
            &request,
        )),
        ObligationError::MissingSupplementalAuthorization
    );
    for legacy in [
        serde_json::Value::Null,
        serde_json::json!(digest("retired")),
    ] {
        let mut wire = serde_json::to_value(&input)?;
        wire["statusProofDigest"] = legacy;
        assert!(serde_json::from_value::<ObligationAssignmentCasInputV1>(wire).is_err());
    }
    let attached = operation.attach_supplemental_authorization(&authorization)?;
    let (replacement_request, replacement) = assignment_authorization(
        &fixture,
        &operation_id,
        "agreement-1",
        "assignment-nonce-1",
        &fixture.disposition,
        &fixture.lifecycle,
        EXPIRES_AT - 1,
    )?;
    assert_eq!(replacement_request.digest()?, request_digest);
    assert_eq!(
        require_error(attached.attach_supplemental_authorization(&replacement)),
        ObligationError::SupplementalAuthorizationMismatch
    );
    let mut changed_agreement = input.clone();
    changed_agreement.agreement_id = "replacement-agreement".to_owned();
    let mut changed_destination = input.clone();
    changed_destination.buyer_settlement_destination_ref = "acct:replacement".to_owned();
    let mut changed_effective_at = input.clone();
    changed_effective_at.effective_at_unix_ms += 1;
    for changed in [changed_agreement, changed_destination, changed_effective_at] {
        assert_eq!(
            require_error(ObligationAssignmentCasV1::new(
                attached.clone(),
                changed,
                authorization.clone(),
                &request,
            )),
            ObligationError::CompareAndSwapConflict
        );
    }
    let assignment = ObligationAssignmentCasV1::new(attached, input, authorization, &request)?;
    assert_eq!(
        require_error(fixture.disposition.compare_and_swap_assignment(
            &fixture.atom,
            &fixture.lifecycle,
            &assignment,
            1_050,
        )),
        ObligationError::AuthenticatedStateUnavailable
    );
    assert_eq!(
        require_error(fixture.disposition.compare_and_swap_assignment(
            &fixture.atom,
            &fixture.lifecycle,
            &assignment,
            2_000,
        )),
        ObligationError::SupplementalAuthorizationMismatch
    );

    let competing_operation_id = digest("assignment-operation-2");
    let (competing_request_body, competing_authorization) = assignment_authorization(
        &fixture,
        &competing_operation_id,
        "agreement-2",
        "assignment-nonce-2",
        &fixture.disposition,
        &fixture.lifecycle,
        EXPIRES_AT,
    )?;
    let competing_request = competing_request_body.digest()?;
    let competing_authorization_digest = competing_authorization.digest().to_owned();
    let competing_operation = ObligationAssignmentOperationSnapshotV1::new(
        competing_operation_id.clone(),
        competing_request.clone(),
        &fixture.disposition,
        &fixture.lifecycle,
        SNAPSHOT_VERSION,
        RESOURCE_FENCE,
    )?
    .attach_supplemental_authorization(&competing_authorization)?;
    let competing = ObligationAssignmentCasV1::new(
        competing_operation,
        assignment_input(
            competing_operation_id,
            competing_request,
            competing_authorization_digest,
            "agreement-2",
        ),
        competing_authorization,
        &competing_request_body,
    )?;
    assert_eq!(
        require_error(fixture.disposition.compare_and_swap_assignment(
            &fixture.atom,
            &fixture.lifecycle,
            &competing,
            1_050,
        )),
        ObligationError::AuthenticatedStateUnavailable
    );
    assert_eq!(
        fixture.disposition.disposition(),
        &ObligationDispositionV1::PerCall
    );
    Ok(())
}

#[test]
fn assignment_cas_rejects_stale_disposition_and_nonpending_settlement() -> TestResult {
    let fixture = fixture()?;
    let operation_id = digest("stale-operation");
    let (request, authorization) = assignment_authorization(
        &fixture,
        &operation_id,
        "agreement-stale",
        "stale-nonce",
        &fixture.disposition,
        &fixture.lifecycle,
        EXPIRES_AT,
    )?;
    let request_digest = request.digest()?;
    let authorization_digest = authorization.digest().to_owned();
    let operation = ObligationAssignmentOperationSnapshotV1::new(
        operation_id.clone(),
        request_digest.clone(),
        &fixture.disposition,
        &fixture.lifecycle,
        SNAPSHOT_VERSION,
        RESOURCE_FENCE,
    )?
    .attach_supplemental_authorization(&authorization)?;
    let mut stale_value = serde_json::to_value(&operation)?;
    stale_value["expectedDispositionVersion"] = serde_json::json!(2);
    let stale: ObligationAssignmentOperationSnapshotV1 = serde_json::from_value(stale_value)?;
    assert_eq!(
        require_error(ObligationAssignmentCasV1::new(
            stale,
            assignment_input(
                operation_id,
                request_digest,
                authorization_digest,
                "agreement-stale",
            ),
            authorization,
            &request,
        )),
        ObligationError::CompareAndSwapConflict
    );

    let settled = fixture.lifecycle.advance(
        &fixture.atom,
        ObligationSettlementTransitionV1::Settle {
            settlement_id: "settlement-2".to_owned(),
            evidence_digest: digest("settlement-evidence-2"),
            authority_digest: digest("settlement-authority-2"),
        },
    )?;
    let settled_operation_id = digest("settled-operation");
    let (settled_request_body, settled_authorization) = assignment_authorization(
        &fixture,
        &settled_operation_id,
        "agreement-settled",
        "settled-nonce",
        &fixture.disposition,
        &settled,
        EXPIRES_AT,
    )?;
    let settled_request = settled_request_body.digest()?;
    let settled_authorization_digest = settled_authorization.digest().to_owned();
    let settled_operation = ObligationAssignmentOperationSnapshotV1::new(
        settled_operation_id.clone(),
        settled_request.clone(),
        &fixture.disposition,
        &settled,
        SNAPSHOT_VERSION,
        RESOURCE_FENCE,
    )?
    .attach_supplemental_authorization(&settled_authorization)?;
    let settled_assignment = ObligationAssignmentCasV1::new(
        settled_operation,
        assignment_input(
            settled_operation_id,
            settled_request,
            settled_authorization_digest,
            "agreement-settled",
        ),
        settled_authorization,
        &settled_request_body,
    )?;
    assert_eq!(
        require_error(fixture.disposition.compare_and_swap_assignment(
            &fixture.atom,
            &settled,
            &settled_assignment,
            1_050,
        )),
        ObligationError::CompareAndSwapConflict
    );
    Ok(())
}
