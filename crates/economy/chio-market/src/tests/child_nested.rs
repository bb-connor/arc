use super::child_authorities::{export_signer, new_signer, pins, public_key};
use super::*;
use crate::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver};
use crate::receipt::lineage::SignedExportPayload;

mod identity;

fn check_error(result: Result<(), MarketError>, code: MarketErrorCode, schema: &'static str) {
    let error = require_err(result, schema);
    assert_eq!(error.code(), code, "{schema} returned {error}");
}

// The selected key is withdrawn, then enrolled only for the opposite role.
// Both policies use the fixture configuration, independently of the envelope.
fn refused_policies<T: SignedExportPayload>() -> [DisjointRoleKeys; 2] {
    let signer = export_signer::<T>();
    let key = public_key(signer);
    let wrong_role = match signer.role() {
        AuthorityRole::TrustServiceAttestation => AuthorityRole::Capability,
        AuthorityRole::Capability => AuthorityRole::TrustServiceAttestation,
        role => panic!("unexpected export role {role}"),
    };
    let remaining = pins().filter(|(_, candidate)| candidate != &key);
    let absent = require_ok(DisjointRoleKeys::from_pins(remaining), "withdraw issuer");
    let changed = pins().map(|(role, candidate)| {
        if candidate == key {
            (wrong_role, candidate)
        } else {
            (role, candidate)
        }
    });
    let wrong = require_ok(DisjointRoleKeys::from_pins(changed), "change issuer role");
    assert!(absent.resolve(signer.role(), &key.id()).is_none());
    assert_eq!(wrong.resolve(wrong_role, &key.id()), Some(key));
    [absent, wrong]
}

fn assert_role<T: SignedExportPayload + Clone>(
    artifact: &SignedExportEnvelope<T>,
    expected: AuthorityRole,
) {
    assert_eq!(export_signer::<T>().role(), expected, "{}", T::SCHEMA_ID);
    assert_eq!(artifact.signer, public_key(export_signer::<T>()).id());
    require_ok(
        verify_signed_artifact(artifact, T::SCHEMA_ID, role_keys()),
        T::SCHEMA_ID,
    );
    let renewed = sign_export(artifact.body.clone());
    assert_eq!(
        require_ok(renewed.body_ref(), T::SCHEMA_ID),
        require_ok(artifact.body_ref(), T::SCHEMA_ID),
    );
    require_ok(
        verify_signed_artifact(&renewed, T::SCHEMA_ID, role_keys()),
        T::SCHEMA_ID,
    );
    for policy in refused_policies::<T>() {
        check_error(
            verify_signed_artifact(artifact, T::SCHEMA_ID, &policy),
            MarketErrorCode::AuthorityUntrusted,
            T::SCHEMA_ID,
        );
    }
}

fn signed_provider() -> SignedLiabilityProvider {
    sign_export(LiabilityProviderArtifact {
        schema: LIABILITY_PROVIDER_ARTIFACT_SCHEMA.into(),
        provider_record_id: "lpr-1".into(),
        issued_at: 1_700_000_000,
        lifecycle_state: LiabilityProviderLifecycleState::Active,
        supersedes_provider_record_id: None,
        report: sample_report(),
    })
}

// Check a valid outer signature for each refusal. After corrupting a deeply
// nested signature, sign every intervening envelope again.
fn check_nested<Parent, Child>(
    parent: &SignedExportEnvelope<Parent>,
    select: fn(&mut Parent) -> &mut SignedExportEnvelope<Child>,
    validate: fn(&Parent, &dyn RoleKeyResolver) -> Result<(), MarketError>,
    sign_intermediate: fn(&mut Parent),
) where
    Parent: SignedExportPayload + Clone,
    Child: SignedExportPayload + Clone,
{
    require_ok(
        verify_signed_artifact(parent, Parent::SCHEMA_ID, role_keys()),
        Parent::SCHEMA_ID,
    );
    require_ok(validate(&parent.body, role_keys()), Parent::SCHEMA_ID);
    for policy in refused_policies::<Child>() {
        require_ok(
            verify_signed_artifact(parent, Parent::SCHEMA_ID, &policy),
            Parent::SCHEMA_ID,
        );
        check_error(
            validate(&parent.body, &policy),
            MarketErrorCode::AuthorityUntrusted,
            Child::SCHEMA_ID,
        );
    }
    let mut body = parent.body.clone();
    let child = select(&mut body);
    let original = require_ok(child.body_ref(), Child::SCHEMA_ID);
    let other = new_signer(export_signer::<Child>().role());
    let replacement = require_ok(
        SignedExportEnvelope::sign(child.body.clone(), &other),
        Child::SCHEMA_ID,
    );
    assert_ne!(
        require_ok(replacement.body_ref(), Child::SCHEMA_ID),
        original
    );
    child.signature = replacement.signature;
    assert_eq!(require_ok(child.body_ref(), Child::SCHEMA_ID), original);
    check_error(
        verify_signed_artifact(child, Child::SCHEMA_ID, role_keys()),
        MarketErrorCode::SignatureInvalid,
        Child::SCHEMA_ID,
    );
    sign_intermediate(&mut body);
    let resigned = sign_export(body);
    require_ok(
        verify_signed_artifact(&resigned, Parent::SCHEMA_ID, role_keys()),
        Parent::SCHEMA_ID,
    );
    check_error(
        validate(&resigned.body, role_keys()),
        MarketErrorCode::SignatureInvalid,
        Child::SCHEMA_ID,
    );
}

macro_rules! check_fields {
    ($parent:expr, $($field:ident),+ $(,)?) => {
        $(check_nested($parent, |body| &mut body.$field, |body, keys| body.validate(keys), |_| {});)+
    };
}

#[test]
fn nested_quote_artifact_signed_outside_its_registered_role_is_refused() {
    let f = sample_market_fixtures();
    let request = &f.quote_response.body.quote_request;
    check_fields!(request, risk_package);
    let sign_risk = |body: &mut LiabilityQuoteRequestArtifact| {
        body.risk_package = sign_export(body.risk_package.body.clone());
    };
    check_nested(
        request,
        |body| &mut body.risk_package.body.exposure,
        LiabilityQuoteRequestArtifact::validate,
        sign_risk,
    );
    check_nested(
        request,
        |body| &mut body.risk_package.body.scorecard,
        LiabilityQuoteRequestArtifact::validate,
        sign_risk,
    );
    check_fields!(&f.quote_response, quote_request);
    check_fields!(
        &f.pricing_authority,
        quote_request,
        facility,
        underwriting_decision,
        capital_book
    );
}

#[test]
fn placement_and_auto_bind_recheck_each_nested_signature_and_role() {
    let f = sample_market_fixtures();
    check_fields!(&f.placement, quote_response);
    check_fields!(&f.bound_coverage, placement);
    let decision = sign_export(sample_auto_bind_decision());
    check_fields!(&decision, authority, quote_response);
    check_nested(
        &decision,
        |body| require_some(body.placement.as_mut(), "issued placement"),
        LiabilityAutoBindDecisionArtifact::validate,
        |_| {},
    );
    check_nested(
        &decision,
        |body| require_some(body.bound_coverage.as_mut(), "bound coverage"),
        LiabilityAutoBindDecisionArtifact::validate,
        |_| {},
    );
}

#[test]
fn claims_recheck_each_nested_signature_and_role() {
    let f = sample_market_fixtures();
    check_fields!(&f.claim_package, bound_coverage, exposure, bond, loss_event);
    check_fields!(&f.claim_response, claim);
    check_fields!(&f.claim_dispute, provider_response);
    check_fields!(&f.claim_adjudication, dispute);
}

#[test]
fn payout_and_settlement_recheck_each_nested_signature_and_role() {
    let f = sample_market_fixtures();
    check_fields!(&f.payout_instruction, adjudication, capital_instruction);
    check_fields!(&f.payout_receipt, payout_instruction);
    check_fields!(&f.settlement_instruction, payout_receipt, capital_book);
    check_fields!(&f.settlement_receipt, settlement_instruction);
}

#[test]
fn market_provider_requires_trust_service_attestation() {
    assert_role(&signed_provider(), AuthorityRole::TrustServiceAttestation);
}

#[test]
fn market_quote_request_requires_trust_service_attestation() {
    assert_role(
        &sample_market_fixtures().quote_response.body.quote_request,
        AuthorityRole::TrustServiceAttestation,
    );
}

#[test]
fn market_quote_response_requires_trust_service_attestation() {
    assert_role(
        &sample_market_fixtures().quote_response,
        AuthorityRole::TrustServiceAttestation,
    );
}

#[test]
fn market_pricing_authority_requires_capability() {
    assert_role(
        &sample_market_fixtures().pricing_authority,
        AuthorityRole::Capability,
    );
}

#[test]
fn market_placement_requires_trust_service_attestation() {
    assert_role(
        &sample_market_fixtures().placement,
        AuthorityRole::TrustServiceAttestation,
    );
}

#[test]
fn market_bound_coverage_requires_trust_service_attestation() {
    assert_role(
        &sample_market_fixtures().bound_coverage,
        AuthorityRole::TrustServiceAttestation,
    );
}

#[test]
fn market_auto_bind_requires_capability() {
    assert_role(
        &sign_export(sample_auto_bind_decision()),
        AuthorityRole::Capability,
    );
}

#[test]
fn market_claim_package_requires_trust_service_attestation() {
    assert_role(
        &sample_market_fixtures().claim_package,
        AuthorityRole::TrustServiceAttestation,
    );
}

#[test]
fn market_claim_response_requires_trust_service_attestation() {
    assert_role(
        &sample_market_fixtures().claim_response,
        AuthorityRole::TrustServiceAttestation,
    );
}

#[test]
fn market_claim_dispute_requires_trust_service_attestation() {
    assert_role(
        &sample_market_fixtures().claim_dispute,
        AuthorityRole::TrustServiceAttestation,
    );
}

#[test]
fn market_claim_adjudication_requires_capability() {
    assert_role(
        &sample_market_fixtures().claim_adjudication,
        AuthorityRole::Capability,
    );
}

#[test]
fn market_claim_payout_instruction_requires_capability() {
    assert_role(
        &sample_market_fixtures().payout_instruction,
        AuthorityRole::Capability,
    );
}

#[test]
fn market_claim_payout_receipt_requires_trust_service_attestation() {
    assert_role(
        &sample_market_fixtures().payout_receipt,
        AuthorityRole::TrustServiceAttestation,
    );
}

#[test]
fn market_claim_settlement_instruction_requires_capability() {
    assert_role(
        &sample_market_fixtures().settlement_instruction,
        AuthorityRole::Capability,
    );
}

#[test]
fn market_claim_settlement_receipt_requires_trust_service_attestation() {
    assert_role(
        &sample_market_fixtures().settlement_receipt,
        AuthorityRole::TrustServiceAttestation,
    );
}

#[test]
fn unregistered_market_schema_is_refused_before_lookup() {
    #[derive(Clone, serde::Serialize)]
    struct Unknown;
    impl SignedExportPayload for Unknown {
        const SCHEMA_ID: &'static str = "chio.market.unregistered.v1";
    }
    struct NoLookup;
    impl RoleKeyResolver for NoLookup {
        fn resolve(&self, _: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
            panic!("unregistered schema reached key resolution")
        }
    }
    let provider = signed_provider();
    let unknown = SignedExportEnvelope {
        body: Unknown,
        signer: provider.signer,
        signature: provider.signature,
    };
    check_error(
        verify_signed_artifact(&unknown, Unknown::SCHEMA_ID, &NoLookup),
        MarketErrorCode::SchemaUnsupported,
        Unknown::SCHEMA_ID,
    );
}

#[test]
fn market_resolver_cannot_substitute_a_different_key_for_the_requested_id() {
    struct SubstitutedKey(PublicKey);
    impl RoleKeyResolver for SubstitutedKey {
        fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
            assert_eq!(role, AuthorityRole::TrustServiceAttestation);
            assert_ne!(*id, self.0.id());
            Some(self.0.clone())
        }
    }
    let provider = signed_provider();
    let keys = SubstitutedKey(public_key(export_signer::<LiabilityQuoteResponseArtifact>()));
    check_error(
        verify_signed_artifact(&provider, "provider", &keys),
        MarketErrorCode::BindingMismatch,
        LIABILITY_PROVIDER_ARTIFACT_SCHEMA,
    );
}

#[test]
fn nested_declared_schema_is_checked_even_under_valid_ancestors() {
    let mut request = sample_quote_request_artifact();
    let mut risk = request.risk_package.body;
    let mut scorecard = risk.scorecard.body;
    scorecard.schema = credit::EXPOSURE_LEDGER_SCHEMA.into();
    risk.scorecard = sign_export(scorecard);
    request.risk_package = sign_export(risk);
    let request = sign_export(request);
    require_ok(
        verify_signed_artifact(&request, "request", role_keys()),
        "request signature",
    );
    check_error(
        request.body.validate(role_keys()),
        MarketErrorCode::SchemaUnsupported,
        credit::CREDIT_SCORECARD_SCHEMA,
    );
}

fn additional_pin(signer: &crypto::RoleSigner) -> DisjointRoleKeys {
    require_ok(
        DisjointRoleKeys::from_pins(pins().chain([(signer.role(), public_key(signer))])),
        "independent additional signer",
    )
}

#[test]
fn auto_bind_matches_the_signed_request_even_after_renewing_its_signature() {
    let mut decision = sample_auto_bind_decision();
    let mut authority = decision.authority.body;
    let original = &decision.quote_response.body.quote_request;
    let reference = require_ok(original.body_ref(), "request reference");
    authority.quote_request = sign_export(original.body.clone());
    assert_eq!(
        require_ok(authority.quote_request.body_ref(), "renewed request"),
        reference
    );
    decision.authority = sign_export(authority);
    require_ok(decision.validate(role_keys()), "renewed request signature");

    let other = new_signer(AuthorityRole::TrustServiceAttestation);
    let policy = additional_pin(&other);
    let foreign = require_ok(
        SignedLiabilityQuoteRequest::sign(original.body.clone(), &other),
        "second authorized request signer",
    );
    let mut changed = original.body.clone();
    changed.notes = Some("different inquiry, same request id".into());
    for replacement in [foreign, sign_export(changed)] {
        assert_eq!(
            replacement.body.quote_request_id,
            original.body.quote_request_id
        );
        assert_ne!(
            require_ok(replacement.body_ref(), "substituted request"),
            reference
        );
        let mut substituted = decision.clone();
        let mut authority = substituted.authority.body;
        authority.quote_request = replacement;
        substituted.authority = sign_export(authority);
        require_ok(
            substituted.authority.body.validate(&policy),
            "valid pricing authority",
        );
        let signed = sign_export(substituted);
        require_ok(
            verify_signed_artifact(&signed, "auto-bind", &policy),
            "auto-bind signature",
        );
        check_error(
            signed.body.validate(&policy),
            MarketErrorCode::BindingMismatch,
            LIABILITY_QUOTE_REQUEST_ARTIFACT_SCHEMA,
        );
    }
}

#[test]
fn auto_bind_binds_the_signer_of_the_response_and_placement() {
    let mut decision = sample_auto_bind_decision();
    let response = &sample_market_fixtures().quote_response;
    let placement = &sample_market_fixtures().placement;
    decision.quote_response = sign_export(response.body.clone());
    decision.placement = Some(sign_export(placement.body.clone()));
    require_ok(
        decision.validate(role_keys()),
        "renewed response and placement signatures",
    );

    let other = new_signer(AuthorityRole::TrustServiceAttestation);
    let policy = additional_pin(&other);
    let mut substituted = decision.clone();
    substituted.quote_response = require_ok(
        SignedLiabilityQuoteResponse::sign(response.body.clone(), &other),
        "alternate response signer",
    );
    check_error(
        substituted.validate(&policy),
        MarketErrorCode::BindingMismatch,
        LIABILITY_QUOTE_RESPONSE_ARTIFACT_SCHEMA,
    );
    decision.placement = Some(require_ok(
        SignedLiabilityPlacement::sign(placement.body.clone(), &other),
        "alternate placement signer",
    ));
    check_error(
        decision.validate(&policy),
        MarketErrorCode::BindingMismatch,
        LIABILITY_PLACEMENT_ARTIFACT_SCHEMA,
    );
}

fn corrupt_provider_approval(chain: &mut [credit::CapitalExecutionAuthorityStep]) {
    let [provider, custodian] = chain else {
        panic!("expected provider and custodian approvals");
    };
    let original = require_ok(provider.authority_proof.body_ref(), "original approval");
    provider
        .authority_proof
        .signature
        .clone_from(&custodian.authority_proof.signature);
    assert_eq!(
        require_ok(
            provider.authority_proof.body_ref(),
            "same principal and body"
        ),
        original
    );
    check_error(
        verify_signed_artifact(&provider.authority_proof, "approval", role_keys()),
        MarketErrorCode::SignatureInvalid,
        credit::CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA,
    );
}

#[test]
fn renewed_payout_and_settlement_signatures_cannot_cover_an_invalid_approval() {
    let f = sample_market_fixtures();
    let mut payout = f.payout_instruction.body.clone();
    let mut capital = payout.capital_instruction.body;
    corrupt_provider_approval(&mut capital.authority_chain);
    payout.capital_instruction = sign_export(capital);
    let payout = sign_export(payout);
    require_ok(
        verify_signed_artifact(&payout, "payout", role_keys()),
        "payout signature",
    );
    require_ok(
        verify_signed_artifact(&payout.body.capital_instruction, "capital", role_keys()),
        "capital signature",
    );
    check_error(
        payout.body.validate(role_keys()),
        MarketErrorCode::SignatureInvalid,
        LIABILITY_CLAIM_PAYOUT_INSTRUCTION_ARTIFACT_SCHEMA,
    );

    let mut receipt = f.settlement_receipt.body.clone();
    let mut instruction = receipt.settlement_instruction.body;
    corrupt_provider_approval(&mut instruction.authority_chain);
    receipt.settlement_instruction = sign_export(instruction);
    let receipt = sign_export(receipt);
    require_ok(
        verify_signed_artifact(&receipt, "receipt", role_keys()),
        "receipt signature",
    );
    require_ok(
        verify_signed_artifact(
            &receipt.body.settlement_instruction,
            "settlement",
            role_keys(),
        ),
        "settlement signature",
    );
    check_error(
        receipt.body.validate(role_keys()),
        MarketErrorCode::SignatureInvalid,
        LIABILITY_CLAIM_SETTLEMENT_RECEIPT_ARTIFACT_SCHEMA,
    );
}

#[test]
fn settlement_requires_the_capital_mandate_for_the_nested_payout_provider() {
    let mut settlement = sample_market_fixtures().settlement_instruction.body.clone();
    let mut receipt = settlement.payout_receipt.body;
    let mut payout = receipt.payout_instruction.body;
    let mut capital = payout.capital_instruction.body;
    let provider = require_some(
        capital
            .authority_chain
            .iter_mut()
            .find(|step| step.role == credit::CapitalExecutionRole::FacilityProvider),
        "payout provider",
    );
    let alternate = new_signer(AuthorityRole::Subject);
    let principal = public_key(&alternate);
    *provider = require_ok(
        credit::CapitalExecutionAuthorityStep::signed(
            provider.role,
            &principal.id(),
            &alternate,
            provider.approved_at,
            provider.expires_at,
            None,
        ),
        "alternative provider approval",
    );
    payout.capital_instruction = sign_export(capital);
    receipt.payout_instruction = sign_export(payout);
    settlement.payout_receipt = sign_export(receipt);
    let settlement = sign_export(settlement);
    let policy = additional_pin(&alternate);
    require_ok(
        verify_signed_artifact(&settlement, "settlement", &policy),
        "settlement signature",
    );
    require_ok(
        settlement.body.validate(&policy),
        "all principals enrolled as subjects",
    );
    let trust = capital_authority();
    require_ok(
        trust.verify_chain(&settlement.body.authority_chain),
        "outer approval mandate",
    );
    check_error(
        settlement
            .body
            .validate_with_capital_authority(&trust, &policy),
        MarketErrorCode::AuthorityUntrusted,
        LIABILITY_CLAIM_PAYOUT_INSTRUCTION_ARTIFACT_SCHEMA,
    );
    let mut pins = trust.keys().to_vec();
    pins.push(principal);
    let extended = require_ok(
        credit::TrustedCapitalAuthority::new(pins),
        "extended mandate",
    );
    require_ok(
        settlement
            .body
            .validate_with_capital_authority(&extended, &policy),
        "both payout and settlement providers authorized",
    );
}
