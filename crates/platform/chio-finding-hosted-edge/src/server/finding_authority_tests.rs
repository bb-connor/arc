//! Independent seller enrollment and hosted artifact role checks.
use super::tests::server_state;
use super::*;
use crate::{HostedAuthMethod, HostedAuthenticatedPrincipal};
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(super) fn seller(pinned: KeyId) -> TestResult<HostedAuthenticatedPrincipal> {
    Ok(HostedAuthenticatedPrincipal {
        tenant_id: HostedTenantId::new("tenant:test")?,
        principal_id: "seller:test".into(),
        role: HostedPrincipalRole::Seller,
        method: HostedAuthMethod::ApiKey,
        credential_id: "key:test".into(),
        artifact_signer: Some(pinned),
    })
}

#[test]
fn penalty_and_receipt_use_distinct_enrolled_ids() -> TestResult {
    let config = server_state()?.config;
    let governance = config.penalty_authority_key.id();
    let receipt = config.kernel_receipt_key.id();
    let signed = HostedOperation::parse("listing").ok_or("listing")?;
    let penalty = HostedOperation::parse("penalty").ok_or("penalty")?;
    let delivery = HostedOperation::parse("delivery").ok_or("delivery")?;
    let unrelated = Keypair::from_seed(&[50; 32]).public_key().id();
    let operator = HostedAuthenticatedPrincipal {
        principal_id: config.penalty_authority_id.clone(),
        role: HostedPrincipalRole::Operator,
        ..seller(governance)?
    };
    assert_eq!(
        authenticated_artifact_signer(penalty, &operator, Some(governance), &config),
        Ok(governance)
    );
    for wrong in [receipt, unrelated] {
        let mut substituted = operator.clone();
        substituted.artifact_signer = Some(wrong);
        assert_eq!(
            authenticated_artifact_signer(penalty, &substituted, Some(wrong), &config),
            Err(HostedEdgeError::AuthorizationFailed)
        );
    }
    for reserved in [governance, receipt] {
        assert_eq!(
            authenticated_artifact_signer(signed, &seller(reserved)?, Some(reserved), &config),
            Err(HostedEdgeError::AuthorizationFailed)
        );
    }
    assert_eq!(
        authenticated_artifact_signer(delivery, &operator, None, &config),
        Ok(receipt)
    );
    for supplied in [governance, receipt, unrelated] {
        assert_eq!(
            authenticated_artifact_signer(delivery, &operator, Some(supplied), &config),
            Err(HostedEdgeError::InvalidRequest)
        );
    }
    Ok(())
}

pub(super) struct Catalog {
    state: HostedHttpServerState,
    tenant: HostedTenantId,
    original: KeyId,
    other: KeyId,
    finding_id: String,
    pub(super) projection: HostedHttpProjection,
}

impl Catalog {
    pub(super) fn new() -> TestResult<Self> {
        let tenant = HostedTenantId::new("tenant:test")?;
        let seller = Keypair::from_seed(&[50; 32]);
        let pinned = seller.public_key().id();
        let other = Keypair::from_seed(&[51; 32]).public_key();
        let wrong_pin = other.id();
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Subject, seller.public_key()),
            (AuthorityRole::Subject, other),
        ])?;
        let mut draft: chio_finding::Finding = serde_json::from_value(serde_json::json!({
            "schema": "chio.finding.v1",
            "finding_id": "",
            "descriptor": {
                "topic": "repo:test",
                "context_sha256": "a".repeat(64),
                "outcome_class": "verified_fix"
            },
            "guarantee_class": "deterministic_replay",
            "payload_sha256": "b".repeat(64),
            "payload_media_type": "text/x-diff",
            "evidence_receipt_ids": ["r-1"],
            "evidence_checkpoint_ref": "ckpt-1",
            "evidence_cost": {"currency": "USD", "units": 4200},
            "evidence_class": "verified",
            "replay_recipe_sha256": "c".repeat(64),
            "bond_ref": "bond-1",
            "status_feed_ref": "finding-status/test",
            "issuer": pinned,
            "issued_at": 100,
            "expires_at": 200,
            "signature": ""
        }))?;
        let finding_id = chio_finding::compute_finding_id(&draft)?;
        draft.finding_id = finding_id.clone();
        let signer = RoleSigner::new(AuthorityRole::Subject, Arc::new(seller));
        let finding = chio_finding::sign_finding(draft, &signer)?;
        let payload = serde_json::to_value(&finding)?;
        let canonical = canonical_json_bytes(&payload)?;
        let projection = HostedHttpProjection {
            event_kind: "finding.published".to_owned(),
            aggregate_kind: "finding".to_owned(),
            aggregate_id: finding.finding_id.clone(),
            event_id: "event:test".to_owned(),
            revision: 1,
            previous_event_sha256: None,
            event_sha256: "c".repeat(64),
            artifact_schema: "chio.finding.v1".to_owned(),
            artifact_sha256: sha256_hex(&canonical),
            payload,
            committed_at: finding.issued_at,
        };
        let mut state = server_state()?;
        let auth =
            Arc::into_inner(state.authenticator).ok_or("expected unique test authenticator")?;
        state.authenticator = Arc::new(auth.with_subject_resolver(&tenant, Arc::new(keys))?);
        Ok(Self {
            state,
            tenant,
            original: pinned,
            other: wrong_pin,
            finding_id,
            projection,
        })
    }

    fn enroll(&self, issuer: KeyId) -> Result<HostedHttpServerState, HostedEdgeError> {
        let tenant = self.tenant.clone();
        let finding_id = self.finding_id.clone();
        self.state
            .clone()
            .with_finding_issuer_lookup(move |requested, id| {
                (requested == &tenant && id == finding_id).then_some(issuer)
            })
    }

    pub(super) fn live(&self, now: u64) -> Result<Option<serde_json::Value>, HostedEdgeError> {
        live_finding_payload(
            &self.enroll(self.original)?,
            &self.tenant,
            &self.projection,
            now,
        )
    }
}

#[test]
fn publication_requires_the_authenticated_seller_and_its_tenant_subject_key() -> TestResult {
    let catalog = Catalog::new()?;
    let mut finding: chio_finding::Finding = serde_json::from_value(catalog.projection.payload)?;
    let principal = seller(catalog.original)?;
    assert_eq!(
        verify_publication_signature(&catalog.state, &principal, &finding),
        Ok(catalog.original)
    );
    assert_eq!(
        verify_publication_signature(&catalog.state, &seller(catalog.other)?, &finding),
        Err(HostedEdgeError::AuthorizationFailed)
    );
    assert_eq!(
        verify_publication_signature(&server_state()?, &principal, &finding),
        Err(HostedEdgeError::Configuration)
    );
    let mut other_tenant = principal.clone();
    other_tenant.tenant_id = HostedTenantId::new("tenant:other")?;
    assert_eq!(
        verify_publication_signature(&catalog.state, &other_tenant, &finding),
        Err(HostedEdgeError::Configuration)
    );
    finding.signature.clear();
    assert_eq!(
        verify_publication_signature(&catalog.state, &principal, &finding),
        Err(HostedEdgeError::InvalidRequest)
    );
    Ok(())
}

#[test]
fn catalog_requires_original_tenant_and_seller_even_with_two_enrolled_subjects() -> TestResult {
    let catalog = Catalog::new()?;
    let check = |state, tenant| live_finding_payload(state, tenant, &catalog.projection, 100);
    assert_eq!(
        check(&catalog.state, &catalog.tenant),
        Err(HostedEdgeError::Configuration)
    );
    let wrong = catalog.enroll(catalog.other)?;
    assert_eq!(
        check(&wrong, &catalog.tenant),
        Err(HostedEdgeError::IntegrityFailure)
    );
    let enrolled = catalog.enroll(catalog.original)?;
    let other_tenant = HostedTenantId::new("tenant:other")?;
    assert_eq!(
        check(&enrolled, &other_tenant),
        Err(HostedEdgeError::IntegrityFailure)
    );
    assert!(enrolled.with_finding_issuer_lookup(|_, _| None).is_err());
    Ok(())
}

#[test]
fn exact_aggregate_id_is_required_for_the_original_seller_lookup() -> TestResult {
    let mut catalog = Catalog::new()?;
    catalog.finding_id = "a".repeat(64);
    assert_eq!(catalog.live(100), Err(HostedEdgeError::IntegrityFailure));
    Ok(())
}

#[test]
fn catalog_rejects_missing_signature_even_with_matching_artifact_hash() -> TestResult {
    let mut catalog = Catalog::new()?;
    catalog.projection.payload["signature"] = serde_json::Value::String(String::new());
    catalog.projection.artifact_sha256 =
        sha256_hex(&canonical_json_bytes(&catalog.projection.payload)?);
    assert_eq!(catalog.live(100), Err(HostedEdgeError::IntegrityFailure));
    Ok(())
}
