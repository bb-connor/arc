use chio_core_types::canonical::CanonicalBytes;
use chio_core_types::recovery::{
    RecoveryDigestDomain, SignedAuthorityCoverageAttestationV1 as Signed, SignedRecoveryGrant,
};
use chio_core_types::{canonical_json_bytes, crypto, Keypair};
use chio_flow::*;
use chio_security_types::flow::{
    Compartment, DeclassificationPurpose, InformationLabel, PrincipalId,
};
use chio_security_types::ports::{CanonicalBody, DestinationId, RecordId};
use chio_security_types::recovery::*;
use std::collections::{BTreeMap, BTreeSet};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
type Attestations = NonEmptyBoundedList<Signed, MAX_RECOVERY_APPROVAL_ATTESTATIONS>;

fn corpus() -> Result<serde_json::Value> {
    Ok(serde_json::from_str(include_str!(
        "../../../../spec/vectors/recovery/v1/authority-positive.json"
    ))?)
}

fn requirements_digest(
    requirements: &AuthorizationRequirementsV1,
) -> Result<AuthorizationRequirementsDigest> {
    Ok(AuthorizationRequirementsDigest::from_bytes(
        *RecoveryDigestDomain::AuthorizationRequirements
            .digest(&CanonicalBytes::new(requirements)?)
            .as_bytes(),
    ))
}

fn action_digest(action: &ActionIntentV1) -> Result<IntentDigest> {
    Ok(IntentDigest::from_bytes(
        *RecoveryDigestDomain::ActionIntent
            .digest(&CanonicalBytes::new(action)?)
            .as_bytes(),
    ))
}

/// The binding a host derives from its own reviewed action, approval, coverage
/// and native isolation epoch, independent of any presented grant.
fn expected_binding(
    action: &ActionIntentV1,
    approval: &ApprovalIntentV1,
    coverage: CoverageDigest,
    isolation_epoch: SafeInteger,
) -> RecoveryGrantBindingV1 {
    RecoveryGrantBindingV1 {
        schema: RecoveryGrantBindingSchema::V1,
        version: VersionV1,
        authority_domain: action.scope.authority_domain.clone(),
        workflow_id: action.workflow_id.clone(),
        step_id: action.step_id.clone(),
        continuation_id: action.continuation_id.clone(),
        process_id: action.scope.process_id.clone(),
        request_namespace: action.request_namespace,
        request_id: action.request_id.clone(),
        action_intent: approval.action_intent,
        authorization_requirements: approval.authorization_requirements,
        selected_offer: approval.offer,
        approved_plan: approval.plan,
        policy_digest: action.policy_digest,
        contract_digest: action.contract_digest,
        authority_scope: action.authority_scope,
        isolation_lineage: action.isolation_lineage.clone(),
        isolation_epoch,
        output_disposition: action.output_disposition,
        coverage_digest: coverage,
        approval_intent: approval.approval_intent.clone(),
        challenge: approval.challenge.clone(),
    }
}

// The reviewer assignment is configured separately from the submitted proof.
fn corpus_reviewer() -> Result<(
    BTreeMap<IssuerId, RecoveryAuthorityAssignment>,
    crypto::DisjointRoleKeys,
)> {
    let pin = Keypair::from_seed(&[142; 32]).public_key();
    let assignments = BTreeMap::from([(
        IssuerId::new("reviewer")?,
        RecoveryAuthorityAssignment {
            principal: PrincipalId::new("reviewer")?,
            key: pin.id(),
            obligations: BTreeSet::from([AuthorityObligationV1::CompartmentRelease {
                compartment: Compartment::new("restricted")?,
            }]),
        },
    )]);
    let keys = crypto::DisjointRoleKeys::from_pins([(crypto::AuthorityRole::FlowRecovery, pin)])?;
    Ok((assignments, keys))
}

fn corpus_coverage(
    corpus: &serde_json::Value,
) -> Result<(
    ApprovalIntentV1,
    AuthorizationRequirementsV1,
    ActionIntentV1,
    VerifiedRecoveryCoverage,
    u64,
)> {
    let requirements: AuthorizationRequirementsV1 =
        serde_json::from_value(corpus["requirements"].clone())?;
    let approval: ApprovalIntentV1 = serde_json::from_value(corpus["approval_intent"].clone())?;
    let action: ActionIntentV1 = serde_json::from_value(corpus["action"].clone())?;
    let [proof]: [Signed; 1] = serde_json::from_value(corpus["coverage"].clone())?;
    let (assignments, keys) = corpus_reviewer()?;
    let now = approval
        .issued_at_unix_ms
        .get()
        .checked_add(1)
        .ok_or("approval fixture timestamp overflow")?;
    let coverage = verify_recovery_coverage(
        &approval,
        &requirements,
        &action,
        action.basis,
        &NonEmptyBoundedList::new(vec![proof])?,
        RecoveryAuthorityTrust {
            assignments: &assignments,
            keys: &keys,
        },
        now,
    )?;
    Ok((approval, requirements, action, coverage, now))
}

fn key(seed: usize, base: u8) -> Result<Keypair> {
    let seed = u8::try_from(seed)?
        .checked_add(base)
        .ok_or("key seed overflow")?;
    Ok(Keypair::from_seed(&[seed; 32]))
}

struct Fixture {
    approval: ApprovalIntentV1,
    requirements: AuthorizationRequirementsV1,
    action: ActionIntentV1,
    basis: BasisDigest,
    proofs: Vec<Signed>,
    assignments: BTreeMap<IssuerId, RecoveryAuthorityAssignment>,
    keys: Vec<Keypair>,
}
impl Fixture {
    fn new() -> Result<Self> {
        let source: InformationLabel = serde_json::from_value(serde_json::json!({
            "kind":"known", "owners":{"alice":["alice"],"bob":["bob"]}, "compartments":["restricted"]
        }))?;
        let mut fixture = Self::empty(source)?;
        for (index, name) in ["alice", "bob", "ops"].into_iter().enumerate() {
            let obligation = fixture
                .requirements
                .obligations
                .as_slice()
                .get(index)
                .ok_or("fixture obligation")?
                .clone();
            fixture.attest(
                key(index, 11)?,
                &format!("issuer-{name}"),
                name,
                vec![obligation],
            )?;
        }
        Ok(fixture)
    }

    /// Requirements over `source` downgraded to the bottom label and the
    /// reviewed action embedding them, with no attestations. The action keeps
    /// isolation epoch zero, which v1 actions permit.
    fn empty(source: InformationLabel) -> Result<Self> {
        let scope = RecoveryScopeV1 {
            authority_domain: AuthorityDomainId::new("authority")?,
            tenant_id: RecoveryTenantId::new("tenant")?,
            process_id: ProcessId::new("process")?,
        };
        let obligations =
            required_recovery_disclosure_obligations(&source, &InformationLabel::bottom())?;
        let requirements = AuthorizationRequirementsV1 {
            schema: AuthorizationRequirementsSchema::V1,
            version: VersionV1,
            scope: scope.clone(),
            source_label: source,
            admitted_target: InformationLabel::bottom(),
            source_join: SourceDigest::from_bytes([1; 32]),
            influence_basis: SourceDigest::from_bytes([2; 32]),
            recipient: DestinationId::new("issues")?,
            purpose: DeclassificationPurpose::new("approved-disclosure")?,
            obligations,
            issuer_scope: AuthorityScopeDigest::from_bytes([3; 32]),
            validity_ceiling_unix_ms: SafeInteger::new(200_000)?,
            attachment_profile: RecoveryAttachmentProfile::Ordinary,
        };
        let basis = BasisDigest::from_bytes([8; 32]);
        let mut action: ActionIntentV1 = serde_json::from_value(corpus()?["action"].clone())?;
        action.scope = scope.clone();
        action.authorization_requirements = requirements.clone();
        action.basis = basis;
        action.authority_scope = requirements.issuer_scope;
        action.isolation_epoch = SafeInteger::ZERO;
        let approval = ApprovalIntentV1 {
            schema: ApprovalIntentSchema::V1,
            version: VersionV1,
            scope,
            approval_intent: ApprovalIntentRef::new("approval")?,
            challenge: ChallengeId::new("challenge")?,
            action_intent: action_digest(&action)?,
            authorization_requirements: requirements_digest(&requirements)?,
            offer: OfferDigest::from_bytes([5; 32]),
            plan: PlanDigest::from_bytes([6; 32]),
            preview: ReviewDigest::from_bytes([7; 32]),
            recipient: requirements.recipient.clone(),
            purpose: requirements.purpose.clone(),
            obligations: requirements.obligations.clone(),
            reviewer: PrincipalId::new("reviewer")?,
            issued_at_unix_ms: SafeInteger::new(100_000)?,
            expires_at_unix_ms: SafeInteger::new(200_000)?,
        };
        Ok(Self {
            approval,
            requirements,
            action,
            basis,
            proofs: Vec::new(),
            assignments: BTreeMap::new(),
            keys: Vec::new(),
        })
    }

    /// Source label with `count` owners, each released to the bottom label.
    fn owners(count: usize) -> Result<Self> {
        let owners = (0..count)
            .map(|index| {
                let owner = PrincipalId::new(format!("owner:{index:02}"))?;
                Ok((owner.clone(), BTreeSet::from([owner])))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        Self::empty(InformationLabel::try_known(owners, BTreeSet::new())?)
    }

    /// Sign one attestation and install the matching operator assignment.
    fn attest(
        &mut self,
        key: Keypair,
        issuer: &str,
        principal: &str,
        obligations: Vec<AuthorityObligationV1>,
    ) -> Result {
        let body = self.body(issuer, principal, obligations.clone())?;
        self.assignments.insert(
            body.issuer_id.clone(),
            RecoveryAuthorityAssignment {
                principal: body.principal.clone(),
                key: key.public_key().id(),
                obligations: obligations.into_iter().collect(),
            },
        );
        self.proofs.push(Signed::sign(body, &key)?);
        self.keys.push(key);
        Ok(())
    }

    fn body(
        &self,
        issuer: &str,
        principal: &str,
        obligations: Vec<AuthorityObligationV1>,
    ) -> Result<AuthorityCoverageAttestationV1> {
        Ok(AuthorityCoverageAttestationV1 {
            schema: AuthorityCoverageSchema::V1,
            version: VersionV1,
            scope: self.approval.scope.clone(),
            approval_intent: self.approval.approval_intent.clone(),
            challenge: self.approval.challenge.clone(),
            action_intent: self.approval.action_intent,
            authorization_requirements: self.approval.authorization_requirements,
            source_basis: self.basis,
            issuer_id: IssuerId::new(issuer)?,
            principal: PrincipalId::new(principal)?,
            obligations: NonEmptyBoundedList::new(obligations)?,
            issued_at_unix_ms: self.approval.issued_at_unix_ms,
            expires_at_unix_ms: self.approval.expires_at_unix_ms,
        })
    }

    /// Embed the current requirements in the action and recompute the approval
    /// digests over them.
    fn rebind_requirements(&mut self) -> Result {
        self.action.authorization_requirements = self.requirements.clone();
        self.approval.authorization_requirements = requirements_digest(&self.requirements)?;
        self.approval.action_intent = action_digest(&self.action)?;
        Ok(())
    }

    /// Recompute the approval action digest and re-sign every attestation over
    /// the current approval, keeping issuers, principals and obligations.
    fn reapprove_action(&mut self) -> Result {
        self.approval.action_intent = action_digest(&self.action)?;
        let mut proofs = Vec::new();
        for (proof, key) in self.proofs.iter().zip(&self.keys) {
            let mut body = proof.body().clone();
            body.action_intent = self.approval.action_intent;
            body.authorization_requirements = self.approval.authorization_requirements;
            proofs.push(Signed::sign(body, key)?);
        }
        self.proofs = proofs;
        Ok(())
    }

    /// Attestation `index` covers the obligations selected by `cover`.
    fn attest_all(&mut self, attestations: usize, cover: impl Fn(usize) -> Vec<usize>) -> Result {
        let obligations = self.requirements.obligations.as_slice().to_vec();
        for index in 0..attestations {
            let selected = cover(index)
                .into_iter()
                .map(|position| obligations.get(position).cloned().ok_or("obligation index"))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            self.attest(
                key(index, 101)?,
                &format!("issuer:{index:02}"),
                &format!("principal:{index:02}"),
                selected,
            )?;
        }
        Ok(())
    }

    fn verify(
        &self,
        proofs: Vec<Signed>,
        now: u64,
    ) -> std::result::Result<VerifiedRecoveryCoverage, DeclassificationError> {
        let proofs = Attestations::new(proofs).map_err(|_| DeclassificationError::InvalidGrant)?;
        let keys = crypto::DisjointRoleKeys::from_pins(
            self.keys
                .iter()
                .map(|key| (crypto::AuthorityRole::FlowRecovery, key.public_key())),
        )
        .map_err(|_| DeclassificationError::UntrustedAuthority)?;
        verify_recovery_coverage(
            &self.approval,
            &self.requirements,
            &self.action,
            self.basis,
            &proofs,
            RecoveryAuthorityTrust {
                assignments: &self.assignments,
                keys: &keys,
            },
            now,
        )
    }
}

// Test policy is provisioned separately from the presented grant. The test
// signer matches AUTHORITY_SEED in xtask/src/recovery_authority_vectors.rs.
const GRANT_RECORD: &str = "aggregate";

struct GrantAuthority {
    pin: chio_core_types::PublicKey,
    signer: chio_core_types::RoleSigner,
    keys: chio_core_types::DisjointRoleKeys,
}

impl GrantAuthority {
    fn provision() -> Result<Self> {
        use chio_core_types::{AuthorityRole, DisjointRoleKeys, RoleSigner};

        let role = AuthorityRole::FlowRecovery;
        let key = Keypair::from_seed(&[143; 32]);
        let pin = key.public_key();
        Ok(Self {
            keys: DisjointRoleKeys::from_pins([(role, pin.clone())])?,
            signer: RoleSigner::new(role, std::sync::Arc::new(key)),
            pin,
        })
    }
}

fn corpus_request(
    corpus: &serde_json::Value,
    grant: &SignedRecoveryGrant,
    source_label: InformationLabel,
    now_unix_ms: u64,
    authority: chio_core_types::PublicKey,
) -> Result<DeclassificationVerificationRequest> {
    let claims = &grant.body().claims;
    Ok(DeclassificationVerificationRequest {
        capability_id: claims.capability_id().clone(),
        tenant_id: claims.tenant_id().clone(),
        subject_id: claims.subject_id().clone(),
        agent_id: claims.agent_id().clone(),
        session_id: claims.session_id().clone(),
        source_label,
        destination_id: claims.destination_id().clone(),
        tool_name: claims.tool_name().clone(),
        purpose: claims.purpose().clone(),
        policy_purposes: [claims.purpose().clone()].into_iter().collect(),
        manifest_purposes: [claims.purpose().clone()].into_iter().collect(),
        canonical_request: CanonicalBody::new(canonical_json_bytes(
            &corpus["request"]["arguments"],
        )?)?,
        now_unix_ms,
        trusted_authorities: BTreeMap::from([(RecordId::new(GRANT_RECORD)?, authority)]),
    })
}

#[test]
fn recovery_multiple_owners_require_conjunctive_scoped_coverage() -> Result {
    let f = Fixture::new()?;
    let positive = f.verify(f.proofs.clone(), 150_000)?;
    let mut reverse = f.proofs.clone();
    reverse.reverse();
    assert_eq!(positive.digest(), f.verify(reverse, 150_000)?.digest());
    assert_eq!(positive.obligations().len(), 3);
    for omitted in 0..3 {
        let mut proofs = f.proofs.clone();
        proofs.remove(omitted);
        assert_eq!(
            f.verify(proofs, 150_000).err(),
            Some(DeclassificationError::UntrustedAuthority)
        );
    }
    let mut duplicates = f.proofs.clone();
    duplicates.push(f.proofs[0].clone());
    assert_eq!(
        f.verify(duplicates, 150_000).err(),
        Some(DeclassificationError::BindingMismatch)
    );
    assert_eq!(
        f.verify(f.proofs.clone(), 99_999).err(),
        Some(DeclassificationError::NotYetValid)
    );
    assert_eq!(
        f.verify(f.proofs.clone(), 200_000).err(),
        Some(DeclassificationError::Expired)
    );
    Ok(())
}

#[test]
fn approval_bundles_are_bounded_at_sixteen_attestations() -> Result {
    let mut f = Fixture::owners(16)?;
    f.attest_all(16, |index| vec![index])?;
    let coverage = f.verify(f.proofs.clone(), 150_000)?;
    assert_eq!(coverage.obligations().len(), 16);

    let mut wide = Fixture::owners(17)?;
    wide.attest_all(17, |index| vec![index])?;
    assert_eq!(wide.proofs.len(), 17);
    assert_eq!(
        Attestations::new(wide.proofs.clone()).err(),
        Some(ContractError::LimitExceeded)
    );
    let decoded = serde_json::from_value::<Attestations>(serde_json::to_value(&wide.proofs)?)
        .err()
        .map(|error| error.to_string());
    assert!(
        decoded
            .is_some_and(|message| message.starts_with(&ContractError::LimitExceeded.to_string())),
        "a 17-entry wire bundle must refuse at the type bound"
    );
    Ok(())
}

#[test]
fn verification_work_is_charged_before_key_and_signature_checks() -> Result {
    let mut spread = Fixture::owners(64)?;
    spread.attest_all(16, |index| (index * 4..index * 4 + 4).collect())?;
    let coverage = spread.verify(spread.proofs.clone(), 150_000)?;
    assert_eq!(
        coverage.obligations().len(),
        MAX_RECOVERY_OBLIGATIONS,
        "16 attestations within the work bound cover all 64 obligations"
    );

    let mut heavy = Fixture::owners(64)?;
    heavy.attest_all(16, |_| (0..64).collect())?;
    assert_eq!(
        heavy.verify(heavy.proofs.clone(), 150_000).err(),
        Some(DeclassificationError::InvalidGrant),
        "the fifteenth full attestation exceeds MAX_RECOVERY_VERIFICATION_WORK"
    );
    let foreign = Keypair::from_seed(&[250; 32]);
    let resign = |index: usize| -> Result<Vec<Signed>> {
        let mut proofs = heavy.proofs.clone();
        let slot = proofs.get_mut(index).ok_or("proof index")?;
        *slot = Signed::sign(slot.body().clone(), &foreign)?;
        Ok(proofs)
    };
    assert_eq!(
        heavy.verify(resign(0)?, 150_000).err(),
        Some(DeclassificationError::UntrustedAuthority),
        "a foreign key inside the budget refuses as untrusted"
    );
    assert_eq!(
        heavy.verify(resign(14)?, 150_000).err(),
        Some(DeclassificationError::InvalidGrant),
        "work is charged before the key and signature of the attestation that exceeds it"
    );
    Ok(())
}

#[test]
fn swapped_attestation_signature_refuses_after_every_binding_matches() -> Result {
    let f = Fixture::new()?;
    let mut tampered = serde_json::to_value(&f.proofs[0])?;
    tampered["signature"] = serde_json::to_value(f.proofs[1].signature())?;
    let mut proofs = f.proofs.clone();
    proofs[0] = serde_json::from_value(tampered)?;
    assert_eq!(
        f.verify(proofs, 150_000).err(),
        Some(DeclassificationError::InvalidSignature)
    );
    Ok(())
}

#[test]
fn recovery_resigned_context_substitutions_fail_the_intended_binding() -> Result {
    let f = Fixture::new()?;
    for field in [
        "scope",
        "approval_intent",
        "challenge",
        "action_intent",
        "authorization_requirements",
        "source_basis",
        "principal",
        "obligations",
    ] {
        let mut body = serde_json::to_value(f.proofs[0].body())?;
        match field {
            "scope" => body[field]["tenant_id"] = serde_json::json!("foreign-tenant"),
            "action_intent" | "authorization_requirements" | "source_basis" => {
                body[field] = serde_json::to_value(vec![9; 32])?
            }
            "obligations" => {
                body[field] = serde_json::to_value(f.proofs[2].body().obligations.clone())?
            }
            _ => body[field] = serde_json::json!("foreign"),
        }
        let signed = Signed::sign(serde_json::from_value(body)?, &f.keys[0])?;
        assert!(
            signed.verify_signature(&f.keys[0].public_key())?,
            "mutation must retain valid crypto: {field}"
        );
        let mut proofs = f.proofs.clone();
        proofs[0] = signed;
        let expected = if matches!(field, "principal" | "obligations") {
            DeclassificationError::UntrustedAuthority
        } else {
            DeclassificationError::BindingMismatch
        };
        assert_eq!(f.verify(proofs, 150_000).err(), Some(expected), "{field}");
    }
    let mut changed = Fixture::new()?;
    changed.requirements.issuer_scope = AuthorityScopeDigest::from_bytes([99; 32]);
    assert_eq!(
        changed.verify(changed.proofs.clone(), 150_000).err(),
        Some(DeclassificationError::BindingMismatch)
    );
    Ok(())
}

#[test]
fn recovery_alias_rotation_and_integrity_powers_cannot_manufacture_coverage() -> Result {
    let mut f = Fixture::new()?;
    let mut body = f.proofs[0].body().clone();
    body.issuer_id = IssuerId::new("rotated-alias")?;
    let rotated = Keypair::from_seed(&[40; 32]);
    f.keys.push(rotated.clone());
    f.assignments.insert(
        body.issuer_id.clone(),
        RecoveryAuthorityAssignment {
            principal: body.principal.clone(),
            key: rotated.public_key().id(),
            obligations: body.obligations.as_slice().iter().cloned().collect(),
        },
    );
    let mut proofs = f.proofs.clone();
    proofs.push(Signed::sign(body, &rotated)?);
    assert_eq!(
        f.verify(proofs, 150_000).err(),
        Some(DeclassificationError::BindingMismatch)
    );
    let mut body = f.proofs[0].body().clone();
    body.obligations =
        NonEmptyBoundedList::new(vec![AuthorityObligationV1::IntegrityEndorsement {
            principal: PrincipalId::new("alice")?,
        }])?;
    let mut proofs = f.proofs.clone();
    proofs[0] = Signed::sign(body, &f.keys[0])?;
    assert_eq!(
        f.verify(proofs, 150_000).err(),
        Some(DeclassificationError::UntrustedAuthority)
    );
    let mut proofs = f.proofs.clone();
    proofs[0] = Signed::sign(f.proofs[0].body().clone(), &rotated)?;
    assert_eq!(
        f.verify(proofs, 150_000).err(),
        Some(DeclassificationError::UntrustedAuthority)
    );
    Ok(())
}

#[test]
fn requirements_cannot_declare_endorsement_or_acceptance_as_disclosure() -> Result {
    for extra in [
        AuthorityObligationV1::IntegrityEndorsement {
            principal: PrincipalId::new("alice")?,
        },
        AuthorityObligationV1::UserAcceptance {
            principal: PrincipalId::new("alice")?,
        },
    ] {
        let mut f = Fixture::new()?;
        let mut declared = f.requirements.obligations.as_slice().to_vec();
        declared.push(extra);
        f.requirements.obligations = NonEmptyBoundedList::new(declared)?;
        f.approval.obligations = f.requirements.obligations.clone();
        f.rebind_requirements()?;
        assert_eq!(
            f.verify(f.proofs.clone(), 150_000).err(),
            Some(DeclassificationError::BindingMismatch)
        );
    }
    Ok(())
}

#[test]
fn recovery_all_resigned_grant_binding_fields_refuse_foreign_contexts() -> Result {
    let authority = GrantAuthority::provision()?;
    let fixture = corpus()?;
    let grant: SignedRecoveryGrant = serde_json::from_value(fixture["grant"].clone())?;
    let (approval, requirements, action, coverage, now) = corpus_coverage(&fixture)?;
    let claims = &grant.body().claims;
    let request = corpus_request(
        &fixture,
        &grant,
        requirements.source_label.clone(),
        now,
        authority.pin.clone(),
    )?;
    let expected = expected_binding(&action, &approval, coverage.digest(), SafeInteger::new(1)?);
    assert_eq!(
        grant.body().recovery,
        expected,
        "the corpus grant carries the independently derived binding"
    );
    let mut premature = request.clone();
    premature.now_unix_ms = claims
        .issued_at_unix_seconds()
        .checked_mul(1000)
        .and_then(|issued| issued.checked_add(1))
        .ok_or("grant fixture timestamp overflow")?;
    assert_eq!(
        verify_recovery_declassification(&grant, &premature, &expected, &coverage, &authority.keys)
            .err(),
        Some(DeclassificationError::NotYetValid),
        "whole-second grant claims do not move signed millisecond coverage earlier"
    );
    assert_eq!(
        verify_recovery_declassification(&grant, &request, &expected, &coverage, &authority.keys)
            .err(),
        None,
        "positive signed coverage control"
    );
    for (name, original) in fixture["grant"]["body"]["recovery"]
        .as_object()
        .ok_or("binding")?
    {
        if matches!(name.as_str(), "schema" | "version") {
            continue;
        }
        let mut body = fixture["grant"]["body"].clone();
        body["recovery"][name] = match original {
            serde_json::Value::Array(_) => serde_json::to_value(vec![99; 32])?,
            serde_json::Value::Number(_) => serde_json::json!(999),
            _ => serde_json::json!("foreign-context"),
        };
        let changed = SignedRecoveryGrant::sign(serde_json::from_value(body)?, &authority.signer)?;
        assert!(
            changed.verify_signature(&authority.pin)?,
            "resigned mutation lost crypto: {name}"
        );
        assert_eq!(
            verify_recovery_declassification(
                &changed,
                &request,
                &expected,
                &coverage,
                &authority.keys
            )
            .err(),
            Some(DeclassificationError::BindingMismatch),
            "wrong invariant: {name}"
        );
    }
    let mut other = request.clone();
    other.destination_id = DestinationId::new("foreign-recipient")?;
    assert_eq!(
        verify_recovery_declassification(&grant, &other, &expected, &coverage, &authority.keys)
            .err(),
        Some(DeclassificationError::BindingMismatch)
    );
    let mut other = request.clone();
    other.trusted_authorities = BTreeMap::from([(
        RecordId::new(GRANT_RECORD)?,
        Keypair::from_seed(&[99; 32]).public_key(),
    )]);
    assert_eq!(
        verify_recovery_declassification(&grant, &other, &expected, &coverage, &authority.keys)
            .err(),
        Some(DeclassificationError::UntrustedAuthority)
    );
    let mut expired = request.clone();
    expired.now_unix_ms = claims
        .expires_at_unix_seconds()
        .checked_mul(1000)
        .ok_or("grant fixture timestamp overflow")?;
    assert_eq!(
        verify_recovery_declassification(&grant, &expired, &expected, &coverage, &authority.keys)
            .err(),
        Some(DeclassificationError::Expired)
    );

    let mut unsigned = fixture["grant"].clone();
    unsigned["body"]["claims"]["grant_id"] = serde_json::json!("foreign-grant");
    let unsigned: SignedRecoveryGrant = serde_json::from_value(unsigned)?;
    assert_eq!(
        verify_recovery_declassification(
            &unsigned,
            &request,
            &expected,
            &coverage,
            &authority.keys
        )
        .err(),
        Some(DeclassificationError::InvalidSignature),
        "an unbound claim edit still fails the recovery grant signature"
    );
    let mut invalid = fixture["grant"].clone();
    invalid["body"]["claims"]["expires_at_unix_seconds"] =
        serde_json::json!(claims.issued_at_unix_seconds() + 61);
    let invalid: SignedRecoveryGrant = serde_json::from_value(invalid)?;
    assert_eq!(
        verify_recovery_declassification(&invalid, &request, &expected, &coverage, &authority.keys)
            .err(),
        Some(DeclassificationError::InvalidGrant),
        "a recovery grant validity window above 60 seconds refuses before any binding"
    );
    Ok(())
}

#[test]
fn matching_digest_or_signature_alone_cannot_substitute_for_verified_coverage() -> Result {
    let authority = GrantAuthority::provision()?;
    let fixture = corpus()?;
    let grant: SignedRecoveryGrant = serde_json::from_value(fixture["grant"].clone())?;
    let (approval, requirements, action, coverage, now) = corpus_coverage(&fixture)?;
    let request = corpus_request(
        &fixture,
        &grant,
        requirements.source_label,
        now,
        authority.pin.clone(),
    )?;
    let foreign = Fixture::new()?;
    let foreign = foreign.verify(foreign.proofs.clone(), 150_000)?;
    let expected = expected_binding(&action, &approval, coverage.digest(), SafeInteger::new(1)?);
    assert_eq!(
        verify_recovery_declassification(&grant, &request, &expected, &coverage, &authority.keys)
            .err(),
        None,
        "positive control with the independently derived binding"
    );
    assert_eq!(
        verify_recovery_declassification(&grant, &request, &expected, &foreign, &authority.keys)
            .err(),
        Some(DeclassificationError::BindingMismatch),
        "a valid signed grant cannot borrow coverage for another review"
    );
    let mut claimed = expected.clone();
    claimed.coverage_digest = foreign.digest();
    assert_eq!(
        verify_recovery_declassification(&grant, &request, &claimed, &foreign, &authority.keys)
            .err(),
        Some(DeclassificationError::BindingMismatch),
        "an expected binding naming the foreign digest does not match the signed grant"
    );
    Ok(())
}

struct NarrowedGrant {
    body: serde_json::Value,
    source_label: InformationLabel,
    expected: RecoveryGrantBindingV1,
    coverage: VerifiedRecoveryCoverage,
    proofs: Vec<Signed>,
}

fn narrowed_grant(fixture: &serde_json::Value) -> Result<NarrowedGrant> {
    let mut f = Fixture::new()?;
    let target: InformationLabel = serde_json::from_value(serde_json::json!({
        "kind":"known", "owners":{"bob":["bob"]}, "compartments":["restricted"]
    }))?;
    f.requirements.admitted_target = target.clone();
    f.requirements.obligations =
        required_recovery_disclosure_obligations(&f.requirements.source_label, &target)?;
    f.approval.obligations = f.requirements.obligations.clone();
    f.rebind_requirements()?;
    let mut proof = f.proofs[0].body().clone();
    proof.action_intent = f.approval.action_intent;
    proof.authorization_requirements = f.approval.authorization_requirements;
    proof.obligations = f.requirements.obligations.clone();
    f.proofs = vec![Signed::sign(proof, &f.keys[0])?];
    let coverage = f.verify(f.proofs.clone(), 150_000)?;

    let mut body = fixture["grant"]["body"].clone();
    let source_hash = information_label_hash(&f.requirements.source_label)?;
    body["claims"]["source_label_hash"] = serde_json::to_value(source_hash)?;
    body["claims"]["target_label"] = serde_json::to_value(&target)?;
    body["claims"]["tenant_id"] = serde_json::to_value(&f.approval.scope.tenant_id)?;
    body["claims"]["destination_id"] = serde_json::to_value(&f.approval.recipient)?;
    body["claims"]["purpose"] = serde_json::to_value(&f.approval.purpose)?;
    body["claims"]["issued_at_unix_seconds"] = serde_json::json!(100);
    body["claims"]["expires_at_unix_seconds"] = serde_json::json!(160);
    body["claims"]["capability_id"] = serde_json::to_value(&f.action.capability_id)?;
    let expected = expected_binding(
        &f.action,
        &f.approval,
        coverage.digest(),
        SafeInteger::new(1)?,
    );
    body["recovery"] = serde_json::to_value(&expected)?;
    Ok(NarrowedGrant {
        body,
        source_label: f.requirements.source_label,
        expected,
        coverage,
        proofs: f.proofs,
    })
}

#[test]
fn recovery_grant_two_signings_both_verify() -> Result {
    let authority = GrantAuthority::provision()?;
    let fixture = corpus()?;
    let grant = narrowed_grant(&fixture)?;
    let body: chio_core_types::recovery::RecoveryGrantBody = serde_json::from_value(grant.body)?;
    let first = SignedRecoveryGrant::sign(body.clone(), &authority.signer)?;
    let second = SignedRecoveryGrant::sign(body, &authority.signer)?;
    let request = corpus_request(
        &fixture,
        &first,
        grant.source_label,
        150_000,
        authority.pin.clone(),
    )?;

    for signed in [&first, &second] {
        assert!(signed.verify_signature(&authority.pin)?);
        assert_eq!(
            verify_recovery_declassification(
                signed,
                &request,
                &grant.expected,
                &grant.coverage,
                &authority.keys,
            )
            .err(),
            None,
        );
    }
    Ok(())
}

#[test]
fn recovery_grants_cannot_widen_or_substitute_independently_verified_coverage() -> Result {
    let authority = GrantAuthority::provision()?;
    let fixture = corpus()?;
    let NarrowedGrant {
        body,
        source_label,
        expected,
        coverage,
        ..
    } = narrowed_grant(&fixture)?;
    let grant =
        SignedRecoveryGrant::sign(serde_json::from_value(body.clone())?, &authority.signer)?;
    let request = corpus_request(
        &fixture,
        &grant,
        source_label.clone(),
        150_000,
        authority.pin.clone(),
    )?;
    assert_eq!(
        verify_recovery_declassification(&grant, &request, &expected, &coverage, &authority.keys)
            .err(),
        None,
        "positive narrowed coverage control with a positive native epoch over a zero-epoch action"
    );
    assert_recovery_grant_trust(&grant, &request, &expected, &coverage, &authority.pin)?;
    let mut epoch = body.clone();
    epoch["recovery"]["isolation_epoch"] = serde_json::json!(2);
    let epoch = SignedRecoveryGrant::sign(serde_json::from_value(epoch)?, &authority.signer)?;
    let mut swapped = serde_json::to_value(&grant)?;
    swapped["signature"] = serde_json::to_value(epoch.signature())?;
    let swapped: SignedRecoveryGrant = serde_json::from_value(swapped)?;
    assert_eq!(
        verify_recovery_declassification(&swapped, &request, &expected, &coverage, &authority.keys)
            .err(),
        Some(DeclassificationError::InvalidSignature),
        "a valid signature on a different epoch cannot authenticate this grant"
    );
    assert_eq!(
        verify_recovery_declassification(
            &epoch,
            &request,
            &epoch.body().recovery,
            &coverage,
            &authority.keys
        )
        .err(),
        None,
        "coverage leaves the isolation epoch to the expected binding"
    );
    assert_eq!(
        verify_recovery_declassification(&epoch, &request, &expected, &coverage, &authority.keys)
            .err(),
        Some(DeclassificationError::BindingMismatch),
        "the expected binding selects the native isolation epoch"
    );
    for field in [
        "target_label",
        "action_intent",
        "authorization_requirements",
        "approval_intent",
        "challenge",
        "selected_offer",
        "approved_plan",
        "authority_scope",
        "authority_domain",
        "process_id",
        "workflow_id",
        "step_id",
        "continuation_id",
        "request_namespace",
        "request_id",
        "policy_digest",
        "contract_digest",
        "isolation_lineage",
        "output_disposition",
        "capability_id",
    ] {
        let mut changed = body.clone();
        if field == "target_label" {
            changed["claims"][field] = serde_json::to_value(InformationLabel::bottom())?;
        } else if field == "capability_id" {
            changed["claims"][field] = serde_json::json!("foreign-capability");
        } else {
            let value = &changed["recovery"][field];
            changed["recovery"][field] = if value.is_array() {
                serde_json::to_value([99; 32])?
            } else {
                serde_json::json!("foreign-context")
            };
        }
        let changed =
            SignedRecoveryGrant::sign(serde_json::from_value(changed)?, &authority.signer)?;
        assert!(
            changed.verify_signature(&authority.pin)?,
            "the negative must retain trusted cryptography"
        );
        let echoed = corpus_request(
            &fixture,
            &changed,
            source_label.clone(),
            150_000,
            authority.pin.clone(),
        )?;
        assert_eq!(
            verify_recovery_declassification(
                &changed,
                &echoed,
                &changed.body().recovery,
                &coverage,
                &authority.keys,
            )
            .err(),
            Some(DeclassificationError::BindingMismatch),
            "coverage must bind {field} even when the expected binding and request echo the mutant",
        );
    }
    let mut later = body;
    later["claims"]["issued_at_unix_seconds"] = serde_json::json!(180);
    later["claims"]["expires_at_unix_seconds"] = serde_json::json!(240);
    let later = SignedRecoveryGrant::sign(serde_json::from_value(later)?, &authority.signer)?;
    let mut after_coverage = request;
    after_coverage.now_unix_ms = 200_000;
    assert_eq!(
        verify_recovery_declassification(
            &later,
            &after_coverage,
            &expected,
            &coverage,
            &authority.keys
        )
        .err(),
        Some(DeclassificationError::Expired),
        "verified coverage keeps its own validity window under a later trusted grant"
    );
    Ok(())
}

fn assert_recovery_grant_trust(
    grant: &SignedRecoveryGrant,
    request: &DeclassificationVerificationRequest,
    expected: &RecoveryGrantBindingV1,
    coverage: &VerifiedRecoveryCoverage,
    selected: &chio_core_types::PublicKey,
) -> Result {
    use chio_core_types::{AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver};
    use std::cell::RefCell;

    struct Probe {
        keys: DisjointRoleKeys,
        substitute: Option<KeyId>,
        calls: RefCell<Vec<(AuthorityRole, KeyId)>>,
    }
    impl RoleKeyResolver for Probe {
        fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
            self.calls.borrow_mut().push((role, *id));
            self.keys
                .resolve(role, self.substitute.as_ref().unwrap_or(id))
        }
    }

    let record = request
        .trusted_authorities
        .iter()
        .find_map(|(id, pin)| (pin.as_bytes() == selected.as_bytes()).then_some(id))
        .ok_or("missing independently selected host key")?;
    let role = AuthorityRole::FlowRecovery;
    let other = Keypair::from_seed(&[144; 32]).public_key();
    assert_ne!(other.id(), selected.id());
    let mut probe = Probe {
        keys: DisjointRoleKeys::from_pins([(role, selected.clone())])?,
        substitute: None,
        calls: RefCell::new(Vec::new()),
    };
    let verify = |resolver: &Probe,
                  input: &DeclassificationVerificationRequest,
                  binding: &RecoveryGrantBindingV1,
                  lookup: bool| {
        let result = verify_recovery_declassification(grant, input, binding, coverage, resolver);
        let calls = resolver.calls.take();
        if lookup {
            assert_eq!(calls, [(role, selected.id())]);
        } else {
            assert!(calls.is_empty(), "unexpected lookup: {calls:?}");
        }
        result
    };
    let valid = |resolver: &Probe| -> Result {
        let verified = verify(resolver, request, expected, true)?;
        assert_eq!(verified.authority_key_id(), record);
        assert_eq!(verified.authority_key().as_bytes(), selected.as_bytes());
        Ok(())
    };

    valid(&probe)?;
    let untrusted = Some(DeclassificationError::UntrustedAuthority);
    probe
        .keys
        .reload([(AuthorityRole::SemanticRootRecovery, selected.clone())])?;
    assert_eq!(verify(&probe, request, expected, true).err(), untrusted);
    probe.keys.reload([(role, other.clone())])?;
    assert_eq!(verify(&probe, request, expected, true).err(), untrusted);
    probe.keys.reload([])?;
    assert_eq!(verify(&probe, request, expected, true).err(), untrusted);

    // Both keys are enrolled. A reply for the other key still cannot replace the host pin.
    probe
        .keys
        .reload([(role, selected.clone()), (role, other.clone())])?;
    probe.substitute = Some(other.id());
    assert_eq!(verify(&probe, request, expected, true).err(), untrusted);
    probe.substitute = None;
    valid(&probe)?;

    // The resolver cannot repair a wrong or missing host selection.
    let mut wrong = request.clone();
    assert!(wrong
        .trusted_authorities
        .insert(record.clone(), other)
        .is_some());
    assert_eq!(verify(&probe, &wrong, expected, false).err(), untrusted);
    let mut missing = request.clone();
    assert!(missing.trusted_authorities.remove(record).is_some());
    assert_eq!(verify(&probe, &missing, expected, false).err(), untrusted);

    let mut changed = expected.clone();
    changed.isolation_epoch = SafeInteger::new(2)?;
    assert_ne!(changed.isolation_epoch, expected.isolation_epoch);
    assert_eq!(
        verify(&probe, &wrong, &changed, false).err(),
        Some(DeclassificationError::BindingMismatch)
    );
    missing.destination_id = DestinationId::new("foreign-recipient")?;
    assert_ne!(missing.destination_id, request.destination_id);
    assert_eq!(
        verify(&probe, &missing, expected, false).err(),
        Some(DeclassificationError::BindingMismatch)
    );
    valid(&probe)
}

/// Coverage over the fixture after `mutate` changes the reviewed action and the
/// approval and attestations are recomputed and re-signed over that action.
fn reapproved(
    mutate: impl FnOnce(&mut ActionIntentV1) -> Result,
) -> Result<Option<DeclassificationError>> {
    let mut f = Fixture::new()?;
    mutate(&mut f.action)?;
    f.reapprove_action()?;
    Ok(f.verify(f.proofs.clone(), 150_000).err())
}

#[test]
fn coverage_requires_the_exact_reviewed_action() -> Result {
    assert_eq!(
        reapproved(|_| Ok(()))?,
        None,
        "recomputing and re-signing an unchanged action verifies"
    );

    let mut unreviewed = Fixture::new()?;
    unreviewed.action.workflow_id = WorkflowId::new("foreign-workflow")?;
    assert_eq!(
        unreviewed.verify(unreviewed.proofs.clone(), 150_000).err(),
        Some(DeclassificationError::BindingMismatch),
        "the approval must name the digest of the presented action"
    );

    assert_eq!(
        reapproved(|action| {
            action.authorization_requirements.validity_ceiling_unix_ms = SafeInteger::new(190_000)?;
            Ok(())
        })?,
        Some(DeclassificationError::BindingMismatch),
        "the action must embed the independently selected requirements"
    );
    assert_eq!(
        reapproved(|action| {
            action.scope.process_id = ProcessId::new("foreign-process")?;
            Ok(())
        })?,
        Some(DeclassificationError::BindingMismatch),
        "the action scope must be the approval scope"
    );
    assert_eq!(
        reapproved(|action| {
            action.basis = BasisDigest::from_bytes([9; 32]);
            Ok(())
        })?,
        Some(DeclassificationError::BindingMismatch),
        "the action basis must be the independently selected basis"
    );
    assert_eq!(
        reapproved(|action| {
            action.authority_scope = AuthorityScopeDigest::from_bytes([9; 32]);
            Ok(())
        })?,
        Some(DeclassificationError::BindingMismatch),
        "the action authority scope must be the requirements issuer scope"
    );
    assert_eq!(
        reapproved(|action| {
            action.isolation_epoch = SafeInteger::new(7)?;
            action.semantic_request = SemanticRequestDigest::from_bytes([9; 32]);
            Ok(())
        })?,
        None,
        "fields reviewed only through the action digest verify once re-approved"
    );
    Ok(())
}

#[test]
fn disclosure_obligations_refuse_above_the_obligation_bound() -> Result {
    let owners = (0..MAX_RECOVERY_OBLIGATIONS)
        .map(|index| {
            let owner = PrincipalId::new(format!("owner:{index:02}"))?;
            Ok((owner.clone(), BTreeSet::from([owner])))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let at_bound = InformationLabel::try_known(owners.clone(), BTreeSet::new())?;
    assert_eq!(
        required_recovery_disclosure_obligations(&at_bound, &InformationLabel::bottom())?
            .as_slice()
            .len(),
        MAX_RECOVERY_OBLIGATIONS
    );
    let over =
        InformationLabel::try_known(owners, BTreeSet::from([Compartment::new("restricted")?]))?;
    assert_eq!(
        required_recovery_disclosure_obligations(&over, &InformationLabel::bottom()).err(),
        Some(DeclassificationError::InvalidTarget),
        "65 required releases refuse with the existing InvalidTarget contract"
    );
    Ok(())
}

#[test]
fn multi_attestation_coverage_digest_matches_the_golden_value() -> Result {
    let fixture = corpus()?;
    let requirements: AuthorizationRequirementsV1 =
        serde_json::from_value(fixture["requirements"].clone())?;
    let approval: ApprovalIntentV1 = serde_json::from_value(fixture["approval_intent"].clone())?;
    let action: ActionIntentV1 = serde_json::from_value(fixture["action"].clone())?;
    let [template]: [Signed; 1] = serde_json::from_value(fixture["coverage"].clone())?;
    let mut proofs = Vec::new();
    let mut assignments = BTreeMap::new();
    let mut pins = Vec::new();
    for (index, name) in ["approver:a", "approver:b", "approver:c"]
        .into_iter()
        .enumerate()
    {
        let key = key(index, 61)?;
        pins.push((crypto::AuthorityRole::FlowRecovery, key.public_key()));
        let mut body = template.body().clone();
        body.issuer_id = IssuerId::new(&format!("issuer:{name}"))?;
        body.principal = PrincipalId::new(name)?;
        assignments.insert(
            body.issuer_id.clone(),
            RecoveryAuthorityAssignment {
                principal: body.principal.clone(),
                key: key.public_key().id(),
                obligations: body.obligations.as_slice().iter().cloned().collect(),
            },
        );
        proofs.push(Signed::sign(body, &key)?);
    }
    proofs.reverse();
    let now = approval
        .issued_at_unix_ms
        .get()
        .checked_add(1)
        .ok_or("approval fixture timestamp overflow")?;
    let coverage = verify_recovery_coverage(
        &approval,
        &requirements,
        &action,
        action.basis,
        &NonEmptyBoundedList::new(proofs)?,
        RecoveryAuthorityTrust {
            assignments: &assignments,
            keys: &crypto::DisjointRoleKeys::from_pins(pins)?,
        },
        now,
    )?;
    assert_eq!(
        coverage.digest(),
        CoverageDigest::from_bytes([
            214, 152, 78, 40, 72, 165, 155, 65, 53, 117, 172, 108, 252, 255, 67, 136, 157, 53, 51,
            223, 181, 141, 28, 176, 34, 193, 178, 20, 169, 198, 140, 244,
        ]),
        "three corpus-bound attestations ordered by principal, then issuer"
    );
    Ok(())
}

#[test]
fn coverage_rejects_duplicate_principal_issuer() -> Result {
    let f = Fixture::new()?;
    let mut duplicate = f.proofs[0].body().clone();
    duplicate.issued_at_unix_ms = SafeInteger::new(100_001)?;
    let mut proofs = f.proofs.clone();
    proofs.push(Signed::sign(duplicate, &f.keys[0])?);
    assert_eq!(
        f.verify(proofs, 150_000).err(),
        Some(DeclassificationError::BindingMismatch)
    );
    Ok(())
}

#[test]
fn coverage_refuses_unresolved_and_wrong_role_assignments() -> Result {
    let f = Fixture::new()?;
    let proofs = Attestations::new(f.proofs.clone())?;
    for keys in [
        crypto::DisjointRoleKeys::from_pins([])?,
        crypto::DisjointRoleKeys::from_pins(f.keys.iter().map(|key| {
            (
                crypto::AuthorityRole::SemanticRootRecovery,
                key.public_key(),
            )
        }))?,
    ] {
        assert_eq!(
            verify_recovery_coverage(
                &f.approval,
                &f.requirements,
                &f.action,
                f.basis,
                &proofs,
                RecoveryAuthorityTrust {
                    assignments: &f.assignments,
                    keys: &keys,
                },
                150_000,
            )
            .err(),
            Some(DeclassificationError::UntrustedAuthority)
        );
    }
    Ok(())
}

#[test]
fn coverage_digest_binds_signer_and_body() -> Result {
    let mut f = Fixture::new()?;
    let original = f.verify(f.proofs.clone(), 150_000)?.digest();
    let mut body = f.proofs[0].body().clone();
    let mut changed = f.proofs.clone();
    body.issued_at_unix_ms = SafeInteger::new(100_001)?;
    changed[0] = Signed::sign(body, &f.keys[0])?;
    assert_ne!(original, f.verify(changed, 150_000)?.digest());
    let body = f.proofs[0].body().clone();
    let replacement = Keypair::from_seed(&[241; 32]);
    f.assignments
        .get_mut(&body.issuer_id)
        .ok_or("missing issuer")?
        .key = replacement.public_key().id();
    f.proofs[0] = Signed::sign(body, &replacement)?;
    f.keys[0] = replacement;
    assert_ne!(original, f.verify(f.proofs.clone(), 150_000)?.digest());
    Ok(())
}

const COVERAGE_V1: &[u8] = b"chio.recovery.authority-coverage.v1\0";
const COVERAGE_V2: &[u8] = b"chio.recovery.authority-coverage.v2\0";

fn ordered_proofs(proofs: &[Signed]) -> Vec<&Signed> {
    let mut ordered: Vec<_> = proofs.iter().collect();
    ordered.sort_by_key(|p| (&p.body().principal, &p.body().issuer_id));
    ordered
}

fn coverage_hash(prefix: &[u8], canonical: &[u8]) -> CoverageDigest {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(prefix);
    hash.update(canonical);
    CoverageDigest::from_bytes(hash.finalize().into())
}

// Reconstruct the reference bytes independently. This does not verify a proof.
fn independent_digest(proofs: &[Signed], prefix: &[u8]) -> Result<CoverageDigest> {
    let refs: Vec<_> = ordered_proofs(proofs)
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "signer_id": p.authority_key().id().to_hex(),
                "body": p.body(),
            })
        })
        .collect();
    Ok(coverage_hash(prefix, &canonical_json_bytes(&refs)?))
}

#[test]
fn coverage_does_not_count_unverified_proofs() -> Result {
    let f = Fixture::new()?;
    let original = f.verify(f.proofs.clone(), 150_000)?.digest();
    let mut edited = serde_json::to_value(&f.proofs[0])?;
    edited["body"]["expires_at_unix_ms"] = serde_json::json!(199_999);
    let mut proofs = f.proofs.clone();
    proofs[0] = serde_json::from_value(edited)?;
    let digest = independent_digest(&proofs, COVERAGE_V2)?;
    assert_ne!(digest, original);
    assert_eq!(
        f.verify(proofs.clone(), 150_000).err(),
        Some(DeclassificationError::InvalidSignature)
    );
    // The identical references become valid only after signing the edited body.
    proofs[0] = Signed::sign(proofs[0].body().clone(), &f.keys[0])?;
    assert_eq!(digest, f.verify(proofs, 150_000)?.digest());
    Ok(())
}

// Exercise the same in-memory step as xtask without rewriting any stored vector.
#[path = "../../../../xtask/src/recovery_authority_vectors/coverage.rs"]
mod vector_coverage;

#[test]
fn coverage_matches_xtask_vector() -> Result {
    let mut fixture = corpus()?;
    let body = fixture["coverage"][0]["body"].clone();
    vector_coverage::sign_coverage(&mut fixture)?;
    let [proof]: [Signed; 1] = serde_json::from_value(fixture["coverage"].clone())?;
    assert_eq!(serde_json::to_value(proof.body())?, body);
    let digest: CoverageDigest =
        serde_json::from_value(fixture["grant"]["body"]["recovery"]["coverage_digest"].clone())?;
    assert_eq!(
        digest,
        independent_digest(std::slice::from_ref(&proof), COVERAGE_V2)?
    );
    coverage_matches_flow_verifier(&fixture, proof, digest)
}

fn coverage_matches_flow_verifier(
    fixture: &serde_json::Value,
    proof: Signed,
    digest: CoverageDigest,
) -> Result {
    let (approval, requirements, action, verified, now) = corpus_coverage(fixture)?;
    // The generator evaluates the same assignment at this fixed instant.
    assert_eq!(now, 1_791_246_330_024);
    assert_eq!(verified.digest(), digest);
    let (assignments, keys) = corpus_reviewer()?;
    let trust = || RecoveryAuthorityTrust {
        assignments: &assignments,
        keys: &keys,
    };
    let retained = |proofs: &Attestations| {
        verify_retained_recovery_coverage_digest(
            &approval,
            &requirements,
            &action,
            action.basis,
            proofs,
            trust(),
            now,
        )
    };
    assert_eq!(retained(&Attestations::new(vec![proof.clone()])?)?, digest);

    let other = Keypair::from_seed(&[143; 32]);
    let foreign = Signed::sign(proof.body().clone(), &other)?;
    assert!(foreign.verify_signature(&other.public_key())?);
    for (bundle, error) in [
        (
            vec![proof.clone(), proof],
            DeclassificationError::BindingMismatch,
        ),
        (vec![foreign], DeclassificationError::UntrustedAuthority),
    ] {
        let proofs = Attestations::new(bundle)?;
        assert_eq!(
            verify_recovery_coverage(
                &approval,
                &requirements,
                &action,
                action.basis,
                &proofs,
                trust(),
                now,
            )
            .err(),
            Some(error)
        );
        assert_eq!(retained(&proofs).err(), Some(error));
    }
    Ok(())
}

#[test]
fn coverage_digest_survives_resigning() -> Result {
    // Opposite principal and issuer order catches an issuer-first sort.
    let mut f = Fixture::owners(2)?;
    let obligations = f.requirements.obligations.as_slice().to_vec();
    f.attest(
        key(0, 11)?,
        "issuer-z",
        "alice",
        vec![obligations[0].clone()],
    )?;
    f.attest(key(1, 11)?, "issuer-a", "bob", vec![obligations[1].clone()])?;
    let original = f.verify(f.proofs.clone(), 150_000)?.digest();
    let mut fresh = Vec::new();
    for (proof, key) in f.proofs.iter().zip(&f.keys).rev() {
        fresh.push(Signed::sign(proof.body().clone(), key)?);
    }
    assert_eq!(original, independent_digest(&fresh, COVERAGE_V2)?);
    assert_eq!(original, f.verify(fresh, 150_000)?.digest());
    Ok(())
}

#[test]
fn coverage_rejects_wrong_domain() -> Result {
    let authority = GrantAuthority::provision()?;
    let fixture = corpus()?;
    let case = narrowed_grant(&fixture)?;
    let grant = SignedRecoveryGrant::sign(serde_json::from_value(case.body)?, &authority.signer)?;
    let request = corpus_request(
        &fixture,
        &grant,
        case.source_label,
        150_000,
        authority.pin.clone(),
    )?;
    verify_recovery_declassification(
        &grant,
        &request,
        &case.expected,
        &case.coverage,
        &authority.keys,
    )?;
    let digest = case.coverage.digest();
    assert_eq!(digest, independent_digest(&case.proofs, COVERAGE_V2)?);
    let envelopes = canonical_json_bytes(&ordered_proofs(&case.proofs))?;
    for wrong in [
        coverage_hash(COVERAGE_V1, &envelopes),
        coverage_hash(COVERAGE_V2, &envelopes),
        independent_digest(&case.proofs, COVERAGE_V1)?,
        independent_digest(&case.proofs, b"chio.recovery.action-intent.v1\0")?,
    ] {
        assert_ne!(wrong, digest);
        let mut expected = case.expected.clone();
        expected.coverage_digest = wrong;
        let mut body = grant.body().clone();
        body.recovery = expected.clone();
        let changed = SignedRecoveryGrant::sign(body, &authority.signer)?;
        assert!(changed.verify_signature(&authority.pin)?);
        assert_eq!(
            verify_recovery_declassification(
                &changed,
                &request,
                &expected,
                &case.coverage,
                &authority.keys,
            )
            .err(),
            Some(DeclassificationError::BindingMismatch)
        );
    }
    Ok(())
}
