//! Digest-addressed filing artifacts retained by the single-operator runtime.

use chio_finding::{
    audit_epoch_precommitment_sha256, verify_signed_admission,
    verify_signed_audit_epoch, verify_signed_audit_round_authorization, verify_signed_profile,
    SignedFindingAdmission, SignedFindingMarketTerms,
};
use chio_core::receipt::lineage::SignedBodyRef;
use chio_open_market::fee_schedule::SignedOpenMarketFeeSchedule;
use chio_open_market::finding_audit::select_audit_targets;
use chio_store_sqlite::{
    FindingOperatorBundleArtifactIndex, FindingOperatorBundleArtifactKind,
    FindingOperatorBundleStoreError, FindingOperatorRetainedPolicyArtifactKind,
    FindingOperatorRetainedPolicyRole, SqliteFindingOperatorBundleStore,
};

use super::finding_challenge_coordinator::{FindingAuditRound, FindingFilingResolver};
use super::finding_operator_bundle::FindingOperatorBundle;
use super::{FindingAuthorityPin, FindingMarketConfig};

/// Resolver over the exact durable bundles admitted by this operator.
/// Unsupported artifact families return `None`, which keeps later challenge
/// phases fail closed instead of inventing historical policy.
pub struct FindingOperatorFilingResolver {
    bundles: SqliteFindingOperatorBundleStore,
    market: FindingMarketConfig,
}

struct IndexedOperatorBundle {
    bundle: FindingOperatorBundle,
    authority_policy_json: Option<Vec<u8>>,
}

impl FindingOperatorFilingResolver {
    pub fn new(
        bundles: SqliteFindingOperatorBundleStore,
        market: FindingMarketConfig,
    ) -> Result<Self, String> {
        market.validate().map_err(|error| error.to_string())?;
        Ok(Self { bundles, market })
    }

    fn indexed_bundle(
        &self,
        kind: FindingOperatorBundleArtifactKind,
        reference: &SignedBodyRef,
    ) -> Result<Option<IndexedOperatorBundle>, String> {
        let record = match self.bundles.get_by_artifact(kind, &reference.to_hex()) {
            Ok(record) => record,
            Err(FindingOperatorBundleStoreError::NotFound) => return Ok(None),
            Err(error) => return Err(error.to_string()),
        };
        let bundle: FindingOperatorBundle = chio_core::canonical::UntrustedJsonText::from_wire(
            &record.bundle_json,
            64 * 1024 * 1024,
        )
        .and_then(|input| input.decode_signed())
        .map_err(|error| error.code().to_owned())?;
        if artifact_ref(&bundle, kind)? != *reference {
            return Err("retained operator bundle artifact index is inconsistent".to_owned());
        }
        Ok(Some(IndexedOperatorBundle {
            bundle,
            authority_policy_json: record.authority_policy_json,
        }))
    }

    fn retained_policy(
        &self,
        artifact_kind: FindingOperatorRetainedPolicyArtifactKind,
        reference: &SignedBodyRef,
        policy_role: FindingOperatorRetainedPolicyRole,
    ) -> Result<Option<FindingAuthorityPin>, String> {
        let record = match self.bundles.get_retained_challenge_policy(
            artifact_kind,
            &reference.to_hex(),
            policy_role,
        ) {
            Ok(record) => record,
            Err(FindingOperatorBundleStoreError::NotFound) => return Ok(None),
            Err(error) => return Err(error.to_string()),
        };
        let policy: FindingAuthorityPin = chio_core::canonical::UntrustedJsonText::from_wire(
            &record.policy_json,
            64 * 1024 * 1024,
        )
        .and_then(|input| input.decode_signed())
        .map_err(|error| error.code().to_owned())?;
        policy
            .validate("retained challenge authority")
            .map_err(|_| "retained challenge authority policy is invalid".to_owned())?;
        Ok(Some(policy))
    }

    fn retain_policy(
        &self,
        artifact_kind: FindingOperatorRetainedPolicyArtifactKind,
        reference: &SignedBodyRef,
        policy_role: FindingOperatorRetainedPolicyRole,
        policy: &FindingAuthorityPin,
        expected: &FindingAuthorityPin,
    ) -> Result<(), String> {
        policy
            .validate("retained challenge authority")
            .map_err(|_| "retained challenge authority policy is invalid".to_owned())?;
        if policy != expected {
            return Err("retained challenge authority policy is not configured".to_owned());
        }
        let policy_json =
            chio_core::canonical_json_bytes(policy).map_err(|error| error.to_string())?;
        self.bundles
            .put_retained_challenge_policy(
                artifact_kind,
                &reference.to_hex(),
                policy_role,
                &policy_json,
            )
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    pub fn retain_governance_case_policy(
        &self,
        reference: &SignedBodyRef,
        policy: &FindingAuthorityPin,
    ) -> Result<(), String> {
        self.retain_policy(
            FindingOperatorRetainedPolicyArtifactKind::GovernanceCase,
            reference,
            FindingOperatorRetainedPolicyRole::Governance,
            policy,
            &self.market.governance_authority,
        )
    }

    pub fn retain_governance_activation_policy(
        &self,
        reference: &SignedBodyRef,
        policy: &FindingAuthorityPin,
    ) -> Result<(), String> {
        self.retain_policy(
            FindingOperatorRetainedPolicyArtifactKind::TrustActivation,
            reference,
            FindingOperatorRetainedPolicyRole::Governance,
            policy,
            &self.market.governance_authority,
        )
    }

    pub fn retain_audit_epoch_policies(
        &self,
        reference: &SignedBodyRef,
        audit_policy: &FindingAuthorityPin,
        randomness_policy: &FindingAuthorityPin,
    ) -> Result<(), String> {
        self.retain_policy(
            FindingOperatorRetainedPolicyArtifactKind::AuditEpoch,
            reference,
            FindingOperatorRetainedPolicyRole::AuditAuthority,
            audit_policy,
            &self.market.audit_authority,
        )?;
        self.retain_policy(
            FindingOperatorRetainedPolicyArtifactKind::AuditEpoch,
            reference,
            FindingOperatorRetainedPolicyRole::RandomnessWitness,
            randomness_policy,
            &self.market.audit_randomness_witness,
        )
    }

    pub fn retain_audit_authorization_policy(
        &self,
        reference: &SignedBodyRef,
        policy: &FindingAuthorityPin,
    ) -> Result<(), String> {
        self.retain_policy(
            FindingOperatorRetainedPolicyArtifactKind::AuditAuthorization,
            reference,
            FindingOperatorRetainedPolicyRole::Governance,
            policy,
            &self.market.governance_root,
        )
    }

    /// Validate and retain one fully published audit round and every
    /// historical authority policy needed to replay it after rotation.
    pub fn retain_audit_round(&self, round: &FindingAuditRound) -> Result<SignedBodyRef, String> {
        let epoch_ref = round
            .epoch
            .statement
            .body_ref()
            .map_err(|error| error.to_string())?;
        let authorization_ref = round
            .authorization
            .body_ref()
            .map_err(|error| error.to_string())?;
        if round.epoch.statement.body.authorization_ref != authorization_ref {
            return Err("audit round does not bind its authorization envelope".to_owned());
        }
        if round.authorization.body.epoch_precommitment_sha256
            != audit_epoch_precommitment_sha256(&round.epoch.statement.body)
                .map_err(|error| error.to_string())?
        {
            return Err("audit round authorization does not bind its epoch".to_owned());
        }
        if round.authorization.body.authorized_at > round.epoch.statement.body.committed_at
            || round.authorization.body.expires_at <= round.epoch.statement.body.committed_at
        {
            return Err("audit round authorization does not cover commitment time".to_owned());
        }
        for (label, policy, acted_at) in [
            (
                "audit authority",
                &self.market.audit_authority,
                round.epoch.statement.body.committed_at,
            ),
            (
                "audit randomness witness",
                &self.market.audit_randomness_witness,
                round.epoch.statement.body.seed_witnessed_at,
            ),
            (
                "audit governance",
                &self.market.governance_root,
                round.authorization.body.authorized_at,
            ),
        ] {
            policy.validate(label).map_err(|error| error.to_string())?;
            if !policy.covers(acted_at) {
                return Err(format!("{label} policy does not cover the signed action"));
            }
        }
        let audit_key = self
            .market
            .audit_authority
            .key()
            .map_err(|error| error.to_string())?;
        let witness_key = self
            .market
            .audit_randomness_witness
            .key()
            .map_err(|error| error.to_string())?;
        let governance_key = self
            .market
            .governance_root
            .key()
            .map_err(|error| error.to_string())?;
        verify_signed_audit_epoch(
            &round.epoch,
            &audit_key.id(),
            &witness_key.id(),
            &self.market,
        )
        .map_err(|_| "audit round epoch signature is invalid".to_owned())?;
        verify_signed_audit_round_authorization(
            &round.authorization,
            &governance_key.id(),
            &self.market,
        )
        .map_err(|_| "audit round authorization signature is invalid".to_owned())?;
        select_audit_targets(
            &round.epoch,
            &audit_key.id(),
            &witness_key.id(),
            &self.market,
            &round.revealed_seed,
            &round.eligible,
        )
        .map_err(|_| "audit round selection inputs are invalid".to_owned())?;
        let round_json =
            chio_core::canonical_json_bytes(round).map_err(|error| error.to_string())?;

        self.retain_audit_epoch_policies(
            &epoch_ref,
            &self.market.audit_authority,
            &self.market.audit_randomness_witness,
        )?;
        self.retain_audit_authorization_policy(
            &authorization_ref,
            &self.market.governance_root,
        )?;
        self.bundles
            .put_audit_round(&epoch_ref.to_hex(), &round_json)
            .map_err(|error| error.to_string())?;
        Ok(epoch_ref)
    }
}

/// Derive the four challenge-facing signed-envelope indexes carried by one
/// verified operator bundle, retaining the exact venue and governance policies
/// that authenticate its admission and verifier profile.
pub fn finding_operator_bundle_artifact_indexes(
    bundle: &FindingOperatorBundle,
    market: &FindingMarketConfig,
) -> Result<[FindingOperatorBundleArtifactIndex; 4], String> {
    market.validate().map_err(|error| error.to_string())?;
    let venue = market.venue.key().map_err(|error| error.to_string())?;
    if !market.venue.covers(bundle.admission.body.issued_at)
        || verify_signed_admission(&bundle.admission, &venue.id(), &market.venue_id, market)
            .is_err()
    {
        return Err("venue policy does not authenticate the indexed admission".to_owned());
    }
    let governance = market
        .governance_root
        .key()
        .map_err(|error| error.to_string())?;
    if !market
        .governance_root
        .covers(bundle.verifier_profile.body.issued_at)
        || verify_signed_profile(&bundle.verifier_profile, &governance.id(), market).is_err()
    {
        return Err(
            "governance policy does not authenticate the indexed verifier profile".to_owned(),
        );
    }
    let venue_policy_json =
        chio_core::canonical_json_bytes(&market.venue).map_err(|error| error.to_string())?;
    let governance_policy_json = chio_core::canonical_json_bytes(&market.governance_root)
        .map_err(|error| error.to_string())?;
    let index = |kind, authority_policy_json| -> Result<_, String> {
        Ok(FindingOperatorBundleArtifactIndex {
            kind,
            envelope_sha256: artifact_ref(bundle, kind)?.to_hex(),
            authority_policy_json,
        })
    };
    Ok([
        index(FindingOperatorBundleArtifactKind::FeeSchedule, None)?,
        index(
            FindingOperatorBundleArtifactKind::Admission,
            Some(venue_policy_json),
        )?,
        index(
            FindingOperatorBundleArtifactKind::VerifierProfile,
            Some(governance_policy_json),
        )?,
        index(FindingOperatorBundleArtifactKind::MarketTerms, None)?,
    ])
}

fn artifact_ref(
    bundle: &FindingOperatorBundle,
    kind: FindingOperatorBundleArtifactKind,
) -> Result<SignedBodyRef, String> {
    match kind {
        FindingOperatorBundleArtifactKind::FeeSchedule => bundle.fee_schedule.body_ref(),
        FindingOperatorBundleArtifactKind::Admission => bundle.admission.body_ref(),
        FindingOperatorBundleArtifactKind::VerifierProfile => bundle.verifier_profile.body_ref(),
        FindingOperatorBundleArtifactKind::MarketTerms => bundle.market_terms.body_ref(),
    }
    .map_err(|error| error.to_string())
}

impl FindingFilingResolver for FindingOperatorFilingResolver {
    fn fee_schedule(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<SignedOpenMarketFeeSchedule>, String> {
        Ok(self
            .indexed_bundle(
                FindingOperatorBundleArtifactKind::FeeSchedule,
                reference,
            )?
            .map(|indexed| indexed.bundle.fee_schedule))
    }

    fn audit_round(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<FindingAuditRound>, String> {
        let record = match self.bundles.get_audit_round(&reference.to_hex()) {
            Ok(record) => record,
            Err(FindingOperatorBundleStoreError::NotFound) => return Ok(None),
            Err(error) => return Err(error.to_string()),
        };
        let round: FindingAuditRound = chio_core::canonical::UntrustedJsonText::from_wire(
            &record.round_json,
            64 * 1024 * 1024,
        )
        .and_then(|input| input.decode_signed())
        .map_err(|error| error.code().to_owned())?;
        if round
            .epoch
            .statement
            .body_ref()
            .map_err(|error| error.to_string())?
            != *reference
        {
            return Err("retained audit round does not match its epoch digest".to_owned());
        }
        Ok(Some(round))
    }

    fn admission_for_backing(
        &self,
        finding_id: &str,
        listing_id: &str,
        reference: &SignedBodyRef,
    ) -> Result<Option<SignedFindingAdmission>, String> {
        let record = match self.bundles.get(finding_id) {
            Ok(record) => record,
            Err(FindingOperatorBundleStoreError::NotFound) => return Ok(None),
            Err(error) => return Err(error.to_string()),
        };
        let bundle: FindingOperatorBundle = chio_core::canonical::UntrustedJsonText::from_wire(
            &record.bundle_json,
            64 * 1024 * 1024,
        )
        .and_then(|input| input.decode_signed())
        .map_err(|error| error.code().to_owned())?;
        let admission = bundle.admission;
        Ok((admission.body.finding_id == finding_id
            && admission.body.listing_id == listing_id
            && admission.body.backing_ref == *reference)
            .then_some(admission))
    }

    fn admission_by_ref(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<SignedFindingAdmission>, String> {
        Ok(self
            .indexed_bundle(
                FindingOperatorBundleArtifactKind::Admission,
                reference,
            )?
            .map(|indexed| indexed.bundle.admission))
    }

    fn venue_policy_for_admission(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<FindingAuthorityPin>, String> {
        let Some(indexed) = self.indexed_bundle(
            FindingOperatorBundleArtifactKind::Admission,
            reference,
        )?
        else {
            return Ok(None);
        };
        let Some(policy_json) = indexed.authority_policy_json else {
            return Ok(None);
        };
        let policy: FindingAuthorityPin =
            chio_core::canonical::UntrustedJsonText::from_wire(&policy_json, 64 * 1024 * 1024)
                .and_then(|input| input.decode_signed())
                .map_err(|error| error.code().to_owned())?;
        let key = policy
            .validate("retained venue")
            .map_err(|error| error.to_string())?;
        if !policy.covers(indexed.bundle.admission.body.issued_at)
            || verify_signed_admission(
                &indexed.bundle.admission,
                &key.id(),
                &indexed.bundle.admission.body.venue_id,
                &self.market,
            )
            .is_err()
        {
            return Err("retained venue policy does not authenticate its admission".to_owned());
        }
        Ok(Some(policy))
    }

    fn governance_policy_for_profile(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<FindingAuthorityPin>, String> {
        let Some(indexed) = self.indexed_bundle(
            FindingOperatorBundleArtifactKind::VerifierProfile,
            reference,
        )?
        else {
            return Ok(None);
        };
        let Some(policy_json) = indexed.authority_policy_json else {
            return Ok(None);
        };
        let policy: FindingAuthorityPin =
            chio_core::canonical::UntrustedJsonText::from_wire(&policy_json, 64 * 1024 * 1024)
                .and_then(|input| input.decode_signed())
                .map_err(|error| error.code().to_owned())?;
        let key = policy
            .validate("retained governance")
            .map_err(|error| error.to_string())?;
        if !policy.covers(indexed.bundle.verifier_profile.body.issued_at)
            || verify_signed_profile(&indexed.bundle.verifier_profile, &key.id(), &self.market)
                .is_err()
        {
            return Err(
                "retained governance policy does not authenticate its verifier profile".to_owned(),
            );
        }
        Ok(Some(policy))
    }

    fn governance_policy_for_case(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<FindingAuthorityPin>, String> {
        self.retained_policy(
            FindingOperatorRetainedPolicyArtifactKind::GovernanceCase,
            reference,
            FindingOperatorRetainedPolicyRole::Governance,
        )
    }

    fn governance_policy_for_activation(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<FindingAuthorityPin>, String> {
        self.retained_policy(
            FindingOperatorRetainedPolicyArtifactKind::TrustActivation,
            reference,
            FindingOperatorRetainedPolicyRole::Governance,
        )
    }

    fn penalty_policy_for_penalty(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<FindingAuthorityPin>, String> {
        self.retained_policy(
            FindingOperatorRetainedPolicyArtifactKind::Penalty,
            reference,
            FindingOperatorRetainedPolicyRole::PenaltyAuthority,
        )
    }

    fn retain_penalty_policy(
        &self,
        reference: &SignedBodyRef,
        policy: &FindingAuthorityPin,
    ) -> Result<(), String> {
        self.retain_policy(
            FindingOperatorRetainedPolicyArtifactKind::Penalty,
            reference,
            FindingOperatorRetainedPolicyRole::PenaltyAuthority,
            policy,
            &self.market.market_penalty,
        )
    }

    fn evaluator_policy_for_outcome(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<FindingAuthorityPin>, String> {
        self.retained_policy(
            FindingOperatorRetainedPolicyArtifactKind::ChallengeOutcome,
            reference,
            FindingOperatorRetainedPolicyRole::Evaluator,
        )
    }

    fn retain_evaluator_policy(
        &self,
        reference: &SignedBodyRef,
        policy: &FindingAuthorityPin,
    ) -> Result<(), String> {
        self.retain_policy(
            FindingOperatorRetainedPolicyArtifactKind::ChallengeOutcome,
            reference,
            FindingOperatorRetainedPolicyRole::Evaluator,
            policy,
            &self.market.challenge_evaluator,
        )
    }

    fn audit_policy_for_epoch(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<FindingAuthorityPin>, String> {
        self.retained_policy(
            FindingOperatorRetainedPolicyArtifactKind::AuditEpoch,
            reference,
            FindingOperatorRetainedPolicyRole::AuditAuthority,
        )
    }

    fn randomness_witness_policy_for_epoch(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<FindingAuthorityPin>, String> {
        self.retained_policy(
            FindingOperatorRetainedPolicyArtifactKind::AuditEpoch,
            reference,
            FindingOperatorRetainedPolicyRole::RandomnessWitness,
        )
    }

    fn governance_policy_for_audit_authorization(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<FindingAuthorityPin>, String> {
        self.retained_policy(
            FindingOperatorRetainedPolicyArtifactKind::AuditAuthorization,
            reference,
            FindingOperatorRetainedPolicyRole::Governance,
        )
    }

    fn market_terms(
        &self,
        reference: &SignedBodyRef,
    ) -> Result<Option<SignedFindingMarketTerms>, String> {
        Ok(self
            .indexed_bundle(
                FindingOperatorBundleArtifactKind::MarketTerms,
                reference,
            )?
            .map(|indexed| indexed.bundle.market_terms))
    }
}
