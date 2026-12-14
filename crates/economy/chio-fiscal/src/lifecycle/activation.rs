use chio_core_types::receipt::lineage::SignedBodyRef;
use std::collections::BTreeSet;

use chio_core_types::crypto::{KeyId, RoleSigner};
use chio_core_types::receipt::lineage::SignedExportEnvelope;
use serde::{Deserialize, Serialize};

use crate::{
    FiscalDomain, FiscalError, SignedFiscalSchedule, VerifiedFiscalCharter, VerifiedFiscalSchedule,
};

use crate::fiscal::verify_schedule_issuer;

use super::continuity::{FiscalStagedTransition, VerifiedFiscalActivationAuthority};
use super::proposal::{
    FiscalAdmissionTrustRegistry, FiscalProposalAdmissionState, FiscalProposalAdmissionStatus,
    FiscalProposalTarget, VerifiedFiscalProposal, VerifiedFiscalProposalAdmission,
};
use super::support::{
    lifecycle_digest, require_digest, require_positive, statement_ref, verify_envelope,
};

pub const FISCAL_APPROVAL_SCHEMA: &str = "chio.fiscal.approval.v1";
pub const FISCAL_ACTIVATION_SCHEMA: &str = "chio.fiscal.activation.v1";
pub const FISCAL_APPROVAL_ID_DOMAIN: &str = "chio.fiscal.approval.id.v1";
pub const FISCAL_ACTIVATION_ID_DOMAIN: &str = "chio.fiscal.activation.id.v1";
pub const FISCAL_APPROVAL_SET_DIGEST_DOMAIN: &str = "chio.fiscal.approval-set.digest.v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FiscalScheduleHead {
    pub schedule_id: String,
    pub schedule_ref: SignedBodyRef,
    pub sequence: u64,
}

impl FiscalScheduleHead {
    pub fn from_signed(schedule: &SignedFiscalSchedule) -> Result<Self, FiscalError> {
        Ok(Self {
            schedule_id: schedule.body.schedule_id.clone(),
            schedule_ref: statement_ref(schedule)?,
            sequence: schedule.body.sequence,
        })
    }

    pub(super) fn validate(&self) -> Result<(), FiscalError> {
        require_digest(&self.schedule_id, "schedule_head.schedule_id")?;
        require_positive(self.sequence, "schedule_head.sequence")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FiscalApproval {
    pub schema: String,
    pub approval_id: String,
    pub signer_key_id: KeyId,
    pub proposal_id: String,
    pub proposal_ref: SignedBodyRef,
    pub admission_id: String,
    pub admission_ref: SignedBodyRef,
    pub approved_at: u64,
    pub approval_expires_at: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FiscalApprovalIdPreimage<'a> {
    schema: &'a str,
    signer_key_id: &'a KeyId,
    proposal_id: &'a str,
    proposal_ref: &'a SignedBodyRef,
    admission_id: &'a str,
    admission_ref: &'a SignedBodyRef,
    approved_at: u64,
    approval_expires_at: u64,
}

impl FiscalApproval {
    pub fn expected_id(&self) -> Result<String, FiscalError> {
        lifecycle_digest(
            FISCAL_APPROVAL_ID_DOMAIN,
            &FiscalApprovalIdPreimage {
                schema: &self.schema,
                signer_key_id: &self.signer_key_id,
                proposal_id: &self.proposal_id,
                proposal_ref: &self.proposal_ref,
                admission_id: &self.admission_id,
                admission_ref: &self.admission_ref,
                approved_at: self.approved_at,
                approval_expires_at: self.approval_expires_at,
            },
        )
    }
}

pub type SignedFiscalApproval = SignedExportEnvelope<FiscalApproval>;

#[derive(Debug, Clone)]
pub struct FiscalApprovalBuilder {
    pub approved_at: u64,
}

impl FiscalApprovalBuilder {
    pub fn sign(
        self,
        proposal: &VerifiedFiscalProposal,
        admission: &VerifiedFiscalProposalAdmission,
        current_charter: &VerifiedFiscalCharter,
        signer: &RoleSigner,
    ) -> Result<SignedFiscalApproval, FiscalError> {
        let approval_expires_at = self
            .approved_at
            .checked_add(current_charter.body().approval_ttl_seconds)
            .ok_or(FiscalError::InvalidField("approval.approval_expires_at"))?;
        let mut body = FiscalApproval {
            schema: FISCAL_APPROVAL_SCHEMA.to_owned(),
            approval_id: String::new(),
            signer_key_id: crate::fiscal::signer_id(signer)?,
            proposal_id: proposal.body().proposal_id.clone(),
            proposal_ref: proposal.body_ref(),
            admission_id: admission.body().admission_id.clone(),
            admission_ref: admission.body_ref(),
            approved_at: self.approved_at,
            approval_expires_at,
        };
        body.approval_id = body.expected_id()?;
        SignedFiscalApproval::sign(body, signer)
            .map_err(|error| FiscalError::Canonicalization(error.to_string()))
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedFiscalApproval {
    signed: SignedFiscalApproval,
    digest: SignedBodyRef,
}

impl VerifiedFiscalApproval {
    pub fn verify(
        signed: SignedFiscalApproval,
        proposal: &VerifiedFiscalProposal,
        admission: &VerifiedFiscalProposalAdmission,
        current_charter: &VerifiedFiscalCharter,
        verify_at: u64,
    ) -> Result<Self, FiscalError> {
        let body = &signed.body;
        if body.schema != FISCAL_APPROVAL_SCHEMA {
            return Err(FiscalError::UnknownSchema(body.schema.clone()));
        }
        let member = current_charter
            .body()
            .signer_set
            .binary_search_by(|candidate| candidate.key_id.cmp(&body.signer_key_id))
            .ok()
            .and_then(|index| current_charter.body().signer_set.get(index))
            .ok_or(FiscalError::InvalidField("approval.nonmember"))?;
        let expected_expiry = body
            .approved_at
            .checked_add(current_charter.body().approval_ttl_seconds)
            .ok_or(FiscalError::InvalidField("approval.approval_expires_at"))?;
        if body.approval_id != body.expected_id()?
            || body.signer_key_id != signed.signer
            || signed.signer != member.key_id
            || body.proposal_id != proposal.body().proposal_id
            || body.proposal_ref != proposal.body_ref()
            || body.admission_id != admission.body().admission_id
            || body.admission_ref != admission.body_ref()
            || body.approved_at < admission.body().admitted_at
            || body.approved_at > verify_at
            || body.approval_expires_at != expected_expiry
            || body.approval_expires_at > admission.body().proposal_expires_at
            || body.approval_expires_at > current_charter.body().expires_at
            || verify_at >= body.approval_expires_at
            || verify_at >= current_charter.body().expires_at
        {
            return Err(FiscalError::InvalidField("approval.binding"));
        }
        let digest = verify_envelope(&signed, current_charter.enrollment.keys())?;
        Ok(Self { signed, digest })
    }

    #[must_use]
    pub const fn body(&self) -> &FiscalApproval {
        &self.signed.body
    }

    #[must_use]
    pub const fn signed(&self) -> &SignedFiscalApproval {
        &self.signed
    }

    #[must_use]
    pub fn body_ref(&self) -> SignedBodyRef {
        self.digest
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum FiscalActivationTarget<S = SignedFiscalSchedule> {
    Schedule {
        schedule_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        supersedes_schedule_id: Option<String>,
    },
    CharterRotation {
        successor_charter_ref: SignedBodyRef,
        predecessor_charter_ref: SignedBodyRef,
        successor_schedules: Vec<S>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FiscalActivation {
    pub schema: String,
    pub activation_id: String,
    pub proposal_id: String,
    pub proposal_ref: SignedBodyRef,
    pub admission_id: String,
    pub admission_ref: SignedBodyRef,
    pub charter_id: String,
    pub charter_ref: SignedBodyRef,
    pub approval_set_digest: String,
    pub target: FiscalActivationTarget<SignedBodyRef>,
    pub activation_not_before: u64,
    pub activated_at: u64,
    pub issued_by: KeyId,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FiscalActivationIdPreimage<'a> {
    schema: &'a str,
    proposal_id: &'a str,
    proposal_ref: &'a SignedBodyRef,
    admission_id: &'a str,
    admission_ref: &'a SignedBodyRef,
    charter_id: &'a str,
    charter_ref: &'a SignedBodyRef,
    approval_set_digest: &'a str,
    target: &'a FiscalActivationTarget<SignedBodyRef>,
    activation_not_before: u64,
    activated_at: u64,
    issued_by: &'a KeyId,
}

impl FiscalActivation {
    pub fn expected_id(&self) -> Result<String, FiscalError> {
        lifecycle_digest(
            FISCAL_ACTIVATION_ID_DOMAIN,
            &FiscalActivationIdPreimage {
                schema: &self.schema,
                proposal_id: &self.proposal_id,
                proposal_ref: &self.proposal_ref,
                admission_id: &self.admission_id,
                admission_ref: &self.admission_ref,
                charter_id: &self.charter_id,
                charter_ref: &self.charter_ref,
                approval_set_digest: &self.approval_set_digest,
                target: &self.target,
                activation_not_before: self.activation_not_before,
                activated_at: self.activated_at,
                issued_by: &self.issued_by,
            },
        )
    }
}

impl FiscalActivationTarget {
    fn reference(&self) -> Result<FiscalActivationTarget<SignedBodyRef>, FiscalError> {
        Ok(match self {
            Self::Schedule {
                schedule_id,
                supersedes_schedule_id,
            } => FiscalActivationTarget::Schedule {
                schedule_id: schedule_id.clone(),
                supersedes_schedule_id: supersedes_schedule_id.clone(),
            },
            Self::CharterRotation {
                successor_charter_ref,
                predecessor_charter_ref,
                successor_schedules,
            } => FiscalActivationTarget::CharterRotation {
                successor_charter_ref: *successor_charter_ref,
                predecessor_charter_ref: *predecessor_charter_ref,
                successor_schedules: successor_schedules
                    .iter()
                    .map(statement_ref)
                    .collect::<Result<_, _>>()?,
            },
        })
    }
}

/// The signed target and approval set commit to statements, excluding all signatures.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedFiscalActivation {
    pub statement: SignedExportEnvelope<FiscalActivation>,
    pub target: FiscalActivationTarget,
    pub approvals: Vec<SignedFiscalApproval>,
}

#[derive(Debug, Clone)]
pub struct FiscalActivationBuilder {
    pub target: FiscalActivationTarget,
    pub approvals: Vec<SignedFiscalApproval>,
    pub activated_at: u64,
}

impl FiscalActivationBuilder {
    pub fn sign(
        mut self,
        proposal: &VerifiedFiscalProposal,
        admission: &VerifiedFiscalProposalAdmission,
        current_charter: &VerifiedFiscalCharter,
        signer: &RoleSigner,
    ) -> Result<SignedFiscalActivation, FiscalError> {
        self.approvals
            .sort_by_key(|approval| approval.body.signer_key_id);
        let approval_set_digest = approval_set_digest(&self.approvals)?;
        let activation_not_before = admission
            .body()
            .admitted_at
            .checked_add(current_charter.body().timelock_seconds)
            .ok_or(FiscalError::InvalidField(
                "activation.activation_not_before",
            ))?;
        let mut body = FiscalActivation {
            schema: FISCAL_ACTIVATION_SCHEMA.to_owned(),
            activation_id: String::new(),
            proposal_id: proposal.body().proposal_id.clone(),
            proposal_ref: proposal.body_ref(),
            admission_id: admission.body().admission_id.clone(),
            admission_ref: admission.body_ref(),
            charter_id: current_charter.body().charter_id.clone(),
            charter_ref: current_charter.body_ref(),
            approval_set_digest,
            target: self.target.reference()?,
            activation_not_before,
            activated_at: self.activated_at,
            issued_by: crate::fiscal::signer_id(signer)?,
        };
        body.activation_id = body.expected_id()?;
        let statement = SignedExportEnvelope::sign(body, signer)
            .map_err(|error| FiscalError::Canonicalization(error.to_string()))?;
        Ok(SignedFiscalActivation {
            statement,
            target: self.target,
            approvals: self.approvals,
        })
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedFiscalActivation {
    signed: SignedFiscalActivation,
    digest: SignedBodyRef,
    pub(super) admission_consumed: bool,
    pub(super) schedule_transition: Option<VerifiedFiscalScheduleTransition>,
    pub(super) rotation_predecessors: Vec<VerifiedFiscalRotationPredecessor>,
}

#[derive(Debug, Clone)]
pub(super) struct VerifiedFiscalScheduleTransition {
    pub(super) domain: FiscalDomain,
    pub(super) candidate: FiscalScheduleHead,
    pub(super) predecessor: Option<FiscalScheduleHead>,
}

#[derive(Debug, Clone)]
pub(super) struct VerifiedFiscalRotationPredecessor {
    pub(super) domain: FiscalDomain,
    pub(super) head: FiscalScheduleHead,
}

impl VerifiedFiscalActivation {
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        signed: SignedFiscalActivation,
        proposal: &VerifiedFiscalProposal,
        admission: &VerifiedFiscalProposalAdmission,
        admission_state: &FiscalProposalAdmissionState,
        current_charter: &VerifiedFiscalCharter,
        admission_trust: &FiscalAdmissionTrustRegistry,
        predecessor_schedule: Option<&VerifiedFiscalSchedule>,
        rotation_predecessors: &[VerifiedFiscalSchedule],
        verify_at: u64,
    ) -> Result<Self, FiscalError> {
        let body = &signed.statement.body;
        if body.schema != FISCAL_ACTIVATION_SCHEMA {
            return Err(FiscalError::UnknownSchema(body.schema.clone()));
        }
        if body.activation_id != body.expected_id()? {
            return Err(FiscalError::InvalidSelfId);
        }
        super::support::check_size(&signed)?;
        let digest = verify_envelope(&signed.statement, current_charter.enrollment.keys())?;
        if body.target != signed.target.reference()? {
            return Err(FiscalError::InvalidField("activation.target"));
        }
        let issuer = current_charter
            .body()
            .signer_set
            .binary_search_by(|candidate| candidate.key_id.cmp(&body.issued_by))
            .ok()
            .and_then(|index| current_charter.body().signer_set.get(index))
            .ok_or(FiscalError::InvalidField("activation.issuer"))?;
        if body.issued_by != signed.statement.signer || signed.statement.signer != issuer.key_id {
            return Err(FiscalError::InvalidField("activation.issuer"));
        }
        let nested_admission = VerifiedFiscalProposalAdmission::verify(
            admission_state.signed_admission.clone(),
            proposal,
            current_charter,
            admission_trust,
            verify_at,
        )?;
        if nested_admission.body_ref() != admission.body_ref() {
            return Err(FiscalError::InvalidField("activation.admission_ref"));
        }
        let activation_not_before = admission
            .body()
            .admitted_at
            .checked_add(current_charter.body().timelock_seconds)
            .ok_or(FiscalError::InvalidField(
                "activation.activation_not_before",
            ))?;
        if body.proposal_id != proposal.body().proposal_id
            || body.proposal_ref != proposal.body_ref()
            || body.admission_id != admission.body().admission_id
            || body.admission_ref != admission.body_ref()
            || body.charter_id != current_charter.body().charter_id
            || body.charter_ref != current_charter.body_ref()
            || body.activation_not_before != activation_not_before
            || body.activated_at != verify_at
            || verify_at < activation_not_before
            || verify_at >= admission.body().proposal_expires_at
            || verify_at >= current_charter.body().expires_at
            || admission_state.admission_ref != admission.body_ref()
        {
            return Err(FiscalError::InvalidField("activation.binding"));
        }
        let mut signer_ids = BTreeSet::new();
        let mut previous_signer = None::<KeyId>;
        for approval in &signed.approvals {
            if previous_signer.is_some_and(|previous| previous >= approval.body.signer_key_id) {
                return Err(FiscalError::InvalidField("activation.approvals.order"));
            }
            let verified = VerifiedFiscalApproval::verify(
                approval.clone(),
                proposal,
                admission,
                current_charter,
                verify_at,
            )?;
            if !signer_ids.insert(verified.body().signer_key_id) {
                return Err(FiscalError::InvalidField("activation.approvals.duplicate"));
            }
            previous_signer = Some(verified.body().signer_key_id);
        }
        let approval_count = u32::try_from(signer_ids.len())
            .map_err(|_| FiscalError::InvalidField("activation.approvals.size"))?;
        if approval_count < current_charter.body().approval_threshold
            || body.approval_set_digest != approval_set_digest(&signed.approvals)?
        {
            return Err(FiscalError::InvalidField("activation.threshold"));
        }
        verify_activation_target(
            &signed.target,
            proposal,
            current_charter,
            predecessor_schedule,
            rotation_predecessors,
            verify_at,
        )?;
        let schedule_transition = match &proposal.signed().target {
            FiscalProposalTarget::Schedule { candidate } => {
                Some(VerifiedFiscalScheduleTransition {
                    domain: candidate.body.domain,
                    candidate: FiscalScheduleHead::from_signed(candidate)?,
                    predecessor: predecessor_schedule
                        .map(|schedule| FiscalScheduleHead::from_signed(schedule.signed()))
                        .transpose()?,
                })
            }
            FiscalProposalTarget::CharterRotation { .. } => None,
        };
        let verified_rotation_predecessors = rotation_predecessors
            .iter()
            .map(|schedule| {
                Ok(VerifiedFiscalRotationPredecessor {
                    domain: schedule.body().domain,
                    head: FiscalScheduleHead::from_signed(schedule.signed())?,
                })
            })
            .collect::<Result<Vec<_>, FiscalError>>()?;
        let admission_consumed = match admission_state.status {
            FiscalProposalAdmissionStatus::Admitted => {
                if admission_state.activation_ref.is_some()
                    || admission_state.activated_sequence.is_some()
                {
                    return Err(FiscalError::InvalidField("activation.admission_state"));
                }
                false
            }
            FiscalProposalAdmissionStatus::Activated => {
                if admission_state.activation_ref != Some(digest)
                    || admission_state.activated_sequence
                        != Some(activation_sequence(&signed.target, proposal)?)
                {
                    return Err(FiscalError::InvalidField("activation.admission_state"));
                }
                true
            }
        };
        Ok(Self {
            signed,
            digest,
            admission_consumed,
            schedule_transition,
            rotation_predecessors: verified_rotation_predecessors,
        })
    }

    #[must_use]
    pub const fn body(&self) -> &FiscalActivation {
        &self.signed.statement.body
    }

    #[must_use]
    pub const fn signed(&self) -> &SignedFiscalActivation {
        &self.signed
    }

    #[must_use]
    pub fn body_ref(&self) -> SignedBodyRef {
        self.digest
    }

    fn schedule_transitions(&self) -> Result<Vec<VerifiedFiscalScheduleTransition>, FiscalError> {
        if let Some(transition) = &self.schedule_transition {
            return Ok(vec![transition.clone()]);
        }
        let FiscalActivationTarget::CharterRotation {
            successor_schedules,
            ..
        } = &self.signed.target
        else {
            return Err(FiscalError::InvalidLineage);
        };
        if successor_schedules.len() != self.rotation_predecessors.len() {
            return Err(FiscalError::InvalidLineage);
        }
        successor_schedules
            .iter()
            .zip(&self.rotation_predecessors)
            .map(|(candidate, predecessor)| {
                if candidate.body.domain != predecessor.domain {
                    return Err(FiscalError::InvalidLineage);
                }
                Ok(VerifiedFiscalScheduleTransition {
                    domain: candidate.body.domain,
                    candidate: FiscalScheduleHead::from_signed(candidate)?,
                    predecessor: Some(predecessor.head.clone()),
                })
            })
            .collect()
    }
}

#[derive(Debug, Clone, Default)]
pub struct FiscalActivationHistory {
    activations: Vec<VerifiedFiscalActivation>,
}

impl FiscalActivationHistory {
    pub fn new(authorities: Vec<VerifiedFiscalActivationAuthority>) -> Result<Self, FiscalError> {
        let activations = authorities
            .into_iter()
            .map(VerifiedFiscalActivationAuthority::into_activation)
            .collect::<Vec<_>>();
        let mut activation_refs = BTreeSet::new();
        let mut candidates = BTreeSet::new();
        for activation in &activations {
            if !activation.admission_consumed {
                return Err(FiscalError::InvalidField(
                    "activation_history.unconsumed_admission",
                ));
            }
            if !activation_refs.insert(activation.body_ref()) {
                return Err(FiscalError::InvalidField("activation_history.duplicate"));
            }
            for transition in activation.schedule_transitions()? {
                if !candidates.insert((
                    transition.domain,
                    transition.candidate.schedule_id,
                    transition.candidate.schedule_ref,
                )) {
                    return Err(FiscalError::InvalidField(
                        "activation_history.candidate_duplicate",
                    ));
                }
            }
        }
        Ok(Self { activations })
    }

    pub fn from_checkpoint_history(
        activations: Vec<VerifiedFiscalActivation>,
        checkpoints: &[super::continuity::VerifiedFiscalContinuityCheckpoint],
        current: &super::continuity::VerifiedFiscalContinuityCheckpoint,
    ) -> Result<Self, FiscalError> {
        let mut by_ref = checkpoints
            .iter()
            .map(|checkpoint| (checkpoint.body_ref(), checkpoint))
            .collect::<std::collections::BTreeMap<_, _>>();
        if by_ref.len() != checkpoints.len() {
            return Err(FiscalError::InvalidLineage);
        }
        by_ref
            .remove(&current.body_ref())
            .ok_or(FiscalError::InvalidLineage)?;
        let mut chain = BTreeSet::new();
        let mut cursor = current;
        loop {
            if !chain.insert(cursor.body_ref()) {
                return Err(FiscalError::InvalidLineage);
            }
            let Some(previous) = cursor.body().previous_checkpoint_ref else {
                break;
            };
            cursor = by_ref
                .remove(&previous)
                .ok_or(FiscalError::InvalidLineage)?;
        }
        if !by_ref.is_empty() {
            return Err(FiscalError::InvalidLineage);
        }
        let authorities = activations
            .into_iter()
            .map(|activation| {
                let transition = FiscalStagedTransition::new(
                    activation.body().activation_id.clone(),
                    activation.body_ref(),
                )?;
                let checkpoint = checkpoints
                    .iter()
                    .find(|checkpoint| {
                        chain.contains(&checkpoint.body_ref())
                            && checkpoint.body().staged_transition.as_ref() == Some(&transition)
                            && checkpoint.body().trusted_clock_high_water
                                >= activation.body().activated_at
                    })
                    .ok_or(FiscalError::InvalidLineage)?;
                Ok(VerifiedFiscalActivationAuthority {
                    activation,
                    checkpoint_ref: checkpoint.body_ref(),
                })
            })
            .collect::<Result<Vec<_>, FiscalError>>()?;
        Self::new(authorities)
    }

    pub(crate) fn verify_head(
        &self,
        head: &FiscalScheduleHead,
        domain: FiscalDomain,
        verify_at: u64,
    ) -> Result<(), FiscalError> {
        let mut current = head.clone();
        let mut visited = BTreeSet::new();
        loop {
            current.validate()?;
            if !visited.insert((current.schedule_id.clone(), current.schedule_ref)) {
                return Err(FiscalError::InvalidLineage);
            }
            match self.predecessor_for_head(&current, domain, verify_at)? {
                None if current.sequence == 1 => return Ok(()),
                Some(predecessor) => {
                    let expected_sequence = predecessor
                        .sequence
                        .checked_add(1)
                        .ok_or(FiscalError::InvalidLineage)?;
                    if current.sequence != expected_sequence {
                        return Err(FiscalError::InvalidLineage);
                    }
                    current = predecessor;
                }
                None => return Err(FiscalError::InvalidLineage),
            }
        }
    }

    pub(crate) fn predecessor_for_head(
        &self,
        head: &FiscalScheduleHead,
        domain: FiscalDomain,
        verify_at: u64,
    ) -> Result<Option<FiscalScheduleHead>, FiscalError> {
        head.validate()?;
        let mut matched = None;
        for activation in &self.activations {
            for transition in activation.schedule_transitions()? {
                if transition.domain == domain && transition.candidate == *head {
                    if activation.body().activated_at > verify_at || matched.is_some() {
                        return Err(FiscalError::InvalidLineage);
                    }
                    matched = Some(transition.predecessor);
                }
            }
        }
        matched.ok_or(FiscalError::InvalidLineage)
    }
}

fn verify_activation_target(
    target: &FiscalActivationTarget,
    proposal: &VerifiedFiscalProposal,
    current_charter: &VerifiedFiscalCharter,
    predecessor_schedule: Option<&VerifiedFiscalSchedule>,
    rotation_predecessors: &[VerifiedFiscalSchedule],
    verify_at: u64,
) -> Result<(), FiscalError> {
    match (target, &proposal.signed().target) {
        (
            FiscalActivationTarget::Schedule {
                schedule_id,
                supersedes_schedule_id,
            },
            FiscalProposalTarget::Schedule { candidate },
        ) => {
            let candidate = VerifiedFiscalSchedule::verify(
                candidate.as_ref().clone(),
                current_charter,
                predecessor_schedule,
            )?;
            if schedule_id != &candidate.body().schedule_id
                || supersedes_schedule_id != &candidate.body().supersedes_schedule_id
                || verify_at < candidate.body().valid_from
                || verify_at >= candidate.body().valid_until
            {
                return Err(FiscalError::InvalidField("activation.schedule_target"));
            }
        }
        (
            FiscalActivationTarget::CharterRotation {
                successor_charter_ref,
                predecessor_charter_ref,
                successor_schedules,
            },
            FiscalProposalTarget::CharterRotation { successor },
        ) => {
            let successor = VerifiedFiscalCharter::verify(
                successor.as_ref().clone(),
                &current_charter.enrollment,
            )?;
            if *successor_charter_ref != successor.body_ref()
                || *predecessor_charter_ref != current_charter.body_ref()
                || successor_schedules.len() != rotation_predecessors.len()
                || successor_schedules
                    .windows(2)
                    .any(|pair| pair[0].body.domain >= pair[1].body.domain)
                || rotation_predecessors
                    .windows(2)
                    .any(|pair| pair[0].body().domain >= pair[1].body().domain)
                || verify_at >= successor.body().expires_at
            {
                return Err(FiscalError::InvalidField("activation.rotation_target"));
            }
            for (replacement, predecessor) in successor_schedules.iter().zip(rotation_predecessors)
            {
                verify_rotation_replacement(replacement, &successor, predecessor)?;
            }
        }
        _ => return Err(FiscalError::InvalidField("activation.target_kind")),
    }
    Ok(())
}

fn verify_rotation_replacement(
    signed: &SignedFiscalSchedule,
    successor_charter: &VerifiedFiscalCharter,
    predecessor: &VerifiedFiscalSchedule,
) -> Result<(), FiscalError> {
    signed.body.validate_against(successor_charter)?;
    verify_schedule_issuer(signed, successor_charter)?;
    let expected_sequence = predecessor
        .body()
        .sequence
        .checked_add(1)
        .ok_or(FiscalError::InvalidLineage)?;
    if signed.body.domain != predecessor.body().domain
        || signed.body.sequence != expected_sequence
        || signed.body.supersedes_schedule_id.as_deref()
            != Some(predecessor.body().schedule_id.as_str())
        || signed.body.params != predecessor.body().params
        || signed.body.valid_from != predecessor.body().valid_from
        || signed.body.valid_until != predecessor.body().valid_until
    {
        return Err(FiscalError::InvalidLineage);
    }
    Ok(())
}

fn activation_sequence(
    target: &FiscalActivationTarget,
    proposal: &VerifiedFiscalProposal,
) -> Result<u64, FiscalError> {
    match (target, &proposal.signed().target) {
        (FiscalActivationTarget::Schedule { .. }, FiscalProposalTarget::Schedule { candidate }) => {
            Ok(candidate.body.sequence)
        }
        (
            FiscalActivationTarget::CharterRotation {
                successor_schedules,
                ..
            },
            FiscalProposalTarget::CharterRotation { .. },
        ) => successor_schedules
            .iter()
            .map(|schedule| schedule.body.sequence)
            .max()
            .ok_or(FiscalError::InvalidField("activation.rotation_schedules")),
        _ => Err(FiscalError::InvalidField("activation.target_kind")),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FiscalApprovalSetEntry<'a> {
    signer_key_id: &'a KeyId,
    approval_ref: SignedBodyRef,
}

fn approval_set_digest(approvals: &[SignedFiscalApproval]) -> Result<String, FiscalError> {
    let mut previous = None;
    let mut signer_ids = BTreeSet::new();
    let mut entries = Vec::with_capacity(approvals.len());
    for approval in approvals {
        if previous.is_some_and(|value| value >= approval.body.signer_key_id)
            || !signer_ids.insert(approval.body.signer_key_id)
        {
            return Err(FiscalError::InvalidField("approval_set.order"));
        }
        let approval_ref = statement_ref(approval)?;
        entries.push(FiscalApprovalSetEntry {
            signer_key_id: &approval.body.signer_key_id,
            approval_ref,
        });
        previous = Some(approval.body.signer_key_id);
    }
    lifecycle_digest(FISCAL_APPROVAL_SET_DIGEST_DOMAIN, &entries)
}

impl chio_core_types::receipt::lineage::SignedExportPayload for FiscalActivation {
    const SCHEMA_ID: &'static str = FISCAL_ACTIVATION_SCHEMA;
}

impl chio_core_types::receipt::lineage::SignedExportPayload for FiscalApproval {
    const SCHEMA_ID: &'static str = FISCAL_APPROVAL_SCHEMA;
}
