use serde::{Deserialize, Serialize};

use crate::factor::{NormalizedAssignmentRequestV1, VerifiedAssignmentAuthorizationSetV1};

use super::{
    domain_digest, validate_digest, validate_text, validate_time, ObligationAtomV1,
    ObligationDispositionRecordV1, ObligationDispositionV1, ObligationError,
};

pub const OBLIGATION_SETTLEMENT_LIFECYCLE_SCHEMA: &str = "chio.obligation.settlement-lifecycle.v1";
pub const OBLIGATION_ASSIGNMENT_OPERATION_SNAPSHOT_SCHEMA: &str =
    "chio.obligation.assignment-operation-snapshot.v1";
pub const OBLIGATION_ASSIGNMENT_CAS_SCHEMA: &str = "chio.obligation.assignment-cas.v1";

const SETTLEMENT_LIFECYCLE_DIGEST_DOMAIN: &[u8] =
    b"chio.obligation.settlement-lifecycle.digest.v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObligationSettlementStateV1 {
    Pending,
    Settled {
        settlement_id: String,
        evidence_digest: String,
    },
    Failed {
        failure_digest: String,
    },
}

impl ObligationSettlementStateV1 {
    fn validate(&self) -> Result<(), ObligationError> {
        match self {
            Self::Pending => Ok(()),
            Self::Settled {
                settlement_id,
                evidence_digest,
            } => {
                validate_text("settlement_id", settlement_id)?;
                validate_digest("settlement_evidence_digest", evidence_digest)
            }
            Self::Failed { failure_digest } => {
                validate_digest("settlement_failure_digest", failure_digest)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObligationSettlementTransitionV1 {
    Produced {
        authority_digest: String,
    },
    Settle {
        settlement_id: String,
        evidence_digest: String,
        authority_digest: String,
    },
    Fail {
        failure_digest: String,
        authority_digest: String,
    },
}

impl ObligationSettlementTransitionV1 {
    fn validate(&self) -> Result<(), ObligationError> {
        match self {
            Self::Produced { authority_digest } => {
                validate_digest("settlement_authority_digest", authority_digest)
            }
            Self::Settle {
                settlement_id,
                evidence_digest,
                authority_digest,
            } => {
                validate_text("settlement_id", settlement_id)?;
                validate_digest("settlement_evidence_digest", evidence_digest)?;
                validate_digest("settlement_authority_digest", authority_digest)
            }
            Self::Fail {
                failure_digest,
                authority_digest,
            } => {
                validate_digest("settlement_failure_digest", failure_digest)?;
                validate_digest("settlement_authority_digest", authority_digest)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObligationSettlementLifecycleV1 {
    schema: String,
    obligation_id: String,
    atom_digest: String,
    state: ObligationSettlementStateV1,
    version: u64,
    lifecycle_fence: u64,
    last_transition: ObligationSettlementTransitionV1,
}

impl ObligationSettlementLifecycleV1 {
    pub fn pending(atom: &ObligationAtomV1) -> Result<Self, ObligationError> {
        atom.validate()?;
        let lifecycle = Self {
            schema: OBLIGATION_SETTLEMENT_LIFECYCLE_SCHEMA.to_owned(),
            obligation_id: atom.obligation_id().to_owned(),
            atom_digest: atom.digest()?,
            state: ObligationSettlementStateV1::Pending,
            version: 1,
            lifecycle_fence: 1,
            last_transition: ObligationSettlementTransitionV1::Produced {
                authority_digest: atom.pre_action_authority_digest().to_owned(),
            },
        };
        lifecycle.validate_against(atom)?;
        Ok(lifecycle)
    }

    pub fn advance(
        &self,
        atom: &ObligationAtomV1,
        transition: ObligationSettlementTransitionV1,
    ) -> Result<Self, ObligationError> {
        self.validate_against(atom)?;
        transition.validate()?;
        let state = match (&self.state, &transition) {
            (
                ObligationSettlementStateV1::Pending,
                ObligationSettlementTransitionV1::Settle {
                    settlement_id,
                    evidence_digest,
                    ..
                },
            ) => ObligationSettlementStateV1::Settled {
                settlement_id: settlement_id.clone(),
                evidence_digest: evidence_digest.clone(),
            },
            (
                ObligationSettlementStateV1::Pending,
                ObligationSettlementTransitionV1::Fail { failure_digest, .. },
            ) => ObligationSettlementStateV1::Failed {
                failure_digest: failure_digest.clone(),
            },
            _ => return Err(ObligationError::IllegalDispositionTransition),
        };
        let next = Self {
            schema: self.schema.clone(),
            obligation_id: self.obligation_id.clone(),
            atom_digest: self.atom_digest.clone(),
            state,
            version: self
                .version
                .checked_add(1)
                .ok_or(ObligationError::InvalidField("settlement_version"))?,
            lifecycle_fence: self
                .lifecycle_fence
                .checked_add(1)
                .ok_or(ObligationError::InvalidField("settlement_lifecycle_fence"))?,
            last_transition: transition,
        };
        next.validate_against(atom)?;
        Ok(next)
    }

    pub fn validate_successor(
        &self,
        atom: &ObligationAtomV1,
        successor: &Self,
    ) -> Result<(), ObligationError> {
        self.validate_against(atom)?;
        successor.validate_against(atom)?;
        let expected = self.advance(atom, successor.last_transition.clone())?;
        if &expected == successor {
            Ok(())
        } else {
            Err(ObligationError::InvalidField("settlement_successor"))
        }
    }

    pub fn validate_against(&self, atom: &ObligationAtomV1) -> Result<(), ObligationError> {
        atom.validate()?;
        if self.schema != OBLIGATION_SETTLEMENT_LIFECYCLE_SCHEMA {
            return Err(ObligationError::InvalidField("settlement_schema"));
        }
        validate_digest("settlement_obligation_id", &self.obligation_id)?;
        validate_digest("settlement_atom_digest", &self.atom_digest)?;
        if self.obligation_id != atom.obligation_id() || self.atom_digest != atom.digest()? {
            return Err(ObligationError::InvalidField("settlement_atom_binding"));
        }
        validate_time("settlement_version", self.version)?;
        validate_time("settlement_lifecycle_fence", self.lifecycle_fence)?;
        if self.version != self.lifecycle_fence {
            return Err(ObligationError::InvalidField("settlement_lifecycle_fence"));
        }
        self.state.validate()?;
        self.last_transition.validate()?;
        let valid = match (&self.state, &self.last_transition) {
            (
                ObligationSettlementStateV1::Pending,
                ObligationSettlementTransitionV1::Produced { authority_digest },
            ) => {
                self.version == 1
                    && self.lifecycle_fence == 1
                    && authority_digest == atom.pre_action_authority_digest()
            }
            (
                ObligationSettlementStateV1::Settled {
                    settlement_id,
                    evidence_digest,
                },
                ObligationSettlementTransitionV1::Settle {
                    settlement_id: transitioned_id,
                    evidence_digest: transitioned_evidence,
                    ..
                },
            ) => {
                self.version > 1
                    && settlement_id == transitioned_id
                    && evidence_digest == transitioned_evidence
            }
            (
                ObligationSettlementStateV1::Failed { failure_digest },
                ObligationSettlementTransitionV1::Fail {
                    failure_digest: transitioned_failure,
                    ..
                },
            ) => self.version > 1 && failure_digest == transitioned_failure,
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(ObligationError::InvalidField("settlement_transition"))
        }
    }

    pub fn digest(&self, atom: &ObligationAtomV1) -> Result<String, ObligationError> {
        self.validate_against(atom)?;
        domain_digest(SETTLEMENT_LIFECYCLE_DIGEST_DOMAIN, self)
    }

    #[must_use]
    pub const fn state(&self) -> &ObligationSettlementStateV1 {
        &self.state
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub const fn lifecycle_fence(&self) -> u64 {
        self.lifecycle_fence
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObligationAssignmentOperationSnapshotV1 {
    schema: String,
    operation_id: String,
    normalized_request_digest: String,
    expected_disposition_version: u64,
    expected_disposition_lifecycle_fence: u64,
    expected_settlement_lifecycle_version: u64,
    expected_settlement_lifecycle_fence: u64,
    expected_snapshot_version: u64,
    expected_resource_fence: u64,
    supplemental_authorization_digest: Option<String>,
}

impl ObligationAssignmentOperationSnapshotV1 {
    pub fn new(
        operation_id: String,
        normalized_request_digest: String,
        disposition: &ObligationDispositionRecordV1,
        settlement_lifecycle: &ObligationSettlementLifecycleV1,
        snapshot_version: u64,
        resource_fence: u64,
    ) -> Result<Self, ObligationError> {
        let operation = Self {
            schema: OBLIGATION_ASSIGNMENT_OPERATION_SNAPSHOT_SCHEMA.to_owned(),
            operation_id,
            normalized_request_digest,
            expected_disposition_version: disposition.version(),
            expected_disposition_lifecycle_fence: disposition.lifecycle_fence(),
            expected_settlement_lifecycle_version: settlement_lifecycle.version(),
            expected_settlement_lifecycle_fence: settlement_lifecycle.lifecycle_fence(),
            expected_snapshot_version: snapshot_version,
            expected_resource_fence: resource_fence,
            supplemental_authorization_digest: None,
        };
        operation.validate()?;
        Ok(operation)
    }

    pub fn attach_supplemental_authorization(
        &self,
        authorization: &VerifiedAssignmentAuthorizationSetV1,
    ) -> Result<Self, ObligationError> {
        if authorization.body().operation_id() != self.operation_id
            || authorization.body().normalized_request_digest() != self.normalized_request_digest
        {
            return Err(ObligationError::SupplementalAuthorizationMismatch);
        }
        let digest = authorization.digest();
        match self.supplemental_authorization_digest.as_deref() {
            Some(attached) if attached != digest => {
                Err(ObligationError::SupplementalAuthorizationMismatch)
            }
            Some(_) => Ok(self.clone()),
            None => {
                let mut attached = self.clone();
                attached.supplemental_authorization_digest = Some(digest.to_owned());
                Ok(attached)
            }
        }
    }

    fn validate(&self) -> Result<(), ObligationError> {
        if self.schema != OBLIGATION_ASSIGNMENT_OPERATION_SNAPSHOT_SCHEMA {
            return Err(ObligationError::InvalidField("assignment_operation_schema"));
        }
        validate_digest("assignment_operation_id", &self.operation_id)?;
        validate_digest(
            "assignment_normalized_request_digest",
            &self.normalized_request_digest,
        )?;
        validate_time(
            "assignment_expected_disposition_version",
            self.expected_disposition_version,
        )?;
        validate_time(
            "assignment_expected_disposition_lifecycle_fence",
            self.expected_disposition_lifecycle_fence,
        )?;
        validate_time(
            "assignment_expected_settlement_lifecycle_version",
            self.expected_settlement_lifecycle_version,
        )?;
        validate_time(
            "assignment_expected_settlement_lifecycle_fence",
            self.expected_settlement_lifecycle_fence,
        )?;
        validate_time(
            "assignment_expected_snapshot_version",
            self.expected_snapshot_version,
        )?;
        validate_time(
            "assignment_expected_resource_fence",
            self.expected_resource_fence,
        )?;
        if let Some(digest) = &self.supplemental_authorization_digest {
            validate_digest("supplemental_authorization_digest", digest)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObligationAssignmentCasInputV1 {
    pub schema: String,
    pub operation_id: String,
    pub normalized_request_digest: String,
    pub agreement_id: String,
    pub buyer_id: String,
    pub buyer_settlement_destination_ref: String,
    pub supplemental_authorization_digest: String,
    pub effective_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObligationAssignmentCasV1 {
    operation: ObligationAssignmentOperationSnapshotV1,
    input: ObligationAssignmentCasInputV1,
    authorization: VerifiedAssignmentAuthorizationSetV1,
}

impl ObligationAssignmentCasV1 {
    pub fn new(
        operation: ObligationAssignmentOperationSnapshotV1,
        input: ObligationAssignmentCasInputV1,
        authorization: VerifiedAssignmentAuthorizationSetV1,
        request: &NormalizedAssignmentRequestV1,
    ) -> Result<Self, ObligationError> {
        operation.validate()?;
        request
            .validate()
            .map_err(|_| ObligationError::CompareAndSwapConflict)?;
        authorization
            .agreement()
            .body()
            .validate_against_request(request)
            .map_err(|_| ObligationError::CompareAndSwapConflict)?;
        if input.schema != OBLIGATION_ASSIGNMENT_CAS_SCHEMA {
            return Err(ObligationError::InvalidField("assignment_cas_schema"));
        }
        validate_digest("assignment_operation_id", &input.operation_id)?;
        validate_digest(
            "assignment_normalized_request_digest",
            &input.normalized_request_digest,
        )?;
        validate_text("assignment_agreement_id", &input.agreement_id)?;
        validate_text("assignment_buyer_id", &input.buyer_id)?;
        validate_text(
            "assignment_buyer_settlement_destination_ref",
            &input.buyer_settlement_destination_ref,
        )?;
        validate_digest(
            "supplemental_authorization_digest",
            &input.supplemental_authorization_digest,
        )?;
        validate_time(
            "assignment_effective_at_unix_ms",
            input.effective_at_unix_ms,
        )?;
        if operation.operation_id != input.operation_id
            || operation.normalized_request_digest != input.normalized_request_digest
            || request
                .digest()
                .map_err(|_| ObligationError::CompareAndSwapConflict)?
                != input.normalized_request_digest
            || request.expected_disposition_version() != operation.expected_disposition_version
            || request.expected_disposition_lifecycle_fence()
                != operation.expected_disposition_lifecycle_fence
            || request.expected_settlement_lifecycle_version()
                != operation.expected_settlement_lifecycle_version
            || request.expected_settlement_lifecycle_fence()
                != operation.expected_settlement_lifecycle_fence
            || authorization.body().operation_id() != input.operation_id
            || authorization.body().normalized_request_digest() != input.normalized_request_digest
            || authorization.body().buyer_id() != input.buyer_id
            || authorization.body().agreement_id() != input.agreement_id
            || authorization.body().buyer_settlement_destination_ref()
                != input.buyer_settlement_destination_ref
            || authorization.body().effective_at_unix_ms() != input.effective_at_unix_ms
            || request.buyer_id() != input.buyer_id
            || request.buyer_settlement_destination_ref() != input.buyer_settlement_destination_ref
            || request.effective_at_unix_ms() != input.effective_at_unix_ms
        {
            return Err(ObligationError::CompareAndSwapConflict);
        }
        match operation.supplemental_authorization_digest.as_deref() {
            None => return Err(ObligationError::MissingSupplementalAuthorization),
            Some(attached)
                if attached != input.supplemental_authorization_digest
                    || attached != authorization.digest() =>
            {
                return Err(ObligationError::SupplementalAuthorizationMismatch);
            }
            Some(_) => {}
        }
        Ok(Self {
            operation,
            input,
            authorization,
        })
    }
}

impl ObligationDispositionRecordV1 {
    pub fn compare_and_swap_assignment(
        &self,
        atom: &ObligationAtomV1,
        settlement_lifecycle: &ObligationSettlementLifecycleV1,
        assignment: &ObligationAssignmentCasV1,
        trusted_now_unix_ms: u64,
    ) -> Result<Self, ObligationError> {
        self.validate_against(atom)?;
        let operation = &assignment.operation;
        let input = &assignment.input;
        if matches!(self.disposition(), ObligationDispositionV1::Assigned { .. }) {
            return Err(ObligationError::CompareAndSwapConflict);
        }
        settlement_lifecycle.validate_against(atom)?;
        assignment
            .authorization
            .ensure_current(trusted_now_unix_ms)
            .map_err(|_| ObligationError::SupplementalAuthorizationMismatch)?;
        if assignment.authorization.body().obligation_atom_digest() != atom.digest()?
            || assignment.authorization.body().seller_id() != atom.original_creditor_id()
            || assignment.authorization.body().buyer_id() != input.buyer_id
        {
            return Err(ObligationError::SupplementalAuthorizationMismatch);
        }
        if settlement_lifecycle.version() != operation.expected_settlement_lifecycle_version
            || settlement_lifecycle.lifecycle_fence()
                != operation.expected_settlement_lifecycle_fence
            || input.effective_at_unix_ms < atom.created_at_unix_ms()
            || input.effective_at_unix_ms >= atom.due_at_unix_ms()
            || input.effective_at_unix_ms > trusted_now_unix_ms
        {
            return Err(ObligationError::CompareAndSwapConflict);
        }
        if self.version != operation.expected_disposition_version
            || self.lifecycle_fence != operation.expected_disposition_lifecycle_fence
            || !matches!(self.disposition(), ObligationDispositionV1::PerCall)
            || !matches!(
                settlement_lifecycle.state(),
                ObligationSettlementStateV1::Pending
            )
        {
            return Err(ObligationError::CompareAndSwapConflict);
        }
        // The validated snapshot is a caller observation. It cannot authorize a transition.
        Err(ObligationError::AuthenticatedStateUnavailable)
    }
}
