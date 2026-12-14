//! Signed evidence that a container worker started under the fixed profile.

use chio_cage_plan::CageEnforcementState;
use chio_core_types::crypto::{
    sign_wrapped_for_identity, AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleSigner,
    Signature, Signer,
};
use serde::{Deserialize, Serialize};

use crate::ProcessError;

pub const CONTAINER_LAUNCH_RECORD_SCHEMA: &str = "chio.process.container-launch.v1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerLaunchFailure {
    ProfileMismatch,
    StartFailed,
    StartUnconfirmed,
}

// Absent members are omitted from the signed body. Explicit null is a
// different wire value and must never round-trip as an absent member.
fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn deserialize_state<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<CageEnforcementState, D::Error> {
    let state = CageEnforcementState::deserialize(deserializer)?;
    match state {
        CageEnforcementState::Rejected
        | CageEnforcementState::BootstrapFailed
        | CageEnforcementState::FullyEnforced => Ok(state),
        CageEnforcementState::Unsupported | CageEnforcementState::Exited => {
            Err(serde::de::Error::custom("invalid container launch state"))
        }
    }
}

/// One record per `(process_id, attempt)`. `attempt` is the runner's launch
/// attempt for the worker, not the dispatch attempt of a logical operation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerLaunchRecord {
    pub schema: String,
    pub process_id: String,
    pub attempt: u32,
    pub image_id: String,
    pub container_id: String,
    pub engine_identity: String,
    pub profile_digest: String,
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub inspected_config_digest: Option<String>,
    #[serde(deserialize_with = "deserialize_state")]
    pub state: CageEnforcementState,
    /// Engine-reported UTC start time, present only on `FullyEnforced`.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub started_at: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub failed_at_unix_ms: Option<u64>,
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub failure_class: Option<ContainerLaunchFailure>,
}

// Keep the engine's original spelling in the signed body. Require an
// explicit UTC offset and check the calendar before accepting a start.
fn valid_utc_start(value: &str) -> bool {
    fn decimal(value: &str, width: usize) -> Option<u32> {
        if value.len() != width || !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        value.parse().ok()
    }
    fn triple(value: &str, delimiter: char, width: usize) -> Option<(u32, u32, u32)> {
        let (first, rest) = value.split_once(delimiter)?;
        let (second, third) = rest.split_once(delimiter)?;
        Some((
            decimal(first, width)?,
            decimal(second, 2)?,
            decimal(third, 2)?,
        ))
    }

    if value.len() > 64 {
        return false;
    }
    let Some((date, time)) = value
        .strip_suffix(['Z', 'z'])
        .or_else(|| value.strip_suffix("+00:00"))
        .and_then(|utc| utc.split_once(['T', 't']))
    else {
        return false;
    };
    let Some((year, month, day)) = triple(date, '-', 4) else {
        return false;
    };
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return false,
    };
    let clock = match time.split_once('.') {
        Some((clock, fraction))
            if !fraction.is_empty() && fraction.bytes().all(|b| b.is_ascii_digit()) =>
        {
            clock
        }
        Some(_) => return false,
        None => time,
    };
    (1..=days).contains(&day) && matches!(triple(clock, ':', 2), Some((0..=23, 0..=59, 0..=59)))
}

impl ContainerLaunchRecord {
    pub fn validate(&self) -> Result<(), ProcessError> {
        let hex64 = |value: &str| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        let identity = |value: &str| !value.is_empty() && value.chars().take(257).count() <= 256;
        if self.schema != CONTAINER_LAUNCH_RECORD_SCHEMA
            || !identity(&self.process_id)
            || self.attempt == 0
            || !self.image_id.strip_prefix("sha256:").is_some_and(hex64)
            || !hex64(&self.container_id)
            || !identity(&self.engine_identity)
            || !hex64(&self.profile_digest)
            || self
                .inspected_config_digest
                .as_deref()
                .is_some_and(|digest| !hex64(digest))
        {
            return Err(ProcessError::Invalid("container launch record identity"));
        }
        let failed = self.inspected_config_digest.is_none()
            && self.started_at.is_none()
            && self
                .failed_at_unix_ms
                .is_some_and(|at| at <= 9_007_199_254_740_991);
        let shape_holds = match self.state {
            CageEnforcementState::FullyEnforced => {
                self.inspected_config_digest.is_some()
                    && self.started_at.as_deref().is_some_and(valid_utc_start)
                    && self.failed_at_unix_ms.is_none()
                    && self.failure_class.is_none()
            }
            CageEnforcementState::Rejected => {
                failed && self.failure_class == Some(ContainerLaunchFailure::ProfileMismatch)
            }
            CageEnforcementState::BootstrapFailed => {
                failed
                    && matches!(
                        self.failure_class,
                        Some(
                            ContainerLaunchFailure::StartFailed
                                | ContainerLaunchFailure::StartUnconfirmed
                        )
                    )
            }
            CageEnforcementState::Unsupported | CageEnforcementState::Exited => false,
        };
        if !shape_holds {
            return Err(ProcessError::Invalid("container launch record state"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedContainerLaunchRecord {
    pub record: ContainerLaunchRecord,
    pub signer: KeyId,
    pub signature: Signature,
}

// Only a verified record may supply the reference used by the runtime.
struct VerifiedLaunch<'a>(&'a ContainerLaunchRecord);

impl SignedContainerLaunchRecord {
    /// The host supplies its independently enrolled Receipt key.
    pub fn sign(
        record: ContainerLaunchRecord,
        signer: &RoleSigner,
        trusted: &PublicKey,
    ) -> Result<Self, ProcessError> {
        record.validate()?;
        let pinned =
            |key: &PublicKey| key.id() == trusted.id() && key.as_bytes() == trusted.as_bytes();
        if signer.role() != AuthorityRole::Receipt || !pinned(&signer.public_key()?) {
            return Err(ProcessError::Invalid("container launch record signer"));
        }
        let (outcome, _) =
            sign_wrapped_for_identity(signer, trusted, CONTAINER_LAUNCH_RECORD_SCHEMA, &record)?;
        if !pinned(&outcome.public_key) || !pinned(&signer.public_key()?) {
            return Err(ProcessError::Invalid("container launch record signer"));
        }
        Ok(Self {
            record,
            signer: trusted.id(),
            signature: outcome.signature,
        })
    }

    fn verified(&self, trusted: &PublicKey) -> Result<VerifiedLaunch<'_>, ProcessError> {
        if self.signer != trusted.id() {
            return Err(ProcessError::Invalid("container launch record signature"));
        }
        self.record.validate()?;
        DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, trusted.clone())])?
            .verify_single_role(
                AuthorityRole::Receipt,
                trusted,
                CONTAINER_LAUNCH_RECORD_SCHEMA,
                &self.record,
                &self.signature,
            )
            .map_err(|_| ProcessError::Invalid("container launch record signature"))?;
        Ok(VerifiedLaunch(&self.record))
    }

    /// Verify the signed launch against the expected host Receipt key.
    pub fn verify(
        &self,
        trusted_signer: &PublicKey,
    ) -> Result<&ContainerLaunchRecord, ProcessError> {
        Ok(self.verified(trusted_signer)?.0)
    }

    /// Bind only a verified launch for this exact running worker attempt.
    pub(super) fn verified_profile(
        &self,
        trusted: &PublicKey,
        process_id: &str,
        container_id: &str,
        attempt: u32,
    ) -> Result<WorkerProfile, ProcessError> {
        let VerifiedLaunch(record) = self.verified(trusted)?;
        if record.state != CageEnforcementState::FullyEnforced {
            return Err(ProcessError::Invalid(
                "only a fully enforced container launch supports a worker profile",
            ));
        }
        if record.process_id != process_id
            || record.container_id != container_id
            || record.attempt != attempt
        {
            return Err(ProcessError::Invalid("container launch record binding"));
        }

        // Re-signing the same body preserves its identity in the journal.
        let mut input = b"chio.process.container-launch.body-digest.v1\0".to_vec();
        input.extend_from_slice(&chio_core_types::canonical_json_bytes(record)?);
        Ok(WorkerProfile {
            kind: WorkerProfileKind::Container,
            launch_ref: LaunchRef {
                record_id: record.container_id.clone(),
                record_sha256: chio_core_types::sha256_hex(&input),
            },
            launch_attempt: record.attempt,
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerProfileKind {
    Container,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchRef {
    pub record_id: String,
    pub record_sha256: String,
}

/// Host-sourced worker confinement, bound to one launch attempt. An absent
/// profile renders as `direct` and never satisfies a confinement requirement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerProfile {
    pub kind: WorkerProfileKind,
    pub launch_ref: LaunchRef,
    pub launch_attempt: u32,
}

#[cfg(test)]
#[path = "container_launch_tests.rs"]
pub(crate) mod tests;
