//! Host-verified container attribution shared by the runtime's clones.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use chio_core_types::{AuthorityRole, KeyId, PublicKey};

use crate::{
    validate_id, ProcessError, ProcessRuntime, ProcessState, SignedContainerLaunchRecord,
    WorkerProfile,
};

#[derive(Clone, Default)]
pub(super) struct WorkerProfiles {
    slots: Arc<Mutex<BTreeMap<String, Slot>>>,
}

#[derive(PartialEq, Eq)]
enum Slot {
    Active {
        receipt: KeyId,
        profile: WorkerProfile,
    },
    // Retain the floor even if cleanup arrived before the launch could bind.
    Retired(u32),
}

impl Slot {
    fn attempt(&self) -> u32 {
        match self {
            Self::Active { profile, .. } => profile.launch_attempt,
            Self::Retired(attempt) => *attempt,
        }
    }
}

struct ExpectedLaunch<'a> {
    process_id: &'a str,
    container_id: &'a str,
    attempt: u32,
}

impl ProcessRuntime {
    /// Bind only a verified launch of the running process. The host supplies
    /// the expected identities and attempt from its lease, and its independently
    /// enrolled Receipt key. None of these expectations come from the record.
    pub fn bind_worker_profile(
        &self,
        process_id: &str,
        container_id: &str,
        attempt: u32,
        signed: &SignedContainerLaunchRecord,
        trusted: &PublicKey,
    ) -> Result<(), ProcessError> {
        self.worker_profiles.bind(
            ExpectedLaunch {
                process_id,
                container_id,
                attempt,
            },
            signed,
            trusted,
            || self.kernel.key_id(AuthorityRole::Receipt),
            || Ok(self.process(process_id)?.state),
        )
    }

    /// Retire one host launch attempt. A delayed cleanup cannot clear a
    /// replacement, and a delayed bind cannot revive a retired attempt.
    pub fn clear_worker_profile(&self, process_id: &str, attempt: u32) -> Result<(), ProcessError> {
        self.worker_profiles.clear(process_id, attempt)
    }

    pub(super) fn worker_profile_for_attribution(
        &self,
        process_id: &str,
    ) -> Result<Option<WorkerProfile>, ProcessError> {
        self.worker_profiles
            .current(process_id, self.kernel.key_id(AuthorityRole::Receipt))
    }
}

impl WorkerProfiles {
    fn lock(&self) -> Result<MutexGuard<'_, BTreeMap<String, Slot>>, ProcessError> {
        self.slots.lock().map_err(|_| ProcessError::StorePoisoned)
    }

    fn bind(
        &self,
        expected: ExpectedLaunch<'_>,
        signed: &SignedContainerLaunchRecord,
        trusted: &PublicKey,
        receipt_key: impl Fn() -> Option<KeyId>,
        process_state: impl FnOnce() -> Result<ProcessState, ProcessError>,
    ) -> Result<(), ProcessError> {
        let ExpectedLaunch {
            process_id,
            container_id,
            attempt,
        } = expected;
        validate_id(process_id)?;
        if attempt == 0 || receipt_key() != Some(trusted.id()) {
            return Err(ProcessError::Invalid(
                "worker launch attempt or host Receipt key",
            ));
        }
        // No profile lock across the verifier, process store or kernel. Recheck
        // the host identity after those calls, then compare and install atomically.
        let profile = signed.verified_profile(trusted, process_id, container_id, attempt)?;
        if process_state()? != ProcessState::Running {
            return Err(ProcessError::Cancelled(process_id.to_owned()));
        }
        if receipt_key() != Some(trusted.id()) {
            return Err(ProcessError::Conflict);
        }
        let candidate = Slot::Active {
            receipt: trusted.id(),
            profile,
        };
        let mut slots = self.lock()?;
        if let Some(previous) = slots.get(process_id) {
            if previous == &candidate {
                return Ok(());
            }
            if attempt <= previous.attempt() {
                return Err(ProcessError::Conflict);
            }
        }
        slots.insert(process_id.to_owned(), candidate);
        Ok(())
    }

    fn clear(&self, process_id: &str, attempt: u32) -> Result<(), ProcessError> {
        validate_id(process_id)?;
        if attempt == 0 {
            return Err(ProcessError::Invalid("worker launch attempt"));
        }
        let mut slots = self.lock()?;
        match slots.get(process_id) {
            Some(Slot::Active { profile, .. }) if profile.launch_attempt != attempt => {
                return Err(ProcessError::Conflict);
            }
            Some(Slot::Retired(floor)) if attempt < *floor => return Err(ProcessError::Conflict),
            Some(Slot::Retired(floor)) if attempt == *floor => return Ok(()),
            _ => {}
        }
        slots.insert(process_id.to_owned(), Slot::Retired(attempt));
        Ok(())
    }

    fn current(
        &self,
        process_id: &str,
        receipt_key: Option<KeyId>,
    ) -> Result<Option<WorkerProfile>, ProcessError> {
        let slots = self.lock()?;
        match slots.get(process_id) {
            Some(Slot::Active { receipt, profile }) => {
                // Rotation is a refusal, never a silent downgrade to direct.
                if receipt_key != Some(*receipt) {
                    return Err(ProcessError::Conflict);
                }
                Ok(Some(profile.clone()))
            }
            Some(Slot::Retired(_)) | None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use chio_core_types::{Keypair, RoleSigner};

    use super::*;
    use crate::container_launch::tests::enforced;
    use crate::WorkerProfileKind;

    struct Host {
        profiles: WorkerProfiles,
        container: String,
        trusted: PublicKey,
        signer: RoleSigner,
    }

    impl Host {
        fn new(seed: u8) -> Self {
            let key = Keypair::from_seed(&[seed; 32]);
            Self {
                profiles: WorkerProfiles::default(),
                container: "a".repeat(64),
                trusted: key.public_key(),
                signer: RoleSigner::new(AuthorityRole::Receipt, Arc::new(key)),
            }
        }

        fn expected(&self, attempt: u32) -> ExpectedLaunch<'_> {
            ExpectedLaunch {
                process_id: "root",
                container_id: &self.container,
                attempt,
            }
        }

        fn launch(&self, attempt: u32) -> Result<SignedContainerLaunchRecord, ProcessError> {
            let mut record = enforced();
            record.attempt = attempt;
            SignedContainerLaunchRecord::sign(record, &self.signer, &self.trusted)
        }

        fn bind(
            &self,
            attempt: u32,
            signed: &SignedContainerLaunchRecord,
        ) -> Result<(), ProcessError> {
            self.profiles.bind(
                self.expected(attempt),
                signed,
                &self.trusted,
                || Some(self.trusted.id()),
                || Ok(ProcessState::Running),
            )
        }

        fn current(&self) -> Result<Option<WorkerProfile>, ProcessError> {
            self.profiles.current("root", Some(self.trusted.id()))
        }
    }

    #[test]
    fn unverified_profile_cannot_bind() -> Result<(), ProcessError> {
        let host = Host::new(31);
        let other = Host::new(32);
        let foreign = other.launch(2)?;
        assert!(host.bind(2, &foreign).is_err());
        // Supplying the foreign record's own valid key cannot enroll it.
        assert!(host
            .profiles
            .bind(
                host.expected(2),
                &foreign,
                &other.trusted,
                || Some(host.trusted.id()),
                || Ok(ProcessState::Running),
            )
            .is_err());
        let mut signed = host.launch(2)?;
        assert!(matches!(
            host.profiles.bind(
                host.expected(2),
                &signed,
                &host.trusted,
                || Some(host.trusted.id()),
                || Ok(ProcessState::Cancelled),
            ),
            Err(ProcessError::Cancelled(_))
        ));
        signed.record.engine_identity.push('x');
        assert!(host.bind(2, &signed).is_err());
        assert_eq!(host.current()?, None);
        Ok(())
    }

    #[test]
    fn launch_attempt_mismatch_preserves_current_binding() -> Result<(), ProcessError> {
        let host = Host::new(31);
        let signed = host.launch(2)?;
        host.bind(2, &signed)?;
        let before = host.current()?;
        assert!(before.is_some());
        let other_container = "b".repeat(64);
        for expected in [
            ExpectedLaunch {
                process_id: "other",
                ..host.expected(2)
            },
            ExpectedLaunch {
                container_id: &other_container,
                ..host.expected(2)
            },
        ] {
            assert!(host
                .profiles
                .bind(
                    expected,
                    &signed,
                    &host.trusted,
                    || Some(host.trusted.id()),
                    || Ok(ProcessState::Running),
                )
                .is_err());
        }
        assert!(host.bind(0, &signed).is_err());
        assert!(host.bind(3, &signed).is_err());
        assert!(host.bind(1, &host.launch(1)?).is_err());
        let mut changed = enforced();
        changed.engine_identity.push('x');
        let different = SignedContainerLaunchRecord::sign(changed, &host.signer, &host.trusted)?;
        assert!(host.bind(2, &different).is_err());
        assert_eq!(host.current()?, before);
        Ok(())
    }

    #[test]
    fn stale_clear_cannot_remove_newer_launch() -> Result<(), ProcessError> {
        let host = Host::new(31);
        let cleanup = host.profiles.clone();
        host.bind(2, &host.launch(2)?)?;
        let newer = host.launch(3)?;
        host.bind(3, &newer)?;
        assert!(cleanup.clear("root", 2).is_err());
        assert!(cleanup.clear("root", 4).is_err());
        assert!(cleanup.clear("root", 0).is_err());
        assert_eq!(
            host.current()?.map(|profile| profile.launch_attempt),
            Some(3)
        );
        cleanup.clear("root", 3)?;
        cleanup.clear("root", 3)?;
        assert!(host.bind(3, &newer).is_err());
        assert!(cleanup.clear("root", 2).is_err());
        assert_eq!(host.current()?, None);
        Ok(())
    }

    #[test]
    fn fully_enforced_launch_requires_the_current_host_receipt_key() -> Result<(), ProcessError> {
        let host = Host::new(31);
        let other = Host::new(32);
        host.bind(2, &host.launch(2)?)?;
        // A second signature over the same launch refers to the same body.
        host.bind(2, &host.launch(2)?)?;
        let profile = host.current()?.ok_or(ProcessError::Conflict)?;
        assert_eq!(profile.kind, WorkerProfileKind::Container);
        assert_eq!(profile.launch_attempt, 2);
        assert_eq!(profile.launch_ref.record_id, host.container);
        assert!(host
            .profiles
            .current("root", Some(other.trusted.id()))
            .is_err());
        assert!(host.profiles.current("root", None).is_err());
        assert_eq!(
            host.profiles.current("other", Some(host.trusted.id()))?,
            None
        );

        let installed = Cell::new(Some(host.trusted.id()));
        let result = host.profiles.bind(
            host.expected(3),
            &host.launch(3)?,
            &host.trusted,
            || installed.get(),
            || {
                assert!(host.profiles.slots.try_lock().is_ok());
                installed.set(Some(other.trusted.id()));
                Ok(ProcessState::Running)
            },
        );
        assert!(result.is_err());
        assert_eq!(host.current()?, Some(profile));
        Ok(())
    }

    #[test]
    fn cleanup_during_process_check_fences_a_late_bind() -> Result<(), ProcessError> {
        let host = Host::new(31);
        let result = host.profiles.bind(
            host.expected(2),
            &host.launch(2)?,
            &host.trusted,
            || Some(host.trusted.id()),
            || {
                assert!(host.profiles.slots.try_lock().is_ok());
                host.profiles.clear("root", 2)?;
                Ok(ProcessState::Running)
            },
        );
        assert!(matches!(result, Err(ProcessError::Conflict)));
        assert_eq!(host.current()?, None);
        host.profiles.clear("root", 3)?;
        assert!(host.bind(3, &host.launch(3)?).is_err());
        host.bind(4, &host.launch(4)?)?;
        assert_eq!(
            host.current()?.map(|profile| profile.launch_attempt),
            Some(4)
        );
        Ok(())
    }
}
