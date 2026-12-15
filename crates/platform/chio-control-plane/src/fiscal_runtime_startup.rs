use chio_fiscal::{
    FiscalCharterRegistry, FiscalEnrollment, FiscalGenesisPolicy, FiscalRuntimeAdapterRegistry,
    FiscalStateAnchor, VerifiedFiscalContinuityCheckpoint, VerifiedFiscalRuntimeReadiness,
};
use chio_kernel::admission_operation::StoreMutationFence;
use chio_store_sqlite::fiscal_store::{FiscalStoreError, SqliteFiscalStore};

use crate::fiscal_state_recovery::{
    reconcile_fiscal_startup, FiscalStartupRecoveryAction, FiscalStartupRecoveryError,
};

#[derive(Debug, thiserror::Error)]
pub enum FiscalRuntimeStartupError {
    #[error("configured fiscal genesis policy differs from durable state")]
    GenesisPolicyMismatch,
    #[error("the installed fiscal runtime registry differs from anchored readiness")]
    RuntimeRegistryMismatch,
    #[error(transparent)]
    Store(#[from] FiscalStoreError),
    #[error(transparent)]
    Recovery(#[from] FiscalStartupRecoveryError),
}

#[derive(Debug, Clone)]
pub struct FiscalRuntimeStartup {
    pub recovery_action: FiscalStartupRecoveryAction,
    pub checkpoint: VerifiedFiscalContinuityCheckpoint,
    pub readiness: VerifiedFiscalRuntimeReadiness,
    pub charters: FiscalCharterRegistry,
}

pub fn reconcile_fiscal_runtime_startup(
    store: &SqliteFiscalStore,
    anchor: &dyn FiscalStateAnchor,
    configured_policy: &FiscalGenesisPolicy,
    enrollment: &FiscalEnrollment,
    installed_registry: &FiscalRuntimeAdapterRegistry,
    fence: &StoreMutationFence,
) -> Result<FiscalRuntimeStartup, FiscalRuntimeStartupError> {
    if store.load_genesis_policy()? != *configured_policy {
        return Err(FiscalRuntimeStartupError::GenesisPolicyMismatch);
    }
    let stored_charters = store.load_charter_registry(enrollment)?;
    let recovery =
        reconcile_fiscal_startup(store, anchor, configured_policy, &stored_charters, fence)?;
    let readiness = store.load_runtime_readiness(
        &recovery.checkpoint.body().runtime_readiness_ref.to_hex(),
        configured_policy,
        enrollment.keys(),
    )?;
    if readiness.runtime_registry() != installed_registry {
        return Err(FiscalRuntimeStartupError::RuntimeRegistryMismatch);
    }
    Ok(FiscalRuntimeStartup {
        recovery_action: recovery.action,
        checkpoint: recovery.checkpoint,
        readiness,
        charters: stored_charters,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
    use chio_fiscal::{
        FiscalAuthorityState, FiscalBootstrapState, FiscalContinuityChange,
        FiscalContinuityCheckpointBuilder, FiscalRuntimeAdapter, FiscalStateAnchorError,
        SignedFiscalCharter, SignedFiscalContinuityCheckpoint, SignedFiscalRuntimeReadiness,
        VerifiedFiscalCharter, VerifiedFiscalContinuityAdvance, VerifiedFiscalContinuityCheckpoint,
        VerifiedFiscalRuntimeReadiness, FISCAL_RUNTIME_ADAPTER_COUNT,
    };
    use chio_store_sqlite::SqliteAuthorityStore;

    use super::*;

    pub(crate) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    /// Subject pins for the published chio-fiscal fixtures, which the
    /// chio-fiscal builders sign with seeds 1 to 10.
    pub(crate) fn fixture_keys() -> TestResult<Arc<DisjointRoleKeys>> {
        Ok(Arc::new(DisjointRoleKeys::from_pins((1..=10u8).map(
            |seed| {
                (
                    AuthorityRole::Subject,
                    Keypair::from_seed(&[seed; 32]).public_key(),
                )
            },
        ))?))
    }

    pub(crate) fn fixture_signer(seed: u8) -> RoleSigner {
        RoleSigner::new(
            AuthorityRole::Subject,
            Arc::new(Keypair::from_seed(&[seed; 32])),
        )
    }

    pub(crate) fn fixture_enrollment(
        charter: &SignedFiscalCharter,
    ) -> TestResult<FiscalEnrollment> {
        Ok(FiscalEnrollment::new(
            fixture_keys()?,
            [charter.body_ref()?],
        ))
    }

    /// Verify the published charter fixture under its own fixture enrollment.
    pub(crate) fn fixture_charter() -> TestResult<(FiscalEnrollment, VerifiedFiscalCharter)> {
        let signed = serde_json::from_slice::<SignedFiscalCharter>(&fixture_bytes("charter")?)?;
        let enrollment = fixture_enrollment(&signed)?;
        let charter = VerifiedFiscalCharter::verify(signed, &enrollment)?;
        Ok((enrollment, charter))
    }

    struct FixedAnchor {
        checkpoint: SignedFiscalContinuityCheckpoint,
        unavailable: bool,
    }

    impl FiscalStateAnchor for FixedAnchor {
        fn read(&self) -> Result<SignedFiscalContinuityCheckpoint, FiscalStateAnchorError> {
            if self.unavailable {
                Err(FiscalStateAnchorError::Unavailable)
            } else {
                Ok(self.checkpoint.clone())
            }
        }

        fn compare_and_swap(
            &self,
            _expected_checkpoint_ref: chio_core::receipt::lineage::SignedBodyRef,
            _advance: &chio_fiscal::VerifiedFiscalContinuityAdvance,
        ) -> Result<SignedFiscalContinuityCheckpoint, FiscalStateAnchorError> {
            Err(FiscalStateAnchorError::Conflict)
        }
    }

    pub(crate) fn fixture_bytes(name: &str) -> TestResult<Vec<u8>> {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../../spec/schemas/chio-fiscal/v1/fixtures/{name}.positive.json"
        ));
        Ok(std::fs::read(path)?)
    }

    fn registry(version: &str) -> TestResult<FiscalRuntimeAdapterRegistry> {
        Ok(FiscalRuntimeAdapterRegistry::new(
            format!("build-{version}"),
            "chio.fiscal.runtime.v1".to_owned(),
            (0..FISCAL_RUNTIME_ADAPTER_COUNT)
                .map(|index| {
                    FiscalRuntimeAdapter::new(
                        format!("adapter-{index}"),
                        format!("{version}.{index}"),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?,
        )?)
    }

    struct StartupFixture {
        _temp: tempfile::TempDir,
        authority: SqliteAuthorityStore,
        policy: FiscalGenesisPolicy,
        enrollment: FiscalEnrollment,
        charter: VerifiedFiscalCharter,
        checkpoint: VerifiedFiscalContinuityCheckpoint,
        authority_state: FiscalAuthorityState,
        registry: FiscalRuntimeAdapterRegistry,
    }

    impl StartupFixture {
        fn new() -> TestResult<Self> {
            let policy: FiscalGenesisPolicy =
                serde_json::from_slice(&fixture_bytes("genesis-policy")?)?;
            let (enrollment, charter) = fixture_charter()?;
            let charters = FiscalCharterRegistry::new(vec![charter.clone()])?;
            let registry = registry("1")?;
            let readiness = VerifiedFiscalRuntimeReadiness::verify(
                serde_json::from_slice::<SignedFiscalRuntimeReadiness>(&fixture_bytes(
                    "consumer-readiness",
                )?)?,
                &policy,
                registry.clone(),
                enrollment.keys(),
            )?;
            let checkpoint = VerifiedFiscalContinuityCheckpoint::verify(
                serde_json::from_slice(&fixture_bytes("continuity-checkpoint")?)?,
                &policy,
                &charters,
            )?;
            let authority_state = FiscalAuthorityState::from_checkpoint(
                &policy,
                &checkpoint,
                FiscalBootstrapState::CharterPinned,
            )?;
            let temp = chio_test_support::private_tempdir()?;
            crate::create_private_directory(temp.path())?;
            let database = temp.path().join("authority.db");
            let lock_root = temp.path().join("locks");
            crate::create_private_directory(&lock_root)?;
            SqliteAuthorityStore::provision(&database, &lock_root)?;
            let authority = SqliteAuthorityStore::open_serving(&database, &lock_root)?;
            let fence = authority.mutation_fence();
            authority.fiscal_store().initialize_genesis(
                &policy,
                &authority_state,
                &charter,
                &readiness,
                &checkpoint,
                &fence,
            )?;
            Ok(Self {
                _temp: temp,
                authority,
                policy,
                enrollment,
                charter,
                checkpoint,
                authority_state,
                registry,
            })
        }

        fn clock_advance(
            &self,
        ) -> TestResult<(
            VerifiedFiscalContinuityAdvance,
            VerifiedFiscalContinuityCheckpoint,
            FiscalAuthorityState,
        )> {
            let body = self.checkpoint.body();
            let signed = FiscalContinuityCheckpointBuilder {
                continuity_sequence: body.continuity_sequence + 1,
                previous_checkpoint_ref: Some(self.checkpoint.body_ref()),
                pinned_charter_id: body.pinned_charter_id.clone(),
                pinned_charter_ref: body.pinned_charter_ref,
                pinned_charter_sequence: body.pinned_charter_sequence,
                runtime_readiness_ref: body.runtime_readiness_ref,
                domains: body.domains.clone(),
                trusted_clock_high_water: body.trusted_clock_high_water + 1,
                staged_transition: body.staged_transition.clone(),
            }
            .sign(&self.policy, &fixture_signer(8))?;
            let charters = FiscalCharterRegistry::new(vec![self.charter.clone()])?;
            let advance = VerifiedFiscalContinuityAdvance::verify(
                &self.checkpoint,
                signed,
                &self.policy,
                &charters,
                &FiscalContinuityChange::ClockOnly,
            )?;
            let next = advance.next().clone();
            let authority_state = FiscalAuthorityState::from_checkpoint(
                &self.policy,
                &next,
                FiscalBootstrapState::CharterPinned,
            )?;
            Ok((advance, next, authority_state))
        }

        fn anchor(&self, checkpoint: &VerifiedFiscalContinuityCheckpoint) -> FixedAnchor {
            FixedAnchor {
                checkpoint: checkpoint.signed().clone(),
                unavailable: false,
            }
        }
    }

    #[test]
    fn startup_requires_exact_local_pins_anchor_and_runtime_registry() -> TestResult {
        let policy: FiscalGenesisPolicy =
            serde_json::from_slice(&fixture_bytes("genesis-policy")?)?;
        let (enrollment, charter) = fixture_charter()?;
        let charters = FiscalCharterRegistry::new(vec![charter.clone()])?;
        let readiness = VerifiedFiscalRuntimeReadiness::verify(
            serde_json::from_slice::<SignedFiscalRuntimeReadiness>(&fixture_bytes(
                "consumer-readiness",
            )?)?,
            &policy,
            registry("1")?,
            enrollment.keys(),
        )?;
        let checkpoint = VerifiedFiscalContinuityCheckpoint::verify(
            serde_json::from_slice(&fixture_bytes("continuity-checkpoint")?)?,
            &policy,
            &charters,
        )?;
        let authority_state = FiscalAuthorityState::from_checkpoint(
            &policy,
            &checkpoint,
            FiscalBootstrapState::CharterPinned,
        )?;
        let temp = chio_test_support::private_tempdir()?;
        crate::create_private_directory(temp.path())?;
        let database = temp.path().join("authority.db");
        let lock_root = temp.path().join("locks");
        crate::create_private_directory(&lock_root)?;
        SqliteAuthorityStore::provision(&database, &lock_root)?;
        let authority = SqliteAuthorityStore::open_serving(&database, &lock_root)?;
        let fence = authority.mutation_fence();
        let store = authority.fiscal_store();
        store.initialize_genesis(
            &policy,
            &authority_state,
            &charter,
            &readiness,
            &checkpoint,
            &fence,
        )?;
        let anchor = FixedAnchor {
            checkpoint: checkpoint.signed().clone(),
            unavailable: false,
        };

        let ready = reconcile_fiscal_runtime_startup(
            &store,
            &anchor,
            &policy,
            &enrollment,
            &registry("1")?,
            &fence,
        )?;
        assert_eq!(ready.recovery_action, FiscalStartupRecoveryAction::Ready);
        assert_eq!(ready.checkpoint.body_ref(), checkpoint.body_ref());
        assert_eq!(ready.readiness.body_ref(), readiness.body_ref());

        assert!(matches!(
            reconcile_fiscal_runtime_startup(
                &store,
                &anchor,
                &policy,
                &enrollment,
                &registry("2")?,
                &fence,
            ),
            Err(FiscalRuntimeStartupError::RuntimeRegistryMismatch)
        ));
        let unavailable = FixedAnchor {
            checkpoint: checkpoint.signed().clone(),
            unavailable: true,
        };
        assert!(matches!(
            reconcile_fiscal_runtime_startup(
                &store,
                &unavailable,
                &policy,
                &enrollment,
                &registry("1")?,
                &fence,
            ),
            Err(FiscalRuntimeStartupError::Recovery(
                FiscalStartupRecoveryError::Anchor(FiscalStateAnchorError::Unavailable)
            ))
        ));
        let mut mismatched_policy = policy.clone();
        mismatched_policy.anchor_namespace.push_str("-other");
        assert!(matches!(
            reconcile_fiscal_runtime_startup(
                &store,
                &anchor,
                &mismatched_policy,
                &enrollment,
                &registry("1")?,
                &fence,
            ),
            Err(FiscalRuntimeStartupError::GenesisPolicyMismatch)
        ));
        Ok(())
    }

    #[test]
    fn startup_discards_a_stage_not_committed_at_the_anchor() -> TestResult {
        let fixture = StartupFixture::new()?;
        let store = fixture.authority.fiscal_store();
        let fence = fixture.authority.mutation_fence();
        let (advance, _, next_authority) = fixture.clock_advance()?;
        store.stage_advance(&advance, &next_authority, &fence)?;

        let startup = reconcile_fiscal_runtime_startup(
            &store,
            &fixture.anchor(&fixture.checkpoint),
            &fixture.policy,
            &fixture.enrollment,
            &fixture.registry,
            &fence,
        )?;

        assert_eq!(
            startup.recovery_action,
            FiscalStartupRecoveryAction::DiscardedUnanchoredStage
        );
        assert_eq!(startup.checkpoint.body_ref(), fixture.checkpoint.body_ref());
        assert_eq!(store.load_authority_state()?, fixture.authority_state);
        assert!(store.load_open_transition()?.is_none());
        Ok(())
    }

    #[test]
    fn startup_finalizes_an_anchor_commit_without_a_local_acknowledgement() -> TestResult {
        let fixture = StartupFixture::new()?;
        let store = fixture.authority.fiscal_store();
        let fence = fixture.authority.mutation_fence();
        let (advance, next, next_authority) = fixture.clock_advance()?;
        store.stage_advance(&advance, &next_authority, &fence)?;
        let anchor = fixture.anchor(&next);

        let startup = reconcile_fiscal_runtime_startup(
            &store,
            &anchor,
            &fixture.policy,
            &fixture.enrollment,
            &fixture.registry,
            &fence,
        )?;
        assert_eq!(
            startup.recovery_action,
            FiscalStartupRecoveryAction::FinalizedAnchoredStage
        );
        assert_eq!(startup.checkpoint.body_ref(), next.body_ref());
        assert_eq!(store.load_authority_state()?, next_authority);
        assert!(store.load_open_transition()?.is_none());

        let restarted = reconcile_fiscal_runtime_startup(
            &store,
            &anchor,
            &fixture.policy,
            &fixture.enrollment,
            &fixture.registry,
            &fence,
        )?;
        assert_eq!(
            restarted.recovery_action,
            FiscalStartupRecoveryAction::Ready
        );
        assert_eq!(restarted.checkpoint.body_ref(), next.body_ref());
        Ok(())
    }

    #[test]
    fn startup_finalizes_after_the_anchor_advanced_marker() -> TestResult {
        let fixture = StartupFixture::new()?;
        let store = fixture.authority.fiscal_store();
        let fence = fixture.authority.mutation_fence();
        let (advance, next, next_authority) = fixture.clock_advance()?;
        let staged = store.stage_advance(&advance, &next_authority, &fence)?;
        store.mark_anchor_advanced(&staged.transition_id, &next, &fence)?;

        let startup = reconcile_fiscal_runtime_startup(
            &store,
            &fixture.anchor(&next),
            &fixture.policy,
            &fixture.enrollment,
            &fixture.registry,
            &fence,
        )?;

        assert_eq!(
            startup.recovery_action,
            FiscalStartupRecoveryAction::FinalizedAnchoredStage
        );
        assert_eq!(store.load_authority_state()?, next_authority);
        assert!(store.load_open_transition()?.is_none());
        Ok(())
    }

    #[test]
    fn startup_rejects_a_restored_database_behind_the_anchor() -> TestResult {
        let fixture = StartupFixture::new()?;
        let store = fixture.authority.fiscal_store();
        let fence = fixture.authority.mutation_fence();
        let (_, next, _) = fixture.clock_advance()?;

        assert!(matches!(
            reconcile_fiscal_runtime_startup(
                &store,
                &fixture.anchor(&next),
                &fixture.policy,
                &fixture.enrollment,
                &fixture.registry,
                &fence,
            ),
            Err(FiscalRuntimeStartupError::Recovery(
                FiscalStartupRecoveryError::Divergence
            ))
        ));
        assert_eq!(store.load_authority_state()?, fixture.authority_state);
        assert!(store.load_open_transition()?.is_none());
        Ok(())
    }
}
