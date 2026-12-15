use super::*;
use crate::kernel::{
    settlement_test_config, ActiveResponseExecutionEvidence, ActiveResponseExecutionRequest,
    ActiveResponseExecutorAuthority, ActiveResponseExecutorError,
};
use chio_core_types::crypto::{KeySet, Keypair};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Executor(ActiveResponseExecutorAuthorityIdentity);

impl ActiveResponseExecutorAuthority for Executor {
    fn identity(&self) -> ActiveResponseExecutorAuthorityIdentity {
        self.0.clone()
    }

    fn ensure_ready(&self) -> Result<(), ActiveResponseExecutorError> {
        Ok(())
    }

    fn execute_active_response(
        &self,
        _: &ActiveResponseExecutionRequest,
    ) -> Result<ActiveResponseExecutionEvidence, ActiveResponseExecutorError> {
        Err(ActiveResponseExecutorError::NotReady(
            "no execution in enrollment".into(),
        ))
    }
}

const ROLE_PIN_CONFLICT: &str =
    "active-response policy denied: executor receipt key conflicts with the selected role pins";
const SIGNER_CONFLICT: &str = "active-response policy denied: executor receipt key is already assigned to another signing role";
const SUBJECT_MISMATCH: &str = "active-response policy denied: operator capability subject does not match the configured active-response executor";

// Assert the exact enrollment rule that refused, not just that one did.
#[track_caller]
fn assert_denied<T: std::fmt::Debug>(result: Result<T, KernelError>, expected: &str) {
    assert!(
        matches!(&result, Err(KernelError::GovernedTransactionDenied(reason)) if reason == expected),
        "expected {expected:?}, got {result:?}"
    );
}

fn executor(key: &PublicKey) -> TestResult<Arc<Executor>> {
    Ok(Arc::new(Executor(
        ActiveResponseExecutorAuthorityIdentity::new(key.clone(), 1)?,
    )))
}

#[test]
fn external_capability_issuer_is_refused_without_advancing_the_generation() -> TestResult {
    let issuer = Keypair::generate().public_key();
    let mut config = settlement_test_config();
    config.capability_issuers = KeySet::from_untrusted_keys([issuer.clone()])?;
    let mut kernel = ChioKernel::new_with_clock(config, chio_test_support::clock::clock())?;
    assert_denied(
        kernel.set_active_response_executor_authority(executor(&issuer)?),
        ROLE_PIN_CONFLICT,
    );
    assert!(kernel.active_response_executor.is_none());
    assert_eq!(kernel.active_response_executor_generation_floor, 0);

    let independent = Keypair::generate().public_key();
    kernel.set_active_response_executor_authority(executor(&independent)?)?;
    assert_eq!(
        kernel
            .active_response_executor_identity()?
            .subject()
            .as_bytes(),
        independent.as_bytes()
    );
    Ok(())
}

#[test]
fn explicit_receipt_pin_is_allowed_but_a_retired_subject_is_not() -> TestResult {
    let receipt = Keypair::generate().public_key();
    let subject = Keypair::generate().public_key();
    let mut config = settlement_test_config();
    config.verify_only_keys.insert(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([receipt.clone()])?,
    );
    config.verify_only_keys.insert(
        AuthorityRole::Subject,
        KeySet::from_untrusted_keys([subject.clone()])?,
    );
    let mut kernel = ChioKernel::new_with_clock(config, chio_test_support::clock::clock())?;
    assert_denied(
        kernel.set_active_response_executor_authority(executor(&subject)?),
        ROLE_PIN_CONFLICT,
    );
    kernel.set_active_response_executor_authority(executor(&receipt)?)?;
    let installed = kernel.active_response_executor_identity()?;
    assert_eq!(installed.subject().as_bytes(), receipt.as_bytes());
    assert_eq!(
        installed.authority_id(),
        executor(&receipt)?.0.authority_id()
    );
    Ok(())
}

#[test]
fn approving_subject_added_after_install_blocks_live_use() -> TestResult {
    let key = Keypair::generate().public_key();
    let mut kernel =
        ChioKernel::new_with_clock(settlement_test_config(), chio_test_support::clock::clock())?;
    kernel.set_active_response_executor_authority(executor(&key)?)?;
    // Simulate role drift independently of validation when the roster is installed.
    kernel.governed_approvers = vec![key];
    assert_denied(kernel.active_response_executor_identity(), SIGNER_CONFLICT);
    assert_eq!(kernel.active_response_executor_generation_floor, 1);
    Ok(())
}

#[test]
fn live_policy_authority_conflicts_are_checked_at_install() -> TestResult {
    let mut kernel =
        ChioKernel::new_with_clock(settlement_test_config(), chio_test_support::clock::clock())?;
    let policy = Keypair::generate().public_key();
    let approver = Keypair::generate().public_key();
    kernel.threshold_approval_policy_authorities = vec![policy.clone()];
    kernel.set_governed_approval_policy("tenant".into(), vec![approver.clone()])?;
    for key in [policy, approver] {
        assert_denied(
            kernel.set_active_response_executor_authority(executor(&key)?),
            SIGNER_CONFLICT,
        );
        assert!(kernel.active_response_executor.is_none());
        assert_eq!(kernel.active_response_executor_generation_floor, 0);
    }
    Ok(())
}

#[test]
fn publication_preflight_uses_replacement_policy_keys_only() -> TestResult {
    let mut kernel =
        ChioKernel::new_with_clock(settlement_test_config(), chio_test_support::clock::clock())?;
    let old_policy = Keypair::generate().public_key();
    let new_policy = Keypair::generate().public_key();
    kernel.threshold_approval_policy_authorities = vec![old_policy.clone()];
    let candidate = executor(&new_policy)?;
    assert_denied(
        kernel.preflight_active_response_executor(&candidate.0, std::slice::from_ref(&new_policy)),
        SIGNER_CONFLICT,
    );
    assert!(kernel.active_response_executor.is_none());
    assert_eq!(kernel.active_response_executor_generation_floor, 0);
    assert_eq!(
        kernel.threshold_approval_policy_authorities.as_slice(),
        std::slice::from_ref(&old_policy)
    );
    kernel.preflight_active_response_executor(&executor(&old_policy)?.0, &[new_policy])?;
    Ok(())
}

#[test]
fn retained_checks_follow_the_supplied_snapshot_without_a_current_role_union() -> TestResult {
    let key = Keypair::generate().public_key();
    let mut kernel =
        ChioKernel::new_with_clock(settlement_test_config(), chio_test_support::clock::clock())?;
    kernel.set_active_response_executor_authority(executor(&key)?)?;
    let original = kernel.authority_snapshot();
    let mut changed = settlement_test_config();
    changed.capability_issuers = KeySet::from_untrusted_keys([key.clone()])?;
    let other = ChioKernel::new_with_clock(changed, chio_test_support::clock::clock())?;
    assert_denied(
        kernel.active_response_executor_identity_in(&other.authority_snapshot()),
        ROLE_PIN_CONFLICT,
    );

    kernel.threshold_approval_policy_authorities = vec![key.clone()];
    assert_denied(kernel.active_response_executor_identity(), SIGNER_CONFLICT);
    let retained = kernel.active_response_executor_identity_in(&original)?;
    assert_eq!(retained.subject().as_bytes(), key.as_bytes());
    Ok(())
}

#[test]
fn roster_rejects_an_executor_among_eligible_keys_beyond_quorum() -> TestResult {
    use chio_core::capability::threshold_approval::ThresholdApproverIdentity;
    let kernel =
        ChioKernel::new_with_clock(settlement_test_config(), chio_test_support::clock::clock())?;
    let key = Keypair::generate().public_key();
    let policy = ThresholdApprovalRequirement::new(
        "b".repeat(64),
        1,
        vec![
            ThresholdApproverIdentity {
                identifier: "alice".into(),
                public_key: Keypair::generate().public_key(),
            },
            ThresholdApproverIdentity {
                identifier: "bob".into(),
                public_key: key.clone(),
            },
        ],
        "directory".into(),
        60,
    )?;
    assert_denied(
        kernel.validate_active_response_executor_roster(&executor(&key)?.0, &policy),
        SIGNER_CONFLICT,
    );
    let independent = executor(&Keypair::generate().public_key())?;
    kernel.validate_active_response_executor_roster(&independent.0, &policy)?;
    Ok(())
}

#[test]
fn every_other_role_conflicts_even_if_the_receipt_role_also_matches() {
    use chio_core_types::crypto::KeyId;
    struct Pins(AuthorityRole, PublicKey);
    impl RoleKeyResolver for Pins {
        fn resolve(&self, role: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
            (role == AuthorityRole::Receipt || role == self.0).then(|| self.1.clone())
        }
    }

    let key = Keypair::generate().public_key();
    for role in AuthorityRole::ALL {
        assert_eq!(
            check_receipt_role(&Pins(role, key.clone()), &key).is_ok(),
            role == AuthorityRole::Receipt,
            "{role}"
        );
    }
    let substitute = Keypair::generate().public_key();
    assert_denied(
        check_receipt_role(&Pins(AuthorityRole::Receipt, substitute), &key),
        ROLE_PIN_CONFLICT,
    );
}

#[cfg(feature = "finding-market")]
#[test]
fn finding_pool_allocation_key_cannot_sign_executor_receipts() -> TestResult {
    let mut kernel =
        ChioKernel::new_with_clock(settlement_test_config(), chio_test_support::clock::clock())?;
    let key = Keypair::generate().public_key();
    kernel.finding_pool_allocation_authority = Some(key.clone());
    assert_denied(
        kernel.set_active_response_executor_authority(executor(&key)?),
        SIGNER_CONFLICT,
    );
    assert!(kernel.active_response_executor.is_none());
    Ok(())
}

#[test]
fn operator_subject_must_equal_executor_and_the_submission_signer_must_differ() -> TestResult {
    let receipt = Keypair::generate().public_key();
    let submitter = Keypair::generate().public_key();
    check_plan_keys(&receipt, &receipt, &submitter)?;
    assert_denied(
        check_plan_keys(&receipt, &submitter, &submitter),
        SUBJECT_MISMATCH,
    );
    assert_denied(
        check_plan_keys(&receipt, &receipt, &receipt),
        SIGNER_CONFLICT,
    );
    Ok(())
}
