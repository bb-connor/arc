//! `SealedKeyLog::verify` (f1-seal 5.1, w2a B1): a complete key log through
//! a witnessed head, sealed by a key the pinned cold root delegated for this
//! log at or before the head and has not revoked at or before it.
//!
//! Every seal and delegation here is a real SLH-DSA-SHA2-256s signature.

use chio_test_support::prelude::*;
use chio_test_support::stack::on_big_stack;

use chio_core_types::crypto::SignedSealDelegation;
use chio_core_types::crypto::{SealKeyClass, RELEASE_SEAL_SCOPES};
use chio_core_types::{AuthorityRole, CanonicalBytes};
use chio_keyring::test_support::{
    delegate_seal_key, revoke_seal_key, seal_key_log_head, seal_statement, TestKeyLog, TestSealKey,
    TestSealedHistory,
};
use chio_keyring::{
    KeyLogLeafKind, KeyringError, LogId, LogPosition, Result, SealedKeyLog, SealedKeyLogHead,
    SignedKeyLogCheckpoint,
};

/// A log of genesis and three quorum leaves: the head is at position 4.
fn log() -> TestKeyLog {
    let mut log = TestKeyLog::new(AuthorityRole::EpochAnchor).test_unwrap();
    for (kind, body) in [
        (KeyLogLeafKind::QuorumRosterLink, r#"{"leaf":"roster"}"#),
        (KeyLogLeafKind::QuorumEpochCheckpoint, r#"{"leaf":"epoch"}"#),
        (KeyLogLeafKind::QuorumCompletedSlot, r#"{"leaf":"slot"}"#),
    ] {
        let body: serde_json::Value = serde_json::from_str(body).test_unwrap();
        log.push(kind, CanonicalBytes::from_value(&body).test_unwrap())
            .test_unwrap();
    }
    log
}

const HEAD: LogPosition = LogPosition::from_tree_size(4);

fn verify(
    log: &TestKeyLog,
    checkpoints: &[SignedKeyLogCheckpoint],
    head: &SealedKeyLogHead,
    delegation: &SignedSealDelegation,
    revocations: &[SignedSealDelegation],
) -> Result<SealedKeyLog> {
    SealedKeyLog::verify(
        log.policy(),
        &log.leaves(),
        checkpoints,
        &[],
        head,
        delegation,
        revocations,
    )
}

fn verify_with(
    log: &TestKeyLog,
    sealed: &TestSealedHistory,
    delegation: &SignedSealDelegation,
    revocations: &[SignedSealDelegation],
) -> Result<SealedKeyLog> {
    verify(
        log,
        &sealed.checkpoints,
        &sealed.head,
        delegation,
        revocations,
    )
}

fn rejected(result: Result<SealedKeyLog>, reason: &str) {
    match result {
        Err(KeyringError::SealRejected(actual)) => assert_eq!(actual, reason),
        other => panic!("expected SealRejected({reason}), got {other:?}"),
    }
}

#[test]
fn delegated_seal_over_a_witnessed_head_verifies() {
    on_big_stack(|| {
        let log = log();
        let sealed = log.seal().test_unwrap();
        assert_eq!(sealed.position(), HEAD);
        assert_eq!(sealed.log_id(), log.policy().log_id());
        assert_eq!(sealed.seal_key_id(), log.seal_key().public_key().id());
        assert_eq!(sealed.leaf_count(), 4);
        assert_eq!(sealed.leaf_kind(0), Some(KeyLogLeafKind::KeyEvent));
        assert_eq!(
            sealed.leaf_kind(3),
            Some(KeyLogLeafKind::QuorumCompletedSlot)
        );
        assert_eq!(sealed.leaf_kind(4), None);
        assert_eq!(sealed.quorum_body(0), None);
        assert_eq!(sealed.quorum_body(1), Some(&br#"{"leaf":"roster"}"#[..]));
        assert_eq!(
            sealed.prefix_root(4).test_unwrap(),
            sealed.head().body.root_hash
        );
        assert!(sealed.prefix_root(5).is_err());
        assert!(sealed.prefix_root(0).is_err());
        let history = log.sealed_history().test_unwrap();
        assert_eq!(
            sealed.delegation_digest(),
            history.delegation.body.digest().test_unwrap()
        );
        // The view is a pure function of what it verified.
        assert_eq!(log.seal().test_unwrap().snapshot_id(), sealed.snapshot_id());
    });
}

#[test]
fn delegation_sealed_by_another_root_is_refused() {
    on_big_stack(|| {
        let log = log();
        let sealed = log.sealed_history().test_unwrap();
        let other_root = TestSealKey::from_seed(0x51).test_unwrap();
        let delegation = delegate_seal_key(
            &other_root,
            log.seal_key().public_key(),
            log.policy().log_id(),
            LogPosition::from_tree_size(1),
        )
        .test_unwrap();
        rejected(
            verify_with(&log, &sealed, &delegation, &[]),
            "delegation is not sealed by the cold root",
        );
    });
}

#[test]
fn delegation_effective_after_the_head_is_refused() {
    on_big_stack(|| {
        let log = log();
        let sealed = log.sealed_history().test_unwrap();
        let at_head = delegate_seal_key(
            log.cold_root(),
            log.seal_key().public_key(),
            log.policy().log_id(),
            HEAD,
        )
        .test_unwrap();
        verify_with(&log, &sealed, &at_head, &[]).test_unwrap();
        let after = delegate_seal_key(
            log.cold_root(),
            log.seal_key().public_key(),
            log.policy().log_id(),
            LogPosition::from_tree_size(5),
        )
        .test_unwrap();
        rejected(
            verify_with(&log, &sealed, &after, &[]),
            "delegation takes effect after the sealed head",
        );
    });
}

#[test]
fn seal_key_revoked_at_or_before_the_head_is_refused() {
    on_big_stack(|| {
        let log = log();
        let sealed = log.sealed_history().test_unwrap();
        let grant = &sealed.delegation;
        let after =
            revoke_seal_key(log.cold_root(), grant, LogPosition::from_tree_size(5)).test_unwrap();
        verify_with(&log, &sealed, grant, &[after]).test_unwrap();
        for revoked_at in [4, 2] {
            let revoke = revoke_seal_key(
                log.cold_root(),
                grant,
                LogPosition::from_tree_size(revoked_at),
            )
            .test_unwrap();
            rejected(
                verify_with(&log, &sealed, grant, &[revoke]),
                "seal key is revoked at or before the sealed head",
            );
        }
    });
}

#[test]
fn revocation_must_name_the_grant_and_come_from_the_cold_root() {
    on_big_stack(|| {
        let log = log();
        let sealed = log.sealed_history().test_unwrap();
        let grant = &sealed.delegation;
        let other_grant = delegate_seal_key(
            log.cold_root(),
            log.seal_key().public_key(),
            log.policy().log_id(),
            LogPosition::from_tree_size(2),
        )
        .test_unwrap();
        let of_other = revoke_seal_key(log.cold_root(), &other_grant, HEAD).test_unwrap();
        rejected(
            verify_with(&log, &sealed, grant, &[of_other]),
            "revocation does not name this delegation",
        );
        let other_root = TestSealKey::from_seed(0x52).test_unwrap();
        let forged =
            revoke_seal_key(&other_root, grant, LogPosition::from_tree_size(9)).test_unwrap();
        rejected(
            verify_with(&log, &sealed, grant, &[forged]),
            "revocation is not sealed by the cold root",
        );
    });
}

#[test]
fn seal_by_another_key_is_refused() {
    on_big_stack(|| {
        let log = log();
        let sealed = log.sealed_history().test_unwrap();
        let head = sealed.checkpoints.last().test_unwrap();
        let other = TestSealKey::from_seed(0x53).test_unwrap();
        // The head names the other key, which the cold root never delegated.
        let undelegated = seal_key_log_head(&other, head).test_unwrap();
        rejected(
            verify(
                &log,
                &sealed.checkpoints,
                &undelegated,
                &sealed.delegation,
                &[],
            ),
            "seal key is not the delegated key",
        );
        // The head names the delegated key but the other key sealed it.
        let mislabelled = SealedKeyLogHead {
            seal_key_id: log.seal_key().public_key().id(),
            ..undelegated
        };
        rejected(
            verify(
                &log,
                &sealed.checkpoints,
                &mislabelled,
                &sealed.delegation,
                &[],
            ),
            "seal does not verify under the delegated key",
        );
    });
}

#[test]
fn cold_root_never_seals_a_head() {
    on_big_stack(|| {
        let log = log();
        let sealed = log.sealed_history().test_unwrap();
        let head = sealed.checkpoints.last().test_unwrap();
        let by_root = seal_key_log_head(log.cold_root(), head).test_unwrap();
        rejected(
            verify(&log, &sealed.checkpoints, &by_root, &sealed.delegation, &[]),
            "the cold root seals delegations, not key-log heads",
        );
    });
}

#[test]
fn tampered_checkpoint_or_seal_is_refused() {
    on_big_stack(|| {
        let log = log();
        let sealed = log.sealed_history().test_unwrap();
        let mut other_hash = sealed.head.clone();
        other_hash.checkpoint_hash = sealed.checkpoints[0].checkpoint_hash().test_unwrap();
        rejected(
            verify(
                &log,
                &sealed.checkpoints,
                &other_hash,
                &sealed.delegation,
                &[],
            ),
            "seal names another checkpoint",
        );
        let mut beyond = sealed.head.clone();
        beyond.checkpoint_sequence = 4;
        rejected(
            verify(&log, &sealed.checkpoints, &beyond, &sealed.delegation, &[]),
            "seal names a checkpoint outside this history",
        );
        // A changed checkpoint body no longer carries its operator signature.
        let mut checkpoints = sealed.checkpoints.clone();
        if let Some(last) = checkpoints.last_mut() {
            last.body.issued_at += 1;
        }
        assert!(verify(&log, &checkpoints, &sealed.head, &sealed.delegation, &[]).is_err());
        // A seal over the head by the delegated key, over different bytes.
        let earlier = seal_key_log_head(log.seal_key(), &sealed.checkpoints[0]).test_unwrap();
        let wrong_bytes = SealedKeyLogHead {
            seal: earlier.seal,
            ..sealed.head.clone()
        };
        rejected(
            verify(
                &log,
                &sealed.checkpoints,
                &wrong_bytes,
                &sealed.delegation,
                &[],
            ),
            "seal does not verify under the delegated key",
        );
    });
}

#[test]
fn unwitnessed_head_is_refused() {
    on_big_stack(|| {
        let log = log();
        let sealed = log.sealed_history().test_unwrap();
        let early = seal_key_log_head(log.seal_key(), &sealed.checkpoints[1]).test_unwrap();
        assert!(matches!(
            verify(&log, &sealed.checkpoints, &early, &sealed.delegation, &[]),
            Err(KeyringError::InvalidWitnessActivation)
        ));
    });
}

#[test]
fn delegation_for_another_log_or_class_is_refused() {
    on_big_stack(|| {
        let log = log();
        let sealed = log.sealed_history().test_unwrap();
        let other_log = LogId::new(format!("0x{}", "ab".repeat(32))).test_unwrap();
        let elsewhere = delegate_seal_key(
            log.cold_root(),
            log.seal_key().public_key(),
            &other_log,
            LogPosition::from_tree_size(1),
        )
        .test_unwrap();
        rejected(
            verify_with(&log, &sealed, &elsewhere, &[]),
            "delegation binds another key log",
        );
        let mut release = sealed.delegation.body.clone();
        release.key_class = SealKeyClass::ReleaseSeal;
        release.scopes = RELEASE_SEAL_SCOPES.map(String::from).to_vec();
        release.log_id = None;
        release.effective_position = None;
        let release = seal_statement(log.cold_root(), release).test_unwrap();
        rejected(
            verify_with(&log, &sealed, &release, &[]),
            "statement is not a checkpoint-seal delegation",
        );
    });
}

#[test]
fn malformed_delegation_scope_set_is_refused() {
    on_big_stack(|| {
        let log = log();
        let sealed = log.sealed_history().test_unwrap();
        for scopes in [
            vec!["chio.key-log.checkpoint.v1".to_string()],
            Vec::new(),
            vec![
                "chio.checkpoint_statement.v1".to_string(),
                "chio.key-log.checkpoint.v1".to_string(),
                "chio.release-manifest.v1".to_string(),
            ],
        ] {
            let mut body = sealed.delegation.body.clone();
            body.scopes = scopes;
            let delegation = seal_statement(log.cold_root(), body).test_unwrap();
            rejected(
                verify_with(&log, &sealed, &delegation, &[]),
                "delegation is not sealed by the cold root",
            );
        }
    });
}
