//! Independent peer proof and observer enrollment for existing-only reads.
use super::*;
use crate::issuance::SqliteAuthorityHost;
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, RoleSigner};
use chio_kernel::authority::lifecycle::AuthorityKeyLifecycle;
use chio_kernel::authority::replication::{
    AuthorityReplicationAnchor, SignedAuthoritySnapshot, SignedAuthorityTransition,
};
use chio_kernel::{AuthoritySnapshot, AuthorityStoreError, AuthorityTrustedKeySnapshot};
use chio_store_sqlite::authority::{
    AuthorityEnrollment, AuthorityHeadLease, AuthorityPublication, AuthorityRotationGuard,
};
use chio_test_support::prelude::*;
use std::num::NonZeroU64;

struct HeldInstallation(Arc<AuthorityPublication>);

impl AuthorityRotationGuard for HeldInstallation {
    fn require_current(
        &self,
        publication: &AuthorityPublication,
    ) -> Result<(), AuthorityStoreError> {
        if std::ptr::eq(self.0.as_ref(), publication) {
            Ok(())
        } else {
            Err(AuthorityStoreError::Fence(
                "different test installation".into(),
            ))
        }
    }
}

pub(super) struct Observer {
    pub(super) former: AuthorityHeadLease,
    pub(super) snapshot: SignedAuthoritySnapshot,
    pub(super) host: Arc<SqliteAuthorityHost>,
}

#[cfg(not(target_os = "linux"))]
impl Observer {
    pub(super) fn discovery_refusal_without_linux_custody(
        &self,
        config: &TrustServiceConfig,
    ) -> CliError {
        // Local file custody is unavailable. Exercise the same signing gate
        // against the verified peer state without claiming a database import.
        let clock = self.host.clock();
        let storage_error = public_authority_status(config, &clock).test_unwrap_err();
        assert!(storage_error
            .to_string()
            .contains("qualified Linux file custody"));
        let state = &self.snapshot.snapshot;
        let enrollment = self.host.enrollment();
        let now = clock.unix_millis().test_unwrap().as_secs();
        let trusted_public_keys = state
            .trusted_keys
            .iter()
            .enumerate()
            .filter(|(index, _)| {
                chio_kernel::authority::lifecycle::issuer_is_live(state, *index, None, now)
                    .test_unwrap()
            })
            .map(|(_, key)| enrollment.issuer(&key.key_id).test_unwrap())
            .collect();
        let admitted = authority_status_response(
            "sqlite".into(),
            AuthorityStatus {
                issuer_state: state.clone(),
                public_key: enrollment.issuer(&state.key_id).test_unwrap(),
                generation: state.generation,
                rotated_at: state.rotated_at,
                trusted_public_keys,
            },
        );
        let attestation =
            crate::trust_control::attestation_import_signers::test_fixture::attestation();
        build_public_issuer_discovery_with_status(
            config,
            &clock,
            Some(&admitted),
            Some(attestation.as_ref()),
        )
            .test_expect_err("former local signer must not sign admitted replica discovery")
    }
}

pub(super) fn observer(config: &mut TrustServiceConfig, path: &Path) -> Observer {
    let original = Keypair::generate();
    let successor = Keypair::generate();
    let first = original.public_key();
    let next = successor.public_key();
    // Establish both public pins and the checkpoint before either signing
    // operation. The observer never receives the peer's signing handles.
    let pins = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, first.clone()),
        (AuthorityRole::Capability, next.clone()),
    ])
    .test_unwrap();
    let anchor = AuthorityReplicationAnchor::new(
        "local-custody-test".into(),
        AuthoritySnapshot {
            key_id: first.id(),
            generation: 1,
            rotated_at: 10,
            trusted_keys: vec![AuthorityTrustedKeySnapshot {
                key_id: first.id(),
                generation: 1,
                activated_at: 10,
                lifecycle: AuthorityKeyLifecycle::Active,
            }],
        },
    )
    .test_unwrap();
    let enrollment = Arc::new(AuthorityEnrollment::new(anchor, pins).test_unwrap());
    let publication =
        Arc::new(AuthorityPublication::new(&enrollment, first.id(), NonZeroU64::MIN).test_unwrap());
    let former = publication
        .acquire(Box::new(HeldInstallation(Arc::clone(&publication))))
        .test_unwrap();
    let anchor = enrollment.anchor();
    former.require_current(&anchor.snapshot).test_unwrap();
    let host = SqliteAuthorityHost::observer(
        path.to_path_buf(),
        chio_test_support::clock::clock(),
        config.authority_replication_clock_policy().test_unwrap(),
        Arc::clone(&enrollment),
    )
    .test_unwrap();
    config.authority_db_path = Some(path.to_path_buf());
    config.sqlite_authority = Some(Arc::clone(&host));
    let commitment = anchor.commitment().test_unwrap();
    let transition = SignedAuthorityTransition::sign(
        anchor,
        &anchor.snapshot,
        &commitment,
        &next,
        20,
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(original)),
        enrollment.keys(),
    )
    .test_expect("rotate source authority");
    let now = host.clock().unix_millis().test_unwrap().as_secs();
    let snapshot = SignedAuthoritySnapshot::sign(
        anchor,
        vec![transition],
        now,
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(successor)),
        enrollment.keys(),
    )
    .test_expect("snapshot source authority");
    snapshot
        .verify(
            anchor,
            &anchor.snapshot,
            &commitment,
            now,
            enrollment.keys(),
        )
        .test_unwrap();
    assert_eq!(snapshot.snapshot.key_id, next.id());
    assert_eq!(snapshot.snapshot.generation, 2);
    assert_ne!(former.issuer().id(), snapshot.snapshot.key_id);
    Observer {
        former,
        snapshot,
        host,
    }
}

#[cfg(target_os = "linux")]
impl Observer {
    pub(super) fn import(&self, config: &TrustServiceConfig) -> SqliteCapabilityAuthority {
        let host = &self.host;
        let follower = SqliteCapabilityAuthority::provision(
            host.path(),
            host.clock(),
            host.policy(),
            host.enrollment(),
            None,
        )
        .test_expect("provision the test owner before inspection");
        assert!(public_authority_status(config, &host.clock()).is_err());
        assert!(follower
            .apply_signed_snapshot(&self.snapshot)
            .test_expect("apply source snapshot"));
        let verified =
            public_replicated_authority_verification_status(host.path(), config, &host.clock())
                .test_unwrap();
        assert!(!verified.holds_current_signing_custody);
        assert!(verified.matches_imported_envelope(&self.snapshot.envelope_digest().test_unwrap()));
        assert_eq!(verified.status.issuer_state, self.snapshot.snapshot);
        follower
    }
}
