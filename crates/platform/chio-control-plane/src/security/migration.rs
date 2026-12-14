pub use chio_security_types::{EnterpriseMigrationRuntimeBinding, EnterpriseMigrationRuntimeError};

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner};
    use chio_security_types::ports::{Digest32, PortError, PortErrorKind, PortResult, RecordId};
    use chio_security_types::{
        EnterpriseMigrationControl, EnterpriseMigrationKey, EnterpriseMigrationRegisterOutcome,
        EnterpriseMigrationScopeKind, EnterpriseMigrationState, EnterpriseMigrationStateStore,
        EnterpriseMigrationTransition, EnterpriseMigrationTransitionBody,
    };
    use chio_store_sqlite::{
        sign_enterprise_migration_transition, SqliteEnterpriseMigrationOpenPolicy,
        SqliteEnterpriseMigrationStateStore, SqliteEnterpriseMigrationStateStoreError,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn key() -> EnterpriseMigrationKey {
        EnterpriseMigrationKey {
            deployment_id: RecordId::new("production.us-east-1")
                .unwrap_or_else(|error| panic!("deployment id: {error}")),
            scope_kind: EnterpriseMigrationScopeKind::Provider,
            scope_id: RecordId::new("provider.payments")
                .unwrap_or_else(|error| panic!("provider id: {error}")),
            control: EnterpriseMigrationControl::BrokerCredentialCustody,
        }
    }

    const fn digest(byte: u8) -> Digest32 {
        Digest32::new([byte; 32])
    }

    struct LedgerOperator {
        pinned: PublicKey,
        handle: RoleSigner,
        policy: SqliteEnterpriseMigrationOpenPolicy,
    }

    fn ledger_operator(key: Keypair, enrolled: &DisjointRoleKeys) -> LedgerOperator {
        let pinned = key.public_key();
        let policy =
            SqliteEnterpriseMigrationOpenPolicy::new(vec![pinned.clone()], Vec::new(), enrolled)
                .unwrap_or_else(|error| panic!("migration policy: {error}"));
        LedgerOperator {
            pinned,
            handle: RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(key)),
            policy,
        }
    }

    fn signer() -> LedgerOperator {
        let key = Keypair::from_seed(&[0x57; 32]);
        let enrolled =
            DisjointRoleKeys::from_pins([(AuthorityRole::OperatorConfig, key.public_key())])
                .unwrap_or_else(|error| panic!("migration enrollment: {error}"));
        ledger_operator(key, &enrolled)
    }

    fn open_store(
        signer: &LedgerOperator,
    ) -> (tempfile::TempDir, Arc<SqliteEnterpriseMigrationStateStore>) {
        let directory = chio_test_support::private_tempdir()
            .unwrap_or_else(|error| panic!("migration directory: {error}"));
        let canonical_directory = std::fs::canonicalize(directory.path())
            .unwrap_or_else(|error| panic!("canonical migration directory: {error}"));
        let store = SqliteEnterpriseMigrationStateStore::open(
            canonical_directory.join("migration.sqlite3"),
            signer.policy.clone(),
        )
        .unwrap_or_else(|error| panic!("migration store: {error}"));
        (directory, Arc::new(store))
    }

    fn signed_registration(
        signer: &LedgerOperator,
        posture: Digest32,
    ) -> EnterpriseMigrationTransition {
        let body = EnterpriseMigrationTransitionBody::enforced(
            key(),
            posture,
            digest(2),
            digest(3),
            digest(4),
            100,
            signer.pinned.to_text(),
        )
        .unwrap_or_else(|error| panic!("migration registration: {error}"));
        sign_enterprise_migration_transition(body, &signer.handle, &signer.policy)
            .unwrap_or_else(|error| panic!("sign migration registration: {error}"))
    }

    fn register(
        store: &SqliteEnterpriseMigrationStateStore,
        signer: &LedgerOperator,
        posture: Digest32,
    ) -> EnterpriseMigrationState {
        let transition = signed_registration(signer, posture);
        match store
            .register(&transition)
            .unwrap_or_else(|error| panic!("register migration: {error}"))
        {
            EnterpriseMigrationRegisterOutcome::Registered(state) => state,
            outcome => panic!("unexpected migration registration: {outcome:?}"),
        }
    }

    /// Serves one durable record that the test replaces in place.
    struct ReplaceableStore(Mutex<Option<EnterpriseMigrationState>>);

    impl ReplaceableStore {
        fn replace(&self, state: Option<EnterpriseMigrationState>) {
            *self
                .0
                .lock()
                .unwrap_or_else(|error| panic!("replaceable store lock: {error}")) = state;
        }
    }

    impl EnterpriseMigrationStateStore for ReplaceableStore {
        fn register(
            &self,
            _: &EnterpriseMigrationTransition,
        ) -> PortResult<EnterpriseMigrationRegisterOutcome> {
            Err(PortError::unavailable())
        }

        fn load(
            &self,
            key: &EnterpriseMigrationKey,
        ) -> PortResult<Option<EnterpriseMigrationState>> {
            let state = self.0.lock().map_err(|_| PortError::unavailable())?;
            Ok(state.as_ref().filter(|state| &state.key == key).cloned())
        }
    }

    #[test]
    fn a_named_ledger_key_requires_operator_enrollment() -> TestResult {
        let named = Keypair::from_seed(&[0x57; 32]).public_key();
        let empty = DisjointRoleKeys::from_pins([])?;
        assert!(matches!(
            SqliteEnterpriseMigrationOpenPolicy::new(vec![named], Vec::new(), &empty),
            Err(SqliteEnterpriseMigrationStateStoreError::InvalidOpenPolicy)
        ));
        Ok(())
    }

    #[test]
    fn unrelated_enrolled_operator_cannot_satisfy_the_binding() -> TestResult {
        let local = Keypair::from_seed(&[0x57; 32]);
        let other = Keypair::from_seed(&[0x58; 32]);
        let enrolled = DisjointRoleKeys::from_pins([
            (AuthorityRole::OperatorConfig, local.public_key()),
            (AuthorityRole::OperatorConfig, other.public_key()),
        ])?;
        let local = ledger_operator(local, &enrolled);
        let other = ledger_operator(other, &enrolled);
        let posture = digest(1);
        let transition = signed_registration(&other, posture);

        // The exact transition binds under the other ledger's pin.
        let (_other_directory, other_store) = open_store(&other);
        let EnterpriseMigrationRegisterOutcome::Registered(foreign) =
            other_store.register(&transition)?
        else {
            return Err("foreign ledger did not register its own operator".into());
        };
        let other_store: Arc<dyn EnterpriseMigrationStateStore> = other_store;
        let accepted = EnterpriseMigrationRuntimeBinding::load(&other_store, &key(), posture)?;
        assert_eq!(accepted.state(), &foreign);
        accepted.revalidate()?;

        let (_local_directory, concrete) = open_store(&local);
        let Err(error) = concrete.register(&transition) else {
            return Err("an unrelated operator registered in the local ledger".into());
        };
        assert_eq!(error.kind(), PortErrorKind::InvalidData);
        let store: Arc<dyn EnterpriseMigrationStateStore> = concrete.clone();
        assert!(matches!(
            EnterpriseMigrationRuntimeBinding::load(&store, &key(), posture),
            Err(EnterpriseMigrationRuntimeError::Unregistered)
        ));

        let original = register(&concrete, &local, posture);
        let bound = EnterpriseMigrationRuntimeBinding::load(&store, &key(), posture)?;
        assert_eq!(bound.state(), &original);
        bound.revalidate()?;

        // Replacing the signing operator must invalidate the binding even
        // when the registered control and posture remain unchanged.
        assert_eq!(original.key, foreign.key);
        assert_eq!(original.posture_digest, foreign.posture_digest);
        assert_ne!(original.transition_digest, foreign.transition_digest);
        let replaceable = Arc::new(ReplaceableStore(Mutex::new(Some(original))));
        let store: Arc<dyn EnterpriseMigrationStateStore> = replaceable.clone();
        let binding = EnterpriseMigrationRuntimeBinding::load(&store, &key(), posture)?;
        replaceable.replace(Some(foreign));
        assert_eq!(
            binding.revalidate(),
            Err(EnterpriseMigrationRuntimeError::StateChanged)
        );
        Ok(())
    }

    #[test]
    fn enforced_binding_revalidates_its_registration() {
        let signer = signer();
        let (_directory, concrete) = open_store(&signer);
        let registered = register(concrete.as_ref(), &signer, digest(1));
        let store: Arc<dyn EnterpriseMigrationStateStore> = concrete;
        let binding = EnterpriseMigrationRuntimeBinding::load(&store, &key(), digest(1))
            .unwrap_or_else(|error| panic!("bind enforced runtime: {error}"));
        assert_eq!(binding.state(), &registered);
        binding
            .revalidate()
            .unwrap_or_else(|error| panic!("revalidate enforced runtime: {error}"));
    }

    #[test]
    fn binding_refuses_a_posture_that_differs_from_the_registration() {
        let signer = signer();
        let (_directory, concrete) = open_store(&signer);
        let _ = register(concrete.as_ref(), &signer, digest(1));
        let store: Arc<dyn EnterpriseMigrationStateStore> = concrete;
        let Err(error) = EnterpriseMigrationRuntimeBinding::load(&store, &key(), digest(9)) else {
            panic!("a mismatched posture must not bind");
        };
        assert_eq!(error, EnterpriseMigrationRuntimeError::PostureMismatch);
        assert_eq!(
            error.to_string(),
            "enterprise migration posture differs from the registered posture"
        );
    }

    #[test]
    fn binding_refuses_an_unregistered_control() {
        let signer = signer();
        let (_directory, concrete) = open_store(&signer);
        let store: Arc<dyn EnterpriseMigrationStateStore> = concrete;
        let Err(error) = EnterpriseMigrationRuntimeBinding::load(&store, &key(), digest(1)) else {
            panic!("an unregistered control must not bind");
        };
        assert_eq!(error, EnterpriseMigrationRuntimeError::Unregistered);
        assert_eq!(
            error.to_string(),
            "enterprise migration control is not durably registered"
        );
    }

    #[test]
    fn changed_registration_invalidates_the_binding() {
        let signer = signer();
        let (_first_directory, first) = open_store(&signer);
        let original = register(first.as_ref(), &signer, digest(1));
        let (_second_directory, second) = open_store(&signer);
        let replacement = register(second.as_ref(), &signer, digest(5));
        assert_ne!(original, replacement);

        let replaceable = Arc::new(ReplaceableStore(Mutex::new(Some(original))));
        let store: Arc<dyn EnterpriseMigrationStateStore> = replaceable.clone();
        let binding = EnterpriseMigrationRuntimeBinding::load(&store, &key(), digest(1))
            .unwrap_or_else(|error| panic!("bind original registration: {error}"));
        binding
            .revalidate()
            .unwrap_or_else(|error| panic!("revalidate original registration: {error}"));

        replaceable.replace(Some(replacement));
        let error = binding
            .revalidate()
            .err()
            .unwrap_or_else(|| panic!("a replaced registration must invalidate the binding"));
        assert_eq!(error, EnterpriseMigrationRuntimeError::StateChanged);
        assert_eq!(
            error.to_string(),
            "enterprise migration state changed after runtime binding"
        );

        replaceable.replace(None);
        assert_eq!(
            binding.revalidate(),
            Err(EnterpriseMigrationRuntimeError::Unregistered)
        );
    }
}
