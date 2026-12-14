//! Provisioning is a distinct operation. Ordinary opens inspect an existing
//! catalog and never manufacture identity or an empty authority database.

use super::*;
use chio_security_types::clock::{Clock, SystemClock, UnixMillis};

enum OpenMode {
    Existing,
    Provision,
}

impl SqliteCapabilityAuthority {
    /// Open an existing verification-only replica.
    pub fn open(
        path: impl AsRef<Path>,
        enrollment: Arc<AuthorityEnrollment>,
    ) -> Result<Self, AuthorityStoreError> {
        Self::open_with_clock(path, Arc::new(SystemClock), enrollment)
    }

    pub fn open_with_clock(
        path: impl AsRef<Path>,
        clock: Arc<dyn Clock>,
        enrollment: Arc<AuthorityEnrollment>,
    ) -> Result<Self, AuthorityStoreError> {
        Self::open_with_clock_and_replication_policy(
            path,
            clock,
            AuthorityEnvelopeClockPolicy::default(),
            enrollment,
        )
    }

    pub fn open_with_clock_and_replication_policy(
        path: impl AsRef<Path>,
        clock: Arc<dyn Clock>,
        policy: AuthorityEnvelopeClockPolicy,
        enrollment: Arc<AuthorityEnrollment>,
    ) -> Result<Self, AuthorityStoreError> {
        Self::connect(
            path.as_ref(),
            clock,
            policy,
            enrollment,
            None,
            OpenMode::Existing,
        )
    }

    /// Reopen a provisioned signing service with fresh external custody.
    /// A different or missing backend cannot turn the handle into a replica.
    pub fn open_issuer(
        path: impl AsRef<Path>,
        clock: Arc<dyn Clock>,
        policy: AuthorityEnvelopeClockPolicy,
        enrollment: Arc<AuthorityEnrollment>,
        signers: Arc<dyn AuthoritySignerSource>,
    ) -> Result<Self, AuthorityStoreError> {
        Self::connect(
            path.as_ref(),
            clock,
            policy,
            enrollment,
            Some(signers),
            OpenMode::Existing,
        )
    }

    /// Initialize only an empty catalog from a preauthenticated anchor.
    /// Supply signing custody only for an independently enrolled local head.
    /// The caller must use a separate observer enrollment for a replica.
    pub fn provision(
        path: impl AsRef<Path>,
        clock: Arc<dyn Clock>,
        policy: AuthorityEnvelopeClockPolicy,
        enrollment: Arc<AuthorityEnrollment>,
        signers: Option<Arc<dyn AuthoritySignerSource>>,
    ) -> Result<Self, AuthorityStoreError> {
        Self::connect(
            path.as_ref(),
            clock,
            policy,
            enrollment,
            signers,
            OpenMode::Provision,
        )
    }

    fn connect(
        path: &Path,
        clock: Arc<dyn Clock>,
        replication_clock_policy: AuthorityEnvelopeClockPolicy,
        enrollment: Arc<AuthorityEnrollment>,
        signers: Option<Arc<dyn AuthoritySignerSource>>,
        mode: OpenMode,
    ) -> Result<Self, AuthorityStoreError> {
        enrollment.require_anchor(enrollment.anchor())?;
        let selection = match (enrollment.observe_head()?, signers.as_deref()) {
            (Some(head), Some(source)) => Some(AuthoritySigningLease::acquire(head, source)?),
            (None, None) => None,
            _ => {
                return Err(AuthorityStoreError::Fence(
                    "authority custody does not match the requested operating mode".into(),
                ))
            }
        };
        let clock = crate::store_clock::StoreClock::new(clock);
        let fresh = matches!(mode, OpenMode::Provision);
        if fresh {
            let initial = &enrollment.anchor().snapshot;
            let now = clock.unix_millis()?;
            if initial.rotated_at > now.as_secs() {
                return Err(AuthorityStoreError::Fence(
                    "authority anchor is in the future".into(),
                ));
            }
            if let Some(lease) = &selection {
                lease.require_current(initial)?;
            }
        }
        let custody = match mode {
            OpenMode::Provision => custody::AuthorityCustody::prepare(path)?,
            OpenMode::Existing => custody::AuthorityCustody::inspect_existing(path)?
                .ok_or(AuthorityStoreError::MissingIdentity)?,
        };
        let owner = Self {
            clock,
            replication_clock_policy,
            custody,
            enrollment,
            signers,
        };
        let mut connection = owner.custody.open_connection()?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        let schema = crate::schema_version::SchemaTransaction::begin(
            &mut connection,
            &[AUTHORITY_STORE_SCHEMA_KEY],
        )?;
        if schema.is_fresh() != fresh {
            return Err(AuthorityStoreError::Fence(
                "authority provisioning requires an empty catalog and reopen requires existing state".into()
            ));
        }
        let transaction = schema.connection();
        let now = owner.clock.unix_millis()?;
        if fresh {
            transaction.execute_batch(AUTHORITY_SCHEMA)?;
            owner.insert_initial_state(transaction, now)?;
        }
        schema.validate_catalog(AUTHORITY_SCHEMA)?;
        if !fresh {
            let mode: String =
                transaction.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
            if !mode.eq_ignore_ascii_case("wal") {
                return Err(AuthorityStoreError::UnsupportedJournalMode { found: mode });
            }
        }
        Self::validate_required_rows(transaction)?;
        let head = replication::read_snapshot(transaction)?;
        let local = selection.as_ref().map(AuthoritySigningLease::head);
        replication::authenticated_read(
            transaction,
            &head,
            now,
            owner.replication_clock_policy,
            &owner.enrollment,
            local,
            false,
        )?;
        if let Some(lease) = &selection {
            owner.require_live_signer(lease, &head, now)?;
        }
        owner.custody.validate(transaction)?;
        lifecycle::persist_observed_time(transaction, now)?;
        if fresh {
            schema.stamp(AUTHORITY_STORE_SCHEMA_KEY)?;
        }
        if let Some(lease) = &selection {
            lease.require_current(&head)?;
        }
        schema.commit()?;
        // SQLite cannot change journal mode inside the schema transaction.
        // Never silently convert an existing catalog from another journal mode.
        let journal: String = if fresh {
            connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?
        } else {
            connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?
        };
        if !journal.eq_ignore_ascii_case("wal") {
            return Err(AuthorityStoreError::UnsupportedJournalMode { found: journal });
        }
        owner.custody.validate(&connection)?;
        if let Some(lease) = &selection {
            lease.check_backend()?;
            lease.require_current(&head)?;
        }
        Ok(owner)
    }

    fn insert_initial_state(
        &self,
        transaction: &Connection,
        now: UnixMillis,
    ) -> Result<(), AuthorityStoreError> {
        let head = &self.enrollment.anchor().snapshot;
        write_authority_row(transaction,
            "INSERT INTO authority_cluster_fence (singleton_id, leader_url, election_term, updated_at) VALUES (1, NULL, 0, 0)",
            [],
        )?;
        write_authority_row(transaction,
            "INSERT INTO authority_state (singleton_id, signer_key_id, generation, rotated_at) VALUES (1, ?1, ?2, ?3)",
            params![head.key_id.to_hex(), authority_generation(head.generation)?, authority_sqlite_integer(head.rotated_at,"rotation time")?],
        )?;
        for key in &head.trusted_keys {
            persist_trusted_key(
                transaction,
                key.key_id,
                key.generation,
                key.activated_at,
                &key.lifecycle,
            )?;
        }
        replication::bootstrap_anchor(transaction, &self.enrollment, now)
    }
}
