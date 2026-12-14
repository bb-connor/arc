use std::path::Path;
use std::sync::Arc;

use crate::budget_store::{
    budget_snapshot_anchor_chain_digest, BudgetSnapshotAnchorCommitment,
    SignedBudgetSnapshotAnchorCommitment,
};
use chio_core::capability::{
    scope::ChioScope,
    token::{CapabilityToken, CapabilityTokenBody},
};
#[cfg(test)]
use chio_core::crypto::Keypair;
use chio_core::crypto::{DisjointRoleKeys, KeyId, PublicKey, RoleSigner, Signature};
use chio_kernel::authority::lifecycle::AuthorityKeyLifecycle;
use chio_kernel::authority::replication::AuthorityEnvelopeClockPolicy;
use chio_kernel::{
    ensure_capability_issuance_supported, AuthoritySnapshot, AuthorityStatus, AuthorityStoreError,
    AuthorityTrustedKeySnapshot, CapabilityAuthority, KernelError,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use uuid::Uuid;

mod boundaries;
mod budget;
mod enrollment;
mod issuance;
mod opening;
pub use enrollment::{
    AuthorityEnrollment, AuthorityHeadLease, AuthorityHeadSource, AuthorityPublication,
    AuthorityRotationGuard, AuthoritySignerSource, AuthoritySigningLease,
};
mod custody;
mod lifecycle;
mod read_only;
mod replication;
mod startup;
use boundaries::*;
pub use read_only::{
    AuthorityInspectionError, AuthorityPeerChainEvidence, AuthorityPeerHistory,
    AuthorityVerificationStatus, SqliteAuthorityInspection,
};

#[cfg(any(test, feature = "authority-test-support"))]
pub mod test_support;
#[cfg(test)]
mod transaction_tests;

// The scope ends before any assertion or follow-up read. Inject only on the
// current test thread, after the on-disk catalog has passed normal checks.
#[cfg(test)]
mod test_fault {
    use std::cell::Cell;
    thread_local! {
        static TRIGGER: Cell<Option<&'static str>> = const { Cell::new(None) };
    }

    pub(crate) fn during<R>(sql: &'static str, run: impl FnOnce() -> R) -> R {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                TRIGGER.with(|pending| pending.set(None));
            }
        }
        assert!(sql.trim_start().starts_with("CREATE TEMP TRIGGER "));
        TRIGGER.with(|pending| {
            assert!(pending.get().is_none());
            pending.set(Some(sql));
        });
        let _reset = Reset;
        run()
    }

    pub(super) fn install(connection: &rusqlite::Connection) -> rusqlite::Result<()> {
        TRIGGER.with(|pending| match pending.get() {
            Some(sql) => connection.execute_batch(sql),
            None => Ok(()),
        })
    }
}

pub struct SqliteCapabilityAuthority {
    enrollment: Arc<AuthorityEnrollment>,
    signers: Option<Arc<dyn AuthoritySignerSource>>,
    clock: crate::store_clock::StoreClock,
    replication_clock_policy: AuthorityEnvelopeClockPolicy,
    custody: custody::AuthorityCustody,
}

const AUTHORITY_STORE_SCHEMA_KEY: &str = "authority";
const AUTHORITY_SCHEMA: &str = include_str!("authority/schema.sql");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityClusterFence {
    pub leader_url: Option<String>,
    pub election_term: u64,
    pub updated_at: u64,
    pub authority_generation: u64,
    pub authority_rotated_at: u64,
}

impl AuthorityClusterFence {
    fn matches_head(&self, snapshot: &AuthoritySnapshot) -> bool {
        self.authority_generation == snapshot.generation
            && self.authority_rotated_at == snapshot.rotated_at
    }

    fn stale(&self, snapshot: &AuthoritySnapshot) -> bool {
        (self.election_term > 0 || self.leader_url.is_some()) && !self.matches_head(snapshot)
    }

    fn may_seed(
        &self,
        snapshot: &AuthoritySnapshot,
        leader_url: Option<&str>,
        election_term: u64,
    ) -> bool {
        let same_term = election_term == self.election_term;
        let same_leader = self.leader_url.as_deref() == leader_url;
        election_term > self.election_term
            || (same_term && self.leader_url.is_none() && leader_url.is_some())
            || (same_term && same_leader && self.stale(snapshot))
    }

    fn require_transition(
        &self,
        snapshot: &AuthoritySnapshot,
        leader_url: &str,
        election_term: u64,
    ) -> Result<(), AuthorityStoreError> {
        if self.stale(snapshot) {
            return Err(AuthorityStoreError::Fence(format!(
                "persisted authority fence generation `{}` rotated_at `{}` does not match current authority generation `{}` rotated_at `{}`",
                self.authority_generation, self.authority_rotated_at, snapshot.generation, snapshot.rotated_at
            )));
        }
        if election_term < self.election_term {
            return Err(AuthorityStoreError::Fence(format!(
                "stale authority term `{election_term}` is below persisted term `{}`",
                self.election_term
            )));
        }
        if election_term == self.election_term
            && self
                .leader_url
                .as_deref()
                .is_some_and(|current_leader| current_leader != leader_url)
        {
            return Err(AuthorityStoreError::Fence(format!(
                "authority term `{election_term}` is already fenced to leader `{}`",
                self.leader_url.as_deref().unwrap_or_default()
            )));
        }
        Ok(())
    }
}

impl SqliteCapabilityAuthority {
    /// Inspect authenticated history. The verifier-facing reader also
    /// requires fresh evidence before treating a remote issuer as live.
    pub fn status(&self) -> Result<AuthorityStatus, AuthorityStoreError> {
        self.status_and_cluster_fence().map(|(status, _)| status)
    }

    /// Read the authenticated authority head and its persisted election fence
    /// together. A prior generation's fence remains visible for stale-term
    /// detection. This inspection never acquires a signer.
    ///
    /// # Errors
    /// Reject unavailable or changed custody, invalid history, a malformed
    /// fence, clock failures and an owner that no longer holds the head.
    pub fn status_and_cluster_fence(
        &self,
    ) -> Result<(AuthorityStatus, AuthorityClusterFence), AuthorityStoreError> {
        let local = self.enrollment.observe_head()?;
        if self.signers.is_some() && local.is_none() {
            return Err(AuthorityStoreError::Fence(
                "authority signing owner has no live head lease".into(),
            ));
        }
        let mut connection = Self::open_connection(&self.custody)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = self.clock.unix_millis()?;
        let mut status = Self::read_status_from_connection(&transaction, &self.enrollment)?;
        let snapshot = &status.issuer_state;
        replication::authenticated_read(
            &transaction,
            snapshot,
            now,
            self.replication_clock_policy,
            &self.enrollment,
            local.as_ref(),
            false,
        )?;
        status.trusted_public_keys =
            lifecycle::live_public_keys(snapshot, now.as_secs(), &self.enrollment)?;
        let fence = Self::read_cluster_fence_from_connection(&transaction)?;
        lifecycle::persist_observed_time(&transaction, now)?;
        if Self::read_cluster_fence_from_connection(&transaction)? != fence
            || replication::read_snapshot(&transaction)? != *snapshot
            || lifecycle::persisted_time_floor(&transaction)? != (now.get(), snapshot.rotated_at)
        {
            return Err(AuthorityStoreError::Fence(
                "authority or election fence changed during status inspection".into(),
            ));
        }
        self.custody.validate(&transaction)?;
        if let Some(head) = &local {
            head.require_current(snapshot)?;
        }
        transaction.commit()?;
        self.custody.validate(&connection)?;
        if let Some(head) = &local {
            head.require_current(snapshot)?;
        }
        Ok((status, fence))
    }

    pub fn rotate(
        &self,
        successor: AuthoritySigningLease,
    ) -> Result<AuthorityStatus, AuthorityStoreError> {
        self.mutate_lifecycle(None, Some(successor))
    }

    pub fn snapshot(&self) -> Result<AuthoritySnapshot, AuthorityStoreError> {
        Ok(self.status()?.issuer_state)
    }

    /// Historical inspection must still work during a clock outage. A fence
    /// read never confers authority to sign or proves a current election.
    pub fn cluster_fence(&self) -> Result<AuthorityClusterFence, AuthorityStoreError> {
        let mut connection = Self::open_connection(&self.custody)?;
        let transaction = connection.transaction()?;
        let snapshot = replication::read_snapshot(&transaction)?;
        let _ = replication::authenticated_chain_commitments(
            &transaction,
            &snapshot,
            &self.enrollment,
        )?;
        let fence = Self::read_cluster_fence_from_connection(&transaction)?;
        self.custody.validate(&transaction)?;
        transaction.commit()?;
        Ok(fence)
    }

    pub fn seed_cluster_fence(
        &self,
        leader_url: Option<&str>,
        election_term: u64,
    ) -> Result<bool, AuthorityStoreError> {
        self.update_fence(leader_url, election_term, |current, snapshot| {
            Ok(current.may_seed(snapshot, leader_url, election_term))
        })
    }

    pub fn enforce_cluster_fence(
        &self,
        leader_url: &str,
        election_term: u64,
    ) -> Result<(), AuthorityStoreError> {
        self.update_fence(Some(leader_url), election_term, |current, snapshot| {
            current.require_transition(snapshot, leader_url, election_term)?;
            Ok(true)
        })?;
        Ok(())
    }

    fn update_fence(
        &self,
        leader_url: Option<&str>,
        election_term: u64,
        decide: impl FnOnce(
            &AuthorityClusterFence,
            &AuthoritySnapshot,
        ) -> Result<bool, AuthorityStoreError>,
    ) -> Result<bool, AuthorityStoreError> {
        authority_sqlite_integer(election_term, "election term")?;
        if leader_url.is_some_and(|url| url.trim().is_empty() || election_term == 0) {
            return Err(AuthorityStoreError::Fence(
                "invalid authority leader or election term".into(),
            ));
        }
        let local = self.enrollment.observe_head()?;
        let mut connection = Self::open_connection(&self.custody)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = self.clock.unix_millis()?;
        let snapshot = replication::read_snapshot(&transaction)?;
        replication::authenticated_read(
            &transaction,
            &snapshot,
            now,
            self.replication_clock_policy,
            &self.enrollment,
            local.as_ref(),
            false,
        )?;
        let current = Self::read_cluster_fence_from_connection(&transaction)?;
        let update = decide(&current, &snapshot)?;
        if update {
            let next = AuthorityClusterFence {
                leader_url: leader_url.map(ToOwned::to_owned),
                election_term,
                updated_at: now.as_secs(),
                authority_generation: snapshot.generation,
                authority_rotated_at: snapshot.rotated_at,
            };
            lifecycle::persist_observed_time(&transaction, now)?;
            Self::write_cluster_fence_to_connection(&transaction, &next)?;
            if replication::read_snapshot(&transaction)? != snapshot
                || lifecycle::persisted_time_floor(&transaction)?
                    != (now.get(), snapshot.rotated_at)
            {
                return Err(AuthorityStoreError::Fence(
                    "authority changed during fence update".into(),
                ));
            }
        }
        self.custody.validate(&transaction)?;
        if let Some(head) = &local {
            head.require_current(&snapshot)?;
        }
        transaction.commit()?;
        Ok(update)
    }

    fn validate_required_rows(connection: &Connection) -> Result<(), AuthorityStoreError> {
        let identity: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM authority_state WHERE singleton_id = 1)",
            [],
            |row| row.get(0),
        )?;
        if !identity {
            return Err(AuthorityStoreError::MissingIdentity);
        }
        let history: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM authority_state s JOIN authority_trusted_keys k ON k.key_id = s.signer_key_id WHERE s.singleton_id = 1)",
            [],
            |row| row.get(0),
        )?;
        if !history {
            return Err(AuthorityStoreError::MissingIssuerHistory);
        }
        let fence: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM authority_cluster_fence WHERE singleton_id = 1)",
            [],
            |row| row.get(0),
        )?;
        if !fence {
            return Err(AuthorityStoreError::MissingClusterFence);
        }
        Ok(())
    }

    fn open_connection(
        custody: &custody::AuthorityCustody,
    ) -> Result<Connection, AuthorityStoreError> {
        let mut connection = custody.open_connection()?;
        let snapshot = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        if crate::schema_version::inspect_schema(&snapshot, &[AUTHORITY_STORE_SCHEMA_KEY])
            .map_err(AuthorityStoreError::from)?
            != crate::SchemaState::Current
        {
            return Err(AuthorityStoreError::MissingIdentity);
        }
        crate::schema_version::validate_catalog(&snapshot, AUTHORITY_SCHEMA)?;
        let mode: String = snapshot.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(AuthorityStoreError::UnsupportedJournalMode { found: mode });
        }
        Self::validate_required_rows(&snapshot)?;
        custody.validate(&snapshot)?;
        snapshot.commit()?;
        connection.execute_batch("PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;")?;
        #[cfg(test)]
        test_fault::install(&connection)?;
        Ok(connection)
    }

    fn read_status_from_connection(
        connection: &Connection,
        enrollment: &AuthorityEnrollment,
    ) -> Result<AuthorityStatus, AuthorityStoreError> {
        let state = replication::read_snapshot(connection)?;
        chio_kernel::authority::replication::validate_enrolled_state(&state, enrollment.keys())?;
        let public_key = enrollment.issuer(&state.key_id)?;
        let trusted_public_keys = state
            .trusted_keys
            .iter()
            .map(|record| enrollment.issuer(&record.key_id))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(AuthorityStatus {
            generation: state.generation,
            rotated_at: state.rotated_at,
            issuer_state: state,
            public_key,
            trusted_public_keys,
        })
    }

    fn read_public_state_from_connection(
        connection: &Connection,
    ) -> Result<(KeyId, u64, u64), AuthorityStoreError> {
        let (signer_key_id, generation, rotated_at) = connection.query_row(
            r#"
            SELECT signer_key_id, generation, rotated_at
            FROM authority_state
            WHERE singleton_id = 1
            "#,
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )?;
        let key_id = KeyId::from_hex(&signer_key_id)?;
        Ok((
            key_id,
            authority_unsigned(
                authority_generation(authority_unsigned(generation, "generation")?)?,
                "generation",
            )?,
            authority_unsigned(rotated_at, "rotation time")?,
        ))
    }

    fn read_trusted_key_snapshots(
        connection: &Connection,
    ) -> Result<Vec<AuthorityTrustedKeySnapshot>, AuthorityStoreError> {
        let mut statement = connection.prepare(
            r#"
            SELECT key_id, generation, activated_at, lifecycle_json
            FROM authority_trusted_keys
            ORDER BY generation ASC, activated_at ASC, key_id ASC
            "#,
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (key, generation, at, lifecycle) = row?;
            let key_id = KeyId::from_hex(&key)?;
            Ok(AuthorityTrustedKeySnapshot {
                key_id,
                generation: authority_unsigned(
                    authority_generation(authority_unsigned(
                        generation,
                        "trusted-key generation",
                    )?)?,
                    "trusted-key generation",
                )?,
                activated_at: authority_unsigned(at, "trusted-key activation time")?,
                lifecycle: replication::decode_lifecycle(&lifecycle)?,
            })
        })
        .collect()
    }

    fn read_cluster_fence_from_connection(
        connection: &Connection,
    ) -> Result<AuthorityClusterFence, AuthorityStoreError> {
        let (leader_url, election_term, updated_at, authority_generation, authority_rotated_at) =
            connection.query_row(
                r#"
            SELECT leader_url, election_term, updated_at, authority_generation, authority_rotated_at
            FROM authority_cluster_fence
            WHERE singleton_id = 1
            "#,
                [],
                |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )?;
        Ok(AuthorityClusterFence {
            leader_url,
            election_term: authority_unsigned(election_term, "election term")?,
            updated_at: authority_unsigned(updated_at, "fence update time")?,
            authority_generation: authority_unsigned(authority_generation, "fence generation")?,
            authority_rotated_at: authority_unsigned(authority_rotated_at, "fence rotation time")?,
        })
    }

    fn write_cluster_fence_to_connection(
        connection: &Connection,
        next: &AuthorityClusterFence,
    ) -> Result<(), AuthorityStoreError> {
        write_authority_row(
            connection,
            r#"
            UPDATE authority_cluster_fence
            SET
                leader_url = ?1,
                election_term = ?2,
                updated_at = ?3,
                authority_generation = ?4,
                authority_rotated_at = ?5
            WHERE singleton_id = 1
            "#,
            params![
                next.leader_url,
                authority_sqlite_integer(next.election_term, "election term")?,
                authority_sqlite_integer(next.updated_at, "fence update time")?,
                authority_sqlite_integer(next.authority_generation, "fence generation")?,
                authority_sqlite_integer(next.authority_rotated_at, "fence rotation time")?,
            ],
        )?;
        if &Self::read_cluster_fence_from_connection(connection)? != next {
            return Err(AuthorityStoreError::Fence(
                "authority fence readback mismatch".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "Test and proof fixtures deliberately fail on violated setup invariants."
)]
mod tests;
