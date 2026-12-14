//! Existing-only inspection of authority storage for unauthenticated readers.
//!
//! Inspection never creates a directory or database, never migrates, stamps or
//! changes the journal mode of the schema, never bootstraps signing material and
//! never advances the persisted clock floor. Every read runs in one deferred
//! transaction on a read-only connection, so it never takes the authority write
//! lock that issuance, rotation and anchoring serialize on.

use super::*;
use crate::store_clock::StoreClock;
use chio_security_types::clock::{Clock, UnixMillis};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

/// Readers wait on transient WAL index locks exactly as authority writers do.
const AUTHORITY_READ_BUSY_TIMEOUT: Duration = Duration::from_millis(5_000);

/// Refusal from existing-only authority inspection.
#[derive(Debug, thiserror::Error)]
pub enum AuthorityInspectionError {
    /// No database exists at the path, or its owner never bootstrapped one.
    #[error("authority storage is not initialized")]
    Uninitialized,
    #[error(transparent)]
    Store(#[from] AuthorityStoreError),
}

impl From<rusqlite::Error> for AuthorityInspectionError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.into())
    }
}

impl From<chio_security_types::clock::ClockError> for AuthorityInspectionError {
    fn from(error: chio_security_types::clock::ClockError) -> Self {
        Self::Store(error.into())
    }
}

/// Read-only view of an authority database that its writable owner provisioned.
pub struct SqliteAuthorityInspection {
    clock: StoreClock,
    replication_clock_policy: AuthorityEnvelopeClockPolicy,
    custody: custody::AuthorityCustody,
    enrollment: Arc<AuthorityEnrollment>,
}

/// Live verification state together with whether this node holds the head's
/// signing custody. Followers require a fresh authenticated envelope.
pub struct AuthorityVerificationStatus {
    pub status: AuthorityStatus,
    pub holds_current_signing_custody: bool,
    enrollment: Arc<AuthorityEnrollment>,
    publication: HeadPublication,
    verified_envelope_digest: Option<String>,
    verified_envelope_expires_at: Option<u64>,
    inspected_at: UnixMillis,
    authenticated_history_commitments: Vec<String>,
}

/// Signed peer history authenticated from the operator-pinned checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorityPeerHistory {
    ConsistentPrefix,
    Newer,
    Conflicting,
}

#[derive(Clone, Debug)]
pub struct AuthorityPeerChainEvidence {
    pub history: AuthorityPeerHistory,
    pub chain_commitment: String,
    pub expires_at: u64,
    pub(super) authenticated_history_commitments: Vec<String>,
}

impl AuthorityPeerChainEvidence {
    /// Membership in the peer history verified from the pinned checkpoint.
    /// Its size is bounded by the existing signed-chain protocol limit.
    pub fn authenticated_history_commitments(&self) -> &[String] {
        &self.authenticated_history_commitments
    }

    pub fn contains_authenticated_history(&self, commitment: &str) -> bool {
        self.authenticated_history_commitments
            .iter()
            .any(|known| known == commitment)
    }
}

/// Identifies one host publication without retaining its lease while callers
/// wait on a peer. Reinstalling even the same generation must invalidate a view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HeadPublication {
    Observer,
    Issuer(NonZeroU64),
}

impl HeadPublication {
    fn from_id(id: Option<u64>) -> Result<Self, AuthorityStoreError> {
        match id {
            None => Ok(Self::Observer),
            Some(id) => NonZeroU64::new(id).map(Self::Issuer).ok_or_else(|| {
                AuthorityStoreError::Fence("authority head publication is invalid".into())
            }),
        }
    }

    pub(super) fn capture(
        local: Option<&AuthorityHeadLease>,
        snapshot: &AuthoritySnapshot,
    ) -> Result<Self, AuthorityStoreError> {
        if let Some(lease) = local {
            lease.require_current(snapshot)?;
        }
        Self::from_id(local.map(AuthorityHeadLease::publication_id))
    }

    pub(super) fn require_current(
        self,
        local: Option<&AuthorityHeadLease>,
        snapshot: &AuthoritySnapshot,
    ) -> Result<(), AuthorityStoreError> {
        self.require_same(Self::capture(local, snapshot)?)
    }

    fn require_same(self, observed: Self) -> Result<(), AuthorityStoreError> {
        if observed != self {
            return Err(AuthorityStoreError::Fence(
                "authority head publication changed".into(),
            ));
        }
        Ok(())
    }

    fn within_window(self, inspected_at: UnixMillis, now: UnixMillis, expiry: Option<u64>) -> bool {
        now >= inspected_at
            && match expiry {
                Some(end) => now.as_secs() < end,
                None => self.is_local(),
            }
    }

    fn is_local(self) -> bool {
        matches!(self, Self::Issuer(_))
    }
}

#[derive(Clone, Copy)]
enum ReadPurpose {
    History,
    Verification,
    ReplicatedVerification,
}

impl ReadPurpose {
    fn requires_envelope(self, publication: HeadPublication) -> bool {
        match self {
            Self::History => false,
            Self::Verification => !publication.is_local(),
            Self::ReplicatedVerification => true,
        }
    }
}

struct InspectedAuthority {
    status: AuthorityStatus,
    publication: HeadPublication,
    inspected_at: UnixMillis,
    proof: replication::AuthenticatedRead,
}

impl AuthorityVerificationStatus {
    /// Match a successful import against the envelope authenticated in the
    /// same read transaction as this status. No digest is added to HTTP status.
    pub fn matches_imported_envelope(&self, expected_digest: &str) -> bool {
        self.verified_envelope_digest.as_deref() == Some(expected_digest)
    }

    /// Match current-term peer evidence to this same authenticated local view.
    /// A consistent signed prefix is evidence of history agreement, not import.
    pub fn contains_authenticated_history(&self, commitment: &str) -> bool {
        self.authenticated_history_commitments
            .iter()
            .any(|known| known == commitment)
    }

    /// A standalone issuer must still hold the same external publication.
    /// Followers additionally need live evidence at the point of acceptance.
    pub fn is_live_at(&self, now: UnixMillis) -> bool {
        if self.holds_current_signing_custody != self.publication.is_local()
            || !self.publication.within_window(
                self.inspected_at,
                now,
                self.verified_envelope_expires_at,
            )
        {
            return false;
        }
        let Ok(local) = self.enrollment.observe_head() else {
            return false;
        };
        self.publication
            .require_current(local.as_ref(), &self.status.issuer_state)
            .is_ok()
    }
}

impl SqliteAuthorityInspection {
    /// Open existing authority storage, validating custody, the schema stamp,
    /// the externally anchored history and the persisted clock floor.
    pub fn open_existing_with_clock(
        path: impl AsRef<Path>,
        clock: Arc<dyn Clock>,
        enrollment: Arc<AuthorityEnrollment>,
    ) -> Result<Self, AuthorityInspectionError> {
        Self::open_existing_with_clock_and_replication_policy(
            path,
            clock,
            AuthorityEnvelopeClockPolicy::default(),
            enrollment,
        )
    }

    pub fn open_existing_with_clock_and_replication_policy(
        path: impl AsRef<Path>,
        clock: Arc<dyn Clock>,
        replication_clock_policy: AuthorityEnvelopeClockPolicy,
        enrollment: Arc<AuthorityEnrollment>,
    ) -> Result<Self, AuthorityInspectionError> {
        let custody = custody::AuthorityCustody::inspect_existing(path.as_ref())?
            .ok_or(AuthorityInspectionError::Uninitialized)?;
        let inspection = Self {
            clock: StoreClock::new(clock),
            replication_clock_policy,
            custody,
            enrollment,
        };
        inspection.inspect(ReadPurpose::History)?;
        Ok(inspection)
    }

    /// The current head, lifecycle state and live issuer keys at this clock.
    pub fn status(&self) -> Result<AuthorityStatus, AuthorityInspectionError> {
        Ok(self.inspect(ReadPurpose::History)?.status)
    }

    /// Current issuer trust for admission. Historical inspection remains
    /// available through `status`, but cannot assert a follower's liveness.
    pub fn verification_status(
        &self,
    ) -> Result<AuthorityVerificationStatus, AuthorityInspectionError> {
        self.read_verification_status(ReadPurpose::Verification)
    }

    /// Require an unexpired replication envelope even for a local issuer.
    /// Signing custody alone cannot establish the node's consensus role.
    pub fn replicated_verification_status(
        &self,
    ) -> Result<AuthorityVerificationStatus, AuthorityInspectionError> {
        self.read_verification_status(ReadPurpose::ReplicatedVerification)
    }

    fn read_verification_status(
        &self,
        purpose: ReadPurpose,
    ) -> Result<AuthorityVerificationStatus, AuthorityInspectionError> {
        let read = self.inspect(purpose)?;
        let (verified_envelope_digest, verified_envelope_expires_at) = read.proof.envelope.unzip();
        Ok(AuthorityVerificationStatus {
            status: read.status,
            holds_current_signing_custody: read.publication.is_local(),
            enrollment: Arc::clone(&self.enrollment),
            publication: read.publication,
            verified_envelope_digest,
            verified_envelope_expires_at,
            inspected_at: read.inspected_at,
            authenticated_history_commitments: read.proof.authenticated_history_commitments,
        })
    }

    /// Whether the host's current lease matches this exact authenticated head.
    pub fn holds_current_signing_custody(&self) -> Result<bool, AuthorityInspectionError> {
        Ok(self.inspect(ReadPurpose::History)?.publication.is_local())
    }

    /// Authenticate the peer's complete envelope and classify its history
    /// against this local read transaction. No import/replay state is changed.
    pub fn peer_chain_evidence(
        &self,
        envelope: &chio_kernel::authority::replication::SignedAuthoritySnapshot,
    ) -> Result<AuthorityPeerChainEvidence, AuthorityInspectionError> {
        let (_, evidence) = self.read(ReadPurpose::History, |connection, now| {
            replication::inspect_peer_chain(
                connection,
                envelope,
                now,
                self.replication_clock_policy,
                &self.enrollment,
            )
        })?;
        Ok(evidence)
    }

    fn inspect(
        &self,
        purpose: ReadPurpose,
    ) -> Result<InspectedAuthority, AuthorityInspectionError> {
        let (view, ()) = self.read(purpose, |_, _| Ok(()))?;
        Ok(view)
    }

    fn read<T>(
        &self,
        purpose: ReadPurpose,
        inspect: impl FnOnce(&Connection, UnixMillis) -> Result<T, AuthorityStoreError>,
    ) -> Result<(InspectedAuthority, T), AuthorityInspectionError> {
        // Ask the host before taking the SQLite transaction. An unavailable
        // provider must never fall back to the observer path.
        let local = self.enrollment.observe_head()?;
        let mut connection = self.custody.open_read_only_connection()?;
        connection.busy_timeout(AUTHORITY_READ_BUSY_TIMEOUT)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        validate_existing_schema(&transaction)?;
        let now = self.clock.unix_millis()?;
        let mut status =
            SqliteCapabilityAuthority::read_status_from_connection(&transaction, &self.enrollment)?;
        let snapshot = &status.issuer_state;
        if status.public_key.id() != snapshot.key_id
            || status.generation != snapshot.generation
            || status.rotated_at != snapshot.rotated_at
        {
            return Err(AuthorityStoreError::Fence(
                "authority status differs from the persisted head".into(),
            )
            .into());
        }
        if !status.trusted_public_keys.iter().any(|key| {
            key.id() == snapshot.key_id && key.as_bytes() == status.public_key.as_bytes()
        }) {
            return Err(AuthorityStoreError::MissingIssuerHistory.into());
        }
        let publication = HeadPublication::capture(local.as_ref(), snapshot)?;
        let require_live = purpose.requires_envelope(publication);
        let proof = replication::authenticated_read(
            &transaction,
            snapshot,
            now,
            self.replication_clock_policy,
            &self.enrollment,
            local.as_ref(),
            require_live,
        )?;
        if require_live && proof.envelope.is_none() {
            return Err(AuthorityStoreError::Fence(
                "authority verification requires a live envelope".into(),
            )
            .into());
        }
        status.trusted_public_keys =
            lifecycle::live_public_keys(snapshot, now.as_secs(), &self.enrollment)?;
        let value = inspect(&transaction, now)?;
        self.custody.validate(&transaction)?;
        publication.require_current(local.as_ref(), snapshot)?;
        transaction.commit()?;
        publication.require_current(local.as_ref(), snapshot)?;
        Ok((
            InspectedAuthority {
                status,
                publication,
                inspected_at: now,
                proof,
            },
            value,
        ))
    }
}

/// Accept only storage the writable owner provisioned at this binary's schema
/// revision.
pub(super) fn validate_existing_schema(
    connection: &Connection,
) -> Result<(), AuthorityInspectionError> {
    let user_tables: i64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        [],
        |row| row.get(0),
    )?;
    if user_tables == 0 {
        return Err(AuthorityInspectionError::Uninitialized);
    }
    let application_id: i32 =
        connection.query_row("PRAGMA application_id", [], |row| row.get(0))?;
    if application_id == 0 {
        return Err(AuthorityStoreError::Schema(
            chio_security_types::schema::SchemaRefusal::ForeignDatabase {
                found: application_id,
                expected: crate::schema_version::CHIO_SQLITE_APPLICATION_ID,
            },
        )
        .into());
    }
    if crate::schema_version::inspect_schema(connection, &[AUTHORITY_STORE_SCHEMA_KEY])
        .map_err(AuthorityStoreError::from)?
        != crate::SchemaState::Current
    {
        return Err(AuthorityInspectionError::Uninitialized);
    }
    crate::schema_version::validate_catalog(connection, AUTHORITY_SCHEMA)
        .map_err(AuthorityStoreError::from)?;
    let journal_mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(AuthorityStoreError::UnsupportedJournalMode {
            found: journal_mode,
        }
        .into());
    }
    SqliteCapabilityAuthority::validate_required_rows(connection)?;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[path = "read_only_tests.rs"]
mod tests;

#[cfg(test)]
mod publication_tests {
    use super::*;

    #[test]
    fn only_a_current_issuer_can_verify_without_a_live_envelope() -> Result<(), AuthorityStoreError>
    {
        let local = HeadPublication::from_id(Some(1))?;
        let observer = HeadPublication::from_id(None)?;
        for publication in [local, observer] {
            assert!(!ReadPurpose::History.requires_envelope(publication));
            assert!(ReadPurpose::ReplicatedVerification.requires_envelope(publication));
        }
        assert!(ReadPurpose::Verification.requires_envelope(observer));
        assert!(!ReadPurpose::Verification.requires_envelope(local));
        Ok(())
    }

    #[test]
    fn verification_refuses_a_regressing_clock_or_expired_envelope(
    ) -> Result<(), AuthorityStoreError> {
        let inspected = UnixMillis::new(1_000);
        let local = HeadPublication::from_id(Some(1))?;
        let observer = HeadPublication::Observer;
        assert!(local.within_window(inspected, inspected, None));
        assert!(!observer.within_window(inspected, inspected, None));
        for publication in [local, observer] {
            assert!(!publication.within_window(inspected, UnixMillis::new(999), Some(2)));
            assert!(publication.within_window(inspected, UnixMillis::new(1_999), Some(2)));
            assert!(!publication.within_window(inspected, UnixMillis::new(2_000), Some(2)));
        }
        Ok(())
    }

    #[test]
    fn zero_and_reinstalled_publications_are_refused() -> Result<(), AuthorityStoreError> {
        assert!(HeadPublication::from_id(Some(0)).is_err());
        let original = HeadPublication::from_id(Some(1))?;
        original.require_same(HeadPublication::from_id(Some(1))?)?;
        assert!(original
            .require_same(HeadPublication::from_id(Some(2))?)
            .is_err());
        assert!(original.require_same(HeadPublication::Observer).is_err());
        assert!(HeadPublication::Observer.require_same(original).is_err());
        Ok(())
    }
}
