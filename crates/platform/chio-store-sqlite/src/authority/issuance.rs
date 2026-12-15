//! Every issuance holds an independent local publication, role signer, and
//! the authority transaction until the exact response has been verified.
use super::*;
use chio_core::canonical::{CanonicalBytes, CanonicalJsonWitness};
use chio_core::crypto::SigningOutcome;
use chio_kernel::authority::{
    ensure_capability_export_schema, lifecycle::issuer_is_live, sign_capability_export_with,
    sign_reputation_credential_with, validate_issued_capability_response_at,
};
use chio_security_types::clock::UnixMillis;

fn refused(reason: &'static str) -> AuthorityStoreError {
    AuthorityStoreError::Fence(reason.into())
}

/// An IMMEDIATE transaction excludes other writers, but its own writes may
/// change even fields that are not part of the current election predicate.
#[derive(PartialEq, Eq)]
pub(super) struct SigningState {
    pub(super) snapshot: AuthoritySnapshot,
    fence: AuthorityClusterFence,
}

impl SqliteCapabilityAuthority {
    pub(super) fn select_signer(&self) -> Result<AuthoritySigningLease, AuthorityStoreError> {
        let source = self
            .signers
            .as_deref()
            .ok_or_else(|| refused("authority is verification only"))?;
        let head = self
            .enrollment
            .observe_head()?
            .ok_or_else(|| refused("authority has no enrolled local head"))?;
        AuthoritySigningLease::acquire(head, source)
    }

    pub(super) fn require_live_signer(
        &self,
        lease: &AuthoritySigningLease,
        snapshot: &AuthoritySnapshot,
        now: UnixMillis,
    ) -> Result<(), AuthorityStoreError> {
        lease.head().require_enrolled(&self.enrollment)?;
        lease.require_current(snapshot)?;
        let index = snapshot
            .trusted_keys
            .iter()
            .position(|key| key.key_id == snapshot.key_id)
            .ok_or(AuthorityStoreError::MissingIssuerHistory)?;
        if !issuer_is_live(snapshot, index, None, now.as_secs())? {
            return Err(refused("authority signing head is not live"));
        }
        Ok(())
    }

    pub(super) fn signing_state(
        &self,
        transaction: &Connection,
        lease: &AuthoritySigningLease,
        now: UnixMillis,
    ) -> Result<SigningState, AuthorityStoreError> {
        let snapshot = replication::read_snapshot(transaction)?;
        replication::authenticated_read(
            transaction,
            &snapshot,
            now,
            self.replication_clock_policy,
            &self.enrollment,
            Some(lease.head()),
            false,
        )?;
        self.require_live_signer(lease, &snapshot, now)?;
        let fence = Self::read_cluster_fence_from_connection(transaction)?;
        check_election(&fence, &snapshot, lease.head())?;
        Ok(SigningState { snapshot, fence })
    }

    pub(super) fn require_signing_readback(
        &self,
        transaction: &Connection,
        lease: &AuthoritySigningLease,
        selected: &SigningState,
        now: UnixMillis,
        expected_floor: u64,
    ) -> Result<(), AuthorityStoreError> {
        if lifecycle::persisted_time_floor(transaction)?
            != (expected_floor, selected.snapshot.rotated_at)
        {
            return Err(refused("authority signing clock readback mismatch"));
        }
        // Reauthenticate the stored history under the original publication.
        // Never select a new signer or accept a different valid election.
        if &self.signing_state(transaction, lease, now)? != selected {
            return Err(refused("authority signing state readback mismatch"));
        }
        Ok(())
    }

    fn issue_with_lease(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, AuthorityStoreError> {
        self.sign_under_lease(
            |lease, now| issue_bound(lease, subject, scope, ttl_seconds, now),
            |token, after| after.as_secs() < token.expires_at,
            "authority clock regressed or issued capability expired",
        )
    }

    /// Sign a Capability-role export under the same enrolled head, election
    /// fence and readback as issuance.
    fn sign_export_with_lease(
        &self,
        schema_id: &str,
        canonical: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<SigningOutcome, AuthorityStoreError> {
        self.sign_artifact_with_lease(
            |signer| sign_capability_export_with(signer, schema_id, canonical),
            "authority refused to sign the export",
        )
    }

    /// Sign a reputation credential body under the same enrolled head,
    /// election fence and readback as issuance.
    fn sign_reputation_credential_with_lease(
        &self,
        canonical: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<SigningOutcome, AuthorityStoreError> {
        self.sign_artifact_with_lease(
            |signer| sign_reputation_credential_with(signer, canonical),
            "authority refused to sign the reputation credential",
        )
    }

    // One signature by the enrolled head's backend, which must report the
    // head's own key, inside the shared lease, fence and readback.
    fn sign_artifact_with_lease(
        &self,
        sign: impl FnOnce(&RoleSigner) -> Result<SigningOutcome, KernelError>,
        refusal: &'static str,
    ) -> Result<SigningOutcome, AuthorityStoreError> {
        self.sign_under_lease(
            |lease, _| {
                lease.check_backend()?;
                let outcome = sign(lease.signer()).map_err(|_| refused(refusal))?;
                lease.check_backend()?;
                if outcome.public_key.as_bytes() != lease.head().issuer().as_bytes() {
                    return Err(refused(
                        "artifact signer differs from the enrolled signing head",
                    ));
                }
                Ok(outcome)
            },
            |_, _| true,
            "authority clock regressed during artifact signing",
        )
    }

    /// Run one signing operation under a fresh enrolled-head lease inside an
    /// IMMEDIATE authority transaction. The result is returned only after
    /// the live head, the observed time and the signing state read back and
    /// the transaction commits under the same lease.
    fn sign_under_lease<T>(
        &self,
        sign: impl FnOnce(&AuthoritySigningLease, UnixMillis) -> Result<T, AuthorityStoreError>,
        fresh: impl FnOnce(&T, UnixMillis) -> bool,
        stale: &'static str,
    ) -> Result<T, AuthorityStoreError> {
        let lease = self.select_signer()?;
        let mut connection = Self::open_connection(&self.custody)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = self.clock.unix_millis()?;
        let selected = self.signing_state(&transaction, &lease, now)?;
        let signed = sign(&lease, now)?;
        let after = self.clock.unix_millis()?;
        if after.get() < now.get() || !fresh(&signed, after) {
            return Err(refused(stale));
        }
        self.require_live_signer(&lease, &selected.snapshot, after)?;
        lifecycle::persist_observed_time(&transaction, after)?;
        self.require_signing_readback(&transaction, &lease, &selected, after, after.get())?;
        self.custody.validate(&transaction)?;
        lease.require_current(&selected.snapshot)?;
        transaction.commit()?;
        self.custody.validate(&connection)?;
        lease.require_current(&selected.snapshot)?;
        Ok(signed)
    }
}

pub(super) fn check_election(
    fence: &AuthorityClusterFence,
    snapshot: &AuthoritySnapshot,
    head: &AuthorityHeadLease,
) -> Result<(), AuthorityStoreError> {
    let valid = match head.election() {
        Some((leader, term)) => {
            fence.leader_url.as_deref() == Some(leader)
                && fence.election_term == term.get()
                && fence.matches_head(snapshot)
        }
        None => {
            fence.leader_url.is_none()
                && fence.election_term == 0
                && fence.authority_generation == 0
                && fence.authority_rotated_at == 0
        }
    };
    if !valid {
        return Err(refused(
            "authority election differs from the enrolled signing head",
        ));
    }
    head.require_current(snapshot)
}

fn issue_bound(
    lease: &AuthoritySigningLease,
    subject: &PublicKey,
    scope: ChioScope,
    ttl_seconds: u64,
    now: UnixMillis,
) -> Result<CapabilityToken, AuthorityStoreError> {
    let issued_at = now.as_secs();
    let expires_at = issued_at
        .checked_add(ttl_seconds)
        .ok_or_else(|| refused("capability expiry overflows the timestamp domain"))?;
    if expires_at == issued_at {
        return Err(refused("capability lifetime is empty"));
    }
    let body = CapabilityTokenBody {
        id: format!("cap-{}", Uuid::now_v7()),
        issuer: lease.key_id(),
        subject: subject.id(),
        scope: scope.clone(),
        issued_at,
        expires_at,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    lease.check_backend()?;
    let capability = CapabilityToken::sign(body, lease.signer())
        .map_err(|_| refused("authority refused to sign the capability"))?;
    lease.check_backend()?;
    validate_issued_capability_response_at(
        &capability,
        subject,
        &scope,
        ttl_seconds,
        lease.head().issuer(),
        issued_at,
        0,
    )
    .map_err(|_| refused("authority returned an invalid capability"))?;
    Ok(capability)
}

impl CapabilityAuthority for SqliteCapabilityAuthority {
    fn authority_key_id(&self) -> Result<KeyId, KernelError> {
        let read = || -> Result<KeyId, AuthorityStoreError> {
            let lease = self.select_signer()?;
            let mut connection = Self::open_connection(&self.custody)?;
            let transaction = connection.transaction()?;
            let now = self.clock.unix_millis()?;
            let selected = self.signing_state(&transaction, &lease, now)?;
            transaction.commit()?;
            lease.require_current(&selected.snapshot)?;
            Ok(lease.key_id())
        };
        read().map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
    }

    fn trusted_key_ids(&self) -> Vec<KeyId> {
        let read = || -> Result<Vec<KeyId>, AuthorityStoreError> {
            let local = self.enrollment.observe_head()?;
            let mut connection = Self::open_connection(&self.custody)?;
            let transaction = connection.transaction()?;
            let snapshot = replication::read_snapshot(&transaction)?;
            let now = self.clock.unix_millis()?;
            replication::authenticated_read(
                &transaction,
                &snapshot,
                now,
                self.replication_clock_policy,
                &self.enrollment,
                local.as_ref(),
                local.is_none(),
            )?;
            let live = lifecycle::live_public_keys(&snapshot, now.as_secs(), &self.enrollment)?;
            transaction.commit()?;
            if let Some(head) = &local {
                head.require_current(&snapshot)?;
            }
            Ok(live.iter().map(PublicKey::id).collect())
        };
        read().unwrap_or_default()
    }

    fn check_issuer_lifecycle(
        &self,
        issuer: &PublicKey,
        issued_at: u64,
        now: u64,
    ) -> Result<(), KernelError> {
        self.check_managed_issuer(&issuer.id(), issued_at, now)
    }

    fn issue_capability(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, KernelError> {
        ensure_capability_issuance_supported(&scope)?;
        self.issue_with_lease(subject, scope, ttl_seconds)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
    }

    fn sign_capability_export(
        &self,
        schema_id: &str,
        canonical: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<SigningOutcome, KernelError> {
        ensure_capability_export_schema(schema_id)?;
        self.sign_export_with_lease(schema_id, canonical)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
    }

    fn sign_reputation_credential(
        &self,
        canonical: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<SigningOutcome, KernelError> {
        self.sign_reputation_credential_with_lease(canonical)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
    }
}

#[cfg(test)]
pub(super) mod tests;
