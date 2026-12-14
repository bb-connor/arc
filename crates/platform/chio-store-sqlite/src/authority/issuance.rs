//! Every issuance holds an independent local publication, role signer, and
//! the authority transaction until the exact response has been verified.
use super::*;
use chio_kernel::authority::{lifecycle::issuer_is_live, validate_issued_capability_response_at};
use chio_security_types::clock::UnixMillis;

fn refused(reason: &'static str) -> AuthorityStoreError {
    AuthorityStoreError::Fence(reason.into())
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
    ) -> Result<AuthoritySnapshot, AuthorityStoreError> {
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
        Ok(snapshot)
    }

    fn issue_with_lease(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, AuthorityStoreError> {
        let lease = self.select_signer()?;
        let mut connection = Self::open_connection(&self.custody)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = self.clock.unix_millis()?;
        let snapshot = self.signing_state(&transaction, &lease, now)?;
        let token = issue_bound(&lease, subject, scope, ttl_seconds, now)?;
        let after = self.clock.unix_millis()?;
        if after.get() < now.get() || after.as_secs() >= token.expires_at {
            return Err(refused(
                "authority clock regressed or issued capability expired",
            ));
        }
        self.require_live_signer(&lease, &snapshot, after)?;
        lifecycle::persist_observed_time(&transaction, after)?;
        self.custody.validate(&transaction)?;
        lease.require_current(&snapshot)?;
        transaction.commit()?;
        lease.require_current(&snapshot)?;
        Ok(token)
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
            let snapshot = self.signing_state(&transaction, &lease, now)?;
            transaction.commit()?;
            lease.require_current(&snapshot)?;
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
}

#[cfg(test)]
mod tests;
