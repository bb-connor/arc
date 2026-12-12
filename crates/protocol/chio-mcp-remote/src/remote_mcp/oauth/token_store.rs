//! Opaque local access tokens. A token is 32 bytes from the OS CSPRNG; this
//! process keeps its claims in memory under the SHA-256 of those bytes and
//! checks the grant's sender constraint on every lookup. Nothing here is
//! signed, written to disk or published.

use super::*;
use crate::root_exchange::kinds::local_as::ResolvedLocalToken;
use chio_core::rng::Rng as _;
use chio_security_types::clock::ClockReading;

/// Length of an access token handle in bytes.
pub(super) const ACCESS_TOKEN_BYTES: usize = 32;
/// Length of the handle text: 32 bytes as base64url without padding.
pub(super) const ACCESS_TOKEN_TEXT_LEN: usize = 43;
/// Live access tokens one edge process holds. Issuance refuses past this.
pub(super) const MAX_LIVE_ACCESS_TOKENS: usize = 65_536;

/// The claims of one issued access token. Never serialized, never signed.
#[derive(Clone, Debug)]
pub(super) struct StoredAccessToken {
    pub(super) deadline: AuthorityDeadline,
    /// Unix seconds, the `exp` claim.
    pub(super) expires_at: u64,
    /// The claim object of the token: iss, sub, aud, scope, client_id,
    /// resource, iat, exp, jti, and the optional authorization_details,
    /// chio_transaction_context and cnf.
    pub(super) claims: serde_json::Map<String, Value>,
    pub(super) sender_constraint: Option<ChioSenderConstraintClaims>,
}

/// What issuance needs besides the deadline, which the store builds from
/// its own clock reading.
pub(super) struct AccessTokenGrant {
    /// The token lifetime in milliseconds, the local monotonic bound.
    pub(super) lifetime_ms: u64,
    /// Unix seconds, the `exp` claim.
    pub(super) expires_at: u64,
    pub(super) claims: serde_json::Map<String, Value>,
    pub(super) sender_constraint: Option<ChioSenderConstraintClaims>,
}

/// In-memory map from SHA-256(handle bytes) to the stored claims. Cloning
/// shares the map.
#[derive(Clone, Default)]
pub(super) struct LocalTokenStore {
    entries: Arc<StdMutex<HashMap<[u8; 32], StoredAccessToken>>>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum TokenLookupError {
    #[error("access token is not a local handle")]
    Malformed,
    #[error("access token is unknown")]
    Unknown,
    #[error("access token expired")]
    Expired,
    #[error(transparent)]
    Sender(#[from] SenderConstraintError),
    #[error(transparent)]
    Clock(#[from] ClockError),
}

fn token_expired(token: &mut StoredAccessToken, reading: ClockReading) -> Result<bool, ClockError> {
    match token.deadline.remaining(reading) {
        Ok(_) => Ok(reading.unix_millis().as_secs() >= token.expires_at),
        Err(ClockError::Expired) => Ok(true),
        Err(error) => Err(error),
    }
}

impl LocalTokenStore {
    /// Draw a handle, store `grant` under its digest and return the handle
    /// text (43 characters, base64url without padding). The clock is read
    /// under the store lock, as the code store does, so every deadline
    /// observes readings in order.
    pub(super) fn issue(
        &self,
        clock: &RemoteClock,
        grant: AccessTokenGrant,
    ) -> Result<String, Response> {
        let mut bytes = [0u8; ACCESS_TOKEN_BYTES];
        chio_kernel::rng::OsEntropyRng
            .fill_bytes(&mut bytes)
            .map_err(|error| {
                input::with_source(
                    oauth_token_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        OAuthError::ServerError,
                        "entropy unavailable",
                    ),
                    error,
                )
            })?;
        let key = *chio_core::sha256(&bytes).as_bytes();
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| clock::rejection(ClockError::Unavailable))?;
        let reading = clock.read().map_err(clock::rejection)?;
        let deadline = AuthorityDeadline::for_timeout_ms(reading, grant.lifetime_ms)
            .map_err(clock::rejection)?;
        let mut expired = Vec::new();
        for (digest, entry) in entries.iter_mut() {
            if token_expired(entry, reading).map_err(clock::rejection)? {
                expired.push(*digest);
            }
        }
        for digest in expired {
            entries.remove(&digest);
        }
        if entries.len() >= MAX_LIVE_ACCESS_TOKENS {
            return Err(oauth_token_error(
                StatusCode::SERVICE_UNAVAILABLE,
                OAuthError::TemporarilyUnavailable,
                "access token capacity exhausted",
            ));
        }
        if entries.contains_key(&key) {
            return Err(oauth_token_error(
                StatusCode::SERVICE_UNAVAILABLE,
                OAuthError::ServerError,
                "entropy unavailable",
            ));
        }
        entries.insert(
            key,
            StoredAccessToken {
                deadline,
                expires_at: grant.expires_at,
                claims: grant.claims,
                sender_constraint: grant.sender_constraint,
            },
        );
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Resolve a presented token. Checks, in order: shape, presence,
    /// deadline and `exp`, then the sender constraint against `sender`.
    /// There is no way to read claims without the sender check.
    pub(super) fn lookup(
        &self,
        clock: &RemoteClock,
        presented: &str,
        sender: SenderRequest<'_>,
    ) -> Result<StoredAccessToken, TokenLookupError> {
        if presented.len() != ACCESS_TOKEN_TEXT_LEN {
            return Err(TokenLookupError::Malformed);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(presented)
            .map_err(|_| TokenLookupError::Malformed)?;
        if bytes.len() != ACCESS_TOKEN_BYTES {
            return Err(TokenLookupError::Malformed);
        }
        let key = *chio_core::sha256(&bytes).as_bytes();
        let token = {
            let mut entries = self
                .entries
                .lock()
                .map_err(|_| TokenLookupError::Clock(ClockError::Unavailable))?;
            let reading = clock.read()?;
            let entry = entries.get_mut(&key).ok_or(TokenLookupError::Unknown)?;
            if token_expired(entry, reading)? {
                entries.remove(&key);
                return Err(TokenLookupError::Expired);
            }
            entry.clone()
        };
        sender_constraint::validate_sender_constraint(token.sender_constraint.as_ref(), sender)?;
        Ok(token)
    }

    /// Resolve a presented token as [`Self::lookup`] does, into the view the
    /// token endpoint and the edge read its claims through.
    pub(super) fn resolve(
        &self,
        clock: &RemoteClock,
        presented: &str,
        sender: SenderRequest<'_>,
    ) -> Result<ResolvedLocalToken, TokenLookupError> {
        let token = self.lookup(clock, presented, sender)?;
        Ok(ResolvedLocalToken::from_store(
            presented,
            token.claims,
            token.sender_constraint,
        ))
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Store `token` under a digest of the test's choosing, bypassing
    /// issuance and its capacity bound.
    #[cfg(test)]
    pub(super) fn insert_for_tests(&self, digest: [u8; 32], token: StoredAccessToken) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(digest, token);
    }
}
