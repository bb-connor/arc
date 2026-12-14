//! Admission never treats a stale status cache as live issuer authority.
use super::*;
use chio_kernel::authority::lifecycle::issuer_is_live;
use chio_kernel::authority::replication::{validate_enrolled_state, validate_state};
use chio_kernel::KernelError;
use std::collections::BTreeSet;

pub(super) fn validate_status_lifecycle(
    status: &TrustAuthorityStatus,
    current: KeyId,
    published: &BTreeSet<KeyId>,
) -> Result<(), CliError> {
    let Some(state) = &status.issuer_state else {
        return Ok(());
    };
    validate_state(state)?;
    let history = state
        .trusted_keys
        .iter()
        .map(|key| key.key_id)
        .collect::<BTreeSet<_>>();
    if current != state.key_id
        || status.generation != Some(state.generation)
        || status.rotated_at != Some(state.rotated_at)
        || !published.is_subset(&history)
    {
        return Err(CliError::cli_other_error(
            "authority status disagrees with its lifecycle state",
        ));
    }
    Ok(())
}

impl CapabilityPins<'_> {
    /// The operator enrolls the complete history. Expired or revoked pins stay
    /// in that history but must be absent from the service's live projection.
    pub(super) fn live_issuer_ids(
        &self,
        cache: &AuthorityKeyCache,
        now: u64,
    ) -> Result<BTreeSet<KeyId>, CliError> {
        let Some(state) = &cache.issuer_state else {
            if cache.generation.is_some() || cache.rotated_at.is_some() || self.trusted.len() != 1 {
                return Err(CliError::cli_other_error(
                    "remote capability authority is missing issuer lifecycle state",
                ));
            }
            return Ok(BTreeSet::from([self.current.id()]));
        };
        validate_enrolled_state(state, &self.keys)?;
        if state.key_id != self.current.id()
            || state.trusted_keys.len() != self.trusted.len()
            || cache.generation != Some(state.generation)
            || cache.rotated_at != Some(state.rotated_at)
        {
            return Err(CliError::cli_other_error(
                "remote capability authority history disagrees with its operator pins or generation",
            ));
        }
        let mut live = BTreeSet::new();
        for (index, key) in state.trusted_keys.iter().enumerate() {
            if issuer_is_live(state, index, None, now)? {
                live.insert(key.key_id);
            }
        }
        Ok(live)
    }
}

impl AuthorityKeyCache {
    /// The independently enrolled head cannot rotate through a status refresh.
    /// With that head fixed, a later generation may only retire or revoke
    /// historical issuers. Even an omitted live key keeps its original history.
    pub(super) fn ensure_history_not_rewritten(&self, installed: &Self) -> Result<(), CliError> {
        use chio_kernel::authority::lifecycle::AuthorityKeyLifecycle::{
            Retired, Revoked, VerificationOnly,
        };
        let (Some(next), Some(previous)) = (&self.issuer_state, &installed.issuer_state) else {
            return Ok(());
        };
        if next.key_id != previous.key_id
            || next.trusted_keys.len() != previous.trusted_keys.len()
            || !previous
                .trusted_keys
                .iter()
                .zip(&next.trusted_keys)
                .all(|(old, new)| {
                    old.key_id == new.key_id
                        && old.generation == new.generation
                        && old.activated_at == new.activated_at
                        && (old.lifecycle == new.lifecycle
                            || matches!(
                                (&old.lifecycle, &new.lifecycle),
                                (VerificationOnly { .. }, Retired { at } | Revoked { at })
                                    | (Retired { .. }, Revoked { at }) if *at >= previous.rotated_at
                            ))
                })
        {
            return Err(CliError::cli_other_error(
                "remote authority status rewrote issuer history",
            ));
        }
        Ok(())
    }

    pub(super) fn live_keys(&self, now: u64) -> Vec<PublicKey> {
        self.trusted
            .iter()
            .filter(|key| self.permits(key, None, now))
            .cloned()
            .collect()
    }

    pub(super) fn permits(&self, issuer: &PublicKey, issued_at: Option<u64>, now: u64) -> bool {
        if !self.trusted.iter().any(|pin| same_key(pin, issuer)) {
            return false;
        }
        let Some(state) = &self.issuer_state else {
            // Status without issuer lifecycle state (keyring and seed-file
            // backends): trust only the current key.
            return self
                .current
                .as_ref()
                .is_some_and(|pin| same_key(pin, issuer));
        };
        state
            .trusted_keys
            .iter()
            .position(|key| key.key_id == issuer.id())
            .is_some_and(|index| matches!(issuer_is_live(state, index, issued_at, now), Ok(true)))
    }
}

impl RemoteCapabilityAuthority {
    pub(super) fn verify_live_issuer(
        &self,
        issuer: &PublicKey,
        issued_at: u64,
        now: u64,
    ) -> Result<(), KernelError> {
        let observed = self.clock.unix_millis()?.as_secs();
        let pins = self
            .operator_pins()
            .map_err(|_| KernelError::UntrustedIssuer)?;
        let issuer = pins.resolve(issuer).ok_or(KernelError::UntrustedIssuer)?;
        // Retirement must be observed at fresh admission, including when a
        // diagnostic cache entry has not reached its refresh interval yet.
        self.refresh_status().map_err(|error| {
            KernelError::CapabilityIssuanceFailed(format!(
                "failed to refresh remote issuer lifecycle: {error}"
            ))
        })?;
        let cache = self.cache.lock().map_err(|_| {
            KernelError::CapabilityIssuanceFailed(
                "remote issuer lifecycle cache is unavailable".into(),
            )
        })?;
        // Refresh and cache contention can cross a retirement deadline. Sample
        // under the final cache lock, retaining every earlier time floor.
        let after_refresh = self.clock.unix_millis()?.as_secs();
        let now = now.max(observed).max(after_refresh);
        if pins.validate(&cache, now).is_ok()
            && cache.refreshed_at.elapsed() < AUTHORITY_CACHE_TTL
            && cache.permits(&issuer, Some(issued_at), now)
        {
            Ok(())
        } else {
            Err(KernelError::UntrustedIssuer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_kernel::CapabilityAuthority;
    use chio_security_types::clock::FixedClock;
    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn kg2_remote_projection_enforces_issuance_cutoff_and_exact_deadline() -> TestResult {
        let root = chio_test_support::private_tempdir()?;
        let source = SqliteCapabilityAuthority::open_with_clock(
            root.path().join("issuer.db"),
            Arc::new(FixedClock::new(100)),
        )?;
        let old = source.authority_public_key()?;
        let new = source.rotate_with_verification_deadline(110)?.public_key;
        let status = crate::trust_control::report_validation::authority_status_response(
            "sqlite".into(),
            source.status()?,
        );
        let cache = AuthorityKeyCache::from_status(&status)?;
        assert!(cache.permits(&old, Some(100), 109));
        assert!(!cache.permits(&old, Some(101), 109));
        assert!(!cache.permits(&old, Some(100), 110));
        assert_eq!(cache.live_keys(110), vec![new]);
        let mut missing = status.clone();
        missing.trusted_public_keys.clear();
        assert!(
            matches!(AuthorityKeyCache::from_status(&missing), Err(error) if error.to_string().contains("omits its current key"))
        );
        let mut inconsistent = status;
        inconsistent.generation = Some(9);
        assert!(
            matches!(AuthorityKeyCache::from_status(&inconsistent), Err(error) if error.to_string().contains("disagrees with its lifecycle state"))
        );
        Ok(())
    }

    #[test]
    fn kg2_remote_admission_refreshes_even_with_fresh_diagnostic_cache() -> TestResult {
        use std::io::{Read, Write};
        let root = chio_test_support::private_tempdir()?;
        let source = SqliteCapabilityAuthority::open_with_clock(
            root.path().join("issuer.db"),
            Arc::new(FixedClock::new(100)),
        )?;
        source.initialize_replication("remote-lifecycle")?;
        let old = source.authority_public_key()?;
        source.rotate_with_verification_deadline(110)?;
        let before = crate::trust_control::report_validation::authority_status_response(
            "sqlite".into(),
            source.status()?,
        );
        source.revoke_issuer(&old)?;
        let after = crate::trust_control::report_validation::authority_status_response(
            "sqlite".into(),
            source.status()?,
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let bodies = [serde_json::to_vec(&before)?, serde_json::to_vec(&after)?];
        let server = std::thread::spawn(move || -> std::io::Result<()> {
            for body in bodies {
                let (mut stream, _) = listener.accept()?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut request = [0; 4096];
                let _ = stream.read(&mut request)?;
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())?;
                stream.write_all(&body)?;
            }
            Ok(())
        });
        let remote = RemoteCapabilityAuthority {
            clock: Arc::new(FixedClock::new(100)),
            client: build_client(&endpoint, "test-only-control")?,
            cache: Mutex::new(AuthorityKeyCache::from_status(&before)?),
            refresh_lock: Mutex::new(()),
            pinned_current: None,
            pinned_trusted: Vec::new(),
        };
        remote.check_issuer_lifecycle(&old, 100, 100)?;
        assert!(matches!(
            remote.check_issuer_lifecycle(&old, 100, 100),
            Err(KernelError::UntrustedIssuer)
        ));
        assert!(!remote.trusted_public_keys().contains(&old));
        server.join().map_err(|_| "status fixture panicked")??;
        Ok(())
    }
}
