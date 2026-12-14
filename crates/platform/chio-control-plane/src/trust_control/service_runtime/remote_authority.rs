#[path = "remote_authority/lifecycle.rs"]
mod lifecycle;

#[cfg(test)]
#[path = "remote_authority/clock_tests.rs"]
mod clock_tests;

#[cfg(test)]
#[path = "remote_authority/pin_tests.rs"]
mod pin_tests;

use chio_core::capability::token::CHIO_CAPABILITY_SCHEMA;
use chio_core::crypto::{
    ensure_schema_role, AuthorityRole, DisjointRoleKeys, KeyId, RoleKeyResolver,
};
use chio_kernel::authority::replication::MAX_AUTHORITY_KEYS;
use chio_kernel::KernelError;
use chio_security_types::clock::UnixMillis;

use super::client::build_client;
use super::*;

pub fn build_remote_capability_authority(
    control_url: &str,
    control_token: &str,
) -> Result<Box<dyn CapabilityAuthority>, CliError> {
    build_remote_capability_authority_with_clock(
        control_url,
        control_token,
        Arc::new(chio_security_types::clock::SystemClock),
    )
}

pub fn build_remote_capability_authority_with_clock(
    _control_url: &str,
    _control_token: &str,
    _clock: Arc<dyn chio_security_types::clock::Clock>,
) -> Result<Box<dyn CapabilityAuthority>, CliError> {
    // A service cannot establish its own enrollment through a status response.
    Err(CliError::cli_other_error(MISSING_CAPABILITY_PINS))
}

pub fn build_pinned_remote_capability_authority(
    control_url: &str,
    workload_token: &str,
    pinned_current: PublicKey,
    pinned_trusted: Vec<PublicKey>,
) -> Result<Box<dyn CapabilityAuthority>, CliError> {
    build_pinned_remote_capability_authority_with_clock(
        control_url,
        workload_token,
        pinned_current,
        pinned_trusted,
        Arc::new(chio_security_types::clock::SystemClock),
    )
}

/// Build an operator-pinned authority using its owner's trusted clock.
pub fn build_pinned_remote_capability_authority_with_clock(
    control_url: &str,
    workload_token: &str,
    pinned_current: PublicKey,
    mut pinned_trusted: Vec<PublicKey>,
    clock: Arc<dyn chio_security_types::clock::Clock>,
) -> Result<Box<dyn CapabilityAuthority>, CliError> {
    check_key_count(pinned_trusted.len())?;
    if !pinned_trusted
        .iter()
        .any(|pin| same_key(pin, &pinned_current))
    {
        pinned_trusted.push(pinned_current.clone());
        check_key_count(pinned_trusted.len())?;
    }
    // Operator pins and the remote cache must use the same canonical text order.
    pinned_trusted.sort_by_cached_key(PublicKey::to_text);
    let pins = CapabilityPins::new(Some(&pinned_current), &pinned_trusted)?;

    let client = build_client(control_url, workload_token)?;
    let status = client.authority_status()?;
    let cache = AuthorityKeyCache::from_status(&status)?;
    pins.validate(&cache, clock.unix_millis()?.as_secs())?;
    Ok(Box::new(RemoteCapabilityAuthority {
        clock,
        client,
        cache: Mutex::new(cache),
        refresh_lock: Mutex::new(()),
        pinned_current: Some(pinned_current),
        pinned_trusted,
    }))
}

const MISSING_CAPABILITY_PINS: &str =
    "remote capability authority requires independent operator Capability pins";

fn check_key_count(count: usize) -> Result<(), CliError> {
    if !(1..=MAX_AUTHORITY_KEYS).contains(&count) {
        return Err(CliError::cli_other_error(
            "remote capability authority key count is outside the allowed bounds",
        ));
    }
    Ok(())
}

fn same_key(left: &PublicKey, right: &PublicKey) -> bool {
    left.id() == right.id() && left.as_bytes() == right.as_bytes()
}

/// Built exclusively from the operator's Capability configuration. Status can
/// restrict a pin's lifetime but cannot enroll an issuer or change the head.
struct CapabilityPins<'a> {
    current: &'a PublicKey,
    trusted: &'a [PublicKey],
    keys: DisjointRoleKeys,
}

impl<'a> CapabilityPins<'a> {
    fn new(current: Option<&'a PublicKey>, trusted: &'a [PublicKey]) -> Result<Self, CliError> {
        let current = current.ok_or_else(|| CliError::cli_other_error(MISSING_CAPABILITY_PINS))?;
        check_key_count(trusted.len())?;
        ensure_schema_role(CHIO_CAPABILITY_SCHEMA, AuthorityRole::Capability)?;
        let keys = DisjointRoleKeys::from_pins(
            trusted
                .iter()
                .cloned()
                .map(|key| (AuthorityRole::Capability, key)),
        )?;
        let pins = Self {
            current,
            trusted,
            keys,
        };
        if pins.resolve(current).is_none() {
            return Err(CliError::cli_other_error(MISSING_CAPABILITY_PINS));
        }
        Ok(pins)
    }

    fn resolve(&self, issuer: &PublicKey) -> Option<PublicKey> {
        self.keys
            .resolve(AuthorityRole::Capability, &issuer.id())
            .filter(|pin| same_key(pin, issuer))
    }

    fn signing_key(&self, issuer: KeyId) -> Result<PublicKey, KernelError> {
        if issuer != self.current.id() {
            return Err(KernelError::UntrustedIssuer);
        }
        self.resolve(self.current)
            .ok_or(KernelError::UntrustedIssuer)
    }

    fn validate(&self, cache: &AuthorityKeyCache, now: u64) -> Result<(), CliError> {
        if !cache
            .current
            .as_ref()
            .is_some_and(|key| same_key(key, self.current))
        {
            return Err(CliError::cli_other_error(
                "remote capability authority current key does not match the operator pin",
            ));
        }
        let mut live = self.live_issuer_ids(cache, now)?;
        if !live.contains(&self.current.id())
            || live.len() != cache.trusted.len()
            || !cache
                .trusted
                .iter()
                .all(|key| live.remove(&key.id()) && self.resolve(key).is_some())
        {
            return Err(CliError::cli_other_error(
                "remote capability authority trusted key set does not match the operator pins",
            ));
        }
        Ok(())
    }
}

const AUTHORITY_CACHE_UNAVAILABLE: &str = "remote capability authority cache is unavailable";
const NO_CURRENT_AUTHORITY_KEY: &str = "remote capability authority has no current key";

/// A stale cache requires a fresh status before the issuance RPC. Keep that
/// candidate private until the signed response passes every check.
struct IssuanceStatus {
    observed: UnixMillis,
    candidate: Option<AuthorityKeyCache>,
}

impl IssuanceStatus {
    fn selected<'a>(
        &'a self,
        installed: &'a AuthorityKeyCache,
    ) -> Result<&'a AuthorityKeyCache, KernelError> {
        let Some(candidate) = &self.candidate else {
            return Ok(installed);
        };
        // Another operation may have refreshed the cache during the RPC.
        // Never overwrite that observation, even for an unversioned backend.
        if candidate.refreshed_at < installed.refreshed_at {
            return Err(KernelError::UntrustedIssuer);
        }
        candidate
            .ensure_not_older_than(installed)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
        Ok(candidate)
    }

    fn verify_and_install(
        self,
        installed: &mut AuthorityKeyCache,
        verify: impl FnOnce(&AuthorityKeyCache, UnixMillis) -> Result<(), KernelError>,
    ) -> Result<(), KernelError> {
        verify(self.selected(installed)?, self.observed)?;
        if let Some(candidate) = self.candidate {
            *installed = candidate;
        }
        Ok(())
    }
}

enum StatusPurpose {
    Identity,
    Issuance,
}

impl RemoteCapabilityAuthority {
    fn operator_pins(&self) -> Result<CapabilityPins<'_>, CliError> {
        CapabilityPins::new(self.pinned_current.as_ref(), &self.pinned_trusted)
    }

    pub fn refresh_status(&self) -> Result<(), CliError> {
        let _refresh_guard = self.lock_refresh();
        let cache = self.fetch_status_cache()?;
        self.install_status_cache(cache)
    }

    fn fetch_status_cache(&self) -> Result<AuthorityKeyCache, CliError> {
        let pins = self.operator_pins()?;
        let status = self.client.authority_status()?;
        let cache = AuthorityKeyCache::from_status(&status)?;
        pins.validate(&cache, self.clock.unix_millis()?.as_secs())?;
        Ok(cache)
    }

    fn lock_refresh(&self) -> std::sync::MutexGuard<'_, ()> {
        match self.refresh_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn install_status_cache(&self, cache: AuthorityKeyCache) -> Result<(), CliError> {
        let pins = self.operator_pins()?;
        let mut guard = self
            .cache
            .lock()
            .map_err(|_| CliError::cli_other_error(AUTHORITY_CACHE_UNAVAILABLE))?;
        cache.ensure_not_older_than(&guard)?;
        pins.validate(&cache, self.clock.unix_millis()?.as_secs())?;
        *guard = cache;
        Ok(())
    }

    fn refresh_status_if_stale(&self) -> Result<(), CliError> {
        let should_refresh = self
            .cache
            .lock()
            .map_err(|_| CliError::cli_other_error(AUTHORITY_CACHE_UNAVAILABLE))?
            .refreshed_at
            .elapsed()
            >= AUTHORITY_CACHE_TTL;
        if should_refresh {
            self.refresh_status()?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn trusted_keys_snapshot(&self) -> Vec<PublicKey> {
        match self.cache.lock() {
            Ok(guard) => guard.trusted.clone(),
            Err(poisoned) => poisoned.into_inner().trusted.clone(),
        }
    }

    fn issuance_cache(&self) -> Result<std::sync::MutexGuard<'_, AuthorityKeyCache>, KernelError> {
        self.cache.lock().map_err(|_| {
            KernelError::CapabilityIssuanceFailed(AUTHORITY_CACHE_UNAVAILABLE.to_string())
        })
    }

    fn current_pins(
        &self,
        purpose: StatusPurpose,
    ) -> Result<(CapabilityPins<'_>, IssuanceStatus), KernelError> {
        let observed = self.clock.unix_millis()?;
        let pins = self
            .operator_pins()
            .map_err(|_| KernelError::UntrustedIssuer)?;
        let _refresh_guard = self.lock_refresh();
        let stale = self.issuance_cache()?.refreshed_at.elapsed() >= AUTHORITY_CACHE_TTL;
        let candidate = stale
            .then(|| self.fetch_status_cache())
            .transpose()
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
        let mut installed = self.issuance_cache()?;
        let mut status = IssuanceStatus {
            observed,
            candidate,
        };
        let cache = status.selected(&installed)?;
        if cache.current.is_none() {
            return Err(KernelError::CapabilityIssuanceFailed(
                NO_CURRENT_AUTHORITY_KEY.to_string(),
            ));
        }
        let now = observed.max(self.clock.unix_millis()?);
        pins.validate(cache, now.as_secs())
            .map_err(|_| KernelError::UntrustedIssuer)?;
        if cache.refreshed_at.elapsed() >= AUTHORITY_CACHE_TTL
            || !cache.permits(pins.current, None, now.as_secs())
        {
            return Err(KernelError::UntrustedIssuer);
        }
        status.observed = now;
        if matches!(purpose, StatusPurpose::Identity) {
            if let Some(candidate) = status.candidate.take() {
                *installed = candidate;
            }
        }
        Ok((pins, status))
    }

    fn verify_issuance_response(
        &self,
        pins: &CapabilityPins<'_>,
        mut before: IssuanceStatus,
        capability: &CapabilityToken,
        requested_subject: &PublicKey,
        requested_scope: &ChioScope,
        requested_ttl_seconds: u64,
    ) -> Result<(), KernelError> {
        let _refresh_guard = self.lock_refresh();
        let stale = {
            let installed = self.issuance_cache()?;
            before.selected(&installed)?.refreshed_at.elapsed() >= AUTHORITY_CACHE_TTL
        };
        // Retry status once on a stale view or unexpected signer. Neither a
        // successor nor a historical issuer can replace the original pin.
        if stale || capability.issuer != pins.current.id() {
            let refreshed = self.fetch_status_cache().map_err(|error| {
                KernelError::CapabilityIssuanceFailed(format!(
                    "failed to refresh remote capability-authority trust: {error}"
                ))
            })?;
            if let Some(candidate) = before.candidate.as_ref() {
                refreshed
                    .ensure_not_older_than(candidate)
                    .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
            }
            before.candidate = Some(refreshed);
        }
        let mut installed = self.issuance_cache()?;
        before.verify_and_install(&mut installed, |cache, observed| {
            let now = observed.max(self.clock.unix_millis()?);
            pins.validate(cache, now.as_secs())
                .map_err(|_| KernelError::UntrustedIssuer)?;
            let current = pins.signing_key(capability.issuer)?;
            chio_kernel::validate_issued_capability_response(
                capability,
                requested_subject,
                requested_scope,
                requested_ttl_seconds,
                &current,
                now,
            )?;
            if cache.refreshed_at.elapsed() >= AUTHORITY_CACHE_TTL
                || !cache.permits(&current, Some(capability.issued_at), now.as_secs())
            {
                return Err(KernelError::UntrustedIssuer);
            }
            Ok(())
        })
    }
}

impl CapabilityAuthority for RemoteCapabilityAuthority {
    /// A failed refresh, an unavailable cache or a missing current key
    /// refuses issuance.
    fn authority_key_id(&self) -> Result<KeyId, KernelError> {
        let (pins, _) = self.current_pins(StatusPurpose::Identity)?;
        Ok(pins.current.id())
    }

    fn trusted_key_ids(&self) -> Vec<KeyId> {
        let Ok(now) = self.clock.unix_millis() else {
            return Vec::new();
        };
        let Ok(pins) = self.operator_pins() else {
            return Vec::new();
        };
        if self.refresh_status_if_stale().is_err() {
            return Vec::new();
        }
        let Ok(cache) = self.cache.lock() else {
            return Vec::new();
        };
        // Both refresh and a fresh-cache lock wait may outlive an issuer.
        let Ok(after_refresh) = self.clock.unix_millis() else {
            return Vec::new();
        };
        let now = now.as_secs().max(after_refresh.as_secs());
        if pins.validate(&cache, now).is_err()
            || cache.refreshed_at.elapsed() >= AUTHORITY_CACHE_TTL
        {
            return Vec::new();
        }
        cache
            .live_keys(now)
            .iter()
            .map(|key| pins.resolve(key).map(|pin| pin.id()))
            .collect::<Option<Vec<_>>>()
            .unwrap_or_default()
    }

    fn check_issuer_lifecycle(
        &self,
        issuer: &PublicKey,
        issued_at: u64,
        now: u64,
    ) -> Result<(), chio_kernel::KernelError> {
        self.verify_live_issuer(issuer, issued_at, now)
    }

    fn issue_capability(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, chio_kernel::KernelError> {
        self.issue_capability_with_attestation(subject, scope, ttl_seconds, None)
    }

    fn issue_capability_with_attestation(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        runtime_attestation: Option<RuntimeAttestationEvidence>,
    ) -> Result<CapabilityToken, chio_kernel::KernelError> {
        chio_kernel::ensure_capability_issuance_supported(&scope)?;
        // Reject a failed owner clock before the remote authority can persist issuance.
        let (pins, before) = self.current_pins(StatusPurpose::Issuance)?;
        let capability = self
            .client
            .issue_capability_with_attestation(
                subject,
                scope.clone(),
                ttl_seconds,
                runtime_attestation,
            )
            .map_err(|error| {
                chio_kernel::KernelError::CapabilityIssuanceFailed(error.to_string())
            })?;
        self.verify_issuance_response(&pins, before, &capability, subject, &scope, ttl_seconds)?;
        Ok(capability)
    }
}

impl AuthorityKeyCache {
    pub(crate) fn from_status(status: &TrustAuthorityStatus) -> Result<Self, CliError> {
        if !status.configured {
            return Err(CliError::cli_other_error(
                "trust control service does not have an authority configured".to_string(),
            ));
        }
        if status.generation.is_some() != status.rotated_at.is_some() {
            return Err(CliError::cli_other_error(
                "trust control service returned incomplete authority fence metadata".to_string(),
            ));
        }
        let current = status
            .public_key
            .as_deref()
            .map(PublicKey::from_text)
            .transpose()?
            .ok_or_else(|| {
                CliError::cli_other_error(
                    "trust control service returned no current authority public key".to_string(),
                )
            })?;
        check_key_count(status.trusted_public_keys.len())?;
        let mut trusted = status
            .trusted_public_keys
            .iter()
            .map(|value| PublicKey::from_text(value))
            .collect::<Result<Vec<_>, _>>()?;
        let ids = trusted
            .iter()
            .map(PublicKey::id)
            .collect::<std::collections::BTreeSet<_>>();
        if ids.len() != trusted.len() {
            return Err(CliError::cli_other_error(
                "authority status repeats a trusted public key",
            ));
        }
        if !trusted.iter().any(|pin| same_key(&current, pin)) {
            return Err(CliError::cli_other_error(
                "authority status omits its current key from live trust",
            ));
        }
        lifecycle::validate_status_lifecycle(status, current.id(), &ids)?;
        trusted.sort_by_cached_key(PublicKey::to_text);
        Ok(Self {
            current: Some(current),
            trusted,
            generation: status.generation,
            rotated_at: status.rotated_at,
            issuer_state: status.issuer_state.clone(),
            refreshed_at: Instant::now(),
        })
    }

    fn ensure_not_older_than(&self, installed: &Self) -> Result<(), CliError> {
        // A version increase cannot turn a managed issuer into a backend
        // without activation and retirement metadata.
        if installed.issuer_state.is_some() && self.issuer_state.is_none() {
            return Err(CliError::cli_other_error(
                "remote authority status dropped issuer lifecycle state",
            ));
        }
        match (
            self.generation,
            self.rotated_at,
            installed.generation,
            installed.rotated_at,
        ) {
            (Some(candidate_generation), Some(_), Some(current_generation), Some(_))
                if candidate_generation < current_generation =>
            {
                Err(CliError::cli_other_error(format!(
                    "refusing to replace remote authority cache generation {current_generation} with stale generation {candidate_generation}"
                )))
            }
            (
                Some(candidate_generation),
                Some(candidate_rotated_at),
                Some(current_generation),
                Some(current_rotated_at),
            ) if candidate_generation == current_generation
                && (candidate_rotated_at != current_rotated_at
                    || self.current != installed.current
                    || self.issuer_state != installed.issuer_state
                    || self.trusted.iter().any(|key| !installed.trusted.contains(key))) =>
            {
                Err(CliError::cli_other_error(format!(
                    "remote authority cache generation {current_generation} equivocated"
                )))
            }
            (
                Some(candidate_generation),
                Some(candidate_rotated_at),
                Some(current_generation),
                Some(current_rotated_at),
            ) if candidate_generation > current_generation
                && candidate_rotated_at < current_rotated_at =>
            {
                Err(CliError::cli_other_error(format!(
                    "remote authority cache generation {candidate_generation} moved rotated_at backward from {current_rotated_at} to {candidate_rotated_at}"
                )))
            }
            (Some(generation), Some(_), Some(previous), Some(_)) if generation > previous => {
                self.ensure_history_not_rewritten(installed)
            }
            (None, None, Some(current_generation), Some(_)) => {
                Err(CliError::cli_other_error(format!(
                    "refusing to replace versioned remote authority cache generation {current_generation} with generationless status"
                )))
            }
            (Some(_), Some(_), Some(_), Some(_))
            | (Some(_), Some(_), None, None)
            | (None, None, None, None) => Ok(()),
            _ => Err(CliError::cli_other_error(
                "remote authority cache has incomplete fence metadata".to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_kernel::LocalCapabilityAuthority;

    #[test]
    fn kg2_remote_stale_cache_failure_cannot_grant_issuer_trust(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let authority = remote_with_trusted_key(Keypair::generate().public_key())?;
        authority
            .cache
            .lock()
            .map_err(|_| "cache poisoned")?
            .refreshed_at = Instant::now() - AUTHORITY_CACHE_TTL;
        assert_eq!(authority.trusted_public_keys(), Vec::new());
        Ok(())
    }

    #[test]
    fn unavailable_clock_prevents_remote_issuance_rpc() -> Result<(), Box<dyn std::error::Error>> {
        use chio_security_types::clock::{Clock, ClockError, ClockReading};
        use std::io::Write;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct UnavailableClock;
        impl Clock for UnavailableClock {
            fn read(&self) -> Result<ClockReading, ClockError> {
                Err(ClockError::Unavailable)
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let mut remote = remote_with_trusted_key(Keypair::generate().public_key())?;
        remote.client = build_client(&format!("http://{}", listener.local_addr()?), "test-token")?;
        remote.clock = Arc::new(UnavailableClock);
        let stopped = Arc::new(AtomicBool::new(false));
        let server_stopped = stopped.clone();
        let server = std::thread::spawn(move || -> std::io::Result<usize> {
            let mut requests = 0;
            while !server_stopped.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        requests += 1;
                        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                        stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(requests)
        });
        let result =
            remote.issue_capability(&Keypair::generate().public_key(), ChioScope::default(), 60);
        stopped.store(true, Ordering::SeqCst);
        let requests = server
            .join()
            .map_err(|_| std::io::Error::other("test server panicked"))??;
        assert_eq!(requests, 0, "clock failure must precede any issuance RPC");
        assert!(matches!(
            result,
            Err(chio_kernel::KernelError::Clock(ClockError::Unavailable))
        ));
        Ok(())
    }

    struct IssuedTestCapability {
        capability: CapabilityToken,
        subject: PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    }

    fn issue_test_capability(
        authority: &LocalCapabilityAuthority,
    ) -> Result<IssuedTestCapability, chio_kernel::KernelError> {
        let subject = Keypair::generate().public_key();
        let scope = ChioScope::default();
        let ttl_seconds = 300;
        let capability = authority.issue_capability(&subject, scope.clone(), ttl_seconds)?;
        Ok(IssuedTestCapability {
            capability,
            subject,
            scope,
            ttl_seconds,
        })
    }

    #[test]
    fn kg2_remote_expiry_can_shrink_trust_without_new_generation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let current = Keypair::generate().public_key();
        let old = Keypair::generate().public_key();
        let mut remote = remote_with_trusted_key(current.clone())?;
        remote
            .cache
            .get_mut()
            .map_err(|_| "cache poisoned")?
            .trusted
            .push(old.clone());
        let expired = AuthorityKeyCache {
            current: Some(current.clone()),
            trusted: vec![current.clone()],
            generation: Some(1),
            rotated_at: Some(1),
            issuer_state: None,
            refreshed_at: Instant::now(),
        };
        remote.install_status_cache(expired)?;
        assert_eq!(remote.trusted_keys_snapshot(), vec![current.clone()]);
        let resurrected = AuthorityKeyCache {
            current: Some(current.clone()),
            trusted: vec![current, old],
            generation: Some(1),
            rotated_at: Some(1),
            issuer_state: None,
            refreshed_at: Instant::now(),
        };
        assert!(
            matches!(remote.install_status_cache(resurrected), Err(error) if error.to_string().contains("equivocated"))
        );
        Ok(())
    }

    fn authority_key_refusal(remote: &RemoteCapabilityAuthority) -> Option<String> {
        match remote.authority_public_key() {
            Err(chio_kernel::KernelError::CapabilityIssuanceFailed(message)) => Some(message),
            _ => None,
        }
    }

    #[test]
    fn authority_public_key_refuses_a_failed_refresh() -> Result<(), Box<dyn std::error::Error>> {
        let mut remote = remote_with_trusted_key(Keypair::generate().public_key())?;
        remote
            .cache
            .get_mut()
            .map_err(|_| "cache poisoned")?
            .refreshed_at = Instant::now() - AUTHORITY_CACHE_TTL;
        let expected = match remote.refresh_status() {
            Err(error) => error.to_string(),
            Ok(()) => return Err("refresh against an unreachable service succeeded".into()),
        };
        assert_eq!(authority_key_refusal(&remote), Some(expected));
        Ok(())
    }

    #[test]
    fn authority_public_key_refuses_a_poisoned_cache() -> Result<(), Box<dyn std::error::Error>> {
        let remote = remote_with_trusted_key(Keypair::generate().public_key())?;
        let poisoned = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = remote.cache.lock();
                    panic!("poison the authority cache");
                })
                .join()
        });
        assert!(matches!(
            poisoned,
            Err(payload) if payload.downcast_ref::<&str>() == Some(&"poison the authority cache")
        ));
        assert_eq!(
            authority_key_refusal(&remote),
            Some(CliError::cli_other_error(AUTHORITY_CACHE_UNAVAILABLE).to_string())
        );
        Ok(())
    }

    #[test]
    fn authority_public_key_refuses_a_missing_current_key() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut remote = remote_with_trusted_key(Keypair::generate().public_key())?;
        remote
            .cache
            .get_mut()
            .map_err(|_| "cache poisoned")?
            .current = None;
        assert_eq!(
            authority_key_refusal(&remote),
            Some(NO_CURRENT_AUTHORITY_KEY.to_string())
        );
        Ok(())
    }

    fn remote_with_trusted_key(
        public_key: PublicKey,
    ) -> Result<RemoteCapabilityAuthority, CliError> {
        Ok(RemoteCapabilityAuthority {
            clock: chio_test_support::clock::clock(),
            client: build_client("http://127.0.0.1:1", "test-token")?,
            cache: Mutex::new(AuthorityKeyCache {
                current: Some(public_key.clone()),
                trusted: vec![public_key],
                generation: Some(1),
                rotated_at: Some(1),
                issuer_state: None,
                refreshed_at: Instant::now(),
            }),
            refresh_lock: Mutex::new(()),
            pinned_current: None,
            pinned_trusted: Vec::new(),
        })
    }

    #[test]
    fn issuance_response_accepts_trusted_valid_signature() -> Result<(), Box<dyn std::error::Error>>
    {
        let authority = LocalCapabilityAuthority::new(Keypair::generate());
        let issued = issue_test_capability(&authority)?;
        let remote = remote_with_trusted_key(authority.authority_public_key()?)?;

        remote.verify_issuance_response(
            &issued.capability,
            &issued.subject,
            &issued.scope,
            issued.ttl_seconds,
        )?;
        Ok(())
    }

    #[test]
    fn issuance_response_rejects_unknown_issuer_without_changing_trust(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let trusted_authority = LocalCapabilityAuthority::new(Keypair::generate());
        let untrusted_authority = LocalCapabilityAuthority::new(Keypair::generate());
        let issued = issue_test_capability(&untrusted_authority)?;
        let current = trusted_authority.authority_public_key()?;

        let result = chio_kernel::validate_issued_capability_response(
            &issued.capability,
            &issued.subject,
            &issued.scope,
            issued.ttl_seconds,
            &current,
            chio_security_types::clock::UnixMillis::new(chio_test_support::clock::unix_millis()),
        );

        assert!(matches!(
            result,
            Err(chio_kernel::KernelError::UntrustedIssuer)
        ));
        Ok(())
    }

    #[test]
    fn issuance_response_rejects_invalid_signature_from_trusted_issuer(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let authority = LocalCapabilityAuthority::new(Keypair::generate());
        let mut issued = issue_test_capability(&authority)?;
        issued.capability.subject = Keypair::generate().public_key();

        let result = chio_kernel::validate_issued_capability_response(
            &issued.capability,
            &issued.subject,
            &issued.scope,
            issued.ttl_seconds,
            &authority.authority_public_key()?,
            chio_security_types::clock::UnixMillis::new(chio_test_support::clock::unix_millis()),
        );

        assert!(matches!(
            result,
            Err(chio_kernel::KernelError::InvalidSignature)
        ));
        Ok(())
    }

    #[test]
    fn historical_rotated_issuance_does_not_install_refreshed_trust(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let previous = LocalCapabilityAuthority::new(Keypair::generate());
        let rotated = LocalCapabilityAuthority::new(Keypair::generate());
        let previous_key = previous.authority_public_key()?;
        let rotated_key = rotated.authority_public_key()?;
        let remote = remote_with_trusted_key(previous_key.clone())?;
        let issued = issue_test_capability(&previous)?;
        let refreshed = AuthorityKeyCache {
            current: Some(rotated_key.clone()),
            trusted: vec![previous_key.clone(), rotated_key],
            generation: Some(2),
            rotated_at: Some(2),
            issuer_state: None,
            refreshed_at: Instant::now(),
        };

        let result = remote.install_verified_status_cache(
            &issued.capability,
            &issued.subject,
            &issued.scope,
            issued.ttl_seconds,
            refreshed,
        );

        assert!(matches!(
            result,
            Err(chio_kernel::KernelError::UntrustedIssuer)
        ));
        assert_eq!(remote.trusted_keys_snapshot(), vec![previous_key]);
        Ok(())
    }

    #[test]
    fn valid_rotated_issuance_installs_status_derived_trust(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let previous = LocalCapabilityAuthority::new(Keypair::generate());
        let rotated = LocalCapabilityAuthority::new(Keypair::generate());
        let previous_key = previous.authority_public_key()?;
        let rotated_key = rotated.authority_public_key()?;
        let remote = remote_with_trusted_key(previous_key.clone())?;
        let issued = issue_test_capability(&rotated)?;
        let refreshed = AuthorityKeyCache {
            current: Some(rotated_key.clone()),
            trusted: vec![previous_key.clone(), rotated_key.clone()],
            generation: Some(2),
            rotated_at: Some(2),
            issuer_state: None,
            refreshed_at: Instant::now(),
        };

        remote.install_verified_status_cache(
            &issued.capability,
            &issued.subject,
            &issued.scope,
            issued.ttl_seconds,
            refreshed,
        )?;

        assert_eq!(
            remote.trusted_keys_snapshot(),
            vec![previous_key, rotated_key]
        );
        Ok(())
    }

    #[test]
    fn issuance_response_fails_closed_when_cached_or_refreshed_current_key_is_absent(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let authority = LocalCapabilityAuthority::new(Keypair::generate());
        let issued = issue_test_capability(&authority)?;
        let remote = RemoteCapabilityAuthority {
            clock: chio_test_support::clock::clock(),
            client: build_client("http://127.0.0.1:1", "test-token")?,
            cache: Mutex::new(AuthorityKeyCache {
                current: None,
                trusted: vec![authority.authority_public_key()?],
                generation: Some(1),
                rotated_at: Some(1),
                issuer_state: None,
                refreshed_at: Instant::now(),
            }),
            refresh_lock: Mutex::new(()),
            pinned_current: None,
            pinned_trusted: Vec::new(),
        };

        let result = remote.verify_issuance_response(
            &issued.capability,
            &issued.subject,
            &issued.scope,
            issued.ttl_seconds,
        );

        assert!(matches!(
            result,
            Err(chio_kernel::KernelError::CapabilityIssuanceFailed(_))
        ));

        let current_key = authority.authority_public_key()?;
        let remote = remote_with_trusted_key(current_key.clone())?;
        let result = remote.install_verified_status_cache(
            &issued.capability,
            &issued.subject,
            &issued.scope,
            issued.ttl_seconds,
            AuthorityKeyCache {
                current: None,
                trusted: vec![current_key.clone()],
                generation: Some(2),
                rotated_at: Some(2),
                issuer_state: None,
                refreshed_at: Instant::now(),
            },
        );
        assert!(matches!(
            result,
            Err(chio_kernel::KernelError::CapabilityIssuanceFailed(_))
        ));
        assert_eq!(remote.issuance_key_snapshot()?.0, current_key);
        Ok(())
    }

    #[test]
    fn trusted_signed_substitution_is_rejected_before_return(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let authority = LocalCapabilityAuthority::new(Keypair::generate());
        let issued = issue_test_capability(&authority)?;
        let substituted = authority.issue_capability(
            &Keypair::generate().public_key(),
            issued.scope.clone(),
            issued.ttl_seconds,
        )?;
        let remote = remote_with_trusted_key(authority.authority_public_key()?)?;

        let result = remote.verify_issuance_response(
            &substituted,
            &issued.subject,
            &issued.scope,
            issued.ttl_seconds,
        );

        assert!(matches!(
            result,
            Err(chio_kernel::KernelError::CapabilityIssuanceFailed(_))
        ));
        Ok(())
    }

    #[test]
    fn stale_current_key_is_refreshed_before_issuance_acceptance(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let authority = LocalCapabilityAuthority::new(Keypair::generate());
        let issued = issue_test_capability(&authority)?;
        let remote = RemoteCapabilityAuthority {
            clock: chio_test_support::clock::clock(),
            client: build_client("http://127.0.0.1:1", "test-token")?,
            cache: Mutex::new(AuthorityKeyCache {
                current: Some(authority.authority_public_key()?),
                trusted: vec![authority.authority_public_key()?],
                generation: Some(1),
                rotated_at: Some(1),
                issuer_state: None,
                refreshed_at: Instant::now() - AUTHORITY_CACHE_TTL,
            }),
            refresh_lock: Mutex::new(()),
            pinned_current: None,
            pinned_trusted: Vec::new(),
        };

        let result = remote.verify_issuance_response(
            &issued.capability,
            &issued.subject,
            &issued.scope,
            issued.ttl_seconds,
        );

        assert!(matches!(
            result,
            Err(chio_kernel::KernelError::CapabilityIssuanceFailed(_))
        ));
        Ok(())
    }

    #[test]
    fn stale_generation_cannot_roll_back_newer_cache() -> Result<(), Box<dyn std::error::Error>> {
        let older_key = Keypair::generate().public_key();
        let newer_key = Keypair::generate().public_key();
        let remote = RemoteCapabilityAuthority {
            clock: chio_test_support::clock::clock(),
            client: build_client("http://127.0.0.1:1", "test-token")?,
            cache: Mutex::new(AuthorityKeyCache {
                current: Some(newer_key.clone()),
                trusted: vec![older_key.clone(), newer_key.clone()],
                generation: Some(2),
                rotated_at: Some(20),
                issuer_state: None,
                refreshed_at: Instant::now(),
            }),
            refresh_lock: Mutex::new(()),
            pinned_current: None,
            pinned_trusted: Vec::new(),
        };
        let stale = AuthorityKeyCache {
            current: Some(older_key.clone()),
            trusted: vec![older_key],
            generation: Some(1),
            rotated_at: Some(10),
            issuer_state: None,
            refreshed_at: Instant::now(),
        };

        let _refresh_guard = remote.lock_refresh();
        let result = remote.install_status_cache(stale);

        assert!(result.is_err());
        assert_eq!(remote.issuance_key_snapshot()?.0, newer_key);
        Ok(())
    }

    #[test]
    fn same_generation_equivocation_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        let current_key = Keypair::generate().public_key();
        let historical_key = Keypair::generate().public_key();
        let equivocated_key = Keypair::generate().public_key();
        let remote = RemoteCapabilityAuthority {
            clock: chio_test_support::clock::clock(),
            client: build_client("http://127.0.0.1:1", "test-token")?,
            cache: Mutex::new(AuthorityKeyCache {
                current: Some(current_key.clone()),
                trusted: vec![current_key.clone(), historical_key.clone()],
                generation: Some(2),
                rotated_at: Some(20),
                issuer_state: None,
                refreshed_at: Instant::now(),
            }),
            refresh_lock: Mutex::new(()),
            pinned_current: None,
            pinned_trusted: Vec::new(),
        };
        let _refresh_guard = remote.lock_refresh();

        for equivocated in [
            AuthorityKeyCache {
                current: Some(equivocated_key.clone()),
                trusted: vec![equivocated_key, historical_key.clone()],
                generation: Some(2),
                rotated_at: Some(20),
                issuer_state: None,
                refreshed_at: Instant::now(),
            },
            AuthorityKeyCache {
                current: Some(current_key.clone()),
                trusted: vec![
                    current_key.clone(),
                    historical_key.clone(),
                    Keypair::generate().public_key(),
                ],
                generation: Some(2),
                rotated_at: Some(20),
                issuer_state: None,
                refreshed_at: Instant::now(),
            },
            AuthorityKeyCache {
                current: Some(current_key.clone()),
                trusted: vec![current_key.clone(), historical_key.clone()],
                generation: Some(2),
                rotated_at: Some(21),
                issuer_state: None,
                refreshed_at: Instant::now(),
            },
        ] {
            assert!(remote.install_status_cache(equivocated).is_err());
        }

        assert_eq!(remote.issuance_key_snapshot()?.0, current_key);
        Ok(())
    }

    #[test]
    fn higher_generation_cannot_move_rotation_time_backward(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let current_key = Keypair::generate().public_key();
        let next_key = Keypair::generate().public_key();
        let remote = RemoteCapabilityAuthority {
            clock: chio_test_support::clock::clock(),
            client: build_client("http://127.0.0.1:1", "test-token")?,
            cache: Mutex::new(AuthorityKeyCache {
                current: Some(current_key.clone()),
                trusted: vec![current_key.clone()],
                generation: Some(2),
                rotated_at: Some(20),
                issuer_state: None,
                refreshed_at: Instant::now(),
            }),
            refresh_lock: Mutex::new(()),
            pinned_current: None,
            pinned_trusted: Vec::new(),
        };
        let _refresh_guard = remote.lock_refresh();

        let result = remote.install_status_cache(AuthorityKeyCache {
            current: Some(next_key.clone()),
            trusted: vec![current_key.clone(), next_key],
            generation: Some(3),
            rotated_at: Some(19),
            issuer_state: None,
            refreshed_at: Instant::now(),
        });

        assert!(result.is_err());
        assert_eq!(remote.issuance_key_snapshot()?.0, current_key);
        Ok(())
    }

    #[test]
    fn status_cache_deduplicates_trusted_keys() -> Result<(), Box<dyn std::error::Error>> {
        let current = Keypair::generate().public_key();
        let cache = AuthorityKeyCache::from_status(&TrustAuthorityStatus {
            configured: true,
            backend: Some("sqlite".to_string()),
            public_key: Some(current.to_text()),
            generation: Some(1),
            rotated_at: Some(10),
            issuer_state: None,
            applies_to_future_sessions_only: true,
            trusted_public_keys: vec![current.to_text(), current.to_text()],
        })?;

        assert_eq!(cache.trusted, vec![current]);
        Ok(())
    }

    #[test]
    fn status_readers_require_canonical_public_keys() -> Result<(), Box<dyn std::error::Error>> {
        use super::super::issuance::{admitted_signers_from_status, AUTHORITY_KEY_MALFORMED};

        let current = Keypair::generate().public_key();
        let text = current.to_text();
        let mut status = TrustAuthorityStatus {
            configured: true,
            backend: Some("sqlite".to_string()),
            public_key: Some(text.clone()),
            generation: Some(1),
            rotated_at: Some(10),
            issuer_state: None,
            applies_to_future_sessions_only: true,
            trusted_public_keys: vec![text.clone()],
        };
        assert!(admitted_signers_from_status(&status)?.admits_signer(&current));
        let cache = AuthorityKeyCache::from_status(&status)?;
        validate_authority_pins(&cache, &current, std::slice::from_ref(&current))?;

        for invalid in [
            current.id().to_hex(),
            hex::encode(current.as_bytes()),
            format!(" {text}"),
            format!("{text}\n"),
            format!("{text}="),
        ] {
            status.public_key = Some(invalid.clone());
            assert_eq!(
                admitted_signers_from_status(&status).map(|_| ()),
                Err(AUTHORITY_KEY_MALFORMED)
            );
            assert!(AuthorityKeyCache::from_status(&status).is_err());

            status.public_key = Some(text.clone());
            status.trusted_public_keys = vec![text.clone(), invalid];
            assert_eq!(
                admitted_signers_from_status(&status).map(|_| ()),
                Err(AUTHORITY_KEY_MALFORMED)
            );
            assert!(AuthorityKeyCache::from_status(&status).is_err());
            status.trusted_public_keys.truncate(1);
        }

        // The wire list can arrive in either order. Compare its normalized
        // cache with independently ordered pins, including an older issuer.
        let historical = Keypair::generate().public_key();
        let mut pins = [current.clone(), historical];
        if pins[0].to_text() > pins[1].to_text() {
            pins.swap(0, 1);
        }
        status.trusted_public_keys = pins.iter().rev().map(PublicKey::to_text).collect();
        validate_authority_pins(&AuthorityKeyCache::from_status(&status)?, &current, &pins)?;
        Ok(())
    }

    #[test]
    fn pinned_authority_contract_rejects_current_or_trusted_key_drift() {
        let current = Keypair::generate().public_key();
        let historical = Keypair::generate().public_key();
        let substituted = Keypair::generate().public_key();
        let mut trusted = vec![current.clone(), historical.clone()];
        trusted.sort_by_cached_key(PublicKey::to_text);
        let cache = AuthorityKeyCache {
            current: Some(current.clone()),
            trusted: trusted.clone(),
            generation: Some(2),
            rotated_at: Some(20),
            issuer_state: None,
            refreshed_at: Instant::now(),
        };

        assert!(validate_authority_pins(&cache, &current, &trusted).is_ok());
        assert!(validate_authority_pins(&cache, &substituted, &trusted).is_err());
        assert!(validate_authority_pins(&cache, &current, std::slice::from_ref(&current)).is_err());
    }

    #[test]
    fn generationless_refreshes_are_serialized_in_completion_order(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let first_key = Keypair::generate().public_key();
        let second_key = Keypair::generate().public_key();
        let remote = Arc::new(RemoteCapabilityAuthority {
            clock: chio_test_support::clock::clock(),
            client: build_client("http://127.0.0.1:1", "test-token")?,
            cache: Mutex::new(AuthorityKeyCache {
                current: Some(Keypair::generate().public_key()),
                trusted: Vec::new(),
                generation: None,
                rotated_at: None,
                issuer_state: None,
                refreshed_at: Instant::now(),
            }),
            refresh_lock: Mutex::new(()),
            pinned_current: None,
            pinned_trusted: Vec::new(),
        });
        let (first_locked_tx, first_locked_rx) = std::sync::mpsc::channel();
        let (release_first_tx, release_first_rx) = std::sync::mpsc::channel();
        let first_remote = Arc::clone(&remote);
        let first_key_for_thread = first_key.clone();
        let first = std::thread::spawn(move || {
            let _refresh_guard = first_remote.lock_refresh();
            assert!(first_locked_tx.send(()).is_ok());
            assert!(release_first_rx.recv().is_ok());
            assert!(first_remote
                .install_status_cache(AuthorityKeyCache {
                    current: Some(first_key_for_thread.clone()),
                    trusted: vec![first_key_for_thread],
                    generation: None,
                    rotated_at: None,
                    issuer_state: None,
                    refreshed_at: Instant::now(),
                })
                .is_ok());
        });
        assert!(first_locked_rx.recv().is_ok());

        let (second_started_tx, second_started_rx) = std::sync::mpsc::channel();
        let second_remote = Arc::clone(&remote);
        let second_key_for_thread = second_key.clone();
        let second = std::thread::spawn(move || {
            assert!(second_started_tx.send(()).is_ok());
            let _refresh_guard = second_remote.lock_refresh();
            assert!(second_remote
                .install_status_cache(AuthorityKeyCache {
                    current: Some(second_key_for_thread.clone()),
                    trusted: vec![second_key_for_thread],
                    generation: None,
                    rotated_at: None,
                    issuer_state: None,
                    refreshed_at: Instant::now(),
                })
                .is_ok());
        });
        assert!(second_started_rx.recv().is_ok());
        assert!(release_first_tx.send(()).is_ok());
        assert!(first.join().is_ok());
        assert!(second.join().is_ok());

        assert_eq!(remote.issuance_key_snapshot()?.0, second_key);
        Ok(())
    }
}
