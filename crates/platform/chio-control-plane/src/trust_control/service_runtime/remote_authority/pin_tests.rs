use super::*;
use chio_core::crypto::PUBLIC_KEY_LEN;
use chio_kernel::authority::lifecycle::AuthorityKeyLifecycle;
use chio_kernel::{AuthoritySnapshot, AuthorityTrustedKeySnapshot};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn status(head: &PublicKey, trusted: &[PublicKey]) -> TrustAuthorityStatus {
    TrustAuthorityStatus {
        configured: true,
        backend: None,
        public_key: Some(head.to_text()),
        generation: None,
        rotated_at: None,
        issuer_state: None,
        applies_to_future_sessions_only: false,
        trusted_public_keys: trusted.iter().map(PublicKey::to_text).collect(),
    }
}

#[test]
fn enrollment_requires_bounded_unique_operator_keys_including_the_head() -> TestResult {
    let head = PublicKey::from_bytes(&[1; PUBLIC_KEY_LEN])?;
    let other = PublicKey::from_bytes(&[2; PUBLIC_KEY_LEN])?;
    let trusted = std::slice::from_ref(&head);
    assert!(CapabilityPins::new(None, trusted).is_err());
    assert!(CapabilityPins::new(Some(&head), &[]).is_err());
    assert!(CapabilityPins::new(Some(&other), trusted).is_err());
    assert!(check_key_count(MAX_AUTHORITY_KEYS).is_ok());
    assert!(check_key_count(MAX_AUTHORITY_KEYS + 1).is_err());
    let repeated = [head.clone(), head.clone()];
    assert!(CapabilityPins::new(Some(&head), &repeated).is_err());
    assert!(AuthorityKeyCache::from_status(&status(&head, &repeated)).is_err());
    let pins = CapabilityPins::new(Some(&head), trusted)?;
    assert!(pins
        .keys
        .resolve(AuthorityRole::Receipt, &head.id())
        .is_none());
    assert!(pins.resolve(&other).is_none());
    Ok(())
}

#[test]
fn a_service_cannot_promote_a_retained_key_or_enroll_a_replacement() -> TestResult {
    let head = PublicKey::from_bytes(&[3; PUBLIC_KEY_LEN])?;
    let old = PublicKey::from_bytes(&[4; PUBLIC_KEY_LEN])?;
    let replacement = PublicKey::from_bytes(&[5; PUBLIC_KEY_LEN])?;
    let mut trusted = [head.clone(), old.clone()];
    trusted.sort_by_cached_key(PublicKey::to_text);
    let pins = CapabilityPins::new(Some(&head), &trusted)?;
    let cache = AuthorityKeyCache::from_status(&rotation_status(&head, &old))?;
    pins.validate(&cache, 29)?;
    assert!(same_key(&pins.signing_key(head.id())?, &head));
    assert!(matches!(
        pins.signing_key(old.id()),
        Err(KernelError::UntrustedIssuer)
    ));
    assert!(matches!(
        pins.signing_key(replacement.id()),
        Err(KernelError::UntrustedIssuer)
    ));
    let promoted = AuthorityKeyCache::from_status(&rotation_status(&old, &head))?;
    assert!(pins.validate(&promoted, 29).is_err());
    let substituted = AuthorityKeyCache::from_status(&rotation_status(&head, &replacement))?;
    assert!(pins.validate(&substituted, 29).is_err());
    // Removing lifecycle metadata cannot make a multi-key status trustworthy.
    let no_history = AuthorityKeyCache::from_status(&status(&head, &trusted))?;
    assert!(pins.validate(&no_history, 29).is_err());
    let head_only = std::slice::from_ref(&head);
    let unversioned = AuthorityKeyCache::from_status(&status(&head, head_only))?;
    assert!(pins.validate(&unversioned, 29).is_err());
    CapabilityPins::new(Some(&head), head_only)?.validate(&unversioned, 29)?;
    assert!(unversioned.permits(&head, Some(11), 12));
    assert!(!unversioned.permits(&old, Some(11), 12));
    Ok(())
}

fn rotation_status(head: &PublicKey, old: &PublicKey) -> TrustAuthorityStatus {
    let mut status = status(head, &[old.clone(), head.clone()]);
    status.generation = Some(2);
    status.rotated_at = Some(20);
    status.issuer_state = Some(AuthoritySnapshot {
        key_id: head.id(),
        generation: 2,
        rotated_at: 20,
        trusted_keys: vec![
            AuthorityTrustedKeySnapshot {
                key_id: old.id(),
                generation: 1,
                activated_at: 10,
                lifecycle: AuthorityKeyLifecycle::VerificationOnly {
                    issue_until: 20,
                    verify_until: 30,
                },
            },
            AuthorityTrustedKeySnapshot {
                key_id: head.id(),
                generation: 2,
                activated_at: 20,
                lifecycle: AuthorityKeyLifecycle::Active,
            },
        ],
    });
    status
}

#[test]
fn historical_verification_observes_activation_rotation_and_exclusive_retirement() -> TestResult {
    let head = PublicKey::from_bytes(&[6; PUBLIC_KEY_LEN])?;
    let old = PublicKey::from_bytes(&[7; PUBLIC_KEY_LEN])?;
    let mut trusted = [head.clone(), old.clone()];
    trusted.sort_by_cached_key(PublicKey::to_text);
    let pins = CapabilityPins::new(Some(&head), &trusted)?;
    let mut status = rotation_status(&head, &old);
    let cache = AuthorityKeyCache::from_status(&status)?;
    assert!(pins.validate(&cache, 19).is_err());
    pins.validate(&cache, 20)?;
    pins.validate(&cache, 29)?;
    assert!(pins.validate(&cache, 30).is_err());
    let retained = pins.resolve(&old).ok_or(KernelError::UntrustedIssuer)?;
    assert!(cache.permits(&retained, Some(10), 29));
    assert!(cache.permits(&retained, Some(20), 29));
    assert!(!cache.permits(&retained, Some(9), 29));
    assert!(!cache.permits(&retained, Some(21), 29));
    assert!(!cache.permits(&retained, Some(20), 30));
    assert!(!cache.permits(&head, Some(19), 29));
    assert!(!cache.permits(&head, Some(30), 29));
    assert!(cache.permits(&head, Some(20), 30));
    status.trusted_public_keys = vec![head.to_text()];
    let expired = AuthorityKeyCache::from_status(&status)?;
    assert!(pins.validate(&expired, 29).is_err());
    pins.validate(&expired, 30)?;
    expired.ensure_not_older_than(&cache)?;
    assert!(cache.ensure_not_older_than(&expired).is_err());
    assert!(!expired.permits(&retained, Some(20), 30));
    status.issuer_state = None;
    status.generation = Some(3);
    status.rotated_at = Some(31);
    let downgrade = AuthorityKeyCache::from_status(&status)?;
    assert!(downgrade.ensure_not_older_than(&cache).is_err());
    assert!(pins.validate(&downgrade, 31).is_err());
    Ok(())
}

#[test]
fn unadvertised_history_still_requires_exact_enrollment() -> TestResult {
    let head = PublicKey::from_bytes(&[9; PUBLIC_KEY_LEN])?;
    let old = PublicKey::from_bytes(&[10; PUBLIC_KEY_LEN])?;
    let foreign = PublicKey::from_bytes(&[11; PUBLIC_KEY_LEN])?;
    let trusted = [head.clone(), old.clone()];
    let pins = CapabilityPins::new(Some(&head), &trusted)?;
    let mut status = rotation_status(&head, &old);
    status.trusted_public_keys = vec![head.to_text()];
    let expired = AuthorityKeyCache::from_status(&status)?;
    pins.validate(&expired, 30)?;
    let superset = [head.clone(), old.clone(), foreign.clone()];
    assert!(CapabilityPins::new(Some(&head), &superset)?
        .validate(&expired, 30)
        .is_err());
    let mut switched = rotation_status(&head, &foreign);
    switched.trusted_public_keys = vec![head.to_text()];
    assert!(pins
        .validate(&AuthorityKeyCache::from_status(&switched)?, 30)
        .is_err());
    for lifecycle in [
        AuthorityKeyLifecycle::Retired { at: 20 },
        AuthorityKeyLifecycle::Revoked { at: 20 },
    ] {
        let mut retired = rotation_status(&head, &old);
        retired
            .issuer_state
            .as_mut()
            .ok_or("missing state")?
            .trusted_keys[0]
            .lifecycle = lifecycle;
        assert!(pins
            .validate(&AuthorityKeyCache::from_status(&retired)?, 21)
            .is_err());
        retired.trusted_public_keys = vec![head.to_text()];
        let cache = AuthorityKeyCache::from_status(&retired)?;
        pins.validate(&cache, 21)?;
        assert!(!cache.permits(&old, Some(15), 21));
    }
    Ok(())
}

#[test]
fn advancing_generation_cannot_reactivate_or_extend_a_historical_key() -> TestResult {
    let head = PublicKey::from_bytes(&[14; PUBLIC_KEY_LEN])?;
    let old = PublicKey::from_bytes(&[15; PUBLIC_KEY_LEN])?;
    let active = AuthorityKeyCache::from_status(&rotation_status(&head, &old))?;
    let later = |generation: u64,
                 lifecycle: AuthorityKeyLifecycle,
                 publish_old: bool|
     -> Result<AuthorityKeyCache, Box<dyn std::error::Error>> {
        let mut status = rotation_status(&head, &old);
        if !publish_old {
            status.trusted_public_keys = vec![head.to_text()];
        }
        status.generation = Some(generation);
        status.rotated_at = Some(generation + 18);
        let state = status.issuer_state.as_mut().ok_or("missing state")?;
        state.generation = generation;
        state.rotated_at = generation + 18;
        state.trusted_keys[0].lifecycle = lifecycle;
        Ok(AuthorityKeyCache::from_status(&status)?)
    };
    let retired = later(3, AuthorityKeyLifecycle::Retired { at: 21 }, false)?;
    retired.ensure_not_older_than(&active)?;
    let revoked = later(4, AuthorityKeyLifecycle::Revoked { at: 22 }, false)?;
    revoked.ensure_not_older_than(&retired)?;
    let extended = later(
        5,
        AuthorityKeyLifecycle::VerificationOnly {
            issue_until: 20,
            verify_until: 31,
        },
        true,
    )?;
    assert!(extended.ensure_not_older_than(&active).is_err());
    assert!(extended.ensure_not_older_than(&retired).is_err());
    assert!(extended.ensure_not_older_than(&revoked).is_err());
    Ok(())
}

#[test]
fn malformed_history_and_id_only_status_are_refused() -> TestResult {
    let head = PublicKey::from_bytes(&[12; PUBLIC_KEY_LEN])?;
    let old = PublicKey::from_bytes(&[13; PUBLIC_KEY_LEN])?;
    let mut status = rotation_status(&head, &old);
    status.public_key = Some(head.id().to_hex());
    assert!(AuthorityKeyCache::from_status(&status).is_err());
    status.public_key = Some(head.to_text());
    status.trusted_public_keys = vec![old.id().to_hex(), head.to_text()];
    assert!(AuthorityKeyCache::from_status(&status).is_err());
    let mut missing = rotation_status(&head, &old);
    missing.trusted_public_keys = vec![old.to_text()];
    assert!(AuthorityKeyCache::from_status(&missing).is_err());
    let mut invalid = rotation_status(&head, &old);
    invalid
        .issuer_state
        .as_mut()
        .ok_or("missing state")?
        .trusted_keys[0]
        .lifecycle = AuthorityKeyLifecycle::VerificationOnly {
        issue_until: 20,
        verify_until: 19,
    };
    assert!(AuthorityKeyCache::from_status(&invalid).is_err());
    Ok(())
}

#[test]
fn rejected_or_superseded_issuance_cannot_publish_a_status_refresh() -> TestResult {
    let head = PublicKey::from_bytes(&[8; PUBLIC_KEY_LEN])?;
    let mut status = status(&head, std::slice::from_ref(&head));
    status.generation = Some(1);
    status.rotated_at = Some(10);
    let mut installed = AuthorityKeyCache::from_status(&status)?;
    let initial = installed.refreshed_at;
    status.generation = Some(2);
    status.rotated_at = Some(20);
    let observed = UnixMillis::from_secs(25)?;
    let pending = || -> Result<IssuanceStatus, CliError> {
        Ok(IssuanceStatus {
            observed,
            candidate: Some(AuthorityKeyCache::from_status(&status)?),
        })
    };
    let failed =
        pending()?.verify_and_install(&mut installed, |_, _| Err(KernelError::InvalidSignature));
    assert!(matches!(failed, Err(KernelError::InvalidSignature)));
    assert_eq!(installed.generation, Some(1));
    assert_eq!(installed.refreshed_at, initial);
    pending()?.verify_and_install(&mut installed, |selected, floor| {
        assert_eq!(selected.generation, Some(2));
        assert_eq!(floor, observed);
        Ok(())
    })?;
    assert_eq!(installed.generation, Some(2));
    let superseded = pending()?;
    installed.generation = Some(3);
    installed.rotated_at = Some(30);
    let mut reached_verifier = false;
    let result = superseded.verify_and_install(&mut installed, |_, _| {
        reached_verifier = true;
        Ok(())
    });
    assert!(result.is_err());
    assert!(!reached_verifier);
    assert_eq!(installed.generation, Some(3));
    let superseded = pending()?;
    installed.generation = Some(2);
    installed.rotated_at = Some(20);
    installed.refreshed_at = Instant::now() + std::time::Duration::from_secs(1);
    assert!(superseded.selected(&installed).is_err());
    Ok(())
}
