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
    let cache = AuthorityKeyCache::from_status(&status(&head, &trusted))?;
    pins.validate(&cache)?;
    assert!(same_key(&pins.signing_key(head.id())?, &head));
    assert!(matches!(
        pins.signing_key(old.id()),
        Err(KernelError::UntrustedIssuer)
    ));
    assert!(matches!(
        pins.signing_key(replacement.id()),
        Err(KernelError::UntrustedIssuer)
    ));
    assert!(pins
        .validate(&AuthorityKeyCache::from_status(&status(&old, &trusted))?)
        .is_err());
    let substituted = [head.clone(), replacement];
    assert!(pins
        .validate(&AuthorityKeyCache::from_status(&status(
            &head,
            &substituted
        ))?)
        .is_err());
    // A backend without lifecycle metadata admits only the current pin.
    assert!(cache.permits(&head, Some(11), 12));
    assert!(!cache.permits(&old, Some(11), 12));
    Ok(())
}

#[test]
fn historical_verification_observes_activation_rotation_and_exclusive_retirement() -> TestResult {
    let head = PublicKey::from_bytes(&[6; PUBLIC_KEY_LEN])?;
    let old = PublicKey::from_bytes(&[7; PUBLIC_KEY_LEN])?;
    let mut trusted = [head.clone(), old.clone()];
    trusted.sort_by_cached_key(PublicKey::to_text);
    let pins = CapabilityPins::new(Some(&head), &trusted)?;
    let mut status = status(&head, &trusted);
    status.generation = Some(2);
    status.rotated_at = Some(20);
    status.issuer_state = Some(AuthoritySnapshot {
        public_key_hex: head.to_text(),
        generation: 2,
        rotated_at: 20,
        trusted_keys: vec![
            AuthorityTrustedKeySnapshot {
                public_key_hex: old.to_text(),
                generation: 1,
                activated_at: 10,
                lifecycle: AuthorityKeyLifecycle::VerificationOnly {
                    issue_until: 20,
                    verify_until: 30,
                },
            },
            AuthorityTrustedKeySnapshot {
                public_key_hex: head.to_text(),
                generation: 2,
                activated_at: 20,
                lifecycle: AuthorityKeyLifecycle::Active,
            },
        ],
    });
    let cache = AuthorityKeyCache::from_status(&status)?;
    pins.validate(&cache)?;
    let retained = pins.resolve(&old).ok_or(KernelError::UntrustedIssuer)?;
    assert!(cache.permits(&retained, Some(10), 29));
    assert!(cache.permits(&retained, Some(20), 29));
    assert!(!cache.permits(&retained, Some(9), 29));
    assert!(!cache.permits(&retained, Some(21), 29));
    assert!(!cache.permits(&retained, Some(20), 30));
    assert!(!cache.permits(&head, Some(19), 29));
    assert!(!cache.permits(&head, Some(30), 29));
    assert!(cache.permits(&head, Some(20), 30));
    status.issuer_state = None;
    status.generation = Some(3);
    status.rotated_at = Some(31);
    let downgrade = AuthorityKeyCache::from_status(&status)?;
    assert!(downgrade.ensure_not_older_than(&cache).is_err());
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
