use super::{advertised_key_ids, capability_generation, names_live_head, TrustAuthorityStatus};
use chio_core::crypto::{PublicKey, PUBLIC_KEY_LEN};
use std::num::NonZeroU64;

fn status(key: &PublicKey) -> TrustAuthorityStatus {
    TrustAuthorityStatus {
        configured: true,
        backend: Some("enterprise_keyring".into()),
        public_key: Some(key.to_text()),
        generation: Some(1),
        rotated_at: None,
        issuer_state: None,
        applies_to_future_sessions_only: true,
        trusted_public_keys: vec![key.to_text()],
    }
}

#[test]
fn live_head_requires_the_full_key_in_both_fields() -> chio_core::error::Result<()> {
    let head = PublicKey::from_bytes(&[17; PUBLIC_KEY_LEN])?;
    let old = PublicKey::from_bytes(&[18; PUBLIC_KEY_LEN])?;
    let mut view = status(&head);
    view.trusted_public_keys.push(old.to_text());
    assert!(names_live_head(&view, &head));
    assert!(!names_live_head(&view, &old));
    assert_eq!(advertised_key_ids(&view), vec![head.id(), old.id()]);

    view.public_key = Some(head.id().to_hex());
    assert!(!names_live_head(&view, &head));
    view.public_key = Some(head.to_text());
    view.trusted_public_keys = vec![old.to_text(), head.id().to_hex()];
    assert!(!names_live_head(&view, &head));
    assert!(advertised_key_ids(&view).is_empty());
    Ok(())
}

#[test]
fn only_configured_positive_generations_can_match() -> chio_core::error::Result<()> {
    let head = PublicKey::from_bytes(&[19; PUBLIC_KEY_LEN])?;
    let mut view = status(&head);
    assert_eq!(capability_generation(&view), Some(NonZeroU64::MIN));
    view.generation = Some(2);
    assert_eq!(capability_generation(&view), NonZeroU64::new(2));
    view.generation = Some(0);
    assert_eq!(capability_generation(&view), None);
    view.generation = None;
    view.backend = Some("seed_file".into());
    assert!(names_live_head(&view, &head));
    assert_eq!(capability_generation(&view), None);
    view.configured = false;
    view.generation = Some(1);
    assert_eq!(capability_generation(&view), None);
    Ok(())
}
