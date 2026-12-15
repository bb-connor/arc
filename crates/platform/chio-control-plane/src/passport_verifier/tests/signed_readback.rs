use super::*;
use chio_core::Keypair;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn signed_policy_registry_rejects_exact_record_under_wrong_key() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("policies.json");
    let key = chio_core::Keypair::from_seed(&[41; 32]);
    let document = chio_credentials::create_signed_passport_verifier_policy(
        &chio_core::crypto::RoleSigner::new(AuthorityRole::Subject, std::sync::Arc::new(key)),
        "owned-policy",
        "verifier",
        1,
        100,
        chio_credentials::PassportVerifierPolicy::default(),
    )?;
    let mut registry = VerifierPolicyRegistry::default();
    registry
        .policies
        .insert(document.body.policy_id.clone(), document.clone());
    registry.save(&path)?;
    assert_eq!(
        VerifierPolicyRegistry::load(&path)?.get("owned-policy"),
        Some(&document)
    );
    registry.policies.clear();
    registry.policies.insert("foreign-policy".into(), document);
    registry.save(&path)?;
    assert!(matches!(
        VerifierPolicyRegistry::load(&path),
        Err(CliError::RecordBinding("policy_id"))
    ));
    Ok(())
}

#[test]
fn a_registry_policy_is_stored_and_applied_only_under_a_pinned_subject_signer() -> TestResult {
    let signer = chio_core::Keypair::from_seed(&[41; 32]);
    let pin = |key: chio_core::crypto::PublicKey| {
        chio_core::crypto::DisjointRoleKeys::from_pins([(AuthorityRole::Subject, key)])
    };
    let pinned = pin(signer.public_key())?;
    let other = pin(chio_core::Keypair::from_seed(&[42; 32]).public_key())?;
    let document = chio_credentials::create_signed_passport_verifier_policy(
        &chio_core::crypto::RoleSigner::new(AuthorityRole::Subject, std::sync::Arc::new(signer)),
        "owned-policy",
        "verifier",
        1,
        100,
        chio_credentials::PassportVerifierPolicy::default(),
    )?;
    let mut registry = VerifierPolicyRegistry::default();
    let Err(refused) = registry.upsert(document.clone(), &other) else {
        return Err("a policy from an unpinned signer was stored".into());
    };
    assert!(refused
        .to_string()
        .contains("passport_verifier_policy_signer_untrusted: passport verifier policy signer"));
    assert!(registry.get("owned-policy").is_none());

    registry.upsert(document.clone(), &pinned)?;
    assert_eq!(
        registry.active_policy("owned-policy", 50, &pinned)?,
        &document
    );
    let Err(unapplied) = registry.active_policy("owned-policy", 50, &other) else {
        return Err("a stored policy applied under an unpinned signer".into());
    };
    assert!(unapplied
        .to_string()
        .contains("passport_verifier_policy_signer_untrusted"));
    Ok(())
}

#[test]
fn signed_registry_rejects_duplicate_map_entries_before_verification() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("policies.json");
    fs::write(
        &path,
        br#"{"version":"chio.passport-verifier-policies.v1","policies":{}}"#,
    )?;
    assert!(VerifierPolicyRegistry::load(&path)?.policies.is_empty());
    fs::write(&path, br#"{"version":"chio.passport-verifier-policies.v1","policies":{"shadow":{}},"policies":{}}"#)?;
    assert!(matches!(
        VerifierPolicyRegistry::load(&path),
        Err(CliError::SignedJson(
            chio_core::canonical::UntrustedJsonError::SignedInput(_)
        ))
    ));
    Ok(())
}

#[test]
fn stored_challenge_cannot_substitute_another_valid_identifier_after_reopen() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("challenges.sqlite");
    let challenge = chio_credentials::create_passport_presentation_challenge(
        "https://rp.example.com",
        "owned-nonce",
        1_710_000_010,
        1_710_000_310,
        chio_credentials::PassportPresentationOptions::default(),
        None,
    )?;
    let id = challenge_identifier(&challenge).into_owned();
    let store = PassportVerifierChallengeStore::open(&path)?;
    store.register(&challenge)?;
    assert_eq!(store.fetch_active(&id, 1_710_000_020)?, challenge);
    drop(store);
    let store = PassportVerifierChallengeStore::open(&path)?;
    assert_eq!(store.fetch_active(&id, 1_710_000_020)?, challenge);
    let foreign = chio_credentials::create_passport_presentation_challenge(
        "https://rp.example.com",
        "foreign-nonce",
        1_710_000_010,
        1_710_000_310,
        chio_credentials::PassportPresentationOptions::default(),
        None,
    )?;
    verify_passport_presentation_challenge(&foreign, 1_710_000_020)?;
    store.connection()?.execute(
        "UPDATE passport_verifier_challenges SET challenge_json = ?1 WHERE challenge_id = ?2",
        params![serde_json::to_string(&foreign)?, id],
    )?;
    assert!(matches!(
        store.fetch_active(&id, 1_710_000_020),
        Err(CliError::RecordBinding("challenge_id/expires_at"))
    ));
    Ok(())
}

#[test]
fn verifier_policy_signer_pins_load_once_as_subject_keys_and_refuse_bad_files() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let key = Keypair::from_seed(&[42; 32]).public_key();
    let write =
        |name: &str, keys: serde_json::Value| -> Result<std::path::PathBuf, std::io::Error> {
            let path = directory.path().join(name);
            std::fs::write(
                &path,
                serde_json::json!({ "signerPublicKeys": keys }).to_string(),
            )?;
            Ok(path)
        };

    assert!(load_trusted_passport_verifier_policy_keys(None)?.is_none());

    let pinned = write("pinned.json", serde_json::json!([key.to_text()]))?;
    let pins = load_trusted_passport_verifier_policy_keys(Some(&pinned))?
        .ok_or("a pinned file yields a pin set")?;
    assert_eq!(
        pins.resolve(AuthorityRole::Subject, &key.id()),
        Some(key.clone())
    );
    assert!(pins.resolve(AuthorityRole::Capability, &key.id()).is_none());

    // An empty list, hex text and a missing file each refuse to start.
    let empty = write("empty.json", serde_json::json!([]))?;
    assert!(load_trusted_passport_verifier_policy_keys(Some(&empty)).is_err());
    let hex = write("hex.json", serde_json::json!([hex::encode(key.as_bytes())]))?;
    assert!(load_trusted_passport_verifier_policy_keys(Some(&hex)).is_err());
    let missing = directory.path().join("missing.json");
    assert!(load_trusted_passport_verifier_policy_keys(Some(&missing)).is_err());
    Ok(())
}
