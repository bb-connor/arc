//! Adjacent registries use the same lock-owned persistence boundary as status
//! registries. Busy and refused operations never replace the current file.

use super::test_fixtures::passport_issued_at;
use super::*;
use std::sync::{Arc, Barrier};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const ISSUED_AT: u64 = 1_730_000_000;

fn signer() -> Keypair {
    Keypair::from_seed(&[81; 32])
}

fn trusted() -> TrustedPassportVerifierPolicyKeys {
    TrustedPassportVerifierPolicyKeys::new(vec![signer().public_key()])
}

fn signed_policy(id: &str) -> Result<SignedPassportVerifierPolicy, CliError> {
    signed_policy_by(&signer(), id)
}

fn signed_policy_by(keypair: &Keypair, id: &str) -> Result<SignedPassportVerifierPolicy, CliError> {
    Ok(chio_credentials::create_signed_passport_verifier_policy(
        keypair,
        id,
        "verifier",
        ISSUED_AT,
        ISSUED_AT + 3_600,
        chio_credentials::PassportVerifierPolicy::default(),
    )?)
}

#[test]
fn unrelated_policy_update_preserves_a_deletion_after_busy_retry_and_reopen() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("policies.json");
    VerifierPolicyRegistry::update(&path, |registry| {
        registry.upsert(signed_policy("removed")?, &trusted())
    })?;
    let inside = Arc::new(Barrier::new(2));
    let attempted = Arc::new(Barrier::new(2));
    let deleter = {
        let (path, inside, attempted) = (path.clone(), Arc::clone(&inside), Arc::clone(&attempted));
        std::thread::spawn(move || {
            VerifierPolicyRegistry::update(&path, |registry| {
                let deleted = registry.remove("removed");
                inside.wait();
                attempted.wait();
                Ok::<_, CliError>(deleted)
            })
            .map_err(|error| format!("{error:?}"))
        })
    };
    inside.wait();
    let before = fs::read(&path)?;
    assert!(matches!(
        VerifierPolicyRegistry::update(&path, |registry| registry
            .upsert(signed_policy("unrelated")?, &trusted())),
        Err(RegistryTransactionError::Registry(
            RegistryUpdateError::Busy
        ))
    ));
    assert_eq!(fs::read(&path)?, before);
    attempted.wait();
    assert!(deleter.join().map_err(|_| "policy deleter panicked")??);
    VerifierPolicyRegistry::update(&path, |registry| {
        registry.upsert(signed_policy("unrelated")?, &trusted())
    })?;
    let reopened = VerifierPolicyRegistry::load(&path)?;
    assert!(reopened.get("removed").is_none());
    assert_eq!(
        reopened.get("unrelated"),
        Some(&signed_policy("unrelated")?)
    );
    Ok(())
}

#[test]
fn unrelated_offer_update_preserves_consumption_after_busy_retry_and_reopen() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("offers.json");
    let metadata =
        chio_credentials::default_oid4vci_passport_issuer_metadata("https://issuer.example.test")?;
    let passport = passport_issued_at(122, ISSUED_AT)?;
    let offered = PassportIssuanceOfferRegistry::update_for_issuance(&path, |registry| {
        registry.issue_offer(&metadata, passport, None, 3_600, ISSUED_AT)
    })?;
    let request = Oid4vciTokenRequest {
        grant_type: chio_credentials::OID4VCI_PRE_AUTHORIZED_GRANT_TYPE.to_string(),
        pre_authorized_code: offered.offer.pre_authorized_code()?.to_string(),
    };
    let (inside, entered) = std::sync::mpsc::channel();
    let (attempted, released) = std::sync::mpsc::channel();
    let redeemer = {
        let (path, inside, attempted, metadata, request) = (
            path.clone(),
            inside,
            released,
            metadata.clone(),
            request.clone(),
        );
        std::thread::spawn(move || {
            PassportIssuanceOfferRegistry::update(&path, |registry| {
                let response =
                    registry.redeem_pre_authorized_code(&metadata, &request, ISSUED_AT, 300)?;
                inside
                    .send(())
                    .map_err(|error| CliError::cli_other_error(error.to_string()))?;
                attempted
                    .recv_timeout(std::time::Duration::from_secs(30))
                    .map_err(|error| CliError::cli_other_error(error.to_string()))?;
                Ok::<_, CliError>(response)
            })
            .map_err(|error| format!("{error:?}"))
        })
    };
    if let Err(error) = entered.recv_timeout(std::time::Duration::from_secs(30)) {
        let outcome = redeemer
            .join()
            .map_err(|_| "offer redeemer panicked before entering")?;
        return Err(format!(
            "offer redeemer never entered its held transaction ({error}): {outcome:?}"
        )
        .into());
    }
    let fresh = passport_issued_at(123, ISSUED_AT)?;
    let before = fs::read(&path)?;
    let create = || {
        PassportIssuanceOfferRegistry::update_for_issuance(&path, |registry| {
            registry.issue_offer(&metadata, fresh.clone(), None, 3_600, ISSUED_AT)
        })
    };
    assert!(matches!(
        create(),
        Err(RegistryTransactionError::Registry(
            RegistryUpdateError::Busy
        ))
    ));
    assert_eq!(fs::read(&path)?, before);
    attempted.send(())?;
    let token = redeemer.join().map_err(|_| "offer redeemer panicked")??;
    let unrelated = create()?;
    let reopened = PassportIssuanceOfferRegistry::load(&path)?;
    let consumed = reopened
        .offers
        .get(&offered.offer_id)
        .ok_or("consumed offer disappeared")?;
    assert_eq!(consumed.state, PassportIssuanceOfferState::TokenIssued);
    assert_eq!(
        consumed.access_token.as_deref(),
        Some(token.access_token.as_str())
    );
    assert!(reopened.offers.contains_key(&unrelated.offer_id));
    let before = fs::read(&path)?;
    assert!(matches!(
        PassportIssuanceOfferRegistry::update(&path, |registry| {
            registry.redeem_pre_authorized_code(&metadata, &request, ISSUED_AT, 300)
        }),
        Err(RegistryTransactionError::Refused(error))
            if error.to_string() == CliError::cli_other_error("pre-authorized code has already been redeemed").to_string()
    ));
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn a_typed_operation_refusal_does_not_commit_and_the_next_update_progresses() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("policies.json");
    VerifierPolicyRegistry::update(&path, |registry| {
        registry.upsert(signed_policy("kept")?, &trusted())
    })?;
    let before = fs::read(&path)?;
    let outcome = VerifierPolicyRegistry::update(&path, |registry| {
        registry.remove("kept");
        Err::<(), _>("operator refusal")
    });
    assert!(matches!(
        outcome,
        Err(RegistryTransactionError::Refused("operator refusal"))
    ));
    assert_eq!(fs::read(&path)?, before);
    VerifierPolicyRegistry::update(&path, |registry| {
        registry.upsert(signed_policy("next")?, &trusted())
    })?;
    let reopened = VerifierPolicyRegistry::load(&path)?;
    assert!(reopened.get("kept").is_some());
    assert!(reopened.get("next").is_some());
    Ok(())
}

#[test]
fn invalid_current_signed_policy_refuses_before_the_change_runs() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("policies.json");
    let mut invalid = VerifierPolicyRegistry::default();
    invalid
        .policies
        .insert("wrong-storage-key".to_string(), signed_policy("owned")?);
    fs::write(&path, serde_json::to_vec(&invalid)?)?;
    let before = fs::read(&path)?;
    let mut changed = false;
    let result = VerifierPolicyRegistry::update(&path, |_| {
        changed = true;
        Ok::<_, CliError>(())
    });
    assert!(matches!(
        result,
        Err(RegistryTransactionError::Registry(
            RegistryUpdateError::Load(CliError::RecordBinding("policy_id"))
        ))
    ));
    assert!(!changed);
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

fn assert_refused(error: &CliError, identifier: &str) {
    assert!(
        error.to_string().contains(identifier),
        "expected {identifier}, got: {error}"
    );
}

#[test]
fn upsert_accepts_trusted_signer() -> TestResult {
    let mut registry = VerifierPolicyRegistry::default();
    registry.upsert(signed_policy("trusted")?, &trusted())?;
    assert_eq!(registry.get("trusted"), Some(&signed_policy("trusted")?));
    Ok(())
}

#[test]
fn upsert_refuses_untrusted_signer() -> TestResult {
    let mut registry = VerifierPolicyRegistry::default();
    let document = signed_policy_by(&Keypair::from_seed(&[82; 32]), "untrusted")?;
    let error = registry
        .upsert(document, &trusted())
        .err()
        .ok_or("untrusted signer was stored")?;
    assert_refused(&error, "passport_verifier_policy_signer_untrusted");
    assert!(registry.policies.is_empty());
    Ok(())
}

#[test]
fn upsert_refuses_when_no_signer_is_trusted() -> TestResult {
    let mut registry = VerifierPolicyRegistry::default();
    let error = registry
        .upsert(
            signed_policy("unconfigured")?,
            &TrustedPassportVerifierPolicyKeys::default(),
        )
        .err()
        .ok_or("policy stored with no trusted signer")?;
    assert_refused(
        &error,
        "passport_verifier_policy_trusted_signers_unconfigured",
    );
    assert!(registry.policies.is_empty());
    Ok(())
}

#[test]
fn pin_is_checked_before_signature() -> TestResult {
    let mut document = signed_policy_by(&Keypair::from_seed(&[82; 32]), "tampered")?;
    document.body.verifier = "substituted-verifier".to_string();
    assert!(chio_credentials::verify_signed_passport_verifier_policy(&document).is_err());
    let error = verify_trusted_passport_verifier_policy(&document, &trusted())
        .err()
        .ok_or("tampered untrusted policy accepted")?;
    assert_refused(&error, "passport_verifier_policy_signer_untrusted");
    Ok(())
}

/// A registry file that holds a policy from `keypair`, written directly as
/// an operator could have before the signer pin existed.
fn registry_with_policy_by(
    keypair: &Keypair,
    id: &str,
) -> Result<VerifierPolicyRegistry, CliError> {
    let mut registry = VerifierPolicyRegistry::default();
    registry
        .policies
        .insert(id.to_string(), signed_policy_by(keypair, id)?);
    Ok(registry)
}

#[test]
fn active_policy_accepts_trusted_signer() -> TestResult {
    let registry = registry_with_policy_by(&signer(), "active")?;
    let document = registry.active_policy("active", ISSUED_AT + 1, &trusted())?;
    assert_eq!(document.body.policy_id, "active");
    Ok(())
}

#[test]
fn active_policy_refuses_untrusted_signer_already_in_registry() -> TestResult {
    let registry = registry_with_policy_by(&Keypair::from_seed(&[82; 32]), "active")?;
    let error = registry
        .active_policy("active", ISSUED_AT + 1, &trusted())
        .err()
        .ok_or("unpinned registry policy was applied")?;
    assert_refused(&error, "passport_verifier_policy_signer_untrusted");
    Ok(())
}

#[test]
fn active_policy_refuses_when_no_signer_is_trusted() -> TestResult {
    let registry = registry_with_policy_by(&signer(), "active")?;
    let error = registry
        .active_policy(
            "active",
            ISSUED_AT + 1,
            &TrustedPassportVerifierPolicyKeys::default(),
        )
        .err()
        .ok_or("registry policy applied with no trusted signer")?;
    assert_refused(
        &error,
        "passport_verifier_policy_trusted_signers_unconfigured",
    );
    Ok(())
}

#[test]
fn load_keeps_policies_from_unpinned_signer_readable() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("policies.json");
    let unpinned = Keypair::from_seed(&[83; 32]);
    registry_with_policy_by(&unpinned, "unpinned")?.save(&path)?;
    let loaded = VerifierPolicyRegistry::load(&path)?;
    assert_eq!(
        loaded.get("unpinned"),
        Some(&signed_policy_by(&unpinned, "unpinned")?)
    );
    let deleted = VerifierPolicyRegistry::update(&path, |registry| {
        Ok::<_, CliError>(registry.remove("unpinned"))
    })?;
    assert!(deleted);
    assert!(VerifierPolicyRegistry::load(&path)?.policies.is_empty());
    Ok(())
}
