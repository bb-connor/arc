//! Adjacent registries use the same lock-owned persistence boundary as status
//! registries. Busy and refused operations never replace the current file.

use super::test_fixtures::passport_issued_at;
use super::*;
use crate::passport_verifier::test_fixtures::fixture_issuer_keys;
use chio_core::Keypair;
use chio_test_support::prelude::*;
use std::sync::{Arc, Barrier};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const ISSUED_AT: u64 = 1_730_000_000;

fn policy_signer() -> Keypair {
    Keypair::from_seed(&[81; 32])
}

/// The pinned Subject signer every stored policy here is accepted under.
fn pins() -> chio_core::crypto::DisjointRoleKeys {
    chio_core::crypto::DisjointRoleKeys::from_pins([(
        AuthorityRole::Subject,
        policy_signer().public_key(),
    )])
    .test_unwrap()
}

fn signed_policy(id: &str) -> Result<SignedPassportVerifierPolicy, CliError> {
    Ok(chio_credentials::create_signed_passport_verifier_policy(
        &chio_core::crypto::RoleSigner::new(AuthorityRole::Subject, Arc::new(policy_signer())),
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
        registry.upsert(signed_policy("removed")?, &pins())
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
            .upsert(signed_policy("unrelated")?, &pins())),
        Err(RegistryTransactionError::Registry(
            RegistryUpdateError::Busy
        ))
    ));
    assert_eq!(fs::read(&path)?, before);
    attempted.wait();
    assert!(deleter.join().map_err(|_| "policy deleter panicked")??);
    VerifierPolicyRegistry::update(&path, |registry| {
        registry.upsert(signed_policy("unrelated")?, &pins())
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
        registry.issue_offer(
            &metadata,
            passport,
            None,
            3_600,
            ISSUED_AT,
            &fixture_issuer_keys(),
        )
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
                let response = registry.redeem_pre_authorized_code(
                    &metadata,
                    &request,
                    ISSUED_AT,
                    300,
                    &fixture_issuer_keys(),
                )?;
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
            registry.issue_offer(
                &metadata,
                fresh.clone(),
                None,
                3_600,
                ISSUED_AT,
                &fixture_issuer_keys(),
            )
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
            registry.redeem_pre_authorized_code(
                &metadata,
                &request,
                ISSUED_AT,
                300,
                &fixture_issuer_keys(),
            )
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
        registry.upsert(signed_policy("kept")?, &pins())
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
        registry.upsert(signed_policy("next")?, &pins())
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
