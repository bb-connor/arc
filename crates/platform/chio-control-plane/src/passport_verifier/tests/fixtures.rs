//! Signed passports for registry tests.

use super::*;
use chio_core::Keypair;
use chio_test_support::prelude::*;
use chio_credentials::{
    build_agent_passport, issue_reputation_credential, AttestationWindow, ChioCredentialEvidence,
};

pub(crate) type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

const ISSUER_SEED: u8 = 71;

/// Every reputation issuer seed the registry and service fixtures sign
/// passports with.
pub(crate) const FIXTURE_ISSUER_SEEDS: [u8; 4] = [4, 5, ISSUER_SEED, 94];

/// The reputation-credential signer for a fixture issuer `seed`, under the
/// role registered for the reputation credential schema.
pub(crate) fn reputation_issuer(seed: u8) -> chio_core::crypto::RoleSigner {
    let role = chio_core::crypto::registered_wrapper_schema_role(
        chio_credentials::REPUTATION_CREDENTIAL_SCHEMA,
    )
    .test_expect("reputation credential schema has a registered role");
    chio_core::crypto::RoleSigner::new(role, std::sync::Arc::new(Keypair::from_seed(&[seed; 32])))
}

/// The Capability pins a fixture passport verifies under: one key per
/// fixture issuer seed.
pub(crate) fn fixture_issuer_keys() -> chio_core::crypto::DisjointRoleKeys {
    chio_core::crypto::DisjointRoleKeys::from_pins(FIXTURE_ISSUER_SEEDS.iter().map(|seed| {
        (
            chio_core::crypto::AuthorityRole::Capability,
            Keypair::from_seed(&[*seed; 32]).public_key(),
        )
    }))
    .test_unwrap()
}

/// A passport for the subject derived from `subject_seed`, carrying one
/// reputation credential from a fixed issuer, valid for two hours from
/// `issued_at`.
pub(crate) fn passport_issued_at(subject_seed: u8, issued_at: u64) -> Fallible<AgentPassport> {
    passport_from_issuers(subject_seed, &[ISSUER_SEED], issued_at)
}

/// A passport for the subject derived from `subject_seed`, carrying one
/// reputation credential from each issuer seed, valid for two hours from
/// `issued_at`.
pub(crate) fn passport_from_issuers(
    subject_seed: u8,
    issuer_seeds: &[u8],
    issued_at: u64,
) -> Fallible<AgentPassport> {
    let subject = Keypair::from_seed(&[subject_seed; 32]);
    let mut credentials = Vec::with_capacity(issuer_seeds.len());
    for issuer_seed in issuer_seeds {
        let scorecard = chio_reputation::compute_local_scorecard(
            &subject.public_key().id().to_hex(),
            issued_at,
            &chio_reputation::LocalReputationCorpus::default(),
            &chio_reputation::ReputationConfig::default(),
        );
        credentials.push(issue_reputation_credential(
            &reputation_issuer(*issuer_seed),
            scorecard,
            ChioCredentialEvidence {
                query: AttestationWindow {
                    since: None,
                    until: issued_at,
                },
                receipt_count: 0,
                receipt_ids: Vec::new(),
                checkpoint_roots: Vec::new(),
                receipt_log_urls: Vec::new(),
                lineage_records: 0,
                uncheckpointed_receipts: 0,
                runtime_attestation: None,
            },
            issued_at,
            issued_at + 7_200,
        )?);
    }
    let subject_did = credentials
        .first()
        .map(|credential| credential.unsigned.credential_subject.id.clone())
        .ok_or("a passport carries at least one credential")?;
    Ok(build_agent_passport(&subject_did, credentials)?)
}
