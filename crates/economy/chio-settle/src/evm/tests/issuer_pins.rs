//! Issuer allowlists and role enrollment are independent requirements for F8.

use super::*;
use chio_core::credit::TrustedCapitalAuthority;
use chio_core::crypto::{KeyId, PublicKey, RoleKeyResolver};

const BENEFICIARY: &str = "0x1000000000000000000000000000000000000002";

struct ObservedKeys {
    pins: DisjointRoleKeys,
    calls: Mutex<Vec<(AuthorityRole, KeyId)>>,
}

impl ObservedKeys {
    fn new(pins: DisjointRoleKeys) -> Self {
        Self {
            pins,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn assert_lookups(&self, expected: &[(AuthorityRole, KeyId)]) {
        let calls = self.calls.lock().test_expect("read issuer lookups");
        assert_eq!(calls.as_slice(), expected);
    }
}

impl RoleKeyResolver for ObservedKeys {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        self.calls
            .lock()
            .test_expect("record issuer lookup")
            .push((role, *id));
        self.pins.resolve(role, id)
    }
}

fn valid_instruction(config: &SettlementChainConfig) -> SignedCapitalExecutionInstruction {
    config.validate().test_expect("independent issuance policy");
    let instruction = sample_capital_instruction(config, BENEFICIARY, "issuer-check", 150);
    let keys = ObservedKeys::new(issuer_keys());
    let verified = ensure_instruction_ready(
        config,
        &instruction,
        BENEFICIARY,
        &keys,
        &capital_authority(),
    )
    .test_expect("configured issuer and independently enrolled principals");
    assert_eq!(*verified.signer(), instruction_keypair().public_key().id());
    keys.assert_lookups(&[(AuthorityRole::Capability, instruction.signer)]);
    instruction
}

fn valid_bond_request() -> BondLockRequest {
    let bond = sample_credit_bond("bond-issuer-check", "facility-issuer-check", 400, 250);
    let verified = bond
        .clone()
        .verify(&issuer_keys())
        .test_expect("valid signature under the enrolled attestation issuer");
    assert_eq!(*verified.signer(), bond_keypair().public_key().id());
    BondLockRequest {
        principal_address: BENEFICIARY.to_string(),
        bond,
    }
}

fn assert_unresolved(error: SettlementError, role: AuthorityRole) {
    let expected = chio_core::Error::UnresolvedSigner { role }.to_string();
    assert!(matches!(error, SettlementError::Verification(message) if message == expected));
}

#[test]
fn capital_instruction_signed_by_unconfigured_issuer_is_refused() {
    let mut config = sample_config();
    let instruction = valid_instruction(&config);
    config.trusted_capital_issuers = [Keypair::from_seed(&[41; 32]).public_key().id()].into();
    config
        .validate()
        .test_expect("different nonempty issuer set");
    let keys = ObservedKeys::new(issuer_keys());
    let error = ensure_instruction_ready(
        &config,
        &instruction,
        BENEFICIARY,
        &keys,
        &capital_authority(),
    )
    .test_expect_err("a globally enrolled signer is not a chain issuer");
    assert!(matches!(
        error,
        SettlementError::Verification(message)
            if message == "capital instruction issuer is not trusted for this chain"
    ));
    keys.assert_lookups(&[]);
}

#[test]
fn capital_instruction_under_wrong_role_is_refused() {
    let config = sample_config();
    let instruction = valid_instruction(&config);
    let keys = ObservedKeys::new(
        DisjointRoleKeys::from_pins([(AuthorityRole::Subject, instruction_keypair().public_key())])
            .test_expect("the issuer is enrolled only as a Subject"),
    );
    let error = ensure_instruction_ready(
        &config,
        &instruction,
        BENEFICIARY,
        &keys,
        &capital_authority(),
    )
    .test_expect_err("Subject enrollment cannot authorize a capital instruction");
    assert_unresolved(error, AuthorityRole::Capability);
    keys.assert_lookups(&[(AuthorityRole::Capability, instruction.signer)]);
}

#[test]
fn capital_instruction_signed_under_trust_service_attestation_is_refused() {
    let config = sample_config();
    let instruction = valid_instruction(&config);
    let role = AuthorityRole::TrustServiceAttestation;
    // Custody refuses the wrong schema. Independently verify that moving the
    // public key to that role also invalidates a genuine existing signature.
    assert!(matches!(
        SignedCapitalExecutionInstruction::sign(
            instruction.body.clone(),
            &role_signer(role, instruction_keypair()),
        ),
        Err(chio_core::Error::RoleRefusedSchema { role: refused }) if refused == role
    ));
    let keys = ObservedKeys::new(
        DisjointRoleKeys::from_pins([(role, instruction_keypair().public_key())])
            .test_expect("attestation-only issuer policy"),
    );
    let error = ensure_instruction_ready(
        &config,
        &instruction,
        BENEFICIARY,
        &keys,
        &capital_authority(),
    )
    .test_expect_err("attestation cannot authorize capital");
    assert_unresolved(error, AuthorityRole::Capability);
    keys.assert_lookups(&[(AuthorityRole::Capability, instruction.signer)]);
}

#[tokio::test]
async fn credit_bond_with_embedded_key_only_is_refused() {
    let config = sample_config();
    let request = valid_bond_request();
    let mut wire = serde_json::to_value(&request.bond).test_expect("serialize signed bond");
    let decoded: SignedCreditBond =
        serde_json::from_value(wire.clone()).test_expect("current envelope decodes");
    assert_eq!(decoded, request.bond);
    wire.as_object_mut()
        .test_expect("bond envelope object")
        .insert("signerKey".to_string(), json!(bond_keypair().public_key()));
    assert!(serde_json::from_value::<SignedCreditBond>(wire.clone()).is_err());
    wire.as_object_mut()
        .test_expect("bond envelope object")
        .remove("signer")
        .test_expect("replace the signer ID with only the legacy key");
    assert!(serde_json::from_value::<SignedCreditBond>(wire).is_err());

    // The envelope's signer ID and its presence in chain config do not
    // supply the missing independently enrolled attestation key.
    let keys =
        ObservedKeys::new(DisjointRoleKeys::from_pins([]).test_expect("no role enrollments"));
    let error = prepare_bond_lock(
        &config,
        &request,
        &sample_binding_for_config(&config),
        &keys,
        &bond_offer_for(&ReleaseKeys::new(0x41), &config, &request),
    )
    .await
    .test_expect_err("an issuer ID alone cannot authenticate a credit bond");
    assert_unresolved(error, AuthorityRole::TrustServiceAttestation);
    keys.assert_lookups(&[(AuthorityRole::TrustServiceAttestation, request.bond.signer)]);
}

#[tokio::test]
async fn credit_bond_signed_under_capability_is_refused() {
    let config = sample_config();
    let request = valid_bond_request();
    assert!(matches!(
        SignedCreditBond::sign(
            request.bond.body.clone(),
            &role_signer(AuthorityRole::Capability, bond_keypair()),
        ),
        Err(chio_core::Error::RoleRefusedSchema {
            role: AuthorityRole::Capability
        })
    ));
    let keys = ObservedKeys::new(
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, bond_keypair().public_key())])
            .test_expect("capability-only issuer policy"),
    );
    let error = prepare_bond_lock(
        &config,
        &request,
        &sample_binding_for_config(&config),
        &keys,
        &bond_offer_for(&ReleaseKeys::new(0x41), &config, &request),
    )
    .await
    .test_expect_err("Capability cannot authorize a credit bond");
    assert_unresolved(error, AuthorityRole::TrustServiceAttestation);
    keys.assert_lookups(&[(AuthorityRole::TrustServiceAttestation, request.bond.signer)]);
}

#[tokio::test]
async fn credit_bond_signed_by_unconfigured_issuer_is_refused() {
    let mut config = sample_config();
    let request = valid_bond_request();
    config.trusted_bond_issuers = [Keypair::from_seed(&[43; 32]).public_key().id()].into();
    config
        .validate()
        .test_expect("different nonempty issuer set");
    let keys = ObservedKeys::new(issuer_keys());
    let error = prepare_bond_lock(
        &config,
        &request,
        &sample_binding_for_config(&config),
        &keys,
        &bond_offer_for(&ReleaseKeys::new(0x41), &config, &request),
    )
    .await
    .test_expect_err("chain authorization precedes bond signature verification");
    assert!(matches!(
        error,
        SettlementError::Verification(message)
            if message == "credit bond issuer is not trusted for this chain"
    ));
    keys.assert_lookups(&[]);
}

#[test]
fn capital_instruction_requires_independent_principal_enrollment() {
    let config = sample_config();
    let instruction = valid_instruction(&config);
    let incomplete = TrustedCapitalAuthority::new(vec![treasury_keypair().public_key()])
        .test_expect("no custodian pin");
    let expected = incomplete
        .verify_chain(&instruction.body.authority_chain)
        .test_expect_err("custodian must not inherit trust from the issuer");
    assert!(matches!(
        &expected,
        chio_core::credit::CapitalAuthorityTrustError::UntrustedSigner { principal_id }
            if principal_id == &custodian_keypair().public_key().id().to_hex()
    ));
    let error = ensure_instruction_ready(
        &config,
        &instruction,
        BENEFICIARY,
        &issuer_keys(),
        &incomplete,
    )
    .test_expect_err("a genuine outer signature cannot replace a principal pin");
    assert!(matches!(
        error,
        SettlementError::Verification(message) if message == expected.to_string()
    ));

    let overlapping = TrustedCapitalAuthority::new(vec![
        treasury_keypair().public_key(),
        custodian_keypair().public_key(),
        instruction_keypair().public_key(),
    ])
    .test_expect("distinct principal IDs");
    let keys = ObservedKeys::new(issuer_keys());
    let error = ensure_instruction_ready(&config, &instruction, BENEFICIARY, &keys, &overlapping)
        .test_expect_err("capital issuer must not double as a principal");
    assert!(matches!(
        error,
        SettlementError::Verification(message)
            if message == "capital instruction issuer must be distinct from capital authority principals"
    ));
    keys.assert_lookups(&[]);
}
