use super::*;
use crate::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner, Signer};
use crate::receipt::lineage::SignedExportPayload;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

// This policy is fixed before building any artifact. Distinct keys let a test
// withdraw one nested issuer without also withdrawing an ancestor in that role.
struct Authorities {
    exports: BTreeMap<&'static str, RoleSigner>,
    provider: RoleSigner,
    custodian: RoleSigner,
}

pub(super) fn new_signer(role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::generate()))
}

pub(super) fn public_key(signer: &RoleSigner) -> PublicKey {
    require_ok(signer.public_key(), "fixture authority public key")
}

fn authorities() -> &'static Authorities {
    static AUTHORITIES: OnceLock<Authorities> = OnceLock::new();
    AUTHORITIES.get_or_init(|| {
        let attested = [
            LIABILITY_PROVIDER_ARTIFACT_SCHEMA,
            LIABILITY_QUOTE_REQUEST_ARTIFACT_SCHEMA,
            LIABILITY_QUOTE_RESPONSE_ARTIFACT_SCHEMA,
            LIABILITY_PLACEMENT_ARTIFACT_SCHEMA,
            LIABILITY_BOUND_COVERAGE_ARTIFACT_SCHEMA,
            LIABILITY_CLAIM_PACKAGE_ARTIFACT_SCHEMA,
            LIABILITY_CLAIM_RESPONSE_ARTIFACT_SCHEMA,
            LIABILITY_CLAIM_DISPUTE_ARTIFACT_SCHEMA,
            LIABILITY_CLAIM_PAYOUT_RECEIPT_ARTIFACT_SCHEMA,
            LIABILITY_CLAIM_SETTLEMENT_RECEIPT_ARTIFACT_SCHEMA,
            credit::EXPOSURE_LEDGER_SCHEMA,
            credit::CREDIT_SCORECARD_SCHEMA,
            credit::CREDIT_PROVIDER_RISK_PACKAGE_SCHEMA,
            credit::CREDIT_FACILITY_ARTIFACT_SCHEMA,
            credit::CREDIT_BOND_ARTIFACT_SCHEMA,
            credit::CAPITAL_BOOK_REPORT_SCHEMA,
        ];
        let capabilities = [
            LIABILITY_PRICING_AUTHORITY_ARTIFACT_SCHEMA,
            LIABILITY_AUTO_BIND_DECISION_ARTIFACT_SCHEMA,
            LIABILITY_CLAIM_ADJUDICATION_ARTIFACT_SCHEMA,
            LIABILITY_CLAIM_PAYOUT_INSTRUCTION_ARTIFACT_SCHEMA,
            LIABILITY_CLAIM_SETTLEMENT_INSTRUCTION_ARTIFACT_SCHEMA,
            credit::CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA,
            credit::CREDIT_LOSS_LIFECYCLE_ARTIFACT_SCHEMA,
            underwriting::UNDERWRITING_DECISION_ARTIFACT_SCHEMA,
        ];
        let exports = attested
            .into_iter()
            .map(|schema| (schema, new_signer(AuthorityRole::TrustServiceAttestation)))
            .chain(
                capabilities
                    .into_iter()
                    .map(|schema| (schema, new_signer(AuthorityRole::Capability))),
            )
            .collect();
        Authorities {
            exports,
            provider: new_signer(AuthorityRole::Subject),
            custodian: new_signer(AuthorityRole::Subject),
        }
    })
}

pub(super) fn export_signer<T: SignedExportPayload>() -> &'static RoleSigner {
    require_some(
        authorities().exports.get(T::SCHEMA_ID),
        "no fixture signer for schema",
    )
}

pub(super) fn sign_export<T: SignedExportPayload + Clone>(body: T) -> SignedExportEnvelope<T> {
    require_ok(
        SignedExportEnvelope::sign(body, export_signer::<T>()),
        T::SCHEMA_ID,
    )
}

pub(super) fn pins() -> impl Iterator<Item = (AuthorityRole, PublicKey)> {
    let policy = authorities();
    policy
        .exports
        .values()
        .chain([&policy.provider, &policy.custodian])
        .map(|signer| (signer.role(), public_key(signer)))
}

pub(super) fn role_keys() -> &'static DisjointRoleKeys {
    static KEYS: OnceLock<DisjointRoleKeys> = OnceLock::new();
    KEYS.get_or_init(|| require_ok(DisjointRoleKeys::from_pins(pins()), "fixture role pins"))
}

pub(super) fn capital_authority() -> credit::TrustedCapitalAuthority {
    let policy = authorities();
    require_ok(
        credit::TrustedCapitalAuthority::new(vec![
            public_key(&policy.provider),
            public_key(&policy.custodian),
        ]),
        "operator capital authority pins",
    )
}

pub(super) fn provider_id() -> String {
    public_key(&authorities().provider).id().to_hex()
}

pub(super) fn custodian_id() -> String {
    public_key(&authorities().custodian).id().to_hex()
}

pub(super) fn authority_chain(
    approved_at: u64,
    expires_at: u64,
) -> Vec<credit::CapitalExecutionAuthorityStep> {
    let policy = authorities();
    [
        (
            credit::CapitalExecutionRole::FacilityProvider,
            &policy.provider,
        ),
        (credit::CapitalExecutionRole::Custodian, &policy.custodian),
    ]
    .into_iter()
    .map(|(role, principal)| {
        require_ok(
            credit::CapitalExecutionAuthorityStep::signed(
                role,
                &public_key(principal).id(),
                principal,
                approved_at,
                expires_at,
                None,
            ),
            "approved capital execution principal",
        )
    })
    .collect()
}
