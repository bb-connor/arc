//! `AuthorityRole`, `RoleSigner` and the schema-to-role table.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use chio_core_types::crypto::{
    ensure_own_custody_statement, ensure_schema_role, registered_wrapper_schema_role, sign_wrapped,
    verify_wrapped, AuthorityRole, DisjointRoleKeys, ExemptFormat, Keypair, PublicKey,
    RoleKeyResolver, RoleSigner, Signer, SigningMessage, SigningOutcome,
};
use chio_core_types::signed_artifact::{
    any_role_schemas, schema_role_rows, COLD_ROOT_SEAL_SCHEMAS,
};
use chio_core_types::{
    is_supported_signed_artifact_schema, registered_wrapper_schema, Error, Result,
    EXEMPT_PAYLOAD_TYPES, KNOWN_SIGNED_ARTIFACT_SCHEMAS, UNSIGNED_BODY_SCHEMAS,
};
use chio_test_support::prelude::*;

#[path = "support/ids_without_role.rs"]
mod ids_without_role;

#[path = "support/ids_deleted_pending_removal.rs"]
mod ids_deleted_pending_removal;

use ids_deleted_pending_removal::{
    Owner, IDS_DELETED_PENDING_REMOVAL, PRODUCERS_DELETED_PENDING_REMOVAL,
};
use ids_without_role::IDS_WITHOUT_ROLE;

const KEY_AUTHORIZATION: &str = "chio.key-log.key-authorization.v1";
const KEYRING_ARTIFACT_SIGNATURE: &str = "chio.keyring.artifact-signature.v1";
const JWS: &[u8] = b"eyJhbGciOiJNTC1EU0EtODcifQ.aGVsbG8gY2hpbw";
const PAE: &[u8] = b"DSSEv1 4 type 2 {}";

const TREATY_EPOCH: &str = "chio.treaty-epoch.v1";

/// `chio.bedrock.iam-principals.v1` joins this list in the change after
/// main registers it, and `chio.weights.model-card.v1` at the body freeze.
const OPERATOR_CONFIG_SCHEMAS: [&str; 7] = [
    "chio.runtime.verifier-trust-bundle.v1",
    "chio.mcp.cage-launch-policy.v1",
    "chio.root-policy.v1",
    TREATY_EPOCH,
    "chio.process.swarm-profile.v1",
    "chio.registry.market-fee-schedule.v1",
    MIGRATION_TRANSITION,
];

const MIGRATION_TRANSITION: &str = "chio.enterprise-migration-transition.v1";

/// The ids whose only production signer is the trust-service authority key:
/// the 29 of `f2-trust-service-capability.md` and 5 of
/// `f2-control-plane-registry.md` (sections 3.2 to 3.8). Its registry
/// namespace and trust activation are `GovernanceAuthority`.
const TRUST_SERVICE_ATTESTATION_SCHEMAS: [&str; 25] = [
    "chio.behavioral-feed.v1",
    "chio.market.quote-request.v1",
    "chio.market.quote-response.v1",
    "chio.market.placement.v1",
    "chio.market.bound-coverage.v1",
    "chio.market.claim-package.v1",
    "chio.market.claim-response.v1",
    "chio.market.claim-dispute.v1",
    "chio.market.claim-payout-receipt.v1",
    "chio.market.claim-settlement-receipt.v1",
    "chio.market.provider.v1",
    "chio.credit.exposure-ledger.v1",
    "chio.credit.scorecard.v1",
    "chio.credit.facility.v1",
    "chio.credit.bond.v1",
    "chio.credit.provider-risk-package.v1",
    "chio.credit.capital-book.v1",
    "chio.underwriting.policy-input.v1",
    "chio.runtime-attestation.appraisal-report.v1",
    "chio.runtime-attestation.appraisal-result.v1",
    "chio.public-issuer-discovery.v1",
    "chio.public-verifier-discovery.v1",
    "chio.public-discovery-transparency.v1",
    "chio.portable-negative-event.v1",
    "chio.portable-reputation-summary.v1",
];

/// Research rulings (2026-12-12): payout, settlement and capital
/// instructions move money, and pricing authority, auto-bind, claim
/// adjudication and underwriting decisions decide. A key that mints or
/// decides must not sign facts, so these stay on Capability.
/// TrustServiceAttestation keeps only attesting facts.
const DECISION_AND_MONEY_CAPABILITY_SCHEMAS: [&str; 9] = [
    "chio.market.claim-payout-instruction.v1",
    "chio.market.claim-settlement-instruction.v1",
    "chio.credit.loss-lifecycle.v1",
    "chio.credit.capital-instruction.v1",
    "chio.credit.capital-allocation.v1",
    "chio.market.pricing-authority.v1",
    "chio.market.auto-bind.v1",
    "chio.market.claim-adjudication.v1",
    "chio.underwriting.decision.v1",
];

const GOVERNANCE_AUTHORITY_SCHEMAS: [&str; 6] = [
    "chio.governance-receipt.v1",
    "chio.registry.governance-charter.v1",
    "chio.registry.governance-case.v1",
    "chio.registry.market-penalty.v1",
    "chio.registry.namespace.v1",
    "chio.registry.trust-activation.v1",
];

/// A signer that counts how often it is asked to sign.
struct Counting {
    key: Keypair,
    calls: AtomicUsize,
}

impl Counting {
    fn new(seed: u8) -> Arc<Self> {
        Arc::new(Self {
            key: Keypair::from_seed(&[seed; 32]),
            calls: AtomicUsize::new(0),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Signer for Counting {
    fn public_key(&self) -> Result<PublicKey> {
        Ok(self.key.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Signer::sign(&self.key, message)
    }
}

fn role_signer(role: AuthorityRole) -> (RoleSigner, Arc<Counting>) {
    let inner = Counting::new(0x42);
    let shared: Arc<dyn Signer> = inner.clone();
    (RoleSigner::new(role, shared), inner)
}

/// Whether `role` signs a wrapper under `schema_id`. Any error other than
/// the role refusal fails the test.
fn signs(role: AuthorityRole, schema_id: &str) -> bool {
    let (signer, inner) = role_signer(role);
    assert_eq!(signer.role(), role);
    match sign_wrapped(&signer, schema_id, &serde_json::json!({"k": 1})) {
        Ok((outcome, _)) => {
            assert_eq!(outcome.public_key, inner.key.public_key());
            assert_eq!(inner.calls(), 1);
            true
        }
        Err(Error::RoleRefusedSchema { role: refused }) => {
            assert_eq!(refused, role);
            assert_eq!(
                inner.calls(),
                0,
                "a refused schema never reaches the signer"
            );
            false
        }
        Err(error) => panic!("{role} under {schema_id}: unexpected error {error}"),
    }
}

/// Whether `role` signs `bytes` of the exempt `format`.
fn signs_exempt(role: AuthorityRole, format: ExemptFormat, bytes: &[u8]) -> bool {
    let (signer, inner) = role_signer(role);
    let message = SigningMessage::exempt(format, bytes).test_unwrap();
    match signer.sign(message) {
        Ok(_) => {
            assert_eq!(inner.calls(), 1);
            true
        }
        Err(Error::RoleRefusedSchema { role: refused }) => {
            assert_eq!(refused, role);
            assert_eq!(inner.calls(), 0);
            false
        }
        Err(error) => panic!("{role} over {format:?}: unexpected error {error}"),
    }
}

fn wrapper_roles() -> impl Iterator<Item = AuthorityRole> {
    AuthorityRole::ALL
        .into_iter()
        .filter(|role| !role.is_exempt())
}

fn exempt_roles() -> [AuthorityRole; 2] {
    [AuthorityRole::ExemptJws, AuthorityRole::ExemptDsse]
}

/// The schema ids `role` has a row for.
fn rows_of(role: AuthorityRole) -> BTreeSet<&'static str> {
    schema_role_rows()
        .iter()
        .filter(|(_, row_role)| *row_role == role)
        .map(|(schema_id, _)| *schema_id)
        .collect()
}

/// One signer per role, shared by refusal checks only. A refused message
/// never reaches the inner signer, so every inner call count stays zero; a
/// check that expects a signature uses [`signs`] instead.
fn refusal_signers() -> &'static [(RoleSigner, Arc<Counting>)] {
    static SIGNERS: OnceLock<Vec<(RoleSigner, Arc<Counting>)>> = OnceLock::new();
    SIGNERS.get_or_init(|| AuthorityRole::ALL.into_iter().map(role_signer).collect())
}

/// Whether `role` refuses a wrapper under `schema_id` without calling its
/// inner signer. A signature or any other error fails the test.
fn refuses(role: AuthorityRole, schema_id: &str) -> bool {
    let (signer, inner) = refusal_signers()
        .iter()
        .find(|(signer, _)| signer.role() == role)
        .test_expect("a signer for every role");
    let refused = match sign_wrapped(signer, schema_id, &serde_json::json!({"k": 1})) {
        Err(Error::RoleRefusedSchema { role: refused }) => {
            assert_eq!(refused, role);
            true
        }
        // Unsigned tags fail wrapper construction before RoleSigner runs.
        Err(Error::UnregisteredSchemaId(id)) if UNSIGNED_BODY_SCHEMAS.contains(&schema_id) => {
            assert_eq!(id, schema_id);
            true
        }
        Ok(_) => false,
        Err(error) => panic!("{role} under {schema_id}: unexpected error {error}"),
    };
    assert_eq!(
        inner.calls(),
        0,
        "a shared refusal signer was asked to sign"
    );
    refused && ensure_schema_role(schema_id, role).is_err()
}

/// Assert that `role` signs exactly its own rows: it signs each of them,
/// every other role refuses each of them, and it refuses every other row.
fn assert_role_is_isolated(role: AuthorityRole) {
    let own = rows_of(role);
    assert!(!own.is_empty(), "{role} has no rows");
    for schema_id in &own {
        assert!(signs(role, schema_id), "{role} refuses its own {schema_id}");
        for other in AuthorityRole::ALL
            .into_iter()
            .filter(|other| *other != role)
        {
            assert!(
                refuses(other, schema_id),
                "{other} signs {role}'s {schema_id}"
            );
        }
    }
    for (schema_id, other) in schema_role_rows() {
        if *other != role {
            assert!(
                refuses(role, schema_id),
                "{role} signs {other}'s {schema_id}"
            );
        }
    }
}

/// Assert `schema_id` has no row: no role signs it and no role is trusted
/// for it.
fn assert_no_role(schema_id: &str) {
    assert_eq!(
        registered_wrapper_schema_role(schema_id),
        None,
        "{schema_id}"
    );
    for role in AuthorityRole::ALL {
        assert!(
            matches!(
                ensure_schema_role(schema_id, role),
                Err(Error::RoleRefusedSchema { role: refused }) if refused == role
            ),
            "{role} is trusted for {schema_id}"
        );
    }
    if KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(&schema_id) {
        for role in AuthorityRole::ALL {
            assert!(refuses(role, schema_id), "{role} signs {schema_id}");
        }
    }
}

#[test]
fn role_signs_its_own_schema() {
    assert!(signs(AuthorityRole::Receipt, "chio.receipt.v1"));
    assert!(signs(AuthorityRole::Capability, "chio.capability.v1"));
    assert!(signs(
        AuthorityRole::Checkpoint,
        "chio.checkpoint_statement.v1"
    ));
    assert!(signs(AuthorityRole::Manifest, "chio.manifest.v1"));
    for (schema_id, role) in schema_role_rows() {
        assert_eq!(ensure_schema_role(schema_id, *role).ok(), Some(()));
        assert_eq!(registered_wrapper_schema_role(schema_id), Some(*role));
    }
}

#[test]
fn role_refuses_another_roles_schema_without_calling_the_inner_signer() {
    assert!(!signs(AuthorityRole::Receipt, "chio.capability.v1"));
    assert!(!signs(AuthorityRole::Capability, "chio.receipt.v1"));
    assert!(!signs(
        AuthorityRole::Subject,
        "chio.checkpoint_statement.v1"
    ));
    assert!(matches!(
        ensure_schema_role("chio.capability.v1", AuthorityRole::Receipt),
        Err(Error::RoleRefusedSchema {
            role: AuthorityRole::Receipt
        })
    ));
}

#[test]
fn role_refuses_a_schema_with_no_row() {
    // Registered ids with no role row: pending deletions and unsigned bodies.
    for schema_id in [
        "chio.anchor_batch.v1",
        "chio.anchor-inclusion-proof.v1",
        "chio.passkey-capability.v1",
        "chio.policy.bundle.v1",
    ] {
        assert!(KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(&schema_id));
        assert_no_role(schema_id);
    }
}

#[test]
fn receipt_role_refuses_execution_nonce_schemas() {
    for schema_id in [
        "chio.execution_nonce.v1",
        "chio.operation_execution_nonce.v1",
        "chio.caller-dispatch-authorization.v1",
        "chio.broker-authority-response.v1",
        "chio.broker-register-attempt-authorization.v1",
    ] {
        assert!(!signs(AuthorityRole::Receipt, schema_id), "{schema_id}");
    }
}

#[test]
fn dispatch_role_signs_them() {
    let expected: BTreeSet<&str> = [
        "chio.execution_nonce.v1",
        "chio.operation_execution_nonce.v1",
        "chio.caller-dispatch-authorization.v1",
        "chio.broker-authority-response.v1",
        "chio.broker-register-attempt-authorization.v1",
    ]
    .into_iter()
    .collect();
    for schema_id in &expected {
        assert!(signs(AuthorityRole::Dispatch, schema_id), "{schema_id}");
    }
    assert_eq!(rows_of(AuthorityRole::Dispatch), expected);
}

#[test]
fn exempt_roles_refuse_every_wrapper() {
    for role in exempt_roles() {
        assert!(rows_of(role).is_empty());
        for schema_id in [
            "chio.receipt.v1",
            "chio.capability.v1",
            "chio.dpop_proof.v1",
        ] {
            assert!(!signs(role, schema_id), "{role} signs {schema_id}");
        }
        for schema_id in KNOWN_SIGNED_ARTIFACT_SCHEMAS {
            assert!(ensure_schema_role(schema_id, role).is_err());
        }
    }
}

#[test]
fn wrapper_roles_refuse_exempt_formats() {
    for role in wrapper_roles() {
        assert!(
            !signs_exempt(role, ExemptFormat::JwsSigningInput, JWS),
            "{role}"
        );
        assert!(!signs_exempt(role, ExemptFormat::DssePae, PAE), "{role}");
    }
}

#[test]
fn exempt_jws_role_refuses_dsse_and_the_reverse() {
    assert!(signs_exempt(
        AuthorityRole::ExemptJws,
        ExemptFormat::JwsSigningInput,
        JWS
    ));
    assert!(!signs_exempt(
        AuthorityRole::ExemptJws,
        ExemptFormat::DssePae,
        PAE
    ));
    assert!(signs_exempt(
        AuthorityRole::ExemptDsse,
        ExemptFormat::DssePae,
        PAE
    ));
    assert!(!signs_exempt(
        AuthorityRole::ExemptDsse,
        ExemptFormat::JwsSigningInput,
        JWS
    ));
}

#[test]
fn release_builder_refuses_tool_manifests_and_manifest_refuses_release_manifests() {
    assert!(signs(
        AuthorityRole::ReleaseBuilder,
        "chio.release-manifest.v1"
    ));
    assert!(!signs(AuthorityRole::ReleaseBuilder, "chio.manifest.v1"));
    assert!(signs(AuthorityRole::Manifest, "chio.manifest.v1"));
    assert!(!signs(AuthorityRole::Manifest, "chio.release-manifest.v1"));
}

/// Lead ruling (2026-12-12): iroh is deleted whole, so the peer-auth id goes
/// with it and `TransportAuth` is removed. `ClusterPeer` must not pick it up.
#[test]
fn cluster_peer_signs_its_schema_and_not_the_deleted_peer_auth() {
    let peer_auth = "chio.federation.transport.peer-auth.v1";
    let cluster = "chio.cluster.peer-signature.v1";
    assert!(signs(AuthorityRole::ClusterPeer, cluster));
    assert_unregistered(peer_auth);
}

/// A deleted id is gone from the registry and has no role.
fn assert_unregistered(schema_id: &str) {
    assert!(
        !KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(&schema_id),
        "{schema_id} is still registered"
    );
    assert_no_role(schema_id);
}

#[test]
fn epoch_anchor_and_slot_anchor_refuse_each_others_schema() {
    let epoch = "chio.quorum.epoch-checkpoint.v1";
    let slot = "chio.quorum.authorization-slot-checkpoint.v1";
    assert!(signs(AuthorityRole::EpochAnchor, epoch));
    assert!(!signs(AuthorityRole::EpochAnchor, slot));
    assert!(signs(AuthorityRole::SlotAnchor, slot));
    assert!(!signs(AuthorityRole::SlotAnchor, epoch));
}

#[test]
fn anchors_refuse_checkpoint_statements() {
    for role in [AuthorityRole::EpochAnchor, AuthorityRole::SlotAnchor] {
        assert!(!signs(role, "chio.checkpoint_statement.v1"), "{role}");
        assert!(!signs(role, "chio.key-log.checkpoint.v1"), "{role}");
    }
}

#[test]
fn key_log_operator_signs_exactly_its_three_schemas() {
    let expected: BTreeSet<&str> = [
        "chio.key-log.checkpoint.v1",
        "chio.key-log.activation-commit.v1",
        "chio.key-log.enterprise-receipt.v1",
    ]
    .into_iter()
    .collect();
    assert_eq!(rows_of(AuthorityRole::KeyLogOperator), expected);
    for schema_id in &expected {
        assert!(
            signs(AuthorityRole::KeyLogOperator, schema_id),
            "{schema_id}"
        );
    }
    for schema_id in [
        "chio.key-log.event.v1",
        "chio.key-log.audit-readiness.v1",
        "chio.key-log.witness-readiness.v1",
    ] {
        assert!(
            !signs(AuthorityRole::KeyLogOperator, schema_id),
            "{schema_id}"
        );
    }
}

#[test]
fn key_log_auditor_signs_audit_readiness_only() {
    let expected: BTreeSet<&str> = ["chio.key-log.audit-readiness.v1"].into_iter().collect();
    assert_eq!(rows_of(AuthorityRole::KeyLogAuditor), expected);
    assert!(signs(
        AuthorityRole::KeyLogAuditor,
        "chio.key-log.audit-readiness.v1"
    ));
    for schema_id in [
        "chio.key-log.checkpoint.v1",
        "chio.key-log.witness-readiness.v1",
        "chio.key-log.event.v1",
    ] {
        assert!(
            !signs(AuthorityRole::KeyLogAuditor, schema_id),
            "{schema_id}"
        );
    }
}

#[test]
fn key_log_recovery_signs_the_key_log_event_and_operator_does_not() {
    assert!(signs(
        AuthorityRole::KeyLogRecovery,
        "chio.key-log.event.v1"
    ));
    assert!(!signs(
        AuthorityRole::KeyLogOperator,
        "chio.key-log.event.v1"
    ));
    assert_eq!(
        registered_wrapper_schema_role("chio.key-log.event.v1"),
        Some(AuthorityRole::KeyLogRecovery)
    );
}

#[test]
fn federation_identity_signs_the_handshake_and_not_the_deleted_transport_endorsement() {
    assert!(signs(
        AuthorityRole::FederationIdentity,
        "chio.federation-kernel-handshake.v1"
    ));
    // Lead ruling Q-D, then W4i: the iroh transport and its endorsements are deleted.
    assert_unregistered("chio.iroh.transport-endorsement.v1");
    assert_unregistered("chio.iroh.revocation-signer-endorsement.v1");
}

#[test]
fn federation_identity_refuses_the_deleted_relay_ids() {
    assert_unregistered("chio.federation.transport.peer-auth.v1");
    for schema_id in [
        "chio.pheromone.relay-alert-assurance-archive-package-manifest.v1",
        "chio.pheromone.relay-alert-assurance-export-manifest.v1",
        "chio.pheromone.relay-http-request.v1",
    ] {
        assert!(
            refuses(AuthorityRole::FederationIdentity, schema_id),
            "{schema_id}"
        );
        assert_no_role(schema_id);
    }
}

#[test]
fn every_wrapper_role_signs_the_key_authorization() {
    for role in wrapper_roles() {
        assert!(signs(role, KEY_AUTHORIZATION), "{role}");
        assert_eq!(ensure_schema_role(KEY_AUTHORIZATION, role).ok(), Some(()));
    }
}

#[test]
fn exempt_roles_refuse_the_key_authorization() {
    for role in exempt_roles() {
        assert!(!signs(role, KEY_AUTHORIZATION), "{role}");
        assert!(ensure_schema_role(KEY_AUTHORIZATION, role).is_err());
    }
}

#[test]
fn every_wrapper_role_signs_the_keyring_artifact_signature() {
    for role in wrapper_roles() {
        assert!(signs(role, KEYRING_ARTIFACT_SIGNATURE), "{role}");
        assert_eq!(
            ensure_schema_role(KEYRING_ARTIFACT_SIGNATURE, role).ok(),
            Some(())
        );
    }
}

#[test]
fn exempt_roles_refuse_the_keyring_artifact_signature() {
    for role in exempt_roles() {
        assert!(!signs(role, KEYRING_ARTIFACT_SIGNATURE), "{role}");
        assert!(ensure_schema_role(KEYRING_ARTIFACT_SIGNATURE, role).is_err());
    }
}

#[test]
fn any_role_set_has_exactly_two_schemas_and_no_table_row() {
    assert_eq!(
        any_role_schemas(),
        &[KEY_AUTHORIZATION, KEYRING_ARTIFACT_SIGNATURE]
    );
    for schema_id in any_role_schemas() {
        assert_eq!(registered_wrapper_schema_role(schema_id), None);
        assert!(schema_role_rows().iter().all(|(id, _)| id != schema_id));
        assert!(KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(schema_id));
    }
}

#[test]
fn own_custody_key_authorization_refuses_another_keys_id() {
    let signer = Keypair::from_seed(&[1; 32]).public_key();
    let other = Keypair::from_seed(&[2; 32]).public_key();
    assert_eq!(
        ensure_own_custody_statement(KEY_AUTHORIZATION, &signer.id(), &signer).ok(),
        Some(())
    );
    assert!(matches!(
        ensure_own_custody_statement(KEY_AUTHORIZATION, &other.id(), &signer),
        Err(Error::SignerKeyMismatch)
    ));
}

#[test]
fn own_custody_artifact_signature_refuses_another_keys_id() {
    let signer = Keypair::from_seed(&[3; 32]).public_key();
    let other = Keypair::from_seed(&[4; 32]).public_key();
    assert_eq!(
        ensure_own_custody_statement(KEYRING_ARTIFACT_SIGNATURE, &signer.id(), &signer).ok(),
        Some(())
    );
    assert!(matches!(
        ensure_own_custody_statement(KEYRING_ARTIFACT_SIGNATURE, &other.id(), &signer),
        Err(Error::SignerKeyMismatch)
    ));
}

#[test]
fn own_custody_helper_refuses_a_schema_outside_the_set() {
    let signer = Keypair::from_seed(&[5; 32]).public_key();
    // One id with a row, one registered without a row, one unregistered.
    for schema_id in [
        "chio.receipt.v1",
        "chio.anchor_batch.v1",
        "chio.not-registered.v1",
    ] {
        assert!(
            matches!(
                ensure_own_custody_statement(schema_id, &signer.id(), &signer),
                Err(Error::NotOwnCustodySchema { schema_id: ref refused }) if refused == schema_id
            ),
            "{schema_id}"
        );
    }
    assert_eq!(
        registered_wrapper_schema_role("chio.receipt.v1"),
        Some(AuthorityRole::Receipt)
    );
    assert!(KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(&"chio.anchor_batch.v1"));
    assert_eq!(registered_wrapper_schema_role("chio.anchor_batch.v1"), None);
    assert!(!KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(&"chio.not-registered.v1"));
}

/// CR-6 (ruled): the finding-pool mutation receipt has its own schema id
/// under FindingPool. Only the FindingPool role signs it.
#[test]
fn finding_pool_role_signs_the_mutation_receipt_and_receipt_role_refuses_it() {
    let schema_id = "chio.finding.pool-mutation-receipt.v1";
    assert!(registered_wrapper_schema(schema_id));
    assert_eq!(
        registered_wrapper_schema_role(schema_id),
        Some(AuthorityRole::FindingPool)
    );
    assert!(signs(AuthorityRole::FindingPool, schema_id));
    assert!(refuses(AuthorityRole::Receipt, schema_id));
}

/// CR-6: the FindingPool key may not sign the ordinary receipt schema, so a
/// mutation receipt signed as `chio.receipt.v1` cannot come from it.
#[test]
fn finding_pool_mutation_receipt_signed_as_chio_receipt_v1_is_refused() {
    assert!(!signs(AuthorityRole::FindingPool, "chio.receipt.v1"));
    assert_eq!(
        registered_wrapper_schema_role("chio.receipt.v1"),
        Some(AuthorityRole::Receipt)
    );
    assert!(!rows_of(AuthorityRole::FindingPool).contains("chio.receipt.v1"));
}

const RECOVERY_ROWS: [(&str, AuthorityRole); 21] = [
    ("chio.recovery-setup-probe.v1", AuthorityRole::FlowRecovery),
    ("chio.recovery-setup-report.v1", AuthorityRole::FlowRecovery),
    ("chio.recovery.grant.v1", AuthorityRole::FlowRecovery),
    (
        "chio.recovery.signed-archive-manifest.v1",
        AuthorityRole::FlowRecovery,
    ),
    (
        "chio.recovery.signed-artifact-certificate.v1",
        AuthorityRole::FlowRecovery,
    ),
    (
        "chio.recovery.signed-authority-coverage.v1",
        AuthorityRole::FlowRecovery,
    ),
    (
        "chio.recovery.signed-confined-disclosure.v1",
        AuthorityRole::FlowRecovery,
    ),
    (
        "chio.recovery.signed-confined-endorsement.v1",
        AuthorityRole::FlowRecovery,
    ),
    (
        "chio.recovery.signed-explanation-report.v1",
        AuthorityRole::FlowRecovery,
    ),
    (
        "chio.recovery.signed-explanation-view.v1",
        AuthorityRole::FlowRecovery,
    ),
    (
        "chio.recovery.signed-policy-deployment-change.v1",
        AuthorityRole::FlowRecovery,
    ),
    (
        "chio.recovery.signed-provider-finality.v1",
        AuthorityRole::FlowRecovery,
    ),
    ("chio.key-log.event.v1", AuthorityRole::KeyLogRecovery),
    (
        "chio.recovery.signed-scoped-endorsement.v1",
        AuthorityRole::SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-semantic-annotation.v1",
        AuthorityRole::SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-semantic-audience.v1",
        AuthorityRole::SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-semantic-deployment.v1",
        AuthorityRole::SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-semantic-package.v1",
        AuthorityRole::SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-semantic-prerequisite.v1",
        AuthorityRole::SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-semantic-transformation.v1",
        AuthorityRole::SemanticRootRecovery,
    ),
    (
        "chio.authority-recovery.v1",
        AuthorityRole::AuthorityRecovery,
    ),
];

const RECOVERY_AND_CAPABILITY: [AuthorityRole; 5] = [
    AuthorityRole::FlowRecovery,
    AuthorityRole::KeyLogRecovery,
    AuthorityRole::SemanticRootRecovery,
    AuthorityRole::AuthorityRecovery,
    AuthorityRole::Capability,
];

#[test]
fn recovery_and_capability_refuse_every_cross_role_signature() {
    let signers = RECOVERY_AND_CAPABILITY.map(|role| {
        let inner = Counting::new(role as u8);
        (RoleSigner::new(role, inner.clone()), inner)
    });
    let pins = DisjointRoleKeys::from_pins(
        signers
            .iter()
            .map(|(signer, inner)| (signer.role(), inner.key.public_key())),
    )
    .test_unwrap();
    let body = serde_json::json!({"k": 1});
    let mut pairs = BTreeSet::new();
    for (schema, owner) in RECOVERY_ROWS
        .into_iter()
        .chain([("chio.authority-lifecycle.v1", AuthorityRole::Capability)])
    {
        assert_eq!(registered_wrapper_schema_role(schema), Some(owner));
        let (signer, inner) = signers
            .iter()
            .find(|(s, _)| s.role() == owner)
            .test_unwrap();
        let key = inner.key.public_key();
        let (signed, _) = sign_wrapped(signer, schema, &body).test_unwrap();
        pins.verify_single_role(owner, &key, schema, &body, &signed.signature)
            .test_unwrap();
        for (other, other_inner) in &signers {
            let wrong = other.role();
            if wrong == owner {
                continue;
            }
            pairs.insert((owner, wrong));
            let before = other_inner.calls();
            assert!(matches!(sign_wrapped(other, schema, &body),
                Err(Error::RoleRefusedSchema { role }) if role == wrong));
            assert_eq!(other_inner.calls(), before);
            assert!(ensure_schema_role(schema, wrong).is_err());
            assert!(
                matches!(pins.verify_single_role(wrong, &key, schema, &body, &signed.signature),
                Err(Error::RoleRefusedSchema { role }) if role == wrong)
            );
            assert!(pins.resolve(wrong, &key.id()).is_none());

            // Even a cryptographically valid signature by the other key
            // cannot substitute that key for the local policy pin.
            let other_key = other_inner.key.public_key();
            let (foreign, _) = sign_wrapped(other_inner.as_ref(), schema, &body).test_unwrap();
            verify_wrapped(&other_key, schema, &body, &foreign.signature).test_unwrap();
            assert!(matches!(
                pins.verify_single_role(owner, &other_key, schema, &body, &foreign.signature),
                Err(Error::SignerKeyMismatch)
            ));
            assert!(pins
                .verify_single_role(owner, &key, schema, &body, &foreign.signature)
                .is_err());
        }
    }
    assert_eq!(pairs.len(), 20);
}

#[test]
fn duplicate_role_keys_refuse_construction_and_reload() {
    let key = Counting::new(42).key.public_key();
    for owner in AuthorityRole::ALL {
        let mut pins = DisjointRoleKeys::from_pins([(owner, key.clone())]).test_unwrap();
        for other in AuthorityRole::ALL {
            let duplicate = [(owner, key.clone()), (other, key.clone())];
            assert!(matches!(
                DisjointRoleKeys::from_pins(duplicate.clone()),
                Err(Error::InvalidKeyId(_))
            ));
            assert!(matches!(
                pins.reload(duplicate),
                Err(Error::InvalidKeyId(_))
            ));
            assert_eq!(pins.resolve(owner, &key.id()).as_ref(), Some(&key));
        }
    }
}

#[test]
fn economic_anchor_requires_its_own_role_key_and_exact_domain() {
    use AuthorityRole::EconomicAnchor;
    let schemas = [
        "chio.economy.anchor-view.v1",
        "chio.economy.state-batch.v1",
        "chio.economy.effect-dispatch-commit.v1",
    ];
    assert_eq!(rows_of(EconomicAnchor), BTreeSet::from(schemas));
    assert_role_is_isolated(EconomicAnchor);

    let (signer, inner) = role_signer(EconomicAnchor);
    let anchor = inner.key.public_key();
    let foreign = Counting::new(0x43);
    let other = foreign.key.public_key();
    let pins = DisjointRoleKeys::from_pins([
        (EconomicAnchor, anchor.clone()),
        (EconomicAnchor, other.clone()),
    ])
    .test_unwrap();
    let body = serde_json::json!({"k": 1});
    for schema in schemas {
        let (signed, _) = sign_wrapped(&signer, schema, &body).test_unwrap();
        let (alternate, _) = sign_wrapped(foreign.as_ref(), schema, &body).test_unwrap();
        pins.verify_single_role(EconomicAnchor, &other, schema, &body, &alternate.signature)
            .test_unwrap();
        assert!(pins
            .verify_single_role(EconomicAnchor, &anchor, schema, &body, &alternate.signature)
            .is_err());
        for domain in schemas {
            assert_eq!(
                pins.verify_single_role(EconomicAnchor, &anchor, domain, &body, &signed.signature)
                    .is_ok(),
                domain == schema
            );
        }
        for role in AuthorityRole::ALL {
            if role == EconomicAnchor {
                continue;
            }
            assert!(pins.resolve(role, &anchor.id()).is_none());
            assert!(matches!(
                pins.verify_single_role(role, &anchor, schema, &body, &signed.signature),
                Err(Error::RoleRefusedSchema { .. })
            ));
            let reassigned = DisjointRoleKeys::from_pins([(role, anchor.clone())]).test_unwrap();
            assert!(matches!(
                reassigned.verify_single_role(
                    EconomicAnchor,
                    &anchor,
                    schema,
                    &body,
                    &signed.signature
                ),
                Err(Error::SignerKeyMismatch)
            ));
        }
    }
}

const PAYER: &str = "chio.channel.reservation-payer.v1";
const APPROVAL: &str = "chio.channel.reservation-authority.v1";

#[test]
fn channel_rows_and_authority_pins_are_isolated() {
    use AuthorityRole::*;
    let expected = BTreeMap::from([
        ("chio.channel.open-intent.v1", Subject),
        ("chio.channel.open.v1", Subject),
        (PAYER, Subject),
        ("chio.channel.state.v1", Subject),
        ("chio.channel.close.v1", Subject),
        ("chio.channel.dispute.v1", Subject),
        ("chio.channel.funding-evidence.v1", ChannelFunding),
        ("chio.channel.funding-acknowledgement.v1", ChannelFunding),
        (APPROVAL, ChannelReservation),
        (
            "chio.channel.release-authorization.v1",
            ChannelReleasePublisher,
        ),
        ("chio.channel.terminal-outcome-commitment.v1", Receipt),
    ]);
    let actual: BTreeMap<_, _> = schema_role_rows()
        .iter()
        .copied()
        .filter(|(id, _)| id.starts_with("chio.channel."))
        .collect();
    assert_eq!(actual, expected);
    assert!(UNSIGNED_BODY_SCHEMAS.contains(&"chio.channel.reservation.v1"));
    for role in [ChannelFunding, ChannelReservation, ChannelReleasePublisher] {
        assert_role_is_isolated(role);
    }

    let keys: Vec<_> = AuthorityRole::ALL
        .into_iter()
        .map(|role| (role, Counting::new(role as u8).key.public_key()))
        .collect();
    let pins = DisjointRoleKeys::from_pins(keys.iter().cloned()).test_unwrap();
    let body = serde_json::json!({"k": 1});
    for (schema, owner) in expected {
        let signer = Counting::new(owner as u8);
        let (signed, _) = sign_wrapped(signer.as_ref(), schema, &body).test_unwrap();
        for (role, key) in &keys {
            if *role == owner {
                pins.verify_single_role(owner, key, schema, &body, &signed.signature)
                    .test_unwrap();
                continue;
            }
            assert!(pins.resolve(*role, &signed.public_key.id()).is_none());
            assert!(matches!(
                pins.verify_single_role(owner, key, schema, &body, &signed.signature),
                Err(Error::SignerKeyMismatch)
            ));
            assert!(matches!(
                pins.verify_single_role(*role, key, schema, &body, &signed.signature),
                Err(Error::RoleRefusedSchema { .. })
            ));
        }
    }
}

#[test]
fn rejected_reservation_reload_installs_neither_replacement() {
    use AuthorityRole::{ChannelReservation, Subject};
    let payer = Counting::new(1).key.public_key();
    let authority = Counting::new(2).key.public_key();
    let replacement = Counting::new(3).key.public_key();
    let mut pins = DisjointRoleKeys::from_pins([
        (Subject, payer.clone()),
        (ChannelReservation, authority.clone()),
    ])
    .test_unwrap();
    assert!(pins
        .reload([
            (Subject, replacement.clone()),
            (ChannelReservation, replacement.clone()),
        ])
        .is_err());
    assert_eq!(pins.resolve(Subject, &payer.id()), Some(payer));
    assert_eq!(
        pins.resolve(ChannelReservation, &authority.id()),
        Some(authority)
    );
    for role in [Subject, ChannelReservation] {
        assert!(pins.resolve(role, &replacement.id()).is_none());
    }
}

#[test]
fn reservation_domains_require_independent_pins_on_the_same_bytes() {
    use AuthorityRole::{ChannelReservation, Subject};
    let payer = Counting::new(1);
    let authority = Counting::new(2);
    let other = Counting::new(3);
    let payer_key = payer.key.public_key();
    let authority_key = authority.key.public_key();
    let other_key = other.key.public_key();
    let pins = DisjointRoleKeys::from_pins([
        (Subject, payer_key.clone()),
        (Subject, other_key.clone()),
        (ChannelReservation, authority_key.clone()),
    ])
    .test_unwrap();

    // Opaque test values only. w3e owns the actual reservation and slot bindings.
    let body = serde_json::json!([1, 2]);
    let changed = serde_json::json!([3, 2]);
    let (paid, first) =
        sign_wrapped(&RoleSigner::new(Subject, payer.clone()), PAYER, &body).test_unwrap();
    let (approved, second) = sign_wrapped(
        &RoleSigner::new(ChannelReservation, authority.clone()),
        APPROVAL,
        &body,
    )
    .test_unwrap();
    assert_eq!(first.as_bytes(), second.as_bytes());

    // Evaluate each slot against its independent expected pin. A different
    // enrolled Subject may sign for itself but cannot replace this payer.
    let both = |p: Option<&SigningOutcome>, a: Option<&SigningOutcome>| {
        let payer_valid = p.is_some_and(|outcome| {
            pins.verify_single_role(Subject, &payer_key, PAYER, &body, &outcome.signature)
                .is_ok()
        });
        let authority_valid = a.is_some_and(|outcome| {
            pins.verify_single_role(
                ChannelReservation,
                &authority_key,
                APPROVAL,
                &body,
                &outcome.signature,
            )
            .is_ok()
        });
        payer_valid && authority_valid
    };
    assert!(both(Some(&paid), Some(&approved)));
    assert!(!both(None, Some(&approved)));
    assert!(!both(Some(&paid), None));
    assert!(!both(Some(&paid), Some(&paid)));
    assert!(!both(Some(&approved), Some(&approved)));
    let (substitute, _) = sign_wrapped(other.as_ref(), PAYER, &body).test_unwrap();
    pins.verify_single_role(Subject, &other_key, PAYER, &body, &substitute.signature)
        .test_unwrap();
    assert!(!both(Some(&substitute), Some(&approved)));
    assert!(!both(Some(&approved), Some(&paid)));
    let (wrong_payer, _) = sign_wrapped(payer.as_ref(), APPROVAL, &body).test_unwrap();
    let (wrong_authority, _) = sign_wrapped(authority.as_ref(), PAYER, &body).test_unwrap();
    assert!(!both(Some(&wrong_payer), Some(&wrong_authority)));
    let (other_paid, _) = sign_wrapped(payer.as_ref(), PAYER, &changed).test_unwrap();
    let (other_approval, _) = sign_wrapped(authority.as_ref(), APPROVAL, &changed).test_unwrap();
    assert!(!both(Some(&other_paid), Some(&approved)));
    assert!(!both(Some(&paid), Some(&other_approval)));
}

#[test]
fn missing_recovery_root_refuses_valid_signature_after_reload() {
    let role = AuthorityRole::AuthorityRecovery;
    let schema = "chio.authority-recovery.v1";
    let (signer, inner) = role_signer(role);
    let key = inner.key.public_key();
    let body = serde_json::json!({"k": 1});
    let (signed, _) = sign_wrapped(&signer, schema, &body).test_unwrap();
    let mut pins = DisjointRoleKeys::from_pins([(role, key.clone())]).test_unwrap();
    pins.verify_single_role(role, &key, schema, &body, &signed.signature)
        .test_unwrap();
    pins.reload([]).test_unwrap();
    assert!(matches!(
        pins.verify_single_role(role, &key, schema, &body, &signed.signature),
        Err(Error::SignerKeyMismatch)
    ));
}

#[test]
fn own_custody_signatures_do_not_authorize_recovery() {
    for role in RECOVERY_AND_CAPABILITY {
        let (signer, inner) = role_signer(role);
        let key = inner.key.public_key();
        let pins = DisjointRoleKeys::from_pins([(role, key.clone())]).test_unwrap();
        for schema in any_role_schemas() {
            let body = serde_json::json!({"key_id": key.id()});
            let (signed, _) = sign_wrapped(&signer, schema, &body).test_unwrap();
            verify_wrapped(&key, schema, &body, &signed.signature).test_unwrap();
            assert!(matches!(
                pins.verify_single_role(role, &key, schema, &body, &signed.signature),
                Err(Error::RoleRefusedSchema { .. })
            ));
        }
    }
}

#[test]
fn capability_key_cannot_sign_authority_recovery() {
    assert!(!signs(
        AuthorityRole::Capability,
        "chio.authority-recovery.v1"
    ));
    assert!(!signs(
        AuthorityRole::AuthorityRecovery,
        "chio.authority-lifecycle.v1"
    ));
}

#[test]
fn capability_refuses_the_governance_receipt_and_governance_authority_refuses_capability_schemas() {
    assert!(!signs(
        AuthorityRole::Capability,
        "chio.governance-receipt.v1"
    ));
    for schema_id in rows_of(AuthorityRole::Capability) {
        assert!(
            refuses(AuthorityRole::GovernanceAuthority, schema_id),
            "{schema_id}"
        );
    }
    for schema_id in GOVERNANCE_AUTHORITY_SCHEMAS {
        assert!(refuses(AuthorityRole::Capability, schema_id), "{schema_id}");
    }
    assert!(rows_of(AuthorityRole::Capability).contains("chio.capability-lease.v1"));
    assert!(!signs(
        AuthorityRole::GovernanceAuthority,
        "chio.capability-lease.v1"
    ));
}

#[test]
fn governance_authority_signs_exactly_its_schemas() {
    let expected: BTreeSet<&str> = GOVERNANCE_AUTHORITY_SCHEMAS.into_iter().collect();
    assert_eq!(rows_of(AuthorityRole::GovernanceAuthority), expected);
    for schema_id in GOVERNANCE_AUTHORITY_SCHEMAS {
        assert!(
            signs(AuthorityRole::GovernanceAuthority, schema_id),
            "{schema_id}"
        );
    }
}

#[test]
fn operator_config_signs_exactly_its_schemas() {
    let expected: BTreeSet<&str> = OPERATOR_CONFIG_SCHEMAS.into_iter().collect();
    assert_eq!(rows_of(AuthorityRole::OperatorConfig), expected);
    for schema_id in OPERATOR_CONFIG_SCHEMAS {
        assert!(
            signs(AuthorityRole::OperatorConfig, schema_id),
            "{schema_id}"
        );
    }
}

#[test]
fn capability_and_receipt_roles_refuse_each_operator_config_schema() {
    for schema_id in OPERATOR_CONFIG_SCHEMAS {
        for role in [AuthorityRole::Capability, AuthorityRole::Receipt] {
            assert!(!signs(role, schema_id), "{role} signs {schema_id}");
        }
    }
}

/// The treaty epoch lists the keys whose bilateral signatures a kernel
/// accepts, so no kernel key may sign it.
#[test]
fn operator_config_signs_the_treaty_epoch() {
    assert!(KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(&TREATY_EPOCH));
    assert_eq!(
        registered_wrapper_schema_role(TREATY_EPOCH),
        Some(AuthorityRole::OperatorConfig)
    );
    assert!(signs(AuthorityRole::OperatorConfig, TREATY_EPOCH));
}

#[test]
fn receipt_and_capability_roles_refuse_the_treaty_epoch() {
    for role in [AuthorityRole::Receipt, AuthorityRole::Capability] {
        assert!(!signs(role, TREATY_EPOCH), "{role}");
    }
}

#[test]
fn operator_config_refuses_the_receipt_schema() {
    assert!(!signs(AuthorityRole::OperatorConfig, "chio.receipt.v1"));
}

#[test]
fn federation_identity_signs_the_two_federation_policy_schemas() {
    for schema_id in [
        "chio.federation-open-admission-policy.v1",
        "chio.federation-policy.v1",
    ] {
        assert!(
            signs(AuthorityRole::FederationIdentity, schema_id),
            "{schema_id}"
        );
    }
}

#[test]
fn federation_identity_signs_the_federated_delegation_policy() {
    assert!(signs(
        AuthorityRole::FederationIdentity,
        "chio.federated-delegation-policy.v1"
    ));
}

#[test]
fn capability_role_refuses_the_federated_delegation_policy() {
    assert!(!signs(
        AuthorityRole::Capability,
        "chio.federated-delegation-policy.v1"
    ));
}

#[test]
fn revocation_role_signs_the_passport_revocation_root_and_capability_role_refuses_it() {
    let schema_id = "chio.trust.passport-revocation-root.v1";
    assert!(signs(AuthorityRole::Revocation, schema_id));
    assert!(!signs(AuthorityRole::Capability, schema_id));
}

#[test]
fn subject_signs_passport_presentation_responses_and_verifier_policy() {
    for schema_id in [
        "chio.agent-passport-presentation-response.v1",
        "chio.passport-verifier-policy.v1",
    ] {
        assert!(signs(AuthorityRole::Subject, schema_id), "{schema_id}");
    }
    // Ruled role table, D1 flow whole: the financial response goes with its
    // challenge, and neither is registered.
    assert_no_role("chio.financial-agent-passport-presentation-response.v1");
}

#[test]
fn subject_signs_the_holder_key_binding() {
    let schema_id = "chio.holder-key-binding.v1";
    assert!(signs(AuthorityRole::Subject, schema_id), "{schema_id}");
    assert!(refuses(AuthorityRole::ExemptJws, schema_id), "{schema_id}");
    assert!(refuses(AuthorityRole::Capability, schema_id), "{schema_id}");
}

#[test]
fn subject_signs_the_key_binding_certificate() {
    assert!(signs(
        AuthorityRole::Subject,
        "chio.key-binding-certificate.v1"
    ));
}

/// Lead ruling (2026-12-12, `TransportAuth` removed): the closed enum never
/// carries an empty role. A wrapper role signs at least one registered id; an
/// exempt role signs no wrapper id and does sign its exempt format.
#[test]
fn every_role_has_at_least_one_signed_id() {
    let mut empty: Vec<AuthorityRole> = Vec::new();
    for role in AuthorityRole::ALL {
        let registered = rows_of(role)
            .into_iter()
            .filter(|schema_id| KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(schema_id))
            .count();
        let signs_something = match role {
            AuthorityRole::ExemptJws => {
                registered == 0 && signs_exempt(role, ExemptFormat::JwsSigningInput, JWS)
            }
            AuthorityRole::ExemptDsse => {
                registered == 0 && signs_exempt(role, ExemptFormat::DssePae, PAE)
            }
            _ => !role.is_exempt() && registered > 0,
        };
        if !signs_something {
            empty.push(role);
        }
    }
    assert!(empty.is_empty(), "roles that sign nothing: {empty:?}");
}

#[test]
fn deleted_ids_have_no_role_and_every_signer_refuses_them() {
    for (schema_id, _, _) in IDS_DELETED_PENDING_REMOVAL {
        assert!(
            KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(schema_id),
            "{schema_id}"
        );
        assert_no_role(schema_id);
    }
}

#[test]
fn subject_signs_the_web3_release_key_offers() {
    for schema_id in [
        "chio.web3-escrow-release-key-offer.v1",
        "chio.web3-bond-release-key-offer.v1",
    ] {
        assert!(signs(AuthorityRole::Subject, schema_id), "{schema_id}");
        assert!(refuses(AuthorityRole::Receipt, schema_id), "{schema_id}");
    }
}

#[test]
fn web3_settlement_dispatch_and_execution_receipt_have_no_role() {
    for schema_id in [
        "chio.web3-settlement-dispatch.v1",
        "chio.web3-settlement-execution-receipt.v1",
    ] {
        assert!(KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(&schema_id));
        assert_no_role(schema_id);
    }
}

#[test]
fn receipt_role_signs_export_commitment_and_compliance_certificate() {
    for schema_id in [
        "chio.evidence_export_commitment.v1",
        "chio.compliance.certificate.v1",
    ] {
        assert!(signs(AuthorityRole::Receipt, schema_id), "{schema_id}");
    }
}

#[test]
fn subject_signs_certify_check_and_no_role_signs_the_deleted_workflow_receipt() {
    // Lead ruling, 2026-12-12: the only workflow-receipt signer is the
    // loopback fixture, so the id is pending deletion and has no role.
    assert!(signs(AuthorityRole::Subject, "chio.certify.check.v1"));
    assert_no_role("chio.workflow-receipt.v1");
    assert!(IDS_DELETED_PENDING_REMOVAL
        .iter()
        .any(|(id, _, owner)| *id == "chio.workflow-receipt.v1"
            && *owner == Owner::Wave(3, "chio-attest-loopback")));
}

#[test]
fn unsigned_tags_from_the_freeze_read_have_no_role() {
    for schema_id in [
        "chio.finding.effect.fee.v1",
        "chio.finding.effect.seller-impair.v1",
        "chio.finding.effect.challenge-bond.v1",
        "chio.finding.effect.root-intent.v1",
        "chio.finding.effect.retraction.v1",
        "chio.finding.effect.anchor-evidence.v1",
        "chio.evidence_export_manifest.v1",
        "chio.certify.registry.v1",
        "chio.certify.discovery-network.v1",
        "chio.certify.discovery-metadata.v1",
        "chio.certify.search.v1",
        "chio.certify.transparency.v1",
        "chio.certify.consume.v1",
    ] {
        assert_no_role(schema_id);
    }
}

#[test]
fn key_log_time_anchor_signs_only_its_schema() {
    let expected: BTreeSet<&str> = ["chio.key-log.artifact-time-anchor.v1"]
        .into_iter()
        .collect();
    assert_eq!(rows_of(AuthorityRole::KeyLogTimeAnchor), expected);
    assert!(signs(
        AuthorityRole::KeyLogTimeAnchor,
        "chio.key-log.artifact-time-anchor.v1"
    ));
    assert!(!signs(
        AuthorityRole::KeyLogTimeAnchor,
        "chio.key-log.checkpoint.v1"
    ));
}

/// Lead ruling (2026-12-12): both peer-directory bundles are deleted (iroh
/// whole, pheromone relay under Q-A) and `DirectoryIssuer` is removed.
/// `FederationIdentity` must not pick them up.
#[test]
fn federation_identity_refuses_the_deleted_peer_directory_bundles() {
    assert_unregistered("chio.federation.transport.iroh.peer-directory-bundle.v1");
    let schema_id = "chio.pheromone.peer-directory-bundle.v1";
    assert!(
        refuses(AuthorityRole::FederationIdentity, schema_id),
        "{schema_id}"
    );
    assert_no_role(schema_id);
}

#[test]
fn unsigned_envelope_tags_have_no_role() {
    for schema_id in [
        "chio.key-log.audit-response.v1",
        "chio.key-log.audit-ipc-response.v1",
        "chio.key-log.witness-response.v1",
        "chio.key-log.witness-ipc-response.v1",
    ] {
        assert!(!KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(&schema_id));
        assert_no_role(schema_id);
    }
}

#[test]
fn role_table_matches_the_card() {
    use AuthorityRole::*;
    let expected: BTreeMap<AuthorityRole, usize> = [
        (Receipt, 16),
        (Dispatch, 5),
        (Capability, 21),
        (Checkpoint, 1),
        (ActiveResponse, 1),
        (FindingPool, 3),
        (Revocation, 4),
        (KeyLogOperator, 3),
        (KeyLogAuditor, 1),
        (KeyLogWitness, 2),
        (KeyLogTimeAnchor, 1),
        (FlowRecovery, 12),
        (KeyLogRecovery, 1),
        (SemanticRootRecovery, 7),
        (AuthorityRecovery, 1),
        (Manifest, 1),
        (GuardModule, 1),
        (CaptureFrame, 1),
        (Swarm, 10),
        (StopRoot, 1),
        (ClusterPeer, 1),
        (ChannelFunding, 2),
        (ChannelReservation, 1),
        (ChannelReleasePublisher, 1),
        (Subject, 131),
        (QuorumMember, 2),
        (EpochAnchor, 1),
        (SlotAnchor, 1),
        (FederationIdentity, 4),
        (ReleaseBuilder, 1),
        (GovernanceAuthority, 6),
        (OperatorConfig, 7),
        (SecretBroker, 7),
        (AttestationAuthority, 3),
        (ProofBundleIssuer, 2),
        (AuditRunner, 1),
        (TrustServiceAttestation, 25),
        (ExemptJws, 0),
        (ExemptDsse, 0),
        (EconomicAnchor, 3),
    ]
    .into_iter()
    .collect();
    assert_eq!(expected.len(), AuthorityRole::ALL.len());
    let mut actual: BTreeMap<AuthorityRole, usize> = AuthorityRole::ALL
        .into_iter()
        .map(|role| (role, 0))
        .collect();
    for (_, role) in schema_role_rows() {
        *actual.entry(*role).or_default() += 1;
    }
    assert_eq!(actual, expected);
    assert_eq!(schema_role_rows().len(), 291);
}

#[test]
fn role_signer_refuses_an_outcome_from_another_key() {
    /// Reports one key as its identity and signs with another.
    struct Swapping {
        advertised: Keypair,
        actual: Keypair,
    }

    impl Signer for Swapping {
        fn public_key(&self) -> Result<PublicKey> {
            Ok(self.advertised.public_key())
        }

        fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
            Signer::sign(&self.actual, message)
        }
    }

    let inner: Arc<dyn Signer> = Arc::new(Swapping {
        advertised: Keypair::from_seed(&[7; 32]),
        actual: Keypair::from_seed(&[8; 32]),
    });
    let signer = RoleSigner::new(AuthorityRole::Receipt, inner);
    assert!(matches!(
        sign_wrapped(&signer, "chio.receipt.v1", &serde_json::json!({"k": 1})),
        Err(Error::SignerKeyMismatch)
    ));
}

#[test]
fn no_schema_id_has_two_roles() {
    let mut seen: BTreeMap<&str, AuthorityRole> = BTreeMap::new();
    for (schema_id, role) in schema_role_rows() {
        if let Some(previous) = seen.insert(*schema_id, *role) {
            panic!("{schema_id} has two rows: {previous} and {role}");
        }
    }
    for schema_id in any_role_schemas() {
        assert!(!seen.contains_key(schema_id), "{schema_id} is in both sets");
    }
}

#[test]
fn role_rows_name_registered_schema_ids_only() {
    for (schema_id, role) in schema_role_rows() {
        assert!(
            KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(schema_id),
            "{role} row names unregistered {schema_id}"
        );
    }
    for schema_id in any_role_schemas() {
        assert!(KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(schema_id));
    }
}

#[test]
#[ignore = "pq-cutover-freeze: role assignment for every schema id"]
fn every_registered_schema_has_a_role() {
    let missing: Vec<&str> = KNOWN_SIGNED_ARTIFACT_SCHEMAS
        .iter()
        .copied()
        .filter(|schema_id| {
            registered_wrapper_schema_role(schema_id).is_none()
                && !any_role_schemas().contains(schema_id)
        })
        .collect();
    assert!(missing.is_empty(), "schema ids with no role: {missing:?}");
}

/// Reason for every id the w1b lane run finds without a home.
const W1B_NO_ROLE_REASON: &str = "no role assigned at w1b; see role-table-rediff";

/// Each id in the compiled registry is in exactly one of: one role row, the
/// any-role set, `IDS_WITHOUT_ROLE`, `IDS_DELETED_PENDING_REMOVAL` (a home
/// with no signer), the unsigned-body ids, or the cold-root seal ids. Each list names registered ids only, each once, each
/// with a reason, and each pending removal with a rule and an owner.
#[test]
fn every_registered_signed_id_has_exactly_one_home() {
    let mut failures: Vec<String> = Vec::new();
    let mut homeless: Vec<&str> = Vec::new();

    let mut listed: BTreeMap<&str, usize> = BTreeMap::new();
    for (schema_id, reason) in IDS_WITHOUT_ROLE {
        *listed.entry(*schema_id).or_default() += 1;
        if reason.trim().is_empty() {
            failures.push(format!("{schema_id}: IDS_WITHOUT_ROLE entry has no reason"));
        }
        if !KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(schema_id) {
            failures.push(format!(
                "{schema_id}: IDS_WITHOUT_ROLE names an unregistered id"
            ));
        }
    }
    for (schema_id, count) in &listed {
        if *count > 1 {
            failures.push(format!(
                "{schema_id}: IDS_WITHOUT_ROLE names it {count} times"
            ));
        }
    }

    let mut deleted: BTreeMap<&str, usize> = BTreeMap::new();
    for (schema_id, rule, owner) in IDS_DELETED_PENDING_REMOVAL {
        *deleted.entry(*schema_id).or_default() += 1;
        if rule.trim().is_empty() {
            failures.push(format!(
                "{schema_id}: IDS_DELETED_PENDING_REMOVAL entry lacks a rule"
            ));
        }
        if let Some(problem) = owner_problem(owner) {
            failures.push(format!(
                "{schema_id}: IDS_DELETED_PENDING_REMOVAL {problem}"
            ));
        }
        if !KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(schema_id) {
            failures.push(format!(
                "{schema_id}: IDS_DELETED_PENDING_REMOVAL names an unregistered id"
            ));
        }
    }
    for (schema_id, count) in &deleted {
        if *count > 1 {
            failures.push(format!(
                "{schema_id}: IDS_DELETED_PENDING_REMOVAL names it {count} times"
            ));
        }
    }

    for schema_id in KNOWN_SIGNED_ARTIFACT_SCHEMAS {
        let rows = schema_role_rows()
            .iter()
            .filter(|(row_id, _)| row_id == schema_id)
            .count();
        let any_role = usize::from(any_role_schemas().contains(schema_id));
        let unassigned = usize::from(listed.contains_key(schema_id));
        let pending = usize::from(deleted.contains_key(schema_id));
        let unsigned = usize::from(UNSIGNED_BODY_SCHEMAS.contains(schema_id));
        let sealed = usize::from(COLD_ROOT_SEAL_SCHEMAS.contains(schema_id));
        match rows + any_role + unassigned + pending + unsigned + sealed {
            1 => {}
            0 => homeless.push(*schema_id),
            homes => failures.push(format!(
                "{schema_id}: {homes} homes ({rows} role rows, any-role {any_role}, \
                 IDS_WITHOUT_ROLE {unassigned}, IDS_DELETED_PENDING_REMOVAL {pending}, \
                 UNSIGNED_BODY_SCHEMAS {unsigned}, COLD_ROOT_SEAL_SCHEMAS {sealed})"
            )),
        }
    }

    homeless.sort_unstable();
    if !homeless.is_empty() {
        println!("{} registered ids have no home; entries:", homeless.len());
        for schema_id in &homeless {
            println!("    (\"{schema_id}\", \"{W1B_NO_ROLE_REASON}\"),");
        }
        failures.push(format!("{} registered ids have no home", homeless.len()));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Why an `Owner` is malformed, or `None`. A card is a wave card file name,
/// and a wave is a MASTER-PLAN wave (2 to 7) with a `chio-` crate or a
/// top-level folder such as `scripts/`.
fn owner_problem(owner: &Owner) -> Option<String> {
    let well_formed = match owner {
        Owner::Card(card) => card.starts_with('w') && card.contains('-'),
        Owner::Wave(wave, krate) => {
            (2..=7).contains(wave) && (krate.starts_with("chio-") || krate.ends_with('/'))
        }
    };
    (!well_formed).then(|| format!("has a malformed owner `{owner}`"))
}

/// A deleted producer's schema id keeps its home: it stays in exactly one
/// role row and is not a pending removal itself (lead ruling Q-C for the
/// SCIM deprovision receipt, which is signed as `chio.receipt.v1`).
#[test]
fn producers_deleted_pending_removal_keep_their_schema_home() {
    let mut failures: Vec<String> = Vec::new();
    for (schema_id, producer, rule, owner) in PRODUCERS_DELETED_PENDING_REMOVAL {
        if producer.trim().is_empty() || rule.trim().is_empty() {
            failures.push(format!(
                "{schema_id}: producer entry lacks a producer or a rule"
            ));
        }
        if let Some(problem) = owner_problem(owner) {
            failures.push(format!("{schema_id}: producer entry {problem}"));
        }
        let rows = schema_role_rows()
            .iter()
            .filter(|(row_id, _)| row_id == schema_id)
            .count();
        if rows != 1 {
            failures.push(format!("{schema_id}: producer's id has {rows} role rows"));
        }
        if IDS_DELETED_PENDING_REMOVAL
            .iter()
            .any(|(id, _, _)| id == schema_id)
        {
            failures.push(format!(
                "{schema_id}: producer's id is itself a pending removal"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(
        registered_wrapper_schema_role("chio.receipt.v1"),
        Some(AuthorityRole::Receipt)
    );
    assert!(PRODUCERS_DELETED_PENDING_REMOVAL.contains(&(
        "chio.receipt.v1",
        "chio-control-plane trust_control::build_scim_deprovision_receipt (SCIM deprovision receipt)",
        "DELETE (lead ruling Q-C: nothing verifies it as its own id)",
        Owner::Wave(5, "chio-control-plane"),
    )));
}

/// Only the cold root seals these ids (f1-seal): no role signs or is trusted
/// for them, and no `RoleSigner` signs them.
#[test]
fn cold_root_seal_ids_have_no_role() {
    assert_eq!(
        COLD_ROOT_SEAL_SCHEMAS,
        ["chio.seal.key-delegation.v1", "chio.seal.operator-enrolment.v1"]
    );
    for schema_id in COLD_ROOT_SEAL_SCHEMAS {
        assert!(registered_wrapper_schema(schema_id), "{schema_id}");
        assert_no_role(schema_id);
    }
}

#[test]
fn ids_without_role_are_refused_by_every_role() {
    for (schema_id, _) in IDS_WITHOUT_ROLE {
        assert_no_role(schema_id);
    }
}

/// The role rows, the any-role set, the two lists and the unsigned-body ids
/// partition the compiled registry exactly: disjoint, and together every
/// registered id.
#[test]
fn role_rows_and_lists_partition_the_registry() {
    let rows: BTreeSet<&str> = schema_role_rows().iter().map(|(id, _)| *id).collect();
    let any_role: BTreeSet<&str> = any_role_schemas().iter().copied().collect();
    let without: BTreeSet<&str> = IDS_WITHOUT_ROLE.iter().map(|(id, _)| *id).collect();
    let deleted: BTreeSet<&str> = IDS_DELETED_PENDING_REMOVAL
        .iter()
        .map(|(id, _, _)| *id)
        .collect();
    assert_eq!(rows.len(), schema_role_rows().len(), "a row is repeated");
    assert_eq!(without.len(), IDS_WITHOUT_ROLE.len());
    assert_eq!(deleted.len(), IDS_DELETED_PENDING_REMOVAL.len());
    let unsigned: BTreeSet<&str> = UNSIGNED_BODY_SCHEMAS.iter().copied().collect();
    assert_eq!(unsigned.len(), UNSIGNED_BODY_SCHEMAS.len());
    let sealed: BTreeSet<&str> = COLD_ROOT_SEAL_SCHEMAS.iter().copied().collect();
    assert_eq!(sealed.len(), COLD_ROOT_SEAL_SCHEMAS.len());
    assert_eq!(any_role.len(), any_role_schemas().len());
    let parts = [&rows, &any_role, &without, &deleted, &unsigned, &sealed];
    for (index, part) in parts.iter().enumerate() {
        for other in &parts[index + 1..] {
            let shared: Vec<&&str> = part.intersection(other).collect();
            assert!(shared.is_empty(), "ids in two homes: {shared:?}");
        }
    }
    let union: BTreeSet<&str> = parts.iter().flat_map(|part| part.iter().copied()).collect();
    let registry: BTreeSet<&str> = KNOWN_SIGNED_ARTIFACT_SCHEMAS.iter().copied().collect();
    assert_eq!(registry.len(), KNOWN_SIGNED_ARTIFACT_SCHEMAS.len());
    assert_eq!(union, registry);
    assert_eq!(
        (
            rows.len(),
            any_role.len(),
            without.len(),
            deleted.len(),
            unsigned.len(),
            sealed.len()
        ),
        (292, 2, 0, 81, 49, 2)
    );
    assert_eq!(registry.len(), 426);
}

#[test]
fn decision_and_money_ids_stay_on_capability() {
    for schema_id in DECISION_AND_MONEY_CAPABILITY_SCHEMAS {
        assert!(signs(AuthorityRole::Capability, schema_id), "{schema_id}");
        assert!(
            refuses(AuthorityRole::TrustServiceAttestation, schema_id),
            "{schema_id}"
        );
        assert!(!TRUST_SERVICE_ATTESTATION_SCHEMAS.contains(&schema_id));
    }
}

/// Lead rulings B7 and the unsigned-body reclassification (2026-12-12): an
/// unsigned-body id stays registered, but
/// every signing and verifying entry point refuses it, and no role, list or
/// signer holds it.
#[test]
fn signing_an_unsigned_body_id_is_refused() {
    assert_eq!(UNSIGNED_BODY_SCHEMAS.len(), 49);
    let keypair = Keypair::from_seed(&[7u8; 32]);
    let body = serde_json::json!({"k": 1});
    let (outcome, _) = sign_wrapped(&keypair, "chio.receipt.v1", &body).test_unwrap();
    for schema_id in UNSIGNED_BODY_SCHEMAS {
        assert!(KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(schema_id));
        assert!(is_supported_signed_artifact_schema(schema_id));
        assert!(!registered_wrapper_schema(schema_id));
        assert!(!IDS_DELETED_PENDING_REMOVAL
            .iter()
            .any(|(id, _, _)| id == schema_id));
        assert_no_role(schema_id);
        assert!(
            matches!(
                sign_wrapped(&keypair, schema_id, &body),
                Err(Error::UnregisteredSchemaId(refused)) if refused == *schema_id
            ),
            "{schema_id}"
        );
        assert!(
            matches!(
                verify_wrapped(&outcome.public_key, schema_id, &body, &outcome.signature),
                Err(Error::UnregisteredSchemaId(refused)) if refused == *schema_id
            ),
            "{schema_id}"
        );
        for (signer, inner) in refusal_signers() {
            assert!(
                sign_wrapped(signer, schema_id, &body).is_err(),
                "{} signs {schema_id}",
                signer.role()
            );
            assert_eq!(inner.calls(), 0);
        }
    }
}

/// A DSSE payload type is not a wrapper schema id: it is outside the signed
/// registry and the partition, no wrapper role is trusted for it, and the
/// `ExemptDsse` role signs its DSSE input.
#[test]
fn exempt_payload_types_are_not_wrapper_schema_ids() {
    assert_eq!(EXEMPT_PAYLOAD_TYPES, ["chio.proof-room.bundle.v1"]);
    let distinct: BTreeSet<&str> = EXEMPT_PAYLOAD_TYPES.iter().copied().collect();
    assert_eq!(distinct.len(), EXEMPT_PAYLOAD_TYPES.len());
    for payload_type in EXEMPT_PAYLOAD_TYPES {
        assert!(
            !KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(payload_type),
            "{payload_type}"
        );
        assert!(!is_supported_signed_artifact_schema(payload_type));
        assert!(!registered_wrapper_schema(payload_type));
        assert!(!any_role_schemas().contains(payload_type));
        assert!(!IDS_WITHOUT_ROLE.iter().any(|(id, _)| id == payload_type));
        assert!(!IDS_DELETED_PENDING_REMOVAL
            .iter()
            .any(|(id, _, _)| id == payload_type));
        assert_no_role(payload_type);
        // The wrapper refuses an unregistered id before any role check, so no
        // signer is ever asked to sign it.
        for (signer, inner) in refusal_signers() {
            assert!(
                sign_wrapped(signer, payload_type, &serde_json::json!({"k": 1})).is_err(),
                "{} signs {payload_type}",
                signer.role()
            );
            assert_eq!(inner.calls(), 0);
        }
    }
    assert!(signs_exempt(
        AuthorityRole::ExemptDsse,
        ExemptFormat::DssePae,
        PAE
    ));
}

/// Market purchase ids are LIVE (lead change request, 2026-12-12). The
/// venue purchase key (`FindingPool`) signs the reservation receipt and may
/// not sign what the seller's capability key signs, and the reverse.
#[test]
fn venue_purchase_key_is_refused_for_capability() {
    let reservation = "chio.marketplace.reservation-receipt.v1";
    assert!(signs(AuthorityRole::FindingPool, reservation));
    assert!(refuses(AuthorityRole::Capability, reservation));
    for schema_id in rows_of(AuthorityRole::Capability) {
        assert!(
            refuses(AuthorityRole::FindingPool, schema_id),
            "{schema_id}"
        );
    }
}

/// Each live market purchase id is signed by its own role and refused by the
/// key on the other side of the purchase.
#[test]
fn market_purchase_ids_are_refused_by_the_other_party() {
    use AuthorityRole::{Capability, FindingPool, Subject};
    for (schema_id, holder, other) in [
        ("chio.marketplace.bid-request.v1", Subject, Capability),
        ("chio.marketplace.ask-response.v1", Capability, Subject),
        ("chio.marketplace.accepted-bid.v1", Subject, Capability),
        (
            "chio.marketplace.reservation-receipt.v1",
            FindingPool,
            Subject,
        ),
        (
            "chio.marketplace.listing-pricing-hint.v1",
            Subject,
            FindingPool,
        ),
        (
            "chio.finding.operator-purchase-job.v1",
            Subject,
            FindingPool,
        ),
    ] {
        assert!(KNOWN_SIGNED_ARTIFACT_SCHEMAS.contains(&schema_id));
        assert!(signs(holder, schema_id), "{holder} under {schema_id}");
        assert!(refuses(other, schema_id), "{other} signs {schema_id}");
    }
}

/// Lead ruling Q-C: `chio.receipt.v1` stays Receipt-only. The trust
/// service's capability key may not sign it.
#[test]
fn capability_key_is_refused_for_chio_receipt_v1() {
    assert_eq!(
        registered_wrapper_schema_role("chio.receipt.v1"),
        Some(AuthorityRole::Receipt)
    );
    assert!(refuses(AuthorityRole::Capability, "chio.receipt.v1"));
    assert!(signs(AuthorityRole::Receipt, "chio.receipt.v1"));
}

#[test]
fn secret_broker_key_is_refused_for_every_other_role() {
    assert_role_is_isolated(AuthorityRole::SecretBroker);
}

#[test]
fn attestation_authority_key_is_refused_for_every_other_role() {
    assert_role_is_isolated(AuthorityRole::AttestationAuthority);
}

#[test]
fn proof_bundle_issuer_key_is_refused_for_every_other_role() {
    assert_role_is_isolated(AuthorityRole::ProofBundleIssuer);
}

#[test]
fn audit_runner_key_is_refused_for_every_other_role() {
    assert_role_is_isolated(AuthorityRole::AuditRunner);
}

/// Lead ruling (2026-12-12): the readiness probe is deleted; readiness comes
/// from the fail-closed self-check of the first real signature.
#[test]
fn signer_readiness_probe_is_deleted() {
    let probe = "chio.signer-readiness-probe.v1";
    assert!(IDS_DELETED_PENDING_REMOVAL
        .iter()
        .any(|(id, _, owner)| *id == probe && *owner == Owner::Wave(5, "chio-control-plane")));
    assert_no_role(probe);
}

/// Lead change request (2026-12-12): the trust service's signed facts get
/// their own role, separate from the key that mints capabilities.
#[test]
fn trust_service_attestation_key_is_refused_for_every_other_role() {
    let expected: BTreeSet<&str> = TRUST_SERVICE_ATTESTATION_SCHEMAS.into_iter().collect();
    assert_eq!(rows_of(AuthorityRole::TrustServiceAttestation), expected);
    assert_role_is_isolated(AuthorityRole::TrustServiceAttestation);
}

/// Lead correction (2026-12-12): trust activation and the registry
/// namespace bear authority, so the trust service's fact key may not sign
/// them.
#[test]
fn trust_service_attestation_key_is_refused_for_trust_activation() {
    for schema_id in [
        "chio.registry.trust-activation.v1",
        "chio.registry.namespace.v1",
    ] {
        assert!(
            signs(AuthorityRole::GovernanceAuthority, schema_id),
            "{schema_id}"
        );
        assert!(
            refuses(AuthorityRole::TrustServiceAttestation, schema_id),
            "{schema_id}"
        );
        assert!(refuses(AuthorityRole::Capability, schema_id), "{schema_id}");
    }
}

#[test]
fn capability_key_is_refused_for_trust_service_facts() {
    for schema_id in TRUST_SERVICE_ATTESTATION_SCHEMAS {
        assert!(refuses(AuthorityRole::Capability, schema_id), "{schema_id}");
    }
    for schema_id in rows_of(AuthorityRole::Capability) {
        assert!(
            refuses(AuthorityRole::TrustServiceAttestation, schema_id),
            "{schema_id}"
        );
    }
}

/// The migration transition is signed by an operator key from the role seed
/// directory, which may not sign any key-log statement.
#[test]
fn migration_transition_key_is_refused_for_key_log_events() {
    assert!(signs(AuthorityRole::OperatorConfig, MIGRATION_TRANSITION));
    assert!(refuses(AuthorityRole::KeyLogRecovery, MIGRATION_TRANSITION));
    let key_log: Vec<&str> = schema_role_rows()
        .iter()
        .map(|(schema_id, _)| *schema_id)
        .filter(|schema_id| schema_id.starts_with("chio.key-log."))
        .collect();
    assert!(key_log.contains(&"chio.key-log.event.v1"));
    for schema_id in key_log {
        assert!(
            refuses(AuthorityRole::OperatorConfig, schema_id),
            "{schema_id}"
        );
    }
}

/// Lead rulings on freeze tranche 2 (2026-12-12): the finding replication
/// check and worker result are outside attestations, and the status intent
/// is a revocation statement. None stays with `Subject`.
#[test]
fn freeze_tranche_two_finding_ids_leave_subject() {
    for (schema_id, role) in [
        (
            "chio.finding.hosted-replication-check.v1",
            AuthorityRole::AttestationAuthority,
        ),
        (
            "chio.finding.worker-attested-result.v1",
            AuthorityRole::AttestationAuthority,
        ),
        (
            "chio.finding.status-intent-submission.v1",
            AuthorityRole::Revocation,
        ),
    ] {
        assert_eq!(registered_wrapper_schema_role(schema_id), Some(role));
        assert!(signs(role, schema_id), "{role} under {schema_id}");
        assert!(refuses(AuthorityRole::Subject, schema_id), "{schema_id}");
    }
}

/// Check the lookup and the sorted TSV against the declared homes and registry.
/// To save just the TSV, run the test binary with
/// `--exact dump_registered_ids_by_role --nocapture` and redirect stderr.
#[test]
fn dump_registered_ids_by_role() {
    use std::fmt::Write;

    let mut homes = BTreeMap::new();
    let mut record = |id, role, label| {
        assert!(homes.insert(id, label).is_none(), "{id} has multiple homes");
        assert_eq!(registered_wrapper_schema_role(id), role, "{id}");
    };
    for &(id, role) in schema_role_rows() {
        record(id, Some(role), role.as_str());
    }
    for &id in any_role_schemas() {
        record(id, None, "any-role");
    }
    for &(id, _, _) in IDS_DELETED_PENDING_REMOVAL {
        record(id, None, "pending-removal");
    }
    for &id in UNSIGNED_BODY_SCHEMAS {
        record(id, None, "unsigned-body");
    }
    for &(id, _) in IDS_WITHOUT_ROLE {
        record(id, None, "none");
    }
    for &id in COLD_ROOT_SEAL_SCHEMAS {
        record(id, None, "cold-root-seal");
    }

    let mut out = String::new();
    for (id, home) in homes {
        writeln!(out, "{id}\t{home}").test_unwrap();
    }
    let exported_ids: Vec<_> = out
        .lines()
        .map(|line| {
            let (id, home) = line.split_once('\t').test_unwrap();
            assert!(!home.is_empty() && !home.contains('\t'), "{line}");
            id
        })
        .collect();
    let mut ids: Vec<&str> = KNOWN_SIGNED_ARTIFACT_SCHEMAS.to_vec();
    ids.sort_unstable();
    assert_eq!(exported_ids, ids);

    eprint!("{out}");
    println!("registered: {}", ids.len());
    println!("single-role: {}", schema_role_rows().len());
    println!("own custody: {}", any_role_schemas().len());
    println!("unsigned: {}", UNSIGNED_BODY_SCHEMAS.len());
    println!("pending removal: {}", IDS_DELETED_PENDING_REMOVAL.len());
    println!("without a role: {}", IDS_WITHOUT_ROLE.len());
    println!("cold-root seal: {}", COLD_ROOT_SEAL_SCHEMAS.len());
}

#[test]
fn authority_role_serde_names_are_snake_case_and_unknown_names_fail() {
    let names = [
        "receipt",
        "dispatch",
        "capability",
        "checkpoint",
        "active_response",
        "finding_pool",
        "revocation",
        "key_log_operator",
        "key_log_auditor",
        "key_log_witness",
        "key_log_time_anchor",
        "flow_recovery",
        "key_log_recovery",
        "semantic_root_recovery",
        "authority_recovery",
        "manifest",
        "guard_module",
        "capture_frame",
        "swarm",
        "stop_root",
        "cluster_peer",
        "channel_funding",
        "channel_reservation",
        "channel_release_publisher",
        "subject",
        "quorum_member",
        "epoch_anchor",
        "slot_anchor",
        "federation_identity",
        "release_builder",
        "governance_authority",
        "operator_config",
        "secret_broker",
        "attestation_authority",
        "proof_bundle_issuer",
        "audit_runner",
        "trust_service_attestation",
        "exempt_jws",
        "exempt_dsse",
        "economic_anchor",
    ];
    assert_eq!(names.len(), 40);
    assert_eq!(AuthorityRole::ALL.len(), names.len());
    let distinct: BTreeSet<AuthorityRole> = AuthorityRole::ALL.into_iter().collect();
    assert_eq!(distinct.len(), 40);
    for (role, name) in AuthorityRole::ALL.into_iter().zip(names) {
        let json = format!("\"{name}\"");
        assert_eq!(serde_json::to_string(&role).test_unwrap(), json);
        assert_eq!(
            serde_json::from_str::<AuthorityRole>(&json).test_unwrap(),
            role
        );
        assert_eq!(role.as_str(), name);
        assert_eq!(role.to_string(), name);
    }
    assert_eq!(names.into_iter().collect::<BTreeSet<_>>().len(), 40);
    for unknown in [
        "\"recovery\"",
        "\"Receipt\"",
        "\"root_seal\"",
        "\"transport_auth\"",
        "\"directory_issuer\"",
        "\"pki\"",
        "\"exempt\"",
        "\"receipt \"",
        "\"\"",
        "0",
    ] {
        assert!(
            serde_json::from_str::<AuthorityRole>(unknown).is_err(),
            "{unknown}"
        );
    }
}
