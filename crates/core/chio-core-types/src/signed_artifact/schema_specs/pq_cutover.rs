//! Wrapper schema ids the post-quantum cutover adds. Each id has a row in
//! `roles.rs` or is a cold-root seal schema with no role. The body freeze
//! gave each id its registry kind, its generated body schema and its
//! `registry.json` row.

use super::super::SignedArtifactSchemaSpec;

pub(super) const SCHEMAS: &[SignedArtifactSchemaSpec] = &[
    (
        "chio.quorum.authorization.v1",
        Some(("quorum_authorization", "signing-wrapper-v2")),
    ),
    (
        "chio.quorum.roster-acceptance.v1",
        Some(("quorum_roster_acceptance", "signing-wrapper-v2")),
    ),
    (
        "chio.quorum.epoch-checkpoint.v1",
        Some(("quorum_epoch_checkpoint", "signing-wrapper-v2")),
    ),
    (
        "chio.quorum.authorization-slot-checkpoint.v1",
        Some(("quorum_authorization_slot_checkpoint", "signing-wrapper-v2")),
    ),
    (
        "chio.release-manifest.v1",
        Some(("release_manifest", "signing-wrapper-v2")),
    ),
    (
        "chio.key-log.key-authorization.v1",
        Some(("key_log_key_authorization", "signing-wrapper-v2")),
    ),
    (
        "chio.authority-recovery.v1",
        Some(("authority_recovery", "signing-wrapper-v2")),
    ),
    (
        "chio.channel.reservation-payer.v1",
        Some(("channel_reservation_payer", "signing-wrapper-v2")),
    ),
    (
        "chio.channel.reservation-authority.v1",
        Some(("channel_reservation_authority", "signing-wrapper-v2")),
    ),
    (
        "chio.web3-escrow-release-key-offer.v1",
        Some(("web3_escrow_release_key_offer", "signing-wrapper-v2")),
    ),
    (
        "chio.web3-bond-release-key-offer.v1",
        Some(("web3_bond_release_key_offer", "signing-wrapper-v2")),
    ),
    // Cold-root seal statement, no role (f1-seal, w2a B1).
    (
        "chio.seal.key-delegation.v1",
        Some(("seal_key_delegation", "signing-wrapper-v2")),
    ),
    (
        "chio.holder-key-binding.v1",
        Some(("holder_key_binding", "signing-wrapper-v2")),
    ),
    (
        "chio.finding.pool-mutation-receipt.v1",
        Some(("finding_pool_mutation_receipt", "signing-wrapper-v2")),
    ),
    // Cold-root seal statement, no role (f1-seal 5.3, w2a B2).
    (
        "chio.seal.operator-enrolment.v1",
        Some(("seal_operator_enrolment", "signing-wrapper-v2")),
    ),
    // Model-card publisher statement under OperatorConfig (lead ruling).
    (
        "chio.weights.model-card.v1",
        Some(("weights_model_card", "signing-wrapper-v2")),
    ),
    // Live federation ladder manifest under GovernanceAuthority (lead
    // ruling). Its hand-maintained registry row predates the catalog entry.
    (
        "chio.federation.governance-ladder-manifest.v1",
        Some((
            "chio_federation_governance_ladder_manifest",
            "chio-final-architecture/v1",
        )),
    ),
    // Operator IAM principal mapping under OperatorConfig (card a8s Part A).
    (
        "chio.bedrock.iam-principals.v1",
        Some(("bedrock_iam_principals", "signing-wrapper-v2")),
    ),
];
