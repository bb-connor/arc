//! Wrapper schema ids the post-quantum cutover adds before their bodies are
//! frozen. Each id has a row in `roles.rs`, is an any-role schema, or is a
//! cold-root seal schema with no role, and has no registry entry yet. `tests/support/pending_body_freeze.rs` lists exactly
//! these ids; the body freeze adds the generated schema and the
//! `registry.json` row for each.

use super::super::SignedArtifactSchemaSpec;

pub(super) const SCHEMAS: &[SignedArtifactSchemaSpec] = &[
    ("chio.quorum.authorization.v1", None),
    ("chio.quorum.roster-acceptance.v1", None),
    ("chio.quorum.epoch-checkpoint.v1", None),
    ("chio.quorum.authorization-slot-checkpoint.v1", None),
    ("chio.release-manifest.v1", None),
    ("chio.key-log.key-authorization.v1", None),
    ("chio.authority-recovery.v1", None),
    ("chio.channel.reservation-payer.v1", None),
    ("chio.channel.reservation-authority.v1", None),
    ("chio.web3-escrow-release-key-offer.v1", None),
    ("chio.web3-bond-release-key-offer.v1", None),
    // Cold-root seal statement, no role (f1-seal, w2a B1).
    ("chio.seal.key-delegation.v1", None),
    ("chio.holder-key-binding.v1", None),
    ("chio.finding.pool-mutation-receipt.v1", None),
    // Cold-root seal statement, no role (f1-seal 5.3, w2a B2).
    ("chio.seal.operator-enrolment.v1", None),
    // Model-card publisher statement under OperatorConfig (lead ruling).
    ("chio.weights.model-card.v1", None),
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
