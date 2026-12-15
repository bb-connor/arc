//! Wrapper ids registered before their body is frozen.
//!
//! Each id here is in `KNOWN_SIGNED_ARTIFACT_SCHEMAS` with no registry
//! metadata, so `spec/schemas/registry.json` has no row and no schema file
//! for it yet. The registry parity tests skip exactly these ids, and
//! `pending_body_freeze_ids_are_exactly_the_ids_without_registry_metadata`
//! fails on a new metadata-less id or a stale entry. No id joins this list
//! without a ruling. The body freeze adds each id's registry row and schema
//! file, empties this list and deletes this file.

use std::collections::BTreeSet;

/// `(schema id, why it is registered before the freeze)`.
pub const PENDING_BODY_FREEZE_IDS: &[(&str, &str)] = &[
    (
        "chio.quorum.authorization.v1",
        "QuorumMember role row; signed by WS3's quorum members",
    ),
    (
        "chio.quorum.roster-acceptance.v1",
        "QuorumMember role row; signed by WS3's quorum members",
    ),
    (
        "chio.quorum.epoch-checkpoint.v1",
        "EpochAnchor role row; signed by WS3's epoch anchor",
    ),
    (
        "chio.quorum.authorization-slot-checkpoint.v1",
        "SlotAnchor role row; signed by WS3's slot anchor",
    ),
    (
        "chio.release-manifest.v1",
        "ReleaseBuilder role row; signed by WS6's release builder",
    ),
    (
        "chio.key-log.key-authorization.v1",
        "any-role key-custody schema; the keyring wave moves leaf signatures to it",
    ),
    ("chio.authority-recovery.v1", "CR-7: AuthorityRecovery only, offline kernel recovery root"),
    ("chio.channel.reservation-payer.v1", "B3 payer signature under Subject, pending w3e body"),
    ("chio.channel.reservation-authority.v1", "B3 independent ChannelReservation signature, pending w3e body"),
    (
        "chio.web3-escrow-release-key-offer.v1",
        "CR-4 binds the escrow release key to the operator's Subject signature pending body freeze",
    ),
    (
        "chio.web3-bond-release-key-offer.v1",
        "CR-4 binds the bond release key to the operator's Subject signature pending body freeze",
    ),
    (
        "chio.seal.key-delegation.v1",
        "cold-root seal statement with no role (f1-seal, w2a B1); its schema files land with the freeze",
    ),
    (
        "chio.holder-key-binding.v1",
        "CR-1 binds the holder's portable JWS key to its native Subject key pending body freeze",
    ),
    (
        "chio.finding.pool-mutation-receipt.v1",
        "CR-6: the receipt body under its own FindingPool wrapper id, pending body freeze",
    ),
    (
        "chio.seal.operator-enrolment.v1",
        "cold-root seal statement with no role (f1-seal 5.3, w2a B2); its schema file lands with the freeze",
    ),
    (
        "chio.weights.model-card.v1",
        "OperatorConfig role row; the chio-weights publisher signs the model card",
    ),
];

/// The ids of [`PENDING_BODY_FREEZE_IDS`].
pub fn pending_body_freeze_ids() -> BTreeSet<&'static str> {
    PENDING_BODY_FREEZE_IDS.iter().map(|(id, _)| *id).collect()
}

/// Known ids with no built-in registry metadata, computed from the crate.
pub fn known_ids_without_registry_metadata() -> BTreeSet<&'static str> {
    let described: BTreeSet<String> = chio_core_types::built_in_signed_artifact_registry()
        .into_iter()
        .map(|entry| entry.schema)
        .collect();
    chio_core_types::KNOWN_SIGNED_ARTIFACT_SCHEMAS
        .iter()
        .copied()
        .filter(|id| !described.contains(*id))
        .collect()
}
