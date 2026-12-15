//! Pins every built-in signed-artifact catalog row: the schema id, its
//! registry metadata, and its position in the catalog.

use sha2::{Digest, Sha256};

const CATALOG_ROWS: usize = 448;

/// SHA-256 of the catalog serialized as one `schema\tartifact_kind\tintroduced_by\n`
/// line per row, in catalog order, with empty metadata fields for a row that
/// has no registry entry.
const CATALOG_SHA256: &str = "a2b93c0bad5433f26685768981506ccbdd9b104c548745eb6a7462137fbecbf8";

const RETIRED: [&str; 65] = [
    // W3a retires two wrappers. The third id survives only on stored records.
    "chio.call_chain_continuation.v1",
    "chio.governed-upstream-call-chain-proof.v1",
    "chio.request_lineage_record.v1",
    // W2d retires four federation exports and six FROST ids.
    "chio.federation-activation-exchange.v1",
    "chio.federation-qualification-matrix.v1",
    "chio.federation-quorum-report.v1",
    "chio.federation-reputation-clearing.v1",
    "chio.frost.authorization-slot-checkpoint.v1",
    "chio.frost.authorization.v1",
    "chio.frost.dkg-package.v1",
    "chio.frost.dkg-round2-sealed.v1",
    "chio.frost.epoch-checkpoint.v1",
    "chio.frost.roster.v1",
    // W4i deletes the iroh transport with its four ids.
    "chio.federation.transport.iroh.peer-directory-bundle.v1",
    "chio.iroh.revocation-signer-endorsement.v1",
    "chio.iroh.transport-endorsement.v1",
    "chio.federation.transport.peer-auth.v1",
    // CR-3: the pheromone cut deletes three OperatorConfig ids.
    "chio.runtime.pheromone-policy.v1",
    "chio.runtime.peer-weights.v1",
    "chio.pheromone.query-report.v1",
    // W3d deletes the cross-issuer and financial agent passport flows.
    "chio.cross-issuer-migration.v1",
    "chio.financial-agent-passport-presentation-challenge.v1",
    "chio.financial-agent-passport-presentation-response.v1",
    "chio.financial-agent-passport.source-manifest.v1",
    "chio.financial.cross-issuer-entry-activation-decision.v1",
    "chio.financial.cross-issuer-migration.v1",
    "chio.financial.cross-issuer-trust-pack.v1",
    "chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1",
    "chio.financial.cross-issuer.lifecycle-checkpoint.v1",
    "chio.financial.cross-issuer.lifecycle-generation-pin.v1",
    "chio.financial.cross-issuer.lifecycle-result.v1",
    // D2 deletes the public settlement proof bundle wrapper; no code signs it.
    "chio.web3-settlement-proof-bundle.v1",
    // T4 retires the AG-UI receipt and the fabric provenance stamp.
    "chio.ag-ui-receipt.v1",
    "chio.provenance-stamp.v1",
    // T4 deletes the decoy signed watermark (D1).
    "chio.signed-watermark-envelope.v1",
    // T10 retires the econsim signed matrix and the TEE bless audit (D1).
    "chio.econsim.qualification-matrix.v1",
    "chio.tee-bless-audit.v1",
    // T10 deletes the identity-provider key snapshot (D1).
    "chio.idp-key-snapshot.v1",
    // The chio-pheromone crate is deleted whole with its eight ids.
    "chio.pheromone-deposit.v1",
    "chio.pheromone-observation-cost-statement.v1",
    "chio.pheromone-observation-cost-verifier-root.v1",
    "chio.pheromone-transit-policy.v1",
    "chio.pheromone.peer-directory-bundle.v1",
    "chio.pheromone.relay-alert-assurance-archive-package-manifest.v1",
    "chio.pheromone.relay-alert-assurance-export-manifest.v1",
    "chio.pheromone.relay-http-request.v1",
    // No signer or verifier survives the pheromone hint retirement.
    "chio.finding.current-listing-assertion.v1",
    // D2: production builds the status operator authorization unsigned.
    "chio.finding-status-operator-authorization.v1",
    // The risk comptroller crate is deleted; no risk signer survives.
    "chio.risk.comptroller-report.v1",
    "chio.risk.collateral-position-report.v1",
    "chio.risk.guarantee-decision.v1",
    "chio.risk.adjudication-jurisdiction-receipt.v1",
    // D1: no producer signs the parametric policy.
    "chio.parametric.policy.v1",
    // Body tag with a registry row only; nothing signs it.
    "chio.runtime.execution-lease.v1",
    // D2: the proof-room commerce and trust-market family is deleted; no
    // signer or verifier survives.
    "chio.commerce.payment-lifecycle.v1",
    "chio.commerce.provider-passport.v1",
    "chio.commerce.reputation-snapshot.v1",
    "chio.commerce.federation-trust-bundle.v1",
    "chio.commerce.reservation-receipt.v1",
    "chio.commerce.escrow-acceptance.v1",
    "chio.commerce.provider-discovery-snapshot.v1",
    "chio.commerce.provider-selection-report.v1",
    "chio.commerce.sla-commitment.v1",
    "chio.commerce.sla-performance-report.v1",
    // D1: the store-postgres replicator is deleted, and with it the market
    // server's replication check, the id's only producer.
    "chio.finding.hosted-replication-check.v1",
];

/// The body freeze gives these pinned ids, recorded without metadata, their
/// registry kind and introduction.
const FROZEN: [(&str, &str, &str); 6] = [
    (
        "chio.quorum.authorization.v1",
        "quorum_authorization",
        "signing-wrapper-v2",
    ),
    (
        "chio.quorum.roster-acceptance.v1",
        "quorum_roster_acceptance",
        "signing-wrapper-v2",
    ),
    (
        "chio.quorum.epoch-checkpoint.v1",
        "quorum_epoch_checkpoint",
        "signing-wrapper-v2",
    ),
    (
        "chio.quorum.authorization-slot-checkpoint.v1",
        "quorum_authorization_slot_checkpoint",
        "signing-wrapper-v2",
    ),
    (
        "chio.release-manifest.v1",
        "release_manifest",
        "signing-wrapper-v2",
    ),
    (
        "chio.key-log.key-authorization.v1",
        "key_log_key_authorization",
        "signing-wrapper-v2",
    ),
];

// Authenticate the entire original catalog before projecting the permitted
// removals. In particular, never filter unexpected rows out of the live set.
fn expected_catalog() -> Result<String, serde_json::Error> {
    let rows: Vec<[String; 3]> = serde_json::from_str(include_str!(
        "support/signed_catalog_before_retirements.json"
    ))?;
    assert_eq!(rows.len(), CATALOG_ROWS);
    let mut original = String::new();
    let mut expected = String::new();
    for [schema, kind, introduced_by] in rows {
        let line = format!("{schema}\t{kind}\t{introduced_by}\n");
        original.push_str(&line);
        if RETIRED.contains(&schema.as_str()) {
            continue;
        }
        match FROZEN.iter().find(|(id, _, _)| *id == schema) {
            Some((_, frozen_kind, frozen_introduced_by)) => {
                assert!(kind.is_empty() && introduced_by.is_empty(), "{schema}");
                expected.push_str(&format!(
                    "{schema}\t{frozen_kind}\t{frozen_introduced_by}\n"
                ));
            }
            None => expected.push_str(&line),
        }
    }
    assert_eq!(
        hex::encode(Sha256::digest(original.as_bytes())),
        CATALOG_SHA256
    );
    assert_eq!(expected.lines().count(), CATALOG_ROWS - RETIRED.len());
    Ok(expected)
}

#[test]
fn built_in_catalog_matches_pinned_rows_in_order() -> Result<(), serde_json::Error> {
    let mut registry = chio_core_types::built_in_signed_artifact_registry()
        .into_iter()
        .peekable();
    let mut serialized = String::new();
    for schema in chio_core_types::KNOWN_SIGNED_ARTIFACT_SCHEMAS {
        let (artifact_kind, introduced_by) = registry
            .next_if(|entry| entry.schema == *schema)
            .map(|entry| (entry.artifact_kind, entry.introduced_by))
            .unwrap_or_default();
        for field in [*schema, artifact_kind.as_str(), introduced_by.as_str()] {
            serialized.push_str(field);
            serialized.push('\t');
        }
        serialized.pop();
        serialized.push('\n');
    }

    assert!(
        registry.next().is_none(),
        "registry entries must follow the accepted schema order"
    );
    assert_eq!(
        chio_core_types::KNOWN_SIGNED_ARTIFACT_SCHEMAS.len(),
        CATALOG_ROWS - RETIRED.len() + 12,
        "catalog row count changed"
    );
    // Preserve the original catalog digest and pin the CR-7, B3, CR-4,
    // f1-seal, CR-1, CR-6, B2, model-card, governance ladder and Bedrock IAM
    // principals appends.
    let Some(current) = serialized.strip_suffix(concat!(
        "chio.authority-recovery.v1\tauthority_recovery\tsigning-wrapper-v2\n",
        "chio.channel.reservation-payer.v1\tchannel_reservation_payer\tsigning-wrapper-v2\n",
        "chio.channel.reservation-authority.v1\tchannel_reservation_authority\tsigning-wrapper-v2\n",
        "chio.web3-escrow-release-key-offer.v1\tweb3_escrow_release_key_offer\tsigning-wrapper-v2\n",
        "chio.web3-bond-release-key-offer.v1\tweb3_bond_release_key_offer\tsigning-wrapper-v2\n",
        "chio.seal.key-delegation.v1\tseal_key_delegation\tsigning-wrapper-v2\n",
        "chio.holder-key-binding.v1\tholder_key_binding\tsigning-wrapper-v2\n",
        "chio.finding.pool-mutation-receipt.v1\tfinding_pool_mutation_receipt\tsigning-wrapper-v2\n",
        "chio.seal.operator-enrolment.v1\tseal_operator_enrolment\tsigning-wrapper-v2\n",
        "chio.weights.model-card.v1\tweights_model_card\tsigning-wrapper-v2\n",
        "chio.federation.governance-ladder-manifest.v1\tchio_federation_governance_ladder_manifest\tchio-final-architecture/v1\n",
        "chio.bedrock.iam-principals.v1\tbedrock_iam_principals\tsigning-wrapper-v2\n",
    )) else {
        panic!("expected the CR-7, B3, CR-4, f1-seal, CR-1, CR-6, B2, model-card, governance ladder and Bedrock IAM principals rows last");
    };
    assert_eq!(
        current,
        expected_catalog()?,
        "catalog rows, metadata or order changed"
    );
    Ok(())
}
