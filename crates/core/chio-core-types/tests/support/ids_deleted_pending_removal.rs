//! Registered wrapper ids the ruled role table deletes.
//!
//! Every `RoleSigner` refuses an id on this list, and `ensure_schema_role`
//! refuses it for every role: it has a home but no signer. Each entry names
//! the rule that deletes it (`role-table-ruled.md`) and the wave card that
//! removes its code. w1b deletes no code. The owning wave removes the code,
//! the registry row and the entry together. No id joins or leaves this list
//! without a ruling. The cutover cannot merge to main until the list is
//! empty (a w9 gate).

/// The card field of an entry whose removing wave card is not named yet.
pub const CARD_NOT_NAMED: &str = "card not named yet";

/// `(schema id, rule that deletes it, wave card that removes its code)`.
pub const IDS_DELETED_PENDING_REMOVAL: &[(&str, &str, &str)] = &[
    (
        "chio.active-response-artifact-authority-attestation.v1",
        "DELETE (lead ruling Q-E)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.active-response-policy-authority-request.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.active-response-policy-authority-response.v1",
        "DELETE (D1, flow whole)",
        CARD_NOT_NAMED,
    ),
    ("chio.ag-ui-receipt.v1", "DELETE (D1)", CARD_NOT_NAMED),
    (
        "chio.agent-web-proof-envelope.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.agent-web.external-projection-manifest.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.agent-web.interop-verifier-report.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.anchor-inclusion-proof.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.anchor-proof-bundle.v1",
        "DELETE (unsigned in production)",
        CARD_NOT_NAMED,
    ),
    ("chio.anchor_batch.v1", "DELETE (D1)", CARD_NOT_NAMED),
    (
        "chio.attest.selective-disclosure-proof.v1",
        "DELETE (not a wrapper)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.autonomous-comparison-report.v1",
        "DELETE (no signer)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.autonomous-drift-report.v1",
        "DELETE (no signer)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.autonomous-execution-decision.v1",
        "DELETE (no signer)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.autonomous-pricing-authority-envelope.v1",
        "DELETE (no signer)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.autonomous-pricing-decision.v1",
        "DELETE (no signer)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.autonomous-pricing-input.v1",
        "DELETE (no signer)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.autonomous-rollback-plan.v1",
        "DELETE (no signer)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.bbs-projection.manifest.v1",
        "DELETE (not a wrapper)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.call_chain_continuation.v1",
        "DELETE (D1)",
        "w3a-kernel-authorities",
    ),
    ("chio.capability.proof.v1", "DELETE (D2)", CARD_NOT_NAMED),
    (
        "chio.capital-pool-optimization.v1",
        "DELETE (no signer)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.capital-pool-simulation-report.v1",
        "DELETE (no signer)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.comptroller.surface-report.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.cross-issuer-migration.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.crypto.verification-context.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.declassification-grant.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.disclosure.capsule.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.disclosure.crypto-context-report.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.disclosure.leakage-ledger.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.disclosure.lineage-verifier-report.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.disclosure.verifier-privacy-profile.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    ("chio.economy.anchor-view.v1", "DELETE (D2)", CARD_NOT_NAMED),
    (
        "chio.economy.effect-dispatch-commit.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    ("chio.economy.state-batch.v1", "DELETE (D2)", CARD_NOT_NAMED),
    (
        "chio.econsim.qualification-matrix.v1",
        "DELETE (lead ruling Q-B)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.enterprise.approval-case.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.enterprise.control-evidence-map.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.enterprise.data-governance-report.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.enterprise.evidence-export-bundle.v1",
        "DELETE (ruled, w1b 3.4)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.enterprise.telemetry-projection.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.federation-activation-exchange.v1",
        "DELETE (ruled, w1b 3.4)",
        "w2d-federation-quorum-roster",
    ),
    (
        "chio.federation-qualification-matrix.v1",
        "DELETE (ruled, w1b 3.4)",
        "w2d-federation-quorum-roster",
    ),
    (
        "chio.federation-quorum-report.v1",
        "DELETE (ruled, w1b 3.4)",
        "w2d-federation-quorum-roster",
    ),
    (
        "chio.federation-reputation-clearing.v1",
        "DELETE (ruled, w1b 3.4)",
        "w2d-federation-quorum-roster",
    ),
    (
        "chio.financial-agent-passport-presentation-challenge.v1",
        "DELETE (D1, flow whole)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.financial-agent-passport-presentation-response.v1",
        "DELETE (D1 flow whole, with its challenge)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.financial-agent-passport.source-manifest.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.financial.cross-issuer-entry-activation-decision.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.financial.cross-issuer-migration.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.financial.cross-issuer-trust-pack.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.financial.cross-issuer.lifecycle-checkpoint.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.financial.cross-issuer.lifecycle-generation-pin.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.financial.cross-issuer.lifecycle-result.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.finding-pool.store-identity-proof.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.finding-status-operator-authorization.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.frost.authorization-slot-checkpoint.v1",
        "DELETE (WS3)",
        "w2d-federation-quorum-roster",
    ),
    (
        "chio.frost.authorization.v1",
        "DELETE (WS3)",
        "w2d-federation-quorum-roster",
    ),
    (
        "chio.frost.dkg-package.v1",
        "DELETE (WS3)",
        "w2d-federation-quorum-roster",
    ),
    (
        "chio.frost.dkg-round2-sealed.v1",
        "DELETE (WS3)",
        "w2d-federation-quorum-roster",
    ),
    (
        "chio.frost.epoch-checkpoint.v1",
        "DELETE (WS3)",
        "w2d-federation-quorum-roster",
    ),
    (
        "chio.frost.roster.v1",
        "DELETE (WS3)",
        "w2d-federation-quorum-roster",
    ),
    (
        "chio.governed-upstream-call-chain-proof.v1",
        "DELETE (D2)",
        "w3a-kernel-authorities",
    ),
    ("chio.guard.decision.v1", "DELETE (D2)", CARD_NOT_NAMED),
    ("chio.idp-key-snapshot.v1", "DELETE (D1)", CARD_NOT_NAMED),
    (
        "chio.iroh.revocation-signer-endorsement.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.iroh.transport-endorsement.v1",
        "DELETE (lead ruling Q-D; PeerAuthV1 replaces it)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.lineage.frontier-signature.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.lineage.signed-subgraph.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.marketplace.accepted-bid.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.marketplace.ask-response.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.marketplace.bid-request.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.marketplace.listing-pricing-hint.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.marketplace.reservation-receipt.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.obligation.status-proof.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.oracle-conversion-evidence.v1",
        "DELETE (D2; no PriceOracle role)",
        CARD_NOT_NAMED,
    ),
    ("chio.parametric.contest.v1", "DELETE (D1)", CARD_NOT_NAMED),
    (
        "chio.parametric.evidence-source-checkpoint.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.parametric.payout-intent.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    ("chio.parametric.policy.v1", "DELETE (D1)", CARD_NOT_NAMED),
    (
        "chio.passkey-capability.v1",
        "DELETE (D1)",
        "w3a-kernel-authorities",
    ),
    (
        "chio.pheromone-deposit.v1",
        "DELETE (lead ruling Q-A, D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.pheromone-observation-cost-statement.v1",
        "DELETE (lead ruling Q-A, D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.pheromone-observation-cost-verifier-root.v1",
        "DELETE (lead ruling Q-A, D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.pheromone-transit-policy.v1",
        "DELETE (lead ruling Q-A, D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.pheromone.peer-directory-bundle.v1",
        "DELETE (lead ruling Q-A, D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.policy.activation-receipt-signature.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.policy.activation-receipt.v1",
        "DELETE (body tag)",
        CARD_NOT_NAMED,
    ),
    ("chio.policy.bundle.v1", "DELETE (unsigned)", CARD_NOT_NAMED),
    (
        "chio.portable-agent-passport.v1",
        "DELETE (ruled, w1b 3.4)",
        "w2c-kernel-core",
    ),
    (
        "chio.proof-room.bundle.v1",
        "DELETE (not a wrapper id)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.proof-room.fixture-catalog.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.proof-room.fixture-root-catalog.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.proof-room.receipt-evidence.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.proof-room.verifier-report.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.proof.docker-quickstart-evidence.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.proof.first-run.capability-proof.v1",
        "DELETE (folded into `chio.capability.proof.v1`, which is D2 DELETE)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.proof.first-run.command-log.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.proof.first-run.guard-report.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.proof.release-truth.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    ("chio.provenance-stamp.v1", "DELETE (D1)", CARD_NOT_NAMED),
    (
        "chio.public-settlement-verifier-report.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.regulatory.receipt-export.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.request.digest.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.request_lineage_record.v1",
        "DELETE (unsigned)",
        "w3a-kernel-authorities",
    ),
    (
        "chio.response.digest.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.revocation-request.v1",
        "DELETE (schema only)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime-attestation.reference-values.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime-attestation.trust-bundle.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime-attestation.verifier-descriptor.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.admission-report.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.attack-simulation-report-signature.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.attack-simulation-report.v1",
        "DELETE (body tag)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.chaos-run-report-signature.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.chaos-run-report.v1",
        "DELETE (body tag)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.execution-lease-signature.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.execution-lease.v1",
        "DELETE (body tag)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.revocation-freshness-proof-signature.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.revocation-freshness-proof.v1",
        "DELETE (body tag)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.sandbox-attestation-signature.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.sandbox-attestation.v1",
        "DELETE (body tag)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.terminal-receipt-signature.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.terminal-receipt.v1",
        "DELETE (body tag)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.tool-server-ack-signature.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.tool-server-ack.v1",
        "DELETE (body tag)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.trusted-time-proof-signature.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.runtime.trusted-time-proof.v1",
        "DELETE (body tag)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.settlement-closure.v1",
        "DELETE (schema only)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.signed-security-event.v1",
        "DELETE (D2; no SecurityEventProducer role)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.signed-watermark-envelope.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.swarm.route-plan-receipt-signature.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    ("chio.tee-bless-audit.v1", "DELETE (D1)", CARD_NOT_NAMED),
    (
        "chio.trace-observation.v1",
        "DELETE (D3 TraceObserver ruling, D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.transparency.inclusion-proof.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.transparency.receipt-inclusion-proof.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.trust.key-state.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.trust.reputation-import-report.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    ("chio.trust.root.v1", "DELETE (D2)", CARD_NOT_NAMED),
    (
        "chio.trust.scorecard-snapshot.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.web3-settlement-dispatch.v1",
        "DELETE (ruled, w1b 11)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.web3-settlement-execution-receipt.v1",
        "DELETE (ruled, w1b 11)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.web3-settlement-proof-bundle.v1",
        "DELETE (D2)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.work-dispatch-permit.v1",
        "DELETE (D1)",
        CARD_NOT_NAMED,
    ),
    ("chio.work-offer.v1", "DELETE (D1)", CARD_NOT_NAMED),
    ("chio.work-selection.v1", "DELETE (D1)", CARD_NOT_NAMED),
    ("chio.work-subdivision.v1", "DELETE (D1)", CARD_NOT_NAMED),
    (
        "chio.workflow.preflight-plan.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
    (
        "chio.workflow.preflight-report.v1",
        "DELETE (unsigned)",
        CARD_NOT_NAMED,
    ),
];
