//! Registered wrapper ids the ruled role table deletes.
//!
//! Every `RoleSigner` refuses an id on this list, and `ensure_schema_role`
//! refuses it for every role: it has a home but no signer. Each entry names
//! the rule that deletes it (`role-table-ruled.md`) and the `Owner` that
//! removes its code. w1b deletes no code. The owning wave removes the code,
//! the registry row and the entry together. No id joins or leaves this list
//! without a ruling. The cutover cannot merge to main until the list is
//! empty (a w9 gate).

/// Who removes a pending id's code, or a deleted producer.
///
/// The owner rule (research, 2026-12-12): map the crate holding the signer or
/// verifier named in the id's evidence column (`role-table-ruled.md`
/// section 1) through the MASTER-PLAN wave table. A crate the table does not
/// name takes its directory's default (steward, 2026-12-12). When the signer
/// and the verifier sit in different waves, the earlier wave removes both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// A named wave card.
    Card(&'static str),
    /// A MASTER-PLAN wave and the crate (or top-level folder, such as
    /// `scripts/`) it removes the code from. Displays as `wave<N>:<crate>`.
    Wave(u8, &'static str),
}

impl core::fmt::Display for Owner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Card(card) => f.write_str(card),
            Self::Wave(wave, krate) => write!(f, "wave{wave}:{krate}"),
        }
    }
}

/// `(schema id, rule that deletes it, owner that removes its code)`.
pub const IDS_DELETED_PENDING_REMOVAL: &[(&str, &str, Owner)] = &[
    ("chio.active-response-artifact-authority-attestation.v1", "DELETE (lead ruling Q-E)", Owner::Wave(5, "chio-control-plane")),
    ("chio.active-response-policy-authority-request.v1", "DELETE (D2)", Owner::Wave(5, "chio-control-plane")),
    ("chio.active-response-policy-authority-response.v1", "DELETE (D1, flow whole)", Owner::Wave(5, "chio-control-plane")),
    ("chio.ag-ui-receipt.v1", "DELETE (D1)", Owner::Wave(4, "chio-ag-ui-proxy")),
    ("chio.agent-web-proof-envelope.v1", "DELETE (D2)", Owner::Wave(5, "chio-agent-web-interop")),
    ("chio.agent-web.external-projection-manifest.v1", "DELETE (unsigned)", Owner::Wave(5, "chio-agent-web-interop")),
    ("chio.agent-web.interop-verifier-report.v1", "DELETE (unsigned)", Owner::Wave(5, "chio-agent-web-interop")),
    ("chio.anchor-inclusion-proof.v1", "DELETE (unsigned)", Owner::Wave(4, "chio-anchor")),
    ("chio.anchor-proof-bundle.v1", "DELETE (unsigned in production)", Owner::Wave(4, "chio-anchor")),
    ("chio.anchor_batch.v1", "DELETE (D1)", Owner::Wave(4, "chio-anchor")),
    ("chio.attest.selective-disclosure-proof.v1", "DELETE (not a wrapper)", Owner::Wave(3, "chio-selective-disclosure")),
    ("chio.autonomous-comparison-report.v1", "DELETE (no signer)", Owner::Wave(2, "chio-autonomy")),
    ("chio.autonomous-drift-report.v1", "DELETE (no signer)", Owner::Wave(2, "chio-autonomy")),
    ("chio.autonomous-execution-decision.v1", "DELETE (no signer)", Owner::Wave(2, "chio-autonomy")),
    ("chio.autonomous-pricing-authority-envelope.v1", "DELETE (no signer)", Owner::Wave(2, "chio-autonomy")),
    ("chio.autonomous-pricing-decision.v1", "DELETE (no signer)", Owner::Wave(2, "chio-autonomy")),
    ("chio.autonomous-pricing-input.v1", "DELETE (no signer)", Owner::Wave(2, "chio-autonomy")),
    ("chio.autonomous-rollback-plan.v1", "DELETE (no signer)", Owner::Wave(2, "chio-autonomy")),
    ("chio.bbs-projection.manifest.v1", "DELETE (not a wrapper)", Owner::Wave(3, "chio-selective-disclosure")),
    ("chio.call_chain_continuation.v1", "DELETE (D1)", Owner::Card("w3a-kernel-authorities")),
    ("chio.capability.proof.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.capital-pool-optimization.v1", "DELETE (no signer)", Owner::Wave(2, "chio-autonomy")),
    ("chio.capital-pool-simulation-report.v1", "DELETE (no signer)", Owner::Wave(2, "chio-autonomy")),
    ("chio.comptroller.surface-report.v1", "DELETE (D1)", Owner::Wave(5, "chio-control-plane")),
    ("chio.cross-issuer-migration.v1", "DELETE (D1)", Owner::Wave(3, "chio-credentials")),
    ("chio.crypto.verification-context.v1", "DELETE (unsigned)", Owner::Wave(3, "chio-selective-disclosure")),
    ("chio.declassification-grant.v1", "DELETE (D2)", Owner::Wave(3, "chio-core-types")),
    ("chio.economy.anchor-view.v1", "DELETE (D2)", Owner::Wave(3, "chio-core-types")),
    ("chio.economy.effect-dispatch-commit.v1", "DELETE (D2)", Owner::Wave(3, "chio-core-types")),
    ("chio.economy.state-batch.v1", "DELETE (D2)", Owner::Wave(3, "chio-core-types")),
    ("chio.econsim.qualification-matrix.v1", "DELETE (lead ruling Q-B)", Owner::Wave(7, "chio-conformance")),
    ("chio.enterprise.approval-case.v1", "DELETE (D2)", Owner::Wave(5, "chio-enterprise-export")),
    ("chio.enterprise.control-evidence-map.v1", "DELETE (unsigned)", Owner::Wave(5, "chio-enterprise-export")),
    ("chio.enterprise.data-governance-report.v1", "DELETE (unsigned)", Owner::Wave(5, "chio-enterprise-export")),
    ("chio.enterprise.evidence-export-bundle.v1", "DELETE (ruled, w1b 3.4)", Owner::Wave(5, "chio-enterprise-export")),
    ("chio.enterprise.telemetry-projection.v1", "DELETE (unsigned)", Owner::Wave(5, "chio-enterprise-export")),
    ("chio.federation-activation-exchange.v1", "DELETE (ruled, w1b 3.4)", Owner::Card("w2d-federation-quorum-roster")),
    ("chio.federation-qualification-matrix.v1", "DELETE (ruled, w1b 3.4)", Owner::Card("w2d-federation-quorum-roster")),
    ("chio.federation-quorum-report.v1", "DELETE (ruled, w1b 3.4)", Owner::Card("w2d-federation-quorum-roster")),
    ("chio.federation-reputation-clearing.v1", "DELETE (ruled, w1b 3.4)", Owner::Card("w2d-federation-quorum-roster")),
    ("chio.federation.transport.iroh.peer-directory-bundle.v1", "DELETE (lead ruling: iroh deleted whole)", Owner::Wave(4, "chio-federation-transport-iroh")),
    ("chio.federation.transport.peer-auth.v1", "DELETE (lead ruling: iroh deleted whole)", Owner::Wave(4, "chio-federation-transport-iroh")),
    ("chio.financial-agent-passport-presentation-challenge.v1", "DELETE (D1, flow whole)", Owner::Wave(3, "chio-credentials")),
    ("chio.financial-agent-passport-presentation-response.v1", "DELETE (D1 flow whole, with its challenge)", Owner::Wave(3, "chio-credentials")),
    ("chio.financial-agent-passport.source-manifest.v1", "DELETE (D1)", Owner::Wave(3, "chio-credentials")),
    ("chio.financial.cross-issuer-entry-activation-decision.v1", "DELETE (D1)", Owner::Wave(3, "chio-credentials")),
    ("chio.financial.cross-issuer-migration.v1", "DELETE (D1)", Owner::Wave(3, "chio-credentials")),
    ("chio.financial.cross-issuer-trust-pack.v1", "DELETE (D1)", Owner::Wave(3, "chio-credentials")),
    ("chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1", "DELETE (D1)", Owner::Wave(3, "chio-credentials")),
    ("chio.financial.cross-issuer.lifecycle-checkpoint.v1", "DELETE (D1)", Owner::Wave(3, "chio-credentials")),
    ("chio.financial.cross-issuer.lifecycle-generation-pin.v1", "DELETE (D1)", Owner::Wave(3, "chio-credentials")),
    ("chio.financial.cross-issuer.lifecycle-result.v1", "DELETE (D1)", Owner::Wave(3, "chio-credentials")),
    ("chio.finding-pool.store-identity-proof.v1", "DELETE (D1)", Owner::Wave(5, "chio-store-sqlite")),
    ("chio.finding-status-operator-authorization.v1", "DELETE (D2)", Owner::Wave(5, "chio-control-plane")),
    ("chio.frost.authorization-slot-checkpoint.v1", "DELETE (WS3)", Owner::Card("w2d-federation-quorum-roster")),
    ("chio.frost.authorization.v1", "DELETE (WS3)", Owner::Card("w2d-federation-quorum-roster")),
    ("chio.frost.dkg-package.v1", "DELETE (WS3)", Owner::Card("w2d-federation-quorum-roster")),
    ("chio.frost.dkg-round2-sealed.v1", "DELETE (WS3)", Owner::Card("w2d-federation-quorum-roster")),
    ("chio.frost.epoch-checkpoint.v1", "DELETE (WS3)", Owner::Card("w2d-federation-quorum-roster")),
    ("chio.frost.roster.v1", "DELETE (WS3)", Owner::Card("w2d-federation-quorum-roster")),
    ("chio.governed-upstream-call-chain-proof.v1", "DELETE (D2)", Owner::Card("w3a-kernel-authorities")),
    ("chio.guard.decision.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.idp-key-snapshot.v1", "DELETE (D1)", Owner::Wave(3, "chio-core-types")),
    ("chio.iroh.revocation-signer-endorsement.v1", "DELETE (D2)", Owner::Wave(4, "chio-federation-transport-iroh")),
    ("chio.iroh.transport-endorsement.v1", "DELETE (lead ruling Q-D; PeerAuthV1 replaces it)", Owner::Wave(4, "chio-federation-transport-iroh")),
    ("chio.lineage.frontier-signature.v1", "DELETE (D1)", Owner::Wave(5, "chio-lineage")),
    ("chio.obligation.status-proof.v1", "DELETE (D1)", Owner::Wave(2, "chio-credit")),
    ("chio.oracle-conversion-evidence.v1", "DELETE (D2; no PriceOracle role)", Owner::Wave(2, "chio-link")),
    ("chio.parametric.contest.v1", "DELETE (D1)", Owner::Wave(2, "chio-market")),
    ("chio.parametric.evidence-source-checkpoint.v1", "DELETE (D1)", Owner::Wave(2, "chio-market")),
    ("chio.parametric.payout-intent.v1", "DELETE (D1)", Owner::Wave(2, "chio-market")),
    ("chio.parametric.policy.v1", "DELETE (D1)", Owner::Wave(2, "chio-market")),
    ("chio.passkey-capability.v1", "DELETE (D1)", Owner::Card("w3a-kernel-authorities")),
    ("chio.pheromone-deposit.v1", "DELETE (lead ruling Q-A, D2)", Owner::Wave(2, "chio-pheromone")),
    ("chio.pheromone-observation-cost-statement.v1", "DELETE (lead ruling Q-A, D2)", Owner::Wave(2, "chio-pheromone")),
    ("chio.pheromone-observation-cost-verifier-root.v1", "DELETE (lead ruling Q-A, D2)", Owner::Wave(2, "chio-pheromone")),
    ("chio.pheromone-transit-policy.v1", "DELETE (lead ruling Q-A, D2)", Owner::Wave(2, "chio-pheromone-runtime")),
    ("chio.pheromone.peer-directory-bundle.v1", "DELETE (lead ruling Q-A, D2)", Owner::Wave(2, "chio-pheromone-relay")),
    ("chio.pheromone.relay-alert-assurance-archive-package-manifest.v1", "DELETE (lead ruling Q-A, with the relay setup)", Owner::Wave(2, "chio-pheromone")),
    ("chio.pheromone.relay-alert-assurance-export-manifest.v1", "DELETE (lead ruling Q-A, with the relay setup)", Owner::Wave(2, "chio-pheromone")),
    ("chio.pheromone.relay-http-request.v1", "DELETE (lead ruling Q-A, with the relay setup)", Owner::Wave(2, "chio-pheromone")),
    ("chio.policy.activation-receipt-signature.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.policy.activation-receipt.v1", "DELETE (body tag)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.policy.bundle.v1", "DELETE (unsigned)", Owner::Wave(3, "chio-core-types")),
    ("chio.portable-agent-passport.v1", "DELETE (ruled, w1b 3.4)", Owner::Card("w2c-kernel-core")),
    ("chio.proof-room.fixture-catalog.v1", "DELETE (unsigned)", Owner::Wave(5, "chio-proof-room")),
    ("chio.proof-room.fixture-root-catalog.v1", "DELETE (unsigned)", Owner::Wave(6, "chio-cli")),
    ("chio.proof-room.receipt-evidence.v1", "DELETE (D2)", Owner::Wave(5, "chio-proof-room")),
    ("chio.proof-room.verifier-report.v1", "DELETE (unsigned)", Owner::Wave(6, "chio-cli")),
    ("chio.proof.docker-quickstart-evidence.v1", "DELETE (unsigned)", Owner::Wave(6, "chio-cli")),
    ("chio.proof.first-run.capability-proof.v1", "DELETE (folded into `chio.capability.proof.v1`, which is D2 DELETE)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.proof.first-run.command-log.v1", "DELETE (unsigned)", Owner::Wave(6, "chio-cli")),
    ("chio.proof.first-run.guard-report.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.proof.release-truth.v1", "DELETE (unsigned)", Owner::Wave(7, "scripts/")),
    ("chio.provenance-stamp.v1", "DELETE (D1)", Owner::Wave(4, "chio-tool-call-fabric")),
    ("chio.public-settlement-verifier-report.v1", "DELETE (unsigned)", Owner::Wave(2, "chio-web3")),
    ("chio.regulatory.receipt-export.v1", "DELETE (D1)", Owner::Wave(4, "chio-http-core")),
    ("chio.request.digest.v1", "DELETE (unsigned)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.request_lineage_record.v1", "DELETE (unsigned)", Owner::Card("w3a-kernel-authorities")),
    ("chio.response.digest.v1", "DELETE (unsigned)", Owner::Wave(3, "chio-core-types")),
    ("chio.revocation-request.v1", "DELETE (schema only)", Owner::Wave(3, "chio-core-types")),
    ("chio.runtime-attestation.reference-values.v1", "DELETE (D1)", Owner::Wave(2, "chio-appraisal")),
    ("chio.runtime-attestation.trust-bundle.v1", "DELETE (D1)", Owner::Wave(2, "chio-appraisal")),
    ("chio.runtime-attestation.verifier-descriptor.v1", "DELETE (D1)", Owner::Wave(2, "chio-appraisal")),
    ("chio.runtime.admission-report.v1", "DELETE (D1)", Owner::Wave(3, "chio-runtime-core")),
    ("chio.runtime.attack-simulation-report-signature.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.attack-simulation-report.v1", "DELETE (body tag)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.chaos-run-report-signature.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.chaos-run-report.v1", "DELETE (body tag)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.execution-lease-signature.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.execution-lease.v1", "DELETE (body tag)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.revocation-freshness-proof-signature.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.revocation-freshness-proof.v1", "DELETE (body tag)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.sandbox-attestation-signature.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.sandbox-attestation.v1", "DELETE (body tag)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.terminal-receipt-signature.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.terminal-receipt.v1", "DELETE (body tag)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.tool-server-ack-signature.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.tool-server-ack.v1", "DELETE (body tag)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.trusted-time-proof-signature.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.runtime.trusted-time-proof.v1", "DELETE (body tag)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.settlement-closure.v1", "DELETE (schema only)", Owner::Wave(3, "chio-core-types")),
    ("chio.signed-security-event.v1", "DELETE (D2; no SecurityEventProducer role)", Owner::Wave(5, "chio-security-kernel")),
    ("chio.signed-watermark-envelope.v1", "DELETE (D1)", Owner::Wave(5, "chio-decoy")),
    ("chio.signer-readiness-probe.v1", "DELETE (lead ruling, 2026-12-12: readiness comes from the fail-closed post-sign self-check)", Owner::Wave(5, "chio-control-plane")),
    ("chio.swarm.route-plan-receipt-signature.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.tee-bless-audit.v1", "DELETE (D1)", Owner::Wave(7, "chio-replay-corpus")),
    ("chio.trace-observation.v1", "DELETE (D3 TraceObserver ruling, D2)", Owner::Wave(6, "chio-cli")),
    ("chio.transparency.inclusion-proof.v1", "DELETE (unsigned)", Owner::Wave(3, "chio-selective-disclosure")),
    ("chio.transparency.receipt-inclusion-proof.v1", "DELETE (unsigned)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.trust.key-state.v1", "DELETE (unsigned)", Owner::Wave(3, "chio-selective-disclosure")),
    ("chio.trust.reputation-import-report.v1", "DELETE (D2)", Owner::Wave(5, "chio-trust-market-context")),
    ("chio.trust.root.v1", "DELETE (D2)", Owner::Wave(5, "chio-transaction-passport")),
    ("chio.trust.scorecard-snapshot.v1", "DELETE (D2)", Owner::Wave(5, "chio-trust-market-context")),
    ("chio.web3-settlement-dispatch.v1", "DELETE (ruled, w1b 11)", Owner::Wave(2, "chio-web3")),
    ("chio.web3-settlement-execution-receipt.v1", "DELETE (ruled, w1b 11)", Owner::Wave(3, "chio-settle")),
    ("chio.web3-settlement-proof-bundle.v1", "DELETE (D2)", Owner::Wave(2, "chio-web3")),
    ("chio.work-dispatch-permit.v1", "DELETE (D1)", Owner::Wave(5, "chio-workflow")),
    ("chio.work-offer.v1", "DELETE (D1)", Owner::Wave(5, "chio-workflow")),
    ("chio.work-selection.v1", "DELETE (D1)", Owner::Wave(5, "chio-workflow")),
    ("chio.work-subdivision.v1", "DELETE (D1)", Owner::Wave(5, "chio-workflow")),
    ("chio.workflow-receipt.v1", "DELETE (D2; lead ruling, 2026-12-12: the loopback signer is a fixture; the deleting card removes the loopback re-sign and the `chio runtime loopback` CLI path together, and no hard-coded seed ships in a release binary)", Owner::Wave(3, "chio-attest-loopback")),
    ("chio.workflow.preflight-plan.v1", "DELETE (unsigned)", Owner::Wave(5, "chio-workflow-preflight")),
    ("chio.workflow.preflight-report.v1", "DELETE (unsigned)", Owner::Wave(5, "chio-workflow-preflight")),
];

/// Signing or verifying paths the ruled table deletes whose schema id keeps
/// its home.
///
/// The id stays in its role row; only this producer goes. The owner removes
/// the producer, then the entry. The w9 gate requires this list to be empty
/// too.
///
/// `(schema id it signs under, producer, rule that deletes it, owner)`.
pub const PRODUCERS_DELETED_PENDING_REMOVAL: &[(&str, &str, &str, Owner)] = &[(
    "chio.receipt.v1",
    "chio-control-plane trust_control::build_scim_deprovision_receipt (SCIM deprovision receipt)",
    "DELETE (lead ruling Q-C: nothing verifies it as its own id)",
    Owner::Wave(5, "chio-control-plane"),
), (
    "chio.marketplace.listing-pricing-hint.v1",
    "chio-listing discovery::search and its pricing-hint verifier branch",
    "DELETE (lead change request, 2026-12-12: market purchase ids are LIVE; only this branch goes)",
    Owner::Wave(2, "chio-listing"),
)];
