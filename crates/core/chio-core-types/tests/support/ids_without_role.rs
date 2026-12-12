//! Registered wrapper ids that no role may sign yet.
//!
//! Every `RoleSigner` refuses an id on this list, and `ensure_schema_role`
//! refuses it for every role. No id joins or leaves this list without a
//! ruling. The body freeze and the wave cards shrink it, each by moving an
//! id to a role row or deleting the id.
//!
//! This list is about roles. `pending_body_freeze.rs` is separate: it names
//! the ids that have no registry metadata yet.
//!
//! `every_registered_signed_id_has_exactly_one_home` checks it against the
//! compiled registry: each registered id is in exactly one of a role row,
//! the any-role set, or this list.

/// `(schema id, why it has no role)`.
pub const IDS_WITHOUT_ROLE: &[(&str, &str)] = &[
    (
        "chio.active-response-policy-authority-request.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.active-response-policy-authority-response.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.ag-ui-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.agent-web-proof-envelope.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.agent-web.external-projection-manifest.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.agent-web.interop-verifier-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.anchor-inclusion-proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.anchor-proof-bundle.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.anchor_batch.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.attest.selective-disclosure-proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.autonomous-comparison-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.autonomous-drift-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.autonomous-execution-decision.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.autonomous-pricing-authority-envelope.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.autonomous-pricing-decision.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.autonomous-pricing-input.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.autonomous-rollback-plan.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.bbs-projection.manifest.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.behavioral-feed.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-admin-control-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-admin-mutation-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-audit-comparison.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-audit-runner-authorization.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-authority-request.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-authority-response.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-capability.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-execution-failure-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-execution-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-privileged-audit-challenge.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-register-attempt-authorization.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.broker-request-proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.call_chain_continuation.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.capability.proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.capital-pool-optimization.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.capital-pool-simulation-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.comptroller.surface-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.cross-issuer-migration.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.crypto.verification-context.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.declassification-grant.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.disclosure.capsule.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.disclosure.crypto-context-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.disclosure.leakage-ledger.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.disclosure.lineage-verifier-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.disclosure.verifier-privacy-profile.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.economy.anchor-view.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.economy.effect-dispatch-commit.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.economy.state-batch.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.econsim.qualification-matrix.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.enterprise.approval-case.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.enterprise.control-evidence-map.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.enterprise.data-governance-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.enterprise.evidence-export-bundle.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.enterprise.telemetry-projection.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.federated-delegation-policy.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.federation-activation-exchange.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.federation-qualification-matrix.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.federation-quorum-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.federation-reputation-clearing.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.financial-agent-passport-presentation-challenge.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.financial-agent-passport.source-manifest.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.financial.cross-issuer-entry-activation-decision.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.financial.cross-issuer-migration.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.financial.cross-issuer-trust-pack.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.financial.cross-issuer.lifecycle-checkpoint.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.financial.cross-issuer.lifecycle-generation-pin.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.financial.cross-issuer.lifecycle-result.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.finding-pool.store-identity-proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.finding-status-operator-authorization.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.frost.authorization-slot-checkpoint.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.frost.authorization.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.frost.dkg-package.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.frost.dkg-round2-sealed.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.frost.epoch-checkpoint.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.frost.roster.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.governed-upstream-call-chain-proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.guard.decision.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.http-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.idp-key-snapshot.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.iroh.revocation-signer-endorsement.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.lineage.frontier-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.lineage.signed-subgraph.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.auto-bind.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.bound-coverage.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.claim-adjudication.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.claim-dispute.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.claim-package.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.claim-payout-instruction.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.claim-payout-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.claim-response.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.claim-settlement-instruction.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.claim-settlement-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.placement.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.pricing-authority.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.provider.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.quote-request.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.market.quote-response.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.marketplace.accepted-bid.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.marketplace.ask-response.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.marketplace.bid-request.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.marketplace.listing-pricing-hint.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.marketplace.reservation-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.mcp.operator-approval.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.mcp.session-credential-call.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.mcp.session-credential.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.obligation.status-proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.oracle-conversion-evidence.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.parametric.contest.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.parametric.evidence-source-checkpoint.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.parametric.payout-intent.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.parametric.policy.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.passkey-capability.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.pheromone-deposit.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.pheromone-observation-cost-statement.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.pheromone-observation-cost-verifier-root.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.pheromone-transit-policy.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.pheromone.peer-directory-bundle.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.pheromone.relay-alert-assurance-archive-package-manifest.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.pheromone.relay-alert-assurance-export-manifest.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.pheromone.relay-http-request.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.policy.activation-receipt-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.policy.activation-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.policy.bundle.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.portable-agent-passport.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.portable-negative-event.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.portable-reputation-summary.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.process.container-launch.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.process.swarm-profile.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.proof-room.bundle.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.proof-room.fixture-catalog.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.proof-room.fixture-root-catalog.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.proof-room.receipt-evidence.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.proof-room.verifier-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.proof.docker-quickstart-evidence.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.proof.first-run.capability-proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.proof.first-run.command-log.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.proof.first-run.guard-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.proof.first-run.trust-roots.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.proof.release-truth.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.provenance-stamp.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.public-discovery-transparency.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.public-issuer-discovery.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.public-settlement-verifier-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.public-verifier-discovery.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.registry.governance-case.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.registry.governance-charter.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.registry.listing.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.registry.market-fee-schedule.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.registry.market-penalty.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.registry.namespace.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.registry.trust-activation.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.regulatory.receipt-export.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.release-qualification-manifest.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.reputation-credential.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.request.digest.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.request_lineage_record.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.response.digest.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.revocation-request.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime-attestation-evidence.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime-attestation.appraisal-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime-attestation.appraisal-result.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime-attestation.reference-values.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime-attestation.trust-bundle.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime-attestation.verifier-descriptor.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.admission-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.attack-simulation-report-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.attack-simulation-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.chaos-run-report-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.chaos-run-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.execution-lease-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.execution-lease.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.revocation-freshness-proof-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.revocation-freshness-proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.sandbox-attestation-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.sandbox-attestation.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.terminal-receipt-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.terminal-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.tool-server-ack-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.tool-server-ack.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.trusted-time-proof-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.runtime.trusted-time-proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.settlement-closure.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.signed-security-event.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.signed-watermark-envelope.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.swarm.delegation-witness-hop-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.swarm.route-plan-receipt-signature.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.tee-bless-audit.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.trace-observation.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.transaction-passport.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.transparency.inclusion-proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.transparency.receipt-inclusion-proof.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.trust.key-state.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.trust.reputation-import-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.trust.root.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.trust.scorecard-snapshot.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.underwriting.decision.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.underwriting.policy-input.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.web3-settlement-dispatch.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.web3-settlement-execution-receipt.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.web3-settlement-proof-bundle.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.work-dispatch-permit.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.work-offer.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.work-selection.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.work-subdivision.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.workflow.preflight-plan.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
    (
        "chio.workflow.preflight-report.v1",
        "no role assigned at w1b; see role-table-rediff",
    ),
];
