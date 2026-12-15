# Chio Wire Schemas v1

These files are the machine-readable schema contract for the shipped native Chio
message families defined in [WIRE_PROTOCOL.md](../../../WIRE_PROTOCOL.md).

The JSON Schema documents in this directory are the source of truth for the
Chio v1 wire contract. Any SDK, codegen pipeline, or conformance harness that
needs to validate Chio payloads should resolve types from these files first
and treat hand-typed bindings as derived artifacts.

Directory layout:

- `agent/`
  - `tool_call_request.schema.json`
  - `list_capabilities.schema.json`
  - `heartbeat.schema.json`
- `kernel/`
  - `tool_call_chunk.schema.json`
  - `tool_call_response.schema.json`
  - `execution_nonce.schema.json`
  - `capability_list.schema.json`
  - `capability_revoked.schema.json`
  - `heartbeat.schema.json`
- `result/`
  - `ok.schema.json`
  - `stream_complete.schema.json`
  - `pending_approval.schema.json`
  - `cancelled.schema.json`
  - `incomplete.schema.json`
  - `err.schema.json`
- `error/`
  - `capability_denied.schema.json`
  - `capability_expired.schema.json`
  - `capability_revoked.schema.json`
  - `policy_denied.schema.json`
  - `tool_server_error.schema.json`
  - `internal_error.schema.json`
- `capability/` - capability tokens, grants, revocation envelopes, and the
  `chio.capability-presentation.v1` envelope (`presentation.schema.json`).
- `jsonrpc/` - JSON-RPC framing used by the hosted MCP HTTP edge.
- `provenance/` - provenance and attestation records emitted by the kernel.
- `receipt/` - signed receipts produced after tool calls complete, the
  `chio.receipt-disclosure.v1` opening (`disclosure.schema.json`), and the
  signed `chio.settlement-closure.v1` (`settlement-closure.schema.json`).
- `root_authority/` - anchored-root artifacts: `root_anchor` and the shared
  definitions (`root-anchor.schema.json`), the delegation context, the signed
  root policy, the enterprise provider identity projection, the signed
  identity-provider key snapshot, the verifier trust file, and the signed
  caller revocation request. Valid and invalid instances live under
  `root_authority/examples/`; `scripts/check-root-authority-schema-examples.py`
  checks them, each invalid instance against the error path and keyword in
  `examples/invalid-expectations.json`.

Source-of-truth pointers:

- The Rust types backing these schemas live in `crates/core/chio-core-types`. When
  Rust types and these schemas disagree, fix the schema or the type so they
  match again before shipping.
- Cross-language conformance vectors live under `tests/bindings/vectors/`
  (canonical JSON, capability, hashing, manifest, receipt, security, signing).
  SDKs in other languages must round-trip those vectors through their
  generated bindings.

<!-- BEGIN generated signed-artifact schemas -->

Signed-artifact bodies generated from recorded examples by
`scripts/gen-signed-artifact-schemas.py`:

- `chio.active-response-artifact-authority-attestation.v1`: `kernel/active-response-artifact-authority-attestation.schema.json`
- `chio.active-response-policy-authority-request.v1`: `kernel/active-response-policy-authority-request.schema.json`
- `chio.active-response-policy-authority-response.v1`: `kernel/active-response-policy-authority-response.schema.json`
- `chio.active-response-submission.v1`: `kernel/active-response-submission.schema.json`
- `chio.agent-passport-presentation-response.v1`: `trust/agent-passport-presentation-response.schema.json`
- `chio.agent-web-proof-envelope.v1`: `agent-web/agent-web-proof-envelope-body.schema.json`
- `chio.aggregate-budget-root.v1`: `capability/aggregate-budget-root-body.schema.json`
- `chio.anchor_batch.v1`: `anchor/anchor-batch-body.schema.json`
- `chio.authority-lifecycle.v1`: `kernel/authority-lifecycle.schema.json`
- `chio.authority-snapshot.v1`: `kernel/authority-snapshot.schema.json`
- `chio.autonomous-comparison-report.v1`: `economy/autonomous-comparison-report.schema.json`
- `chio.autonomous-drift-report.v1`: `economy/autonomous-drift-report.schema.json`
- `chio.autonomous-execution-decision.v1`: `economy/autonomous-execution-decision.schema.json`
- `chio.autonomous-pricing-authority-envelope.v1`: `economy/autonomous-pricing-authority-envelope.schema.json`
- `chio.autonomous-pricing-decision.v1`: `economy/autonomous-pricing-decision.schema.json`
- `chio.autonomous-pricing-input.v1`: `economy/autonomous-pricing-input.schema.json`
- `chio.autonomous-rollback-plan.v1`: `economy/autonomous-rollback-plan.schema.json`
- `chio.behavioral-feed.v1`: `kernel/behavioral-feed.schema.json`
- `chio.broker-privileged-audit-challenge.v1`: `security/broker-privileged-audit-challenge-body.schema.json`
- `chio.budget-snapshot-anchor-commitment.v1`: `kernel/budget-snapshot-anchor-commitment.schema.json`
- `chio.caller-delivery-report.v1`: `kernel/caller-delivery-report-body.schema.json`
- `chio.caller-dispatch-authorization.v1`: `kernel/caller-dispatch-authorization-body.schema.json`
- `chio.capability-lease.v1`: `federation/capability-lease-body.schema.json`
- `chio.capability.proof.v1`: `transaction/capability-proof-body.schema.json`
- `chio.capability.v1`: `capability/capability-body.schema.json`
- `chio.capital-pool-optimization.v1`: `economy/capital-pool-optimization.schema.json`
- `chio.capital-pool-simulation-report.v1`: `economy/capital-pool-simulation-report.schema.json`
- `chio.certify.check.v1`: `certify/check.schema.json`
- `chio.channel.close.v1`: `economy/channel-close-body.schema.json`
- `chio.channel.dispute.v1`: `economy/channel-dispute-body.schema.json`
- `chio.channel.funding-acknowledgement.v1`: `economy/channel-funding-acknowledgement-body.schema.json`
- `chio.channel.funding-evidence.v1`: `economy/channel-funding-evidence-body.schema.json`
- `chio.channel.open-intent.v1`: `economy/channel-open-intent-body.schema.json`
- `chio.channel.open.v1`: `economy/channel-open-body.schema.json`
- `chio.channel.release-authorization.v1`: `economy/channel-release-authorization-body.schema.json`
- `chio.channel.reservation.v1`: `economy/channel-reservation-body.schema.json`
- `chio.channel.state.v1`: `economy/channel-state-body.schema.json`
- `chio.channel.terminal-outcome-commitment.v1`: `economy/channel-terminal-outcome-commitment-body.schema.json`
- `chio.checkpoint_statement.v1`: `kernel/checkpoint-statement.schema.json`
- `chio.child-request-receipt.v1`: `receipt/child-request-receipt.schema.json`
- `chio.clearing.atom-transformation.v1`: `economy/clearing-atom-transformation-body.schema.json`
- `chio.clearing.input-manifest.v1`: `economy/clearing-input-manifest-body.schema.json`
- `chio.clearing.netting-round-core.v1`: `economy/clearing-netting-round-core-body.schema.json`
- `chio.clearing.output-manifest.v1`: `economy/clearing-output-manifest-body.schema.json`
- `chio.clearing.participant-acceptance.v1`: `economy/clearing-participant-acceptance-body.schema.json`
- `chio.clearing.participant-snapshot-acknowledgement.v1`: `economy/clearing-participant-snapshot-acknowledgement-body.schema.json`
- `chio.clearing.participant-snapshot.v1`: `economy/clearing-participant-snapshot-body.schema.json`
- `chio.clearing.participant-statement.v1`: `economy/clearing-participant-statement-body.schema.json`
- `chio.clearing.round-abort.v1`: `economy/clearing-round-abort-body.schema.json`
- `chio.clearing.round-finalization.v1`: `economy/clearing-round-finalization-body.schema.json`
- `chio.clearing.round-satisfaction.v1`: `economy/clearing-round-satisfaction-body.schema.json`
- `chio.clearing.settlement-intent.v1`: `economy/clearing-settlement-intent-body.schema.json`
- `chio.clearing.settlement-reconciliation.v1`: `economy/clearing-settlement-reconciliation-body.schema.json`
- `chio.clearing.zero-dispatch-proof.v1`: `economy/clearing-zero-dispatch-proof-body.schema.json`
- `chio.clearing.zero-intent-reconciliation.v1`: `economy/clearing-zero-intent-reconciliation-body.schema.json`
- `chio.cluster-budget-anchor-signature.v1`: `trust-control/cluster-budget-anchor-body.schema.json`
- `chio.cluster.peer-signature.v1`: `trust-control/cluster-peer-request-body.schema.json`
- `chio.commerce.escrow-acceptance.v1`: `commerce/commerce-escrow-acceptance-body.schema.json`
- `chio.commerce.federation-trust-bundle.v1`: `commerce/commerce-federation-trust-bundle-body.schema.json`
- `chio.commerce.payment-lifecycle.v1`: `commerce/commerce-payment-lifecycle-body.schema.json`
- `chio.commerce.provider-discovery-snapshot.v1`: `commerce/commerce-provider-discovery-snapshot-body.schema.json`
- `chio.commerce.provider-passport.v1`: `commerce/commerce-provider-passport-body.schema.json`
- `chio.commerce.provider-selection-report.v1`: `commerce/commerce-provider-selection-report-body.schema.json`
- `chio.commerce.reputation-snapshot.v1`: `commerce/commerce-reputation-snapshot-body.schema.json`
- `chio.commerce.reservation-receipt.v1`: `commerce/commerce-reservation-receipt-body.schema.json`
- `chio.commerce.sla-commitment.v1`: `commerce/commerce-sla-commitment-body.schema.json`
- `chio.commerce.sla-performance-report.v1`: `commerce/commerce-sla-performance-report-body.schema.json`
- `chio.compliance.certificate.v1`: `compliance/certificate.schema.json`
- `chio.credit.bond.v1`: `credit/bond.schema.json`
- `chio.credit.capital-allocation.v1`: `credit/capital-allocation.schema.json`
- `chio.credit.capital-authority-step-proof.v1`: `credit/capital-authority-step-proof.schema.json`
- `chio.credit.capital-book.v1`: `credit/capital-book.schema.json`
- `chio.credit.capital-instruction.v1`: `credit/capital-instruction.schema.json`
- `chio.credit.exposure-ledger.v1`: `credit/exposure-ledger.schema.json`
- `chio.credit.facility-bind.v1`: `economy/credit-facility-bind-body.schema.json`
- `chio.credit.facility.v1`: `credit/facility.schema.json`
- `chio.credit.iou-envelope.v1`: `credit/iou-envelope.schema.json`
- `chio.credit.loss-lifecycle.v1`: `credit/loss-lifecycle.schema.json`
- `chio.credit.provider-risk-package.v1`: `credit/provider-risk-package.schema.json`
- `chio.credit.receivable-iou-envelope.v1`: `economy/credit-receivable-iou-envelope-body.schema.json`
- `chio.credit.scorecard.v1`: `credit/scorecard.schema.json`
- `chio.cross-issuer-migration.v1`: `federation/cross-issuer-migration.schema.json`
- `chio.cumulative-approval-root.v1`: `capability/cumulative-approval-root-body.schema.json`
- `chio.declassification-grant.v1`: `security/declassification-grant-body.schema.json`
- `chio.delegation-link.v1`: `capability/delegation-link.schema.json`
- `chio.disclosure.crypto-context-report.v1`: `disclosure/disclosure-crypto-context-report-body.schema.json`
- `chio.dpop_proof.v1`: `kernel/dpop-proof-body.schema.json`
- `chio.economy.anchor-view.v1`: `economy/economy-anchor-view-body.schema.json`
- `chio.economy.effect-dispatch-commit.v1`: `economy/economy-effect-dispatch-commit-body.schema.json`
- `chio.economy.state-batch.v1`: `economy/economy-state-batch-body.schema.json`
- `chio.enterprise-migration-transition.v1`: `federation/enterprise-migration-transition.schema.json`
- `chio.enterprise.approval-case.v1`: `enterprise/enterprise-approval-case-body.schema.json`
- `chio.evidence_export_commitment.v1`: `kernel/evidence-export-commitment.schema.json`
- `chio.execution_nonce.v1`: `kernel/execution-nonce-body.schema.json`
- `chio.factor.assignment-acknowledgement.v1`: `economy/factor-assignment-acknowledgement-body.schema.json`
- `chio.factor.assignment-agreement.v1`: `economy/factor-assignment-agreement-body.schema.json`
- `chio.factor.assignment-bind-authorization.v1`: `economy/factor-assignment-bind-authorization-body.schema.json`
- `chio.factor.assignment-not-applied.v1`: `economy/factor-assignment-not-applied-body.schema.json`
- `chio.federated-delegation-policy.v1`: `federation/federated-delegation-policy.schema.json`
- `chio.federation-kernel-handshake.v1`: `federation/federation-kernel-handshake.schema.json`
- `chio.federation-open-admission-policy.v1`: `federation/federation-open-admission-policy.schema.json`
- `chio.federation-policy.v1`: `federation/federation-policy.schema.json`
- `chio.financial-agent-passport-presentation-challenge.v1`: `trust/financial-agent-passport-presentation-challenge-body.schema.json`
- `chio.financial-agent-passport-presentation-response.v1`: `trust/financial-agent-passport-presentation-response.schema.json`
- `chio.financial-agent-passport.source-manifest.v1`: `trust/financial-agent-passport-source-manifest-body.schema.json`
- `chio.financial.cross-issuer-entry-activation-decision.v1`: `financial/cross-issuer-entry-activation-decision.schema.json`
- `chio.financial.cross-issuer-migration.v1`: `financial/cross-issuer-migration.schema.json`
- `chio.financial.cross-issuer-trust-pack.v1`: `financial/cross-issuer-trust-pack.schema.json`
- `chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1`: `financial/cross-issuer-lifecycle-checkpoint-pin.schema.json`
- `chio.financial.cross-issuer.lifecycle-checkpoint.v1`: `financial/cross-issuer-lifecycle-checkpoint.schema.json`
- `chio.financial.cross-issuer.lifecycle-generation-pin.v1`: `financial/cross-issuer-lifecycle-generation-pin.schema.json`
- `chio.financial.cross-issuer.lifecycle-result.v1`: `financial/cross-issuer-lifecycle-result.schema.json`
- `chio.fincred.premium-history.v1`: `trust/fincred-premium-history-body.schema.json`
- `chio.fincred.settlement-reliability.v1`: `trust/fincred-settlement-reliability-body.schema.json`
- `chio.fincred.source-checkpoint.v1`: `trust/fincred-source-checkpoint-body.schema.json`
- `chio.fincred.source-completeness-attestation.v1`: `trust/fincred-source-completeness-attestation-body.schema.json`
- `chio.fincred.source-member.v1`: `trust/fincred-source-member-body.schema.json`
- `chio.finding-pool.store-identity-proof.v1`: `finding/store-identity-proof.schema.json`
- `chio.finding-status-operator-authorization.v1`: `finding/status-operator-authorization.schema.json`
- `chio.finding.admission.v1`: `finding/finding-admission-body.schema.json`
- `chio.finding.anchor-checkpoint-publication.v1`: `finding/anchor-checkpoint-publication.schema.json`
- `chio.finding.audit-epoch.v1`: `finding/finding-audit-epoch-body.schema.json`
- `chio.finding.audit-report.v1`: `finding/finding-audit-report-body.schema.json`
- `chio.finding.audit-round-authorization.v1`: `finding/finding-audit-round-authorization-body.schema.json`
- `chio.finding.audit-seed-witness.v1`: `finding/audit-seed-witness.schema.json`
- `chio.finding.authority-status.v1`: `finding/finding-authority-status-body.schema.json`
- `chio.finding.bond-backing.v1`: `finding/finding-bond-backing-body.schema.json`
- `chio.finding.bond-store-snapshot.v1`: `finding/bond-store-snapshot.schema.json`
- `chio.finding.challenge-enforcement.v1`: `finding/finding-challenge-enforcement-body.schema.json`
- `chio.finding.challenge-outcome.v1`: `finding/finding-challenge-outcome-body.schema.json`
- `chio.finding.challenge-verifier-profile.v1`: `finding/finding-challenge-verifier-profile-body.schema.json`
- `chio.finding.challenge.v1`: `finding/finding-challenge-body.schema.json`
- `chio.finding.claim-allocation.v1`: `finding/finding-claim-allocation-body.schema.json`
- `chio.finding.failed-delivery.v1`: `finding/finding-failed-delivery-body.schema.json`
- `chio.finding.finalized-bond-snapshot.v1`: `finding/finding-finalized-bond-snapshot-body.schema.json`
- `chio.finding.hosted-api-key-lifecycle.v1`: `finding/hosted-api-key-lifecycle.schema.json`
- `chio.finding.hosted-archive-manifest.v1`: `finding/hosted-archive-manifest.schema.json`
- `chio.finding.hosted-authority-transition.v1`: `finding/hosted-authority-transition.schema.json`
- `chio.finding.hosted-canary-observation.v1`: `finding/hosted-canary-observation.schema.json`
- `chio.finding.hosted-gc-receipt.v1`: `finding/hosted-gc-receipt.schema.json`
- `chio.finding.hosted-journal-checkpoint.v1`: `finding/hosted-journal-checkpoint.schema.json`
- `chio.finding.hosted-legal-hold.v1`: `finding/hosted-legal-hold.schema.json`
- `chio.finding.hosted-principal-lifecycle.v1`: `finding/hosted-principal-lifecycle.schema.json`
- `chio.finding.hosted-principal-replication-event.v1`: `finding/hosted-principal-replication-event.schema.json`
- `chio.finding.hosted-quota-alert.v1`: `finding/hosted-quota-alert.schema.json`
- `chio.finding.hosted-replication-check.v1`: `finding/hosted-replication-check.schema.json`
- `chio.finding.hosted-replication-event.v1`: `finding/hosted-replication-event.schema.json`
- `chio.finding.hosted-restore-verification.v1`: `finding/hosted-restore-verification.schema.json`
- `chio.finding.hosted-sqlite-import-batch.v1`: `finding/hosted-sqlite-import-batch.schema.json`
- `chio.finding.hosted.aggregate-checkpoint.v1`: `finding/hosted-aggregate-checkpoint.schema.json`
- `chio.finding.key-revocation.v1`: `finding/finding-key-revocation-body.schema.json`
- `chio.finding.liability.v1`: `finding/finding-liability-body.schema.json`
- `chio.finding.market-terms.v1`: `finding/finding-market-terms-body.schema.json`
- `chio.finding.operator-purchase-job.v1`: `finding/operator-purchase-job.schema.json`
- `chio.finding.pool-allocation.v1`: `finding/finding-pool-allocation-body.schema.json`
- `chio.finding.pool-debit-authorization.v1`: `finding/pool-debit-authorization.schema.json`
- `chio.finding.purchase-record.v1`: `finding/finding-purchase-record-body.schema.json`
- `chio.finding.purchase-result.v1`: `finding/finding-purchase-result-body.schema.json`
- `chio.finding.seller-authorization.v1`: `finding/finding-seller-authorization-body.schema.json`
- `chio.finding.status-epoch.v1`: `finding/finding-status-epoch-body.schema.json`
- `chio.finding.status-intent-submission.v1`: `finding/status-intent-submission.schema.json`
- `chio.finding.v1`: `finding/finding-body.schema.json`
- `chio.finding.verified-fix-submission.v1`: `finding/finding-verified-fix-submission-body.schema.json`
- `chio.finding.verifier-report.v1`: `finding/finding-verifier-report-body.schema.json`
- `chio.finding.voluntary-retraction-receipt.v1`: `finding/voluntary-retraction-receipt.schema.json`
- `chio.finding.voluntary-retraction.v1`: `finding/finding-voluntary-retraction-body.schema.json`
- `chio.finding.worker-attested-result.v1`: `finding/worker-attested-result.schema.json`
- `chio.finding.worker-capability.v1`: `finding/worker-capability.schema.json`
- `chio.fiscal.activation.v1`: `fiscal/fiscal-activation-body.schema.json`
- `chio.fiscal.approval.v1`: `fiscal/fiscal-approval-body.schema.json`
- `chio.fiscal.charter.v1`: `fiscal/fiscal-charter-body.schema.json`
- `chio.fiscal.consumer-readiness.v1`: `fiscal/fiscal-consumer-readiness-body.schema.json`
- `chio.fiscal.continuity-checkpoint.v1`: `fiscal/fiscal-continuity-checkpoint-body.schema.json`
- `chio.fiscal.proposal-admission.v1`: `fiscal/fiscal-proposal-admission-body.schema.json`
- `chio.fiscal.proposal.v1`: `fiscal/fiscal-proposal-body.schema.json`
- `chio.fiscal.schedule.v1`: `fiscal/fiscal-schedule-body.schema.json`
- `chio.frost.authorization-slot-checkpoint.v1`: `frost/frost-authorization-slot-checkpoint-body.schema.json`
- `chio.frost.dkg-round2-sealed.v1`: `frost/frost-dkg-round2-sealed-body.schema.json`
- `chio.frost.epoch-checkpoint.v1`: `frost/frost-epoch-checkpoint-body.schema.json`
- `chio.frost.roster.v1`: `frost/frost-roster-body.schema.json`
- `chio.governance-receipt.v1`: `federation/governance-receipt-body.schema.json`
- `chio.governed-approval-token.v1`: `capability/governed-approval-token-body.schema.json`
- `chio.guard.decision.v1`: `transaction/guard-decision-body.schema.json`
- `chio.http-receipt.v1`: `receipt/http-receipt.schema.json`
- `chio.idp-key-snapshot.v1`: `root_authority/idp-key-snapshot-body.schema.json`
- `chio.key-binding-certificate.v1`: `trust/key-binding-certificate.schema.json`
- `chio.key-log.checkpoint.v1`: `security/key-log-checkpoint-body.schema.json`
- `chio.key-log.witness-statement.v1`: `security/witness-statement.schema.json`
- `chio.keyring.artifact-signature.v1`: `security/keyring-artifact-signature-body.schema.json`
- `chio.lineage.frontier-signature.v1`: `lineage/frontier-signature.schema.json`
- `chio.lineage.signed-subgraph.v1`: `lineage/lineage-signed-subgraph-body.schema.json`
- `chio.market.auto-bind.v1`: `market/auto-bind.schema.json`
- `chio.market.bound-coverage.v1`: `market/bound-coverage.schema.json`
- `chio.market.claim-adjudication.v1`: `market/claim-adjudication.schema.json`
- `chio.market.claim-dispute.v1`: `market/claim-dispute.schema.json`
- `chio.market.claim-package.v1`: `market/claim-package.schema.json`
- `chio.market.claim-payout-instruction.v1`: `market/claim-payout-instruction.schema.json`
- `chio.market.claim-payout-receipt.v1`: `market/claim-payout-receipt.schema.json`
- `chio.market.claim-response.v1`: `market/claim-response.schema.json`
- `chio.market.claim-settlement-instruction.v1`: `market/claim-settlement-instruction.schema.json`
- `chio.market.claim-settlement-receipt.v1`: `market/claim-settlement-receipt.schema.json`
- `chio.market.placement.v1`: `market/placement.schema.json`
- `chio.market.pricing-authority.v1`: `market/pricing-authority.schema.json`
- `chio.market.provider.v1`: `market/provider.schema.json`
- `chio.market.quote-request.v1`: `market/quote-request.schema.json`
- `chio.market.quote-response.v1`: `market/quote-response.schema.json`
- `chio.marketplace.accepted-bid.v1`: `marketplace/accepted-bid.schema.json`
- `chio.marketplace.ask-response.v1`: `marketplace/ask-response.schema.json`
- `chio.marketplace.bid-request.v1`: `marketplace/bid-request.schema.json`
- `chio.marketplace.listing-pricing-hint.v1`: `marketplace/listing-pricing-hint.schema.json`
- `chio.marketplace.reservation-receipt.v1`: `marketplace/reservation-receipt.schema.json`
- `chio.mcp.cage-launch-policy.v1`: `security/mcp-cage-launch-policy-body.schema.json`
- `chio.mcp.operator-approval.v1`: `mcp/operator-approval.schema.json`
- `chio.mcp.session-credential-call.v1`: `mcp/session-credential-call.schema.json`
- `chio.mcp.session-credential.v1`: `mcp/session-credential.schema.json`
- `chio.obligation.status-proof.v1`: `economy/obligation-status-proof-body.schema.json`
- `chio.operation_execution_nonce.v1`: `kernel/operation-execution-nonce-body.schema.json`
- `chio.outcome.contractual-zero.v1`: `outcome/outcome-contractual-zero-body.schema.json`
- `chio.outcome.delivery-acknowledgement.v1`: `outcome/outcome-delivery-acknowledgement-body.schema.json`
- `chio.outcome.delivery-checkpoint.v1`: `outcome/outcome-delivery-checkpoint-body.schema.json`
- `chio.outcome.delivery-nonacceptance.v1`: `outcome/outcome-delivery-nonacceptance-body.schema.json`
- `chio.outcome.eligibility.v1`: `outcome/outcome-eligibility-body.schema.json`
- `chio.outcome.output-provenance.v1`: `outcome/outcome-output-provenance-body.schema.json`
- `chio.outcome.predicate.v1`: `outcome/outcome-predicate-body.schema.json`
- `chio.outcome.pricing.v1`: `outcome/outcome-pricing-body.schema.json`
- `chio.outcome.sla.v1`: `outcome/outcome-sla-body.schema.json`
- `chio.parametric.contest.v1`: `parametric/contest.schema.json`
- `chio.parametric.evidence-source-checkpoint.v1`: `parametric/evidence-source-checkpoint.schema.json`
- `chio.parametric.payout-intent.v1`: `parametric/payout-intent.schema.json`
- `chio.parametric.policy.v1`: `parametric/parametric-policy-body.schema.json`
- `chio.passkey-capability.v1`: `trust/passkey-capability.schema.json`
- `chio.passport-verifier-policy.v1`: `trust/passport-verifier-policy.schema.json`
- `chio.policy.activation-receipt-signature.v1`: `policy/activation-receipt-signature.schema.json`
- `chio.portable-agent-passport.v1`: `trust/portable-agent-passport.schema.json`
- `chio.portable-negative-event.v1`: `trust/portable-negative-event.schema.json`
- `chio.portable-reputation-summary.v1`: `trust/portable-reputation-summary.schema.json`
- `chio.process.container-launch.v1`: `process/container-launch.schema.json`
- `chio.process.swarm-profile.v1`: `process/swarm-profile.schema.json`
- `chio.proof-room.receipt-evidence.v1`: `proof-room/proof-room-receipt-evidence-body.schema.json`
- `chio.proof.first-run.trust-roots.v1`: `proof-room/proof-first-run-trust-roots-body.schema.json`
- `chio.public-discovery-transparency.v1`: `trust/public-discovery-transparency.schema.json`
- `chio.public-issuer-discovery.v1`: `trust/public-issuer-discovery.schema.json`
- `chio.public-verifier-discovery.v1`: `trust/public-verifier-discovery.schema.json`
- `chio.receipt.v1`: `receipt/receipt-body.schema.json`
- `chio.receipt_lineage_statement.v1`: `receipt/receipt-lineage-statement-body.schema.json`
- `chio.recovery.grant.v1`: `recovery/recovery-grant-body.schema.json`
- `chio.recovery.signed-confined-disclosure.v1`: `recovery/recovery-signed-confined-disclosure-body.schema.json`
- `chio.recovery.signed-confined-endorsement.v1`: `recovery/recovery-signed-confined-endorsement-body.schema.json`
- `chio.recovery.signed-policy-deployment-change.v1`: `recovery/recovery-signed-policy-deployment-change-body.schema.json`
- `chio.registry.governance-case.v1`: `registry/governance-case.schema.json`
- `chio.registry.governance-charter.v1`: `registry/governance-charter.schema.json`
- `chio.registry.listing.v1`: `registry/listing.schema.json`
- `chio.registry.market-fee-schedule.v1`: `registry/market-fee-schedule.schema.json`
- `chio.registry.market-penalty.v1`: `finding/registry-market-penalty-body.schema.json`
- `chio.registry.namespace.v1`: `registry/namespace.schema.json`
- `chio.registry.trust-activation.v1`: `registry/trust-activation.schema.json`
- `chio.regulatory.receipt-export.v1`: `regulatory/receipt-export.schema.json`
- `chio.release-qualification-manifest.v1`: `release/release-qualification-manifest.schema.json`
- `chio.reputation-credential.v1`: `trust/reputation-credential.schema.json`
- `chio.revocation-request.v1`: `root_authority/revocation-request-body.schema.json`
- `chio.risk.adjudication-jurisdiction-receipt.v1`: `risk/risk-adjudication-jurisdiction-receipt-body.schema.json`
- `chio.risk.collateral-position-report.v1`: `risk/risk-collateral-position-report-body.schema.json`
- `chio.risk.guarantee-decision.v1`: `risk/risk-guarantee-decision-body.schema.json`
- `chio.root-policy.v1`: `root_authority/root-policy-body.schema.json`
- `chio.runtime-attestation-evidence.v1`: `runtime-attestation/evidence.schema.json`
- `chio.runtime-attestation.appraisal-report.v1`: `runtime-attestation/appraisal-report.schema.json`
- `chio.runtime-attestation.appraisal-result.v1`: `runtime-attestation/appraisal-result.schema.json`
- `chio.runtime-attestation.reference-values.v1`: `runtime-attestation/reference-values.schema.json`
- `chio.runtime-attestation.trust-bundle.v1`: `runtime-attestation/trust-bundle.schema.json`
- `chio.runtime-attestation.verifier-descriptor.v1`: `runtime-attestation/verifier-descriptor.schema.json`
- `chio.runtime.attack-simulation-report-signature.v1`: `runtime/attack-simulation-report-signature.schema.json`
- `chio.runtime.chaos-run-report-signature.v1`: `runtime/chaos-run-report-signature.schema.json`
- `chio.runtime.execution-lease-signature.v1`: `runtime/execution-lease-signature.schema.json`
- `chio.runtime.revocation-freshness-proof-signature.v1`: `runtime/revocation-freshness-proof-signature.schema.json`
- `chio.runtime.sandbox-attestation-signature.v1`: `runtime/sandbox-attestation-signature.schema.json`
- `chio.runtime.terminal-receipt-signature.v1`: `runtime/terminal-receipt-signature.schema.json`
- `chio.runtime.tool-server-ack-signature.v1`: `runtime/tool-server-ack-signature.schema.json`
- `chio.runtime.trusted-time-proof-signature.v1`: `runtime/trusted-time-proof-signature.schema.json`
- `chio.runtime.verifier-trust-bundle.v1`: `runtime/runtime-verifier-trust-bundle-body.schema.json`
- `chio.session-compliance-certificate.v1`: `kernel/session-compliance-certificate.schema.json`
- `chio.session_anchor.v1`: `kernel/session-anchor.schema.json`
- `chio.settlement-closure.v1`: `receipt/settlement-closure-body.schema.json`
- `chio.signed-admission-terminal-projection.v1`: `kernel/signed-admission-terminal-projection.schema.json`
- `chio.signer-readiness-probe.v1`: `kernel/signer-readiness-probe.schema.json`
- `chio.stop-operator-config-approval.v1`: `kernel/stop-operator-config-approval.schema.json`
- `chio.stop-operator-config.v1`: `kernel/stop-operator-config.schema.json`
- `chio.swarm.continuation-token.v1`: `swarm/swarm-continuation-token-body.schema.json`
- `chio.swarm.delegation-witness-hop-signature.v1`: `swarm/delegation-witness-hop-signature.schema.json`
- `chio.swarm.join-receipt.v1`: `swarm/swarm-join-receipt-body.schema.json`
- `chio.swarm.revocation-epoch.v1`: `swarm/swarm-revocation-epoch-body.schema.json`
- `chio.swarm.route-plan-receipt-signature.v1`: `swarm/route-plan-receipt-signature.schema.json`
- `chio.swarm.route-plan-receipt.v1`: `swarm/swarm-route-plan-receipt-body.schema.json`
- `chio.swarm.task-graph.v1`: `swarm/swarm-task-graph-body.schema.json`
- `chio.swarm.terminal-graph-receipt.v1`: `swarm/swarm-terminal-graph-receipt-body.schema.json`
- `chio.tee-capture-frame.v1`: `runtime/tee-capture-frame.schema.json`
- `chio.threshold-approval-proposal.v1`: `capability/threshold-approval-proposal-body.schema.json`
- `chio.trace-observation.v1`: `provenance/trace-observation.schema.json`
- `chio.transaction-passport.v1`: `transaction/transaction-passport-body.schema.json`
- `chio.trust.passport-revocation-root.v1`: `trust/trust-passport-revocation-root-body.schema.json`
- `chio.trust.reputation-import-report.v1`: `trust/trust-reputation-import-report-body.schema.json`
- `chio.trust.root.v1`: `trust/trust-root-body.schema.json`
- `chio.trust.scorecard-snapshot.v1`: `trust/trust-scorecard-snapshot-body.schema.json`
- `chio.underwriting.decision.v1`: `underwriting/decision.schema.json`
- `chio.underwriting.policy-input.v1`: `underwriting/policy-input.schema.json`
- `chio.wasm-module.v1`: `runtime/wasm-module.schema.json`
- `chio.work-dispatch-permit.v1`: `work/work-dispatch-permit.schema.json`
- `chio.work-offer.v1`: `work/work-offer.schema.json`
- `chio.work-selection.v1`: `work/work-selection.schema.json`
- `chio.work-subdivision.v1`: `work/work-subdivision.schema.json`
- `chio.workflow-receipt.v1`: `workflow/workflow-receipt.schema.json`

<!-- END generated signed-artifact schemas -->
