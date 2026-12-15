//! The schema-to-role table.
//!
//! Every wrapper schema id a [`RoleSigner`](crate::crypto::RoleSigner) may
//! sign has exactly one row here. An id with no row has no role: every
//! `RoleSigner` refuses it and `ensure_schema_role` refuses it for every role.
//! The two ids in [`ANY_ROLE_SCHEMAS`] are the only exception to "one id,
//! one role", and they never have a row.

use self::CapabilityUse::{Export, Issuance};
use crate::crypto::AuthorityRole::{self, *};

/// What a Capability-role schema is. Every Capability row declares it: there
/// is no default, so a new Capability schema is never exportable by
/// omission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityUse {
    /// Signed only by capability issuance and the issuer lifecycle. Never an
    /// export.
    Issuance,
    /// A decision or money mover a trust service signs as an export under
    /// its enrolled Capability head.
    Export,
}

/// The Capability rows of the schema-to-role table, each with its use.
/// A Capability row anywhere else fails to compile.
const CAPABILITY_ROWS: &[(&str, CapabilityUse)] = &[
    // Capability issuance, its roots and bindings, and the issuer lifecycle.
    ("chio.capability.v1", Issuance),
    ("chio.aggregate-budget-root.v1", Issuance),
    ("chio.cumulative-approval-root.v1", Issuance),
    ("chio.threshold-approval-proposal.v1", Issuance),
    ("chio.authority-lifecycle.v1", Issuance),
    ("chio.authority-snapshot.v1", Issuance),
    ("chio.budget-snapshot-anchor-commitment.v1", Issuance),
    ("chio.cluster-budget-anchor-signature.v1", Issuance),
    ("chio.capability-lease.v1", Issuance),
    // Ruled role table (2026-12-12): signed by the trust-service authority key.
    ("chio.broker-capability.v1", Issuance),
    ("chio.reputation-credential.v1", Issuance),
    // Market purchase ids are LIVE (lead change request, 2026-12-12).
    ("chio.marketplace.ask-response.v1", Issuance),
    // Money-moving instructions and decisions stay on Capability (research
    // ruling, 2026-12-12; the settlement split is owner question 9).
    ("chio.market.claim-payout-instruction.v1", Export),
    ("chio.market.claim-settlement-instruction.v1", Export),
    ("chio.credit.loss-lifecycle.v1", Export),
    ("chio.credit.capital-instruction.v1", Export),
    ("chio.credit.capital-allocation.v1", Export),
    // Decisions that set price, bind cover, award amounts or grant
    // underwriting (research ruling, 2026-12-12): a key that mints or
    // decides must not sign facts.
    ("chio.market.pricing-authority.v1", Export),
    ("chio.market.auto-bind.v1", Export),
    ("chio.market.claim-adjudication.v1", Export),
    ("chio.underwriting.decision.v1", Export),
];

/// The rows of every other role. [`SCHEMA_ROLES`] joins them with
/// [`CAPABILITY_ROWS`].
const OTHER_ROLE_ROWS: &[(&str, AuthorityRole)] = &[
    // Receipt: Kernel receipts and the statements bound to them.
    ("chio.receipt.v1", Receipt),
    ("chio.child-request-receipt.v1", Receipt),
    ("chio.receipt_lineage_statement.v1", Receipt),
    ("chio.session_anchor.v1", Receipt),
    ("chio.signed-admission-terminal-projection.v1", Receipt),
    ("chio.channel.terminal-outcome-commitment.v1", Receipt),
    ("chio.session-compliance-certificate.v1", Receipt),
    ("chio.factor.assignment-acknowledgement.v1", Receipt),
    ("chio.factor.assignment-not-applied.v1", Receipt),
    ("chio.evidence_export_commitment.v1", Receipt),
    ("chio.compliance.certificate.v1", Receipt),
    // Ruled role table (2026-12-12).
    ("chio.http-receipt.v1", Receipt),
    ("chio.mcp.operator-approval.v1", Receipt),
    ("chio.mcp.session-credential-call.v1", Receipt),
    ("chio.mcp.session-credential.v1", Receipt),
    ("chio.process.container-launch.v1", Receipt),
    // Dispatch: Execution nonces and caller dispatch authorization.
    ("chio.execution_nonce.v1", Dispatch),
    ("chio.operation_execution_nonce.v1", Dispatch),
    ("chio.caller-dispatch-authorization.v1", Dispatch),
    // Ruled role table (2026-12-12).
    ("chio.broker-authority-response.v1", Dispatch),
    ("chio.broker-register-attempt-authorization.v1", Dispatch),
    // Checkpoint: Receipt-log checkpoints.
    ("chio.checkpoint_statement.v1", Checkpoint),
    // ActiveResponse: Active-response admission.
    ("chio.active-response-submission.v1", ActiveResponse),
    // FindingPool: Finding-pool allocation.
    ("chio.finding.pool-allocation.v1", FindingPool),
    // Market purchase ids are LIVE (lead change request, 2026-12-12).
    ("chio.marketplace.reservation-receipt.v1", FindingPool),
    // CR-6 (lead, 2026-12-12): the finding-pool mutation receipt.
    ("chio.finding.pool-mutation-receipt.v1", FindingPool),
    // Revocation: Revocation roots, snapshots and checkpoints.
    ("chio.trust.passport-revocation-root.v1", Revocation),
    ("chio.trust.revocation-snapshot.v1", Revocation),
    ("chio.federation.revocation-checkpoint.v1", Revocation),
    // Lead rulings, freeze tranche 2 (2026-12-12).
    ("chio.finding.status-intent-submission.v1", Revocation),
    // KeyLogOperator: Key-log operator statements.
    ("chio.key-log.checkpoint.v1", KeyLogOperator),
    ("chio.key-log.activation-commit.v1", KeyLogOperator),
    ("chio.key-log.enterprise-receipt.v1", KeyLogOperator),
    // KeyLogAuditor: Key-log auditor readiness.
    ("chio.key-log.audit-readiness.v1", KeyLogAuditor),
    // KeyLogWitness: Key-log witness statements.
    ("chio.key-log.witness-statement.v1", KeyLogWitness),
    ("chio.key-log.witness-readiness.v1", KeyLogWitness),
    // KeyLogTimeAnchor: Key-log artifact time anchors.
    ("chio.key-log.artifact-time-anchor.v1", KeyLogTimeAnchor),
    // Only the recovery quorum signs the event. Leaf keys sign custody statements.
    ("chio.authority-recovery.v1", AuthorityRecovery),
    ("chio.key-log.event.v1", KeyLogRecovery),
    ("chio.recovery.grant.v1", FlowRecovery),
    ("chio.recovery.signed-authority-coverage.v1", FlowRecovery),
    ("chio.recovery.signed-provider-finality.v1", FlowRecovery),
    ("chio.recovery.signed-confined-disclosure.v1", FlowRecovery),
    ("chio.recovery.signed-confined-endorsement.v1", FlowRecovery),
    ("chio.recovery.signed-explanation-report.v1", FlowRecovery),
    ("chio.recovery.signed-explanation-view.v1", FlowRecovery),
    ("chio.recovery.signed-artifact-certificate.v1", FlowRecovery),
    ("chio.recovery.signed-archive-manifest.v1", FlowRecovery),
    (
        "chio.recovery.signed-policy-deployment-change.v1",
        FlowRecovery,
    ),
    ("chio.recovery-setup-probe.v1", FlowRecovery),
    ("chio.recovery-setup-report.v1", FlowRecovery),
    (
        "chio.recovery.signed-semantic-package.v1",
        SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-semantic-deployment.v1",
        SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-semantic-audience.v1",
        SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-scoped-endorsement.v1",
        SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-semantic-annotation.v1",
        SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-semantic-transformation.v1",
        SemanticRootRecovery,
    ),
    (
        "chio.recovery.signed-semantic-prerequisite.v1",
        SemanticRootRecovery,
    ),
    // Manifest: Tool manifests.
    ("chio.manifest.v1", Manifest),
    // GuardModule: WASM guard modules.
    ("chio.wasm-module.v1", GuardModule),
    // CaptureFrame: TEE capture frames.
    ("chio.tee-capture-frame.v1", CaptureFrame),
    // Swarm: Swarm authority artifacts.
    ("chio.swarm.task-graph.v1", Swarm),
    ("chio.swarm.continuation-token.v1", Swarm),
    ("chio.swarm.delegation-witness-chain.v1", Swarm),
    ("chio.swarm.join-receipt.v1", Swarm),
    ("chio.swarm.route-plan-receipt.v1", Swarm),
    ("chio.swarm.terminal-graph-receipt.v1", Swarm),
    ("chio.swarm.budget-pool.v1", Swarm),
    ("chio.swarm.revocation-epoch.v1", Swarm),
    ("chio.swarm.authority-verifier-report.v1", Swarm),
    // Ruled role table (2026-12-12).
    ("chio.swarm.delegation-witness-hop-signature.v1", Swarm),
    // StopRoot: Stop operator configuration.
    ("chio.stop-operator-config.v1", StopRoot),
    // ClusterPeer: Requests between cluster nodes.
    ("chio.cluster.peer-signature.v1", ClusterPeer),
    // Channel authorities have independent pins. The payer signs as Subject.
    ("chio.channel.funding-evidence.v1", ChannelFunding),
    ("chio.channel.funding-acknowledgement.v1", ChannelFunding),
    ("chio.channel.reservation-authority.v1", ChannelReservation),
    (
        "chio.channel.release-authorization.v1",
        ChannelReleasePublisher,
    ),
    ("chio.economy.anchor-view.v1", EconomicAnchor),
    ("chio.economy.state-batch.v1", EconomicAnchor),
    ("chio.economy.effect-dispatch-commit.v1", EconomicAnchor),
    // Subject: Artifacts a party signs with its own identity key. The economy rows
    // (from `chio.clearing.*` on) are assumed, not read from their signers; the
    // body freeze re-derives them.
    ("chio.delegation-link.v1", Subject),
    ("chio.dpop_proof.v1", Subject),
    ("chio.governed-approval-token.v1", Subject),
    ("chio.caller-delivery-report.v1", Subject),
    ("chio.stop-operator-config-approval.v1", Subject),
    ("chio.agent-passport-presentation-response.v1", Subject),
    ("chio.passport-verifier-policy.v1", Subject),
    ("chio.certify.check.v1", Subject),
    ("chio.key-binding-certificate.v1", Subject),
    // CR-4: the operator signs both release key offers with its identity key.
    ("chio.web3-escrow-release-key-offer.v1", Subject),
    ("chio.web3-bond-release-key-offer.v1", Subject),
    // CR-1: the holder's native subject key binds its portable JWS key.
    ("chio.holder-key-binding.v1", Subject),
    ("chio.clearing.participant-snapshot.v1", Subject),
    (
        "chio.clearing.participant-snapshot-acknowledgement.v1",
        Subject,
    ),
    ("chio.clearing.input-manifest.v1", Subject),
    ("chio.clearing.netting-round-core.v1", Subject),
    ("chio.clearing.participant-statement.v1", Subject),
    ("chio.clearing.settlement-intent.v1", Subject),
    ("chio.clearing.settlement-reconciliation.v1", Subject),
    ("chio.clearing.round-satisfaction.v1", Subject),
    ("chio.clearing.zero-intent-reconciliation.v1", Subject),
    ("chio.clearing.atom-transformation.v1", Subject),
    ("chio.clearing.output-manifest.v1", Subject),
    ("chio.clearing.participant-acceptance.v1", Subject),
    ("chio.clearing.round-finalization.v1", Subject),
    ("chio.clearing.zero-dispatch-proof.v1", Subject),
    ("chio.clearing.round-abort.v1", Subject),
    ("chio.channel.open-intent.v1", Subject),
    ("chio.channel.open.v1", Subject),
    ("chio.channel.reservation-payer.v1", Subject),
    ("chio.channel.state.v1", Subject),
    ("chio.channel.close.v1", Subject),
    ("chio.channel.dispute.v1", Subject),
    ("chio.fincred.credit-scorecard.v1", Subject),
    ("chio.fincred.exposure-history.v1", Subject),
    ("chio.fincred.settlement-reliability.v1", Subject),
    ("chio.fincred.premium-history.v1", Subject),
    ("chio.fincred.loss-history.v1", Subject),
    ("chio.fincred.source-member.v1", Subject),
    ("chio.fincred.source-checkpoint.v1", Subject),
    ("chio.fincred.source-completeness-attestation.v1", Subject),
    ("chio.finding.v1", Subject),
    ("chio.finding.admission.v1", Subject),
    ("chio.finding.audit-epoch.v1", Subject),
    ("chio.finding.audit-report.v1", Subject),
    ("chio.finding.audit-round-authorization.v1", Subject),
    ("chio.finding.authority-status.v1", Subject),
    ("chio.finding.bond-backing.v1", Subject),
    ("chio.finding.challenge-enforcement.v1", Subject),
    ("chio.finding.challenge-outcome.v1", Subject),
    ("chio.finding.challenge-verifier-profile.v1", Subject),
    ("chio.finding.challenge.v1", Subject),
    ("chio.finding.claim-allocation.v1", Subject),
    ("chio.finding.failed-delivery.v1", Subject),
    ("chio.finding.finalized-bond-snapshot.v1", Subject),
    ("chio.finding.key-revocation.v1", Subject),
    ("chio.finding.liability.v1", Subject),
    ("chio.finding.status-epoch.v1", Subject),
    ("chio.finding.market-terms.v1", Subject),
    ("chio.finding.purchase-record.v1", Subject),
    ("chio.finding.purchase-result.v1", Subject),
    ("chio.finding.seller-authorization.v1", Subject),
    ("chio.finding.verified-fix-submission.v1", Subject),
    ("chio.finding.verifier-report.v1", Subject),
    ("chio.finding.voluntary-retraction.v1", Subject),
    ("chio.fiscal.charter.v1", Subject),
    ("chio.fiscal.schedule.v1", Subject),
    ("chio.fiscal.proposal.v1", Subject),
    ("chio.fiscal.proposal-admission.v1", Subject),
    ("chio.fiscal.approval.v1", Subject),
    ("chio.fiscal.activation.v1", Subject),
    ("chio.fiscal.consumer-readiness.v1", Subject),
    ("chio.fiscal.continuity-checkpoint.v1", Subject),
    ("chio.credit.facility-bind.v1", Subject),
    ("chio.credit.receivable-iou-envelope.v1", Subject),
    ("chio.factor.assignment-bind-authorization.v1", Subject),
    ("chio.factor.assignment-agreement.v1", Subject),
    ("chio.outcome.predicate.v1", Subject),
    ("chio.outcome.pricing.v1", Subject),
    ("chio.outcome.sla.v1", Subject),
    ("chio.outcome.eligibility.v1", Subject),
    ("chio.outcome.delivery-checkpoint.v1", Subject),
    ("chio.outcome.delivery-acknowledgement.v1", Subject),
    ("chio.outcome.delivery-nonacceptance.v1", Subject),
    ("chio.outcome.output-provenance.v1", Subject),
    ("chio.outcome.contractual-zero.v1", Subject),
    ("chio.commerce.payment-lifecycle.v1", Subject),
    ("chio.commerce.settlement-packet.v1", Subject),
    ("chio.commerce.provider-passport.v1", Subject),
    ("chio.commerce.reputation-snapshot.v1", Subject),
    ("chio.commerce.federation-trust-bundle.v1", Subject),
    ("chio.commerce.reservation-receipt.v1", Subject),
    ("chio.commerce.escrow-acceptance.v1", Subject),
    ("chio.commerce.provider-discovery-snapshot.v1", Subject),
    ("chio.commerce.provider-selection-report.v1", Subject),
    ("chio.commerce.sla-commitment.v1", Subject),
    ("chio.commerce.sla-performance-report.v1", Subject),
    ("chio.finding.pool-debit-authorization.v1", Subject),
    ("chio.credit.capital-authority-step-proof.v1", Subject),
    ("chio.credit.iou-envelope.v1", Subject),
    ("chio.finding.anchor-checkpoint-publication.v1", Subject),
    ("chio.finding.audit-seed-witness.v1", Subject),
    ("chio.finding.bond-store-snapshot.v1", Subject),
    ("chio.finding.hosted-api-key-lifecycle.v1", Subject),
    ("chio.finding.hosted-canary-observation.v1", Subject),
    ("chio.finding.operator-purchase-job.v1", Subject),
    ("chio.finding.voluntary-retraction-receipt.v1", Subject),
    ("chio.finding.hosted-principal-lifecycle.v1", Subject),
    ("chio.finding.hosted.aggregate-checkpoint.v1", Subject),
    ("chio.finding.hosted-sqlite-import-batch.v1", Subject),
    ("chio.finding.hosted-replication-event.v1", Subject),
    (
        "chio.finding.hosted-principal-replication-event.v1",
        Subject,
    ),
    ("chio.finding.hosted-authority-transition.v1", Subject),
    ("chio.finding.hosted-journal-checkpoint.v1", Subject),
    ("chio.finding.hosted-archive-manifest.v1", Subject),
    ("chio.finding.hosted-legal-hold.v1", Subject),
    ("chio.finding.hosted-restore-verification.v1", Subject),
    ("chio.finding.hosted-quota-alert.v1", Subject),
    ("chio.finding.hosted-gc-receipt.v1", Subject),
    ("chio.finding.worker-capability.v1", Subject),
    // Ruled role table (2026-12-12).
    ("chio.broker-request-proof.v1", Subject),
    ("chio.registry.listing.v1", Subject),
    ("chio.release-qualification-manifest.v1", Subject),
    // Market purchase ids are LIVE (lead change request, 2026-12-12).
    ("chio.marketplace.bid-request.v1", Subject),
    ("chio.marketplace.accepted-bid.v1", Subject),
    ("chio.marketplace.listing-pricing-hint.v1", Subject),
    // QuorumMember: One quorum member's signature and its roster consent.
    ("chio.quorum.authorization.v1", QuorumMember),
    ("chio.quorum.roster-acceptance.v1", QuorumMember),
    // EpochAnchor: Quorum epoch checkpoints.
    ("chio.quorum.epoch-checkpoint.v1", EpochAnchor),
    // SlotAnchor: Quorum authorization-slot checkpoints.
    ("chio.quorum.authorization-slot-checkpoint.v1", SlotAnchor),
    // FederationIdentity: The organisation's federation identity key.
    ("chio.federation-kernel-handshake.v1", FederationIdentity),
    (
        "chio.federation-open-admission-policy.v1",
        FederationIdentity,
    ),
    ("chio.federation-policy.v1", FederationIdentity),
    // Ruled role table (2026-12-12).
    ("chio.federated-delegation-policy.v1", FederationIdentity),
    // ReleaseBuilder: Release manifests, signed by the release builder key only.
    ("chio.release-manifest.v1", ReleaseBuilder),
    // GovernanceAuthority: Governance receipts and authority-bearing registry records.
    ("chio.governance-receipt.v1", GovernanceAuthority),
    // Ruled role table (2026-12-12).
    ("chio.registry.governance-case.v1", GovernanceAuthority),
    ("chio.registry.governance-charter.v1", GovernanceAuthority),
    ("chio.registry.market-penalty.v1", GovernanceAuthority),
    // Authority-bearing registry records (lead correction, 2026-12-12): trust
    // activation admits listings and gates penalties; the namespace names the
    // listing signer.
    ("chio.registry.namespace.v1", GovernanceAuthority),
    ("chio.registry.trust-activation.v1", GovernanceAuthority),
    // Lead ruling: the federation ladder manifest declares which governance
    // action classes need which quorum.
    (
        "chio.federation.governance-ladder-manifest.v1",
        GovernanceAuthority,
    ),
    // OperatorConfig: Operator configuration that checks other roles' keys.
    ("chio.runtime.verifier-trust-bundle.v1", OperatorConfig),
    ("chio.mcp.cage-launch-policy.v1", OperatorConfig),
    ("chio.root-policy.v1", OperatorConfig),
    ("chio.treaty-epoch.v1", OperatorConfig),
    // Ruled role table (2026-12-12).
    ("chio.process.swarm-profile.v1", OperatorConfig),
    ("chio.registry.market-fee-schedule.v1", OperatorConfig),
    // Lead rulings, freeze tranche 2 (2026-12-12).
    ("chio.enterprise-migration-transition.v1", OperatorConfig),
    // Lead ruling: the chio-weights model card verifies against operator-pinned
    // publisher keys.
    ("chio.weights.model-card.v1", OperatorConfig),
    // Card a8s Part A: the Bedrock IAM principals file verifies against
    // operator-pinned keys.
    ("chio.bedrock.iam-principals.v1", OperatorConfig),
    // SecretBroker: The `chio-secret-brokerd` sealed identity key, which must equal
    // the pinned `broker_identity`.
    ("chio.broker-admin-control-receipt.v1", SecretBroker),
    ("chio.broker-admin-mutation-receipt.v1", SecretBroker),
    ("chio.broker-audit-comparison.v1", SecretBroker),
    ("chio.broker-authority-request.v1", SecretBroker),
    ("chio.broker-execution-failure-receipt.v1", SecretBroker),
    ("chio.broker-execution-receipt.v1", SecretBroker),
    ("chio.broker-privileged-audit-challenge.v1", SecretBroker),
    // AttestationAuthority: The outside runtime-attestation verifier service; its
    // key is pinned and may not equal the appraisal key.
    ("chio.runtime-attestation-evidence.v1", AttestationAuthority),
    // Lead rulings, freeze tranche 2 (2026-12-12).
    (
        "chio.finding.worker-attested-result.v1",
        AttestationAuthority,
    ),
    // ProofBundleIssuer: The operator's proof-bundle seed, pinned by verifiers as
    // `trusted_root_signer_keys`.
    ("chio.proof.first-run.trust-roots.v1", ProofBundleIssuer),
    ("chio.transaction-passport.v1", ProofBundleIssuer),
    // AuditRunner: The external audit runner, pinned as `trusted_audit_runner`; it
    // must differ from every broker, operator and approver key.
    ("chio.broker-audit-runner-authorization.v1", AuditRunner),
    // TrustServiceAttestation: The trust service's attesting facts (reports,
    // credit records and liability-market records); never the capability key,
    // and never an instruction or decision.
    ("chio.behavioral-feed.v1", TrustServiceAttestation),
    ("chio.market.quote-request.v1", TrustServiceAttestation),
    ("chio.market.quote-response.v1", TrustServiceAttestation),
    ("chio.market.placement.v1", TrustServiceAttestation),
    ("chio.market.bound-coverage.v1", TrustServiceAttestation),
    ("chio.market.claim-package.v1", TrustServiceAttestation),
    ("chio.market.claim-response.v1", TrustServiceAttestation),
    ("chio.market.claim-dispute.v1", TrustServiceAttestation),
    (
        "chio.market.claim-payout-receipt.v1",
        TrustServiceAttestation,
    ),
    (
        "chio.market.claim-settlement-receipt.v1",
        TrustServiceAttestation,
    ),
    ("chio.market.provider.v1", TrustServiceAttestation),
    ("chio.credit.exposure-ledger.v1", TrustServiceAttestation),
    ("chio.credit.scorecard.v1", TrustServiceAttestation),
    ("chio.credit.facility.v1", TrustServiceAttestation),
    ("chio.credit.bond.v1", TrustServiceAttestation),
    (
        "chio.credit.provider-risk-package.v1",
        TrustServiceAttestation,
    ),
    ("chio.credit.capital-book.v1", TrustServiceAttestation),
    ("chio.underwriting.policy-input.v1", TrustServiceAttestation),
    (
        "chio.runtime-attestation.appraisal-report.v1",
        TrustServiceAttestation,
    ),
    (
        "chio.runtime-attestation.appraisal-result.v1",
        TrustServiceAttestation,
    ),
    // Discovery and portable-reputation facts (f2-control-plane-registry).
    ("chio.public-issuer-discovery.v1", TrustServiceAttestation),
    ("chio.public-verifier-discovery.v1", TrustServiceAttestation),
    (
        "chio.public-discovery-transparency.v1",
        TrustServiceAttestation,
    ),
    ("chio.portable-negative-event.v1", TrustServiceAttestation),
    (
        "chio.portable-reputation-summary.v1",
        TrustServiceAttestation,
    ),
];

const ROW_COUNT: usize = CAPABILITY_ROWS.len() + OTHER_ROLE_ROWS.len();

/// Join the Capability rows and the other-role rows into one table. Runs
/// only at compile time and walks every slice with `split_first`, taking the
/// free tail of the table by `swap`, so it does no indexing. A Capability row among the other roles, or a row count that
/// does not fill the table exactly, fails the build.
const fn join_rows() -> [(&'static str, AuthorityRole); ROW_COUNT] {
    let mut rows = [("", Receipt); ROW_COUNT];
    let mut free: &mut [(&'static str, AuthorityRole)] = &mut rows;
    let mut capability = CAPABILITY_ROWS;
    while let Some(((id, _), rest)) = capability.split_first() {
        let mut current: &mut [(&'static str, AuthorityRole)] = &mut [];
        core::mem::swap(&mut free, &mut current);
        let Some((slot, tail)) = current.split_first_mut() else {
            break;
        };
        *slot = (*id, Capability);
        free = tail;
        capability = rest;
    }
    let mut other = OTHER_ROLE_ROWS;
    while let Some((row, rest)) = other.split_first() {
        assert!(
            !matches!(row.1, Capability),
            "a Capability row must declare its CapabilityUse in CAPABILITY_ROWS"
        );
        let mut current: &mut [(&'static str, AuthorityRole)] = &mut [];
        core::mem::swap(&mut free, &mut current);
        let Some((slot, tail)) = current.split_first_mut() else {
            break;
        };
        *slot = *row;
        free = tail;
        other = rest;
    }
    assert!(
        capability.is_empty() && other.is_empty() && free.is_empty(),
        "the joined schema-to-role table must hold every row exactly once"
    );
    rows
}

const JOINED_ROWS: [(&str, AuthorityRole); ROW_COUNT] = join_rows();

/// One row per schema id: the only role that may sign it.
pub(crate) const SCHEMA_ROLES: &[(&str, AuthorityRole)] = &JOINED_ROWS;

/// Schema ids every wrapper role may sign, each only about the custody of
/// the signing key itself (`ensure_own_custody_statement`). The two exempt
/// roles refuse them. Neither id has a row in [`SCHEMA_ROLES`].
pub(crate) const ANY_ROLE_SCHEMAS: &[&str] = &[
    "chio.key-log.key-authorization.v1",
    "chio.keyring.artifact-signature.v1",
];

/// The role that may sign `schema_id`, or `None` when the id has no row.
/// Returns `None` for the two any-role ids.
#[must_use]
pub fn registered_wrapper_schema_role(schema_id: &str) -> Option<AuthorityRole> {
    SCHEMA_ROLES
        .iter()
        .find(|(id, _)| *id == schema_id)
        .map(|(_, role)| *role)
}

/// The declared use of a Capability-role schema, or `None` for every other
/// id.
#[must_use]
pub fn capability_schema_use(schema_id: &str) -> Option<CapabilityUse> {
    CAPABILITY_ROWS
        .iter()
        .find(|(id, _)| *id == schema_id)
        .map(|(_, use_)| *use_)
}

/// Whether `schema_id` is one of the two any-role ids.
#[must_use]
pub(crate) fn is_any_role_schema(schema_id: &str) -> bool {
    ANY_ROLE_SCHEMAS.contains(&schema_id)
}

/// Every row of the schema-to-role table, for audits and tests.
#[must_use]
pub fn schema_role_rows() -> &'static [(&'static str, AuthorityRole)] {
    SCHEMA_ROLES
}

/// The any-role schema ids, for audits and tests.
#[must_use]
pub fn any_role_schemas() -> &'static [&'static str] {
    ANY_ROLE_SCHEMAS
}
