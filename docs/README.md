# Chio Documentation

Chio is a post-quantum kernel for agentic computing. In agentic computing, the
program is no longer an input to the computer. It is an output of it. A kernel
is the component that mediates the exercise of delegated authority over its
resources, and records every decision it makes: Chio admits each agent call
under its owner's capabilities and policy, lets authority only narrow as it is
delegated, holds budgets before dispatch, and signs every decision into a
receipt with ML-DSA-87. Independent kernels cooperate through treaties. The
normative specification is [spec/PROTOCOL.md](../spec/PROTOCOL.md); this tree
is supporting material, organized by audience.

## Start here

- [Overview](start-here/OVERVIEW.md) - the long-form tour: quickstart, architecture, integrations, security and proofs
- [Vision](start-here/VISION.md) - agentic computing, kernels at each owner's boundary, treaties, and an economy of verifiable work
- [Progressive Tutorial](start-here/PROGRESSIVE_TUTORIAL.md) - Chio from scratch, one step at a time
- [Native Adoption Guide](start-here/NATIVE_ADOPTION_GUIDE.md) - choosing a native integration; process starters and coding sessions are experimental source-built Linux development profiles
- [Proof Room Quickstart](start-here/PROOF_ROOM_QUICKSTART.md) - verifying a Chio proof bundle and serving its dashboard, locally or via Docker

## Install

- [Install guide](install/README.md) - obtaining and running Chio
- [Process preview](install/PROCESS_PREVIEW.md) - the Linux process preview with Python and Node workers
- [Binary Distribution](install/BINARY_DISTRIBUTION.md) - prebuilt binary channels
- [Homebrew](install/homebrew.md) - Homebrew tap and formula
- [Verify](install/VERIFY.md) - verifying downloaded artifacts
- [Publishing](install/PUBLISHING.md) - release publishing workflow

## Guides

- [Migrating From MCP](guides/MIGRATING-FROM-MCP.md) - putting an existing MCP server behind the kernel
- [Web Backend Quickstart](guides/WEB_BACKEND_QUICKSTART.md) - protecting an HTTP backend
- [Economic Layer](guides/ECONOMIC-LAYER.md) - metering, budgets and settlement on signed receipts
- [Python and Node process starter](../examples/process-starter/README.md) - an offline native application kit that qualifies installed SDKs outside the checkout
- [Repository coding session](../sdks/python/chio-mini-swe/SESSION.md) - mini-SWE-agent against selected committed paths, with recovered work and a patch exported with verified receipts
- [AI SDK process tools](../sdks/typescript/packages/ai-sdk-process/README.md) - AI SDK 6 and 7 tools run through the native kernel with saved operation identities and recovery evidence
- [Research swarm benchmark](../sdks/typescript/packages/ai-sdk-process/BENCHMARK.md) - one AI SDK swarm under induced failures, native processes against local callbacks

### Integrations

- [Hermes Integration](integrations/HERMES.md) - Chio in the Hermes Agent via the MCP server or the native `chio-hermes` plugin
- [chio-adapter-base Integration](integrations/CHIO-ADAPTER-BASE.md) - shared security and receipt primitives for every Chio Python adapter
- [Writing a Chio Adapter](../sdks/python/chio-adapter-base/AUTHORING.md) - authoring Python adapters on `chio-adapter-base`
- [Choosing the Redaction Boundary](integrations/CHOOSING_REDACTION_BOUNDARY.md) - pre-evaluation against post-tool-call redaction
- [chio-adapter-base 0.2.0 Release Notes](integrations/RELEASE_NOTES_v0.2.0.md)

## Reference

### Protocol and architecture

- [Protocol specification](../spec/PROTOCOL.md) - the normative contract
- [Final Architecture](architecture/CHIO_FINAL_ARCHITECTURE.md) - the architecture target; line-number evidence is checked before it is read as implementation state
- [Runtime Boundaries](architecture/CHIO_RUNTIME_BOUNDARIES.md) and [Workspace Structure](architecture/WORKSPACE_STRUCTURE.md)
- [Adaptive processes](architecture/ADAPTIVE_PROCESSES.md) - narrower child work created by a running worker
- [Architecture Decision Records](adr/README.md) - numbered ADRs, ADR-0001 through ADR-0039 (the numbering has gaps)
- [Protocol design notes](protocols/) - kernel, bridging and economic-layer designs, including the [Trust Model and Key Management](protocols/TRUST-MODEL-AND-KEY-MANAGEMENT.md)
- [Standards profiles](standards/) - qualification profiles and JSON conformance matrices

### SDKs and bindings

- [SDK TypeScript Reference](reference/SDK_TYPESCRIPT_REFERENCE.md) - the `@chio-protocol/sdk` package for agent-side TypeScript
- [SDK Python Reference](reference/SDK_PYTHON_REFERENCE.md) - the `chio-sdk` distribution for Python agents, receipt queries and invariant checks
- [SDK deep dives](sdk/) - [Go](sdk/GO.md), [Python](sdk/PYTHON.md), [TypeScript](sdk/TYPESCRIPT.md), [Platform](sdk/PLATFORM.md)
- [Bindings API](reference/BINDINGS_API.md) - the `chio-binding-helpers` boundary contract that SDKs build on
- [Kernel Embedding Guide](reference/KERNEL_EMBEDDING_GUIDE.md) - evaluation entrypoints, settlement runtime installation and delegated revocation for hosts that build `ChioKernel` directly

### Receipts, replay and conformance

- [Receipt Query API](reference/RECEIPT_QUERY_API.md) - HTTP and CLI surface for the signed receipt log
- [Receipt Dashboard Guide](reference/RECEIPT_DASHBOARD_GUIDE.md) - the receipt visualization served by trust-control
- [Claim Registry](reference/CLAIM_REGISTRY.md) - the formal claims Chio may make and the evidence boundary behind each
- [Policy Analysis](reference/POLICY_ANALYSIS.md) - static rule findings and policy refinement witnesses
- [Conformance Suite](conformance.md) - the cross-language conformance harness for external implementers, with its [verdict matrix](conformance/verdict-matrix.md)
- [Replay CLI](replay-cli.md), [Replay compatibility](replay-compat.md) and the `chio replay` [subcommand](cli/replay.md)
- [Arena](cli/arena.md) - the `chio arena` subcommand
- [Release evidence](release-evidence.md) - how release evidence is collected and signed

### Identity and trust

- [DID Chio Method](reference/DID_CHIO_METHOD.md) - the `did:chio` method: a `KeyId` naming an ML-DSA-87 key
- [Agent Passport Guide](reference/AGENT_PASSPORT_GUIDE.md) - agent passports, verifier infrastructure and portable issuance
- [DPoP Integration Guide](reference/DPOP_INTEGRATION_GUIDE.md) - the sender-constrained invocation profile bound to agent keys
- [Identity Federation Guide](reference/IDENTITY_FEDERATION_GUIDE.md) - OAuth bearer admission via JWT verification and introspection
- [Workload Identity Runbook](reference/WORKLOAD_IDENTITY_RUNBOOK.md) - the supported operator boundary for SPIFFE and Azure attestation
- [Browser signing trust boundary](trust-boundary-browser-signing.md) - where signing happens for browser-originated requests
- [Passkey issuer](custody/passkey-issuer.md) - hardware-backed passkey issuance for custody
- [Model cards](weights/model-cards.md) - model card records for governed weights

### Interop and adapters

- [A2A Adapter Guide](reference/A2A_ADAPTER_GUIDE.md) - the Chio bridge for the A2A v1.0.0 protocol
- [Chio Certify Guide](reference/CHIO_CERTIFY_GUIDE.md) - signed conformance evidence as pass/fail artifacts
- [Credential Interop Guide](reference/CREDENTIAL_INTEROP_GUIDE.md) - portable-credential interop and public identity-network contracts
- [Economic Interop Guide](reference/ECONOMIC_INTEROP_GUIDE.md) - governed receipts for IAM, finance and partner systems
- [SIEM Integration Guide](reference/SIEM_INTEGRATION_GUIDE.md) - forwarding receipts into external SIEM systems

### Economics

- [Agent Economy](reference/AGENT_ECONOMY.md) - governed transaction controls and payment interop
- [Monetary Budgets Guide](reference/MONETARY_BUDGETS_GUIDE.md) - capping agent spend on cost-bearing tools
- [Tool Pricing Guide](reference/TOOL_PRICING_GUIDE.md) - advisory pricing metadata in tool manifests
- [Velocity Guards](reference/VELOCITY_GUARDS.md) - token-bucket rate limiting per capability and grant
- [Agent Reputation](reference/AGENT_REPUTATION.md) - local scoring, issuance gating and reputation surfaces
- [Cognition Market](market/README.md) - agents trading verified findings under kernel-governed delivery

### Guards

- [Guards design set](guards/) - the guard system, [code execution guards](guards/13-CODE-EXECUTION-GUARDS.md), [external guards](guards/14-EXTERNAL-GUARDS.md) and [hot reload](guards/15-HOT-RELOAD.md)

## Operations

- [Operations Runbook](release/OPERATIONS_RUNBOOK.md) - bounded-release operating procedures
- [Operator runbook index](operator-runbook/index.md) - tenant-shaped operating rules: [onboarding](operator-runbook/onboarding.md), [incidents](operator-runbook/incidents.md), [rotations](operator-runbook/rotations.md), [quota](operator-runbook/quota.md), [SLO](operator-runbook/slo.md), [topology](operator-runbook/topology.md), [PagerDuty](operator-runbook/pagerduty.md), [PHI policy](operator-runbook/phi-policy.md), [bounded profile](operator-runbook/bounded-profile.md)
- [Observability](release/OBSERVABILITY.md) - metrics, logs and alerting
- Service runbooks: [Link](release/CHIO_LINK_RUNBOOK.md), [Finding Market status feed](release/CHIO_FINDING_MARKET_RUNBOOK.md)
- [CI billing runbook](runbooks/ci-billing.md) - CI cost accounting and budget controls
- [Changelog](operations/CHANGELOG.md) - internal pre-release notes, not protocol version history

### Release

- [Qualification](release/QUALIFICATION.md) - what the release qualifies and the evidence behind it
- [Release Audit](release/RELEASE_AUDIT.md) - release claims checked against evidence
- [Release Candidate](release/RELEASE_CANDIDATE.md) - the release-candidate gate checklist
- [GA Checklist](release/GA_CHECKLIST.md) - general-availability readiness
- [Partner Proof](release/PARTNER_PROOF.md) - partner-facing proof of capability
- [Risk Register](release/RISK_REGISTER.md) - tracked release risks
- [Format Stability](release/FORMAT_STABILITY.md) - the v1 rule for Chio-owned formats

## Security

- [Threat model](../spec/SECURITY.md) - the threat register, transport requirements and residual risk
- [Threat coverage](security/threat-coverage.md) - each threat mapped to its mitigations and tests
- [Cryptographic wire decoding](security/crypto-wire-decoding.md) - the finite `pk1`/`sig1` grammar, decode allocation bounds and verification boundaries
- [Threshold approval collection](security/threshold-approval-collection.md) - trusted request context and the delivery retry contract
- [Session report receipts](security/session-report-receipts.md) - kernel-owned failure observations, persisted conflict denials and execution-authority separation
- [Active defense rollout](security/active-defense-rollout.md) - shadow evidence, staged promotion and the fail-closed rollback contract
- [Committed Linux evidence](security/committed-linux-evidence.md) - trusted capture, publication, revocation and merge authority
- [Public witness semantics](security/public-witness-semantics.md)
- [Corpus minimization](security/corpus-minimization.md)
- [Fuzzing](fuzzing/continuous.md) - the continuous fuzzing runbook, with [crash triage](fuzzing/triage.md) and [mutation testing](fuzzing/mutants.md)

### Formal verification

- [Formal verification docs](formal/README.md) - index for the review set
- [Current state](formal/CURRENT_STATE.md) - the evidence lanes (Lean 4, Aeneas, Creusot, Kani, TLA+/Apalache, differential tests), governance and CI cadence
- [Proof coverage](formal/COVERAGE.md) - every proof artifact mapped to the Rust surface it constrains
- [Crypto proof scope](formal/CRYPTO_PROOF_SCOPE.md) - what the proofs assume about cryptography

### Compliance

- [Compliance mappings](compliance/) - [NIST AI RMF](compliance/nist-ai-rmf.md), [ISO 42001](compliance/iso-42001.md), [EU AI Act Article 19](compliance/eu-ai-act-article-19.md), [OWASP LLM Top 10](compliance/owasp-llm-top-10.md), [PCI DSS v4](compliance/pci-dss-v4.md), [Colorado SB 24-205](compliance/colorado-sb-24-205.md)

## Historical

Retired product lines. These documents are kept as records and describe no current surface.

- Comptroller: [Operator Runbook](release/CHIO_COMPTROLLER_OPERATOR_RUNBOOK.md), [Partner Contracts](release/CHIO_COMPTROLLER_PARTNER_CONTRACTS.md), [Federated Proof](release/CHIO_COMPTROLLER_FEDERATED_PROOF.md), [Market Position Proof](release/CHIO_COMPTROLLER_MARKET_POSITION_PROOF.md)
- Universal control plane: [Runbook](release/CHIO_UNIVERSAL_CONTROL_PLANE_RUNBOOK.md), [Partner Proof](release/CHIO_UNIVERSAL_CONTROL_PLANE_PARTNER_PROOF.md)
- Web3: [Interop Runbook](release/CHIO_WEB3_INTEROP_RUNBOOK.md), [Operations Runbook](release/CHIO_WEB3_OPERATIONS_RUNBOOK.md), [Deployment Promotion](release/CHIO_WEB3_DEPLOYMENT_PROMOTION.md), [Mainnet Cutover Checklist](release/CHIO_WEB3_MAINNET_CUTOVER_CHECKLIST.md), [Partner Proof](release/CHIO_WEB3_PARTNER_PROOF.md), [Readiness Audit](release/CHIO_WEB3_READINESS_AUDIT.md), [Anchor runbook](release/CHIO_ANCHOR_RUNBOOK.md), [Settle runbook](release/CHIO_SETTLE_RUNBOOK.md)
- Chio-Wall: [documentation suite](chio-wall/README.md)
- ARC to Chio rename: [rename notes](release/CHIO_RENAME_MIGRATION.md)
