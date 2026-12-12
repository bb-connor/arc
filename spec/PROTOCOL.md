# Chio Protocol

**Version:** 1.0 preview, not stable
**Date:** 2026-12-11
**Status:** Pre-release preview profile. The wire contract may change until the
preview contract is frozen with its schemas and test vectors.
`spec/schemas/VERSION` stays at 1.0.0 and carries this preview label.
**Cryptographic suite:** this document targets suite `chio-pq-1`, defined in
[CHIO-PQ-1.md](CHIO-PQ-1.md).

Chio is pre-release. This document describes the current v1 protocol profile.
Earlier internal draft versions have been folded into this v1 contract rather
than exposed as runtime compatibility layers.

---

## 1. Purpose

Chio is a capability-scoped mediation and evidence system for agent tool use.
In this repository it ships as:

- a native agent-to-kernel protocol for signed capability evaluation
- a kernel that emits signed receipts for allow, deny, cancelled, and
  incomplete outcomes
- trust-control services for authority, revocation, receipt, budget, and
  federation state
- MCP-compatible edges and adapters only where the kernel owns dispatch and
  receipt authority
- machine-readable official-stack, extension-manifest, negotiation, and
  qualification artifacts that remain subordinate to the v1 receipt contract
- machine-readable web3 trust, anchoring, oracle, and settlement artifacts that
  remain evidence artifacts unless a kernel-mediated dispatch path is present
- one bounded off-chain `chio-link` oracle runtime plus operator and
  qualification artifacts for conservative cross-currency budget enforcement
- one bounded `chio-anchor` runtime plus discovery, proof-bundle, and
  qualification artifacts for multi-lane checkpoint anchoring over that
  official web3 stack
- one bounded `chio-settle` runtime plus finality and qualification
  artifacts for real settlement dispatch over that official web3
  stack
- one bounded Functions fallback, automation-job, CCIP settlement-
  coordination, and payment-interop surface over that official web3 stack
- one bounded web3 operations surface plus promotion-policy and partner-proof
  artifacts for operating and reviewing that official web3 stack honestly
- machine-readable autonomous pricing, capital-pool, execution, rollback, and
  qualification artifacts for one bounded insurance-automation lane
- machine-readable public identity-profile, wallet-directory, routing, and
  qualification artifacts for one bounded public identity network
- portable trust artifacts for `did:chio:<KeyId>`, Chio-branded schema issuance,
  challenge/response presentation, evidence export, and certification

This document describes the protocol and artifact contract that the code in
this repository actually ships. It is intentionally narrower than the older
research draft that described aspirational networking and deployment topology.
When a later section names an adapter, bridge, external rail, hosted tool, or
directory surface, that section is normative only for the bounded artifact or
kernel-owned path it describes. It does not make trace-only provider activity,
remote hosted execution, or advisory directory data into an authoritative Chio
authorization receipt.

## 2. Scope And Compatibility

The shipped v1 contract covers:

- native capability and receipt validation
- wrapped MCP mediation only where Chio owns dispatch; hosted or remote
  provider-executed activity is trace-only unless a later implementation proves
  a live kernel-mediated dispatch boundary
- trust-control HTTP APIs for authority, receipts, revocation, budgets,
  federation, reputation comparison, and certification
- `did:chio`
- Agent Passport artifacts and verifier-policy distribution
- federated evidence export/import and same-organization delegation
  continuation (section 10.2)
- A2A v1.0.0 consumption through `chio-a2a-adapter` only where receipt
  authority is backed by a live kernel authorization receipt
- signed certification checks plus operator-scoped registry and discovery-network
  surfaces
- one machine-readable extension inventory plus an official Chio stack package,
  custom extension manifest contract, fail-closed negotiation report, and
  extension qualification matrix; extension data cannot widen signed Chio truth
  or capability scope
- one machine-readable web3 trust profile, contract package, chain
  configuration, anchor-proof, oracle-evidence, dispatch, settlement-receipt,
  and qualification artifact family for the official web3 rail
- one bounded `chio-link` runtime profile, operator configuration, runtime
  report, receipt policy, and qualification artifact family for conservative
  cross-currency budget enforcement over that official web3 stack
- one bounded `chio-anchor` runtime profile, discovery artifact, imported
  OpenTimestamps and Solana memo secondary-lane contract, shared proof-bundle
  contract, and qualification artifact family over the official web3 stack
- one bounded `chio-settle` runtime profile, finality report, qualification
  artifact family, and runbook over the official web3
  stack
- one bounded Functions fallback profile plus request/response examples, one
  automation profile plus anchor/settlement job artifacts, one CCIP message
  profile plus reconciliation artifacts, and one payment-interop profile plus
  x402, Circle, and ERC-4337 compatibility artifacts over the
  official web3 stack
- one bounded web3 operations profile plus anchor and settlement runtime
  reports, one deployment-promotion policy, and one reviewer-facing external
  qualification matrix over the official web3 stack
- one machine-readable autonomous pricing-input, authority-envelope,
  pricing-decision, capital-pool optimization, execution, rollback, drift,
  and qualification artifact family for the bounded automation lane
- one machine-readable public identity-profile, wallet-directory entry,
  wallet-routing manifest, and identity-interop qualification artifact family
  for the bounded public identity network
- one bounded Proof Room presentation surface (`chio proof serve`, section
  8.5) plus a machine-readable proof-room bundle, verifier-report,
  fixture-catalog, receipt-evidence, and first-run evidence artifact family;
  Proof Room artifacts render verified evidence and cannot widen signed Chio
  truth or capability scope

The shipped v1 contract does not claim:

- OpenAI hosted-tool mediation, OpenAI remote MCP execution, Bedrock Lambda
  mediation, voice execution, broad live-directory import, or any other adapter
  execution before receipt semantics, durable commit, semantic authority, and
  tenant read-boundary gates are merged and tested
- OAuth authorization-server product status before a dedicated accepted ADR or
  equivalent decision note defines scope, RAR grammar, telemetry, and
  feature-gating posture
- manifest event publish/consume actions before the current manifest
  planning work is accepted and implemented
- multi-region consensus or Byzantine replication
- a public certification marketplace
- automatic SCIM provisioning lifecycle
- synthetic cross-issuer passport scoring
- theorem-prover completion for concrete crypto, platform, or external-service
  behavior beyond the published audited assumptions
- arbitrary plugins that can redefine signed Chio truth or widen trust outside
  named extension points
- permissionless public identity or wallet discovery that widens local trust
- generic OID4VP, SIOP, DIDComm, or permissionless wallet-network
  compatibility beyond Chio's documented public identity-profile and routing
  contract
- permissionless anchor discovery or arbitrary chain anchoring beyond Chio's
  documented EVM, OpenTimestamps, and Solana memo lanes
- arbitrary cross-chain fund routing, generic keeper authority, or direct fund
  release from Functions or paymaster infrastructure beyond Chio's documented
  bounded web3 interop surfaces
- a replacement of MCP or A2A at the wire-protocol ecosystem level

### HTTP And OpenAPI Surfaces

The v1 contract also covers:

- an HTTP substrate sidecar protocol for protecting arbitrary HTTP APIs through
  Chio policy evaluation, typed HTTP receipts, and structured verdicts (see
  [HTTP-SUBSTRATE.md](HTTP-SUBSTRATE.md))
- an OpenAPI-to-manifest pipeline that derives `chio.manifest.v1` tool
  definitions from OpenAPI specifications with `x-chio-*` policy extensions (see
  [OPENAPI-INTEGRATION.md](OPENAPI-INTEGRATION.md))
- a reverse-proxy entrypoint (`chio api protect`) that combines OpenAPI
  ingestion, sidecar evaluation, and live traffic enforcement
- certificate management CLI surfaces (`chio cert generate`, `chio cert verify`,
  `chio cert inspect`) for operator-facing TLS and signing material

These surfaces share the same core receipt, capability, and policy primitives
documented below. The HTTP substrate's `HttpReceipt` maps
deterministically to `ChioReceipt` so all existing receipt verification,
checkpoint, and evidence-export workflows continue to apply.

Wire-format rules:

- signed capability-tree bodies and signed manifests are closed: `CapabilityToken`,
  `CapabilityTokenBody`, `ChioScope`, every grant and attenuation record, `DelegationLink`
  and `ToolManifest` reject an unknown member at decode time
- `ChioReceipt`, `ChioReceiptBody`, `ChildRequestReceipt` and
  `ChildRequestReceiptBody` also reject unknown members at decode time
- `ChioReceipt` signs canonical JSON of
  `ChioReceiptSigningBody { id, body }`; see the [receipt contract](#6-receipt-contract)
- `ChildRequestReceipt` signs canonical JSON of `ChildRequestReceiptBody`
- additive members are tolerated only where the type is not closed, such as
  unsigned JSON responses
- unknown schema identifiers for schema-tagged artifacts must be rejected
- fail-closed behavior is part of the protocol contract, not an implementation
  detail

## 3. Components And Trust Boundaries

Chio in this repository uses these roles:

| Component | Role |
| --- | --- |
| Agent | Untrusted caller that presents a capability or authenticates to a hosted edge |
| Kernel | Trusted enforcement layer that validates capabilities, runs guards, dispatches calls, and signs receipts |
| Tool server | Native or wrapped implementation of tools/resources/prompts |
| Trust-control | Operator-facing authority, receipt, revocation, budget, federation, and certification service |
| Hosted MCP edge | `chio mcp serve-http`, which exposes an MCP-compatible HTTP surface with remote session lifecycle and admin APIs |
| Operator stores | SQLite stores and file-backed registries for authoritative local state |

The security boundary that matters is constant across these surfaces:

- the agent never receives ambient authority
- every mediated action is bound to explicit capability or authenticated hosted
  session state
- denials are explicit, signed, and auditable
- extensions may replace only named seams and must still preserve local policy
  activation plus signed Chio truth
- registry and artifact mismatches fail closed instead of degrading silently

## 4. Serialization And Identity

### 4.1 Canonical JSON

Signed Chio artifacts serialize their signing body as RFC 8785 canonical JSON.
The signature covers the 152-byte signing wrapper over that canonical body and
the artifact's registered schema id (section 4.5), not the canonical body
itself. Every Chio signature is ML-DSA-87 under the single suite `chio-pq-1`,
defined normatively in [CHIO-PQ-1.md](CHIO-PQ-1.md). No artifact names its
signature algorithm.

This includes capability tokens, receipts, manifests, checkpoints, verifier
policies, passport presentations, and certification artifacts.

### 4.2 Native Wire Format

The native agent-to-kernel protocol uses length-prefixed JSON messages with a
`type` discriminator. The core messages are defined by `AgentMessage` and
`KernelMessage` in `crates/core/chio-core/src/message.rs`.

The normative wire definition for this shipped surface now lives in
[WIRE_PROTOCOL.md](WIRE_PROTOCOL.md).

Request examples:

- `tool_call_request`
- `list_capabilities`
- `heartbeat`

Response examples:

- `tool_call_chunk`
- `tool_call_response`
- `capability_list`
- `capability_revoked`
- `heartbeat`

### 4.3 Hosted Wire Format

The hosted edge uses MCP-compatible HTTP semantics rather than the native
length-prefixed transport:

- JSON-RPC over HTTP POST
- standalone GET/SSE streams where supported by the hosted edge
- bearer-token or JWT-backed session admission
- remote admin APIs under `/admin/...`

Hosted initialization, session replay, and lifecycle expectations are defined
normatively in [WIRE_PROTOCOL.md](WIRE_PROTOCOL.md).
The shipped hosted contract is now fixed enough that guides and examples should
describe it literally:

- `initialize` is a `POST /mcp` request, not a GET bootstrap.
- successful initialize returns an SSE response plus `MCP-Session-Id`.
- clients send `notifications/initialized` before relying on ready-state
  methods such as `tools/list` or `tools/call`.
- `GET /mcp` is the live-and-replay notification stream, with `Last-Event-ID`
  as the replay cursor.
- shared-owner hosted deployments may reuse one upstream subprocess, but task
  handles and late notifications remain scoped to the originating session.
- caller-supplied model metadata is preserved on the request path, but its
  provenance enters Chio as `asserted` until a trusted subsystem upgrades it.

### 4.4 Identity

Chio identifies a key by its `KeyId`: the SHA-256 of a domain string, a
private kind constant and the raw key bytes, rendered as 64 lowercase hex
characters ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 5). Signed bodies carry key
ids, never full public keys. A full ML-DSA-87 public key travels as `pk1.`
followed by base64url without padding (3,460 characters), either in pinned
configuration, in the key directory, or in the unsigned `keys` side table
beside a signed artifact. A verifier re-hashes every side-table key and refuses
the whole table if two different keys share an id (CHIO-PQ-1 section 5.2).

`did:chio` is the only DID method Chio accepts or emits:

```text
did:chio:{64-hex-KeyId}
```

Resolution is local and self-certifying: the DID names a key id, and the key
bytes come from the same three sources as any other key id. Optional service
endpoints, such as a receipt-log URL, may be attached by the resolving
environment. `did:web`, `did:key` and `did:jwk` are not accepted as inputs.

Wave 2 target (card w2b part B), not merged. The DID document is a derived
view for outside consumers. It has one verification method,
`did:chio:<KeyId>#key-1`, of type `JsonWebKey`, whose `publicKeyJwk` is
`{"kty": "AKP", "alg": "ML-DSA-87", "pub": <unpadded base64url of the raw
key>}` (RFC 9964 section 3), with no `kid`. The `KeyId` of `pub` MUST equal
the DID's. A reader refuses unknown members at every level, and services
whose id is foreign to the DID, repeated, or whose endpoint is not `https`.
Chio never takes a key from a DID document: keys come only through the key
resolver. External DID resolvers are boundary register row 23
(`did-resolver-external`, [CHIO-PQ-1.md](CHIO-PQ-1.md) section 16).
The document's `@context` is exactly
`["https://www.w3.org/ns/did/v1", "https://www.w3.org/ns/cid/v1"]`
([DID_CHIO_METHOD.md](../docs/reference/DID_CHIO_METHOD.md)).

### 4.5 Signing Wrapper

Every Chio signature over bytes Chio defines signs a 152-byte signing wrapper
instead of the body. This covers capabilities, delegation links, Chio DPoP
proofs, receipts, root policies, checkpoints, export commitments, readiness probes, challenges and every other
artifact in the Signed-Artifact Registry (section 5).

```text
wrapper = "chio.signing-wrapper.v2" || 0x00          (24 bytes)
       || SHA-512(utf8(schema_id))                     (64 bytes)
       || SHA-512(canonical_body)                      (64 bytes)
```

The signature is ML-DSA-87 (FIPS 204), pure, hedged, with an empty context
string, over these 152 bytes. [CHIO-PQ-1.md](CHIO-PQ-1.md) section 3 is the
normative definition. The rules below apply to every artifact.

Rules:

- `schema_id` is the signed artifact's registered schema id, never the id of
  a payload or body schema. Each signed artifact has exactly one id, and a
  request and its response are two artifacts with two ids. Where an artifact
  carries a `schema` member, it equals the wrapper id. A verifier takes
  `schema_id` from its verification context, meaning the artifact type it
  expects at that call site. It never reads `schema_id` from a member of the
  artifact being verified. A signature over one artifact type therefore never
  verifies as another.
- `canonical_body` is the RFC 8785 canonical JSON of the artifact's signing
  body. For receipts it is the canonical
  `ChioReceiptSigningBody { id, body }`. `TODO(pq-code)`: confirm the signing
  body members at the wave-1 body freeze.
- The schema id is the only signature domain separation. No signing input
  carries a domain prefix of its own. A body that is signed together with its
  signer is the object `{"body": <body>, "signer": <KeyId>}`. A signature
  that would cover a digest of a Chio object covers the wrapper over that
  object's canonical body instead. Domain strings inside hash and commitment
  inputs (digests, identifiers, commitments) are not signature prefixes and
  are unaffected.
- Domain separation: no Chio key signs any message other than wrapper bytes,
  except keys enrolled for one of the exempt formats below. A JWS signing
  input is base64url text plus `.` and never contains `0x00`; byte 23 of every
  wrapper is `0x00`. A DSSE pre-authentication encoding opens with
  `DSSEv1 `, and every wrapper opens with `chio.signing-wrapper.v2`. The
  message spaces are therefore disjoint. A key enrolled for an exempt format
  is refused for every wrapper schema, and the reverse.
- One suite: every verification key is an ML-DSA-87 key and every signature is
  an ML-DSA-87 signature. Signed artifacts carry no `algorithm` member and no
  other member that names a scheme. An artifact that carries one fails strict
  decoding before any verification. A message that is not exactly 152 bytes
  with the v2 prefix is refused before any cryptographic check.
- Role binding: every registered schema id belongs to exactly one authority
  role, and every key is enrolled for exactly one role
  ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 8). A role signer refuses a wrapper
  whose schema digest is outside its role. A verifier resolves the key for the
  role it expects and refuses a key enrolled for another role.
- Key binding: signed bodies name their signer by `KeyId`. Before acting on a
  verification result, the verifier MUST resolve that key id to a trusted key:
  a key pinned in its configuration for the expected role, or a key enrolled
  for that role in the key directory at the artifact's anchored log position.
  A key found only in an unsigned `keys` side table proves which bytes the id
  names and grants no trust. Every production call site of a verification is
  classified as PINNED (verified only under a trusted key), GUARDED (the
  resolved key is compared with a trusted key before use), INTEGRITY-ONLY (no
  authorization decision depends on the result) or NEEDS-TRUST-CONTEXT (an
  authorization path whose trusted key is not yet wired), and
  `scripts/check-self-key-verify.py` refuses an unclassified site. Kernel call
  sites are PINNED or GUARDED. Each NEEDS-TRUST-CONTEXT site is one row of
  `scripts/self-key-verify-baseline.tsv`. Until its row is deleted, that path
  provides integrity only and makes no claim of verification under a trusted
  key, and the release gate fails while the file holds any row.
- Verification results: a verifier reports `signature-verified` or
  `archive-verified`, never a bare success ([CHIO-PQ-1.md](CHIO-PQ-1.md)
  section 12).
- Strict decoding: a signed artifact rejects an unknown member, even when
  the signature over the body that carries it verifies. A tagged union
  rejects an unknown member in every variant, including variants that carry
  only the discriminator: a document such as `{"kind": "<variant>", "pad": 0}`
  rejects. A closed discriminator is a string member of a closed object, and
  a union whose variants carry different members decodes as closed
  per-variant objects or through a lossless round trip in which the decoded
  value re-encodes to exactly the input value. Duplicate member names reject.
  Members whose value is caller data by definition (an opening's `payload`,
  `parameters_inline`, `result_inline`, `metadata`) are opaque values; the
  rule covers every Chio-defined object around them.
- Signature encoding: `sig1.` followed by base64url without padding, 6,175
  characters including the label (4,627 bytes). Key encoding: `pk1.`, 3,460
  characters including the label. Decoders
  check total encoded byte length before the exact label, then canonical
  unpadded base64url including trailing bits, decoded length and public-key
  validity. Never normalize the input
  ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 6). SQLite stores raw BLOBs.
- Hash strength: the wrapper digests are SHA-512. Every identifier and digest
  outside the wrapper (key ids, Merkle roots, content ids, roster digests,
  trust pins) is SHA-256, so objects bound by hash are bound at 128-bit
  collision strength. The security claim is "ML-DSA-87 signatures over a
  128-bit-collision hash layer". Changing either wrapper hash or the layout
  requires a new prefix string and a change to this section.
- Exempt formats, a closed list: JWS signing inputs (RFC 7515, including
  local authorization server access tokens, other JWTs, OpenID4VP request
  and response objects and SD-JWT) and DSSE pre-authentication encoding. An
  external standard fixes their signing bytes, so they do not use the
  wrapper. Every other signature does. Chio-issued JWTs use RFC 9964 JOSE
  (`AKP`, `ML-DSA-87`, `kid` equal to the signing KeyId).
- Remote and rotating signers carry the typed message across their boundary.
  A remote signer accepts only a 152-byte message that opens with the
  wrapper prefix and whose schema digest belongs to its role, and refuses
  every other request, including any exempt format, before a signing call.
  The client verifies the returned signature under the pinned key before use.
- Implementations expose one signing helper and one verification helper for
  the wrapper. No path signs a canonical body directly. Generic signing
  helpers in the SDKs and bindings take the schema id as an argument and
  reject an unregistered id; no helper signs raw caller text.
- Key-log events (`chio.key-log.event.v1`) are signed under the KeyLogRecovery
  role only. A key that approves an event about its own custody (the old key
  of a rotation, the new key's proof of possession) signs
  `chio.key-log.key-authorization.v1`, one of the two schema ids every role
  may sign, and only where the statement's key id equals its own
  ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 8). Each authorization is checked
  against a distinct expected key. An authorization binds its event by
  `event_body_hash` and names its `slot` (`bootstrap`, `old_key`, `new_key`
  or `active_key`); the body is in [CHIO-PQ-1.md](CHIO-PQ-1.md), key status
  and revocation section.
- Sealed subjects: key-log and receipt-log checkpoint heads, release
  manifests and cold-root statements also carry an SLH-DSA-SHA2-256s seal
  over the same 152 wrapper bytes ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 10).
  No other artifact is sealed.

Every signing preimage is 152 bytes, so no remote signer's message-size limit
constrains any artifact.

Wrapper schema ids, one per signed artifact type:

| Signed artifact | Wrapper `schema_id` |
|---|---|
| `CapabilityToken` | `chio.capability.v1` |
| `DelegationLink` | `chio.delegation-link.v1` |
| `GovernedApprovalToken` | `chio.governed-approval-token.v1` |
| `ThresholdApprovalProposal` | `chio.threshold-approval-proposal.v1` |
| `ChioReceipt` | `chio.receipt.v1` |
| `ChildRequestReceipt` | `chio.child-request-receipt.v1` |
| `ReceiptLineageStatement` | `chio.receipt_lineage_statement.v1` |
| `SignedExportEnvelope<T>` | the schema id of the payload type `T` |
| `SignedRecoveryGrant`, `SignedAuthorityCoverageAttestationV1`, `SignedRecoveryProviderFinalityV1` | `chio.recovery.grant.v1`, `chio.recovery.signed-authority-coverage.v1`, `chio.recovery.signed-provider-finality.v1` |
| `SignedRecoveryExplanationReportV1`, `SignedRecoveryExplanationViewV1` | `chio.recovery.signed-explanation-report.v1`, `chio.recovery.signed-explanation-view.v1` |
| `SignedRecoverySetupProbeV1`, `SignedRecoverySetupReportV1` | `chio.recovery-setup-probe.v1`, `chio.recovery-setup-report.v1` |
| `SignedConfinedDisclosureV1`, `SignedConfinedEndorsementV1` | `chio.recovery.signed-confined-disclosure.v1`, `chio.recovery.signed-confined-endorsement.v1` |
| `SignedArtifactCertificateV1`, `SignedArtifactArchiveManifestV1` | `chio.recovery.signed-artifact-certificate.v1`, `chio.recovery.signed-archive-manifest.v1` |
| `SignedPolicyDeploymentChangeV1` | `chio.recovery.signed-policy-deployment-change.v1` |
| Semantic package, deployment, audience, scoped endorsement, annotation, transformation and prerequisite | `chio.recovery.signed-semantic-package.v1`, `chio.recovery.signed-semantic-deployment.v1`, `chio.recovery.signed-semantic-audience.v1`, `chio.recovery.signed-scoped-endorsement.v1`, `chio.recovery.signed-semantic-annotation.v1`, `chio.recovery.signed-semantic-transformation.v1`, `chio.recovery.signed-semantic-prerequisite.v1` |
| `SessionAnchor` | `chio.session_anchor.v1` |
| `SignedClearingEnvelopeV1<T>` | the clearing schema id of the payload type `T` |
| `SignedAssignmentAgreementV1` | `chio.factor.assignment-agreement.v1` |
| `IouEnvelope` | `chio.credit.iou-envelope.v1` |
| `SignedCreditFacilityBindV1` | `chio.credit.facility-bind.v1` |
| `SignedReceivableIou` | `chio.credit.receivable-iou-envelope.v1` |
| `Finding` | `chio.finding.v1` |
| Channel artifacts (B3 design, CHIO-PQ-1 section 9.37) | `chio.channel.open-intent.v1`, `chio.channel.funding-acknowledgement.v1`, `chio.channel.open.v1`, `chio.channel.funding-evidence.v1`, `chio.channel.reservation.v1` (unsigned), `chio.channel.reservation-payer.v1` and `chio.channel.reservation-authority.v1` (both required), `chio.channel.state.v1`, `chio.channel.close.v1`, `chio.channel.dispute.v1`, `chio.channel.release-authorization.v1` |
| `SignedAdmissionTerminalProjectionV1` | `chio.signed-admission-terminal-projection.v1` |
| `SignedAuthorityTransition` | `chio.authority-lifecycle.v1` |
| `SignedAuthoritySnapshot` | `chio.authority-snapshot.v1` |
| `SessionComplianceCertificate` | `chio.session-compliance-certificate.v1` |
| `DpopProof` | `chio.dpop_proof.v1` |
| `SignedExecutionNonce` | `chio.execution_nonce.v1` |
| `ActiveResponseSubmissionProof` | `chio.active-response-submission.v1` |
| `SignedContainerLaunchRecord` | `chio.process.container-launch.v1` |
| Swarm delegation-witness hop signature | `chio.swarm.delegation-witness-hop-signature.v1` |
| `SwarmTaskGraph` | `chio.swarm.task-graph.v1` |
| `SwarmContinuationToken` | `chio.swarm.continuation-token.v1` |
| `SwarmJoinReceipt` | `chio.swarm.join-receipt.v1` |
| `SwarmRoutePlanReceipt` | `chio.swarm.route-plan-receipt.v1` |
| `SwarmRevocationEpoch` | `chio.swarm.revocation-epoch.v1` |
| `SwarmTerminalGraphReceipt` | `chio.swarm.terminal-graph-receipt.v1` |
| `SignedCertificationCheck` | `chio.certify.check.v1` |
| `FederationPolicyDocument` | `chio.federation-policy.v1` |
| `SignedManifest` | `chio.manifest.v1` |
| `HttpReceipt` | `chio.http-receipt.v1` |
| `SignedBudgetSnapshotAnchorCommitment` | `chio.budget-snapshot-anchor-commitment.v1` |
| `EnterpriseMigrationTransition` | `chio.enterprise-migration-transition.v1` |
| `TransactionPassport` | `chio.transaction-passport.v1` |
| Workflow receipt (current buyer path, removal held) | `chio.workflow-receipt.v1` |
| Vendor attestation (design pending buyer-path tests, CHIO-PQ-1 section 9.19) | `chio.workflow.vendor-attestation.v1` |
| `FederatedDelegationPolicyDocument` | `chio.federated-delegation-policy.v1` |
| Proof trust roots | `chio.proof.first-run.trust-roots.v1` |
| `SignedMcpCageLaunchPolicy` | `chio.mcp.cage-launch-policy.v1` |
| `SignedProfile` (swarm profile) | `chio.process.swarm-profile.v1` |
| Operator approval `SignedRecord` | `chio.mcp.operator-approval.v1` |
| Session credential row | `chio.mcp.session-credential.v1` |
| Session credential call row | `chio.mcp.session-credential-call.v1` |
| `SignedKeyLogCheckpoint` | `chio.key-log.checkpoint.v1` |
| `SignedKeyActivationCommit` | `chio.key-log.activation-commit.v1` |
| Key-log witness signature | `chio.key-log.witness-statement.v1` |
| `SignedKeyEnterpriseReceipt` | `chio.key-log.enterprise-receipt.v1` |
| `SignedKeyLogEvent` authorizations | `chio.key-log.event.v1` |
| `WitnessServiceReadinessProof` | `chio.key-log.witness-readiness.v1` |
| `AuditServiceReadinessProof` | `chio.key-log.audit-readiness.v1` |
| `KeyringArtifactSignature` fence statement | `chio.keyring.artifact-signature.v1` |
| `SignedArtifactTimeAnchor` | `chio.key-log.artifact-time-anchor.v1` |
| `SignedBrokerAuditRunnerAuthorization` | `chio.broker-audit-runner-authorization.v1` |
| `SignedBrokerAuditComparison` | `chio.broker-audit-comparison.v1` |
| `SignedAuthorityRequest` (broker authority RPC) | `chio.broker-authority-request.v1` |
| `SignedAuthorityResponse` (broker authority RPC) | `chio.broker-authority-response.v1` |
| `SignedBrokerCapability` | `chio.broker-capability.v1` |
| `SignedBrokerPrivilegedAuditChallenge` | `chio.broker-privileged-audit-challenge.v1` |
| `RequestProof` | `chio.broker-request-proof.v1` |
| `SignedAdminMutationReceipt` | `chio.broker-admin-mutation-receipt.v1` |
| `SignedAdminControlReceipt` | `chio.broker-admin-control-receipt.v1` |
| `SignedBrokerReceipt` | `chio.broker-execution-receipt.v1` |
| `SignedBrokerFailureReceipt` | `chio.broker-execution-failure-receipt.v1` |
| `SignedRegisterAttemptAuthorization` | `chio.broker-register-attempt-authorization.v1` |
| `ReputationCredential` | `chio.reputation-credential.v1` |
| `SignedPublicIssuerDiscovery` | `chio.public-issuer-discovery.v1` |
| `SignedPublicVerifierDiscovery` | `chio.public-verifier-discovery.v1` |
| `SignedPublicDiscoveryTransparency` | `chio.public-discovery-transparency.v1` |
| `FinancialCredentialEnvelope` | the `chio.fincred.*.v1` id of the credential family |
| `PassportPresentationResponse` | `chio.agent-passport-presentation-response.v1` |
| `SignedPassportVerifierPolicy` | `chio.passport-verifier-policy.v1` |
| `RelayAlertAssuranceArchivePackageManifest` | `chio.pheromone.relay-alert-assurance-archive-package-manifest.v1` |
| `RelayAlertAssuranceExportManifest` | `chio.pheromone.relay-alert-assurance-export-manifest.v1` |
| `PheromoneRelayHttpRequest` | `chio.pheromone.relay-http-request.v1` |
| checkpoint statement | `chio.checkpoint_statement.v1` |
| payment lifecycle | `chio.commerce.payment-lifecycle.v1` |
| provider-trust artifacts | `chio.commerce.provider-passport.v1`, `chio.commerce.reputation-snapshot.v1`, `chio.commerce.federation-trust-bundle.v1` |
| risk comptroller report | `chio.risk.comptroller-report.v1` |
| Root policy | `chio.root-policy.v1` |
| Evidence export commitment (`SignedExportEnvelope` payload) | `chio.evidence_export_commitment.v1` |
| Aggregate budget root binding | `chio.aggregate-budget-root.v1` |
| Cumulative approval root binding | `chio.cumulative-approval-root.v1` |
| Operation execution nonce | `chio.operation_execution_nonce.v1` |
| Caller dispatch authorization | `chio.caller-dispatch-authorization.v1` |
| Caller delivery report | `chio.caller-delivery-report.v1` |
| Stop operator configuration | `chio.stop-operator-config.v1` |
| Stop operator configuration approval | `chio.stop-operator-config-approval.v1` |
| Channel terminal outcome commitment | `chio.channel.terminal-outcome-commitment.v1` |
| Signer readiness probe | `chio.signer-readiness-probe.v1` |
| ACP-Client compliance certificate | `chio.compliance.certificate.v1` |
| Federation kernel handshake | `chio.federation-kernel-handshake.v1` |
| Operator purchase job (buyer ask signature) | `chio.finding.operator-purchase-job.v1` |
| WASM guard module | `chio.wasm-module.v1` |
| TEE capture frame | `chio.tee-capture-frame.v1` |
| Passport revocation epoch root | `chio.trust.passport-revocation-root.v1` |
| Suite succession | `chio.suite-succession.v1` |
| Quorum certificate member signature | `chio.quorum.authorization.v1` |
| Quorum roster acceptance | `chio.quorum.roster-acceptance.v1` |
| Quorum epoch checkpoint | `chio.quorum.epoch-checkpoint.v1` |
| Quorum authorization-slot checkpoint | `chio.quorum.authorization-slot-checkpoint.v1` |
| Federation transport peer authentication (`PeerAuthV1`) | `chio.federation.transport.peer-auth.v1` |
| Receipt presentation | `chio.sd.presentation.v1` |
| Seal-key delegation (B1, seal schema, no role) | `chio.seal.key-delegation.v1` |
| Operator-key enrolment (B2, seal schema, no role) | `chio.seal.operator-enrolment.v1` |

A signed artifact type with no registered schema id cannot be signed or
verified. Every id in this table is listed in `spec/schemas/registry.json` and
`KNOWN_SIGNED_ARTIFACT_SCHEMAS` before an implementation emits it, and the
verification helper refuses any id outside that list. The role of each id
is in [CHIO-PQ-1.md](CHIO-PQ-1.md) section 9. Ids that the role table
deletes are listed in [CHIO-PQ-1.md](CHIO-PQ-1.md) section 9.34, and every
signer and verifier refuses them.

`chio.seal.key-delegation.v1` and `chio.seal.operator-enrolment.v1` are seal
schemas made by the cold root. They have no role. They are registered at the
body freeze ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 3.1).

### 4.6 Key Log And Revocation

Wave 2 target (cards w2a, w2b). Not built.

The key directory is the key log of `chio-keyring`. Its full rules are in
[CHIO-PQ-1.md](CHIO-PQ-1.md), in the key status and revocation section. This
section states what every Chio verifier relies on.

- Each key log serves exactly one authority role, bound into its
  configuration binding. A verifier for one role MUST refuse a log
  provisioned for another.
- The events are `Genesis`, `Rotate`, `AbortRotation`, `Retire`, `Revoke`,
  `Suspend` and `Recover`. There are no others. A key id is never re-used.
- Derive the log id from the canonical unsigned `Genesis` body, which
  MUST omit `log_id` (CHIO-PQ-1 section 11). Verify the cold root's
  out-of-log enrolment against an independent pin, the derived log id and
  the bootstrap key before accepting the bootstrap authorization over the
  event body hash. The checkpoint operator key MUST be distinct. Genesis
  is sequence 0, tree size 1. Enrolment has no position or log leaf.
- Key statuses are `Active`, `Pending`, `VerificationOnly`, `Suspended`,
  `Retired` and `Revoked`.
- Positions are tree sizes. An artifact's log position `p` is the tree size
  of the key-log checkpoint that its time anchor
  (`chio.key-log.artifact-time-anchor.v1`) names. A verifier MUST judge a
  signer key by the honoured events with `sequence < p`, never by the log's
  current state.
- A key is valid for an artifact anchored at `p` only when
  `activated_position <= p < deactivated_position`. `deactivated_position`
  is the tree size that first includes the deactivating event. An artifact
  anchored exactly at `deactivated_position` is refused.
- `Revoke` and `Retire` are authorised by the active key, never name the
  active key, and take effect at once. They are provisional until a sealed
  head at or after their position covers them. A verifier MUST report a
  verdict that rests on a provisional event as provisional. A sealed head
  that omits the event drops it.
- `Suspend` is signed by the recovery quorum only, under
  `chio.key-log.event.v1`. It is unsealed and takes effect at once. The
  active key becomes `Suspended`, a pending rotation key becomes `Retired`,
  and signers for the log MUST refuse to sign. The log then accepts only
  `Recover`.
- `Recover` takes effect only when a sealed head at or after its position
  covers it. It activates a new key, and the suspended key becomes
  `Revoked`.
- `AbortRotation` is unsealed and needs both the active and the pending key,
  or the recovery quorum.
- There is no reinstatement. No event returns a `Revoked`, `Retired` or
  `Suspended` key to `Active`.
- Key-log checkpoint heads are sealed by the checkpoint-seal key. Its
  cold-root delegation carries the closed scope set
  `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}`. A verifier
  MUST refuse a seal under a key that is not delegated for the subject's
  schema id, and a delegation that names any other scope. The checkpoint
  grant and revocation must bind the same trusted key-log id, including
  in the digest of the original grant. Release grants and revocations
  forbid log id and position.
- The signed and sealed receipt checkpoint binds `receipt_key_log` to
  the Receipt-role log id, checkpoint hash and positive 53-bit tree size.
  At sealing, require the latest trusted witnessed local head. Verify that
  exact head historically, including consistency and delegation status.
  Never use a receipt count or substitute a later head. Archive promotion
  remains blocked until these checks pass (CHIO-PQ-1 sections 11 and 12).
- Every verifier returns `signature-verified` or `archive-verified`
  ([CHIO-PQ-1.md](CHIO-PQ-1.md), verification results section). No verifier
  returns a bare success.

The key-authorization body, the event body (no `algorithm`, with
`suspend`), the time anchor (key-log checkpoint kind only) and the key-log leaf and
node hashing are fixed in [CHIO-PQ-1.md](CHIO-PQ-1.md), key status and
revocation section. `TODO(pq-code)`: the sync-response body, from the body
freeze.

## 5. Capability Contract

The shipped capability token is `CapabilityToken` from
`crates/core/chio-core-types`.

Capability tokens are schema-tagged signed artifacts. Every token carries the
required member `schema: "chio.capability.v1"`, and the signing input includes
it. A token without `schema` fails to decode. Load-time and verify-time paths
reject any other capability schema.

The v1 signed body is:

| Field | Meaning |
| --- | --- |
| `schema` | Always `chio.capability.v1` |
| `id` | Stable capability identifier used for revocation |
| `issuer` | `KeyId` of the authority or delegating issuer |
| `subject` | `KeyId` of the key bound to the caller |
| `scope` | Tool, resource, and prompt grants |
| `issued_at` | Unix timestamp seconds |
| `expires_at` | Unix timestamp seconds |
| `delegation_chain` | Ordered chain of delegation links |
| `aggregate_invocation_budget` | Optional capability-wide or delegation-family invocation ceiling |

The token names keys by `KeyId` (section 4.4): `issuer` and `subject` in the
token, and `delegator` and `delegatee` in each delegation link. The full
public keys travel in the unsigned `keys` side table of the transport
envelope, or come from pinned configuration or the key directory. Every
signature is an ML-DSA-87 `sig1.` value over the signing wrapper under
`chio.capability.v1` (section 4.5), or under `chio.delegation-link.v1` for a
delegation link. The token carries no `algorithm` member, and a token that
carries one fails decoding. A capability at delegation depth 3 is about
25 KB. `TODO(pq-code)`: confirm the token and delegation-link member names at
the wave-1 body freeze.

### Capability Presentation

A capability token does not fit in an HTTP header, and it never travels in a
header or a query string. An HTTP client presents a token once and then
names it by handle:

- `POST /v1/capabilities/present` carries the token in the request body,
  inside an envelope with exactly two members: `{"capability": <token
  object>, "caller_proof": "<proof>"}`. An envelope with any other member is
  refused. The envelope is capped at 128 KiB and the token at 64 KiB.
  `TODO(pq-code)`: after the cutover, tokens carry key ids, and a cutover
  card adds `keys` as a further member of the same envelope (card A8a). That
  later shape is not current.
- The caller must have a verified source: the mTLS peer certificate of the
  connection, or a proof of possession under the capability's subject key,
  or both. A bearer token, API key, cookie or plain session is not a
  verified source. A caller with neither source is refused. There is no
  loopback or development exemption.
- A per-request subject proof never travels in an HTTP header. The client
  sends it to `POST /v1/proofs/present` in the body
  `{"caller_proof": "<base64url of the canonical proof>"}`. The answer is
  `201` with `{"proof_handle", "expires_at"}`. The proof handle is `prfh1.`
  followed by 64 lowercase hex characters. It is single use, lives at most
  60 seconds, and is bound to the request's method, path, query and body
  digest. The next request carries the handle in the `x-chio-proof-handle`
  header. A proof is accepted only for a capability that the same subject
  key has already presented to that process.
- `GET /v1/proofs/authority` is unauthenticated and returns the
  `proof_replay_authority` value. A client compares it with its own
  configured value and refuses on any difference. In sidecar mode the routes
  are `/chio/proofs/present` and `/chio/proofs/authority`, and the proof
  travels in the envelope body (HTTP-SUBSTRATE.md section 6.1).
- Capability handles and proof handles are per process until the shared
  store lands (card a8n). Until then, a replicated deployment needs sticky
  routing.
- A client uses two commands. `chio capability present` prints the
  capability handle. `chio capability prove` prints a proof handle for one
  request. A script runs `prove` once, directly before each request, and
  sends both handles in `X-Chio-Capability` and `x-chio-proof-handle`. Each
  command takes `--replay-authority-file`, or reads
  `CHIO_DPOP_REPLAY_AUTHORITY_FILE`. The value has no default, and the
  commands never fetch it. `TODO(pq-code)`: cards a8a-6 and a8i-2 specify
  these routes and commands. They are specified and not yet shipped.
- The server verifies the token, its delegation chain, issuer status and
  revocation before it stores anything. A token that fails is refused.
- The response returns a capability handle: 32 random bytes from the
  operating system's random source, sent as `caph1.` followed by 64
  lowercase hex characters (70 characters in all). A bare 64-hex-character
  value is malformed. The server stores only the SHA-256 hash of the handle,
  together with the binding and the verified token.
- The handle is bound to the verified source that presented it. When the
  source is a proof of possession, every use of the handle needs a fresh
  proof under the same subject key. A handle lives at most 900 seconds. Its
  expiry is the smaller of the token's expiry and the configured lifetime
  after presentation. The configured lifetime defaults to 900 seconds. An
  operator may lower it to as little as 30 seconds, but may not raise it
  (HTTP-SUBSTRATE.md section 6.1).
- Later requests name the token by sending the handle in `X-Chio-Capability`.
  An unknown, expired or foreign-bound handle is denied, and the evaluator
  never treats the header value as a token. A content hash, token id or token
  JSON in `X-Chio-Capability` is denied.
- Expiry, revocation, issuer status and scope are checked again on every use.
  A handle caches the token bytes and nothing else. It never caches
  authority.
- A content hash of a token may identify the token in evidence. It never
  authorises a request. There is no `chio_capability` query parameter.

Native and framed transports carry the token in the request message itself.
[spec/HTTP-SUBSTRATE.md](HTTP-SUBSTRATE.md) defines the sidecar request
fields and the normative presentation rules (section 6.1).
`TODO(pq-code)`: the deny reason code for an unknown handle, which card A8a
does not name.

### Capability Negotiation

Federated peers exchange `chio.capabilities.v1` during trust establishment.
The envelope carries a string-keyed feature bitset. Peers proceed only with the
intersection of features both sides advertise. Malformed feature names and
unsupported schema IDs fail closed before a peer can use a negotiated feature.

Initial feature names are:

- `accepts_anchor_batch_v1`
- `delegation_chain_binding`

Peers that do not advertise the bitset stay on the v1 default. Capability schema
selection is not negotiated before public release: `chio.capability.v1` is the
only Chio-owned token schema accepted by runtime verifiers.

### Signed-Artifact Registry

`spec/schemas/registry.json` is the signed-artifact compatibility registry.
Every signed artifact schema ID that a verifier accepts must be listed there.
Verifier builds also expose the same IDs through
`KNOWN_SIGNED_ARTIFACT_SCHEMAS`. Unknown signed-artifact schemas are rejected at
load time and again at signature verification time.

The suite `chio-pq-1` registers three cold-root schemas
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 3.1): `chio.suite-succession.v1`, and
the seal schemas `chio.seal.key-delegation.v1` (B1) and
`chio.seal.operator-enrolment.v1` (B2), registered at the body freeze with
no role. Ids that the role table deletes are refused
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 9.34). The
recovery-quorum signatures on key-log events, `Suspend` included, sign
`chio.key-log.event.v1` (sections 4.5 and 4.6). A seal has no schema id of its own: it signs the wrapper of the
subject it seals. A release manifest carries the builder's ML-DSA-87 signature
and a seal from the release-seal key. `TODO(pq-code)`: the release-manifest
schema id, from the release runbook.

The federation quorum substrate registers these signed artifact schemas:

- `chio.quorum.authorization.v1`: one member signature in a quorum
  certificate.
- `chio.quorum.roster-acceptance.v1`: a member's acceptance of its seat in a
  roster.
- `chio.quorum.epoch-checkpoint.v1`: the epoch anchor's statement of the
  active roster.
- `chio.quorum.authorization-slot-checkpoint.v1`: the slot anchor's
  statement of a bound or completed authorization slot.

The target roles are QuorumMember for authorization and acceptance,
EpochAnchor for epoch checkpoints and SlotAnchor for slot checkpoints.
See [the quorum rules](CHIO-PQ-1.md#920-quorummember) for the seven
action-specific thresholds. The wire definitions await reviewed freeze.

A quorum certificate authorizes one federation action. Require exactly
`t` independent ML-DSA-87 signatures over the same authorization wrapper.
Match both threshold and roster size to the registered action. Entries
are strictly ordered by roster member identifier. A member identifier
selects a roster entry, which supplies the KeyId. Reject duplicate
members, reused keys, unknown members and invalid signatures. The
authorization binds the roster digest, key epoch, domain, action digest
and resource.

The witnessed key log commits the roster, epoch checkpoints and
completed-slot checkpoints. For each supplied link, including a cache
hit, a historical verifier MUST:

- Check distinct roster and link tags and recompute the roster digest.
- Prove inclusion of the complete canonical unsigned roster with its
  validated digest, and prove that the predecessor precedes the successor.
- Recompute every side-table KeyId and verify all member acceptances.
- Check rotation within the predecessor's validity window and verify the
  certificate under the rotation authority active at the successor position.

A member that a rotation removes has its key id recorded as retired in the
link and is refused afterwards. Every roster has a maximum lifetime. The
consistency of the roster history rests on the anchors and the log, and the
authorization of each action rests on the quorum. Single-key anchors are
accepted on that basis. `TODO(pq-code)`: confirm the roster, roster-link and
checkpoint member names and the maximum roster lifetime.

The credit-admission contract registers one signed artifact schema:

- `chio.credit.facility-bind.v1`

Its registry kind is `credit_facility_bind`, introduced by
`credit-admission-v1`, with the envelope schema at
`spec/schemas/chio-economy/credit-facility-bind.v1.json`. The configured
facility authority, debtor, and original creditor sign the same canonical body.
That body binds the admission operation and request, economic intent, facility
artifact and authority set, exposure version and fence, parties and payee,
tool scope, amount and effective ceiling, due date, nonce, and validity window.
An admission verifier MUST reject every unknown facility-bind version before
signature verification and MUST NOT mint credit without the matching online
authoritative exposure reservation.

The receivables-factoring contract registers five signed artifact schemas:

- `chio.credit.receivable-iou-envelope.v1`
- `chio.factor.assignment-bind-authorization.v1`
- `chio.factor.assignment-agreement.v1`
- `chio.factor.assignment-acknowledgement.v1`
- `chio.factor.assignment-not-applied.v1`

Their registry kinds are `credit_iou_envelope`,
`factor_assignment_bind_authorization`, `factor_assignment_agreement`,
`factor_assignment_acknowledgement`, and `factor_assignment_not_applied`, all
introduced by `receivables-factoring-v1`. Their envelope schemas are published
under `spec/schemas/chio-economy/`.

The receivable IOU envelope embeds the exact signed facility bind. Its
`creditAuthorityDigest` MUST equal the SHA-256 digest of the canonical embedded
bind and MUST match the credit authority digest in the source receipt and
obligation atom. A receipt, audit log, anchor, or partition lease does not
replace the facility signatures or the authoritative exposure compare-and-swap.

The following factoring schemas are unsigned canonical projections:

- `chio.factor.normalized-assignment-request.v1`
- `chio.factor.receivable-claim.v1`
- `chio.factor.assignment-offer.v1`
- `chio.factor.discount-quote.v1`

They become evidence only through an exact digest bound by the signed artifacts
above. They are not independently authenticated and MUST NOT be accepted as a
substitute for the IOU envelope, bilateral agreement, bind authorization, or
terminal result.

The five signed schema IDs above are exhaustive for this contract version. A
receivables verifier MUST reject every unknown schema version before signature
verification, including an older IOU envelope or a future factoring version,
and MUST NOT downgrade, reinterpret, or fall back to a known version.

Verified-outcome pricing registers nine independently signed artifact schemas:

- `chio.outcome.predicate.v1`
- `chio.outcome.pricing.v1`
- `chio.outcome.sla.v1`
- `chio.outcome.eligibility.v1`
- `chio.outcome.delivery-checkpoint.v1`
- `chio.outcome.delivery-acknowledgement.v1`
- `chio.outcome.delivery-nonacceptance.v1`
- `chio.outcome.output-provenance.v1`
- `chio.outcome.contractual-zero.v1`

Their registry kinds use the `outcome_` prefix and are introduced by
`verified-outcome-pricing-v1`. Their envelope schemas are published under
`spec/schemas/chio-outcome/v1/`. `chio.outcome.request.v1` and
`chio.outcome.verdict.v1` are unsigned projections and are not signed-artifact
schemas.

Epoch-checkpoint and authorization-slot-checkpoint signatures MUST verify, as
ML-DSA-87 signatures over the wrapper under their own schema id, against an
anchor key trusted for that exact authority role. A roster has no authority
signature: it is valid through its member acceptances and its chain (above),
and the genesis roster is pinned by its digest. These artifacts carry key ids,
never public keys. A verifier MUST reject an embedded-key field, an unknown
key id, a key trusted for another role, a key whose status at the artifact's
anchored log position does not permit verification, or a signature that does
not verify over the wrapper.

Checkpoint digests commit the signed checkpoint, including its authority
signature. Sequence one has no predecessor; every later sequence names the
previous checkpoint digest. An active authorization verifier MUST reread and
authenticate the rollback-independent epoch checkpoint immediately before
execution, even when it already holds a previously verified roster. It MUST
also authenticate the exact permanently completed authorization-slot
checkpoint and compare its canonical authorization blob byte-for-byte. Schema
validity alone is never signature or trust-root validity.

### 5.1 Scope

The shipped scope model includes:

- `grants: Vec<ToolGrant>`
- `resource_grants: Vec<ResourceGrant>`
- `prompt_grants: Vec<PromptGrant>`

`ToolGrant` includes:

- `server_id`
- `tool_name`
- `operations`
- `constraints`
- `max_invocations`
- `max_cost_per_invocation`
- `max_total_cost`
- optional `dpop_required`

The shipped `constraints` surface includes ordinary argument constraints plus
governed-transaction controls such as `governed_intent_required`,
`require_approval_above`, and `seller_exact`, and three delivery controls:
`output_digest_sha256` (the expected post-transform output digest, enforced
at the output-aware durable terminal), `require_finding_purchase` (a
provider-signed purchase marker binding `finding_id`, `listing_id`, and a
closed settlement selector whose modes are `local_reversible_hold` and
`cross_org_escrow` with a pinned `settlement_profile_sha256`), and
`require_finding_recovery` (a no-charge recovery marker binding the original
capability, settled purchase, successful delivery receipt, and one durable
attempt ceiling shared by every deterministic re-mint). Recovery capabilities
are undelegated, DPoP-bound, single-grant authorities with exactly one output
digest and no monetary ceiling. Surfaces without the corresponding
output-aware, purchase-aware, or recovery-aware admission reject these
delivery controls fail-closed before any budget or payment mutation. Their
`Custom`-keyed spellings, including the retired receipt- and
capability-keyed recovery aliases, are rejected as downgrade attempts.

### Capability Attenuation

`chio.capability.v1` includes delegation and attenuation in the signed token
body:

- typed first-party `caveats` with `{ kind, predicate, sig? }`, restricted as
  described in Security-Context Binding Caveat below
- `scope_attenuations` carrying the narrowing operations
- `attenuation_proof` with `parentScopeHash`, `childScopeHash`, and a
  `normalizedSubsetProof`
- optional `budget_share_bps`, a fixed-point child budget share capped at 10000

**Top-level attenuation requests.** Canonical token serialization omits
`scope_attenuations` when absent or empty. An empty list adds no authority.
A producer MUST NOT drop a nonempty list to obtain a usable token.

Every portable authorization path MUST refuse a nonempty top-level list.
The full kernel MUST return its existing typed refusal before granting
authority, consuming budget or causing any other effect unless complete
enforcement has been independently verified and reviewed. Such enforcement
must check every requested operation against the authenticated parent and
child. Apply the same rule to direct and delegated validation, cache hits
and resumed execution. A previous success cannot bypass this check.

A signature authenticates the list. A scope witness checks the grant
subset. Neither establishes that the child obeys a requested expiry bound.
For example, `ShortenExpiry` also requires comparing the child expiry
with the requested bound and the authenticated parent expiry. Verifying
`link.attenuations` alone cannot satisfy the top-level requirement.
Refuse conflicting declarations. A valid link-only case still follows
the existing link, lineage and budget rules.

The witness API is:

```rust
compute_attenuation_witness(parent: &ChioScope, child: &ChioScope)
verify_attenuation_witness(parent_hash, child_hash, witness)
```

Minting and verification both check that the child scope hash in the proof
matches the token scope, that the witness hashes match the normalized scopes,
and that every recorded grant relation is a subset. Budget shares above 10000
bps fail closed because they re-amplify parent authority.

#### Security-Context Binding Caveat

A verifier accepts at most one caveat, and its `kind` MUST be
`bind_security_context`. A token carrying more than one caveat, or a caveat of
any other kind (`restrict_tool`, `bind_session`, `restrict_audience`,
`restrict_geo`, `restrict_time_window`), is rejected. Attenuated issuance mints
no caveats.

A `bind_security_context` caveat seals one workload, tenant and session
identity into the capability signature:

- `predicate` is the RFC 8785 canonical JSON text of a
  `chio.capability-security-binding.v1` object, described by
  `capability/security-binding.schema.json`. The verifier canonicalizes the
  predicate with the strict I-JSON canonicalizer and rejects it unless the
  result is byte-identical to the predicate.
- The object has exactly the fields `schema`, `tenantId`, `lineageId`,
  `sessionId`, `principalId`, `isolationEpochId`, `contextGeneration`,
  `workloadId`, `serverId` and `workloadSignerPublicKey`. Unknown fields are
  rejected.
- Every string field is nonempty, with no control characters and no leading or
  trailing whitespace. `contextGeneration` is a nonzero unsigned 64-bit
  integer.
- `workloadSignerPublicKey` is the workload signer's `KeyId`, 64 lowercase
  hex characters, with no `0x` prefix. It is a key id, not a public key.
  `TODO(pq-code)`: confirm whether the member is renamed at the wave-1 body
  freeze.
- `sig` MUST be absent. The capability signature covers the caveat.

The kernel requires an authoritative invocation context for a security-bound
capability. It compares the tenant, lineage root, session, principal,
isolation epoch and context generation with that context, and the tenant,
workload, server and signer key with the pinned workload identity, and denies
on any mismatch. A security-bound capability MUST have an empty
`delegation_chain`; it cannot be delegated. A bound capability is denied when
no workload authority is pinned, and an unbound capability is denied once a
workload authority is pinned. `tests/bindings/vectors/capability/security-binding-v1.json`
holds positive and negative vectors for these rules.

#### Chain-Binding Rule (W1.1)

The `attenuation_proof.parent_scope_hash` field MUST be bound to the token's
upstream lineage. Without this rule an issuer with true authority `scope_X`
could mint a token claiming `parent_scope = scope_BIGGER` and supply an
internally consistent witness, because nothing tied `parent_scope_hash` to
the issuer's actual upstream parent capability. Concretely:

- Every delegation hop carries a signed `DelegationLink.scope_hash` that
  records the canonical hash of the scope authorized at that step.
- A direct-issue token (empty `delegation_chain`) MUST have
  `attenuation_proof.parent_scope_hash` equal to the verifier's
  trust-root scope hash for the issuing authority.
- A delegated token MUST have `attenuation_proof.parent_scope_hash`
  equal to `delegation_chain.last().scope_hash`. The chain-link signature
  binds that hash to the predecessor's key, transitively rooting the
  witness in the trust-root authority.
- A chain whose hops omit `scope_hash` is rejected fail-closed.

For an attenuated chain with more than one hop, scope hashes alone are
insufficient. A verifier MUST either reject the chain or verify the original
signed ancestor capability tokens in root-to-parent order. The evidence MUST
cover every hop exactly, match the leaf's signed chain prefixes, bind every
link's scope hash to its signed parent scope, and prove delegation permission,
scope inclusion, validity containment and non-increasing budget shares on each
edge. Ancestor signatures, trusted issuers, current validity and negotiated
family-budget constraints MUST be checked. The root scope MUST bind
to the verifier's issuer trust root. Missing, reordered, unsigned or mismatched
ancestor evidence MUST deny admission.

`verify_capability_full_with_evidence` and
`evaluate_with_full_evidence` extend the shared composite verifier
with this signed evidence. Existing entry points retain their fail-closed
behavior when evidence is absent. Hosted kernels retrieve original signed
tokens from their receipt-store snapshots; scalar snapshot fields do not
substitute for signed evidence. Stateful ancestor revocation and delegation
checks remain required after the pure verification pass.

The portable verifier entrypoint
`chio_kernel_core::verify_capability_with_trust_root(token,
trusted_issuers, clock, trust_root_scope_hash)` enforces
the rule in isolation. Production kernels MUST route every inbound
capability admission through the composite entrypoint
`chio_kernel_core::verify_capability_full(token, trusted_issuers,
clock, peer, trust_root, budgets)` or its shared
`verify_capability_full_with_root` / `verify_capability_full_with_evidence`
variants, which chain the W1.1
chain-binding check and the W1.2
sibling-sum budget admission alongside signature and time-bound
verification. `trusted_issuers` is required and names the key ids trusted for
the Capability role; there is no default trust set. The earlier partial entry
points (`verify_capability_with_trust_root`,
`verify_capability_with_resolver`) remain available for
isolated unit tests and bounded research adapters; they MUST NOT be
the sole verifier on a production hot path because each one leaves
at least one required defense un-wired and the resulting bypass is
silent. `TODO(pq-code)`: confirm these entry-point names against
`chio-kernel-core`. Kernel implementations MAY split the call into two phases --
a pre-admit pass with `NoopBudgetRegistry` followed by an authoritative
admit against the persistent registry once every other check has
passed -- but every reachable kernel surface (hosted tool dispatch,
plan-step pre-flight, session/resource/prompt operations, federated
nested-flow bridges) MUST traverse `verify_capability_full` exactly
once per admission decision.

The two-phase split is intentionally asymmetric. The pre-admit
verifier pass (signature + W1.1 chain-binding + time-window)
MUST run on every surface listed above.
The authoritative budget admit phase (W1.2 sibling-sum) MUST run on
hosted tool dispatch and federated nested-flow bridges -- the surfaces
that actually execute a side-effecting action against the budget --
and MAY be omitted on plan-step pre-flight (which is a verdict-only
preview that does not dispatch the underlying tools) and on
session/resource/prompt operations (which are read-only metadata
exchanges that do not consume the caller's invocation budget). Kernel
implementations that omit the admit phase on these stateless surfaces
MUST document the omission alongside the surface helper.
The W1.1 chain-binding fixture asserts the pre-admit pass MUST; the W1.2
sibling-sum admit MUST is asserted by the hosted-dispatch admit fixtures (e.g.
`budget_split_cross_hop_rejects_amplification.rs`,
`hot_path_enforcement.rs`). Both rejection paths surface
`CapabilityError::AttenuationViolation` with the offending hashes
formatted as hex. The final witness binding is a hash comparison and runs
after the basic signature and time checks. Recursive evidence
also requires verifying each signed ancestor and its exact chain prefix;
the single-hop cost does not describe that path.

The MUST above is enforced by conformance fixtures that construct an attenuated
capability whose `attenuation_proof.parent_scope_hash` does not bind to any
registered trust root and assert that production dispatch surfaces deny. If a
future refactor reintroduces a kernel-side verifier shortcut that bypasses
`verify_capability_full`, those fixtures must fail.

Worked example. An issuer with trust-root authority hash `H_root` mints
a capability directly (empty `delegation_chain`). The verifier accepts
the token only if `attenuation_proof.parent_scope_hash == H_root`. If
the issuer further delegates to Bob, the resulting hop's
`DelegationLink.scope_hash` is `H_bob`, and Bob's downstream token
must carry `attenuation_proof.parent_scope_hash == H_bob`. A token that
claims `parent_scope_hash == H_BIGGER` (any unbound hash) is rejected
with `CapabilityError::AttenuationViolation`.

The Lean theorem `theorem.attenuation.witness_soundness` in
`formal/lean4/Chio/Chio/Proofs/AttenuationWitness.lean` models the
chain-binding check, and the Rust shell is exercised by
`crates/tooling/chio-conformance/tests/attenuation_witness_rejects_inflated_parent_scope.rs`.

#### Sibling-Sum Budget Enforcement (W1.2)

The `<= 10000 bps` per-token cap is necessary but not sufficient: a parent
at `5000 bps` could mint two children at `4000 bps` each, and per-token
validation would happily accept both, letting the children jointly claim
80% of the parent's authority while the parent itself only owns 50%. The
W1.2 fix closes that gap with a registry hook at the verifier:

- The portable verifier maintains a per-parent `BudgetRegistry` (in-process
  by default, via `chio_kernel_core::InMemoryBudgetRegistry`).
- When the verifier admits a freshly delegated child token, it asks the
  registry whether the parent has enough remaining headroom. If the
  running sum of admitted sibling shares plus the new child's share
  would exceed the parent's share, the registry rejects the child and
  verification fails closed with
  `CapabilityError::BudgetSplitRejected(BudgetSplitError::OversubscribedSiblings)`.
- The check composes across hops: a grandchild's admission is checked
  against its immediate parent's admitted share, not just the root, so
  cross-hop amplification (parent 5000, child 4000, two grandchildren
  3000 each) is rejected fail-closed at the second grandchild.
- Idempotency: re-admitting the same child id with the same share is a
  silent success; a different share for the same id is a hard failure
  because it would let an attacker rewrite the split after the fact.
- Overflow safety: the running sum is computed in `u32` so two
  `u16::MAX` siblings cannot wrap around the cap.

The kernel-side entry point is
`chio_kernel_core::evaluate_with_budgets(input,
&mut dyn BudgetRegistry)` (`TODO(pq-code)`: confirm the name). Hosted callers
(`chio-kernel`) instantiate a process-scoped `InMemoryBudgetRegistry`
and pass it through; portable callers can supply their own
`BudgetRegistry` implementation against external storage. The Lean
theorem `theorem.budget.sibling_sum_soundness` in
`formal/lean4/Chio/Chio/Proofs/SiblingSumBudget.lean` models the
admit check, and the Rust shell is exercised by
`crates/tooling/chio-conformance/tests/budget_split_rejects_oversubscribed_siblings.rs`
and `crates/tooling/chio-conformance/tests/budget_split_cross_hop_rejects_amplification.rs`.

For the native durable caller-execution profile, funded caller reservations MUST
also count toward sibling admission while their operation-owned executable
holds remain live. The kernel combines the authority store's complete fenced
caller-share view with process-local evaluation leases. Multiple operations on
the same child count as one edge; closing one operation MUST NOT release an edge
still owned by another. Restart or nonce expiry alone MUST NOT release a share:
settlement or compensation must close its owner. Outcome-unknown dispatches
retain their shares. An unsupported, truncated, stale or invalid view MUST fail
closed. This ownership rule does not turn caller reports into provider-signed
execution evidence and does not promise progress for competing reservations.

The committed operation-owned nonce reservation distinguishes an established
caller owner from a funded claim that has not passed share admission. A pending
claim MUST NOT displace that established owner during reconciliation. All new
admissions MUST still count pending claims and established owners; reconciliation
MUST continue to count other established owners and process-local leases. This
distinction does not permit a caller to substitute a missing or stale ownership
snapshot, and does not bypass capability, policy or receipt validation.

#### Aggregate Invocation Budgets And Threshold Approval

An `aggregate_invocation_budget` bounds invocations across every grant in one
capability or across every descendant in one delegation family. Capability
scope uses the capability ID as the quota owner. Delegation-family scope uses
the owner derived from a verified, CA-signed `chio.aggregate-budget-root.v1`
binding. A family descendant MUST carry the identical root binding and signed
maximum from its direct root. It MUST NOT lower, raise, omit, replace, or create
that family budget. A maximum of zero is valid and denies every capture.

The verifier MUST authenticate the direct root token and bind the root
capability ID, root commitment hash, issuer, subject, scope hash, expiry,
maximum, root-binding signature, and descendant binding digest. Presented
delegation metadata is not authority for a family owner. An untrusted root,
forged field, changed digest, or missing direct-root token is a denial.

When a request is covered by grant, aggregate, or supplemental invocation
quotas, the durable authority authorizes and captures the complete sorted quota
set atomically. Exhaustion or an immutable-maximum mismatch on any member
leaves every member unchanged. Supplemental authorization is opaque caller
input until an installed verifier returns a bound claim. The verifier binds the
claim to the subject, request, destination, validity window, and authority
state; callers cannot construct a quota claim directly.

A governed operation that requires threshold approval uses a signed
`chio.threshold-approval-proposal.v1` from the active policy authority. The
proposal fixes the request, governed intent, subject, authorizing capability,
policy hash, distinct eligible-key set digest, exact threshold, creation time,
and deadline. Approval tokens count only once per distinct eligible key id
and MUST fall inside the proposal window. The complete verified set sorts
distinct token digests before applying the `chio.verified-approval-set.v1`
domain-separated hash. Token order therefore cannot change the set hash or the
decision.

Unsupported negotiation denies these features instead of downgrading them.
Portable binding vectors are maintained in
`crates/core/chio-adversarial-suite/cases/authority_binding_mutation/` and are
executed by
`crates/tooling/chio-conformance/tests/protocol_primitives_authority_bindings.rs`.
Durable quota, saga, broker, restart, HA, and receipt/store parity cases remain
in the kernel integration suites so they exercise the production authority and
not a parallel conformance model.

### 5.2 Governed Transaction Extensions

Tool-call requests may attach two optional governed artifacts:

- `governed_intent`, a canonical request intent carrying `id`, `server_id`,
  `tool_name`, `purpose`, optional `max_amount`, optional seller-scoped
  `commerce { seller, shared_payment_token_id }`, optional
  `metered_billing { settlement_mode, quote, max_billed_units }`, optional
  asserted `call_chain { chain_id, parent_request_id, parent_receipt_id?,
  origin_subject, delegator_subject }`, and optional structured context
- `approval_token`, a signed approval artifact bound to one subject, one
  request id, and one governed intent hash

The `metered_billing.quote` sub-block is the payment-rail-neutral pre-execution
estimate for non-rail tools. It carries:

- `quote_id`
- `provider`
- `billing_unit`
- `quoted_units`
- `quoted_cost { units, currency }`
- `issued_at`
- optional `expires_at`

`metered_billing.settlement_mode` expresses whether the governed action is
expected to use `must_prepay`, `hold_capture`, or `allow_then_settle` semantics.
This is evidence and operator context, not the hard enforcement boundary by
itself. The kernel still enforces issued budgets and explicit governed limits.

When a matched grant includes `governed_intent_required`, the kernel requires
`governed_intent`. When a matched grant includes
`require_approval_above { threshold_units }`, the kernel requires a valid
`approval_token` whenever the provisional charged amount meets or exceeds that
threshold. When a matched grant includes `seller_exact`, the kernel requires
seller-scoped commerce approval context and denies if the governed seller does
not match the grant seller scope.

Approval tokens are verified against trusted authority keys and are bound to:

- the request `request_id`
- the capability `subject`
- the canonical hash of the attached governed intent
- approval-token `issued_at` and `expires_at` time bounds

For approval of exact tool arguments, the governed intent carries
`body { kind: "bound_tool_invocation", value: { capability_id, parameters_hash } }`.
Both value fields are mandatory. `capability_id` is the nonempty ID of the
authorizing capability. `parameters_hash` is SHA-256 of the RFC 8785 canonical
JSON tool arguments, encoded as a 32-byte `Hash` (lowercase hexadecimal with a
`0x` prefix). The kernel MUST compare both bindings against the current
capability and arguments before validating approval artifacts or dispatching
the tool. A mismatch MUST deny the call, including when another capability
has the same subject. The signed intent hash commits both bindings. This body
does not itself require approval; the matched grant's approval constraints
still determine whether approval is required.

An omitted body retains the existing `tool_invocation` behavior. Hosts
claiming approval of exact arguments MUST use `bound_tool_invocation` and MUST
reject unsupported receivers instead of downgrading to `tool_invocation` or
moving the binding into advisory context. Session ownership remains the
responsibility of the authenticated host coordinator; this intent body does
not claim a kernel session binding.

An active-response governed intent carries
`body { kind: "active_response_plan", value }`, where `value` follows
`agent/active-response-governed-intent.schema.json` with
`plan_schema = "chio.response-plan.v1"`. Receivers MUST reject the value
during deserialization unless:

- `plan_id` and `operator_capability_id` are 1 to 256 UTF-8 bytes, with no
  control characters and no leading or trailing whitespace
- `operator_capability_hash` and `plan_body_hash` are lowercase hexadecimal
  SHA-256 digests
- `ordered_effects` holds 1 to 5 distinct effects
- `expires_at` and `operator_capability_expires_at` are nonzero and
  `expires_at` does not exceed `operator_capability_expires_at`
- `canonical_plan_body` is a nonempty object without a top-level `planHash` or
  `plan_hash` key, and its RFC 8785 canonical form is at most 65,536 bytes
- `target_binding` and `rollback_binding` are nonempty objects whose canonical
  forms are at most 16,384 bytes each
- each of those three objects nests at most 32 levels below its root and holds
  at most 4,096 JSON values, counting the root
- `plan_body_hash` is the SHA-256 of the bytes `chio:response-plan:v1`, one
  zero byte and the canonical plan body

The schema states the remaining structural bounds. It cannot state the byte,
nesting and value-count ceilings, the UTF-8 byte limit on identifiers (its
`maxLength` counts characters), the expiry ordering or the hash binding.

Chio's normative provenance model now distinguishes three evidence classes:

- `asserted`: caller-supplied context that Chio preserves but has not
  independently authenticated
- `observed`: local lineage facts Chio directly observed inside one authenticated
  session
- `verified`: lineage Chio checked against signed artifacts such as
  `chio.session_anchor.v1`, `chio.receipt_lineage_statement.v1`, or
  `chio.call_chain_continuation.v1`

The provenance substrate uses these versioned artifacts:

- `chio.session_anchor.v1`: signed anchor binding `session_id`, `agent_id`,
  transport/auth context, proof-binding material, and auth epoch
- `chio.request_lineage_record.v1`: persisted request node keyed by
  `request_id`, carrying session-anchor and capability lineage joins
- `chio.receipt_lineage_statement.v1`: signed parent/child receipt edge
- `chio.call_chain_continuation.v1`: signed cross-kernel continuation token

The current bounded release emits session anchors and request-lineage records
for local continuity and nested-flow provenance. Receipt-lineage statements and
continuation tokens are the stronger receipt-to-receipt and cross-kernel proof
forms when present; their absence must not be silently treated as verified
upstream truth.

Compatibility `governed_intent.context.callChainUpstreamProof` remains a compatibility
input during migration, but the stronger continuation artifact for new work is
`governed_intent.context.callChainContinuation`.

If `governed_intent.call_chain` is present, the kernel rejects empty fields and
self-referential `parent_request_id == request_id` bindings. That input is
always `asserted` provenance at admission time. Chio may only upgrade it to
`observed` or `verified` when the runtime binds it to local request lineage,
a signed receipt-lineage statement, or a verified continuation token scoped by
the relevant session anchor. Reports and exports must preserve that evidence
class boundary instead of silently upgrading caller input into proof.

A receipt the kernel signs for an evaluation inside a session carries the
top-level `session_anchor` block (schema `chio.receipt-session-anchor.v1`).
The block is `{ schema, session_anchor_commitment }`, where the commitment is
the lowercase hex SHA-256 of the bytes `chio.receipt-session-anchor.v1`, one
zero byte, and the canonical JSON of the session anchor reference
`{ sessionAnchorHash, sessionAnchorId }` current when the evaluation began.
Only the session scope writes it: metadata reaching the signing path that
already names `session_anchor` is refused, and a receipt signed outside a
session carries no block. The block shape is
`spec/schemas/chio-wire/v1/receipt/session-anchor-metadata.schema.json`.

A continuation token that names `parent_session_anchor` while no live parent
session context is available is verified against its persisted parent
receipt, and the token is accepted only when all of these hold:

- the token carries `parent_receipt_hash` and it equals the SHA-256 of the
  parent receipt's canonical JSON
- the parent receipt signature verifies and its `signer` is a key id this
  kernel holds for the Receipt role, with a status that permits verification
  at the receipt's anchored log position; capability authority keys
  (including the trust-control authority set and configured CA keys) and any
  key carried in the receipt's `keys` side table are not trusted for this
  purpose
- the parent is a mediated, preventive `allow` decision receipt
- the parent carries a well-formed `session_anchor` block whose commitment
  equals the commitment recomputed from the token's `parent_session_anchor`

Any other outcome denies the request. The accepted `sessionAnchorId` is the
token's anchor id, now bound to the parent receipt's signed block.

A receipt signed outside an evaluation scope, including one the kernel signs
while recovering an admission after a restart, carries no `session_anchor`
block even when the admission ran in a session. Such a receipt is refused as
a persisted parent, so continuing from it needs a live parent session.

### 5.3 Verification Rules

The kernel and trust surfaces verify, at minimum:

1. ML-DSA-87 signature validity over the signing wrapper (section 4.5), with
   each signer key resolved from its `KeyId` for the expected role
2. current time is within `issued_at <= now < expires_at`
3. the requested target is contained by the grant set
4. the presented capability and any preserved delegation structure are
   syntactically valid for the bounded shipped profile
5. revocation state is clear for the presented capability and any presented
   delegation ancestor IDs, and every signer key's status permits
   verification at the artifact's anchored log position, including a
   provisional revocation or `Suspend` ([CHIO-PQ-1.md](CHIO-PQ-1.md)
   section 11)
6. DPoP proof is valid when the selected grant requires it
7. policy guards pass

Any failure denies or rejects the action instead of widening access.

DPoP replay nonce and binding identifiers are bounded to 4,096 UTF-8 bytes
before signed-proof canonicalization or replay-key storage. Kernel reservation
owner identifiers have the same bound. Capacity exhaustion denies admission
without erasing spent replay identities. Signed validity includes
`issued_at + proof_ttl_secs`; a local retention deadline cannot shorten it.

#### 5.3.1 Durable DPoP Proof Domain

The sole proof schema is `chio.dpop_proof.v1`. A proof is an ML-DSA-87
signature over the signing wrapper under that schema id (section 4.5). It is
not an RFC 9449 `dpop+jwt`.

The signed body names the proving key by `agent_key_id`, a `KeyId`. It never
carries the full key. `agent_key_id` MUST equal the capability's `subject`.
The verifier resolves the full key from the session's key set, which the
capability presentation (section 5) fills, or from the `keys` side table of
the request. A proof is about 6.5 KB, so it travels in the request body or in
the framed message, never in an HTTP header. `TODO(pq-code)`: confirm the
`agent_key_id` member name and the body member that carries the proof on each
HTTP surface.

The signed body also requires `replay_authority` with these fields:

- `destination_store_uuid`: the exact canonical, non-nil destination UUID
- `dpop_authority_id`: the independently configured authority name
- `expectation_id`: the destination-derived SHA-256 source-generation identifier
- `proof_ttl_secs`: immutable inclusive proof lifetime, between 1 and 3,600 seconds
- `max_clock_skew_secs`: immutable future-date tolerance, between 0 and 300 seconds

Authority names are nonempty, unpadded and free of control characters, with a
512-byte UTF-8 limit. Expectation identifiers are 64 lowercase hexadecimal
characters. Proof issue time plus its configured TTL must fit the durable
Unix-second range `0..=9007199254740`. The signature covers the complete canonical
body, including this domain and its freshness policy. Subject, capability,
target, action, signature and resource-bound checks remain mandatory.

The verifier selects its expected domain through authenticated configuration
and the fenced, anchored durable store, never from the proof being evaluated.
The proof's complete domain must match that selection exactly. A descriptor,
valid signature or non-consuming verification result alone is not activation,
a replay reservation or permission to execute. Decoding MUST reject missing or
null authority and unknown body or envelope fields. Verification MUST reject
any other schema identifier. Altering the schema, generation or policy requires
a new signature and cannot move a proof into another independently selected
domain.

Explicit deployment initialization activates a new authority. An existing
record MUST already be active with the exact requested freshness policy; an
inactive record MUST NOT be replaced by an empty source. Serving loads and
verifies that configured activation without creating it. Activation and its
source-generation evidence remain in the destination's global commit history.
Kernel authority selection cannot activate a source or replace an installed
selection. A missing authority denies DPoP-required admission.

Operation-owned custody MUST bind the activated authority, retained invocation,
selected grant and preflight or dispatch phase under the current operation lease.
New budget authorization, nonce preflight and dispatch MUST require a fresh live
claim. Expiry alone MUST NOT release ownership or erase spent replay identity.
An exact pre-dispatch release may end an episode; that episode cannot be reused.

Releasing a pre-dispatch DPoP claim frees live reservation capacity but does not
erase spent replay identity. Only the original admission operation may acquire a
successor episode for that same (authority, capability, nonce); every other
operation must reject it, including after release or expiry. A dispatch commitment
permanently retains its claim. Recovery of a committed result checks authority
at the recorded commit, not freshness at recovery time.

Stored credential commitments omit the reusable proof signature; their decoding
does not establish cryptographic verification or mutation authority. Normal,
nested and strict-nonce preflight acquisition retain the original request and
exact selected-grant claim before budget authorization. Caller/executor custody
and authenticated external start require their own authorization checks.

#### Original Authority Selection For Retained Admission

Every durable `ToolDispatch` admission MUST retain a bounded canonical
`chio.retained-tool-admission-request.v1` record. The kernel MUST construct and
validate this record before beginning the operation; the store MUST commit its
exact bytes and digest with the original admission begin. The record includes
the original capability and immutable request material, matching grant indices,
post-return evaluation steps, the authority profile and
`frozen_receipt_signing_identity`. The signing identity MUST contain the original
receipt signer's `KeyId`. Missing profile or signing material,
unknown fields, invalid signing selections and records larger than 262,144 bytes
MUST be rejected before admission or dispatch.

The authority profile records runtime hook presence and declarations, the
required-swarm policy, selected runtime and approval authorities, and the DPoP
replay domain with its immutable freshness policy. Runtime, approval and DPoP
selection fields MUST each be present, including an explicit `null` for an
absent selection. Authenticated external callers retain the independently
selected executor identifier, key id and positive key epoch in their
profile. A report cannot choose that selection. These records describe
configuration; they are neither activation credentials nor execution permits.

A trusted native security selection MUST retain its original admission even
when the ordinary durable-admission mode excludes the call. Without a qualified
admission store, that selection MUST fail closed. Ephemeral receipts and
development configuration cannot waive the durable admission requirement.

The single canonical `chio.tool-admission-request.v1` commitment contains the
server, tool and agent identities, arguments, governed intent, model metadata,
federated origin, selected matching grants, post-return steps, security binding,
complete authority profile and frozen receipt signing identity. An absent
security binding is committed as `null`. Stable security identity and native
initialization are included through that binding. The hash MUST cover the
complete canonical object directly; another request hash cannot substitute for
any of its fields. Serving-owner epochs and reusable credentials are excluded
from the profile. Retained requests MUST omit DPoP proofs, execution nonces,
approval credentials, supplemental authorization and declassification grants.

Caller-supplied receipt metadata is admitted with the request. A non-empty
object is retained as `admitted_receipt_metadata` and committed by the same
`chio.tool-admission-request.v1` hash; it is omitted from both when the caller
supplies none. Kernel-derived keys, including `admission_operation`,
`attribution`, `chio_runtime` and `receipt_context`, MUST be refused before
admission. Every canonical refusal the kernel signs for the operation
(compensation, recovery and unknown outcome) MUST carry the retained metadata
unchanged, so an exact replay returns the identical receipt. A retry whose
metadata differs from the retained commitment is a conflicting request and
MUST be refused without a new receipt.

Exactly two admitted entries are attempt-scoped evidence rather than request
identity: the top-level `native_launch`, the launch receipt (`receipt_id` and
`receipt_sha256`) of the native launch serving the presenting attempt, and
`chio_process.worker_profile`, the worker container launch presenting it (`kind`
`container`, `launch_attempt` of at least 1 and a `launch_ref` with `record_id`
and `record_sha256`). Digests are 64 lowercase hex characters. Both are excluded
from the `chio.tool-admission-request.v1` hash and from replay equality; every
other admitted field, including the rest of `chio_process` and `route`, stays
bound. A malformed entry MUST be refused before admission, and a replay of an
admission that retained an entry MUST present it. Receipts signed during a live
evaluation name the presenting attempt's launches. The attempt that prepares
dispatch capture records its launches with the operation, and the dispatch
commitment carries them as a required `dispatch_launch` object whose
`native_launch` and `worker_profile` are each the recorded entry or `null`. A
dispatch commitment without `dispatch_launch` MUST be refused. Canonical refusals
signed after dispatch, including recovery refusals with no live caller, name the
launches of the attempt that committed dispatch; canonical refusals signed before
dispatch name the launches retained at admission.

A caller that derives receipt metadata from the request MUST derive it from the
request's attempt identity (`ToolCallRequest::attempt_identity`): the request
with DPoP proofs, execution nonces, approval tokens and threshold proposals
cleared. Those credentials are attempt-scoped and are not part of the request
identity; supplemental authorization and declassification grants are. A
pending approval therefore resumes under the same metadata with its collected
approvals, and the kernel verifies the presented approvals at that attempt.

Before a new claim, the kernel MUST check the original selection and the store
MUST compare the requested authority with the retained profile inside the actual
operation-lease transaction. Current configuration cannot replace an original
selection or turn absence into authority. Final dispatch revalidation and caller
context handling check the bound profile. Post-effect recovery MUST reload the
original request and signer through an exact fenced operation read. Missing or
substituted material MUST deny recovery; the current signer cannot replace the
original signer. Cleanup uses retained custody and cannot derive mutation
authority from a decoded profile or a replacement hook.

A terminal decision, its authoritative timestamp and its canonical signed
receipt MUST be committed atomically under the original admission operation.
That operation owns exactly one terminal receipt. Retries and recovery return
the committed receipt without signing another terminal decision or changing its
timestamp. Storage errors MUST preserve ownership and deny publication of an
uncommitted terminal result.

The retained decoder MUST reject an incomplete shape structurally, including
one carrying the same `.v1` identifier. An identifier cannot select another
shape, supply missing authority material or permit reinterpretation. Development
databases containing another retained-request shape MUST be recreated. This
contract does not itself authorize an authenticated external start or complete
the native egress and declassification lifecycle.

#### Native Dispatch Preparation History

The local native preparation journal uses
`chio.native-dispatch-preparation-ledger.v1`. Each immutable record binds the
original operation/version and qualified lease, selected grant, live-request
digest, exact `chio.native-flow-dispatch-policy.v1` evidence, input join,
optional committed egress pair, and retained runtime/approval/DPoP claim
references and intents. Reusable request credentials and tool arguments are
not journal payloads. Policy metadata can still be sensitive.

A new record MUST require the current operation owner, an authorized physical
hold for that exact operation and grant, an unchanged policy observation and
unexpired policy, and live selected participant claims. The append and its
global authority commitment MUST share a transaction. A retry MUST retain the
original bytes; it MUST NOT refresh policy, replace participants or reacquire
authority. Historical verification MUST preserve references after a legitimate
pre-dispatch release. Missing, substituted, oversized or uncommitted records
MUST fail closed, including after restart.

The composed egress-and-journal path MUST reject an unmatched grant, an
oversized or empty policy envelope, or noncanonical JSON before acquisition.
The entry point for an already acquired fence MUST reject those inputs before
commitment, without erasing the existing acquisition. Egress acquisition,
egress commitment and journal append remain separate transactions: an append
failure MUST NOT be interpreted as absence or rollback of committed egress.

This preparation record is historical data, not a dispatch permit or evidence
of complete live-credential verification. Generic and split native capture
remain forbidden. Native serving, nonce/declassification and outcome/recovery
activation remain separate work.

#### Runtime Source Qualification

Operation-owned runtime admission MUST verify its configured source against the destination's retained v1 qualification. The qualification MUST bind source and runtime authority IDs, destination authority ID, and the actual opened SQLite file's device, inode and single-link identity. A decoded descriptor alone MUST NOT authorize claims.

A changed physical identity, including copy, restore, replacement, or device/inode change on remount, MUST refuse with `runtime_source_qualification_invalid`. Installed bindings remain immutable. Fenced operator requalification MUST append a superseded record for the exact prior qualification and install an independently qualified source with unused source and runtime authority IDs in one destination transaction. Both records MUST be authenticated by the global commit log. Supersession MUST preserve prior qualification and claim history while refusing fresh authorization through the prior source. The destination limit is 128 non-superseded sources; retained superseded records MUST NOT count toward this limit. Separately, the destination MUST bound retained history to 1,024 supersessions and 1,152 qualifications, checking SQL row counts before decoding stored records. At supersession capacity, new requalification MUST refuse before source callbacks without deleting history; an identical retry MUST still verify its retained replacement. Requalification MUST NOT adopt a copied binding, delete prior authority or reuse its identities.

#### Native Atomic Capture Checkpoint

The dedicated capture path borrows the original live evaluation's credential
reservation and affine preparation. It MUST NOT construct capture authority
from a decoded ledger, copied claim reference, absent claim, or legacy runtime
hook selection. DPoP requirements MUST include every originally matching grant,
not only the selected budget grant. The complete original authority profile
and exact operation-owned runtime, approval and DPoP claim set MUST match.

The physical quota capture and `NativeDispatchLedgerDigest` attachment MUST
commit together. The transaction MUST verify the actual hold owner and selected
grant, current operation lease, exact preparation and claim references, current
policy observation and deadline, and credential freshness. Capability expiry
and the joint authority's capability and ancestor revocations MUST deny capture.
A private transaction-bound witness selects this path; it MUST NOT enable
generic capture or compare-and-swap. Retrying historical evidence MUST NOT
authorize another live capture. Unconfirmed outcomes MUST retain custody for
authoritative recovery, not infer a refundable invocation.

Current qualification uses an explicit, default-off observation hook at the
real kernel evaluation boundary. It always stops before connector execution,
including after successful capture. This checkpoint is not native serving
activation, a complete authorization/lifecycle qualification, or a guarantee
that every runtime and approval profile has passed the combined failure matrix.

### 5.4 Safety Properties And Evidence Boundary

The current launch-candidate safety inventory is:

- `P1` capability attenuation: supported delegated capability issuance can only
  narrow scope relative to the issuing parent
- `P2` presented revocation coverage: a revoked capability or revoked
  presented delegation ancestor ID is denied
- `P3` fail-closed evaluation: verification or policy failures deny or reject
  rather than widening access
- `P4` receipt integrity: signed receipts and checkpoints remain verifiable as
  evidence artifacts
- `P5` presented delegation-chain structural validity: delegation depth,
  connectivity, and timestamp monotonicity helpers define the bounded
  structural contract for a presented chain
- `P6` local parent-link soundness: an `observed` local parent edge implies
  the parent request existed in the same authenticated session when the child
  request was created
- `P7` receipt-lineage soundness: a `verified` receipt edge implies both
  receipts verify and the linkage was signed by a trusted kernel
- `P8` session continuity soundness: continued provenance can only claim
  session continuity through a valid session anchor and continuation artifact;
  for a persisted parent, the anchor is the one committed in the parent
  receipt's signed `session_anchor` block
- `P9` delegation/provenance consistency: verified call-chain subjects and
  parent capability references remain consistent with capability lineage
- `P10` report truthfulness: enterprise/report/export surfaces never label
  `asserted` lineage as `verified`

Chio intentionally distinguishes evidence classes for these claims:

- root-imported Lean proofs in `formal/lean4` cover the bounded P1-P10
  protocol models named by `formal/theorem-inventory.json`
- `formal/assumptions.toml` names the audited external primitives and platform
  services that are trusted rather than proved from first principles
- executable differential tests in `formal/diff-tests` are the Rust/spec drift
  gate for scope-attenuation semantics
- `scripts/check-aeneas-production.sh` extracts the production-linked pure
  core in `chio-kernel-core` through Charon/Aeneas into Lean, and
  `scripts/check-aeneas-equivalence.sh` hard-gates tracked Lean equivalence
  for that extracted lane
- Creusot/Kani strict lanes are declared in `formal/rust-verification` for
  production implementation linkage, including public Kani harnesses for
  `verify_capability`, `NormalizedScope::is_subset_of`,
  `resolve_matching_grants`, `evaluate`, and `sign_receipt`
- `scripts/check-adapter-no-bypass.sh` checks adapter mediation markers so
  MCP, API protect, and OpenAPI sidecar flows cannot drift away from kernel
  evaluation and receipt production unnoticed
- `scripts/generate-proof-report.sh` emits `target/formal/proof-report.json`
  from the manifest, theorem inventory, assumptions, claim gate inputs, tool
  versions, theorem source locations, artifact hashes, git state, and
  optional live gate results
- conformance and release-qualification lanes verify mediated protocol
  behavior, packaging, and clustered operator workflows

Chio's formal claim is implementation-linked and assumption-bounded: the
security-critical protocol semantics are mechanically checked in Lean and tied
to the pure Rust decision core, while concrete crypto, clock, storage,
transport, subprocess, hosted-registry, and chain behavior remains inside the
published audited assumptions.

### 5.5 Verified Core Boundary

The current implementation-linked verified-core contract is defined in
`formal/proof-manifest.toml`, with external-system assumptions in
`formal/assumptions.toml` and theorem coverage in
`formal/theorem-inventory.json`.

That manifest names the Rust symbols inside the present proof-facing boundary:

- `chio_kernel_core::capability_verify::{verify_capability, verify_capability_with_trusted}`
- `chio_kernel_core::scope::{resolve_matching_grants, resolve_capability_grants}`
- `chio_kernel_core::evaluate::evaluate`
- `chio_kernel_core::receipts::sign_receipt`

It also names the two shell entrypoints that may claim direct use of that pure
core today:

- `chio_kernel::ChioKernel::evaluate_portable_verdict`
- `chio_kernel::ChioKernel::build_and_sign_receipt`

Anything outside that manifest is outside the current proof boundary. Concrete
cryptography, clocks, storage, transport, subprocess behavior, hosted
registries, clustering, and external settlement rails are assumption-bound
unless and until they receive their own manifest entry and proof lane.

## 6. Receipt Contract

The current pre-release v1 receipt envelope is `ChioReceipt` from
`crates/core/chio-core-types/src/receipt.rs`.

| Field | Meaning |
| --- | --- |
| `id` | Authoritative content-addressed receipt identifier |
| `timestamp` | Unix timestamp seconds |
| `capability_id` | Capability exercised or presented |
| `tool_server` | Target server id |
| `tool_name` | Target tool |
| `action` | Canonicalized tool parameters plus `parameter_hash` |
| `receipt_kind` | `mediated_decision`, `trace_observation`, or `advisory_evaluation` |
| `boundary_class` | Runtime boundary: `prevent`, `detect_only`, or `advisory_only` |
| `observation_outcome` | Trace/advisory outcome. Omitted for mediated decisions |
| `tool_origin` | Closed signed vocabulary: `caller_executed`, `host_executed_provider_reported`, `host_executed_unmediated`, or `chio_internal` |
| `redaction_mode` | Signed redaction mode for receipt details |
| `actor_chain` | Signed actor attribution chain |
| `decision` | Present only for `mediated_decision` + `prevent` receipts |
| `content_hash` | Hash of the evaluated content or outcome payload |
| `policy_hash` | Hash of the policy material used |
| `evidence` | Per-guard evidence |
| `metadata` | Optional structured metadata |
| `trust_level` | `mediated`, `verified`, or `advisory`, coherent with `receipt_kind` |
| `tenant_id` | Optional authenticated tenant id |
| `signer` | `KeyId` of the Receipt-role key that signed the receipt, 64 lowercase hex characters. The full key is never in the receipt |
| `signature` | ML-DSA-87 signature, `sig1.` followed by 6,170 base64url characters (6,175 with the label; 4,627 bytes), over the signing wrapper under `chio.receipt.v1` of the canonical JSON of `ChioReceiptSigningBody { id, body }` |

`chio_internal` identifies a Chio-owned operation such as a cage decision or
kernel session report. It is not an external tool-execution claim and grants no
authority by itself. Receipt kind, boundary class, trusted signer and signature
verification remain independently required. Changing the origin changes the
content-addressed receipt identity and invalidates its existing signature. The
wire and HTTP receipt schemas share this vocabulary; unknown origins reject.

### WYSIWYS Signing Invariant

Receipt signing is WYSIWYS (what you see is what you sign). The production
signing primitive (`chio_kernel_core::receipts::sign_receipt`) takes the
canonical content preimage alongside the receipt body: the RFC 8785 canonical
JSON for a value output, the concatenated per-chunk digest preimage for a
stream receipt, or the literal `null` canonicalization for an empty output.
The signer recomputes `content_hash` from that preimage inside its own trust
boundary and MUST NOT trust the caller's asserted `content_hash`. When the
recomputed hash disagrees with the body's claimed `content_hash`, signing
MUST fail closed (`ContentHashMismatch`); the recompute runs before the
signer-key check and before any signing work, so a mismatched body can never
reach the signer. This closes the render-A / sign-B forgery: a caller cannot
render content `A` while submitting a body that claims the hash of content
`B`.

One explicit exception exists. `sign_receipt_relaying_trusted_body` is the
auditable trusted-relay seam for thin FFI and WASM transport adapters (mobile
FFI, browser WASM, C++ FFI) that receive an already-minted, serialized
receipt body across their boundary and therefore do not hold the content
preimage. That entrypoint trusts the caller-supplied `content_hash` while
still enforcing the signer-key match. It MUST NOT be used on any path that
holds the evaluated content; every such path MUST call `sign_receipt` (or the
one-time-handle variant that delegates to it) so the recompute-and-refuse
check applies. Threading the preimage across the FFI/WASM boundary so those
adapters can recompute too is tracked as follow-up work; until
then, this seam is the single place where caller-asserted `content_hash` is
trusted, rather than that trust being a silent default.

### Receipt Identity And DAG

`chio.receipt.v1` is content-addressed. The authoritative receipt identity is
`id`.

The receipt-id input contains every receipt body field except `id` and
`signature`. The receipt id is:

```text
id = H(canonical_jcs(ChioReceiptIdInput))
```

The canonical signing body is the typed structure:

```text
ChioReceiptSigningBody { id, body }
```

`body` is the receipt-id input. `TODO(pq-code)`: confirm the signing body
members at the wave-1 body freeze.

#### Receipt presentations

A receipt carries no selective-disclosure member. A holder presents receipts
with a `chio.sd.presentation.v1` presentation
([CHIO_SELECTIVE_DISCLOSURE.md](CHIO_SELECTIVE_DISCLOSURE.md)). The
presentation carries the full signed receipts and a statement signed by the
holder. The statement binds them to the verifier nonce and audience. The
verifier sees every carried receipt, whole.

Before the id is computed, the producer binds a signing nonce into the
receipt body. The nonce is the pre-binding receipt `id` (the producer's
content-addressed id for the body as first assembled), recorded under the
reserved `metadata` key `chio_receipt_signing_nonce`:

```text
metadata["chio_receipt_signing_nonce"] = pre_nonce_id
```

The binding happens once, in order: validate the body, write
`chio_receipt_signing_nonce` into `metadata`, then compute `id =
H(canonical_jcs(ChioReceiptIdInput))` over the now-nonce-bound body. Because
`metadata` is part of `ChioReceiptIdInput`, the nonce is covered by both the
authoritative `id` and the signature. If `metadata` already holds a non-object
JSON value the producer preserves it under the `original_metadata` key before
inserting the nonce; an empty or whitespace-only pre-binding `id` skips the
binding. The nonce is a fixed point of signing: re-binding an already-bound
body is a no-op because the bound body's `id` is recomputed over the bound
metadata. Every signed `chio.receipt.v1` carries this key, and the inline and
asynchronous kernel signing funnels emit byte-identical receipts because both
apply this same binding through one signing primitive.

The producer canonicalizes that signing body via RFC 8785 JCS and signs the
signing wrapper over it under `chio.receipt.v1` (section 4.5) with a key
enrolled for the Receipt role. The signature is ML-DSA-87. The receipt names
that key in `signer` by `KeyId`. A signed receipt is about 6 KB.

The wire shapes are:

```text
signature -> "sig1." followed by 6,170 base64url characters (4,627 bytes)
signer    -> ^[0-9a-f]{64}$
```

The receipt decoder checks the total encoded byte length before the
expected label. It then checks canonical unpadded base64url and trailing
bits, decoded length and key validity where applicable. It never normalizes
input ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 6). A
receipt carries no `algorithm` member and no full public key.

Ad hoc byte concatenation is not a valid signing input. Verifiers
reconstruct the typed signing body, re-canonicalize it via JCS, rebuild the
signing wrapper under `chio.receipt.v1`, resolve `signer` to a key trusted
for the Receipt role (section 4.5, key binding), and only then verify the
signature.

Replay and deduplication state keys exclusively on `id`. A tampered id cannot
influence replay acceptance because verifiers recompute the id from canonical
receipt content before accepting the signature.

For multi-parent lineage, receipts carry:

- `chainId`
- sorted and deduplicated `parentReceiptIds`, each a parent receipt id
- `parentSetHash = H(canonical(parentReceiptIds))`
- `dagOrdinal`
- HLC triple `{ wallSeconds, logical, kernelId }`

The verifier rejects a child unless its parent descriptors match the signed
parent set, every parent shares the same `chainId`, and
`child.dagOrdinal > max(parent.dagOrdinal)`. This rejects cross-kernel cycles
without relying on one global clock.

### 6.1 Receipt Semantics And Decisions

The v1 receipt shape makes authority structural:

- `mediated_decision` receipts use `boundary_class = prevent`,
  `trust_level = mediated`, and MUST carry a `decision`.
- `trace_observation` receipts use `boundary_class = detect_only`,
  `trust_level = verified`, and MUST omit `decision`.
- `advisory_evaluation` receipts use `boundary_class = advisory_only`,
  `trust_level = advisory`, and MUST omit `decision`.

Only `mediated_decision` + `prevent` + `trust_level = mediated` + `Allow` with
no `observation_outcome` may be displayed or exported as authorization. Trace
and advisory records can be evidence, but they are never authorization receipts.

When present, the decision enum is:

- `Allow`
- `Deny { reason, guard }`
- `Cancelled { reason }`
- `Incomplete { reason }`

The protocol guarantee is that cancelled and incomplete outcomes are preserved
explicitly rather than collapsed into an undifferentiated error state.

### 6.2 Authoritative Spend (execution nonce, atomic hold, mediated-spend profile)

An authorization receipt for a spend-bearing tool call is authoritative only when
it satisfies the structural conjunction of the `chio.mediated_spend.v1` profile:

- The receipt is `mediated_decision` + `prevent` + `trust_level = mediated` with
  `decision = Allow` and no `observation_outcome` (see 6.1).
- Its `budget_authority` metadata names a `hold_id` that was atomically committed
  against the agent's cost-bearing capability and reconciled down to realized
  spend (`authorize` then `terminal.disposition = reconciled`).
- A `chio.execution_nonce.v1` nonce, signed by the admitted kernel, is
  bound to the same `subject_id`, `request_id`, `capability_id`, `tool_server`,
  `tool_name`, and `parameter_hash`, and the receipt records that nonce id
  (`budget_authority.execution_nonce_id`). The `request_id` binding is required.
  A binding that omits it (a v1 body minted before request binding) still
  decodes, so a rolling upgrade does not fail at parse time, but it is denied at
  verification. That prevents a nonce from being presented for a different
  request that shares the other five fields.
- The execution nonce and the receipt are ML-DSA-87 signatures by two
  different keys of the admitted kernel: the nonce under a key enrolled for
  the Dispatch role, the receipt under a key enrolled for the Receipt role. A
  nonce authorises a live execution, while a receipt is evidence, so a holder
  of a receipt key cannot mint a dispatch authorisation. The verifier resolves
  each signer by `KeyId` for the role of its schema id and requires both keys
  to belong to the same admitted kernel authority set.

Advisory (`advisory_evaluation`) records and label-only receipts are never
authorization. A guarantee level (`single_node_atomic`, `ha_linearizable`,
`partition_escrowed`, `advisory_posthoc`) must be truthful to the backing store.

#### Operation-owned execution nonce profile

`chio.operation_execution_nonce.v1` is a distinct operation-owned profile. It uses the
existing signed-nonce transport shape, but signs the signing wrapper under
`chio.operation_execution_nonce.v1` over the canonical JSON of an object with
exactly these members:

- `operation_id`: the authenticated admission operation ID string.
- `nonce`: the complete nonce body, including its `chio.operation_execution_nonce.v1`
  schema label and every optional member present in that body.

The verifier MUST reconstruct `operation_id` from the trusted admission binding,
including authenticated namespace, capability artifact, request, policy and
effect class. The nonce cannot select or change that context. All six request
binding fields, issuer, issuance interval and current expiry MUST also verify.
Changing the schema label does not translate a signature between profiles.

The `chio.execution_nonce.v1` replay-store verifier MUST reject
`chio.operation_execution_nonce.v1` before consuming a replay marker.
Fresh operation-owned reservations and capture MUST reject
`chio.execution_nonce.v1`, even when its signature is valid and a separate replay
cache reports it unused. Historical `chio.execution_nonce.v1` reservations and
committed decisions remain evidence, not renewed authority; pre-dispatch cleanup
retains their immutable tombstones. This profile does not extend the
`chio.execution_nonce.v1` authoritative-spend qualification above.

#### Authenticated caller start and delivery

`chio.caller-delivery.v1` separates reservation, committed start, durable executor
claim and historical report. Reservation responses MUST state that execution is
not authorized. Only a signed `chio.caller-dispatch-authorization.v1` published
after commitment of the original nonce, hold and required custody may reach the
executor. It binds the original operation and request, capability and parameter
digests, executor pin and epoch, provider attempt, dispatch commit, frozen private
context digest and half-open execution interval. The signature covers the RFC
8785 canonical authorization body including its schema field.

An executor MUST verify independently configured pins and the expected invocation,
then durably claim the original operation before any effect. Duplicate or
uncertain delivery MUST NOT start another execution. Its signed
`chio.caller-delivery-report.v1` binds the complete signed authorization digest,
executor, durable claim identity, execution times, output and realized cost. The
signature covers the RFC 8785 canonical report body including its schema field.
Authorization and report canonical encodings MUST NOT exceed 32 KiB and 1 MiB.

The kernel MUST authenticate reports against the original physical commitment
and retained context, not repeat admission. Historical authentication after
expiry confers no new execution permission. Current output guards, revocation
and release requirements still apply. Raw executor output is trusted-return-path
evidence, not agent-visible output or provider attestation. Exact duplicates may
replay the original completion receipt; conflicting observations MUST fail closed.

Committed callers awaiting evidence use a distinct nonterminal
`awaiting_caller_report` state. They retain captured quota and required custody,
cannot redispatch or compensate, and may advance only to original finalization.
The existing terminal unknown-outcome state remains immutable. Unsupported
custody profiles MUST reject before start; historical DTOs cannot reconstruct a
live native release owner. Deployment and migration boundaries are specified in
[Authenticated caller delivery](../docs/security/authenticated-caller-delivery.md).

Before delivery, issuance MUST be durably unique for the authenticated preflight
identity. A lost acknowledgement cannot mint another nonce. The preflight hold
and executable hold remain distinct, and the compensated preflight hold is not
reopened. Signature construction or transport-schema acceptance alone does not
prove issuance persistence, authorization, reservation, or dispatch commitment.

### 6.3 Child Receipts

Nested flows such as sampling, elicitation, and resource reads use
`ChildRequestReceipt`, which records:

- `session_id`
- `parent_request_id`
- `request_id`
- `operation_kind`
- `terminal_state`
- `outcome_hash`
- `policy_hash`
- optional metadata

### 6.4 Receipt Metadata

The shipped metadata surface is extensible JSON. Every top-level key Chio
writes or admits is registered once in the receipt-metadata key registry,
`chio_core_types::receipt::metadata::RECEIPT_METADATA_KEYS`, and the table
below renders that registry row for row.

A key whose origin is a Chio signer is written by the kernel, the receipt
signing path, the HTTP receipt projection or another Chio signer while it
builds the receipt it signs, and never by a caller. Every such key is
reserved: caller metadata that names one is refused before any effect, so a
verifier can treat a block found under a reserved key as signer-authored and
covered by the receipt signature. A runtime-admission hook writes only
`chio_runtime`; a hook decision whose metadata names any other top-level key,
or is not a JSON object, becomes a runtime-admission denial. A caller-or-hook
key reaches the receipt through caller metadata, including blocks a Chio host
component presents as the caller.

A committed-safe key carries no argument or result value and no identifier or
unsalted digest that confirms one, and a named reader needs it in plaintext.
An unsafe key carries such a value or has no reader, and must not appear in the
signed metadata of a committed receipt. Every caller-or-hook key is unsafe, and
a key that is not registered is held to the same rule. Unknown fields and
unsupported schema versions fail closed.

The form column states the key's target form in a committed receipt:
plaintext (a closed code, an entropy-backed or keyed id, or a time), a typed
projection (fields a named reader needs stay plaintext and every other field
is a salted commitment), commitments (every member is a salted commitment), or
removed (the key leaves signed metadata). Disclosure states what the key's
writer emits today, so a key is committed-safe only once its writer emits its
form, and a key whose form is removed stays unsafe.

| Key | Origin | Disclosure | Form | Schema | Contents and audit |
|-----|--------|------------|------|--------|--------------------|
| `admission_operation` | Chio signer | unsafe | projection | `chio.admission-receipt.v1` | Durable admission projection: kernel-minted operation id, state and fences. request_binding_hash is an unsalted digest over the immutable request hash, which covers the tool-call arguments, and the unsalted parameter hash. Target form: operation_id, projected_state and the other Chio state stay plaintext for the process host, call evidence, nonce evidence and completed-result readers; request_binding_hash becomes the commitment metadata.admission_operation.request_binding, and request_namespace_digest carries the receipt_context namespace commitment. |
| `attribution` | Chio signer | unsafe | projection |  | Capability subject and issuer keys, delegation depth and grant index. Under enterprise attribution subject_key is an unsalted SHA-256 over the provider scope and the canonical principal, which confirms a guessed principal. Target form: real public keys stay plaintext; a derived subject_key becomes keyed output under the enterprise-subject purpose subkey. |
| `chio_manifest_security_v1` | Chio signer | unsafe | commitments |  | Registry-validated entrypoint evidence naming the server and tool. No production reader. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `protocol_admission` | Chio signer | unsafe | commitments |  | Security admission operation id and state. last_error is free text that can quote request values. No production reader. Target form: last_error and last_error_code are salted commitments, because no reader needs them in plaintext. |
| `budget_authority` | Chio signer | committed-safe | projection |  | Budget-authority lineage: kernel-minted hold, event, nonce and capability ids, grant index and authorized and terminal amounts. Read by the settlement observer and the authoritative-spend projection. |
| `budget_denial_authority` | Chio signer | unsafe | commitments |  | Budget-authority lineage for a budget denial. No production writer. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `financial` | Chio signer | unsafe | projection |  | Financial attribution and settlement. cost_breakdown copies the tool server's reported cost breakdown verbatim, a tool result value. Target form: the Charged or RetainedAmbiguous settlement and accounting projection stays plaintext for the settlement observer and ledger, credit, channel, claim-log, SIEM and finding readers; the tool-reported breakdown becomes the commitment metadata.financial.reported_cost_breakdown. |
| `governed_transaction` | Chio signer | unsafe | projection |  | Governed-transaction intent and approval. Carries caller-authored purpose text, the shared payment token id, the unsalted intent hash and caller-asserted call-chain context. Target form: server_id, tool_name, the approval flag, approver key and approval artifact digest, the runtime-assurance closed codes and the economic accounting stay plaintext for the IOU, participant-evidence, claim-log and underwriting readers; purpose, the payment token, the intent hash, every call-chain member but evidence_class, metered billing and the other caller values become per-field commitments. |
| `caller_delivery` | Chio signer | unsafe | projection | `chio.authenticated-caller-observation.v1` | Authenticated caller observation; no raw output. authorization_digest, the executor id, key and epoch, claim_id and the two execution times are executor or operator values that no reader needs in plaintext. Read by the kernel's terminal return-context conflict check. Target form: schema and report_digest, a digest over the executor-signed report, stay plaintext for that check; authorization_digest, executor, claim_id and both execution times become commitments. |
| `protocol_refusal` | Chio signer | unsafe | projection |  | Session protocol refusal event. request_digest.sha256 is an unsalted digest of the original wire request, and method_sha256 and target_sha256 are unsalted digests of low-entropy values. session_id is plaintext by design: it is the session-certificate join key and links receipts within one session only; it is agent-minted and may be low-entropy, so it is not secret. Target form: session_id and the refusal code stay plaintext for the session-certificate and compliance readers; request_digest.sha256, method_sha256 and target_sha256 become commitments. |
| `chio_runtime` | Chio signer | unsafe | projection |  | Runtime admission and kernel runtime evidence. The admission bundle's admission, workflow, grant and lease ids are deterministic over plan, capability and caller values, its trust and verification-context digests are unsalted over provisioned artifacts, and the route, payment-unwind and treaty members carry plan, rail and treaty values. The only key a runtime-admission hook writes. Target form: accepted, identity_disposition, retryable_after_resume, post_effect_fault, operation_owned_replay.reference and verified_swarm_request_binding.capability_sha256 stay plaintext for the runtime-admission hook, refusal replay, the stop contract (8.3) and the CLI call, nonce, custody and run-evidence verifiers; the bundle ids and digests, the reserved and retained lease ids, the route metadata, the other request-binding members, the payment-unwind ids, the treaty DSSE references and the unread flags and dispositions become commitments. |
| `session_anchor` | Chio signer | committed-safe | projection | `chio.receipt-session-anchor.v1` | The receipt's own session anchor as a domain-separated SHA-256 commitment over the anchor id and hash. The raw anchor hash is an unsalted digest of the session auth context, and the receipt itself does not carry it. Every receipt signed under one session anchor carries the same commitment, which links them. Read by the persisted-parent continuation verifier. |
| `receipt_context` | Chio signer | unsafe | projection |  | Request id, request namespace digest and evaluation id. The request id can be caller-chosen, and the ACP-Client form adds authorization_resource taken from the tool call. session_id is plaintext by design: it is the session-certificate join key and links receipts within one session only; it is agent-minted and may be low-entropy, so it is not secret. Target form: kernel-issued request, evaluation and session ids stay plaintext for the admission projection, call-evidence, run-evidence, response-verify, cross-protocol, trace-validate and ACP-Client readers; a caller-chosen request id, the request namespace digest and authorization_resource become commitments. |
| `governed_transaction_diagnostics` | Chio signer | unsafe | commitments |  | Governed-transaction diagnostics. Carries the caller-asserted call chain and its lineage references verbatim. Target form: each asserted call-chain and lineage member carries the commitment of the governed_transaction call-chain member it copies, read by the operator reports from the values rows. |
| `model_metadata` | Chio signer | unsafe | commitments |  | Model id, provider, safety tier and provenance class the request declared: caller values. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `channel` | Chio signer | unsafe | commitments |  | Streamed-output channel accounting. No production writer. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `delivery_contract` | Chio signer | unsafe | projection | `chio.delivery-contract.v1` | Output-digest delivery evidence. observed_digest is the unsalted SHA-256 of the delivered output. Target form: the delivery result stays plaintext for its readers and observed_digest becomes a commitment. |
| `finding_delivery` | Chio signer | unsafe | projection | `chio.finding.delivery.v1` | Purchased-finding delivery overlay. finding_id is an unsalted SHA-256 of the provider's finding body and listing_id is provider-assigned, the members committed in finding_purchase_replay_snapshot. Read by open-market recovery and the remote admission projection. Target form: schema, the transform profile, the digest, media-type and settlement-mode results, the accepted-bid and venue-admission envelope digests, reservation_id, purchase_intent_id, authoritative_payment_operation_id and the keyed status-proof members stay plaintext; finding_id, listing_id and the other status-proof members become commitments. |
| `finding_recovery` | Chio signer | unsafe | projection | `chio.finding.recovery.v1` | Finding-recovery binding. finding_id is an unsalted SHA-256 of the provider's finding body and original_capability_id is the issuer's token id, the members committed in finding_recovery_replay_snapshot. Read by the kernel's terminal and recovery-gate paths. Target form: schema, recovery_id, original_delivery_receipt_id and purchase_key stay plaintext; finding_id and original_capability_id become commitments. |
| `finding_purchase_replay_snapshot` | Chio signer | unsafe | projection |  | Admission-verified purchase binding and status proof frozen for terminal replay. finding_id is an unsalted digest of the provider's finding body, payload_sha256 is the unsalted payload digest, and listing_id, the payload media type, the expected status feed id, the accepted price and the feed, epoch, root and operator-configuration members of the status proof are provider, configuration or low-entropy values. Read by the kernel's purchase gate on replay. Target form: schema, payer_key_hex, reservation_id, purchase_intent_id, authoritative_payment_operation_id, the accepted-bid and venue-admission envelope digests, status_epoch_artifact_sha256, proof_sha256 and non_inclusion_checked_at stay plaintext; finding_id, listing_id, payload_sha256, payload_media_type, expected_status_feed_id, accepted_price and the other status-proof members become commitments. |
| `finding_recovery_replay_snapshot` | Chio signer | unsafe | projection |  | Durable recovery binding and the live-status floor admitted before dispatch. original_capability_id is the issuer's token id, and finding_id, listing_id, payload_sha256, expected_status_feed_id and the status-proof members are as in finding_purchase_replay_snapshot. Read by the kernel's recovery gate and terminal status revalidation. Target form: schema, request_binding_sha256, recovery_id, purchase_key, original_delivery_receipt_id, original_subject_key_hex, status_epoch_artifact_sha256, proof_sha256 and non_inclusion_checked_at stay plaintext; original_capability_id, finding_id, listing_id, payload_sha256, expected_status_feed_id and the other status-proof members become commitments. |
| `decision_model_witness` | Chio signer | committed-safe | projection | `chio.decision-model-witness.v1` | Decision-model witness: model card and artifact digests, outcome (the verdict class), evaluated-or-fallback tag, closed fallback reason and the model-constant work count. No argument, result, atom or rule selection, or margin. Read by the kernel's replay path and the offline verifier. |
| `findingDenial` | Chio signer | unsafe | commitments |  | Finding-market denial family code. No production reader. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `stream` | Chio signer | unsafe | projection |  | Streamed-output chunk counts and byte totals. chunk_hashes are unsalted SHA-256 digests of each output chunk. Target form: chunks_received and total_bytes stay plaintext for compacted replay, the receipt signing path and the CLI response verifier; chunk_hashes and chunks_expected are removed, and the content commitment covers the stream. |
| `threshold_approval` | Chio signer | unsafe | projection |  | Threshold approval marker for a pending call. proposal_id, proposal_hash and proposal_deadline have no reader that needs them in plaintext; the full proposal is the response output, covered by the content commitment. Read by the CLI response verifier (state). Target form: state stays plaintext; proposal_id, proposal_hash and proposal_deadline become commitments. |
| `memory_provenance` | Chio signer | unsafe | commitments |  | Memory write provenance. store and key are taken from the tool-call arguments. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `post_invocation` | Chio signer | unsafe | projection |  | Post-invocation guard results. escalations carry hook text that can describe the output. Target form: sanitized stays plaintext for the arena runtime and the conformance driver; escalations becomes the commitment metadata.post_invocation.escalations. |
| `execution_nonce` | Chio signer | committed-safe | projection |  | Execution-nonce stage and cleanup flags on a preflight denial: closed codes read by the CLI response verifier. |
| `chio_kernel` | Chio signer | unsafe | projection |  | Kernel rejection code and client denial code on a refusal receipt. Durable refusal replay reads client_denial_code, a closed denial code; rejection_code has no production reader. Target form: client_denial_code stays plaintext for durable refusal replay; rejection_code becomes a salted commitment. |
| `runtime_admission` | Chio signer | unsafe | commitments |  | The kernel's runtime-admission refusal record: hook name, acceptance flag and failure code. Never accepted from a hook. No production reader. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `active_response_terminal_evidence` | Chio signer | committed-safe | projection |  | Executor receipt id, hash and key behind an active-response terminal receipt, read back by the kernel's admission terminal receipt check. |
| `chio_http_receipt_v1` | Chio signer | unsafe | removed |  | Embedded HTTP receipt written by the HTTP receipt projection, with raw request and session ids and nested metadata. Target form: removed with the embedded HTTP receipt. |
| `chio_receipt_signing_nonce` | Chio signer | unsafe | plaintext |  | The pre-binding receipt id the signing path folds into the signed body of every receipt. The ACP-Client producer embeds an unsalted content hash in it. Target form: plaintext for the terminal, compacted-replay, settlement-prepare and web3 settlement readers, which require it to equal the governed receipt id; every producer mints it from the Rng seam with no content hash. |
| `original_metadata` | Chio signer | unsafe | commitments |  | Written by the signing path to wrap a non-object metadata value verbatim. Target form: the wrapped value is a salted commitment, because it is a caller value with no reader. |
| `finding_pool_mutation` | Chio signer | unsafe | removed |  | Finding-pool ledger mutation evidence. Duplicates the action parameters. Target form: removed; the parameter commitment covers the mutation. |
| `session_report` | Chio signer | unsafe | commitments |  | Session report event. operation_sha256 is an unsalted digest of the whole operation, arguments included. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `prior_metadata` | Chio signer | unsafe | commitments |  | Written by a kernel rejection record to wrap a non-object metadata value verbatim. Target form: the wrapped value is a salted commitment, because it is a caller value with no reader. |
| `lineageReferences` | Chio signer | unsafe | removed |  | No production writer at top level; the kernel's lineage references are nested in governed_transaction_diagnostics. Reserved so that no caller value under this key stands in for kernel lineage. Target form: removed; no reader takes lineage from this key. |
| `chio_http_status_scope` | Chio signer | committed-safe | plaintext |  | HTTP receipt status scope, decision or final: a closed code read by the HTTP receipt projection. |
| `chio_decision_receipt_id` | Chio signer | committed-safe | plaintext |  | Receipt id of the linked HTTP decision receipt, read by the API protection proxy. |
| `chio_kernel_receipt_id` | Chio signer | committed-safe | plaintext |  | Receipt id of the linked kernel receipt, read by the HTTP authority. |
| `otel` | Chio signer | unsafe | commitments |  | Span name, ids and attributes copied from an exported span, which can carry tool arguments and results. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `correlation` | Chio signer | unsafe | commitments |  | Source Chio receipt id of an exported span. No production reader. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `keyEnterpriseReceipt` | Chio signer | unsafe | removed |  | Key-transition event, transaction and operator key ids. No production reader. Target form: removed; the content commitment covers the key enterprise receipt. |
| `active_defense_evidence_id` | Chio signer | unsafe | plaintext |  | Unsalted domain hash over the raw tenant id and plan identifiers. Target form: keyed output under the tenant index key set. |
| `occurred_at_unix_ms` | Chio signer | committed-safe | plaintext |  | Active-defense event time, bound by the lineage ingest and the native evidence reader. |
| `response_simulation_evidence_id` | Chio signer | unsafe | plaintext |  | Unsalted domain hash over the raw tenant and action ids. Target form: keyed output under the tenant index key set. |
| `scimLifecycle` | Chio signer | unsafe | commitments |  | SCIM provider, user ids, user names, principal, subject key and entitlements. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `mercury` | Chio signer | unsafe | projection |  | Raw business identifiers such as account and desk. Target form: closed codes, flags and times stay plaintext for the proof package; business ids and every other member become per-field commitments, carried with salt-only openings in the proof package. |
| `authorizationContext` | Chio signer | unsafe | commitments |  | Wall request actor and requested domains. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `guardOutcome` | Chio signer | unsafe | commitments |  | Wall guard outcome text. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `deniedAccessRecord` | Chio signer | unsafe | commitments |  | Wall record of the denied request. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `policySnapshot` | Chio signer | unsafe | commitments |  | Wall policy identity snapshot. No production reader. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `acp` | Chio signer | unsafe | projection |  | ACP-Client session and tool-call ids. authorizationResource is taken from the tool call. sessionId is plaintext by design: it is the session-certificate join key and links receipts within one session only; it is agent-minted and may be low-entropy, so it is not secret. Target form: sessionId stays plaintext for the session-certificate and compliance readers; authorizationResource and authorizationParameterHash share their receipt_context commitments, and every other member is a commitment. |
| `agent_web_receipt_ref` | Chio signer | unsafe | commitments |  | Agent Web receipt reference read only by the proof fixture. No production writer. Target form: every member is a salted commitment, because no reader needs it in plaintext. |
| `parent_receipt_ids` | Chio signer | unsafe | commitments |  | Parent receipt ids. No production writer; only the CLI explain display reads it. Target form: salted commitments; the explain display opens them from the values rows. |
| `batch_witness` | Chio signer | unsafe | commitments |  | Batch witness reference with unaudited contents. No production writer; only the CLI explain display reads it. Target form: salted commitments; the explain display opens them from the values rows. |
| `active_defense` | Chio signer | unsafe | projection |  | Active-defense receipt projection: closed codes and keyed or entropy-backed digests, with every raw identifier a salted commitment under metadata.active_defense. Read by the active-response coordinator, the control-plane security store, lineage ingest and the security event consumer. No production writer emits it, so it is refused. |
| `response_simulation` | Chio signer | unsafe | projection |  | Response-simulation report projection: closed codes and keyed digests, with every raw identifier a salted commitment under metadata.response_simulation. Read by the active-response coordinator. No production writer emits it, so it is refused. |
| `security_event` | Chio signer | unsafe | projection |  | Security event projection: closed codes and keyed digests, with the subject a salted commitment under metadata.security_event. Read by the control-plane security event consumer. No production writer emits it, so it is refused. |
| `cage_receipt` | Chio signer | unsafe | projection | `chio.cage.receipt-metadata.v1` | Cage receipt evidence. The cage producer writes the raw cage receipt body, whose plan, descriptor-table and profile digests are unsalted over process arguments, environment and paths. Target form: the cage projection, with manifest, helper and target identity, landlock and seccomp status, exit status, attempt, stage, state and times plaintext for the cage verifier and the native launch evidence check, and the raw body and every argument-derived digest salted commitments under metadata.cage_receipt. |
| `guard_error` | Chio signer | unsafe | commitments |  | Guard error detail: the commitment metadata.guard_error.detail over the guard's error text; the signed deny reason carries only the closed code. No production writer emits it, so it is refused. |
| `refusal` | Chio signer | unsafe | commitments |  | Kernel refusal detail: the commitment metadata.refusal.detail over dynamic refusal text; the signed reason carries only the closed code. No production writer emits it, so it is refused. |
| `cancellation` | Chio signer | unsafe | commitments |  | Cancellation detail: the commitment metadata.cancellation.detail over host-supplied cancellation text; the signed reason carries only the closed code. No production writer emits it, so it is refused. |
| `native_launch` | caller or hook | unsafe | removed |  | Cage launch receipt id and SHA-256 presented by host attribution. The kernel checks its shape and, when it holds the launch, binds it and denies a different value. Target form: removed; receipt assembly drops every caller or hook key. |
| `provenance` | caller or hook | unsafe | removed |  | Caller OTel trace and span ids with an optional supply_chain object of any shape, validated by the kernel. Target form: removed; receipt assembly drops every caller or hook key. |
| `chio_process` | caller or hook | unsafe | removed |  | Process supervisor ids and request_sha256, an unsalted digest of the request. The kernel validates worker_profile. Target form: removed; receipt assembly drops every caller or hook key. |
| `route` | caller or hook | unsafe | removed |  | Bridge, protocol target and selected route names presented by the host, checked against the route plan by the swarm admission hook. Target form: removed; receipt assembly drops every caller or hook key. |
| `route_selection` | caller or hook | unsafe | removed |  | A client-supplied route selection the MCP edge copies verbatim. Target form: removed; receipt assembly drops every caller or hook key. |
| `source_receipt_context` | caller or hook | unsafe | removed |  | Copied verbatim from a source envelope. Target form: removed; receipt assembly drops every caller or hook key. |
| `workflow_id` | caller or hook | unsafe | removed |  | Harness and loopback workflow id, read by the runtime admission hook. Target form: removed; receipt assembly drops every caller or hook key. |
| `vendor_id` | caller or hook | unsafe | removed |  | Loopback vendor id. Target form: removed; receipt assembly drops every caller or hook key. |

`active_defense_body`, `response_simulation_report`,
`security_event_projection` and the cage and wall `schema` key are not
registered. Each carries raw tenant, plan or subject identifiers, and must not
appear in a committed receipt; the `active_defense`, `response_simulation`,
`security_event` and `cage_receipt` projections replace them.

Portable-trust and federation provenance are additive extensions layered over
the same object.

A tool call dispatched to a tool server launched under the Linux cage carries
`native_launch = { receipt_id, receipt_sha256 }`. The kernel binds it from the
transport's persisted cage enforcement receipt after delivery preparation shows
the server is still running, for an invocation-owned connection and for a
long-lived adapted server alike. Dispatch is refused when that enforcement
receipt is not `fully_enforced`, and denied when host attribution carries a
different `native_launch`. A verifier renders a receipt as confined by Chio only
when the receipt verifies under a pinned kernel key and the referenced cage
receipt has the named id, hashes to `receipt_sha256` over canonical JSON,
verifies under a pinned launch signer, names the same tool server, and records
state `fully_enforced`. Every other receipt, including one whose reference does
not verify, renders as not confined by Chio, with the reason taken from
`tool_origin`: `chio_internal` is an in-process tool, `caller_executed` is
caller-executed, and both `host_executed_*` origins are host-executed.

Durable tool calls carry an `admission_operation` block whose schema is
`chio.admission-receipt.v1`. It binds the signed receipt to the admission
operation and request namespace, terminal projection and dispatch state,
trusted time, coordinator lease and store fence, retained dispatch commit, and
optional tool outcome. The machine-readable contract is registered at
`spec/schemas/chio-wire/v1/receipt/admission-metadata.schema.json`; unknown
fields and unsupported schema versions fail closed.

Digest-constrained tool calls carry a `delivery_contract` block whose schema is
`chio.delivery-contract.v1`. It records the `expected_digest` the grant fixed in
advance, the `observed_digest` of the delivered output (both canonical lowercase
64-character hex SHA-256), and a `result` of `matched` or `mismatched`. The
block is present only when the exercised grant carried an output-digest
constraint: `matched` accompanies an Allow, `mismatched` accompanies the
persisted zero-charge Deny. Like the admission block it carries no signature of
its own and is authenticated by the enclosing receipt. The machine-readable
contract is registered at
`spec/schemas/chio-wire/v1/receipt/delivery-contract.schema.json`; unknown
fields, a non-pinned schema, and non-hex digests fail closed.

A reveal admitted under a provider-signed finding purchase marker carries a
`finding_delivery` block alongside the generic one, with schema
`chio.finding.delivery.v1`. It names the `finding_id` and `listing_id` the sale
was admitted under, the kernel-proved `transform_profile`, the `digest_check`
and `media_type_check` comparisons, the `settlement_mode` the admitted selector
named, the canonical SHA-256 digests of the accepted-bid and venue-admission
envelopes, and the authoritative `reservation_id`, `purchase_intent_id`, and
`authoritative_payment_operation_id`. Every field derives from kernel-verified
state, never from a caller-asserted value, and the block appears only when the
purchase context arrived through verified signed artifacts. Like the generic
block it carries no signature of its own and is authenticated by the enclosing
receipt. The machine-readable contract is registered at
`spec/schemas/chio-wire/v1/receipt/finding-delivery.schema.json`; unknown
fields, a non-pinned schema, non-hex envelope digests, and unrecognized
comparison, profile, or settlement values fail closed.

Governed receipt metadata now also admits a versioned
`economic_authorization` envelope with `version`, `economic_mode`, `payer`,
`merchant`, `payee`, `rail`, `amount_bounds`, `pricing_basis?`,
`metering?`, `liability_refs?`, `budget`, and `settlement`. The envelope keeps
budget, meter, rail, and settlement truth in separate typed sub-blocks and is
additive only: the compatibility `financial`, `commerce`, `metered_billing`,
`approval`, `runtime_assurance`, `call_chain`, and `autonomy` fields remain
intact for backward compatibility.

Governed transaction receipts use a `governed_transaction` metadata block with
the canonical intent identifiers plus optional approval evidence. The current
block includes:

- `intent_id`
- `intent_hash`
- `purpose`
- `server_id`
- `tool_name`
- optional `max_amount`
- optional `commerce { seller, shared_payment_token_id }`
- optional
  `metered_billing { settlementMode, quote, maxBilledUnits, usageEvidence }`
- optional `approval { token_id, approver_key, approved }`
- optional
  `runtime_assurance { tier, verifier, evidence_sha256, workload_identity? }`
- optional
  `call_chain { evidenceClass, evidenceSources[], assertedContext?,
  continuationTokenId?, sessionAnchorId?, receiptLineageStatementId?,
  upstreamProof?, chainId, parentRequestId, parentReceiptId?, originSubject,
  delegatorSubject }`

`governed_transaction.runtime_assurance.tier` records the accepted runtime
assurance tier after any configured verifier trust-policy rebinding, not just
the raw tier carried by the upstream attestation payload.

When present, `governed_transaction.call_chain` records the strongest
provenance projection Chio is willing to sign for that receipt. The flattened
`chainId`, `parentRequestId`, `parentReceiptId`, `originSubject`, and
`delegatorSubject` fields describe the effective observed or verified
projection. If Chio also needs to preserve the original caller assertion, it
stores that separately under `assertedContext`; downstream consumers must not
collapse `assertedContext` into verified truth.

Settlement reconciliation state is intentionally not written back into the
signed receipt. Trust-control keeps mutable operator-side reconciliation state
keyed by `receipt_id` and reports it separately from the signed
`financial.settlement_status` so receipt truth remains immutable.

The `governed_transaction.metered_billing` block preserves the quoted estimate
and, when later available, a post-execution `usageEvidence` reference. This is
separate from `metadata.financial`, which continues to record the kernel's
charged or attempted amount. Chio does not collapse quoted cost, actual charge,
and external usage evidence into one field.

When post-execution metered evidence arrives from an external adapter, Chio
stores that record in a mutable sidecar keyed by `receipt_id`, carrying the
adapter identity, evidence record identity, observed units, billed amount, and
operator reconciliation state. That sidecar is queryable and exportable, but
it is not merged back into the signed receipt JSON.

Exporter, report, and OpenTelemetry projections are not authoritative receipt
truth unless they embed and verify the full signed `ChioReceipt` envelope.
Projection rows may carry `receipt_id`, derived status, reconciliation state,
or selected metadata for operators, but those fields are telemetry views over
signed receipt truth, not replacement receipts. A consumer that needs
authorization, billing, lineage, or audit authority must verify the signed
receipt or a signed receipt-lineage statement. If the signed source artifact is
missing, stale, malformed, or mismatched with the projection, the consumer must
fail closed and treat the projection as non-authoritative.

### 6.4.1 Provenance Graph Artifacts

The receipt plane now defines one provenance graph substrate even when different
surfaces project different slices of it:

- session anchors capture authenticated session continuity
- request-lineage records capture request nodes and local parent edges
- receipt-lineage statements capture authenticated receipt-to-receipt edges
- continuation tokens capture authenticated cross-kernel or cross-session
  provenance transfer

Receipts prove kernel-observed evaluation events. Receipt-lineage statements
and continuation tokens prove authenticated linkage between those events. None
of these artifacts alone prove external real-world side effects beyond Chio's
observation boundary.

### 6.4.2 Swarm Authority Runtime Admission

Recursive delegation and multi-swarm execution are governed at runtime, not
only in offline proof reports. A protocol or kernel edge that dispatches
swarm-bound child work must verify a stored swarm authority bundle before the
child action can run. Missing, stale, malformed, or mismatched swarm evidence
denies the action.

A deployment that requires swarm-bound tool work MUST enforce that requirement
from trusted host policy, not infer it only from caller-supplied metadata. The
native kernel's `require_swarm_admission()` requirement is monotonic for that
kernel instance; Chio YAML policy exposes it as `kernel.require_swarm_admission`.
It rejects absent or non-object `chioSwarm` context, absent runtime hooks, and
hooks that do not implement both swarm verification and dispatch revalidation.
Installing or clearing a hook does not remove the requirement. The hook's
support declaration is a trusted implementation contract, not agent evidence.
The verifier must still resolve pinned, stored evidence and bind the selected
task to the complete signed request capability before allowing the call.

This deployment requirement does not add a task caveat to capability wire
formats or assert enforcement by a different kernel with different policy.
Callers must not treat an ordinary kernel or a generic runtime hook as a
qualified swarm authority.

The admission reference binds the child dispatch to:

- the task graph digest
- the parent or join receipt
- the continuation token
- the delegation witness chain for the hop
- the route-plan receipt
- the revocation epoch id and root hash
- the budget pool allocation or lease

The signed task graph carries explicit structural ceilings: a `maxDepth`
bound on task depth and a `maxFanout` bound on per-parent delegation fan-out
(`SwarmTaskGraph` in `crates/kernel/chio-swarm-authority/src/types.rs`). The
admission verifier enforces both ceilings over the whole graph: any node
whose depth exceeds `maxDepth`, and any parent whose outgoing edge count
exceeds `maxFanout`, rejects the bundle. Edge depth arithmetic is also
checked: every edge target MUST sit at exactly the parent depth plus one, and
depth overflow is a rejection, not a wraparound. Because the ceilings are
part of the signed graph, a planner cannot widen recursion or fan-out after
issuance without invalidating the graph signature.

Continuation tokens are signed by a pinned witness key and bind graph,
route-plan, budget-allocation, revocation-epoch, nonce, and mode. `SingleUse`
continuations are reserved before dispatch and cannot be replayed through the
memory or durable runtime stores. `Resumable` continuations are revalidated on
resume without being treated as single-use replay.

Route metadata is mandatory for swarm-bound dispatch. Runtime admission reads
it from the `route` member of the request metadata, an object with exactly the
string fields `bridge`, `protocolTarget`, and `selectedRoute`, and compares each
with the verified route-plan receipt. Route-selection evidence
(`route_selection`) is not a swarm route. Omitting `route`, a non-object
`route`, or any other field in it is a denial, not a way to bypass route-plan
enforcement.

Budget fan-out and fan-in use explicit reservation and release transitions.
Allocations carry dimension id, state, reserved units, active units, consumed
units, released units, and reversed units. Admission rejects inactive or
replayed allocations, and terminal graph receipts reconcile the final rollup
against the budget pool.

A cognition-market `pool_sha256` MUST hash the RFC 8785 canonical bytes of the
`chio.swarm.budget-pool-digest-projection.v1` preimage. This preimage is not the
wire serialization of `chio.swarm.budget-pool.v1`. It contains `schema` set to
the projection identifier, `poolSchema` set to the source pool schema, the
source `poolId`, `graphId`, and `currency`, and the source allocations in their
original order. `totalUnits` and every allocation unit field MUST be the
shortest unsigned base-10 string, with `0` as the only representation with a
leading zero. Implementations MUST NOT hash schema-valid integer-valued pool
JSON directly when producing or checking this digest.

Offline proof-bundle verification (`chio proof verify`) requires signed swarm
delegation evidence and rejects a root-only swarm proof fail-closed. Even when
the task graph, budget pool, and revocation epoch are otherwise valid and
signed, a bundle whose continuation-token or delegation-witness-chain roles are
empty is denied (`signed swarm delegation evidence missing`); the verifier
emits no swarm claim for a bundle it rejects. Absent delegation evidence is a
denial, not a suppressed-claim acceptance, consistent with the fail-closed rule
that incomplete swarm authority is denied rather than partially trusted.

The bounded conformance surface for this release covers recursive-delegation
positive fixtures, generated malformed graph, budget, epoch, route, and
terminal-rollup cases, plus edge-dispatch checks for MCP, A2A, ACP-Client, OpenAI
function-call execution, and OpenAPI bridge dispatch. This remains a bounded
runtime-admission contract. Listing or exporting swarm evidence does not widen
runtime authority unless the admission verifier accepts the current stored
bundle and pinned witness keys.

### 6.4.3 Transaction Passport Proof Root

`chio.transaction-passport.v1` is the canonical launch proof root. A verifier
MUST treat the passport as a signed RFC 8785 canonical JSON envelope over one
transaction graph, not as advisory metadata. The proof root binds:

- root identity fields: `schema`, `id`, `subject`, `transaction_kind`,
  `issuer`, `issued_at`, `expires_at`, and `signature`
- verifier-owned trust material: `trust_roots`, trusted issuer keys, and the
  verifier policy digest
- artifact closure: `artifact_refs`, `evidence_graph_path`,
  `evidence_graph_sha256`, `verifier_policy_path`,
  `verifier_policy_sha256`, `claim_set_path`, and `claim_set_sha256`
- omission policy entries for verifier-policy-declared missing claims

During the v1 fixture transition, fields not yet present as root-level schema
properties MUST still be represented by digest-bound graph artifacts or remain
unproved. A verifier MUST NOT infer a subject, transaction kind, trust root, or
artifact reference from filenames, directory layout, or bundle-local prose.

The evidence graph is a bounded DAG. Every node MUST have a schema id, bundle
relative path, role, and SHA-256 digest; every edge MUST identify source,
target, predicate, and evidence class. Graph verification rejects path escapes,
missing artifacts, digest mismatches, cycles, duplicate required roles,
unbound root artifacts, and unsupported roles. Claim-set digest verification is
performed over the loaded claim-set bytes, not just over the passport field.

`chio.transaction.claim-set.v1` inventories the verifier claims required for
the passport root and the domain family reports. Claim statuses are explicit:
`verified` means the referenced verifier accepted the claim, omitted claims
must be listed in both verifier policy and the signed passport omission policy,
and any unsupported status is a rejection. A claim-set self-report cannot
satisfy a domain claim such as risk, commerce, disclosure, swarm, settlement,
or agent-web; the corresponding external family report MUST supply the
accepted claim before the merged transaction verifier report may be accepted.

The transaction verifier emits registered transaction failure codes for root
failures: `transaction_passport_schema_unsupported`,
`transaction_passport_hash_mismatch`, `transaction_graph_not_closed`,
`transaction_graph_cycle`, `transaction_required_claim_missing`,
`transaction_artifact_hash_mismatch`, `transaction_identity_not_bound`,
`transaction_authorization_not_bound`, `transaction_receipt_uncheckpointed`,
`transaction_runtime_proof_rejected`, `transaction_buyer_review_rejected`,
`transaction_settlement_unverified`, `transaction_dispute_unbound`, and
`transaction_transparency_preview_not_allowed`. A proof surface that collapses
these failures into a generic success state fails the protocol.

### 6.4.4 Commerce Order And Settlement Family

The commerce family is the launch proof lane for autonomous commerce
coherence. `chio.commerce.order-context.v1` binds one order id to buyer,
agent, merchant or provider subjects, current order state, quote, provider
admission, mandate allowance, payment lifecycle, settlement packet,
reconciliation, and event-log digests. `chio.commerce.order-passport.v1` is
the selective public summary over the same order; it MUST NOT be accepted
unless its artifact digests match the order context and the verified claim set.

The order event log is a monotonic state-transition ledger. Each event MUST
bind an idempotency key, actor, prior state, next state, transition, occurred
time, authority receipt reference, event digest, and evidence references. A
verifier rejects missing authority receipts, duplicate event ids, skipped
states, backwards state transitions, inconsistent order ids, and event-log
digests that do not match the order context.

Payment and mandate artifacts are subordinate evidence, not ambient authority.
`chio.commerce.payment-lifecycle.v1` binds payment status, capture, dispute,
fraud, transfer, amount, currency, PSP references, and quote digest.
`chio.commerce.mandate-allowance-ledger.v1` binds maximum amount, currency,
validity window, single-use or occurrence limits, protocol payload digests, and
usage count. `chio.commerce.settlement-packet.v1` binds settlement dispatch,
reconciliation, destination, amount, currency, and external settlement
references. AP2, x402, ACP-Commerce, or PSP payloads are accepted only as
digest-bound protocol payload evidence named by the mandate or payment
artifact; they do not replace Chio receipts or widen payment authority.

An order context MAY pin `escrow_digest`, the sha256 of the canonical JSON of a
`chio.commerce.escrow-ledger.v1` custody ledger. The field is optional only
because an order without escrow is a valid v1 order context; an escrow-backed
order always pins it. The ledger's custody account
MUST be `chio:commerce:escrow:custody`, its depositor, beneficiary, and custody
accounts MUST be pairwise distinct, and its legs MUST be exactly the lock leg
(depositor to custody) and, once `released`, the release leg (custody to
beneficiary), each for the full ledger amount. A verifier rejects a pinned
digest without a supplied ledger, a supplied ledger without a pinned digest, a
ledger whose canonical digest differs from the pin, and a ledger whose order id,
amount, currency, depositor, or beneficiary differ from the order id, quote
amount, quote currency, buyer subject, or merchant subject of the order
context. A ledger is `locked` from `settlement_packet_assembled` through
`settlement_observed` and `released` from `settlement_reconciled` on; earlier
states MUST NOT pin a digest. An order in `failed_closed` may retain either the
`locked` or the `released` pinned ledger, and pins no digest when the order has
no escrow. A ledger is locked only against a
`chio.commerce.escrow-acceptance.v1` signed by the offer token subject and a
`chio.commerce.reservation-receipt.v1` that a pinned reservation authority
signed for the order, the exact offer token and the depositor account, and
released only against a
matched capital execution instruction that a pinned execution authority signed
over the depositor's reserve for the ledger amount, beneficiary, and settlement
reconciliation reference. The order context presented at release MUST carry
every accepted order context field unchanged except `id`, `issued_at`,
`current_state`, `event_log_sha256`, and `payment_lifecycle_sha256`.

The offer token issuer MUST be the order merchant: lock refuses an offer
unless `merchant_subject` is `did:chio:` followed by the offer token issuer's
`KeyId`.

The acceptance binds `order_id`, `quote_sha256` (which covers the quote amount
and currency), `buyer_subject`, the offer token id and canonical digest, and
`accepted_at`. Lock refuses, in order, an unsupported acceptance schema, an
acceptance signer other than the offer token subject, an invalid acceptance
signature, any bound field that differs from the order context or offer token,
and an `accepted_at` outside the offer token validity window. The reservation
receipt's `depositor_account` MUST equal the order `buyer_subject`, which the
acceptance also binds. The reservation authority's signature over it ties the
accepting key to the account the lock debits, so an offer subject cannot sign
for another buyer's account. Release additionally binds the depositor to the
signed execution instruction's `subject_key`.

Commerce verification fails closed on currency drift, amount drift,
merchant/provider mismatch, untrusted provider evidence, expired or overused
mandates, missing authority receipts, PSP status that does not support the
claimed state, settlement packet mismatch, escrow ledger drift, duplicate
completion, or a public order passport whose summary digests do not match the
private order context.

### 6.4.5 Disclosure And Lineage Family

The disclosure family records what a holder chose to show a verifier. It
proves no hidden predicate and hides no receipt field.
`chio.disclosure.capsule.v1` binds a disclosure policy, source artifact
digests, reveal set, redaction or hidden-field commitments, verifier privacy
profile, leakage ledger reference, issuer, subject, and signature.
`chio.lineage.signed-subgraph.v1` binds the disclosed lineage edges that justify
the reveal. Disclosure verification accepts only the facts allowed by the
verifier policy and rejects excess fields, missing required revealed fields,
policy digest drift, stale or untrusted lineage signer keys, and hidden
predicate claims that are not implemented by the capsule.

Disclosure artifacts do not downgrade receipt authority. A revealed fact that
claims authorization, payment, settlement, risk, or runtime authority MUST be
backed by the corresponding signed receipt, transaction claim, or family
report. The signed lineage subgraph preserves evidence class. `verified`,
`observed`, `asserted`, `unverifiable`, and `rejected` edges are distinct, and
an asserted edge MUST NOT satisfy a verifier requirement for verified lineage.

A leakage ledger is a declared budget of hand-assigned scores. The verifier
checks it for arithmetic and policy only. Nothing in it is computed or
measured from data. It may record what was revealed, when, and under which
profile. The crypto-context report becomes a holder-signed statement over the
capsule (`TODO(pq-code)`, wave 6). Neither artifact authorizes additional
fields, silently repairs an over-disclosure, or makes absent signatures
trusted.

### 6.4.6 Agent Web Envelope Family

`chio.agent-web-proof-envelope.v1` is the current projection envelope for
external protocol objects. It binds one source protocol and version, one
external subject path and digest, unique Chio receipt references, a transaction
passport reference and canonical passport-scope digest, a projection manifest
reference and digest, optional settlement, risk, and disclosure references,
limitation text, Chio claim references, and the envelope signature. The scope
digest and corresponding receipt action bindings prevent an envelope from being
replayed against a different passport scope, manifest, source protocol, or
source version. The envelope is accepted only with
`chio.agent-web.external-projection-manifest.v1` and
`chio.agent-web.interop-verifier-report.v1` for the same projection.

Verifiers MUST refuse an envelope carrying any other schema identifier.

The projection manifest declares which external fields were used, which were
not used, the digest algorithm, source protocol version, sidecar-bound fields,
claim mapping, unsupported claims, copy limitations, and whether an external
signature is required. The interop verifier report MUST recompute external
subject digests, enforce source-version-specific required fields, bind receipt
and passport references, and mark unsupported native-authority claims as
limited. Missing external subjects, digest mismatches, source-version drift,
unsupported claim overreach, and sidecar-only evidence presented as native
protocol authority are rejections.

Agent Web projections are not adapters with ambient Chio authority. MCP, A2A,
ACP-Client, ACP-Commerce, AG-UI, OpenAPI, AP2, x402, Kubernetes admission,
GraphQL, CloudEvents, in-toto, SLSA, Sigstore, browser automation, email,
Slack, SCIM, and related protocols remain external systems. Their signatures
are third-party evidence that Chio records by digest. None of them is a Chio
signing or transparency mechanism. Chio proves the
digest-bound relationship between those objects and Chio receipts; it does not
claim those protocols natively enforce Chio policy unless the runtime adapter
path separately verifies authority and emits receipts.

The draft requires a configured Receipt signer and independent verifier
before invoking Bedrock. If issuance or verification fails after a provider
effect, record the unresolved effect and refuse replay. Kubernetes admission
must verify the complete delegated chain against independent trust and
refuse missing parents, cycles and scope expansion. An identity provider
snapshot consumer must retain the verified binding or refuse the snapshot.

### 6.4.7 Finding Artifact Family

`chio.finding.v1` is the signed information-good artifact for cognition-market
findings. It binds a machine-matchable descriptor, a commitment to the reveal
envelope, evidence references and cost, guarantee and evidence classes, bond
and status references, an issuer named by `KeyId`, and a validity window. Its
`finding_id` is the SHA-256 digest of canonical JSON for the artifact after
setting both `finding_id` and `signature` to the empty JSON string `""`.
Those members remain present; implementations MUST NOT omit them or encode
them as `null` in the id preimage. Its inline signature covers canonical JSON
after retaining the populated `finding_id` and setting only `signature` to
`""`, again without omitting the member. The signature therefore binds the
content-addressed identifier.

Finding artifacts MUST use the `KeyId`, `pk1.` and `sig1.` encodings of
section 4.5. The signature is ML-DSA-87 over the signing wrapper under
`chio.finding.v1`. Issuer verification applies the full FIPS 204 checks.
`evidence_cost.currency` MUST be a three-letter uppercase ISO 4217-style code.
Integer-valued cost and timestamp fields MUST remain within the I-JSON safe
range. An absent
`runtime_assurance_tier` is the sole encoding for no runtime assurance.
`deterministic_replay` findings MUST carry `replay_recipe_sha256`. Any
non-asserted guarantee or evidence class, or any present runtime assurance
tier, MUST carry at least one evidence receipt reference. Evidence receipt
identifiers MUST be unique within an artifact.

Artifact verification proves structural invariants, content-address binding,
and the embedded issuer signature. It does not authenticate referenced
receipts or checkpoints, bind issuer identity to evidence lineage, verify
bonds, status feeds, or pricing hints, check wall-clock liveness, or establish
the truth of a guarantee or evidence class. A market or trust decision MUST
perform those checks separately before relying on the corresponding claim.

#### 6.4.7.1 Market envelope discipline

Eighteen families travel as signed export envelopes
(`{body, signerKey, signature}`, where `signerKey` holds the signer's
`KeyId`; `TODO(pq-code)`: confirm the member name):
`chio.finding.challenge-verifier-profile.v1`,
`chio.finding.market-terms.v1`, `chio.finding.seller-authorization.v1`,
`chio.finding.bond-backing.v1`, `chio.finding.verifier-report.v1`,
`chio.finding.admission.v1`, `chio.finding.purchase-record.v1`,
`chio.finding.failed-delivery.v1`, `chio.finding.challenge.v1`,
`chio.finding.challenge-outcome.v1`,
`chio.finding.challenge-enforcement.v1`,
`chio.finding.finalized-bond-snapshot.v1`,
`chio.finding.audit-epoch.v1`, `chio.finding.audit-report.v1`,
`chio.finding.audit-round-authorization.v1`,
`chio.finding.key-revocation.v1`, `chio.finding.authority-status.v1`, and
`chio.finding.status-epoch.v1`. This
differs from the inline-signed
`chio.finding.v1` and from the unsigned
`chio.finding.replay-recipe-input.v1`,
`chio.finding.purchase-context.v1`, and
`chio.finding.replay-observation.v1`, `chio.finding.recovery-context.v1`, and
`chio.finding.status-proof-input.v1`, which carry no envelope at all. Each
of the eighteen envelope bodies is strict snake_case JSON that rejects
unknown members. Fifteen carry a stable identifier, and thirteen of those
are content-addressed exactly like `finding_id`: the SHA-256 digest of
canonical JSON for the body after setting only the id member to the empty
JSON string `""`, with every other member present. Two are exceptions:
`chio.finding.purchase-record.v1` derives its `purchase_key` from a
domain-separated preimage over two members (6.4.7.10), and
`chio.finding.challenge-outcome.v1` derives its `outcome_id` from a
domain-separated preimage over the whole canonical body (6.4.7.13).
`chio.finding.key-revocation.v1`,
`chio.finding.audit-round-authorization.v1`, and
`chio.finding.authority-status.v1` carry no identifier at all: each
is named by the envelope digest of the statement itself (6.4.7.20,
6.4.7.21, and 6.4.7.25). The
first six and the status epoch additionally name their own signing authority
in the body, as
does a `buyer_submission` challenge through its `challenger`; the two
purchase terminals, a `venue_audit` challenge, the six remaining
challenge and audit artifacts, the key revocation, and the authority status
name other subjects
and are authorized only by the external role pin. Envelope
verification
MUST verify strictly against an EXTERNALLY pinned authority key, MUST
require the embedded `signerKey` to equal the pinned authority's key id,
and MUST require the body's authority member, where one exists, to equal
the envelope signer. Verifying an envelope against
its own embedded key alone is never sufficient for any market or
value-moving decision.
Envelope digests referenced by other artifacts are SHA-256 over the
canonical JSON of the COMPLETE envelope (body, signer key id, and signature),
never over the body alone.

#### 6.4.7.2 `chio.finding.challenge-verifier-profile.v1`

The reusable, governance-signed trust profile. It binds receipt signer
roles (production, delivery, replay, each exactly once), checkpoint log
identities and signers, the accepted receipt disclosure projection
versions (`TODO(pq-code)`: confirm this member at the body freeze),
allowed runner manifest digests, required receipt semantics,
resolver and retention policy references, resource caps, the predicate
engine and its closed predicate vocabulary
(`baseline_fails_candidate_passes_v1` at this stage), the verifier-report
signer role, the purchase and failed-delivery authority roles, per-key
epoch, validity, rotation, and revocation policy, the operator, and a
validity window. The profile has no member that can reference a finding,
recipe, listing, report, or backing: a finding-scoped profile would form
a hash cycle and is invalid. Role keys named here are additionally pinned
by deployment governance; presence in a profile authorizes nothing by
itself.

#### 6.4.7.3 `chio.finding.replay-recipe-input.v1`

The UNSIGNED strict replay verifier input. It registers in the public
schema registry and manifest but MUST NOT enter the signed-artifact
allowlist; it travels only as a content-addressed non-authority
attachment. Its integrity comes from bytes: a `deterministic_replay`
publication MUST supply a size-bounded strict raw preimage whose canonical
digest equals the signed finding's `replay_recipe_sha256`. Duplicate keys,
unknown members, non-canonical spellings, and digest mismatches reject.
The input binds the decision rule, the admitted verifier-profile envelope
digest, finding context and payload commitments, the mediated runner and
manifest, ordered baseline-then-candidate phases with immutable input
bundles and exact payload-application semantics, a canonical parameter
bundle digest, a fully deterministic environment policy, resource bounds,
the closed predicate, the cycle-free pre-run template digest, and the
claimed verdict. The pre-run template commits everything knowable before
execution and excludes the final payload digest, producing receipts,
outcome class, and verdict. Venues MUST retain the recipe and every
digest-addressed dependency through the full claim, audit, and appeal
horizon.

#### 6.4.7.4 `chio.finding.market-terms.v1`

Seller-signed sale terms: the exact finding and listing, the canonical
backing requirement (`base_finding_stake`, `maximum_sale_exposure`, and
collateral policy, one currency), nonzero filing, claim, and appeal
windows, the audit epoch length, audit eligibility, decision rules, the
admitted verifier-profile envelope digest, per-guarantee-class challenge
bond limits, and a deterministic payout policy. Terms MUST NOT bind the
later backing-envelope digest; backing may bind terms, so the reverse edge
would form a cycle. The envelope signer MUST equal the embedded seller.

#### 6.4.7.5 `chio.finding.seller-authorization.v1`

Finding-issuer-signed authorization for a seller or delegate: the exact
finding, listing, seller, provider server and tool, the payment
beneficiary or a provider-signed payee mapping digest, a revocation
status reference, and a validity window. This artifact is REQUIRED even
when issuer and seller are the same key. The envelope signer MUST equal
the embedded issuer, and surfaces that resolve the finding MUST also
require that issuer to equal the finding's issuer.

#### 6.4.7.6 `chio.finding.bond-backing.v1`

Collateral-authority-signed live allocation: seller, authorization,
finding, listing, terms and profile envelope digests, the exact
fee-schedule envelope and bond-requirement digests, the `listing` bond
class, one currency, a locked amount that is at least the maximum sale
exposure, nonzero claim, audit, appeal, and settlement horizons, the
concrete vault (the `venue_ledger` variant at this stage; unknown vault
kinds reject), and an expiry. A signed requirement, an opaque reference,
or a transient evaluation result is NOT collateral: admission MUST resolve
the allocation to live, exclusive, unconsumed store state, and reused,
stale, wrong-party, wrong-currency, or underfunded allocations reject.

#### 6.4.7.7 `chio.finding.verifier-report.v1`

Verifier-authority-signed facet report: the exact finding id and artifact
digest, verifier profile id and envelope digest, verifier implementation
id, resolved-evidence bundle digest, trust-root, resolver, and
trusted-time input digests, exactly the thirteen facets in canonical
order (`artifact_integrity`, `receipt_authenticity`,
`checkpoint_membership`, `kernel_and_revocation_trust`, `issuer_lineage`,
`recipe_binding`, `intent_binding`, `metered_exposure_backing`,
`settled_spend_backing`, `runtime_assurance_backing`, `bond_backing`,
`status_liveness`, `guarantee_consistency`), each `verified`, `asserted`,
`unavailable`, or `failed` with a reason, the verifier key epoch, and the
evaluation time. A `verified` `bond_backing` facet MUST name the exact
backing allocation, and acceptance MUST reject a report whose named
allocation did not exist before the report's evaluation time. A `failed`
facet MUST always deny. Every facet required by the profile or by a present
finding claim MUST be exactly `verified`; `asserted` and `unavailable` deny
when that facet is required. Only the externally
pinned, profile-authorized verifier key that was valid and unrevoked at
evaluation may sign.

#### 6.4.7.8 `chio.finding.admission.v1`

The venue-signed admission bundle, the ONLY qualification of a finding
listing for trusted search, bid, and purchase. It binds the exact finding
artifact digest, seller-authorization, listing, pricing-hint, terms,
profile, verifier-report, and backing envelope digests, the exact backing
allocation id, the capability scope `finding:<finding_id>` exactly, the
server, metadata URL, publisher, and payee, the fee-schedule envelope
digest, settled fee terminals
(publication plus the first participation epoch at minimum, each naming
schedule, event, payer, amount, pool principal, rail destination, and the
rail evidence digests), the distinct audit-pool and
challenge-administration-pool principals with rail-tagged destinations and
authority epochs, the canonical lowercase 20-byte EVM community-fund
destination, the status-feed
operator reference, the purchase and failed-delivery authority snapshots,
and a validity window. The body venue identity and the envelope signer
MUST both equal the externally configured venue authority. Admission
expiry MUST be no later than the earliest constituent expiry. Publication
liveness uses both bounds: a finding with `issued_at > now` or
`expires_at <= now` MUST NOT be indexable, admittable, or pairable with a
fresh pricing hint.

#### 6.4.7.9 `chio.finding.purchase-context.v1`

The UNSIGNED bounded carrier a buyer presents at reveal admission. Like the
replay-recipe input, it registers in the public schema registry and manifest
but MUST NOT enter the signed-artifact allowlist. It holds the exact
canonical JSON TEXT of the signed finding, the listing, pricing-hint,
admission, terms, seller-authorization, verifier-profile, backing, and
verifier-report envelopes, the bid-request, ask-response, accepted-bid, and
reservation-receipt envelopes, the authoritative reservation store key, and
the capability token offer. Members stay opaque text because the token is
compared for BYTE identity against the token the ask embedded, and a typed
round-trip would normalize that comparison away. A presentation MUST be
rejected before decoding when it exceeds the encoded bound, and after
decoding when it exceeds the canonical bound, when the decoded bytes are not
byte-identical to their own strict canonicalization, when any member is
absent, oversized, or not itself strictly canonical, or when the carried
members together exceed the carrier bound. The carrier authorizes nothing:
the reveal path MUST re-verify every member from its bytes.

#### 6.4.7.10 `chio.finding.purchase-record.v1`

The draft separates the FindingPool reservation from the Subject
purchase record. Independently enroll the configured purchase authority,
check both distinct keys and their status, and verify buyer and payer
consent separately. Never infer the signer from the buyer.

The purchase-authority-signed record of one settled sale: the purchase
intent, the authoritative payment operation, buyer and payer keys, the exact
finding, listing, accepted-bid envelope, venue-admission envelope, and
seller-backing envelope digests, the accepted price and the realized spend
in one currency, the encumbrance, the delivery receipt, the payment
reference, a canonical lowercase 20-byte EVM payout destination (`0x`
followed by 40 lowercase hexadecimal digits), and the record time. Its
`purchase_key` is the SHA-256 digest of the domain-separated preimage
`"chio.finding.purchase.v1\0"` followed by the accepted-bid envelope digest,
a NUL byte, and the authoritative payment operation identifier. That key is
the settling store's idempotency key: a retry of the same sale MUST
recompute the same key, and a second payment operation for the same bid MUST
NOT reuse it. `realized_spend` MAY fall below `accepted_price` for a partial
capture but MUST NOT exceed it, and both amounts MUST share one currency.

#### 6.4.7.11 `chio.finding.failed-delivery.v1`

The failed-delivery-authority-signed terminal for a reveal denied before any
value moved. It binds the buyer, the exact finding, listing, and
accepted-bid envelope digest, the exact venue-admission envelope digest, the
seller-backing envelope digest retained by that admission, the reservation,
purchase intent, and authoritative payment operation, the exact hold attempt
and its release terminal (`released` or `cancelled_before_authorization`;
unknown terminals reject), both halves of the deny evidence (receipt
identifier and digest, checkpoint reference and digest), the currency, and
the record time. The venue-admission digest MUST equal the admission retained
by the reservation, and the seller-backing digest MUST equal that admission's
`backing_envelope_sha256`; challenge evaluation MUST cross-check both digests
against the challenged admission and backing. Its `realized_spend_units` MUST
be zero and its `payout_eligible` MUST be false; both are encoded rather than
implied so a spend on this path is a schema-level rejection rather than a
reconciliation surprise. Silence is not evidence: without this signed
terminal a released hold is indistinguishable from a captured one.

#### 6.4.7.12 `chio.finding.challenge.v1`

The signed submission that opens a dispute against one admitted listing.
Common members bind the challenge, the finding and its artifact digest, the
listing, the admitted terms, verifier-profile, and seller-backing envelope
digests, the filing time, and a size-bounded `affected_deliveries` set whose
entries are atomic `{receipt_id, receipt_sha256, checkpoint_ref,
checkpoint_sha256}` tuples. Those entries MUST NOT carry a buyer identity,
an amount, or a payout address: they establish standing, and the payout set
is derived from the authoritative purchase index at the frozen cutoff.

Two independent closed unions gate the submission, and both MUST be enforced
by the registered schema and by artifact validation. The authorization union
is exactly one of `buyer_submission`, naming the challenger that MUST equal
the envelope signer, the settled dispute-fee terminal payable to the
admission-pinned challenge-administration pool, the live exclusive `dispute`
lock, and class-specific standing, or `venue_audit`, naming the signed audit
epoch envelope digest, the selection digest, and the authorization digest.
A `venue_audit` has no challenger, lock, fee, forfeiture, or reward member
at all, and a `buyer_submission` has no audit member; a cross-branch member
rejects at parse time. A `buyer_submission` MUST carry at least one affected
delivery, and its standing branch MUST match its evidence class and name the
same artifact digest that class binds: `failed_delivery` standing pairs only
with `digest_mismatch`, and `finalized_purchase` standing only with
`evidence_invalid` or `replay_contradiction`.

The evidence union is exactly one of `digest_mismatch`, naming the signed
failed-delivery envelope digest plus the deny receipt and checkpoint
references, `evidence_invalid`, naming the contested receipt subset, the
challenged checkpoint reference, and the finalized purchase-record envelope
digest, or `replay_contradiction`, naming an ordered size-bounded
reproduction set, the strict canonical
`chio.finding.replay-recipe-input.v1` preimage, and the purchase-record
envelope digest. Every reproduction tuple is
`{receipt_ref, checkpoint_ref, observation_bytes}`; the observation bytes
MUST be strict canonical `chio.finding.replay-observation.v1`, every tuple
MUST share one `replay_run_id`, and every observation MUST commit the
digest of the carried recipe preimage and the verifier profile the
challenge names. Loose identifiers, a single checkpoint for unrelated
receipts, non-canonical preimages, and digest mismatches reject before
evaluation.

The guarantee/evidence compatibility matrix is closed and normative, and it
requires the challenged finding, which this artifact binds only by digest:
`digest_mismatch` admits any guarantee and evidence class because its
standing is the signed failed-delivery terminal; `evidence_invalid` requires
an `observed` or `verified` evidence class; `replay_contradiction` requires
`deterministic_replay` and `verified`. Every other pairing MUST reject
before evaluation.

#### 6.4.7.13 `chio.finding.challenge-outcome.v1`

The evaluator-signed verdict. The class-independent `verdict` is exactly
`upheld`, `rejected`, or `indeterminate`, and the third member is required
whenever authority, retention, resolver, or infrastructure inputs cannot be
established. An indeterminate outcome MUST create no hold, sanction,
liability transition, audit reward, or forfeiture, and only `upheld` may
enter the penalty lane. The body binds the exact signed challenge ENVELOPE
digest; a digest over the challenge body alone is a different identity and
MUST reject. It further binds the finding, listing, and backing allocation,
the authorization branch and evidence class tags, the verifier-profile
envelope and evidence-bundle digests, the nested class facet, a reason, the
trigger digest, the evaluator authority identifier and key id, the key
epoch and validity interval, the revocation-status reference, and the
evaluation time. The durable outcome-envelope digest pins that historical
evaluator policy at adjudication. Later liability and appeal processing MUST
verify the exact pinned envelope under that historical key and a fresh signed
status reading covering the evaluation time; rotation of the deployment's
current evaluator key MUST NOT invalidate an authentic recorded outcome.

The facet is nested beneath the evidence branch that produced it and MUST
match the class tag. The `digest_mismatch` facet carries the committed and
delivered digests, a `transform_profile` of exactly `identity`, and a zero
realized spend, so generic mismatch and operator-policy transform denials
can never sanction the seller; an `upheld` verdict additionally requires the
two digests to differ. The `evidence_invalid` facet carries the contested
receipt identifiers and a closed invalidity result, where only affirmative
invalidity upholds, a resolved and valid subset rejects, and unavailable
inputs are indeterminate. The `replay_contradiction` facet carries the run,
the recipe digest, the committed predicate, its
`confirmed_contradiction | consistent | indeterminate` result, and the
observation digests; that result maps in that order onto `upheld`,
`rejected`, and `indeterminate`, and the body's verdict MUST equal the
mapped value.

An indeterminate outcome MAY carry `retry_deadline` only when the signed
filing policy grants another attempt. The evaluator MUST derive that
absolute deadline from the challenge-bound seller terms, cap it at the
terms expiry and at the buyer's signed dispute-lock expiry when present,
and include it before deriving `outcome_id` and signing. The deadline MUST
be strictly later than `evaluated_at`. A terminal verdict, an exhausted
retry, or a closed policy window MUST omit it.

A checked penalty calculation is present exactly when the verdict is
`upheld`. It records the base stake, the open per-sale encumbrances, the
computed exposure, the signed listing requirement, the live allocated
collateral, and the resulting amount and currency:
`computed_exposure = base + encumbrances` with checked arithmetic, an
exposure above the signed requirement MUST reject rather than clamp, and the
amount MUST equal `min(live_allocated_collateral, computed_exposure)`.

`outcome_id` is the SHA-256 digest of the domain-separated preimage
`"chio.finding.challenge-outcome.v1\0"` followed by the canonical JSON of
the body with only `outcome_id` set to `""`. The envelope signature lives
outside the body and is excluded by construction, which is what lets the
penalty lane bind `reference_id` to `outcome_id` and `sha256` to the signed
envelope digest as two independent facts.

#### 6.4.7.14 `chio.finding.challenge-enforcement.v1`

The venue finalization authority's signed instruction to impair one seller
allocation. It binds the liability key, the finding and listing, the exact
outcome id and outcome, penalty, and bond-snapshot envelope digests, the
sealed purchase-snapshot and deterministic-allocation digests, the seller
allocation, the vault (`chain_id`, `vault_contract`, `vault_id`), the total
amount, the ordered destination list, the semantic effect-intent
identifiers, and the finalization time. Destinations MUST be distinct, MUST
carry nonzero shares in the one enforcement currency, and MUST sum EXACTLY
to the total. Exact-sum checking alone does not prove harmed-party
destinations; the settlement choke point applies the operator policy
allowlist on top.

Effect intents are domain-keyed and carry at most one entry per kind. The
`seller_impair`, `root_intent`, and `retraction` intents MUST all be present,
because each must be durable before any external impairment; `challenge_bond`
and `fee` are present only when the lane collected them.

The instruction MUST carry the complete historical penalty-authority policy:
`penalty_authority_id`, `penalty_key`, `penalty_key_epoch`,
`penalty_valid_from`, `penalty_valid_until`, and
`penalty_revocation_status_ref`. These fields MUST be copied from the policy
that authorized the exact signed penalty, and `penalty_key` MUST match the
penalty envelope signer. A verifier MUST validate the penalty signature and
the policy window at the penalty's signed update time, then resolve the named
revocation status through the independently pinned status authority. It MUST
NOT substitute the deployment's current penalty key or require the historical
key to remain current. Missing, inconsistent, expired-at-action, revoked-at-
action, or unavailable policy evidence MUST fail closed.

Publisher-only state is EXCLUDED by construction: this artifact has no
member for an assigned operator sequence, an attempt key, prepared calldata,
or a transaction nonce. Those values are chosen after this artifact is
signed, when the publisher acquires the strict-next sequence lease, and the
attempt key derives from the root intent id and the assigned sequence at
publication time.

#### 6.4.7.15 `chio.finding.finalized-bond-snapshot.v1`

The settlement observer's signed reading of one allocation at one finalized
block: chain, vault contract and id, seller, allocation, the locked, held,
and slashed amounts in one currency, the block number and hash, the finality
policy and the observed finality (`finalized`, or a nonzero confirmation
depth), the observing operator's identity registry record, key hash, and key
epoch, and the observation time. `TODO(pq-code)`: card c7 deletes the
identity registry, so the registry record, key hash and key epoch members
need a replacement. Owner: the body freeze, with the wave 3 chio-settle
cutover (`cutover-wave-items.md`). The block number MUST be nonzero, hashes
MUST be 32 bytes of lowercase hex with an optional `0x` prefix, and
`held + slashed` MUST NOT exceed `locked`. A signed allocation states what
was promised; only this snapshot states what the chain held.

#### 6.4.7.16 `chio.finding.audit-epoch.v1`

The venue's signed precommitment for one audit round, published BEFORE any
listing is selected: the epoch index, the eligible listing snapshot digest
and count, the fee-schedule envelope digest, the seed COMMITMENT, the
selection algorithm, the published rate in basis points (nonzero and at most
10000), the available budget, the governance authorization digest, and the
commitment time. The seed itself has no encoding in this artifact and MUST
NOT be published with its commitment.

The venue MUST fix the eligible snapshot before the independent randomness
witness generates the seed. `eligible_snapshot_at` MUST be strictly before
`seed_witnessed_at`. The witness MUST control and withhold the seed until the
report, and its signature MUST bind the audit authority, epoch index, exact
eligible snapshot digest and time, seed commitment, and witness time. A
witness statement that omits the snapshot or precedes it does not prevent a
venue that knows the seed from shaping eligibility and MUST be rejected.

The `authorization_digest` MUST be the SHA-256 digest of the exact signed
`chio.finding.audit-round-authorization.v1` envelope. Its precommitment digest
is computed over the canonical epoch body after clearing only
`audit_epoch_id` and `authorization_digest`. This breaks the hash cycle while
binding every independently chosen round input before the final epoch is
content-addressed.

Under the selection algorithm `chio.finding.audit-selection.weighted-draw.v1`
each eligible listing draws the SHA-256 digest of the domain-separated
preimage `"chio.finding.audit-draw.v1\0"` followed by the revealed seed, a
NUL, the finding identifier, a NUL, and the listing identifier. Listings are
ordered by the rational priority `draw / weight`, smallest first, where an
absent weight is exactly 1 and the draw is the WHOLE digest read big-endian.
Implementations MUST compare by cross multiplication over every bit of both
draws rather than over any prefix of them, and MUST break an exact tie by
ascending finding identifier. The round takes the first targets, counting the
published rate over the eligible count rounded UP. A prefix comparison would
make distinct draws tie, settle those rounds on the finding identifier
instead, and shrink the target a venue that also chooses the weights has to
grind for from the whole digest down to that prefix.

#### 6.4.7.17 `chio.finding.audit-report.v1`

The venue's signed result for the same round, published AFTER the reveal: the
exact signed epoch ENVELOPE digest, the revealed seed, the selected finding
identifiers, the SHA-256 digests of the exact signed attempt challenge
envelopes, the missed attempts with their reasons, the outcome envelope
digests, and the report time. The revealed seed
MUST reproduce the epoch's commitment as the SHA-256 digest of the
domain-separated preimage `"chio.finding.audit-seed.v1\0"` followed by the
seed. Every missed attempt MUST name a selected finding, and a round with a
selection that is not fully accounted for by misses MUST carry at least one
signed attempt-envelope digest. These values are envelope identities, not
kernel receipt identifiers. The epoch and the report are two artifacts, never
one mutable one: without both, a published audit rate is an operator
assumption rather than an enforceable one.

An independent report verifier MUST also receive the exact signed
`chio.finding.audit-round-authorization.v1` envelope and the externally
pinned audit-authority and governance lifecycle policies. Each policy binds
an authority identifier, signing key, key epoch, validity interval, and
revocation-status reference. The audit-authority policy MUST cover the epoch
commitment through report publication, and the epoch and report signatures
MUST verify under that externally pinned key. A verifier MUST receive a status
reading signed by its externally pinned status authority for the exact audit
policy. That reading MUST bind the policy's status reference, authority, key,
and key epoch, MUST be observed at or after report publication and no more
than 3,600 seconds later, and MUST reject when `revoked_from` is at or before
report publication.

The verifier MUST additionally receive a governance-pinned lifecycle policy
for the independent seed-witness key and a status reading signed by the same
externally pinned status authority. The seed-witness policy MUST cover the
epoch's `seed_witnessed_at` instant and MUST name the key that signed the seed
commitment. The status reading MUST bind that policy's status reference,
authority, key, and key epoch, MUST be observed at or after
`seed_witnessed_at` and no later than report publication, and MUST be no more
than 3,600 seconds old at publication. It MUST reject when `revoked_from` is
at or before `seed_witnessed_at`. Missing, stale, self-asserted, or mismatched
seed-witness lifecycle evidence fails closed.

The governance policy MUST cover the authorization time. The verifier MUST
verify the authorization signature under its key, re-derive the epoch
precommitment, require the epoch's `authorization_digest` to equal the exact
authorization envelope digest, and require the authorization to cover the
epoch commitment time. A governance status reading signed by the same pinned
status authority MUST bind the exact governance policy, cover the
authorization time, be observed no later than report publication, and be no
more than 3,600 seconds old at publication. It MUST reject when
`revoked_from` is at or before authorization. For every signed evaluator
outcome, the verifier MUST likewise resolve an independently signed status
reading for the outcome's exact historical evaluator policy. The reading MUST
bind the policy's status reference, authority, key, and key epoch, MUST be
observed after the evaluation and no later than report publication, MUST be no
more than 3,600 seconds old at publication, and MUST reject when
`revoked_from` is at or before the evaluation time. Missing, stale,
self-asserted, or mismatched lifecycle evidence fails closed.

Every signed audit-attempt challenge MUST carry venue-audit authorization for
the exact signed epoch envelope, the exact deterministic draw of its selected
finding and listing, and the exact round-authorization envelope digest. A
report verifier MUST recompute and compare all three bindings before treating
the attempt as accounting for a selected target.

#### 6.4.7.18 `chio.finding.replay-observation.v1`

The UNSIGNED strict preimage one replay execution emits for one phase. Like
the replay-recipe input, it registers in the public schema registry and
manifest but MUST NOT enter the signed-artifact allowlist. It binds the
recipe and verifier-profile digests, the committed phase (`baseline` or
`candidate`), the runner manifest, resolved input bundle, and environment
digests, the terminal result (`completed`, `failed`, `timed_out`,
`resource_exhausted`, or `runner_error`), the process exit status, the
report digest, and the `replay_run_id` shared by every phase of one run. The
mediated replay receipt's `content_hash` MUST equal the canonical digest of
these bytes. Only a `completed` observation may feed a predicate; every other
terminal is an infrastructure fact and MUST resolve indeterminate rather than
seller fraud. The observation has no member for a claimed verdict: the
predicate belongs to the committed recipe.

The `environment_digest` binds the execution environment the recipe
committed, and its derivation is normative so that a producer and a verifier
cannot disagree about the value. It is the SHA-256 digest of the canonical
JSON bytes of the committed `chio.finding.replay-recipe-input.v1`
`environment` member, the same derivation the pre-run template digest uses
over its own canonical body. A digest over the whole recipe, over the
runtime image alone, or over any runner-local rendering of the environment
is a different value and MUST reject. An observation whose
`environment_digest` does not equal that commitment ran outside the
committed environment, so it is NOT evidence of seller fraud: like a
non-`completed` terminal it MUST NOT feed a predicate and MUST resolve
indeterminate.

#### 6.4.7.19 `chio.registry.market-penalty.v1`

The open-market penalty artifact, registered publicly by the finding
challenge lane without any change to its frozen fields or enums. Unlike the
finding families, its body is camelCase and TOLERATES unknown members, so
the registered schema uses camelCase member names and MUST NOT close the
body; the envelope around it remains strict. An `upheld` challenge outcome
maps to `abuse_class` `fraudulent_listing` with exactly one `external`
evidence reference whose `reference_id` equals the `outcome_id` and whose
`sha256` equals the canonical signed-outcome ENVELOPE digest. A body-only
digest, an absent `sha256`, a generic or duplicated external reference, a
wrong abuse class, untyped evidence, and signer substitution all reject. The
envelope signer, the body `issued_by`, and the configured governing operator
MUST all name the same profile-authorized penalty authority; a generic
caller-supplied trusted signer is not authorization.

#### 6.4.7.20 `chio.finding.key-revocation.v1`

The governance-signed statement that a pinned authority key stopped being
trustworthy from a stated instant. The body names the revocation feed the
statement is published on (`revocation_status_ref`), the pinned authority
(`authority_id`), the `key` and the `key_epoch` the statement withdraws, the
venue trusted time it holds from (`revoked_from`), and `recorded_at`.

A verifier MUST accept a revocation as evidence about a key only when the
envelope verifies against the SAME externally pinned governance root that
authorized the profile, and when the body's `revocation_status_ref`,
`authority_id`, `key`, and `key_epoch` all equal the members of the key
policy that profile pins for the key under test. A statement published on a
feed the policy does not name, or covering an epoch the policy does not pin,
is a statement about a different key and MUST NOT be read as evidence about
this one.

`revoked_from` is compared against the timestamp of the artifact under test,
never against the verifier's clock: whether a key was trustworthy when it
signed is a fact about that instant. A verifier that cannot establish a
revocation offered for a key MUST leave the question open rather than
resolve it in either direction.

#### 6.4.7.21 `chio.finding.audit-round-authorization.v1`

The governance-root-signed authorization for one exact audit round. Its body
contains the schema identifier, `epoch_precommitment_sha256`, `authorized_at`,
and `expires_at`. Both timestamps MUST be positive I-JSON safe integers,
`expires_at` MUST be strictly later than `authorized_at`, and the exact signed
envelope MUST verify against the governance authority pinned for the round.
The authorization MUST be live when the epoch is committed.

`epoch_precommitment_sha256` is the SHA-256 digest of the canonical
`chio.finding.audit-epoch.v1` body after clearing only `audit_epoch_id` and
`authorization_digest`. The final epoch's `authorization_digest` is the
SHA-256 digest of this exact signed authorization envelope. Implementations
MUST re-derive both bindings. This two-step construction avoids a hash cycle
without permitting the venue to alter the eligible snapshot, fee schedule,
randomness commitment, selection algorithm, rate, budget, authority, or time
after governance authorization.

#### 6.4.7.22 `chio.finding.status-epoch.v1`

The status-feed operator's signed sparse-map root. Its strict body binds the
content-addressed `status_epoch_id`, map version `sparse_map_v1`, proof semantics
`siblings_leaf_to_root_v1`, feed id, fixed numeric key-domain nonce
`3318287169837494`, monotonic `map_epoch`, operator identity, operator
`KeyId` and key epoch, root hash, depth 256, SHA-256, the four hash-domain labels, the
canonical empty-leaf hash, anchoring references, generation time, and
validity bounds. The outer envelope signature covers that complete body.

`status_epoch_id` is SHA-256 over
`"chio.finding.status-epoch.v1\0"` followed by canonical JSON for the body
with only `status_epoch_id` set to `""`. The artifact digest referenced by a
proof is SHA-256 over the complete canonical signed envelope. A verifier MUST
require the outer `signerKey`, body `operator_key`, body `operator_id`, key
epoch, feed, validity, rotation, and revocation state to agree with an
externally governance-pinned `finding_status_operator` authorization. An
embedded key never self-authorizes. A key that is revoked at verification
time cannot advance status state.

The sparse map uses these exact byte preimages, where `H` is SHA-256, integer
and length values are unsigned big-endian 64-bit values, `K` is the 32-byte
key hash, and `I` is the 32-byte decoded retraction-intent digest:

```text
K = H("chio.finding.status.v1:key\0" || key_domain_nonce || len(finding_id) || finding_id)
empty[0] = H("chio.finding.status.v1:empty-leaf\0")
leaf = H("chio.finding.status.v1:occupied-leaf\0" || K || "retracted" || I)
branch(left, right) = H("chio.finding.status.v1:branch\0" || left || right)
empty[n+1] = branch(empty[n], empty[n])
```

The root is `empty[256]` for an empty map. A path has exactly 256 sibling
hashes ordered from leaf to root. At path position `h`, the branch direction
is bit `255-h` of `K`, where bit zero is the high bit of the first byte. An
inclusion path starts from `leaf`; a non-inclusion path starts from
`empty[0]`. The existing append-only revocation-oracle root, its signed root
envelope, and its local-state non-inclusion result are different protocols
and MUST reject under this verifier even when a root digest happens to match.

#### 6.4.7.23 `chio.finding.status-proof-input.v1`

The UNSIGNED strict portable verifier input. It is a closed tagged `oneOf`
whose `proof_kind` is exactly `non_inclusion` or `inclusion`. Both branches
bind the schema, feed id, fixed numeric key-domain nonce, map epoch, finding
id, status-epoch id and complete-envelope digest, base64 of the exact
canonical signed epoch bytes, root hash, the exact 256-member sparse path,
and `checked_at`. The inclusion branch additionally carries the exact status
`retracted` and the retraction-intent digest. Inclusion-only members on a
non-inclusion branch, missing inclusion members, unknown fields, and unknown
branch tags reject at parse time.

The verifier MUST enforce encoded and decoded size bounds before trusting
content, strict I-JSON canonical byte identity for the proof and enclosed
epoch, the signed epoch's schema, domain, map version, hashing semantics,
operator authorization and signature, epoch id and envelope digest, every
feed, nonce, epoch, root, and finding cross-binding, and the sparse path. It
MUST compare `checked_at` and the epoch's signed generation and validity times
against trusted time and a locally configured maximum epoch age. Caller
freshness claims are not policy. The unsigned carrier never substitutes for
the signed epoch it encloses.

#### 6.4.7.24 `chio.finding.recovery-context.v1`

The UNSIGNED evidence carrier for bounded no-charge redelivery of one already
settled finding. It contains `recovery_id` and the exact canonical JSON bytes
of the original signed capability, purchase context, purchase-authority-signed
settled record, and trusted-kernel-signed original Allow receipt. The carrier
is evidence transport, never bearer authority. A recovery verifier MUST
strict-parse and independently authenticate every embedded artifact, re-derive
their identities and cross-bindings, and mint only a bounded recovery grant.
Unknown members, noncanonical embedded bytes, an identity mismatch, or an
unverifiable signature MUST reject before any recovery admission mutation.

#### 6.4.7.25 `chio.finding.authority-status.v1`

The independently signed reading of one exact authority policy's revocation
source. The body names the policy's `status_ref`, `authority_id`, `key`, and
`key_epoch`, the optional `revoked_from` instant, and the trusted
`observed_at` instant. The envelope MUST verify against the deployment's
externally pinned status authority. A consumer MUST bind all four policy
members to the authority role under test and MUST reject a reading observed
before the role action it authenticates. If `revoked_from` is present and is
at or before that action, the role was not live for the action. A missing,
unverifiable, stale, cross-policy, or pre-action reading establishes no
non-revocation claim.

The finding family registers `chio.finding.v1`, the eighteen signed
artifacts above, the five unsigned carriers, and the open-market penalty
envelope at this stage.

### 6.4.8 Decision Model Witness

A tool call judged by a pinned decision model carries a
`decision_model_witness` block whose schema is
`chio.decision-model-witness.v1`. Like the delivery block it carries no
signature of its own and is authenticated by the enclosing receipt.

| Field | Values | Meaning |
|-------|--------|---------|
| `schema` | `chio.decision-model-witness.v1` | Pinned schema identifier. |
| `model_card_digest` | 64 lowercase hex | Digest of the pinned model card. |
| `artifact_digest` | 64 lowercase hex | Digest of the pinned model artifact. |
| `outcome` | `allow`, `hold`, `deny` | The decision-model guard's own outcome. A later guard can deny a call this guard allowed, so `outcome` need not equal the receipt verdict. |
| `evaluation` | `evaluated`, `fallback` | Whether the model evaluated the call or the guard fell back to deny. |
| `fallback_reason` | `empty_proposal`, `proposal_infeasible`, `scorer_error`, `work_exhausted`, `policy_unavailable` | Present exactly when `evaluation` is `fallback`. |
| `work_ops` | integer, 0 to 4294967295 | Work charged: the pinned artifact's op count when evaluated, 0 on fallback. |

The evaluation contract is closed. With `evaluation = evaluated`,
`fallback_reason` is absent, `work_ops` equals the op count of the pinned
artifact, and `outcome` is any of `allow`, `hold` or `deny`. With
`evaluation = fallback`, `fallback_reason` is present, `outcome` is `deny`,
`work_ops` is 0, and no selection commitment is written. Every other
combination is malformed and fails closed.

The block is a function of the tuple (`model_card_digest`, `artifact_digest`,
`outcome`, `evaluation`, `fallback_reason`) and the artifact's fixed op count.
It carries no argument, result, atom bitmap, per-atom margin, or fired or
unknown rule set. Those argument-derived selections are reserved for one
metadata commitment under `salt_ref = "metadata.decision_model.selection"`,
whose opening carries `atoms_pos_hex`, `atoms_neg_hex`, `rules_fired_hex`,
`rules_unknown_hex` and `min_margin_q16`; no selection data is written until
that commitment is defined. A decision-model deny carries the fixed evidence
text `action=deny; reason=decision-model` and no rule id.

A verifier holding the artifact and the opened selection commitment recomputes
the fired and unknown rule sets and `outcome`, and checks that an evaluated
`deny` has a fired deny rule, an evaluated `hold` has a fired hold rule or an
unknown deny or hold rule, and an evaluated `allow` has neither. A verifier
without the opening checks the digests, the shape, `work_ops` against the
artifact and the committed-field half of the contract only. The
machine-readable contract is registered at
`spec/schemas/chio-wire/v1/receipt/decision-model-witness.schema.json`;
unknown fields, a non-pinned schema, non-hex digests and malformed evaluation
combinations fail closed.

### 6.5 Checkpoints

Receipt batches can be committed to a Merkle checkpoint. Issuers use:

```text
chio.checkpoint_statement.v1
```

The signed body carries `chain_root`, the RFC 6962 commitment over the
checkpoint chain, on checkpoint 1 and on every checkpoint that extends a
predecessor; only a detached checkpoint built without chain context omits it.
Verifiers MUST refuse any other statement schema. Cryptographic prefix proofs
use `chio.checkpoint_consistency_proof.v1`, which MUST carry both chain roots,
the consistency path, and both endpoint leaf inclusions. Checkpoint verification is part of exported
evidence and compliance-oriented operator reporting. Chio's web3 anchoring and
settlement lanes additionally require durable local receipt storage and
kernel-signed checkpoint issuance; append-only remote receipt mirrors are
insufficient when the runtime claims Merkle evidence readiness.

The checkpoint body names its signer by `KeyId` in `signer`, a key enrolled
for the Checkpoint role. It also carries `receipt_signers`: the sorted set of
Receipt-role key ids that signed receipts in the batch. A verifier MUST refuse
a checkpoint whose range holds a receipt signed by a key not listed in
`receipt_signers`, or a listed key that was not valid for the Receipt role at
the checkpoint's anchored key-log position according to the key directory
(section 4.6). A signer's status is judged at the artifact's anchored
key-log position, never at its `issued_at`. A checkpoint can
therefore span a receipt-key rotation, and the checkpoint key can differ from
the receipt keys. The checkpoint carries no full public key.
`TODO(pq-code)`: confirm the complete body member list at the wave-1 body
freeze.

#### Sealed checkpoint heads

Wave 2 target (cards w2a, w2b). Not built.

Some checkpoint heads of the receipt log, and of the key log, are sealed. A
sealed head carries, beside its ML-DSA-87 signature, an SLH-DSA-SHA2-256s
seal over the same 152-byte wrapper, made by the checkpoint-seal key. Its
cold-root delegation carries the closed scope set
`{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}`
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 10, and section 4.6 here). The sealer
rule applies to each scope separately. A sealed head is about 46 KB.

- A separate sealer process seals a head when the previous seal is about an
  hour old, at clean shutdown, and on demand before an evidence export.
  Checkpoint issuance does not wait for the sealer.
- The sealer takes the head from the local log store, never from the network,
  and verifies every seal before it releases it.
- Checkpoints between sealed heads are ordinary ML-DSA-87 artifacts.

A verifier reports one of two results ([CHIO-PQ-1.md](CHIO-PQ-1.md)
section 12):

- `signature-verified`: the receipt and checkpoint signatures verify under
  keys trusted for their roles.
- `archive-verified`: in addition, the receipt has an inclusion proof to a
  checkpoint, the checkpoint has a consistency proof to a sealed head, the
  seal verifies under a delegated checkpoint-seal key, and every signer key
  was in a permitting status at the receipt's anchored log position. This
  result requires trust mode B (a pinned cold root).

Archive verification needs two proofs. An artifact is `archive-verified` only
when its own hash is included in an SLH-DSA-sealed log at or before its
anchored position. The anchor is signed by an ML-DSA key, which a lattice
break can forge to backdate a new artifact to an old, sealed position. The
ML-DSA anchor alone is never enough. The key log alone proves only the key's
status ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 12).

The offline evidence-bundle verifier requires `archive-verified`. A head with
its seal stripped yields at most `signature-verified`, so stripping a seal is
detectable. A receipt under a sealed head that precedes a revocation stays
`archive-verified`. `TODO(pq-code)`: confirm the stored seal member, the seal
interval setting and the evidence-bundle format.

A checkpoint set presented without a separately pinned boundary MUST carry the
predecessor chain back to checkpoint 1. A checkpoint that cites a predecessor
absent from the set MUST fail verification. Scoped evidence exports therefore
include the checkpoint prefix through the newest checkpoint covering the
selected receipts.

The registered `chio.transparency.inclusion-proof.v1` format retains its
selective-disclosure hash construction and does not qualify a transaction as
`trust_anchored`. The checkpoint-anchored receipt format is
`chio.transparency.receipt-inclusion-proof.v1`: it uses RFC 6962 leaf and node hashing,
binds the leaf to the transaction receipt bytes, and embeds a strictly parsed
checkpoint statement signed by a verifier-pinned checkpoint key. Readers MUST
NOT interpret selective-disclosure proof bytes with receipt-proof trust semantics.

The current bounded release treats checkpoints as local audit evidence with
derived `log_id`, `log_tree_size`, predecessor-witness, and consistency-proof
surfaces. Those proofs support audit and `transparency_preview` claims only.
They do not yet justify public append-only or strong non-repudiation language,
because checkpoint leaves still cover checkpointed tool-receipt batches rather
than the full claimed receipt family, and external trust anchors or publication
paths remain optional rather than required.

On qualified paths, a checkpoint publication record may additionally carry a
declared trust anchor, signer-chain reference, and publication-profile version.
That optional `trust_anchor_binding` may now also carry typed
`publication_identity` and `trust_anchor_identity` declarations to identify the
intended publication surface and verifier root family. These fields remain
descriptive until a verifier independently checks the declared publication path;
they do not by themselves prove witness acceptance, immutable publication, or
external real-world side effects.
When all three validate, Chio may say that the checkpoint was published under
declared trust anchors and publication policy. That is a trust-anchored
publication statement, not an `append_only` promotion.

In claim-boundary terms, `audit_only` remains local signed checkpoint evidence,
`transparency_preview` remains the default continuity class for bounded preview
surfaces, and trust-anchored publication is a narrower descriptive boundary
inside that preview tier unless the full append-only gate is met. Chio MUST NOT
use public append-only or strong non-repudiation language until the published
surface is claim-complete, child-receipt-complete, anti-equivocation-capable,
and qualified under the declared verifier policy.

### 6.5.1 Anchor Batch v1

`chio.anchor_batch.v1` is an additive batch artifact. It builds a Merkle tree
over receipt or checkpoint IDs, and the batch signer signs the batch root and
inclusion proofs with ML-DSA-87 over the signing wrapper under
`chio.anchor_batch.v1`. The batch names its signer by `KeyId`.

Per-receipt signatures remain the authority for individual receipts. The
long-term protection of the receipt archive is the sealed checkpoint head
(section 6.5), not a batch or a witness lane. A witness outage never
invalidates a locally verifiable receipt.

Batch verifiers fail closed on:

- forged batch roots
- inclusion proofs that do not match the checkpoint at the same index
- witness entries whose root differs from `treeRoot`
- witness lanes outside the verifier allow-list

`batch_body_hash` is `sha256(canonical_jcs(BatchHashInput))`, where
`BatchHashInput` contains `schema`, `treeRoot`, `checkpointIds`, `inclusions`,
`issuedAt`, the signer key id, and a stable witness projection with only
`kind` and `root`. It excludes `witnessState`, the lane-assigned `witnessId`
and lane observation timestamps, so the hash stays stable when a lane returns
an identifier or the producer re-signs the batch with an embedded witness
receipt. Verifiers separately require `receipt.kind == body.witness.kind`,
`receipt.witness_root == body.tree_root`, and
`receipt.body_hash == batch_body_hash(batch)`. `TODO(pq-code)`: confirm the
signer member name in `BatchHashInput`.

#### Anchor batch public-witness lane (W2.3)

There are two witness lanes, both outside Chio's control:

- `ots`: an OpenTimestamps calendar commitment of the batch body hash, backed
  by Bitcoin proof-of-work. It carries no signature and is boundary-register
  row 10 ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 16).
- `solana_memo`: a timestamp memo carrying the batch body hash on Solana. Chio
  verifies no Ed25519 signature on this lane. The chain's consensus is
  boundary-register row 2.

A local parse of an OpenTimestamps proof plus a Bitcoin attestation marker,
or of a Solana memo transaction, is self-assertable without trusted chain
evidence, and this version has no verifier for that evidence. A witness
receipt from either lane is therefore advisory telemetry only. The Rekor lane
is deleted.

This version makes no public-witness claim. A verifier policy has no
`require_public_witness` setting, no witness state upgrades a batch to a
stronger claim, and the executable subset of
`claim.anchor.batch_continuity` covers only the batch structure checks above.
`docs/security/public-witness-semantics.md` follows this section.
`TODO(pq-code)`: confirm that `chio-anchor` drops the policy setting and the
asynchronous witness-policy entry point.

Each batch carries a `WitnessState` lifecycle as telemetry: `Pending`,
`Witnessed { receipt, observed_at }` or `Stale { last_verified, error }`.
`receipt.witness_root == body.tree_root` is re-checked on every verify. No
state changes whether a batch is accepted.

Rejection criteria the W2.3 negative-conformance suite exercises:

- forged Merkle root (real Merkle re-compute, not a label compare): rebuilding
  the tree from `body.checkpoint_ids` and asserting `tree.root() ==
  body.tree_root` plus walking each inclusion proof through `verify_hash`.
- mis-ordered audit path: reversing or swapping siblings on a non-trivial
  audit path while keeping leaf hashes consistent. Detected only by real
  Merkle math.
- witness-entry mismatch: a witness receipt whose body hash or root does not
  match the batch fails closed.

The negative tests live as standalone files at
`crates/tooling/chio-conformance/tests/anchor_batch_{forged_root,misordered_proof,witness_impersonation}_rejected.rs`
and exercise the real `verify_anchor_batch` path. `TODO(pq-code)`: confirm
the surviving test file names.

### 6.6 HTTP Receipts

The HTTP substrate (see [HTTP-SUBSTRATE.md](HTTP-SUBSTRATE.md)) introduces
`HttpReceipt`, a domain-specific receipt type for HTTP-layer policy evaluations.
`HttpReceipt` binds the HTTP request identity, matched route, method, caller
identity hash, session, response status, verdict, and guard evidence.

`HttpReceipt` is the receipt format returned by the sidecar evaluation endpoint.
`ChioReceipt` remains the unified storage and verification format for all Chio
receipt workflows, including checkpoints, evidence export, and federation.

The deterministic mapping from `HttpReceipt` to `ChioReceipt` is defined in
[HTTP-SUBSTRATE.md Section 5](HTTP-SUBSTRATE.md). That mapping preserves:

- the HTTP receipt ID as the outer signing nonce, with a distinct
  content-addressed core receipt ID;
- `tool_server: "http"` and `tool_name: "{method} {route_pattern}"`;
- the canonical method, route, and request ID in the action and its hash;
- the verdict as a decision for mediated receipts, with no decision for
  advisory observations;
- the complete signed HTTP receipt under `metadata.chio_http_receipt_v1`;
- the policy hash, authority semantics, actor attribution, and guard evidence;
- a content hash over the projection and an independent core signature from
  the same kernel key.

This mapping is deterministic: the same `HttpReceipt` always produces the same
`ChioReceipt`. Operators may store either or both formats, but checkpoint
signing and evidence export always operate on the `ChioReceipt` representation.
Evidence verification requires a trusted outer signer, authentic inner and
outer signatures, and exact equality with the canonical HTTP projection.
HTTP projections without their complete embedded proof are rejected.

## 7. Manifest Contract

Tool discovery accepts exactly one manifest schema:

```text
chio.manifest.v1
```

The manifest defines:

- server identity
- one or more tool definitions
- per-tool input and optional output schemas
- operator-facing descriptions and metadata
- required behavioral annotations and optional authenticated flow declarations
- typed cage permissions, including explicit network ports and a closed native
  syscall profile

This manifest is the authoritative discovery contract for native tool servers
and for mediated adapters that synthesize a Chio tool surface from another
protocol. The normative shape is
[tool-manifest-v1.schema.json](schemas/chio-wire/v1/security/tool-manifest-v1.schema.json).
Unknown fields and noncanonical optional-field spellings are rejected. Signed
file loading also rejects duplicate fields and numeric aliases before decoding.

A manifest whose `schema` is any other value, including the retired
`chio.manifest.v2`, is rejected as an unsupported schema. The id is checked by
exact equality only; the body is then decoded as the closed normative type, so a
document in a different shape that carries the `chio.manifest.v1` id (for
example, tools with `has_side_effects` or permissions with `network_hosts`) is
rejected by structure. No conversion API exists: a manifest in another shape
MUST be rewritten, reviewed, signed and admitted against the registered server
key.

### 7.1 OpenAPI-Derived Manifests

Chio includes an automated pipeline for deriving `chio.manifest.v1` tool
definitions from OpenAPI 3.0.x and 3.1.x specifications. Each HTTP operation
(method + path pair) in the OpenAPI spec becomes one `ToolDefinition`. The full
pipeline is specified in [OPENAPI-INTEGRATION.md](OPENAPI-INTEGRATION.md).

The `x-chio-*` extension vocabulary provides the policy overlay for OpenAPI
specs. Extensions may appear at the operation, path, or root level and control:

- `x-chio-scope`: capability scope required for the operation
- `x-chio-guard`: guard expressions evaluated during policy admission
- `x-chio-rate-limit`: per-operation rate constraints
- `x-chio-require-auth`: authentication requirements beyond the OpenAPI
  `securitySchemes`

When no `x-chio-*` extensions are present, the pipeline applies a default
deny-by-method policy that assigns conservative scope requirements based on
the HTTP method. This ensures fail-closed behavior for undecorated specs.

The derived `chio.manifest.v1` output is identical in structure to hand-authored
manifests. Downstream consumers (the kernel, trust-control, and receipt
pipeline) do not distinguish between hand-authored and OpenAPI-derived
manifests.

## 8. Runtime Surfaces

### 8.1 Local CLI And Kernel

The repository ships these primary runtime entrypoints:

- `chio check` -- single-call policy evaluation in preflight mode, or full mode with an explicit output fixture for post-output guards
- `chio run`
- `chio mcp serve`
- `chio mcp serve-http`
- `chio trust serve`
- `chio receipt explain`
- `chio proof serve` -- static Proof Room server over a collected and verified proof bundle (section 8.5)
- `chio api protect` -- reverse proxy that enforces Chio policy over an HTTP API using an OpenAPI spec
- `chio cert generate` -- generate TLS or signing certificates for Chio operator use
- `chio cert verify` -- verify a certificate chain or signing material against Chio trust roots
- `chio cert inspect` -- display certificate metadata, expiry, and key bindings

These surfaces intentionally share the same core receipt, capability,
revocation, and policy primitives rather than defining separate trust models.

Every surface carries capability tokens and DPoP proofs in a message body,
never in an HTTP header or query string. The native protocol and the process
worker protocol carry them in the framed message. HTTP surfaces, including
`chio api protect` and the hosted MCP edge, accept a token once through
`POST /v1/capabilities/present` and afterwards accept only the capability
handle, bound to the caller's verified source, in `X-Chio-Capability`
(section 5, capability presentation). Chio-to-Chio TLS uses `MLKEM1024` key exchange with ML-DSA-87
certificates; browser-facing listeners use WebPKI with P-384 leaf keys
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 14). `chio cert generate` issues
ML-DSA-87 certificates for Chio-to-Chio use.
`chio-tower` and `chio api protect` serve the presentation route (cards A8a
and A8a-2). `TODO(pq-code)`: confirm that the hosted MCP edge serves it,
which cards A8a and A8a-2 do not cover, and the `chio cert` flags.

`chio receipt explain <receipt-id>` loads the content-addressed receipt from
the local receipt DB or control plane. It renders the signed decision, policy
hash, guard evidence, parent receipt set, batch witness reference when present,
and a repair hint for denials or incomplete receipts. It is a local CLI
narrator, not a replacement for signature verification.

### 8.2 MCP Compatibility

Chio does not claim to replace MCP. It ships an MCP-compatible mediation layer
that currently covers:

- tools
- resources
- prompts
- completions
- logging
- tasks
- progress notifications
- nested sampling, elicitation, and roots callbacks
- remote HTTP auth discovery. Hosted OAuth authorization-server product work is
  explicitly blocked until the OAuth AS ADR or equivalent decision note is
  accepted.

Compatibility claims are grounded in checked-in conformance scenarios, live JS
and Python peers, and the release-qualification wave corpus.

The edge serves MCP revision 2025-11-25 through `initialize` and the stateless
revision 2026-07-28 through per-request `_meta`. One edge session serves one
revision family and refuses requests from the other.

#### 8.2.1 Tool Result Execution Evidence

Every `tools/call` result the edge returns carries kernel evidence in the
result `_meta`. The edge advertises it in
`capabilities.experimental["io.chio/execution-evidence"]` as `{"version": "1",
"schema": "chio.mcp.execution-evidence.v1", "resultMetaField": "chioEvidence",
"contextMethod": "chio/execution-context", "outputKinds": ["value", "stream",
"none"]}`, in both the `initialize` result and the `server/discover` result.

`_meta.chioEvidence` is an object with these members:

| Member | Value |
|--------|-------|
| `schema` | `"chio.mcp.execution-evidence.v1"` |
| `requestId` | `metadata.receipt_context.request_id` of the signed receipt (the caller's `_meta.chioRequestId` when supplied), or `null` |
| `receipt` | The complete signed `ChioReceipt` for this call |
| `outputKind` | `"value"`, `"stream"` or `"none"` |
| `output` | For `"value"`, the exact kernel output whose RFC 8785 canonical bytes hash to `receipt.content_hash`; otherwise `null` |
| `terminalState` | `"completed"`, `"cancelled"` or `"incomplete"`; diagnostic only |

`outputKind` is `"value"` only for an allowed, completed value result. A
streamed result is `"stream"` with `output: null`; its receipt commits to the
stream, not to a single value. Every other result (a denial, an incomplete or
cancelled call, a pending approval) is `"none"` with `output: null`.

`_meta.chio` carries `decision` (`"allow"`, `"deny"` or `"pending_approval"`),
the same signed `receipt`, its `receiptId` and the kernel `terminalState`.

The rendered MCP `content` and `structuredContent` are projections and are not
the signed commitment. `outputKind` and `output` are not signed. A verifier
MUST check the receipt signature against the operator-pinned Receipt-role
key id named in `signer`, the
tool, server and argument hash, and the request ID it supplied. It MUST bind
`outputKind` to the signed decision: it accepts `"value"` only when
`receipt.decision.verdict` is `"allow"` and `receipt.content_hash` equals the
SHA-256 of the canonical `output`. A receipt whose decision is not `"allow"`
never yields tool output, whatever `outputKind` and `output` claim; a
relabeled signed denial MUST be rejected or treated as that denial. When the
receipt carries a signed `metadata.admission_operation` block (section 6.4), a
verifier that accepts `"value"` MUST also require the block's `request_id` to
equal the supplied request ID, `projected_state` to be `"completed"`,
`projected_dispatch_state` to be `"terminal"` and `tool_outcome_id` to be
present. A verifier MUST fail closed when the evidence is absent or the receipt
does not verify, and MUST NOT retry an uncertain external effect on that basis
alone.

The edge overwrites any upstream `_meta.chio` or `_meta.chioEvidence`, and
replaces a non-object upstream `_meta` with an object, before it installs the
kernel evidence. Other upstream `_meta` members are preserved. Under 2026-07-28
the result also carries `resultType` and
`_meta["io.modelcontextprotocol/serverInfo"]` alongside the evidence.

#### 8.2.2 List Cursors

Paginated list results carry `nextCursor` as a string only while another page
remains. An exhausted listing omits `nextCursor`; it is never JSON `null`. A
cursor is opaque to the client. A cursor past the end of the listing is refused
with JSON-RPC invalid params.

### 8.3 Hosted Remote Admin

`chio mcp serve-http` ships operator-facing admin APIs, including:

- `/admin/health`
- `/admin/authority`
- `/admin/sessions`
- `/admin/sessions/{session_id}/trust`
- `/admin/receipts/...`
- `/admin/revocations`
- `/admin/budgets`
- `/admin/emergency-stop`, `/admin/emergency-resume`, `/admin/emergency-status`

These surfaces are part of the supported production-diagnostics contract for
the hosted edge.

The emergency routes drive one kernel-scope stop shared by every session
kernel of the edge. With durable admission enabled, a stop is an append-only
`chio.stop-epoch.v1` record in the admission store and survives restart.

- `POST /admin/emergency-stop` takes `{"reason": string, "allow_containment"?:
  bool}` (default `true`). The reason is 1 to 1024 bytes without control
  characters.
- `POST /admin/emergency-resume` takes `{"expected_epoch": {"chain_generation":
  u32, "epoch": u64}}`, the stopped head being resumed.
- `GET /admin/emergency-status` returns the status.

A success returns the status: `scope`, `stopped`, `readiness` (`ready`,
`ready_stopped`, or `not_ready` with a `reason`), `durability` (`durable`,
`process_local`, `process_only` or `unverified`), the optional `head`,
`host_latch`, and, while a stop holds over a durable admission store,
`withheld_operations`: the number of returned operations whose output stays in
durable custody until resume. A refusal returns `{"error", "message", "urn"}` with
`error` one of `bad_request` (400), `stop_head_moved` (409, with the current
`head`), `stop_not_durable` (503, with the `status` of the stop this process
still holds), `stop_not_ready` (503) or `resume_refused` (503). The `message`
is fixed for each refusal kind and excludes store diagnostics. The registered
kernel-domain `urn` identifies the refusal: `stop-bad-request`,
`stop-head-moved`, `stop-not-durable`, `stop-not-ready` or `resume-refused`,
respectively. Store failure details remain in operator diagnostic logs. A tool call
denied by a stop carries `chio_runtime.identity_disposition = "reusable"` and
`chio_runtime.retryable_after_resume = true` in its signed receipt metadata.

### 8.4 HTTP egress contract enforcement (W2.2)

Every kernel, guard, and adapter outbound HTTP path declares a typed
`HttpEgressContract` and routes its dispatch through
`chio_egress_contract::send_with_contract` (or, for non-reqwest substrates,
through the URL-only `enforce_url` and `enforce_response_bytes` helpers)
before any byte leaves the substrate. The contract carries:

- a tenant-scoped namespace,
- a lowercase scheme allow-list,
- an exact authority allow-list,
- explicit denials for loopback and IPv4/IPv6 link-local,
- a `max_redirect_chain` ceiling that bounds redirect hop count,
- a `max_response_bytes` ceiling that bounds the observed response body, and
- `private_network_allowances`, empty by default: each entry pins one
  `host:port` of the authority set to a scheme and a CIDR.

An allowance is the only way a contract reaches a private IPv4 address or an
IPv6 unique-local (`fc00::/7`) address; an unpinned unique-local address is
refused (`Ipv6UlaDenied`). An operator that names a unique-local literal as an
endpoint URL pins exactly that address, port and scheme. Its CIDR
MUST lie inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 or
fc00::/7, MUST be at least a /16 (IPv4) or /48 (IPv6), and MUST NOT intersect
link-local or the metadata ranges 100.100.100.200/32 and fd00:ec2::/32. Each
entry carries a `scheme` of `https` (the default) or `http`, and the contract
MUST allow that scheme. A bare authority stands for the default port of the
entry's scheme. A pinned host is dialed only under the scheme its entry
names: `http` to a host whose entry names `https`, or `https` to a host whose
entry names `http`, is refused (`PrivateNetworkAllowanceSchemeMismatch`).
Plaintext reaches a private address only through an entry that names `http`.
When a pinned host resolves, every address in the answer, public or private,
MUST lie inside the CIDR, or the request is refused. Cloud metadata addresses
(169.254.169.254, 100.100.100.200, fd00:ec2::/32) are refused for every
contract: the IPv4 ones by their address class when its flags deny it, and
otherwise as `ReservedAddressDenied`; fd00:ec2::/32 always as
`ReservedAddressDenied`. Two allowances for one `host:port` are refused at
load, as `SchemeConflict` when one names `http` and the other `https`. Each allowance set has a SHA-256 digest over its
RFC 8785 canonical form tagged `chio.egress.private-network-allowance.v1`; a payment
journal records the digest its rail was dialed under, and recovery refuses a
rail whose digest changed. Dispatchers check each resolved address with the
request's port and dial only the checked addresses: the blocking ureq agent
resolves per request, and the reqwest client keeps one resolver per port the
contract admits.

Reject scenarios (each surfaced as a structured `HttpEgressError`):

- loopback target rejected (`LoopbackDenied`),
- link-local / cloud metadata target rejected (`LinkLocalDenied`),
- IPv6 ULA target rejected (`Ipv6UlaDenied`),
- cloud metadata target that the address-class flags would admit rejected
  (`ReservedAddressDenied`),
- pinned host resolved outside its allowance (`PrivateNetworkAllowanceMismatch`),
- pinned host dialed under a scheme its allowance does not name
  (`PrivateNetworkAllowanceSchemeMismatch`),
- invalid allowance at load (`InvalidAllowance`),
- redirect chain exceeds the contract ceiling (`RedirectLimitExceeded`),
- response body exceeds the contract ceiling (`ResponseTooLarge`),
- scheme outside the allow-list (`SchemeDenied`),
- authority outside the allow-list (`AuthorityDenied`).

The W2.2 rollout wires this contract into every shipped substrate caller
in `chio-link` (Chainlink, Pyth, sequencer), `chio-siem` (webhook, Splunk,
Elasticsearch, Sumo Logic, Datadog, OCSF, alerting backends), the
`chio-a2a-adapter` ureq dispatch helpers, the `chio-openapi-mcp-bridge`
dispatcher invocation, and the `chio-mcp-remote` introspection-bearer
verifier. Two public-settlement verifier surfaces added after the initial
rollout also belong to this inventory: the `chio-cli` proof verifier's
independent-chain JSON-RPC caller
(`crates/products/chio-cli/src/cli/dispatch/proof/env.rs`) and the Proof
Room upload verifier's equivalent caller
(`crates/products/chio-proof-room/src/lib.rs`). Both derive a
single-authority `HttpEgressContract` from
`CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL` (tenant namespace
`proof.public-settlement.rpc`, redirects disabled, `max_redirect_chain` of
zero, `max_response_bytes` of 1 MiB) and enforce it on every JSON-RPC call.
`send_with_contract` accepts only a `ContractClient`, whose sole constructor
is `client_builder_with_contract`; that client disables automatic redirects,
transport retries, and proxies, and has no dispatch method of its own.
A workspace lint at `scripts/check-http-egress-contract.sh`
catches regressions; a self-test at
`scripts/tests/check-http-egress-contract.test.sh` proves the lint accepts
wired callers and rejects bare reqwest dispatch. Five standalone SSRF
negative-conformance tests in `crates/tooling/chio-conformance/tests/ssrf_*.rs`
exercise the failure paths through real production callers.

These two public-settlement RPC callers use
`client_builder_with_contract` and `send_with_contract`, so DNS resolution,
connect target binding, redirect denial, and streaming response byte ceilings
are enforced by the shared helper instead of by a direct-reqwest
classification marker.

For reqwest-based callers that cannot route dispatch through
`send_with_contract`, the lint defines a second sanctioned enforcement mode:
the `CHIO_EGRESS_LINT_ALLOW_DIRECT_REQWEST:` classification marker. A comment
carrying that marker on, or within four lines above, a flagged client
construction or dispatch line classifies the site, and the lint accepts it.
The marker is a classification, not an exemption: a classified caller MUST
still enforce the contract manually. Concretely, it MUST run `enforce_url`
(or `enforce_url_with_dns`) against the target URL before dispatch, MUST
disable automatic HTTP-client redirects so the `max_redirect_chain` ceiling
cannot be bypassed inside the client, and MUST run `enforce_response_bytes`
against the declared `Content-Length` when present and against the buffered
response body before parsing it. Caveat: because these callers buffer the
response before the byte-cap check, `max_response_bytes` bounds what a
classified caller accepts, not what the transport transfers; a peer that
omits or understates `Content-Length` can still cause the full oversized
body to be read into memory before rejection. Unmarked direct reqwest
dispatch remains a lint failure.

### 8.5 Proof Room

`chio proof serve` serves a static, read-only Proof Room over a collected
proof bundle. The router
(`crates/products/chio-proof-room/src/server.rs`) exposes `/` (a redirect
into the Proof Room UI view), `/manifest.json`, `/artifacts/*`,
`/negatives/*`, `/roots/*`, `/ui/*`, and `/verifier/*`, plus the fixture
catalog, trusted-bundle-signer, fixture-asset, and upload-verification
endpoints. Served bundle paths are pinned to the manifest's declared
artifact set; requests outside that set are rejected rather than resolved
against the filesystem.

The Proof Room artifact family is defined by the eleven schemas in
`spec/schemas/chio-proof-room/v1/`. The three load-bearing artifact kinds
are:

- Bundle (`chio.proof-room.bundle.v1`, `bundle.schema.json`): the signed
  bundle manifest. It binds a bundle id, fixture id, stage, source commit,
  branch, and command, the Chio version and schema-version inventory, the
  transaction-passport and evidence-graph references, the source and Proof
  Room verifier-report references, the served artifact list, rendered
  claims, a receipt-coverage matrix, explicit negative cases, advisory and
  excluded artifact declarations, and a detached DSSE signature
  (draft payload type `chio.proof-room.bundle.v1`). Require an authenticated
  sorted list of 1 to 16 unique `dsse_signer_ids` and membership in both
  that list and the independent ExemptDsse pins. Reject ProofBundleIssuer
  key reuse and any other payload type. All of
  those fields are required, and unknown schema identifiers are rejected.
- The SHA-256 commitments to the trust roots and passport cover their
  exact file bytes. They establish integrity only. Verify role authority
  against independent pins. Keep the ExemptDsse and ProofBundleIssuer
  signing inputs separate.
- Verifier report (`chio.proof-room.verifier-report.v1`,
  `verifier-report.schema.json`): the Proof-Room-level verdict over one
  bundle. It records the verdict, bundle and fixture ids, a reference to
  the source verifier report it projects, the UI verdict source, and the
  rendered claims. It is a presentation-plane projection: the source
  verifier report and the signed receipts underneath remain the
  authoritative truth, and a Proof Room verdict MUST NOT be treated as
  stronger than the verified bundle signature, pinned trusted signer keys,
  and underlying signed evidence it binds.
- Fixture catalog (`chio.proof-room.fixture-catalog.v1`,
  `fixture-catalog.schema.json`, plus
  `chio.proof-room.fixture-root-catalog.v1`): the enumeration of fixture
  bundles a Proof Room instance may serve. Catalog entries are advisory
  discovery data; listing a fixture does not verify it.

The remaining schemas type the evidence payloads a bundle may carry:
`chio.proof-room.receipt-evidence.v1`,
`chio.proof.docker-quickstart-evidence.v1`, `chio.proof.release-truth.v1`,
and the `chio.proof.first-run.*.v1` capability-proof, guard-report,
trust-roots, and command-log family.

Proof Room semantics are fail-closed and presentation-scoped. Serving,
listing, or rendering Proof Room artifacts creates no authorization and
does not widen signed Chio truth or capability scope. The upload-verify
endpoint re-verifies a submitted bundle against pinned trusted signer keys
and the schema set above before reporting a verdict; verification failures
deny.

### 8.6 Local Process Worker Protocol (`chio.process.v1`)

`chio.process.v1` is the local protocol between a process host (the
`chio-process` crate's `WorkerService`) and the worker processes it
supervises. It exposes a process-scoped subset of the host API: a worker can
inspect itself, invoke tools through the kernel, compare-and-set its
checkpoint, store and read immutable private blobs, cancel its own subtree,
and request host-prepared invocations. It has no process selector, capability
replacement, mint, revocation or administrative operation. Host setup,
credential delivery and OS isolation are specified in
`crates/kernel/chio-process/WORKER_PROTOCOL.md`.

Machine-readable contract:

- `spec/schemas/chio-process/v1/request.schema.json`: the request frame and
  every operation.
- `spec/schemas/chio-process/v1/response.schema.json`: the response envelope,
  the error code set, and one `$defs` entry per operation result
  (`InspectResult`, `InvokeResult`, `CheckpointResult`, `BlobPutResult`,
  `BlobReadResult`, `CancelResult`, `PrepareInvocationResult`).
- `spec/fixtures/chio-process-v1.json`: the shared conformance corpus. Its
  `server` cases run in order against one reference host and pin the Rust
  worker; its `client` cases pin the Python and Node clients' encoders and
  decoders, byte for byte where a request is given.

#### Transport and framing

A host serves the protocol on a Unix domain socket in a private directory
(mode 0700, socket mode 0600). It is not a network service. Each connection
carries exactly one request and one response:

- A request is UTF-8 JSON followed by one newline (`0x0A`). The request,
  including that newline, MUST NOT exceed 2097152 bytes (2 MiB). JSON
  whitespace inside the frame is permitted; content after the JSON value and
  before the newline is not. Bytes after the first newline are ignored.
- A response is UTF-8 JSON followed by one newline, at most 8388608 bytes
  (8 MiB) including that newline. It contains no byte order mark, no `NaN` or
  `Infinity`, and no raw newline before its terminator.
- The host closes the connection after its response. A client MUST NOT send a
  second request on the same connection.

The reference host admits at most 32 concurrent connections and closes
excess connections without a response. It allows five seconds to receive a
complete request and five seconds to write the response.

#### Requests

```json
{"protocol":"chio.process.v1","credential":"<64 lowercase hex>","operation":{"op":"inspect"}}
```

The request object has exactly the members `protocol`, `credential` and
`operation`. `operation` is an object discriminated by `op`:

| `op` | Members beyond `op` | Result (`response.schema.json#/$defs/...`) |
| --- | --- | --- |
| `inspect` | none | `InspectResult`: own process id, parent and root ids, state, depth, limits, tree call count, optional `storage` (`chio.process.blobs.v1`) and checkpoint. Never a capability token. |
| `invoke` | `operation_key`, `server_id`, `tool_name`, `arguments` (any JSON); optional `governed_intent` (object or null); optional boolean `known_outcome_only` | `InvokeResult`: `request_id`, `verdict`, `output`, `reason`, `terminal_state`, `receipt_json`, `execution_nonce_json`, and `output_withheld` when the output was dropped. |
| `prepare_invocation` | `operation_key`, `server_id`, `tool_name`, `arguments` | `PrepareInvocationResult`: the host-prepared envelope, a JSON object. |
| `checkpoint` | `expected_revision` (canonical decimal string), `value` (any JSON) | `CheckpointResult`: `revision` (decimal string) and `value`. |
| `blob_put` | `sha256` (64 lowercase hex), `data_base64` (canonical padded standard base64) | `BlobPutResult`: `sha256` and `bytes`. |
| `blob_read` | `sha256` (64 lowercase hex) | `BlobReadResult`: `sha256`, `bytes` and `data_base64`. |
| `cancel` | none | `CancelResult`: `cancelled_processes`. |

Field rules a host MUST enforce, each refused with `invalid_request`:

- No unknown members and no duplicate member names in the request object or
  in `operation`. `arguments`, `value` and the context of a governed intent
  are application JSON and are not subject to this rule.
- `operation_key` is 1 to 256 UTF-8 bytes, contains no control character
  (Unicode category Cc), and has no leading or trailing Unicode whitespace.
  The schema's `maxLength` bounds characters, so a host checks bytes.
- `expected_revision` is the canonical decimal form of an unsigned 64-bit
  integer: no sign, no leading zero, no JSON number.
- The canonical JSON encoding of a checkpoint `value` is at most 1048576
  bytes.
- `data_base64` decodes to at most 1048576 bytes, re-encodes to exactly the
  same text, and its SHA-256 equals `sha256`.
- `governed_intent`, when not null, is a `GovernedTransactionIntent`
  (`spec/schemas/chio-wire/v1/agent/governed-transaction-intent.schema.json`).
  Null and absence are equivalent. `known_outcome_only` is a JSON boolean;
  false and absence are equivalent.

A host evaluates a request in this order, and the first failure decides the
response: frame size and termination, then JSON syntax and the member rules
above (`invalid_request`), then the `protocol` value (`invalid_request` for
any other value, including future versions), then the credential
(`unauthenticated`), then the operation. A credential that is not 64
lowercase hex digits is refused as `unauthenticated`, the same as an unknown,
expired or revoked one. The host authenticates again before returning a
result, and withholds it with `unauthenticated` if the credential was revoked
or expired meanwhile.

#### Responses

Success: `{"protocol":"chio.process.v1","ok":true,"result":{...}}`, where
`result` is always a JSON object. A kernel denial is a success: its `verdict`
is `deny` and it carries the signed receipt. Failure:
`{"protocol":"chio.process.v1","ok":false,"error":{"code":"..."}}`. A failure
carries no message, path, SQL text or credential, and no tool receipt.

`receipt_json` is the signed receipt as canonical JSON text; consumers MUST
keep it byte-exact for verification rather than re-serialize a parsed copy.
`expected_revision` and `revision` are decimal strings for the same reason.
`execution_nonce_json`, when not null, is the signed execution nonce as JSON
text. When an invoke result does not fit the response frame, the host returns
it with `output: null` and `output_withheld: "too_large"`; a retry replays the
same outcome, so that output is not recoverable through this protocol.

Host error codes:

| Code | Meaning |
| --- | --- |
| `unauthenticated` | Malformed, unknown, expired or revoked credential. |
| `invalid_request` | Malformed JSON, member or field rule violation, or unsupported `protocol`. |
| `cancelled` | The process or an ancestor is cancelled. |
| `conflict` | The operation key is already bound to different input: arguments, intent, recovery policy or preparation input. |
| `checkpoint_conflict` | `expected_revision` is not the current revision. |
| `limit_reached` | A process-tree ceiling (logical calls, dispatch attempts, prepared invocations, state quota) is exhausted. |
| `runtime_error` | Any other host failure, including a host without a preparation service. |
| `blob_missing` | No blob with that digest belongs to this process. |
| `blob_corrupt` | Stored blob bytes failed their integrity check. |
| `response_too_large` | The response cannot fit the frame and has no output to withhold. |
| `invalid_frame` | The request exceeded the frame limit or ended without a newline. |
| `frame_timeout` | No complete request arrived within the receive deadline. |

#### Client conformance

A conforming client:

- emits compact JSON with members in the order `protocol`, `credential`,
  `operation`, and within `operation` in the order `op`, `operation_key`,
  `server_id`, `tool_name`, `arguments`, `known_outcome_only`,
  `governed_intent` (the remaining operations list their members in the
  table's order);
- omits `known_outcome_only` unless it is true and omits an absent
  `governed_intent`;
- refuses to send a request over 2097152 bytes, reporting
  `request_too_large`, and refuses arguments it cannot encode exactly
  (non-finite numbers; in JavaScript, integers outside the safe range) before
  connecting;
- reads at most 8388608 bytes up to the first newline and reports
  `response_too_large` beyond that, `truncated_response` when the connection
  ends first, `transport_error` for a socket failure or its deadline, and
  `invalid_response` for anything that is not strict UTF-8 JSON matching the
  envelope, including a byte order mark and `NaN` or `Infinity`;
- reports a failure's `code` unchanged, including codes not listed above;
- verifies `blob_put` and `blob_read` results against the digest and length it
  holds and reports `invalid_response` on any mismatch or non-canonical
  base64;
- never retries automatically. A transport failure can follow a committed
  effect; recovery reuses the original operation key with identical
  arguments, intent and `known_outcome_only`.

Client-side codes (`request_too_large`, `transport_error`,
`truncated_response`, `response_too_large`, `invalid_response`) never appear
on the wire from a host, except `response_too_large`, which both sides use.

## 9. Trust-Control Contract

`chio trust serve` is the shipped trust-control HTTP service.

Core operator and cluster surfaces include:

- `/health`
- `/v1/authority`
- `/v1/capabilities/issue`
- `/v1/internal/cluster/status`
- `/v1/receipts/query`
- `/v1/reports/operator`
- `/v1/reports/behavioral-feed`
- `/v1/reports/underwriting-input`
- `/v1/reports/exposure-ledger`
- `/v1/reports/credit-scorecard`
- `/v1/reports/settlements`
- `/v1/reports/economic-receipts`
- `/v1/reports/economic-completion-flow`
- `/v1/reports/authorization-context`
- `/v1/reports/authorization-profile-metadata`
- `/v1/reports/authorization-review-pack`
- `/v1/settlements/reconcile`
- `/v1/federation/evidence-shares`
- `/v1/reputation/compare/{subject_key}`
- `/v1/reputation/portable/summaries/issue`
- `/v1/reputation/portable/events/issue`
- `/v1/reputation/portable/evaluate`

Federation and certification administration includes:

- `/v1/federation/providers`
- `/v1/federation/providers/{provider_id}`
- `/v1/certifications`
- `/v1/certifications/{artifact_id}`
- `/v1/certifications/resolve/{tool_server_id}`
- `/v1/certifications/discovery/publish`
- `/v1/certifications/discovery/resolve/{tool_server_id}`
- `/v1/certifications/discovery/search`
- `/v1/certifications/discovery/transparency`
- `/v1/certifications/discovery/consume`
- `/v1/certifications/{artifact_id}/revoke`
- `/v1/certifications/{artifact_id}/dispute`
- `/v1/public/certifications/metadata`
- `/v1/public/certifications/resolve/{tool_server_id}`
- `/v1/public/certifications/search`
- `/v1/public/certifications/transparency`

The health contract is additive JSON and currently includes authority, store,
receipt query snapshot, federation, and cluster summaries rather than a single
opaque boolean.
Configured authority that is absent, unreadable or stale makes `/health` return
HTTP 503 with `ok: false` and `authority.available: false`. Authority health
inspection is read-only and uses independent, non-queued blocking admission.
It never provisions authority storage, consumes an authenticated request
permit or releases a live blocking inspection's permit on caller cancellation.

Signed authority replication admits no future issue skew by default. The
receiver may explicitly configure
`--authority-replication-max-future-skew-seconds` from 0 through 60 seconds.
This tolerance applies only to signed envelope issuance. Signed expiry remains
exclusive, local clock floors remain strict, and future issuer activation does
not become effective early. An importing follower serves issuer trust only
while its exact stored envelope is unexpired and this process has successfully
imported authority from the currently elected leader in the current election
term. Restart, partition or a failed authority synchronization requires another
authenticated import. Clustered trust reads require current quorum. The
elected leader must hold its authenticated live head's signing custody and
observe sufficient authenticated peer chain agreement in the current term to
reach quorum. Agreement requires the configured peer's exact advertised self
URL before and after envelope observation. A mismatched identity clears prior
authority serving evidence while a genuine signed extension may still converge.
Election ranks nodes advertising `signingCustody` in cluster status ahead
of lower URLs. Local key possession or URL election alone grants no serving or
issuance authority. Known authenticated newer or conflicting history cannot
become positive custody evidence even after an import refusal or transport
loss. Refused-history evidence retains the maximal authenticated chain within
the existing chain limit. A shorter signed prefix cannot erase it or create
conflict; incomparable authenticated chains remain a process-lifetime refusal.
An errored peer supplies no agreement, while a fresh authenticated majority
can admit the leader without an unavailable minority. Followers additionally require the
elected source to admit the imported state under stable source leader, quorum
and term samples. Internal signed exports remain available independently of
public serving admission so this protocol can converge before a leader gains
signed peer agreement and followers confirm its admitted status.
Nonleader relays cannot replace a follower's leader-confirmed envelope.
Authenticating a consistent signed prefix for agreement does not import it or
weaken actual import replay checks. `/v1/authority` and
public trust-bearing JWKS, verifier
metadata and OID4VP verification reads fail closed until that import succeeds.
Configured SQLite authority admission failures on those document routes return
HTTP 503, including uninitialized storage, clock regression and unsafe custody.
This status contract does not change generic-market or missing plain-seed
refusals. Without authority configuration, issuer metadata remains unsigned
with no portable signing key or JWKS, while discovery/JWKS return 404 and
OID4VP trust reads return 409.
Unconfigured health returns 200 with `configured: false` and `available: true`
for successful inspection, with no backend or key material.
Confirmation also binds the complete canonical signed envelope, including
freshness times and signature. It cannot be renewed by locally re-signing an
old head. A public trust read uses the same authenticated authority view for
admission and response construction; an unconfirmed concurrent update cannot
be substituted into the admitted response. This binding is process state and
adds no field to the public wire contract. Read admission rechecks leader,
term and quorum after obtaining the exact authenticated local view. Issuance
also binds the actual artifact signer to the admitted live head and rechecks
before artifact return. Public discovery metadata uses that admitted view for
every nested document and refuses a local signer that no longer owns it.
Authenticated authority inspection runs on a separate eight-permit,
non-queued blocking lane whose worker retains admission through cancellation.
Owner provisioning and SQLite mutations use the service clock and configured
receiver policy without advancing the clock floor from remote timestamps.
Explicit owner startup provisions a configured plain signing seed before
serving. Request-time capability loading is existing-only and never recreates
lost custody. Keyring seed ownership and initialization retain their separate
contract.
An authority refusal reports a degraded reachable peer, preserving independent
revocation, budget and quorum progress.

`/v1/reports/operator` now also carries settlement backlog visibility and
explicit multi-dimensional budget profiles. Budget utilization rows expose
named `dimensions.invocations` and `dimensions.money` usage blocks, while
settlement backlog rows pair signed `financial.settlement_status` with mutable
sidecar reconciliation state keyed by `receipt_id`.

Receipt reads on `/v1/receipts/query`, `/v1/agents/{subject_key}/receipts`
and `/v1/receipts/tools` are answered from an authenticated query snapshot: a
process-owned projection of the receipt log that is authenticated in full when
built, extended by authenticating only appended entries, and recertified by
passes scheduled no sooner than one interval apart (1 hour by default). Each
successful response carries a `snapshot` object naming the version it came
from; its rows and `totalCount` come from that version, and every returned
receipt is re-verified against the leaf the snapshot authenticated. Answers
have as-of semantics: a change to a stored receipt that no response returns is
detected only by a later recertification pass, so the delay is at least on the
order of the interval and can grow under load. Reads that cannot be answered
carry a typed `code` (building, stale, busy, unavailable, invalid, work budget
exhausted), and admission is two-layer and non-queued. The wire shape,
freshness rules and error table are normative in `spec/WIRE_PROTOCOL.md`
section 4.3.

Cluster snapshots that carry immutable pre-upgrade budget usage anchors MUST
also carry `chio.budget-snapshot-anchor-provenance.v1`. The provenance binds the
canonical anchor-set digest into an append-only authority commitment chain,
signs every chain entry with the serving leader's authority key, and
authenticates the complete inclusion chain with the configured cluster service
trust root. A follower MUST accept a previously absent wire anchor only from its
locally elected leader, at the exact local election term, after verifying the
chain from its genesis digest and preserving any previously accepted head.
Ordinary snapshot imports remain unable to create migration anchors.
`/v1/reports/metered-billing` and `/v1/metered-billing/reconcile` apply the
same pattern to post-execution metered-cost evidence for governed
non-payment-rail tools.
`/v1/reports/economic-receipts` projects one receipt-scoped economic envelope
alongside mutable settlement and metering reconciliation state, while
`/v1/reports/economic-completion-flow` bundles that receipt truth with the
persisted underwriting, credit-facility, and credit-bond surfaces over one
shared bounded query.
`/v1/reports/authorization-context` exports a standards-legible projection of
governed receipts into:

- one or more derived `authorization_details` rows describing the governed
  tool action plus any explicit commerce or metered-billing scope
- a separate `transaction_context` block carrying the signed `intent_id`,
  `intent_hash`, approval token identifiers, runtime-assurance context,
  optional delegated `call_chain` provenance envelope, and one optional
  `identity_assertion` continuity envelope

That projection is always derived from the signed governed receipt metadata.
Trust-control does not accept a second independently editable authorization
document, because that would silently widen authority or billing scope outside
the approval-bound intent hash. If delegated `call_chain` context is present in
that projection, it must preserve the provenance evidence class and may only be
treated as sender-bound truth when backed by observed local lineage, a signed
receipt-lineage statement, or a verified continuation token scoped by the
relevant session anchor.

The report now declares Chio's first normative enterprise-facing profile over
that projection:

- report `schema`: `chio.oauth.authorization-context-report.v1`
- profile `schema`: `chio.oauth.authorization-profile.v1`
- profile `id`: `chio-governed-rar-v1`

This profile is intentionally narrow. Chio claims one RFC-9396-style
authorization-details mapping over governed receipt truth plus a separate
transaction-context block carrying the approval-bound intent hash, approval
evidence, runtime-assurance posture, delegated call-chain context, and one
optional identity assertion continuity object. If a governed receipt cannot be
projected into that profile truthfully, Chio fails closed and does not emit a
partial authorization-context report.

Each authorization-context row now also carries explicit sender-bound
semantics:

- `senderConstraint.subjectKey`
- `senderConstraint.subjectKeySource`
- `senderConstraint.matchedGrantIndex`
- `senderConstraint.proofRequired`
- optional `senderConstraint.proofSchema`
- `senderConstraint.runtimeAssuranceBound`
- `senderConstraint.delegatedCallChainBound`

Chio resolves that sender truth from receipt attribution plus persisted
capability lineage. If the capability snapshot is missing, the grant cannot be
resolved, the subject binding is inconsistent, or a required DPoP proof shape
cannot be represented, the report fails closed instead of degrading silently.
These reports describe bounded runtime truth; they do not transform asserted
delegated call-chain fields into independently verified upstream provenance,
and `senderConstraint.delegatedCallChainBound` is reserved for observed or
verified lineage only.

Chio does not claim OAuth authorization-server product status in this v1
contract. The bounded OAuth authorization profile below is an accepted
planning boundary for the feature-gated authorization edge, not a generally
available product surface, and remains blocked for product use until a
dedicated OAuth AS ADR or equivalent decision note is accepted. When enabled in
local or operator-gated builds, the draft `chio_authorization_profile` includes:

- one request-time contract naming `authorization_details` and
  `chio_transaction_context` as the only supported Chio request parameters and
  access-token claims
- one resource-binding contract requiring the OAuth `resource` parameter to
  match the protected-resource metadata and requiring bearer admission to match
  the same protected resource through `aud`, `resource`, or both
- one artifact-boundary contract stating that access tokens are runtime
  authorization artifacts while approval tokens, Chio capabilities, and review
  evidence remain non-bearer artifacts

In that gated path, Chio only accepts the bounded governed detail family
`chio_governed_tool`, `chio_governed_commerce`, and
`chio_governed_metered_billing`, and at least one governed-tool row must be
present. Malformed transaction context, unsupported detail types, mismatched
resource indicators, stale identity assertions, mismatched verifier bindings,
request-binding mismatches, or ambiguous approval/runtime-assurance/call-chain
fragments fail closed before token issuance.

An access token that the local authorization server issues is an opaque
handle of 32 random bytes. The server keeps the signed claim set and returns
only the handle. The handle is bound to the grant's `cnf`, and the binding is
checked on every lookup. The server stores the handle only as a hash and
compares it in constant time. Where a claim set is signed, it is a JWS under
RFC 9964 JOSE: `kty` `AKP`, `alg` `ML-DSA-87`, and `kid` equal to the signing
key's KeyId ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 4). `TODO(pq-code)`:
confirm the handle encoding and whether a signed claim set is stored at all.

The same gated path sketches one bounded sender-constrained continuation
contract. The request may carry:

- `chio_sender_mtls_thumbprint_sha256`
- `chio_sender_attestation_sha256`

If that gated path approves the request, the resulting sender constraint is
persisted on the authorization code and then projected into access tokens
through `cnf`:

- `cnf["x5t#S256"]`
- `cnf.chioAttestationSha256`

Chio DPoP sender binding is refused on this edge. A request carrying
`chio_sender_dpop_public_key` is refused as `invalid_request`. A token whose
`cnf` carries `chioSenderKey`, and any request presenting a `DPoP` header, is
refused with `urn:chio:error:transport:dpop-sender-proof-unavailable` and is
never admitted as a bearer.

Runtime admission for the gated path then enforces the same bound sender proof
continuity:

- mTLS-bound flows must present a matching
  `x-chio-mtls-thumbprint-sha256` header
- attestation-bound flows must present a matching
  `x-chio-runtime-attestation-sha256` header, and that digest must also match
  `chio_transaction_context.runtimeAssuranceEvidenceSha256`

Attestation alone never authorizes a sender. Chio only accepts the
attestation-bound profile when it is paired with mTLS continuity over the same
request. Missing, stale, replayed, or mismatched sender proof fails
closed as `invalid_request`, `invalid_grant`, or bearer denial depending on
where the mismatch occurs.

When the gated path is configured, the hosted edge may publish the same profile
through OAuth-family discovery documents:

- `/.well-known/oauth-protected-resource/mcp`
- `/.well-known/oauth-authorization-server/{issuer-path}`

Both documents include `chio_authorization_profile`, which mirrors the
canonical profile id/schema, sender-constraint expectations, request-time
parameter names, resource-binding rules, and artifact-boundary expectations.
Discovery is informational only. Chio does not widen trust from discovery
documents alone, and the edge fails closed if protected-resource and
authorization-server metadata disagree about the advertised Chio profile or
authorization-server issuer.

`/v1/reports/authorization-profile-metadata` packages that same profile into a
machine-readable artifact for enterprise review. The report publishes:

- metadata `schema`: `chio.oauth.authorization-metadata.v1`
- canonical Chio profile `id` and `schema`
- the authorization-context report schema
- supported discovery paths
- explicit support boundaries
- example field mappings for authorization details, transaction context, and
  sender constraints
- request-time contract, resource-binding, and runtime-versus-audit artifact
  boundaries

`/v1/reports/authorization-review-pack` packages a reviewer-facing evidence
bundle over the same filter surface as `/v1/reports/authorization-context`.
Each returned record includes:

- the derived `authorization_context` row
- the typed `governed_transaction` metadata block
- the full signed `ChioReceipt`

This pack exists so enterprise IAM reviewers can trace one governed action from
approval-bound intent through standards-legible projection back to canonical
receipt truth without bespoke Chio-specific joins.

Chio also validates assurance-bound and delegated-call-chain projection
integrity fail closed. If a row claims runtime assurance, the projection must
also carry the accepted schema, verifier family, verifier, and evidence
digest. If a row claims delegated call-chain context, the projection must
carry non-empty `chainId`, `parentRequestId`, `originSubject`, and
`delegatorSubject` values, plus a non-empty `parentReceiptId` when present.
Chio does not emit partial or degraded enterprise-profile rows when that
projection cannot be represented truthfully.

`/v1/capabilities/issue` accepts the same typed capability-issuance contract
used by the local CLI path, including optional `runtimeAttestation` evidence.
When trust-control is started with a policy containing
`extensions.runtime_assurance`, issuance resolves the highest satisfied runtime
assurance tier, enforces that tier's scope ceiling, and marks economically
sensitive grants with an explicit minimum runtime-assurance constraint for
later governed execution. `/health` also reports whether this runtime
assurance issuance policy is configured.

When the same policy also defines
`extensions.runtime_assurance.trusted_verifiers`, issuance and governed
execution treat runtime attestation as explicit trusted evidence rather than
opaque metadata. Each trusted-verifier rule binds one `{schema, verifier}`
pairs to an effective runtime-assurance tier plus optional verifier-family,
maximum evidence age, attestation-type, and required-assertion constraints. If
trusted-verifier rules are configured, carried attestation evidence must match
one rule and satisfy its freshness and claim constraints or the request fails
closed. If no
trusted-verifier rules are configured, Chio continues to use the normalized raw
attestation tier after validating evidence time bounds and workload-identity
binding.

When `runtimeAttestation` carries workload identity, Chio currently recognizes
one normalized mapping shape:

- explicit `workloadIdentity { scheme, credentialKind, uri, trustDomain, path }`
- `scheme: spiffe`
- `credentialKind: uri | x509_svid | jwt_svid`

If only the raw `runtimeIdentity` compatibility field is present and it is a valid
SPIFFE URI, Chio derives the same normalized mapping for policy, governed
validation, and receipt metadata. If `runtimeIdentity` is non-SPIFFE, Chio
preserves it as opaque verifier metadata and does not invent a typed identity
projection. If an explicit `workloadIdentity` conflicts with `runtimeIdentity`,
or if a claimed SPIFFE identifier is malformed, issuance and governed
execution fail closed.

The verifier bridges below check signatures made by TEE vendors under
classical algorithms (RSA, `ES384`). These are boundary-register row 5
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 16): Chio does not control them, and
the bridge output is runtime-assurance evidence, never a Chio signature.

Chio's first concrete verifier bridge is Azure Attestation JWT normalization.
That bridge verifies a signed Azure MAA token against operator-supplied or
metadata-resolved RSA signing material, preserves vendor claims under
`claims.azureMaa`, optionally projects one configured
`x-ms-runtime.claims.*` SPIFFE URI through the same workload-identity mapping
rules above, and normalizes the raw verifier output to `attested`. That raw
output can only rebind to `verified` or another effective runtime tier through
explicit `trusted_verifiers` policy.

Chio's second concrete verifier bridge is AWS Nitro attestation document
verification. That bridge verifies an AWS Nitro `COSE_Sign1` document with
`ES384`, validates certificate anchoring against operator-configured trusted
roots, enforces `SHA384` PCR expectations, freshness, optional nonce matching,
and debug-mode denial by default, preserves vendor claims under
`claims.awsNitro`, and likewise normalizes the raw verifier output to
`attested` until later trust policy rebinding says otherwise.

Chio's third concrete verifier bridge is Google Confidential VM JWT
normalization. That bridge verifies a signed Google attestation token against
metadata-resolved `JWKS` material, enforces issuer, audience, hardware-model,
and secure-boot constraints, preserves vendor claims under
`claims.googleAttestation`, and also keeps the raw normalized verifier output
at `attested` until explicit `trusted_verifiers` policy rebinds it higher.

Verifier adapters now also emit a canonical runtime-attestation appraisal
artifact over the same evidence. The appraisal contract separates:

- evidence identity (`schema`, `verifier`, time bounds, evidence digest)
- verifier-family and adapter identity
- normalized assertions Chio is willing to compare across verifier families
- vendor-scoped claims preserved without claiming cross-vendor equivalence
- explicit reason codes and the effective runtime tier carried forward

In the outward-facing artifact shape, those layers are now explicit nested
components:

- `evidence` for raw evidence identity and freshness metadata
- `verifier` for adapter and verifier-family identity
- `claims` for normalized Chio-visible assertions, structured normalized claim
  descriptors, and preserved vendor-scoped claims
- `policy` for verdict, carried-forward effective tier, reason codes, and the
  corresponding structured reason descriptors

Chio's normalized claim vocabulary is now explicit and versioned. The current
portable claim catalog covers:

- `attestation_type`
- `runtime_identity`
- `workload_identity_scheme`
- `workload_identity_uri`
- `module_id`
- `measurement_digest`
- `measurement_registers`
- `hardware_model`
- `secure_boot_state`

Each structured normalized claim carries:

- portable claim `code`
- claim `category`
- claim `confidence`
- claim `freshness`
- claim `provenance`
- normalized `value`

Chio's reason taxonomy is also explicit and versioned. Structured reasons carry:

- reason `code`
- reason `group`
- reason `disposition`
- human-readable `description`

The current shared reason taxonomy includes pass, warn, deny, degrade, and
unknown dispositions over verification, compatibility, freshness,
measurement, debug-posture, and policy groups. Chio preserves the flat
`reasonCodes` array for compatibility, but the structured reason objects are
the portable contract going forward.

Chio also carries one migration inventory over the current concrete bridges. At
this stage that inventory is fixed to Azure MAA, AWS Nitro, Google
Confidential VM, and Chio's signed `enterprise_verifier` family, and it makes
the vendor claim namespace plus normalized key set, normalized claim codes,
and default reason codes explicit for each bridge without claiming generic
cross-vendor standardization.

Chio treats that appraisal contract as the stable adapter boundary. New
verifier families must project into the same appraisal shape instead of
inventing new policy-specific blobs.

Chio now also externalizes one signed appraisal-result contract over that same
artifact boundary. The signed result carries:

- result `schema`: `chio.runtime-attestation.appraisal-result.v1`
- deterministic `resultId`
- `exportedAt`
- exporting `issuer`
- nested `appraisal` artifact
- exporting `exporterPolicyOutcome`
- explicit `subject` provenance over `runtimeIdentity` and optional
  `workloadIdentity`

The signed envelope authenticates the result body with the exporter's signing
key, but that signature does not itself widen local trust. Imported appraisal
results must still pass one explicit local import policy. Chio's import-policy
surface carries:

- trusted `issuer` identifiers
- trusted signer-key fingerprints
- allowed verifier families
- maximum result age
- maximum evidence age
- optional local maximum effective tier
- required portable normalized-claim values

Import evaluation yields one structured local outcome with disposition
`allow`, `attenuate`, or `reject`. Chio rejects fail closed when:

- no explicit local import policy is present
- the signed result fails signature verification
- the result or nested artifact schema is unsupported
- the evidence schema and declared verifier family do not match Chio's bounded
  appraisal bridge inventory
- the result is stale
- the underlying evidence is stale
- the exporter itself rejected the appraisal
- the issuer or signer is not explicitly trusted
- the verifier family is outside local policy
- a required portable claim is missing or mismatched

If the imported result is otherwise acceptable but exceeds the locally allowed
effective runtime-assurance tier, Chio attenuates the tier explicitly instead
of rejecting the result silently or widening local authority.

Chio now locally qualifies that appraisal-result boundary across the shipped
Azure MAA, AWS Nitro, Google Confidential VM, and bounded
`enterprise_verifier` bridges. The qualified negative paths include stale
results, stale evidence, unsupported verifier-family policy, and contradictory
portable claims. Chio does not currently claim one-time consume or
replay-registry semantics for imported results; the current replay defense at
this boundary is explicit signature plus freshness validation.

Chio now also defines one bounded verifier-federation metadata layer over that
same appraisal boundary. The portable artifacts are:

- signed verifier descriptor
  `chio.runtime-attestation.verifier-descriptor.v1`
- signed reference-value set
  `chio.runtime-attestation.reference-values.v1`
- signed trust bundle
  `chio.runtime-attestation.trust-bundle.v1`

The signed verifier descriptor makes verifier identity machine-readable
without collapsing it into local policy. The descriptor carries:

- stable `descriptorId`
- verifier `verifier` identifier
- verifier `verifierFamily`
- concrete Chio adapter `adapter`
- bounded compatible `attestationSchemas`
- canonical `appraisalArtifactSchema`
- canonical `appraisalResultSchema`
- trusted signer-key fingerprints for that verifier
- optional `referenceValuesUri`
- explicit `issuedAt` and `expiresAt`

Signed reference-value sets distribute one verifier-family and one
attestation-schema-specific measurement package without hiding freshness or
replacement state. Each set carries:

- stable `referenceValueId`
- bound `descriptorId`
- verifier `verifierFamily`
- compatible `attestationSchema`
- optional source URI
- explicit issuance and expiry
- lifecycle state `active`, `superseded`, or `revoked`
- explicit `supersededBy` only for superseded sets
- explicit `revokedReason` only for revoked sets
- one non-empty measurement map

The signed trust bundle is the portable distribution artifact. It carries:

- stable `bundleId`
- publishing `publisher`
- explicit integer `version`
- explicit issuance and expiry
- one bounded set of signed verifier descriptors
- one bounded set of signed reference-value sets

Chio fails closed when trust-bundle material is stale, not yet valid, unsigned,
partially signed, internally contradictory, or outside the declared verifier
contract. The fail-closed conditions include:

- duplicate descriptor ids or duplicate reference-value ids
- reference-value sets that point to an unknown descriptor
- verifier-family mismatch between a descriptor and a reference-value set
- attestation-schema mismatch between a descriptor and a reference-value set
- ambiguous active reference values for one `{descriptorId, attestationSchema}`
  slot
- superseded reference-value sets that do not name an existing successor

These bundle artifacts do not themselves widen local trust. They make verifier
identity, signer material, and reference values portable and signed, but
operators must still decide explicitly how or whether those artifacts inform
local trust admission.

When Chio emits governed receipt metadata or underwriting evidence derived from
trusted runtime attestation, it carries the accepted attestation `schema`,
optional `verifierFamily`, resolved effective tier, verifier identifier, and
evidence digest so downstream consumers can audit why a stronger trust posture
was available.

`POST /v1/reports/runtime-attestation-appraisal` is Chio's operator-facing
export surface for that same contract. It returns a signed appraisal report
containing:

- the canonical appraisal document over one carried runtime-attestation input
- one policy-visible outcome describing whether configured trusted-verifier
  rules accepted the evidence and which effective tier Chio resolved
- one immutable signature over the export body so operators and downstream
  reviewers can exchange the artifact without re-querying the live verifier

That report is intentionally narrower than a generic attestation-results or
EAT federation protocol. Chio claims one canonical appraisal contract plus
concrete Azure, AWS Nitro, and Google Confidential VM bridges, not universal
cross-vendor attestation interoperability.

`/v1/reports/behavioral-feed` is the insurer/risk export surface. It returns a
signed behavioral-feed document with:

- explicit filter scope (`capability_id`, `agent_subject`, tool filters,
  time window, receipt-detail limit)
- privacy/export boundary metadata derived from the canonical evidence-export
  contract
- separate decision, governed-action, settlement, and metered-billing
  reconciliation summaries
- optional subject reputation summary when the feed is scoped to one agent
- per-receipt detail rows carrying signed decision and governed metadata plus
  separate mutable metered-reconciliation state when applicable

The behavioral feed is a truthful evidence export, not an underwriting model.
It reuses canonical receipt, settlement, reputation, and shared-evidence state
instead of inventing a second telemetry pipeline.

`/v1/reports/underwriting-input` is the signed underwriting policy-input
surface. It reuses the same canonical receipt, reputation, certification,
runtime-assurance, settlement, metered-billing, and shared-evidence substrate
to emit:

- one explicit underwriting-query scope with required anchor filters and a
  bounded receipt-reference limit
- a stable `chio.underwriting.taxonomy.v1` vocabulary of risk classes and
  reason codes
- one canonical evidence snapshot covering receipt summaries plus optional
  reputation, certification, and runtime-assurance summaries
- derived risk signals that reference existing Chio evidence identifiers rather
  than inventing a second mutable telemetry stream

This underwriting-input artifact is a signed input contract, not yet a final
underwriting decision. It exists so later underwriting phases can evaluate one
typed, auditable evidence package instead of ad hoc partner JSON.

`/v1/reports/underwriting-decision` is the deterministic operator-facing
runtime underwriting surface. It evaluates the canonical underwriting-input
snapshot against Chio's default decision policy and returns:

- one bounded outcome in the vocabulary `approve`, `reduce_ceiling`,
  `step_up`, or `deny`
- one explicit decision-policy snapshot with receipt-history, reputation, and
  runtime-assurance thresholds
- explanation findings carrying normalized reason codes, optional originating
  underwriting-signal reasons, concrete receipt or reconciliation evidence
  references, and operator-remediation hints
- a suggested ceiling factor only when the bounded outcome is
  `reduce_ceiling`

This underwriting-decision report is intentionally separate from signed
receipts and from the signed underwriting-input snapshot. It is a deterministic
evaluation surface over canonical evidence, not the durable signed artifact
that operators later persist.

`POST /v1/underwriting/decisions/issue` signs and persists that durable
underwriting artifact. The signed decision envelope carries:

- one immutable decision artifact over the underwriting evaluation snapshot
- one explicit lifecycle and review state at issuance time
- one budget recommendation in the bounded vocabulary
  `preserve`/`reduce`/`hold`/`deny`
- one premium state in the bounded vocabulary
  `quoted`/`withheld`/`not_applicable`, plus basis points and a quoted amount
  when Chio can truthfully price exposure; mixed-currency governed exposure
  withholds the amount quote rather than comparing raw units across currencies
- one optional `supersedesDecisionId` reference that links a replacement
  decision without rewriting the original signed record

`GET /v1/reports/underwriting-decisions` lists persisted signed decisions plus
their current lifecycle projection and latest appeal status. The list/report
surface does not mutate or re-sign prior decisions: the original signed
artifact remains immutable, while the store projects current lifecycle state
such as `active` or `superseded`. Premium totals are partitioned by currency
in the report summary; the compatibility single total is populated only when the
matching quoted premiums share one currency.

`POST /v1/underwriting/appeals` and
`POST /v1/underwriting/appeals/resolve` manage explicit appeal records over
persisted underwriting decisions. Appeals may link to a replacement decision
only when the appeal is accepted, and they do not rewrite canonical execution
receipts or prior signed underwriting artifacts.

`POST /v1/reports/underwriting-simulation` is the non-mutating operator
simulation surface. It evaluates one operator-supplied underwriting policy
against the same canonical evidence snapshot used by the default runtime
evaluator and returns:

- the canonical underwriting-input evidence package used for the comparison
- the default Chio decision evaluation for that evidence
- the simulated decision evaluation for the supplied policy
- one explicit delta showing whether the outcome or risk class changed and
  which normalized reason labels were added or removed

The simulation surface does not persist or supersede any underwriting
decision. It exists so operators can inspect policy changes before or after
deployment without mutating signed decision artifacts.

`GET /v1/reports/exposure-ledger` is Chio's signed economic-position surface
over the same governed receipt, settlement, metered-billing, and persisted
underwriting-decision truth. It returns:

- one bounded query with required anchor filters and capped receipt/decision
  limits
- per-receipt position rows carrying governed ceiling, reserve, settlement,
  provisional-loss, and evidence-reference detail
- persisted underwriting decision rows so premium and supersession truth can
  be reviewed alongside receipt-side exposure
- per-currency aggregate positions covering governed maximum exposure,
  reserved, settled, pending, failed, provisional-loss, recovered, quoted
  premium, and active quoted-premium totals
- one explicit support-boundary block describing what Chio does and does not
  claim about the projected ledger

This ledger is intentionally narrower than a full claims or recovery system.
Chio does not currently claim cross-currency netting, claim-adjudication
closure, or finalized recovery lifecycle semantics in the signed export.
Mixed or contradictory row truth fails closed: if Chio cannot represent one
receipt row truthfully inside one currency position, it rejects the report
instead of fabricating a blended exposure row.

`GET /v1/reports/economic-completion-flow` is Chio's deterministic operator
bundle for reviewing one canonical `metering -> underwriting -> credit ->
settlement` path over persisted local artifacts. It returns:

- one normalized bounded query over receipt-side economic activity and
  decision-side underwriting or credit state
- one receipt-scoped economic projection report carrying signed economic
  authorization truth plus mutable settlement and metering reconciliation
- persisted underwriting decisions, credit facilities, and credit bonds over
  that same filter surface
- one summary that surfaces the latest underwriting, facility, and bond stage
  Chio can name truthfully without rewriting any underlying signed artifact

This bundle is intentionally narrower than finalized settlement provenance.
It shows one deterministic local completion view over persisted artifacts, but
it does not yet claim that every settlement row is bound to exactly one
completion-flow row. That stricter provenance claim remains downstream work.

`GET /v1/reports/credit-scorecard` is Chio's signed, subject-scoped credit
posture surface built from that same exposure ledger plus the canonical local
reputation inspection. It returns:

- one bounded subject-scoped query over exposure and persisted underwriting
  decision history
- one explicit weighted dimension model covering reputation support, settlement
  discipline, loss pressure, and exposure stewardship
- one bounded overall score, confidence level, and score band
- one explicit probation block carrying the receipt/day thresholds that kept
  the score in probationary posture
- one typed anomaly list with concrete evidence references back to receipts,
  settlement rows, underwriting-decision coverage, or reputation inspection

This scorecard is intentionally narrower than capital-allocation or facility
policy on its own. Missing subject scope or missing matching exposure fails
closed. Sparse history can still produce a scorecard, but only as explicit
low-confidence probationary posture rather than a confident facility-ready
decision.

`POST /v1/reputation/portable/summaries/issue`,
`POST /v1/reputation/portable/events/issue`, and
`POST /v1/reputation/portable/evaluate` are Chio's portable market-discipline
exchange surfaces. They sign one portable reputation-summary artifact and one
portable negative-event artifact over explicit issuer, subject, evidence, and
issuance or freshness state, then evaluate imported artifacts only through one
local weighting profile. Evaluation requires subject agreement, unique issuers,
allowed issuers, bounded freshness, non-contradictory summary or event timing,
and explicit attenuation or penalty settings. Unsupported, stale, future-dated,
duplicate, blocked, or contradictory inputs fail closed. This is portable
evidence, not a universal trust oracle, global trust score, or automatic
runtime-admission path.

Chio now also defines one bounded shared-clearing lane over those imported
artifacts through `chio.federation-reputation-clearing.v1`. That clearing
contract references one local weighting policy, one federated admission
policy, one bounded operator set, and one explicit anti-sybil policy. Accepted
positive reputation inputs must come from independent issuers, per-issuer input
count is capped, and blocking negative events require corroboration when the
policy says so. Shared clearing is still operator-local evaluation truth, not a
universal oracle or automatic runtime admission.

Chio runtime admission may consume pheromone concentration as evidence only
when a verifier-owned runtime policy explicitly enables it. The runtime policy,
peer weights, runtime trust input, and trusted verifier keys are local verifier
inputs. Request JSON may reference stable ids and hashes, but it cannot carry
trust roots or widen admission. Observe-only pheromone reports remain receipt
metadata and cannot change the verdict. Enforced policy can allow, deny, or
escalate before tool dispatch, but it does not issue leases, create governance
receipts, mutate trust, settle payments, or perform peer discovery.

Chio runtime proof-parity reports bind local admission output to structured
step evidence before claiming proof regeneration success. A runtime workflow
run report records per-step admission report hashes, tool receipt ids and
hashes, output hashes, bilateral DSSE hashes, workflow step hashes,
consistency anchors, destructive flags, and lease or governance ids where
present. Runtime proof regeneration now also emits a runtime evidence manifest,
a proof-regeneration input artifact, package-valid signed `ChioReceipt`
artifacts, strict Chio DSSE envelopes, a signed `WorkflowReceipt v2`,
`chio.attest.proof-package.v1`, verifier trust and context inputs, and the
verification report produced by the existing verification implementation. A
regeneration report may set `accepted=true` only when verification accepts the
regenerated package and the report binds proof package, verification report, and workflow
receipt hashes. `runtime_proof_semantic_regeneration_pending` is a rejected
gate state, not a successful runtime proof claim.

Chio production local runtime orchestration wraps the same runtime admission
and proof-regeneration evidence in verifier-owned local operating contracts.
An orchestration profile and run contract bind the local kernel id, verifier id,
expected workflow steps, admission ids, durable store id, evidence sink id, and
proof-regeneration requirement. The local orchestration store records runtime
bundles, consumed destructive leases, runtime trust floors, run states, step
states, and evidence artifact hashes. Operator status reports expose store
health, run counts, consumed leases, trust-floor heads, latest failure code,
evidence sink health, and ready/degraded state without widening admission
authority. Drift reports compare repeated verifier-accepted local proof outputs
by manifest closure, proof-regeneration reports, source records, verifier
report hashes, and stable semantic fields. Drift is operator evidence only; it
does not mutate policy, trust, leases, governance, settlement, pheromone state,
or provider routing.

Chio runtime operations hardening supervises local orchestration runs
without changing admission authority. A supervisor profile controls local run
lease TTLs, stale-run windows, evidence health requirements, static provider
binding checks, and dry-run retention posture. Scheduler tick reports claim
bounded pending runs with owner ids and fencing tokens; stale tokens cannot
write run state after takeover. Evidence sink health reports rehash required
artifacts and probe write plus atomic rename readiness. Recovery drills classify
missing, resumable, terminal, destructive-replay-blocked, and operator-action
required states as local evidence only. Provider health is limited to static
operator-owned bindings and must not discover, substitute, or widen providers.
Retention plans are dry-run classifications only; they do not delete, move,
compact, upload, or mutate runtime evidence.

Chio treaty-bound provenance adds the first bounded cross-kernel admission
evidence lane. Governance ladder manifests declare action class mode,
destructive posture, consistency model, co-sign requirement, and required
evidence for one kernel. A treaty scope pins the participating kernels and the
exact ladder manifest hashes supplied by verifier-owned inputs. The ladder
intersection chooses the strict shared mode and fails closed on stale manifest
material, missing participants, unknown action classes, destructive downgrade,
or consistency mismatch. Cross-boundary admission reports are local evidence
only and must be denied when required treaty evidence is missing. Continuation
and receipt-lineage statements keep `verified`, `observed`, `asserted`,
`unverifiable`, and `rejected` evidence classes distinct. Buyer attestation
packets may bind budget references, but they do not claim settlement. A buyer
packet is accepted only when the packet hashes match verified lineage and the
lineage remains verified rather than asserted.

For the draft buyer presentation, require complete signed records in
`toolReceipts`. Each eligible receipt binds the subject KeyId from the
verified capability in both the signature and the receipt id. Verify
the exact workflow and grant, recompute every id, then compare the full
ordered list with the required set and the signed `receiptPresentation`.
Reject duplicates, omissions, extra records, reordering, mixed subjects
and subjectless receipts. Independently verify the Subject proof over
the list, common subject, audience and verifier nonce. Require a short
verifier-controlled validity window and atomic, durable consumption of
the still-valid challenge before success. Never derive the subject from
a caller label or a capability identifier. See CHIO-PQ-1 section 9.19.

Treaty execution authority uses `chio.treaty-epoch.v1`, signed through
`SignedExportEnvelope<TreatyEpochRecordV1>`. The scope's
`revocationEpochSha256` commits the canonical epoch body, excluding the
envelope and the scope itself. An operator provisions an immutable signer pin
for each verifier and treaty; peer input cannot choose or replace that pin.
Signed updates append history and advance the current head with an exact
predecessor and sequence compare-and-swap.
Participants and `trustBundleSha256` are fixed for a treaty id. An update
whose participants or trust bundle digest differ from its authenticated
predecessor is refused with `treaty_epoch_binding_mismatch`; rotating either
requires a new treaty id.
A revoked or withdrawn treaty epoch is reactivated only by a higher-sequence
update signed under the same pin, and participants and the trust bundle stay
fixed through every status change. An update whose `issuedAtUnixMs` is below
its predecessor's is refused with `treaty_epoch_update_conflict`.

Fresh admission compares the authenticated active epoch, retains authorization
for the exact operation claim, plan, request binding and phase, and applies any
trust-floor update in one runtime-source transaction. The epoch check is
required when no floor update exists. The earlier destination claim remains a
separate fenced transaction and is released on refusal. Historical replay
verifies its retained signed epoch and authorization without requiring that
epoch to remain current. A nonce-preflight authorization never substitutes for
a fresh dispatch authorization after revocation.

| Treaty epoch v1 bound | Limit |
| --- | ---: |
| `MAX_TREATY_EPOCH_BYTES`, original and canonical signed input | 1,048,576 bytes |
| `MAX_TREATY_EPOCH_PARTICIPANTS`, aligned participant tuples | 64 |
| `MAX_TREATY_EPOCH_INTEGER`, sequence and timestamps | 9,007,199,254,740,991 |
| `MAX_TREATY_EPOCH_AUTHORITIES`, pins and current heads | 128 each |
| `MAX_TREATY_EPOCH_RECORDS`, retained signed epochs | 4,096 |
| `MAX_TREATY_EPOCH_AUTHORIZATIONS`, retained operation authorizations | 65,536 |

Byte and table-count bounds are checked before decoding. Excess capacity,
malformed storage, missing authority, stale epochs, revoked or withdrawn
status, and conflicting retained authorization fail closed. Physical source
qualification rejects copied or replaced databases. These checks do not detect
an in-place restore of an older valid database image preserving physical
identity; an external monotonic witness is a separate requirement.

Chio treaty-to-buyer review adds a local buyer-facing loop over the
treaty-bound evidence. A buyer review package binds the buyer packet, admission
report, continuation, lineage bundle, bilateral invocation, workflow receipt,
proof package, verifier report, and runtime run report by artifact role,
relative path, byte count, and SHA-256. Verification hydrates those artifacts
before accepting the package, rejects asserted lineage as verified evidence,
and records structured checks explaining the accepted or rejected state. The
review loop is local evidence only: budget references remain non-settlement
references, hidden predicates remain unsupported, and package-carried material
does not become a trust root.

Chio live treaty-to-buyer closure is the assurance gate that upgrades those
local artifacts from fixture-shaped evidence to bounded runtime evidence. The
closure requires verifier-owned treaty runtime state, pre-dispatch denial in
the kernel, strict Chio DSSE with treaty binding references over real
request, outcome, and receipt hashes, bounded lineage graph closure, and proof
regeneration accepted by the existing proof verification implementation. Hash-only
self-attestation, copied static proof packages, compatibility-only bilateral
predicates, and package-carried trust roots do not satisfy closure. The
boundary remains local evidence only and does not add dynamic trust, settlement
finality, hidden predicates, new transports, or pheromone-driven authority
decisions.

`POST /v1/registry/market/fees/issue`,
`POST /v1/registry/market/penalties/issue`, and
`POST /v1/registry/market/penalties/evaluate` are Chio's bounded open-market
economics surfaces. They sign one fee-schedule artifact over explicit
namespace, actor-kind, operator-id, and admission-class scope plus publication,
dispute, and market-participation fees and bond requirements, then sign one
market-penalty artifact over matched listing, trust-activation, governance
charter, sanction or appeal case, abuse class, bond class, and penalty amount.
Evaluation requires signature-valid listing, fee-schedule, governance, and
penalty artifacts; fail-closed freshness for fee schedules and governance
authority; explicit scope matching against the current publisher, actor kind,
and admission class; matching bond requirement and slashability; currency-safe
penalty sizing; and valid prior-penalty linkage for reversal. This is explicit
bounded market discipline, not permissionless slashing, global penalties, or
ambient trust admission. Under adversarial multi-operator conditions, invalid
mirrored listing signatures remain visible but untrusted, divergent replica
freshness yields non-admission rather than silent preference, and governance or
market-penalty evaluation rejects trust activations not issued by the
governing local operator.

`GET /v1/reports/facility-policy` evaluates that scorecard plus runtime
assurance and optional tool-server certification posture into one bounded
capital-allocation report. `POST /v1/facilities/issue` signs and persists that
same report as a facility artifact, and `GET /v1/reports/facilities` projects
current lifecycle state over persisted facility rows. These surfaces make the
following operator claims explicit:

- Chio can grant one bounded single-currency credit limit with utilization,
  reserve, concentration, and TTL terms when score, assurance, and
  certification posture are sufficient
- Chio can deny allocation explicitly when runtime assurance or required
  certification evidence is missing
- Chio can force manual review when the book is mixed-currency or still carries
  settlement-risk posture that Chio will not auto-net or auto-price away
- Chio can also force manual review when runtime-assurance evidence spans
  multiple verifier families, because Chio will not auto-allocate capital from
  heterogeneous assurance provenance alone
- supersession and expiry change operator-visible lifecycle state without
  rewriting the previously signed facility artifact

This is still a bounded policy surface, not a live capital market. Chio does
not lock collateral, execute bonds, slash reserves, clear external capital, or
claim autonomous insurer-rate setting from this phase alone.

`GET /v1/reports/credit-backtest` is Chio's replay and qualification surface for
that same credit layer. It evaluates one subject-scoped historical window set
over signed exposure, scorecard, and facility-policy logic and returns:

- one bounded set of replay windows with stable `since`/`until` timestamps
- one explicit drift vocabulary covering score-band shifts, facility
  disposition changes, stale evidence, over-utilization, missing runtime
  assurance, missing active certification, pending backlog, failed backlog,
  and mixed-currency books
- one aggregate summary of drift, denial, manual-review, and stale-evidence
  counts suitable for qualification reports and milestone audits

Backtests are intentionally deterministic and fail closed on missing subject
scope or invalid window ranges. They replay Chio's current bounded policy over
historical evidence; they do not invent a second mutable actuarial store.

`GET /v1/reports/provider-risk-package` is Chio's signed provider-facing capital
review package. It returns:

- one signed exposure ledger and one signed credit scorecard over the same
  scoped evidence set
- one current facility-policy evaluation plus the latest persisted facility
  snapshot when one exists
- one runtime-assurance and certification posture summary for the scoped book
- one recent-loss history derived from the newest matching failed or still
  action-required settlement rows rather than from an arbitrary paged exposure
  slice
- one provider-facing evidence reference set suitable for external capital
  review without re-querying live operator state

This package is still a bounded review artifact rather than a live financing
contract. Chio can now package honest credit posture for external capital review,
but it still does not bind external capital, execute reserves, or run a
liability market from the current automation profile alone.

`chio.risk.comptroller-report.v1` is the launch risk control projection. It is
a signed verifier-facing artifact over one transaction passport, commerce order,
subject, facility state, coverage binding, reserve ledger, sanction bridge,
appeal state, capital instruction set, reconciliation summary, actuarial
backtest, and bounded insurance copy statement. The report folds the launch
facility-state, coverage, reserve, sanction, appeal, capital, and actuarial
sub-reports into one artifact for the first release; verifiers must treat those
folded sections as required contract fields, not optional prose. Verification
fails closed unless the report is `verified`, has risk state `reconciled`,
binds the same passport id, order id, subject, currency, reserve, coverage,
payout, settlement, and policy ids across all folded sections, carries
`claim.risk.comptroller_report_bound`, and passes deterministic replay of the
facility lifecycle from `evidence_cold` to the declared current state.

The comptroller report is not an autonomous insurer or capital-market claim.
It only proves that Chio reconciled the signed risk evidence supplied to the
proof. The verifier rejects zero or over-consumed reserves, reserve currency
drift, missing coverage, coverage outside the order or subject, unsupported
facility states, duplicate reserve consumption, market slash without an
explicit sanction and reserve bridge, open appeals that block payout, payout
instructions that were already externally observed, invalid actuarial windows,
failed backtests, and insurance copy whose maximum coverage exceeds the
actuarial support. Standalone schema names such as facility-state report,
claim-case file, sanction-reserve ledger, capital adequacy report, and
actuarial-backtest report are future split points unless and until they are
registered as signed artifacts; launch verifiers consume their semantics
through `chio.risk.comptroller-report.v1`.

`GET /v1/reports/capital-book` is Chio's signed live source-of-funds ledger for
that same bounded credit layer. It returns:

- one subject-scoped capital-book summary over receipts, facilities, bonds, and
  loss-lifecycle state
- one attributable facility-commitment source plus one reserve-book source when
  the scoped book can be represented honestly
- one event stream over committed, held, drawn, disbursed, released, repaid,
  and impaired capital state linked back to facility, bond, loss-lifecycle, and
  receipt evidence
- one explicit support boundary that says Chio is authoritative about the source
  attribution it emits but still does not auto-net across currencies or execute
  external custody movement

This surface is intentionally conservative. It fails closed when a subject
scope is missing, receipt counterparty attribution is missing or contradictory,
the selected book spans multiple currencies, more than one live facility or
bond would need to be blended into one source-of-funds story, or no active
granted facility exists to explain committed capital.

`POST /v1/capital/instructions/issue` is Chio's custody-neutral reserve and
escrow instruction surface over that same capital book. It signs one explicit
instruction artifact carrying:

- one subject-scoped capital-book query and one resolved live source
- one typed action `lock_reserve`, `hold_reserve`, `release_reserve`,
  `transfer_funds`, or `cancel_instruction`
- for `transfer_funds`, one governed receipt id plus one derived
  completion-flow row id so downstream settlement stays bound to exactly one
  receipt-scoped economic flow
- one explicit authority chain with role, principal, approval time, and
  expiry for each approving or executing actor; every step carries a signed
  proof that the issuer verifies under a key in its configured capital
  authority trust set, and the step principal must equal that trusted key
- one explicit execution window plus one custody-neutral rail descriptor
- one separate intended-state versus reconciled-state projection so Chio never
  claims external execution from intent alone
- one bounded evidence set tying the instruction back to facility, bond, and
  capital-book event provenance

This surface is also intentionally conservative. It fails closed when:

- the issuer has no capital authority trust set configured (`409 Conflict`)
- any authority step is signed by a key outside the configured capital
  authority trust set (`403 Forbidden`) or its proof does not verify under the
  matched trusted key (`400 Bad Request`)
- the requested action does not match the selected live source kind
- the execution window is already expired or internally contradictory
- any authority step is stale, malformed, or expires before the execution
  window closes
- the authority chain does not include both source-owner approval and the
  named custody-provider execution step
- the intended amount is zero, overstates the available live source amount, or
  mixes currency with the selected capital source
- a `transfer_funds` instruction omits `governedReceiptId`, omits its derived
  completion-flow row id, resolves to zero or multiple disburse events on the
  selected source, or asks for an amount that does not match that one disburse
  event exactly
- observed external execution falls outside the execution window or does not
  match the intended amount exactly

Chio signs the instruction contract it emits. By itself, this endpoint remains a
custody-neutral intent surface and does not prove external execution. Under
the shipped official web3 stack, a separate
`chio.web3-settlement-dispatch.v1` artifact may bind that instruction to one
escrow and bond-vault lane, but observed settlement still must reconcile
through explicit proof artifacts.

`POST /v1/capital/allocations/issue` is Chio's simulation-first live
capital-allocation surface for governed actions over that same capital book. It
signs one explicit allocation-decision artifact carrying:

- one subject-scoped capital-book query plus one selected governed receipt
- one resolved facility-commitment source, one optional reserve-book source,
  and one typed allocation outcome `allocate`, `queue`, `manual_review`, or
  `deny`
- one explicit authority chain, execution window, and custody-neutral rail
  descriptor for the eventual capital movement
- one current outstanding, reserve, utilization, and concentration view tied
  back to active facility terms when a live facility already exists
- one bounded instruction-draft set describing the transfer and reserve actions
  Chio would take if the allocation can proceed

This surface is intentionally conservative too. It fails closed when:

- the scoped query does not resolve exactly one approved actionable governed
  receipt or the caller omits `receiptId` while multiple such receipts exist
- the selected receipt lacks governed `max_amount` truth or contradicts the
  scoped subject/currency posture
- the authority chain is stale, the custody step is missing, or the shared
  execution envelope is internally contradictory
- the issuer has no capital authority trust set configured, or any authority
  step is not signed by a key in that set
- no active live source-of-funds state can explain the requested governed
  action honestly
- reserve backing would need to be created implicitly rather than tied to one
  explicit reserve book
- concentration or utilization posture prevents immediate allocation, in which
  case Chio emits an explicit `deny` or `queue` decision instead of inferring
  execution

Chio signs the allocation decision it emits, but the allocation artifact itself
is not proof of external execution. Under the shipped official web3 stack,
execution remains a separate dispatch-plus-settlement-receipt artifact family,
so allocation stays the deterministic operator and counterparty contract for
what Chio would allocate and why.

This is Chio's current live-capital boundary. Chio now proves explicit
source-of-funds state, custody-neutral instruction contracts, simulation-first
governed allocation, and one bounded official web3 execution surface over
canonical economic evidence while keeping regulated-role assumptions explicit
instead of ambient.

The shipped official web3 execution surface is artifact-driven rather than
permissionless. It consists of `chio.web3-trust-profile.v1`,
`chio.web3-contract-package.v1`, `chio.web3-chain-configuration.v1`,
`chio.anchor-inclusion-proof.v1`,
`chio.oracle-conversion-evidence.v1`,
`chio.web3-settlement-dispatch.v1`,
`chio.web3-settlement-execution-receipt.v1`, and
`chio.web3-qualification-matrix.v1`. Those artifacts bind one official
Base-first escrow and bond-vault lane back to Chio receipts, checkpoints, and
capital state without mutating prior signed truth or hiding custody
assumptions. That surface is now backed locally by one packaged Solidity
contract family in `contracts/`, one artifact-derived Rust Alloy bindings
target in `crates/economy/chio-web3-bindings/`, and one bounded local-devnet
qualification run. No contract in that package has an upgrade proxy or an
operator table. The identity registry is deleted and not replaced. The root
registry is replaced by the permissionless `ChioAnchorRegistry`, which records
when a checkpoint root was first seen and gives it no authority
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 15.6). `TODO(pq-code)`: specified, not
built, card c7.

The shipped bounded `chio-link` oracle-runtime surface is explicit rather than
ambient. It consists of one `chio-link` runtime profile plus a pinned operator
configuration artifact, one runtime-report schema instance,
one receipt-boundary policy note, and one qualification matrix. That surface
binds cross-currency budget enforcement to pinned Chainlink or Pyth inputs,
trusted Base and standby Arbitrum chain inventory, sequencer downtime and
recovery gating, explicit operator pause or disable controls, and
conservative conversion margins recorded back into receipt financial metadata.
`chio_link_runtime_v1` is the only supported runtime FX authority model on this
surface; backend labels such as Chainlink or Pyth remain subordinate source
details inside that authority envelope. It is backed locally by
`crates/economy/chio-link/`, kernel integration in `crates/kernel/chio-kernel/`, and
deterministic qualification coverage rather than live external infrastructure.
The auxiliary `ChioPriceResolver` contract is a contract-side reference reader,
not a replacement authority for kernel charging or settlement receipts. This
surface is not a universal oracle network, automatic cross-chain execution
lane, or justification to widen spend beyond configured pair, chain, and
freshness policy.

The shipped bounded `chio-settle` runtime surface is also explicit rather than
ambient. It consists of one `chio-settle` runtime profile, one representative
finality-report artifact, one qualification matrix, and one operator
runbook. That surface
binds approved capital instructions to explicit ERC-20 approval, escrow
create/release/refund, and bond-vault lifecycle calls; projects chain state
back into canonical `chio.web3-settlement-execution-receipt.v1` artifacts with
tiered confirmation and dispute-window policy; preserves reserve requirement
metadata from signed bond artifacts while only locking collateral on-chain in
the bond vault. Each bond settles once, with one signed settlement carrying
the whole slash distribution. Settling moves no tokens; each payee collects
by a separate claim call. Pause blocks creation only. Creation consults no
operator registry. `TODO(pq-code)`: specified, not built, card c3. Escrow and
bond release is authorised on chain by an LM-OTS
signature from a single-use key bound off chain by an ML-DSA-87-signed offer
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 15); `ecrecover`, EIP-712 release
signing and `permit` are not used. The secp256k1 account that submits a
transaction is boundary-register row 1. It is backed locally by `crates/economy/chio-settle/`, the shared
official contracts in `contracts/`, and one runtime-devnet qualification lane.
Those lanes are only claimed when Chio also has local durable receipt storage,
kernel-signed checkpoints, and evidence exports that keep checkpoint signer
truth bound to the receipt signer key ids.
It is not permissionless settlement routing, automatic dispute adjudication,
cross-chain fund movement, gas sponsorship, or a claim that Chio itself is the
custodian or regulated insurer.

The shipped public-settlement proof surface is likewise explicit rather than
ambient. It consists of two artifacts defined in
`crates/economy/chio-web3/src/settlement_proof.rs`.
`chio.web3-settlement-proof-bundle.v1` binds one transaction passport and
commerce order to a validated
`chio.web3-settlement-execution-receipt.v1`, an order binding, a chain
snapshot (escrow state plus optional bond, block, and beneficiary
identity-binding snapshots), optional public-witness and dispute snapshots,
optional trust-market references, required and observed confirmation counts,
a dispute posture, and an optional detached ML-DSA-87 bundle signature over
the signing wrapper under `chio.web3-settlement-proof-bundle.v1`. `chio.public-settlement-verifier-report.v1` is the typed verdict
that `verify_public_settlement_proof` emits over such a bundle: it carries
the recomputed settlement state, chain, public-witness, finality, and
dispute context, optional trust-market context, and the explicit
`claim.public_settlement.*` verified-claim list. Verification requires an
independent chain head: finality MUST be checked against a chain
observation that does not come from the bundle itself, and a missing
independent head rejects the bundle. Verifier surfaces accept that head
either as pinned JSON (`CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON`,
which takes precedence) or through the bounded independent-chain recheck
lane: when `CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL` is set, the
`chio proof` verifier and the Proof Room upload verifier fetch
`eth_blockNumber` plus the observed block header via `eth_getBlockByNumber`
over the section 8.4 egress contract and require chain-id,
observed-block-number, and block-hash agreement with the bundle, an
independent head at or beyond the observed block, and independent
confirmations at or above the bundle's required threshold that are not
exceeded by the bundle's observed confirmations. A missing, mismatched, or
under-confirmed independent head rejects the bundle fail-closed; the
recheck lane never widens acceptance beyond the pinned verifier trust
policy (trusted signer keys, allowed chain ids, mainnet blocking, and
minimum-confirmation floors).

The shipped bounded web3-operations surface is explicitly scoped.
It consists of one `CHIO_WEB3_OPERATIONS_PROFILE.md`, one anchor runtime-report
example, one settlement runtime-report example, one operations qualification
matrix, one deployment-promotion policy, one focused readiness audit, and one
reviewer-facing external qualification matrix plus partner-proof package. That
surface binds operator visibility to explicit indexer lag, drift, replay,
finality, and emergency-mode semantics, and it keeps local qualification,
operator-reviewed templates, and external publication holds separate instead
of implying that a green local devnet run already means live deployment. The
hosted release bundle under `target/release-qualification/web3-runtime/`
remains the publication-facing evidence family; local evidence alone is not a
public-release claim.

The shipped bounded autonomous insurance-automation surface is also
artifact-driven rather than ambient. It consists of
`chio.autonomous-pricing-input.v1`,
`chio.autonomous-pricing-authority-envelope.v1`,
`chio.autonomous-pricing-decision.v1`,
`chio.capital-pool-optimization.v1`,
`chio.capital-pool-simulation-report.v1`,
`chio.autonomous-execution-decision.v1`,
`chio.autonomous-rollback-plan.v1`,
`chio.autonomous-comparison-report.v1`,
`chio.autonomous-drift-report.v1`, and
`chio.autonomous-qualification-matrix.v1`. Those artifacts bind one bounded
autonomous pricing lane back to underwriting, credit, capital, liability, and
official-web3 truth while keeping execution subordinate to explicit control
envelopes, rollback plans, human interrupt contacts, and operator-visible
comparison evidence.

`GET /v1/reports/bond-policy` evaluates canonical exposure plus the latest
active granted facility into one reserve-state report. `POST /v1/bonds/issue`
signs and persists that same report as a bond artifact, and
`GET /v1/reports/bonds` projects current lifecycle state over persisted bond
rows. These surfaces make the following operator claims explicit:

- Chio can express reserve posture as one typed `lock`, `hold`, `release`, or
  `impair` decision over canonical exposure and the latest active facility
- bond artifacts preserve collateral amount, reserve requirement, outstanding
  exposure, coverage ratio, and capital-source provenance back to the active
  facility terms
- mixed-currency reserve accounting fails closed with `409 Conflict` instead
  of auto-netting or inventing blended collateral state
- supersession changes operator-visible lifecycle state without rewriting the
  previously signed bond artifact

This is now reserve-backed runtime autonomy gating with an intentionally
bounded execution scope. Chio can require an explicit autonomy context plus an
active signed delegation bond before delegated or autonomous governed
execution proceeds, and it fails closed when bond lifecycle, support boundary,
reserve disposition, call-chain, or runtime-assurance prerequisites are
missing. Chio still does not slash reserves, execute external escrow, or claim
complete loss or recovery lifecycle semantics from phases `85` and `86`
alone.

`GET /v1/reports/bond-loss-policy` now evaluates one explicit bond-loss
lifecycle step over the persisted bond plus canonical recent-loss evidence.
`POST /v1/bond-losses/issue` signs and persists that same evaluation as an
immutable lifecycle artifact, and `GET /v1/reports/bond-losses` projects the
current event stream for operator review. These surfaces make the following
claims explicit:

- Chio records delinquency, recovery, reserve-release, reserve-slash, and
  write-off as
  separate immutable signed artifacts instead of mutating bond, facility, or
  receipt rows in place
- delinquency booking is derived from the newest matching failed-loss evidence
  rather than from a truncated exposure page
- recovery and write-off amounts are bounded by previously recorded
  outstanding delinquency, with currency mismatches failing closed
- reserve release and reserve slash are executable reserve-control artifacts
  with explicit `authorityChain`, `executionWindow`, custody-rail, optional
  `observedExecution`, reconciliation-state, and appeal-window semantics
- reserve release requires both cleared delinquency and no unbooked remaining
  outstanding exposure, while reserve slash requires outstanding delinquency
  plus available reserve backing
- stale authority, missing execution metadata, contradictory observed movement,
  and invalid appeal windows fail closed during reserve-control issuance
- reserve-control issuance requires a configured capital authority trust set
  and verifies every authority step under a key in that set

This is still bounded lifecycle accounting rather than a claims network or
live escrow engine. Phases `87`, `113`, `115`, and `116` now make bond-backed
loss and recovery state auditable and add a bounded claims-payment plus
settlement lane through explicit payout instructions, payout receipts,
settlement instructions, and settlement receipts, but Chio still does not
execute insurer placement or open-ended cross-organization recovery clearing
from reserve-control state alone.

### 9.1 Launch And Standards Boundary

The current launch and standards-facing Chio profile is intentionally bounded to
shipping evidence plus deterministic operator-visible runtime evaluation:

- signed receipts, checkpoints, and evidence-export primitives
- Chio portable-trust and certification surfaces
- signed behavioral-feed export
- signed underwriting-input snapshot
- deterministic underwriting-decision report over canonical evidence
- signed underwriting decisions with explicit budget, premium, and appeal
  linkage semantics
- non-mutating underwriting simulation over canonical evidence
- signed exposure-ledger export with per-currency economic-position totals
- signed credit-scorecard export with explicit probation and anomaly semantics
- bounded facility-policy evaluation plus signed facility artifacts and
  lifecycle reporting
- deterministic credit backtests over historical evidence windows
- signed provider-facing risk packages for external capital review
- reserve-backed autonomy-tier gating over explicit delegation-bond posture
- immutable bond-loss lifecycle artifacts over delinquency, recovery,
  reserve-release, reserve-slash, and write-off state, plus executable reserve
  release/slash controls with explicit authority, reconciliation, and appeal
  state
- non-mutating bonded-execution simulation with operator control policy,
  kill-switch semantics, and sandbox qualification over signed bond truth
- curated liability-provider registry artifacts with explicit jurisdiction,
  coverage-class, currency, and evidence-requirement policy plus fail-closed
  provider resolution
- delegated pricing-authority artifacts linked to one provider or
  regulated-role envelope plus underwriting, facility, and capital-book truth,
  with explicit coverage and premium ceilings plus fail-closed stale-authority
  rejection
- provider-neutral liability quote-request, quote-response, placement, and
  bound-coverage artifacts over one signed provider-risk package, with
  fail-closed stale-provider, expiry, mismatch, and unsupported-policy checks
- automatic coverage-binding decisions that remain subordinate to delegated
  pricing-authority ceilings and fail closed on out-of-envelope coverage or
  premium requests
- immutable liability claim-package, provider-response, dispute, and
  adjudication artifacts linked back to bound coverage, exposure, bond, loss,
  and receipt evidence, with fail-closed oversized-claim and invalid-dispute
  state checks
- automatic claim-payout instruction and payout-receipt artifacts that stay
  subordinate to adjudicated claim outcomes and capital-execution truth, with
  fail-closed duplicate, stale-window, and mismatch handling
- claim-settlement instruction and settlement-receipt artifacts that make one
  reimbursement or recovery topology explicit over matched payout and
  capital-book truth, with fail-closed stale-authority, untrusted-authority
  (every authority step must verify under the configured capital authority
  trust set), and counterparty- or amount-mismatch handling
- runtime-assurance-aware issuance and governed-execution constraints

The current liability-market claim is intentionally bounded: Chio now proves a
curated provider discovery and selection admission flow, delegated
pricing-authority, quote/bind, and claim/dispute/adjudication/payout-and-
settlement orchestration layer over canonical evidence, but not an insurer
network, open-ended recovery-clearing network, open-ended autonomous pricing
beyond the documented bounded authority-envelope and rollback lane, or
permissionless market.

External launch, partner, or standards materials should derive claims from this
protocol document, the release-qualification corpus, and the release audit.
They must not imply permissionless or arbitrary external capital dispatch
beyond the documented official web3 lane, implicit regulated-actor status,
autonomous insurer-rate setting beyond the documented bounded autonomous-pricing
surface, claim or dispute adjudication beyond the documented liability-market
surface, or theorem-prover completion beyond the boundary and assumptions
defined in Section 5.4.

### 9.2 Cluster Peer Request Freshness

A trust-control node authenticates each cluster peer request with the
`chio.cluster.peer-signature.v1` ML-DSA-87 signature from the key id pinned
for the sender's node id. Cluster peers connect over Chio-to-Chio TLS
(`MLKEM1024`, ML-DSA-87 certificates). The signature covers the deployment, the recipient and sender
node ids, the method, path and query, the SHA-256 of the body, a single-use
32-byte nonce, the integer `issuedAt` (Unix seconds) and the sender's term.
The candidate sends peer requests by POST in a signed JSON envelope.
Only the sender node id is repeated in a header. Require it to match
the envelope byte for byte. Derive the body digest from the decoded inner
request bytes, including the empty body, and bind verification to the
actual routed method, path and query. The nonce is 64 lowercase hex
characters. Reject duplicate, missing or unknown members and noncanonical
unpadded base64url. The reviewed freeze controls the signature encoding.

Candidate test source at `d83017c917`, in
`crates/platform/chio-control-plane/src/trust_control/caller_credentials_tests.rs`:
`peer_envelope_round_trips_and_verifies`,
`peer_envelope_tampered_inner_bytes_refuse_as_bad_signature`,
`peer_envelope_node_id_mismatch_refuses` and
`peer_envelope_wrong_method_path_or_query_refuses`. These tests cover
the envelope contract. They do not establish deployment of the suite.

The receiver MUST refuse a peer request whose `issuedAt` is more than 60
seconds behind or more than 5 seconds ahead of the highest receiver time it has
observed, and a request whose `(node id, nonce)` it has already accepted inside
that window.

Each receiver MUST keep a durable per-peer high-water mark: the highest
`issuedAt` it has accepted from that peer. `issuedAt` from one peer is
monotonic across receiver restarts: after a restart the receiver MUST refuse
every request issued at or before its peer's stored mark, whatever its clock
reads. The receiver MUST raise the stored mark to a request's `issuedAt` before
the request has any effect, and MUST refuse the request when the mark cannot be
read or raised. Within one receiver process, distinct nonces with the same
`issuedAt` are admitted. For a peer without a stored mark the receiver MUST
refuse every request issued at or before its start time plus 5 seconds.

## 10. Portable Trust And Federation

### 10.1 Agent Passport

Chio issues these portable-trust schema identifiers:

| Artifact | Schema |
| --- | --- |
| Agent passport | `chio.agent-passport.v1` |
| Verifier policy | `chio.passport-verifier-policy.v1` |
| Presentation challenge | `chio.agent-passport-presentation-challenge.v1` |
| Presentation response | `chio.agent-passport-presentation-response.v1` |
| Cross-issuer portfolio | `chio.cross-issuer-portfolio.v1` |
| Cross-issuer trust pack | `chio.financial.cross-issuer-trust-pack.v1` |
| Cross-issuer migration | `chio.cross-issuer-migration.v1` |

Every passport artifact above is an ML-DSA-87 signature over the signing
wrapper under its own schema id (section 4.5). Issuer and subject are
`did:chio:<KeyId>` identifiers (section 4.4), and the holder signs a
presentation response with the subject key. Passport bodies carry key ids,
never full public keys. The verifier policy and the presentation response are
signed under the Subject role ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 8).
`chio.portable-agent-passport.v1` has no role, and a verifier refuses it.
The cutover target requires independently trusted policy signers.
`--trusted-passport-verifier-policy-key` is repeatable and has no default.
Reject an empty trust set and an untrusted signer even when the policy
is already in the registry. A valid caller credential does not confer
policy-signing authority. See the candidate tests at `ea0152ba9d` under
`crates/platform/chio-control-plane/src/trust_control/service_runtime/router_tests/`:
`federation_reputation_trust.rs` checks
`evaluate_refuses_policy_from_untrusted_signer_already_in_registry` and
`adjacent_registry_races.rs` checks
`verifier_policy_upsert_route_refuses_untrusted_signer_with_valid_caller_credential`.

The current shipped semantics are:

- issuer and subject identities inside shipped Chio passport artifacts are
  `did:chio:<KeyId>`
- a passport may contain multiple credentials from different issuers as long as
  they all bind to one subject
- verifier evaluation remains per credential
- acceptance requires at least one credential to satisfy the verifier policy
- Chio now also defines one bounded cross-issuer portfolio contract over those
  existing passport artifacts
- portfolio visibility, possession, and local trust activation remain separate
- cross-subject or cross-issuer rebinding requires one explicit signed
  migration artifact; Chio does not infer continuity from overlapping display
  claims or discovery visibility
- local portfolio activation requires one explicit signed trust pack and still
  evaluates per entry rather than inventing a synthetic cross-issuer trust
  score
- replay-safe challenge verification can be backed by durable SQLite state
- Chio may expose one public holder transport over stored challenge state:
  `GET /v1/public/passport/challenges/{challenge_id}` and
  `POST /v1/public/passport/challenges/verify`
- non-Chio schema identifiers are rejected instead of treated as compatibility
  aliases

### 10.1.1 OID4VCI-Compatible Passport Issuance

Chio now ships one conservative OID4VCI-compatible issuance lane for the
existing passport artifact. The transport surface is:

- `GET /.well-known/openid-credential-issuer`
- `POST /v1/passport/issuance/offers`
- `POST /v1/passport/issuance/token`
- `POST /v1/passport/issuance/credential`

The profile is intentionally narrow:

- `POST /v1/passport/issuance/offers` is operator-authenticated and creates one
  replay-safe offer over an existing Chio passport artifact
- the always-available native credential profile is configuration id
  `chio_agent_passport` with format `chio-agent-passport+json`
- when the issuer has an explicit signing key, it may also advertise two
  projected portable profiles:
  `chio_agent_passport_sd_jwt_vc` with format `application/dc+sd-jwt`, and
  `chio_agent_passport_jwt_vc_json` with format `jwt_vc_json`
- when any projected portable profile is advertised, the issuer also exposes
  `GET /.well-known/jwks.json`,
  `GET /.well-known/chio-passport-sd-jwt-vc`, and
  `GET /.well-known/chio-passport-jwt-vc-json`
- issuer metadata may advertise `chioProfile.passportStatusDistribution` when
  the operator has configured a public read-only lifecycle resolve plane
- the native delivered credential remains the existing Chio `AgentPassport`
  artifact, so issuer and subject identities inside the credential stay
  `did:chio`
- the projected portable credential is derived from the same verified passport
  truth and does not establish a second Chio identity root
- the projected `application/dc+sd-jwt` profile keeps `iss`, `sub`, `vct`,
  `cnf`, `chio_passport_id`, `chio_subject_did`, and `chio_credential_count`
  anchored in the signed payload and only permits `chio_issuer_dids`,
  `chio_merkle_roots`, and `chio_enterprise_identity_provenance` as supported
  disclosures
- the projected `jwt_vc_json` profile keeps `iss`, `sub`, `cnf.jwk`,
  `vc.type`, `vc.credentialSubject.id`,
  `vc.credentialSubject.chioPassportId`,
  `vc.credentialSubject.chioCredentialCount`,
  `vc.credentialSubject.chioIssuerDids`,
  `vc.credentialSubject.chioMerkleRoots`, and
  `vc.credentialSubject.chioEnterpriseIdentityProvenance` anchored in the
  signed JWT VC payload, and it declares the same Chio claim catalog with
  `supportsSelectiveDisclosure=false` so those Chio claims are always disclosed
  in this profile
- credential delivery may include an
  `chioCredentialContext.passportStatus` sidecar that binds the delivered
  passport id to one or more lifecycle resolve URLs plus a cache hint
- the projected portable credentials are JWS objects under RFC 9964 JOSE:
  `kty` `AKP`, `alg` `ML-DSA-87`, and `kid` equal to the issuer key's KeyId in
  hex. `GET /.well-known/jwks.json` publishes `AKP` keys only, and `cnf.jwk`
  holds the separate ExemptJws key bound by the holder under
  `chio.holder-key-binding.v1` (Subject). Issuance and verification both
  check the holder identity and the bound key. Sharing one key across
  those roles is forbidden. These JWS signing inputs are an exempt
  format ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 4), signed by a key enrolled
  for that format only. `TODO(pq-code)`: confirm the credential proof `type`
  constant and the JWKS member layout
- the HTTPS `credential_issuer` is a transport and discovery identifier; it is
  not a new trust root
- pre-authorized codes and issuance access tokens are single-use and
  short-lived
- if an issuer advertises portable lifecycle support, offer creation and
  credential delivery fail closed unless the target passport is already
  published active with at least one resolve URL
- unsupported profile ids, mismatched subjects, mismatched formats, or issuer
  metadata conflicts fail closed

Portable lifecycle resolution itself remains Chio-native and operator-scoped:

- the default trust-control public read surface is
  `GET /v1/public/passport/statuses/resolve/{passport_id}`
- each distributed `resolve_url` is a base endpoint; portable consumers
  resolve one passport by appending `/{passport_id}`
- any distributed `resolve_url` must be paired with an explicit
  `cache_ttl_secs`; advertising public lifecycle discovery without a freshness
  bound is invalid
- the resolution document remains the richer Chio lifecycle shape with
  `active`, `stale`, `superseded`, `revoked`, and `notFound`, plus
  `updated_at` on every non-`notFound` response
- only `active` is a healthy portable lifecycle state
- `stale` means the artifact is still the current published passport, but the
  last lifecycle update is older than the advertised TTL and must be denied
  fail closed
- `superseded` is not silently collapsed into revocation
- `notFound`, malformed lifecycle responses, stale lifecycle state, and
  lifecycle distributions that omit TTL are not healthy states for portable
  consumers

Trust-control also publishes its passport revocation set to federation
partners. Revoking a passport writes one leaf for the passport and one leaf for
each credential digest its lifecycle record lists, in one oracle transaction,
before the lifecycle registry is written:

- `GET /v1/public/passport/revocations/root` returns a
  `chio.trust.passport-revocation-root.v1` document whose `signedRoot` is the
  oracle's `SignedEpochRoot`, an ML-DSA-87 signature over the signing
  wrapper by a dedicated key in the Revocation role (not the trust-control
  authority key; [CHIO-PQ-1.md](CHIO-PQ-1.md) section 9); its
  `issued_at_unix_ms` is the signing time and its `signer_id` is that key's
  `KeyId`. Partners pin this key, not the authority key
  (`TODO(pq-code)`: confirm the wrapper schema id of `SignedEpochRoot` and
  the signer member name)
- `GET /v1/public/passport/revocations/leaves?after={seq}` returns an
  unsigned `chio.trust.passport-revocation-leaves.v1` page; the page id is a
  tag, and the signed root covers the leaves. The page holds the leaves with a sequence
  number above `after`, in insertion order, at most 256 leaves and 512 KiB;
  each leaf carries `seq`, `kind` (`passport` or `credential`) and `subject`
  (the passport id or the credential digest), and `after` is required
- every integer in both documents is at most 2^53 - 1; a cursor above that
  bound, a missing cursor, or any other query member is refused as a client
  error
- the publisher signs the root of one oracle snapshot, and refuses to sign
  when the oracle file is missing, when that snapshot lacks the passport key
  or any credential key of a passport the lifecycle registry records as
  revoked, or when the authority clock reads earlier than the oracle's last
  commit; it refuses a page that would carry a leaf of any other kind
- both reads share the bounded public passport admission lane and refuse at
  capacity instead of queueing

An operator mirrors the revocation feeds of the federation partners it lists
in an operator-local `chio.revocation-partner-registry.v1` registry:

- each entry carries `partnerId` (1 to 64 bytes of lowercase ASCII letters,
  digits, `-` or `_`, equal to its map key), `issuer` (an `https` URL without
  userinfo, query, fragment or trailing slash), `authorityPublicKey` (the
  `pk1.` Revocation-role key that signs the partner's revocation roots), `issuerPublicKeys`
  (1 to 8 distinct `pk1.` keys the partner signs native passport credentials
  under,
  including the authority key and any retired key whose credentials are still
  presented) and `revocationFreshnessTtlSeconds` (1 to 300)
- the registry is refused whole when any entry is invalid, when two entries
  name one issuer under case-insensitive scheme and host, default port
  elision and trailing path slashes, or when one key appears in two entries
- a native credential binds to the partner one of whose `issuerPublicKeys`
  has a `KeyId` equal to the one in the credential issuer's `did:chio`
- each partner's mirror is a revocation oracle beside the registry; its leaf
  count is its cursor
- a sync fetches the signed root, verifies it against the pinned authority
  key, then fetches leaf pages after the mirror's leaf count; every page must
  echo the requested `after` and carry leaves whose `seq` values continue the
  mirror by one each; a partner more than 65,536 leaves ahead is refused,
  and at most 65,536 leaves are staged and applied in one sync, so leaves a
  final page carries past the signed root's leaf count are dropped
- every request of one sync is bounded by the time left before the sync's
  single deadline, and the mirror commits only after the last fetch, at a
  time read after it, and only when the fetch finished before that deadline;
  a fetch abandoned at the deadline never writes the mirror
- the mirror accepts the signed root only when the rebuilt root, epoch and
  leaf count equal it; a root that does not verify, is dated more than 5
  seconds ahead, rolls back the accepted epoch or signing time, or signs a
  second root for an accepted epoch is refused, and a refused sync leaves the
  mirror unchanged
- the mirror records a refused root that rolls back, re-signs an accepted
  epoch, or does not match its leaves, once per distinct signed root (keyed
  by the SHA-256 of its canonical JSON), up to 256 records, and refuses any
  further conflicting root once that bound is reached
- a mirror whose accepted root is older than the TTL, holds no verified
  root, or whose tree differs from its accepted root is stale and refuses
- a mirror refuses a passport when it holds the passport leaf or the
  credential leaf of any credential digest checked with it

Every passport door (the service and public challenge verifications, the
OID4VP direct post and federated issuance) consults the partner mirrors when
the operator configures a partner registry:

- the door re-reads the registry on every admission and refuses when it is
  missing or invalid
- a native passport is matched to every partner one of whose
  `issuerPublicKeys` signed one of its credentials, and is checked by its
  passport id and by the digest of each credential that partner signed; a
  portable credential is matched by its `iss` and checked by its passport id
- before its acceptance instant the door syncs every matched mirror that is
  not fresh, and refuses when a sync fails
- after the last network wait the door reads its clock once and, at that one
  instant, revalidates the presentation, the challenge or request window, the
  lifecycle state and, for federated issuance, the delegation policy and
  parent capability bounds, then requires every matched mirror to be fresh
  and to hold none of the passport keys before it consumes the challenge or
  request
- the OID4VP door resolves a local lifecycle registry again at that instant;
  a remote lifecycle answer holds only until the time sampled before the
  partner sync plus the `cache_ttl_secs` of the credential's signed status
  reference, and a reference without a TTL is refused

Chio now also ships one bounded public discovery layer over those existing
issuer and verifier metadata surfaces:

- `GET /v1/public/passport/discovery/issuer`
- `GET /v1/public/passport/discovery/verifier`
- `GET /v1/public/passport/discovery/transparency`

That discovery layer is intentionally conservative:

- issuer discovery is one signed, versioned, TTL-bounded projection over the
  already-published `/.well-known/openid-credential-issuer` metadata and its
  configured portable lifecycle distribution
- verifier discovery is one signed, versioned, TTL-bounded projection over the
  already-published `/.well-known/chio-oid4vp-verifier` metadata, verifier
  `JWKS`, and request-URI prefix
- transparency is one signed snapshot over the current issuer and verifier
  discovery documents, carrying per-entry hashes plus publication and expiry
  windows for visibility and manual review
- every discovery document carries explicit import guardrails requiring
  informational-only visibility, explicit local policy import, and manual
  review before any activation
- missing authority signing material makes the public discovery routes
  unavailable
- unsigned, stale, malformed, contradictory, or incomplete discovery
  documents fail closed
- discovery visibility, searchability, or fetchability never equals local
  trust activation or runtime admission

Cross-issuer portfolio composition remains bounded and explicit:

- a cross-issuer portfolio is a holder- or operator-assembled evidence set over
  existing Chio passport artifacts, not a new synthetic identity root
- a portfolio may contain visible imported entries that are not locally
  activated
- imported or migrated entries remain distinguishable from native local
  entries through explicit `sourceKind` and optional `source`
- subject rebinding into the portfolio subject requires one signed
  cross-issuer migration artifact with explicit issuer, subject, prior
  passport, and time-bound continuity references
- trust-pack policy may activate issuers, profile families, entry kinds,
  migration ids, certification references, and active lifecycle requirements,
  but it must not widen visibility into automatic federation admission
- duplicate migration identifiers, mismatched lifecycle projections, unknown
  migration references, and subject rebinding without an explicit migration all
  fail closed
- portfolio acceptance remains per entry; Chio may report activated entries and
  activated issuers, but it does not publish a synthetic cross-issuer trust
  score

This protocol does not claim support for generic `ldp_vc`, generic JWT VC
interoperability beyond Chio's documented passport profile family, generic
SD-JWT VC interoperability beyond Chio's documented passport profile family, or
permissionless multi-operator issuer, verifier, or wallet discovery beyond
Chio's documented public identity-profile, wallet-directory, and routing-
manifest contract.

### 10.1.2 OID4VP Verifier Interop

Chio now ships one narrow verifier-side OID4VP bridge over the projected
passport credential lane. The public transport surface is:

- `GET /.well-known/chio-oid4vp-verifier`
- `GET /.well-known/jwks.json`
- `POST /v1/passport/oid4vp/requests`
- `GET /v1/public/passport/wallet-exchanges/{request_id}`
- `GET /v1/public/passport/oid4vp/requests/{request_id}`
- `GET /v1/public/passport/oid4vp/launch/{request_id}`
- `POST /v1/public/passport/oid4vp/direct-post`

`POST /v1/passport/oid4vp/requests` now returns three coordinated views of
the same verifier transaction:

- the signed OID4VP request object
- the OID4VP request transport bundle
- one transport-neutral wallet exchange descriptor plus one canonical
  transaction-state object

The verifier may also opt into one bounded `identityAssertion` object on that
request. When present, Chio treats it as continuity metadata rather than proof
of new authority:

- `verifierId` must match the HTTPS verifier `client_id`
- `boundRequestId` must match the canonical Chio wallet exchange id and OID4VP
  `request_id`
- `subject` and `continuityId` carry verifier-local continuity context
- optional `provider` and `sessionHint` may describe the source of that
  continuity
- `issuedAt` and `expiresAt` must remain fresh and must not outlive the parent
  OID4VP request
- the same canonical object is echoed through the wallet-exchange projection,
  OID4VP verification result, and hosted `chio_transaction_context` lane when
  the verifier chooses to reuse it there

`GET /v1/public/passport/wallet-exchanges/{request_id}` exposes that neutral
descriptor and current transaction state without widening verifier admin
authority. The descriptor keeps Chio's trust roots aligned:

- `exchange_id` is the canonical Chio wallet transaction identifier and is
  currently aligned to the OID4VP `request_id`
- replay anchors are the existing signed verifier request id, nonce, state,
  and request-object hash
- same-device launch remains one `openid4vp://authorize?request_uri=...`
  artifact
- cross-device and relay delivery currently reuse one HTTPS verifier launch
  URL instead of inventing a second public verifier authority
- canonical transaction states are `issued`, `consumed`, and `expired`
- optional identity assertions stay derived from that same canonical request
  id and do not create a second mutable session store

The profile is intentionally narrow:

- verifier identity is one HTTPS `client_id` with
  `client_id_scheme=redirect_uri`
- request objects are JWS objects under RFC 9964 JOSE (`kty` `AKP`, `alg`
  `ML-DSA-87`, `kid` equal to the verifier key's KeyId) and are fetched by
  `request_uri`
- same-device launch uses `openid4vp://authorize?request_uri=...`
- cross-device launch is one HTTPS URL that resolves back to that same
  `request_uri`-based verifier transaction
- relay-capable delivery reuses that same HTTPS verifier transaction rather
  than introducing a second launch trust root
- holder responses use `response_type=vp_token` and
  `response_mode=direct_post.jwt`
- Chio currently supports exactly one requested credential with format
  `application/dc+sd-jwt` and type
  `https://chio.world/credentials/types/chio-passport-sd-jwt-vc/v1`
- verifier trust bootstrap is one Chio verification metadata document plus one
  verifier `JWKS`
- verifier or issuer key rotation may preserve active request and credential
  validation only when the rotated trusted keyset is still published through
  that `JWKS`
- a signature that an external wallet makes under a classical algorithm (for
  example a key-binding JWT) is third-party evidence and never a Chio
  signature. It is boundary-register row 19
  ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 16)
- any identity assertion remains optional and verifier-scoped; Chio does not
  make external identity providers mandatory for wallet presentation
- missing metadata, stale requests, replayed or contradictory wallet exchange
  state, stale or mismatched identity assertions, unsupported request shapes,
  stale lifecycle state, mismatched issuers, or untrusted keys fail closed

This protocol does not claim generic OID4VP wallet compatibility, SIOP,
DIDComm, or permissionless verifier marketplace semantics beyond this
Chio-specific verifier profile plus the bounded public identity-network routing
contract.

### 10.1.3 Holder Presentation Transport

Chio now ships one conservative holder-facing transport over the existing
passport presentation artifacts. The proof objects do not change:

- the verifier/admin still creates the signed
  `chio.agent-passport-presentation-challenge.v1`
- the holder still signs the existing
  `chio.agent-passport-presentation-response.v1`
- verifier replay truth still lives in the durable challenge store

The transport surface is intentionally narrow:

- admin or verifier challenge creation remains on
  `POST /v1/passport/challenges`
- admin or verifier challenge verification remains on
  `POST /v1/passport/challenges/verify`
- optional public holder fetch is
  `GET /v1/public/passport/challenges/{challenge_id}`
- optional public holder submit is
  `POST /v1/public/passport/challenges/verify`

When trust-control returns transport metadata for a created challenge, it uses
one Chio-native contract with:

- `challengeId`
- `challengeUrl`
- `submitUrl`

The contract is challenge-bound, not session-marketplace state:

- public fetch is read-only and resolves one already-stored verifier challenge
  by `challengeId`
- public submit verifies the holder response against stored verifier truth and
  spends the replay-safe challenge record on success
- public routes do not expose verifier policy CRUD, challenge creation, or
  other admin mutation
- missing `challengeId`, expired challenges, consumed challenges, malformed
  stored challenge state, or holder submissions that do not match stored
  verifier truth fail closed

A stored verifier challenge moves through one state machine shared by
challenge verification and federated issuance:

- `issued`: created and registered, not yet spent
- `verified`: a successful submit, public or service-authenticated, moved the
  challenge here and recorded the SHA-256 of the canonical JSON of the
  verified presentation
- `consumed`: a federated issuance spent the challenge
- `expired`: a fetch or spend was attempted after `expiresAt`

Verification spends only an `issued` challenge. Federated issuance spends an
`issued` challenge, or a `verified` challenge only when the issuance carries
the presentation whose hash was recorded, so one challenge admits at most one
verification and one federated issuance of the same presentation. Every other
spend fails closed with the consumed-challenge error: a second submit, a submit
after issuance, a second issuance, and an issuance with a different
presentation. Public fetch treats a `verified` challenge as consumed. Each
state change is conditional on the state that was read, so concurrent spends
of one challenge admit at most one.

This transport is Chio-specific. It coexists with the separate OID4VP verifier
profile above, but it does not itself imply generic OID4VP, DIDComm, or other
wallet transport compatibility claims beyond the bounded public identity-
network contract described below.

### 10.1.4 Public Identity Network Artifacts

Chio now also ships one bounded public identity-network artifact family over
the existing passport, projected credential, discovery, verifier, federation,
and cross-issuer substrate:

| Artifact | Schema |
| --- | --- |
| Public identity profile | `chio.public-identity-profile.v1` |
| Public wallet-directory entry | `chio.public-wallet-directory-entry.v1` |
| Public wallet-routing manifest | `chio.public-wallet-routing-manifest.v1` |
| Identity interop qualification matrix | `chio.identity-interop-qualification-matrix.v1` |

The bounded semantics are:

- every public identity profile uses `did:chio:<KeyId>` as its provenance
  anchor; no other DID method is accepted as an input
- public identity profiles must preserve the existing Chio-native
  `chio-agent-passport+json` lane plus the projected `application/dc+sd-jwt`
  and `jwt_vc_json` passport families; they do not imply support for
  arbitrary VC formats
- wallet-directory entries are verifier-bound references over existing
  portable-trust and verifier-discovery state; they do not create a new trust
  root or ambient wallet-admission path
- wallet-routing manifests must require signed request objects, replay
  anchors, explicit response or relay URLs, and fail-closed handling for
  subject mismatch, stale routing state, or cross-operator issuer mismatch
- directory and routing artifacts remain informational or reviewable inputs
  unless a local verifier or operator explicitly imports them under policy
- the qualification matrix must cover supported and fail-closed scenarios for
  unsupported DID methods, unsupported credential families, directory
  poisoning, route replay, multi-wallet selection, and cross-operator issuer
  mismatch before Chio claims broader public identity interoperability

This artifact family does not claim generic OID4VP, SIOP, DIDComm, universal
wallet-network routing, automatic subject rebinding, or universal cross-issuer
trust. It is the strongest bounded public identity and wallet claim Chio makes
in this release.

### 10.2 Federation Artifacts

The shipped cross-org artifact schemas now use Chio-primary identifiers:

| Artifact | Schema |
| --- | --- |
| Evidence export manifest | `chio.evidence_export_manifest.v1` |
| Evidence export disclosure notice | `chio.evidence_export_disclosure_notice.v1` |
| Federation policy | `chio.federation-policy.v1` |
| Federated evidence share | `chio.federated-evidence-share.v1` |
| Federated delegation policy | `chio.federated-delegation-policy.v1` |

Federation policy and open-admission policy are signed under the
FederationIdentity role ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 8).
The cutover target requires configured signer keys whenever a policy is
present. Open admission uses `--trusted-federation-admission-policy-key`.
Export uses `--trusted-federation-policy-key`. Offline import reads the
verifier trust file member `federation_policy_keys`. The flags are
repeatable with no default. A supplied policy with no trusted signer
must fail. An export without a policy needs no policy signer set.

Candidate tests at `ea0152ba9d` in
`crates/platform/chio-control-plane/src/evidence_export/tests.rs` cover
`export_accepts_policy_from_trusted_signer`,
`export_refuses_policy_from_untrusted_signer`,
`export_refuses_policy_when_no_signer_is_trusted` and
`export_without_policy_needs_no_trusted_set`.

The supported contract includes:

- signed bilateral evidence-export policy documents
- verified import of exported evidence packages
- shared-evidence reporting without pretending foreign receipts are native local
  receipts
- parent-bound continuation from an imported upstream capability into a new
  local delegation anchor, same organization only: the delegation policy
  signer must equal the signer of the imported share and must also be a key
  the local capability authority trusts, so two organizations with different
  keys cannot pass both checks
- non-Chio evidence and delegation schema identifiers are rejected instead of
  treated as compatibility aliases
- federated actions that need more than one operator's consent are
  authorized by a quorum certificate (section 5, Signed-Artifact Registry),
  and peers connect over Chio-to-Chio TLS (`MLKEM1024`, ML-DSA-87
  certificates)
- tenant-scoped evidence export manifests carry a structured disclosure
  notice documenting which cross-tenant aggregate fields the signed
  checkpoint set inherently reveals; admin-all manifests omit the notice
  because the operator already requested cross-tenant visibility

### 10.3 Enterprise Identity Federation

Bearer-authenticated hosted sessions may normalize enterprise identity context
into:

- `authContext.method.federatedClaims`
- `authContext.method.enterpriseIdentity`

The current shipped provider-admin registry supports `oidc_jwks`,
`oauth_introspection`, `scim`, and `saml` record kinds. Invalid provider
records stay visible for operator diagnostics but are not eligible for
admission.

An external identity provider signs its tokens and assertions under its own
algorithms, which may be classical. These are boundary-register row 14
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 16). Chio verifies them as
authentication evidence for one exchange and never treats them as authority.
Any authority that follows is a Chio capability signed with ML-DSA-87. The
verifier for these tokens lives in the boundary crate `chio-mcp-remote`,
which admits classical JWS algorithms and ML-DSA-87 only there.

## 11. A2A Adapter Contract

`chio-a2a-adapter` is a thin bridge for A2A v1.0.0, not a new A2A wire
standard.

The current shipped behavior includes:

- Agent Card discovery
- `JSONRPC` and `HTTP+JSON` interface bindings
- `SendMessage`
- `SendStreamingMessage`
- `GetTask`
- `SubscribeToTask`
- `CancelTask`
- push-notification config create/get/list/delete
- fail-closed auth negotiation for bearer, OAuth/OpenID, HTTP Basic, API key,
  and mTLS
- optional durable task correlation through a file-backed registry
- explicit partner-admission policy by tenant, skill, security scheme, and
  allowed interface origin

Chio currently uses a frozen adapter-local metadata convention to route a call
to one A2A
skill:

```json
{
  "chio": {
    "targetSkillId": "research",
    "targetSkillName": "Research"
  }
}
```

That convention is explicit and is not presented as a core A2A protocol field.

## 12. Certification Contract

Chio ships signed certification checks with primary schema:

```text
chio.certify.check.v1
```

The local or trust-control-backed registry uses:

```text
chio.certify.registry.v1
```

The multi-operator discovery network uses:

```text
chio.certify.discovery-network.v1
```

The certification contract covers:

- evaluation of a declared conformance result corpus
- one fail-closed criteria profile today: `conformance-all-pass-v1`
- one fail-closed evidence profile today: `conformance-report-bundle-v1`
- signed artifacts with verdict, criteria profile, evidence profile, corpus
  digests, findings, and signer-bound evidence provenance
- registry publication, listing, get, resolve, revoke, and dispute recording
- public read-only metadata, resolve, search, and transparency surfaces per
  operator
- authenticated multi-operator publication, discovery aggregation, search,
  transparency, and policy-bound consume flows
- operator-facing resolution states: `active`, `revoked`, `superseded`,
  `not-found`
- dispute states: `open`, `under-review`, `resolved-no-change`,
  `resolved-revoked`
- compatibility `chio.certify.check.v1` and `chio.certify.registry.v1` remain valid
  for verification and load
- registry/discovery results that remain explicitly scoped to the operator that
  published them
- public discovery metadata that must fail closed when stale, mismatched, or
  malformed
- public listing consumption that remains explicitly policy-controlled and
  does not widen runtime trust from visibility alone

The cutover target requires an independently configured certification
signer. `--trusted-certification-key` is repeatable with no default.
An empty set refuses with `certification_trusted_signers_unconfigured`.
A key outside the set refuses with `certification_signer_untrusted`.
The consume route must not admit a check from an untrusted key.

The candidate test `certify_verify_and_local_publish_refuse_an_unpinned_certifier`
in `crates/products/chio-cli/tests/certify.rs` at `65020973fc` checks
both refusal codes for verification and local publication. It does not
establish the behavior of a deployed consume route.

This is a governed public certification marketplace surface backed by signed
operator evidence. Search and transparency are signed visibility feeds rather
than public transparency-log semantics. It is not a permissionless trust
oracle, global mutable trust network, or automatic runtime-admission
mechanism.

Chio now also ships one bounded generic public registry substrate over those
existing operator-owned surfaces:

- `GET /v1/public/registry/namespace`
- `GET /v1/public/registry/listings/search`
- `POST /v1/registry/trust-activations/issue`
- `POST /v1/registry/trust-activations/evaluate`
- one signed namespace artifact that makes namespace ownership, registry URL,
  and publication signer explicit
- one signed listing envelope shared across current tool-server, credential-
  issuer, credential-verifier, and liability-provider publication flows
- explicit `origin`, `mirror`, and `indexer` publisher roles plus freshness
  windows and a reproducible search-policy contract over generic listing
  reports
- one deterministic generic-registry ranking algorithm,
  `freshness-status-kind-actor-published-at-v1`, that preserves visibility
  ordering without implying trust activation or endorsement
- compatibility references that preserve the underlying certification,
  discovery, or provider-artifact provenance instead of replacing it
- one signed local trust-activation artifact that binds one current listing,
  one local operator decision, one review context, one admission class, and
  bounded eligibility rules into explicit runtime import truth
- four machine-readable admission classes, `public_untrusted`, `reviewable`,
  `bond_backed`, and `role_gated`, that preserve local operator review and do
  not collapse visibility into runtime admission
- one signed governance-charter artifact plus one signed governance-case
  artifact family over that same registry surface, with explicit namespace,
  listing, operator, and activation scope for dispute, freeze, sanction, and
  appeal actions
- one signed federation-activation exchange artifact that carries one local
  trust activation, one listing, one optional governing charter, one bounded
  scope, and one fail-closed import policy across operators
- one signed federation-quorum report over origin, mirror, and indexer
  observations with explicit freshness, conflict, and anti-eclipse evidence
- one signed federation kernel-trust handshake
  (`chio.federation-kernel-handshake.v1`) in which each peer pins the other's
  ML-DSA-87 key id through one envelope and verification path
- one signed federated open-admission policy plus one signed federated
  reputation-clearing artifact over stake or bond requirements, local
  weighting, independent-issuer diversity, and corroborated negative events
- one signed federation-qualification matrix that covers hostile publisher,
  conflicting activation, insufficient quorum, eclipse, reputation-sybil, and
  governance-interop cases before Chio claims bounded cross-operator trust
- fail-closed rejection when one namespace resolves to conflicting ownership
  claims or when a projected listing or aggregated replica set is stale,
  divergent, malformed, or otherwise unverifiable
- explicit separation between listing visibility and any later trust-activation
  or admission decision

Federation handshakes bind a `conformance_tier` into the signed challenge.
The receiving kernel stores that tier on the pinned `FederationPeer`, and
`QuorumPolicy.min_tier` rejects peers below the configured floor before the
peer enters a quorum set. Tiers are derived from threat-coverage, mutation-kill,
and Kani trust-boundary harness evidence:

| Tier | Required evidence |
| --- | --- |
| `bronze` | Schema-valid evidence is present, but the peer does not meet Silver. |
| `silver` | Threat coverage >= 90%, mutation kill >= 65%, and Kani harnesses on >= 4 trust-boundary crates. |
| `gold` | Threat coverage = 100%, mutation kill >= 80%, and Kani harnesses on >= 8 trust-boundary crates. |

Cross-surface conformance for T2.1 is mandatory before advertising a Silver or
Gold federation posture. The same negative fixture family must run across MCP
wrapped mode, hosted/native HTTP, and A2A or HTTP edge surfaces, and each
surface must prove deny receipts emit, lineage class is preserved, revocation
propagates, budget enforcement is real, and no adapter bypass can skip
capability, scope, or guard checks.

The current generic registry claim is intentionally bounded:

- local operator publication currently emits `origin`-role reports over
  operator-owned state; mirror/indexer replication and aggregation can now
  participate in one bounded quorum report without claiming permissionless
  federation or automatic trust
- listing visibility does not imply trust import, runtime admission, or market
  activation
- trust activation now supports one explicit cross-operator exchange contract,
  but imported activation remains visibility-only until local review and local
  activation accept it
- governance charters and governance-case evaluation remain operator-scoped
  issue/evaluate flows; federation may reference that state, but it does not
  imply permissionless global arbitration or automatic sanctions across
  operators
- missing, stale, divergent, expired, denied, unsigned, or policy-incompatible
  activation state fails closed
- insufficient quorum, missing origin or indexer observation, stale publisher
  state, excessive upstream hops, or unresolved conflict evidence fail closed
- freeze or sanction cases only block local admission when explicitly enforced
  and bound to current local trust-activation truth
- expired, mismatched, unsupported, or unauthorized governance actions fail
  closed
- federated `bond_backed` participation remains review-visible only until
  separate slashable bond proof is bound through the live economic surface
- shared portable reputation may flow through one bounded clearing contract,
  but local weighting, independent issuers, and corroborated blocking events
  remain mandatory; it is not a universal oracle
- current listings project from local operator state plus bounded federation
  evidence; they are not a permissionless global registry
- adversarial replica visibility does not override local trust policy:
  invalid mirror signatures, divergent freshness, and forged remote
  activation authority remain visible as evidence but fail closed for
  admission, governance, and market-penalty evaluation

### 12.1 Economic simulation qualification artifacts

The `chio.econsim.scenario-result.v1` and
`chio.econsim.qualification-matrix.v1` schemas describe deterministic,
synthetic campaigns against named production economy validators. The v1 matrix
enumerates sybil pricing, bid integrity, credit exposure, oracle divergence,
cumulative approval, and settlement retry classes. Each result binds its seed,
corpus digest, exact assertion scope, and explicit limits.

An econsim matrix is self-signed internal qualification. Its signature binds
the runner's assertion and recorded provenance, but does not independently
prove what executed. Econsim artifacts are not runtime wire messages, external
evidence, underwriting inputs, insurance facts, or capability claims. A
missing production target or unresolved High or Critical finding prevents the
runner from emitting a signed matrix.

## 13. Observability Contract

Production observability is part of the shipped contract.

Stable operator surfaces include:

- trust-control `/health` and `/v1/internal/cluster/status`
- hosted edge `/admin/health`, `/admin/sessions`, and session trust views
- provider-admin registry inspection surfaces
- certification registry status surfaces
- certification marketplace metadata, search, transparency, and dispute
  surfaces
- operator report and shared-evidence analytics
- durable A2A task-registry rejection when follow-up correlation is unsafe
- bounded web3 runtime reports for `chio-link`, `chio-anchor`, and `chio-settle`
  with explicit drift, replay, recovery, and emergency-mode state

Field additions are allowed. Silent fail-open downgrades are not.

For operational guidance, see:

- `docs/release/OBSERVABILITY.md`
- `docs/release/OPERATIONS_RUNBOOK.md`
- `docs/release/CHIO_WEB3_OPERATIONS_RUNBOOK.md`

## 14. Explicit Gaps

The following are intentionally outside the shipped v1 contract:

- permissionless or auto-trusting public federation or certification
  marketplace semantics
- permissionless mirror/indexer publication as automatic trust, sanction, or
  market-penalty authority
- public federation beyond Chio's documented bounded federation-activation
  exchange, quorum, open-admission, reputation-clearing, and qualification
  surfaces
- portable reputation as a universal trust oracle or automatic cross-issuer
  score
- automatic enterprise identity propagation into every portable artifact
- custom A2A auth schemes beyond the shipped matrix
- full automatic wallet/distribution semantics for passports
- permissionless or arbitrary external capital dispatch beyond the documented
  official web3 lane, or autonomous insurer-rate setting beyond the documented
  autonomous-pricing, capital-pool, rollback, live-capital, reserve-control,
  payout, and settlement surfaces
- performance claims beyond the qualification and documentation surfaces
- any security-level claim other than "ML-DSA-87 signatures over a
  128-bit-collision hash layer": every key id, Merkle root, content id, roster
  digest and trust pin is SHA-256, so anything bound by hash is bound at
  128-bit collision strength ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 1.1)
- protection of live authorization against a break of ML-DSA-87: the
  SLH-DSA seal protects only releases, receipts under sealed checkpoint heads
  and the cold root ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 1.2)
- hardware-held signing keys on mobile devices: the mobile SDKs hold ML-DSA-87
  seeds in software, and no Chio artifact claims a Secure Enclave or StrongBox
  key
- audited verifier implementations: the wasm ML-DSA verifier and the SLH-DSA
  verifier are recent crates without an external audit. The audit is due
  before any long-lived key is generated or any escrow is funded
- a public-witness claim for anchor batches (section 6.5.1)
- witness cosignatures on receipt-log checkpoints
- classical cryptography that third parties control, listed in the boundary
  register ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 16)

These gaps are documented explicitly so operators and integrators do not have
to infer them from source code.

## Inbound sender authority profile

Native tool-call requests may carry `dpop_proof`; MCP `tools/call` carries the
same signed invocation proof in `_meta.chioDpopProof`. The proof binds the exact
capability, server, tool, canonical arguments and the caller's key id
(`agent_key_id`, section 5.3.1). Proof-required
grants deny missing, malformed, foreign and replayed proofs. MCP validates the
original proof bytes before projecting the unsigned envelope; ordinary numeric
arguments retain their document semantics. HushSpec `rules.tool_access.dpop_required`
is supported at the root and inherited unless explicitly overridden. Origin-specific
requirements are refused until an origin-aware compiled guard is installed.

`chio run` and `chio mcp serve` accept `--agent-public-key`, a `pk1.` key
whose `KeyId` proofs must name in `agent_key_id`. A policy requiring
proofs requires this operator binding; the caller retains the private key. Remote HTTP
sessions carry no Chio sender key because sender DPoP binding is refused, so static
bearer, OAuth and TLS-only authentication cannot bootstrap an invocation-proof policy
and such policies deny over MCP HTTP. `chio check` owns
its ephemeral test key and signs its own request. Unbound grants retain bearer
semantics. Unsupported required-proof HTTP projections deny. Invocation-proof
acceptance requires an independently configured, activated durable replay authority;
without one, proof-required grants deny. The authority descriptor is configured only
through `CHIO_DPOP_REPLAY_AUTHORITY_FILE`; a policy whose default grants require DPoP
refuses to start when it is unset.

MCP confirmation profiles are closed: unknown members (including unsupported
RFC 9449 `jkt`), empty or null profiles, and empty bindings reject authentication.
A present attestation digest must also match the token's transaction context.
Certificate and attestation identity comes from authenticated transport provenance,
never directly from a caller-supplied identity header.

For the trusted-proxy profile, configure `--trusted-proxy-peer` and
`--trusted-proxy-token-file` together. The latter is a private bounded file with a
32-512 byte ASCII token, distinct from user and administrator credentials. The
proxy supplies that token in `x-chio-proxy-authorization` and verified identity in
`x-chio-mtls-thumbprint-sha256` / `x-chio-runtime-attestation-sha256`. Chio requires
both the actual socket peer IP and token, removes those headers, and passes a
private transport context to JWT, introspection and local OAuth authentication.
Forwarded-IP headers do not authenticate the proxy. The proxy must strip inbound
identity/credential headers and protect its link to Chio. This profile does not
provide listener TLS termination; that remains a separate deployment boundary.
