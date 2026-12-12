# Chio Security And Threat Model

**Version:** 1.0  
**Date:** 2026-12-11  
**Status:** Draft for the post-quantum cutover. Normative once the cutover
merges, together with [CHIO-PQ-1.md](CHIO-PQ-1.md).

This document defines the standalone threat model for the Chio agent-kernel-tool
trust boundary. It complements [WIRE_PROTOCOL.md](WIRE_PROTOCOL.md): that
document defines message shapes and lifecycle flows; this document defines the
attacks those flows must resist and the minimum transport security posture
required for safe deployment.

The keywords **MUST**, **SHOULD**, and **MAY** are normative in this document.

## Security claim

Every Chio signature is made under the single suite `chio-pq-1`
([CHIO-PQ-1.md](CHIO-PQ-1.md)). Chio makes exactly one claim about its
security level:

> **ML-DSA-87 signatures over a 128-bit-collision hash layer.**

Key ids, Merkle roots, content ids, roster digests and trust pins are SHA-256
values, so they bind at 128-bit collision strength. No document, comment or
release note may state any other security level for Chio
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 1.1).

An SLH-DSA-SHA2-256s seal backs up ML-DSA-87 in exactly three places: release
manifests, receipts under sealed checkpoint heads, and the cold root. The seal
does not protect live authorisation ([CHIO-PQ-1.md](CHIO-PQ-1.md) section
1.2). Sections 2.13 and 2.27 state what this means for an attacker.

Classical cryptography appears in a Chio deployment only where a third party
controls it. The complete list is the boundary register in
[CHIO-PQ-1.md](CHIO-PQ-1.md) section 16. This document cites its rows as
"register row N".

## 1. Boundary

Chio's security boundary for this document is the path from one caller with
authority material to one mediated tool execution:

1. capability issuance or continuation on the trust-control surface
2. hosted or native delivery of that authority to the kernel
3. kernel admission and policy evaluation
4. transport from the kernel to the selected tool server
5. receipt generation and return

Out of scope:

- broader wallet, passport, and web3 settlement profiles except where they
  directly change sender constraint or delegation semantics at this boundary
- host OS hardening details beyond the transport and process-isolation
  requirements stated here

Primary assets protected by this boundary:

- capability tokens and delegation state
- session identifiers and sender-binding context
- kernel authenticity
- tool-server execution confinement
- receipt integrity and policy verdict provenance
- the cold root, the seal keys, and the sealed archive of checkpoint heads
- the key directory and the status of every enrolled key
- availability of the mediated runtime

The machine-readable companion artifact for this document is:

- `spec/security/chio-threat-model.v1.json`

## 2. Threat Register

The required threats for the shipped Chio boundary are:

| ID | Threat | Primary surface |
| --- | --- | --- |
| `capability_token_theft` | capability token theft or reuse by an unintended caller | trust-control, hosted MCP, native Chio |
| `kernel_impersonation` | a caller speaks to a fake kernel or hosted edge | hosted MCP, native Chio |
| `tool_server_escape` | the selected tool server exceeds its intended confinement | kernel-to-tool transport, host runtime |
| `native_channel_replay` | a captured native request or proof is replayed on the framed lane | native Chio |
| `resource_exhaustion_dos` | memory, stream, or concurrency pressure denies service | all surfaces |
| `delegation_chain_abuse` | an attacker widens, truncates, or otherwise abuses delegated authority | trust-control, kernel admission |
| `ssrf_via_http_substrate` | an agent crafts tool invocations that target internal network endpoints through the HTTP substrate | HTTP substrate, kernel-to-tool transport |
| `pii_phi_exposure` | a tool response leaks PII or PHI (SSN, MRN, ICD-10 codes, email, etc.) to the agent or downstream consumers | tool response pipeline |
| `agent_velocity_abuse` | a single agent overwhelms the system by issuing requests across many capabilities faster than intended | all surfaces |
| `cumulative_data_exfiltration` | an attacker exfiltrates data through many small requests that individually appear benign | session data flow |
| `behavioral_sequence_attack` | an attacker chains tool invocations in dangerous sequences (e.g., execute then overwrite, or skip required initialization) | session tool sequence |
| `wasm_guard_resource_exhaustion` | a malicious or buggy WASM guard module consumes unbounded CPU or memory | WASM guard runtime |
| `root_seal_stripping` | a sealed subject is presented with its SLH-DSA seal stripped, withheld, or replaced, so it is accepted on its ML-DSA-87 signature alone | release verification, evidence-bundle verification, key-directory resolution |
| `tee_quote_forgery` | an attacker forges, replays, or misbinds a TEE quote to claim execution in a trusted runtime (register row 5) | hosted or native attestation verification |
| `passkey_credential_theft` | an attacker steals or abuses a passkey-backed credential path to obtain fresh capabilities (register row 6) | passkey issuer, capability issuance |
| `audience_confusion` | a capability minted for one audience is presented to another runtime or tool boundary | passkey issuer, kernel admission |
| `weights_hash_spoof` | a provider lies about loaded model weights to satisfy a signed model-card check | provider binding, model-card verification |
| `mobile_attestation_replay` | a replayed App Attest assertion or Play Integrity token bypasses issuer freshness checks (register row 7) | mobile capability issuance |
| `device_key_extraction` | a mobile Chio signing seed is exported from the host app, or a mobile key is described as hardware-held when it is not | mobile device custody |
| `play_integrity_token_replay` | a stale Play Integrity JWS is reused to mint a fresh mobile capability (register row 7) | Android capability issuance |
| `forged_unsealed_revocation` | a forged unsealed `Revoke`, `Retire` or `Suspend` voids archived evidence or denies service under a key | key directory, archive verification |
| `key_id_substitution` | an attacker substitutes a key under a trusted `KeyId` through the unsigned `keys` side table, or relies on a `KeyId` collision | key resolution at every verifier |
| `sealer_oracle` | an attacker makes a sealer seal a subject that came from the network instead of from an independent source | checkpoint sealer, release sealing |
| `seal_key_scope_misuse` | a seal key or the cold root signs outside its delegated scope, or a seal is accepted outside its delegation window | key directory, seal verification |
| `capability_handle_theft` | a capability handle is stolen and replayed from another caller, or a content hash is presented as a handle | HTTP capability presentation, hosted edge |
| `exempt_format_key_confusion` | a signature over an exempt format (JWS, DSSE) is accepted as a wrapper signature, or the reverse | signing helpers, remote signers, JWT verification |
| `ml_dsa_lattice_break` | a cryptanalytic break of ML-DSA-87 lets an attacker forge signatures under enrolled keys (accepted residual) | every ML-DSA-87 signature |

### 2.1 Capability Token Theft

Attack:
an attacker captures a capability token, session artifact, or other authority
handle and attempts to reuse it from a different caller or at a later time.

Existing controls:

- capabilities are signed and time-bounded
- over HTTP a capability is referenced by a handle bound to the caller's
  verified source, not carried as a bearer token in a header (section 2.25)
- the kernel can require Chio-native DPoP per grant
- the hosted edge can enforce sender-constrained DPoP and mTLS thumbprint
  continuity
- revocation state exists for capability identifiers

Required mitigations:

- sensitive or cross-host flows **SHOULD** require sender constraint rather
  than rely on bearer-only capability use
- operators **SHOULD** pair capability lifetimes with the smallest feasible
  validity window
- deployments that scale across restart or failover **SHOULD** use durable or
  shared replay state for sender proofs

Residual risk:

- compatibility profiles still allow bearer-style capability use when DPoP or
  equivalent sender constraint is not required
- replay protection is weaker across restart or multi-node failover when proof
  nonce state is only process-local

### 2.2 Kernel Impersonation

Attack:
the caller establishes a session or native transport with a malicious service
that pretends to be the Chio kernel or hosted edge.

Existing controls:

- capabilities and receipts are ML-DSA-87 signed artifacts rather than
  unsigned JSON, and each names its signer by `KeyId`
- every verifier entry point takes the expected authority role and resolves
  keys for that role only, so a key enrolled for another role never verifies
  a kernel artifact ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 8)
- threshold approval proposals are signed by an explicitly trusted active
  policy authority and bind the complete approval window and eligible set
- version negotiation is explicit on the hosted edge and exact-match on the
  native lane
- Chio-to-Chio links use `Profile::Chio` TLS with ML-DSA-87 certificates from
  `chio-pki` (section 3)

Required mitigations:

- any cross-host hosted MCP or trust-control deployment **MUST** use TLS
- any cross-host native deployment **MUST** use TLS and **MUST** authenticate
  the remote peer before authority is treated as valid
- verifiers **MUST** use one of the two trust modes of
  [CHIO-PQ-1.md](CHIO-PQ-1.md) section 7.1: pinned role keys (mode A) or a
  pinned cold root with the key directory (mode B)
- operator distributions **MUST** provision the pinned role key ids or the
  cold root public key (`rpk1.`) out of band, never from the peer being
  verified
- approval collectors **MUST** reject stale policy hashes, mutated proposals,
  ineligible or duplicate signer keys, replayed token IDs or digests, and tokens
  outside the signed proposal window

Residual risk:

- plaintext local-development modes do not provide confidentiality or peer
  authenticity
- trust rests on the integrity of the pinned key ids or cold root pin; the
  release root pin, installers and docs reach users over WebPKI (register
  row 16)
- database links negotiate the driver's default groups and may fall back to a
  classical group (register row 17)
- an attacker who can forge ML-DSA-87 can impersonate a kernel on every live
  path (section 2.27)

### 2.3 Tool Server Escape

Attack:
an admitted tool server process reads or mutates host state outside its
intended scope, or uses the kernel as a path to broader host compromise.

Existing controls:

- capability scope, tool name, and server id are mediated before invocation
- the kernel decides admission before any tool call reaches the server
- production tool-server transport is modeled as isolated transport rather than
  direct in-process mutation of kernel state

Required mitigations:

- tool servers **MUST** be treated as less trusted than the kernel unless they
  are part of the same reviewed binary and privilege domain
- cross-process or cross-host tool servers **MUST** run behind authenticated
  transport, and cross-host TCP **MUST** use mTLS
- operators **SHOULD** pair Chio mediation with OS or container confinement,
  least-privilege filesystem access, and outbound-network controls where the
  tool is not inherently trusted

Residual risk:

- Chio mediation cannot by itself sandbox arbitrary tool-server code
- a compromised tool process can still abuse whatever host privileges the
  operator granted it outside Chio

### 2.4 Native Channel Replay

Attack:
an attacker captures a native Chio frame or proof and replays it on the
length-prefixed channel to obtain duplicate or unauthorized execution.

Existing controls:

- the native lane is framed and typed, which limits parser ambiguity
- DPoP proofs can bind a request to capability id, tool target, action hash,
  sender key, freshness, and nonce uniqueness
- capabilities are time-bounded and can be revoked

Required mitigations:

- grants for replay-sensitive operations **SHOULD** require DPoP
- cross-host native traffic **MUST** use confidential authenticated transport
  so raw frames and proofs are not exposed on the network
- clustered or restart-tolerant deployments **SHOULD** avoid process-local-only
  nonce registries for high-value flows

Residual risk:

- the native framed lane has no independent in-band anti-replay marker outside
  the sender-proof and capability systems
- non-DPoP grants remain replayable within their validity window if the
  surrounding transport is exposed

### 2.5 Resource Exhaustion DoS

Attack:
an attacker attempts to consume memory, CPU, stream slots, or request capacity
to deny service to valid callers.

Existing controls:

- native frames larger than `16 MiB` are rejected
- hosted notification streams allow at most one active stream per session
- hosted sessions have explicit terminal states rather than silent resumption

Required mitigations:

- deployments **SHOULD** apply request-rate, concurrency, and time-budget
  limits at the hosted and trust-control edges
- operators **SHOULD** bound retained replay buffers, task queues, and
  per-session state
- high-value multi-tenant deployments **SHOULD** pair Chio with upstream load
  shedding and admission control

Residual risk:

- authenticated callers can still consume their own allowed budgets or queue
  share
- Chio's current size and lifecycle checks reduce but do not eliminate all
  asymmetric workload attacks

### 2.6 Delegation Chain Abuse

Attack:
an attacker attempts to widen scope during delegation, truncate lineage,
continue from the wrong parent, or exploit incomplete recursive validation.

Existing controls:

- trust-control delegated issuance already checks a signed delegation policy
  ceiling when one is supplied
- multi-hop federated issuance is same organization only: the delegation
  policy signer must equal the signer of the imported share and must also be a
  key the local capability authority trusts, so two organizations with
  different keys cannot pass both checks
- delegation-family aggregate budgets derive their owner and immutable maximum
  from a verified CA-signed direct-root binding
- descendants preserve the root binding and maximum, and combined quota
  capture mutates every applicable quota or none
- core helpers exist for delegation-chain validation and attenuation checks
- revocation state exists for capability identifiers

Required mitigations:

- delegated issuance **MUST NOT** exceed the signed delegation-policy ceiling
- family-scoped invocation limits **MUST NOT** derive authority from presented
  delegation-chain identifiers without the authenticated direct-root token
- kernels **MUST** reject any changed root commitment field, root-binding
  signature, descendant binding digest, or immutable family maximum
- runtime admission **SHOULD** resolve and validate complete parent lineage for
  high-trust delegated flows rather than trust presented metadata alone
- operators **SHOULD** revoke parent capabilities or delegation branches when
  downstream compromise is suspected

Residual risk:

- the current runtime boundary is stronger than unchecked delegation metadata
  but not yet a universally recursive, fail-closed delegated-authority proof
  system at every entry point
- revocation completeness is only as strong as the resolved lineage available
  to the runtime
- cross-node correctness depends on every admission node sharing the same
  durable quota and revocation authority

### 2.7 SSRF via HTTP Substrate

Attack:
an agent crafts tool invocations that target internal network endpoints
(RFC 1918 addresses, loopback, link-local, cloud metadata, Kubernetes service
endpoints) through the HTTP substrate, bypassing network-level controls by
routing requests through a trusted tool server.

Existing controls:

- the InternalNetworkGuard blocks egress to private, reserved, loopback,
  link-local, cloud metadata, and Kubernetes addresses
- DNS rebinding detection catches hostnames embedding private IP patterns
- encoded IP detection blocks hex, decimal, and octal obfuscated addresses
- IPv4-mapped IPv6 addresses are resolved and checked against IPv4 rules

Required mitigations:

- deployments exposing HTTP substrate endpoints **MUST** enable the
  InternalNetworkGuard with DNS rebinding detection
- operators **SHOULD** add deployment-specific internal hostnames to the
  `extra_blocked_hosts` list
- the guard **MUST** fail closed on any address parse ambiguity

Residual risk:

- DNS time-of-check/time-of-use gaps remain: a hostname that resolves to a
  public address during guard evaluation may resolve to a private address
  when the tool server makes the actual request
- the guard operates on hostnames and IPs presented in tool arguments; it
  does not inspect redirects that occur during tool execution

### 2.8 PII/PHI Exposure in Responses

Attack:
a tool response contains personally identifiable information (PII) or
protected health information (PHI) such as SSNs, medical record numbers,
ICD-10 codes, email addresses, or credit card numbers, which the agent then
exfiltrates or includes in outputs visible to unauthorized parties.

Existing controls:

- the post-invocation SanitizerHook redacts SSNs, card numbers, emails,
  medical record numbers and secrets from tool responses before the agent
  sees them
- when configured, ContentReviewGuard scans outbound message content on
  external API calls for PII before dispatch
- operator denylist patterns cover deployment-specific sensitive data

Required mitigations:

- deployments handling healthcare or financial data **MUST** keep the
  SanitizerHook installed with the `pii` category enabled
- operators **SHOULD** define denylist patterns for any deployment-specific
  identifiers (employee IDs, internal account numbers)
- tools whose responses cannot be safely redacted **SHOULD** stay out of
  the capability scope of agents handling regulated data

Residual risk:

- regex-based pattern detection is inherently incomplete; novel PII formats
  or obfuscated values (base64-encoded SSNs, split across fields) may evade
  detection
- the medical record number detector requires an `MRN` marker; unmarked
  record numbers and other local identifiers need operator denylist patterns
- image or binary content in tool responses is not scanned

### 2.9 Agent Velocity Abuse

Attack:
a single agent issues requests at a rate far exceeding intended usage, either
to exhaust system resources, race condition exploit time-sensitive operations,
or generate excessive billing across multiple capabilities.

Existing controls:

- the AgentVelocityGuard enforces per-agent and per-session rate limits using
  token-bucket semantics with configurable burst factors
- separate buckets per agent prevent one agent's exhaustion from affecting
  others
- separate buckets per session prevent cross-session token sharing

Required mitigations:

- multi-tenant deployments **MUST** configure per-agent rate limits
- operators **SHOULD** set per-session limits to bound the damage from a
  single compromised capability
- operators **SHOULD** set burst factors close to 1.0 for high-value
  operations to prevent burst abuse

Residual risk:

- rate limits are process-local; a multi-node deployment without shared state
  allows an agent to consume its full budget on each node
- an attacker controlling multiple agent identities can multiply the effective
  rate by the number of identities

### 2.10 Cumulative Data Exfiltration

Attack:
an attacker extracts sensitive data through many small, individually
innocuous requests that cumulatively transfer a large volume of data out of
the protected system. Each request appears benign to per-request guards.

Existing controls:

- the DataFlowGuard reads cumulative bytes-read and bytes-written totals
  from the session journal and denies requests when configured limits are
  exceeded
- the DataTransferAdvisoryGuard provides early warning signals before hard
  limits are hit
- the session journal tracks all data flow with saturating arithmetic to
  prevent overflow

Required mitigations:

- deployments with sensitive data stores **MUST** configure DataFlowGuard
  limits appropriate to their data classification
- operators **SHOULD** pair DataFlowGuard with DataTransferAdvisoryGuard
  promotion rules to detect gradual exfiltration before the hard limit
- operators **SHOULD** set `max_bytes_total` in addition to individual
  read/write limits to catch mixed-mode exfiltration

Residual risk:

- data flow accounting is per-session; an attacker that establishes many
  short sessions can circumvent per-session limits
- byte counts reflect content-length, not semantic information density;
  compressed data may carry more information than the byte count suggests
- denied requests still count toward cumulative totals; the session is
  effectively terminated once a limit is hit

### 2.11 Behavioral Sequence Attacks

Attack:
an attacker chains tool invocations in dangerous sequences that bypass
safety assumptions. Examples include executing arbitrary code and then
overwriting audit logs, writing to sensitive paths without first reading
the existing content, or repeating a destructive operation many times in
succession.

Existing controls:

- the BehavioralSequenceGuard enforces four types of ordering constraints:
  required predecessors, forbidden transitions, max consecutive invocations,
  and required first tool
- the session journal tracks the complete tool invocation sequence including
  denied invocations

Required mitigations:

- operators **SHOULD** define forbidden transitions for known dangerous
  sequences in their deployment (e.g., `bash` followed by `write_file`)
- operators **SHOULD** require initialization tools as the first tool in
  sessions that depend on setup state
- operators **SHOULD** set max consecutive limits to prevent infinite loops
  on destructive operations

Residual risk:

- the guard cannot prevent dangerous sequences that span multiple sessions
- forbidden transitions only check the immediately preceding tool; a
  dangerous pair separated by an innocent tool in between will not be caught
- the guard operates on tool names, not on the semantic content of the
  invocations

### 2.12 WASM Guard Resource Exhaustion

Attack:
a malicious or buggy WASM guard module enters an infinite loop, allocates
unbounded memory, or performs excessive computation, consuming host resources
and denying service to the kernel.

Existing controls:

- WASM guards execute under a fuel budget (default 10,000,000 units) that
  limits CPU consumption per invocation
- fuel exhaustion immediately terminates the guest and the invocation is
  treated as denied (fail-closed)
- WASM guards execute in isolated linear memory with no access to host
  filesystem, network, or kernel state
- no host callback functions are exposed to the guest

Required mitigations:

- operators **MUST** set fuel limits appropriate to the complexity of their
  custom guards; the default of 10,000,000 units is suitable for simple
  pattern-matching guards
- operators **SHOULD** test WASM guards in advisory mode before enabling
  them as blocking guards in production
- operators **SHOULD** monitor fuel consumption to detect guards that
  consistently approach their fuel limit

Residual risk:

- linear memory allocation within the fuel budget is bounded by the WASM
  runtime's memory limits but not explicitly capped by Chio; a guard that
  allocates large amounts of memory within its fuel budget may increase host
  memory pressure
- compilation of WASM modules is not fuel-metered; a pathologically complex
  module could consume significant CPU during compilation

### 2.13 Root Seal Stripping

Attack:
an attacker presents a sealed subject with its SLH-DSA-SHA2-256s seal
stripped, withheld, or replaced by a seal that does not verify, so a verifier
accepts it on its ML-DSA-87 signature alone. After a break of ML-DSA-87
(section 2.27) that signature is forgeable, so a verifier that skips the seal
accepts forged releases, forged archive evidence, or forged cold-root
statements. Exactly three subject classes carry a seal
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 10.1), and the attack targets each of
the three things the seal delivers:

1. **Releases.** A release manifest is presented with only the builder's
   ML-DSA-87 signature, so a forged manifest installs.
2. **The sealed archive.** A checkpoint head of the receipt log or the key
   log is presented without its seal, so receipts under a forged head are
   accepted as archive evidence.
3. **The cold root.** An operator enrolment, seal-key delegation, or suite
   succession is presented without a valid cold-root signature, so a forged
   key or suite is enrolled.

Existing controls:

- a seal signs the subject's own 152-byte wrapper, so it cannot be moved to
  another subject or another artifact type
- a verifier in trust mode B requires both the ML-DSA-87 signature and a valid
  seal on each sealed checkpoint and release manifest
- a verifier reports one of two results, `signature-verified` or
  `archive-verified`, and no API returns a bare success
  ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 12)
- a seal-stripped head yields at most `signature-verified`, so stripping is
  detectable (negative vector 4, [CHIO-PQ-1.md](CHIO-PQ-1.md) section 19)
- cold-root statements carry only the SLH-DSA signature; there is no ML-DSA-87
  path to an operator enrolment, a seal-key delegation, or a suite succession

Required mitigations:

- release verifiers **MUST** refuse a release manifest that lacks a valid seal
  from a release-seal key enrolled in the project key directory, and **MUST**
  enforce the manifest sequence number against rollback
  ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 10.3)
- receipt checkpoint signatures and seals **MUST** cover the same
  `receipt_key_log` coordinate. At sealing, check the Receipt log id,
  checkpoint hash and positive tree size against the latest trusted
  witnessed local head. Reject a stale head or fork. Historical
  verification must prove the exact coordinate under sealed history,
  independently of receipt inclusion. Neither a later head nor the
  receipt count supplies missing authority. Require
  `grant <= position < revoke` on that log when a revocation exists,
  with the position no later than the artifact anchor. No archive
  promotion is allowed until those checks are implemented.
- the offline evidence-bundle verifier **MUST** require `archive-verified`
  and **MUST** refuse a bundle that reaches only `signature-verified`
- a consumer that needs archive evidence **MUST NOT** accept a
  `signature-verified` result in its place
- a verifier or SDK that cannot verify SLH-DSA **MUST NOT** report
  `archive-verified` and **MUST NOT** expose a function that accepts a sealed
  subject after checking only its ML-DSA-87 signature
- a mode B verifier **MUST** refuse any operator enrolment, seal-key
  delegation, or suite succession that does not verify under its pinned cold
  root

Residual risk:

- the seal does not protect live authorisation: capabilities, DPoP proofs,
  session traffic, leaf-key enrolment and unsealed receipts rest on ML-DSA-87
  alone, and none of them carries a seal to strip
- receipts anchored after the most recent sealed head are at most
  `signature-verified` until the next seal, which runs about hourly, at clean
  shutdown, and on demand before evidence export
- a sealer that is down or withheld leaves new heads unsealed; archive
  verification of the receipts under them fails closed, which is a loss of
  availability, not of integrity
- a trust mode A verifier never reaches `archive-verified`; deployments that
  need archive evidence must run mode B
- `TODO(pq-code)`: the evidence-bundle format and the error code for each
  failed archive condition, from WS2

### 2.14 TEE Quote Forgery or Misbinding

Attack:
an attacker forges, replays, or misbinds TEE quote evidence so a verifier
accepts a runtime as confidential or hardware-attested when the quote does
not correspond to the kernel signing key and receipt root being verified.

TEE quote chains are signed by the hardware and cloud vendors with classical
keys (AMD, Intel, AWS, Azure, Google). They are a third-party boundary,
register row 5. Chio does not sign them and cannot change them.

Existing controls:

- receipt signatures already provide artifact integrity once the verifier has
  accepted the signing key
- attestation alone is not sufficient authorization under the transport rules
  in this document
- a quote never gates the loading of a Chio signing key; the kernel loads its
  ML-DSA-87 key from custody, and no classical quote decides whether it may
- a Chio evidence body that records a quote carries the quote's digest and
  its register tag, never an algorithm member

Required mitigations:

- quote verifiers **MUST** validate platform evidence for Intel TDX, AMD
  SEV-SNP, and AWS Nitro before accepting confidential-runtime claims
- accepted quotes **MUST** bind report data to the `KeyId` of the kernel's
  ML-DSA-87 signing key and to the receipt root; `TODO(pq-code)`: the exact
  report-data construction, from WS6
- an accepted quote is freshness-bounded evidence at verification time;
  verifiers **MUST NOT** re-verify a stored quote later as a basis for trust
- verifiers **MUST** fail closed on malformed, stale, mismatched, or
  unsupported quote evidence
- pinned positive and negative fixtures **SHOULD** cover each supported
  platform backend

Residual risk:

- platform quote verification is planned but not yet implemented in the
  shipped verifier crate; full vendor chain validation is outside the
  post-quantum migration
- TEE deployment claims currently depend on external operator evidence rather
  than independent Chio quote verification
- an attacker who can forge the vendor's classical signatures can fake an
  attested environment inside the freshness window (register row 5)

### 2.15 Passkey Credential Theft

Attack:
an attacker steals, compromises, or abuses a passkey-backed credential path
and attempts to obtain fresh Chio capabilities from the issuer.

WebAuthn authenticators sign assertions with ES256, a classical scheme the
authenticator vendors control. This is a third-party boundary, register row 6.
A passkey assertion is a live user-presence signal at mint time. It is never a
Chio signature and never a Chio identity.

Existing controls:

- capabilities remain signed by the issuer's ML-DSA-87 key, time-bounded, and
  revocable
- kernel admission verifies capability signatures before use

Required mitigations:

- passkey-backed browser flows **MUST** present WebAuthn assertions to a
  server-side issuer rather than mint authority in the browser
- browser clients **MUST NOT** hold root capability or issuer signing material
- issuers **MUST** verify each assertion once, at mint time, against a
  server-issued single-use challenge
- issuers **MUST NOT** re-verify a stored assertion later as authority, and
  **MUST NOT** use a passkey public key as a Chio key or identity
- issuers **MUST** bind minted capabilities to the credential id, audience,
  scope set, and short expiry
- issuers **MUST** reject failed WebAuthn assertions and treat authenticator,
  challenge, or origin ambiguity as fail-closed

Residual risk:

- a compromised authenticator or issuer account can still request fresh
  capabilities until revocation propagates
- an attacker who can forge the ES256 credential key can mint short-lived
  capabilities for that user's scopes (register row 6)
- phishing resistance depends on correct relying-party and origin
  configuration by the deployment

### 2.16 Audience Confusion

Attack:
a capability minted for one audience is replayed or presented to another
runtime, hosted edge, or tool boundary that should not accept it.

Existing controls:

- Chio capabilities are signed artifacts with explicit scope and target data
- kernel admission already evaluates the requested tool boundary before
  invocation

Required mitigations:

- passkey-issued capabilities **MUST** carry an explicit audience in the
  signed envelope
- kernel verification **MUST** reject capabilities whose audience does not
  match the target runtime or tool boundary
- custody tests **SHOULD** include cross-audience presentation and envelope
  bit-flip cases

Residual risk:

- deployments that reuse broad audience names across environments can create
  operational confusion even when cryptographic checks are correct

### 2.17 Weights Hash Spoof

Attack:
a provider claims to have loaded one model artifact while actually running a
different weights blob, then relies on that false hash to satisfy model-card
policy.

Existing controls:

- provider binding is mediated by the kernel before tool execution
- a model card carries an ML-DSA-87 publisher signature under the
  OperatorConfig role, verified against the configured trusted publisher keys;
  an empty set refuses
- runtime provider bindings persist model-card identity fields and provider
  health fails closed for required model-card modes when signed-card material,
  separately supplied runtime-observed loaded-weight evidence, or a matching
  live card digest is absent

Required mitigations:

- provider binding **MUST** require a signed model card when policy requires
  weights identity
- the signed card **MUST** bind the weights hash to allowed capabilities,
  banned tools, issuer, and validity window
- kernel binding **MUST** reject requested capabilities outside the card's
  allowed set and any requested tool listed as banned

Residual risk:

- until providers expose independently recomputable loaded-weight hashes, a
  malicious provider can lie about the loaded artifact before runtime health
  receives trustworthy provider-side loaded-weight evidence

### 2.18 Mobile Attestation Replay

Attack:
an attacker replays a valid App Attest assertion or Play Integrity token
against a later capability-mint request, bypassing issuer freshness checks.

App Attest and Play Integrity are signed by Apple and Google with classical
keys. They are a third-party boundary, register row 7. They are device-integrity
evidence at mint or enrolment time, never a Chio signature.

Existing controls:

- mobile capability issuance is modeled as an issuer-mediated flow rather than
  a local-only bearer token grant
- Chio already treats missing attestation freshness as a deny-or-downgrade
  condition under the transport rules
- the capability that a successful mint yields is signed by the issuer's
  ML-DSA-87 key; no receipt, capability or DPoP check depends on the raw
  attestation afterwards

Required mitigations:

- App Attest assertions and Play Integrity tokens **MUST** bind to a fresh
  issuer challenge or nonce
- the mobile issuer **MUST** reject stale, reused, or audience-mismatched
  attestation evidence fail-closed
- the issuer **MUST** verify attestation evidence once, at mint or enrolment
  time, and **MUST NOT** re-trust a stored raw attestation later
- verifier fixtures **SHOULD** include replayed assertion and wrong-audience
  cases before coverage flips to covered

Residual risk:

- platform attestation services cannot compensate for deployments that reuse
  broad audiences or keep replay nonce state only in a volatile local process
- an attacker who can forge Apple's or Google's classical attestation
  signatures can pass a fake device through issuance (register row 7)

### 2.19 Device Key Extraction

Attack:
a compromised mobile app or OS exports the seed of a Chio signing key used on
a mobile device, or a deployment relies on a claim that the key is
hardware-held when it is not.

What Chio claims:

- no Chio signing key is hardware-held on mobile in this migration; no Chio
  key lives in the Secure Enclave, StrongBox, or the Android TEE
- the mobile kernel signs with a software ML-DSA-87 key whose 32-byte FIPS
  204 seed the host app supplies; the expanded private key is never stored
- the mobile hardware key helpers are deleted; the only keys the platform
  holds for Chio flows are the App Attest and Play Integrity keys, which are
  Apple's and Google's classical attestation keys (register row 7) and never
  sign a Chio artifact

What Chio does not claim:

- non-exportability of the mobile signing seed
- hardware custody or a custody level for any mobile key
- protection of the seed against a compromised app process or OS

Existing controls:

- mobile receipts are ML-DSA-87 signed artifacts, and the signing key is an
  enrolled key with its own `KeyId` and its own revocation
- the mobile kernel adapter keeps the JSON-in / JSON-out boundary separate
  from host storage details

Required mitigations:

- documentation, SDKs, and evidence bodies **MUST NOT** describe a mobile
  Chio key as hardware-held, hardware-backed, or non-exportable
- host apps **SHOULD** keep the seed only in the platform's protected
  storage and **SHOULD** use a key per device so one device can be revoked
  alone
- operators **SHOULD** revoke a device's key in the key directory as soon as
  the device is suspected compromised

Residual risk:

- an attacker who controls the app process or the OS can read the seed and
  sign as that device until the key is revoked
- a fully compromised mobile OS can still manipulate UI, timing, and network
  behavior

### 2.20 Play Integrity Token Replay

Attack:
an attacker reuses a stale Google Play Integrity JWS to mint a fresh mobile
capability after the original issuer nonce should have expired or been
consumed.

The Play Integrity verdict is signed by Google with ES256. It is a third-party
boundary, register row 7.

Existing controls:

- Play Integrity is only an input to issuer-side minting and does not
  authorize tool calls by itself
- Chio's custody nonce store already has replay-resistant patterns from the
  passkey issuer surface

Required mitigations:

- the Play Integrity verifier **MUST** assert nonce equality against
  issuer-generated nonce state
- accepted Play Integrity nonces **MUST** be consumed once and rejected on
  duplicate presentation
- Play Integrity verification keys **MUST** come from operator configuration;
  the verifier **MUST** fail closed when none is configured, and non-test code
  **MUST NOT** carry a pinned fixture key
- stale, wrong-nonce, and wrong-package JWS fixtures **SHOULD** be part of the
  M07 verifier corpus before coverage flips to covered

Residual risk:

- Google-signed verdict freshness still depends on issuer nonce durability and
  clock policy; weak deployments can make valid tokens replayable by accepting
  stale nonce state
- an attacker who can forge Google's ES256 verdict key can mint a verdict for
  any nonce (register row 7)

### 2.21 Forged Unsealed Revocation

Attack:
an attacker emits a forged `Revoke`, `Retire` or `Suspend` event in the key
directory. The goal is to void receipts that are already archived, to stop an
honest key, or to reinstate a revoked key by an unsealed event. The forgery
may come from a stolen operator or recovery key, or from a break of ML-DSA-87
(section 2.27).

Existing controls:

- a key's status is evaluated at the artifact's anchored position in the log,
  not at the time of verification; a revocation carries a log position and
  denies only artifacts anchored after it
- an artifact proven under a sealed head that precedes a revocation stays
  valid (negative vector 5, [CHIO-PQ-1.md](CHIO-PQ-1.md) section 19)
- an unsealed `Revoke` or `Retire` is provisional; the next sealed head of the
  key log confirms it or drops it (negative vector 6)
- `Suspend` is signed by the recovery quorum's ML-DSA-87 keys and holds only
  until a sealed `Recover`
- no unsealed event reinstates a revoked key; reinstatement is a fresh
  enrolment, and the key log forbids re-use of a key id
- [CHIO-PQ-1.md](CHIO-PQ-1.md) section 11 is the normative rule set

Required mitigations:

- verifiers **MUST** evaluate key status at the artifact's anchored position
- verifiers **MUST** report a provisional revocation as provisional, and
  **MUST** deny new artifacts under the key until the next sealed head rules
  on it
- verifiers **MUST NOT** let a provisional revocation or a `Suspend` void an
  artifact that is `archive-verified` under an earlier sealed head
- recovery quorum keys **SHOULD** be held by independent custodians

Residual risk:

- a forged provisional revocation denies new artifacts under the key until the
  next sealed head drops it, about one seal interval; this is a loss of
  availability, accepted
- a forged `Suspend` stops a key until a sealed `Recover`
- an honest revocation is also provisional until the next seal; it still
  denies new artifacts at once, so this delay does not let a revoked key sign

### 2.22 Key Substitution Through The Side Table

Attack:
an attacker places a key of its own in the unsigned `keys` side table under
the `KeyId` of a trusted key, supplies two different keys for one `KeyId` so
the verifier picks the wrong one, or builds two keys whose ids collide.

Existing controls:

- signed bodies carry key ids, never full public keys
- a verifier re-computes the `KeyId` of every side-table entry from its bytes;
  an entry never names its own id
- two different keys with one `KeyId` cause the whole set to be refused
  (negative vector 9)
- a key found in the side table proves only which bytes a key id names; it
  grants no trust
- a key owner who builds two keys with one id gains nothing, because ML-DSA-87
  hashes the full public key into every signature, so a signature verifies
  only under the key that made it ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 5)

Required mitigations:

- verifiers **MUST** build the `KeySet` exactly as
  [CHIO-PQ-1.md](CHIO-PQ-1.md) section 5.2 states and refuse the whole set if
  any step fails
- verifiers **MUST** trust a key only when its `KeyId` is pinned for the
  expected role (mode A) or enrolled for that role in the key directory at
  the artifact's anchored position (mode B)
- decoders **MUST** check total encoded byte length before the expected
  label, then canonical unpadded base64url, decoded length and public-key
  validity without normalizing the input. See [CHIO-PQ-1.md](CHIO-PQ-1.md) section 6

Residual risk:

- `KeyId` is a SHA-256 value, so it binds at 128-bit collision strength; this
  is the recorded residual of the security claim, not a classical dependency
- a verifier that takes trust from the side table is nonconformant and open
  to substitution

### 2.23 Sealer Oracle

Attack:
an attacker gets a sealer to seal a subject the attacker chose. Examples are a
checkpoint head built around forged receipts, a release manifest submitted
over the network, or a signed message replayed to a sealing endpoint. A seal
over such a subject turns an ML-DSA-87 forgery into `archive-verified`
evidence or a valid release.

Existing controls:

- the sealer rule ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 10.2): a sealer takes
  its subject from an independent source, meaning the local log store for
  checkpoint heads and a human operator for releases and operator keys
- the checkpoint sealer runs as a separate process from the kernel, and
  checkpoint issuance does not wait for it
- the cold root is offline and signs only seal-key delegations, operator
  enrolments and suite succession

Required mitigations:

- a sealer **MUST NOT** seal a signed message it received over the network,
  and **MUST NOT** expose an interface that accepts a subject to seal
- the checkpoint sealer **MUST** read the head from the local log store
- a release or cold-root statement **MUST** be sealed only on the instruction
  of a human operator who has the subject from an independent source
- a sealer **MUST** verify every seal it produces before releasing it, because
  a faulted hash-based signature can leak key material

Residual risk:

- an attacker with write access to the local log store, or control of the
  sealing host, can have its content sealed
- a release operator who is deceived about the manifest can seal a malicious
  release; the builder's ML-DSA-87 signature and the manifest sequence number
  are the remaining checks
- a seal vouches for the head the local log store held; it does not re-check
  the ML-DSA-87 signatures under that head

### 2.24 Seal Key Scope Misuse

Attack:
a seal key signs outside its delegated scope (for example, a checkpoint-seal
key seals a release manifest), a seal is accepted from a key that was not yet
delegated or was revoked at the subject's log position, or the cold root is
used for routine signing.

Existing controls:

- the cold root delegates an exact scope set per class: both checkpoint
  schema ids for a checkpoint key or only the manifest id for a release key
  ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 7.2)
- a seal signs the subject's own wrapper, which contains the digest of the
  subject's schema id, so a seal never moves between artifact types
- SLH-DSA keys have their own key and signature types and are never a Chio
  `Signer`; an SLH-DSA key id uses its own kind constant and the `rpk1.` and
  `rsig1.` labels
- the cold root signs only three statement types

Required mitigations:

- verifiers **MUST** refuse a seal whose key is not delegated for the
  subject's schema id, is not yet delegated at the subject's log position, or
  is revoked
- verifiers **MUST** refuse an `rpk1.` value where `pk1.` is expected, and the
  reverse
- operators **MUST** keep the cold root offline and use it only for seal-key
  delegation, operator enrolment, and suite succession
- a verifier **MUST** check the cold-root seal on both the original
  `chio.seal.key-delegation.v1` grant and any revocation. Recompute
  `delegation_body_digest` over the original grant wrapper. Require
  matching key, class and exact scope set. A key alone cannot identify
  which grant the root revoked.
- checkpoint grants and revocations **MUST** identify the same trusted
  log as the checkpoint, even when another log has the same seal key and
  tree size. Release grants and revocations **MUST NOT** contain a log
  identifier or position. See [the digest controls](vectors/pq/check_seal_binding.py)
  for synthetic equal-size logs and swapped revocations.

Residual risk:

- a stolen seal key can seal any subject inside its own scope until its
  delegation is revoked; together with an ML-DSA-87 forgery this defeats the
  seal for that scope
- a compromised cold root can delegate seal keys and enrol operator keys; it
  has no second line

### 2.25 Capability Handle Theft

Attack:
an attacker steals a capability handle (from logs, a proxy, or a shared
client) and replays it from another caller, guesses a handle, or presents a
capability content hash as if it were a handle.

ML-DSA-87 capability tokens are too large for an HTTP header
([CHIO-PQ-1.md](CHIO-PQ-1.md) section 17). A client presents the token once,
in a request body, and receives a handle that later requests carry.

Existing controls:

- `POST /v1/capabilities/present` takes the token in the request body, in
  an envelope with exactly two members,
  `{"capability": <token object>, "caller_proof": "<proof>"}`, and
  returns a random 32-byte handle, sent as `caph1.` followed by 64
  lowercase hex characters
- the server stores only the SHA-256 hash of the handle, and the handle is
  valid only for the verified source that presented the token: the mTLS
  peer certificate fingerprint, or a proof of possession under the
  capability's subject key (then required on every use), or both
- a bearer token, API key, cookie or plain session never binds a handle, and
  a caller with no verified source is refused at presentation, with no
  loopback or development exemption
- a handle lives at most 900 seconds: it expires at the smaller of the
  token's expiry and the configured lifetime after presentation; operators
  may lower the lifetime to as little as 30 seconds, but may not raise it;
  expiry, revocation, issuer status and scope are
  checked again on every use
- `X-Chio-Capability` carries only the handle; there is no query-parameter
  fallback
- a content hash may identify a token; it never authorises one (negative
  vector 8)
- DPoP and subject proofs never travel in an HTTP header; they name the
  sender key by `agent_key_id`; a per-request proof is presented in the
  body of `POST /v1/proofs/present` for a `prfh1.` proof handle that is
  single use, lives at most 60 seconds and is bound to the method, path,
  query and body digest; the next request carries only that handle, in
  `x-chio-proof-handle`; a proof is accepted only for a capability the same
  subject key has already presented to that process
- a client compares the unauthenticated `GET /v1/proofs/authority` value
  with its own configured value and refuses on any difference
- handles are per process, so the sidecar runs as exactly one replica for
  the alpha; `chio api protect` refuses to start with more than one declared
  replica until a PostgreSQL handle store exists, and declaring fewer
  replicas than are actually running allows proof replay (`TODO(pq-code)`:
  card a8n specifies the replica check and is not built; cards a8a-6 and
  a8i-2 specify these routes; they are specified and not yet shipped)

Required mitigations:

- servers **MUST** refuse a handle presented by any caller whose verified
  source differs from the one that presented the token
- servers **MUST** refuse a capability content hash, token id or token JSON
  in `X-Chio-Capability`; a bare 64-hex-character value is malformed
- servers **MUST** draw handles from a cryptographic random source and
  **MUST NOT** derive them from the token
- grants for sensitive operations **SHOULD** also require DPoP, so a handle
  alone is not enough

Residual risk:

- an attacker who controls the presenting connection or the subject key can
  use the handle, as it could use the token
- a handle stays usable for up to the configured lifetime (at most 900
  seconds) unless the token expires or
  the capability is revoked

### 2.26 Exempt-Format And Wrapper Key Confusion

Attack:
an attacker gets a signature over a JWS signing input or a DSSE
pre-authentication encoding accepted as a signature over a 152-byte wrapper,
or the reverse. Other forms are a request to a remote signer to sign raw
bytes of the attacker's choice, and an external identity provider's classical
JWT accepted as a Chio-issued JWT.

Existing controls:

- the message spaces are disjoint: byte 23 of every wrapper is `0x00`, a JWS
  signing input never contains `0x00`, and a DSSE input opens with `DSSEv1 `
  ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 4)
- the exempt signing call checks the shape at run time and refuses anything
  that starts with the wrapper prefix
- a key is enrolled for wrapper schemas or for exactly one exempt format; it
  is refused for the other (negative vector 10)
- a role signer refuses any wrapper whose schema digest is not assigned to its
  role, and a remote signer applies the same check
- no helper signs raw caller text

Required mitigations:

- remote signers **MUST** accept only a 152-byte message with the wrapper
  prefix, unless configured for one exempt format, in which case they
  **MUST** accept only that format
- verifiers **MUST** refuse a wrapper of any length other than 152 bytes or
  with any prefix other than the v2 prefix, before any cryptographic check
- JWT verifiers **MUST** select the expected issuer and key from their own
  configuration, never from the JWS header; a Chio-issued JWT uses `alg`
  `ML-DSA-87` and `kid` equal to the signing key's `KeyId`
- a JWT from an external identity provider **MUST NOT** be accepted where a
  Chio-issued artifact is expected

Residual risk:

- external identity-provider JWTs may use classical algorithms (register row
  14); their authenticity rests on the provider's key

### 2.27 ML-DSA-87 Lattice Break (Accepted Residual)

Attack:
a cryptanalytic or implementation break lets an attacker forge ML-DSA-87
signatures under keys that are already enrolled. Chio accepts this as a
residual risk. It has no second line for live authorisation, because a
second signature on every artifact would cost more than Chio can carry.

What survives the break:

- **Releases.** A release manifest also needs an SLH-DSA seal from the
  release-seal key, so a forged release does not verify.
- **The sealed archive.** Receipts under a sealed checkpoint head stay
  `archive-verified`. A forged head has no valid seal, and a forged
  revocation cannot void history under an earlier sealed head.
- **The cold root.** The cold root is SLH-DSA, so its delegations and
  enrolments stand, and it can enrol a replacement suite with a
  `chio.suite-succession.v1` statement ([CHIO-PQ-1.md](CHIO-PQ-1.md) section
  13).

What does not survive:

- capabilities, delegation links, and quorum certificates
- DPoP proofs and session traffic authentication, including `Profile::Chio`
  certificates
- receipts and key-log events anchored after the most recent sealed head
- leaf-key enrolment and rotation, which rest on the operator key's ML-DSA-87
  signature
- `Suspend` and provisional revocations, which a forger can emit (section
  2.21)
- Chio-issued JWTs and other exempt-format signatures

Existing controls:

- hedged signing, a post-sign self-check, and one full verification path
  ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 2)
- known-answer, Wycheproof, and cross-implementation tests on every verifier
- the seal on the three subject classes of section 2.13

Required mitigations:

- deployments that rely on archive evidence **MUST** run trust mode B and
  **MUST** require `archive-verified`
- after a break is known, operators **MUST** stop accepting
  `signature-verified` results as evidence and **SHOULD** request a seal on
  demand so the newest honest receipts are covered before the break is
  exploited
- operators **MUST** keep the cold root offline and recoverable, because it
  is the path to a replacement suite

Residual risk:

- live authorisation is forgeable until a replacement suite is enrolled and
  deployed
- a seal made after the break vouches for the head the local log store held;
  it does not show that every ML-DSA-87 signature under that head was honest

## 3. Transport Security Requirements

Every TLS configuration in Chio is built in `chio-tls` and nowhere else. It
offers two profiles ([CHIO-PQ-1.md](CHIO-PQ-1.md) section 14):

- **`Profile::Chio`**, for internal links between Rust processes in Chio:
  TLS 1.3 only, key-exchange group `MLKEM1024` only (pure, no hybrid), and
  ML-DSA-87 certificates from `chio-pki` (root and leaf, 7-day leaves).
- **`Profile::External`**, for listeners that non-Rust SDKs, browsers and
  other third-party clients reach: TLS 1.3, group `X25519MLKEM768` or `SECP384R1MLKEM1024`
  required, and WebPKI certificates (register rows 12 and 13). Browser-facing
  listeners use P-384 leaf keys. Chain accounts are a separate boundary
  (register row 1).

There are no Chio KEM keys outside TLS, no HPKE, and no sealing of data to a
recipient key.

Transport requirements are surface-specific. The matrix below defines the
minimum rules.

| Surface | TLS requirement | mTLS requirement | DPoP requirement | When transport security is absent |
| --- | --- | --- | --- | --- |
| Native Chio direct transport | **MUST** use TLS for any cross-host or untrusted-network deployment, with `Profile::Chio`. Same-host UDS or loopback development **MAY** omit TLS. | **MUST** use mTLS when the remote peer identity is itself part of the authorization trust decision or when operators cross an untrusted boundary. | **MUST** use DPoP whenever the matched grant requires it. | Only same-host UDS or loopback development is conformant. Otherwise the deployment is nonconformant and capability/session material is considered exposed. |
| Hosted MCP HTTP (`/mcp`) | **MUST** use TLS for any remote or non-loopback deployment: `Profile::External` for third-party clients and browsers, `Profile::Chio` when both ends are Chio. Plain HTTP is only for loopback or explicit test harnesses. | **MUST** use mTLS when the active sender-constrained session profile binds to an mTLS thumbprint. Otherwise mTLS is optional, not universal. | **MUST** use DPoP when the active sender-constrained profile or downstream matched grant requires it. Proofs travel in the request body. Missing required proof is a denial, not a downgrade. | Remote plaintext deployment is nonconformant. Session ids, capability handles, proofs, and authority material are treated as observable and replayable. |
| Trust-control HTTP (`/v1/...`) | **MUST** use TLS for any remote or non-loopback deployment, with `Profile::Chio` between Chio services. Plain HTTP is only for local development and test harnesses. | **MUST** use mTLS for operator-internal service-to-service deployments that rely on transport identity rather than bearer auth alone. | DPoP is not the primary trust-control transport mechanism today. If sender-constrained issuance inputs are used, the receiving profile **MUST** preserve their required proof semantics downstream. | Remote plaintext deployment is nonconformant and downgrades issuance, revocation, and receipt-query confidentiality and authenticity to local-dev-only posture. |
| Kernel-to-tool transport | Same-host UDS **SHOULD** be preferred. If TCP or another network transport is used, TLS is implicit in the mTLS requirement, with `Profile::Chio` for internal Rust-to-Rust links. | Cross-host or cross-process TCP transport **MUST** use mTLS. Same-host UDS does not need mTLS because the OS path is the authenticated boundary. | DPoP does not replace kernel-to-tool transport authentication. Sender proof binds the caller to the capability, not the tool server to the kernel. | Unauthenticated network transport is nonconformant for production. Tool identity and confidentiality are not established. |

`TODO(pq-code)`: confirm which profile each listener and client uses, from the
WS4 `chio-tls` call-site list.

Additional rules:

- A TLS configuration built outside `chio-tls` is nonconformant.
- A `Profile::Chio` endpoint **MUST NOT** offer or accept any group other
  than `MLKEM1024`, or any TLS version other than 1.3.
- Attestation alone never substitutes for sender proof. If a profile binds an
  attestation digest, it **MUST** still pair that with DPoP or mTLS continuity
  over the same request.
- A deployment **MUST NOT** claim production-grade impersonation resistance,
  confidentiality, or replay resistance when it intentionally operates on
  plaintext remote transports.
- If a required transport security property is missing, the implementation
  **MUST** deny the request or restrict the deployment to an explicitly local
  development posture.

## 4. Implementation Guidance

- Same-host development can rely on loopback or UDS transport, but that is a
  deployment carve-out, not a general weakening of the production rules.
- Cross-host deployments should treat sender constraint and transport
  authentication as complementary:
  transport authentication proves the service identity; DPoP proves caller
  possession of the sender-bound key.
- Tool servers are not made safe by transport security alone. Chio mediation
  protects admission and auditability, but host-level sandboxing remains the
  operator's responsibility.
- Pick one trust mode per verifier. Use mode A (pinned role keys) for tests
  and single-node development, and mode B (pinned cold root) wherever
  evidence must outlive a key compromise or an ML-DSA-87 break.
- Treat `signature-verified` and `archive-verified` as different answers.
  Ask for the one the decision needs, and never collapse them into a single
  success flag.
- Pass the expected role and the trusted issuers to every verifier call.
  There is no default trust set.
- Run the checkpoint sealer as its own process on its own key, and keep the
  cold root offline.
- Present capabilities by handle over HTTP. Never log or forward a handle,
  and never use it from a caller other than the verified source that
  obtained it.
- Record a third-party artifact (a TEE quote, an attestation, a WebAuthn
  assertion) by its digest and its register tag, never by an algorithm
  member.
- State Chio's security level only in the words of the security claim at the
  top of this document.

## 5. Machine-Readable Register

`spec/security/chio-threat-model.v1.json` is the normative machine-readable
representation of:

- the minimum threat set
- the mitigation and residual-risk mapping for each threat
- the transport requirements per surface

Implementations and future standards work **SHOULD** treat that artifact as the
stable registry for the shipped threat model.

`TODO(pq-code)`: the JSON register still lists `pq_signature_downgrade` and
lacks the threats added in sections 2.13 and 2.21 to 2.27. Each entry is tied
to a conformance test and an evidence file by
`scripts/check-threat-coverage.sh`, so the JSON changes land with those tests.
