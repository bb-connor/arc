# Docs follow-the-code checklist (chio-pq-1)

Owner: chio-docs. Generated 2026-12-11 from the `TODO(pq-code)` markers on arc `project/pq-spec` and chio-world `pq/docs`, plus the generated artifacts in `docs-inventory.md` section 8. Purpose: wave 9 closes each item mechanically once the named wave or card has merged.

How to use it:

- Work wave by wave. When a wave or card merges, close every row under it: read the merged code, replace the marker with the real value, and delete the marker.
- Line numbers are as of the commits named below and will drift. Find a marker again with `git grep -n 'TODO(pq-code)' -- <file>`.
- Assignment to a wave is by keyword and is a first pass. A row may close earlier or later than its heading says; move it if so.
- Done when `git grep -c 'TODO(pq-code)'` prints nothing in both trees and every item in section 2 is regenerated.


## 1. Summary

| Wave or card | Settles | arc | chio-world |
|---|---|---|---|
| C | Release signing and mirror (Phase C) | 16 | 30 |
| A7 | TLS track (A7, cards a7a to a7h) | 11 | 34 |
| A8 | HTTP transport and handles (A8, cards a8a to a8i) | 14 | 38 |
| W8 | Regenerated artifacts (wave 8 and after) | 7 | 189 |
| FRZ | Body freeze (after wave 1) | 58 | 89 |
| W1 | Wave 1 core suite | 7 | 62 |
| W2 | Wave 2 kernel, keyring and federation | 7 | 22 |
| W35 | Waves 3 to 5 (kernel, adapters, anchor, stores, proof room) | 14 | 28 |
| W6 | Wave 6 products and CLI | 7 | 4 |
| W7 | Wave 7 SDKs, examples and tests | 4 | 12 |
| W9 | Wave 9 doc review (no code dependency) | 102 | 61 |
| | **Total** | 247 | 569 |

## 2. Generated artifacts (never hand-edited; regenerate, then check the prose around them)

| Artifact | Regenerate with or from | When |
|---|---|---|
| arc `spec/schemas/registry.json`, key, signature, receipt, capability and anchor schemas | WS5 schema work (plan A3 `encodings.schema.json`) | Body freeze, then wave 8 |
| arc `spec/security/chio-threat-model.v1.json`, `coverage.yaml`, threat tests and evidence | WS7 (eight new threats; `pq_signature_downgrade` removed) | Wave 8 |
| arc `spec/security/chio-classical-boundary-register.v1.json` | Cards a5 and a7g (rows 1 to 20) | Phase A |
| arc `spec/wire-schemas.lock`, signed-artifact examples, `tests/bindings/vectors/` | `cargo xtask regen-signed --write` | Wave 8 |
| arc IETF `draft-whelan-chio-protocol-01` xml, txt, pdf, `generated/appendix-a.md`, `appendix-b.md`, Makefile `REV` | `spec/ietf` build tooling | Wave 9 |
| arc `docs/assets/*.svg` (10 diagrams) | Redraw by hand | Wave 9 |
| arc `docs/security/trust-boundary-inventory.json`, `http-ingress-contracts.json`, `threat-coverage`, `formal/COVERAGE`, `reference/generated` | Their generators | Wave 8 |
| arc `docs/standards/CHIO_SETTLE_SOLANA_RELEASE_EXAMPLE.json` | Delete (card a8d) | Phase A |
| chio-world `src/components/docs/snippets.generated.ts` | Snippet sync from the chio source | After the mirror |
| chio-world figures (FrostQuorum, HybridSignature, EvidenceFlow, KeyLifecycle, AdmissionGate, ReceiptEnvelope, AnnotatedCapability, AnnotatedReceipt, DisclosureProjection, AnchorFanout, SettlementAxes, DoctorProbes, ReleaseProvenance, CardVerification, FederationMethods) | Redraw | After the cutover |
| chio-world `src/app/docs/reference/cli/*` | `bun run docs:cli` from `src/data/cli/*` and `cli-help.generated.json` (captured help) | Wave 6, after the mirror |
| chio-world transcripts, captured examples, `src/data/examples/*.json`, `public/examples/*`, `src/app/docs/examples/_pricing/*.json`, `src/data/atlas/issuers.ts` | Capture scripts (`scripts/process-examples/*`, `capture-receipt-workflow.py`, `capture-metered-service.py`, `prepare-security-broker-host-capture.py`, `scripts/transcripts/*`); the scripts still write `kernel.pub` or `kernel-public-key.txt` and need the `kernel-key-id.txt` convention first | After the mirror |
| chio-world `receipt-fields.generated`, `receipt-vectors.generated`, `capability-vectors.generated`, `formal.generated.ts` | Their sync scripts | After the mirror |
| chio-world `docs/security-docs/source-manifest.json`, then the claims pin | `scripts/sync-security-source.py`, then re-pin; clears the 17 `check-security-claims.py` errors | After the mirror |
| chio-world `src/data/docs/catalog.generated.json` (feeds llms.txt) | Catalog generator | Before the pq/docs merge |
| chio-world agentic-os packaged excerpts | `scripts/render-agent-os-docs.py` | Before the pq/docs merge |

## 3. Open design items (not code; need a ruling)

- Selective disclosure: what a presentation hides (see `spec/CHIO_SELECTIVE_DISCLOSURE.md` 8.1). With chio-lead.
- Card A8a: the request body shape (bare token or `{capability, keys}`) is pending. Samples have no unauthenticated path (ruled). They wait for a CLI command that presents a token with a subject proof and prints the handle. The proof handle endpoint and form come from card a8i-2. The Envoy header is `x-chio-capability-handle` (card a8a-5). The cluster peer signature moves to a signed body (card a8j).
- Selective disclosure: ruled pending one code read. BBS is deleted and no Merkle root is added. A presentation is full signed receipts plus a holder-signed `chio.sd.presentation.v1`. The rewrite of `spec/CHIO_SELECTIVE_DISCLOSURE.md` is held until research confirms.
- Roles for signed configuration files, model cards, agent passport keys, and the second signer of `chio.workflow-receipt.v1`. On the body-freeze list.

## 3a. Held Sigstore and Rekor items (lead ruling 2026-12-11: they stay until their code card lands)

| Item | Closes with | Card |
|---|---|---|
| arc `crates/economy/chio-anchor/README.md`: the Rekor witness lane | Delete the lane text when `witness/rekor.rs` is deleted | Cutover wave 4, the chio-anchor wave card (not written yet; a8s section 5, `cards/cutover-wave-items.md`). a1b is cancelled |
| arc `crates/core/chio-adversarial-suite/cases/README.md`: the sigstore cases | Rewrite when the cases are removed or relabelled | The cutover wave card that holds chio-attest-verify, in the change that deletes its Sigstore module (`cards/cutover-wave-items.md`). Cases 001, 003, 004 and 005 become pinned-key and digest mismatches, 002 (Rekor entry) is deleted, a model-card case is added, and the class `sigstore_bundle_payload_mismatch` is renamed (proposed `signed_artifact_payload_mismatch`). Not a4b |
| arc `spec/errors/registry.yaml`: `doctor-cosign-stale` | Delete with the guard Sigstore doctor probe | Cutover wave 6, the chio-cli wave card, with `chio attest supply-chain verify` and the `chio guard` Sigstore flags. The guard verifier (chio-guard-registry) goes in wave 4 |
| chio-world `security/release-integrity`, `reference/cli/attest`, `reference/cli/complete`: deleted Sigstore subcommands and flags | Regenerate the CLI pages after wave 6 | Cutover wave 6, the chio-cli wave card |
| arc `docs/security/threat-coverage.md` lines 47-50 and 61: the five sigstore case ids and the class name | Update with the adversarial-suite change; check first whether the file is generated | Same card as the adversarial cases |
| arc `crates/trust/chio-attest-verify/ARCHITECTURE.md`: Sigstore module | Delete the Sigstore text with the module | Same card as the adversarial cases |
| TUF root refresh job (`tuf-rebake.yml` and its script), and any doc that describes it | Delete the doc text with the job | Same wave as the chio-attest-verify Sigstore deletion |
| chio-world `economy/anchoring`: the Rekor lane | Edit with the chio-anchor change | Cutover wave 4, the chio-anchor wave card |

## 3b. Phase A cards that change docs on main (2026-12-12)

| Card | Docs effect | Status on pq-spec / pq/docs |
|---|---|---|
| a8w (trust dashboard relay panels removed) | Any page describing the four relay observability and alert panels in the dashboard | None found in either tree (git grep, 2026-12-12). The `chio pheromone relay alert` CLI pages and the relay runbook stay; the reports are files written by the CLI |
| a8u (anchor proof bundle pin) | Replaces the snippet in arc `docs/guides/ECONOMIC-LAYER.md` lines 158-171 | pq-spec does not touch those lines; the a8u PR carries the edit |

## 3c. Escrow passages held for card c3's final revision (arc)

`contracts/README.md` lines 34, 127, 166; `docs/standards/CHIO_SETTLE_PROFILE.md` 27, 69, 113, 120; `docs/release/CHIO_SETTLE_RUNBOOK.md` "Release" (61) and "Timeout, Refund, And Reorg Recovery" (104); `docs/guides/ECONOMIC-LAYER-OVERVIEW.md` 689, 698; `docs/guides/ECONOMIC-LAYER.md` 219; `spec/PROTOCOL.md` 5176-5177; `CHIO_WEB3_DEPLOYMENT_PROMOTION.md` 195-196; `CHIO_WEB3_MAINNET_CUTOVER_CHECKLIST.md` 23. Not yet owned: `docs/adr/ADR-0015`, `docs/market/ARCHITECTURE.md` and `MECHANISMS.md` (old function names), `CHIO_WEB3_PARTNER_PROOF.md`, the `CHIO_WEB3_READINESS_AUDIT.md` gas table, `PARTNER_PROOF.md:95`, `GAP-ANALYSIS.md:148,166`, and the standards JSON (card c6).

## 4. Markers by wave

### C: Release signing and mirror (Phase C) (46)

| Where | What to confirm |
|---|---|
| `arc:docs/compliance/pci-dss-v4.md:59` | confirm whether `crates/trust/chio-signing-remote` and HashiCorp Vault Transit support ML-DSA-87 \| partial \| No AWS KMS signing backend \| Key management for PAN \| |
| `arc:docs/install/BINARY_DISTRIBUTION.md:92` | confirm the verify-release.sh interface, from WS6. |
| `arc:docs/install/PUBLISHING.md:202` | owner decision 6, which KMS account holds the release |
| `arc:docs/install/PUBLISHING.md:204` | owner decision 7, who holds the cold project root and the |
| `arc:docs/install/PUBLISHING.md:229` | the sealing host setup |
| `arc:docs/install/PUBLISHING.md:244` | the environment name and the KMS trust |
| `arc:docs/install/PUBLISHING.md:402` | the `verify-release.sh` invocation for an unsealed candidate. |
| `arc:docs/install/PUBLISHING.md:584` | the workflow step that calls the KMS, which depends on owner |
| `arc:docs/install/PUBLISHING.md:640` | the module manifest schema id and the publisher enrolment |
| `arc:docs/install/VERIFY.md:104` | the exact interface of `verify-release.sh`, from WS6. The |
| `arc:docs/install/VERIFY.md:133` | confirm MANIFEST=chio-0.2.0-alpha.1.release.json |
| `arc:docs/install/VERIFY.md:166` | where `verify-release.sh` stores the accepted sequence |
| `arc:docs/install/VERIFY.md:40` | root KeyId, published after the project root ceremony |
| `arc:docs/install/VERIFY.md:98` | the enrolment statement schemas for the builder key and the release-seal key. |
| `arc:spec/CHIO-PQ-1.md:392` | link the published table. |
| `arc:spec/PROTOCOL.md:678` | the release-manifest |
| `chio-world:docs/releases/cli-installer.md:39` | manifest, signature, seal and project key directory file names, the manifest schema id, and the point at which the release is published, from the release runbook. |
| `chio-world:docs/releases/cli-installer.md:48` | the exact verify-release.sh arguments, from the release runbook. |
| `chio-world:src/app/docs/deployment/container-images/page.tsx:123` | confirm chio release verify and its --evidence option survive the release-manifest cutover, or point to the manifest entry instead. */} The blocks below quote the file... |
| `chio-world:src/app/docs/deployment/container-images/page.tsx:59` | the image entry layout in the release manifest (the jq path below), the verify-release.sh interface and its output come from the release runbook. |
| `chio-world:src/app/docs/deployment/secrets-keys/page.tsx:232` | link the public suite spec, https://github.com/backbay-labs/chio/blob/main/spec/CHIO-PQ-1.md sections 7 and 9; the link goes live at the 0.2.0-alpha.1 mirror. Confirm ... |
| `chio-world:src/app/docs/deployment/secrets-keys/page.tsx:82` | confirm the default backend type name and the wrapped-signing helper that replaces sign_canonical_with_backend. Confirm which KMS and HSM products support ML-DSA-87. |
| `chio-world:src/app/docs/economy/onchain-settlement/page.tsx:101` | the contract source link goes live at the 0.2.0-alpha.1 mirror. |
| `chio-world:src/app/docs/formal/release-evidence.tsx:4` | confirm `chio release verify --evidence formal` survives the release-manifest cutover and regenerate this output from it. The manifest lines below follow the release m... |
| `chio-world:src/app/docs/guard-platform/capabilities/page.tsx:185` | spec link https://github.com/backbay-labs/chio/blob/main/spec/CHIO-PQ-1.md goes live at the 0.2.0-alpha.1 mirror; add it here then. |
| `chio-world:src/app/docs/guard-platform/config/page.tsx:118` | confirm the signing_key encoding (hex seed) and whether a KMS reference is accepted here after cutover. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:297` | the CHIO-PQ-1.md link goes live at the 0.2.0-alpha.1 public mirror. |
| `chio-world:src/app/docs/node/guard-registry/page.tsx:155` | confirm the publish flag and manifest member names, and where chio guard sign writes its signature. |
| `chio-world:src/app/docs/node/guard-registry/page.tsx:197` | name the source file and tests for the publisher-signature path. */}</li> |
| `chio-world:src/app/docs/node/guard-registry/page.tsx:26` | the guard publisher signature mechanism on this page (schema id, where the signature travels, CLI flags, type and error names, tests) is unconfirmed. Fix every marked ... |
| `chio-world:src/app/docs/reference/bindings-api/page.tsx:229` | the CHIO-PQ-1.md link goes live at the 0.2.0-alpha.1 mirror. |
| `chio-world:src/app/docs/reference/cli/attest/page.tsx:103` | regenerate from the new CLI help; chio attest supply-chain (Sigstore) is deleted; releases verify with verify-release.sh |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:4049` | regenerate from the new CLI help; chio attest supply-chain (Sigstore) is deleted; releases verify with verify-release.sh |
| `chio-world:src/app/docs/reference/protocol/page.tsx:321` | this link goes live at the 0.2.0-alpha.1 public mirror. |
| `chio-world:src/app/docs/reference/protocol/page.tsx:914` | add the release-manifest schema id from the release runbook. |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:994` | the CHIO-PQ-1 link goes live at the 0.2.0-alpha.1 mirror. |
| `chio-world:src/app/docs/security/post-quantum-signatures/page.tsx:19` | the CHIO-PQ-1.md link goes live at the 0.2.0-alpha.1 public mirror. |
| `chio-world:src/app/docs/security/release-integrity/page.tsx:111` | replace each condition below with the exact message and exit code verify-release.sh prints. |
| `chio-world:src/app/docs/security/release-integrity/page.tsx:59` | publish the root KeyId here after the project root ceremony. |
| `chio-world:src/app/docs/security/release-integrity/page.tsx:62` | the exact verify-release.sh interface and the signature, seal and key-directory file names come from the release runbook. Check these commands against the script once ... |
| `chio-world:src/app/docs/security/release-integrity/page.tsx:75` | where verify-release.sh stores the highest accepted sequence number, and how a first-time verifier learns the current minimum. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:164` | confirm these ids and their authority roles at the wave-1 body freeze, and the published schema directory name. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:166` | the CHIO-PQ-1.md link goes live at the 0.2.0-alpha.1 mirror. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:224` | the quorum module paths are unconfirmed; update them to the chio-federation quorum module after cutover. These links go live at the 0.2.0-alpha.1 mirror. |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:229` | confirm these source paths after the BBS code is removed. These links go live at the 0.2.0-alpha.1 mirror. |
| `chio-world:src/app/docs/swarms/witness-chains/page.tsx:58` | confirm whether a bare 64-hex KeyId issuer is still accepted beside did:chio:<KeyId>, and the trusted-set field name. */} so publish revocations in the exact represent... |

### A7: TLS track (A7, cards a7a to a7h) (45)

| Where | What to confirm |
|---|---|
| `arc:docs/operations/PQ-CUTOVER-OPERATOR-NOTES.md:32` | option name, cards a7a and a7e. |
| `arc:docs/operations/PQ-CUTOVER-OPERATOR-NOTES.md:38` | option names, cards a7a and a7e. |
| `arc:docs/operations/PQ-CUTOVER-OPERATOR-NOTES.md:47` | the negotiated provider and groups, card a7g. |
| `arc:docs/reference/SIEM_INTEGRATION_GUIDE.md:78` | confirm the root store (`webpki-roots` or the native store) that `chio-tls` uses for exporters. |
| `arc:docs/release/RISK_REGISTER.md:14` | confirm whether the fanout lane can be gated, from the WS3 iroh work. Upstream FR: see the anchor in fanout.rs + ADAPTER-SPEC section 7. RE-RATE TRIGGER: re-rate to HI... |
| `arc:docs/security/http-transport.md:27` | name the key types `chio-tls` accepts for an |
| `arc:docs/security/signed-json-boundaries.md:171` | confirm the quorum-certificate store's reader inventory. |
| `arc:spec/CHIO-PQ-1.md:528` | the option name, from cards a7a and a7e. |
| `arc:spec/CHIO-PQ-1.md:532` | option names, from cards a7a |
| `arc:spec/CHIO_BILATERAL_COSIGN_INVOCATION.md:326` | confirm the `quorum-certificate` anchor value against |
| `arc:spec/SECURITY.md:1186` | confirm which profile each listener and client uses, from the |
| `chio-world:src/app/docs/cluster/peer-auth/page.tsx:52` | confirm the trust serve flags that load the chio-pki node leaf and the cluster root, and whether the keyed digest stays once the mutual Profile::Chio channel binds the... |
| `chio-world:src/app/docs/concepts/federation-swarms/page.tsx:261` | the swarms/frost route is being rewritten as the quorum-certificate page; update this href when its slug changes. |
| `chio-world:src/app/docs/concepts/interposition/page.tsx:67` | this curl sample sends no client certificate and no proof of possession, so card A8a refuses the presentation with 401. Add the verified-source flags once card A8i fix... |
| `chio-world:src/app/docs/concepts/sovereign-cognition/page.tsx:40` | replace figure; AdmissionGate should show PeerAuthV1 between the QUIC handshake and the gate. |
| `chio-world:src/app/docs/deployment/azure/page.tsx:199` | this curl sample sends no client certificate and no proof of possession, so card A8a refuses the presentation with 401. Add the verified-source flags once card A8i fix... |
| `chio-world:src/app/docs/deployment/cloud-run/page.tsx:165` | this curl sample sends no client certificate and no proof of possession, so card A8a refuses the presentation with 401. Add the verified-source flags once card A8i fix... |
| `chio-world:src/app/docs/deployment/ecs/page.tsx:171` | this curl sample sends no client certificate and no proof of possession, so card A8a refuses the presentation with 401. Add the verified-source flags once card A8i fix... |
| `chio-world:src/app/docs/deployment/kubernetes/page.tsx:135` | confirm the webhook listener is built by chio-tls Profile::External, and its TLS version and group list. |
| `chio-world:src/app/docs/deployment/sidecar/page.tsx:181` | this curl sample sends no client certificate and no proof of possession, so card A8a refuses the presentation with 401. Add the verified-source flags once card A8i fix... |
| `chio-world:src/app/docs/economy/cognition-hosted/page.tsx:79` | confirm how the hosted sidecar loads its chio-tls Profile::External configuration. |
| `chio-world:src/app/docs/economy/compliance-certificates/page.tsx:230` | regenerate snippet compliance-certificate-body from the chio source after cutover; it still shows Ed25519 or embedded public-key material. |
| `chio-world:src/app/docs/economy/compliance-certificates/page.tsx:233` | regenerate snippet compliance-certificate from the chio source after cutover; it still shows Ed25519 or embedded public-key material. |
| `chio-world:src/app/docs/economy/compliance-certificates/page.tsx:235` | confirm the certificate's signer and signature member names after cutover. */}</p> |
| `chio-world:src/app/docs/economy/cross-org-swarms/page.tsx:156` | replace figure. FrostQuorum still draws a FROST group signature and key generation; the caption below describes the quorum certificate. |
| `chio-world:src/app/docs/economy/cross-org-swarms/page.tsx:239` | confirm the renamed bind_quorum_authorization_to_predicate, VerifiedQuorumAuthorization and the quorum-certificate consistency anchor value. |
| `chio-world:src/app/docs/examples/openapi-sidecar/page.tsx:74` | this curl sample sends no client certificate and no proof of possession, so card A8a refuses the presentation with 401. Add the verified-source flags once card A8i fix... |
| `chio-world:src/app/docs/federation/assurance/page.tsx:112` | confirm the quorum-certificate conformance test file name after cutover. |
| `chio-world:src/app/docs/federation/iroh-transport/page.tsx:111` | confirm the iroh feature set and the provider injection API after cutover. |
| `chio-world:src/app/docs/guides/api-middleware/page.tsx:115` | the denial reason for an unknown handle, which card A8a does not name. This curl sample sends no client certificate and no proof of possession, so card A8a refuses the... |
| `chio-world:src/app/docs/guides/bootstrap-federated-trust/page.tsx:249` | confirm the partner-card member names for key ids and the pk1. keys, and the iroh-lane peer authentication (chio.federation.transport.peer-auth.v1). |
| `chio-world:src/app/docs/guides/connect-an-application/page.tsx:235` | the denial reason for an unknown handle, which card A8a does not name. This curl sample sends no client certificate and no proof of possession, so card A8a refuses the... |
| `chio-world:src/app/docs/guides/http-framework-middleware/page.tsx:88` | confirm which listener serves present for the framework adapters (card A8a-3) and the denial reason for an unknown handle, which card A8a does not name. These curl sam... |
| `chio-world:src/app/docs/guides/wrap-mcp-server/page.tsx:435` | name the serve-http flags that load the chio-tls listener profile. |
| `chio-world:src/app/docs/integrations/a2a-adapter/page.tsx:144` | regenerate the builder sample if the TLS root and mTLS client methods move into chio-tls, and state which client key types Profile::External accepts. |
| `chio-world:src/app/docs/integrations/envoy-ext-authz/page.tsx:241` | confirm the adapter header name (x-chio-capability-token or X-Chio-Capability), which listener serves POST /v1/capabilities/present behind Envoy, per cards A8a and A8a-2. |
| `chio-world:src/app/docs/node/mcp-edge/page.tsx:111` | confirm whether serve-http terminates Profile::External itself (the tls-cert and tls-key flags) and whether the trusted-proxy recipe stays the main path. |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:4525` | regenerate from the new CLI help; iroh endpoint key is boundary-register row 11 |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:4568` | regenerate from the new CLI help; iroh endpoint key is boundary-register row 11 |
| `chio-world:src/app/docs/reference/cli/pheromone/page.tsx:115` | regenerate from the new CLI help; iroh endpoint key is boundary-register row 11 |
| `chio-world:src/app/docs/reference/cli/pheromone/page.tsx:158` | regenerate from the new CLI help; iroh endpoint key is boundary-register row 11 |
| `chio-world:src/app/docs/swarms/frost/page.tsx:43` | confirm the certificate member names and layout at the wave-1 body freeze. |
| `chio-world:src/app/docs/swarms/relay/page.tsx:203` | confirm the relay templates load the chio-pki leaf and terminate Profile::Chio themselves. |
| `chio-world:src/components/docs/DocsSurface.tsx:294` | the page is Quorum Certificates; move to a quorum-certificate slug with a redirect |
| `chio-world:src/lib/docs-nav.ts:455` | move to a quorum-certificate slug with a redirect |

### A8: HTTP transport and handles (A8, cards a8a to a8i) (52)

| Where | What to confirm |
|---|---|
| `arc:docs/install/PUBLISHING.md:629` | how the sidecar workflow passes its digest to the release manifest, and whether the builder signature is also stored as an OCI referrer. |
| `arc:docs/operations/PQ-CUTOVER-OPERATOR-NOTES.md:77` | flag name, from the OAuth handle card. |
| `arc:docs/security/http-ingress-contracts.md:44` | add the presentation route to the method and matched-path |
| `arc:docs/security/mcp-edge-authorization-audit.md:132` | re-run `chio-mcp-remote lib tests::local_authorization::local_authorization_server_access_token_lifetime_is_bounded` after the handle change \| GAP \| |
| `arc:docs/security/mcp-edge-authorization-audit.md:24` | confirm the handle store's type and the code paths |
| `arc:docs/standards/CHIO_BOUNDED_OPERATIONAL_PROFILE.md:23` | confirm the static bearer path survives the opaque-handle change) \| not part of the recommended bounded security profile \| |
| `arc:docs/standards/CHIO_OAUTH_AUTHORIZATION_PROFILE.md:92` | the handle store schema and the lookup interface, from the opaque-handle card (a8b). |
| `arc:sdks/cpp/chio-drogon/README.md:50` | confirm the relay status codes against card a8a-3. |
| `arc:spec/CHIO_BILATERAL_COSIGN_INVOCATION.md:105` | confirm the member of the disclosure presentation that |
| `arc:spec/CHIO_SELECTIVE_DISCLOSURE.md:335` | register `chio.sd.presentation.v1` in |
| `arc:spec/HTTP-SUBSTRATE.md:206` | name the request member that carries the DPoP proof on |
| `arc:spec/PROTOCOL.md:1340` | confirm the `agent_key_id` member name and the body member that carries the proof on each HTTP surface. |
| `arc:spec/PROTOCOL.md:4219` | confirm the handle encoding and whether a signed claim set is stored at all. |
| `arc:spec/PROTOCOL.md:645` | the deny reason code for an unknown handle, which card A8a |
| `chio-world:src/app/docs/deployment/trust-control-plane/page.tsx:245` | cards A8a and A8a-2 serve this route on the Tower layer and on chio api protect, with an in-memory handle store, not on the trust-control service; confirm whether this... |
| `chio-world:src/app/docs/economy/bilateral-federation/page.tsx:253` | confirm the sender-constraint error string below once the DPoP proof names agent_key_id. */} Your |
| `chio-world:src/app/docs/economy/cognition-hosted/page.tsx:98` | confirm whether the hosted profile keeps the Chio-DPoP name anywhere (the reference lookup hint below still searches for it) and how the hosted API carries the DPoP bo... |
| `chio-world:src/app/docs/examples/http-go-cpp/page.tsx:139` | confirm that the middleware answers POST /v1/capabilities/present on the service port and relays it to the sidecar (cards A8a-2 and A8a-3). This curl sample sends no c... |
| `chio-world:src/app/docs/examples/http-jvm-dotnet/page.tsx:155` | confirm that the middleware answers POST /v1/capabilities/present on the service port and relays it to the sidecar (cards A8a-2 and A8a-3). This curl sample sends no c... |
| `chio-world:src/app/docs/examples/http-node/page.tsx:164` | confirm that the middleware answers POST /v1/capabilities/present on the service port and relays it to the sidecar (cards A8a-2 and A8a-3). This curl sample sends no c... |
| `chio-world:src/app/docs/examples/http-python/page.tsx:147` | confirm that the middleware answers POST /v1/capabilities/present on the service port and relays it to the sidecar (cards A8a-2 and A8a-3). This curl sample sends no c... |
| `chio-world:src/app/docs/examples/istio-ext-authz/page.tsx:75` | regenerate the example source files (kubernetes.py and the manifests) from the chio source after cutover, so the harness presents the grant and sends the handle. Confi... |
| `chio-world:src/app/docs/examples/trust-control/page.tsx:40` | regenerate run.py from the chio source after cutover (caller key, KeyId subject, present call). |
| `chio-world:src/app/docs/federation/colorado-sb-24-205/page.tsx:181` | confirm the DPoP member name and the test names after cutover. */}</td><td className="docs-td"><code>dpop_wrong_agent_key_rejected</code></td></tr> |
| `chio-world:src/app/docs/guides/connect-an-application/page.tsx:253` | confirm how the MCP edge takes a 25 KB capability as the session credential (presented once per session, not as a static bearer header); update withStaticBearer / with... |
| `chio-world:src/app/docs/guides/connect-hermes/page.tsx:80` | the plugin names its grant by CHIO_CAPABILITY_ID. Under present-then-handle an id or hash never authorizes a request; confirm whether the plugin presents the token to ... |
| `chio-world:src/app/docs/node/edges/page.tsx:185` | confirm verify_dpop_for_permission_preview reads the body proof and agent_key_id after cutover. |
| `chio-world:src/app/docs/node/embedded/page.tsx:112` | confirm whether ext_authz moves to the presented-handle flow and which header it reads. |
| `chio-world:src/app/docs/node/embedded/page.tsx:252` | add the handle-presentation tests (unknown handle, handle from another verified source, content hash presented as a handle) that card A8a lists once they exist. |
| `chio-world:src/app/docs/node/embedded/page.tsx:64` | regenerate the authority.rs snippet below once card A8a lands; it adds HttpAuthority::resolve_capability_handle in front of the lookup shown here. |
| `chio-world:src/app/docs/node/guard-registry/page.tsx:37` | confirm the guard-manifest schema id and whether the signature travels as an OCI referrer, a fourth descriptor, or a sidecar file. |
| `chio-world:src/app/docs/node/mcp-edge/page.tsx:205` | confirm the MCP edge carrier for the DPoP proof in the request body, whether the cnf member keeps the name chioSenderKey, and what binding id replaces jti for a locall... |
| `chio-world:src/app/docs/node/mcp-edge/page.tsx:253` | confirm the opaque-handle store, whether /oauth/jwks.json remains, and that any Chio-issued JWT here uses RFC 9964 JOSE (kty AKP, alg ML-DSA-87, kid = KeyId). |
| `chio-world:src/app/docs/reference/http-proxy/page.tsx:134` | regenerate the api-protect/* transcripts from the chio source after cutover (present route, capability handle, signer and sig1. receipts). |
| `chio-world:src/app/docs/reference/http-proxy/page.tsx:220` | the denial reason for an unknown handle, which card A8a does not name. The sample above presents under a bearer token only, which card A8a refuses with 401; add the ve... |
| `chio-world:src/app/docs/reference/http-substrate/page.tsx:816` | the denial reason for an unknown handle, which card A8a does not name. */}</li> |
| `chio-world:src/app/docs/reference/openapi-integration/page.tsx:473` | the denial reason for an unknown handle, which card A8a does not name. */}A valid handle satisfies the capability requirement, and the other configured runtime checks ... |
| `chio-world:src/app/docs/reference/protocol/page.tsx:1157` | confirm the projection version string, leaf and salt derivation, presentation schema id, and seed storage. |
| `chio-world:src/app/docs/reference/protocol/page.tsx:502` | the denial reason for an unknown handle, which card A8a does not name. |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:1014` | name the disclosure binding function and the presentation schema id. |
| `chio-world:src/app/docs/reference/sdk/go/page.tsx:1362` | regenerate this transcript from the chio source after cutover; the denial text names the capability handle. |
| `chio-world:src/app/docs/reference/sdk/jvm/page.tsx:657` | confirm whether ChioClient gains a presentCapability helper and its name. |
| `chio-world:src/app/docs/reference/sdk/python/page.tsx:1025` | confirm the client method that presents the token and the handle parameter name. */} Inspect <code className="docs-inline-code">result.verdict.is_allowed</code>; a den... |
| `chio-world:src/app/docs/reference/sdk/typescript/page.tsx:1328` | confirm the agent_key_id member name and the request-body member that carries the proof. |
| `chio-world:src/app/docs/security/market-boundary/page.tsx:39` | confirm consume_capability_dpop_admission takes the capability handle and the body proof after cutover. |
| `chio-world:src/app/docs/security/proof-of-possession/page.tsx:40` | the request-body member that carries the DPoP proof, from the HTTP substrate spec. |
| `chio-world:src/app/docs/security/proof-of-possession/page.tsx:43` | regenerate from the chio source after cutover. The dpop-proof snippet still shows agent_key as a full public key. |
| `chio-world:src/app/docs/security/proof-of-possession/page.tsx:91` | confirm the message names agent_key_id after the body freeze. */}</td><td>The proof was signed by a key other than the capability&apos;s subject</td><td>Sender-key mat... |
| `chio-world:src/app/docs/security/remote-signing/page.tsx:42` | confirm Vault Transit signs ML-DSA-87 in pure mode over the raw 152-byte wrapper, or remove this transport. */} Each holds its bearer credential or Vault token as a va... |
| `chio-world:src/app/docs/security/trust-roots/page.tsx:64` | regenerate authority_cases.rs from the chio source after cutover: ML-DSA-87 keys, KeyIds in the token body, and verify_dpop_proof reading the body proof with agent_key... |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:224` | confirm the salt length, the tree shape for a message count that is not a power of two, and the presentation encoding; then state exact sizes for the fixture. |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:49` | confirm the projection version strings, the leaf and salt derivation, the presentation schema id, and where the seed is stored. |

### W8: Regenerated artifacts (wave 8 and after) (196)

| Where | What to confirm |
|---|---|
| `arc:docs/protocols/ENVOY-EXT-AUTHZ-INTEGRATION.md:947` | replace with the wave-1 figure from `bench/budgets.toml`). Each receipt is about 6 KB. \| |
| `arc:docs/sdk/PYTHON.md:238` | confirm the field names against the regenerated Pydantic models, including whether `HttpReceipt` uses `signer`. |
| `arc:docs/security/http-ingress-contracts.md:13` | restate the extractor counts from the regenerated |
| `arc:docs/security/mcp-edge-authorization-audit.md:124` | name the function that replaces `sign_access_token` \| `TODO(pq-code)`: re-run `chio-cli mcp_auth_server mcp_serve_http_local_auth_server_supports_auth_code_and_token_... |
| `arc:spec/CHIO-PQ-1.md:687` | vector file names, from the wave-3 generator. |
| `arc:spec/ietf/CLAIMS.md:271` | record the draft source SHA-256 when the -01 renderings are regenerated. - **Re-review.** The whole -01 draft needs the source review that the |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:31` | generated/appendix-a.md and appendix-b.md (tools/render_vectors.py) |
| `chio-world:src/app/docs/cluster/authority/page.tsx:56` | public_key_hex columns and authority_trusted_keys may key on the 64-hex KeyId with the 2,592-byte key stored beside it; update the table names and the fence snippet wh... |
| `chio-world:src/app/docs/concepts/formal-assurance/page.tsx:202` | regenerate the formal-required-assumption-ids snippet from the chio source after cutover (ASSUME-ED25519 becomes ASSUME-MLDSA and ASSUME-SLHDSA). |
| `chio-world:src/app/docs/concepts/interposition/page.tsx:103` | the example host source still writes kernel-public-key.txt; regenerate it from the chio source after cutover so it writes kernel-key-id.txt, one 64-hex KeyId. |
| `chio-world:src/app/docs/concepts/model-cards/page.tsx:114` | replace figure. CardVerification (src/components/docs/figures/CardVerification and card-verification-model.ts) still draws the removed bundle path. |
| `chio-world:src/app/docs/concepts/model-cards/page.tsx:185` | regenerate from the chio source after cutover. The model-card/bind and model-card/missing-card transcripts still show the attestation wording. |
| `chio-world:src/app/docs/concepts/sovereign-cognition/page.tsx:44` | recapture admission_gate after the cutover so the run shows PeerAuthV1. |
| `chio-world:src/app/docs/concepts/trust-boundaries/page.tsx:87` | regenerate the chio-proof-claims snippet from the chio source after cutover, and confirm the reveal-set flag name below. |
| `chio-world:src/app/docs/concepts/trust-model/page.tsx:148` | restore the exact receipt-integrity assumption count once src/data/arc/formal.generated is regenerated with ASSUME-MLDSA and ASSUME-SLHDSA in place of ASSUME-ED25519. ... |
| `chio-world:src/app/docs/concepts/trust-model/page.tsx:41` | regenerate the four verify-pin samples from the chio source after cutover: the Rust helper name, the trusted-kernel key-id file and flag, and whether the result report... |
| `chio-world:src/app/docs/deployment/secrets-keys/page.tsx:80` | regenerate the SigningBackend trait excerpt from the chio source after cutover (signing-backend-trait). |
| `chio-world:src/app/docs/economy/anchoring/page.tsx:54` | the anchor CLI flags, output lines, registry function names and proof-bundle rules on this page are drafted from the plan; regenerate them from the chio source after c... |
| `chio-world:src/app/docs/economy/anchoring/page.tsx:64` | replace figure. AnchorFanout still draws a Rekor public-witness lane and calls the EVM lane the release path for settlement. |
| `chio-world:src/app/docs/economy/bilateral-federation/page.tsx:369` | regenerate this struct after cutover. The declared key is a 2,592-byte pk1. key that the receiver re-hashes to the KeyId it pins; signed bodies carry KeyIds, never ful... |
| `chio-world:src/app/docs/economy/bilateral-federation/page.tsx:429` | regenerate snippet federation-peer-struct from the chio source after cutover; it still shows Ed25519 or embedded public-key material. |
| `chio-world:src/app/docs/economy/bilateral-federation/page.tsx:681` | regenerate this schema after cutover; signer_public_key likely becomes a signer KeyId column. |
| `chio-world:src/app/docs/economy/bilateral-receipts/page.tsx:95` | regenerate cosigning-body-struct and dual-signed-receipt-struct from the chio source after cutover. |
| `chio-world:src/app/docs/economy/compliance-certificates/page.tsx:247` | regenerate snippet compliance-config from the chio source after cutover; it still shows Ed25519 or embedded public-key material. |
| `chio-world:src/app/docs/economy/contracts/page.tsx:117` | confirm whether SignedExportEnvelope renames signerKey to signer, and regenerate the envelope examples. */} A verifier can check any leg on its own and reconstruct the... |
| `chio-world:src/app/docs/economy/guard-marketplace/page.tsx:94` | confirm the catalog field that replaces cosign_status and the info output line, and regenerate both. |
| `chio-world:src/app/docs/economy/onchain-settlement/page.tsx:34` | replace figure. SettlementAxes (subject="escrow") still draws an operator-signature path and a Merkle-proof path against ChioRootRegistry. |
| `chio-world:src/app/docs/economy/passports/page.tsx:191` | regenerate snippet portable-passport-body from the chio source after cutover; it still shows Ed25519 or embedded public-key material. |
| `chio-world:src/app/docs/economy/passports/page.tsx:52` | regenerate proofworks-passport-head, proofworks-passport-tail and did-chio-service-types from the chio source after cutover. |
| `chio-world:src/app/docs/economy/regulatory-apis/page.tsx:194` | confirm whether SignedExportEnvelope renames signerKey, and regenerate the export example. */} <code>matching_receipts</code> is the full count before the limit; <code... |
| `chio-world:src/app/docs/economy/risk-comptroller/page.tsx:150` | regenerate snippet risk-validate-signed-report from the chio source after cutover; it still shows Ed25519 or embedded public-key material. |
| `chio-world:src/app/docs/economy/risk-comptroller/page.tsx:153` | regenerate snippet risk-validate-report-signature from the chio source after cutover; it still shows Ed25519 or embedded public-key material. |
| `chio-world:src/app/docs/economy/run-verifiable-work/page.tsx:292` | regenerate this transcript from the chio source after cutover; the archive-verified receipt line assumes the export carries a sealed checkpoint head. |
| `chio-world:src/app/docs/economy/wall-stops-money/page.tsx:153` | regenerate the commerce fixture transcripts from the chio source after cutover; receipts will name a signer KeyId and carry sig1. signatures in place of kernel_key and... |
| `chio-world:src/app/docs/examples/agentic-os/cooperative/page.tsx:61` | regenerate the cooperative-2 snippet and the downloadable project from the chio source after cutover; the current project runs a FROST key-generation ceremony. |
| `chio-world:src/app/docs/examples/agentic-os/cooperative/page.tsx:71` | regenerate the cooperative-3 snippet from the chio source after cutover. |
| `chio-world:src/app/docs/examples/custom-guards/page.tsx:100` | the example host source still writes kernel-public-key.txt; regenerate it from the chio source after cutover so it writes kernel-key-id.txt, one 64-hex KeyId. |
| `chio-world:src/app/docs/examples/hello-a2a/page.tsx:90` | the example host source still writes kernel-public-key.txt; regenerate it from the chio source after cutover so it writes kernel-key-id.txt, one 64-hex KeyId. |
| `chio-world:src/app/docs/examples/hello-acp/page.tsx:93` | the example host source still writes kernel-public-key.txt; regenerate it from the chio source after cutover so it writes kernel-key-id.txt, one 64-hex KeyId. |
| `chio-world:src/app/docs/examples/hello-tool/page.tsx:23` | the example host source still writes kernel-public-key.txt; regenerate it from the chio source after cutover so it writes kernel-key-id.txt, one 64-hex KeyId. |
| `chio-world:src/app/docs/examples/receipt-verify/page.tsx:35` | regenerate receipt-verification.zip (Python, TypeScript, Go verifiers) from the chio SDKs after cutover; confirm the verify_wrapped_json helper names. |
| `chio-world:src/app/docs/federation/eu-ai-act/page.tsx:118` | regenerate the eu-ai-act/receipt transcript from the chio source after cutover (kernel_key becomes signer, signature becomes sig1.). |
| `chio-world:src/app/docs/federation/eu-ai-act/page.tsx:85` | regenerate the eu-ai-act/verify transcript after cutover so it reports the archive-verified result. |
| `chio-world:src/app/docs/federation/evidence-sharing/page.tsx:34` | replace figure. EvidenceFlow still shows a KernelCheckpoint excerpt with an Ed25519 signature over canonical JSON; it must show an ML-DSA-87 signature over signing wra... |
| `chio-world:src/app/docs/federation/evidence-sharing/page.tsx:51` | regenerate the federation/policy-create transcript from the chio source after cutover; signer_public_key becomes the signer's 64-hex KeyId. |
| `chio-world:src/app/docs/federation/nist-ai-rmf/page.tsx:125` | regenerate the capability-token-body snippet from the chio source after cutover; it still shows Ed25519 PublicKey members and an algorithm field. |
| `chio-world:src/app/docs/federation/operator-identity/page.tsx:67` | regenerate the federation/did-resolve transcript from the chio source after cutover; it still shows a pre-cutover key and verification method. Confirm the resolve flag... |
| `chio-world:src/app/docs/federation/protocol/page.tsx:90` | regenerate this partner add output from the CLI; the transport line and the rotation deadline follow the key-log model. |
| `chio-world:src/app/docs/federation/revocation-oracle/page.tsx:56` | confirm the epoch-root schema id and regenerate this excerpt from crates/trust/chio-revocation-oracle/src/signer.rs after cutover. |
| `chio-world:src/app/docs/federation/walkthrough/page.tsx:102` | the evidence.rs source and its captured output still name kernel-public-key.txt; regenerate from the chio source after cutover. |
| `chio-world:src/app/docs/formal/assumptions/page.tsx:40` | regenerate src/data/arc/formal.generated.ts from the chio source after cutover. ASSUME-ED25519 is replaced by ASSUME-MLDSA (ML-DSA-87 unforgeability for trusted keys) ... |
| `chio-world:src/app/docs/formal/quickstart/page.tsx:14` | regenerate SELF_BUILT from the release verifier after cutover; the error code and help text are drafted. |
| `chio-world:src/app/docs/guard-platform/approval/page.tsx:148` | regenerate governed-approval-token-body from the chio source after cutover; approver and subject become KeyIds. |
| `chio-world:src/app/docs/guard-platform/capabilities/page.tsx:189` | regenerate this snippet from the chio source after cutover (KeyId members, no algorithm member). |
| `chio-world:src/app/docs/guard-platform/capabilities/page.tsx:39` | regenerate src/data/examples/repository-review-execution.json and the AnnotatedCapability figure after cutover; the capture shows pre-cutover keys and signatures. |
| `chio-world:src/app/docs/guard-platform/capabilities/page.tsx:77` | regenerate this snippet from the chio source after cutover (KeyId members, no algorithm member). |
| `chio-world:src/app/docs/guard-platform/receipts/page.tsx:258` | regenerate signing-backend-trait from the chio source after cutover. |
| `chio-world:src/app/docs/guard-platform/receipts/page.tsx:44` | regenerate the AnnotatedReceipt figure and the receipt-fields dataset from the chio source after cutover (signer KeyId, disclosure commitment, no algorithm or BBS memb... |
| `chio-world:src/app/docs/guard-platform/testing/page.tsx:318` | regenerate the policy-check/receipt transcript from the chio source after cutover. |
| `chio-world:src/app/docs/guard-platform/wasm/page.tsx:197` | regenerate the captured manifest in src/data/examples/guard-release.json after cutover; signer_public_key becomes a 64-hex KeyId. |
| `chio-world:src/app/docs/guard-platform/wasm/page.tsx:258` | regenerate src/data/examples/guard-release.json from the chio source after cutover; the captured envelope below still shows a pre-cutover key and signature. |
| `chio-world:src/app/docs/guides/agent-passport/page.tsx:144` | the passport-identity transcripts (create, verify, create-bad-subject, did-resolve, credential) are pre-cutover captures; regenerate from the chio source after cutover... |
| `chio-world:src/app/docs/guides/bootstrap-federated-trust/page.tsx:324` | federation-handshake-both-sides passes kp.public_key() to with_trusted_peer; regenerate from the chio source after cutover once the anchor takes a KeyId. Also confirm ... |
| `chio-world:src/app/docs/guides/browser-kernel/page.tsx:394` | recapture the browser-kernel transcripts (allow, untrusted, receipt, receipt-incomplete, seed) from the chio source after cutover; they show Ed25519 key and signature ... |
| `chio-world:src/app/docs/guides/export-billing-records/page.tsx:148` | the example host source still writes kernel-public-key.txt; regenerate it from the chio source after cutover so it writes kernel-key-id.txt, one 64-hex KeyId. |
| `chio-world:src/app/docs/guides/govern-openai-tool-calls/page.tsx:294` | confirm the OpenAiAdapterConfig key member name and the from_openai_tools key argument after cutover; regenerate the tool-manifest-struct snippet. |
| `chio-world:src/app/docs/guides/http-framework-middleware/page.tsx:128` | the example host source still writes kernel-public-key.txt; regenerate it from the chio source after cutover so it writes kernel-key-id.txt, one 64-hex KeyId. |
| `chio-world:src/app/docs/guides/native-tool-server/page.tsx:297` | regenerate the tool-manifest-struct snippet from the chio source after cutover (public_key becomes a KeyId member). Confirm the member name, the key_id() accessor, and... |
| `chio-world:src/app/docs/guides/passkey-capabilities/page.tsx:161` | recapture the passkey-custody/mint and passkey-custody/deny transcripts from the chio source after cutover; the captured envelope shows a 128-hex Ed25519 signature. |
| `chio-world:src/app/docs/guides/passkey-capabilities/page.tsx:174` | regenerate the passkey-capability-struct, passkey-kernel-verify and passkey-issuance-pipeline snippets from the chio source after cutover. |
| `chio-world:src/app/docs/guides/proxy-ag-ui-events/page.tsx:257` | regenerate the ag-ui-receipt-struct snippet from the chio source after cutover (signer KeyId, no embedded key). Confirm the verifier function names. |
| `chio-world:src/app/docs/guides/rotate-keys-revoke/page.tsx:258` | the authority-status and authority-rotate transcripts show publicKey and trustedPublicKeys from the pre-cutover service; regenerate from the chio source after cutover ... |
| `chio-world:src/app/docs/guides/rotate-keys-revoke/page.tsx:275` | denyReceipt is a hand-edited pre-cutover capture (signer KeyId and sig1. placeholder added); regenerate from the chio source after cutover. |
| `chio-world:src/app/docs/guides/settlement/page.tsx:174` | the pricing-metered verification capture predates the cutover, and the example host still writes kernel-public-key.txt; regenerate from the chio source after cutover s... |
| `chio-world:src/app/docs/guides/tool-pricing/page.tsx:139` | the example host source still writes kernel-public-key.txt; regenerate it from the chio source after cutover so it writes kernel-key-id.txt, one 64-hex KeyId. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:226` | replace figure. EvidenceFlow still labels the signature "Ed25519 signature over canonical JSON of body"; it should show ML-DSA-87 over the signing wrapper v2 and the s... |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:231` | the run capture (tools-run.json verifyAllow and verify) still carries crypto_floor and the pre-cutover field set; regenerate from the chio source after cutover. The pr... |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:289` | the coverage projection comes from receipt-workflow.json, a pre-cutover capture without verification results; regenerate from the chio source after cutover. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:332` | the file count and the receipt-audit/export transcript predate sealed heads; regenerate from the chio source after cutover. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:338` | receipt-fields.generated and receipt-vectors.generated predate the cutover (no signer KeyId, no disclosure commitment); regenerate from the chio source after cutover. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:391` | chio-receipt-verify-signature and chio-receipt-signing-body are stale (pre-cutover signing body and verify_canonical); regenerate from the chio source after cutover. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:419` | kernel-checkpoint-body shows kernel_key and the pre-cutover schema tags; regenerate from the chio source after cutover. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:449` | the receipt-audit/verify and receipt-audit/verify-json transcripts predate the trust file and the two verification results; regenerate from the chio source after cutover. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:457` | confirm the SDK verifier names, the report member names (signer, verification) and regenerate the two reports below from the conformance vectors after cutover. |
| `chio-world:src/app/docs/integrations/settlement/page.tsx:117` | regenerate the settlement-receipt transcripts and the web3-settlement-execution-receipt snippet from the chio source after cutover (ML-DSA-87 envelope signature, KeyId... |
| `chio-world:src/app/docs/integrations/settlement/page.tsx:87` | confirm the LM-OTS release contract interface and offer schema id; check the SettlementAxes "operator signature" label against the one-time-key release (replace figure... |
| `chio-world:src/app/docs/node/preflight/page.tsx:36` | replace figure. DoctorProbes still draws the third probe as cosign; redraw it as the guard signature probe after cutover. |
| `chio-world:src/app/docs/node/preflight/page.tsx:41` | regenerate the doctor/unconfigured and doctor/json transcripts from the chio source after cutover; they still show the cosign probe. |
| `chio-world:src/app/docs/proof-room/page.tsx:745` | regenerate this receipt from the first-run fixture after cutover and confirm the signer member name. |
| `chio-world:src/app/docs/quickstart/partners/page.tsx:242` | regenerate this transcript from the CLI after the cutover. |
| `chio-world:src/app/docs/reference/bindings-api/page.tsx:26` | confirm the manifest and signing case lists against the wave-3 vector generator (cargo xtask regen-signed). |
| `chio-world:src/app/docs/reference/bindings-api/page.tsx:412` | regenerate this table from crates/sdk/chio-bindings-ffi/include/chio/chio_ffi.h after the ML-DSA-87 rename. |
| `chio-world:src/app/docs/reference/cli/anchor/page.tsx:32` | regenerate from the new CLI help; witness lanes are ots and solana_memo; the Rekor lane is deleted |
| `chio-world:src/app/docs/reference/cli/anchor/page.tsx:44` | regenerate from the new CLI help */}The anchor profile names the lanes: the EVM <code className="docs-inline-code">ChioRootRegistry</code>, and two witness lanes outsi... |
| `chio-world:src/app/docs/reference/cli/attest/page.tsx:16` | regenerate from the new CLI help; supply-chain provenance dropped from the description |
| `chio-world:src/app/docs/reference/cli/attest/page.tsx:27` | regenerate from the new CLI help; the Sigstore supply-chain subcommand is deleted |
| `chio-world:src/app/docs/reference/cli/bind/page.tsx:27` | regenerate from the new CLI help; card signature flags |
| `chio-world:src/app/docs/reference/cli/bind/page.tsx:32` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/cert/page.tsx:49` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:2385` | regenerate from the new CLI help */}KEY is a KeyId (64 lowercase hex characters), a <code className="docs-inline-code">pk1.</code> ML-DSA-87 public key, a <code classN... |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:2547` | regenerate from the new CLI help; --inspect-bilateral wording changed to ML-DSA-87 */}Pass <code className="docs-inline-code is-literal">--inspect-bilateral</code> to ... |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:2863` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:2870` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:2915` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:3492` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:3505` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:3543` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:3642` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:3643` | regenerate from the new CLI help; the Sigstore signer-subject flag is deleted |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:3662` | regenerate from the new CLI help; the Sigstore cache-admission flags are deleted |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:3697` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:3717` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:3735` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:3973` | regenerate from the new CLI help; the Sigstore supply-chain subcommand is deleted |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:4116` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:4133` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:4164` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:5356` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:5372` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:5373` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:5382` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:5394` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:5497` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:5576` | regenerate from the new CLI help; card signature flags |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:5581` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:878` | regenerate from the new CLI help */}The command verifies the release manifest&rsquo;s ML-DSA-87 builder signature and its SLH-DSA-SHA2-256s seal from the delegated rel... |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:908` | regenerate from the new CLI help; witness lanes are ots and solana_memo; the Rekor lane is deleted |
| `chio-world:src/app/docs/reference/cli/complete/page.tsx:920` | regenerate from the new CLI help */}The anchor profile names the lanes: the EVM <code className="docs-inline-code">ChioRootRegistry</code>, and two witness lanes outsi... |
| `chio-world:src/app/docs/reference/cli/did/page.tsx:26` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/did/page.tsx:33` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/doctor/page.tsx:31` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/finding/page.tsx:233` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/guard/page.tsx:104` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/guard/page.tsx:105` | regenerate from the new CLI help; the Sigstore signer-subject flag is deleted |
| `chio-world:src/app/docs/reference/cli/guard/page.tsx:124` | regenerate from the new CLI help; the Sigstore cache-admission flags are deleted |
| `chio-world:src/app/docs/reference/cli/guard/page.tsx:159` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/guard/page.tsx:179` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/guard/page.tsx:197` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/passport/page.tsx:59` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/receipt/page.tsx:151` | regenerate from the new CLI help; --inspect-bilateral wording changed to ML-DSA-87 */}Pass <code className="docs-inline-code is-literal">--inspect-bilateral</code> to ... |
| `chio-world:src/app/docs/reference/cli/release/page.tsx:44` | regenerate from the new CLI help */}The command verifies the release manifest&rsquo;s ML-DSA-87 builder signature and its SLH-DSA-SHA2-256s seal from the delegated rel... |
| `chio-world:src/app/docs/reference/cli/replay/page.tsx:27` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/replay/page.tsx:28` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/replay/page.tsx:37` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/replay/page.tsx:49` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/reputation/page.tsx:35` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/reputation/page.tsx:48` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/runtime/page.tsx:111` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/runtime/page.tsx:63` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/runtime/page.tsx:80` | regenerate from the new CLI help |
| `chio-world:src/app/docs/reference/cli/trust/page.tsx:1126` | regenerate from the new CLI help */}KEY is a KeyId (64 lowercase hex characters), a <code className="docs-inline-code">pk1.</code> ML-DSA-87 public key, a <code classN... |
| `chio-world:src/app/docs/reference/http-proxy/page.tsx:244` | regenerate src/data/examples/notes-api.json (http-deny-verify) and /examples/notes-http-deny.json from the chio source after cutover. |
| `chio-world:src/app/docs/reference/protocol/page.tsx:184` | regenerate capability-vectors.generated from the chio source after cutover; the vector must show KeyId issuer and subject, a sig1. signature, and no algorithm member. |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:1102` | regenerate the evidence/export, evidence/verify, evidence/tamper and quickstart/receipt-* transcripts from the chio source after cutover. |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:247` | regenerate the quickstart/receipt-json-allow transcript from the chio source after cutover (signer, sig1. signature). |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:277` | the field list renders from receipt-fields.generated; regenerate it from the chio source after cutover so signer and disclosure appear. |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:51` | regenerate receipt-fields.generated from the chio source after |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:915` | replace figure; ReceiptEnvelope must show signer, the disclosure commitment and the signing wrapper v2. |
| `chio-world:src/app/docs/reference/sdk/cpp/page.tsx:80` | regenerate cmp_connect_out from the C++ SDK after the cutover. |
| `chio-world:src/app/docs/security/credential-broker/page.tsx:93` | regenerate from the chio source after cutover. Ed25519Backend became the ML-DSA-87 backend; confirm the type name (MlDsa87Backend here), and regenerate the matching do... |
| `chio-world:src/app/docs/security/key-log-witnesses/page.tsx:110` | regenerate from the chio source after cutover. Ed25519Backend became the ML-DSA-87 backend; confirm the type name (MlDsa87Backend here), and regenerate the matching do... |
| `chio-world:src/app/docs/security/key-transparency/page.tsx:14` | regenerate from the chio source after cutover. Ed25519Backend became the ML-DSA-87 backend; confirm the type name (MlDsa87Backend here), and regenerate the matching do... |
| `chio-world:src/app/docs/security/post-quantum-signatures/page.tsx:133` | add the error code for each row, and link the vector files from the conformance generator. |
| `chio-world:src/app/docs/security/post-quantum-signatures/page.tsx:20` | replace figure. HybridSignature (src/components/docs/figures/HybridSignature) draws the removed two-half signature and must not render here. Draw a single-suite figure... |
| `chio-world:src/app/docs/security/proof-of-possession/page.tsx:38` | regenerate src/data/security-accounting-example.json and src/data/security-command-example.json from the chio source after cutover. signProof still sets agent_key: sub... |
| `chio-world:src/app/docs/security/release-integrity/page.tsx:21` | replace figure. ReleaseProvenance (src/components/docs/figures/ReleaseProvenance and release-provenance-model.ts) draws the removed keyless signing and SLSA flow. Redr... |
| `chio-world:src/app/docs/security/release-integrity/page.tsx:83` | regenerate from the chio source after cutover. The SecuritySnippet id "expected-identity" (ExpectedIdentity in the removed attestation verifier) rendered here and has ... |
| `chio-world:src/app/docs/security/remote-signing/page.tsx:27` | regenerate from the chio source after cutover. The remote-signing-key snippet still shows the Ed25519 pin. |
| `chio-world:src/app/docs/security/remote-signing/page.tsx:50` | regenerate remote_receipt_signer.rs and public/examples/security-host/remote_receipt_signer.rs from the chio source after cutover. The host passes the 152-byte wrapper... |
| `chio-world:src/app/docs/security/security-events/page.tsx:77` | regenerate from the chio source after cutover. Ed25519Backend became the ML-DSA-87 backend; confirm the type name (MlDsa87Backend here), and regenerate the matching do... |
| `chio-world:src/app/docs/security/signing-authority/page.tsx:56` | regenerate from the chio source after cutover. The install_receipt_signer.rs example (here and in public/examples/security-host/) used HybridSigningConfig, KernelCrypt... |
| `chio-world:src/app/docs/security/signing-authority/page.tsx:75` | regenerate from the chio source after cutover. The install-receipt-signer snippet still shows the hybrid backend and floor. |
| `chio-world:src/app/docs/security/trust-roots/page.tsx:43` | regenerate verify_grant.rs and the security-execution example from the chio source after cutover so they write and read kernel-key-id.txt, one 64-hex KeyId. |
| `chio-world:src/app/docs/security/verify-evidence/page.tsx:110` | regenerate this result line from the CLI; the offline verifier reports archive-verified per receipt. |
| `chio-world:src/app/docs/security/witnessed-rotation/page.tsx:107` | the enrol and suspend wire names and bodies, from the body freeze; regenerate the key-log-operation snippet above from the chio source after cutover. |
| `chio-world:src/app/docs/security/witnessed-rotation/page.tsx:31` | replace figure; KeyLifecycle should show enrol, suspend, the provisional state of an unsealed revoke or retire, and the cold-root recovery path. |
| `chio-world:src/app/docs/security/witnessed-rotation/page.tsx:77` | regenerate resume_rotation.rs from the chio source after cutover (ML-DSA-87 backends, KeyIds, enrol and suspend). |
| `chio-world:src/app/docs/swarms/bilateral-cosign/page.tsx:27` | replace figure. FrostQuorum draws a FROST scheme; the bilateral flow is two independent ML-DSA-87 signatures over DSSE PAE bytes. |
| `chio-world:src/app/docs/swarms/bilateral-cosign/page.tsx:59` | regenerate the SwarmExample "bilateral" project from the chio source after cutover (it signs with Ed25519 keys today). |
| `chio-world:src/app/docs/swarms/continuations/page.tsx:59` | regenerate this fixture from the chio source after cutover; the signature value is a truncated sig1. string. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:103` | regenerate the "frost" SwarmExample from the chio source after cutover. The current project runs a FROST key-generation ceremony and aggregates shares. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:27` | replace figure. FrostQuorum still draws shares aggregated into one group signature; the new figure shows t independent member signatures sorted by member_id. |
| `chio-world:src/app/docs/swarms/pheromone/page.tsx:147` | regenerate the pheromone-deposit-fixture snippet from the chio source after cutover; it carries Ed25519 hex signatures. |
| `chio-world:src/app/docs/swarms/route-plans/page.tsx:56` | regenerate this fixture from the chio source after cutover; the signature value is a truncated sig1. string. |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:206` | regenerate or rename bbs-decode-hx-field, bbs-projection-struct, bbs-projection-message-struct, bbs-projection-hidden-predicate and chio-proof-claims from the chio sou... |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:225` | regenerate or delete the bbs-proof-fixed-bytes snippet after cutover; it shows the BBS proof length rule. |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:28` | replace figure. DisclosureProjection still describes one BBS signature over the projection; redraw it as salted leaves under one Merkle root. |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:33` | regenerate selective-disclosure-proof-struct and three-vendor-selective-disclosure-proof from the chio source after cutover; both still show BBS proof material. |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:99` | regenerate the swarm-authority "disclosure" capture (src/data/examples/swarm-authority.json) and the downloadable project after cutover; the current intro and output s... |
| `chio-world:src/app/docs/swarms/three-vendor/page.tsx:132` | regenerate the three-vendor-governance-receipt snippet from the chio source after cutover; it carries a full hex signerKey and an Ed25519 hex signature where a KeyId a... |
| `chio-world:src/app/docs/swarms/three-vendor/page.tsx:161` | confirm the fixture&apos;s message count and opened indices once the Merkle projection version is fixed. |
| `chio-world:src/app/docs/swarms/three-vendor/page.tsx:163` | regenerate the chio-proof-claims snippet from the chio source after cutover; it shows the BBS proof claims. |
| `chio-world:src/app/docs/swarms/three-vendor/page.tsx:73` | regenerate the three-vendor/report transcript and src/data/examples/swarm-authority.json from the chio source after cutover; they show BBS issuer and proof rows. |
| `chio-world:src/app/docs/swarms/verification/page.tsx:78` | regenerate the swarm-verify-bundle-signature snippet from the chio source after cutover; the trusted set takes key ids, not full PublicKey values. |
| `chio-world:src/components/docs/federation/refusal-notes.ts:92` | this variant is deleted at cutover; drop this note when federation-codes.generated.ts is regenerated from the chio source. |
| `chio-world:src/data/cli/families.ts:180` | regenerate this sample from the CLI after the cutover. |

### FRZ: Body freeze (after wave 1) (147)

| Where | What to confirm |
|---|---|
| `arc:docs/architecture/recoverable-agent-runtime/11-contract-catalog.md:11` | the grant v2 schema id string. All signed bodies bind their schema/version and authority/deployment scope where relevant. Signed bodies name the signer by `KeyId`, whi... |
| `arc:docs/custody/passkey-issuer.md:113` | confirm the issuer's role name and the `PasskeyCapability` schema id. |
| `arc:docs/install/PUBLISHING.md:560` | its body schema, how the workflow assigns the |
| `arc:docs/protocols/HUMAN-IN-THE-LOOP-PROTOCOL.md:354` | confirm the `GovernedApprovalToken` member types at the body freeze. |
| `arc:docs/protocols/SESSION-COMPLIANCE-CERTIFICATE.md:115` | confirm the member name (`signer`) at the body freeze. |
| `arc:docs/protocols/STRUCTURAL-SECURITY-FIXES.md:84` | confirm the body's signer member (`signer: KeyId`). |
| `arc:docs/reference/CHIO_CERTIFY_GUIDE.md:126` | confirm the signer member name and the role that signs |
| `arc:docs/reference/DPOP_INTEGRATION_GUIDE.md:44` | confirm the request-body member that carries |
| `arc:docs/reference/SDK_TYPESCRIPT_REFERENCE.md:98` | confirm the parameter name `agentSeedHex` and the request-body member for the proof. |
| `arc:docs/replay-cli.md:41` | the schema id of the `tee.bless` event. |
| `arc:docs/security/expected-identity-migration.md:17` | the role is assigned at the body freeze \| |
| `arc:docs/security/expected-identity-migration.md:21` | confirm the role assigned to signed configuration files and |
| `arc:docs/security/expected-identity-migration.md:46` | the role for signed configuration files is assigned at the |
| `arc:docs/security/issuer-lifecycle.md:117` | the `Recover` event body and quorum rule, from the |
| `arc:docs/security/issuer-lifecycle.md:46` | event names and bodies as fixed at the wave-1 body freeze. |
| `arc:docs/weights/model-cards.md:110` | confirm the anchor members. |
| `arc:docs/weights/model-cards.md:58` | the card schema id, the authority role that signs |
| `arc:sdks/typescript/chio-ts/README.md:59` | confirm the schema id |
| `arc:spec/CHIO-PQ-1.md:157` | the body of each new id, fixed at the wave-1 body freeze |
| `arc:spec/CHIO-PQ-1.md:229` | the complete member list per artifact is part of the wave-1 |
| `arc:spec/CHIO-PQ-1.md:329` | event names and bodies as fixed at the wave-1 body freeze; `Enrol` and `Suspend` are new. |
| `arc:spec/CHIO-PQ-1.md:429` | member names and placement per stored record, fixed at the |
| `arc:spec/CHIO-PQ-1.md:466` | the manifest body and the |
| `arc:spec/CHIO_BILATERAL_COSIGN_INVOCATION.md:386` | name the authority role and the enrolment |
| `arc:spec/CHIO_LADDER.md:476` | confirm the authorization body member names and |
| `arc:spec/CHIO_PHEROMONE.md:109` | name the authority role |
| `arc:spec/CHIO_PHEROMONE.md:73` | confirm the member name at the wave-1 body freeze \| |
| `arc:spec/CHIO_PHEROMONE.md:74` | confirm the thumbprint input members for `AKP` keys, or drop this member \| |
| `arc:spec/CHIO_SELECTIVE_DISCLOSURE.md:201` | the receipt body has gained members since this table was |
| `arc:spec/CHIO_SELECTIVE_DISCLOSURE.md:321` | name the receipt member |
| `arc:spec/CHIO_SELECTIVE_DISCLOSURE.md:412` | plan steward to confirm this consequence, or to rule how hidden messages stay hidden while the full signed body travels. |
| `arc:spec/COMPLIANCE-CERTIFICATE.md:58` | confirm the member name at the wave-1 body freeze. \| |
| `arc:spec/COMPLIANCE-CERTIFICATE.md:77` | confirm the member name (`signer_key` on `main`). \| |
| `arc:spec/HTTP-SUBSTRATE.md:392` | confirm that the signer member is named `signer` (it is |
| `arc:spec/PROTOCOL.md:2513` | confirm the member name): |
| `arc:spec/PROTOCOL.md:2569` | confirm this member at the body freeze), |
| `arc:spec/PROTOCOL.md:322` | confirm the signing body members at the wave-1 body |
| `arc:spec/PROTOCOL.md:3245` | confirm the complete body member list at the wave-1 body |
| `arc:spec/PROTOCOL.md:3277` | confirm the stored seal member, the seal |
| `arc:spec/PROTOCOL.md:3349` | confirm the signer member name in `BatchHashInput`. |
| `arc:spec/PROTOCOL.md:409` | the authorization body |
| `arc:spec/PROTOCOL.md:5527` | confirm the wrapper schema id of `SignedEpochRoot` and |
| `arc:spec/PROTOCOL.md:607` | confirm the token and delegation-link member names at |
| `arc:spec/PROTOCOL.md:692` | confirm these ids and their roles at the wave-1 body freeze. |
| `arc:spec/PROTOCOL.md:921` | confirm whether the member is renamed at the wave-1 body |
| `arc:spec/WIRE_PROTOCOL.md:406` | confirm the member name and whether issuance takes the key or a `KeyId` plus `keys` side table \| |
| `arc:spec/WORKFLOW.md:153` | confirm the member name (`kernel_key` on `main`) at the wave-1 body freeze \| |
| `arc:spec/WORKFLOW.md:179` | confirm the authority role under which vendor |
| `arc:spec/WORKFLOW.md:327` | name the signing call once the role signer API lands |
| `arc:spec/eval/README.md:25` | the schema id and `kind` value for that lane. Until it |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:1452` | confirm the commitment members and the signing body at the implementation's body freeze. |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:1499` | confirm the member name of the signer KeyId. The session-anchor reference and governed |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:2546` | confirm the member name of the approver KeyId; |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:4097` | confirm whether this member carries a `pk1.` key or a KeyId. \| |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:664` | the complete list of key members for each artifact, as fixed at the implementation's body freeze. |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:816` | event names and bodies, as fixed at the |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:827` | member names and placement for each stored |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:914` | the authorization body members, as fixed at |
| `chio-world:docs/LEXICON.md:102` | confirm the enrol and suspend event names against chio-keyring. --> whose checkpoint heads witnesses sign and the checkpoint-seal key seals. It is also the key directo... |
| `chio-world:docs/playground-rethink/07-service-contracts.md:23` | register the pairing and device-token schema ids and confirm the wrapped-JSON SDK helper names (sign_wrapped_json / verify_wrapped_json shapes). --> The one-time pairi... |
| `chio-world:src/app/docs/cluster/authority/page.tsx:133` | confirm which roles the authority store holds after KernelAuthorities lands, and whether commit_budget_snapshot_anchor_set and the session-resume integrity seed still ... |
| `chio-world:src/app/docs/cluster/leases/page.tsx:47` | confirm the SignedExportEnvelope member names and the lease and destructive-authorization schema ids. |
| `chio-world:src/app/docs/cluster/receipts/page.tsx:55` | confirm how the append path is given its trusted receipt-role KeyIds. |
| `chio-world:src/app/docs/cluster/reports/page.tsx:82` | confirm the envelope member names (signer_key may become signer) and the two report schema ids. |
| `chio-world:src/app/docs/concepts/federation-swarms/page.tsx:190` | confirm the dual-signed receipt member names at the body freeze. |
| `chio-world:src/app/docs/concepts/model-cards/page.tsx:113` | the verifier function name, the card schema id (chio.model-card.v1 is assumed) and the authority role a card issuer key is enrolled for. |
| `chio-world:src/app/docs/concepts/verifiable-evidence/page.tsx:24` | confirm the signer member name and the checkpoint schema version at the body freeze. |
| `chio-world:src/app/docs/deployment/backup-dr/page.tsx:273` | checkpoint body members, schema version, and wrapper schema id as fixed at the wave-1 body freeze. |
| `chio-world:src/app/docs/deployment/container-images/page.tsx:253` | the job that hands image digests to the manifest, and the manifest field names, come from the release runbook. |
| `chio-world:src/app/docs/deployment/secrets-keys/page.tsx:95` | receipt member names (signer, signature) as fixed at the wave-1 body freeze. |
| `chio-world:src/app/docs/deployment/tee/page.tsx:134` | confirm the --kernel-key-id flag, the kernelKeyId report member, and the report-data construction after cutover. |
| `chio-world:src/app/docs/economy/anchoring/page.tsx:80` | confirm the ChioAnchorRegistry interface and event names once the contracts land. |
| `chio-world:src/app/docs/economy/authoritative-spend/page.tsx:68` | confirm the receipt signer member name and the admitted-key argument type in the code below. |
| `chio-world:src/app/docs/economy/bilateral-federation/page.tsx:561` | confirm which activation-exchange members carry KeyIds and cite the encoding source file. */} The default <code className="docs-inline-code">FederationImportControl</c... |
| `chio-world:src/app/docs/economy/bilateral-federation/page.tsx:737` | confirm the FederationPeer pin members; the KeyId member name is unconfirmed. |
| `chio-world:src/app/docs/economy/compliance-certificates/page.tsx:190` | signed bodies carry KeyIds after cutover; confirm whether signer_key and body.kernel_key become signer KeyIds and update the failure table. |
| `chio-world:src/app/docs/economy/manifests/page.tsx:278` | confirm the SignedManifest member names, the public_key field rename, and the verify_manifest signature after cutover. |
| `chio-world:src/app/docs/economy/onchain-settlement/page.tsx:161` | confirm the Web3CheckpointStatement member names and the anchor helper names after cutover. |
| `chio-world:src/app/docs/economy/payment-channels/page.tsx:261` | confirm the escrow event names and the release helper name once the single-settlement contract lands. */}</p> |
| `chio-world:src/app/docs/economy/revenue-splits/page.tsx:144` | confirm the payee-split cosignature schema id. */} The quorum that set must meet is the consumer’s policy; the empty list means the beneficiary alone governs its entry... |
| `chio-world:src/app/docs/economy/risk-comptroller/page.tsx:176` | confirm the report's signer and signature member names and layout after cutover. |
| `chio-world:src/app/docs/economy/work-escrow/page.tsx:64` | the decision schema id, the on-chain decision key, the recordDecision arguments and the message layout are unconfirmed; the plan fixes the LM-OTS rule for ChioEscrow a... |
| `chio-world:src/app/docs/federation/authority/page.tsx:56` | confirm the profile key member names and the pk1. encoding at the wave-1 body freeze. |
| `chio-world:src/app/docs/federation/enterprise-identity/page.tsx:126` | confirm the trust-response member that carries the subject KeyId (subjectPublicKey today). */} The receipts for each |
| `chio-world:src/app/docs/federation/operator-identity/page.tsx:72` | name the verification method type and key member once the DID document format is frozen. */}</li> |
| `chio-world:src/app/docs/federation/peer-handshake/page.tsx:49` | name the handshake challenge schema id once it is registered. */}</li> |
| `chio-world:src/app/docs/federation/refusal-codes/page.tsx:116` | add the PeerAuthV1 refusal codes (bad exporter signature, unknown KeyId, wrong role) once they exist; the gate codes below may change. |
| `chio-world:src/app/docs/federation/revocation-checkpoints/page.tsx:96` | the field name may change to match KeyIds at the body freeze; keep this anchor. |
| `chio-world:src/app/docs/federation/revocation-oracle/page.tsx:182` | confirm the RootSignature member names at the wave-1 body freeze. |
| `chio-world:src/app/docs/federation/transport-directory/page.tsx:110` | confirm both endorsement schema ids and body members at the wave-1 body freeze. |
| `chio-world:src/app/docs/federation/transport-directory/page.tsx:160` | confirm the bundle member names (keyId, passportKeyId, keys) at the wave-1 body freeze. |
| `chio-world:src/app/docs/federation/treaties/page.tsx:260` | confirm the member name at the wave-1 body freeze. */}</td> |
| `chio-world:src/app/docs/forums/guide/page.tsx:146` | the forum receipt signer and its verify route must move to ML-DSA-87 and signing wrapper v2 before this text ships; confirm the schema id. |
| `chio-world:src/app/docs/guard-platform/approval/page.tsx:165` | confirm the GovernedApprovalToken members and its schema id at the wave-1 body freeze. |
| `chio-world:src/app/docs/guard-platform/portable-core/page.tsx:101` | confirm the receipt signer member name in the FFI adapters. */} <code>verify_passport</code> is exposed by the mobile UDL and the C ABI. Hardware attestation is mobile... |
| `chio-world:src/app/docs/guard-platform/receipts/page.tsx:231` | confirm the ChioReceiptSigningBody members at the wave-1 body freeze. |
| `chio-world:src/app/docs/guard-platform/receipts/page.tsx:316` | confirm the KernelCheckpointBody members at the wave-1 body freeze. |
| `chio-world:src/app/docs/guard-platform/wasm/page.tsx:260` | confirm the guard-module schema id and the statement members at the body freeze. */}</p> |
| `chio-world:src/app/docs/guides/bootstrap-federated-trust/page.tsx:280` | confirm the role and enrollment of the DSSE co-signing key. |
| `chio-world:src/app/docs/guides/bootstrap-federated-trust/page.tsx:351` | confirm the quorum schema ids and roles, the roster, roster-link and checkpoint member names, and the maximum roster lifetime at the wave-1 body freeze. |
| `chio-world:src/app/docs/guides/govern-any-provider-tool-calls/page.tsx:314` | the IAM principals config carries a detached ML-DSA-87 signature. Confirm the detached-signature file name, its schema id, the pinned key role, and the constructor nam... |
| `chio-world:src/app/docs/guides/govern-any-provider-tool-calls/page.tsx:334` | confirm the SignedProvenance members, its schema id, and the verify_signed_provenance signature after cutover. |
| `chio-world:src/app/docs/guides/passkey-capabilities/page.tsx:142` | confirm the ML-DSA-87 backend type name for IssuerService::with_signer and the registered schema id of the passkey capability envelope. |
| `chio-world:src/app/docs/guides/protect-an-api/page.tsx:88` | card A8a takes the token JSON as the whole request body, with no envelope, so the {capability, keys} object below does not match it; fix the -d line once the keys side... |
| `chio-world:src/app/docs/guides/rotate-keys-revoke/page.tsx:359` | confirm which roles the authority seed file holds after the role split, and the rotate_authority_keypair return type. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:282` | confirm the trust-file schema and member names for the pinned cold root, and how the package carries the key-log events and sealed key-log heads the verifier replays (... |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:369` | confirm the receipt signing body members at the wave-1 body freeze. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:422` | confirm the complete checkpoint body member list at the wave-1 body freeze. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:445` | confirm the stored seal member, the seal interval setting, the evidence-bundle format and the error code for each failed archive condition. |
| `chio-world:src/app/docs/node/guard-registry/page.tsx:123` | confirm the config blob member name for the signer KeyId (shown in the lookup hint as signer_key_id). |
| `chio-world:src/app/docs/reference/bindings-api/page.tsx:382` | confirm the ManifestVerification field names, the manifest schema id, and whether the manifest helpers take a trusted signer set. |
| `chio-world:src/app/docs/reference/finding-artifacts/page.tsx:81` | confirm the signerKey member name, which now holds a KeyId. |
| `chio-world:src/app/docs/reference/http-substrate/page.tsx:220` | confirm the response member name for the signer KeyId. */}</td></tr> |
| `chio-world:src/app/docs/reference/http-substrate/page.tsx:672` | confirm the HttpReceipt signer member name at the wave-1 body freeze. */}</li> |
| `chio-world:src/app/docs/reference/protocol/page.tsx:1106` | confirm the signing body members at the wave-1 body freeze. |
| `chio-world:src/app/docs/reference/protocol/page.tsx:1580` | confirm the signerKey member name. */}, |
| `chio-world:src/app/docs/reference/protocol/page.tsx:1662` | confirm the complete checkpoint body member list at the wave-1 body freeze. |
| `chio-world:src/app/docs/reference/protocol/page.tsx:1703` | confirm the stored seal member, the seal interval setting, and the evidence-bundle format. |
| `chio-world:src/app/docs/reference/protocol/page.tsx:408` | confirm the kind constants (0x01 ML-DSA-87, 0x02 SLH-DSA-SHA2-256s) against chio-core-types crypto/key_id.rs. |
| `chio-world:src/app/docs/reference/protocol/page.tsx:480` | confirm the token and delegation-link member names at the wave-1 body freeze. |
| `chio-world:src/app/docs/reference/protocol/page.tsx:923` | confirm the chio.quorum.* ids and their roles at the wave-1 body freeze. */}; the |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:1194` | confirm the complete checkpoint body member list at the wave-1 body freeze, and refresh the checkpoint.rs line references in Source. |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:1211` | confirm the stored seal member and the seal interval setting. |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:1290` | name the child request receipt schema id from the signed-artifact registry. */} The |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:963` | confirm the ChioReceiptSigningBody members at the wave-1 body freeze. |
| `chio-world:src/app/docs/reference/sdk/go/page.tsx:1149` | confirm the Signer field name and refresh the line references. |
| `chio-world:src/app/docs/reference/sdk/python/page.tsx:1720` | confirm the trusted-keys argument shape and the result member that reports signature-verified. |
| `chio-world:src/app/docs/reference/sdk/rust/page.tsx:1037` | confirm the ReceiptVerification field names, how the result level is reported, and refresh the receipt.rs line references. |
| `chio-world:src/app/docs/reference/sdk/typescript/page.tsx:1086` | confirm the ManifestVerification members once manifests name their signer by KeyId. |
| `chio-world:src/app/docs/reference/sdk/typescript/page.tsx:990` | confirm the trusted-keys argument shape and the ReceiptVerification members after the cutover. |
| `chio-world:src/app/docs/reference/wire-protocol/page.tsx:523` | confirm the request member name and whether a KeyId is accepted here. */}</td></tr> |
| `chio-world:src/app/docs/reference/wire-protocol/page.tsx:549` | confirm the response member name. */}</li> |
| `chio-world:src/app/docs/reference/workflow/page.tsx:493` | confirm the member name at the wave-1 body freeze. */}</td></tr> |
| `chio-world:src/app/docs/reference/workflow/page.tsx:530` | confirm whether publicKey becomes a KeyId member. */}{" "} |
| `chio-world:src/app/docs/security/key-transparency/page.tsx:31` | the Enrol and Suspend event bodies and their keyring API names, from the body freeze. |
| `chio-world:src/app/docs/security/release-integrity/page.tsx:78` | confirm the schema id, the key and signature file formats and every command against the final script. |
| `chio-world:src/app/docs/security/remote-signing/page.tsx:30` | name the RemoteSigningKey role argument and the role-check error once chio-signing-remote is rewritten. |
| `chio-world:src/app/docs/security/remote-signing/page.tsx:72` | the error variants and messages for the wrapper and role refusals. |
| `chio-world:src/app/docs/security/security-receipts/page.tsx:124` | confirm this message text in chio-secret-broker after the algorithm member is removed. */} or &quot;broker authorization denied: broker receipt signature is invalid&qu... |
| `chio-world:src/app/docs/swarms/authority/page.tsx:116` | confirm whether a bare 64-hex KeyId issuer is still accepted beside did:chio:<KeyId>, and the trusted-set field name. |
| `chio-world:src/app/docs/swarms/bilateral-cosign/page.tsx:91` | confirm the kernel identity members after the alg member is removed. */}</p> |
| `chio-world:src/app/docs/swarms/disclosure-lineage/page.tsx:65` | confirm the signature carrier shape once the algorithm tag is removed (written here as signer KeyId plus a sig1. value), and the subgraph signature body. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:87` | confirm the roster, roster-link and checkpoint member names and the maximum roster lifetime. |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:107` | confirm the renamed manifest schema id and verify_disclosure_projection_manifest. |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:134` | confirm the receipt slot list once the receipt body carries signer KeyIds; kernel_key may become signer. |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:61` | state how a verifier that is not sent the full receipt body authenticates disclosure.root; the spec text names the check against the signed member but not the carrier. |
| `chio-world:src/app/docs/swarms/task-graphs/page.tsx:189` | confirm whether a bare 64-hex KeyId issuer is still accepted beside did:chio:<KeyId>, and the trusted-set field name. */}</p></div> |

### W1: Wave 1 core suite (69)

| Where | What to confirm |
|---|---|
| `arc:docs/cli/bundle-verify.md:35` | confirm whether the trust file pins `pk1.` keys or key ids |
| `arc:docs/install/VERIFY.md:43` | the root `KeyId` exists only after the project root ceremony, |
| `arc:docs/reference/A2A_ADAPTER_GUIDE.md:134` | encoding helper name |
| `arc:docs/reference/AGENT_PASSPORT_GUIDE.md:178` | confirm whether subject flags take a `pk1.` key or a `KeyId |
| `arc:docs/reference/DPOP_INTEGRATION_GUIDE.md:118` | confirm `Keypair::key_id` and |
| `arc:docs/security/crypto-wire-decoding.md:40` | confirm the seed and digest parsers apply the |
| `arc:sdks/lambda/chio-lambda-extension/README.md:46` | confirm whether `pk1.` keys are also accepted. \| |
| `chio-world:src/app/docs/cluster/assurance-tiers/page.tsx:95` | confirm whether the issue request carries the subject key or its KeyId. |
| `chio-world:src/app/docs/concepts/model-cards/page.tsx:177` | the WeightsCardConfig field for pinned issuer KeyIds. |
| `chio-world:src/app/docs/concepts/verifiable-evidence/page.tsx:30` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/deployment/in-process/page.tsx:99` | confirm Keypair::from_seed_hex and chio_core::crypto::Keypair keep these names for the ML-DSA-87 seed. |
| `chio-world:src/app/docs/economy/compliance-certificates/page.tsx:143` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/economy/portable-reputation/page.tsx:67` | confirm the verification method type name and key encoding in the resolved DID document. */} The receipt log appears as the optional <code>ChioReceiptLogService</code>... |
| `chio-world:src/app/docs/economy/portable-reputation/page.tsx:87` | confirm the flag name and whether it takes a pk1. key or a KeyId. */}</p> |
| `chio-world:src/app/docs/examples/receipt-verify/page.tsx:31` | exact chio evidence verify output and the card pin line (operator KeyId or cold-root rpk1. pin) after cutover. |
| `chio-world:src/app/docs/federation/evidence-sharing/page.tsx:68` | confirm the import summary field that replaces signer_public_key (the signer's KeyId) after cutover. |
| `chio-world:src/app/docs/federation/walkthrough/page.tsx:123` | confirm the field that replaces signer_public_key (the signer's KeyId) after cutover. |
| `chio-world:src/app/docs/guard-platform/fail-closed/page.tsx:99` | name the load-time error variants for a bad seed and a failed self-check. */}</p> |
| `chio-world:src/app/docs/guard-platform/trait/page.tsx:197` | confirm the agent_id doc comment (KeyId) in chio-kernel-core/src/guard.rs after cutover. |
| `chio-world:src/app/docs/guard-platform/verified-core/page.tsx:175` | confirm the covered_symbols entry for the wrapper verifier. */}</p> |
| `chio-world:src/app/docs/guard-platform/wasm/page.tsx:246` | confirm the manifest key name (signer_key_id or signer_public_key) after cutover. */}</td> |
| `chio-world:src/app/docs/guides/agent-passport/page.tsx:191` | confirm the error text for a malformed subject key id or pk1. key. |
| `chio-world:src/app/docs/guides/audit-document-app/page.tsx:58` | confirm that chio evidence verify takes the kernel-key-id.txt KeyId pin (and the final flag name) after cutover; the example host must write kernel-key-id.txt. |
| `chio-world:src/app/docs/guides/export-evidence/page.tsx:14` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/guides/governed-coding-task/page.tsx:16` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/guides/governed-rust-coding-task/page.tsx:14` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:396` | public-key-verify-canonical shows PublicKey::verify_canonical, which does not exist after cutover. Replace with the wrapper verification helper (verify_wrapped shape) ... |
| `chio-world:src/app/docs/guides/wrap-acp-server/page.tsx:118` | confirm that AcpProxyConfig::new takes the receipt KeyId (64 hex) and where the proxy resolves the full pk1. key. |
| `chio-world:src/app/docs/guides/wrap-acp-server/page.tsx:87` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/integrations/aws-lambda/page.tsx:274` | confirm the Lambda extension drops the x-chio-capability header path and takes pk1. issuer keys in CHIO_TRUSTED_ISSUERS. |
| `chio-world:src/app/docs/integrations/langgraph/page.tsx:176` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/integrations/model-call-recovery/page.tsx:41` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/node/admin/page.tsx:92` | confirm the /admin/authority response fields (KeyId, key-log position, provisional flag) after cutover. |
| `chio-world:src/app/docs/node/budget-store/page.tsx:178` | confirm the standalone authority label uses the KeyId and not the hex public key. |
| `chio-world:src/app/docs/node/state/page.tsx:310` | re-copy ReceiptQuery and the receipt table schema from the chio source after cutover; agent_subject, subject_key and issuer_key hold 64-hex KeyIds, and the doc comment... |
| `chio-world:src/app/docs/processes/calls-recovery/page.tsx:16` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/processes/embedded-host/page.tsx:15` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/processes/languages/page.tsx:15` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/processes/quickstart/page.tsx:14` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/processes/supervision/page.tsx:18` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/reference/bindings-api/page.tsx:508` | confirm the invalid_key_id code and the codes for wrapper and side-table refusals. |
| `chio-world:src/app/docs/reference/metering-spec/page.tsx:889` | confirm whether the oracle quote signature is a Chio ML-DSA-87 signature (oracle_public_key becoming a KeyId) or a price-feed signature from boundary register row 4. |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:1081` | confirm verifyReceipt's trusted-signer argument shape (KeyId to pk1. map) and its result field naming the verification level. |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:1100` | confirm the evidence verify flags (KeyId pin, cold-root pin) and the evidence-bundle format. |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:1349` | refresh every line reference below from the chio source after cutover; the encodings and verification paths move. |
| `chio-world:src/app/docs/reference/schemas-errors/page.tsx:396` | confirm whether this file moves to spec/schemas/chio-crypto/v1/encodings.schema.json. */}</li> |
| `chio-world:src/app/docs/reference/sdk/python/page.tsx:975` | confirm whether subject accepts pk1. or only a KeyId. */}</td> |
| `chio-world:src/app/docs/reference/sdk/rust/page.tsx:899` | confirm the receipt verifier name and that trusted signers are passed as KeyIds. |
| `chio-world:src/app/docs/reference/sdk/swift/page.tsx:485` | confirm where the mobile kernel stores its seed. */} A receipt that fails verification throws.</p> |
| `chio-world:src/app/docs/security/caller-delivery/page.tsx:17` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/credential-broker/page.tsx:98` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/declassification/page.tsx:15` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/delegate-sensitive-research/page.tsx:72` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/dispatch/page.tsx:14` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/execution/page.tsx:18` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/identity/page.tsx:16` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/issuance-governance/page.tsx:48` | confirm the issuance request field for the subject key (subjectPublicKey takes the pk1. text, and the signed grant names the subject by KeyId), and use a chio CLI comm... |
| `chio-world:src/app/docs/security/mailbox-attestation/page.tsx:14` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/native-hosts/page.tsx:34` | confirm the serve-http signer flags take KeyIds, and where the full pk1. keys are supplied. |
| `chio-world:src/app/docs/security/native-invocation/page.tsx:16` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/process-attestation/page.tsx:15` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/recover-an-operation/page.tsx:14` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/security-receipts/page.tsx:19` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/threshold-approvals/page.tsx:15` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/security/trust-roots/page.tsx:85` | confirm how the SQLite-backed and seed-file authorities map to key-log rotation after cutover, and the flag that selects the trust mode. |
| `chio-world:src/app/docs/security/verify-evidence/page.tsx:63` | the host writes kernel-key-id.txt, one 64-hex KeyId; the full pk1. key comes from the keys side table. Confirm the --trusted-kernel-pubkey flag name for a KeyId pin af... |
| `chio-world:src/app/docs/swarms/pheromone/page.tsx:38` | confirm depositSignatureSha256 is taken over the sig1. text form. */}</p> |
| `chio-world:src/data/atlas/issuers.ts:3` | these mock issuer keys are Ed25519 multibase values. Replace each with an ML-DSA-87 key shown as a KeyId and `pk1.…`, set alg to ML-DSA-87, and make each did a did:chi... |
| `chio-world:src/data/cli/supplement.ts:245` | confirm the card fields (key-log location, receipt-signer KeyIds) against the partner card schema after the cutover. |

### W2: Wave 2 kernel, keyring and federation (29)

| Where | What to confirm |
|---|---|
| `arc:docs/install/PUBLISHING.md:348` | the key compromise and revocation procedure, from the WS6 release runbook. |
| `arc:docs/reference/DID_CHIO_METHOD.md:120` | the proof type name. |
| `arc:docs/security/issuer-lifecycle.md:104` | the recovery quorum's membership, threshold and enrolment. |
| `arc:docs/security/issuer-lifecycle.md:62` | confirm the default overlap survives the key-log |
| `arc:docs/security/kernel-signing-authority.md:131` | confirm that the replication chain events map onto key-log |
| `arc:spec/PROTOCOL.md:732` | confirm the roster, roster-link and |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:971` | the verification method |
| `chio-world:src/app/docs/deployment/secrets-keys/page.tsx:144` | link the operator command for Suspend once the key log event ships. |
| `chio-world:src/app/docs/economy/bilateral-federation/page.tsx:761` | confirm the quorum module path. |
| `chio-world:src/app/docs/economy/clearinghouse/page.tsx:361` | confirm the clearing-round domain string and the trust store name after the quorum module lands. |
| `chio-world:src/app/docs/economy/parametric-insurance/page.tsx:285` | confirm the quorum domain type name and the serialized panel domain string. */} The parametric claim states carry no panel outcome.</p> |
| `chio-world:src/app/docs/economy/passports/page.tsx:94` | confirm the DidError variants and the verification method type name in chio-did after cutover. |
| `chio-world:src/app/docs/economy/payment-channels/page.tsx:256` | confirm the channel-close domain, action schema, channel_close_quorum_action, and the release-authorization schema fields after cutover. |
| `chio-world:src/app/docs/federation/revocation-checkpoints/page.tsx:37` | confirm whether revocation checkpoints carry Suspend and an anchored log position per entry after cutover. |
| `chio-world:src/app/docs/guides/agent-passport/page.tsx:213` | confirm the DID document shape, the chio did resolve flags and how the CLI is given a key source for a bare DID. |
| `chio-world:src/app/docs/guides/agent-passport/page.tsx:223` | the proof type name, and the source line references in this paragraph, after the chio-credentials rewrite. |
| `chio-world:src/app/docs/guides/rotate-keys-revoke/page.tsx:271` | confirm the CLI commands or routes for Suspend, Revoke and Recover key-log events, and the recovery quorum setup. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:319` | file names for sealed heads, consistency proofs and key-log material follow the evidence-bundle format. |
| `chio-world:src/app/docs/node/state/page.tsx:186` | confirm the logical store that holds quorum rosters and roster-chain state; it replaces the FROST custody tables, and no confidential key shares are stored. |
| `chio-world:src/app/docs/reference/schemas-errors/page.tsx:94` | the chio-frost directory key follows the schema files (WS5); rename it here when the quorum schemas land. |
| `chio-world:src/app/docs/security/security-receipts/page.tsx:61` | confirm which key-log operations emit a KeyEnterpriseReceiptBody after cutover. |
| `chio-world:src/app/docs/security/witnessed-rotation/page.tsx:120` | confirm how the cold-root signature and the recovery threshold combine on a recover event. |
| `chio-world:src/app/docs/swarms/bilateral-cosign/page.tsx:67` | confirm the renamed entry point and type (written here as verify_chio_bilateral_invocation_with_quorum and VerifiedQuorumAuthorization). |
| `chio-world:src/app/docs/swarms/frost/page.tsx:126` | the per-class domain and typed-action names are unconfirmed; take them from the chio-federation quorum registry after cutover. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:170` | confirm the rosterId and rosterDigest derivations and their domain strings. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:18` | the route /docs/swarms/frost and this component name stay until the nav entry (src/lib/docs-nav.ts), EditorialRail, DocsSurface and the inbound links move to a quorum-... |
| `chio-world:src/app/docs/swarms/frost/page.tsx:191` | confirm the renamed verify_quorum_epoch_advance. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:92` | confirm the renamed types (ExpectedQuorumAuthorization, VerifiedQuorumAuthorization) against chio-federation. |
| `chio-world:src/data/cli/supplement.ts:264` | confirm whether the rotation deadline survives the key-log model, and update the partner status and handshake help if it goes. |

### W35: Waves 3 to 5 (kernel, adapters, anchor, stores, proof room) (42)

| Where | What to confirm |
|---|---|
| `arc:docs/architecture/transparency/GAP-ANALYSIS.md:176` | confirm that `chio-anchor |
| `arc:docs/install/PUBLISHING.md:453` | the sealing commands and the seal file name, from the WS6 |
| `arc:docs/install/VERIFY.md:65` | file names for the signature, the seal and the project key |
| `arc:docs/protocols/ECONOMIC-LAYER-OVERVIEW.md:701` | name the release preparation function once the contracts |
| `arc:docs/release/CHIO_WEB3_DEPLOYMENT_PROMOTION.md:195` | confirm the smoke steps after the contracts branch removes partial release. It must finish with `status: pass` and preserve transaction hashes under |
| `arc:docs/release/COMPLIANCE_EVIDENCE_EXPORT_PLAN.md:37` | the trust file schema and the evidence-bundle format (WS2). File reads are bounded to 64 MiB each and the manifest inventory to 256 MiB total; Unix readers refuse |
| `arc:docs/security/public-witness-semantics.md:62` | confirm that `chio-anchor` drops the `require_public_witness |
| `arc:spec/CHIO-PQ-1.md:508` | the evidence-bundle format (WS2) and the error code for each |
| `arc:spec/CHIO_SELECTIVE_DISCLOSURE.md:228` | confirm that `WorkflowReceiptBody` gains `disclosure`; the plan names it for `ChioReceipt` only. |
| `arc:spec/PROTOCOL.md:3374` | confirm that `chio-anchor` drops the policy setting and the |
| `arc:spec/SECURITY.md:1000` | the statement that revokes a seal-key delegation and its |
| `arc:spec/SECURITY.md:582` | the evidence-bundle format and the error code for each |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:3178` | confirm that the standalone and checkpoint-set |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:936` | the evidence-bundle format and the error code for |
| `chio-world:docs/papers/programmable-sovereignty/CLAIM_LEDGER.md:1` | this ledger needs a new edition for suite chio-pq-1. In the rows on BBS, local signing keys and anchor lanes, selective disclosure uses the salted SHA-256 Merkle discl... |
| `chio-world:src/app/docs/cluster/evidence-export/page.tsx:116` | confirm the export verifier's result names and error codes once the evidence-bundle format lands. |
| `chio-world:src/app/docs/concepts/model-cards/page.tsx:143` | the lineage anchor digest inputs after the attestation fields are removed, and the signing-state variant names. |
| `chio-world:src/app/docs/concepts/verifiable-evidence/page.tsx:57` | confirm the seal-on-export step and its output line against the CLI after cutover. |
| `chio-world:src/app/docs/economy/anchoring/page.tsx:95` | confirm what remains of the witness policy types (Pending, Witnessed, Stale, SelfAssertedWitnessed) after the Rekor lane is removed, and the lane names in the profile ... |
| `chio-world:src/app/docs/economy/cognition-findings/page.tsx:93` | confirm the finding issuer and signature field contracts against spec/schemas/chio-finding/v1 after cutover. |
| `chio-world:src/app/docs/economy/onchain-settlement/page.tsx:26` | the contract interfaces, prepare_* helper names, type names and offer schema on this page are drafted from the plan; confirm them against chio-settle, chio-web3 and co... |
| `chio-world:src/app/docs/economy/onchain-settlement/page.tsx:75` | confirm whether PartiallySettled survives once each escrow takes one settlement and refunds the remainder. |
| `chio-world:src/app/docs/federation/colorado-sb-24-205/page.tsx:167` | confirm the checkpoint test name after cutover. */} <code>build_checkpoint_signature_verifies</code> in <code className="is-literal">crates/kernel/chio-kernel/src/chec... |
| `chio-world:src/app/docs/federation/hitrust-i1/page.tsx:593` | take the cold-root, operator-key and checkpoint-seal-key cadences from policies/key-rotation.md once it is rewritten for the key tiers. |
| `chio-world:src/app/docs/guard-platform/architecture/page.tsx:872` | confirm the crate's remaining scope after the Sigstore code is removed. |
| `chio-world:src/app/docs/guides/settlement/page.tsx:220` | the escrowDispatch and dualRelease samples, Web3SettlementPath::DualSignature and DualSignReleaseInput still show operator-key release signing; rewrite against the LM-... |
| `chio-world:src/app/docs/guides/settlement/page.tsx:350` | confirm that chio-anchor drops the witness-policy setting and its asynchronous entry point. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:269` | confirm that evidence export requests the on-demand seal itself, and the flag or setting that controls it. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:425` | confirm the checkpoint verification function signatures and the trusted-key argument type. |
| `chio-world:src/app/docs/reference/protocol/page.tsx:1773` | confirm that chio-anchor drops the public-witness policy setting and its asynchronous entry point. |
| `chio-world:src/app/docs/reference/sdk/python/page.tsx:705` | confirm the evidence-package format and the sealed-head line in this output. */}</p> |
| `chio-world:src/app/docs/reference/sdk/swift/page.tsx:413` | confirm the evidence-package format and the sealed-head line in this output. */}</p> |
| `chio-world:src/app/docs/reference/sdk/typescript/page.tsx:698` | confirm the evidence-package format and the sealed-head line in this output. */}</p> |
| `chio-world:src/app/docs/security/key-log-witnesses/page.tsx:83` | the sealer process name, its configuration and the policy field for the checkpoint-seal key. |
| `chio-world:src/app/docs/security/post-quantum-signatures/page.tsx:93` | name the evidence-bundle format and the error code for each failed archive-verified condition. |
| `chio-world:src/app/docs/security/release-integrity/page.tsx:90` | state how the reproducible-build result is recorded (a manifest entry or a separate signed artifact) once the release workflow fixes it, and restore a command that che... |
| `chio-world:src/app/docs/swarms/bilateral-cosign/page.tsx:70` | confirm the renamed consistency_anchor value. */}</li> |
| `chio-world:src/app/docs/swarms/disclosure-lineage/page.tsx:47` | the chio.disclosure.crypto-context-report.v1 artifact is kept or deleted after the Merkle disclosure lands; update this list to match. */}</li> |
| `chio-world:src/app/docs/swarms/frost/page.tsx:179` | confirm the renamed slot anchor writer type. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:186` | confirm the coordinator router steps and the signer store's retry behavior after the FROST session code is removed. |
| `chio-world:src/app/docs/swarms/ladder/page.tsx:186` | confirm the renamed consistency_anchor value. */} It matches the authorization’s action class, treaty scope, invocation resource id, and validity at the pinned time.</p> |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:69` | the projection version strings are unconfirmed; take them from chio-selective-disclosure after cutover. |

### W6: Wave 6 products and CLI (11)

| Where | What to confirm |
|---|---|
| `arc:docs/install/VERIFY.md:128` | confirm every command against the final script, including the key and signature file formats it ships. |
| `arc:docs/reference/DID_CHIO_METHOD.md:81` | confirm the CLI flags, including how the CLI is given a key |
| `arc:docs/reference/IDENTITY_FEDERATION_GUIDE.md:84` | confirm the accepted key forms of `--auth-jwt-public-key`. |
| `arc:docs/release/OPERATIONS_RUNBOOK.md:85` | confirm the flag |
| `arc:docs/security/http-transport.md:49` | name the flags or configuration keys that point the internal |
| `arc:docs/security/issuer-lifecycle.md:140` | confirm the flag names (`--cold-root`, `--key-id`, |
| `arc:docs/weights/model-cards.md:128` | confirm the flag name for the issuer pin; the card's |
| `chio-world:src/app/docs/concepts/model-cards/page.tsx:16` | the chio bind flags (--signature, --issuer-key-id), the output lines and the rejection error code are drafted for the ML-DSA-87 card signature. Confirm them against th... |
| `chio-world:src/app/docs/concepts/verifiable-evidence/page.tsx:67` | confirm the cold-root pin command and the verify output against the CLI after cutover. |
| `chio-world:src/app/docs/guides/bootstrap-federated-trust/page.tsx:284` | confirm how --partner adds the partner card's cold root and key ids to the chio.verifier-trust.v1 trust file. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:472` | confirm the trust flag name and the archiveVerifiedReceipts result key. |

### W7: Wave 7 SDKs, examples and tests (16)

| Where | What to confirm |
|---|---|
| `arc:docs/reference/BINDINGS_API.md:60` | confirm the renamed binding function names, and the fate of |
| `arc:docs/security/crypto-wire-decoding.md:149` | name the test files and the fuzz target once the wave-1 |
| `arc:spec/PROTOCOL.md:3395` | confirm the surviving test file names. |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:2459` | refresh this example from the |
| `chio-world:src/app/docs/concepts/model-cards/page.tsx:150` | confirm this URN namespace once the attestation verifier crate is removed. */}</td><td>The bytes are not the card&apos;s canonical form, or fail untrusted-JSON parsing... |
| `chio-world:src/app/docs/guard-platform/portable-core/page.tsx:42` | confirm the SDK helper names (sign_wrapped_json and verify_wrapped_json shapes) per language. */}</p> |
| `chio-world:src/app/docs/reference/bindings-api/page.tsx:103` | confirm the post-cutover helper names, argument order and the verification_level field in chio-binding-helpers. |
| `chio-world:src/app/docs/reference/bindings-api/page.tsx:184` | confirm the exported names and signatures of the signing module after the binding rename. |
| `chio-world:src/app/docs/reference/bindings-api/page.tsx:239` | confirm the receipt helper names and the trusted_signers argument shape. |
| `chio-world:src/app/docs/reference/bindings-api/page.tsx:316` | confirm the trusted_issuers argument and its position in the capability helpers. |
| `chio-world:src/app/docs/reference/sdk/go/page.tsx:1083` | confirm this entry point survives; SDK verifiers take trusted signers as a required argument. */}</li> |
| `chio-world:src/app/docs/reference/sdk/python/page.tsx:1652` | confirm the exported names in sdks/python/chio-py/src/chio/invariants after the cutover. |
| `chio-world:src/app/docs/reference/sdk/python/page.tsx:1780` | confirm the Python ML-DSA-87 backend, the function names, and the error code. |
| `chio-world:src/app/docs/reference/sdk/rust/page.tsx:1138` | confirm the exported names, argument order, and WrappedJsonSignature fields in chio-binding-helpers/src/signing.rs. |
| `chio-world:src/app/docs/security/post-quantum-signatures/page.tsx:44` | name the SDK helpers (sign_wrapped_json and verify_wrapped_json shapes) once their final names ship in every SDK. |
| `chio-world:src/app/docs/security/release-integrity/page.tsx:97` | public/examples/security-host/review_public_archive.py still checks the removed .sig, .pem and .intoto.jsonl files. Update it to match this excerpt, and set the manife... |

### W9: Wave 9 doc review (no code dependency) (163)

| Where | What to confirm |
|---|---|
| `arc:CHANGELOG.md:156` | restate the same-key clause of the predicate against the |
| `arc:CHANGELOG.md:56` | add the cutover PR numbers. |
| `arc:docs/architecture/CHIO_FINAL_ARCHITECTURE.md:255` | confirm the crate description. |
| `arc:docs/architecture/CHIO_FINAL_ARCHITECTURE.md:659` | confirm whether the root keeps `publicKey` or |
| `arc:docs/architecture/reliability/RFC-0006-storage-hot-path.md:745` | cite the measured ML-DSA-87 verify cost). |
| `arc:docs/architecture/reliability/RFC-0012-federation-transport-hardening.md:31` | confirm that the per-peer fairness map is keyed by the |
| `arc:docs/conformance.md:350` | recheck the build |
| `arc:docs/formal/CURRENT_STATE.md:34` | confirm the assumption count in `formal/assumptions.toml |
| `arc:docs/formal/CURRENT_STATE.md:358` | confirm the count after `ASSUME-MLDSA` and `ASSUME-SLHDSA |
| `arc:docs/install/BINARY_DISTRIBUTION.md:90` | file names, from the WS6 release runbook. |
| `arc:docs/install/PUBLISHING.md:217` | the file name and layout, and the enrolment statement |
| `arc:docs/install/PUBLISHING.md:293` | how the registry lanes add their tarball and wheel digests to |
| `arc:docs/install/PUBLISHING.md:397` | the checker's |
| `arc:docs/install/PUBLISHING.md:427` | the release record directory |
| `arc:docs/install/PUBLISHING.md:596` | key lifetimes and the rotation |
| `arc:docs/install/PUBLISHING.md:664` | whether the provenance statement is attached to the release |
| `arc:docs/integrations/providers.md:50` | the signature file name and the |
| `arc:docs/market/ARCHITECTURE.md:1122` | confirm the slot count, `message_count`). That projection is not a |
| `arc:docs/market/CAPACITY.md:28` | confirm whether a live-proof slot or a retained admission |
| `arc:docs/operations/HA_CONTROL_AUTH_PLAN.md:143` | confirm whether `/oauth/jwks.json` stays once |
| `arc:docs/operations/PQ-CUTOVER-OPERATOR-NOTES.md:7` | marks an option name or behaviour that a card fixes. Each |
| `arc:docs/protocols/PORTABLE-KERNEL-ARCHITECTURE.md:177` | measure the `ml-dsa` build size per |
| `arc:docs/protocols/PORTABLE-KERNEL-ARCHITECTURE.md:567` | record the stack bound for `thumbv7em-none-eabihf`, or drop that target. - **Canonical JSON determinism.** `canonical_json_bytes()` must produce |
| `arc:docs/protocols/UNIFIED-CONFIGURATION.md:555` | confirm the adapter |
| `arc:docs/reference/A2A_ADAPTER_GUIDE.md:88` | name the client key types the adapter accepts for mutual |
| `arc:docs/reference/AGENT_REPUTATION.md:502` | the type name \| |
| `arc:docs/reference/CLAIM_REGISTRY.md:87` | confirm the assumption ids `ASSUME-MLDSA` and |
| `arc:docs/reference/DID_CHIO_METHOD.md:109` | confirm the document shape, the |
| `arc:docs/reference/DID_CHIO_METHOD.md:125` | confirm against |
| `arc:docs/reference/TRUST_CONTROL_ACCESS.md:136` | confirm against |
| `arc:docs/reference/TRUST_CONTROL_ACCESS.md:155` | confirm where the peer signature travels on the request and |
| `arc:docs/release-evidence.md:14` | file names, from the WS6 release runbook) |
| `arc:docs/release/CHIO_SETTLE_RUNBOOK.md:97` | the release lane name, the evidence fields |
| `arc:docs/release/CHIO_WEB3_DEPLOYMENT_PROMOTION.md:185` | the variable name and the |
| `arc:docs/release/RELEASE_CANDIDATE.md:264` | confirm the release lane and the e2e |
| `arc:docs/sdk/PLATFORM.md:168` | confirm which form the controller accepts |
| `arc:docs/security/crypto-wire-decoding.md:78` | confirm the private module name (today `crypto::wire`) and |
| `arc:docs/security/engineering-standard.md:587` | replace with the measured values in `bench/budgets.toml |
| `arc:docs/security/expected-identity-migration.md:47` | confirm whether `TenantPolicyResolver` survives as a |
| `arc:docs/security/kernel-signing-authority.md:23` | confirm the queue byte |
| `arc:docs/security/kernel-signing-authority.md:51` | confirm the accessor names that |
| `arc:docs/security/kernel-signing-authority.md:9` | confirm the `KernelAuthorities` constructor name and the boot |
| `arc:docs/security/sidecar-control-authority.md:76` | confirm whether the annotation carries the 3,460-character |
| `arc:docs/security/threshold-approval-collection.md:26` | confirm the shape of `ThresholdApprovalVerificationInput` once `allowed_signing_algorithms` is deleted. |
| `arc:docs/security/threshold-approval-collection.md:32` | confirm whether approval sets reuse the |
| `arc:docs/standards/CHIO_FUNCTIONS_FALLBACK_PROFILE.md:35` | re-derive the |
| `arc:docs/standards/CHIO_OAUTH_AUTHORIZATION_PROFILE.md:152` | confirm the error code and the proof |
| `arc:docs/standards/CHIO_SETTLE_PROFILE.md:114` | the release lane name and evidence fields |
| `arc:sdks/k8s/controller/README.md:38` | confirm whether the mint endpoint takes the |
| `arc:sdks/python/chio-sdk-python/README.md:107` | confirm the field shape |
| `arc:spec/CHIO-PQ-1.md:12` | names a value or path that the implementation fixes |
| `arc:spec/CHIO-PQ-1.md:203` | confirm the two values against |
| `arc:spec/CHIO-PQ-1.md:342` | file name and layout, from the WS6 release runbook. |
| `arc:spec/CHIO_LADDER.md:313` | confirm that the manifest is a |
| `arc:spec/CHIO_PHEROMONE.md:597` | decide whether `chio.pheromone-deposit.v1` gains a |
| `arc:spec/CHIO_SELECTIVE_DISCLOSURE.md:130` | confirm the salt and leaf derivations, the trailing `0x00 |
| `arc:spec/CHIO_SELECTIVE_DISCLOSURE.md:20` | names a value that the implementation fixes and this |
| `arc:spec/CHIO_SELECTIVE_DISCLOSURE.md:211` | the version strings for the receipt, workflow and step projections. |
| `arc:spec/CHIO_SELECTIVE_DISCLOSURE.md:424` | the plan steward has proposed to chio-lead that the |
| `arc:spec/CHIO_SELECTIVE_DISCLOSURE.md:499` | the public surface |
| `arc:spec/CHIO_SELECTIVE_DISCLOSURE.md:540` | confirm the code strings against `DisclosureError`. |
| `arc:spec/COMPLIANCE-CERTIFICATE.md:237` | decide whether this result names the verification result explicitly. \| |
| `arc:spec/COMPLIANCE-CERTIFICATE.md:85` | this page describes two |
| `arc:spec/CONFIGURATION.md:66` | confirm whether this |
| `arc:spec/HTTP-SUBSTRATE.md:110` | decide whether the |
| `arc:spec/HTTP-SUBSTRATE.md:545` | confirm how the `keys` side table is placed in the request |
| `arc:spec/HTTP-SUBSTRATE.md:563` | the verified-source type and the carrier of the proof of |
| `arc:spec/HTTP-SUBSTRATE.md:639` | confirm the relay |
| `arc:spec/OPENAPI-INTEGRATION.md:415` | state how an |
| `arc:spec/PROTOCOL.md:1070` | confirm the name). Hosted callers |
| `arc:spec/PROTOCOL.md:1730` | confirm the signing |
| `arc:spec/PROTOCOL.md:1744` | confirm the projection version string, the leaf and |
| `arc:spec/PROTOCOL.md:3521` | confirm that the hosted MCP edge serves it, |
| `arc:spec/PROTOCOL.md:521` | keep or delete once BBS is removed; WS4) \| |
| `arc:spec/PROTOCOL.md:5364` | the call site today |
| `arc:spec/PROTOCOL.md:5484` | confirm the credential proof `type |
| `arc:spec/PROTOCOL.md:991` | confirm these entry-point names against |
| `arc:spec/SECURITY.md:1246` | the JSON register still lists `pq_signature_downgrade` and |
| `arc:spec/SECURITY.md:612` | the exact report-data construction, from WS6 - an accepted quote is freshness-bounded evidence at verification time; |
| `arc:spec/WIRE_PROTOCOL.md:234` | confirm where the `keys` side table sits in each native |
| `arc:spec/ietf/CLAIMS.md:266` | the cutover merge commit, |
| `arc:spec/ietf/CLAIMS.md:269` | . - **Draft source.** Reviewed draft: `draft-whelan-chio-protocol.md` at docname `draft-whelan-chio-protocol-01`. `TODO(pq-code)`: record the |
| `arc:spec/ietf/CLAIMS.md:280` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:281` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:282` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:283` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:284` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:285` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:286` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:287` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:288` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:289` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:290` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:291` | \| NEW, PENDING \| |
| `arc:spec/ietf/CLAIMS.md:339` | confirm).  #### Rewritten rows |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:1277` | confirm the session agent identifier form), scope resolution, proof of possession, governance, guards, |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:1520` | confirm the child receipt |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:3074` | confirm the log identifier form. |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:5099` | confirm this paragraph, and the implementation revision that it describes, against the cutover merge. |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:645` | confirm both values |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:738` | the closed list |
| `arc:spec/ietf/draft-whelan-chio-protocol.md:9` | set the date to the posting date of -01, and bump REV in |
| `chio-world:docs/releases/cli-installer.md:9` | decide whether install.sh also checks the archive digest against the signed release manifest. --> The version endpoint reads the |
| `chio-world:src/app/docs/cluster/assurance-tiers/page.tsx:141` | confirm the boundary-register link target once security/post-quantum-signatures is rewritten. |
| `chio-world:src/app/docs/deployment/secrets-keys/page.tsx:207` | confirm the Keypair method names and the 0x-prefix rule after cutover. |
| `chio-world:src/app/docs/deployment/secrets-keys/page.tsx:239` | confirm the chio-custody-hw signing path after cutover. |
| `chio-world:src/app/docs/economy/anchoring/page.tsx:104` | confirm the proof-bundle v2 lane rules once the Rekor lane is removed and the secondary lanes are advisory. |
| `chio-world:src/app/docs/economy/onchain-settlement/page.tsx:43` | confirm how the remainder is refunded (in the release transaction or by a later refund call) and the exact release message layout. |
| `chio-world:src/app/docs/federation/enterprise-identity/page.tsx:67` | list the algorithms the pinned-key mode accepts for external providers. */}</td></tr> |
| `chio-world:src/app/docs/federation/transport-directory/page.tsx:64` | confirm the IdentityError variants after cutover; the oracle-key algorithm variant is deleted. |
| `chio-world:src/app/docs/federation/transport-lanes/page.tsx:156` | name the root verifier type and the oracle-key error variant after cutover. |
| `chio-world:src/app/docs/formal/constant-time/page.tsx:40` | confirm the mac_eq bench input size after the Signature type becomes the 4,627-byte ML-DSA-87 signature. |
| `chio-world:src/app/docs/guard-platform/architecture/page.tsx:233` | confirm which crate owns guard-signature verification after cutover. |
| `chio-world:src/app/docs/guard-platform/architecture/page.tsx:845` | confirm the crate's API names after cutover. |
| `chio-world:src/app/docs/guard-platform/core-and-shell/page.tsx:39` | name the richer evaluate entry points once the floor variants are renamed. */}</p> |
| `chio-world:src/app/docs/guard-platform/portable-core/page.tsx:90` | insert the renamed full-feature evaluate entry point. */}</p> |
| `chio-world:src/app/docs/guard-platform/receipts/page.tsx:261` | confirm the backend type name. */}</li> |
| `chio-world:src/app/docs/guard-platform/receipts/page.tsx:420` | confirm the receipt verification API (verify_signature taking a resolved key, or verify_wrapped) after cutover. |
| `chio-world:src/app/docs/guard-platform/scope-matching/page.tsx:183` | the evaluate_with_*_floor entry points are renamed when the crypto floor is deleted; insert the new names. */}</p> |
| `chio-world:src/app/docs/guard-platform/verdicts/page.tsx:120` | the evaluate_with_*_floor entry points are renamed when the crypto floor is deleted; insert the new names. */}</p> |
| `chio-world:src/app/docs/guard-platform/verified-core/page.tsx:113` | insert the renamed full-feature evaluate entry point once the floor variants are renamed. */}</p> |
| `chio-world:src/app/docs/guard-platform/verified-core/page.tsx:143` | confirm the ML-DSA-87 backend type name in chio_core::crypto. |
| `chio-world:src/app/docs/guard-platform/verified-core/page.tsx:150` | confirm the ASSUME-MLDSA and ASSUME-SLHDSA ids in formal/assumptions.toml after cutover. */}</p> |
| `chio-world:src/app/docs/guides/trace-delegated-work/page.tsx:50` | confirm the inspector ships a WASM ML-DSA-87 verifier; if it does not, rewrite this guide to say signature verification is unavailable in the browser. The inspector fi... |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:400` | confirm the verify_receipt and verify_receipt_json signatures and the result type name. |
| `chio-world:src/app/docs/guides/verify-receipts-offline/page.tsx:415` | confirm that the receipt leaf bytes exclude the unsigned keys side table. |
| `chio-world:src/app/docs/integrations/envoy-ext-authz/page.tsx:305` | re-measure ML-DSA-87 receipt signing latency and update this target and the total. */}&lt;0.5 ms</td><td className="docs-td">ML-DSA-87, hedged, with the post-sign self... |
| `chio-world:src/app/docs/node/guard-registry/page.tsx:162` | confirm the deny reason strings and the typed errors behind them. |
| `chio-world:src/app/docs/node/guard-registry/page.tsx:51` | confirm the signature fetch step, its error names, and whether pull verifies or only caches the signature for the load gate. |
| `chio-world:src/app/docs/node/preflight/page.tsx:102` | the probe id, its variable, the file it reads, its context keys and its failure URN are placeholders until the doctor probe that replaces cosign ships. |
| `chio-world:src/app/docs/reference/openapi-integration/page.tsx:541` | copy the exact suggestion string from the proxy after cutover. |
| `chio-world:src/app/docs/reference/protocol/page.tsx:631` | name the evaluation entry points once the crypto-floor variants (evaluate_with_full_floor, evaluate_with_crypto_floor_and_budgets) are renamed. |
| `chio-world:src/app/docs/reference/receipt-format/page.tsx:298` | confirm the projection version string and the leaf and salt derivation. */}</dd></div> |
| `chio-world:src/app/docs/reference/sdk/dotnet/page.tsx:665` | quote the exact suggestion string and its ChioMiddlewareExtensions.cs line once the middleware changes. |
| `chio-world:src/app/docs/reference/sdk/dotnet/page.tsx:717` | refresh the ChioMiddlewareExtensions.cs line reference for the header read. |
| `chio-world:src/app/docs/reference/sdk/dotnet/page.tsx:800` | confirm the parameter name. */}</td><td className="docs-td"><code className="docs-inline-code is-literal">POST /chio/evaluate</code></td><td className="docs-td"><code ... |
| `chio-world:src/app/docs/reference/sdk/dotnet/page.tsx:814` | refresh the ChioSidecarClient.cs line reference. |
| `chio-world:src/app/docs/reference/sdk/go/page.tsx:1007` | confirm that VerifyReceipt without trusted signers is removed and how the result level is reported. */} An authorized receipt records a |
| `chio-world:src/app/docs/reference/sdk/go/page.tsx:1055` | confirm the exported names and line numbers in invariants/signing.go. |
| `chio-world:src/app/docs/reference/sdk/go/page.tsx:1312` | quote the exact suggestion string and its line in chio.go once the middleware changes. |
| `chio-world:src/app/docs/reference/sdk/go/page.tsx:1388` | line references in signing.go. */}</td></tr> |
| `chio-world:src/app/docs/reference/sdk/jvm/page.tsx:618` | confirm the parameter name. */}</td><td className="docs-td"><code className="docs-inline-code is-literal">POST /chio/evaluate</code></td><td className="docs-td"><code ... |
| `chio-world:src/app/docs/reference/sdk/jvm/page.tsx:879` | refresh the ChioFilter.kt line reference for the header read. |
| `chio-world:src/app/docs/reference/sdk/jvm/page.tsx:999` | quote the exact suggestion string and its ChioFilter.kt line once the filter changes. |
| `chio-world:src/app/docs/reference/sdk/rust/page.tsx:984` | confirm the exported names and add their line numbers in signing.rs. */}</td> |
| `chio-world:src/app/docs/reference/sdk/typescript/page.tsx:900` | confirm the ML-DSA-87 backend (node:crypto or a bundled implementation) and the minimum Node version. */} so there is nothing to await and no |
| `chio-world:src/app/docs/reference/sdk/typescript/page.tsx:940` | confirm the exported names in src/invariants/signing.ts after the cutover. */}</td> |
| `chio-world:src/app/docs/reference/workflow/page.tsx:518` | name the crate's wrapped signing call. |
| `chio-world:src/app/docs/reference/workflow/page.tsx:733` | name the wrapped signing call. */}</li> |
| `chio-world:src/app/docs/security/cross-org-admission/page.tsx:117` | confirm DirectoryGate line numbers and that it checks PeerAuthV1 after the transport rewrite. |
| `chio-world:src/app/docs/security/post-quantum-signatures/page.tsx:8` | rename this route to /docs/security/signature-suite once the suite ships. The rename touches src/lib/docs-nav, DocsSurface, the claim ids in docs/security-docs/claims.... |
| `chio-world:src/app/docs/security/release-integrity/page.tsx:27` | confirm the staged asset list and the job names against the release workflow after the cutover. |
| `chio-world:src/app/docs/security/release-integrity/page.tsx:84` | confirm the installer calls the manifest check. */} Windows releases ship a <code>.zip</code> archive; select that filename instead, and verify each platform archive s... |
| `chio-world:src/app/docs/swarms/continuations/page.tsx:150` | the schema pattern for signature is owned by the schema workstream; confirm it once the schema lands. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:148` | confirm that the session burn summary survives the cutover. |
| `chio-world:src/app/docs/swarms/frost/page.tsx:174` | confirm the renamed type VerifiedActiveQuorumRoster. |
| `chio-world:src/app/docs/swarms/revocation-epochs/page.tsx:108` | the schema pattern for signature is owned by the schema workstream; confirm it once the schema lands. */} The Rust verifier refuses a blank <code>revokedSubjects</code... |
| `chio-world:src/app/docs/swarms/route-plans/page.tsx:160` | the schema pattern for signature is owned by the schema workstream; confirm it once the schema lands. */} The schema has no graph and no clock, so prefix agreement, tr... |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:123` | confirm the buyer package claim names after the BBS claims are removed. |
| `chio-world:src/app/docs/swarms/selective-disclosure/page.tsx:214` | confirm the verifier function names after the BBS path is removed. |
| `chio-world:src/app/docs/swarms/terminal-receipts/page.tsx:152` | the schema pattern for signature is owned by the schema workstream; confirm it once the schema lands. */} A schema check covers shape only. Trusted signatures, graph m... |
| `chio-world:src/app/docs/swarms/three-vendor/page.tsx:166` | confirm the renamed report row ids. */}</p> |
| `chio-world:src/app/docs/swarms/three-vendor/page.tsx:179` | confirm the renamed check id. */}</li> |

## 5. Product statements withdrawn (2026-12-11, for Connor)

The hidden-predicate ruling removed these statements. Do not restore them in docs unless Connor decides to build the feature.

- arc `docs/market/ARCHITECTURE.md`, `MECHANISMS.md`, `THREAT-MODEL.md`: the projected-disclosure evidence mode (a buyer checks selected receipt fields against a Merkle root), and the hidden-predicate "future profile". Mode B now means no pre-purchase evidence.
- arc `docs/reference/AGENT_REPUTATION.md`: zero-knowledge reputation proofs, and the roadmap items for them. Section 8.2 now says hidden-predicate proofs are not provided.
- arc `docs/reference/AGENT_PASSPORT_GUIDE.md`: the zero-knowledge "not shipped yet" item.
- arc `spec/CHIO_PHEROMONE.md` section 11: zero-knowledge proofs over deposits. It is now "Presenting Deposits", and deposits are shown whole.
- arc desktop-integration `CAPABILITIES.md` and `NORTH-STAR-FLOWS.md`: these listed BBS selective disclosure as shipped.
- arc `spec/CHIO_SELECTIVE_DISCLOSURE.md`: hiding of receipt fields, predicates, range proofs and unlinkability. It is now "Chio Receipt Presentations": whole receipts plus a holder-signed statement.
- Leakage ledger, everywhere: it is now described as a declared budget of hand-assigned scores, not a measurement.

Pending the lead: chio-world `swarms/selective-disclosure` and `swarms/disclosure-lineage`, and the notice at the top of arc `docs/papers/bilateral-receipt-admission/` (revise or withdraw is Connor's call).

Owner questions, promised nowhere: should the kernel commit tool parameters and content (real hiding)? Are real range proofs ever wanted?
