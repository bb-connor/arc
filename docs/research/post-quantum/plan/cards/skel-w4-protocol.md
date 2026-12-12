# skel-w4-protocol: protocol adapters, edges and the tower layer (owner card `w4-protocol`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the crates that `crate-migration-order.md` assigns to `w4-protocol` (20 crates, all under `crates/protocol/`). The other eight folders under `crates/protocol/` belong to other owner cards by that map; section 2b records their sites so the facts are not lost, without taking ownership. Read with `git ls-tree`, `git show` and `git grep` on `origin/main`, one crate folder at a time. Nothing was built or run.

## 1. Crates

| crate path | purpose (`Cargo.toml` description) | owning card | other cards that touch it |
|---|---|---|---|
| `crates/protocol/chio-a2a-adapter` | "Thin A2A-to-Chio adapter for agent-card discovery and SendMessage mediation" | `w4-protocol` | Phase A: a7f (ureq 3 TLS), a8c (entropy misuse, tests) |
| `crates/protocol/chio-a2a-edge` | "A2A edge crate that exposes Chio tools as blocking A2A skills through the Chio kernel" | `w4-protocol` | Phase A: a8c (`task_namespace` from `Keypair::generate()`) |
| `crates/protocol/chio-acp-edge` | "ACP edge crate that exposes Chio tools as ACP capabilities with BridgeFidelity assessment" | `w4-protocol` | none found |
| `crates/protocol/chio-acp-proxy` | "ACP security proxy that enforces Chio capability-based access control on ACP agent sessions" | `w4-protocol` | Phase A: a1b (one test, `bundle_tests.rs:700`); w1b names its compliance certificate in the `Receipt` row |
| `crates/protocol/chio-anthropic-tools-adapter` | "Anthropic Messages tool-use adapter for Chio (pinned to anthropic-version 2023-06-01)" | `w4-protocol` | none found |
| `crates/protocol/chio-bedrock-converse-adapter` | "Amazon Bedrock Converse adapter for Chio: SigV4-signed Converse calls via the AWS SDK for Rust, pinned to one workspace AWS SDK and us-east-1" | `w4-protocol` | Phase A: a8s part A (IAM principals file off Sigstore), a7g (`sigv4a` feature), a8i-1a (struct literals) |
| `crates/protocol/chio-cohere-tools-adapter` | "Cohere /v2/chat tool-use adapter for Chio (pinned to v2 2025-04)" | `w4-protocol` | none found |
| `crates/protocol/chio-cross-protocol` | "Shared cross-protocol bridge contracts and orchestrator runtime for Chio" | `w4-protocol` | none found |
| `crates/protocol/chio-edge-metrics` | "Shared receipt-write metrics sink for Chio protocol edge crates" | `w4-protocol` | none found |
| `crates/protocol/chio-gemini-tools-adapter` | "Google Gemini generateContent tool-use adapter for Chio (pinned to v1beta generateContent)" | `w4-protocol` | none found |
| `crates/protocol/chio-groq-tools-adapter` | "Groq OpenAI-compatible chat/completions tool-use adapter for Chio (pinned to API 2025-04)" | `w4-protocol` | none found |
| `crates/protocol/chio-mcp-adapter` | "Adapter that wraps MCP servers as Chio tool servers" | `w4-protocol` | none found |
| `crates/protocol/chio-mcp-edge` | "MCP edge runtime and shared transport contracts for Chio" | `w4-protocol` | none found |
| `crates/protocol/chio-mistral-tools-adapter` | "Mistral chat/completions tool-use adapter for Chio" (description shortened) | `w4-protocol` | none found |
| `crates/protocol/chio-ollama-tools-adapter` | "Ollama /api/chat tool-use adapter for Chio, pinned to the 2025-04 API" | `w4-protocol` | none found |
| `crates/protocol/chio-openai-adapter` | "OpenAI tool-call adapter for Chio" (description shortened; it mediates Chat Completions and Responses tool calls through the kernel) | `w4-protocol` | none found |
| `crates/protocol/chio-openapi-mcp-bridge` | "Bridge that exposes Chio-governed HTTP APIs as MCP tool surfaces via OpenAPI spec" | `w4-protocol` | none found |
| `crates/protocol/chio-openapi` | "OpenAPI 3.x spec parser and Chio ToolManifest generator" | `w4-protocol` | none found |
| `crates/protocol/chio-provider-conformance` | "Provider replay harness for Chio native adapter conformance fixtures" | `w4-protocol` | Phase A: a8s (checks its `BedrockAdapter` constructor calls, `src/replay/bedrock.rs:111-115`) |
| `crates/protocol/chio-tower` | "Tower middleware for Chio capability validation and receipt signing" | `w4-protocol` | Phase A: a8a (capability by reference), a8i-1a, a8i-1b, a8i-2, a8n, a8n-2; w3a names it as a downstream `KernelConfig` builder |

In `crates/protocol/` but not owned by `w4-protocol` (owner from `crate-migration-order.md`):

| crate path | purpose | owning card | other cards that touch it |
|---|---|---|---|
| `crates/protocol/chio-ag-ui-proxy` | "AG-UI proxy for Chio -- capability-validated interception of agent-to-UI event streams" | `w3-sweep` (map line 146) | Phase A: a1a (`proxy/core.rs:211`, `proxy/helpers.rs:12`) |
| `crates/protocol/chio-egress-contract` | "Typed HTTP egress contract for Chio substrate adapters" | `w2-sweep` (map line 97) | Phase A: a7e, a7f, a7h; w3r |
| `crates/protocol/chio-envoy-ext-authz` | "Envoy ext_authz gRPC adapter that bridges external authorization checks to the Chio kernel"; no `chio-*` dependency in `Cargo.toml` | `w1-sweep` (map line 61) | Phase A: a8a-5 (capability header) |
| `crates/protocol/chio-http-serve` | "Graceful shutdown, connection drain, and server-hygiene helpers shared by every Chio HTTP service"; depends on `rustls`, no `chio-*` dependency | `w1-sweep` (map line 68) | Phase A: a7a, a7c (TLS through `chio-tls`), a8i-1b (client CA), a7i, a8k |
| `crates/protocol/chio-provider-adapter-core` | "Shared provider-adapter primitives for Chio native tool adapters" | `w3-sweep` (map line 162) | Phase A: a7e (reqwest TLS) |
| `crates/protocol/chio-tool-call-fabric` | "Provider-agnostic tool-call fabric for Chio LLM adapter integrations" | `w3-sweep` (map line 157) | Phase A: a8s adds `src/bedrock_iam.rs` (`CHIO_BEDROCK_IAM_PRINCIPALS_SCHEMA`) |
| `crates/protocol/chio-hosted-mcp` | "Hosted MCP runtime surface for Chio"; depends on `chio-control-plane` and `chio-mcp-remote` | `w6-protocol` (map line 244) | none found |
| `crates/protocol/chio-mcp-remote` | excluded by the brief (wave 6) | `w6-protocol` (map line 241) | skeleton `skel-w6-mcp-remote.md` |

No `w4-protocol` crate depends directly on `ed25519-dalek`, `p256`, `p384`, `ring` or `sigstore` (`Cargo.toml` of each, dependency names starting `chio-` or one of those). Every Chio signature site goes through `chio-core` / `chio-core-types` (`Keypair`, `sign_wrapped`, `verify_wrapped`, `verify_integrity_embedded_key`), the kernel, or `chio-manifest`. `chio-bedrock-converse-adapter` depends on `chio-attest-verify` (Sigstore).

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain). "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions, and outside `src/fuzz.rs` (feature `fuzz`) and Kani files. Production rows are listed one per line and include function definitions as well as call sites. Test, fuzz and Kani sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows marked [R] were read by hand.

### `crates/protocol/chio-a2a-adapter`

Counts: 1 production rows, 188 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:50` |  | schema | "chio.a2a-task-registry.v1" | `chio.a2a-task-registry.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/tests/auth.rs` | test | 0 | 0 | 0 | 12 | 12 | 0 |  |
| `src/tests/discovery_registry.rs` | test | 0 | 0 | 0 | 10 | 10 | 0 |  |
| `src/tests/invoke_manifest.rs` | test | 0 | 0 | 0 | 10 | 10 | 0 |  |
| `src/tests/kernel_receipts.rs` | test | 2 | 0 | 0 | 56 | 30 | 0 |  |
| `src/tests/oauth_cache_review.rs` | test | 0 | 0 | 0 | 1 | 1 | 0 |  |
| `src/tests/protocol_boundaries.rs` | test | 0 | 0 | 0 | 1 | 1 | 1 | `chio.a2a-task-registry.v1` |
| `src/tests/streaming_lifecycle.rs` | test | 0 | 0 | 0 | 19 | 19 | 0 |  |
| `src/tests/support.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `src/tests/unsigned_http.rs` | test | 0 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/integration_smoke.rs` | test | 0 | 0 | 0 | 1 | 1 | 0 |  |

### `crates/protocol/chio-a2a-edge`

Counts: 1 production rows, 96 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/edge.rs:287` | `new_internal` | key-gen/key-encoding | Keypair,generate,Keypair::generate,public_key().to_hex |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/edge.rs` | test (cfg(test) fn) | 1 | 0 | 1 | 0 | 1 | 0 |  |
| `src/tests/agent_card.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.manifest.v0`, `chio.manifest.v2` |
| `src/tests/all.rs` | test | 5 | 0 | 2 | 47 | 30 | 0 | `chio.threshold-approval-proposal.v1` |
| `src/tests/boundaries.rs` | test | 0 | 0 | 0 | 1 | 1 | 0 |  |
| `src/tests/nonce_preflight.rs` | test | 1 | 0 | 1 | 2 | 2 | 0 |  |
| `src/tests/v1.rs` | test | 0 | 0 | 0 | 1 | 1 | 0 |  |

Read by hand [R]: `src/edge.rs:287` sets `task_namespace` to `Keypair::generate().public_key().to_hex()`; the comment at `:284-286` says the value is a random identifier and "not a trust root". `src/edge.rs:109-135` (`test_registry_from_unverified_manifests`) is a `#[cfg(test)]` function that signs manifests with `chio_manifest::sign_manifest` and fixed seeds.

### `crates/protocol/chio-acp-edge`

Counts: 3 production rows, 133 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/edge.rs:272` | `dpop_proof_matches_kernel_permission_preview` | verify | verify_dpop_for_permission_preview |  |
| `src/edge.rs:320` | `evaluate_permission_with_kernel` | verify | verify_integrity_embedded_key |  |
| `src/edge.rs:336` | `evaluate_permission_with_kernel` | key-encoding | subject.to_hex |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/fuzz.rs` | fuzz/kani | 1 | 0 | 4 | 0 | 1 | 0 |  |
| `src/tests/all.rs` | test | 6 | 0 | 3 | 48 | 45 | 1 | `chio.manifest.v0`, `chio.manifest.v2`, `chio.threshold-approval-proposal.v1` |
| `src/tests/nonce_preflight.rs` | test | 1 | 0 | 1 | 4 | 3 | 0 |  |
| `src/tests/permissions.rs` | test | 1 | 1 | 0 | 9 | 7 | 0 |  |

Read by hand [R]: `src/edge.rs:272` calls the kernel's `verify_dpop_for_permission_preview`; `:320` checks `execution.capability.verify_integrity_embedded_key()`; `:336` compares `capability.subject.to_hex()` with `agent_id`. `src/fuzz.rs` is behind `#[cfg(feature = "fuzz")]` (`src/lib.rs:63-64`).

### `crates/protocol/chio-acp-proxy`

Counts: 28 production rows, 165 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/attestation.rs:29` | `sign_acp_receipt` | sign | sign_acp_receipt |  |
| `src/compliance.rs:339` |  | schema | _SCHEMA: &str =,"chio.compliance.certificate.v1" | `chio.compliance.certificate.v1` |
| `src/compliance.rs:359` | `receipt_session_id` | schema | "chio.session.protocol-refusal.v1" | `chio.session.protocol-refusal.v1` |
| `src/compliance.rs:385` | `validate_compliance_receipt` | verify | verify_integrity_embedded_key |  |
| `src/compliance.rs:404` | `validate_compliance_receipt` | key-encoding | _key.to_hex |  |
| `src/compliance.rs:512` | `generate_compliance_certificate_with_coverage` | sign | sign_wrapped | `chio.compliance.certificate.v1` |
| `src/compliance.rs:521` | `generate_compliance_certificate_with_coverage` | verify | verify_compliance_certificate_at_time |  |
| `src/compliance.rs:536` | `verify_compliance_certificate` | verify | verify_compliance_certificate |  |
| `src/compliance.rs:542` | `verify_compliance_certificate` | verify | verify_compliance_certificate_with_clock |  |
| `src/compliance.rs:546` | `verify_compliance_certificate_with_clock` | verify | verify_compliance_certificate_with_clock |  |
| `src/compliance.rs:554` | `verify_compliance_certificate_with_clock` | verify | verify_compliance_certificate_at_time |  |
| `src/compliance.rs:567` | `verify_compliance_certificate_at_time` | verify | verify_compliance_certificate_at_time |  |
| `src/compliance.rs:599` | `verify_compliance_certificate_at_time` | verify | verify_wrapped,verify_wrapped_bytes | `chio.compliance.certificate.v1` |
| `src/compliance.rs:608` | `verify_compliance_certificate_at_time` | key-encoding | _key.to_hex |  |
| `src/compliance/bundle.rs:146` | `profile_digest` | schema | "chio.acp.compliance-profile.v1" | `chio.acp.compliance-profile.v1` |
| `src/interceptor.rs:621` | `intercept_session_update` | sign | sign_receipt |  |
| `src/interceptor.rs:641` | `intercept_session_update` | sign | sign_receipt |  |
| `src/interceptor.rs:791` | `sign_receipt` | sign | sign_receipt |  |
| `src/interceptor.rs:804` | `sign_receipt` | sign | sign_acp_receipt |  |
| `src/kernel_checker.rs:358` | `check_access` | key-encoding | subject.to_hex |  |
| `src/kernel_signer.rs:106` | `verify_live_authorization_receipt` | verify | verify_live_authorization_receipt |  |
| `src/kernel_signer.rs:214` | `verify_live_authorization_receipt` | verify | verify_integrity_embedded_key |  |
| `src/kernel_signer.rs:436` | `sign_acp_receipt` | sign | sign_acp_receipt |  |
| `src/kernel_signer.rs:449` | `sign_acp_receipt` | verify | verify_live_authorization_receipt |  |
| `src/kernel_signer.rs:552` | `sign_acp_receipt` | sign | sign |  |
| `src/telemetry.rs:176` | `verify` | verify | verify_integrity_embedded_key |  |
| `src/telemetry.rs:179` | `verify` | key-encoding | _key.to_hex |  |
| `src/telemetry.rs:211` | `receipt_to_span` | verify | verify |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/compliance/bundle_tests.rs` | test | 12 | 24 | 6 | 0 | 7 | 2 | `chio.compliance.certificate.v1`, `chio.session.protocol-refusal.v1` |
| `src/input_document_tests.rs` | test | 2 | 2 | 4 | 0 | 0 | 0 |  |
| `src/tests/attestation_clock.rs` | test | 3 | 0 | 0 | 2 | 1 | 0 |  |
| `src/tests/attestation_compliance.rs` | test | 2 | 6 | 1 | 7 | 8 | 0 | `chio.compliance.certificate.v1` |
| `src/tests/attestation_denials.rs` | test | 0 | 0 | 0 | 12 | 0 | 0 |  |
| `src/tests/attestation_signer.rs` | test | 29 | 3 | 0 | 21 | 0 | 0 |  |
| `src/tests/attestation_support.rs` | test | 8 | 0 | 1 | 0 | 1 | 0 |  |
| `src/tests/attestation_telemetry_transport.rs` | test | 0 | 0 | 0 | 2 | 0 | 0 |  |

Read by hand [R]:
- `src/compliance.rs:339` `COMPLIANCE_CERTIFICATE_SCHEMA = "chio.compliance.certificate.v1"`; signed at `:512` with `keypair.sign_wrapped` (the `keypair: &Keypair` parameter of `generate_compliance_certificate*`, `:451, 471`); verified at `:599` with `chio_core::crypto::verify_wrapped_bytes`; the signer is checked against a trusted set of hex keys at `:608` (`cert.signer_key.to_hex()`).
- `src/kernel_signer.rs:45, 71`: the kernel signer holds a `Keypair` passed by its caller; `:552` signs `ChioReceipt::sign(body, &self.keypair)` (`chio.receipt.v1`).
- `src/telemetry.rs:176-179`: receipt `verify_integrity_embedded_key`, then the kernel key is looked up in a trusted set by `to_hex()`.

### `crates/protocol/chio-anthropic-tools-adapter`

Counts: 0 production rows, 7 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/lib.rs` | test (inline mod) | 1 | 0 | 1 | 0 | 2 | 0 |  |
| `tests/support/mod.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |

### `crates/protocol/chio-bedrock-converse-adapter`

Counts: 1 production rows, 16 test, fuzz or Kani rows, 16 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/iam_principals.rs:214` | `load_signed_from_path` | verify | verify_bundle |  |

Sigstore, Rekor or cosign references in production code (lines naming them, grouped by file):

| file | lines | count | functions |
|---|---|---|---|
| `src/iam_principals.rs` | 7-306 | 7 | `principal`, `load_signed_from_path`, `sigstore_bundle_path` |
| `src/lib.rs` | 21-260 | 9 | `new_with_signed_iam_principals_config`, `new_with_signed_iam_principals_config_and_registry`, `new_with_signed_iam_principals_config_from_sts`, `new_with_signed_iam_principals_config_from_sts_and_registry` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/lib.rs` | test (inline mod) | 1 | 0 | 1 | 0 | 2 | 0 |  |
| `tests/error_taxonomy_doctest.rs` | test | 1 | 0 | 1 | 0 | 2 | 0 |  |
| `tests/principal.rs` | test | 0 | 4 | 0 | 0 | 0 | 0 |  |
| `tests/streaming.rs` | test | 1 | 0 | 1 | 0 | 2 | 0 |  |

Read by hand [R]: `src/iam_principals.rs:196-227` `load_signed_from_path(path, verifier: &dyn AttestVerifier, expected_identity: &ExpectedIdentity)` reads `<file>.sigstore-bundle.json` (`:15`, `:306-311`) and calls `verifier.verify_bundle` (`:214`) before parsing the TOML. The four `new_with_signed_iam_principals_config*` constructors in `src/lib.rs` pass the verifier through. This is the Sigstore path, so card a8s part A is not merged at `2949907fc5`. "SigV4" in the description is AWS request signing inside the AWS SDK; no SigV4 code is in this crate.

### `crates/protocol/chio-cohere-tools-adapter`

Counts: 0 production rows, 12 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `benches/verdict_latency.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |
| `tests/error_taxonomy_doctest.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |
| `tests/live_transport.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |
| `tests/registry_security.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |

### `crates/protocol/chio-cross-protocol`

Counts: 2 production rows, 43 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/capability_bridge.rs:10` |  | schema | _SCHEMA: &str =,"chio.cross-protocol-cap.v1" | `chio.cross-protocol-cap.v1` |
| `src/orchestrator.rs:216` | `execute` | sign | sign_planned_deny_response_with_manifest_security |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/tests.rs` | test | 3 | 0 | 2 | 21 | 17 | 0 |  |

Read by hand [R]: `src/orchestrator.rs:216` calls the kernel's `sign_planned_deny_response_with_manifest_security`; the key is the kernel's.

### `crates/protocol/chio-edge-metrics`

Counts: 0 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

None found. Patterns as in the method note; the crate has no line matching any of them outside comments.

### `crates/protocol/chio-gemini-tools-adapter`

Counts: 0 production rows, 8 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/adapter.rs` | test (inline mod) | 1 | 0 | 1 | 0 | 2 | 0 |  |
| `tests/error_taxonomy_doctest.rs` | test | 1 | 0 | 1 | 0 | 2 | 0 |  |

### `crates/protocol/chio-groq-tools-adapter`

Counts: 0 production rows, 6 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/error_taxonomy_doctest.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |
| `tests/registry_security.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |

### `crates/protocol/chio-mcp-adapter`

Counts: 0 production rows, 8 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/tests.rs` | test | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `tests/integration_smoke.rs` | test | 0 | 0 | 0 | 4 | 3 | 0 |  |

### `crates/protocol/chio-mcp-edge`

Counts: 4 production rows, 123 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/runtime.rs:108` |  | schema | _SCHEMA: &str =,"chio.error-registry.v1" | `chio.error-registry.v1` |
| `src/runtime/protocol/tool_results.rs:114` | `kernel_response_to_tool_result` | schema | "chio.mcp.execution-evidence.v1" | `chio.mcp.execution-evidence.v1` |
| `src/runtime/requests.rs:26` | `handle_request` | schema | "chio.mcp.execution-context.v1" | `chio.mcp.execution-context.v1` |
| `src/runtime/requests.rs:237` | `advertised_capabilities` | schema | "chio.mcp.execution-evidence.v1" | `chio.mcp.execution-evidence.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/fuzz.rs` | fuzz/kani | 0 | 0 | 2 | 0 | 1 | 0 |  |
| `src/ingress.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `src/runtime/discovery.rs` | test (inline mod) | 0 | 0 | 1 | 0 | 1 | 0 |  |
| `src/runtime/execution_nonce_tests.rs` | test | 0 | 0 | 1 | 3 | 3 | 0 |  |
| `src/runtime/nested_flow_tests.rs` | test | 0 | 1 | 0 | 2 | 2 | 0 |  |
| `src/runtime/protocol/tests.rs` | test | 2 | 0 | 0 | 4 | 0 | 0 | `chio.threshold-approval-proposal.v1` |
| `src/runtime/runtime_tests.rs` | test | 0 | 0 | 4 | 26 | 25 | 1 | `chio.manifest.v0`, `chio.manifest.v2` |
| `src/runtime/runtime_tests/authorization.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `src/runtime/runtime_tests/execution_evidence.rs` | test | 0 | 5 | 0 | 4 | 3 | 2 | `chio.mcp.execution-context.v1`, `chio.mcp.execution-evidence.v1` |
| `src/runtime/runtime_tests/governed_denial_projection.rs` | test | 0 | 1 | 0 | 1 | 1 | 0 |  |
| `src/runtime/runtime_tests/kernel_denial_codes.rs` | test | 0 | 0 | 0 | 5 | 2 | 0 |  |
| `src/runtime/runtime_tests/normalize.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/runtime/runtime_tests/protocol_boundaries.rs` | test | 0 | 0 | 0 | 2 | 1 | 0 |  |
| `src/runtime/runtime_tests/roots_refresh_invalidation.rs` | test | 0 | 0 | 0 | 1 | 1 | 0 |  |
| `src/runtime/runtime_tests/stateless_revision.rs` | test | 0 | 1 | 0 | 0 | 0 | 1 | `chio.mcp.execution-evidence.v1` |
| `src/runtime/runtime_tests/subscription_observer.rs` | test | 0 | 0 | 0 | 1 | 1 | 0 |  |
| `src/runtime/runtime_tests/swarm_required.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/runtime/source_receipt_tests.rs` | test | 1 | 0 | 1 | 2 | 2 | 0 |  |
| `tests/integration_smoke.rs` | test | 0 | 0 | 0 | 3 | 2 | 0 |  |

### `crates/protocol/chio-mistral-tools-adapter`

Counts: 0 production rows, 9 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/error_taxonomy_doctest.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |
| `tests/live_transport.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |
| `tests/registry_security.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |

### `crates/protocol/chio-ollama-tools-adapter`

Counts: 0 production rows, 8 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/tests.rs` | test | 1 | 0 | 1 | 0 | 2 | 0 |  |
| `tests/error_taxonomy_doctest.rs` | test | 1 | 0 | 1 | 0 | 2 | 0 |  |

### `crates/protocol/chio-openai-adapter`

Counts: 0 production rows, 34 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/tests.rs` | test | 2 | 0 | 1 | 22 | 4 | 0 |  |
| `tests/adapter_lift.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |
| `tests/streaming/final_callset.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |

### `crates/protocol/chio-openapi-mcp-bridge`

Counts: 0 production rows, 12 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/fuzz.rs` | fuzz/kani | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `src/tests.rs` | test | 1 | 0 | 5 | 2 | 3 | 0 |  |

### `crates/protocol/chio-openapi`

Counts: 0 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

None found. Patterns as in the method note; the crate has no line matching any of them outside comments.

### `crates/protocol/chio-provider-conformance`

Counts: 11 production rows, 11 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/bin/record/cli.rs:69` | `run` | key-load | load_seed |  |
| `src/bin/record/cli.rs:115` | `load_seed` | key-load | load_seed |  |
| `src/capture.rs:9` |  | schema | _SCHEMA: &str = | `chio-provider-conformance.capture.v1` |
| `src/replay.rs:169` | `conformance_registry` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/replay.rs:204` | `conformance_registry` | key-encoding | public_key().to_hex |  |
| `src/replay.rs:206` | `conformance_registry` | sign | sign_manifest |  |
| `src/replay.rs:225` | `conformance_registry` | key-encoding | public_key().to_hex |  |
| `src/replay/anthropic.rs:108` | `anthropic_adapter` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/replay/anthropic.rs:113` | `anthropic_adapter` | key-encoding | public_key().to_hex |  |
| `src/replay/anthropic.rs:117` | `anthropic_adapter` | sign | sign_manifest |  |
| `src/replay/anthropic.rs:192` | `anthropic_server_tool_manifest` | key-load | Keypair,from_seed,Keypair::from_ |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/producer_numbers.rs` | test | 1 | 0 | 9 | 0 | 1 | 0 |  |

Read by hand [R]: `src/bin/record/cli.rs:69, 115` `load_seed` loads a scenario seed (`ScenarioSeed`), not a key. `src/replay.rs:169-225` and `src/replay/anthropic.rs:108-192` build manifest signers from fixed seeds (`Keypair::from_seed(&[seed_byte; 32])`, `[31u8; 32]`) and sign tool manifests with `chio_manifest::sign_manifest` inside the replay library.

### `crates/protocol/chio-tower`

Counts: 7 production rows, 52 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/evaluator.rs:169` | `evaluate` | sign | sign_decision_receipt |  |
| `src/evaluator.rs:225` | `sign_decision_receipt` | sign | sign_decision_receipt |  |
| `src/evaluator.rs:230` | `sign_decision_receipt` | sign | sign_decision_receipt |  |
| `src/evaluator.rs:249` | `sign_transport_deny_receipt` | sign | sign_transport_deny_receipt |  |
| `src/evaluator.rs:254` | `sign_transport_deny_receipt` | sign | sign_transport_deny_receipt |  |
| `src/service.rs:187` | `call` | sign | sign_decision_receipt |  |
| `src/service.rs:281` | `build_payload_too_large_response` | sign | sign_transport_deny_receipt |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/evaluator.rs` | test (inline mod) | 1 | 3 | 0 | 16 | 0 | 0 |  |
| `src/kernel_service.rs` | test (inline mod) | 0 | 2 | 0 | 2 | 1 | 0 |  |
| `src/layer.rs` | test (inline mod) | 0 | 0 | 0 | 1 | 0 | 0 |  |
| `src/service.rs` | test (inline mod) | 1 | 2 | 0 | 4 | 0 | 0 |  |
| `tests/axum_integration.rs` | test | 1 | 0 | 0 | 5 | 0 | 0 |  |
| `tests/load_shed_overloaded.rs` | test | 1 | 0 | 0 | 2 | 1 | 0 |  |
| `tests/per_tenant_concurrency_limit.rs` | test | 1 | 0 | 0 | 2 | 1 | 0 |  |
| `tests/tonic_integration.rs` | test | 1 | 0 | 0 | 4 | 0 | 0 |  |

Read by hand [R]: the tower layer holds an `HttpAuthority` (`src/evaluator.rs:65`) built from a caller-supplied `Keypair` (`ChioEvaluator::new(keypair, policy_hash)`, `:89-90`). Its sign rows call `HttpAuthority::sign_decision_receipt` and `sign_transport_deny_receipt` in `chio-http-core`; the key material is never touched in this crate. `src/identity.rs:23, 43, 68` hash bearer tokens, API keys and cookies with `sha256_hex` to build caller subjects; these are not key ids and are left out of the table.

## 2b. Sites in `crates/protocol/` crates owned by other cards

Recorded for the owner cards; not part of `w4-protocol`.

### `crates/protocol/chio-ag-ui-proxy`

Counts: 10 production rows, 64 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/proxy/core.rs:200` | `decide_capability_bound_event` | key-encoding | issuer.to_hex |  |
| `src/proxy/core.rs:207` | `decide_capability_bound_event` | verify | verify_capability_full_with_root |  |
| `src/proxy/core.rs:322` | `build_receipt` | sign | sign |  |
| `src/receipt.rs:18` |  | schema | _SCHEMA: &str =,"chio.ag-ui-receipt.v1" | `chio.ag-ui-receipt.v1` |
| `src/receipt.rs:95` | `sign` | sign | sign_wrapped | `chio.ag-ui-receipt.v1` |
| `src/receipt.rs:122` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key |  |
| `src/receipt.rs:139` | `verify_integrity_embedded_key` | verify | verify_wrapped | `chio.ag-ui-receipt.v1` |
| `src/receipt.rs:152` | `verify_with_trusted_kernel_keys` | verify | verify_with_trusted_kernel_keys |  |
| `src/receipt.rs:156` | `verify_with_trusted_kernel_keys` | verify | verify_integrity_embedded_key |  |
| `src/receipt.rs:159` | `verify_with_trusted_kernel_keys` | key-encoding | _key.to_hex |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/proxy.rs` | test (inline mod) | 12 | 1 | 0 | 42 | 0 | 0 |  |
| `src/receipt.rs` | test (inline mod) | 3 | 5 | 0 | 2 | 0 | 0 |  |

Read by hand [R]: `src/receipt.rs:18` `AG_UI_RECEIPT_SCHEMA = "chio.ag-ui-receipt.v1"`; sign `:95` (`sign_wrapped`), verify `:139` (`verify_wrapped`), trusted-key check `:152-159` by `to_hex()`; signer `src/proxy/core.rs:322` `AgUiReceipt::sign(body, &self.signing_key)`. Role table: DELETE (D1), the crate has no binary and no dependent.

### `crates/protocol/chio-tool-call-fabric`

Counts: 5 production rows, 11 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/provenance.rs:26` |  | schema | _SCHEMA: &str =,"chio.provenance-stamp.v1" | `chio.provenance-stamp.v1` |
| `src/provenance.rs:88` | `sign_provenance` | sign | sign_provenance |  |
| `src/provenance.rs:93` | `sign_provenance` | sign | sign_wrapped | `chio.provenance-stamp.v1` |
| `src/provenance.rs:113` | `verify_signed_provenance` | verify | verify_signed_provenance |  |
| `src/provenance.rs:120` | `verify_signed_provenance` | verify | verify_wrapped,verify_wrapped_bytes | `chio.provenance-stamp.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/provenance.rs` | test (inline mod) | 6 | 6 | 0 | 0 | 0 | 0 |  |

Read by hand [R]: `src/provenance.rs:26` `PROVENANCE_STAMP_SCHEMA = "chio.provenance-stamp.v1"`; `sign_provenance` `:88-93` (`backend.sign_wrapped`), `verify_signed_provenance` `:113-124` (`verify_wrapped_bytes`). Role table: DELETE (D1), no caller outside its own tests. `src/bedrock_iam.rs` does not exist at `2949907fc5` (a8s not merged).

### `crates/protocol/chio-egress-contract`

Counts: 2 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/allowance.rs:19` |  | schema | _SCHEMA: &str = | `PRIVATE_NETWORK_ALLOWANCE_DIGEST_SCHEMA,chio.egress.private-network-allowance.v1` |
| `src/allowance.rs:20` |  | schema | "chio.egress.private-network-allowance.v1" | `chio.egress.private-network-allowance.v1` |

The two rows are a digest schema tag (`chio.egress.private-network-allowance.v1`, `src/allowance.rs:19-20`); no signature, key-load or key-gen site.

### `crates/protocol/chio-envoy-ext-authz`

Counts: 0 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

None found. Patterns as in the method note; the crate has no line matching any of them outside comments.

Read by hand [R]: `src/translate.rs:289` hashes the bearer token with SHA-256 for a subject; `:347-349, :401-402` hash the request body. No signature, key or schema site.

### `crates/protocol/chio-http-serve`

Counts: 0 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

None found. Patterns as in the method note; the crate has no line matching any of them outside comments.

Read by hand [R]: TLS only. `src/transport.rs:79-80` builds a `rustls::ServerConfig` with the `aws_lc_rs` provider; `src/private_pem.rs:3` loads a `PrivateKeyDer` (TLS server key). No Chio signature site. TLS is the A7 track, not the signature cutover.

### `crates/protocol/chio-provider-adapter-core`

Counts: 0 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

None found. Patterns as in the method note; the crate has no line matching any of them outside comments.

### `crates/protocol/chio-hosted-mcp`

Counts: 2 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:5` |  | key-load | from_seed |  |
| `src/lib.rs:7` |  | key-load | load_or_create_authority_key |  |

Read by hand [R]: `src/lib.rs:5, 7` re-export `authority_public_key_from_seed_file` and `load_or_create_authority_keypair` from `chio-control-plane`. `cutover-wave-items.md` lines 250-252 (card w8k) replace `load_or_create_authority_keypair` with an explicit `chio key generate`.

## 3. `cutover-wave-items.md` entries naming these crates

- Line 60, under "**Sigstore leaves Chio: four conversions and the deletion**" (line 58): "**(b) Bedrock IAM principals file (CR-5)** (wave 4, protocol adapters). Schema id `chio.bedrock.iam-principals.v1`, role `OperatorConfig`." The wave rows: the load step calls `ensure_schema_role(.., AuthorityRole::OperatorConfig)` and `verify_wrapped`; `TrustedIamPrincipalsKeys` holds `KeyId` values; the command signs through an `OperatorConfig` `RoleSigner`; trusted set `trusted_iam_principals_keys`, flag `--trusted-bedrock-iam-principals-key`; identifiers `bedrock_iam_principals_trusted_signers_unconfigured`, `bedrock_iam_principals_signer_untrusted`; required tests a8s section 7 plus "a file signed under another role is refused".
- Line 63, "**(e) The deletion**": `chio-attest-verify`'s Sigstore code goes last, after (a) to (d); acceptance includes "a `git grep` for `sigstore|cosign|rekor|fulcio` (case-insensitive) under `crates` returns nothing". `chio-bedrock-converse-adapter` is one of the crates that grep covers.
- Line 7, "**Presentation envelope gains `keys`** (wave 3, with `chio-http-core`)": names `chio-http-core`, which `chio-tower` depends on; it does not name `chio-tower`.
- Line 198, "**Hedged signing breaks identity hashes that include a signature**": "Rule for every wave: an identity, digest, id or dedup key is computed over the signed body, never over signature." Applies to this card as to every wave; no site here was checked against it.
- No entry names `chio-a2a-*`, `chio-acp-*`, `chio-mcp-edge`, `chio-mcp-adapter`, `chio-openapi*`, `chio-cross-protocol`, `chio-edge-metrics`, the provider adapters or `chio-tower` (search of the file for `protocol`, `adapter`, `edge`, `acp`, `a2a`, `tower`, `openapi`, `cross-protocol`, `provider`).

## 4. Role-table ids

From `role-table-ruled.md` (RT) and the w1b role rows it builds on (`w1b-keyset-roles-seal.md` section 3.4 and section 11; spec `CHIO-PQ-1.md` section 9):

| id | role | sign site in these crates | verify site in these crates | source |
|---|---|---|---|---|
| `chio.compliance.certificate.v1` | `Receipt` | `chio-acp-proxy/src/compliance.rs:512` | `chio-acp-proxy/src/compliance.rs:599` | w1b line 136; spec 9.1 (line 553); verifier requires the kernel key that signed the session receipts (`compliance.rs:599-610`) |
| `chio.receipt.v1` | `Receipt` | `chio-acp-proxy/src/kernel_signer.rs:552` | `chio-acp-proxy/src/compliance.rs:385`, `kernel_signer.rs:214`, `telemetry.rs:176` | w1b line 136 |
| `chio.http-receipt.v1` | `Receipt` | built here, signed in `chio-http-core`: `chio-tower/src/evaluator.rs:169, 225-230, 249-254`; `src/service.rs:187, 281` | none in `chio-tower` | RT line 109 (`built by chio-tower/src/evaluator.rs:91`) |
| `chio.bedrock.iam-principals.v1` | `OperatorConfig` | none (signed by `chio runtime bedrock-iam-principals sign` in `chio-cli`, after a8s) | `chio-bedrock-converse-adapter/src/iam_principals.rs:214` on main is the Sigstore check, not this id | w1b section 11 line 335; spec 9.26 (line 1065); not registered at `2949907fc5` |
| capability token (`CHIO_CAPABILITY_SCHEMA`) | `Capability` | none | `chio-acp-edge/src/edge.rs:320` | w1b line 138 |
| tool manifest (`chio.manifest.v1`) | `Manifest` | `chio-provider-conformance/src/replay.rs:206`, `src/replay/anthropic.rs:117` (fixed-seed signers in the replay library) | none | w1b line 151; the id `chio_manifest::sign_manifest` signs under was not read |

Deleted ids (spec section 9.34; the brief's "9.36" is 9.34 in `CHIO-PQ-1.md` on `project/pq-spec` `6f8bab23b3`) whose code lives in `crates/protocol/` outside `chio-mcp-remote`:
- delete: `chio.ag-ui-receipt.v1` (`crates/protocol/chio-ag-ui-proxy/src/proxy/core.rs:322` signer, `src/receipt.rs:95` sign, `:139` and `:152` verify). Owner card by the map: `w3-sweep`, not `w4-protocol`. RT line 34; spec line 1334.
- delete: `chio.provenance-stamp.v1` (`crates/protocol/chio-tool-call-fabric/src/provenance.rs:93` sign, `:120` verify). Owner card by the map: `w3-sweep`. RT line 171; spec line 1346.
- No deleted id has code in a `w4-protocol` crate.

Schema strings found in `w4-protocol` crates that are not in `role-table-registry-dump.txt` (not registered signed-artifact ids): `chio.a2a-task-registry.v1` (`chio-a2a-adapter/src/lib.rs:50`), `chio.acp.compliance-profile.v1` (`chio-acp-proxy/src/compliance/bundle.rs:146`), `chio.session.protocol-refusal.v1` (`chio-acp-proxy/src/compliance.rs:359`), `chio.cross-protocol-cap.v1` (`chio-cross-protocol/src/capability_bridge.rs:10`), `chio.error-registry.v1` (`chio-mcp-edge/src/runtime.rs:108`), `chio.mcp.execution-context.v1` and `chio.mcp.execution-evidence.v1` (`chio-mcp-edge/src/runtime/requests.rs:26, 237`, `runtime/protocol/tool_results.rs:114`), `chio-provider-conformance.capture.v1` (`chio-provider-conformance/src/capture.rs:9`).

## 5. Doc references

Lines of `deleted-id-doc-references.md` for the two deleted ids above (code in `w3-sweep` crates; listed here because they are protocol features):

- `deleted-id-doc-references.md:277`: `spec/CHIO-PQ-1.md:1355:chio.ag-ui-receipt.v1`
- `deleted-id-doc-references.md:465`: `spec/schemas/chio-wire/v1/README.md:73:chio.ag-ui-receipt.v1`
- `deleted-id-doc-references.md:755`: `spec/schemas/registry.json:2321:chio.ag-ui-receipt.v1`
- `deleted-id-doc-references.md:1058`: `spec/schemas/signed-artifact-schemas.json:33:chio.ag-ui-receipt.v1`
- `deleted-id-doc-references.md:1191`: `spec/wire-schemas.lock:208:chio.ag-ui-receipt.v1`
- `deleted-id-doc-references.md:289`: `spec/CHIO-PQ-1.md:1367:chio.provenance-stamp.v1`
- `deleted-id-doc-references.md:532`: `spec/schemas/chio-wire/v1/README.md:329:chio.provenance-stamp.v1`
- `deleted-id-doc-references.md:822`: `spec/schemas/registry.json:3988:chio.provenance-stamp.v1`
- `deleted-id-doc-references.md:1150`: `spec/schemas/signed-artifact-schemas.json:3280:chio.provenance-stamp.v1`
- `deleted-id-doc-references.md:1289`: `spec/wire-schemas.lock:4543:chio.provenance-stamp.v1`

No line in that file names an id whose code is in a `w4-protocol` crate.

## 6. Facts the skeleton could not settle

- `cutover-wave-items.md` line 60 says card a8s "is released on `main`", but at `2949907fc5` `chio-bedrock-converse-adapter/src/iam_principals.rs:196-227` still verifies a Sigstore bundle and `chio-tool-call-fabric/src/bedrock_iam.rs` does not exist. Which `main` commit carries a8s was not checked.
- The Sigstore deletion acceptance (`cutover-wave-items.md` line 63) needs `chio-bedrock-converse-adapter` to drop its `chio-attest-verify` dependency; whether any other `w4-protocol` crate reaches `chio-attest-verify` through a dependency was not checked.
- The role of the DPoP proof checked at `chio-acp-edge/src/edge.rs:272` (through the kernel's `verify_dpop_for_permission_preview`) is not in `role-table-ruled.md`; not read.
- Which schema id `chio_manifest::sign_manifest` signs under (used at `chio-provider-conformance/src/replay.rs:206`) was not read.
- `chio-a2a-edge/src/edge.rs:287` and `chio-acp-proxy` (`compliance.rs:404, 608`; `telemetry.rs:179`) call `PublicKey::to_hex`, which w1a deletes (`cutover-wave-items.md` lines 169-176 list only `chio-pheromone` and `chio-fiscal`). Whether these callers were counted elsewhere was not checked.
- The provider adapters (anthropic, cohere, gemini, groq, mistral, ollama, openai) have no production sites; their test files hold key and manifest-signing sites (section 2 counts). Whether they sign anything at run time through `chio-tool-call-fabric` or the kernel was not traced.
- `chio-tower` sign rows depend on `chio-http-core` (owner `w4-platform`); the map puts both in wave 4 at levels 15 and 14. The order of the two cards inside wave 4 is not stated in the map.
- The `chio-acp-edge` and `chio-mcp-edge` test targets need `chio-store-sqlite` (`w5-store-sqlite`): map dev-dependency back edges, rule 4.
