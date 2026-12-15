# skel-w1-sweep: wave 1 sweep card (33 crates, 25 map hits)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Read with `git grep`, `git show` and `git ls-tree` on `origin/main`, one crate folder at a time. Nothing was built, run or checked out. Paths are relative to the repo root.

## 1. Crates

`crate-migration-order.md` line 18: card `w1-sweep`, wave 1, 33 crates, 25 hits, size S, status "to write". The crates are at lines 57-78, 80-83 and 85-91 of that file. Rule 5 of the map: the sweep owns every crate of the wave whose family has under 60 hits, including crates with no hits; they must still build and pass tests on the stack.

| Crate | Path | Level | Hits (map) | Purpose (Cargo.toml `description`, or the `lib.rs` doc where none) | Owning card / written cards that touch it |
|---|---|---|---|---|---|
| `chio-adversarial-suite` | `crates/core/chio-adversarial-suite` | 0 | 21 | "Curated Chio adversarial trust-boundary corpus and case schema" | w1-sweep. Card a4b adds a label test over `cases/**` and must not change any case file (a4b lines 23, 59-61). Card a8x adjusts three test vectors in `src/lib.rs` (a8x line 97). Card a4 lists the corpus in `UNOWNED_SETS` (a4 line 22). Not covered by those cards: the Sigstore attack class (section 3). |
| `chio-bedrock-control-plane` | `integrations/aws-bedrock/control-plane` | 0 | 0 | "AWS Marketplace entitlement and metering contract helpers for Chio Bedrock listing" | w1-sweep |
| `chio-bounded` | `crates/core/chio-bounded` | 0 | 0 | "Reusable bounded in-memory collections (ring, capacity-and-TTL map) with a live size gauge, for Chio serving processes" | w1-sweep |
| `chio-data-guards-redactors-default` | `crates/guards/chio-data-guards/redactors/default` | 0 | 0 | "Default redactor for chio:guards/redact@0.1.0: secrets, basic PII, and bearer-token stripping." | w1-sweep |
| `chio-envoy-ext-authz` | `crates/protocol/chio-envoy-ext-authz` | 0 | 0 | "Envoy ext_authz gRPC adapter that bridges external authorization checks to the Chio kernel" | w1-sweep. Card a8a-5 owns `src/translate.rs` and `src/error.rs` for the `x-chio-capability-token` header (a8a-5 lines 15-59). a8a-2 and a8i-1a state they do not edit it. |
| `chio-errors` | `crates/core/chio-errors` | 0 | 0 | "Typed Chio error codes and diagnostics" | w1-sweep. Card w5v names it only as part of the offline verifier allowlist (w5v lines 243, 342). |
| `chio-file-custody` | `crates/core/chio-file-custody` | 0 | 0 | "Audited descriptor ACL inspection for Chio file custody" | w1-sweep (a8n and w2a name it only as a dependency) |
| `chio-finding-market-migrations` | `crates/platform/chio-finding-market-migrations` | 0 | 0 | "Embedded SQLx migration ledger for the hosted cognition market" | w1-sweep. a7g: its `sqlx` lines do not change (a7g line 35). |
| `chio-fixed` | `crates/core/chio-fixed` | 0 | 0 | "Float-free Q16.16 checked fixed-point arithmetic for Chio decision models" | w1-sweep (carries 3 Kani harnesses, w0 line 197) |
| `chio-guard-sdk` | `crates/sdk/chio-guard-sdk` | 0 | 0 | "Guest-side SDK for writing Chio WASM guards" | w1-sweep |
| `chio-guard-sdk-macros` | `crates/sdk/chio-guard-sdk-macros` | 0 | 0 | "Proc macro for Chio WASM guard SDK" | w1-sweep |
| `chio-http-serve` | `crates/protocol/chio-http-serve` | 0 | 0 | "Graceful shutdown, connection drain, and server-hygiene helpers shared by every Chio HTTP service" | w1-sweep. Cards a7c (TLS builder through `chio-tls`, a7c lines 11, 19) and a8i-1b (client CA and peer certificate, a8i-1b line 19) own its TLS changes in Phase A. |
| `chio-metrics-spec` | `crates/observability/chio-metrics-spec` | 0 | 0 | "Authoritative metric-name registry for Chio SRE surfaces" | w1-sweep. Card w4i edits iroh lane metrics in the iroh crate and asks whether this registry admits two new outcome values (w4i lines 167, 317). |
| `chio-profile-probe` | `crates/tooling/chio-profile-probe` | 0 | 0 | "Release-profile arithmetic probe: reports whether the build it was compiled by checks integer overflow" | w1-sweep |
| `chio-secure-ipc` | `crates/security/chio-secure-ipc` | 0 | 0 | "Fail-closed local IPC custody primitives for privileged Chio services" | w1-sweep (a7a, a7b, w3s use it as a layout model or dependency) |
| `chio-security-types` | `crates/security/chio-security-types` | 0 | 0 | "Portable active-defense security types for Chio" | w1-sweep. Card f2-control-plane-registry section 3.19 freezes the `EnterpriseMigrationTransitionBody` defined here (f2 lines 557-575). Carries 4 Kani harnesses (w0 line 197). It is a normal dependency of `chio-core-types` (w1a), map line 84. |
| `chio-spec-codegen` | `crates/tooling/chio-spec-codegen` | 0 | 0 | "Schema-to-Rust codegen pipeline for chio-wire (typify backend)" | w1-sweep. a1a runs it to regenerate `docs/security/threat-coverage.md` (a1a lines 286, 384); a3 names it (a3 lines 283, 364). |
| `chio-spec-validate` | `crates/tooling/chio-spec-validate` | 0 | 4 | "JSON Schema validator for Chio protocol scenarios and wire artifacts" | w1-sweep. a1b asks whether `src/lib.rs:587-693` needs an edit (a1b line 154); a3 names it (a3 line 283). |
| `chio-sqlite-file-identity` | `crates/platform/chio-sqlite-file-identity` | 0 | 0 | "Audited SQLite VFS file identity boundary for Chio" | w1-sweep |
| `chio-supervisor` | `crates/core/chio-supervisor` | 0 | 0 | "Task supervision and monotonic health flags for Chio serving processes: restart with capped backoff, never self-heal, fail closed" | w1-sweep |
| `chio-verdict-matrix-driver-lambda` | `crates/tooling/chio-conformance/verdict_matrix/drivers/lambda` | 0 | 0 | "Lambda deployment-shape driver for the Chio verdict matrix" | w1-sweep. a8a-7 runs its tests (a8a-7 lines 281, 394). |
| `chio-wall-core` | `crates/products/chio-wall-core` | 0 | 0 | "Typed Chio-Wall control-path contracts layered on Chio guard and receipt truth" | w1-sweep |
| `chio-workflow-preflight` | `crates/platform/chio-workflow-preflight` | 0 | 0 | "Read-only workflow preflight verifier for Chio" | w1-sweep |
| `healthcare-pilot-capacity` | `bench/healthcare-pilot-capacity` | 0 | 0 | (no description) "Sustained-load capacity harness for the healthcare design-partner pilot." | w1-sweep |
| `ttfrh-bench` | `bench/ttfrh` | 0 | 0 | (no description) "TTFRH bench harness." | w1-sweep |
| `zed-chio` | `integrations/editors/zed-chio` | 0 | 0 | "Zed editor extension for Chio: spawns chio-lsp via Zed's LSP adapter API." | w1-sweep |
| `chio-decision-model` | `crates/core/chio-decision-model` | 1 | 0 | "Sealed feasible-set projection for Chio decision models" | w1-sweep (3 Kani harnesses, w0 line 197) |
| `chio-example-enriched-inspector` | `examples/guards/enriched-inspector` | 1 | 0 | (no description) "Example guard: enriched field inspection + host functions." | w1-sweep |
| `chio-example-tool-gate` | `examples/guards/tool-gate` | 1 | 0 | (no description) "Example guard: tool-name-based allow/deny." | w1-sweep |
| `chio-log-redact` | `crates/observability/chio-log-redact` | 1 | 0 | "Tracing log redaction layer and macro for Chio operator surfaces" | w1-sweep |
| `chio-lsp` | `crates/tooling/chio-lsp` | 1 | 0 | "Chio language server (chio.yaml, manifest, guard DSL diagnostics + completion + hover + go-to-definition)" | w1-sweep |
| `chio-predicate-dag` | `crates/guards/chio-predicate-dag` | 1 | 0 | "Alloc-free three-valued predicate rule DAG evaluator for Chio decision models" | w1-sweep (4 Kani harnesses, w0 line 197) |
| `chio-test-support` | `crates/tooling/chio-test-support` | 1 | 0 | "Shared test-only assertion helpers for the Chio workspace (Result/Option unwrap shims that satisfy the unwrap_used/expect_used lints in tests)" | w1-sweep. Card w1a adds `src/stack.rs` (`on_big_stack`) and the frontier row, and says the crate gains no cryptographic dependency (w1a lines 186, 189, 218). c9 expects a KAT ML-DSA signer here (c9 lines 77, 308); none exists on main. |

Crypto-relevant dependencies on main (from each `Cargo.toml`): `sha2` in chio-adversarial-suite (`:18`), chio-envoy-ext-authz (`:22`), chio-security-types (`:17`, optional, feature `std`) and chio-predicate-dag (`:24`, used only in `tests/reference_model.rs`); `rustls` and `tokio-rustls` in chio-http-serve (`:20-21`); `reqwest` with `rustls` in chio-verdict-matrix-driver-lambda (`:22`). No crate in this card depends on `ed25519-dalek`, `p256`, `p384`, `ring`, `chio-core-types` or `chio-core`.

## 2. Crypto sites on origin/main

Patterns used in every crate: `sign\|verify\|Keypair\|SigningKey\|VerifyingKey\|PublicKey\|ed25519\|p256\|p384\|ecdsa\|ring::\|from_seed\|generate\|load_key\|seed\|schema` (raw hits per crate from 1 to 408), then narrowed with `Keypair|SigningKey|VerifyingKey|PublicKey|Signature\b|ed25519|p256|p384|ecdsa|from_seed|load_key|\.sign\(|sign_[a-z_]*\(|verify_[a-z_]*signature|signer|signing|dalek|seed`, then a deleted-mechanism pass `algorithm|frost|bbs|hybrid|crypto.?floor|pq_required|allow_classical|cosign|sigstore|rekor|ed25519|did:web|did:key|did:jwk|x25519|hpke|ml-dsa|mldsa|pheromone|solana`, then the 156 ids of CHIO-PQ-1 section 9.34. Noise removed: `String::`, `Ordering::` (the `ring::` pattern matches them), `from_utf8`, "signed integer/bounds", "function signature", proptest "Seeds", "seed set", `lineage_seed`, `seed_artifacts`, `next_element_seed`, "design partner", schema-version fields.

No crate in this card calls a signing or verifying API. Every row below is a hash, a stored signature or key string, a deleted id, or a placeholder.

### 2.1 chio-adversarial-suite

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `crates/core/chio-adversarial-suite/src/manifest.rs:37`, `:141-143` (`hash_case`) | hash-for-id | `sha2::Sha256` over the case file bytes, `hex::encode`; stored as `content_sha256` (`:64`, `:114`) in `manifest.json` (70 entries) | none (manifest is unsigned, `ARCHITECTURE.md:53`) |
| `cases/anchor_grafted/anchor-grafted-002.json:18`, `-003.json:20`, `-005.json:20` | placeholder | `"signature": "ed25519:<case id>"` inside `anchor_signature` | none |
| `cases/clock_rewound/clock-rewound-001.json:23`, `-002.json:27`, `-003.json:17`, `-004.json:20` | placeholder | `"signature": "ed25519:<case id>"` | none |
| `cases/future_dated/future-dated-001.json:23`, `-003.json:15`, `-005.json:18` | placeholder | same | none |
| `cases/partial_signature/partial-signature-001.json:18-20`, `-002.json:17-18` | placeholder | `"algorithm": "ed25519"`, `"bytes": "ed25519:..."`; key id `did:chio:authority:home#signing` (`-001.json:19`) | none |
| `cases/partial_signature/partial-signature-003.json:17`, `-004.json:18`, `-005.json:18` | placeholder | `"signature": "ed25519:<case id>"` | none |
| `cases/replayed_nonce/replayed-nonce-001.json:21`, `-003.json:22`, `-004.json:22`, `-005.json:20` | placeholder | same | none |
| `cases/sigstore_bundle_payload_mismatch/*.json` (5 files); class name at `src/lib.rs:32, 205, 248, 364`, `src/bundled.rs:289-315`, `schema/case.schema.json:37`, `cases/README.md:17` | placeholder (Sigstore descriptors) | `certificate_identity`, `certificate_oidc_issuer` (`-001.json:13-14`), `rekor_uuid` (`-002.json:12`), `case_kind` `sigstore_bundle` / `sigstore_rekor_entry` / `sigstore_dsse` | none |

Totals: 21 lines with `ed25519` in 19 case files (classes `anchor_grafted` 3, `clock_rewound` 4, `future_dated` 3, `partial_signature` 5, `replayed_nonce` 4). The crate has no verifier (`ARCHITECTURE.md:11`: "It does not verify signatures"). Its only dependencies are `hex`, `serde`, `serde_json`, `sha2`, `thiserror`.

### 2.2 chio-spec-validate (test code only)

The crate depends only on `serde_json` and `jsonschema`. All rows are JSON shape strings in tests, validated against schemas under `spec/schemas/`.

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `crates/tooling/chio-spec-validate/src/lib.rs:588-669` (`receipt_inclusion_proof_schema_accepts_supported_checkpoint_algorithms`) | placeholder (accepted key and signature text forms) | raw hex, `p256:04..`, `p384:04..`, `hybrid:..:ed25519+mldsa65`, `hybrid:p256:..:p256+mldsa65` as `kernel_key` and `signature` | `chio.transparency.receipt-inclusion-proof.v1` (`:632`), inner `chio.checkpoint_statement.v1`; schema file `chio-transparency/v1/receipt-inclusion-proof.schema.json` (`:590`) |
| `src/lib.rs:671-730` (`..._rejects_mismatched_or_malformed_algorithm_envelopes`) | placeholder | `p256:` with wrong lengths, `hybrid:..:p256+mldsa65` mismatches | `chio.transparency.receipt-inclusion-proof.v1` (`:698`) |
| `src/lib.rs:812`, `:879`, `:892` | placeholder | signer-derived log id shape; `"signature": "b".repeat(128)` | `chio.transparency.receipt-inclusion-proof.v1` (`:879`) |
| `src/lib.rs:535` | placeholder | anchor inclusion proof document | `chio.anchor-inclusion-proof.v1` |
| `tests/scenarios.rs:27-44` (`good_token`) | placeholder | 64-hex `issuer` and `subject`, `"signature": "aa".repeat(64)` ("128 hex chars = Ed25519 signature length", `:42`) | `chio.capability.v1` |
| `tests/ws2_protocol_ladder.rs:153-158` | placeholder | `manifest["signature"] = {signer_key: "00", alg: "ed25519", value: "00"}` | `chio.federation.governance-ladder-manifest.v1` (`:102`) |
| `tests/ws2_protocol_ladder.rs:9-16` | schema list | `SIGNED_SCHEMAS` includes `chio.obligation.status-proof.v1` (`:15`) | `chio.obligation.status-proof.v1` |
| `tests/fiscal.rs:53-60`, `:129-134` | placeholder (tamper) | flips the last character of the fixture `signature` string; schema-level only | `chio-fiscal/v1` fixtures (`:21-22`) |

### 2.3 chio-security-types

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `crates/security/chio-security-types/src/migration.rs:9-12` | schema constant | `ENTERPRISE_MIGRATION_TRANSITION_SIGNATURE_DOMAIN`; `MAX_ENTERPRISE_MIGRATION_SIGNER_BYTES = 8_192`; `MAX_ENTERPRISE_MIGRATION_SIGNATURE_BYTES = 16_384` | `chio.enterprise-migration-transition.v1` |
| `src/migration.rs:155-166`, `:175`, `:186`, `:212-216` | key text (shape check only) | `EnterpriseMigrationTransitionBody.signer_public_key: String`, length check | same |
| `src/migration.rs:222-237` | signature text (shape check only) | `EnterpriseMigrationTransition.signature: String`, length check | same |
| `src/migration.rs:279` | key text | `EnterpriseMigrationState.signer_public_key: String` | same |
| `src/migration.rs:99-101` | hash-for-id | `Sha256::digest` of the posture document | `chio.cage-migration-posture.v1` (`:13`) |
| `src/ports/receipts.rs:29` | sign (port declaration) | `SecurityReceiptSink::sign_and_append(&ReceiptAppendRequest)`; trait, no implementation here | none |
| `src/response_domains.rs:11-17` (re-exported `src/ports.rs:6-8`) | schema constant | `ACTIVE_RESPONSE_AUTHORITY_REQUEST_SCHEMA`, `ACTIVE_RESPONSE_AUTHORITY_RESPONSE_SCHEMA` | `chio.active-response-policy-authority-request.v1`, `chio.active-response-policy-authority-response.v1` (both section 9.34) |
| `src/ports/canonical.rs:31`; `src/ports/containment.rs:126`, `:317`; `src/ports/declassification.rs:340`; `src/ports/findings.rs:74`; `src/ports/suspension.rs:360`; `src/ports/throttle.rs:379` | hash-for-id | `sha2::Sha256` over canonical port records | none visible |

### 2.4 chio-workflow-preflight

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `crates/platform/chio-workflow-preflight/src/types.rs:3`; check at `src/validation.rs:11` | schema constant (unsigned) | `WORKFLOW_PREFLIGHT_PLAN_SCHEMA` | `chio.workflow.preflight-plan.v1` (section 9.34) |
| `src/types.rs:4`; written at `src/lib.rs:47`; test `tests/preflight.rs:36` | schema constant (unsigned) | `WORKFLOW_PREFLIGHT_REPORT_SCHEMA` | `chio.workflow.preflight-report.v1` (section 9.34) |

`ARCHITECTURE.md:13`: the crate performs no signature authentication.

### 2.5 chio-errors (generated text, no crypto)

`crates/core/chio-errors/src/_generated/error_codes.rs` is generated from `spec/errors/registry.yaml` by `cargo run -p chio-spec-codegen -- --errors-only` (`:1-5`). Codes that name a deleted mechanism:

| Site | Kind | Text | Schema id |
|---|---|---|---|
| `src/_generated/error_codes.rs:1151-1157`, listed `:4210` | error code | `CLI_DOCTOR_COSIGN_STALE`, "verify its sigstore signature" | none |
| `src/_generated/error_codes.rs:1699-1703` | error code | `WEIGHTS_BUNDLE_REJECTED`, "Cosign bundle for the model card" | none |
| `src/_generated/error_codes.rs:3004-3010`, listed `:4350` | error code | `TRANSPORT_RESPONSE_AUTHORITY_ALGORITHM`, "signature algorithm differs from its key" | none |

Other codes name signatures generically (for example `:238`, `:355`, `:472`, `:646`, `:3018`, `:3177`, `:3405`, `:3826`, `:3839`).

### 2.6 chio-metrics-spec (names only)

Pheromone metric names: `src/lib.rs:157-179` (constants) and their registry entries at `:209`, `:211`, `:281-331`, `:433-525`; `metrics.snapshot:35-50`. iroh federation-transport names: `src/lib.rs:128-141`; `metrics.snapshot:11-19` (`chio_federation_transport_outbox_total` at `:17` reads "iroh federation-transport pheromone outbox"). `CHIO_SIGNING_QUEUE_BLOCK_TOTAL` at `src/lib.rs:187`, `:569`. No crypto code.

### 2.7 chio-envoy-ext-authz

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `crates/protocol/chio-envoy-ext-authz/src/translate.rs:401-405` (`sha256_hex`); callers `:289` (bearer token hash), `:347`, `:349` (body hash) | hash-for-id | `sha2::Sha256`, `hex::encode` | none |
| `src/translate.rs:532` (test) | placeholder | bearer string `eyJhbGciOi.payload.signature` | none |

### 2.8 Crates with no crypto sites

No signer, verifier, key-load, key-gen or hash-for-id site (patterns as above): chio-bedrock-control-plane, chio-bounded, chio-data-guards-redactors-default (docs say callers own signing, `README.md:46`), chio-file-custody (`ARCHITECTURE.md:56`: neither serializes nor signs), chio-finding-market-migrations, chio-fixed, chio-guard-sdk, chio-guard-sdk-macros ("signature" means function signature), chio-http-serve (TLS through `rustls`; no signature code), chio-profile-probe, chio-secure-ipc (`ARCHITECTURE.md:13`: framing adds no signature), chio-spec-codegen, chio-sqlite-file-identity, chio-supervisor, chio-verdict-matrix-driver-lambda (`src/lib.rs:395-411` reports `capability` and `revocation` scenarios as unsupported because it has no signed `CapabilityToken` builder), chio-wall-core (`ARCHITECTURE.md:77`: "No signing"), healthcare-pilot-capacity, ttfrh-bench, zed-chio, chio-decision-model, chio-example-enriched-inspector, chio-example-tool-gate, chio-log-redact, chio-lsp, chio-predicate-dag (`tests/reference_model.rs:39` hashes a fixture model with SHA-256), chio-test-support.

Site count: 31 table rows in 2.1 to 2.7 (8 adversarial-suite, 8 spec-validate, 8 security-types, 2 workflow-preflight, 3 chio-errors, 2 envoy-ext-authz; the metric names in 2.6 are not counted). None is a sign, verify, key-load or key-gen call.

## 3. cutover-wave-items.md entries naming these crates

- Line 34, "**Adversarial suite: the Sigstore attack class** (lead ruling 2026-12-12: Sigstore is deleted completely at the cutover; proposed owner: the wave card that holds `chio-attest-verify`, in the same change that deletes `src/sigstore`)". Lines 35-41 under it: line 35 (five case files, placeholder digests; `chio-attest-verify/tests/adversarial_suite.rs` checks only the count and shape), line 36 (rename the class to a vendor-free name, proposed `signed_artifact_payload_mismatch`; convert `-001`, `-004`, `-005`; delete `-002` and `-003`), line 37 (files that carry the class name: `src/lib.rs` `:32, :205, :248, :364`, `src/bundled.rs` `:289-315`, `schema/case.schema.json` `:37`, `cases/README.md` `:17`, `manifest.json` `:574-615`, plus files outside this card), lines 38-41 (Sigstore-only assets in `chio-attest-verify`, fuzz and release workflows).
- Line 8, "**Kani rebuild.** The wave 2 card and the `chio-attest-verify` wave card own rebuilding the Kani harnesses their crates carry." Four crates of this card carry Kani harnesses (chio-fixed 3, chio-decision-model 3, chio-predicate-dag 4, chio-security-types 4; `w0-cutover-frontier.md` line 197). The item does not name wave 1.
- No other item names a crate of this card. The heading "Wave 4 findings from the chio-docs skeletons" (line 291) and its line 292 concern `chio-guard-registry` (w2-sweep), not this card.

## 4. Role-table ids

`role-table-ruled.md` has no row whose sign or verify site is in these crates. Deleted ids (section 9.34) whose code or constant lives here:

- delete: `chio.workflow.preflight-plan.v1` (`crates/platform/chio-workflow-preflight/src/types.rs:3`, checked `src/validation.rs:11`); RT line 236: "DELETE (unsigned)", "registry row only".
- delete: `chio.workflow.preflight-report.v1` (`crates/platform/chio-workflow-preflight/src/types.rs:4`, written `src/lib.rs:47`); RT line 237: "DELETE (unsigned)", "registry row only".
- delete: `chio.active-response-policy-authority-request.v1` (`crates/security/chio-security-types/src/response_domains.rs:13-14`); RT line 32: DELETE (D2); its signer and client are in `crates/security/chio-active-response-authority`.
- delete: `chio.active-response-policy-authority-response.v1` (`crates/security/chio-security-types/src/response_domains.rs:16-17`); RT line 33: DELETE (D1, flow whole).
- Test strings only (no code of the id here): `chio.transparency.receipt-inclusion-proof.v1` (`crates/tooling/chio-spec-validate/src/lib.rs:632, 698, 879`; RT line 222, DELETE (unsigned)), `chio.anchor-inclusion-proof.v1` (`src/lib.rs:535`; RT line 39, DELETE (unsigned)), `chio.obligation.status-proof.v1` (`tests/ws2_protocol_ladder.rs:15`; RT line 137, DELETE (D1)).

## 5. Doc references

Lines of `deleted-id-doc-references.md` that belong to this card's features (workflow preflight):

```text
docs/security/toolchain/wire-schema-duplicates.md:1042:chio.workflow.preflight-plan.v1
docs/security/toolchain/wire-schema-duplicates.md:1047:chio.workflow.preflight-report.v1
spec/CHIO-PQ-1.md:1375:chio.workflow.preflight-plan.v1
spec/CHIO-PQ-1.md:1376:chio.workflow.preflight-report.v1
spec/schemas/chio-workflow/v1/preflight-plan.schema.json:22:chio.workflow.preflight-plan.v1
spec/schemas/chio-workflow/v1/preflight-report.schema.json:20:chio.workflow.preflight-report.v1
spec/schemas/registry.json:1209:chio.workflow.preflight-plan.v1
spec/schemas/registry.json:1215:chio.workflow.preflight-report.v1
spec/wire-schemas.lock:6053:chio.workflow.preflight-plan.v1
spec/wire-schemas.lock:6058:chio.workflow.preflight-report.v1
```

The file is being edited, so its own line numbers are not cited; each line above is its `path:line:id` entry. The two active-response ids have 38 lines in the same file; they belong to the active-response feature in `chio-active-response-authority`, not to this card.

## 6. Facts the skeleton could not settle

- Which card renames the `sigstore_bundle_payload_mismatch` class: the map gives `chio-adversarial-suite` to w1-sweep (wave 1), while the cutover item (line 34) proposes the card holding `chio-attest-verify` (w2-trust, wave 2, map line 92).
- Whether the 17-21 `ed25519:` placeholder labels in the adversarial cases change form; a4b tests them as labels and forbids case edits.
- Whether the key id form `did:chio:authority:home#signing` in `partial-signature-001.json:19` (and `did:chio:authority:*#anchor` in `anchor_grafted`) conflicts with "did:chio:<KeyId> as the only DID method".
- Whether chio-spec-validate's hybrid, `p256` and `p384` test tuples (`src/lib.rs:588-730`) fail once the transparency schema is deleted or re-stamped; a1b expected no edit while the schema was unchanged.
- Who changes `spec/errors/registry.yaml` for `CLI_DOCTOR_COSIGN_STALE`, the cosign text of `WEIGHTS_BUNDLE_REJECTED`, and `TRANSPORT_RESPONSE_AUTHORITY_ALGORITHM`; the regenerated file lives in this card's crate.
- Who deletes the pheromone and iroh metric names in chio-metrics-spec (`src/lib.rs:128-179` and registry entries; `metrics.snapshot:11-19, 35-50`); w1x (pheromone) and w4i (iroh) remove the producers, and `chio-conformance/tests/metrics_registry_consumed.rs` checks the registry.
- Whether the two active-response schema constants in chio-security-types are deleted by this card or by the owner of `chio-active-response-authority`.
- `role-table-ruled.md` has no row for `chio.enterprise-migration-transition.v1`, whose body type is in chio-security-types; f2-control-plane-registry section 3.19 says its role was sent back (S-C3).
- chio-security-types is a normal dependency of chio-core-types (map line 84), so this card's copy must build before w1a's acceptance; the order within wave 1 is not stated.
- Whether the four Kani-carrying crates need a harness rebuild in wave 1; cutover item line 8 names only wave 2 and the `chio-attest-verify` card.
