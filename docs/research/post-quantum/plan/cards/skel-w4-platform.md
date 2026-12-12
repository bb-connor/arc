# skel-w4-platform: wave 4 platform card (ten crates)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: all ten crates that `crate-migration-order.md` gives `w4-platform` (wave 4; map line 38: 10 crates, 235 hits). The `chio-http-core` sections were written first; the coverage pass of the same day added the other nine and appended their subsections below each heading. `chio-http-serve` is not included: it has no `chio-*` dependency and `chio-http-core` does not depend on it (both `Cargo.toml` files), and the map assigns it to `w1-sweep`; its facts are in `skel-w4-protocol.md` section 2b. Read with `git show`, `git grep` and `git ls-tree` on `origin/main`, one crate folder at a time. Nothing was built or run.

## 1. Crates

| crate path | purpose (`Cargo.toml` description) | owning card | other cards that touch it |
|---|---|---|---|
| `crates/platform/chio-http-core` | "Protocol-agnostic HTTP security types for the Chio kernel" | `w4-platform` (map line 193) | Phase A: a1a (`src/receipt.rs` floor call at 380-386), a1b (test at 701-718), a8a (capability handles, `present_capability`), a8g (execution nonce), a8i-1a (verified caller type), a8i-1b, a8i-2 (subject proof), a8n, a8n-2 (handle store); w3a names it as a downstream `KernelConfig` builder |
| `crates/platform/chio-config` | "Unified chio.yaml configuration loader for the Chio runtime" | `w4-platform` (map line 168, 2 hits) | w3a line 25 names it as a downstream `KernelConfig` builder |
| `crates/platform/chio-finding-hosted-edge` | "Hosted cognition-market authentication and edge security boundary" | `w4-platform` (map line 172, 19 hits) | Phase A: a7c owns `src/tls.rs` (server TLS through `chio-tls`, a7c lines 11, 100, 229-260); a7g (x509-parser 0.18, lines 55, 108); a7a, a7i (line 373, notes its `/v1/findings` routes) |
| `crates/platform/chio-http-session` | "Per-session journal tracking request history, cumulative data flow, and tool invocation sequence for Chio guards" | `w4-platform` (map line 176, 0 hits) | none found |
| `crates/platform/chio-transaction-passport` | "Transaction passport verifier primitives for Chio proof bundles" | `w4-platform` (map line 197, 89 hits) | f2-proof-bundles (body freeze of `chio.transaction-passport.v1` and `chio.proof.first-run.trust-roots.v1`; it names a "wave 5 `chio-transaction-passport`" card for the Rust, line 200); a8m (line 94, notes `wrapped_signature` in `ART:1710-1719`, outside a8m) |
| `crates/platform/chio-risk-comptroller` | "Risk comptroller report validation for Chio transaction proof bundles" | `w4-platform` (map line 209, 11 hits) | f2-proof-bundles F9 (line 295) and line 302 |
| `crates/platform/chio-commerce-order` | "Chio commerce order passport verifier" | `w4-platform` (map line 214, 20 hits) | none found |
| `crates/platform/chio-enterprise-export` | "Enterprise export verifier for Chio transaction proof bundles" | `w4-platform` (map line 216, 12 hits) | f2-proof-bundles (lines 4, 302) |
| `crates/platform/chio-trust-market-context` | "Trust-market context verifier for Chio transaction proof bundles" | `w4-platform` (map line 218, 8 hits) | f2-proof-bundles (lines 4, 302) |
| `crates/platform/chio-agent-web-interop` | "Agent Web interop verifier for Chio transaction proof bundles" | `w4-platform` (map line 223, 17 hits) | none found |

Dependencies that matter here: `chio-core`, `chio-core-types`, `chio-kernel`, `chio-cross-protocol`, `chio-egress-contract`, `chio-store-sqlite` (dev, back edge to `w5-store-sqlite`). No direct `ed25519-dalek`, `p256`, `ring` or `jsonwebtoken`. Dependents in the brief's scope: `chio-tower` and `chio-openapi` (`w4-protocol`).

The table's first row (`chio-http-core`, 57 hits) is in wave 4 like the rest. Crates whose only work is a written card (not `skel-*`): none. f2-proof-bundles freezes bodies and examples only; its line 200 leaves the Rust of `chio-transaction-passport` to a wave card, which the map makes `w4-platform` (f2 says wave 5). a7c owns only `src/tls.rs` of `chio-finding-hosted-edge`.

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain). "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions, and outside `src/fuzz.rs` (feature `fuzz`) and Kani files. Production rows are listed one per line and include function definitions as well as call sites. Test, fuzz and Kani sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows marked [R] were read by hand.

### `crates/platform/chio-http-core`

Counts: 33 production rows, 182 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/authority.rs:401` | `build` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/authority.rs:402` | `build` | key-encoding | subject.to_hex |  |
| `src/authority.rs:573` | `assemble` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/authority.rs:574` | `assemble` | key-encoding | subject.to_hex |  |
| `src/authority.rs:663` | `evaluate` | sign | sign_decision_receipt |  |
| `src/authority.rs:893` | `sign_decision_receipt` | sign | sign_decision_receipt |  |
| `src/authority.rs:897` | `sign_decision_receipt` | sign | sign_receipt |  |
| `src/authority.rs:913` | `finalize_receipt` | sign | sign_receipt |  |
| `src/authority.rs:931` | `sign_transport_deny_receipt` | sign | sign_transport_deny_receipt |  |
| `src/authority.rs:969` | `sign_transport_deny_receipt` | sign | sign |  |
| `src/authority.rs:995` | `finalize_decision_receipt` | sign | sign |  |
| `src/authority.rs:1096` | `kernel_capability_for_nonce_retry` | sign | sign |  |
| `src/authority.rs:1100` | `sign_receipt` | sign | sign_receipt |  |
| `src/authority.rs:1135` | `sign_receipt` | sign | sign |  |
| `src/authority.rs:1373` | `validate_capability_token` | verify | verify_integrity_embedded_key |  |
| `src/evaluation.rs:50` | `from_http_receipt` | verify | verify_integrity_embedded_key |  |
| `src/evaluation.rs:72` | `from_http_receipt` | key-encoding | _key.to_hex |  |
| `src/identity.rs:19` |  | hash-for-id | key_hash |  |
| `src/receipt.rs:25` |  | schema | _SCHEMA: &str =,"chio.http-receipt.v1" | `chio.http-receipt.v1` |
| `src/receipt.rs:196` | `sign` | sign | sign_wrapped | `chio.http-receipt.v1` |
| `src/receipt.rs:260` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key |  |
| `src/receipt.rs:268` | `verify_integrity_embedded_key` | verify | verify_wrapped | `chio.http-receipt.v1` |
| `src/receipt.rs:362` | `to_chio_receipt_with_keypair` | verify | verify_integrity_embedded_key |  |
| `src/receipt.rs:368` | `to_chio_receipt_with_keypair` | sign | sign |  |
| `src/receipt.rs:373` | `verify_chio_receipt_projection` | verify | verify_chio_receipt_projection |  |
| `src/receipt.rs:377` | `verify_chio_receipt_projection` | verify | verify_integrity_embedded_key |  |
| `src/receipt.rs:381` | `verify_chio_receipt_projection` | verify | verify_signature,verify_signature_with_floor |  |
| `src/regulatory_api.rs:25` |  | schema | _SCHEMA: &str =,"chio.regulatory.receipt-export.v1" | `chio.regulatory.receipt-export.v1` |
| `src/regulatory_api.rs:233` | `handle_regulatory_receipts_signed` | sign | sign_regulatory_export |  |
| `src/regulatory_api.rs:240` | `sign_regulatory_export` | sign | sign_regulatory_export |  |
| `src/regulatory_api.rs:244` | `sign_regulatory_export` | sign | sign |  |
| `src/regulatory_api.rs:252` | `verify_regulatory_export` | verify | verify_regulatory_export | `chio.regulatory.receipt-export.v1` |
| `src/regulatory_api.rs:270` | `verify_regulatory_export` | verify | verify_signature |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/authority/tests.rs` | test | 7 | 1 | 0 | 12 | 1 | 0 |  |
| `src/compliance.rs` | test (inline mod) | 0 | 0 | 0 | 2 | 0 | 0 |  |
| `src/identity.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 1 |  |
| `src/receipt.rs` | test (inline mod) | 26 | 22 | 0 | 2 | 0 | 0 | `chio.http-receipt.v1`, `chio.receipt.v1` |
| `src/regulatory_api.rs` | test (inline mod) | 0 | 1 | 0 | 3 | 0 | 0 |  |
| `tests/approvals_endpoints.rs` | test | 11 | 0 | 0 | 21 | 0 | 0 | `chio.threshold-approval-proposal.v1` |
| `tests/approvals_endpoints/schema_refusal.rs` | test | 1 | 0 | 0 | 2 | 0 | 0 |  |
| `tests/authority_input.rs` | test | 3 | 0 | 2 | 0 | 0 | 0 |  |
| `tests/compliance_score_endpoint.rs` | test | 0 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/emergency_endpoints.rs` | test | 0 | 0 | 0 | 3 | 1 | 0 |  |
| `tests/evaluate_plan_endpoint.rs` | test | 0 | 0 | 0 | 6 | 5 | 0 |  |
| `tests/execution_nonce.rs` | test | 2 | 3 | 0 | 5 | 2 | 1 | `chio.execution_nonce.v1` |
| `tests/receipt_evidence.rs` | test | 4 | 5 | 1 | 0 | 0 | 0 |  |
| `tests/regulatory_api.rs` | test | 1 | 2 | 0 | 5 | 0 | 0 |  |
| `tests/security_binding.rs` | test | 4 | 6 | 4 | 0 | 4 | 0 |  |

Read by hand [R]:
- One key per authority. `HttpAuthority` holds `keypair: Arc<Keypair>` (`src/authority.rs:81`), passed in by the caller (`new`, `new_ephemeral` `:465, 479`; builder `build`/`assemble` `:389, 561`). The builder adds that key's public key to `trusted_capability_issuers` (`:396-399`, `:569-572`) and hands a clone to `ChioKernel` as its kernel key (`:406`, `:577`).
- The same key signs `HttpReceipt` (`chio.http-receipt.v1`; `:969`, `:995`, `:1135` via `HttpReceipt::sign`, which calls `keypair.sign_wrapped` at `src/receipt.rs:196`) and a `CapabilityToken` for the nonce retry path (`kernel_capability_for_nonce_retry`, `:1077-1097`; issuer `self.keypair.public_key()`, signed at `:1096`).
- `src/authority.rs:401` and `:573`: `Keypair::generate().public_key()` makes the kernel subject (`kernel_subject`, `kernel_agent_id` from `to_hex()` at `:402`, `:574`); the secret half is dropped.
- `src/receipt.rs:362-368` `to_chio_receipt_with_keypair` verifies the HTTP receipt, then signs a `ChioReceipt` (`chio.receipt.v1`) with the given keypair; `:373-381` `verify_chio_receipt_projection` calls `verify_signature_with_floor(&self.kernel_key, ReceiptCryptoFloor::AllowHybrid)` (a1a's target, still present, so a1a is not merged at `2949907fc5`).
- `src/authority.rs:1373` `validate_capability_token` checks `verify_integrity_embedded_key` on the presented capability.
- `src/regulatory_api.rs:25` `REGULATORY_RECEIPT_EXPORT_SCHEMA`; `sign_regulatory_export` `:240-244` (`SignedExportEnvelope::sign`), caller `handle_regulatory_receipts_signed` `:233`; `verify_regulatory_export` `:252-270` (`verify_signature(expected_signer)`). Role table: no caller outside the file's `#[cfg(test)]` module (`:274`).
- `src/evaluation.rs:50` `from_http_receipt` verifies the receipt with its embedded key.
- `src/identity.rs:19` `key_hash: String` is a hashed API key field of a caller identity, not a key id.
- DPoP: `authority.rs:1047` sends `dpop_proof: None` to the kernel; `:304, 348-352, 431-433` wire a `DpopReplayAuthority`. No DPoP proof is verified in this crate.
- No `caller_proof`, `present_capability` or capability-handle code is on `2949907fc5` (search for `caller_proof` in `src/` finds nothing): cards a8a and a8i-2 are not merged.

### `crates/platform/chio-config`

Counts: 2 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/schema.rs:130` | `signing_keypair` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/schema.rs:132` | `signing_keypair` | key-load | Keypair,from_seed,Keypair::from_,seed_hex |  |

Read by hand [R]: `src/schema.rs:127-136` `KernelConfig::signing_keypair` resolves `kernel.signing_key` from `chio.yaml`: the literal `"generate"` returns `Keypair::generate()` (an ephemeral receipt-signing key, "dev mode" per the doc comment at `:127-129`); any other value goes to `Keypair::from_seed_hex` (32-byte Ed25519 seed in lowercase hex). `src/loader.rs` tests use `"generate"`, `"deadbeef"` and `${ENV}` interpolation (`:144-516`). `ARCHITECTURE.md:47` says `kernel.signing_key` must be nonempty at load. No signature is made or checked in this crate; its callers are outside it (not read).

### `crates/platform/chio-finding-hosted-edge`

Counts: 37 production rows, 24 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/auth.rs:94` | `validate` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/auth.rs:392` | `authenticate_capability` | key-encoding | issuer.to_hex |  |
| `src/auth.rs:394` | `authenticate_capability` | verify | verify_integrity_embedded_key,verify_integrity_embedded_key_at |  |
| `src/auth.rs:437` | `authenticate_capability` | key-encoding | subject.to_hex |  |
| `src/auth.rs:452` | `authenticate_capability` | verify | verify_dpop_stateless |  |
| `src/auth.rs:573` | `request_action_hash` | schema | "chio.finding.hosted-request-action.v1" | `chio.finding.hosted-request-action.v1` |
| `src/auth.rs:585` | `verify_dpop_stateless` | verify | verify_dpop_stateless |  |
| `src/auth.rs:613` | `verify_dpop_stateless` | verify | verify_wrapped | `DPOP_SCHEMA` |
| `src/auth.rs:641` | `principal_signer_key` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/auth.rs:644` | `principal_signer_key` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/contracts.rs:10` |  | schema | _SCHEMA: &str =,"chio.finding.hosted-tenant-binding.v1" | `chio.finding.hosted-mutation-response.v1,chio.finding.hosted-request-context.v1,chio.finding.hosted-tenant-binding.v1` |
| `src/contracts.rs:12` |  | schema | _SCHEMA: &str =,"chio.finding.hosted-request-context.v1" | `chio.finding.hosted-domain-event.v1,chio.finding.hosted-mutation-response.v1,chio.finding.hosted-request-context.v1` |
| `src/contracts.rs:14` |  | schema | _SCHEMA: &str =,"chio.finding.hosted-mutation-response.v1" | `chio.finding.hosted-domain-event.v1,chio.finding.hosted-mutation-response.v1` |
| `src/contracts.rs:16` |  | schema | _SCHEMA: &str =,"chio.finding.hosted-domain-event.v1" | `chio.finding.hosted-domain-event.v1` |
| `src/error.rs:4` |  | schema | _SCHEMA: &str =,"chio.finding.hosted-error.v1" | `chio.finding.hosted-error.v1` |
| `src/lifecycle.rs:12` |  | key-gen | OsRng |  |
| `src/lifecycle.rs:19` |  | schema | _SCHEMA: &str =,"chio.finding.hosted-api-key-lifecycle.v1" | `chio.finding.hosted-api-key-lifecycle.v1` |
| `src/lifecycle.rs:67` | `verify_signed_hosted_api_key_lifecycle_event` | verify | verify_signed_hosted_api_key_lifecycle_event |  |
| `src/lifecycle.rs:71` | `verify_signed_hosted_api_key_lifecycle_event` | key-encoding | SigningAlgorithm::Ed25519 |  |
| `src/lifecycle.rs:72` | `verify_signed_hosted_api_key_lifecycle_event` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/lifecycle.rs:78` | `verify_signed_hosted_api_key_lifecycle_event` | verify | verify_signature |  |
| `src/lifecycle.rs:110` | `generate` | key-gen | OsRng |  |
| `src/lifecycle.rs:181` | `new` | key-encoding | ed25519,SigningAlgorithm::Ed25519,is_weak_ed25519 |  |
| `src/lifecycle.rs:204` | `issue` | sign | sign_event | `chio.finding.hosted-api-key-lifecycle.v1` |
| `src/lifecycle.rs:259` | `revoke` | sign | sign_event | `chio.finding.hosted-api-key-lifecycle.v1` |
| `src/lifecycle.rs:282` | `sign_event` | sign | sign_event |  |
| `src/lifecycle.rs:287` | `sign_event` | sign | sign_with_backend |  |
| `src/lifecycle.rs:289` | `sign_event` | verify | verify_signature |  |
| `src/server.rs:48` |  | schema | _SCHEMA: &str =,"chio.finding.hosted-release-identity.v1" | `chio.finding.hosted-release-identity.v1` |
| `src/server.rs:121` | `validate` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/server.rs:122` | `validate` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/server.rs:681` | `publish_inner` | verify | verify_finding |  |
| `src/server.rs:1058` | `live_finding_payload` | schema | "chio.finding.v1" | `chio.finding.v1` |
| `src/server.rs:1069` | `live_finding_payload` | verify | verify_finding |  |
| `src/tls.rs:249` | `validate_server_chain` | verify | verify_signature |  |
| `src/tls.rs:258` | `validate_server_chain` | verify | verify_is_valid_for_subject_name |  |
| `src/tls.rs:270` | `validate_server_chain` | verify | verify_for_usage |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/auth.rs` | test (inline mod) | 3 | 0 | 0 | 6 | 1 | 0 |  |
| `src/contracts.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 2 | `chio.finding.v1` |
| `src/lifecycle.rs` | test (inline mod) | 0 | 3 | 0 | 0 | 0 | 0 |  |
| `src/server.rs` | test (inline mod) | 0 | 0 | 7 | 0 | 0 | 2 | `chio.finding.hosted-release-identity.v1`, `chio.finding.v1`, `chio.registry.market-penalty.v1` |

Read by hand [R]:
- `src/lifecycle.rs:19` `HOSTED_API_KEY_LIFECYCLE_SCHEMA = "chio.finding.hosted-api-key-lifecycle.v1"`. `HostedApiKeyManager::new` (`:173-191`) takes a `dyn SigningBackend` and refuses a key that is not `SigningAlgorithm::Ed25519` or is weak (`:181`). `sign_event` (`:282-291`) signs a `SignedExportEnvelope` with `sign_with_backend` and self-verifies it. `issue` and `revoke` (`:204`, `:259`) call it. `verify_signed_hosted_api_key_lifecycle_event` (`:67-80`) checks the envelope against a pinned signer and again requires Ed25519 (`:71-72`).
- `src/lifecycle.rs:12, 110`: `OsRng` fills a 32-byte API-key secret (`HostedApiKeySecret::generate`); it is a bearer secret peppered by HMAC (`pepper.hmac_verifier`), not a signing key.
- `src/auth.rs:94` rejects a weak Ed25519 key among `capability_authorities`. `src/auth.rs:392-452` `authenticate_capability`: capability `verify_integrity_embedded_key_at`, issuer and subject compared by `to_hex()`, then a stateless DPoP check `verify_dpop_stateless` (`:585-613`, `verify_wrapped` under `DPOP_SCHEMA` from `chio-core-types`). `:641-644` (`principal_signer_key`, `PublicKey::from_hex`) and `src/server.rs:121-122` reject weak Ed25519 keys in configuration.
- `src/server.rs:681, 1069` call `verify_finding` (`chio-finding` crate) on published findings; `:1646` (test module) names `chio.registry.market-penalty.v1`.
- `src/tls.rs:249-270` is X.509 server-chain validation (`verify_signature`, `verify_for_usage`): TLS, owned by a7c (a7c lines 100, 229-260; a7g line 55, 108). Not a Chio signature site.

### `crates/platform/chio-http-session`

Counts: 1 production rows, 3 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:555` | `verify_integrity` | verify | verify_integrity |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/lib.rs` | test (inline mod) | 0 | 3 | 0 | 0 | 0 | 0 |  |

Read by hand [R]: the map counts 0 hits. The one row, `src/lib.rs:555` `SessionJournal::verify_integrity`, checks the journal's SHA-256 hash chain (`prev_hash` linkage), not a signature. No signer, verifier, key-load or key-gen site. Patterns as in the method note.

### `crates/platform/chio-transaction-passport`

Counts: 212 production rows, 388 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/cognition_market.rs:171` | `verify_cognition_market_passport_artifacts` | verify | verify_cognition_market_passport_artifacts |  |
| `src/cognition_market.rs:179` | `verify_cognition_market_passport_artifacts` | verify | verify_cognition_market_passport_artifacts_with_external_claims |  |
| `src/cognition_market.rs:193` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_cognition_market_passport_artifacts_with_external_claims |  |
| `src/cognition_market.rs:286` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_minimal_passport_artifacts_with_anchor_inputs |  |
| `src/cognition_market.rs:314` | `verify_cognition_market_passport_artifacts_with_external_claims` | schema | "chio.transaction.claim-set.v1" | `FINDING_SCHEMA_V1,FINDING_VERIFIER_REPORT_SCHEMA_V1,chio.transaction.claim-set.v1` |
| `src/cognition_market.rs:330` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_finding |  |
| `src/cognition_market.rs:433` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_signed_profile |  |
| `src/cognition_market.rs:464` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_purchase_authority_status |  |
| `src/cognition_market.rs:473` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_profile_governance_authority_status |  |
| `src/cognition_market.rs:505` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_signed_verifier_report |  |
| `src/cognition_market.rs:519` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_verifier_authority_status |  |
| `src/cognition_market.rs:595` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_signed_purchase_record |  |
| `src/cognition_market.rs:640` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_recipe_semantics |  |
| `src/cognition_market.rs:660` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_pinned_envelope |  |
| `src/cognition_market.rs:724` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_status_proof_input |  |
| `src/cognition_market.rs:730` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_status_operator_authority_status |  |
| `src/cognition_market.rs:782` | `verify_cognition_market_passport_artifacts_with_external_claims` | verify | verify_passport_root_and_claim_set_artifacts_with_transparency_anchors |  |
| `src/cognition_market.rs:829` | `verify_verifier_authority_status` | verify | verify_verifier_authority_status |  |
| `src/cognition_market.rs:860` | `verify_verifier_authority_status` | verify | verify_signed_authority_status |  |
| `src/cognition_market.rs:912` | `verify_purchase_authority_status` | verify | verify_purchase_authority_status |  |
| `src/cognition_market.rs:949` | `verify_purchase_authority_status` | verify | verify_signed_authority_status |  |
| `src/cognition_market.rs:994` | `verify_status_operator_authority_status` | verify | verify_status_operator_authority_status |  |
| `src/cognition_market.rs:1026` | `verify_status_operator_authority_status` | verify | verify_signed_authority_status |  |
| `src/cognition_market.rs:1072` | `verify_profile_governance_authority_status` | verify | verify_profile_governance_authority_status |  |
| `src/cognition_market.rs:1108` | `verify_profile_governance_authority_status` | verify | verify_signed_authority_status |  |
| `src/cognition_market.rs:1443` | `parse_cognition_claim_set` | schema | "chio.transaction.claim-set.v1" | `chio.transaction.claim-set.v1` |
| `src/cognition_market.rs:1587` | `verify_recipe_semantics` | verify | verify_recipe_semantics |  |
| `src/evidence_graph.rs:714` | `validate_minimal_governed_action_artifact_bindings` | verify | verify_signed_role_artifact |  |
| `src/evidence_graph.rs:722` | `validate_minimal_governed_action_artifact_bindings` | verify | verify_signed_role_artifact |  |
| `src/evidence_graph.rs:735` | `validate_minimal_governed_action_artifact_bindings` | verify | verify_signed_role_artifact |  |
| `src/evidence_graph.rs:746` | `validate_minimal_governed_action_artifact_bindings` | verify | verify_signed_role_artifact |  |
| `src/evidence_graph.rs:1150` | `trust_root_signer_identity` | schema | "chio.capability.proof.v1" | `TRUST_ROOT_ROLE_SCHEMAS,chio.capability.proof.v1,chio.proof.first-run.capability-proof.v1,chio.proof.first-run.trust-roots.v1,chio.trust.root.v1` |
| `src/evidence_graph.rs:1151` | `trust_root_signer_identity` | schema | "chio.proof.first-run.capability-proof.v1" | `GUARD_DECISION_ROLE_SCHEMAS,TRUST_ROOT_ROLE_SCHEMAS,chio.proof.first-run.capability-proof.v1,chio.proof.first-run.trust-roots.v1,chio.trust.root.v1` |
| `src/evidence_graph.rs:1154` | `trust_root_signer_identity` | schema | "chio.trust.root.v1","chio.proof.first-run.trust-roots.v1" | `GUARD_DECISION_ROLE_SCHEMAS,chio.guard.decision.v1,chio.proof.first-run.guard-report.v1,chio.proof.first-run.trust-roots.v1,chio.trust.root.v1` |
| `src/evidence_graph.rs:1156` | `trust_root_signer_identity` | schema | "chio.guard.decision.v1" | `RECEIPT_ROLE_SCHEMAS,chio.guard.decision.v1,chio.proof-room.receipt-evidence.v1,chio.proof.first-run.guard-report.v1` |
| `src/evidence_graph.rs:1157` | `trust_root_signer_identity` | schema | "chio.proof.first-run.guard-report.v1" | `RECEIPT_ROLE_SCHEMAS,chio.proof-room.receipt-evidence.v1,chio.proof.first-run.guard-report.v1` |
| `src/evidence_graph.rs:1166` | `trust_root_signer_identity` | schema | "chio.capability.proof.v1" | `chio.capability.proof.v1,chio.guard.decision.v1,chio.proof.first-run.capability-proof.v1,chio.proof.first-run.trust-roots.v1,chio.trust.root.v1` |
| `src/evidence_graph.rs:1167` | `trust_root_signer_identity` | schema | "chio.proof.first-run.capability-proof.v1" | `chio.guard.decision.v1,chio.proof.first-run.capability-proof.v1,chio.proof.first-run.guard-report.v1,chio.proof.first-run.trust-roots.v1,chio.trust.root.v1` |
| `src/evidence_graph.rs:1168` | `trust_root_signer_identity` | schema | "chio.trust.root.v1" | `chio.guard.decision.v1,chio.proof-room.receipt-evidence.v1,chio.proof.first-run.guard-report.v1,chio.proof.first-run.trust-roots.v1,chio.trust.root.v1` |
| `src/evidence_graph.rs:1169` | `trust_root_signer_identity` | schema | "chio.proof.first-run.trust-roots.v1" | `chio.guard.decision.v1,chio.proof-room.receipt-evidence.v1,chio.proof.first-run.guard-report.v1,chio.proof.first-run.trust-roots.v1` |
| `src/evidence_graph.rs:1170` | `trust_root_signer_identity` | schema | "chio.guard.decision.v1" | `chio.guard.decision.v1,chio.proof-room.receipt-evidence.v1,chio.proof.first-run.guard-report.v1` |
| `src/evidence_graph.rs:1171` | `trust_root_signer_identity` | schema | "chio.proof.first-run.guard-report.v1" | `chio.proof-room.receipt-evidence.v1,chio.proof.first-run.guard-report.v1` |
| `src/evidence_graph.rs:1186` | `verify_signed_role_artifact` | verify | verify_signed_role_artifact |  |
| `src/evidence_graph.rs:1202` | `verify_signed_role_artifact` | key-encoding | Signature,Signature::from_hex |  |
| `src/evidence_graph.rs:1241` | `verify_signed_role_artifact` | verify | verify_wrapped |  |
| `src/evidence_graph.rs:1266` | `minimal_self_certifying_public_key` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/ids.rs:1` |  | schema | _SCHEMA_ID: &str =,"chio.transaction-passport.v1" | `chio.transaction-passport.v1,chio.transaction.claim-set.v1,chio.transaction.evidence-graph.v1,chio.transaction.verifier-policy.v1,chio.transaction.verifier-report.v1` |
| `src/ids.rs:2` |  | schema | _SCHEMA_ID: &str =,"chio.transaction.evidence-graph.v1" | `TRANSACTION_RUNTIME_SECURITY_REPORT_SCHEMA_ID,chio.transaction.claim-set.v1,chio.transaction.evidence-graph.v1,chio.transaction.verifier-policy.v1,chio.transaction.verifier-report.v1` |
| `src/ids.rs:3` |  | schema | _SCHEMA_ID: &str =,"chio.transaction.claim-set.v1" | `TRANSACTION_RUNTIME_SECURITY_REPORT_SCHEMA_ID,chio.transaction.claim-set.v1,chio.transaction.runtime-security-report.v1,chio.transaction.verifier-policy.v1,chio.transaction.verifier-report.v1` |
| `src/ids.rs:4` |  | schema | _SCHEMA_ID: &str =,"chio.transaction.verifier-policy.v1" | `TRANSACTION_RUNTIME_SECURITY_REPORT_SCHEMA_ID,chio.request.digest.v1,chio.transaction.runtime-security-report.v1,chio.transaction.verifier-policy.v1,chio.transaction.verifier-report.v1` |
| `src/ids.rs:5` |  | schema | _SCHEMA_ID: &str =,"chio.transaction.verifier-report.v1" | `TRANSACTION_RUNTIME_SECURITY_REPORT_SCHEMA_ID,chio.policy.activation-receipt.v1,chio.request.digest.v1,chio.transaction.runtime-security-report.v1,chio.transaction.verifier-report.v1` |
| `src/ids.rs:6` |  | schema | _SCHEMA_ID: &str = | `TRANSACTION_RUNTIME_SECURITY_REPORT_SCHEMA_ID,chio.policy.activation-receipt.v1,chio.request.digest.v1,chio.runtime.execution-lease.v1,chio.transaction.runtime-security-report.v1` |
| `src/ids.rs:7` |  | schema | "chio.transaction.runtime-security-report.v1" | `chio.policy.activation-receipt.v1,chio.request.digest.v1,chio.runtime.execution-lease.v1,chio.runtime.tool-server-ack.v1,chio.transaction.runtime-security-report.v1` |
| `src/ids.rs:8` |  | schema | _SCHEMA_ID: &str =,"chio.request.digest.v1" | `chio.policy.activation-receipt.v1,chio.request.digest.v1,chio.runtime.execution-lease.v1,chio.runtime.tool-server-ack.v1,chio.runtime.trusted-time-proof.v1` |
| `src/ids.rs:9` |  | schema | _SCHEMA_ID: &str =,"chio.policy.activation-receipt.v1" | `chio.policy.activation-receipt.v1,chio.runtime.execution-lease.v1,chio.runtime.terminal-receipt.v1,chio.runtime.tool-server-ack.v1,chio.runtime.trusted-time-proof.v1` |
| `src/ids.rs:10` |  | schema | _SCHEMA_ID: &str =,"chio.runtime.execution-lease.v1" | `RUNTIME_REVOCATION_FRESHNESS_PROOF_SCHEMA_ID,chio.runtime.execution-lease.v1,chio.runtime.terminal-receipt.v1,chio.runtime.tool-server-ack.v1,chio.runtime.trusted-time-proof.v1` |
| `src/ids.rs:11` |  | schema | _SCHEMA_ID: &str =,"chio.runtime.tool-server-ack.v1" | `RUNTIME_REVOCATION_FRESHNESS_PROOF_SCHEMA_ID,chio.runtime.revocation-freshness-proof.v1,chio.runtime.terminal-receipt.v1,chio.runtime.tool-server-ack.v1,chio.runtime.trusted-time-proof.v1` |
| `src/ids.rs:12` |  | schema | _SCHEMA_ID: &str =,"chio.runtime.trusted-time-proof.v1" | `RUNTIME_REVOCATION_FRESHNESS_PROOF_SCHEMA_ID,chio.runtime.revocation-freshness-proof.v1,chio.runtime.sandbox-attestation.v1,chio.runtime.terminal-receipt.v1,chio.runtime.trusted-time-proof.v1` |
| `src/ids.rs:13` |  | schema | _SCHEMA_ID: &str =,"chio.runtime.terminal-receipt.v1" | `RUNTIME_ATTACK_SIMULATION_REPORT_SCHEMA_ID,RUNTIME_REVOCATION_FRESHNESS_PROOF_SCHEMA_ID,chio.runtime.revocation-freshness-proof.v1,chio.runtime.sandbox-attestation.v1,chio.runtime.terminal-receipt.v1` |
| `src/ids.rs:14` |  | schema | _SCHEMA_ID: &str = | `RUNTIME_ATTACK_SIMULATION_REPORT_SCHEMA_ID,RUNTIME_REVOCATION_FRESHNESS_PROOF_SCHEMA_ID,chio.runtime.attack-simulation-report.v1,chio.runtime.revocation-freshness-proof.v1,chio.runtime.sandbox-attestation.v1` |
| `src/ids.rs:15` |  | schema | "chio.runtime.revocation-freshness-proof.v1" | `RUNTIME_ATTACK_SIMULATION_REPORT_SCHEMA_ID,chio.runtime.attack-simulation-report.v1,chio.runtime.chaos-run-report.v1,chio.runtime.revocation-freshness-proof.v1,chio.runtime.sandbox-attestation.v1` |
| `src/ids.rs:16` |  | schema | _SCHEMA_ID: &str =,"chio.runtime.sandbox-attestation.v1" | `RUNTIME_ATTACK_SIMULATION_REPORT_SCHEMA_ID,chio.runtime.attack-simulation-report.v1,chio.runtime.chaos-run-report.v1,chio.runtime.sandbox-attestation.v1,chio.swarm.task-graph.v1` |
| `src/ids.rs:17` |  | schema | _SCHEMA_ID: &str = | `RUNTIME_ATTACK_SIMULATION_REPORT_SCHEMA_ID,chio.runtime.attack-simulation-report.v1,chio.runtime.chaos-run-report.v1,chio.swarm.join-receipt.v1,chio.swarm.task-graph.v1` |
| `src/ids.rs:18` |  | schema | "chio.runtime.attack-simulation-report.v1" | `chio.runtime.attack-simulation-report.v1,chio.runtime.chaos-run-report.v1,chio.swarm.budget-pool.v1,chio.swarm.join-receipt.v1,chio.swarm.task-graph.v1` |
| `src/ids.rs:19` |  | schema | _SCHEMA_ID: &str =,"chio.runtime.chaos-run-report.v1" | `chio.runtime.chaos-run-report.v1,chio.swarm.budget-pool.v1,chio.swarm.join-receipt.v1,chio.swarm.route-plan-receipt.v1,chio.swarm.task-graph.v1` |
| `src/ids.rs:20` |  | schema | _SCHEMA_ID: &str =,"chio.swarm.task-graph.v1" | `chio.swarm.budget-pool.v1,chio.swarm.join-receipt.v1,chio.swarm.route-plan-receipt.v1,chio.swarm.task-graph.v1` |
| `src/ids.rs:21` |  | schema | _SCHEMA_ID: &str =,"chio.swarm.join-receipt.v1" | `chio.swarm.budget-pool.v1,chio.swarm.join-receipt.v1,chio.swarm.route-plan-receipt.v1` |
| `src/ids.rs:22` |  | schema | _SCHEMA_ID: &str =,"chio.swarm.budget-pool.v1" | `chio.swarm.budget-pool.v1,chio.swarm.route-plan-receipt.v1` |
| `src/ids.rs:23` |  | schema | _SCHEMA_ID: &str =,"chio.swarm.route-plan-receipt.v1" | `chio.swarm.route-plan-receipt.v1` |
| `src/minimal.rs:32` | `verify_minimal_passport_schema` | verify | verify_minimal_passport_schema |  |
| `src/minimal.rs:35` | `verify_minimal_passport_schema` | verify | verify_minimal_passport_schema_at |  |
| `src/minimal.rs:38` | `verify_minimal_passport_schema_at` | verify | verify_minimal_passport_schema_at | `chio.transaction-passport.v1` |
| `src/minimal.rs:72` | `verify_minimal_passport_schema_at` | key-encoding | Signature,Signature::from_hex |  |
| `src/minimal.rs:153` | `sign_transaction_passport` | sign | sign_transaction_passport |  |
| `src/minimal.rs:165` | `sign_transaction_passport` | sign | sign_wrapped | `chio.transaction-passport.v1` |
| `src/minimal.rs:167` | `sign_transaction_passport` | key-encoding | signature.to_hex |  |
| `src/minimal.rs:170` | `verify_transaction_passport_signature` | verify | verify_transaction_passport_signature |  |
| `src/minimal.rs:174` | `verify_transaction_passport_signature` | verify | verify_minimal_passport_schema |  |
| `src/minimal.rs:185` | `verify_transaction_passport_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/minimal.rs:188` | `verify_transaction_passport_signature` | verify | verify_wrapped | `chio.transaction-passport.v1` |
| `src/minimal.rs:211` | `verify_transaction_passport_signature_with_evidence_graph` | verify | verify_transaction_passport_signature_with_evidence_graph |  |
| `src/minimal.rs:220` | `verify_transaction_passport_signature_with_evidence_graph` | verify | verify_transaction_passport_signature |  |
| `src/minimal.rs:303` | `passport_issuer_public_key` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/minimal.rs:314` | `verify_minimal_passport_artifacts` | verify | verify_minimal_passport_artifacts |  |
| `src/minimal.rs:323` | `verify_minimal_passport_artifacts` | verify | verify_minimal_passport_artifacts_with_anchor_inputs |  |
| `src/minimal.rs:333` | `verify_minimal_passport_artifacts_with_anchor_inputs` | verify | verify_minimal_passport_artifacts_with_anchor_inputs |  |
| `src/minimal.rs:346` | `verify_minimal_passport_artifacts_with_anchor_inputs` | verify | verify_minimal_passport_schema |  |
| `src/minimal.rs:395` | `verify_passport_root_and_claim_set_artifacts` | verify | verify_passport_root_and_claim_set_artifacts |  |
| `src/minimal.rs:403` | `verify_passport_root_and_claim_set_artifacts` | verify | verify_passport_root_and_claim_set_artifacts_with_external_claims |  |
| `src/minimal.rs:414` | `verify_passport_root_and_claim_set_artifacts_with_external_claims` | verify | verify_passport_root_and_claim_set_artifacts_with_external_claims |  |
| `src/minimal.rs:423` | `verify_passport_root_and_claim_set_artifacts_with_external_claims` | verify | verify_transaction_passport_signature |  |
| `src/minimal.rs:428` | `verify_passport_root_and_claim_set_artifacts_with_external_claims` | verify | verify_passport_root_and_claim_set_artifacts_bound |  |
| `src/minimal.rs:476` | `verify_passport_root_and_claim_set_artifacts_with_transparency_anchors` | verify | verify_passport_root_and_claim_set_artifacts_with_transparency_anchors |  |
| `src/minimal.rs:485` | `verify_passport_root_and_claim_set_artifacts_with_transparency_anchors` | verify | verify_transaction_passport_signature |  |
| `src/minimal.rs:487` | `verify_passport_root_and_claim_set_artifacts_with_transparency_anchors` | verify | verify_passport_root_and_claim_set_artifacts_bound |  |
| `src/minimal.rs:498` | `verify_passport_root_and_claim_set_artifacts_unchecked_signature_with_external_claims` | verify | verify_passport_root_and_claim_set_artifacts_unchecked_signature_with_external_claims |  |
| `src/minimal.rs:508` | `verify_passport_root_and_claim_set_artifacts_unchecked_signature_with_external_claims` | verify | verify_passport_root_and_claim_set_artifacts_bound |  |
| `src/minimal.rs:520` | `verify_passport_root_and_claim_set_artifacts_bound` | verify | verify_passport_root_and_claim_set_artifacts_bound |  |
| `src/minimal.rs:534` | `verify_passport_root_and_claim_set_artifacts_bound` | verify | verify_signed_root_graph_binding |  |
| `src/minimal.rs:598` | `verify_signed_root_graph_binding` | verify | verify_signed_root_graph_binding |  |
| `src/minimal.rs:812` |  | schema | _SCHEMA_ID: &str =,"chio.transparency.inclusion-proof.v1" | `chio.checkpoint_statement.v1,chio.transparency.inclusion-proof.v1,chio.transparency.receipt-inclusion-proof.v1` |
| `src/minimal.rs:813` |  | schema | _SCHEMA_ID: &str =,"chio.transparency.receipt-inclusion-proof.v1" | `chio.checkpoint_statement.v1,chio.transparency.receipt-inclusion-proof.v1` |
| `src/minimal.rs:814` |  | schema | _SCHEMA_ID: &str =,"chio.checkpoint_statement.v1" | `chio.checkpoint_statement.v1` |
| `src/minimal.rs:1117` | `transparency_anchor_state` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/minimal.rs:1126` | `transparency_anchor_state` | key-encoding | Signature,Signature::from_hex |  |
| `src/minimal.rs:1129` | `transparency_anchor_state` | key-encoding | signature.to_hex |  |
| `src/minimal.rs:1135` | `transparency_anchor_state` | verify | verify_wrapped,verify_wrapped_bytes | `chio.checkpoint_statement.v1` |
| `src/minimal.rs:1137` | `transparency_anchor_state` | schema | "chio.checkpoint_statement.v1" | `chio.checkpoint_statement.v1` |
| `src/minimal.rs:1263` | `checkpoint_log_id` | key-encoding | ed25519,ed25519_bytes |  |
| `src/minimal.rs:1265` | `checkpoint_log_id` | key-encoding | _key.to_hex |  |
| `src/minimal.rs:1527` | `verify_standalone_minimal_passport_artifacts` | verify | verify_standalone_minimal_passport_artifacts |  |
| `src/minimal.rs:1535` | `verify_standalone_minimal_passport_artifacts` | verify | verify_transaction_passport_signature |  |
| `src/minimal.rs:1538` | `verify_standalone_minimal_passport_artifacts` | verify | verify_standalone_minimal_passport_artifacts_bound |  |
| `src/minimal.rs:1549` | `verify_standalone_minimal_passport_artifacts_unchecked_signature` | verify | verify_standalone_minimal_passport_artifacts_unchecked_signature |  |
| `src/minimal.rs:1557` | `verify_standalone_minimal_passport_artifacts_unchecked_signature` | verify | verify_standalone_minimal_passport_artifacts_bound |  |
| `src/minimal.rs:1571` | `verify_standalone_minimal_passport_artifacts_with_transparency_anchors` | verify | verify_standalone_minimal_passport_artifacts_with_transparency_anchors |  |
| `src/minimal.rs:1579` | `verify_standalone_minimal_passport_artifacts_with_transparency_anchors` | verify | verify_transaction_passport_signature |  |
| `src/minimal.rs:1581` | `verify_standalone_minimal_passport_artifacts_with_transparency_anchors` | verify | verify_standalone_minimal_passport_artifacts_bound |  |
| `src/minimal.rs:1592` | `verify_standalone_minimal_passport_artifacts_bound` | verify | verify_standalone_minimal_passport_artifacts_bound |  |
| `src/minimal.rs:1601` | `verify_standalone_minimal_passport_artifacts_bound` | verify | verify_minimal_passport_artifacts_with_anchor_inputs |  |
| `src/runtime_security.rs:77` | `verify_runtime_security_claims` | verify | verify_runtime_security_claims |  |
| `src/runtime_security.rs:80` | `verify_runtime_security_claims` | verify | verify_runtime_security_claims_with_trust |  |
| `src/runtime_security.rs:83` | `verify_runtime_security_claims_with_trust` | verify | verify_runtime_security_claims_with_trust |  |
| `src/runtime_security.rs:101` | `verify_runtime_security_claims_with_trust` | verify | verify_passport_root_and_claim_set_artifacts |  |
| `src/runtime_security.rs:115` | `verify_runtime_security_claims_with_trust` | verify | verify_online_runtime_evidence |  |
| `src/runtime_security.rs:125` | `verify_runtime_security_claims_with_trust` | verify | verify_terminal_receipt_totality |  |
| `src/runtime_security.rs:155` | `verify_online_runtime_evidence` | verify | verify_online_runtime_evidence |  |
| `src/runtime_security.rs:161` | `verify_online_runtime_evidence` | verify | verify_allowed_execution_attempts |  |
| `src/runtime_security.rs:205` | `verify_terminal_receipt_totality` | verify | verify_terminal_receipt_totality |  |
| `src/runtime_security.rs:245` | `verify_terminal_receipt_totality` | verify | verify_allowed_execution_attempts |  |
| `src/runtime_security.rs:251` | `verify_allowed_execution_attempts` | verify | verify_allowed_execution_attempts |  |
| `src/runtime_security.rs:285` | `verify_allowed_execution_attempts` | schema | "chio.trust.root.v1" | `chio.trust.root.v1` |
| `src/runtime_security.rs:559` | `parse_runtime_trust_roots` | schema | "chio.trust.root.v1" | `chio.trust.root.v1` |
| `src/runtime_security/artifacts.rs:33` |  | schema | _SCHEMA: &str =,"chio.runtime.execution-lease-signature.v1" | `RUNTIME_REVOCATION_FRESHNESS_PROOF_SIGNATURE_SCHEMA,RUNTIME_SANDBOX_ATTESTATION_SIGNATURE_SCHEMA,chio.runtime.execution-lease-signature.v1,chio.runtime.revocation-freshness-proof-signature.v1,chio.runtime.sandbox-attestation-signature.v1` |
| `src/runtime_security/artifacts.rs:34` |  | schema | _SCHEMA: &str = | `RUNTIME_REVOCATION_FRESHNESS_PROOF_SIGNATURE_SCHEMA,RUNTIME_SANDBOX_ATTESTATION_SIGNATURE_SCHEMA,RUNTIME_TERMINAL_RECEIPT_SIGNATURE_SCHEMA,chio.runtime.revocation-freshness-proof-signature.v1,chio.runtime.sandbox-attestation-signature.v1` |
| `src/runtime_security/artifacts.rs:35` |  | schema | "chio.runtime.revocation-freshness-proof-signature.v1" | `RUNTIME_SANDBOX_ATTESTATION_SIGNATURE_SCHEMA,RUNTIME_TERMINAL_RECEIPT_SIGNATURE_SCHEMA,chio.runtime.revocation-freshness-proof-signature.v1,chio.runtime.sandbox-attestation-signature.v1,chio.runtime.terminal-receipt-signature.v1` |
| `src/runtime_security/artifacts.rs:36` |  | schema | _SCHEMA: &str = | `RUNTIME_SANDBOX_ATTESTATION_SIGNATURE_SCHEMA,RUNTIME_TERMINAL_RECEIPT_SIGNATURE_SCHEMA,chio.runtime.sandbox-attestation-signature.v1,chio.runtime.terminal-receipt-signature.v1,chio.runtime.tool-server-ack-signature.v1` |
| `src/runtime_security/artifacts.rs:37` |  | schema | "chio.runtime.sandbox-attestation-signature.v1" | `RUNTIME_TERMINAL_RECEIPT_SIGNATURE_SCHEMA,RUNTIME_TRUSTED_TIME_PROOF_SIGNATURE_SCHEMA,chio.runtime.sandbox-attestation-signature.v1,chio.runtime.terminal-receipt-signature.v1,chio.runtime.tool-server-ack-signature.v1` |
| `src/runtime_security/artifacts.rs:38` |  | schema | _SCHEMA: &str = | `RUNTIME_TERMINAL_RECEIPT_SIGNATURE_SCHEMA,RUNTIME_TRUSTED_TIME_PROOF_SIGNATURE_SCHEMA,chio.runtime.terminal-receipt-signature.v1,chio.runtime.tool-server-ack-signature.v1,chio.runtime.trusted-time-proof-signature.v1` |
| `src/runtime_security/artifacts.rs:39` |  | schema | "chio.runtime.terminal-receipt-signature.v1" | `POLICY_ACTIVATION_RECEIPT_SIGNATURE_SCHEMA,RUNTIME_TRUSTED_TIME_PROOF_SIGNATURE_SCHEMA,chio.runtime.terminal-receipt-signature.v1,chio.runtime.tool-server-ack-signature.v1,chio.runtime.trusted-time-proof-signature.v1` |
| `src/runtime_security/artifacts.rs:40` |  | schema | _SCHEMA: &str =,"chio.runtime.tool-server-ack-signature.v1" | `POLICY_ACTIVATION_RECEIPT_SIGNATURE_SCHEMA,RUNTIME_TRUSTED_TIME_PROOF_SIGNATURE_SCHEMA,chio.policy.activation-receipt-signature.v1,chio.runtime.tool-server-ack-signature.v1,chio.runtime.trusted-time-proof-signature.v1` |
| `src/runtime_security/artifacts.rs:41` |  | schema | _SCHEMA: &str = | `POLICY_ACTIVATION_RECEIPT_SIGNATURE_SCHEMA,RUNTIME_ATTACK_SIMULATION_REPORT_SIGNATURE_SCHEMA,RUNTIME_TRUSTED_TIME_PROOF_SIGNATURE_SCHEMA,chio.policy.activation-receipt-signature.v1,chio.runtime.trusted-time-proof-signature.v1` |
| `src/runtime_security/artifacts.rs:42` |  | schema | "chio.runtime.trusted-time-proof-signature.v1" | `POLICY_ACTIVATION_RECEIPT_SIGNATURE_SCHEMA,RUNTIME_ATTACK_SIMULATION_REPORT_SIGNATURE_SCHEMA,chio.policy.activation-receipt-signature.v1,chio.runtime.attack-simulation-report-signature.v1,chio.runtime.trusted-time-proof-signature.v1` |
| `src/runtime_security/artifacts.rs:43` |  | schema | _SCHEMA: &str = | `POLICY_ACTIVATION_RECEIPT_SIGNATURE_SCHEMA,RUNTIME_ATTACK_SIMULATION_REPORT_SIGNATURE_SCHEMA,RUNTIME_CHAOS_RUN_REPORT_SIGNATURE_SCHEMA,chio.policy.activation-receipt-signature.v1,chio.runtime.attack-simulation-report-signature.v1` |
| `src/runtime_security/artifacts.rs:44` |  | schema | "chio.policy.activation-receipt-signature.v1" | `RUNTIME_ATTACK_SIMULATION_REPORT_SIGNATURE_SCHEMA,RUNTIME_CHAOS_RUN_REPORT_SIGNATURE_SCHEMA,chio.policy.activation-receipt-signature.v1,chio.runtime.attack-simulation-report-signature.v1,chio.runtime.chaos-run-report-signature.v1` |
| `src/runtime_security/artifacts.rs:45` |  | schema | _SCHEMA: &str = | `RUNTIME_ATTACK_SIMULATION_REPORT_SIGNATURE_SCHEMA,RUNTIME_CHAOS_RUN_REPORT_SIGNATURE_SCHEMA,SWARM_ROUTE_PLAN_RECEIPT_SIGNATURE_SCHEMA,chio.runtime.attack-simulation-report-signature.v1,chio.runtime.chaos-run-report-signature.v1` |
| `src/runtime_security/artifacts.rs:46` |  | schema | "chio.runtime.attack-simulation-report-signature.v1" | `RUNTIME_CHAOS_RUN_REPORT_SIGNATURE_SCHEMA,SWARM_ROUTE_PLAN_RECEIPT_SIGNATURE_SCHEMA,chio.runtime.attack-simulation-report-signature.v1,chio.runtime.chaos-run-report-signature.v1,chio.swarm.route-plan-receipt-signature.v1` |
| `src/runtime_security/artifacts.rs:47` |  | schema | _SCHEMA: &str = | `RUNTIME_CHAOS_RUN_REPORT_SIGNATURE_SCHEMA,SWARM_ROUTE_PLAN_RECEIPT_SIGNATURE_SCHEMA,chio.runtime.chaos-run-report-signature.v1,chio.swarm.route-plan-receipt-signature.v1` |
| `src/runtime_security/artifacts.rs:48` |  | schema | "chio.runtime.chaos-run-report-signature.v1" | `SWARM_ROUTE_PLAN_RECEIPT_SIGNATURE_SCHEMA,chio.runtime.chaos-run-report-signature.v1,chio.swarm.route-plan-receipt-signature.v1` |
| `src/runtime_security/artifacts.rs:49` |  | schema | _SCHEMA: &str = | `SWARM_ROUTE_PLAN_RECEIPT_SIGNATURE_SCHEMA,chio.swarm.route-plan-receipt-signature.v1` |
| `src/runtime_security/artifacts.rs:50` |  | schema | "chio.swarm.route-plan-receipt-signature.v1" | `chio.swarm.route-plan-receipt-signature.v1` |
| `src/runtime_security/artifacts.rs:449` | `validate_execution_lease` | verify | verify_execution_lease_signature |  |
| `src/runtime_security/artifacts.rs:549` | `validate_execution_lease_context` | verify | verify_task_graph_signature |  |
| `src/runtime_security/artifacts.rs:699` | `validate_execution_lease_context` | verify | verify_join_receipt_signature |  |
| `src/runtime_security/artifacts.rs:741` | `verify_join_receipt_signature` | verify | verify_join_receipt_signature |  |
| `src/runtime_security/artifacts.rs:745` | `verify_join_receipt_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts.rs:750` | `verify_join_receipt_signature` | verify | verify_wrapped | `chio.swarm.join-receipt.v1` |
| `src/runtime_security/artifacts.rs:862` | `validate_policy_activation_receipt` | verify | verify_policy_activation_receipt_signature |  |
| `src/runtime_security/artifacts.rs:934` | `validate_attack_simulation_report` | verify | verify_attack_simulation_report_signature |  |
| `src/runtime_security/artifacts.rs:1000` | `validate_chaos_run_report` | verify | verify_chaos_run_report_signature |  |
| `src/runtime_security/artifacts.rs:1065` | `validate_route_plan_receipt` | verify | verify_route_plan_receipt_signature |  |
| `src/runtime_security/artifacts.rs:1108` | `validate_trust_root` | schema | "chio.trust.root.v1" | `chio.trust.root.v1` |
| `src/runtime_security/artifacts.rs:1131` | `validate_trust_root` | verify | verify_runtime_trust_root_signature |  |
| `src/runtime_security/artifacts.rs:1157` | `verify_runtime_trust_root_signature` | verify | verify_runtime_trust_root_signature |  |
| `src/runtime_security/artifacts.rs:1162` | `verify_runtime_trust_root_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts.rs:1179` | `verify_runtime_trust_root_signature` | verify | verify_wrapped,"chio.trust.root.v1" | `chio.trust.root.v1` |
| `src/runtime_security/artifacts.rs:1189` | `verify_execution_lease_signature` | verify | verify_execution_lease_signature |  |
| `src/runtime_security/artifacts.rs:1193` | `verify_execution_lease_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts.rs:1198` | `verify_execution_lease_signature` | verify | verify_wrapped | `chio.runtime.execution-lease-signature.v1` |
| `src/runtime_security/artifacts.rs:1214` | `verify_task_graph_signature` | verify | verify_task_graph_signature |  |
| `src/runtime_security/artifacts.rs:1218` | `verify_task_graph_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts.rs:1235` | `verify_task_graph_signature` | verify | verify_wrapped | `chio.swarm.task-graph.v1` |
| `src/runtime_security/artifacts.rs:1316` | `verify_route_plan_receipt_signature` | verify | verify_route_plan_receipt_signature |  |
| `src/runtime_security/artifacts.rs:1320` | `verify_route_plan_receipt_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts.rs:1325` | `verify_route_plan_receipt_signature` | verify | verify_wrapped | `SWARM_ROUTE_PLAN_RECEIPT_SIGNATURE_SCHEMA` |
| `src/runtime_security/artifacts.rs:1341` | `verify_policy_activation_receipt_signature` | verify | verify_policy_activation_receipt_signature |  |
| `src/runtime_security/artifacts.rs:1345` | `verify_policy_activation_receipt_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts.rs:1350` | `verify_policy_activation_receipt_signature` | verify | verify_wrapped | `POLICY_ACTIVATION_RECEIPT_SIGNATURE_SCHEMA` |
| `src/runtime_security/artifacts.rs:1366` | `verify_attack_simulation_report_signature` | verify | verify_attack_simulation_report_signature |  |
| `src/runtime_security/artifacts.rs:1370` | `verify_attack_simulation_report_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts.rs:1375` | `verify_attack_simulation_report_signature` | verify | verify_wrapped | `RUNTIME_ATTACK_SIMULATION_REPORT_SIGNATURE_SCHEMA` |
| `src/runtime_security/artifacts.rs:1391` | `verify_chaos_run_report_signature` | verify | verify_chaos_run_report_signature |  |
| `src/runtime_security/artifacts.rs:1395` | `verify_chaos_run_report_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts.rs:1400` | `verify_chaos_run_report_signature` | verify | verify_wrapped | `RUNTIME_CHAOS_RUN_REPORT_SIGNATURE_SCHEMA` |
| `src/runtime_security/artifacts.rs:1631` | `validate_revocation_freshness` | verify | verify_revocation_freshness_signature |  |
| `src/runtime_security/artifacts.rs:1662` | `verify_revocation_freshness_signature` | verify | verify_revocation_freshness_signature |  |
| `src/runtime_security/artifacts.rs:1667` | `verify_revocation_freshness_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts.rs:1672` | `verify_revocation_freshness_signature` | verify | verify_wrapped | `RUNTIME_REVOCATION_FRESHNESS_PROOF_SIGNATURE_SCHEMA` |
| `src/runtime_security/artifacts.rs:1688` |  | schema | _SCHEMA_ID: &str =,"chio.trust.root.v1" | `chio.trust.root.v1` |
| `src/runtime_security/artifacts.rs:1717` | `wrapped_signature` | sign | sign_wrapped |  |
| `src/runtime_security/artifacts.rs:1718` | `wrapped_signature` | key-encoding | signature.to_hex |  |
| `src/runtime_security/artifacts.rs:1728` | `sign_runtime_security_artifact` | sign | sign_runtime_security_artifact |  |
| `src/runtime_security/artifacts.rs:1931` | `self_certifying_public_key` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/runtime_security/artifacts.rs:2068` | `validate_terminal_receipt` | verify | verify_terminal_receipt_signature |  |
| `src/runtime_security/artifacts.rs:2078` | `ensure_runtime_public_key_is_trusted` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/runtime_security/artifacts.rs:2083` | `ensure_runtime_public_key_is_trusted` | key-encoding | _key.to_hex |  |
| `src/runtime_security/artifacts.rs:2087` | `verify_terminal_receipt_signature` | verify | verify_terminal_receipt_signature |  |
| `src/runtime_security/artifacts.rs:2090` | `verify_terminal_receipt_signature` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/runtime_security/artifacts.rs:2095` | `verify_terminal_receipt_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts.rs:2100` | `verify_terminal_receipt_signature` | verify | verify_wrapped | `RUNTIME_TERMINAL_RECEIPT_SIGNATURE_SCHEMA` |
| `src/runtime_security/artifacts/attestations.rs:5` | `verify_sandbox_attestation_signature` | verify | verify_sandbox_attestation_signature |  |
| `src/runtime_security/artifacts/attestations.rs:9` | `verify_sandbox_attestation_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts/attestations.rs:14` | `verify_sandbox_attestation_signature` | verify | verify_wrapped | `RUNTIME_SANDBOX_ATTESTATION_SIGNATURE_SCHEMA` |
| `src/runtime_security/artifacts/attestations.rs:114` | `validate_sandbox_attestation` | verify | verify_sandbox_attestation_signature |  |
| `src/runtime_security/artifacts/attestations.rs:158` | `validate_tool_server_ack` | verify | verify_tool_server_ack_signature |  |
| `src/runtime_security/artifacts/attestations.rs:209` | `validate_trusted_time_proof` | verify | verify_trusted_time_proof_signature |  |
| `src/runtime_security/artifacts/attestations.rs:213` | `verify_tool_server_ack_signature` | verify | verify_tool_server_ack_signature |  |
| `src/runtime_security/artifacts/attestations.rs:217` | `verify_tool_server_ack_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts/attestations.rs:222` | `verify_tool_server_ack_signature` | verify | verify_wrapped | `chio.runtime.tool-server-ack-signature.v1` |
| `src/runtime_security/artifacts/attestations.rs:238` | `verify_trusted_time_proof_signature` | verify | verify_trusted_time_proof_signature |  |
| `src/runtime_security/artifacts/attestations.rs:242` | `verify_trusted_time_proof_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/runtime_security/artifacts/attestations.rs:247` | `verify_trusted_time_proof_signature` | verify | verify_wrapped | `RUNTIME_TRUSTED_TIME_PROOF_SIGNATURE_SCHEMA` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/evidence_graph.rs` | test (inline mod) | 1 | 3 | 3 | 0 | 3 | 4 | `chio.capability.proof.v1`, `chio.proof.first-run.capability-proof.v1`, `chio.trust.root.v1` |
| `src/runtime_security/evidence.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 1 | `chio.receipt.v1`, `chio.transaction.evidence-graph.v1` |
| `tests/claim_set_digest.rs` | test | 1 | 1 | 1 | 0 | 1 | 6 | `chio.transaction-passport.v1`, `chio.transaction.claim-set.v1`, `chio.transaction.evidence-graph.v1`, `chio.transaction.verifier-policy.v1` |
| `tests/cognition_market.rs` | test | 19 | 8 | 13 | 0 | 2 | 9 | `chio.checkpoint_statement.v1`, `chio.finding.status-proof-input.v9`, `chio.foreign_spend.v1`, `chio.proof-room.receipt-evidence.v1`, `chio.transparency.receipt-inclusion-proof.v1` |
| `tests/cognition_market/delivery_transaction_regressions.rs` | test | 5 | 0 | 3 | 0 | 0 | 1 | `chio.transaction.claim-set.v1` |
| `tests/cognition_market/profile_expiry_regression.rs` | test | 11 | 1 | 6 | 0 | 0 | 0 |  |
| `tests/cognition_market/profile_governance_regressions.rs` | test | 2 | 0 | 2 | 0 | 0 | 0 |  |
| `tests/cognition_market/review_thread_regressions.rs` | test | 1 | 1 | 1 | 0 | 0 | 0 |  |
| `tests/original_input.rs` | test | 0 | 0 | 0 | 0 | 0 | 2 | `chio.transaction.evidence-graph.v1`, `chio.transaction.verifier-policy.v1` |
| `tests/transaction_passport.rs` | test | 21 | 70 | 29 | 0 | 20 | 49 | `chio.capability.proof.v1`, `chio.checkpoint_statement.v1`, `chio.external.observation.v1`, `chio.guard.decision.v1`, `chio.policy.bundle.v1`, `chio.proof-room.receipt-evidence.v1`, `chio.receipt.v1`, `chio.request.digest.v1`, `chio.response.digest.v1`, `chio.runtime.observation.v1`, `chio.transaction-passport.v1`, `chio.transaction-passport.v999`, `chio.transaction.claim-set.v1`, `chio.transaction.evidence-graph.v1`, `chio.transaction.verifier-policy.v1`, `chio.transaction.verifier-policy.v999`, `chio.transaction.verifier-report.v1`, `chio.transparency.receipt-inclusion-proof.v1`, `chio.trust.root.v1` |
| `tests/transaction_passport/original_boundary_tests.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/transaction_passport/runtime_security_support.rs` | test | 29 | 2 | 9 | 0 | 6 | 7 | `chio.runtime.execution-lease-signature.v1`, `chio.runtime.revocation-freshness-proof-signature.v1`, `chio.runtime.terminal-receipt-signature.v1`, `chio.runtime.terminal-receipt.v1`, `chio.runtime.trusted-time-proof-signature.v1`, `chio.swarm.route-plan-receipt-signature.v1`, `chio.transaction.claim-set.v1` |
| `tests/transaction_passport/transparency_anchor_edge_tests.rs` | test | 7 | 17 | 0 | 0 | 0 | 12 | `chio.checkpoint_statement.v1`, `chio.policy.bundle.v1`, `chio.transparency.inclusion-proof.v1`, `chio.transparency.inclusion-proof.v2`, `chio.transparency.receipt-inclusion-proof.v1` |
| `tests/transaction_passport/transparency_anchor_tests.rs` | test | 1 | 9 | 1 | 0 | 1 | 2 | `chio.checkpoint_statement.v1`, `chio.transparency.inclusion-proof.v1` |

Read by hand [R] (`TP` = this crate's `src`; abbreviations `EG`, `ART`, `ATT` as in role-table-ruled.md lines 21-23):
- **Passport signer and verifier.** `TP/minimal.rs:153-168` `sign_transaction_passport(passport, keypair)` requires `keypair.public_key()` to equal the issuer parsed from `did:chio:<64 hex>` (`passport_issuer_public_key`, `:296-306`), then `keypair.sign_wrapped(TRANSACTION_PASSPORT_SCHEMA_ID, ..)` and returns `signature.to_hex()`. `verify_transaction_passport_signature` (`:170-190`) requires a nonempty `trusted_root_signer_keys`, signer membership, then `verify_wrapped`. Production callers of the signer are in `chio-cli` (`PF/assemble.rs:120-137`, `PF/export.rs:602`; role-table-ruled line 220; f2-proof-bundles line 53).
- **Checkpoint anchor.** `TP/minimal.rs:1105-1125` reads `kernel_key` hex from a `chio.checkpoint_statement.v1` body and returns `NotEvaluable` when it is not in `trusted_checkpoint_signer_keys`.
- **Minimal governed action (EG).** `TP/evidence_graph.rs:711-753` calls `verify_signed_role_artifact` for four nodes: Capability, TrustRoot, GuardDecision, Receipt. Accepted schemas are the lists at `:1149-1160` (`CAPABILITY_ROLE_SCHEMAS`, `TRUST_ROOT_ROLE_SCHEMAS`, `GUARD_DECISION_ROLE_SCHEMAS`, `RECEIPT_ROLE_SCHEMAS`) and `SIGNED_EVIDENCE_ROLE_SCHEMAS` (`:1165-1173`). Signer keys are self-certifying hex (`minimal_self_certifying_public_key`, `:1258-1268`).
- **Runtime-security artifacts (ART, ATT).** `TP/runtime_security/artifacts.rs` verifies the `chio.runtime.*-signature.v1`, `chio.policy.activation-receipt-signature.v1`, `chio.trust.root.v1` and `chio.swarm.route-plan-receipt-signature.v1` signatures (30 verify rows; keys via `self_certifying_public_key` `:1931` and `ensure_runtime_public_key_is_trusted` `:2078`). It also signs: `wrapped_signature` (`:1709-1719`, `key.sign_wrapped`) and `pub fn sign_runtime_security_artifact(value, keys: &[Keypair])` (`:1728`). Role table: the only caller of the signer is the `chio-cli` fixture re-signer (`PF/fixture_resign.rs:273`; RT lines 152, 197, 217, 225). `ATT` (`artifacts/attestations.rs`) verifies sandbox attestation, tool-server ack and trusted-time proof signatures (`verify_wrapped`, `:14`, `:222`, `:238`).
- **Schema ids.** `TP/ids.rs:1-23` defines 23 schema constants (passport, five `chio.transaction.*`, request digest, policy activation, nine `chio.runtime.*`, four `chio.swarm.*`). `TP/runtime_security/artifacts.rs:33-50` defines the ten `*-signature.v1` constants.
- **Cognition market.** `TP/cognition_market.rs` has 25 verify rows; they call `chio-finding-verifier` and `chio-finding` checks (`verify_signed_profile` `:433`, `verify_signed_verifier_report` `:505`, `verify_signed_purchase_record` `:595`, `verify_pinned_envelope` `:660`, `verify_signed_authority_status` `:860, 949, 1026, 1108`). The key material and schemas are in those crates. Field `cognition_market.rs:119` carries the deleted `chio.finding-status-operator-authorization.v1` envelope (RT line 100).
- `TP/runtime_security/evidence.rs:346` names `chio.receipt.v1` (receipt evidence node).

### `crates/platform/chio-risk-comptroller`

Counts: 4 production rows, 2 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:280` | `validate_risk_report` | schema | "chio.risk.comptroller-report.v1" | `chio.risk.comptroller-report.v1` |
| `src/lib.rs:348` | `validate_risk_report_signature` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/lib.rs:353` | `validate_risk_report_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/lib.rs:360` | `validate_risk_report_signature` | verify | verify_wrapped | `chio.risk.comptroller-report.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/risk_comptroller.rs` | test | 0 | 0 | 2 | 0 | 2 | 0 |  |

Read by hand [R]: `src/lib.rs:327-371` `validate_risk_report_signature(report_value, trusted_authority_keys)` refuses an empty key set (`:331`), parses the signature string `sig-ed25519:<public key hex>:<signature hex>` (`:337-343`), requires the key in the trusted set (`:350`), removes `signature` and calls `verify_wrapped` under `CHIO_RISK_COMPTROLLER_REPORT_V1_SCHEMA` (`:360`). f2-proof-bundles F9 (line 295) names the `sig-ed25519:` label parse. No signer in this crate.

### `crates/platform/chio-commerce-order`

Counts: 49 production rows, 148 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/escrow.rs:422` | `accept` | verify | verify_quote_digest |  |
| `src/escrow.rs:435` | `accept` | verify | verify_reservation |  |
| `src/escrow.rs:464` | `accept` | sign | sign |  |
| `src/escrow.rs:508` | `release` | verify | verify_quote_digest |  |
| `src/escrow.rs:542` | `release` | verify | verify_execution |  |
| `src/escrow.rs:569` | `verify_escrow_ledger` | verify | verify_escrow_ledger |  |
| `src/escrow.rs:629` | `authenticate_offer` | verify | verify_integrity_embedded_key |  |
| `src/escrow.rs:639` | `authenticate_offer` | key-encoding | issuer.to_hex |  |
| `src/escrow.rs:661` | `authenticate_acceptance` | verify | verify_signature |  |
| `src/escrow.rs:716` | `verify_reservation` | verify | verify_reservation |  |
| `src/escrow.rs:827` | `verify_execution` | verify | verify_execution |  |
| `src/escrow.rs:889` | `require_pinned_signature` | verify | verify_signature |  |
| `src/ids.rs:1` |  | schema | _SCHEMA_ID: &str =,"chio.commerce.order-context.v1" | `COMMERCE_MANDATE_ALLOWANCE_LEDGER_SCHEMA_ID,chio.commerce.event-log.v1,chio.commerce.mandate-allowance-ledger.v1,chio.commerce.order-context.v1,chio.commerce.payment-lifecycle.v1` |
| `src/ids.rs:2` |  | schema | _SCHEMA_ID: &str =,"chio.commerce.event-log.v1" | `COMMERCE_MANDATE_ALLOWANCE_LEDGER_SCHEMA_ID,chio.commerce.event-log.v1,chio.commerce.mandate-allowance-ledger.v1,chio.commerce.payment-lifecycle.v1,chio.commerce.protocol-payload.v1` |
| `src/ids.rs:3` |  | schema | _SCHEMA_ID: &str =,"chio.commerce.payment-lifecycle.v1" | `COMMERCE_MANDATE_ALLOWANCE_LEDGER_SCHEMA_ID,chio.commerce.mandate-allowance-ledger.v1,chio.commerce.payment-lifecycle.v1,chio.commerce.protocol-payload.v1,chio.commerce.settlement-packet.v1` |
| `src/ids.rs:4` |  | schema | _SCHEMA_ID: &str = | `COMMERCE_MANDATE_ALLOWANCE_LEDGER_SCHEMA_ID,chio.commerce.mandate-allowance-ledger.v1,chio.commerce.protocol-payload.v1,chio.commerce.provider-passport.v1,chio.commerce.settlement-packet.v1` |
| `src/ids.rs:5` |  | schema | "chio.commerce.mandate-allowance-ledger.v1" | `chio.commerce.mandate-allowance-ledger.v1,chio.commerce.protocol-payload.v1,chio.commerce.provider-passport.v1,chio.commerce.reputation-snapshot.v1,chio.commerce.settlement-packet.v1` |
| `src/ids.rs:6` |  | schema | _SCHEMA_ID: &str =,"chio.commerce.protocol-payload.v1" | `COMMERCE_FEDERATION_TRUST_BUNDLE_SCHEMA_ID,chio.commerce.protocol-payload.v1,chio.commerce.provider-passport.v1,chio.commerce.reputation-snapshot.v1,chio.commerce.settlement-packet.v1` |
| `src/ids.rs:7` |  | schema | _SCHEMA_ID: &str =,"chio.commerce.settlement-packet.v1" | `COMMERCE_FEDERATION_TRUST_BUNDLE_SCHEMA_ID,chio.commerce.federation-trust-bundle.v1,chio.commerce.provider-passport.v1,chio.commerce.reputation-snapshot.v1,chio.commerce.settlement-packet.v1` |
| `src/ids.rs:8` |  | schema | _SCHEMA_ID: &str =,"chio.commerce.provider-passport.v1" | `COMMERCE_FEDERATION_TRUST_BUNDLE_SCHEMA_ID,chio.commerce.federation-trust-bundle.v1,chio.commerce.order-passport.v1,chio.commerce.provider-passport.v1,chio.commerce.reputation-snapshot.v1` |
| `src/ids.rs:9` |  | schema | _SCHEMA_ID: &str =,"chio.commerce.reputation-snapshot.v1" | `COMMERCE_FEDERATION_TRUST_BUNDLE_SCHEMA_ID,chio.commerce.escrow-ledger.v1,chio.commerce.federation-trust-bundle.v1,chio.commerce.order-passport.v1,chio.commerce.reputation-snapshot.v1` |
| `src/ids.rs:10` |  | schema | _SCHEMA_ID: &str = | `COMMERCE_FEDERATION_TRUST_BUNDLE_SCHEMA_ID,chio.commerce.escrow-ledger.v1,chio.commerce.federation-trust-bundle.v1,chio.commerce.order-passport.v1,chio.commerce.reservation-receipt.v1` |
| `src/ids.rs:11` |  | schema | "chio.commerce.federation-trust-bundle.v1" | `chio.commerce.escrow-acceptance.v1,chio.commerce.escrow-ledger.v1,chio.commerce.federation-trust-bundle.v1,chio.commerce.order-passport.v1,chio.commerce.reservation-receipt.v1` |
| `src/ids.rs:12` |  | schema | _SCHEMA_ID: &str =,"chio.commerce.order-passport.v1" | `chio.commerce.escrow-acceptance.v1,chio.commerce.escrow-ledger.v1,chio.commerce.order-passport.v1,chio.commerce.reservation-receipt.v1` |
| `src/ids.rs:13` |  | schema | _SCHEMA_ID: &str =,"chio.commerce.escrow-ledger.v1" | `chio.commerce.escrow-acceptance.v1,chio.commerce.escrow-ledger.v1,chio.commerce.reservation-receipt.v1` |
| `src/ids.rs:14` |  | schema | _SCHEMA_ID: &str =,"chio.commerce.reservation-receipt.v1" | `chio.commerce.escrow-acceptance.v1,chio.commerce.reservation-receipt.v1` |
| `src/ids.rs:15` |  | schema | _SCHEMA_ID: &str =,"chio.commerce.escrow-acceptance.v1" | `chio.commerce.escrow-acceptance.v1` |
| `src/lib.rs:64` |  | schema | _SCHEMA_ID: &str =,"chio.risk.comptroller-report.v1" | `chio.risk.comptroller-report.v1` |
| `src/lib.rs:66` | `verify_commerce_order` | verify | verify_commerce_order |  |
| `src/lib.rs:71` | `verify_commerce_order` | verify | verify_quote_digest |  |
| `src/lib.rs:107` | `verify_commerce_order` | verify | verify_escrow_ledger |  |
| `src/lib.rs:108` | `verify_commerce_order` | verify | verify_coverage_requirement |  |
| `src/lib.rs:113` | `verify_commerce_order` | verify | verify_trust_market_requirement |  |
| `src/lib.rs:217` | `verify_trust_market_requirement` | verify | verify_trust_market_requirement |  |
| `src/lib.rs:308` | `commerce_order_disclosure_policy` | schema | "chio.commerce.order-passport.public-summary.v1" | `chio.commerce.order-passport.public-summary.v1` |
| `src/lib.rs:344` | `verify_coverage_requirement` | verify | verify_coverage_requirement |  |
| `src/lib.rs:441` | `verify_quote_digest` | verify | verify_quote_digest |  |
| `src/payment.rs:62` | `validate_payment_lifecycle` | verify | verify_payment_lifecycle_signature |  |
| `src/payment.rs:172` | `verify_payment_lifecycle_signature` | verify | verify_payment_lifecycle_signature |  |
| `src/payment.rs:189` | `verify_payment_lifecycle_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/payment.rs:199` | `verify_payment_lifecycle_signature` | verify | verify_wrapped | `chio.commerce.payment-lifecycle.v1` |
| `src/payment.rs:219` | `payment_issuer_public_key` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/provider.rs:90` | `validate_provider_passport` | verify | verify_provider_trust_signature | `chio.commerce.provider-passport.v1` |
| `src/provider.rs:152` | `validate_reputation_snapshot` | verify | verify_provider_trust_signature | `chio.commerce.reputation-snapshot.v1` |
| `src/provider.rs:206` | `validate_federation_trust_bundle` | verify | verify_provider_trust_signature | `COMMERCE_FEDERATION_TRUST_BUNDLE_SCHEMA_ID` |
| `src/provider.rs:250` | `verify_provider_trust_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/provider.rs:261` | `verify_provider_trust_signature` | verify | verify_wrapped |  |
| `src/replay.rs:307` | `validate_event_authority_receipt` | verify | verify_integrity_embedded_key |  |
| `src/settlement.rs:170` | `validate_settlement_dispatch_receipt` | verify | verify_integrity_embedded_key |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/escrow_tests.rs` | test | 8 | 13 | 1 | 0 | 2 | 6 | `chio.commerce.escrow-acceptance.v2`, `chio.commerce.escrow-ledger.v0`, `chio.commerce.reservation-receipt.v0` |
| `src/fuzz.rs` | fuzz/kani | 1 | 3 | 1 | 0 | 0 | 0 |  |
| `src/fuzz_tests.rs` | test | 0 | 4 | 0 | 0 | 0 | 0 |  |
| `src/receipt_action_hash_tests.rs` | test | 1 | 3 | 1 | 0 | 0 | 0 |  |
| `tests/commerce_order.rs` | test | 5 | 59 | 2 | 0 | 2 | 7 | `chio.commerce.order-passport.public-summary.v1`, `chio.commerce.order-passport.v1`, `chio.commerce.payment-lifecycle.v1`, `chio.commerce.settlement-packet.v1`, `chio.receipt.v1`, `chio.receipt.v2` |
| `tests/order_passport_escrow_replay.rs` | test | 5 | 5 | 5 | 0 | 2 | 0 | `chio.commerce.escrow-acceptance.v1`, `chio.commerce.payment-lifecycle.v1`, `chio.commerce.reservation-receipt.v1` |
| `tests/support/commerce_fixture.rs` | test | 4 | 0 | 6 | 0 | 2 | 2 | `chio.commerce.event-authority.v1`, `chio.receipt.v1` |

Read by hand [R]:
- **Signer.** `src/escrow.rs:464` `accept` signs the settlement packet: `SignedExportEnvelope::sign(packet, request.settlement_authority)`, where `settlement_authority: &'a Keypair` is a field of the request (`:318`). Schema is the packet's `SCHEMA_ID` (`chio.commerce.settlement-packet.v1`, `src/ids.rs:7`). The caller of `accept` is outside this crate (not read).
- **Pinned verifiers.** `src/escrow.rs` `require_pinned_signature` (`:876-896`; empty set refused, membership, then `verify_signature`) is used for the reservation and execution receipts (`:515`, `:722`, `:834`). `authenticate_offer` (`:625-643`) verifies a `CapabilityToken` with its embedded key and requires the issuer hex to equal the `did:chio:` merchant subject. `authenticate_acceptance` (`:647-661`) requires the acceptance signer to be the token subject.
- `src/payment.rs:172-221`: payment lifecycle signature, trusted set `trusted_payment_signer_keys`, issuer key from `did:chio:<hex>`, `verify_wrapped` under `chio.commerce.payment-lifecycle.v1`.
- `src/provider.rs:238-266` `verify_provider_trust_signature`: tries each key in `trusted_provider_trust_signer_keys` with `verify_wrapped` (provider passport, reputation snapshot, federation trust bundle, `:90, 152, 206`).
- `src/replay.rs:296-312` and `src/settlement.rs:160-176`: kernel receipts checked for `kernel_key` membership in `trusted_event_authority_receipt_kernel_keys`, then `verify_integrity_embedded_key`.
- `src/fuzz.rs` (feature `fuzz`) has 1 sign and 3 verify rows.

### `crates/platform/chio-enterprise-export`

Counts: 28 production rows, 121 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/artifacts.rs:22` |  | schema | _SCHEMA: &str =,"chio.receipt.v1" | `COMMERCE_PROVIDER_SELECTION_REPORT_SCHEMA,chio.commerce.provider-selection-report.v1,chio.enterprise.approval-case.v1,chio.enterprise.control-evidence-map.v1,chio.receipt.v1` |
| `src/artifacts.rs:23` |  | schema | _SCHEMA: &str = | `COMMERCE_PROVIDER_SELECTION_REPORT_SCHEMA,chio.commerce.provider-selection-report.v1,chio.enterprise.approval-case.v1,chio.enterprise.control-evidence-map.v1,chio.enterprise.data-governance-report.v1` |
| `src/artifacts.rs:24` |  | schema | "chio.commerce.provider-selection-report.v1" | `chio.commerce.provider-selection-report.v1,chio.enterprise.approval-case.v1,chio.enterprise.control-evidence-map.v1,chio.enterprise.data-governance-report.v1,chio.enterprise.evidence-export-bundle.v1` |
| `src/artifacts.rs:25` |  | schema | _SCHEMA: &str =,"chio.enterprise.approval-case.v1" | `chio.enterprise.approval-case.v1,chio.enterprise.control-evidence-map.v1,chio.enterprise.data-governance-report.v1,chio.enterprise.evidence-export-bundle.v1,chio.enterprise.telemetry-projection.v1` |
| `src/artifacts.rs:26` |  | schema | _SCHEMA: &str =,"chio.enterprise.control-evidence-map.v1" | `RISK_ADJUDICATION_JURISDICTION_RECEIPT_SCHEMA,chio.enterprise.control-evidence-map.v1,chio.enterprise.data-governance-report.v1,chio.enterprise.evidence-export-bundle.v1,chio.enterprise.telemetry-projection.v1` |
| `src/artifacts.rs:27` |  | schema | _SCHEMA: &str =,"chio.enterprise.data-governance-report.v1" | `RISK_ADJUDICATION_JURISDICTION_RECEIPT_SCHEMA,chio.enterprise.data-governance-report.v1,chio.enterprise.evidence-export-bundle.v1,chio.enterprise.telemetry-projection.v1,chio.risk.adjudication-jurisdiction-receipt.v1` |
| `src/artifacts.rs:28` |  | schema | _SCHEMA: &str =,"chio.enterprise.evidence-export-bundle.v1" | `RISK_ADJUDICATION_JURISDICTION_RECEIPT_SCHEMA,chio.enterprise.evidence-export-bundle.v1,chio.enterprise.telemetry-projection.v1,chio.risk.adjudication-jurisdiction-receipt.v1,chio.risk.guarantee-decision.v1` |
| `src/artifacts.rs:29` |  | schema | _SCHEMA: &str =,"chio.enterprise.telemetry-projection.v1" | `RISK_ADJUDICATION_JURISDICTION_RECEIPT_SCHEMA,chio.enterprise.telemetry-projection.v1,chio.risk.adjudication-jurisdiction-receipt.v1,chio.risk.guarantee-decision.v1,chio.web3-settlement-execution-receipt.v1` |
| `src/artifacts.rs:30` |  | schema | _SCHEMA: &str = | `RISK_ADJUDICATION_JURISDICTION_RECEIPT_SCHEMA,chio.risk.adjudication-jurisdiction-receipt.v1,chio.risk.guarantee-decision.v1,chio.web3-settlement-execution-receipt.v1,chio.web3-settlement-proof-bundle.v1` |
| `src/artifacts.rs:31` |  | schema | "chio.risk.adjudication-jurisdiction-receipt.v1" | `chio.risk.adjudication-jurisdiction-receipt.v1,chio.risk.guarantee-decision.v1,chio.web3-settlement-execution-receipt.v1,chio.web3-settlement-proof-bundle.v1` |
| `src/artifacts.rs:32` |  | schema | _SCHEMA: &str =,"chio.risk.guarantee-decision.v1" | `chio.risk.guarantee-decision.v1,chio.web3-settlement-execution-receipt.v1,chio.web3-settlement-proof-bundle.v1` |
| `src/artifacts.rs:33` |  | schema | _SCHEMA: &str =,"chio.web3-settlement-execution-receipt.v1" | `chio.web3-settlement-execution-receipt.v1,chio.web3-settlement-proof-bundle.v1` |
| `src/artifacts.rs:34` |  | schema | _SCHEMA: &str =,"chio.web3-settlement-proof-bundle.v1" | `chio.web3-settlement-proof-bundle.v1` |
| `src/artifacts.rs:428` | `validate_telemetry_projection` | verify | verify_integrity_embedded_key |  |
| `src/artifacts.rs:550` | `validate_approval_case` | verify | verify_approval_signature |  |
| `src/artifacts.rs:554` | `verify_approval_signature` | verify | verify_approval_signature |  |
| `src/artifacts.rs:566` | `verify_approval_signature` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/artifacts.rs:571` | `verify_approval_signature` | key-encoding | Signature,Signature::from_hex | `chio.enterprise.approval-case.v1` |
| `src/artifacts.rs:573` | `verify_approval_signature` | verify | verify_wrapped | `chio.enterprise.approval-case.v1` |
| `src/evidence.rs:118` | `parse_signed_risk_comptroller_report` | schema | "chio.risk.comptroller-report.v1" | `chio.risk.comptroller-report.v1` |
| `src/lib.rs:70` | `verify_enterprise_export` | verify | verify_enterprise_export |  |
| `src/lib.rs:86` | `verify_enterprise_export` | verify | verify_transaction_passport_signature_with_evidence_graph |  |
| `src/lib.rs:92` | `verify_enterprise_export` | verify | verify_minimal_passport_artifacts |  |
| `src/lib.rs:121` | `verify_enterprise_export` | schema | "chio.enterprise.data-governance-report.v1" | `chio.enterprise.data-governance-report.v1` |
| `src/lib.rs:126` | `verify_enterprise_export` | schema | "chio.enterprise.evidence-export-bundle.v1" | `chio.enterprise.evidence-export-bundle.v1` |
| `src/lib.rs:131` | `verify_enterprise_export` | schema | "chio.enterprise.telemetry-projection.v1" | `chio.enterprise.approval-case.v1,chio.enterprise.telemetry-projection.v1` |
| `src/lib.rs:134` | `verify_enterprise_export` | schema | "chio.enterprise.approval-case.v1" | `chio.enterprise.approval-case.v1,chio.enterprise.control-evidence-map.v1` |
| `src/lib.rs:138` | `verify_enterprise_export` | schema | "chio.enterprise.control-evidence-map.v1" | `chio.enterprise.control-evidence-map.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/enterprise_export.rs` | test | 8 | 60 | 6 | 0 | 6 | 36 | `chio.disclosure.crypto-context-report.v1`, `chio.enterprise.approval-case.v1`, `chio.enterprise.audit-trail.v1`, `chio.enterprise.control-evidence-map.v1`, `chio.enterprise.data-governance-report.v1`, `chio.enterprise.evidence-export-bundle.v1`, `chio.enterprise.leakage-ledger.v1`, `chio.enterprise.telemetry-projection.v1`, `chio.risk.adjudication-jurisdiction-receipt.v1`, `chio.risk.comptroller-report.v1`, `chio.transaction-passport.v1`, `chio.transaction.claim-set.v1`, `chio.transaction.evidence-graph.v1`, `chio.transaction.verifier-policy.v1`, `chio.transaction.verifier-report.v1` |
| `tests/enterprise_export/original_input.rs` | test | 0 | 5 | 0 | 0 | 0 | 0 |  |

Read by hand [R]:
- `src/artifacts.rs:554-580` `verify_approval_signature`: parses `sig-ed25519:<key hex>:<sig hex>` from `approval.signature`, requires the key in `trusted_approval_signer_keys`, then `verify_wrapped` under `chio.enterprise.approval-case.v1` (deleted, RT line 80).
- `src/artifacts.rs:420-432` (`validate_telemetry_projection`): telemetry receipts (`ChioReceipt`) checked with `verify_integrity_embedded_key` only; no kernel key set is consulted at this site.
- `src/lib.rs:86, 92` delegate to `chio-transaction-passport` (`verify_transaction_passport_signature_with_evidence_graph`, `verify_minimal_passport_artifacts`). `src/evidence.rs:113-118` parses the signed risk comptroller report (verified in `chio-risk-comptroller`).
- `src/artifacts.rs:22-34` declares 13 schema constants; `:890-891` accept `chio.web3-settlement-execution-receipt.v1` and `chio.web3-settlement-proof-bundle.v1` as artifact schemas (both deleted, RT lines 230-231).
- No signer in production code.

### `crates/platform/chio-trust-market-context`

Counts: 22 production rows, 99 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/evidence.rs:9` |  | schema | _SCHEMA: &str =,"chio.receipt.v1" | `COMMERCE_PROVIDER_SELECTION_REPORT_SCHEMA,RISK_ADJUDICATION_JURISDICTION_RECEIPT_SCHEMA,chio.commerce.provider-selection-report.v1,chio.receipt.v1,chio.risk.adjudication-jurisdiction-receipt.v1` |
| `src/evidence.rs:10` |  | schema | _SCHEMA: &str = | `COMMERCE_PROVIDER_SELECTION_REPORT_SCHEMA,RISK_ADJUDICATION_JURISDICTION_RECEIPT_SCHEMA,chio.commerce.provider-selection-report.v1,chio.risk.adjudication-jurisdiction-receipt.v1,chio.risk.collateral-position-report.v1` |
| `src/evidence.rs:11` |  | schema | "chio.commerce.provider-selection-report.v1" | `RISK_ADJUDICATION_JURISDICTION_RECEIPT_SCHEMA,chio.commerce.provider-selection-report.v1,chio.risk.adjudication-jurisdiction-receipt.v1,chio.risk.collateral-position-report.v1,chio.risk.guarantee-decision.v1` |
| `src/evidence.rs:12` |  | schema | _SCHEMA: &str = | `RISK_ADJUDICATION_JURISDICTION_RECEIPT_SCHEMA,chio.risk.adjudication-jurisdiction-receipt.v1,chio.risk.collateral-position-report.v1,chio.risk.guarantee-decision.v1` |
| `src/evidence.rs:13` |  | schema | "chio.risk.adjudication-jurisdiction-receipt.v1" | `chio.risk.adjudication-jurisdiction-receipt.v1,chio.risk.collateral-position-report.v1,chio.risk.guarantee-decision.v1` |
| `src/evidence.rs:14` |  | schema | _SCHEMA: &str =,"chio.risk.collateral-position-report.v1" | `chio.risk.collateral-position-report.v1,chio.risk.guarantee-decision.v1` |
| `src/evidence.rs:15` |  | schema | _SCHEMA: &str =,"chio.risk.guarantee-decision.v1" | `chio.risk.guarantee-decision.v1` |
| `src/evidence.rs:301` | `validate_artifact_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/evidence.rs:308` | `validate_artifact_signature` | verify | verify_wrapped |  |
| `src/lib.rs:80` | `verify_trust_market_context` | verify | verify_trust_market_context |  |
| `src/lib.rs:96` | `verify_trust_market_context` | verify | verify_transaction_passport_signature_with_evidence_graph |  |
| `src/lib.rs:102` | `verify_trust_market_context` | verify | verify_minimal_passport_artifacts |  |
| `src/lib.rs:117` | `verify_trust_market_context` | schema | "chio.commerce.provider-discovery-snapshot.v1" | `chio.commerce.provider-discovery-snapshot.v1` |
| `src/lib.rs:123` | `verify_trust_market_context` | schema | "chio.commerce.provider-selection-report.v1" | `chio.commerce.provider-selection-report.v1` |
| `src/lib.rs:129` | `verify_trust_market_context` | schema | "chio.trust.scorecard-snapshot.v1" | `chio.trust.scorecard-snapshot.v1` |
| `src/lib.rs:135` | `verify_trust_market_context` | schema | "chio.trust.reputation-import-report.v1" | `chio.trust.reputation-import-report.v1` |
| `src/lib.rs:141` | `verify_trust_market_context` | schema | "chio.commerce.sla-commitment.v1" | `chio.commerce.sla-commitment.v1` |
| `src/lib.rs:147` | `verify_trust_market_context` | schema | "chio.commerce.sla-performance-report.v1" | `chio.commerce.sla-performance-report.v1` |
| `src/lib.rs:153` | `verify_trust_market_context` | schema | "chio.risk.comptroller-report.v1" | `chio.risk.comptroller-report.v1` |
| `src/lib.rs:159` | `verify_trust_market_context` | schema | "chio.risk.collateral-position-report.v1" | `chio.risk.collateral-position-report.v1` |
| `src/lib.rs:165` | `verify_trust_market_context` | schema | "chio.risk.guarantee-decision.v1" | `chio.risk.guarantee-decision.v1` |
| `src/lib.rs:174` | `verify_trust_market_context` | schema | "chio.risk.adjudication-jurisdiction-receipt.v1" | `chio.risk.adjudication-jurisdiction-receipt.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/trust_market_context.rs` | test | 6 | 49 | 4 | 0 | 3 | 33 | `chio.commerce.provider-discovery-snapshot.v1`, `chio.commerce.provider-selection-report.v1`, `chio.commerce.sla-commitment.v1`, `chio.commerce.sla-performance-report.v1`, `chio.receipt.v1`, `chio.risk.adjudication-jurisdiction-receipt.v1`, `chio.risk.collateral-position-report.v1`, `chio.risk.comptroller-report.v1`, `chio.risk.guarantee-decision.v1`, `chio.transaction-passport.v1`, `chio.transaction.claim-set.v1`, `chio.transaction.evidence-graph.v1`, `chio.transaction.verifier-policy.v1`, `chio.transaction.verifier-report.v1`, `chio.trust.reputation-import-report.v1`, `chio.trust.scorecard-snapshot.v1` |
| `tests/trust_market_context/original_input.rs` | test | 0 | 4 | 0 | 0 | 0 | 0 |  |

Read by hand [R]: `src/evidence.rs:277-318` `validate_artifact_signature(node, value, schema_id, trusted_authority_keys)` parses `sig-ed25519:<key hex>:<sig hex>`, finds the key in `trusted_authority_keys` by `to_hex()` comparison, removes `signature`, and calls `verify_wrapped` under the node's schema id. `verify_trust_market_context` (`src/lib.rs:80-175`) applies it to ten nodes: `chio.commerce.provider-discovery-snapshot.v1` (`:117`), `provider-selection-report` (`:123`), `chio.trust.scorecard-snapshot.v1` (`:129`, deleted), `chio.trust.reputation-import-report.v1` (`:135`, deleted), `sla-commitment` (`:141`), `sla-performance-report` (`:147`), `chio.risk.comptroller-report.v1` (`:153`), `collateral-position-report` (`:159`), `guarantee-decision` (`:165`), `adjudication-jurisdiction-receipt` (`:174`). One key set covers all of them (role-table-ruled line 363). `:96`, `:102` delegate passport checks to `chio-transaction-passport`. No signer in production code.

### `crates/platform/chio-agent-web-interop`

Counts: 26 production rows, 404 test, fuzz or Kani rows, 50 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/artifacts.rs:128` | `validate_envelope` | verify | verify_envelope_signature |  |
| `src/artifacts.rs:260` | `verify_envelope_signature` | verify | verify_envelope_signature |  |
| `src/artifacts.rs:278` | `verify_envelope_signature` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/artifacts.rs:283` | `verify_envelope_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/artifacts.rs:286` | `verify_envelope_signature` | verify | verify_wrapped | `chio.agent-web-proof-envelope.v1` |
| `src/artifacts.rs:288` | `verify_envelope_signature` | schema | "chio.agent-web-proof-envelope.v1" | `chio.agent-web-proof-envelope.v1` |
| `src/artifacts/standard_webhooks.rs:54` | `validate_subject` | verify | verify_signature,verify_signature_ref |  |
| `src/artifacts/standard_webhooks.rs:83` | `verify_signature_ref` | verify | verify_signature,verify_signature_ref |  |
| `src/artifacts/standard_webhooks.rs:101` | `verify_signature_ref` | verify | verify_slice |  |
| `src/interop.rs:588` | `agent_web_passport_scope_sha256` | schema | "chio.agent-web.passport-scope.v1" | `chio.agent-web.passport-scope.v1` |
| `src/interop.rs:645` | `verify_agent_web_interop` | verify | verify_agent_web_interop |  |
| `src/interop.rs:648` | `verify_agent_web_interop` | verify | verify_agent_web_interop_with_trust |  |
| `src/interop.rs:653` | `verify_agent_web_interop_with_trust` | verify | verify_agent_web_interop_with_trust |  |
| `src/interop.rs:657` | `verify_agent_web_interop_with_trust` | verify | verify_agent_web_interop_with_trust_mode |  |
| `src/interop.rs:666` | `verify_agent_web_interop_with_trust_and_consume_replays` | verify | verify_agent_web_interop_with_trust_and_consume_replays |  |
| `src/interop.rs:670` | `verify_agent_web_interop_with_trust_and_consume_replays` | verify | verify_agent_web_interop_with_trust_mode |  |
| `src/interop.rs:675` | `verify_agent_web_interop_with_trust_and_consume_replays_if_report_matches` | verify | verify_agent_web_interop_with_trust_and_consume_replays_if_report_matches |  |
| `src/interop.rs:680` | `verify_agent_web_interop_with_trust_and_consume_replays_if_report_matches` | verify | verify_agent_web_interop_with_trust_mode |  |
| `src/interop.rs:683` | `verify_agent_web_interop_with_trust_mode` | verify | verify_agent_web_interop_with_trust_mode |  |
| `src/interop.rs:699` | `verify_agent_web_interop_with_trust_mode` | verify | verify_transaction_passport_signature_with_evidence_graph |  |
| `src/interop.rs:705` | `verify_agent_web_interop_with_trust_mode` | verify | verify_minimal_passport_artifacts |  |
| `src/interop.rs:725` | `verify_agent_web_interop_with_trust_mode` | schema | "chio.agent-web.external-projection-manifest.v1" | `chio.agent-web.external-projection-manifest.v1` |
| `src/interop.rs:838` | `verify_agent_web_interop_with_trust_mode` | verify | verify_claim_mapping |  |
| `src/interop.rs:880` | `verify_agent_web_interop_with_trust_mode` | schema | "chio.agent-web.interop-verifier-report.v1" | `chio.agent-web.interop-verifier-report.v1` |
| `src/interop.rs:968` | `validate_agent_web_receipt` | verify | verify_integrity_embedded_key |  |
| `src/interop.rs:1243` | `verify_claim_mapping` | verify | verify_claim_mapping |  |

Sigstore, Rekor or cosign references in production code (lines naming them, grouped by file):

| file | lines | count | functions |
|---|---|---|---|
| `src/artifacts.rs` | 454-1175 | 46 | `validate_external_subject`, `expected_external_subject_kind`, `validate_oci_ref_subject`, `validate_sigstore_bundle_subject`, `validate_in_toto_statement_subject` |
| `src/claims.rs` | 33-33 | 1 |  |
| `src/protocols.rs` | 195-199 | 3 |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/artifacts/standard_webhooks.rs` | test (inline mod) | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/agent_web_interop/core_tests.rs` | test | 6 | 69 | 3 | 0 | 0 | 9 | `chio.agent-web-proof-envelope.v1`, `chio.agent-web-proof-envelope.v2`, `chio.agent-web.external-projection-manifest.v1`, `chio.agent-web.interop-verifier-report.v1`, `chio.receipt.v1` |
| `tests/agent_web_interop/envelopes.rs` | test | 0 | 0 | 0 | 0 | 0 | 108 | `chio.agent-web-proof-envelope.v1`, `chio.receipt.v1` |
| `tests/agent_web_interop/error_classes.rs` | test | 2 | 9 | 0 | 0 | 1 | 0 |  |
| `tests/agent_web_interop/manifests_core.rs` | test | 0 | 0 | 0 | 0 | 0 | 32 | `chio.agent-web-proof-envelope.v1`, `chio.agent-web.external-projection-manifest.v1`, `chio.receipt.v1` |
| `tests/agent_web_interop/manifests_extended.rs` | test | 0 | 0 | 0 | 0 | 0 | 32 | `chio.agent-web.external-projection-manifest.v1` |
| `tests/agent_web_interop/original_input.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `tests/agent_web_interop/policy_graph.rs` | test | 3 | 0 | 0 | 0 | 0 | 5 | `chio.transaction.claim-set.v1`, `chio.transaction.evidence-graph.v1`, `chio.transaction.verifier-policy.v1` |
| `tests/agent_web_interop/projection_tests.rs` | test | 0 | 32 | 0 | 0 | 0 | 1 | `chio.agent-web-proof-envelope.v2` |
| `tests/agent_web_interop/protocol_tests.rs` | test | 0 | 59 | 0 | 0 | 0 | 0 |  |
| `tests/agent_web_interop/subjects.rs` | test | 0 | 0 | 0 | 0 | 0 | 3 | `chio.agent-web-proof-envelope.v1`, `chio.commerce.order-context.v1` |
| `tests/agent_web_interop/support.rs` | test | 15 | 2 | 3 | 0 | 6 | 1 | `chio.agent-web-proof-envelope.v1`, `chio.transaction-passport.v1` |

Read by hand [R]:
- `src/artifacts.rs:260-295` `verify_envelope_signature`: parses `sig-ed25519:<key hex>:<sig hex>`, requires `trust.trusts_envelope_sidecar_key` (set `trusted_envelope_sidecar_keys`, `src/interop.rs:69, 446-497`), then `verify_wrapped` under the literal `"chio.agent-web-proof-envelope.v1"` (`:288`, deleted D2, RT line 35).
- `src/artifacts/standard_webhooks.rs:83-101`: Standard Webhooks HMAC-SHA256 (`hmac::Hmac<Sha256>`, `verify_slice`) with a verifier secret from `AgentWebVerifierTrust`. A MAC check, not a signature.
- Sigstore: 50 production lines name Sigstore or Rekor (`src/artifacts.rs:454-1175`, `src/claims.rs:33`, `src/protocols.rs:195-199`). They validate external-subject records by media type and required SHA-256 digests (`validate_sigstore_bundle_subject`; OCI `sigstore_bundle_digest`, and `rekor_inclusion_status` must not self-assert `verified`, `:709-723`). No Sigstore bundle or Rekor proof is cryptographically verified here.
- `src/interop.rs:699, 705` delegate to `chio-transaction-passport`; `:968` checks a `ChioReceipt` with `verify_integrity_embedded_key`; `:725` and `:880` stamp the deleted unsigned ids (RT lines 36-37).
- No signer in production code. `src/artifacts.rs:1175` names `chio.bilateral-cosign-invocation.v1` (not in the registry dump).

## 3. `cutover-wave-items.md` entries naming these crates

### `chio-http-core`

- Line 7: "**Presentation envelope gains `keys`** (wave 3, with `chio-http-core`). `CapabilityPresentationRequest` accepts `{"capability": "<token JSON string>", "caller_proof": "<proof>"}` only before the cutover and refuses `keys`. The wave that moves tokens to key ids adds `keys` to the envelope. Source: `a8a-capability-by-reference.md`." (The item says wave 3; the map puts `chio-http-core` in wave 4.)
- Line 198 (hedged signing rule): applies to every wave. Not checked against this crate.
- No other entry names `chio-http-core` (search for `http-core`).

### Other nine crates

Searched `cutover-wave-items.md` (295 lines) for each crate name and for `chio.yaml`, `signing_key`, `transaction_passport`, `agent-web`, `enterprise`, `trust-market`, `commerce`, `comptroller`, `hosted edge`, `sig-ed25519`, `w4-platform`.
- No entry names `chio-config`, `chio-finding-hosted-edge`, `chio-http-session`, `chio-transaction-passport`, `chio-risk-comptroller`, `chio-commerce-order`, `chio-enterprise-export`, `chio-trust-market-context` or `chio-agent-web-interop`.
- Line 293 ("Wave 4 findings from the chio-docs skeletons", heading line 291) is the `chio-http-core` HttpAuthority item: "**HttpAuthority (w4-platform, chio-http-core).** One `Keypair` signs `chio.http-receipt.v1` (Receipt) and the nonce-retry `CapabilityToken` (Capability) (`authority.rs:1096`). It takes two role keys. `Keypair::generate()` used only to get a public key is deleted." It was added after the `chio-http-core` part above was written.
- Line 294 (same heading): callers of `PublicKey::to_hex` and `ed25519_bytes` "are also in chio-anchor, chio-http-core, chio-acp-proxy and chio-a2a-edge". This family also calls `to_hex()` on keys in production: `chio-finding-hosted-edge` (`src/auth.rs:94, 392, 437`), `chio-commerce-order` (`src/escrow.rs:639`), `chio-trust-market-context` (`src/evidence.rs:300`); those three are not named.
- Lines 258-259 and 284 (comptroller surface report) concern `chio.comptroller.surface-report.v1` in the control plane, not `chio-risk-comptroller`.

## 4. Role-table ids

### `chio-http-core`

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.http-receipt.v1` | `Receipt` | `src/authority.rs:969, 995, 1135`; `src/receipt.rs:196` | `src/authority.rs:1373` is the capability check; receipt verify `src/receipt.rs:260-268`, `:362`, `:377`, `src/evaluation.rs:50` | RT line 109 ("Kernel receipt key of the HTTP authority"); spec 9.1 lines 556-561; registry dump role `none` |
| `chio.receipt.v1` | `Receipt` | `src/receipt.rs:368` | `src/receipt.rs:381` | w1b line 136 |
| capability token (`CHIO_CAPABILITY_SCHEMA`) | `Capability` | `src/authority.rs:1096` (nonce retry, with the same key that signs receipts) | `src/authority.rs:1373` | w1b line 138 |
| `chio.execution_nonce.v1` | `Dispatch` | none in production | test files only (section 2 counts) | w1b line 137; registry dump `dispatch` |

- delete: `chio.regulatory.receipt-export.v1` (`src/regulatory_api.rs:25` schema, `:233-244` sign, `:252-270` verify). RT line 183 (DELETE D1); spec 9.34 line 1331.

### Other nine crates

Sources: role-table-ruled.md (RT) rows, `role-table-registry-dump.txt` (dump) for ids that already had a role, w1b section 11. Spec 9.34 lines are from `pq-spec/spec/CHIO-PQ-1.md` as read on 2026-12-12.

**Kept ids with a sign or verify site here**

| crate | id | role (source) | sign site | verify site |
|---|---|---|---|---|
| `chio-finding-hosted-edge` | `chio.finding.hosted-api-key-lifecycle.v1` | `subject` (dump line 183; not in RT) | `src/lifecycle.rs:287` (`sign_with_backend`, via `issue` `:204`, `revoke` `:259`) | `src/lifecycle.rs:78, 289` |
| `chio-finding-hosted-edge` | capability token | `Capability` (w1b line 138) | none | `src/auth.rs:394` |
| `chio-finding-hosted-edge` | DPoP proof (`DPOP_SCHEMA`) | not settled here | none | `src/auth.rs:613` |
| `chio-transaction-passport` | `chio.transaction-passport.v1` | `ProofBundleIssuer` (RT line 220) | `src/minimal.rs:165` (callers in `chio-cli`) | `src/minimal.rs:170-190` |
| `chio-transaction-passport` | `chio.proof.first-run.trust-roots.v1` | `ProofBundleIssuer` (RT line 169) | none here (`PF/collect.rs:1331`) | `src/evidence_graph.rs:722-729` |
| `chio-transaction-passport` | `chio.checkpoint_statement.v1` | `Checkpoint` (w1b line 141; dump line 58) | none | `src/minimal.rs:1105-1125` (pin check), `:814` |
| `chio-transaction-passport` | `chio.swarm.route-plan-receipt.v1` | `swarm` (dump line 415) | none | not settled (RT line 217 cites `verifier.rs:566` outside this crate) |
| `chio-risk-comptroller` | `chio.risk.comptroller-report.v1` | `subject` (dump line 369); RT line 313 says the four `chio.risk.*` ids stay `Subject` [assumed] | none | `src/lib.rs:327-371` |
| `chio-commerce-order` | `chio.commerce.settlement-packet.v1` | `subject` (dump line 90) | `src/escrow.rs:464` | not found in this crate |
| `chio-commerce-order` | `chio.commerce.payment-lifecycle.v1` | `subject` (dump line 83) | none | `src/payment.rs:199` |
| `chio-commerce-order` | `chio.commerce.provider-passport.v1`, `chio.commerce.reputation-snapshot.v1`, `chio.commerce.federation-trust-bundle.v1` | `subject` (dump lines 86, 88, 79) | none | `src/provider.rs:90, 152, 206` via `:261` |
| `chio-commerce-order` | `chio.commerce.escrow-acceptance.v1` | `subject` (dump line 77) | none | `src/escrow.rs:661` |
| `chio-commerce-order` | `chio.commerce.reservation-receipt.v1`, `chio.commerce.escrow-ledger.v1` | reservation `subject` (dump line 89); escrow-ledger not in the dump | none | `src/escrow.rs:716, 827` via `require_pinned_signature` `:889` |
| `chio-commerce-order` | capability token (offer) | `Capability` (w1b line 138) | none | `src/escrow.rs:629` |
| `chio-commerce-order`, `chio-enterprise-export`, `chio-agent-web-interop` | `chio.receipt.v1` | `Receipt` (w1b line 136) | none | commerce `src/replay.rs:307`, `src/settlement.rs:170`; enterprise `src/artifacts.rs:428`; agent-web `src/interop.rs:968` |
| `chio-trust-market-context` | `chio.commerce.provider-discovery-snapshot.v1`, `provider-selection-report.v1`, `sla-commitment.v1`, `sla-performance-report.v1`; `chio.risk.comptroller-report.v1`, `collateral-position-report.v1`, `guarantee-decision.v1`, `adjudication-jurisdiction-receipt.v1` | `subject` (dump lines 85, 87, 91, 92, 369, 368, 370, 367); RT line 363 asks for the same D2 read at the body freeze | none | `src/evidence.rs:308` via `src/lib.rs:117-174` |

**Deleted ids (spec 9.34) whose code lives here**

`chio-transaction-passport`:
- delete: `chio.capability.proof.v1` (`src/evidence_graph.rs:714-721` verify, `:1149-1152` list; RT line 64; spec line 1260)
- delete: `chio.proof.first-run.capability-proof.v1` (`src/evidence_graph.rs:1151`; RT line 166; spec line 1260)
- delete: `chio.guard.decision.v1` (`src/evidence_graph.rs:730-742`, `:1155-1158`; RT line 108; spec line 1261)
- delete: `chio.proof.first-run.guard-report.v1` (`src/evidence_graph.rs:1157`; RT line 168; spec line 1261)
- delete: `chio.proof-room.receipt-evidence.v1` (`src/evidence_graph.rs:743-753`, `RECEIPT_ROLE_SCHEMAS` `:1159-1160`; RT line 163; spec line 1262)
- delete: `chio.trust.root.v1` (`src/runtime_security/artifacts.rs:1135-1179` verify, `:1740-1751` sign; `src/evidence_graph.rs:1153-1154`; `src/runtime_security.rs:285, 559`; RT line 225; spec line 1262)
- delete: `chio.policy.activation-receipt-signature.v1` (`src/runtime_security/artifacts.rs:44`; verify `:1350-1355` via `:856-862`; sign `:1728, 1801-1812`; RT line 152; spec line 1239) and body tag `chio.policy.activation-receipt.v1` (`src/ids.rs:9`; RT line 153; spec line 1240)
- delete: the eight `chio.runtime.*-signature.v1` ids and their body tags: attack-simulation-report (`artifacts.rs:46`, `ids.rs:18`; RT 197-198), chaos-run-report (`artifacts.rs:48`, `ids.rs:19`; RT 199-200), execution-lease (`artifacts.rs:33`, `ids.rs:10`; RT 201-202), revocation-freshness-proof (`artifacts.rs:35`, `ids.rs:15`; RT 203-204), sandbox-attestation (`artifacts.rs:37`, `ids.rs:16`, `attestations.rs:14`; RT 205-206), terminal-receipt (`artifacts.rs:39`, `ids.rs:13`, terminal verify `:2090`; RT 207-208), tool-server-ack (`artifacts.rs:40`, `ids.rs:11`, `attestations.rs:222`; RT 209-210), trusted-time-proof (`artifacts.rs:42`, `ids.rs:12`, `attestations.rs:238`; RT 211-212). Spec lines 1241-1256.
- delete: `chio.swarm.route-plan-receipt-signature.v1` (`src/runtime_security/artifacts.rs:50`, verify `:1325`, sign `:1786-1797`; RT line 217; spec line 1356)
- delete: `chio.request.digest.v1` (`src/ids.rs:8`; RT line 187; spec line 1359)
- delete: `chio.transparency.inclusion-proof.v1` (`src/minimal.rs:812`, `:1057-1062`; RT line 221; spec line 1329) and `chio.transparency.receipt-inclusion-proof.v1` (`src/minimal.rs:813`, `:1124-1145`; RT line 222; spec line 1330)
- Test-only mentions here, code owned elsewhere: `chio.policy.bundle.v1` (tests; RT line 154, `chio-core-types`), `chio.response.digest.v1` (tests; RT line 188, `chio-core-types`).
- Field `src/cognition_market.rs:119` carries the deleted `chio.finding-status-operator-authorization.v1` (RT line 100); the verifier named for deletion is in `chio-cli` (`PF/env.rs:529-538`).

`chio-enterprise-export`:
- delete: `chio.enterprise.approval-case.v1` (`src/artifacts.rs:25`, verify `:554-580`, `src/lib.rs:134`; RT line 80; spec line 1333)
- delete: `chio.enterprise.control-evidence-map.v1` (`src/artifacts.rs:26`, `src/lib.rs:138`; RT 81; spec 1334), `chio.enterprise.data-governance-report.v1` (`:27`, `lib.rs:121`; RT 82; spec 1335), `chio.enterprise.evidence-export-bundle.v1` (`:28`, `lib.rs:126`; RT 83; spec 1336), `chio.enterprise.telemetry-projection.v1` (`:29`, `lib.rs:131`; RT 84; spec 1337)
- delete: `chio.web3-settlement-execution-receipt.v1` and `chio.web3-settlement-proof-bundle.v1` as accepted artifact schemas (`src/artifacts.rs:33-34, 890-891`; RT lines 230-231; spec lines 1299-1300). Their signer and verifier are in `chio-settle` and `chio-web3`.
- Test-only mention: `chio.disclosure.crypto-context-report.v1` (`tests/enterprise_export.rs:1078, 2109`; RT line 72, code in `chio-disclosure-lineage` and `chio-proof-room`).

`chio-trust-market-context`:
- delete: `chio.trust.scorecard-snapshot.v1` (`src/lib.rs:125-130`; RT line 226; spec line 1343)
- delete: `chio.trust.reputation-import-report.v1` (`src/lib.rs:131-136`, verify `src/evidence.rs:308`; RT line 224; spec line 1342)

`chio-agent-web-interop`:
- delete: `chio.agent-web-proof-envelope.v1` (`src/artifacts.rs:260-295`, key set `src/interop.rs:446-497`; RT line 35; spec line 1339)
- delete: `chio.agent-web.external-projection-manifest.v1` (`src/interop.rs:722-728`; RT 36; spec 1340) and `chio.agent-web.interop-verifier-report.v1` (`src/interop.rs:879-889`; RT 37; spec 1341)

`chio-config`, `chio-http-session`: no role-table id and no deleted id. `chio-finding-hosted-edge`: no deleted id; seven `chio.finding.hosted-*` ids (`src/contracts.rs:10-16`, `src/error.rs:4`, `src/server.rs:48`, `src/auth.rs:573`) are not in the registry dump and have no sign or verify site except the lifecycle id above.

## 5. Doc references

### `chio-http-core`

- `deleted-id-doc-references.md:266`: `spec/CHIO-PQ-1.md:1352:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:519`: `spec/schemas/chio-wire/v1/README.md:346:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:618`: `spec/schemas/chio-wire/v1/regulatory/receipt-export.schema.json:142:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:798`: `spec/schemas/registry.json:4097:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:941`: `spec/schemas/signed-artifact-examples/chio.regulatory.receipt-export.v1/captured-1.json:61:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:942`: `spec/schemas/signed-artifact-examples/chio.regulatory.receipt-export.v1/captured-2.json:5:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:1110`: `spec/schemas/signed-artifact-schemas.json:3482:chio.regulatory.receipt-export.v1`
- `deleted-id-doc-references.md:1244`: `spec/wire-schemas.lock:4983:chio.regulatory.receipt-export.v1`

### Other nine crates

Line numbers below are in `deleted-id-doc-references.md` as read on 2026-12-12 (the file has uncommitted edits in the pq-plan worktree, so its line numbers move). Format: id (count): file (source lines; doc-reference lines).

`chio-transaction-passport`:
- `chio.capability.proof.v1` (10 lines): `spec/CHIO-PQ-1.md` (1275; ref lines 182); `spec/schemas/chio-transaction/v1/capability-proof.schema.json` (9; ref lines 431); `spec/schemas/chio-wire/v1/README.md` (94; ref lines 467); `spec/schemas/chio-wire/v1/transaction/capability-proof-body.schema.json` (4, 30; ref lines 662, 663); `spec/schemas/registry.json` (2454; ref lines 746); `spec/schemas/signed-artifact-examples/chio.capability.proof.v1/captured-1.json` (6; ref lines 847); `spec/schemas/signed-artifact-schemas.json` (211, 215; ref lines 1035, 1036); `spec/wire-schemas.lock` (738; ref lines 1167)
- `chio.guard.decision.v1` (10 lines): `spec/CHIO-PQ-1.md` (1276; ref lines 184); `spec/schemas/chio-transaction/v1/guard-decision.schema.json` (9; ref lines 432); `spec/schemas/chio-wire/v1/README.md` (261; ref lines 499); `spec/schemas/chio-wire/v1/transaction/guard-decision-body.schema.json` (4, 40; ref lines 664, 665); `spec/schemas/registry.json` (3552; ref lines 778); `spec/schemas/signed-artifact-examples/chio.guard.decision.v1/captured-1.json` (9; ref lines 907); `spec/schemas/signed-artifact-schemas.json` (2177, 2181; ref lines 1080, 1081); `spec/wire-schemas.lock` (2863; ref lines 1211)
- `chio.policy.activation-receipt-signature.v1` (7 lines): `spec/CHIO-PQ-1.md` (1254; ref lines 163); `spec/schemas/chio-wire/v1/README.md` (321; ref lines 515); `spec/schemas/chio-wire/v1/policy/activation-receipt-signature.schema.json` (44; ref lines 612); `spec/schemas/registry.json` (3938; ref lines 794); `spec/schemas/signed-artifact-examples/chio.policy.activation-receipt-signature.v1/captured-1.json` (10; ref lines 937); `spec/schemas/signed-artifact-schemas.json` (3222; ref lines 1105); `spec/wire-schemas.lock` (4373; ref lines 1229)
- `chio.policy.activation-receipt.v1` (6 lines): `docs/architecture/transparency/GAP-ANALYSIS.md` (46; ref lines 21); `docs/security/toolchain/wire-schema-duplicates.md` (752; ref lines 75); `spec/CHIO-PQ-1.md` (1255; ref lines 164); `spec/schemas/chio-runtime/v1/policy-activation-receipt.schema.json` (20; ref lines 425); `spec/schemas/registry.json` (975; ref lines 689); `spec/wire-schemas.lock` (4378; ref lines 1230)
- `chio.proof-room.receipt-evidence.v1` (12 lines): `docs/architecture/transparency/GAP-ANALYSIS.md` (53; ref lines 24); `docs/security/toolchain/wire-schema-duplicates.md` (139; ref lines 49); `spec/CHIO-PQ-1.md` (1277; ref lines 186); `spec/PROTOCOL.md` (3889; ref lines 319); `spec/schemas/chio-proof-room/v1/receipt-evidence.schema.json` (18; ref lines 418); `spec/schemas/chio-wire/v1/README.md` (327; ref lines 517); `spec/schemas/chio-wire/v1/proof-room/proof-room-receipt-evidence-body.schema.json` (4; ref lines 613); `spec/schemas/registry.json` (3974; ref lines 796); `spec/schemas/signed-artifact-examples/chio.proof-room.receipt-evidence.v1/captured-3.json` (9; ref lines 939); `spec/schemas/signed-artifact-schemas.json` (3264, 3268; ref lines 1107, 1108); `spec/wire-schemas.lock` (4498; ref lines 1235)
- `chio.proof.first-run.capability-proof.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (757; ref lines 76); `spec/CHIO-PQ-1.md` (1275; ref lines 183); `spec/schemas/chio-proof-room/v1/first-run-capability-proof.schema.json` (20; ref lines 413); `spec/schemas/registry.json` (1149; ref lines 709); `spec/wire-schemas.lock` (4518; ref lines 1238)
- `chio.proof.first-run.guard-report.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (767; ref lines 78); `spec/CHIO-PQ-1.md` (1276; ref lines 185); `spec/schemas/chio-proof-room/v1/first-run-guard-report.schema.json` (21; ref lines 415); `spec/schemas/registry.json` (1155; ref lines 710); `spec/wire-schemas.lock` (4528; ref lines 1240)
- `chio.request.digest.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (163; ref lines 52); `spec/CHIO-PQ-1.md` (1373; ref lines 288); `spec/schemas/chio-transaction/v1/request-digest.schema.json` (9; ref lines 434); `spec/schemas/registry.json` (1323; ref lines 728); `spec/wire-schemas.lock` (5018; ref lines 1245)
- `chio.runtime.attack-simulation-report-signature.v1` (7 lines): `spec/CHIO-PQ-1.md` (1256; ref lines 165); `spec/schemas/chio-wire/v1/README.md` (361; ref lines 525); `spec/schemas/chio-wire/v1/runtime/attack-simulation-report-signature.schema.json` (52; ref lines 652); `spec/schemas/registry.json` (4192; ref lines 804); `spec/schemas/signed-artifact-examples/chio.runtime.attack-simulation-report-signature.v1/captured-1.json` (14; ref lines 954); `spec/schemas/signed-artifact-schemas.json` (3608; ref lines 1117); `spec/wire-schemas.lock` (5203; ref lines 1252)
- `chio.runtime.attack-simulation-report.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (842; ref lines 83); `spec/CHIO-PQ-1.md` (1257; ref lines 166); `spec/schemas/chio-runtime/v1/attack-simulation-report.schema.json` (21; ref lines 422); `spec/schemas/registry.json` (1011; ref lines 695); `spec/wire-schemas.lock` (5208; ref lines 1253)
- `chio.runtime.chaos-run-report-signature.v1` (8 lines): `spec/CHIO-PQ-1.md` (1258; ref lines 167); `spec/schemas/chio-wire/v1/README.md` (362; ref lines 526); `spec/schemas/chio-wire/v1/runtime/chaos-run-report-signature.schema.json` (48; ref lines 653); `spec/schemas/registry.json` (4198; ref lines 805); `spec/schemas/signed-artifact-examples/chio.runtime.chaos-run-report-signature.v1/captured-1.json` (12; ref lines 955); `spec/schemas/signed-artifact-schemas.json` (3615, 4011; ref lines 1118, 1145); `spec/wire-schemas.lock` (5213; ref lines 1254)
- `chio.runtime.chaos-run-report.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (847; ref lines 84); `spec/CHIO-PQ-1.md` (1259; ref lines 168); `spec/schemas/chio-runtime/v1/chaos-run-report.schema.json` (21; ref lines 423); `spec/schemas/registry.json` (1017; ref lines 696); `spec/wire-schemas.lock` (5218; ref lines 1255)
- `chio.runtime.execution-lease-signature.v1` (8 lines): `spec/CHIO-PQ-1.md` (1260; ref lines 169); `spec/schemas/chio-wire/v1/README.md` (363; ref lines 527); `spec/schemas/chio-wire/v1/runtime/execution-lease-signature.schema.json` (93; ref lines 654); `spec/schemas/registry.json` (4204; ref lines 806); `spec/schemas/signed-artifact-examples/chio.runtime.execution-lease-signature.v1/captured-1.json` (19; ref lines 956); `spec/schemas/signed-artifact-examples/chio.runtime.execution-lease-signature.v1/captured-2.json` (21; ref lines 957); `spec/schemas/signed-artifact-schemas.json` (3622; ref lines 1119); `spec/wire-schemas.lock` (5233; ref lines 1256)
- `chio.runtime.execution-lease.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (857; ref lines 85); `spec/CHIO-PQ-1.md` (1261; ref lines 170); `spec/schemas/chio-runtime/v1/execution-lease.schema.json` (37; ref lines 424); `spec/schemas/registry.json` (969; ref lines 688); `spec/wire-schemas.lock` (5238; ref lines 1257)
- `chio.runtime.revocation-freshness-proof-signature.v1` (8 lines): `spec/CHIO-PQ-1.md` (1262; ref lines 171); `spec/schemas/chio-wire/v1/README.md` (366; ref lines 528); `spec/schemas/chio-wire/v1/runtime/revocation-freshness-proof-signature.schema.json` (47; ref lines 655); `spec/schemas/registry.json` (4224; ref lines 807); `spec/schemas/signed-artifact-examples/chio.runtime.revocation-freshness-proof-signature.v1/captured-1.json` (9; ref lines 958); `spec/schemas/signed-artifact-examples/chio.runtime.revocation-freshness-proof-signature.v1/captured-2.json` (11; ref lines 959); `spec/schemas/signed-artifact-schemas.json` (3645; ref lines 1120); `spec/wire-schemas.lock` (5338; ref lines 1258)
- `chio.runtime.revocation-freshness-proof.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (927; ref lines 86); `spec/CHIO-PQ-1.md` (1263; ref lines 172); `spec/schemas/chio-runtime/v1/revocation-freshness-proof.schema.json` (23; ref lines 426); `spec/schemas/registry.json` (999; ref lines 693); `spec/wire-schemas.lock` (5343; ref lines 1259)
- `chio.runtime.sandbox-attestation-signature.v1` (7 lines): `spec/CHIO-PQ-1.md` (1264; ref lines 173); `spec/schemas/chio-wire/v1/README.md` (367; ref lines 529); `spec/schemas/chio-wire/v1/runtime/sandbox-attestation-signature.schema.json` (36; ref lines 656); `spec/schemas/registry.json` (4230; ref lines 808); `spec/schemas/signed-artifact-examples/chio.runtime.sandbox-attestation-signature.v1/captured-1.json` (7; ref lines 960); `spec/schemas/signed-artifact-schemas.json` (3652; ref lines 1121); `spec/wire-schemas.lock` (5358; ref lines 1260)
- `chio.runtime.sandbox-attestation.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (942; ref lines 87); `spec/CHIO-PQ-1.md` (1265; ref lines 174); `spec/schemas/chio-runtime/v1/sandbox-attestation.schema.json` (21; ref lines 427); `spec/schemas/registry.json` (1005; ref lines 694); `spec/wire-schemas.lock` (5363; ref lines 1261)
- `chio.runtime.terminal-receipt-signature.v1` (9 lines): `docs/security/toolchain/wire-schema-duplicates.md` (962; ref lines 88); `spec/CHIO-PQ-1.md` (1266; ref lines 175); `spec/schemas/chio-wire/v1/README.md` (368; ref lines 530); `spec/schemas/chio-wire/v1/runtime/terminal-receipt-signature.schema.json` (31; ref lines 657); `spec/schemas/registry.json` (4236; ref lines 809); `spec/schemas/signed-artifact-examples/chio.runtime.terminal-receipt-signature.v1/captured-1.json` (7; ref lines 961); `spec/schemas/signed-artifact-examples/chio.runtime.terminal-receipt-signature.v1/captured-2.json` (5; ref lines 962); `spec/schemas/signed-artifact-schemas.json` (3659; ref lines 1122); `spec/wire-schemas.lock` (5383; ref lines 1262)
- `chio.runtime.terminal-receipt.v1` (6 lines): `docs/architecture/transparency/GAP-ANALYSIS.md` (47; ref lines 22); `docs/security/toolchain/wire-schema-duplicates.md` (114; ref lines 47); `spec/CHIO-PQ-1.md` (1267; ref lines 176); `spec/schemas/chio-runtime/v1/terminal-receipt.schema.json` (16; ref lines 428); `spec/schemas/registry.json` (993; ref lines 692); `spec/wire-schemas.lock` (5388; ref lines 1263)
- `chio.runtime.tool-server-ack-signature.v1` (7 lines): `spec/CHIO-PQ-1.md` (1268; ref lines 177); `spec/schemas/chio-wire/v1/README.md` (369; ref lines 531); `spec/schemas/chio-wire/v1/runtime/tool-server-ack-signature.schema.json` (35; ref lines 658); `spec/schemas/registry.json` (4242; ref lines 810); `spec/schemas/signed-artifact-examples/chio.runtime.tool-server-ack-signature.v1/captured-1.json` (7; ref lines 963); `spec/schemas/signed-artifact-schemas.json` (3666; ref lines 1123); `spec/wire-schemas.lock` (5393; ref lines 1264)
- `chio.runtime.tool-server-ack.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (967; ref lines 89); `spec/CHIO-PQ-1.md` (1269; ref lines 178); `spec/schemas/chio-runtime/v1/tool-server-ack.schema.json` (20; ref lines 429); `spec/schemas/registry.json` (981; ref lines 690); `spec/wire-schemas.lock` (5398; ref lines 1265)
- `chio.runtime.trusted-time-proof-signature.v1` (7 lines): `spec/CHIO-PQ-1.md` (1270; ref lines 179); `spec/schemas/chio-wire/v1/README.md` (370; ref lines 532); `spec/schemas/chio-wire/v1/runtime/trusted-time-proof-signature.schema.json` (37; ref lines 659); `spec/schemas/registry.json` (4248; ref lines 811); `spec/schemas/signed-artifact-examples/chio.runtime.trusted-time-proof-signature.v1/captured-1.json` (8; ref lines 964); `spec/schemas/signed-artifact-schemas.json` (3673; ref lines 1124); `spec/wire-schemas.lock` (5408; ref lines 1266)
- `chio.runtime.trusted-time-proof.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (211; ref lines 53); `spec/CHIO-PQ-1.md` (1271; ref lines 180); `spec/schemas/chio-runtime/v1/trusted-time-proof.schema.json` (19; ref lines 430); `spec/schemas/registry.json` (987; ref lines 691); `spec/wire-schemas.lock` (5413; ref lines 1267)
- `chio.swarm.route-plan-receipt-signature.v1` (7 lines): `spec/CHIO-PQ-1.md` (1370; ref lines 286); `spec/schemas/chio-wire/v1/README.md` (384; ref lines 535); `spec/schemas/chio-wire/v1/swarm/route-plan-receipt-signature.schema.json` (65; ref lines 661); `spec/schemas/registry.json` (4337; ref lines 814); `spec/schemas/signed-artifact-examples/chio.swarm.route-plan-receipt-signature.v1/captured-1.json` (16; ref lines 965); `spec/schemas/signed-artifact-schemas.json` (3776; ref lines 1128); `spec/wire-schemas.lock` (5738; ref lines 1270)
- `chio.transparency.inclusion-proof.v1` (8 lines): `docs/architecture/transparency/README.md` (177, 208; ref lines 25, 26); `docs/security/toolchain/wire-schema-duplicates.md` (271; ref lines 54); `spec/CHIO-PQ-1.md` (1344; ref lines 258); `spec/PROTOCOL.md` (3369; ref lines 312); `spec/schemas/chio-transparency/v1/inclusion-proof.schema.json` (21; ref lines 436); `spec/schemas/registry.json` (1275; ref lines 725); `spec/wire-schemas.lock` (5823; ref lines 1273)
- `chio.transparency.receipt-inclusion-proof.v1` (7 lines): `docs/architecture/transparency/README.md` (212; ref lines 27); `docs/security/toolchain/wire-schema-duplicates.md` (1017; ref lines 90); `spec/CHIO-PQ-1.md` (1345; ref lines 259); `spec/PROTOCOL.md` (3372; ref lines 313); `spec/schemas/chio-transparency/v1/receipt-inclusion-proof.schema.json` (22; ref lines 437); `spec/schemas/registry.json` (1281; ref lines 726); `spec/wire-schemas.lock` (5828; ref lines 1274)
- `chio.trust.root.v1` (12 lines): `spec/CHIO-PQ-1.md` (1277; ref lines 187); `spec/schemas/chio-trust/v1/trust-root.schema.json` (9; ref lines 443); `spec/schemas/chio-wire/v1/README.md` (395; ref lines 539); `spec/schemas/chio-wire/v1/trust/trust-root-body.schema.json` (4, 39; ref lines 674, 675); `spec/schemas/registry.json` (4410; ref lines 818); `spec/schemas/signed-artifact-examples/chio.proof.first-run.trust-roots.v1/captured-1.json` (19; ref lines 940); `spec/schemas/signed-artifact-examples/chio.trust.root.v1/captured-1.json` (21; ref lines 971); `spec/schemas/signed-artifact-examples/chio.trust.root.v1/captured-2.json` (16; ref lines 972); `spec/schemas/signed-artifact-schemas.json` (3868, 3872; ref lines 1133, 1134); `spec/wire-schemas.lock` (5863; ref lines 1277)

`chio-enterprise-export`:
- `chio.enterprise.approval-case.v1` (11 lines): `docs/security/toolchain/wire-schema-duplicates.md` (65; ref lines 41); `spec/CHIO-PQ-1.md` (1347; ref lines 261); `spec/schemas/chio-enterprise/v1/approval-case.schema.json` (22; ref lines 383); `spec/schemas/chio-wire/v1/README.md` (162; ref lines 476); `spec/schemas/chio-wire/v1/enterprise/enterprise-approval-case-body.schema.json` (4, 55; ref lines 571, 572); `spec/schemas/registry.json` (2906; ref lines 755); `spec/schemas/signed-artifact-examples/chio.enterprise.approval-case.v1/captured-1.json` (14; ref lines 877); `spec/schemas/signed-artifact-schemas.json` (818, 822; ref lines 1050, 1051); `spec/wire-schemas.lock` (1553; ref lines 1183)
- `chio.enterprise.control-evidence-map.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (72; ref lines 42); `spec/CHIO-PQ-1.md` (1348; ref lines 262); `spec/schemas/chio-enterprise/v1/control-evidence-map.schema.json` (16; ref lines 384); `spec/schemas/registry.json` (1095; ref lines 701); `spec/wire-schemas.lock` (1558; ref lines 1184)
- `chio.enterprise.data-governance-report.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (79; ref lines 43); `spec/CHIO-PQ-1.md` (1349; ref lines 263); `spec/schemas/chio-enterprise/v1/data-governance-report.schema.json` (23; ref lines 385); `spec/schemas/registry.json` (1077; ref lines 698); `spec/wire-schemas.lock` (1563; ref lines 1185)
- `chio.enterprise.evidence-export-bundle.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (86; ref lines 44); `spec/CHIO-PQ-1.md` (1350; ref lines 264); `spec/schemas/chio-enterprise/v1/evidence-export-bundle.schema.json` (18; ref lines 386); `spec/schemas/registry.json` (1083; ref lines 699); `spec/wire-schemas.lock` (1568; ref lines 1186)
- `chio.enterprise.telemetry-projection.v1` (5 lines): `docs/security/toolchain/wire-schema-duplicates.md` (93; ref lines 45); `spec/CHIO-PQ-1.md` (1351; ref lines 265); `spec/schemas/chio-enterprise/v1/telemetry-projection.schema.json` (16; ref lines 387); `spec/schemas/registry.json` (1089; ref lines 700); `spec/wire-schemas.lock` (1573; ref lines 1187)
- `chio.web3-settlement-execution-receipt.v1` (25 lines): `docs/architecture/transparency/GAP-ANALYSIS.md` (51; ref lines 23); `docs/security/toolchain/wire-schema-duplicates.md` (49; ref lines 39); `docs/standards/CHIO_CCIP_PROFILE.md` (19; ref lines 125); `docs/standards/CHIO_SETTLE_PROFILE.md` (44; ref lines 140); `docs/standards/CHIO_WEB3_PROFILE.md` (77; ref lines 144); `docs/standards/CHIO_WEB3_SETTLEMENT_RECEIPT_EXAMPLE.json` (2; ref lines 146); `spec/CHIO-PQ-1.md` (1311; ref lines 219); `spec/PROTOCOL.md` (5193, 5232, 5257, 5194, 5233, 5258; ref lines 330, 331, 333, 1290, 1291, 1292); `spec/schemas/chio-web3/v1/settlement-execution-receipt.schema.json` (18; ref lines 448); `spec/schemas/chio-web3/v1/settlement-proof-bundle.schema.json` (637; ref lines 450); `spec/schemas/registry.json` (1173; ref lines 713); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-1.json` (447; ref lines 979); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-2.json` (437; ref lines 985); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-3.json` (501; ref lines 991); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-4.json` (404; ref lines 997); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-5.json` (455; ref lines 1003); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-6.json` (414; ref lines 1009); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-7.json` (300; ref lines 1012); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-8.json` (463; ref lines 1018); `spec/wire-schemas.lock` (6008; ref lines 1280)
- `chio.web3-settlement-proof-bundle.v1` (20 lines): `docs/security/toolchain/wire-schema-duplicates.md` (57; ref lines 40); `spec/CHIO-PQ-1.md` (1312; ref lines 220); `spec/PROTOCOL.md` (5255, 5262; ref lines 332, 334); `spec/schemas/chio-web3/v1/settlement-proof-bundle.schema.json` (25; ref lines 449); `spec/schemas/chio-wire/v1/README.md` (400; ref lines 541); `spec/schemas/chio-wire/v1/web3/web3-settlement-proof-bundle-body.schema.json` (4, 806; ref lines 678, 679); `spec/schemas/registry.json` (4442; ref lines 820); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-1.json` (157; ref lines 974); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-2.json` (159; ref lines 980); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-3.json` (157; ref lines 986); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-4.json` (127; ref lines 992); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-5.json` (178; ref lines 998); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-6.json` (139; ref lines 1004); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-7.json` (157; ref lines 1010); `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-8.json` (185; ref lines 1013); `spec/schemas/signed-artifact-schemas.json` (3919, 3923; ref lines 1137, 1138); `spec/wire-schemas.lock` (6013; ref lines 1281)

`chio-trust-market-context`:
- `chio.trust.reputation-import-report.v1` (10 lines): `spec/CHIO-PQ-1.md` (1356; ref lines 272); `spec/schemas/chio-trust/v1/reputation-import-report.schema.json` (1; ref lines 441); `spec/schemas/chio-wire/v1/README.md` (394; ref lines 538); `spec/schemas/chio-wire/v1/trust/trust-reputation-import-report-body.schema.json` (4, 56; ref lines 672, 673); `spec/schemas/registry.json` (4403; ref lines 817); `spec/schemas/signed-artifact-examples/chio.trust.reputation-import-report.v1/captured-1.json` (11; ref lines 970); `spec/schemas/signed-artifact-schemas.json` (3852, 3856; ref lines 1131, 1132); `spec/wire-schemas.lock` (5853; ref lines 1276)
- `chio.trust.scorecard-snapshot.v1` (10 lines): `spec/CHIO-PQ-1.md` (1357; ref lines 273); `spec/schemas/chio-trust/v1/scorecard-snapshot.schema.json` (1; ref lines 442); `spec/schemas/chio-wire/v1/README.md` (396; ref lines 540); `spec/schemas/chio-wire/v1/trust/trust-scorecard-snapshot-body.schema.json` (4, 114; ref lines 676, 677); `spec/schemas/registry.json` (4417; ref lines 819); `spec/schemas/signed-artifact-examples/chio.trust.scorecard-snapshot.v1/captured-1.json` (43; ref lines 973); `spec/schemas/signed-artifact-schemas.json` (3876, 3880; ref lines 1135, 1136); `spec/wire-schemas.lock` (5868; ref lines 1278)

`chio-agent-web-interop`:
- `chio.agent-web-proof-envelope.v1` (12 lines): `spec/CHIO-PQ-1.md` (1353; ref lines 268); `spec/PROTOCOL.md` (2509; ref lines 309); `spec/schemas/chio-agent-web/v1/proof-envelope.schema.json` (29; ref lines 366); `spec/schemas/chio-wire/v1/README.md` (75; ref lines 457); `spec/schemas/chio-wire/v1/agent-web/agent-web-proof-envelope-body.schema.json` (4, 83; ref lines 546, 547); `spec/schemas/registry.json` (2333; ref lines 736); `spec/schemas/signed-artifact-examples/chio.agent-web-proof-envelope.v1/captured-1.json` (23; ref lines 829); `spec/schemas/signed-artifact-examples/chio.agent-web-proof-envelope.v1/captured-2.json` (26; ref lines 830); `spec/schemas/signed-artifact-schemas.json` (47, 51; ref lines 1023, 1024); `spec/wire-schemas.lock` (228; ref lines 1151)
- `chio.agent-web.external-projection-manifest.v1` (5 lines): `spec/CHIO-PQ-1.md` (1354; ref lines 269); `spec/PROTOCOL.md` (2518; ref lines 310); `spec/schemas/chio-agent-web/v1/external-projection-manifest.schema.json` (23; ref lines 364); `spec/schemas/registry.json` (1101; ref lines 702); `spec/wire-schemas.lock` (233; ref lines 1152)
- `chio.agent-web.interop-verifier-report.v1` (5 lines): `spec/CHIO-PQ-1.md` (1355; ref lines 270); `spec/PROTOCOL.md` (2519; ref lines 311); `spec/schemas/chio-agent-web/v1/interop-verifier-report.schema.json` (19; ref lines 365); `spec/schemas/registry.json` (1107; ref lines 703); `spec/wire-schemas.lock` (238; ref lines 1153)

`chio-config`, `chio-finding-hosted-edge`, `chio-http-session`, `chio-risk-comptroller`, `chio-commerce-order`: no deleted id, so no doc references.

## 6. Facts the skeleton could not settle

### `chio-http-core`

- `HttpAuthority` signs `chio.http-receipt.v1` (Receipt) and a `CapabilityToken` (Capability) with one `Keypair` (`authority.rs:1096`). Under one key per role these are two roles on one key; which key signs the nonce-retry capability after the cutover is not stated in RT or w1b.
- `authority.rs:401, 573` draw `Keypair::generate()` only for a public key (the pattern card a8c fixes elsewhere). a8c does not list `chio-http-core`.
- `cutover-wave-items.md` line 7 places the presentation envelope `keys` in "wave 3, with `chio-http-core`"; the map places the crate in wave 4 (`w4-platform`).
- The order of a8a, a8i-2, a8n against this crate's cutover: none is merged at `2949907fc5`; how much of their code the `w4-platform` card will find on the cutover branch depends on the sync.
- `src/receipt.rs:381` uses `ReceiptCryptoFloor::AllowHybrid`; a1a deletes floors. Not merged at `2949907fc5`.
- `chio-http-core` test targets need `chio-store-sqlite` (`w5-store-sqlite`; map back edge, rule 4).
- Callers of `PublicKey::to_hex` in production (`authority.rs:402, 574`) are not in `cutover-wave-items.md` lines 169-176.

### Other nine crates

- `chio-config` `signing_keypair` (`src/schema.rs:130`) mints a key on the literal `"generate"`. Whether that dev path survives the cutover, and who calls it, is not settled here; a8c does not list `chio-config`.
- `chio-config` parses a 32-byte Ed25519 seed (`from_seed_hex`, `src/schema.rs:132`); the post-cutover form of `kernel.signing_key` in `chio.yaml` is not stated in any card read.
- `chio-finding-hosted-edge` requires `SigningAlgorithm::Ed25519` and checks `is_weak_ed25519` at four places (`src/lifecycle.rs:71-72, 181`; `src/auth.rs:94, 644`; `src/server.rs:121-122`). Its lifecycle id has dump role `subject` but no RT row; which role key signs it after the cutover is not stated.
- The DPoP proof schema verified at `chio-finding-hosted-edge` `src/auth.rs:613` has no role named in RT or w1b as read.
- Four verifiers here parse `sig-ed25519:<key hex>:<sig hex>` strings: `chio-risk-comptroller` `src/lib.rs:337`, `chio-enterprise-export` `src/artifacts.rs:558`, `chio-trust-market-context` `src/evidence.rs:290`, `chio-agent-web-interop` `src/artifacts.rs:264`. f2-proof-bundles F9 names only the first.
- f2-proof-bundles (line 4, 200) calls the passport, risk, trust-market and enterprise crates wave 5; the map puts them in wave 4 (`w4-platform`).
- `sign_runtime_security_artifact` (`chio-transaction-passport` `src/runtime_security/artifacts.rs:1728`) is `pub`; RT names only the `chio-cli` fixture re-signer as caller. Whether the function goes with the deleted ids is not settled here.
- `chio-commerce-order` signs `chio.commerce.settlement-packet.v1` with a caller-supplied `Keypair` (`src/escrow.rs:318, 464`). Its production caller and its verifier were not found in this crate.
- `chio-enterprise-export` checks telemetry receipts with their embedded key only (`src/artifacts.rs:428`), with no kernel-key set at that site.
- `chio.escrow-ledger.v1`, `chio.commerce.order-passport.public-summary.v1`, `chio.agent-web.passport-scope.v1` and `chio.bilateral-cosign-invocation.v1` appear in production code but not in the registry dump.
- Test targets of `chio-transaction-passport`, `chio-enterprise-export`, `chio-trust-market-context` and `chio-agent-web-interop` sign with `Keypair` (see the per-file test counts); the plan for their fixtures is not in this skeleton.
