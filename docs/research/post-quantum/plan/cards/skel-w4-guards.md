# skel-w4-guards: guards, guard policy and WASM guard modules (owner card `w4-guards`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the five crates that `crate-migration-order.md` assigns to `w4-guards`. The two other folders under `crates/guards/` belong to sweep cards of earlier waves; section 2b records their sites. Read with `git ls-tree`, `git show` and `git grep` on `origin/main`, one crate folder at a time. Nothing was built or run.

## 1. Crates

| crate path | purpose (`Cargo.toml` description) | owning card | other cards that touch it |
|---|---|---|---|
| `crates/guards/chio-guards` | "Security guards for the Chio runtime kernel" | `w4-guards` (map line 192) | none found for signatures; dev-dependency `chio-attest-verify` (`Cargo.toml:42`) |
| `crates/guards/chio-data-guards` | "Data layer guards for the Chio runtime kernel (SQL, vector DB, warehouse cost)." | `w4-guards` (map line 201) | none found |
| `crates/guards/chio-external-guards` | "HTTP-backed external guard adapters for Chio guard pipelines" | `w4-guards` (map line 202) | Phase A: a7e (reqwest TLS) |
| `crates/guards/chio-policy` | "HushSpec policy format for the Chio runtime -- parse, validate, merge, evaluate, and compile to Chio guards" | `w4-guards` (map line 207) | Phase A: a1a (floors), a1c (`policy_with_a_retired_floor_member_is_refused_at_load`) |
| `crates/guards/chio-wasm-guards` | "WASM guard runtime for Chio -- load and execute .wasm guard modules with fuel metering" | `w4-guards` (map line 212) | Phase A: a2 (route signers; test `sign_module_round_trips_through_verify_signed_module`), a5; w9 (teardown runs its `--lib` tests apart) |

In `crates/guards/` but not owned by `w4-guards` (owner from `crate-migration-order.md`):

| crate path | purpose | owning card | other cards that touch it |
|---|---|---|---|
| `crates/guards/chio-guard-registry` | "Chio guard OCI registry client with local Sigstore bundle verification and offline cache support" | `w2-sweep` (map line 126) | Phase A: a1a (`Cargo.toml` 21-31, `tests/cosign_under_crypto_floor.rs`), a5, a7e, a8s |
| `crates/guards/chio-predicate-dag` | "Alloc-free three-valued predicate rule DAG evaluator for Chio decision models" | `w1-sweep` (map line 90) | w0 (4 Kani harnesses) |

Direct crypto dependency: `chio-wasm-guards` depends on `ed25519-dalek` (`Cargo.toml`). `chio-guard-registry` depends on `chio-attest-verify` (Sigstore). No other guard crate names `ed25519-dalek`, `p256`, `p384`, `ring` or `sigstore` as a dependency.

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain). "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions, and outside `src/fuzz.rs` (feature `fuzz`) and Kani files. Production rows are listed one per line and include function definitions as well as call sites. Test, fuzz and Kani sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows marked [R] were read by hand.

### `crates/guards/chio-guards`

Counts: 3 production rows, 189 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/action/extractor.rs:119` | `extract_shell_action` | schema | "chio.broker-execute.v1" | `chio.broker-execute.v1` |
| `src/finding_retraction.rs:21` |  | schema | "chio.finding.retraction-resolver.v1" | `chio.finding.retraction-resolver.v1` |
| `src/lib.rs:233` | `identity` | schema | "chio.default-runtime-guard-profile.v1" | `chio.default-runtime-guard-profile.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/action.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 1 | `chio.broker-execute.v1` |
| `src/advisory.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `src/agent_velocity.rs` | test (inline mod) | 1 | 0 | 0 | 11 | 12 | 0 |  |
| `src/behavioral_sequence.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `src/data_flow.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `src/forbidden_path.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `src/internal_network.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `src/mcp_tool.rs` | test (inline mod) | 3 | 0 | 0 | 3 | 3 | 0 |  |
| `src/patch_integrity.rs` | test (inline mod) | 3 | 0 | 0 | 3 | 3 | 0 |  |
| `src/path_allowlist.rs` | test (inline mod) | 6 | 0 | 0 | 7 | 7 | 0 |  |
| `src/pipeline.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `src/secret_leak.rs` | test (inline mod) | 2 | 0 | 0 | 2 | 2 | 0 |  |
| `src/velocity.rs` | test (inline mod) | 1 | 0 | 0 | 23 | 23 | 0 |  |
| `tests/behavioral_profile.rs` | test | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/browser_automation.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/code_execution.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/content_review.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/cua_guards.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/evidence_declarations.rs` | test | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/integration.rs` | test | 0 | 0 | 0 | 1 | 7 | 0 |  |
| `tests/jailbreak.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/memory_governance.rs` | test | 1 | 0 | 0 | 14 | 1 | 0 |  |
| `tests/predicate_dag_guard.rs` | test | 1 | 2 | 0 | 3 | 3 | 0 |  |
| `tests/prompt_injection.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |

Read by hand [R]: `src/predicate_dag/load.rs:4, 43` takes a `chio_weights::VerifiedModelCard` (the Sigstore-verified model card of `chio-weights`, owner `w2-trust`). `src/finding_retraction.rs:195` `verify_entry` checks a memory provenance hash chain, not a signature (left out). `src/response_sanitization/*` `fingerprint` hashes redacted values, not keys (left out). Every `PublicKey::to_hex` call in `src/` (about 60 lines, for example `src/velocity.rs`, `src/agent_velocity.rs`, `src/path_allowlist.rs`) is in a `#[cfg(test)]` module.

### `crates/guards/chio-data-guards`

Counts: 0 production rows, 17 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/sql_guard.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `src/vector_guard.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `src/warehouse_cost_guard.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/err_text.rs` | test | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/sql_guard.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/vector_guard.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |
| `tests/warehouse_cost_guard.rs` | test | 1 | 0 | 0 | 1 | 1 | 0 |  |

Read by hand [R]: `src/structured_classification.rs:195, 418, 621` compute `chio_core::sha256(payload)` digests. No signature site in production code.

### `crates/guards/chio-external-guards`

Counts: 0 production rows, 6 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/lib.rs` | test (inline mod) | 2 | 0 | 0 | 2 | 2 | 0 |  |

Read by hand [R]: production code hashes request content with `sha2` for cache keys (`src/external/azure_content_safety.rs:227`, `bedrock.rs:274`, `threat_intel/safe_browsing.rs:204`, `snyk.rs:218`, `virustotal.rs:250`); API keys are `SecretString`. No signature site.

### `crates/guards/chio-policy`

Counts: 1 production rows, 9 test, fuzz or Kani rows, 10 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/analyze/report.rs:3` |  | schema | _SCHEMA: &str =,"chio.policy-analysis.v1" | `chio.policy-analysis.v1` |

Sigstore, Rekor or cosign references in production code (lines naming them, grouped by file):

| file | lines | count | functions |
|---|---|---|---|
| `src/weights.rs` | 89-170 | 10 | `default`, `disabled`, `required`, `required_with_pin`, `validate` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/compiler/tests.rs` | test | 2 | 0 | 0 | 3 | 2 | 0 |  |
| `src/validate.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 2 | `chio.runtime-attestation.azure-maa.jwt.v1` |

Read by hand [R]: `src/weights.rs:80-170` `WeightsCardConfig` with `mode: WeightsCardRequired` (`Disabled`, `Required`, `RequiredWithPin`) and `issuer_san_regex`, a Fulcio certificate SAN regex "forwarded to `chio_attest_verify::ExpectedIdentity::certificate_identity_regexp`" (`:86-89`). The crate does not depend on `chio-attest-verify`; it only carries the regex. `chio.runtime-attestation.azure-maa.jwt.v1` appears in a test module of `src/validate.rs`.

### `crates/guards/chio-wasm-guards`

Counts: 9 production rows, 88 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/manifest.rs:48` |  | schema | _SCHEMA: &str =,"chio.wasm-module.v1" | `chio.wasm-module.v1` |
| `src/manifest.rs:278` | `verify_signed_module` | verify | verify_signed_module |  |
| `src/manifest.rs:308` | `verify_signed_module` | key-load | VerifyingKey,VerifyingKey::from |  |
| `src/manifest.rs:333` | `verify_signed_module` | verify | verify_strict |  |
| `src/manifest.rs:358` | `verify_guard_signature` | verify | verify_guard_signature |  |
| `src/manifest.rs:390` | `verify_guard_signature` | verify | verify_signed_module |  |
| `src/runtime/wasmtime_backend.rs:128` | `load_signed_guard` | verify | verify_guard_signature |  |
| `src/runtime/wasmtime_backend.rs:1123` | `load_guards_from_policy` | verify | verify_guard_signature |  |
| `src/wiring.rs:64` | `load_wasm_guards` | verify | verify_guard_signature |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/manifest.rs` | test (inline mod) | 2 | 21 | 1 | 9 | 2 | 0 | `chio.wasm-module.v1` |
| `src/runtime.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `src/runtime/wasmtime_backend_tests.rs` | test | 1 | 0 | 0 | 2 | 0 | 0 |  |
| `src/wiring.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/engine_reload.rs` | test | 1 | 0 | 0 | 2 | 0 | 0 |  |
| `tests/escape/aggregate.rs` | test | 1 | 1 | 0 | 2 | 0 | 0 |  |
| `tests/escape/signed_but_malicious.rs` | test | 5 | 3 | 0 | 4 | 0 | 0 |  |
| `tests/policy_driven_loading.rs` | test | 6 | 0 | 0 | 5 | 0 | 0 |  |
| `tests/reload_no_drop_100rps.rs` | test | 1 | 0 | 0 | 2 | 0 | 0 |  |
| `tests/signing_roundtrip.rs` | test | 5 | 0 | 0 | 4 | 0 | 0 |  |
| `tests/spans_emitted.rs` | test | 1 | 1 | 0 | 2 | 0 | 0 |  |

Read by hand [R]:
- `src/manifest.rs:48` `WASM_MODULE_SCHEMA = "chio.wasm-module.v1"`. `signed_module_message` (`:194-205`) builds the wrapper under that id over the canonical statement `{module_hash, module_name, signer_public_key, version}`.
- `verify_signed_module` (`:278-340`): compares the trusted hex key with `signed.signer_public_key` (`:283-290`), checks the SHA-256 of the module, then `ed25519_dalek::VerifyingKey::from_bytes` (`:308`) and `verify_strict` (`:333`).
- `verify_guard_signature` (`:358-424`): `allow_unsigned` with no pinned key loads the module with a warning (`:363-371`); a pinned key with a `.sig` sidecar verifies (`:376-390`); an unpinned sidecar with `allow_unsigned` is ignored (`:408-413`); otherwise refused.
- Callers: `src/runtime/wasmtime_backend.rs:128` (`load_signed_guard`), `:1123` (`load_guards_from_policy`), `src/wiring.rs:64` (`load_wasm_guards`).
- No production signer in this crate; the module signer is in `chio-cli` (`src/guard/publish.rs:183-235`, per `cutover-wave-items.md` line 61).

## 2b. Sites in `crates/guards/` crates owned by other cards

### `crates/guards/chio-guard-registry`

Counts: 18 production rows, 42 test, fuzz or Kani rows, 115 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/offline.rs:197` | `load_guard_with_policy` | verify | verify_cached |  |
| `src/publish.rs:115` | `new` | schema | "chio.guard.config.v1" | `chio.guard.config.v1` |
| `src/pull.rs:78` | `pull_guard_to_cache` | verify | sigstore,verify_sigstore_bundle_before_cache |  |
| `src/pull.rs:124` | `verify_sigstore_bundle_before_cache` | verify | sigstore,verify_sigstore_bundle_before_cache |  |
| `src/pull.rs:141` | `verify_sigstore_bundle_before_cache` | verify | verify_bundle,Sigstore |  |
| `src/verify.rs:273` | `verify_bundle` | verify | verify_bundle |  |
| `src/verify.rs:278` | `verify_bundle` | verify | verify_bundle_report_only |  |
| `src/verify.rs:287` | `verify_bundle_report_only` | verify | verify_bundle_report_only |  |
| `src/verify.rs:293` | `verify_bundle_report_only` | verify | verify_bundle |  |
| `src/verify.rs:299` | `verify_cached_layout` | verify | verify_cached_layout,VerifiedAttestation |  |
| `src/verify.rs:302` | `verify_cached_layout` | verify | verify_bundle |  |
| `src/verify.rs:309` | `verify_cached_layout_report_only` | verify | verify_cached_layout_report_only |  |
| `src/verify.rs:315` | `verify_cached_layout_report_only` | verify | verify_bundle_report_only |  |
| `src/verify.rs:320` | `verify_cached_layout_report` | verify | verify_cached_layout_report |  |
| `src/verify.rs:324` | `verify_cached_layout_report` | verify | verify_cached_layout |  |
| `src/verify.rs:332` | `verify_bytes` | verify | verify_bytes |  |
| `src/verify.rs:339` | `verify_bytes` | verify | verify_bytes |  |
| `src/verify.rs:357` | `verify_dual_mode` | verify | sigstore,verify_sigstore |  |

Sigstore, Rekor or cosign references in production code (lines naming them, grouped by file):

| file | lines | count | functions |
|---|---|---|---|
| `src/cache.rs` | 26-223 | 8 | `write_artifact`, `validate_cached_artifact_layout`, `sigstore_bundle_json_path`, `file_paths`, `artifact_file_paths` |
| `src/lib.rs` | 26-53 | 3 |  |
| `src/oci.rs` | 33-951 | 28 | `pull_sigstore_bundle_referrer`, `sigstore_referrer_descriptor`, `pull_registry_blob`, `sigstore_bundle_descriptor_from_manifest` |
| `src/offline.rs` | 208-280 | 4 | `load_guard_with_policy`, `missing_cache_files` |
| `src/pull.rs` | 8-139 | 28 | `pull_guard_to_cache`, `sigstore_bundle_for_pull`, `verify_sigstore_bundle_before_cache` |
| `src/verify.rs` | 12-408 | 44 | `as_str`, `allow`, `allow_report`, `deny`, `deny_report`, `from_sigstore`, `ed25519_only`, `sigstore_only` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/pull.rs` | test (inline mod) | 0 | 4 | 0 | 0 | 0 | 0 |  |
| `tests/cosign_under_crypto_floor.rs` | test | 0 | 6 | 0 | 0 | 0 | 0 |  |
| `tests/cosign_verify_paths.rs` | test | 0 | 15 | 0 | 0 | 0 | 0 |  |
| `tests/offline_and_dual_mode.rs` | test | 0 | 9 | 0 | 0 | 0 | 0 |  |
| `tests/publish_layer_order.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.guard.config.v1` |
| `tests/zot_integration.rs` | test | 0 | 7 | 0 | 0 | 0 | 0 |  |

Read by hand [R]: `src/verify.rs:255-340` `GuardSigstoreVerifier` (Sigstore bundle verification through `chio-attest-verify`); `verify_dual_mode` (`:348-382`) runs an Ed25519 verifier closure and a Sigstore closure, requires Rekor inclusion (`:383-389`) and equal digest and identity; `src/pull.rs:78, 124-145` verifies the Sigstore bundle before caching; `src/oci.rs` pulls the Sigstore bundle as an OCI referrer. `src/lib.rs:25` re-exports `chio_attest_verify` types. All of it is the Sigstore path that `cutover-wave-items.md` line 61 deletes (`verify.rs` `GuardSigstoreVerifier` `:255-340`, `verify_dual_mode` `:348`, `src/pull.rs:124-145`, `src/publish.rs:97-117`).

### `crates/guards/chio-predicate-dag`

Counts: 0 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

None found. Patterns as in the method note; the crate has no line matching any of them outside comments.

The only `verify_*` names are the Kani harnesses in `src/kani_public_harnesses.rs:78, 86, 150, 177` (property checks, not signatures).

## 3. `cutover-wave-items.md` entries naming these crates

- Line 61, under "**Sigstore leaves Chio: four conversions and the deletion**" (line 58): "**(c) Guard modules** (wave 4, guards; WS6 item 11). ML-DSA-87 publisher signature under `GuardModule` only, over the module statement (`crates/guards/chio-wasm-guards/src/manifest.rs:193-205` ...)". Files named: `chio-wasm-guards/src/manifest.rs:270-340` (`verify_signed_module`: Ed25519 goes) and `:358-424` (`verify_guard_signature`: the `allow_unsigned` branch at `:363` and the unpinned-sidecar branch at `:408-413` deleted); `chio-guard-registry/src/verify.rs` (`GuardSigstoreVerifier` `:255-340`, `verify_dual_mode` `:348`, `GuardVerificationKind`, the Rekor fields, `REKOR_INCLUSION_UNVERIFIED_REASON`), `src/pull.rs:124-145`, `src/publish.rs:97-117`; `chio-cli/src/guard/publish.rs:183-235` and `src/doctor/cosign.rs`; tests `cosign_under_crypto_floor.rs`, `cosign_verify_paths.rs`, `oci_referrer_sigstore.rs` deleted. Trusted set: the manifest's pinned signer becomes a `KeyId`; the host holds `trusted_guard_module_keys` (flag `--trusted-guard-module-key`). Identifiers: `guard_module_trusted_signers_unconfigured`, `guard_module_signer_untrusted`. Required test by lead ruling: `correctly_signed_module_is_admitted`.
- Line 59, "**(a) Model cards** (wave that holds `chio-weights`; then `chio-policy`, `chio-kernel` weights binding, `chio-cli`)": `crates/guards/chio-policy/src/weights.rs` (`issuer_san_regex` `:89` and `WeightsCardRequired::RequiredWithPin` deleted; `Required` needs a non-empty `trusted_model_card_keys` list; a policy with `required` and an empty list fails to load). Tests for this item, line 238: `weights_policy_required_with_an_empty_key_list_fails_to_load` and the other `model_card_*` tests (property row 11).
- Line 34-36, "**Adversarial suite: the Sigstore attack class**": case `-004` ("guard module: approved digest differs from the presented module") is converted to a pinned-key case.
- Line 63, "**(e) The deletion**": runs after (c); acceptance `git grep` for `sigstore|cosign|rekor|fulcio` under `crates` returns nothing, which covers `chio-guard-registry` and `chio-policy/src/weights.rs`.
- Line 198 (hedged signing rule): applies to every wave; not checked against these crates.

## 4. Role-table ids

| id | role | sign site in these crates | verify site in these crates | source |
|---|---|---|---|---|
| `chio.wasm-module.v1` | `GuardModule` | none (signer in `chio-cli` guard publish) | `chio-wasm-guards/src/manifest.rs:278-340` (callers `wasmtime_backend.rs:128, 1123`, `wiring.rs:64`) | w1b section 3.4 line 152; registry dump `guard_module`; spec 9.14 (line 785): "Pinned signer only. `allow_unsigned` and the unpinned-sidecar branch are deleted, with no development exception." |
| `chio.weights.model-card.v1` | `OperatorConfig` | none | consumed, not verified, by `chio-policy/src/weights.rs` (config) and `chio-guards/src/predicate_dag/load.rs:43` (`VerifiedModelCard`) | w1b section 11 line 373; new id, not on main; lands at the body freeze |

Deleted ids (spec section 9.34; the brief's "9.36"):
- `chio.guard.decision.v1` and `chio.proof.first-run.guard-report.v1` are DELETE (D2) in RT lines 108 and 168, but their code is in `crates/platform/chio-transaction-passport/src/evidence_graph.rs` (`:730-742`, `:1155-1158`), owner `w4-platform` by the map. No code in a guards crate.
- No deleted id has code in a guards crate.

Schema strings found in `w4-guards` crates that are not in `role-table-registry-dump.txt`: `chio.broker-execute.v1` (`chio-guards/src/action/extractor.rs:119`, matched as an argument value), `chio.finding.retraction-resolver.v1` (`chio-guards/src/finding_retraction.rs:21`), `chio.default-runtime-guard-profile.v1` (`chio-guards/src/lib.rs:233`), `chio.policy-analysis.v1` (`chio-policy/src/analyze/report.rs:3`). In `chio-guard-registry`: `chio.guard.config.v1` (`src/publish.rs:115`).

## 5. Doc references

`deleted-id-doc-references.md` lines for the guard-decision ids (code in `chio-transaction-passport`, listed here because they are guard features):

- `deleted-id-doc-references.md:184`: `spec/CHIO-PQ-1.md:1276:chio.guard.decision.v1`
- `deleted-id-doc-references.md:441`: `spec/schemas/chio-transaction/v1/guard-decision.schema.json:9:chio.guard.decision.v1`
- `deleted-id-doc-references.md:508`: `spec/schemas/chio-wire/v1/README.md:261:chio.guard.decision.v1`
- `deleted-id-doc-references.md:683`: `spec/schemas/chio-wire/v1/transaction/guard-decision-body.schema.json:4:chio.guard.decision.v1`
- `deleted-id-doc-references.md:684`: `spec/schemas/chio-wire/v1/transaction/guard-decision-body.schema.json:40:chio.guard.decision.v1`
- `deleted-id-doc-references.md:798`: `spec/schemas/registry.json:3552:chio.guard.decision.v1`
- `deleted-id-doc-references.md:935`: `spec/schemas/signed-artifact-examples/chio.guard.decision.v1/captured-1.json:9:chio.guard.decision.v1`
- `deleted-id-doc-references.md:1116`: `spec/schemas/signed-artifact-schemas.json:2177:chio.guard.decision.v1`
- `deleted-id-doc-references.md:1117`: `spec/schemas/signed-artifact-schemas.json:2181:chio.guard.decision.v1`
- `deleted-id-doc-references.md:1252`: `spec/wire-schemas.lock:2863:chio.guard.decision.v1`
- `deleted-id-doc-references.md:78`: `docs/security/toolchain/wire-schema-duplicates.md:767:chio.proof.first-run.guard-report.v1`
- `deleted-id-doc-references.md:185`: `spec/CHIO-PQ-1.md:1276:chio.proof.first-run.guard-report.v1`
- `deleted-id-doc-references.md:424`: `spec/schemas/chio-proof-room/v1/first-run-guard-report.schema.json:21:chio.proof.first-run.guard-report.v1`
- `deleted-id-doc-references.md:730`: `spec/schemas/registry.json:1155:chio.proof.first-run.guard-report.v1`
- `deleted-id-doc-references.md:1287`: `spec/wire-schemas.lock:4528:chio.proof.first-run.guard-report.v1`

No line in that file names `chio.wasm-module.v1` (it is not deleted).

## 6. Facts the skeleton could not settle

- Owner split: `cutover-wave-items.md` line 61 puts the guard-module Sigstore removal in "wave 4, guards", but `crate-migration-order.md` assigns `chio-guard-registry` to `w2-sweep` (wave 2). The registry's Sigstore code (`verify.rs`, `pull.rs`, `publish.rs`, `oci.rs`, `cache.rs`) therefore sits in a wave 2 crate. Which card deletes it is not settled by either file.
- `chio-guard-registry` depends on `chio-attest-verify`; the map places `chio-attest-verify` and the Sigstore deletion (item (e), "last") relative to wave 2 was not checked.
- Key holder of `GuardModule` is "Open at the freeze" (spec 9.14).
- Spec 9.14 says "The strict path on main admits nothing." On `2949907fc5`, `verify_guard_signature` with a pinned key and a sidecar does verify (`manifest.rs:376-390`); which "strict path" the spec means was not read.
- Whether `chio-policy` keeps any Sigstore type after item (a) depends on the `chio-weights` card (`w2-trust`); `chio-policy` itself only carries the regex.
- `chio-guards` test targets need `chio-store-sqlite` (`w5-store-sqlite`; map back edge, rule 4).
- `chio-wasm-guards` test files hold 88 site rows (`tests/signing_roundtrip.rs`, `tests/policy_driven_loading.rs`, `tests/escape/signed_but_malicious.rs`, others) that sign with Ed25519 keys; which of them a2 already moved to the signing trait was not checked.
