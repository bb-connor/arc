# skel-w5-tooling: `chio-conformance` (owner card `w5-tooling`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: `crates/tooling/chio-conformance`, the one crate `crate-migration-order.md` gives `w5-tooling` (map lines 47, 226). The folder holds two packages: `chio-conformance` and the nested `chio-conformance-verdict-matrix` (`verdict_matrix/`). `skel-w7-tests.md` already lists this folder's crypto sites (its abbreviation `CF`): section 1 lines 21-22, section 2.7 (`CF/src`, lines 105-129), section 2.8 (`CF/tests`, `CF/vectors`, `CF/verdict_matrix`, `Cargo.toml` dependencies; lines 131-182), and its sections 3 to 5 (lines 184-227). This skeleton cites those rows and does not repeat them; it lists only what `skel-w7-tests.md` does not cover. Read with `git show`, `git grep` and `git ls-tree` on `origin/main` in this one folder. Nothing was built or run.

## 1. Crates

| crate path | purpose (`Cargo.toml` description) | wave | map hits | owning card | other cards that touch it |
|---|---|---|---|---|---|
| `crates/tooling/chio-conformance` | "Scenario loading and report generation for Chio cross-language conformance" | 5 | 126 (map line 226) | `w5-tooling` | Phase A: a8c (`src/runner.rs:110`, a8c section at line 74), a8a-7 (`verdict_matrix` drivers; adds the new `src/bin/chio_verdict_matrix_issue.rs`), a8a-3a to a8a-3d, a8a-4, a8h (verdict matrix drivers), a1a (threat tests, `Cargo.toml`; 12 mentions), a7e, a7g, a7c, a8e (dependencies), a2 (runs the `b4_bilateral_dsse_*` tests), w2d (`tests/frost_quorum.rs`, `Cargo.toml:133`; w2d line 240), w4i (iroh lines, `tests/metrics_registry_consumed.rs`), a8u, a8p, a8b, a8i-1a, w3a (one mention each). `skel-w7-tests.md` (wave 7) also lists the folder's tests and vectors. |
| `crates/tooling/chio-conformance/verdict_matrix` (nested package `chio-conformance-verdict-matrix`) | "Scenario corpus and drivers for Chio cross-SDK verdict comparison" | in the same map row | in the 126 | `w5-tooling` (the map has no separate row) | a8a-7 (owns the drivers and the issuer binary), a8a-3a to a8a-3d, a8a-4, a8h |

Binaries (`Cargo.toml:33-51`): `chio-conformance-report`, `chio-conformance-runner`, `chio-native-conformance-runner`, `chio-native-conformance-fixture`, `chio-econsim-runner`.

Map back edges (map lines 252-253): `chio-conformance` (wave 5) is used by `chio-api-protect` (`w6-products`) and `chio-mcp-remote` (`w6-protocol`). Dependencies (map line 226): `chio-core-types`, `chio-kernel`, `chio-selective-disclosure`, `chio-store-sqlite`, `chio-trace-validate`, `chio-workflow`. Crypto dependencies are in `skel-w7-tests.md` line 182 (`frost-ed25519` dev, `p256`, `iroh` with `tls-ring`).

No card in `cards/a4*.md` or `a6-suite-crates-crosscheck.md` names this crate.

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain). "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions, and outside `src/fuzz.rs` (feature `fuzz`) and Kani files. Production rows are listed one per line and include function definitions as well as call sites. Test, fuzz and Kani sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows marked [R] were read by hand.

### `crates/tooling/chio-conformance`

Counts: 49 production rows, 558 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

**Production rows already in `skel-w7-tests.md` section 2.7 (25 of 49):** `src/bin/chio_econsim_runner.rs:151, 211`; `src/econsim.rs:8, 218, 231`; `src/native_suite.rs:812, 814, 848, 870, 1080, 1097, 1104, 1110, 1162, 1504, 1535, 1539, 1543, 1547, 1551, 1581, 1639, 1756`; `src/peers.rs:19`; `src/runner.rs:110`. Section 2.7 also lists `src/native_suite.rs:39-40` (checked-in observer key file) and `:889-893` (trace observer signer), which this script did not match.

**Production rows not in `skel-w7-tests.md` (24):**

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/bin/chio_econsim_runner.rs:174` | `run` | key-encoding | public_key().to_hex | `ECONSIM_QUALIFICATION_MATRIX_SCHEMA` |
| `src/bin/chio_econsim_runner.rs:296` | `validate_corpus` | schema | "chio.econsim.corpus-manifest.v1" | `chio.econsim.corpus-manifest.v1` |
| `src/econsim.rs:7` |  | schema | _SCHEMA: &str =,"chio.econsim.scenario-result.v1" | `chio.econsim.qualification-matrix.v1,chio.econsim.scenario-result.v1` |
| `src/native_suite.rs:340` | `run_native_conformance_suite` | key-encoding | _key.to_hex |  |
| `src/native_suite.rs:1005` | `trace_request` | key-encoding | public_key().to_hex |  |
| `verdict_matrix/drivers/lambda/src/lib.rs:44` |  | schema | _SCHEMA: &str =,"chio.verdict-matrix.scenario.v1" | `chio.verdict-matrix.scenario.v1` |
| `verdict_matrix/src/diff_oracle.rs:183` | `verify_manifest_corpus_hash` | verify | verify_manifest_corpus_hash |  |
| `verdict_matrix/src/driver.rs:467` | `evaluate_scenario` | key-gen | Keypair,generate,Keypair::generate |  |
| `verdict_matrix/src/driver.rs:485` | `evaluate_scenario` | key-encoding | subject.to_hex |  |
| `verdict_matrix/src/driver.rs:620` | `kernel_config` | key-gen | Keypair,generate,Keypair::generate |  |
| `verdict_matrix/src/driver.rs:751` | `evaluate_replay_scenario` | verify | verify_fresh_nonce |  |
| `verdict_matrix/src/driver.rs:758` | `evaluate_replay_scenario` | verify | verify_duplicate_nonce |  |
| `verdict_matrix/src/driver.rs:765` | `evaluate_replay_scenario` | verify | verify_stale_nonce |  |
| `verdict_matrix/src/driver.rs:785` | `verify_fresh_nonce` | verify | verify_fresh_nonce |  |
| `verdict_matrix/src/driver.rs:797` | `verify_fresh_nonce` | verify | verify_presented_execution_nonce |  |
| `verdict_matrix/src/driver.rs:807` | `verify_duplicate_nonce` | verify | verify_duplicate_nonce |  |
| `verdict_matrix/src/driver.rs:819` | `verify_duplicate_nonce` | verify | verify_presented_execution_nonce |  |
| `verdict_matrix/src/driver.rs:826` | `verify_duplicate_nonce` | verify | verify_presented_execution_nonce |  |
| `verdict_matrix/src/driver.rs:836` | `verify_stale_nonce` | verify | verify_stale_nonce |  |
| `verdict_matrix/src/driver.rs:849` | `verify_stale_nonce` | verify | verify_presented_execution_nonce |  |
| `verdict_matrix/src/driver.rs:854` | `verify_stale_nonce` | verify | verify_presented_execution_nonce |  |
| `verdict_matrix/src/driver.rs:873` | `nonce_binding` | key-encoding | subject.to_hex |  |
| `verdict_matrix/src/lib.rs:7` |  | schema | _SCHEMA: &str =,"chio.verdict-matrix.manifest.v1" | `chio.verdict-matrix.manifest.v1,chio.verdict-matrix.scenario.v1` |
| `verdict_matrix/src/lib.rs:8` |  | schema | _SCHEMA: &str =,"chio.verdict-matrix.scenario.v1" | `chio.verdict-matrix.scenario.v1` |

Read by hand [R]:
- `src/bin/chio_econsim_runner.rs:149-152` reads the `--signing-seed` file and parses it with `Keypair::from_seed_hex`; `:174` writes `runner_key_id: signer.public_key().to_hex()` into `EconsimHarnessProvenance`; `:211` signs the matrix. The key id is the hex public key.
- `src/econsim.rs:7` `ECONSIM_SCENARIO_RESULT_SCHEMA = "chio.econsim.scenario-result.v1"` and `src/bin/chio_econsim_runner.rs:296` `"chio.econsim.corpus-manifest.v1"` are body tags; no signature is made over them in this crate.
- `src/native_suite.rs:340` writes the trace observer's trusted public key (`trusted_key.to_hex()`) to the `observer_key_output` file; `:1005` sets `agent_id` to `subject.public_key().to_hex()`.
- `verdict_matrix/src/driver.rs:467` draws `Keypair::generate()` for the scenario subject; `:620` `kernel_config()` gives the kernel a fresh `Keypair::generate()` per scenario with `ca_public_keys: vec![]`. Capabilities are issued by the kernel (`issue_capability`, `:470`).
- `verdict_matrix/src/driver.rs:751-854`: `verify_fresh_nonce`, `verify_duplicate_nonce`, `verify_stale_nonce` call the kernel's `verify_presented_execution_nonce(nonce, &binding)` (`:797, 819, 826, 849, 854`); the execution nonce is the kernel-signed `chio.execution_nonce.v1`. `:873` `nonce_binding` sets `subject_id` from `capability.subject.to_hex()`.
- `verdict_matrix/src/diff_oracle.rs:183` `verify_manifest_corpus_hash` checks a file count and corpus hash; no signature.
- `verdict_matrix/src/lib.rs:7-8` (`chio.verdict-matrix.manifest.v1`, `chio.verdict-matrix.scenario.v1`) and `verdict_matrix/drivers/lambda/src/lib.rs:44` (`SCENARIO_SCHEMA`) are unsigned corpus tags.

**Test rows:** the per-file counts for `src/econsim.rs`, `src/native_suite/tests.rs`, `src/runner.rs` and every `tests/` file named in `skel-w7-tests.md` section 2.8 are not repeated. Test files the script matched that section 2.8 does not name:

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/active_defense/partial_rollback.rs` | test | 1 | 0 | 0 | 0 | 0 | 0 |  |
| `tests/cross_surface.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.cross_surface_conformance.negative.v1` |
| `tests/r_t03_recursive_swarm_conformance.rs` | test | 0 | 2 | 1 | 0 | 1 | 0 |  |
| `tests/r_t03_runtime_edge_matrix.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.runtime-edge-conformance.v1` |
| `tests/ssrf_external_guard_api_protect_dispatch.rs` | test | 0 | 0 | 6 | 0 | 0 | 0 |  |
| `tests/ssrf_openapi_bridge_oversize_response_after_dispatch.rs` | test | 0 | 0 | 1 | 0 | 1 | 0 |  |
| `tests/ssrf_oversize_response_rejected.rs` | test | 0 | 0 | 2 | 0 | 2 | 0 |  |
| `tests/threats/device_key_extraction.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `tests/threats/mobile_attestation_replay.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `tests/threats/play_integrity_token_replay.rs` | test | 0 | 6 | 0 | 0 | 0 | 0 |  |
| `tests/vectors_schema_pair.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 |  |
| `tests/wit_0_2_0_fixtures.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.guard.wit.fixture.v1` |
| `tests/x402_payment_does_not_authorize_tool_call.rs` | test | 0 | 1 | 1 | 0 | 1 | 0 |  |
| `verdict_matrix/drivers/lambda/src/lib.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 1 | `chio.verdict-matrix.scenario.v1` |
| `verdict_matrix/src/lib.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 2 | `chio.verdict-matrix.manifest.v1`, `chio.verdict-matrix.scenario.v1` |

Read by hand [R] (test files above):
- `tests/r_t03_recursive_swarm_conformance.rs:87, 93, 145`: `PublicKey::from_hex` trusted witness keys, `verify_swarm_authority_bundle` (signer in `chio-swarm-authority`).
- `tests/x402_payment_does_not_authorize_tool_call.rs:58, 107`: `PublicKey::from_hex` bundle signer, `verify_public_settlement_proof`.
- `tests/threats/device_key_extraction.rs`, `mobile_attestation_replay.rs`, `play_integrity_token_replay.rs`: `verify_app_attest`, `verify_play_integrity`, `verify_play_integrity_and_consume` (mobile attestation verifiers from other crates).
- `tests/ssrf_oversize_response_rejected.rs:50, 85` and `tests/ssrf_openapi_bridge_oversize_response_after_dispatch.rs:52`: `Keypair::from_seed(&[44u8; 32])`, `[43u8; 32]` public keys in test config. `tests/ssrf_external_guard_api_protect_dispatch.rs:215-356`: `signer_seed_file: None`, `signer_seed_hex: None` fields only (no key).
- `tests/active_defense/partial_rollback.rs:57`: a test port's `sign_and_append` for receipt append.
- `tests/cross_surface.rs`, `tests/r_t03_runtime_edge_matrix.rs`, `tests/wit_0_2_0_fixtures.rs`, `tests/vectors_schema_pair.rs` and the two `verdict_matrix` inline test modules: schema tags only.

## 3. `cutover-wave-items.md` entries naming this crate

Already quoted in `skel-w7-tests.md` section 3 (lines 184-195): line 40 ("Not checked: ... conformance cases outside the folders named here") and line 225 ("**Wave 7 (conformance):** `protocol_primitives_authority_bindings.rs:392`."). Not quoted there:
- Line 268, `## Wave 7 findings from the chio-docs skeletons (2026-12-12)`, bullet **Tests**: "regenerate the wrapper vectors without the deleted ids (wave 8). The 2,761 proof-room fixture files are regenerated. The conformance code drops its 15 deleted ids. The replay gate's `test-key.seed` moves to the `fixtures` ML-DSA seed."
- Lines 12 and 20 match the search string `conformance` but name other crates and SDK files (the trust crates bullet and the `sdks` bullet); they name no file in this folder.

The items place this folder's work in wave 7; the map places the crate in wave 5.

## 4. Role-table ids

Role-table rows (`role-table-ruled.md`) whose sign or verify site is in this folder, and deleted ids whose code lives here:

| id | class (RT line) | site in this folder |
|---|---|---|
| `chio.econsim.qualification-matrix.v1` | OPEN (rec DELETE), RT line 79; listed in spec section 9.34 (`deleted-id-doc-references.md:239`, `spec/CHIO-PQ-1.md:1326`) | sign `src/econsim.rs:218-231`, `src/bin/chio_econsim_runner.rs:211`; no verifier |
| `chio.trace-observation.v1` | DELETE (D3 TraceObserver ruling, D2), RT line 219 | built at `src/native_suite.rs:889` with the checked-in key (`:39-40`); signer in `chio-trace-validate` |
| `chio.execution_nonce.v1` | `Dispatch` (w1b line 137, per `skel-w4-platform.md` section 4) | verify via kernel `verify_presented_execution_nonce`, `verdict_matrix/src/driver.rs:797-854` |
| `chio.remote-mcp.resume-hmac-keyring.v1` | not a row in RT; HMAC key from `Keypair::generate().seed_bytes()`, owned by a8c | `src/runner.rs:110`, `:1142` |

Capability, delegation, DPoP and receipt sign and verify sites in `src/native_suite.rs` use the w1b roles (`Capability`, `Receipt`); they are listed in `skel-w7-tests.md` section 2.7 and section 4.

Deleted ids (section 9.34) whose code or vectors are in this folder:
- delete: `chio.econsim.qualification-matrix.v1` (`src/econsim.rs:8`, sign `:218-231`, `src/bin/chio_econsim_runner.rs:211`); RT says OPEN (rec DELETE).
- delete: `chio.trace-observation.v1` (`src/native_suite.rs:889`; key file `:39-40`).
- delete: `chio.agent-web-proof-envelope.v1` (`tests/eas_verax_display_only_projection.rs:5, 16`; RT line 35).
- delete: `chio.anchor_batch.v1` (`tests/anchor_batch_forged_root_rejected.rs:56`, `tests/b3_anchor_batch_sync_path_rejected_under_public_witness.rs:155`; four more `anchor_batch_*` tests call `build_anchor_batch`).
- delete: `chio.frost.authorization-slot-checkpoint.v1`, `chio.frost.authorization.v1`, `chio.frost.dkg-package.v1`, `chio.frost.dkg-round2-sealed.v1`, `chio.frost.epoch-checkpoint.v1`, `chio.frost.roster.v1` (`tests/frost_quorum.rs:74-109`; RT lines 101-106, DELETE (WS3)).
- delete: `chio.signed-watermark-envelope.v1` (`vectors/security/watermark/v1.json:27, 44`; RT line 215).
- delete: `chio.signed-security-event.v1` (`tests/active_defense.rs:691` `SignedSecurityEvent::sign_with_backend`; RT line 214, line 292 names `chio-conformance/tests/active_defense/`).

## 5. Doc references

`skel-w7-tests.md` line 227 says no line of `deleted-id-doc-references.md` is under this folder. The lines below are the spec and docs lines for the deleted ids that this folder's code or vectors carry (econsim, FROST, watermark, agent-web proof envelope). FROST lines also belong to the FROST removal (w2d), the watermark lines to `chio-decoy`, and the agent-web lines to `chio-agent-web-interop`; they are listed here for the conformance part only.

- econsim: `deleted-id-doc-references.md:64` (`docs/security/toolchain/wire-schema-duplicates.md:537`), `:239` (`spec/CHIO-PQ-1.md:1326`), `:349` (`spec/PROTOCOL.md:6228`), `:382-383` (`spec/schemas/chio-econsim/v1/...`), `:733` (`spec/schemas/registry.json:1443`), `:880` (signed-artifact example), `:1150` (`spec/schemas/signed-artifact-schemas.json:3979`), `:1188` (`spec/wire-schemas.lock:1518`).
- FROST (six ids): `deleted-id-doc-references.md:67-70`, `:206-211`, `:389-398`, `:494-498`, `:588-595`, `:688`, `:775-779`, `:903-910`, `:1075-1083`, `:1210-1215`.
- watermark envelope: `deleted-id-doc-references.md:153`, `:536`, `:817`, `:1133`, `:1276`.
- agent-web proof envelope: `deleted-id-doc-references.md:269`, `:310`, `:367`, `:458`, `:548-549`, `:739`, `:833-834`, `:1028-1029`, `:1157`.
- `chio.trace-observation.v1`, `chio.anchor_batch.v1` and `chio.signed-security-event.v1` doc lines are not listed: their code is owned by `chio-trace-validate`, `chio-anchor` and `chio-security-kernel`.

## 6. Facts the skeleton could not settle

- `cutover-wave-items.md` line 268 says "the conformance code drops its 15 deleted ids". This folder names 10 deleted ids as string literals (git grep of the 155 ids) and reaches 2 more through code (`chio.trace-observation.v1`, `chio.signed-security-event.v1`): 12 found. The other 3 are not identified.
- `chio.econsim.qualification-matrix.v1` is OPEN (rec DELETE) in RT line 79 but is in the section 9.34 list; whether `chio-econsim-runner` keeps a signer is not ruled in RT.
- The map puts the crate in wave 5; `cutover-wave-items.md` lines 225 and 268 put its conformance work in wave 7, and `skel-w7-tests.md` covers it as wave 7. Which card edits which file is not split.
- The nested `verdict_matrix` package has no map row; it is counted under `chio-conformance`. a8a-7 adds the issuer binary; whether a8a-7 is merged before this card is not stated.
- `verdict_matrix/src/driver.rs:620` gives each scenario kernel a fresh `Keypair::generate()`; no card names this site.
- `src/native_suite.rs:340` writes the observer public key as hex to a file that `chio-trace-validate` reads; the trace observation id is deleted (RT 219), but the fate of this output file is not stated.
- Back edges: `chio-api-protect` (`w6-products`) and `chio-mcp-remote` (`w6-protocol`) use this crate in later waves (map lines 252-253); which of their test targets depend on it was not read.
