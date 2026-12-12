# skel-w5-sweep: wave 5 sweep card (all seven crates)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Read with `git show`, `git grep` and `git ls-tree` on `origin/main`, scoped to one crate folder at a time (`crates/products/chio-proof-room/` first; the coverage pass added the other six folders). Nothing was built, run or checked out. Paths below are relative to `crates/products/chio-proof-room/` unless they start with `crates/`, `spec/` or `docs/`.

## 1. Crates

`crate-migration-order.md` (lines 46, 224-234) assigns seven crates to `w5-sweep`: wave 5, 61 hits. The first pass covered `chio-proof-room`; the coverage pass (section headings "Coverage pass" below) adds the other six.

| Crate | Path | Level | Hits (map) | Skeleton status |
|---|---|---|---|---|
| `chio-proof-room` | `crates/products/chio-proof-room` | 18 | 32 | Skeletoned below (sections 1-6 cover this crate only) |
| `chio-loadgen` | `bench/chio-loadgen` | 19 | 1 | Skeletoned in the coverage pass blocks of sections 1-6 |
| `chio-runtime` | `crates/kernel/chio-runtime` | 19 | 2 | Skeletoned in the coverage pass blocks of sections 1-6 |
| `chio-runtime-harness` | `crates/kernel/chio-runtime-harness` | 19 | 6 | Skeletoned in the coverage pass blocks of sections 1-6 |
| `chio-tee` | `crates/trust/chio-tee` | 19 | 7 | Skeletoned in the coverage pass blocks of sections 1-6 |
| `chio-chaos` | `bench/chio-chaos` | 20 | 0 | Skeletoned in the coverage pass blocks of sections 1-6 |
| `chio-replay-corpus` | `crates/trust/chio-replay-corpus` | 20 | 13 | Skeletoned in the coverage pass blocks of sections 1-6 |

chio-proof-room detail:

| Crate path | Purpose | Owning card |
|---|---|---|
| `crates/products/chio-proof-room` (29 files: 23 in `src/`, 2 in `tests/`, `build.rs`) | "Focused Proof Room quickstart server" (`Cargo.toml` description). README: verifies Proof Room bundles from their source artifacts and serves their dashboard, declared assets and fixture reports over HTTP. | None for the crypto. Card a7e owns `src/main.rs` and the `chio-tls` dependency in `Cargo.toml` (a7e lines 105, 107). Cards a7i (line 222) and a8w (line 20) only describe the listener and router; they change nothing here. Card a3 (line 184) touches `spec/schemas/chio-proof-room/v1/receipt-evidence.schema.json` `/$defs/ed25519_public_key`, outside the crate. |

Other facts:
- `build.rs` is one line: `include!("../proof_fixture_build.rs")`, a file at `crates/products/proof_fixture_build.rs`, outside the crate folder. `src/lib.rs:870` includes the generated `proof_fixture_files.rs` (fixture files embedded at build time).
- No direct dependency on `ed25519-dalek`, `p256`, `ring` or `chio-core`. Crypto comes through `chio-core-types` (`PublicKey`, `Signature`, `crypto::verify_exempt`, `crypto::verify_wrapped`, test `Keypair`) and the verifier functions of the other 14 `chio-*` dependencies in `Cargo.toml` lines 23-37. `sha2` is used for digests.
- `Cargo.toml` has no `pq` feature (chio-store-sqlite and chio-control-plane do).

### 1.2 Coverage pass: the other six crates

| crate path | purpose | map line, hits | owning card | other cards that touch it |
|---|---|---|---|---|
| `bench/chio-loadgen` | "Real-stack load generator for the Chio kernel and its SQLite receipt store" (`src/lib.rs` doc; `Cargo.toml` has no description); `publish` not set | 227, 1 | `w5-sweep` | none found (no non-skeleton card names it) |
| `crates/kernel/chio-runtime` | "Chio runtime admission and orchestration boundary" | 228, 2 | `w5-sweep` | a8r (runtime config requires verifier keys, 20 mentions), f2-cli-operator-config (17), a3, a8p, a8q, f2-edge-guards, w0, w1b lines 356, 376, 382. None of them owns a file listed in section 2 here. |
| `crates/kernel/chio-runtime-harness` | "Live Chio runtime loopback harness library"; `publish = false`; library only | 229, 6 | `w5-sweep` | a8r (5 mentions), a8p, a8q, f2-cli-operator-config (1 each) |
| `crates/trust/chio-tee` | "Chio TEE shadow runner: captures kernel decisions and emits signed, redacted replay frames"; lib `chio_tee` and bin `chio-tee` | 231, 7 | `w5-sweep` | a2 (owns `sign_frame`, `src/capture.rs:166-190`, a2 lines 63, 147), a8c (owns `new_event_id` and `decode_seed_low_bytes`, `src/capture.rs:62-90`, a8c lines 28, 33, 101), a1a (`Cargo.toml` lines 13-16 `fips` feature; README and ARCHITECTURE lines, a1a lines 263-264), a5 (feature `tee-quote-chain`, a5 line 138), a8e-2 |
| `bench/chio-chaos` | "Real fault-injection chaos harness for the Chio receipt store" (`src/lib.rs` doc; no description); `publish = false` | 232, 0 | `w5-sweep` | a8e-2 and c2 name only the workflow `chio-chaos-nightly.yml`, not the crate; w0 line 224 names the same workflow |
| `crates/trust/chio-replay-corpus` | "Replay corpus helpers for Chio TEE captures: canonical invocation dedupe and default re-redaction." | 234, 13 | `w5-sweep` | none found. Role-table line 414 (owner rule) says "`chio-replay-corpus` and `scripts/` go to wave 7"; see section 6. |

Dependencies that matter: `chio-runtime` wraps `chio-runtime-core` (`w4-kernel`, map line 183). `chio-runtime-harness` uses `chio-attest-loopback` (`w4-trust`) and `chio-federation` keys and signers. `chio-tee` and `chio-replay-corpus` use `chio-tee-frame` (`w2-trust`, map line 118), which defines `TEE_CAPTURE_FRAME_SCHEMA = "chio.tee-capture-frame.v1"` (`crates/trust/chio-tee-frame/src/schema.rs:105`). None of the six depends directly on `ed25519-dalek`, `p256` or `ring`.


## 2. Crypto sites on origin/main

Patterns used: `sign\|verify\|Keypair\|SigningKey\|VerifyingKey\|PublicKey\|ed25519\|p256\|p384\|ecdsa\|ring::\|from_seed\|generate\|load_key\|seed\|schema` (526 raw hits outside `src/tests/`), narrowed with `Keypair|SigningKey|VerifyingKey|PublicKey|Signature|ed25519|p256|p384|ecdsa|ring::|from_seed|generate\(|load_key|seed|\.sign\(|sign_[a-z_]*\(|verify[a-z_]*\(|bbs`, then `_keys_from_env\(|_trust_from_env\(|from_hex\(|unchecked_signature|trusted_.*keys`. No hits for `ed25519`, `p256`, `p384`, `ecdsa`, `ring::`, `SigningKey`, `VerifyingKey` or `load_key`. Noise removed: `verify_manifest_ref*` (SHA-256 file digest checks), `verify_rendered_claims`, `verify_negative_*` (dispatch), `from_utf8`, `fetch_add`.

### 2.1 Direct signature checks in this crate (production code)

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/bundle_a.rs:818-884` `verify_bundle_signature` | verify | `chio_core_types::crypto::verify_exempt(&public_key, ExemptFormat::DssePae, ..)` at `:871-876`; `PublicKey::from_hex(&entry.keyid)` `:861`; `Signature::from_hex(&entry.sig)` `:869`. Signer must be in both the bundle's declared trust roots and the env set (`:864`). | Payload `chio.proof-room.bundle.v1` (`:844`, `PROOF_ROOM_BUNDLE_SCHEMA` `src/lib.rs:44`); DSSE payload type `application/vnd.chio.proof-room.bundle.v1+json` (`src/lib.rs:60`); kind `detached-dsse` (`src/lib.rs:59`) |
| `src/bundle_a.rs:922-934` `dsse_pre_auth_encoding` | verify (message encoding) | DSSE PAE bytes, built by hand | same |
| `src/bundle_a.rs:886-920` `trusted_bundle_signer_keys` | key-load | reads `artifacts/authority/trust-roots.json` (checked against `chio.proof.first-run.trust-roots.v1`, `:901`); `PublicKey::from_hex(&root.key_id)` `:915` | `chio.proof.first-run.trust-roots.v1` |
| `src/bundle_a.rs:912` | hash-for-id | `root.key_digest != sha256_hex(root.key_id.as_bytes())`: key digest is SHA-256 of the hex key id | `chio.proof.first-run.trust-roots.v1` |
| `src/bundle_a.rs:863`, `:917` | hash-for-id (key id form) | key id is `public_key.to_hex()` (raw public key hex) | |
| `src/receipt_coverage.rs:158-188` `verify_receipt_signature` | verify | `chio_core_types::crypto::verify_wrapped(&public_key, schema_id, &signed_body, &signature)` `:176`; `PublicKey::from_hex(kernel_key)` `:166`; `Signature::from_hex` `:172`; signer must be in the env kernel-key set (`:169`) | `chio.runtime.terminal-receipt-signature.v1` (`:12-13`, `:216`) or `chio.proof-room.receipt-evidence.v1` (`:229`); any other schema is refused (`:219-223`) |
| `src/receipt_coverage.rs:190-230` `receipt_signature_body` | verify (body build) | rebuilds the terminal-receipt signature body, incl. `kernelKey` (`:202`) | as above |
| `src/crypto_context.rs:46-52` | verify (delegated) | `chio_disclosure_lineage::verify_crypto_context_report_signature_with_trust` with `trusted_crypto_context_report_signer_keys()` | `chio.disclosure.crypto-context-report.v1` |
| `src/crypto_context.rs:168-183` | key-load and verify (delegated) | `InMemoryIssuerRegistry::insert(proof.issuer_fingerprint, proof.issuer_public_key_hex)` (key taken from the proof itself), then `chio_selective_disclosure::verify_selective_disclosure_with_context` | BBS selective-disclosure proof (`chio-selective-disclosure` feature `bbs`, `Cargo.toml:33`) |
| `src/fixture_b.rs:645-680` `verify_embedded_disclosure_projection_manifest` | verify (delegated) | `chio_selective_disclosure::verify_bbs_projection_manifest(&proof, &projection_manifest)` `:676` | BBS projection manifest (`BbsProjectionManifest`, `:657`) |

### 2.2 Delegated verifies (calls into sibling crates)

| Site | Kind | API | Schema id or trust input |
|---|---|---|---|
| `src/source_verifier.rs:638-641`, `:1246-1248` | verify | `chio_transaction_passport::verify_transaction_passport_signature(.., &trusted_root_signer_keys)` | `chio.transaction-passport.v1` |
| `src/source_verifier.rs:983-990` | verify | `transaction_evidence_graph_transparency_state_with_anchors` with `TransactionTrustAnchors { passport_root_signers, checkpoint_signers }` | evidence graph, checkpoints |
| `src/source_verifier.rs:1064` | verify | `verify_passport_root_and_claim_set_artifacts_with_transparency_anchors` | `chio.transaction.claim-set.v1` |
| `src/source_verifier.rs:1082` | verify skipped | `verify_passport_root_and_claim_set_artifacts_unchecked_signature_with_external_claims` (taken when `verify_transaction_passport_signature` is false, `:1053`) | |
| `src/source_verifier.rs:1274-1284` | verify | `verify_standalone_minimal_passport_artifacts_with_transparency_anchors` | minimal passport |
| `src/source_verifier.rs:1286-1293` | verify skipped | `verify_standalone_minimal_passport_artifacts_unchecked_signature` | |
| `src/source_verifier.rs:633` | schema check | `chio_transaction_passport::verify_minimal_passport_schema` | |
| `src/source_verifier.rs:290`; `src/fixture_a.rs:938`, `:979` | verify | `chio_trust_market_context::verify_trust_market_context` (trusted passport signer keys + trusted market authority keys) | trust-market context |
| `src/source_verifier.rs:339`; `src/fixture_a.rs:1028` | verify | `chio_agent_web_interop::verify_agent_web_interop_with_trust` | agent-web interop |
| `src/source_verifier.rs:370`; `src/fixture_a.rs:998` | verify | `chio_enterprise_export::verify_enterprise_export` (passport, receipt kernel, approval, risk comptroller keys) | `chio.enterprise.*` (`src/lib.rs:814-818`) |
| `src/source_verifier.rs:395`; `src/fixture_a.rs:1055` | verify | `chio_transaction_passport::verify_runtime_security_claims_with_trust` | runtime-security ids |
| `src/source_verifier.rs:513`; `src/fixture_a.rs:862` | verify | `chio_commerce_order::verify_commerce_order` | `chio.commerce.order-passport.v1`, `chio.commerce.order-context.v1` |
| `src/source_verifier.rs:528`; `src/fixture_a.rs:876` | verify | `chio_disclosure_lineage::verify_disclosure_lineage_bundle_with_trust` | `chio.lineage.signed-subgraph.v1` (role table line 113) |
| `src/source_verifier.rs:543`; `src/fixture_a.rs:895` | verify | `chio_swarm_authority::verify_swarm_authority_bundle(&bundle, &trusted_witness_keys)` | swarm authority |
| `src/source_verifier.rs:567`; `src/fixture_a.rs:959` | verify | `chio_web3::settlement_proof::verify_public_settlement_proof` | `chio.web3-settlement-proof-bundle.v1` (`src/lib.rs:826`) |
| `src/source_verifier.rs:920-925`; called from `:898-910` and `src/fixture_a.rs:1101-1107` | verify | `chio_risk_comptroller::validate_signed_risk_report(.., trusted_risk_comptroller_signer_keys)` | `chio.risk.comptroller-report.v1` |
| `src/fixture_a.rs:1080` | verify | `chio_transaction_passport::verify_standalone_minimal_passport_artifacts` | minimal passport |
| `src/bundle_b.rs:142-149` | parse only | decodes `chio_core_types::receipt::body::ChioReceipt`, no signature check | `chio.receipt.v1` (`src/lib.rs:824`) |

### 2.3 Key loading (production code; every key set is hex `PublicKey` from an env var)

| Site | Kind | API | Env var |
|---|---|---|---|
| `src/lib.rs:290-307` `parse_public_keys` | key-load | `PublicKey::from_hex(key)` `:303` | shared parser |
| `src/lib.rs:377` `required_public_keys_from_env` | key-load | shared, refuses absent | shared |
| `src/lib.rs:213-250` `agent_web_verifier_trust_from_env` | key-load | `with_trusted_receipt_kernel_keys` `:230`, `with_trusted_envelope_sidecar_keys` `:244` | `CHIO_AGENT_WEB_TRUSTED_KERNEL_KEYS` (`:141`), sidecar keys (`:142`) |
| `src/lib.rs:309` | key-load | `trust_market_trusted_authority_keys_from_env` | `CHIO_TRUST_MARKET_TRUSTED_AUTHORITY_KEYS` (`:156`) |
| `src/lib.rs:321`, `:328`, `:336` | key-load | enterprise approval, risk comptroller, receipt kernel keys | `:147`, `:148`, `:150` |
| `src/lib.rs:343`, `:347`, `:355` | key-load | commerce provider, event-authority receipt kernel, payment signer keys | `:152`, `:153`, `:155` |
| `src/lib.rs:362-375` `disclosure_lineage_verifier_trust_from_env` | key-load | lineage signer keys `:366`, crypto-context report signer keys `:370` | `:158`, `:160` |
| `src/lib.rs:649-672` `public_settlement_verifier_trust_from_env` | key-load | bundle signer `:653`, capital signer `:657`, anchor kernel `:661`, beneficiary identity `:665`, oracle `:669` | `:162-171` |
| `src/lib.rs:721`, `:733` | key-load | transaction trusted root keys, checkpoint keys | `CHIO_TRANSACTION_TRUSTED_ROOT_KEYS` (`:144`), `CHIO_TRANSACTION_TRUSTED_CHECKPOINT_KEYS` (`:145`) |
| `src/lib.rs:742-758` `runtime_trust_from_env` | key-load | passport signer keys + root signer keys | `CHIO_RUNTIME_TRUSTED_ROOT_KEYS` (`:146`) |
| `src/lib.rs:760`, `:772` | key-load | swarm witness keys | `CHIO_SWARM_TRUSTED_WITNESS_KEYS` (`:157`) |
| `src/lib.rs:778-813` | key-load | `proof_room_trusted_bundle_signer_keys_from_env`, `proof_room_trusted_receipt_kernel_keys_from_env`; `PublicKey::from_hex(key).map(to_hex)` `:808`; absent env gives an empty set (`:790`) | `CHIO_PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS` (`:198-199`), `CHIO_PROOF_ROOM_TRUSTED_RECEIPT_KERNEL_KEYS` (`:196-197`) |
| `src/bundle_a.rs:76`, `:855` | key-load (callers) | receipt kernel keys, bundle signer keys | as above |
| `src/server.rs:472-480` `proof_room_trusted_bundle_signers_response` | key-load (served) | returns the env bundle-signer keys as JSON | response tag `chio.proof-room.trusted-bundle-signers.v1` (`:475`) |

### 2.4 Test and fixture-generator sites

| Site | Kind | API | Schema id |
|---|---|---|---|
| `src/receipt_coverage.rs:283-364` (`#[cfg(test)] mod tests`) | key-gen, sign, verify | `Keypair::from_seed(&[41; 32])` `:304`; `keypair.sign_wrapped(schema_id, ..)` `:313`; `verify_wrapped(&kernel_key, CHIO_RECEIPT_SCHEMA, ..)` `:364` | `chio.proof-room.receipt-evidence.v1`, `chio.receipt.v1` |
| `src/tests/support.rs:18` | key-gen | `TEST_SIGNATURE_SEED: [u8; 32] = [7; 32]` | |
| `src/tests/support.rs:23-86` | key-load | 19 `const ..._KEYS: &str` of hardcoded 64-hex-char (32-byte) public keys (28 such hex strings in the file) | |
| `src/tests/support.rs:251-256`, `:607-621` | key-gen | `Keypair::from_seed(&TEST_SIGNATURE_SEED).public_key().to_hex()`; writes key id and `sha256_hex(key_id)` digest into `trust-roots.json` | `chio.proof.first-run.trust-roots.v1` |
| `src/tests/support.rs:561-569` | sign | `chio_transaction_passport::sign_transaction_passport(&typed, &keypair)` | `chio.transaction-passport.v1` |
| `src/tests/support.rs:574-577`, `:623-644` | sign | `keypair.sign_exempt(ExemptFormat::DssePae, ..)` `:636` (bundle DSSE re-sign) | `chio.proof-room.bundle.v1` |
| `src/tests/support.rs:799-819` | sign | `Keypair::from_seed(&seed)` `:803`, `sign_wrapped(schema_id, ..)` `:813` | receipt projection (`schema` member) |
| `src/tests/core.rs:403`, `:441` | sign | `sign_first_run_receipt_projection(_with_seed)` | receipt projection |
| `src/tests/core.rs:838`, `:868`, `:921` | key-gen | `Keypair::from_seed(&[8; 32])` (untrusted or attacker key) | |
| `src/tests/source.rs` | key-load | 2 hardcoded 64-hex key strings | |
| `tests/cli.rs:9-25` | key-load | 5 `const ..._KEYS` (10 hardcoded 64-hex strings) | |
| `tests/minimal_passport_fixtures.rs:145-147` | key-gen | `Keypair::from_seed(&[seed; 32])`; seeds `PASSPORT_SEED = 7`, `CAPABILITY_SEED = 51`, `GUARD_SEED = 52`, `RECEIPT_SEED = 53`, `TRUST_ROOT_SEED = 54` (`:23-27`) | |
| `tests/minimal_passport_fixtures.rs:166-174` `signed` | sign | `keypair.sign_wrapped(&schema, ..)` `:171` | body `schema` member |
| `tests/minimal_passport_fixtures.rs:176`, `:192`, `:209`, `:227` | sign (callers) | `signed(..)` | `chio.capability.proof.v1`, `chio.guard.decision.v1`, `chio.proof-room.receipt-evidence.v1` (`CHIO_PROOF_ROOM_RECEIPT_EVIDENCE_V1_SCHEMA`), `chio.trust.root.v1` |
| `tests/minimal_passport_fixtures.rs:301` | sign | `sign_transaction_passport(&passport, &issuer)` | `chio.transaction-passport.v1` |

The minimal-passport generator writes `fixtures/proof-room/minimal-passport` (header, `:1-7`).

Counts: 10 direct production rows (2.1), 18 delegated-verify rows (2.2), 15 key-load rows (2.3), 15 test rows (2.4).

### 2.5 Coverage pass: the other six crates

**Method for 2.5.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain). "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions, and outside `src/fuzz.rs` (feature `fuzz`) and Kani files. Production rows are listed one per line and include function definitions as well as call sites. Test, fuzz and Kani sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows marked [R] were read by hand.

#### `bench/chio-loadgen`

Counts: 3 production rows, 0 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/stack.rs:86` | `boot_inner` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/stack.rs:136` | `boot_inner` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/stack.rs:247` | `build_request` | key-encoding | subject.to_hex |  |

Read by hand [R]: `src/stack.rs:86` boots `ChioKernel::new(kernel_config(Keypair::generate(), deadlines))`: the kernel key is a fresh random key per run. `:136` draws a random subject `Keypair`; `:247` sends `capability.subject.to_hex()` as `agent_id`. No key is loaded from disk.

#### `crates/kernel/chio-runtime`

Counts: 19 production rows, 16 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:237` | `sign_runtime_admission_report` | sign | sign_runtime_admission_report |  |
| `src/lib.rs:241` | `sign_runtime_admission_report` | sign | sign_runtime_admission_report |  |
| `src/lib.rs:260` | `verify_signed_runtime_admission_report` | verify | verify_signed_runtime_admission_report |  |
| `src/lib.rs:264` | `verify_signed_runtime_admission_report` | verify | verify_signed_runtime_admission_report |  |
| `src/stores.rs:19` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/stores.rs:24` | `verify_operation_owned_runtime_source` | verify | verify_operation_owned_runtime_source |  |
| `src/stores.rs:106` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/stores.rs:111` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/stores.rs:501` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/stores.rs:502` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/stores.rs:505` | `verify_operation_owned_runtime_source` | verify | verify_operation_owned_runtime_source |  |
| `src/stores.rs:509` | `verify_operation_owned_runtime_source` | verify | verify_operation_owned_runtime_source |  |
| `src/stores.rs:598` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/stores.rs:703` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/stores.rs:709` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/stores.rs:713` | `verify_operation_owned_runtime_source` | verify | verify_operation_owned_runtime_source |  |
| `src/stores.rs:717` | `verify_operation_owned_runtime_source` | verify | verify_operation_owned_runtime_source |  |
| `src/stores/source_qualification.rs:22` | `verify_exact` | verify | verify_exact |  |
| `src/stores/source_qualification.rs:26` | `verify_exact` | verify | verify_exact |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/reserved_caller.rs` | test | 1 | 1 | 0 | 3 | 1 | 0 |  |
| `tests/runtime_boundary.rs` | test | 1 | 0 | 1 | 2 | 1 | 2 | `chio.runtime.provider-bindings.v1`, `chio.runtime.trust-floor-state.v1` |
| `tests/runtime_boundary/source_qualification.rs` | test | 0 | 3 | 0 | 0 | 0 | 0 |  |

Read by hand [R]:
- `src/lib.rs:237-264`: `sign_runtime_admission_report` and `verify_signed_runtime_admission_report` are thin wrappers over `chio_runtime_core::sign_runtime_admission_report` / `verify_signed_runtime_admission_report` (`chio.runtime.admission-report.v1`). `git grep admission_report` in this crate finds no caller outside `src/lib.rs`.
- `src/stores.rs` and `src/stores/source_qualification.rs` rows are trait methods and delegations (`verify_retained_runtime_treaty_authorization`, `verify_operation_owned_runtime_source`, `verify_exact`) into `chio-runtime-core` and the kernel admission store. No signature API is called in this crate; whether the delegated checks verify a signature was not read.
- The two schema ids in this crate (`chio.runtime.provider-bindings.v1`, `chio.runtime.trust-floor-state.v1`) appear only in `tests/runtime_boundary.rs:220, 23`.

#### `crates/kernel/chio-runtime-harness`

Counts: 17 production rows, 3 test, fuzz or Kani rows, 1 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/buyer_closure.rs:244` | `build_runtime_loopback_buyer_closure` | sign | sign_chio_bilateral_dsse_envelope |  |
| `src/kernel.rs:85` | `runtime_loopback_capability` | sign | sign |  |
| `src/kernel.rs:150` | `runtime_loopback_policy_inputs` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/kernel.rs:177` | `runtime_loopback_policy_inputs` | sign | sign |  |
| `src/kernel.rs:226` | `runtime_loopback_policy_inputs` | sign | sign |  |
| `src/kernel.rs:233` | `runtime_loopback_policy_inputs` | sign | sign |  |
| `src/kernel.rs:240` | `runtime_loopback_policy_inputs` | schema | "chio.pheromone.query-report.v1" | `chio.pheromone.query-report.v1` |
| `src/kernel.rs:251` | `runtime_loopback_policy_inputs` | sign | sign |  |
| `src/kernel.rs:385` | `execute_runtime_loopback_step` | sign | sign |  |
| `src/kernel.rs:446` | `execute_runtime_loopback_step` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/kernel.rs:517` | `execute_runtime_loopback_step` | key-encoding | public_key().to_hex |  |
| `src/kernel.rs:570` | `runtime_loopback_agent_keypair` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/proof_assembly.rs:174` | `assemble_runtime_loopback_outputs` | verify | verify_package_report |  |
| `src/proof_parity.rs:35` | `materialize_final_runtime_proof_parity_report` | verify | verify_package_report |  |
| `src/treaty.rs:61` | `insert_runtime_loopback_treaty_context` | sign | sign_treaty_epoch_record | `CHIO_TREATY_EPOCH_SCHEMA` |
| `src/treaty.rs:159` | `insert_runtime_loopback_treaty_context` | sign | sign |  |
| `src/treaty.rs:311` | `insert_runtime_loopback_treaty_context` | sign | sign_chio_bilateral_dsse_envelope |  |

Sigstore, Rekor or cosign references in production code (lines naming them, grouped by file):

| file | lines | count | functions |
|---|---|---|---|
| `src/kernel.rs` | 405-405 | 1 | `execute_runtime_loopback_step` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/buyer_closure.rs` | test (inline mod) | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `src/treaty.rs` | test (inline mod) | 0 | 0 | 2 | 0 | 0 | 0 |  |

Read by hand [R]: this is a library crate, not test code, and every key in it is a fixed seed or a fixed key from another crate.
- `src/kernel.rs:150` `verifier_key = Keypair::from_seed(&[1_u8; 32])` signs four `SignedExportEnvelope`s: verifier trust bundle (`CHIO_RUNTIME_VERIFIER_TRUST_BUNDLE_SCHEMA`, `:164`, signed `:177`), peer weights (`CHIO_RUNTIME_PEER_WEIGHTS_SCHEMA`, `:184`, signed `:226`), pheromone policy (`CHIO_RUNTIME_PHEROMONE_POLICY_SCHEMA`, `:202`, signed `:233`), and a `RuntimePheromoneQueryReport` with body schema `chio.pheromone.query-report.v1` (`:240`, signed `:251`).
- `src/kernel.rs:85` `CapabilityToken::sign(body, issuer)`; `:385` `PeerHandshakeEnvelope::sign` (chio-federation trust establishment); `:446` `Ed25519Backend::new(Keypair::from_seed(&[1_u8; 32]))` is the treaty epoch backend; `:570` `runtime_loopback_agent_keypair` derives a seed from the step index.
- `src/treaty.rs:61` `sign_treaty_epoch_record` (`CHIO_TREATY_EPOCH_SCHEMA`, `chio.treaty-epoch.v1`); `:159` `ChioReceipt::sign`; `:311` and `src/buyer_closure.rs:244` `sign_chio_bilateral_dsse_envelope` with keys from `chio_attest_loopback::runtime_buyer_keypair()` / `runtime_vendor_keypair(step_index)` (`src/buyer_closure.rs:238-241`).
- `src/proof_assembly.rs:174`, `src/proof_parity.rs:35`: `verify_package_report` delegations.
- The one "Sigstore" row (`src/kernel.rs:405`) is a false positive: `set_federation_cosigner` matched the `cosign` pattern.

#### `crates/trust/chio-tee`

Counts: 13 production rows, 19 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/capture.rs:73` | `new_event_id` | key-gen/key-load | Keypair,generate,Keypair::generate,seed_hex |  |
| `src/capture.rs:82` | `decode_seed_low_bytes` | key-load | seed_hex |  |
| `src/capture.rs:84` | `decode_seed_low_bytes` | key-load | seed_hex |  |
| `src/capture.rs:174` | `sign_frame` | sign | Keypair,sign_frame |  |
| `src/capture.rs:184` | `sign_frame` | sign | sign_wrapped | `TEE_CAPTURE_FRAME_SCHEMA` |
| `src/main.rs:82` | `run` | key-load | load_tenant_key |  |
| `src/main.rs:86` | `run` | key-load | load_at_rest_key |  |
| `src/main.rs:155` | `load_tenant_keypair` | key-load | Keypair,load_tenant_key |  |
| `src/main.rs:159` | `load_tenant_keypair` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/main.rs:162` | `load_tenant_keypair` | key-load | Keypair,from_seed,Keypair::from_,seed_hex |  |
| `src/main.rs:168` | `load_tenant_keypair` | key-load | Keypair,from_seed,Keypair::from_,seed_hex |  |
| `src/main.rs:179` | `load_at_rest_key` | key-load | load_at_rest_key |  |
| `src/runner.rs:382` | `capture` | sign | sign_frame |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/capture.rs` | test (inline mod) | 3 | 0 | 4 | 0 | 0 | 0 |  |
| `src/runner.rs` | test (inline mod) | 2 | 1 | 1 | 0 | 0 | 0 |  |
| `src/tap.rs` | test (inline mod) | 2 | 0 | 0 | 3 | 0 | 0 |  |
| `tests/cli.rs` | test | 2 | 0 | 1 | 0 | 0 | 0 |  |

Read by hand [R]:
- `src/capture.rs:174-190` `sign_frame(inputs, keypair: &Keypair)`: `keypair.sign_wrapped(TEE_CAPTURE_FRAME_SCHEMA, &body)` (`chio.tee-capture-frame.v1`, constant in `chio-tee-frame`), stored as `tenant_sig = "ed25519:<base64>"`. Caller `src/runner.rs:382`.
- `src/capture.rs:73` `new_event_id` takes ULID entropy from `Keypair::generate().seed_hex()` (card a8c's target).
- `src/main.rs:155-176` `load_tenant_keypair`: env `CHIO_TEE_TENANT_KEY` is a 64-hex seed (`Keypair::from_seed_hex`, `:162`) or the word `generate` (`Keypair::generate()`, `:159`); else `CHIO_TEE_TENANT_KEY_FILE` holds a hex seed (`:168`). `:179` `load_at_rest_key` is the tenant at-rest encryption key (`TenantKey`, 64 hex), not a signing key.
- No production verify site in this crate; the one verify row is in `src/runner.rs` tests.

#### `bench/chio-chaos`

Counts: 2 production rows, 1 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:110` | `chaos_receipt` | key-gen | Keypair,generate,Keypair::generate |  |
| `src/lib.rs:113` | `chaos_receipt` | sign | sign |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/kernel_faults.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |

Read by hand [R]: `src/lib.rs:110-113` `chaos_receipt` signs a `ChioReceipt` (`chio.receipt.v1`) with a fresh `Keypair::generate()` per receipt.

#### `crates/trust/chio-replay-corpus`

Counts: 11 production rows, 10 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/audit.rs:18` |  | schema | _SCHEMA: &str =,"chio.tee-bless-audit.v1" | `chio.tee-bless-audit.v1` |
| `src/audit.rs:153` | `sign` | sign | sign_wrapped | `chio.tee-bless-audit.v1` |
| `src/audit.rs:159` | `sign` | key-encoding | signature.to_hex |  |
| `src/audit.rs:164` | `verify_signature` | verify | PublicKey,verify_signature |  |
| `src/audit.rs:170` | `verify_signature` | key-encoding | Signature,Signature::from_hex | `chio.tee-bless-audit.v1` |
| `src/audit.rs:171` | `verify_signature` | verify | verify_wrapped | `chio.tee-bless-audit.v1` |
| `src/fixture_writer.rs:26` |  | schema | _SCHEMA: &str = | `chio.replay.bless-checkpoint/v1` |
| `src/fixture_writer.rs:205` | `write_fixture` | verify | verify_exact_shape |  |
| `src/fixture_writer.rs:228` | `ensure_existing_shape_allows_write` | verify | verify_exact_shape_or_empty |  |
| `src/fixture_writer.rs:234` | `verify_exact_shape_or_empty` | verify | verify_exact_shape_or_empty |  |
| `src/fixture_writer.rs:249` | `verify_exact_shape` | verify | verify_exact_shape |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/audit_log_entry.rs` | test | 4 | 2 | 4 | 0 | 0 | 0 |  |

Read by hand [R]: `src/audit.rs:18` `TEE_BLESS_AUDIT_SCHEMA = "chio.tee-bless-audit.v1"`. `TeeBlessAuditEntry::sign` (`:151-161`) calls `keypair.sign_wrapped` and stores `"ed25519:" + signature.to_hex()` (`ED25519_SIGNATURE_PREFIX`); `verify_signature` (`:164-180`) strips the prefix, parses `Signature::from_hex` and calls `chio_core::crypto::verify_wrapped`. `write_tee_bless_audit_entry` is at `:190`. `git grep` for `.sign(` and `verify_signature` in `src/` finds no caller outside `src/audit.rs`. The four `verify_exact_shape*` rows in `src/fixture_writer.rs` check fixture shape, not a signature; `chio.replay.bless-checkpoint/v1` (`:26`) is an unsigned file tag.

Coverage-pass totals: production rows 3 + 19 + 17 + 13 + 2 + 11 = 65 (of which 1 is the `cosigner` false positive, 4 are shape checks and 16 are delegations in `chio-runtime`).


## 3. cutover-wave-items.md entries naming this crate

None. `grep -n -i 'proof room\|proof-room\|receipt_coverage\|runtime_security_claims'` over `cards/cutover-wave-items.md` finds no line. The only wave 5 entries (lines 224, 226) name `chio-store-sqlite`.

MASTER-PLAN.md section 6, line 252: wave 5 is "`chio-store-sqlite` (371 length constraints [V]), `chio-proof-room`, `chio-control-plane`", depth 18-20, 2 workers. Line 256: wave 8 regenerates "7,312 proof-room fixture files".

### Coverage pass: the other six crates

Search: a read of `cards/cutover-wave-items.md` for each crate name (`chio-loadgen`, `chio-runtime` as a whole word and `kernel/chio-runtime/`, `chio-runtime-harness`, `chio-tee` as a whole word, `chio-chaos`, `chio-replay-corpus`).
- None of the six is named. The substring `runtime` matches lines 12, 36, 53, 55, 59-61, 79, 110, 116, 139, 142, 156 and 223, but they name `chio-runtime-core`, `chio.runtime.*` ids, `runtime_devnet.rs` or other crates, not `crates/kernel/chio-runtime`. Line 53 describes `TreatyScope` in `chio-runtime-core` and the signed treaty epoch record that `chio-runtime-harness/src/treaty.rs:61` signs; it does not name the harness.
- Line 184 matches `tee` inside other words only; it is about `chio-kernel` threshold tests.


## 4. Role-table ids

From `role-table-ruled.md` (sign or verify site in this crate):

| Id | Class | Role-table line | Site here |
|---|---|---|---|
| `chio.proof-room.bundle.v1` | DELETE (not a wrapper id; DSSE PAE is `ExemptDsse`) | 160 | verify `src/bundle_a.rs:871-876` |
| `chio.proof-room.fixture-catalog.v1` | DELETE (unsigned) | 161 | emitted `src/fixture_b.rs:981-990` |
| `chio.proof-room.receipt-evidence.v1` | DELETE (D2) | 163 | verify `src/receipt_coverage.rs:168-176` |
| `chio.runtime.terminal-receipt-signature.v1` | DELETE (D2) | 207 | verify, terminal-receipt branch `src/receipt_coverage.rs:169-176` |
| `chio.disclosure.crypto-context-report.v1` | DELETE (D2) | 72 | verify `src/crypto_context.rs:46` |
| `chio.lineage.signed-subgraph.v1` | DELETE (D2) | 113 | verify caller `src/source_verifier.rs:528` |
| `chio.web3-settlement-proof-bundle.v1` | DELETE (D2) | 231 | verify caller `src/source_verifier.rs:567` |
| `chio.proof.first-run.trust-roots.v1` | ProofBundleIssuer | 169 | key-load `src/bundle_a.rs:886-920` (trust roots for the bundle signer) |
| `chio.transaction-passport.v1` | ProofBundleIssuer | 220 | verify callers `src/source_verifier.rs:638`, `:1246` |

Role-table line 358: D2 removes `verify_runtime_security_claims_with_trust`; "The worker should delete the function", naming the caller `chio-proof-room/src/source_verifier.rs:395` (also called at `src/fixture_a.rs:1055`).

Ids verified through sibling crates whose role is in `role-table-registry-dump.txt` (not in the ruled table): `chio.risk.comptroller-report.v1` subject (dump line 369; spec 9.19); `chio.transaction.claim-set.v1` subject (423); `chio.transaction.evidence-graph.v1` subject (424); `chio.transaction.verifier-report.v1` subject (427); `chio.commerce.order-passport.v1` subject (82); `chio.swarm.authority-verifier-report.v1` swarm (407; spec 9.16). `chio.receipt.v1` is Receipt (w1b line 136); this crate only parses it (`src/bundle_b.rs:142-149`).

Deleted ids (spec section 9.34 of `pq-spec` `e75d872c35`, see section 6) whose code lives here:
- delete: `chio.proof-room.bundle.v1` (`src/lib.rs:44`, `:60`; verify `src/bundle_a.rs:818-884`; test signer `src/tests/support.rs:623-644`)
- delete: `chio.proof-room.verifier-report.v1` (`src/lib.rs:45`)
- delete: `chio.proof-room.fixture-catalog.v1` (`src/fixture_b.rs:982`)
- delete: `chio.proof-room.fixture-root-catalog.v1` (`src/lib.rs:113`)
- delete: `chio.proof-room.receipt-evidence.v1` (`src/lib.rs:54`; verify `src/receipt_coverage.rs:158-188`, `:219-229`; fixture signer `tests/minimal_passport_fixtures.rs:209`)
- delete: `chio.proof.docker-quickstart-evidence.v1` (`src/lib.rs:46-47`)
- delete: `chio.proof.release-truth.v1` (`src/lib.rs:48`)
- delete: `chio.proof.first-run.capability-proof.v1` (`src/lib.rs:49-50`; required artifact `src/lib.rs:829-832`)
- delete: `chio.proof.first-run.guard-report.v1` (`src/lib.rs:51`; required artifact `src/lib.rs:833-836`)
- delete: `chio.proof.first-run.command-log.v1` (`src/lib.rs:53`)
- delete: `chio.capability.proof.v1` (fixture signer `tests/minimal_passport_fixtures.rs:176-180`)
- delete: `chio.guard.decision.v1` (fixture signer `tests/minimal_passport_fixtures.rs:192-196`)
- delete: `chio.trust.root.v1` (fixture signer `tests/minimal_passport_fixtures.rs:227-231`)
- delete: `chio.runtime.terminal-receipt-signature.v1` (`src/receipt_coverage.rs:12-13`, `:216`)
- delete: `chio.runtime.terminal-receipt.v1` (`src/lib.rs:57`; `src/source_verifier.rs:874`; `src/receipt_coverage.rs:194-195`)
- delete: `chio.runtime.trusted-time-proof.v1` (`src/lib.rs:58`)
- delete: `chio.request.digest.v1` (`src/lib.rs:55`; `tests/minimal_passport_fixtures.rs:35`)
- delete: `chio.response.digest.v1` (`src/lib.rs:56`; `tests/minimal_passport_fixtures.rs:37`)
- delete: `chio.policy.bundle.v1` (`tests/minimal_passport_fixtures.rs:31`)
- delete: `chio.enterprise.approval-case.v1`, `chio.enterprise.control-evidence-map.v1`, `chio.enterprise.data-governance-report.v1`, `chio.enterprise.evidence-export-bundle.v1`, `chio.enterprise.telemetry-projection.v1` (`src/lib.rs:814-818`)
- delete: `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`src/lib.rs:825-826`)
- delete (test-only strings): `chio.agent-web.interop-verifier-report.v1` (`src/tests/source.rs:715`), `chio.disclosure.crypto-context-report.v1` (`src/tests/catalog.rs:1256`, `src/tests/source.rs:187`), `chio.disclosure.lineage-verifier-report.v1` (`src/tests/catalog.rs:1219`), `chio.public-settlement-verifier-report.v1` (`src/tests/catalog.rs:1144`), `chio.workflow.preflight-report.v1` (`src/tests/catalog.rs:821`, `:992`)

That is 31 deleted ids with a literal in this crate (`git grep -o 'chio\.[a-z0-9._-]+\.v[0-9]+'` intersected with the 158 ids of spec 9.34).

### Coverage pass: the other six crates

| id | role or class | crate | sign site | verify site | source |
|---|---|---|---|---|---|
| `chio.tee-capture-frame.v1` | `CaptureFrame` | `chio-tee` | `src/capture.rs:184` | none in this crate | w1b line 153 |
| `chio.receipt.v1` | `Receipt` | `chio-runtime-harness`, `chio-chaos` | harness `src/treaty.rs:159`; chaos `src/lib.rs:113` | none | w1b line 136 |
| `chio.treaty-epoch.v1` | no role row (`cutover-wave-items.md` line 55: change request to chio-lead) | `chio-runtime-harness` | `src/treaty.rs:61` | none | CWI line 55 |
| `chio.runtime.verifier-trust-bundle.v1`, `chio.runtime.peer-weights.v1` | `OperatorConfig` | `chio-runtime-harness` | `src/kernel.rs:177`, `:226` (fixed seed `[1; 32]`) | none | w1b line 140 |
| capability token | `Capability` | `chio-runtime-harness` | `src/kernel.rs:85` | none | w1b line 138 |

- delete: `chio.tee-bless-audit.v1` (`crates/trust/chio-replay-corpus/src/audit.rs:18` schema, `:151-161` sign, `:164-180` verify, `:190` writer). Role-table line 218, DELETE (D1), "No caller outside the crate"; role-table-part2 line 120; spec 9.34 line 1348.
- delete: `chio.pheromone.query-report.v1` (`crates/kernel/chio-runtime-harness/src/kernel.rs:240` body literal, signed `:251`). Spec 9.34 line 1231; role-table line 419 (local pheromone DELETED whole, owner `wave2:chio-pheromone`, done by w1x). w1b line 140 still lists it under `OperatorConfig`. Its doc lines are in `deleted-id-doc-references.md` (section 5).
- delete: `chio.runtime.pheromone-policy.v1` (`crates/kernel/chio-runtime-harness/src/kernel.rs:202` via `CHIO_RUNTIME_PHEROMONE_POLICY_SCHEMA`, signed `:233`). Spec 9.34 line 1231; role-table line 419. Constant value from `crates/kernel/chio-runtime-core/src/schema.rs:16`.
- delete (wrapper only): `chio.runtime.admission-report.v1` (`crates/kernel/chio-runtime/src/lib.rs:237-264` wrappers; the signer and verifier are in `chio-runtime-core/src/serde_io.rs:114-148`). Role-table line 196, DELETE (D1). The `chio-runtime-core` card (`w4-kernel`) owns the code.


## 5. Doc references

From `deleted-id-doc-references.md`, the lines for the 13 ids of the spec group "Capability proof, guard decision and proof-room evidence" plus `chio.runtime.terminal-receipt-signature.v1` (104 lines). Line numbers in the left column are lines of `deleted-id-doc-references.md`.

Prose and spec (non-generated):
- 22: `docs/architecture/transparency/GAP-ANALYSIS.md:53:chio.proof-room.receipt-evidence.v1`
- 45, 48-51, 76-79, 88: `docs/security/toolchain/wire-schema-duplicates.md` lines 100, 133, 139, 145, 151, 757, 762, 767, 772, 962
- 175, 182-194: `spec/CHIO-PQ-1.md` lines 1266, 1275-1282 (the deleted-ids list itself)
- 322-329: `spec/PROTOCOL.md` lines 3864, 3871, 3873, 3882, 3884, 3889, 3890 (x2)
- 476, 508, 531, 544, 553: `spec/schemas/chio-wire/v1/README.md` lines 94, 261, 327, 368, 395

Generated (regenerated by the deleting card, per the file's header):
- 420-429: `spec/schemas/chio-proof-room/v1/{bundle,docker-quickstart-evidence,first-run-capability-proof,first-run-command-log,first-run-guard-report,fixture-catalog,fixture-root-catalog,receipt-evidence,release-truth,verifier-report}.schema.json`
- 440, 441, 452: `spec/schemas/chio-transaction/v1/capability-proof.schema.json:9`, `guard-decision.schema.json:9`, `spec/schemas/chio-trust/v1/trust-root.schema.json:9`
- 632, 676, 681-684, 693-694: `spec/schemas/chio-wire/v1/proof-room/proof-room-receipt-evidence-body.schema.json:4`, `runtime/terminal-receipt-signature.schema.json:31`, `transaction/capability-proof-body.schema.json:4, 30`, `transaction/guard-decision-body.schema.json:4, 40`, `trust/trust-root-body.schema.json:4, 39`
- 723-731, 766, 798, 821, 834, 843: `spec/schemas/registry.json` lines 1113-1161, 2454, 3552, 3974, 4236, 4410
- 872, 935, 975, 976, 997, 998, 1007, 1008: `spec/schemas/signed-artifact-examples/` for `chio.capability.proof.v1`, `chio.guard.decision.v1`, `chio.proof-room.receipt-evidence.v1`, `chio.proof.first-run.trust-roots.v1/captured-1.json:19` (`chio.trust.root.v1`), `chio.runtime.terminal-receipt-signature.v1` (2), `chio.trust.root.v1` (2)
- 1071-1072, 1116-1117, 1148-1149, 1163, 1174-1175: `spec/schemas/signed-artifact-schemas.json` lines 211, 215, 2177, 2181, 3264, 3268, 3659, 3868, 3872
- 1208, 1252, 1279-1288, 1309, 1324: `spec/wire-schemas.lock` lines 738, 2863, 4483-4538, 5383, 5863

Lines for the other deleted ids this crate mentions (enterprise, web3 settlement, disclosure, agent-web, runtime terminal receipt and trusted-time proof, digests, policy bundle) belong to those ids' families and are not repeated here.

### Coverage pass: the other six crates

Lines of `deleted-id-doc-references.md` (left number) for the deleted ids whose code is in these six crates. That file was being edited during this pass; the numbers were read at 2026-12-11 21:56 local time and may shift.
- `chio.tee-bless-audit.v1` (`chio-replay-corpus`): 278 `spec/CHIO-PQ-1.md:1362`; 538 `spec/schemas/chio-wire/v1/README.md:388`; 819 `spec/schemas/registry.json:4364`; 1135 `spec/schemas/signed-artifact-schemas.json:3807`; 1278 `spec/wire-schemas.lock:5758`.
- `chio.runtime.pheromone-policy.v1` (constant used in `chio-runtime-harness`; deletion owned by w1x / `wave2:chio-pheromone`): 1300 `spec/fixtures/shared-security-identifiers.json:124`; 1302 `spec/schemas/chio-runtime/v1/pheromone-policy.schema.json:29`; 1304 `spec/schemas/chio-wire/v1/README.md:365`; 1307, 1308 `spec/schemas/chio-wire/v1/runtime/runtime-pheromone-policy-body.schema.json:4, 100`; 1310 `spec/schemas/registry.json:4217`; 1312 `spec/schemas/signed-artifact-examples/chio.runtime.pheromone-policy.v1/captured-1.json:26`; 1315, 1316 `spec/schemas/signed-artifact-schemas.json:3637, 3641`; 1318 `spec/wire-schemas.lock:5298`.
- `chio.pheromone.query-report.v1` (literal in `chio-runtime-harness`; deletion owned by w1x / `wave2:chio-pheromone`): 1301 `spec/schemas/chio-pheromone/v1/query-report.schema.json:9`; 1303 `spec/schemas/chio-wire/v1/README.md:317`; 1305, 1306 `spec/schemas/chio-wire/v1/pheromone/pheromone-query-report-body.schema.json:4, 49`; 1309 `spec/schemas/registry.json:3910`; 1311 `spec/schemas/signed-artifact-examples/chio.pheromone.query-report.v1/captured-1.json:11`; 1313, 1314 `spec/schemas/signed-artifact-schemas.json:3190, 3194`; 1317 `spec/wire-schemas.lock:4048`.
- `chio.runtime.admission-report.v1` (wrappers in `chio-runtime`; code owned by `chio-runtime-core`): 82 `docs/security/toolchain/wire-schema-duplicates.md:822`; 181 `spec/CHIO-PQ-1.md:1271`; 350 `spec/fixtures/shared-security-identifiers.json:40`; 422 `spec/schemas/chio-runtime/v1/admission-report.schema.json:31`; 690 `spec/schemas/registry.json:789`; 958 `spec/schemas/signed-artifact-examples/chio.runtime.admission-report.v1/captured-1.json:150`; 1258 `spec/wire-schemas.lock:5183`.
- `chio-loadgen`, `chio-tee`, `chio-chaos`: no deleted id in their code, so no lines.


## 6. Facts the skeleton could not settle

- The brief and `deleted-id-doc-references.md` cite "CHIO-PQ-1 section 9.36"; in `pq-spec` at `e75d872c35` the deleted-ids list is section 9.34 (line 1201), and section 9.35 is "Freeze questions". The doc-references file was built at `684c7d931b`; its `spec/CHIO-PQ-1.md:1275` line for `chio.capability.proof.v1` is line 1252 in `e75d872c35`.
- Spec 9.34 deletes `chio.proof-room.bundle.v1`, the tag of the bundle manifest this crate exists to verify (`src/bundle_a.rs:844`). Role-table line 160 says "registry row only". Whether the crate's DSSE bundle check (`src/bundle_a.rs:818-884`) stays under another id, an exempt format, or goes, is not stated in either source.
- Every required receipt-coverage category is `runtime_terminal_*` (`src/lib.rs:859-863`), and `receipt_signature_body` accepts only two schemas, both deleted. With both deleted, `src/receipt_coverage.rs` has no id left to verify; no card says what replaces the receipt-coverage matrix.
- The first-run authority evidence requires three artifacts (`src/lib.rs:828-841`); two (`capability-proof`, `guard-report`) are deleted ids and one (`trust-roots`) is ProofBundleIssuer. Role-table line 357 says the governed action graph keeps only its trust-roots node; the effect on `verify_first_run_authority_evidence` (`src/bundle_a.rs:541-574`) is not carded.
- Five response or fixture tags this crate emits are not in `role-table-registry-dump.txt` and not in spec 9.34: `chio.proof-room.trusted-bundle-signers.v1` (`src/server.rs:475`), `chio.proof-room.upload-verification.v1`, `chio.proof-room.quickstart-doctor-report.v1`, `chio.proof-room.negative-fixture.v1`, `chio.proof-room.fixture-error.v1`. They are unsigned as read; whether they are registered was not checked outside the dump.
- Key ids here are raw public-key hex (`PublicKey::from_hex` / `to_hex`), and trust roots pin `sha256_hex(key_id)` (`src/bundle_a.rs:912`). How these map to `KeyId` after wave 1 is not stated for this crate.
- The env-var key sets in `src/lib.rs` each name a trust purpose; which role each set maps to (for example enterprise approval keys, commerce payment signer keys, public-settlement oracle keys) was not matched to the 32-role enum here.
- `build.rs` includes `crates/products/proof_fixture_build.rs`, outside this crate; whether it hashes or embeds signed fixtures that wave 8 regenerates was not read.
- Which card or wave deletes the BBS checks (`src/crypto_context.rs:175`, `src/fixture_b.rs:676`) and the `bbs` feature on `chio-selective-disclosure` (`Cargo.toml:33`) is not stated in the inputs read.
- Callers in `chio-cli` (`PF/collect.rs`, `PF/fixture*.rs`) produce what this crate verifies; they are wave 6 and were not read.

### Coverage pass: the other six crates

- Correction to section 4 above (first pass): per the brief's ADDENDUM, `chio.proof-room.bundle.v1` is NOT deleted. It is an exempt DSSE payloadType (`EXEMPT_PAYLOAD_TYPES`, card w1b), and `deleted-id-doc-references.md` (header) leaves it out. The first-pass "delete: `chio.proof-room.bundle.v1`" line and the matching section 6 bullet predate that ruling.
- `chio-replay-corpus`: the map puts it in wave 5 (`w5-sweep`, line 234); role-table line 414 (owner rule, steward 2026-12-12) says it goes to wave 7. Which wins is not stated.
- `chio-runtime-harness` is a non-test library that signs with fixed seeds (`[1; 32]`, step-index seeds) and with `chio-attest-loopback` fixed keys. Whether that is in scope for card a8ad (SDK and example key hygiene) or a8c was not checked; neither names the crate.
- `chio-runtime-harness` signs two ids that spec 9.34 deletes (`chio.pheromone.query-report.v1`, `chio.runtime.pheromone-policy.v1`). Whether the harness keeps a pheromone path after w1x is not stated.
- `chio.treaty-epoch.v1` has no role row (`cutover-wave-items.md` line 55); the harness signs it at `src/treaty.rs:61`.
- `chio-tee` `tenant_sig` is a string `"ed25519:<base64>"` whose format is defined by `chio-tee-frame` (`w2-trust`); `chio-replay-corpus` uses `"ed25519:<hex>"`. Neither prefix is covered by a wave item read here.
- `chio-tee` accepts `CHIO_TEE_TENANT_KEY=generate` in the production binary (`src/main.rs:158-160`). No card read here rules on it.
- `chio-loadgen` and `chio-chaos` sign with a fresh `Keypair::generate()` per run or per receipt; no card names either crate's code.
- Whether `chio-runtime`'s delegated `verify_retained_runtime_treaty_authorization` checks a signature inside `chio-runtime-core` was not read (outside these folders).
