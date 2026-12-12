# skel-w5-sweep: wave 5 sweep card (chio-proof-room skeletoned; six crates not yet skeletoned)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Read with `git show`, `git grep` and `git ls-tree` on `origin/main`, scoped to `crates/products/chio-proof-room/`. Nothing was built, run or checked out. Paths below are relative to `crates/products/chio-proof-room/` unless they start with `crates/`, `spec/` or `docs/`.

## 1. Crates

`crate-migration-order.md` (lines 46, 224-234) assigns seven crates to `w5-sweep` (61 hits). Only `chio-proof-room` was in this skeleton's scope; the other six are listed as not yet skeletoned.

| Crate | Path | Level | Hits (map) | Skeleton status |
|---|---|---|---|---|
| `chio-proof-room` | `crates/products/chio-proof-room` | 18 | 32 | Skeletoned below (sections 1-6 cover this crate only) |
| `chio-loadgen` | `bench/chio-loadgen` | 19 | 1 | not yet skeletoned |
| `chio-runtime` | `crates/kernel/chio-runtime` | 19 | 2 | not yet skeletoned |
| `chio-runtime-harness` | `crates/kernel/chio-runtime-harness` | 19 | 6 | not yet skeletoned |
| `chio-tee` | `crates/trust/chio-tee` | 19 | 7 | not yet skeletoned |
| `chio-chaos` | `bench/chio-chaos` | 20 | 0 | not yet skeletoned |
| `chio-replay-corpus` | `crates/trust/chio-replay-corpus` | 20 | 13 | not yet skeletoned |

chio-proof-room detail:

| Crate path | Purpose | Owning card |
|---|---|---|
| `crates/products/chio-proof-room` (29 files: 23 in `src/`, 2 in `tests/`, `build.rs`) | "Focused Proof Room quickstart server" (`Cargo.toml` description). README: verifies Proof Room bundles from their source artifacts and serves their dashboard, declared assets and fixture reports over HTTP. | None for the crypto. Card a7e owns `src/main.rs` and the `chio-tls` dependency in `Cargo.toml` (a7e lines 105, 107). Cards a7i (line 222) and a8w (line 20) only describe the listener and router; they change nothing here. Card a3 (line 184) touches `spec/schemas/chio-proof-room/v1/receipt-evidence.schema.json` `/$defs/ed25519_public_key`, outside the crate. |

Other facts:
- `build.rs` is one line: `include!("../proof_fixture_build.rs")`, a file at `crates/products/proof_fixture_build.rs`, outside the crate folder. `src/lib.rs:870` includes the generated `proof_fixture_files.rs` (fixture files embedded at build time).
- No direct dependency on `ed25519-dalek`, `p256`, `ring` or `chio-core`. Crypto comes through `chio-core-types` (`PublicKey`, `Signature`, `crypto::verify_exempt`, `crypto::verify_wrapped`, test `Keypair`) and the verifier functions of the other 14 `chio-*` dependencies in `Cargo.toml` lines 23-37. `sha2` is used for digests.
- `Cargo.toml` has no `pq` feature (chio-store-sqlite and chio-control-plane do).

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

## 3. cutover-wave-items.md entries naming this crate

None. `grep -n -i 'proof room\|proof-room\|receipt_coverage\|runtime_security_claims'` over `cards/cutover-wave-items.md` finds no line. The only wave 5 entries (lines 224, 226) name `chio-store-sqlite`.

MASTER-PLAN.md section 6, line 252: wave 5 is "`chio-store-sqlite` (371 length constraints [V]), `chio-proof-room`, `chio-control-plane`", depth 18-20, 2 workers. Line 256: wave 8 regenerates "7,312 proof-room fixture files".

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
