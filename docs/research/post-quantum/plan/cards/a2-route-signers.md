# A2: route every direct signer through the signing trait

Master plan section 6, item A2. Size L. Owner WS2, with WS3's federation call sites.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5` on 2026-12-11; **[U]** not verified (collected in section 9).

## 1. Goal

On this branch no crate outside `chio-core-types` imports `ed25519_dalek`, and every function that signs a Chio artifact takes `&dyn SigningBackend` (the trait that exists on main, `crates/core/chio-core-types/src/crypto.rs:859` [V]) and never names a concrete key type or builds an `Ed25519Backend` itself. No byte on the wire changes: the algorithm is still Ed25519, the wrapper is still v1 (88 bytes), and every existing fixture, golden and vector stays valid. The cutover then swaps one trait and one key type and does not have to find hidden signers.

## 2. Branch

`pq/a2`, branched from `pq/a1a`. Merges to arc `main` as a green PR after A1a and A8c.

## 3. Files and crates

Rules that hold for every file below.

- The trait is `chio_core_types::crypto::SigningBackend`. Do not add a trait, a wrapper type, `RoleSigner`, `AuthorityRole` or `KernelAuthorities`. Those belong to the cutover.
- **Precondition, supplied by A1a (`a1a-delete-floors-features.md`):** `impl SigningBackend for Keypair` exists in `chio-core-types`. On `origin/main` only `Ed25519Backend` implements the trait (`crypto.rs:1081` [V]); `Keypair` does not. With the impl, a caller that passes `&keypair` to a parameter of type `&dyn SigningBackend` compiles unchanged by unsized coercion. That is why the caller files (about 150 call sites [V], counted in section 5) are not in this card. If the impl is missing on `pq/a1a` when work starts, stop and ask the plan steward. Do not add it here: A2 never edits `crypto.rs`.
- Sign with `signer.sign_wrapped(SCHEMA, &canonical)` or `signer.sign_bytes(SigningMessage::exempt(..))` and take `.signature` from the `SigningOutcome`. Where the body carries the signer's key, read the key once with `signer.public_key()?` and sign with `sign_wrapped_for_identity(&key, ..)` so the body and the signature cannot name different keys.
- A signing error is returned. No fallback to a second key, no retry with a locally built backend.
- No renames of public functions, public struct fields or types. A parameter may be renamed inside a function this card edits (`keypair` to `signer`); public struct fields keep their names and change type only. The cutover renames them once.
- Schema ids, the `"ed25519:"` and `alg: "ed25519"` strings, hex and base64 forms, and `Signature::to_bytes()` call sites stay as they are.

### crates/guards/chio-wasm-guards

| Path | Change |
|---|---|
| `Cargo.toml` | Delete line 45, `ed25519-dalek = { workspace = true }` [V]. Leave `rand_core` in dev-dependencies. |
| `src/manifest.rs` | Delete `use ed25519_dalek::{Signature, VerifyingKey};` (line 21 [V]). Rewrite the tail of `verify_signed_module` (the function starts near line 273 [V]): keep the trusted-key comparison and the hash check in the same order, then parse with `PublicKey::from_hex` and `Signature::from_hex` on the `normalize_hex` output and verify with `chio_core::crypto::verify_wrapped_bytes(&pk, WASM_MODULE_SCHEMA, &canonical, &sig)`. Split the statement builder out of `signed_module_message` as a private `module_statement(..) -> Result<CanonicalBytes, WasmGuardError>`; `signed_module_message` stays public with the same output. Add the one producer: `pub fn sign_module(wasm_bytes: &[u8], module_name: &str, version: &str, signer: &dyn SigningBackend) -> Result<SignedWasmModule, WasmGuardError>`. It hashes the bytes, reads `signer.public_key()?`, signs the statement with `sign_wrapped_for_identity`, and fills `signer_public_key` with `to_hex()` and `signature` with `to_hex()`. In the test module replace `use ed25519_dalek::{Signer, SigningKey}` (line 664 [V]) and `make_signed` with `Keypair` and `sign_module`. Update the module doc and field docs only where they name `ed25519_dalek` or `verify_strict`. |
| `src/wiring.rs` | Test module only: delete `use ed25519_dalek::Signer;` (line 114 [V]) and the hand-built signature at lines 401 to 418 [V]; use `Keypair::generate()` and `manifest::sign_module`. |
| `tests/escape/aggregate.rs` | Replace the `ed25519_dalek` signer (line 22 [V]) with `Keypair` and `sign_module`. |
| `tests/escape/signed_but_malicious.rs` | Same (line 27 [V]). |
| `tests/policy_driven_loading.rs` | Same (line 30 [V]). |
| `tests/signing_roundtrip.rs` | Same (line 23 [V]). |
| `tests/escape/fixtures/README.md` | Line 6 names `ed25519_dalek` [V]; say the harness signs with `chio_core::crypto::Keypair`. |

### crates/products/chio-cli

| Path | Change |
|---|---|
| `Cargo.toml` | Delete line 121, `ed25519-dalek = { workspace = true }` [V]. Leave both `rand_core` lines. A1a does not edit this manifest. |
| `src/guards/sign.rs` | Delete `use ed25519_dalek::{Signer, SigningKey};` (line 23 [V]). `load_signing_key` returns `Keypair` (`Keypair::from_seed(&seed)` after the existing hex and length checks, with the same error messages). `cmd_guard_sign` calls `chio_wasm_guards::manifest::sign_module(&wasm_bytes, name, version, &keypair)` and no longer builds the message itself. `write_random_seed` (test only) becomes `Keypair::generate()` plus `seed_hex()`. `cmd_guard_verify` is unchanged. |
| `src/cli/replay/validate.rs` | `verify_tenant_sig` (line 148 [V]) keeps its signature `(frame, &[u8; 32])` and delegates to `chio_tee_frame::verify_tenant_sig` (`crates/trust/chio-tee-frame/src/schema.rs:131` [V]); delete the local `ed25519_dalek` calls (lines 154 to 157 [V]) and the local `decode_tenant_sig` if nothing else uses it. Map the error to `ValidateError::TenantSig`. Test module (line 296 [V]): sign with `Keypair::from_seed(&[7; 32])` and `sign_wrapped(TEE_CAPTURE_FRAME_SCHEMA, ..)`; where a test passes `kp.verifying_key().to_bytes()` use `kp.public_key_bytes()`. A1a does not edit this file. |
| `src/cli/replay/bless.rs` | Test module only (line 80 [V]): same replacement, seed `[19; 32]` kept. |
| `src/cli/replay/execute.rs` | Test module only (line 482 [V]): same, seed `[7; 32]` kept. |
| `src/cli/replay/traffic.rs` | Test module only (line 246 [V]): same. |
| `tests/replay_traffic.rs` | `sign_frame` and `write_tenant_pubkey` helpers (lines 80 to 97 [V]) take `&Keypair`; sign with `sign_wrapped("chio.tee-capture-frame.v1", ..)`; write `public_key_bytes()`. |

### tests/replay (package `chio-replay-gate`)

| Path | Change |
|---|---|
| `Cargo.toml` | Delete line 22, `ed25519-dalek = { workspace = true }` [V]. |
| `src/driver.rs` | `ScenarioDriver.signing_key: SigningKey` becomes `keypair: Keypair` built with `Keypair::from_seed(&seed)`. Replace `signing_key()` and `verifying_key()` with `keypair(&self) -> &Keypair` and `public_key(&self) -> PublicKey`. Delete `sign(&self, &[u8])`: it signs unframed bytes, has no caller outside this file's tests [V], and the trait has no way to express it. Rewrite the two tests that used it (`signer_seed_loads_to_expected_pubkey`, `signing_is_deterministic`, lines 315 and 326 [V]) over `Keypair` and `sign_wrapped`. The expected public key hex in the first test must not change. |
| `src/gate.rs` | Line 638 [V]: `hex::encode(driver.verifying_key().to_bytes())` becomes `driver.public_key().to_hex()`. |
| `tests/corpus_smoke.rs` | Line 222 [V]: same. |
| `tests/golden_byte_equivalence.rs` | Line 172 [V]: same. |
| `tests/rebless_corpus.rs` | Line 132 [V]: same. |
| `test-key.seed.README` | Line 39 names `ed25519_dalek::SigningKey` [V]; name `chio_core_types::crypto::Keypair`. The seed file itself is not touched. |

### crates/trust/chio-tee

| Path | Change |
|---|---|
| `src/capture.rs` | `sign_frame(mut inputs: FrameInputs, signer: &dyn SigningBackend)` (line 174 [V]); body calls `signer.sign_wrapped(TEE_CAPTURE_FRAME_SCHEMA, &body)` and takes `.signature`. `runner.rs:382` passes `&self.keypair` and needs no edit [V]. **Shared with card A8c**, which owns `new_event_id` in this file; see section 5. |

### crates/trust/chio-revocation-oracle

| Path | Change |
|---|---|
| `src/signer.rs` | `Ed25519RootSigner` holds `signer: Arc<dyn SigningBackend>` and `public_key: PublicKey` in place of `keypair: Keypair` [V lines 97 to 100]. `new(signer_id, keypair: Keypair)` keeps its signature and stores the keypair behind the `Arc`. Add `pub fn from_backend(signer_id: impl Into<String>, signer: Arc<dyn SigningBackend>) -> Result<Self>` which reads `public_key()` once and fails closed with `RevocationOracleError::SignerRejected` if it cannot. `from_signing_key`, `public_key()` and `verifier()` keep their signatures. `sign_epoch_root` calls `sign_wrapped_for_identity(&self.public_key, PASSPORT_REVOCATION_ROOT_SCHEMA, ..)`. The type name, `Ed25519RootVerifier`, `ED25519_SIGNATURE_LEN` and `RootSignature` are untouched. |

### crates/kernel/chio-kernel-core

| Path | Change |
|---|---|
| `src/evidence_verify/builders.rs` | `CheckpointSigningContext<'a>` (lines 8 to 11 [V]): field `keypair: &'a Keypair` becomes `signer: &'a dyn SigningBackend`. This is the one field rename in the card; the struct has seven construction sites, all listed here. In the builder (destructure at line 44, body at lines 121 to 131 [V]) read `let kernel_key = signer.public_key()?` once, put it in `KernelCheckpointBody.kernel_key`, and sign with `signer.sign_wrapped_for_identity(&kernel_key, CHECKPOINT_SCHEMA, &canonical)`. Map errors to `CheckpointError::Serialization` as today. |
| `src/evidence_verify/tests.rs` | Line 19 to 20 [V]: the `signing(keypair)` helper builds the context with `signer: keypair`. |

### crates/kernel/chio-kernel

| Path | Change |
|---|---|
| `src/checkpoint.rs` | `build_checkpoint`, `build_checkpoint_with_previous`, `build_checkpoint_with_chain_frontier` (lines 45, 71, 97 [V]) take `signer: &dyn SigningBackend` in place of `keypair: &Keypair`; the two context literals (lines 86, 112 [V]) use `signer`. The module doc example (lines 12 to 16 [V]) still compiles with a `Keypair`. |

### crates/platform/chio-store-sqlite

| Path | Change |
|---|---|
| `src/receipt_store.rs` | Line 2254 to 2256 [V]: context literal `keypair: &signer.keypair` becomes `signer: &signer.keypair`. Nothing else. **Shared with A1a, which owns this file** (it drops the floor import at line 20). A2 applies this one hunk on top of A1a's version. |
| `src/receipt_store/support/checkpoint_validate.rs` | Lines 862 to 864 and 1229 to 1231 [V]: same one-line change in each context literal. |

The store's public method `create_next_receipt_checkpoint(&self, max_batch, keypair: &Keypair)` and the `ReceiptStore` trait method of the same name are **not** changed here; see section 6.

### crates/tooling/chio-bundle-verify

| Path | Change |
|---|---|
| `tests/support/mod.rs` | Line 109 [V]: context literal uses `signer:`. |

### crates/trust/chio-federation (WS3 call sites)

| Path | Change |
|---|---|
| `src/bilateral_dsse/sign.rs` | Every `&Keypair` parameter becomes `&dyn SigningBackend`: `sign_dsse_envelope`, `sign_dsse_envelope_full`, `sign_chio_bilateral_dsse_envelope` (two signers each), `sign_dsse_envelope_with_cosigner`, `co_sign_signature_slice`, `sign_chio_bilateral_dsse_envelope_with_cosigner`, `co_sign_chio_bilateral` (one signer each) [V lines 3 to 345]. Delete the five `Ed25519Backend::new(..clone())` lines (66, 67, 139, 140, 237 [V]) and call `sign_bytes` on the parameter. Read each public key once with `public_key()?` and map the error to `BilateralCoSigningError::TransportFailure`. The independent-key check, the producer self-check `verify_dsse_envelope`, the `alg: "ed25519"` strings and `sig_x.to_bytes()` stay. |
| `src/bilateral_dsse/typestate_handlers.rs` | `DraftedData.org_b_keypair` (line 5 [V]) and the `draft` parameter (line 40 [V]) become `&'a dyn SigningBackend`; `sign_host` (line 92 [V]) signs with it directly. |
| `src/bilateral_dsse/tests.rs` | Add the tests in section 7. Existing calls compile unchanged. |
| `src/bilateral.rs` | `InProcessCoSigner.origin_keypair` (line 162 [V]) becomes `Arc<dyn SigningBackend>`; `InProcessCoSigner::new` takes `origin_keypair: impl SigningBackend + 'static`; line 225 [V] signs with the stored backend. `co_sign_with_origin` (line 262 [V]) and `LocalBilateralInvocationFixtureRequest.tool_host_keypair` (line 290 [V]) change type to `&dyn SigningBackend`, names kept. Trim the import at line 15 [V]. |
| `src/trust_establishment.rs` | The `Keypair` convenience forms stop building a backend: `sign` (line 320 [V]) and `sign_with_capabilities` (line 421 [V]) take `local_keypair: &dyn SigningBackend` and pass it straight to the `_with_backend` form; `KernelTrustExchange::new` (line 634 [V]) takes `impl SigningBackend + 'static` and boxes it. Delete lines 322, 424 and the `Ed25519Backend::new` at 637 [V]. The `_with_backend` functions are unchanged. Collapsing each pair into one function is cutover work, not this card. |

### crates/trust/chio-federation-transport-iroh

| Path | Change |
|---|---|
| `src/lanes/bilateral.rs` | `BilateralCoSignHandler.origin_keypair` (line 611 [V]) becomes `Arc<dyn SigningBackend>`; `new` (line 635 [V]) takes `impl SigningBackend + 'static`; line 763 [V] signs with it. Fix the field doc at lines 609 to 610. Leave the module doc at lines 49 to 50 alone. A1a does not edit this file. |

## 4. Plan corrections that apply

- Section 12, `ws2-kernel-authorities.md` row: that file's phases A, B, C are replaced by section 6. This card is item A2 only. `KernelAuthorities` lands at wave 3, so it does not appear here.
- Section 3.1: `SigningBackend` and `Ed25519Backend` are deleted at wave 1 and replaced by `Signer`. A2 therefore adds no new use of `Ed25519Backend` in non-test code and leaves the trait itself alone.
- Section 3, signed bytes: wrapper v2 arrives at wave 1. A2 keeps v1 and must not write the literal 88 anywhere new; existing doc comments that say "88 bytes" are left.
- Section 5.2: the signer field in receipts and checkpoints is named `signer` after the cutover. A2 does not rename `kernel_key` in `KernelCheckpointBody`.
- Section 5.3 and the WS3 table (`ws3-federation-threshold.md` section 4): the DSSE predicate's `alg` members and the 64-byte signature decoding are removed in wave 2, not here.
- Ruling from the orchestrator on the A1 overlap: A1a owns every file both cards touch, and A2 never edits `crates/core/chio-core-types/src/crypto.rs`.

## 5. Dependencies and overlaps

**Must merge first:**

1. A1a (`a1a-delete-floors-features.md`, branch `pq/a1a`). It supplies `impl SigningBackend for Keypair`. A2 branches from `pq/a1a`.
2. A8c (`a8c-entropy-misuse.md`). It edits `new_event_id` in `crates/trust/chio-tee/src/capture.rs`; A2 rebases its `sign_frame` hunk on it.

**Shared with A1a**, computed against section 5 and the file tables of the A1a card. A1a owns every shared file.

| File | A1a's change | A2's change |
|---|---|---|
| `crates/platform/chio-store-sqlite/src/receipt_store.rs` | Line 20: drops the floor import | Lines 2254 to 2256: one context-literal field |

That is the only shared file. `crates/core/chio-core/Cargo.toml` is no longer in this card: A1a deletes its dead `ed25519-dalek` line (line 37) itself.

A1a does not edit `crates/products/chio-cli/Cargo.toml`, `crates/products/chio-cli/src/cli/replay/validate.rs` or `crates/trust/chio-federation-transport-iroh/src/lanes/bilateral.rs`; A2 edits them alone. If A1b (`a1b-delete-alt-key-types.md`) is revived, A1b owns `validate.rs` and `lanes/bilateral.rs` (it changes doc lines in each) and A2 rebases on it.

A1a also edits other files in crates this card touches (`crates/trust/chio-federation/tests/trust_establishment.rs`, `crates/tooling/chio-bundle-verify/Cargo.toml`, `src/verify.rs`, `tests/hybrid.rs`, `crates/trust/chio-tee/Cargo.toml`). None of them is in section 3.

**Shared with A8c:** `crates/trust/chio-tee/src/capture.rs`. A8c owns `new_event_id` and `decode_seed_low_bytes` (lines 62 to 90); A2 owns `sign_frame` (lines 166 to 190). A8c merges first (steward ruling) and A2 rebases. Both cards touch the `use chio_core::crypto::Keypair;` line 29: after both, the import is needed only by the test module.

**Files this card deliberately does not touch**, because the `Keypair` impl keeps them compiling: the callers of the bilateral DSSE sign functions (10 files outside `chio-federation` [V], for example `crates/kernel/chio-kernel/src/kernel/construction.rs:1609`, `crates/trust/chio-attest-loopback/src/package.rs:200`), the callers of `build_checkpoint*` (including `fuzz/fuzz_targets/merkle_checkpoint.rs:88`), the users of `Ed25519RootSigner` (18 files [V]), and the users of `InProcessCoSigner::new`, `BilateralCoSignHandler::new`, `KernelTrustExchange::new` and `LocalBilateralInvocationFixtureRequest` (24 files [V]). If the build lane reports a coercion failure in one of them (a `&&Keypair`, or a generic context), fix that call site with an explicit `&*` or `as &dyn SigningBackend` and report the file so the overlap list is corrected.

## 6. Must not change

- Any signed byte. Ed25519 is deterministic, so for the same key and body the trait path and the old path give identical signatures. Replay goldens, wire vectors, proof-room fixtures and corpus seeds are not regenerated.
- `crates/core/chio-core-types/src/crypto.rs` and everything else under `chio-core-types`.
- `ReceiptStore::create_next_receipt_checkpoint(&self, u64, &Keypair)` (`crates/kernel/chio-kernel/src/receipt_store.rs:806` [V]), the SQLite method of the same name (`receipt_store.rs:3860` [V]), `create_checkpoint_anchored` and `create_next_receipt_checkpoint_tx` (`checkpoint_validate.rs:1167, 1180` [V]). The SQLite method clones the keypair into a writer closure that outlives the borrow (`receipt_store.rs:3865 to 3870` [V]); a `&dyn SigningBackend` cannot be moved there, and an owned signer handle is the design `KernelAuthorities` brings at wave 3. The plan steward ruled that it stays (section 9).
- `KernelConfig.keypair`, kernel receipt signing, the capability authority and the remote signer crate. They already sign through the trait or are replaced whole at wave 3.
- Verification rules. `verify_signed_module` and the CLI `verify_tenant_sig` may only get stricter: both end on the core Ed25519 path, which uses `verify_strict` (`crypto/ed25519_verification.rs:19` [V]). The CLI verifier used non-strict `verify` before; a signature that passes only the non-strict check is now refused, which is the fail-closed direction.
- Manifest and sidecar formats (`guard-manifest.yaml`, `.wasm.sig`), the `tenant_sig` format, the DSSE envelope, `RootSignature`, checkpoint bodies, schema ids.
- CLI flags, exit codes and error codes of `chio guard sign`, `chio guard verify` and `chio replay`.
- `scripts/`, CI workflows, `deny.toml`, the workspace `Cargo.toml` (the `ed25519-dalek` workspace entry stays for `chio-core-types`), `deploy/docker/*/Cargo.toml`.

## 7. Tests

No test file is deleted and no `regression_*.rs` file is renamed, so no `#2054` citation is needed.

Each new test uses a local test double that implements `SigningBackend` (a `FailingBackend` whose `sign_bytes` returns `Err`, or a `CountingBackend` that wraps a `Keypair` and counts calls). Define the double in the test module that uses it.

| File | Test | Asserts |
|---|---|---|
| `crates/guards/chio-wasm-guards/src/manifest.rs` | `sign_module_round_trips_through_verify_signed_module` | A module signed with `sign_module` verifies under the signer's key. |
| same | `sign_module_matches_direct_keypair_signature` | For seed `[7; 32]`, `sign_module(..).signature` equals `Keypair::sign_wrapped(WASM_MODULE_SCHEMA, ..).to_hex()`. |
| same | `sign_module_returns_backend_failure` | `FailingBackend` gives `Err(WasmGuardError::SignatureVerification(_))` and no sidecar value. |
| same | `verify_signed_module_refuses_wrong_length_key_and_signature` | A 31-byte key and a 63-byte signature are each refused. |
| `crates/products/chio-cli/src/guards/sign.rs` | `sign_output_is_stable_for_a_fixed_seed` | With a fixed seed file, the sidecar's `signer_public_key` and `signature` equal the values from `sign_module` over the same inputs. |
| `crates/trust/chio-tee/src/capture.rs` | `sign_frame_signs_through_the_supplied_backend` | `CountingBackend` records exactly one signing call and the frame verifies. |
| same | `sign_frame_returns_backend_failure` | `FailingBackend` gives `CaptureError::SigningPayload`. |
| `crates/trust/chio-revocation-oracle/src/signer.rs` | `from_backend_signs_under_the_backend_identity` | A signer built with `from_backend` produces a root signature its `verifier()` accepts. |
| same | `sign_epoch_root_fails_closed_on_backend_failure` | `FailingBackend` gives an error, not a signature. |
| same | `sign_epoch_root_refuses_a_backend_that_changed_identity` | A backend whose key differs from the one cached at construction is refused. |
| `crates/kernel/chio-kernel-core/src/evidence_verify/tests.rs` | `checkpoint_is_signed_through_the_backend` | `CountingBackend` records one call; the checkpoint verifies; `kernel_key` equals the backend key. |
| same | `checkpoint_refuses_backend_failure` | `FailingBackend` gives `CheckpointError`. |
| same | `checkpoint_bytes_match_direct_keypair_path` | For a fixed seed and inputs, the signature equals `Keypair::sign_wrapped(CHECKPOINT_SCHEMA, ..)`. |
| `crates/trust/chio-federation/src/bilateral_dsse/tests.rs` | `sign_dsse_envelope_returns_backend_failure` | `FailingBackend` as Org B gives `BilateralCoSigningError::TransportFailure`. |
| same | `sign_dsse_envelope_signs_each_party_once` | Two `CountingBackend`s each record one call (the producer self-check must not sign again). |
| `crates/trust/chio-federation/src/bilateral.rs` (test module) | `in_process_cosigner_signs_through_the_backend` | An `InProcessCoSigner` built from a `CountingBackend` records one call per accepted request and none for a refused one. |
| `crates/trust/chio-federation-transport-iroh/src/lanes/bilateral.rs` (test module) | `cosign_handler_signs_through_the_backend` | Same for `BilateralCoSignHandler`. |
| `tests/replay/src/driver.rs` | `signer_seed_loads_to_expected_pubkey`, `signing_is_deterministic` | Rewritten over `Keypair`; the expected public key hex is the value in the file today. |

## 8. Acceptance evidence

Run from the arc repo root on the build host, on `pq/a2`.

1. No raw classical signer outside the core crate:
   ```
   git grep -nE 'ed25519_dalek::|use ed25519_dalek' HEAD -- crates tests fuzz examples xtask | grep -v '^HEAD:crates/core/chio-core-types/'
   ```
   Must print nothing.
2. No manifest outside the core crate depends on the classical crate:
   ```
   git grep -nE '^ed25519-dalek' HEAD -- 'crates/*/*/Cargo.toml' tests/replay/Cargo.toml
   ```
   Must print exactly one line, in `crates/core/chio-core-types/Cargo.toml` (A1a removed the dead line in `chio-core`).
3. No signing function in the touched federation code builds its own backend:
   ```
   git grep -nE 'Ed25519Backend::(new|generate)' HEAD -- crates/trust/chio-federation/src crates/trust/chio-federation-transport-iroh/src
   ```
   Must print only lines in `bilateral_dsse/tests.rs` and `bilateral_verifier/tests.rs`.
4. No artifact signer in the touched files takes a concrete key:
   ```
   git grep -nE 'keypair: &(.a )?Keypair' HEAD -- crates/trust/chio-federation/src/bilateral_dsse/sign.rs crates/trust/chio-federation/src/bilateral_dsse/typestate_handlers.rs crates/trust/chio-federation/src/bilateral.rs crates/trust/chio-federation/src/trust_establishment.rs crates/kernel/chio-kernel-core/src/evidence_verify/builders.rs crates/kernel/chio-kernel/src/checkpoint.rs crates/trust/chio-tee/src/capture.rs
   ```
   Must print nothing.
5. The core crate's signing file is untouched by this branch:
   ```
   git diff --name-only pq/a1a...HEAD -- crates/core/chio-core-types
   ```
   Must print nothing.
6. The branch changed only files this card lists:
   ```
   git diff --name-only pq/a1a...HEAD
   ```
   Every line must be a path in section 3 (plus any call site reported under section 5's coercion note).
7. Workspace builds, all targets:
   ```
   cargo check --workspace --all-targets
   ```
   Must end with `Finished`.
8. Tests of the touched crates:
   ```
   cargo test -p chio-wasm-guards -p chio-tee -p chio-tee-frame -p chio-revocation-oracle -p chio-kernel-core -p chio-federation -p chio-federation-transport-iroh -p chio-bundle-verify -p chio-replay-gate
   cargo test -p chio-kernel --lib checkpoint
   cargo test -p chio-store-sqlite --lib receipt_store
   cargo test -p chio-cli --lib guards::sign
   cargo test -p chio-cli --lib replay
   cargo test -p chio-cli --test replay_traffic
   cargo test -p chio-conformance --test b4_bilateral_dsse_pae_conformance --test b4_bilateral_dsse_signature_slice
   ```
   Each must end with `test result: ok` and `0 failed`.
9. Signed bytes did not move: the replay gate's golden test passes without a rebless.
   ```
   cargo test -p chio-replay-gate --test golden_byte_equivalence
   git status --porcelain tests/replay
   ```
   The test must pass and `git status` must print nothing.
10. `cargo clippy --workspace --all-targets -- -D warnings` must end with `Finished` (unused `Keypair` imports are the likely failure).

## 9. Unverified

- **[U]** That the merged `pq/a1a` carries `impl SigningBackend for Keypair`. The A1a card commits to it (its section 5 and the steward ruling of 2026-12-11); the branch does not exist yet. Without it this card grows by roughly 40 caller files and must be re-scoped.
- **[U]** `PublicKey::from_hex` and `Signature::from_hex` accept exactly the bare 64-hex and 128-hex Ed25519 forms the sidecar carries today. A1a keeps the other key encodings in `chio-core-types` (removing them was A1b), so `from_hex` may also parse a prefixed non-Ed25519 key; the trusted-key comparison runs first and the pinned key decides, so this is no wider than the manifest pin. The existing test `signed_artifact_capture_wasm_module` (`manifest.rs:965` [V]) shows `to_hex()` output verifies under the current decoder, which supports this.
- **[U]** `chio_tee_frame::verify_tenant_sig` takes `(&Frame, &[u8; 32])` and builds the same wrapper the CLI's local `signing_payload` builds. The name and line were checked; the body was not read.
- **[U]** The file behind `pub mod typestate;` (`crates/trust/chio-federation/src/bilateral_dsse.rs:59` [V]) was not found in the folder listing. If it names `org_b_keypair` or `Keypair`, it joins the file list.
- **[U]** Whether `tests/replay` goldens embed anything derived from `ScenarioDriver::sign`. No caller was found outside `driver.rs` [V], so none is expected.
- **[U]** The `--lib` test filter names in step 8 (`checkpoint`, `receipt_store`, `guards::sign`, `replay`) match module paths; they were chosen from file paths, not from a test listing.
- **[U]** `rand_core` is still used in `chio-wasm-guards` dev code and `chio-cli` after the classical signer goes; if not, the build lane's unused-dependency gate will say so and the line is deleted then.
- **Ruled by the plan steward (2026-12-11):** `ReceiptStore::create_next_receipt_checkpoint` stays on `&Keypair` in A2. The owned signer handle is the `KernelAuthorities` change at wave 3. A1 adds `impl SigningBackend for Keypair`; the stop-and-ask precondition in section 3 stays until the A1 card shows it, and the shared-file table in section 5 is recomputed against the A1 card's file list when that card lands.
