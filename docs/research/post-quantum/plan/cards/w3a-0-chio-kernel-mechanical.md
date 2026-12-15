# w3a-0: chio-kernel on the w1a API (owner card, mechanical)

Owner card for `crates/kernel/chio-kernel` (`crate-migration-order.md` level 12, wave 3, 1094 hits). Feature card w3a (KernelAuthorities) and w3b (quorum callers) layer on after it (rule 1).

Refs used for every fact below, unless a line says otherwise:

- **Stack** = `stack/w1b-on-a1a` at `8f308cc509` (local branch; a1a `0ce57e0a90`, then w1a `0fa7b58f2d..5447112ead`, then w1b `13bdb8a594..8f308cc509`). `chio-kernel` on it is byte-identical to a1a.
- **w2c** = the uncommitted `chio-kernel-core` work in `/Users/connor/backbay/worktrees/arc/w2c` as read on 2026-12-12, plus `cards/w2c-kernel-core.md`. Marked [w2c-U] where the card depends on it: it can still change before w2c merges.
- **Snapshot** = `git archive 8f308cc509 crates/kernel/chio-kernel` in a scratch repository, where the three codemods of section 3.2 were run. Counts in this card come from those runs.

## 1. Goal

`chio-kernel` builds on the stack (w1a, w1b, w2c and every other dependency row of section 5 on the frontier) with no trust decision changed. Every symbol w1a deleted is gone from the crate, the kernel-core seams use the w2c types, and the library, clippy and loom commands of section 8 pass. Test, bench and lib-test code is migrated in the same card; it compiles and runs only where section 8 and finding F-d allow, which is a steward ruling.

## 2. Branch

`pq/w3a-0`, from `project/pq-cutover` once the frontier holds a row for every workspace dependency in section 5. Two pull requests stacked on that branch (section 3.5). w3a then starts from the tip of PR-B.

## 3. Files and crates

One crate: `crates/kernel/chio-kernel` (625 `src` files, 37 test targets, 15 benches; no bins or examples). Files outside it: `crates/kernel/chio-kernel/Cargo.toml` (bench rename), `scripts/negative-assertions-baseline.txt` (ratchet after a deletion), `ci-gates/pq-cutover-frontier.toml` (one row), and the three lockfile pins (house rule; a `.rs` file is added and one is renamed).

### 3.1 Old to new: every deleted symbol chio-kernel uses

All "new" entries exist at `8f308cc509` in `crates/core/chio-core-types/src/crypto.rs`, `crypto/role.rs` or `capability/governance.rs`, except rows marked [w2c-U] (chio-kernel-core in the w2c worktree).

| Deleted (a1a) | Replacement (stack) | How |
|---|---|---|
| `SigningBackend` (trait) | `Signer` (`public_key() -> Result<PublicKey>`, `sign(SigningMessage) -> Result<SigningOutcome>`) | codemod 1 |
| `Ed25519Backend::new(kp)` | `kp` (`Keypair` implements `Signer`) | codemod 1 |
| `Ed25519Backend` (type) | `Keypair` | codemod 1 |
| `impl SigningBackend for T { sign_bytes, sign_bytes_with_identity, sign_bytes_for_identity }` | `impl Signer for T { public_key, sign }` | human (8 test impls) |
| `backend.sign_bytes*(..)` | `signer.sign(SigningMessage::..)` | human (only inside the 8 impls) |
| `T::sign_with_backend(body, backend)` for core types (`AggregateBudgetRootBinding`, `CumulativeApprovalRootBinding`, `CapabilityToken`, `ThresholdApprovalProposal`, `GovernedApprovalToken`, `ChioReceipt`, `ChildRequestReceipt`, every `Signed*`) | `T::sign(body, signer)`; argument order unchanged [V token.rs, receipt] | codemod 1 |
| `sign_with_backend_using_handle`, `sign_with_security_binding_backend`, `sign_aggregate_family_root_with_backend`, `sign_cumulative_approval_family_root_with_backend(_at_epoch)` | the same name without `_backend` / `_with_backend` (`ChioReceipt::sign_with_handle(body, signer, handle)` etc.) | codemod 1 (`RENAMES`) |
| kernel-local `DpopProof::sign_with_backend`, `ActiveResponseSubmissionProof::sign_with_backend`, `ActiveResponseArtifactAuthorityAttestation::sign_with_backend` (each beside a `sign(.., &Keypair)`) | one `sign(body, &dyn Signer)` per type, body `sign_wrapped_bytes(signer, SCHEMA, &canonical)?.signature` | human (3 types) |
| `backend.sign_wrapped_for_identity(key, schema, canonical)` (method on the old trait) | `let outcome = sign_wrapped_bytes(signer, schema, canonical)?; ensure_pinned_signer(&outcome.public_key, key)?;` | human (2 sites) |
| `backend.sign_wrapped(schema, canonical)` on `&dyn SigningBackend` (returned `SigningOutcome`) | `sign_wrapped_bytes(signer, schema, canonical)?` (the inherent `Keypair::sign_wrapped` still exists and returns `Signature`; check the receiver type) | human, located by the compiler (about 11 sites: `execution_nonce.rs:153`, `profile.rs:79`, `remote_projection.rs:512`, `caller_delivery.rs:141, 253`, `dpop.rs:149`, `stop/config.rs:163, 302`, `authority/replication.rs:227, 323`) |
| `SigningAlgorithm`, `PublicKey::algorithm`, `Signature::algorithm`, `SigningOutcome.algorithm` | none; every predicate on them is a constant (one suite) | codemod 2 |
| `PublicKey::is_weak_ed25519` | none; ML-DSA-87 has no weak-key class, the predicate is constant false | codemod 2 |
| `Error::SignatureAlgorithmMismatch` | none (no chio-kernel match arm names it [V snapshot grep]) | none needed |
| `PublicKey::to_hex` | `pk.id().to_hex()` (a `KeyId`, an identifier) or `pk.to_text()` (`pk1.` form, parsed back by `PublicKey::from_text`) | codemod 3, human where it refuses |
| `PublicKey::from_hex` | `PublicKey::from_text`, or no parse at all (`KeyId::from_hex` when the string is an identifier) | human (14 sites, section 3.3) |
| `Signature::to_hex` / `Signature::from_hex` | `sig.to_text()` / `Signature::from_text` | codemod 3 (`to_hex`), human (`from_hex`, 1 site) |
| `Keypair::public_key_bytes()` then `PublicKey::from_bytes(..)` | `keypair.public_key()` | human (`tool_outcome/release/tests.rs:443`) |
| `Keypair::sign_exempt(..) -> Signature` | `-> Result<Signature>`: add `?` | human (`continuation_session_anchor.rs:620`, `drain_tests.rs:230`, `wrapper_refusals.rs:29`) |
| `PublicKey::from_hybrid_parts`, `from_p256_sec1`, `HYBRID_ED25519_MLDSA65`, `ML_DSA_65_PUBLIC_KEY_LEN` | none: tests of deleted key forms are deleted (section 7) | human |
| `ApprovalSetBody::new(Vec<digest>, &proposal)` and its public fields | `verify_approvals(tokens, proposal, requirement) -> VerifiedApprovals`, then `ApprovalSetBody::new(&verified, &proposal)`; fields become `token_digests()` and the other accessors | not mechanical: w3b items 1 and 2 (section 4, F-f) |
| `chio_kernel_core::sign_receipt(body, &dyn SigningBackend, ..)`, `sign_receipt_with_handle`, `sign_receipt_relaying_trusted_body` | the same functions over `&ReceiptSigner` built by `ReceiptSigner::new(&RoleSigner)` with `AuthorityRole::Receipt` | human [w2c-U] (section 3.4) |
| `ReceiptSigningError::KernelKeyMismatch` | `SignerKeyMismatch`; new `RoleMismatch { role }` | human [w2c-U] (`receipt_support/signing.rs:43`, `kernel/signing_task.rs:1031`, `kernel/responses/receipt_persistence.rs:123`) |
| checkpoint builders over `&Keypair` / `&dyn SigningBackend`; `VerifiedCheckpoint` | `CheckpointSigner` (`AuthorityRole::Checkpoint`); `SignatureVerifiedCheckpoint` from `verify_checkpoint_signature` / `validate_checkpoint` | human [w2c-U] |
| kernel-core `verify_integrity_embedded_key` (checkpoint variant) | `verify_checkpoint_signature` under the key the code already trusts (section 3.4) | human [w2c-U] (2 test sites) |
| `verify_capability*(.., trusted_issuers: &[PublicKey], ..)`, `EvaluateInput.trusted_issuers` | `&dyn RoleKeyResolver` / `EvaluateInput.keys` | human [w2c-U] (section 3.4) |

Not deleted by w1a, so not touched here (finding F-a, F-b, F-c): `verify_integrity_embedded_key` on receipts, tokens and governance types (236 lines in 125 files; w3a F1), `Keypair::generate` (480 lines), `config.keypair` (215 lines).

### 3.2 Codemods

Committed under `plan/tools/codemods/` (rule 6). Python 3.11 standard library only. Shared contract (`codemod_lib.py`):

- Files come from `git ls-files -z -- <paths>` (tracked `.rs` only, `/_generated/` skipped); no directory walk.
- A lexer skips comments, strings, raw strings, char literals and lifetimes, so nothing inside a literal or comment is rewritten (codemod 1's type rename is the one exception: it also renames `SigningBackend` inside doc comments).
- Prints `changed <path> (<n> edits)` per file and `REFUSE <path>:<line>: <reason>: <source line>` per site it will not rewrite, then a `summary:` line.
- Exit 0: done (or nothing to do). Exit 1: `--check` found work. Exit 2: at least one refusal (the other files are still written). Exit 3: usage or git error.
- Idempotent: a second run, and `--check` after a run, change nothing.

Run from the arc root, in this order, one commit per run (commit message: the command and its `summary:` line):

```
python3 docs/research/post-quantum/plan/tools/codemods/backend_to_signer.py crates/kernel/chio-kernel
python3 docs/research/post-quantum/plan/tools/codemods/ed25519_predicates.py crates/kernel/chio-kernel
python3 docs/research/post-quantum/plan/tools/codemods/key_hex.py crates/kernel/chio-kernel
```

| Script | Rewrites (safe as text) | Refuses (needs a human) | Snapshot result |
|---|---|---|---|
| `backend_to_signer.py` | `Ed25519Backend::new(x)` to `x`; type `Ed25519Backend` to `Keypair`; `SigningBackend` to `Signer`; `T::sign_with_backend(` to `T::sign(` for the core types listed in 3.1 or `--also T`; the five renamed family signers; `use` lists (dropped, renamed, de-duplicated, `{X}` collapsed). | Any `impl .. SigningBackend for` block; `.sign_bytes(`, `.sign_bytes_with_identity(`, `.sign_bytes_for_identity(`, `.sign_wrapped_for_identity(` method calls; `T::sign_with_backend` for a type it does not know. | 29 files, 12 refusals |
| `ed25519_predicates.py` | Removes a constant term where the result is provably equal: a false term (`k.algorithm() != ..SigningAlgorithm::Ed25519`, `a.algorithm() != b.algorithm()`, `outcome.algorithm != k.algorithm()`, `k.is_weak_ed25519()`, `it.any(PublicKey::is_weak_ed25519)`) from an `||` chain; a true term (`== ..Ed25519`) from an `&&` chain; `if <false> { .. }` with no `else`; `assert_eq!(k.algorithm(), ..Ed25519);`. Then drops `SigningAlgorithm` from `use` lists when nothing else names it. | A constant term under the other operator, inside a larger expression, or as the condition of an `if` that has an `else`; any other `.algorithm` use. | 13 files, 0 refusals |
| `key_hex.py` | `Signature` receiver: `.to_hex()` to `.to_text()`. Key receiver (ends in `public_key()`, `.public_key`, or a key field: `subject`, `issuer`, `approver`, `delegator`, `delegatee`, `kernel_key`, `kernel_public_key`, `signer_public_key`, `agent_key`, `subject_key`, `submitter`) in an identifier context: `.to_hex()` to `.id().to_hex()`. Identifier contexts: value of `agent_id`, `subject_id`, `principal_id`, `root_budget_holder`; argument of `open_session`, `subscribe_session_resource`, `make_operation_context`, `check_subject_binding`, `PrincipalId::new`, `AdmissionIdentifier::try_new`, `.insert(`, `.contains(`; argument of a display or log macro; operand of `==`/`!=` against `agent_id`, `subject_id` or `principal_id`; the whole body of a `.map(\|k\| ..)` closure. With `--rustc-json FILE` (E0599 spans from `cargo check --message-format=json` on the lane) any receiver rustc types as `PublicKey` or `Signature` is covered. | Key receiver in any other context (the string may be stored, signed, hashed or parsed back); every `PublicKey::from_hex(` and `Signature::from_hex(`. Unrecognized receivers are left for the compiler. | 83 files, 90 refusals (76 `to_hex`, 14 `from_hex`) |

Total snapshot diff after the three runs: 114 files, 480 insertions, 527 deletions. Every rewrite is either correct or a compile error (a `.id()` on a non-key, a missing method), never a silently wrong program, with one exception the human must watch: the choice between `id().to_hex()` and `to_text()` decides a string format. Pairing rule (also in `key_hex.py`): the default for every refused site is `.id().to_hex()`; `to_text()` only where the same string reaches a `from_hex`/`from_text` and is parsed back; two sites that share one string use the same form. A mismatch fails closed (a set miss or an inequality refuses) and the tests show it.

Why `id().to_hex()` is the identifier form: w2c decision 5 makes `agent_id` the subject's `KeyId` in strict lowercase hex, and `check_subject_binding` compares against it [w2c-U]. Every producer of an `agent_id` in this crate must agree with that.

### 3.3 Sites that need a human

Each is printed with its line by the scripts above; listed here by kind.

1. **Codemod 1 refusals (12).** Eight test `impl SigningBackend` blocks become `impl Signer` (`authority.rs:1203`, `authority/expiry_tests.rs:24`, `kernel/tests/durable_admission/return_signing/callbacks.rs:27`, `.../recovery_classification.rs:144`, `kernel/tests/evidence_recovery.rs:434, 542`, `kernel/tests/session_reports.rs:227`; the eighth is the block in `callbacks.rs` that overrides `sign_bytes_for_identity`, which becomes a `sign` that checks the requested key with `ensure_pinned_signer`). Three local signer pairs collapse (3.1). Two `.sign_wrapped_for_identity` calls (`active_response_admission.rs:100`, `active_response_artifact.rs:146`).
2. **`PublicKey::from_hex` (13) and `Signature::from_hex` (1).**
   - `authority/replication.rs:473` `canonical_key`: `from_text` then `to_text() == encoded` (keeps the canonical-encoding refusal); the Ed25519 strength terms went with codemod 2.
   - `finding_pool.rs:881` (`payer_key_hex`), `active_response_admission.rs:1005` (`parse_canonical_public_key`), `active_response_committed_recovery.rs:1019` (`executor_subject`): the stored string is a key that is parsed back, so `from_text`, and the producers of the same field use `to_text()` (pairing rule). Rename fields that say `_hex` only if the field is not serialized; serialized names are frozen bodies (do not rename here, list for the freeze).
   - `active_response_artifact.rs:424` `validate_submission_authority_key` and `public_key_material_is_zero` (`:439-463`): `from_text`; the zero check keeps its decision as `key.as_bytes().iter().all(|b| *b == 0)`; the hybrid, P-256 and P-384 prefix strings are deleted.
   - `kernel/admission_coordinator/collection_context.rs:137` `PublicKey::from_hex(&request.agent_id)`: `agent_id` is now a `KeyId` and cannot be parsed into a key. The equivalent is `request.capability.subject.clone()`: the line runs after `check_subject_binding`, which has already proven `agent_id` names that subject. Same decision.
   - Test literals: `finding_pool_tests.rs:811, 838`, `stop/config/tests.rs:187`, `kernel/tests/approval_flow.rs:959` are weak-key or P-256 refusal cases: deleted with the predicates (section 7). `active_response_executor.rs:861, 881` and `supplemental_quota_tests.rs:568` are vectors over the RFC 8032 test key with pinned expected digests: replace the key with `Keypair::from_seed(&[..; 32]).public_key()` and re-pin the expected values from the first lane run that can execute them (section 8, F-d).
   - `tests/retention/archive.rs:53`: `Signature::from_text`.
3. **`.to_hex()` on a key outside an identifier context (76).** 48 in library code, 28 in test code. Key-valued (`to_text()`, paired with a parse): `payer_key_hex`, `original_subject_key_hex`, `executor_subject`, `executor_receipt_key`, `workload_signer_public_key`, replication `public_key_hex` and `recovery_public_key_hex`, `current_subject` (check its reader). Identifier (`id().to_hex()`): eligibility and roster sets (`threshold_approval/verification.rs:176` must match `:201` and `:213`, which codemod 3 already moved), `subject_key` locals compared with `agent_id`, delegation-link comparisons in `kernel/validation.rs:665-713` and `governed_validation.rs`, snapshot map keys (`purchase_gate.rs`, `recovery_gate.rs` pair with `.insert(issuer.id().to_hex(), ..)` already rewritten), `PrincipalId` values. Hash preimages (`preimage.extend_from_slice(issuer.to_hex().as_bytes())`, `material.extend_from_slice(key.to_hex()..)`): use `id().to_hex()`; the digest changes, so any test that pins it is re-pinned (F-d) and the format note goes to w3a F7 (body-only identities).
4. **Compiler-located leftovers.** `.to_hex()` on receivers the script does not recognize (`key`, `parsed`, `next_key`, `policy_authority` and similar; about 20 on the snapshot), the `sign_wrapped` receivers of 3.1, `sign_exempt` `?`, and `public_key_bytes`. Optional shortcut: run `key_hex.py --rustc-json` with the lane's E0599 output.
5. **Dead code the predicates leave.** Functions whose body is now `Ok(())` (`stop/config.rs` `require_strong`, `purchase_gate.rs` `validate_finding_pool_receipt_authority`, `CallerExecutorIdentityV1::validate` keeps its time check) are deleted with their calls when they check nothing else; error variants no longer constructed (`StopConfigError::WeakKey`, `FindingPoolLedgerError::InvalidAllocationAuthority` if unused, the "weak signing key" denial) are deleted. Clippy `-D warnings` finds the private ones.
6. **Text.** Comments, doc strings and error messages that say Ed25519, hybrid or P-256 (about 20 after the codemods, plus `README.md:78`): reworded. Error strings that a test matches change with the test.
7. **`#[allow(deprecated)]`.** `src/lib.rs:117` and `src/kernel/tests.rs:1` exist on the stack. No `#[deprecated]` item exists in `crates/kernel` or `crates/core` at `8f308cc509` [V]. Both are deleted; if a warning appears under `-D warnings`, the site moves to the non-deprecated API (human).

### 3.4 The kernel-core seam [w2c-U]

w2c changes the signatures chio-kernel calls, so this card adopts them; leaving them for w3a would leave the crate broken between the two cards.

- **Signers.** Each place that signs a receipt or checkpoint today wraps the key it uses today: `RoleSigner::new(AuthorityRole::Receipt, signer)` then `ReceiptSigner::new(&role_signer)?`, and the same with `Checkpoint`. Sites: `receipt_support/signing.rs:40`, `kernel/signing_task.rs:1002`, `receipt_persistence.rs:75, 109, 120`, `effect_obligation.rs:534`, `effect_obligation/recovery.rs:479`, `kernel_drop_guard.rs:433`, `checkpoint.rs:35-112`, `benches/fixtures/dispatch_request_fixture.rs`. The key is unchanged (one kernel key in many roles; w3a splits them, w3a F3).
- **Resolver.** New file `src/kernel/key_resolver.rs`: `KernelKeyResolver`, a pinned table `Vec<(AuthorityRole, PublicKey)>` implementing `RoleKeyResolver`. It answers `Capability` with today's `trusted_issuer_keys()` (de-duplicated, since `KeySet::from_untrusted_keys` refuses a repeated key) and `Checkpoint`/`Receipt` with the kernel's own key, and nothing else. Call sites: `capability_evidence.rs:79` and `kernel/validation/portable.rs:109-113` (the one `EvaluateInput { trusted_issuers: &trusted, .. }`, now `keys`). The accepted key set per call is the one the code passes today. w3a extends this type (its role slots and reload) and must not replace the name.
- **Checkpoint integrity sites.** `src/kernel/tests/fixtures/receipt_store.rs:270` and `tests/retention.rs:184` call the kernel-core `verify_integrity_embedded_key` that w2c deletes, on a predecessor the same fixture signed. Replacement: `verify_checkpoint_signature(previous, &resolver)` with a resolver that pins `Checkpoint` to the fixture's own `keypair.public_key()`. A pinned verify under the key the code already holds; no refusal stub.
- `settlement_observer.rs:168-171` compiles unchanged (it is w3a F1).

### 3.5 Commits, size, pull requests

Size: **XL**. About 1,900 changed lines in about 170 files: 1,007 lines from the codemods, about 900 by hand (102 refusals, about 35 compiler-located sites, the seam and the new resolver file, the w3b approval commits, deletions and text).

| # | Commit | PR |
|---|---|---|
| 1 | codemod 1 over `crates/kernel/chio-kernel/src` | A |
| 2 | codemod 2 over `src` | A |
| 3 | codemod 3 over `src` | A |
| 4 | Library refusals and compiler-located sites (3.3 items 1 to 5, non-test code); `#[allow(deprecated)]` removal | A |
| 5 | Kernel-core seam and `src/kernel/key_resolver.rs` (3.4) | A |
| 6 | **w3b items 1 and 2** (approval set from `verify_approvals`; reservation stores the requirement), authored to w3a section 11, reviewed as semantic (F-f) | A |
| 7 | Text cleanup; frontier row; lockfile pins (`cargo xtask gen proof-coverage` last) | A |
| 8 | codemods 1 to 3 over `tests` and `benches` (the `src` test modules were covered in 1 to 3) | B |
| 9 | Test refusals and compiler-located test sites; the two checkpoint integrity sites; `impl Signer` test blocks | B |
| 10 | Deletions with `#2054` (section 7); bench rename; `check-negative-assertions.py --ratchet`; lockfile pins again | B |

Single commits do not build: the crate builds only at the tip of PR-A (library) and PR-B (all targets, under F-d). PR-A is about 60 files and 800 lines (L); PR-B is about 110 files and 1,100 lines (L). The split is by target: PR-A makes `--lib` green; PR-B finishes the test code. PR-B must merge before w3a starts.

## 4. Plan corrections that apply, and findings

Rules applied: `crate-migration-order.md` rules 1, 2, 4 and 6; house rules (no compatibility path, fail closed, no em dashes, `#2054` on deletions, lockfile pins); w2c decision 5 (`agent_id` is a `KeyId`). Master plan section 12 rows: none beyond those w1a and w2c already carry [U: not re-read for this card].

Findings for the steward:

- **F-a. `verify_integrity_embedded_key` is not a w1a deletion.** It exists at `8f308cc509` on receipts, tokens and governance types. Only w2c deletes the three kernel-core checkpoint variants. The 236 chio-kernel lines are w3a F1 (semantic: verify under the pinned key) and stay out of this card, except the two checkpoint sites of 3.4. The brief's premise that w3a-0 rewrites them does not hold.
- **F-b. `Keypair::generate` is not deleted** and `chio-test-support` has no key constructor (its sources: `clock.rs`, `stack.rs`, `lib.rs`, `test_support/duplicate_keys.rs`; dependencies `chio-security-types`, `serde`, `serde_json`, `tempfile`), and the w1a card forbids it a crypto dependency. Test helper decision: none is needed. Tests keep `Keypair::generate()` (infallible on the stack) for throwaway keys and `Keypair::from_seed(&[n; 32])` wherever a value is pinned. Production `generate` sites are w3a and w8k (generate-on-missing loaders).
- **F-c. `config.keypair` still compiles.** Replacing it is w3a's KernelAuthorities work.
- **F-d. Rule 4 does not match cargo.** Dev-dependencies belong to the package, not to a target, so every test target, bench and the lib-test build of `chio-kernel` needs `chio-store-sqlite` (wave 5) to compile; there is no "test target whose dev-dependencies are migrated". Only `--lib` builds at wave 3, plus the loom target, whose dev-dependencies are under `cfg(not(loom))` (`Cargo.toml` `[target.'cfg(not(loom))'.dev-dependencies]`; `loom-nightly.yml` runs it). The same holds for w3a's acceptance (`cargo test -p chio-kernel --all-targets`) and for all 20 back edges. `chio_store_sqlite` is used by 8 of the 37 test targets (`budget_decision_equivalence`, `delegation_freeze_public`, `dst`, `durable_admission_sqlite`, `recovery_original_scope`, `retention`, `settlement_routing_sqlite`, `x402_replay_sqlite`), 2 of 15 benches (`paper_security_components`, `receipt_append`) and one lib-test module (`src/kernel/tests.rs:322-323` `automatic_active_response_fence`). **Proposed ruling:** a lane-local probe, never committed: in a scratch copy of the PR-B tip, delete the `chio-store-sqlite` dev-dependency line and the two `mod automatic_active_response_fence` lines, then run the lib tests, the 29 other test targets and the 13 other benches (without `--locked`, because the lock entry of `chio-kernel` changes in the scratch copy). This is evidence, not code, so it adds no `cfg` gate. The vector re-pins of 3.3 item 2 come from this probe. w5-store-sqlite's acceptance then runs `cargo test -p chio-kernel --all-targets`. The steward decides whether the probe is required for PR-B, or PR-B merges on the library evidence alone.
- **F-e. The w2c API forces role types into chio-kernel.** Decided in 3.4: this card adopts `ReceiptSigner`, `CheckpointSigner`, `RoleKeyResolver` and `SignatureVerifiedCheckpoint` with the keys the code uses today, and adds a minimal `KernelKeyResolver`. Reason: rule 1 needs the crate compiling at this card's tip; the minimal resolver serves exactly the keys passed today, so no trust decision moves. Cost: w3a edits `key_resolver.rs` instead of creating it.
- **F-f. `ApprovalSetBody::new` has no mechanical form.** w1a makes the body constructible only from `VerifiedApprovals`, which needs the `ThresholdApprovalRequirement`. Sites: `threshold_approval/verification.rs:228` (requirement in hand), `approval/collector.rs:826`, `receipt_store.rs:1241` (the reservation does not store the requirement; w3b item 2 adds it, a persisted-format change), `runtime.rs:205` `approval_artifact_digest` (no requirement in scope), and the field reads `receipt_store.rs:1232, 1242` and `kernel/tests/approval_flow.rs:403`. All are w3b-owned files (w3a section 5). A shim that rebuilds the set from raw digests does not exist on the stack and would be a compatibility path. Decision: w3b items 1 and 2 (plus `runtime.rs:169-207`) land as commit 6 of PR-A, written to w3a section 11 with the w1a tests named there (tampered stored requirement refused; reload after policy rotation still verifies). These are trust-decision changes and are reviewed as such; they are not part of the mechanical claim of this card.
- **F-g. w3a section 5 is wrong about dependencies.** It lists w2a (`chio-keyring` is not a `chio-kernel` dependency on the stack or on main; if w3a means to add it, that is a new edge and needs its own row check). It omits the owner cards of section 5 below that are not w2c, w2d, w3d or w3e: w2e, w2-trust, w2-sweep, w1-sweep, w3-sweep. Its frontier row also collides: rows are keyed by crate name and this card adds the `chio-kernel` row (wave `w3a-0`); w3a extends that row's `commands`, and `--all-targets` can only be added at w5-store-sqlite (F-d).
- **F-h. `chio-core` re-exports.** chio-kernel imports through `chio_core::`. At `8f308cc509`, `chio-core/src/lib.rs:170-175` re-exports `Ed25519Backend`, `SigningAlgorithm`, `SigningBackend` and not `Signer`. Codemod 1 writes `chio_core::Signer` where the old import was `chio_core::SigningBackend`. w3d must re-export `Signer` (and `sign_wrapped_bytes`, `ensure_pinned_signer`, `KeyId`, `RoleSigner`, `AuthorityRole` if it keeps the flat list) at the crate root; otherwise those imports move to `chio_core::crypto::` (a module re-export that already exists). Listed for the w3d author.

## 5. Dependencies and overlaps

Workspace dependencies of `chio-kernel` (`crate-migration-order.md` level 12) and their owner cards. Rule 2: all must be on the frontier before this branch starts.

| Dependency | Owner | Card state | Blocks w3a-0 |
|---|---|---|---|
| chio-core-types | w1a (+ w1b) | written, in progress | no (on the stack) |
| chio-kernel-core | w2c | written; work uncommitted | yes until merged; API [w2c-U] |
| chio-federation | w2d | written | until merged |
| chio-appraisal, chio-credit, chio-underwriting | w2e | file `w2e-economy-leaves.md` exists, not in the index | **BLOCK** (no steward read) |
| chio-custody-hw, chio-weights | w2-trust | not written | **BLOCK** |
| chio-egress-contract, chio-response-model, chio-swarm-authority (optional, `finding-market`) | w2-sweep | not written | **BLOCK** |
| chio-bounded, chio-log-redact, chio-metrics-spec, chio-security-types, chio-supervisor | w1-sweep | not written | **BLOCK** |
| chio-core | w3d | not written | **BLOCK** (also F-h) |
| chio-link, chio-settle | w3e | not written | **BLOCK** |
| chio-manifest, chio-tool-call-fabric | w3-sweep | not written | **BLOCK** |
| dev: chio-test-support | w1-sweep | not written | **BLOCK** for PR-B |
| dev: chio-store-sqlite | w5-store-sqlite | not written | back edge (rule 4, F-d) |
| dev: chio-kernel (self, `admission-test-support`) | this card | | |

Overlaps: w3a (layers on; owns `config.keypair`, embedded-key verification, `key_resolver.rs` after this card); w3b (owns the approval files; its items 1 and 2 ride in commit 6); w5-store-sqlite (re-runs this crate's test targets); `.github/workflows/chio-tee-fips.yml` runs `cargo test --locked -p chio-kernel --lib threshold_verifiers` and the boot-gated threshold inventory: names unchanged by this card (codemod 2 only removes an assert inside `classical_boot_preserves_canonical_proposal`).

## 6. Must not change

- Every accept and refuse decision of the kernel: same keys trusted for the same artifacts, same refusals (constant predicates removed only where provably constant).
- Wire field names and serialized formats except where w2c already changes them (`agent_id` as `KeyId`). Serialized fields named `*_hex` keep their names here; renames go to the body freeze.
- Embedded-key verification (w3a F1), `config.keypair`, `Keypair::generate` callers, the one-key-many-roles layout (w3a F3), hedged-signing behaviour (w3a F10).
- Test names in `chio-tee-fips.yml` inventories.
- No new `cfg`, feature, `#[allow(..)]` or `#[ignore]` (the `markers` baseline enforces the last).

## 7. Tests

Added: none for the mechanical part (no trust decision changes). The tests of F-f's commit 6 come from w3a section 11 (w3b items 1 and 2).

Changed: the weak-key and alternative-key parts of mixed tests are removed, the rest kept: `stop/config/tests.rs` `every_load_time_rejection_is_exact` (weak-key case), `kernel/tests/approval_flow.rs` `ap23_roster_rejects_duplicate_and_weak_principals` (weak case; renamed `ap23_roster_rejects_duplicate_principals`, #2054), `kernel/tests/threshold_issuance.rs` `classical_boot_preserves_canonical_proposal` (algorithm assert, by codemod 2). Vector tests re-keyed to seeded keys and re-pinned (3.3 item 2).

Deleted, each `#2054`:

- `src/settlement_drain_trust.rs` `drain_trust_preserves_full_hybrid_key_identity` (#2054)
- `tests/threshold_approval_records.rs` `registration_preserves_algorithm_aware_submitter_keys` (#2054); its row in `scripts/negative-assertions-baseline.txt` (line 321) goes with `--ratchet`
- `src/finding_pool_tests.rs` `pool_allocation_authority_rejects_non_ed25519_and_weak_keys_at_configuration` (#2054)
- `src/finding_pool_tests.rs` `pool_receipt_authority_validation_rejects_invalid_keys` (#2054), unless the lane shows it covers a case other than P-256 and weak keys (then only those parts go)
- `src/dpop.rs` `ed25519_backend_produces_equivalent_dpop_proof` (#2054): it compares the two signing paths this card merges into one
- Bench `benches/cap_verify_ed25519.rs` renamed `benches/cap_verify.rs` (#2054), `Cargo.toml:135` and the bench function name with it; nothing in `.github`, `scripts`, `bench` or `docs` names it [V].

Negative test per changed trust decision: none, because none changes. If the reviewer finds one, the site leaves this card and goes to w3a.

## 8. Acceptance evidence

Build lane on ws2, at the PR-A tip, then again at the PR-B tip:

```
cargo build --locked -p chio-kernel --lib
cargo build --locked -p chio-kernel --lib --no-default-features
cargo build --locked -p chio-kernel --lib --all-features
cargo clippy --locked -p chio-kernel --lib --all-features -- -D warnings
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=3 cargo test --release -p chio-kernel --test loom_concurrency
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/check-pq-cutover-frontier.py markers
python3 scripts/check-negative-assertions.py
python3 scripts/check-security-ci-contract.py
cargo xtask gen proof-coverage
```

PR-B only, if the steward accepts F-d's probe: the probe of F-d, then `cargo test -p chio-kernel --lib`, `cargo test -p chio-kernel --test <t>` for each of the 29 targets, and `cargo build -p chio-kernel --bench <b>` for each of the 13 benches, all green.

Codemods, on the branch tip: each of the three scripts with `--check crates/kernel/chio-kernel` prints `0 files would change` (refusal lines may remain, since refused sites were fixed by hand in a form the script does not produce).

Frontier row (added in commit 7):

```toml
[[crate]]
name = "chio-kernel"
wave = "w3a-0"
commands = [
    "cargo build --locked -p chio-kernel --lib",
    "cargo build --locked -p chio-kernel --lib --all-features",
    "cargo clippy --locked -p chio-kernel --lib --all-features -- -D warnings",
]
```

(The loom command needs `RUSTFLAGS`, which a row command cannot set; it stays in `loom-nightly.yml`.)

Must print nothing (B = merge base with `project/pq-cutover`):

```
git grep -nwE 'SigningBackend|Ed25519Backend|SigningAlgorithm|sign_with_backend|sign_with_backend_using_handle|sign_with_security_binding_backend|sign_aggregate_family_root_with_backend|sign_cumulative_approval_family_root_with_backend|sign_cumulative_approval_family_root_with_backend_at_epoch|sign_bytes|sign_bytes_with_identity|sign_bytes_for_identity|is_weak_ed25519|public_key_bytes|ed25519_bytes|with_hex_bytes|encoded_text_len|from_hybrid_parts|from_p256_der|from_p256_sec1|from_p384_der|from_p384_sec1|SignatureAlgorithmMismatch|MAX_KEY_WIRE_BYTES|KernelKeyMismatch|trusted_issuers' HEAD -- crates/kernel/chio-kernel
git grep -nE '\b(HYBRID|ML_DSA_65)_[A-Z0-9_]+|[Ee]d25519|\.algorithm\(\)|PublicKey::from_hex|Signature::from_hex|allow\(deprecated\)' HEAD -- crates/kernel/chio-kernel
git diff B..HEAD -- crates/kernel/chio-kernel | grep -E '^\+.*(#\[cfg|cfg!\(|cfg_attr|#\[ignore|#\[allow)'
git diff B..HEAD -- crates/kernel/chio-kernel/Cargo.toml | grep -E '^[-+][a-z_-]+ = \['
git grep -n $'\xe2\x80\x94' HEAD -- crates/kernel/chio-kernel
```

The second-to-last checks that no feature was added or changed (the bench rename changes only `name =` lines). Must print at least one line: `git grep -n 'AuthorityRole::Receipt' HEAD -- crates/kernel/chio-kernel/src`; `git grep -n 'impl RoleKeyResolver for KernelKeyResolver' HEAD -- crates/kernel/chio-kernel/src/kernel/key_resolver.rs`.

## 9. Unverified and blocked

- [w2c-U] Every kernel-core signature in 3.1 and 3.4 is from the uncommitted w2c worktree. Re-check against `pq/w2c` when it merges; codemods are unaffected.
- [U] The names and signatures of the eleven dependency owner cards that are not written (section 5). A dependency that renames a type chio-kernel uses adds work here; that work is located by the compiler.
- [U] `check-pq-cutover-frontier.py beyond` classifies `chio-kernel` test targets as `blocked` (not `broken`) while `chio-store-sqlite` is unmigrated. Inferred from the w0 card text, not run.
- [U] Line numbers in 3.3 are from the snapshot after the codemods that precede each script; the scripts print current lines.
- [U] Master plan section 12 rows not re-read for this card.
- Blocked: section 5 BLOCK rows; F-d ruling (PR-B evidence); F-f placement of w3b items 1 and 2 (steward to confirm commit 6 rides in PR-A).

## 10. Review bar

| # | Point | Where this card meets it |
|---|---|---|
| 1 | Domain separation | No new signed or hashed thing. Signing moves from the deleted trait to `sign_wrapped_bytes` with the same schema ids. Hash preimages that contained key hex now contain `KeyId` hex, which w1a domain-separates; owned by w3a F7. |
| 2 | Identity over bodies | No identity is computed over signature bytes here. `dpop.rs` `ed25519_backend_produces_equivalent_dpop_proof` compared two signatures and is deleted (section 7). Identifier strings become `KeyId`s (3.2). |
| 3 | Hedged signing | No test added that compares signatures. Existing re-sign comparisons are w3a F10 and are named there; if the F-d probe shows them failing, they go to w3a, not here. |
| 4 | Constant time, zeroize, Debug | No secret handling changes; `Keypair` zeroization and `Debug` are w1a's. The 8 test `impl Signer` blocks hold a `Keypair`, not raw seed bytes. |
| 5 | Fail closed | Every refusal kept; constant-false predicates removed only by exact rewrite; refused sites listed. A mismatched identifier form (pairing rule) refuses rather than accepts. `collection_context.rs:137` uses the bound subject only after `check_subject_binding`. |
| 6 | Negative test per property | No property changes, so none added; deleted tests covered deleted key forms only (section 7). The w3b commit brings its own. |
| 7 | Illegal states unrepresentable | `ReceiptSigner` and `CheckpointSigner` carry their role; `SignatureVerifiedCheckpoint` from w2c; `KernelKeyResolver` answers only fixed roles. Stringly `*_hex` fields stay (wire freeze), flagged in 3.3. |
| 8 | No TOCTOU | Unchanged by this card. The two checkpoint sites use the verified predecessor value returned by the pinned verify. |
| 9 | Replay, downgrade, confused deputy | Downgrade: algorithm predicates go because there is one suite (w1a). Confused deputy between roles: the role signers make each signing role explicit, though one key still serves all roles until w3a (F3). Replay: unchanged. |

**Works today, not correct by construction (flagged, not fixed here):** one kernel key across Receipt, Checkpoint and Capability roles (w3a F3); `*_hex` wire fields carrying key text (freeze); `KernelKeyResolver` built from a list the caller supplies (w3a makes it the authorities' table); the approval set reservation without its requirement until commit 6 (F-f).

## Steward review (2026-12-12)
**Accepted:** the PR-A and PR-B split, the three codemods (idempotent, with refusal exit codes), the pairing rule for `to_hex`, and the subject-based fix for `collection_context.rs:137`. Rulings:
- **F-d. ACCEPTED, and map rule 4 is amended to match** (crate-migration-order rule 4): `--lib`, bins and clippy are committed green, plus a lane probe that drops the later-wave dev-dependencies in a scratch manifest. The probe is never committed, and the PR body records its results. w5-store-sqlite re-runs every chio-kernel target.
- **F-f. CONFIRMED:** w3b items 1 and 2 go in PR-A commit 6 as reviewed semantic changes. The PR body marks that commit "semantic, not mechanical", and it carries the w3b negative tests named in w3b.
- **F-a, F-c.** `verify_integrity_embedded_key` and the replacement of `config.keypair` stay with w3a.
- **F-b.** Accepted: tests keep `Keypair::generate`, and use `from_seed` where a value is pinned.
- **F-e.** Accepted: the role types are adopted with today's keys, and `KernelKeyResolver` is minimal (w3a extends it).
- **F-g.** w3a section 5 is corrected: the w2a edge is dropped, and the w2e, w2-trust, w2-sweep, w1-sweep and w3-sweep owner rows are added. There is one frontier row per crate: w3a EXTENDS the `chio-kernel` row that w3a-0 adds, and never adds a second.
- **F-h.** w3d (author running).
- **Negative tests.** None are needed for the mechanical commits. Commit 6 carries w3b's.
- **Blocks.** w2e is now indexed and reviewed. w2-trust, w2-sweep and w3d have authors running. w1-sweep, w3e and w3-sweep are next in the queue.
- **Commit 4 gap (steward, 2026-12-12): option (a).** The active-response plan fields `plan.submitter` and `plan.operator_capability.executor_subject` (typed `RecordId`, at most 256 bytes) carry the KeyId hex, not a key text. The kernel compares `KeyId::from_hex(field)` with `capability.subject.id()` at `active_response_admission.rs:691, 874` and `active_response_committed_recovery.rs:1255`, and `parse_canonical_public_key` (`:1004`) goes. `ActiveResponseExecutorAuthorityIdentity` hashes the KeyId, not the full key (`active_response_executor.rs:44-60`). That changes the `authority_id` derivation, so it goes to the freeze (freeze-README). The pairing rule (3.3 item 2) is amended: `executor_subject` is an identifier (KeyId), not a key text. Test: `executor_subject_of_another_key_is_refused`. The kernel active-response executor is live. Only the authority request and response protocol is cut.

## Kernel and broker integration gate

**P5 approved at 00:01 ET.** Joint W3a/W4/W5 end-to-end evidence is required. Track [W4 kernel](w4-kernel.md) and [W5 broker](w5-security.md) together. The mechanical conversion must preserve exact transport verification. Before accepting broker replay, coordinate a separate semantic change to the kernel's admission, budget, capture and compacted replay paths. Derive durable identity from verified typed bodies. A changed signature over an identical body must never create a second operation. A substituted transport commitment must still fail. Record the paired restart, quota, registration and replay results on the same integration commit. Hold the dependent path until both owners verify the projection.
