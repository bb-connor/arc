# A8m: the two proof bundle signers take a fixed schema id

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[U]** not read.

## 1. Goal

`chio proof collect` and `chio proof export` each have a helper that signs a JSON artifact under whatever schema id the artifact's own `schema` member names. After this card each helper takes the schema id from its caller as a `&'static str` and refuses a document whose `schema` differs, before anything is signed. One key can then no longer be made to sign under an id its caller did not intend, which is what per-schema roles need at the cutover.

## 2. Branch

`pq/a8m`, from `main`.

## 3. Files and crates

`D` = `crates/products/chio-cli/src/cli/dispatch/proof`. Two files, both in `chio-cli`.

| File | Change |
|---|---|
| `D/collect.rs` | `sign_collected_json_artifact` (lines 1339 to 1358 [V]) gains a parameter: `fn sign_collected_json_artifact(value: &mut serde_json::Value, schema_id: &'static str, keypair: &chio_core::Keypair)`. Read the document's `schema` as today (missing or not a string stays the existing error). If it is not equal to `schema_id`, return `CliError::cli_other_error(format!("collected proof artifact carries schema {found}, expected {schema_id}"))` before `object.remove("signature")` runs, so a refused document is returned unchanged. Sign with `keypair.sign_wrapped(schema_id, &canonical)` (line 1353 [V] today passes the document's value). The one call site (line 1331 [V], in `write_collected_trust_roots`) passes `PROOF_ROOM_TRUST_ROOTS_SCHEMA` (line 14 [V], `"chio.proof.first-run.trust-roots.v1"`), the same constant the document is built with at line 1320 [V]. Add the inline test module in section 7 at the end of the file. |
| `D/export.rs` | `sign_export_json_artifact` (lines 516 to 536 [V]) gains the same `schema_id: &'static str` parameter and the same check, with the message `"proof archive artifact carries schema {found}, expected {schema_id}"`; sign with `sign_wrapped(schema_id, ..)` (line 530 [V]). `update_export_signed_json_artifact` (lines 502 to 514 [V]) gains `schema_id: &'static str` and passes it through. Call sites: line 497 [V] (`update_export_trust_roots`) passes `chio_core::signed_artifact::CHIO_PROOF_FIRST_RUN_TRUST_ROOTS_V1_SCHEMA`; line 355 [V] passes `chio_core::signed_artifact::CHIO_PROOF_FIRST_RUN_GUARD_REPORT_V1_SCHEMA` for `PROOF_ROOM_GUARD_REPORT_PATH`. Both constants exist at `crates/core/chio-core-types/src/signed_artifact.rs:280-282` [V]; use whichever path `chio-cli` already imports them by [U], or add two private `const` lines at the top of `export.rs` next to the path constants (lines 4 to 7 [V]) with the same literals. Add the inline test module in section 7 at the end of the file. |

That is every call site: three in total, one in `collect.rs` and two in `export.rs` [V: `git grep` for both function names over `D` and `D.rs`].

Left out on purpose: the fixture generators.

- `fixture_wrapped_signature` (`D/fixture.rs:5232-5239` [V]) and `sign_fixture_values` (`D/fixture_resign.rs:246-355` [V]) also sign under a schema id that is not a constant at the signing line.
- They are not changed here because they sign only with fixed fixture seeds, never with an operator key, and their job is to produce or re-sign every artifact kind in a fixture bundle, so a single fixed id per function does not fit them. Whether fixture signers go through `RoleSigner` at all, and how, is a body-freeze decision. Changing them here would also move fixture output, which only the wave-8 worker regenerates.

`Cargo.lock` does not change: no dependency is added. The set of workspace `.rs` files does not change: both test modules are inline `#[cfg(test)] mod` blocks in the two existing files, not new files. The lockfile-pin rule in `cards/README.md` therefore does not fire. Do not move the tests into a new file.

## 4. Plan corrections that apply

- Master plan section 3 and card `w1b` section 3.4: a schema id has exactly one role, and a `RoleSigner` refuses an id outside its role. A signer that takes the id from its input cannot be given one role.
- Plan steward ruling of 2026-12-12 on the freeze-list read (reported to chio-lead, which may overrule it): fix the two production signers in Phase A; fixture signers wait for the freeze.
- No backward compatibility: there is no fallback to the document's id and no flag.

## 5. Dependencies and overlaps

Must merge first: none.

No other open card lists `D/collect.rs` or `D/export.rs` [V: grep of the cards folder for both paths]. `a2-route-signers.md` does not touch them. If a later card changes these helpers to take a `SigningBackend` or `RoleSigner`, it keeps the fixed `schema_id` parameter.

## 6. Must not change

- The bytes of a correctly formed artifact: for a document whose `schema` equals the fixed id, the canonical body, the signature and the written file are identical to today. No fixture, golden file or manifest hash moves.
- The signing keys and where they come from (`CHIO_PROOF_COLLECT_BUNDLE_SIGNER_SEED_HEX` and `CHIO_PROOF_EXPORT_BUNDLE_SIGNER_SEED_HEX`), Ed25519 and wrapper v1.
- The two schema ids, their registry rows and JSON schemas.
- The existing errors for a non-object document and for a missing `schema`.
- `fixture.rs`, `fixture_resign.rs` and every other file under `D`.
- The DSSE bundle signature path in both commands.

## 7. Tests

Add to `D/collect.rs`, in a new inline `#[cfg(test)] mod fixed_schema_tests`:

| Name | Asserts |
|---|---|
| `collected_artifact_with_expected_schema_is_signed` | A document with `schema` equal to `PROOF_ROOM_TRUST_ROOTS_SCHEMA` gains a `signature` that verifies with `chio_core::crypto::verify_wrapped` under that id and the test key. |
| `collected_artifact_with_other_schema_is_refused_and_unsigned` | A document with `"schema": "chio.receipt.v1"` returns the new error, and the value afterwards equals the value before the call (no `signature` member added, an existing `signature` member not removed). |
| `collected_artifact_without_schema_is_refused` | The existing missing-schema error still fires. |

Add to `D/export.rs`, in a new inline `#[cfg(test)] mod fixed_schema_tests`:

| Name | Asserts |
|---|---|
| `export_artifact_with_expected_schema_is_signed` | As above, for the guard-report id. |
| `export_artifact_with_other_schema_is_refused_and_unsigned` | A guard-report call handed a document whose `schema` is the trust-roots id is refused and the value is unchanged. |
| `export_signed_json_artifact_refuses_swapped_entry` | `update_export_signed_json_artifact` on an archive whose guard-report entry holds a document with another schema id returns the error and leaves the entry bytes unchanged. |

No test is deleted. No guarded `regression_*.rs` file is touched.

## 8. Acceptance evidence

The build lane runs these on the branch (not on the Mac).

1. `git grep -nE 'sign_wrapped\(&schema_id' -- crates/products/chio-cli/src/cli/dispatch/proof/collect.rs crates/products/chio-cli/src/cli/dispatch/proof/export.rs`
   Expected: no output.
2. `git grep -nE "schema_id: &'static str" -- crates/products/chio-cli/src/cli/dispatch/proof/collect.rs crates/products/chio-cli/src/cli/dispatch/proof/export.rs`
   Expected: three lines (one in `collect.rs`, two in `export.rs`).
3. `cargo test -p chio-cli fixed_schema_tests`
   Expected: six tests pass.
4. `cargo test -p chio-cli proof`
   Expected: all pass; no existing proof collect or export test changes its expected bytes.
5. `git diff --stat main -- Cargo.lock` and `git diff --name-status main -- '*.rs' | grep -v '^M'`
   Expected: no output from either (no lock change, no `.rs` file added or removed).
6. `cargo clippy -p chio-cli --all-targets -- -D warnings`
   Expected: clean.

## 9. Unverified

- How `chio-cli` names the two core constants (`chio_core::signed_artifact::..` or a re-export); the card allows local constants instead.
- Whether an existing export test feeds `update_export_signed_json_artifact` a guard-report entry whose `schema` is not `chio.proof.first-run.guard-report.v1`. If one does, that test documents the behaviour this card removes: stop and report it rather than loosening the check.
- The exact filter strings accepted by `cargo test` in steps 3 and 4; the build lane adjusts the filter, not the tests.
- That `wrapped_signature` in `crates/platform/chio-transaction-passport/src/runtime_security/artifacts.rs:1710-1719` receives only constants from its one caller (line 1912); it is outside this card and was not traced.
