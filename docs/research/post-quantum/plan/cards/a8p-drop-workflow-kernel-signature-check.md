# A8p: the buyer verifier stops reporting a workflow kernel-signature check

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[U]** not read.

## 1. Goal

The buyer verifier no longer emits the `workflow.kernel_signature` check, and no longer runs the embedded-key verification behind it. A package whose workflow receipt has no required vendor co-signature is refused as unauthenticated. The receipt format is not touched.

Why (chio-lead ruling, 2026-12-11): the check verifies the workflow receipt under the key embedded in the receipt and compares that key to nothing, so it passes for any self-signed key. A verifier that reports a check as passed when it proves nothing makes a false security claim, and those are removed on `main` now.

## 2. Branch

`pq/a8p`, from `main`.

## 3. Files and crates

| File | Change |
|---|---|
| `crates/trust/chio-attest-buyer-core/src/report.rs` | Delete lines 143 to 156 [V]: the `verify_integrity_embedded_key()` call on `package.workflow_receipt`, its `"workflow signature is invalid"` error, and the `add_check(checks, "workflow.kernel_signature", "workflow-kernel-signature")` entry. Nothing replaces them. Then, where the vendor requirements are built (lines 164 to 172 [V]), refuse an empty list before `verify_vendor_signatures` runs (line 173 [V]): `ChioPackageError::Workflow("workflow receipt has no required vendor co-signature and is unauthenticated".to_string())`. Reason: `WorkflowReceipt::verify_vendor_signatures` returns `Ok(true)` for an empty requirement list (`crates/platform/chio-workflow/src/receipt.rs:266-303` [V]), so today an empty list yields a passed `workflow.vendor_cosignatures` entry (report.rs:177-181 [V]) with nothing verified. The `workflow.vendor_cosignatures` entry itself stays. |
| `crates/trust/chio-attest-loopback/fixtures/verifier-report.json` | Remove the first element of `checks`, lines 9 to 13 [V]: the object with `"code": "workflow.kernel_signature"`, `"name": "workflow-kernel-signature"`, `"passed": true`, and its trailing comma. No other byte changes. |
| `examples/chio-3vendor/fixtures/verifier-report.json` | The same edit. The two files are byte-identical on `main` [V: compared] and must be byte-identical after. |
| `crates/trust/chio-attest-buyer-core/src/tests.rs`, `crates/trust/chio-attest-loopback/src/tests.rs` | New tests (section 7). Any existing test that expects the text `workflow signature is invalid` is changed to expect the error that now catches the same tampering (the vendor co-signature or workflow-intersection error) [U: no test under `crates/trust`, `examples/chio-3vendor` or `crates/tooling/chio-conformance/tests` contains that text by grep; only `report.rs:149` does]. |

### How the two fixtures are regenerated

- **They are not signed.** `verifier-report.json` is the plain JSON output of `verify_package` (schema `chio.attest.verifier-report.v1`); it has no `signature` or signer member [V: the file carries `schema`, three digests, `revocationEpochHeight`, `accepted` and `checks`]. No key is involved in producing it. Its three digests (`packageSha256`, `trustBundleSha256`, `contextSha256`) are over the other fixtures, which this card does not change, so they stay the same.
- **Method: delete the one entry by hand in both files.** The proof that the edit is right is an existing test: `committed_fixtures_verify` (`crates/trust/chio-attest-loopback/src/tests.rs:531-546` [V]) runs `verify_package` over the committed package, trust bundle and context and asserts the result equals the committed report.
- **Do not run the repository's fixture generator for this card.** `cargo run --bin generate-chio-three-vendor-fixtures` (`examples/chio-3vendor/README.md` [V]) rewrites every JSON file under `fixtures/`, including the signed proof package and the selective-disclosure proof. Whether that leaves the other files byte-identical was not checked, and signed fixtures are regenerated only at wave 8.
- **Stop and report** if `committed_fixtures_verify` cannot be made to pass by the one-entry deletion, or if anything else (a manifest, a digest list, a script) pins the bytes of either `verifier-report.json`. None was found in the two fixture folders [V: grep for `verifier-report` there finds only the README, ARCHITECTURE and `src/commands.rs:292`]; a pin elsewhere in the repo was not searched for.

### Consumers of the entry's name

Searched for `workflow.kernel_signature` and `workflow-kernel-signature`, each folder on its own: `crates/trust`, `sdks`, `spec`, and also `docs`, `examples`, `crates/products`, `crates/tooling`, `tests`, `scripts` [V].

| Where | Hit |
|---|---|
| `crates/trust/chio-attest-buyer-core/src/report.rs:154-155` | the emitter, deleted here |
| `crates/trust/chio-attest-loopback/fixtures/verifier-report.json:10-11` | fixture, edited here |
| `examples/chio-3vendor/fixtures/verifier-report.json:10-11` | fixture, edited here |
| `sdks`, `spec`, `docs`, `crates/products`, `crates/tooling`, `tests`, `scripts` | none |

No SDK, spec file, document or claim registry row keys on the entry. If the worker finds one that this search missed, stop and report.

`Cargo.lock` does not change and no `.rs` file is added or removed (tests go in the two existing `tests.rs` files), so the lockfile-pin rule in `cards/README.md` does not fire.

## 4. Plan corrections that apply

- chio-lead ruling on CR-2 (2026-12-11), option C: the workflow receipt's kernel signature is deleted at the cutover; the format and role are body-freeze work. This card is only the part that is a false claim on `main`.
- Fail closed: a receipt that nothing authenticates is refused, not reported with a passed check.

## 5. Dependencies and overlaps

Must merge first: none. No other open card lists `chio-attest-buyer-core/src/report.rs` or either fixture [V: grep of the cards folder].

At the cutover, the freeze and wave cards delete `signature` and `kernel_key` from the receipt, `WorkflowReceipt::sign`, `verify_integrity_embedded_key` and the selective-disclosure message for `kernel_key`. This card leaves all of those in place; it removes only the verifier's use of them.

## 6. Must not change

- The workflow receipt format: `WorkflowReceipt`, `WorkflowReceiptBody`, the `signature` and `kernel_key` members, the schema file `spec/schemas/chio-wire/v1/workflow/workflow-receipt.schema.json`, the generated code, `spec/wire-schemas.lock`, the captured examples, and everything in `crates/platform/chio-workflow`.
- `WorkflowReceipt::sign` and `verify_integrity_embedded_key` stay defined; other callers (`chio-attest-loopback/src/runtime_validation.rs:72`, tests) are not touched.
- `crates/trust/chio-selective-disclosure`: `kernel_key` stays a disclosed message.
- Every other fixture under both `fixtures/` folders, byte for byte, including `buyer-auditor-proof-package.json`.
- Every other check the verifier emits, their order, and the pinned vendor co-signature check.
- The `VerifierReport` type and its schema id.

## 7. Tests

| File | Name | Asserts |
|---|---|---|
| `crates/trust/chio-attest-loopback/src/tests.rs` | `report_has_no_kernel_signature_check` | `verify_package` over the fresh package: no entry in `checks` has code `workflow.kernel_signature`. |
| same | `self_signed_workflow_kernel_key_yields_no_kernel_signature_entry` | Re-sign the workflow receipt with a freshly generated key (not the fixture buyer key), re-add the vendor co-signatures, rebuild the verifier material as the neighbouring tests do (`resign_workflow_receipt`, `rebuild_verifier_material`, tests.rs:551-556 [V]): the report is the same set of check codes as for the fixture key and contains no kernel-signature entry. The kernel key has no influence on the verdict. |
| same | `corrupt_workflow_kernel_signature_does_not_change_the_verdict` | Flip a byte of `workflow_receipt.signature` only: the verdict and checks equal the unmodified case. This pins that the field is ignored until the cutover deletes it. |
| same | `zero_required_vendor_cosignatures_is_refused_as_unauthenticated` | Empty `workflow_intersection.required_vendor_signers` (and whatever else must be rebuilt for the intersection to stay consistent): `verify_package` returns the new error; no report with `accepted: true` is produced. |
| same | `committed_fixtures_verify` (existing) | Passes against the edited fixture. |
| `crates/trust/chio-attest-buyer-core/src/tests.rs` | `committed_report_fixture_has_no_kernel_signature_check` | The `examples/chio-3vendor` report fixture parses and has no entry with that code; the two fixture files are equal as parsed values. |

No test is deleted. No guarded `regression_*.rs` file is touched.

## 8. Acceptance evidence

The build lane runs these on the branch (not on the Mac).

1. `git grep -nE 'workflow\.kernel_signature|workflow-kernel-signature' -- crates sdks spec docs examples`
   Expected: hits only in test code that asserts the entry is absent.
2. `git grep -n 'verify_integrity_embedded_key' -- crates/trust/chio-attest-buyer-core/src/report.rs`
   Expected: no output.
3. `cmp crates/trust/chio-attest-loopback/fixtures/verifier-report.json examples/chio-3vendor/fixtures/verifier-report.json`
   Expected: no output, exit 0.
4. `git diff --stat main -- crates/trust/chio-attest-loopback/fixtures examples/chio-3vendor/fixtures`
   Expected: exactly two files, `verifier-report.json` in each folder, five lines deleted in each.
5. `cargo test -p chio-attest-buyer-core -p chio-attest-loopback`
   Expected: all pass, including the five new tests and `committed_fixtures_verify`.
6. `cargo test -p chio-three-vendor-example`
   Expected: all pass [U: the package name is taken from `scripts/check-chio-authority-issuance.sh:16`].
7. `git diff --stat main -- Cargo.lock crates/platform/chio-workflow spec` and `git diff --name-status main -- '*.rs' | grep -v '^M'`
   Expected: no output from either.
8. `cargo clippy -p chio-attest-buyer-core -p chio-attest-loopback --all-targets -- -D warnings`
   Expected: clean.

## 9. Unverified

- Whether any existing test builds a package with zero required vendor signers and expects it to be accepted. If one does, stop and report: that test documents the behaviour this card removes.
- Whether another test relied on the embedded-key check to reject a tampered receipt. If a tamper test now passes verification where it used to fail, stop and report; do not restore the check.
- Whether anything outside the two fixture folders pins the bytes or digest of `verifier-report.json` (a proof-room manifest, a docs snippet check).
- What `scripts/check-chio-authority-issuance.sh` compares after it runs the generator; if it diffs generated output against the committed fixtures, the build lane runs it and it must pass with the edited report.
- `crates/kernel/chio-runtime-harness/src/proof_assembly.rs:240` names a `workflow-receipt.json`; it was not read and is assumed not to use the buyer verifier's check list.

## Held: scope found wrong by the worker (2026-12-12)

The consumer search in this card missed the top-level `fixtures` folder. Six committed verifier reports under `fixtures/proof-room` carry the `workflow.kernel_signature` entry, and their SHA-256 values are pinned in the bundle manifest, the evidence graph, the roots file and the runtime evidence manifest. `chio proof fixture check` (`crates/products/chio-cli/src/cli/dispatch/proof/fixture_runtime_check.rs:50-80`) requires each stored report to equal a fresh one. The CLI test `runtime_regenerate_check_refuses_invalid_workflow_signature` (`crates/products/chio-cli/tests/proof_cli_contract/runtime_regenerate.rs:125-145`) depends on the deleted check. The card is held until chio-lead rules on widening it (regenerate the proof-room bundle) or deferring it to the cutover. A determinism check of `chio proof fixture regenerate` on unmodified main is queued on the build lane.
