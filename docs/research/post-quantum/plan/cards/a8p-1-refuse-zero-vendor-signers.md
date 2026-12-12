# A8p-1: the buyer verifier refuses a workflow receipt with no required vendor co-signature

Written by the plan steward on 2026-12-12 from the a8p card and its worker's report. Tags: **[V]** read on arc `origin/main` at `2949907fc5` by the a8p author or worker; **[U]** not read.

## 1. Goal

`verify_package` in `chio-attest-buyer-core` returns an error when the list of required vendor signers is empty. Today `verify_vendor_signatures` returns true for an empty requirement list (`crates/platform/chio-workflow/src/receipt.rs:266-303` [V]), so the verifier records a passed `workflow.vendor_cosignatures` entry with nothing verified.

Why (chio-lead ruling, 2026-12-12): a package with no required co-signer is unauthenticated, and a verifier must not report a passed check for it. This part of a8p touches no fixture and ships now; the rest of a8p is held.

## 2. Branch

`pq/a8p-1`, from `main`. Alone. Size S.

## 3. Files and crates

| File | Change |
|---|---|
| `crates/trust/chio-attest-buyer-core/src/report.rs` | Where the vendor requirements are built (lines 164 to 172 [V]), refuse an empty list before `verify_vendor_signatures` runs (line 173 [V]) with `ChioPackageError::Workflow("workflow receipt has no required vendor co-signature and is unauthenticated")`. No check entry is added for the refused case. Lines 143 to 156 (the kernel-signature check) are NOT touched by this card. |
| `crates/trust/chio-attest-buyer-core/src/tests.rs` | Tests in section 7. |

Nothing else. `chio-workflow` is not edited: `verify_vendor_signatures` keeps its behaviour for other callers, and whether it should itself refuse an empty list is a cutover question (see `cutover-wave-items.md`, CR-2).

## 4. Plan corrections that apply

- Fail closed: an empty required set accepts nothing.
- No fixture is edited. No lock change. No `.rs` file is added.

## 5. Dependencies and overlaps

- None must merge first.
- `a8p-drop-workflow-kernel-signature-check.md` (held) edits the same function. Whichever of its outcomes is ruled, it rebases on this card and drops its own copy of this change.

## 6. Must not change

- The `workflow.kernel_signature` entry, the embedded-key check, the receipt format, every fixture.
- The verdict for any package that has at least one required vendor signer.

## 7. Tests

In `crates/trust/chio-attest-buyer-core/src/tests.rs`:

- `package_with_no_required_vendor_signer_is_refused`: a package that verifies today, with the trust bundle's required vendor signers emptied, returns the `Workflow` error with the text above. Match the variant and the text; no bare `is_err()`.
- `refused_zero_signer_package_reports_no_passed_cosignature_check`: the same input yields no report in which `workflow.vendor_cosignatures` is passed (the function returns the error before a report exists; assert that).
- `package_with_one_required_vendor_signer_still_verifies`: the unchanged fixture package still verifies and its report equals the committed one.

## 8. Acceptance evidence

On the build lane, not on the Mac:

1. `cargo test -p chio-attest-buyer-core` ends with `test result: ok`, `0 failed`, including the three tests.
2. `cargo test -p chio-attest-loopback committed_fixtures_verify` passes with no fixture change.
3. `cargo test -p chio-cli --test proof_cli_contract` passes (the proof-room fixture check is unaffected).
4. `git diff --stat main` shows exactly the two files in section 3.
5. `cargo clippy -p chio-attest-buyer-core --all-targets -- -D warnings` is clean.

## 9. Unverified, and stop-and-report

- **Stop and report** if any committed fixture or existing test has an empty required vendor signer list and is expected to verify. The a8p worker found none: no test calls `verify_package` with zero required signers, and the `chio-federation-authority` tests with an empty `required_vendor_signers` only assemble trust bundles. If step 2 or 3 fails, do not edit a fixture; report.
- [U] The exact name of the field that carries the required signers in the trust bundle and the line where the list is built; the a8p worker has read both.
- [U] The exact test target name for the proof CLI contract tests.
