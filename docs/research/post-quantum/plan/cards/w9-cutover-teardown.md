# W9: tear down the cutover frontier and re-enable CI before the merge to main

Master plan: section 6 wave 9, section 10 (definition of done). Undoes `w0-cutover-frontier.md`; the lists of files are in that card's sections 3.4 and 3.6 and are not repeated here. Size S. Owner WS7.

Paths were checked on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073`, and against the W0 card for files that exist only on the cutover branch.

## 1. Goal

The last change on `project/pq-cutover` before its pull request to main. When it is done the branch carries no cutover scaffolding: no frontier file, workflow, script or ignore baseline, no branch filter that switched a workflow off, no ignore marker, and the three lockfile pins match the branch. Every existing workflow runs on the branch again and is green, so the pull request to main meets `ci.yml` for the first time with nothing left to remove.

## 2. Branch

`pq/w9-teardown`, from `project/pq-cutover`, after waves 1 to 8, the contracts branch merge and the other wave 9 cards (spec, docs, threat model, gate promotion) have merged, and after the final merge of main into `project/pq-cutover`, which by lead ruling happens before the gate-promotion card (`w9a-gate-promotion.md`) starts. This card does not merge main. The lock freeze (master plan section 6 named gate) is already in force when this card starts: it began with w9a. It merges into `project/pq-cutover` and is the last commit there.

## 3. Files and crates

No crate source is touched.

### 3.1 Preconditions (checked, not changed)

On `project/pq-cutover` before any edit, both must exit 0:

```
python3 scripts/check-pq-cutover-frontier.py markers --require-zero
python3 scripts/check-pq-cutover-frontier.py complete
```

`markers --require-zero` proves no test still carries `pq-cutover-wave-8` or `pq-cutover-freeze`. `complete` proves every workspace member has a frontier row, which means its tests and its `lane = "pr"` Kani harnesses were green in the frontier workflow. If either fails, this card stops: the missing work belongs to the wave that owns the crate, and no marker or row is edited here to make the check pass.

### 3.2 Delete

- `.github/workflows/pq-cutover-frontier.yml`
- `ci-gates/pq-cutover-frontier.toml`
- `scripts/check-pq-cutover-frontier.py`
- `scripts/tests/check-pq-cutover-frontier.test.py`
- `scripts/pq-cutover-ignore-baseline.tsv`
- `.github/workflows/pq-gates.yml` (card A5's advisory workflow, switched to enforce mode by w9a so the gates kept running on the cutover branch; on main the same gates are in required CI through `ci.yml`, so it goes)

With the last deletion, remove the line `".github/workflows/pq-gates.yml",` from `GATE_FILES` in `scripts/pq_gate_common.py`. That is the only edit to an A5 script in this card.

### 3.3 Re-enable workflows

Remove every line that carries the comment `# pq-cutover: removed in wave 9` in `.github/workflows/`. W0 section 3.6 added 71 of them in 32 files:

- 31 `branches-ignore` blocks of three lines each under `pull_request:`: the unmarked `branches-ignore:` line and two marked entries, `project/pq-cutover` and `project/pq-contracts` (delete all three lines);
- in `chio-tee-fips.yml`, the pull-request line goes back to whatever main has at that time (on main today `branches-ignore: [main]`; A1a may have changed the file, so take main's line, do not retype it);
- eight entries, `- '!project/pq-cutover'` and `- '!project/pq-contracts'` in each of four files, under `push: branches:` in `chio-arena-determinism.yml`, `chio-replay-gate.yml`, `chio-tee-image.yml`, `chio-tee-fips.yml`.

After the edit, each of the 32 files must differ from main only by changes that some other cutover card made on purpose. For a file no cutover card touched, `git diff origin/main -- <file>` prints nothing.

### 3.3a The one expected contract failure on the cutover branch

From W0 until this card, `python3 scripts/check-security-ci-contract.py` fails on the cutover branch in exactly one place because of W0: `validate_nonce_fips_contract` (line 5792 on main) checks the triggers of `chio-tee-fips.yml`, and W0 added the marked filter lines to that workflow. (The `Cargo.lock` pin is a separate, known mismatch that 3.4 fixes.)

Before removing the marked lines, run the contract and record its output in the pull request. After 3.3 and 3.4, run it again: it must exit 0. Any contract failure other than the `chio-tee-fips.yml` trigger check and the lock pin, before or after, is a real finding. Stop and report it; do not edit the contract or a workflow to clear it.

### 3.4 Re-pin the lockfile hashes

Per the rule in `cards/README.md`, done once here for the whole cutover (no cutover pull request re-pinned, because `ci.yml` does not run on the cutover branch):

- `scripts/check-security-ci-contract.py`: `EXPECTED_CARGO_LOCK_SHA256` (line 104 on main) becomes the sha256 of the branch's `Cargo.lock`.
- `deploy/docker/Dockerfile.security-evidence-runner`: the `Cargo.lock` digest on line 88.
- `docs/formal/COVERAGE.md`: regenerated by `cargo xtask gen proof-coverage`, run last, on the build machine. It hashes the list of workspace `.rs` files as well as the lockfile.

If the cutover changed `rust-toolchain.toml`, its digest sits next to each of the first two (`EXPECTED_RUST_TOOLCHAIN_SHA256`, runner line 89) and is re-pinned the same way.

This card is the stated exception to "only the wave-8 worker regenerates baselines, manifests and hashes" for these three pins only.

## 4. Plan corrections that apply

- Lead ruling on W0: no required-status rule exists on the cutover branch; chio-lead merges by convention on the named jobs. So removing the frontier workflow needs no ruleset change.
- Lead ruling on W0 point 4: each wave card ran the Kani check scripts in its own acceptance. This card runs the whole set once more (section 8), because `formal-pr-smoke.yml` was off for the life of the branch.
- Master plan section 6 names a wave 4 item that wave 9 cannot close without: the cross-operator relay and federation HTTP links must be on the Chio profile. That is checked by the wave 9 card that owns it, not here.
- Promotion of the A5 gates (bans into `deny.toml` with the duplicate skip block removed, gates into `ci.yml` `run_gate` lines in enforce mode, allowlists trimmed) is a separate wave 9 card and must merge before this one, so that the workflows re-enabled here run against the final gate set.

## 5. Dependencies and overlaps

- Blocked by every other card on `project/pq-cutover`. Nothing merges to the branch after it except fixes for failures it uncovers.
- **Files A1 also touches:** `.github/workflows/chio-tee-fips.yml` and `scripts/check-security-ci-contract.py`. A1a landed on main long before; this card restores the first to main's trigger lines and changes one constant in the second.
- Any cutover card that changes `Cargo.lock` after this card merges invalidates 3.4; re-pin again.
- If main moves between this card and the pull request to main, merge main into `project/pq-cutover` and repeat 3.4. Lock-changing merges to main are frozen by chio-lead for that window.

## 6. Must not change

- Any test, any `#[ignore]` attribute, any frontier row. The preconditions are met by the waves, not by this card.
- In the 32 workflow files: anything except the marked lines.
- `.kani/harnesses.toml`, `deny.toml`, `ci.yml`.
- In `scripts/check-security-ci-contract.py` and `Dockerfile.security-evidence-runner`: anything except the digests named in 3.4.
- The A5 gate scripts, allowlists and `deny.toml`, except the one `GATE_FILES` line named in 3.2. Before deleting `pq-gates.yml`, its last run on `project/pq-cutover` must be green in enforce mode; if it is red, stop and report.

## 7. Tests

Add: none.

Delete: `scripts/tests/check-pq-cutover-frontier.test.py`, together with the script it tests. It is not a guarded regression test (`scripts/check-regression-tests.sh` guards `regression_*.rs` only), so no `#2054` citation applies.

## 8. Acceptance evidence

Before the edits, on `project/pq-cutover`: the two commands in 3.1 exit 0, and the last `pq-cutover-frontier` run on the branch tip is green for `frontier (must pass)` and `kani (frontier crates)`.

After the edits, on the build machine from the repo root:

```
git grep -n 'pq-cutover' -- .github scripts ci-gates crates sdks tests xtask formal fuzz bench examples
git ls-files .github/workflows/pq-cutover-frontier.yml ci-gates/pq-cutover-frontier.toml scripts/check-pq-cutover-frontier.py scripts/tests/check-pq-cutover-frontier.test.py scripts/pq-cutover-ignore-baseline.tsv .github/workflows/pq-gates.yml
git grep -n 'pq-gates' -- scripts .github
```
Expected: all three print nothing.

```
sha256sum Cargo.lock rust-toolchain.toml
git grep -n -A1 'EXPECTED_CARGO_LOCK_SHA256 = (' -- scripts/check-security-ci-contract.py
git grep -n "  Cargo.lock' | sha256sum -c -" -- deploy/docker/Dockerfile.security-evidence-runner
cargo xtask gen proof-coverage --check
python3 scripts/check-security-ci-contract.py
python3 scripts/tests/check-security-ci-contract.test.py
python3 scripts/tests/check-actions-workflow-syntax.test.py
```
Expected: the `Cargo.lock` digest printed by `sha256sum` appears in both `git grep` results; the four checks exit 0.

```
bash scripts/run-kani-manifest.sh --lane pr
python3 scripts/check-kani-function-bound.py
python3 scripts/check-kani-public-harnesses.py
bash scripts/check-rust-verification-gates.sh
cargo test --workspace --exclude chio-wasm-guards
cargo test -p chio-wasm-guards --lib
```
Expected: all exit 0 (pass each check script the arguments `ci.yml` and `formal-pr-smoke.yml` give it). `git grep -n '#\[ignore' -- crates | grep -c 'pq-cutover'` prints `0`.

On GitHub, on the pull request `pq/w9-teardown` into `project/pq-cutover`: the workflows W0 switched off start again (their branch filter is gone in the merge commit). Each one that the pull request's paths trigger must be green before the merge; each one that does not trigger is dispatched by hand where it has `workflow_dispatch`, and otherwise first runs on the pull request to main. Record the list of runs in the pull request.

Then the pull request from `project/pq-cutover` to main is opened, and the definition of done in master plan section 10 applies.

## 9. Unverified

- Nothing was built or run.
- That `validate_nonce_fips_contract` is the only contract check W0's filters trip. This is the lead's report from the W0 branch (PR #2066); the function exists on main at `scripts/check-security-ci-contract.py:5792`, and its behaviour on the cutover branch was not run here.
- The five frontier files in 3.2 and the marked lines in 3.3 do not exist yet; they are specified by the W0 card.
- Whether workflows without `workflow_dispatch` and without a matching path in the teardown diff can be exercised before the pull request to main. If not, they first run there.
- Whether any check that runs in `ci.yml` pins workflow content that another cutover card changed on the branch. This card restores only W0's lines.
- Whether `cargo xtask gen proof-coverage` has inputs other than the lockfile and the `.rs` file list that the cutover changes (for example harness names in `.kani/harnesses.toml`), which would need their own review rather than a mechanical regeneration.
- The exact arguments of the three Kani check scripts were not read; take them from `formal-pr-smoke.yml`.
- The gate-promotion card named in section 4 is not written.

## Hard gates on the cutover PR to main (steward, 2026-12-12)

- **Owner's second review.** The owner's second review of the body-freeze baseline and the gate allowlists is complete, and every format change it required has gone through the waves (MASTER-PLAN §8, the chio-lead interpretation of 2026-12-12; OWNER-QUESTIONS item 20).
- **Pending removals.** `IDS_DELETED_PENDING_REMOVAL` is empty (`role-table-ruled.md`, "How the table is applied").
- **No deleted id outside §9.34.** Check against a reviewed, nonempty, versioned set of removed IDs reconciled with the final dispositions and CHIO-PQ-1 §9.34 before clearing the pending list. Never derive the search set from the empty pending list. Reconcile every original candidate and later removal against either that set or an explicit live disposition. Fail on a missing, empty or duplicate inventory, an unclassified ID, or any intersection with live registry IDs (including unsigned bodies). Match complete literal IDs in `spec/`, `docs/`, `crates/`, `sdks/`, `examples/`, `scripts/`, `deploy/` and `.github/workflows/`. Permit hits only in CHIO-PQ-1 §9.34, `plan/deleted-id-doc-references.md`, and the historical records (`CHANGELOG*`, `docs/reviews/`, `docs/superpowers/`, `docs/research/`, `docs/papers/`, `docs/adr/`). The allowlist is these exact paths. Negative controls inject a deleted ID into SDK source and into a different spec section, and remove the inventory. Each must fail. A live unsigned-body reference must pass.
- **`PRODUCERS_DELETED_PENDING_REMOVAL` is empty.** Like `IDS_DELETED_PENDING_REMOVAL`, it must be empty before the cutover merges. This means the SCIM `chio.receipt.v1` producer is gone (`build_scim_deprovision_receipt`, wave 5).

- **ADR history (chio-lead, 2026-12-12).** One new ADR records the PQ cutover. ADR-0017 and ADR-0021 get the status "Superseded by ADR-00NN" and a one-line reason; their bodies are not edited and carry no other banner. `docs/adr/` is on the history allowlist of the deleted-id gate.
- **No WebAuthn crate.** Lock gate `no_webauthn_crate_in_the_lock`: no `webauthn-rs`, `webauthn-rs-proto` or `webauthn-*` package is in `Cargo.lock` (passkeys deleted, chio-lead 2026-12-12).
- **Threat model passkey entry.** Before teardown verify the removal of `passkey_credential_theft` from `spec/security/chio-threat-model.v1.json`, `spec/security/coverage.yaml`, `scripts/triage-threat-rows.sh`, `chio-conformance/tests/threats.rs` and `tests/threats/mod.rs` in that crate. Retire the associated test and its active `audits/evidence/threats/passkey_credential_theft.json` row with the surface. Preserve the historical evidence in Git. Regenerate `docs/security/threat-coverage.md` and require both `scripts/check-threat-coverage.sh` and `scripts/check-threat-coverage-mutants.sh` to pass.
- **Deferred test targets ledger.** Every row of the ledger in `crate-migration-order.md` is `cleared` (re-run in the committed tree, with its commit) or `deleted`. A row still `open` blocks the cutover.
- **Unsigned-body ids are live.** The deleted-id gate treats registry ids of kind `unsigned-body` as live, not deleted.
- **Gate allowlist note.** `crates/core/chio-adversarial-suite/tests/no_classical_algorithm.rs` names "sigstore" as a forbidden literal, so it is on the no-sigstore gate's allowlist as that exact path (w1-sweep).
