# W0: the cutover frontier file and workflow

Master plan: section 6, Phase B ("A workflow on `project/**` reads a committed frontier file and runs `cargo test -p` for every crate below it. A wave is done when its crates' tests pass"), wave 8, wave 9, section 10. Cards W1a and W1b name "the cutover frontier file" and "the cutover frontier workflow"; this card creates both. Size S. Owner WS7.

All paths were checked on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073`.

## 1. Goal

Give the red branch `project/pq-cutover` one check that means something. A committed frontier file lists the crates the cutover has finished; the workflow builds and tests exactly those and fails if one of them fails. Everything beyond the frontier is reported and never fails. The same workflow counts the two ignore markers per crate and runs the Kani harnesses of frontier crates. Existing workflows that would be red on the cutover branch from wave 1 to wave 9 are switched off for that branch only.

## 2. Branch

`project/pq-cutover` already exists on origin at main `2949907fc5`. chio-lead moves it forward to main after A1a, A2, A3 and A6 have merged. The worker then branches `pq/w0` from it; its merge is the first cutover commit on `project/pq-cutover`. No wave card merges before it. Nothing in this card lands on main before wave 9.

## 3. Files and crates

No crate is touched.

### 3.1 Frontier file

`ci-gates/pq-cutover-frontier.toml` (new). `ci-gates/` holds four TOML files that their consumers open by exact name (`xtask/src/fixtures.rs:25,28`, `xtask/src/web3_free_closure.rs`, `scripts/check-pheromone-ci.py:40`); a new file there is read by nothing else. This card commits it with no rows:

```toml
schema = "chio.pq_cutover_frontier.v1"

# One [[crate]] row per workspace package the cutover has finished.
# A wave card adds its crates in the pull request that makes them green.
# Rows are sorted by name. Nobody removes a row.
```

A row:

```toml
[[crate]]
name = "chio-core-types"        # Cargo package name; must be a workspace member
wave = "w1a"                    # the card that added the row
commands = [                    # optional; these replace the default
    "cargo test -p chio-core-types",
    "cargo check -p chio-core-types --no-default-features --target wasm32-unknown-unknown",
]
```

- A row means: every command in `commands` exits 0 at the branch tip, and every `lane = "pr"` harness that `.kani/harnesses.toml` lists for this crate passes.
- When `commands` is absent the default is `["cargo test -p <name>"]`.
- Each command must start with `cargo test `, `cargo check `, `cargo build ` or `cargo clippy `, must name the row's crate with `-p <name>`, and is split with `shlex` and run without a shell. Anything else is a validation error.
- Unknown keys, a duplicate `name`, unsorted rows, a name that is not a workspace member, or an empty `wave` are validation errors.

### 3.2 Script

`scripts/check-pq-cutover-frontier.py` (new). Python 3.11 standard library only. Subcommands:

| subcommand | does | exit |
|---|---|---|
| `validate` | Parses the frontier file and checks the rules in 3.1. Member names come from `cargo metadata --no-deps --format-version 1`. | 0, or 2 on any error |
| `run` | `validate`, then runs every command of every row in file order, without stopping at the first failure. Prints `PASS <crate>: <command>` or `FAIL <crate>: <command>` and a last line `frontier: crates=<n> commands=<n> failed=<n>`. With no rows it prints `frontier: empty` and exits 0. | 1 if any command failed |
| `beyond` | Runs `cargo check --workspace --all-targets --keep-going --message-format json` once and reads the compiler messages. For each workspace member not on the frontier prints `compiles`, `broken` (it has an error of its own) or `blocked` (not built because a dependency failed), then `beyond: compiles=<n> broken=<n> blocked=<n>`. A frontier crate that is `broken` here is printed as `FRONTIER-BROKEN` (the `run` job is what fails on it). | always 0, or 2 if cargo could not start |
| `markers` | Counts ignore markers (3.3) per crate and prints one line per crate with a non-zero count, then `markers: wave-8=<n> freeze=<n> crates=<n>`. `--require-zero` exits 1 unless both totals are 0. | 1 on a malformed marker or an ignore above baseline (3.3); 1 under `--require-zero` when a total is not 0 |
| `kani --list` | Reads `.kani/harnesses.toml` and prints every `lane = "pr"` harness as `frontier <crate>::<harness>` or `pending <crate>::<harness>`, then `kani: frontier=<n> pending=<n>`. | 0 |
| `kani --run` | For each frontier crate that has `lane = "pr"` harnesses, runs `bash scripts/run-kani-manifest.sh --lane pr --crate <crate>`. Prints the pending list as above and does not run it. With no frontier crate in the manifest it prints `kani: nothing on the frontier` and exits 0. | 1 if any invocation failed |
| `complete` | Exits 0 only if every workspace member is on the frontier. Prints the missing names. | 1 otherwise |

All subcommands take `--frontier PATH` (default `ci-gates/pq-cutover-frontier.toml`) and `--root PATH` for the self-test.

### 3.3 Ignore markers

Two markers, used as `#[ignore = "<marker>: <reason>"]`:

- `pq-cutover-wave-8`: the test reads a committed fixture, vector or golden that wave 8 regenerates. The reason is the fixture path.
- `pq-cutover-freeze`: the test depends on a signed body or schema that is not yet frozen. The reason is the schema path or a short phrase.

`markers` scans tracked `*.rs` files under `crates`, `xtask`, `tests`, `formal`, `fuzz`, `bench`, `examples` and `sdks` (`git ls-files`, never the whole tree by path walk). A file belongs to the package of the nearest ancestor directory that has a `Cargo.toml` with a `[package]` table. Rules:

- A marker matches `#\[ignore\s*=\s*"(pq-cutover-wave-8|pq-cutover-freeze): [^"]+"\]`.
- Any other `#[ignore` attribute whose text contains `pq-cutover` is malformed (wrong name, missing reason): exit 1.
- `scripts/pq-cutover-ignore-baseline.tsv` (new; `path<TAB>count`) records, per file, the number of `#[ignore` attributes without a marker at the first commit of the cutover branch (the regenerators and other ignores main already has). A file with more unmarked ignores than its baseline, or an unmarked ignore in a file not in the baseline, is exit 1. This is what stops a wave from hiding a failing test behind a plain `#[ignore]`. `markers --print-baseline` writes the file; it is generated once, in this card, and not regenerated.

Wave 9 rule: `python3 scripts/check-pq-cutover-frontier.py markers --require-zero` and `python3 scripts/check-pq-cutover-frontier.py complete` both exit 0 on `project/pq-cutover` before the merge to main. `pq-cutover-wave-8` reaches zero in wave 8; `pq-cutover-freeze` reaches zero when the body freeze closes.

### 3.4 Workflow

`.github/workflows/pq-cutover-frontier.yml` (new). It has no `environment`, no `actions: write` grant and no reference to the secrets context, which is what `scripts/check-security-ci-contract.py:2205-2262` rejects in any workflow file.

```yaml
# pq-cutover-frontier.yml - the one meaningful check on the red cutover branch.
#
# frontier: fails when a crate listed in ci-gates/pq-cutover-frontier.toml fails.
# beyond, markers: report only.
# kani: fails when a harness of a frontier crate fails.

name: pq-cutover-frontier

on:
  push:
    branches:
      - 'project/pq-cutover'
      - 'project/pq-contracts'
      - 'pq/w*'
  pull_request:
    branches:
      - 'project/pq-cutover'
      - 'project/pq-contracts'

permissions:
  contents: read

concurrency:
  group: pq-cutover-frontier-${{ github.ref }}
  cancel-in-progress: true

env:
  CARGO_TERM_COLOR: always
  CARGO_INCREMENTAL: "0"
  CHIO_KANI_VERSION: 0.68.0

jobs:
  frontier:
    name: frontier (must pass)
    runs-on: ubuntu-latest
    timeout-minutes: 120
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.12"
      - uses: ./.github/actions/setup-rust
        with:
          targets: wasm32-unknown-unknown
      - name: Script self-test
        run: python3 -I scripts/tests/check-pq-cutover-frontier.test.py
      - name: Frontier crates
        run: python3 scripts/check-pq-cutover-frontier.py run

  markers:
    name: ignore markers (report)
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.12"
      - name: Count pq-cutover-wave-8 and pq-cutover-freeze per crate
        run: python3 -I scripts/check-pq-cutover-frontier.py markers | tee -a "$GITHUB_STEP_SUMMARY"

  beyond:
    name: beyond the frontier (report)
    runs-on: ubuntu-latest
    timeout-minutes: 90
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.12"
      - uses: ./.github/actions/setup-rust
      - name: Which crates compile
        run: python3 scripts/check-pq-cutover-frontier.py beyond | tee -a "$GITHUB_STEP_SUMMARY"

  kani:
    name: kani (frontier crates)
    runs-on: ubuntu-latest
    timeout-minutes: 120
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.12"
      - name: Harnesses on and beyond the frontier
        id: plan
        run: |
          set -euo pipefail
          python3 -I scripts/check-pq-cutover-frontier.py kani --list | tee -a "$GITHUB_STEP_SUMMARY" > kani-plan.txt
          if grep -q '^frontier ' kani-plan.txt; then echo "run=true" >> "$GITHUB_OUTPUT"; else echo "run=false" >> "$GITHUB_OUTPUT"; fi
      - name: Install Rust toolchain
        if: steps.plan.outputs.run == 'true'
        run: rustup toolchain install --profile minimal
      - name: Install protobuf compiler
        if: steps.plan.outputs.run == 'true'
        uses: ./.github/actions/apt-install
        with:
          packages: protobuf-compiler
      - name: Install Kani
        if: steps.plan.outputs.run == 'true'
        env:
          CARGO_TARGET_DIR: ${{ runner.temp }}/chio-kani-tool-target
        run: bash scripts/install-kani-toolchain.sh
      - name: Run frontier harnesses
        if: steps.plan.outputs.run == 'true'
        env:
          CARGO_BUILD_JOBS: "1"
        run: python3 scripts/check-pq-cutover-frontier.py kani --run
```

The Kani steps mirror the `kani-public-pr` job in `.github/workflows/formal-pr-smoke.yml:234-281` (same install script, same version variable, same `CARGO_BUILD_JOBS`). `markers` exits 1 only for a malformed marker or an ignore above baseline, so it is a report for counts and a gate for hiding.

### 3.5 The Kani lane on the cutover branch

`.kani/harnesses.toml` has 65 harnesses in eleven crates: `chio-kernel-core` 34, `chio-anchor` 5, `chio-attest-verify` 4, `chio-predicate-dag` 4, `chio-security-types` 4, `chio-weights` 4, `chio-decision-model` 3, `chio-fixed` 3, `chio-credit` 2, `chio-open-market` 1, `chio-web3` 1. None is in `chio-core-types`.

- A harness belongs to the crate in its `crate` field. The frontier treats it exactly like that crate's tests: once the crate has a row, every `lane = "pr"` harness of the crate must pass, and the `kani` job fails otherwise. A wave card may not add a row for a crate whose harnesses it has not re-pinned.
- A harness whose crate is not on the frontier is `pending`: listed by name in the job summary on every run, not run, not a failure. Nobody deletes a pending harness or its manifest entry.
- So after W1a the lane is green with zero harnesses run, and all 65 are pending. W1a re-pins the unwind values and line pins for the types it changes (its section 10) and names, in its pull request, the wave that restores each pending harness. Wave 2 adds `chio-kernel-core` and from then its 34 harnesses gate the branch.
- `lane = "nightly"` harnesses and the Kani check scripts (`scripts/check-kani-function-bound.py`, `scripts/check-kani-public-harnesses.py`, `scripts/check-rust-verification-gates.sh`) are not run by this workflow. Each wave card runs the check scripts in its own acceptance for the crates it adds. Wave 9 runs the full `formal-pr-smoke` and nightly lanes on the pull request to main.

### 3.6 Existing workflows on the cutover branch

Facts on main (all 83 workflow files were read for their `on:` block):

- `ci.yml` runs only on pull requests to `main` and pushes to `main`. It does not run on the cutover branch at all, so the structural gates and contract checks first see the cutover in the wave 9 pull request to main.
- 34 workflows have a `pull_request` trigger with no branch filter, and `chio-tee-fips.yml` has `branches-ignore: [main]`. These run on any pull request into `project/pq-cutover` or `project/pq-contracts` that touches their paths.
- Four workflows run on pushes to `project/**`: `chio-arena-determinism.yml`, `chio-replay-gate.yml`, `chio-tee-image.yml`, `chio-tee-fips.yml`.
- No workflow runs on pushes to `pq/w*` (the `push` triggers without a branch list are tag triggers).
- `pq-gates.yml` (card A5) runs on `project/**` in report mode and stays on.

Mechanism: GitHub reads a workflow from the branch the event is on, so an edit made only on `project/pq-cutover` changes nothing on main. In this card, on the cutover branch, each workflow below gets a branch filter that names both `project/pq-cutover` and `project/pq-contracts`, one entry per line, each line marked with the comment `# pq-cutover: removed in wave 9`. Nothing else in those files changes. `project/pq-contracts` forks from the cutover branch after wave 1, so it inherits these lines and the frontier workflow already naming it; the contracts author edits no workflow file, and the merge of contracts back into the cutover before wave 8 brings no workflow conflict.

For a `pull_request` trigger, add under `pull_request:`:

```yaml
    branches-ignore:
      - 'project/pq-cutover'  # pq-cutover: removed in wave 9
      - 'project/pq-contracts'  # pq-cutover: removed in wave 9
```

Apply to these 31 files in `.github/workflows/`: `audit-log-schema-lint.yml`, `cflite_pr.yml`, `chio-arena-determinism.yml`, `chio-chaos-nightly.yml`, `chio-cpp.yml`, `chio-live-treaty-buyer-closure.yml`, `chio-pheromone-composite.yml`, `chio-pheromone-pinned.yml`, `chio-proof-package.yml`, `chio-replay-gate.yml`, `chio-runtime.yml`, `chio-tee-image.yml`, `chio-treaty-bound-provenance.yml`, `conformance-matrix.yml`, `eval-receipt-bundle.yml`, `formal-pr-smoke.yml`, `jvm.yml`, `mutants.yml`, `paper-artifact-check.yml`, `postgres-job-swarm.yml`, `process-workers.yml`, `proof-mutants.yml`, `release-identity-check.yml`, `research-workspaces.yml`, `schema-breaking-change.yml`, `sdk-parity.yml`, `swift-sdk.yml`, `transitive-surface.yml`, `ttfrh.yml`, `verdict-matrix.yml`, `web-sdk.yml`.

In `chio-tee-fips.yml` the existing line becomes `branches-ignore: [main, 'project/pq-cutover', 'project/pq-contracts']  # pq-cutover: removed in wave 9`.

For a `push` trigger, add two entries after `- 'project/**'` in `chio-arena-determinism.yml`, `chio-replay-gate.yml`, `chio-tee-image.yml` and `chio-tee-fips.yml`:

```yaml
      - '!project/pq-cutover'  # pq-cutover: removed in wave 9
      - '!project/pq-contracts'  # pq-cutover: removed in wave 9
```

Left running on both branches, on purpose: `pq-cutover-frontier.yml`, `pq-gates.yml`, `cargo-vet.yml` and `cve-monitor.yml` (they judge dependencies, which the cutover changes and must keep audited), and `admin-override-audit.yml` (it has no path filter, compiles nothing, and is pinned by the security CI contract).

Wave 9 removes every line carrying the comment, deletes `pq-cutover-frontier.yml`, `ci-gates/pq-cutover-frontier.toml`, `scripts/check-pq-cutover-frontier.py`, its self-test and `scripts/pq-cutover-ignore-baseline.tsv`, and proves it with `git grep -n 'pq-cutover' -- .github scripts ci-gates crates` printing nothing. That removal is a wave 9 card, not this one.

### 3.7 Self-test

`scripts/tests/check-pq-cutover-frontier.test.py` (new), a `unittest` module in the style of `scripts/tests/check-external-wildcard-deps.test.py`: a temp directory with `git init`, a two-crate workspace written as text, and a fake `cargo` on `PATH` (a small Python script that answers `metadata` from a JSON file and exits with a code taken from an environment variable for other subcommands), so the test needs no Rust toolchain.

## 4. Plan corrections that apply

- Master plan section 6 says the workflow runs on `project/**`. By lead instruction it runs on `project/pq-cutover`, `project/pq-contracts` and `pq/w*` only, and the switch-off filters in 3.6 name the same two `project/` branches. The Solidity verifier and the escrow and bond contracts get no check from the frontier, which runs cargo commands only; a job for those belongs to the contracts card, not this one.
- Master plan section 6 says "runs `cargo test -p` for every crate below it". Rows may carry extra commands (a wasm check, a no-default-features build), because W1a's acceptance needs them.
- W1a section 3 says it adds `chio-core-types` and `chio-test-support` to "the cutover frontier file [U path]". The path is `ci-gates/pq-cutover-frontier.toml`. W1a and W1b acceptance line "the cutover frontier workflow is green" means the `frontier` and `kani` jobs of `pq-cutover-frontier.yml`.
- W1a section 8 checks its ignore count by `git grep -c`. `markers` prints the same number per crate and adds the baseline rule.
- Master plan section 6: only the wave-8 worker regenerates baselines. `scripts/pq-cutover-ignore-baseline.tsv` is written once here and is not a gate allowlist.

## 5. Dependencies and overlaps

- Blocked by A1a, A2, A3 and A6 being on main, and by chio-lead moving `project/pq-cutover` forward to that main.
- Blocks W1a, W1b and every later wave card. Each adds rows to `ci-gates/pq-cutover-frontier.toml`; rows are sorted by name, so two wave cards adding different crates conflict only when the names are adjacent, and the resolution is to keep both.
- **Files A1 also touches:** `.github/workflows/chio-tee-fips.yml`. A1a lands on main before the cutover branch exists, so this card edits the file as A1a left it. The line numbers of its `on:` block were read on main before A1a.
- Phase A cards that are still open when the cutover branch is cut (the TLS track, A4, A5, a8 cards) land on main and reach the cutover branch by merges of main into it. A merge conflicts with this card only if main edits the trigger block of one of the 32 workflows; keep main's edit and re-add the marked line.
- A5's `pq-gates.yml` is independent and stays in report mode.
- The lockfile pins (rule in `cards/README.md`): `scripts/check-security-ci-contract.py` line 104, `deploy/docker/Dockerfile.security-evidence-runner` line 88 and `docs/formal/COVERAGE.md` are not re-pinned on cutover pull requests, because `ci.yml` does not run on the cutover branch and nothing there reads them. Wave 9 re-pins all three once, before the pull request to main. This card changes neither `Cargo.lock` nor any workspace `.rs` file.
- No overlap with A4 or a4b.

## 6. Must not change

- Anything on main. This card has no commit on main.
- In the 32 edited workflow files: every line other than the added branch filter. No job, step, path filter or permission changes.
- `.github/workflows/ci.yml`, `scripts/structural-gates.sh`, `scripts/check-security-ci-contract.py`, `.github/actionlint.yaml`, `deny.toml`.
- `.kani/harnesses.toml` and `scripts/run-kani-manifest.sh` (the script is called, not edited).
- The four existing files in `ci-gates/`.
- No job in the new workflow uses `continue-on-error`. Report jobs report by exiting 0.

## 7. Tests

Add, in `scripts/tests/check-pq-cutover-frontier.test.py`:

- `test_empty_frontier_validates_and_run_exits_zero`
- `test_unknown_key_duplicate_and_unsorted_rows_are_exit_2`
- `test_row_for_a_non_member_is_exit_2`
- `test_command_must_start_with_an_allowed_cargo_verb_and_name_the_crate`
- `test_default_command_is_cargo_test_p_name`
- `test_run_fails_when_one_command_fails_and_still_runs_the_rest`
- `test_beyond_classifies_compiles_broken_and_blocked_and_exits_zero`
- `test_beyond_flags_a_broken_frontier_crate`
- `test_markers_counts_both_markers_per_crate`
- `test_marker_without_reason_is_exit_1`
- `test_unknown_pq_cutover_marker_name_is_exit_1`
- `test_unmarked_ignore_above_baseline_is_exit_1`
- `test_unmarked_ignore_at_baseline_passes`
- `test_require_zero_fails_while_a_marker_remains`
- `test_kani_list_splits_frontier_and_pending`
- `test_kani_run_invokes_the_manifest_runner_once_per_frontier_crate`
- `test_kani_run_with_nothing_on_the_frontier_exits_zero`
- `test_complete_names_missing_members`

Delete: none.

## 8. Acceptance evidence

On the build machine, on `pq/w0`, from the repo root:

```
python3 -I scripts/tests/check-pq-cutover-frontier.test.py
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/check-pq-cutover-frontier.py run
python3 -I scripts/check-pq-cutover-frontier.py markers
python3 -I scripts/check-pq-cutover-frontier.py markers --print-baseline | diff - scripts/pq-cutover-ignore-baseline.tsv
python3 -I scripts/check-pq-cutover-frontier.py kani --list | tail -1
python3 scripts/check-pq-cutover-frontier.py complete; echo "exit=$?"
```
Expected, in order: `OK`; exit 0; `frontier: empty`; `markers: wave-8=0 freeze=0 crates=0`; no diff output; `kani: frontier=0 pending=<n>` where `<n>` is the number of `lane = "pr"` entries in `.kani/harnesses.toml`; `exit=1` with every workspace member listed.

```
python3 scripts/check-pq-cutover-frontier.py beyond | tail -1
```
Expected: `beyond: compiles=<all members> broken=0 blocked=0` (the branch is still main plus this card). This is the one command here that compiles the workspace.

```
python3 scripts/tests/check-security-ci-contract.test.py
python3 scripts/check-security-ci-contract.py
python3 scripts/tests/check-actions-workflow-syntax.test.py
git grep -c 'pq-cutover: removed in wave 9' -- .github/workflows | wc -l
git grep -c 'pq-cutover: removed in wave 9' -- .github/workflows | awk -F: '{s+=$2} END {print s}'
git diff --stat project/pq-cutover...HEAD -- .github/workflows | tail -1
git diff --name-only project/pq-cutover...HEAD -- crates sdks Cargo.toml Cargo.lock deny.toml .github/workflows/ci.yml
git grep -n $'\xe2\x80\x94' -- scripts/check-pq-cutover-frontier.py scripts/tests/check-pq-cutover-frontier.test.py .github/workflows/pq-cutover-frontier.yml ci-gates/pq-cutover-frontier.toml
```
Expected: the three scripts exit 0 with the arguments `ci.yml` gives them (if a contract check pins one of the 32 edited files and fails, record which; see section 9); `32`; `71` (62 pull-request filter entries in 31 files, the `chio-tee-fips.yml` line, eight push entries in four files); a diff of 33 files with only insertions except one changed line in `chio-tee-fips.yml`; nothing; nothing.

After the merge, on GitHub: a push to `project/pq-cutover` (and, once it exists, to `project/pq-contracts`) starts `pq-cutover-frontier` and `pq-gates` and none of the four `project/**` workflows; a draft pull request from a `pq/w*` branch that touches `crates/**` starts none of the 32.

## 9. Unverified

- Nothing was built or run, and no workflow was triggered.
- Whether a check that runs in `ci.yml` pins the content of any of the 32 edited workflows. It cannot fail on the cutover branch (`ci.yml` does not run there) and the edits are removed in wave 9, but if the wave 9 pull request is opened before the removal it will show. `scripts/tests/check-security-ci-contract.test.py:113-125` lists eleven workflows, of which `chio-tee-fips.yml` is edited here.
- The classification in 3.6 is by trigger, not by reading each job. Some of the 31 may stay green through the cutover (for example `swift-sdk.yml` or `paper-artifact-check.yml`) and could be left on; switching them off costs only signal that nobody would act on before wave 9. Whether `cargo-vet.yml` and `cve-monitor.yml` stay green as the suite crates arrive depends on A6's audits.
- That `cargo check --workspace --keep-going --message-format json` gives enough to tell `broken` from `blocked` (a package with an error message of its own against a package with no artifact and no error). Standard cargo behaviour, not run here.
- That hosted `ubuntu-latest` runners finish `cargo test -p` for the largest crates (`chio-kernel`, `chio-cli`, `chio-control-plane`) inside 120 minutes once they are on the frontier. If not, the `frontier` job needs a matrix over rows and the script a `run --crate <name>` option; neither is in this card.
- `scripts/install-kani-toolchain.sh` and Kani 0.68.0 are taken from `formal-pr-smoke.yml`; whether that workflow's cache step is needed for acceptable run time was not measured (this card omits the cache).
- Whether a required-status rule exists for `project/**` branches. This card assumes none; chio-lead decides whether to require `frontier (must pass)` and `kani (frontier crates)` on `project/pq-cutover`.
- Work branches for `project/pq-contracts` get a push run only if they are named `pq/w*`; a pull request into `project/pq-contracts` runs the workflow whatever the head branch is called. The naming of contracts work branches is not set by this card.
- The `pq/w*` push trigger and the pull-request trigger both fire for a wave branch with an open pull request, so each push runs the workflow twice under different refs.
