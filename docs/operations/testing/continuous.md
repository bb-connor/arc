# Continuous Fuzzing Runbook

This is the operational runbook for Chio's continuous-fuzzing program. Chio
runs a layered strategy: an in-tree `cargo +nightly fuzz` matrix on a nightly
cron, a ClusterFuzzLite bridge for PR-time and nightly soak coverage, and
OSS-Fuzz as the long-running primary once acceptance lands. The three lanes
overlap on purpose so no single failure mode (a flaky workflow, an OSS-Fuzz
acceptance lag, a budget cap-out) leaves the trust-boundary surface unfuzzed.

## Decision: OSS-Fuzz primary, ClusterFuzzLite bridge

Locked decision (`id=continuous-fuzzing-path`):

- OSS-Fuzz is the primary continuous-fuzzing host once accepted.
- ClusterFuzzLite on GitHub Actions hosted runners is the bridge that carries
  coverage through the OSS-Fuzz acceptance window (typically 2-6 weeks) and
  remains the documented permanent fallback.
- Budget cap: a hard halt at 1,800 runner-min/30d for ClusterFuzzLite
  (`cflite_pr.yml` plus `cflite_batch.yml`). Enforced by
  `scripts/check-fuzz-budget.sh`.

OSS-Fuzz post-acceptance is free CPU on Google's hosts and the route to
sustained continuous fuzzing without burning the GHA cap. The bridge keeps
PR-time smoke coverage running indefinitely (it does not turn off when
OSS-Fuzz lands), so a PR diff that touches a fuzz target still gets a quick
verdict before it reaches the long-running OSS-Fuzz soak.

## GHA budget

`scripts/check-fuzz-budget.sh` measures trailing-30d runner-executed job time
per budget envelope:

| Envelope   | Workflows                                                         | Cap (runner-min/30d) |
|------------|-------------------------------------------------------------------|----------------------|
| `cflite`   | `cflite_pr.yml`, `cflite_batch.yml`                               | 1,800                |
| `native`   | `fuzz.yml`                                                        | 26,000               |
| `mutation` | `mutants.yml`, `mutants-fuzz-cocoverage.yml`, `proof-mutants.yml` | reported, not capped |

- A job counts from runner pickup to completion: queue time and jobs that
  never received a runner (GitHub cancels those after 24 hours) are not runner
  minutes, and parallel matrix jobs each count in full. Run listings beyond
  GitHub's 1,000-result search limit are split by day, and a day that still
  exceeds it fails closed.
- The `cflite` window starts at the later of 30 days ago and the UTC
  timestamp in `fuzz/cflite-budget-epoch` (2026-10-28T00:00:00Z). Runs before
  it are excluded: until then every ClusterFuzzLite run built all targets
  because the selection never reached the builder, so that usage does not
  describe the current workflows. Once the epoch is older than 30 days it has
  no effect and the file is removed. A missing, malformed or future epoch
  fails the `cflite` envelope closed. `native` and `mutation` always use the
  30-day window.
- A capped envelope at or over its cap exits 1. An API error, truncated
  listing or unregistered workflow in a capped envelope exits 2.
- Mutation and proof-mutation lanes are reported, not capped. The gate prints
  their usage (or why it is unverified) and never fails on them.
- `GH_FUZZ_BUDGET_SCOPE` selects `cflite`, `native`, `mutation` or `all` (the
  default). Each workflow checks its own envelope.
- Job timing costs one API call per run, so workflows restore and save a
  shared ledger (`GH_FUZZ_BUDGET_LEDGER`, kept in the Actions cache) that
  holds the executed seconds of completed runs; each check queries only runs
  the ledger has not seen.
- Named exception `cflite-pr-evidence`: the `cflite_pr.yml` budget step sets
  `GH_FUZZ_BUDGET_CAP_EXCEPTION=cflite-pr-evidence`, so a `cflite` overrun is
  reported (the gate prints an `EXCEPTION cflite-pr-evidence` line) and the
  PR still runs changed-target sampling. PR fuzzing is per-PR evidence, its
  minutes still count toward the window, and `cflite_batch.yml` enforces the
  cap. The exception is valid only with `GH_FUZZ_BUDGET_SCOPE=cflite`; no other
  lane has one.
- GitHub rate limits (HTTP 403, 429) and server errors (HTTP 5xx) are retried
  for three attempts, honouring `Retry-After` and `X-RateLimit-Reset`
  (otherwise 1s then 2s). A required wait over 600s or a third failure leaves
  the usage unverified, which fails a capped envelope (exit 2); the mutation
  envelope reports it as unverified.
- Each budget step restores the ledger before the check and saves it with
  `if: always()`, and the gate writes the runs it validated even when it
  fails, so a failed or rate-limited check does not lose its progress.
- The nightly `cflite_batch.yml` rotation and the `fuzz.yml` matrix hard halt
  at their caps. The trailing window drops runs older than 30 days, so a halted
  lane resumes once its usage is back under the cap.
- Changing an envelope or cap means editing the script constants and
  reopening the locked decision above.

The `native` cap sizes the nightly matrix as observed (33 targets at about
45 runner-minutes each, about 24,400 runner-min over 30 days) with about 7%
headroom. Adding matrix targets needs a matching cap change.

## Workflow inventory

Current inventory.

| Workflow                                     | Owner  | Trigger                                  | Per-run wall-time             |
|----------------------------------------------|--------|------------------------------------------|-------------------------------|
| `.github/workflows/cflite_pr.yml`            | core   | PR (changed-target sampling)             | 60-120s per selected target   |
| `.github/workflows/cflite_batch.yml`         | core   | nightly cron `17 2 * * *` UTC            | 1 target x 1,800s             |
| `.github/workflows/fuzz.yml`                 | core   | nightly cron `23 3 * * *` UTC + dispatch | matrix, 1,800s/target ASan    |
| `.github/workflows/mutants.yml`              | core   | nightly + PR diff                        | 45m PR or 4h nightly per crate|
| `.github/workflows/mutants-fuzz-cocoverage.yml` | core | nightly + dispatch                       | 5-hour matrix                 |
| `.github/workflows/proof-mutants.yml`        | formal | nightly + dispatch + PR controls         | 20m controls, 2-3h mutation   |

Notes:

- `cflite_pr.yml` defaults to changed-target sampling per `fuzz/target-map.toml`
  (1-6 targets per PR). Opt-in `fuzz: full` PR label promotes the run to a
  full-corpus sweep at 120s per target (release-cut PRs and trust-boundary
  edits). The workflow listens to the `labeled` activity type, so adding the
  label to an already-open PR triggers a fresh run rather than waiting for
  the next commit.
- `cflite_batch.yml` rotates one target per night across the full inventory.
- `fuzz.yml` complements rather than replaces ClusterFuzzLite by running every
  target every night with ASan.
- `mutants.yml` uses the release-owned posture described in
  `docs/operations/testing/mutants.md`.

## Target inventory

The standalone fuzz workspace defines 27 binaries. `fuzz/Cargo.toml` is the
binary inventory, `fuzz/target-map.toml` owns source and corpus routing, and
`fuzz/owners.toml` maps every target to its regression-test owner. The smoke
inventory tests require those names to match the scheduled matrix in
`.github/workflows/fuzz.yml`.

Every target ships at least three deterministic seed files under
`fuzz/corpus/<target>/`. Every file is hash-pinned in
`fuzz/corpus_metadata.toml`; `scripts/check-corpus-metadata.sh` rejects
missing, dangling, duplicated, or modified entries. The fuzz workspace's
checked-in `Cargo.lock` is authoritative for corpus smoke, and CI invokes
`cargo test --locked` so dependency resolution cannot drift during replay.

The eval-receipt, federation trust-establishment, and underwriting targets
expose shared in-process entries from `chio_fuzz::entries`. Their libFuzzer
binaries are thin adapters over the same functions replayed by
`fuzz/tests/smoke.rs`. Typed `arbitrary` targets retain their binary adapters;
the inventory and seed-floor tests still enforce corpus and ownership coverage
for them.

## ClusterFuzzLite bridge

### Selector transport

The ClusterFuzzLite actions do not forward workflow environment into the
nested builder container (observed on PR #1160 job `114428079323`, which
built the full inventory for a subset request and was cancelled at 75
minutes). Workflows therefore write the selected target names to
`.clusterfuzzlite/selected-targets` in the checkout before `build_fuzzers`;
the checkout is the container's `$SRC/chio`, and `.clusterfuzzlite/build.sh`
builds exactly the listed targets, rejecting an empty list, a non-file path or
an unknown name. Without the file it builds every target (`fuzz: full`).
`cflite_pr.yml` writes the changed-target selection and `cflite_batch.yml`
writes the night's rotation target.

`scripts/select-fuzz-targets.py` computes the PR selection. Trigger globs in
`fuzz/target-map.toml` select their targets. Fuzz build inputs select the
whole inventory: `.cargo/`, `.clusterfuzzlite/`, the root `Cargo.toml`
(members inherit workspace dependencies from it), `fuzz/Cargo.toml`,
`fuzz/Cargo.lock`, the target map and the selector. A member crate manifest
selects the whole inventory only when its package (at the head or the merge
base) is a path package in `fuzz/Cargo.lock`; the root `Cargo.lock` and
manifests of crates outside the fuzz dependency graph cannot change the fuzz
build, which resolves against its own lock.

When no target fires, the selector also classifies the diff. The PR passes
only on `no-fuzz-relevant-change`: every changed path is test, bench or
example code, belongs to a crate outside the fuzz dependency graph, or is a
non-Rust file owned by no crate outside `spec/schemas/`. Any other empty
selection is `unclassified`, names the fuzz-relevant paths without a mapped
target, and fails until `fuzz/target-map.toml` covers them.

The descriptions below state the intended selection behavior.

Two GitHub-Actions workflows pair libFuzzer's PR-time and nightly-cron
coverage into the bridge that carries Chio through the OSS-Fuzz acceptance
window and remains the documented permanent fallback after acceptance lands:

- `.github/workflows/cflite_pr.yml` -- changed-target sampling per
  `scripts/select-fuzz-targets.py` and `fuzz/target-map.toml`. Default per-target wall budget is 60s (1-6 targets
  per PR after the glob match). Opt-in `fuzz: full` PR label promotes the
  run to a full-corpus sweep across all 27 targets at 120s each
  (release-cut PRs and trust-boundary edits).
- `.github/workflows/cflite_batch.yml` -- sampled nightly cron at
  `17 2 * * *` UTC. Rotates one target per night across the 27-target
  inventory, 30 minutes per run. The `cflite_cron`
  workflow that the source-doc earlier described is intentionally absent;
  the weekly-soak Tier-A plan was dropped along with Tier A, and OSS-Fuzz
  is the post-acceptance soak path.

Fuzz and mutation workflows invoke `scripts/check-fuzz-budget.sh` for their
envelope before any fuzz or mutation step so usage is visible in the run
logs (see GHA budget above).

The CFLite builder image lives under `.clusterfuzzlite/`:

- `.clusterfuzzlite/Dockerfile` -- `FROM gcr.io/oss-fuzz-base/base-builder-rust`
  with the rustls/openssl build deps plus `zip`. Mirrors the OSS-Fuzz
  scaffold under `fuzz/oss-fuzz/` so the in-tree CFLite image and the
  OSS-Fuzz image stay behaviourally identical.
- `.clusterfuzzlite/build.sh` -- enumerates all 27 fuzz targets and
  runs `cargo +nightly fuzz build <target> --release --sanitizer
  "$SANITIZER"` per target. The OSS-Fuzz copy at `fuzz/oss-fuzz/build.sh`
  is the source-of-truth; any new fuzz target lands in both files in the
  same change set.
- `.clusterfuzzlite/project.yaml` -- declares `language: rust`, the primary
  contact, the address+undefined sanitizer pair, the `x86_64` architecture,
  and the `libfuzzer` engine. The `report_to_oss_fuzz` flag stays `false`
  until OSS-Fuzz acceptance lands. The corpus `storage-repo` is wired as
  a `FUZZ_CORPUS_PAT`-backed action input on the `run_fuzzers` step in
  `.github/workflows/cflite_pr.yml` and `.github/workflows/cflite_batch.yml`
  per ClusterFuzzLite's published schema (it is not a `project.yaml` field).

Storage backend: `backbay-labs/chio-fuzz-corpus` (sibling private repo). The
repo is created out-of-band before the first `cflite_batch.yml` run; until
it exists, ClusterFuzzLite falls back to per-run artifact storage and the
rotation still passes its crash-search criterion. Keeping corpus storage in
the GitHub control plane avoids new cloud-billing surfaces and keeps the
1,800 min/30d cap legible. Cross-repo writes require the repository secret
`FUZZ_CORPUS_PAT`; `GITHUB_TOKEN` cannot push to the sibling private repo.
Fork-origin PRs and batch rotations run without corpus storage when that
secret is unavailable.

## OSS-Fuzz application status

- Target submission window: during OSS-Fuzz onboarding.
- Status: pending.
- Infrastructure scaffolding lands under `fuzz/oss-fuzz/` in the OSS-Fuzz integration package
  (`project.yaml`, `Dockerfile`, `build.sh`).
- Acceptance lag: typically 2-6 weeks. ClusterFuzzLite carries coverage
  through the lag.
- Contacts: primary `security@backbay.io`, backup `fuzzing@backbay.io`.
- On acceptance: repoint the bug-tracker integration in
  `.clusterfuzzlite/project.yaml` (`report_to_oss_fuzz: true`); keep
  ClusterFuzzLite running as the documented fallback.
- Triage SLO commitment to OSS-Fuzz upstream: 24h acknowledgement, 7d
  fix-or-defer for `Critical`, 30d for `High`. Tracked in
  `docs/operations/testing/triage.md`.

## OSS-Fuzz integration

Chio is in the OSS-Fuzz application pipeline. Integration
files live under `fuzz/oss-fuzz/` and are mirrored into the upstream
`google/oss-fuzz` repo as a dedicated upstream PR:

- `fuzz/oss-fuzz/project.yaml` declares `language: rust`, the primary
  contact (`security@backbay.io`), backup contact (`fuzzing@backbay.io`),
  the `address` plus `undefined` sanitizer pair, the `x86_64` architecture,
  and the `libfuzzer` engine.
- `fuzz/oss-fuzz/Dockerfile` is based on
  `gcr.io/oss-fuzz-base/base-builder-rust`, installs the rustls/openssl
  build deps plus `zip` for seed-corpus packing, and clones the repo at
  `/src/chio`.
- `fuzz/oss-fuzz/build.sh` enumerates all 27 fuzz targets,
  invokes `cargo +nightly fuzz build <target> --release --sanitizer
  "$SANITIZER"` for each, copies the resulting binary into `$OUT/`,
  and packs `fuzz/corpus/<target>/` into
  `$OUT/<target>_seed_corpus.zip` when a corpus directory exists.

The upstream PR opens against
`https://github.com/google/oss-fuzz/tree/master/projects/chio` once
these in-tree files merge. The OSS-Fuzz README requires the same
three files at that path, so the in-tree copy under `fuzz/oss-fuzz/`
is the source-of-truth and the upstream PR lifts the directory
verbatim.

Acceptance lag is typically 2-6 weeks. ClusterFuzzLite (in
`.github/workflows/cflite_pr.yml` and `.github/workflows/cflite_batch.yml`)
plus the in-tree `.github/workflows/fuzz.yml` carry continuous coverage
through the OSS-Fuzz acceptance window and remain the documented
permanent fallback after acceptance lands.

## Local development workflow

Run a single target locally against the in-tree corpus:

```bash
cd fuzz
cargo +nightly fuzz run <target> -- -runs=10000 -max_total_time=60
```

Smoke-test only the corpus seeds (no fuzzing, fast feedback during target
authoring). The `cd fuzz` is required because `fuzz/Cargo.toml` defines
its own workspace; the root `Cargo.toml` does not include `fuzz`, so
running this from the repo root will not find the `smoke` test target:

```bash
cd fuzz
cargo test --locked --test smoke <target>_smoke
```

Replay every smoke-enabled corpus and validate the inventory joins:

```bash
cd fuzz
cargo test --locked
```

Reproduce a known crash from a minimized input:

```bash
cd fuzz
cargo +nightly fuzz run <target> path/to/crash-<sha>.bin
```

Build all target binaries without running them (CI parity check):

```bash
cd fuzz
cargo +nightly fuzz build --release
```

### macOS arm64 environmental note

`cargo +nightly fuzz run -- -runs=0` may hang in libFuzzer/ASan
initialization on macOS arm64. The hang is in the empty-run init path and
not a Chio bug. Workaround for local development: run with `-runs=N` for
N>0 (any positive value bypasses the affected init path). The authoritative
gate is CI on Linux x86_64; macOS is for fast local iteration only.

## Triage

Crash artifacts from CI:

- ClusterFuzzLite (`cflite_pr`, `cflite_batch`) writes crash artifacts
  into the workflow's GitHub Actions artifact store and (when OSS-Fuzz
  reporting is enabled post-acceptance) opens issues labelled `fuzz-crash`
  on `backbay-labs/chio`.
- The in-tree `fuzz.yml` matrix uploads the libFuzzer crash file plus the
  raw stderr as a workflow artifact named `fuzz-crash-<target>-<run-id>`.

Pull a crash artifact and reproduce locally:

```bash
# List recent fuzz workflow runs
gh run list --workflow fuzz.yml --limit 10

# Download all artifacts from a specific run
gh run download <run-id> --dir /tmp/fuzz-crash

# Reproduce against the failing target
cd fuzz
cargo +nightly fuzz run <target> /tmp/fuzz-crash/<artifact>/crash-<sha>.bin
```

Minimize a crash for issue attachment:

```bash
cd fuzz
cargo +nightly fuzz tmin <target> /tmp/fuzz-crash/<artifact>/crash-<sha>.bin
```

Crash-to-issue automation, dedupe-by-input-hash, severity bands, and
seed-promotion-to-regression-test land in the triage runbook
(`.github/workflows/fuzz_crash_triage.yml`, `scripts/promote_fuzz_seed.sh`,
`docs/operations/testing/triage.md`).

## Timing-leak detection (dudect)

The `dudect` Cargo feature gates a set of `dudect-bencher`
0.7-driven timing harnesses that statistically detect data-dependent
timing leaks in the trust-boundary primitives that sit on the verdict
hot path. The harnesses are off by default so `cargo test` stays fast
and deterministic; they are opt-in via a per-target `--features dudect`
build, and the standalone test binary's `main` is provided by
`dudect_bencher::ctbench_main!`.

Each harness defines two input classes (`Class::Left` and `Class::Right`)
that should produce the same verdict but might take a different amount of
time on a leaky implementation. The dudect runner times both classes
many times, then runs Welch's t-test on the runtime distributions; a
`max_t` value above the documented 4.5 threshold in two consecutive
runs is the failure criterion.

Inventory:

| Crate              | Harness                                                            | Target surface                                                                     |
|--------------------|--------------------------------------------------------------------|------------------------------------------------------------------------------------|
| `chio-credentials` | `crates/trust/chio-credentials/tests/dudect/jwt_verify.rs`               | `verify_chio_passport_jwt_vc_json` parse-and-fail path                             |
| `chio-kernel-core` | `crates/kernel/chio-kernel-core/tests/dudect/mac_eq.rs`                   | `chio_core_types::crypto::Signature` byte-equality compare (the MAC-eq surface)    |
| `chio-kernel-core` | `crates/kernel/chio-kernel-core/tests/dudect/scope_subset.rs`             | `NormalizedScope::is_subset_of` capability-algebra subset check                    |

Run locally. Use `--test <binary>` to select a specific dudect harness
target rather than a positional `TESTNAME` filter; the harnesses are
`harness = false` test binaries (each provides its own `main` via
`dudect_bencher::ctbench_main!`), and the positional argument is a
test-name filter that does not isolate a single binary, so a positional
form like `... mac_eq` can still execute multiple dudect binaries and
conflate runtime / output parsing.

```bash
cargo test -p chio-credentials --features dudect --release --test dudect_jwt_verify
cargo test -p chio-kernel-core --features dudect --release --test dudect_mac_eq
cargo test -p chio-kernel-core --features dudect --release --test dudect_scope_subset
```

The release-mode build is required: dudect's t-test is sensitive to the
optimization level, and unoptimized builds produce noise that overwhelms
the signal. Each harness collects ~100,000 input pairs per invocation,
and the runner re-invokes the closure many times per pair, so a single
local run of any one harness takes a few minutes.

Pass criterion:

- `max_t < 4.5` in two consecutive runs of the same harness on the same
  target surface. A single `max_t > 4.5` is treated as advisory; a
  reproduced failure is a regression and blocks the change set.
- Below the 4.5 threshold the t-test cannot distinguish the two input
  classes' runtime distributions at a level that survives multiple
  testing correction across the ~100 t-tests dudect runs internally.

CI lane: `.github/workflows/dudect.yml` wires these three
harnesses into nightly + PR-time runs and applies the
two-consecutive-runs `t < 4.5` pass rule.

## Cross-references

- Workflows: [`.github/workflows/cflite_pr.yml`](../../../.github/workflows/cflite_pr.yml),
  [`.github/workflows/cflite_batch.yml`](../../../.github/workflows/cflite_batch.yml),
  [`.github/workflows/fuzz.yml`](../../../.github/workflows/fuzz.yml),
  [`.github/workflows/mutants.yml`](../../../.github/workflows/mutants.yml)
- Budget enforcement: [`scripts/check-fuzz-budget.sh`](../../../scripts/check-fuzz-budget.sh)
- Target-to-source mapping: [`fuzz/target-map.toml`](../../../fuzz/target-map.toml)
