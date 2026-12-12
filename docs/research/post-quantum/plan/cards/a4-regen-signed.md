# A4: `cargo xtask regen-signed --check|--write`

Master plan: section 6 item A4 and wave 8, section 10 (`cargo xtask regen-signed --check` passes). Size M. Owner WS7.

All paths were checked on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073`.

## 1. Goal

One command that regenerates every signed fixture in a scratch copy of the tree and compares the result with the working tree. `--check` fails with the list of files that would change and leaves the working tree untouched. `--write` copies the regenerated files back only after the whole regeneration has converged and checked in the scratch copy. The wave-8 worker runs `--write` once; everyone else runs `--check`.

## 2. Branch

`pq/a4`, started from `main`.

## 3. Files and crates

### What main already has

`cargo xtask gen signed-fixtures [--check] [--require-complete]` exists (`xtask/src/signed_fixtures.rs`, 1,617 lines; `xtask/src/cli.rs:179-187`; `xtask/src/dispatch.rs:49-52`). It holds:

- `STEPS`: 42 generators in run order, each with a `regenerate` and a `check` invocation and the patterns it owns. Bindings vectors first, `freeze-vectors` last. The list covers the bindings vectors, the proof-room fixtures (`chio proof fixture regenerate`), replay fixtures, recovery vectors, FROST fixtures, web3 and anchor reference artifacts and the signed-artifact examples.
- `CLOSED_SETS` (signed-looking files no generator owns, each with a reason), `EMBEDDED_PLACEHOLDERS`, and `UNOWNED_SETS` (two sets with no generator: `tests/bindings/fixtures/dpop-authority-v1.json` and `crates/core/chio-adversarial-suite/cases/**`).
- `run(check, require_complete)`: without `--check` it regenerates in place, repeating passes until `git status` plus file bytes stop changing (at most four passes). With `--check` it proves every committed signed JSON file has exactly one owner, then runs each generator's own check mode.

No workflow under `.github/workflows/` runs it.

What it lacks, and this card adds: regeneration never happens away from the working tree, so a failed step in wave 8 leaves a half-regenerated tree; and `--check` trusts 42 separate check modes instead of comparing against one fresh regeneration, so it cannot see a file a generator would newly create or delete.

### xtask

`xtask/src/regen_signed.rs` (new):

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode { Check, Write }

#[derive(Clone, Debug)]
pub(crate) struct Options {
    pub(crate) mode: Mode,
    pub(crate) require_complete: bool,
    /// Scratch directory. `None` selects `default_scratch(root)`.
    pub(crate) scratch: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ChangeKind { Added, Modified, Deleted }

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Change { pub(crate) path: String, pub(crate) kind: ChangeKind }

pub(crate) fn run(options: Options) -> Result<(), XtaskError>;

/// `<temp_dir>/chio-regen-signed-<first 16 hex of SHA-256(canonical root path)>`.
/// Stable per checkout so cargo reuses its build of the scratch tree.
fn default_scratch(root: &Path) -> PathBuf;

/// `git ls-files -z --cached --others --exclude-standard` in `root`, minus
/// paths that do not exist on disk. Sorted.
fn source_files(root: &Path) -> Result<Vec<String>, XtaskError>;

/// SHA-256 over `path NUL kind NUL length NUL bytes` for every file, where
/// kind is `f`, `x` (executable) or `l` (symlink, bytes are the link target).
fn tree_digest(root: &Path, files: &[String]) -> Result<String, XtaskError>;

/// Makes `scratch` hold exactly `files` with the bytes, executable bit and
/// symlink targets of `root`. Writes a file only when it differs, deletes
/// every other path except `.git`, and never follows a symlink out of
/// `scratch`. Then `git init` if needed, `git add -A`, and one commit so
/// that `git status` in `scratch` is empty.
fn sync_scratch(root: &Path, scratch: &Path, files: &[String]) -> Result<(), XtaskError>;

/// Runs, with `scratch` as the current directory:
///   cargo xtask gen signed-fixtures [--require-complete]
///   cargo xtask gen signed-fixtures --check [--require-complete]
fn regenerate_in(scratch: &Path, require_complete: bool) -> Result<(), XtaskError>;

/// Parses `git status --porcelain=v1 -z --untracked-files=all` in `scratch`.
fn changes(scratch: &Path) -> Result<Vec<Change>, XtaskError>;

/// Copies Added and Modified files from `scratch` to `root` and removes
/// Deleted ones.
fn apply(root: &Path, scratch: &Path, changes: &[Change]) -> Result<(), XtaskError>;
```

Behaviour of `run`:

1. `root = workspace_root()?`. Resolve the scratch path. Refuse (`XtaskError::Usage`) a scratch path that is inside `root`, that contains `root`, or that exists, is not empty and has no `.chio-regen-signed` marker file. Create the marker on first use. The marker is listed in the scratch `.git/info/exclude`.
2. `files = source_files(root)`, `before = tree_digest(root, files)`, `sync_scratch`.
3. `regenerate_in(scratch, require_complete)`. The scratch tree has its own `Cargo.toml`, `.cargo/config.toml` and `xtask/`, so `workspace_root()` in the child resolves to the scratch tree (`xtask/src/support.rs:73-110` walks up from the current directory and stops at the first directory with a workspace manifest). The child cargo is `std::env::var_os("CARGO")` or `cargo`, as in `signed_fixtures::invoke`. The parent passes its environment through unchanged.
4. `changes(scratch)`. In `Check` mode drop every change under `signed_fixtures::SOURCE_BOUND_FIXTURE_DIRS` (their bytes bind the SQLite file identity of the run and never match; the in-scratch `--check` pass in step 3 has already verified them against their sources).
5. `Check`: print one line per change (`A`, `M` or `D`, a space, the path, then the owner label from `signed_fixtures::owners(path)` or `unowned`), then `regen-signed: <n> file(s) would change`. Return `XtaskError::Drift` when `n > 0`.
6. `Write`: recompute `tree_digest(root, source_files(root))`. If it differs from `before`, return `XtaskError::Drift("working tree changed during regeneration; nothing written")`. Otherwise `apply`, including source-bound files, and print `regen-signed: wrote <n> file(s)`.
7. The scratch tree is kept after every run so the next run reuses the cargo build. Git commits in the scratch tree use `-c user.name=regen-signed -c user.email=regen-signed@invalid -c commit.gpgsign=false` and never read the user's identity.

The signer: on main every generator signs with Ed25519 from a fixed seed (for example `Keypair::from_seed` in `xtask/src/broker_receipt_vectors.rs:32`, `cage_vectors.rs:51,90`, `recovery_authority_vectors.rs:118-119`, `vector_seeds.rs:156`, and fifteen uses in `crates/sdk/chio-binding-helpers/tests/vector_fixtures.rs`), which is deterministic. That is the KAT signer of this card. In the cutover (wave 1, WS1) the same generators switch to the `kat` signer of master plan section 3 (external pure `ML-DSA.Sign`, empty context, `rnd` of 32 zero bytes). `regen-signed --check` is the proof that they did: a generator that signs with the hedged production signer produces different bytes on every run and cannot pass. This card adds no signer selection flag or environment variable.

`xtask/src/signed_fixtures.rs` (edit, two lines): make `SOURCE_BOUND_FIXTURE_DIRS` and `fn owners` `pub(crate)`. Nothing else in this file changes.

`xtask/src/cli.rs` (edit): add a top-level variant beside the flat aliases.

```rust
/// Regenerate every signed fixture in a scratch copy and compare or apply.
#[command(name = "regen-signed", group(clap::ArgGroup::new("mode").required(true).args(["check", "write"])))]
RegenSigned {
    /// Fail when regeneration would change, add or delete a file.
    #[arg(long)]
    check: bool,
    /// Copy the regenerated files into the working tree.
    #[arg(long)]
    write: bool,
    /// Fail when a signed fixture set has no owning generator.
    #[arg(long = "require-complete")]
    require_complete: bool,
    /// Scratch directory (default: a stable directory under the system temp dir).
    #[arg(long)]
    scratch: Option<PathBuf>,
},
```

`xtask/src/dispatch.rs` (edit): `cli::Command::RegenSigned { check: _, write, require_complete, scratch } => regen_signed::run(regen_signed::Options { mode: if write { Mode::Write } else { Mode::Check }, require_complete, scratch })`, and `use crate::regen_signed;`.

`xtask/src/main.rs` (edit): `mod regen_signed;` between `mod recovery_authority_vectors;` and `mod rust_packages;`.

`xtask/README.md` (edit): a short section with the two commands, what the scratch tree is, where it lives, and that `gen signed-fixtures` remains the in-place engine that `regen-signed` drives.

`xtask/Cargo.toml`: no change. `sha2`, `clap` and `libc` are already dependencies; no temp-dir crate is added (tests make their own scratch directories as `xtask/tests/workspace_root.rs` does).

`gen signed-fixtures` stays. It is the engine the scratch run calls and it is not a second public spelling of the same thing: it writes in place and `regen-signed` never does.

## 4. Plan corrections that apply

- Master plan section 6 describes A4 as a new command. Most of it exists on main as `gen signed-fixtures`; this card adds the scratch-tree run, the diff and the atomic write on top of it.
- Master plan section 12, row `ws7-verification-rollout.md`: phases and waves are those of section 6. `regen-signed --write` is run once, in wave 8, by the one worker who also regenerates baselines, manifests and hashes.
- `ASSUMPTIONS.md` finding of 2026-12-11: the deleted `pq-kat` feature signed with `Sign_internal`. Nothing in this card uses `pq-kat` or its vectors.
- Master plan wave 8 counts 7,312 proof-room fixture files. They are owned by the `proof-room fixtures` step and need no separate handling here.

## 5. Dependencies and overlaps

- No dependency on another card or on an experiment.
- **Files A1 also touches: `xtask/src/signed_fixtures.rs`.** A1 deletes the `pq` and `pq-kat` features, and `CLOSED_SETS` has an entry for `crates/core/chio-core/tests/fixtures/pq/**` (`signed_fixtures.rs:1025`) that goes with them, along with any step whose test A1 removes. This card changes two visibility keywords elsewhere in that file, so the two edits do not collide textually. A1 does not touch `xtask/src/cli.rs`, `dispatch.rs`, `main.rs` or `xtask/README.md` as far as the master plan says. This card touches no workflow, no `deny.toml` and no contract-check script.
- WS5 item 2 adds a step to `STEPS` (ACVP and Wycheproof import) and WS5 item 5 changes generators in wave 8. Both edit `STEPS`, not the lines this card changes.
- A5 does not overlap: it adds files under `scripts/`, `ci-gates/`, `spec/security/` and one workflow.
- Before wave 8, `UNOWNED_SETS` must be empty so that `regen-signed --write --require-complete` can run. The two sets need generators (a DPoP authority fixture and the adversarial-suite cases). That is not in this card; see the question in section 9.

## 6. Must not change

- `STEPS`, `CLOSED_SETS`, `EMBEDDED_PLACEHOLDERS`, `UNOWNED_SETS`, and the behaviour of `cargo xtask gen signed-fixtures` and `cargo xtask freeze-vectors`.
- Any fixture, vector, golden or manifest file. This card's diff contains no file outside `xtask/`.
- Any signer or key seed.
- The working tree during `--check`, and during `--write` until step 6 succeeds.
- No linked git worktree is created (the scratch tree is a plain directory with its own repository), and nothing is written under the checkout other than the files `apply` copies.

## 7. Tests

Add, in `xtask/src/regen_signed.rs` under `#[cfg(test)] mod tests` (each returns `Result<(), Box<dyn std::error::Error>>`; the workspace denies `unwrap` and `expect`; each builds a small git repository in a fresh directory under `std::env::temp_dir()` and removes it on drop):

- `source_files_lists_tracked_and_untracked_but_not_ignored`
- `source_files_omits_paths_deleted_from_disk`
- `sync_copies_bytes_executable_bit_and_symlinks`
- `sync_leaves_identical_files_untouched` (modification time unchanged on a second sync)
- `sync_removes_paths_absent_from_source`
- `sync_leaves_scratch_git_status_empty`
- `scratch_inside_or_around_the_workspace_is_refused`
- `non_empty_scratch_without_marker_is_refused`
- `default_scratch_is_stable_and_differs_per_root`
- `tree_digest_changes_with_bytes_mode_and_link_target`
- `changes_reports_added_modified_and_deleted`
- `check_mode_ignores_source_bound_directories`
- `apply_writes_and_deletes_exactly_the_changes`
- `write_refuses_when_the_working_tree_moved` (digest mismatch path, tested through a helper that takes `before` and the root)

Add, in `xtask/src/cli.rs` tests:

- `regen_signed_requires_exactly_one_of_check_and_write`
- `regen_signed_parses_scratch_and_require_complete`

Delete: none.

## 8. Acceptance evidence

On the build machine, from the repo root, with `uv` on the path (the signing-wrapper step needs it):

```
cargo fmt --all -- --check
cargo clippy -p xtask --all-targets -- -D warnings
cargo test -p xtask regen_signed
cargo test -p xtask cli::
cargo test -p xtask signed_fixtures
```
Expected: all exit 0.

```
cargo xtask regen-signed --check; echo "exit=$?"
git status --porcelain
```
Expected: last output line before the exit code is `regen-signed: 0 file(s) would change`, `exit=0`, and `git status --porcelain` prints nothing. If main's fixtures do not regenerate cleanly today, the command lists them and exits non-zero; that is a finding to report on the tracking issue, not something to fix in this branch.

```
cargo xtask regen-signed --write; echo "exit=$?"
git status --porcelain -- . ':!fixtures/proof-room/public-stages/recursive-runtime-swarm'
```
Expected: `exit=0` and no output from `git status`. Then `git checkout -- fixtures/proof-room/public-stages/recursive-runtime-swarm` to drop the source-bound rewrites.

```
cargo xtask regen-signed; echo "exit=$?"
cargo xtask regen-signed --check --write; echo "exit=$?"
```
Expected: both print a clap usage error and a non-zero exit.

```
git diff --name-only origin/main...HEAD
```
Expected, exactly: `xtask/README.md`, `xtask/src/cli.rs`, `xtask/src/dispatch.rs`, `xtask/src/main.rs`, `xtask/src/regen_signed.rs`, `xtask/src/signed_fixtures.rs`.

## 9. Unverified

- Nothing was built or run. Whether `cargo xtask gen signed-fixtures` and its `--check` pass on main today is not known, so the expected `0 file(s) would change` is an expectation.
- Whether every one of the 42 steps runs correctly from a directory that is not the original checkout: a generator that embeds an absolute path, reads a file ignored by git (a prebuilt wasm guard, a cached download) or shells out to a tool that needs network would behave differently in the scratch tree. `source_files` deliberately excludes ignored files.
- The size of the scratch copy and of the second cargo build it causes. A shared build root keys workspace crates by path, so the first run builds everything the generators need a second time. Check free space on the build machine before the first run; a disk-guard refusal is not to be worked around.
- Whether `validate_workspace` in `xtask/src/support.rs` accepts a tree that has a `.git` directory but no remote.
- Whether any tracked file relies on a git attribute or filter that a plain byte copy loses (`.gitattributes` on main sets a merge driver for `Cargo.lock` and marks audit PDFs binary; no LFS filter was seen in its first lines, the whole file was not read).
- That `clap` 4 `ArgGroup` with `required(true)` and two boolean flags gives the usage errors stated; standard behaviour, not compiled here.
- That A1 edits `xtask/src/signed_fixtures.rs` is an inference from the `CLOSED_SETS` entry for the `pq` fixture directory, not something the master plan states.
- Question for a ruling: the two `UNOWNED_SETS` need generators before wave 8. Proposed as a separate small card owned by WS7 (`a4b-unowned-fixture-sets`), after A4.
- Question for a ruling: no workflow runs any signed-fixture check today. A scheduled `regen-signed --check` job is possible but costs a full fixture regeneration per run; this card does not add one.

## 10. Corrections after implementation (steward, 2026-12-11)

- Section 8: on the build machine every `regen-signed` command passes `--scratch /srv/build/cargo/pq-regen-scratch`. The default scratch is under the system temp directory and holds a full tree copy plus its own cargo build, which breaks the workspace disk rule that build output goes to the shared build root.
- Write-back validates every change before the first write but is not atomic across files. `xtask/README.md` says so and gives the recovery.
