# A4b: give the two unowned signed fixture sets an owner

Master plan: section 6 item A4 (follow-on by lead ruling) and wave 8. Size S. Owner WS7.

All paths were checked on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073`. Line numbers in `xtask/src/signed_fixtures.rs` are those of that commit and move when A1 and A4 land.

## 1. Goal

`xtask/src/signed_fixtures.rs` lists two signed fixture sets under `UNOWNED_SETS`, which means no generator regenerates them and `--require-complete` fails. Give each an owner so that wave 8 regenerates every signed fixture with one command and nothing is left to hand edits. With the list empty, remove the list and the `--require-complete` flag that only existed to report it.

## 2. Branch

`pq/a4b`, started from `main` after `pq/a4` has merged.

## 3. Files and crates

### The two sets on main

1. `tests/bindings/fixtures/dpop-authority-v1.json`. A real Ed25519 signature over a DPoP proof body, signed from a fixed seed. It already has a generator and a currency test that the step list does not know about, in `crates/kernel/chio-kernel/src/dpop/authority/tests.rs` (module `dpop::authority::tests`, declared at `crates/kernel/chio-kernel/src/dpop/authority.rs:232`):
   - `wire_vector_is_current` compares the committed file with `wire_vector_text()`.
   - `regenerate_wire_vector` (`#[ignore]`, line 533) rewrites the file.
   Other readers, which this card does not change: `crates/kernel/chio-kernel/src/admission_operation/dpop_claim/tests.rs:9`, `crates/platform/chio-control-plane/src/lib.rs:958`, `sdks/cpp/chio-cpp/tests/sdk_tests.cpp:529`, `sdks/typescript/chio-ts/test/dpop-authority.test.ts:20`.
2. `crates/core/chio-adversarial-suite/cases/**`. Seventeen case files carry a string member named `signature` whose value is a label of the form `ed25519:<case id>` (for example `"signature": "ed25519:replayed-nonce-001"`), and a few carry object members named `signature`, `signature_envelope` or `anchor_signature`. None is a signature over anything. The cases are bundled by `crates/core/chio-adversarial-suite/src/bundled.rs` and their content hashes are in `crates/core/chio-adversarial-suite/manifest.json`, which the existing step `adversarial suite manifest` regenerates.

### xtask

`xtask/src/signed_fixtures.rs` (edit):

- Add a step to `STEPS`, directly before the step named `adversarial suite manifest`:

```rust
Step {
    name: "DPoP authority wire vector",
    regenerate: cargo(&[
        "test",
        "-p",
        "chio-kernel",
        "--lib",
        "--",
        "--ignored",
        "--exact",
        "dpop::authority::tests::regenerate_wire_vector",
    ]),
    check: cargo(&[
        "test",
        "-p",
        "chio-kernel",
        "--lib",
        "dpop::authority::tests::wire_vector_is_current",
    ]),
    owns: &["tests/bindings/fixtures/dpop-authority-v1.json"],
},
```

- Add an entry to `CLOSED_SETS`:

```rust
ClosedEntry {
    pattern: "crates/core/chio-adversarial-suite/cases/**",
    kind: ClosedKind::FixedPattern {
        fail_closed_test: "chio-adversarial-suite --test signature_labels \
                           case_signature_members_hold_labels_not_signatures",
    },
    reason: "deny-asserted attack cases: each signature member is a label naming the case, \
             not bytes any key produced; the case hashes are pinned by manifest.json",
},
```

- Delete `UNOWNED_SETS`, `unowned_error`, the `require_complete` parameter of `run` and its first three lines, the `for pattern in UNOWNED_SETS` loop in `owners`, the mention of `UNOWNED_SETS` in the doc comment of `check_coverage`, and the test `require_complete_names_every_unowned_set`. `run` becomes `pub(crate) fn run(check: bool) -> Result<(), XtaskError>`.

`xtask/src/cli.rs` (edit): remove the `require_complete` field from `GenCommand::SignedFixtures` and from `Command::RegenSigned` (added by A4). Rename the test `gen_signed_fixtures_parses_check_and_require_complete` to `gen_signed_fixtures_parses_check` and drop the flag from it; drop the flag from A4's `regen_signed_parses_scratch_and_require_complete` and rename it `regen_signed_parses_scratch`.

`xtask/src/dispatch.rs` (edit): the two arms pass no `require_complete`.

`xtask/src/regen_signed.rs` (edit; file added by A4): remove `Options::require_complete` and the parameter of `regenerate_in`; the two child commands become `cargo xtask gen signed-fixtures` and `cargo xtask gen signed-fixtures --check`.

`xtask/README.md` (edit): remove `--require-complete` from the section A4 added.

### chio-adversarial-suite

`crates/core/chio-adversarial-suite/tests/signature_labels.rs` (new). It uses only what the crate already depends on (`serde_json`, `hex`) and the crate's public list of bundled cases (the list `tests/manifest_emit.rs` iterates in `manifest_entries_reference_real_bundled_cases`). For every bundled case it walks the JSON and collects every string value that sits at or under a member whose name ends in `signature` or `sig` (the rule of `is_signature_name` in `xtask/src/signed_fixtures.rs`).

No file under `cases/` and no `manifest.json` changes.

### chio-kernel

No change. The step uses the two existing tests.

## 4. Plan corrections that apply

- Lead ruling on A4: this follow-on card exists, owned by WS7, after A4. No scheduled `regen-signed` job is added.
- House rule, no shims: once nothing is unowned, the unowned list and its flag are deleted, not left empty.
- The adversarial case labels contain the string `ed25519`. Renaming them is cutover work: it changes case bytes and therefore `manifest.json`, and belongs to the wave that owns `chio-adversarial-suite`. Until then A5's classical-crypto gate does not see them, because it skips `.json` files.
- In the cutover the DPoP proof body and signature change form (`agent_key_id`, ML-DSA-87). The step added here keeps working unchanged because it calls the tests by name; the wave that changes DPoP updates `wire_vector_text()`.

## 5. Dependencies and overlaps

- Blocked by A4 (`xtask/src/regen_signed.rs`, the `RegenSigned` variant).
- **Files A1 also touches: `xtask/src/signed_fixtures.rs`.** A1 deletes the step `attestation v318 migration fixture` and the `CLOSED_SETS` entry for `crates/core/chio-core/tests/fixtures/pq/**`. This card inserts one step just before `adversarial suite manifest`, which sits directly above the v318 step, so the two edits touch adjacent lines and may conflict textually. The resolution is mechanical: keep the new step, drop the v318 step. This card touches no `deny.toml`, no workflow and no contract-check script.
- WS5 item 2 adds a step to `STEPS` and WS5 item 5 changes generators in wave 8. Neither touches the lines this card changes.
- A5 does not overlap.
- The `ed25519` strings in the adversarial case labels are owned by WS7 in wave 7 (tests and fixtures). That wave renames the labels and regenerates `manifest.json`; this card leaves them alone.
- Any script or document that passes `--require-complete` must lose it in this card. On main `git grep` finds the flag only in `xtask/` (the hits in `scripts/check-security-adversarial-evidence.py` are a different program's own `require_complete` option).

## 6. Must not change

- Any file under `crates/core/chio-adversarial-suite/cases/`, `crates/core/chio-adversarial-suite/manifest.json`, `tests/bindings/fixtures/dpop-authority-v1.json`.
- `crates/kernel/chio-kernel/src/dpop/authority/tests.rs` and the other readers of the DPoP fixture.
- Every other entry of `STEPS`, `CLOSED_SETS` and `EMBEDDED_PLACEHOLDERS`, and the order of steps (bindings first, `bindings vector manifest` last).
- `ClosedKind` and the meaning of `--check`.

## 7. Tests

Add, in `crates/core/chio-adversarial-suite/tests/signature_labels.rs`:

- `case_signature_members_hold_labels_not_signatures`: every collected string fails `hex::decode` or decodes to a length other than 64 bytes, does not start with `sig1.` or `rsig1.`, and is shorter than 86 characters (the shortest base64url encoding of 64 bytes), so no Ed25519 or suite signature can hide in a case.
- `string_signature_members_name_their_case`: every string value of a member named exactly `signature` equals `ed25519:` followed by the case `id`.
- `at_least_one_case_has_a_signature_member`: the walk finds 17 string members named `signature`, so the two tests above cannot pass vacuously.

Existing tests in `xtask/src/signed_fixtures.rs` that now cover the change without edits: `step_names_are_unique`, `step_owned_patterns_are_disjoint`, `closed_entries_carry_their_kind_evidence`, `coverage_rejects_orphaned_and_double_owned_files`, `closed_and_placeholder_registries_are_complete`, `committed_signed_fixtures_each_have_one_owner`, `freeze_vectors_runs_last`.

Delete: `require_complete_names_every_unowned_set` in `xtask/src/signed_fixtures.rs`. It tested the list this card removes and guards no behaviour that remains; it is not a regression test for a defect, so no `#2054` citation applies.

## 8. Acceptance evidence

On the build machine, from the repo root:

```
cargo fmt --all -- --check
cargo clippy -p xtask -p chio-adversarial-suite --all-targets -- -D warnings
cargo test -p xtask signed_fixtures
cargo test -p xtask regen_signed
cargo test -p xtask cli::
cargo test -p chio-adversarial-suite --test signature_labels
cargo test -p chio-adversarial-suite --test manifest_emit
cargo test -p chio-kernel --lib dpop::authority::tests::wire_vector_is_current
```
Expected: all exit 0; the kernel command reports `1 passed`.

```
cargo xtask gen signed-fixtures --check
cargo xtask regen-signed --check
git status --porcelain
```
Expected: both exit 0 and `git status` prints nothing.

```
cargo xtask gen signed-fixtures --require-complete; echo "exit=$?"
git grep -nE 'UNOWNED_SETS|require[-_]complete|unowned_error' -- xtask
git diff --name-only origin/main...HEAD
```
Expected: a clap error for an unknown argument and a non-zero exit; the `git grep` prints nothing; the diff lists exactly `crates/core/chio-adversarial-suite/tests/signature_labels.rs`, `xtask/README.md`, `xtask/src/cli.rs`, `xtask/src/dispatch.rs`, `xtask/src/regen_signed.rs`, `xtask/src/signed_fixtures.rs`.

## 9. Unverified

- Nothing was built or run.
- That `cargo test -p chio-kernel --lib` needs no feature flag to compile the `dpop::authority::tests` module, and that the full test path is `dpop::authority::tests::regenerate_wire_vector`. The module declarations were read (`lib.rs:79`, `dpop.rs:52`, `dpop/authority.rs:232`); whether line 232 sits under a `cfg` other than `test` was not.
- The count of 17 string `signature` members comes from a `git grep` over `cases/`; the object-valued members (`signature`, `signature_envelope`, `anchor_signature`, about four files) were listed but their contents were not read. If one of them holds a real signature, the closed-set classification is wrong for that file and it needs a generator instead.
- The name and shape of the public API that lists bundled cases in `chio-adversarial-suite` (`src/bundled.rs` was seen to hold `path` and `contents` pairs; the accessor name was not read).
- Whether the workspace lint settings allow `unwrap` in integration tests of `chio-adversarial-suite`; the kernel tests use it, so it is allowed somewhere. Return `Result` from the tests if clippy objects.
- Whether any script outside `xtask/` invokes `gen signed-fixtures --require-complete`. Searched: `.github/workflows`, `scripts`, `Makefile`, `xtask/README.md`; no hit.
