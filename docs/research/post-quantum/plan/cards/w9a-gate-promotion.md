# W9a: promote the post-quantum gates from report mode to enforce mode

Master plan: section 8 ("Gates, WS7 only"), section 6 wave 9, section 7 (boundary register), section 2a D1 to D3. Finishes what `a5-gates-report-only.md` deferred (its sections 3.3 and 3.9: "both moves happen in wave 9"). Merges before `w9-cutover-teardown.md`. Size M. Owner WS7.

Sources read for this card:

- The gate scripts, allowlists, register and bans file on the branch `origin/pq/a5` (PR #2063, not merged; the allowlists there are still under review, so this card cites the branch and the formats, not row counts).
- `deny.toml`, `.github/workflows/ci.yml`, `scripts/structural-gates.sh`, `scripts/check-security-ci-contract.py`, `scripts/check-cargo-deny-duplicate-baseline.py` and `.github/CODEOWNERS` on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073`.
- `a0-results.md` row 36 for cargo-deny 0.19.4 behaviour, plus the later result recorded on `pq/a5`: an unversioned `[[bans.deny]]` entry matches every version including prereleases, and `version = ">=3.0.0-rc.0"` does not match `3.0.1-rc.0`.

Line numbers below are main's and will have moved on the cutover branch. Find each place by the quoted text.

## 1. Goal

After this card the end-state gates block instead of report. The thirteen crate bans live in `deny.toml` and are enforced by the required `cargo-deny` job. The six script gates run in `ci.yml` with `--mode enforce`. No allowlist row and no ban wrapper carries the tag `cutover`: every classical reference that remains in the tree is tied by name to a row of the boundary register, and a new one fails CI.

## 2. Branch

`pq/w9a-gates`, from `project/pq-cutover`, after waves 1 to 8 and the `project/pq-contracts` merge are on the cutover branch, and after the final merge of main into `project/pq-cutover`. No merge of main into the cutover branch happens after this card starts. It merges into `project/pq-cutover` before `pq/w9-teardown` starts.

`ci.yml` does not run on the cutover branch (it runs only for main), so nothing here is checked by CI until the cutover pull request to main. The evidence in section 8 is run by hand on the build machine. From this card's merge until the teardown, `pq-gates.yml` runs the same gates in enforce mode on every push and pull request on the cutover branch (3.7).

## 3. Files and crates

No crate source, no `Cargo.toml` and no `Cargo.lock` is touched.

Complete file list:

| File | Change |
|---|---|
| `deny.toml` | Edit: add the ban block (3.3), remove skips (3.4) |
| `ci-gates/pq-bans.toml` | Delete |
| `scripts/check-pq-bans.py` | Edit: read `deny.toml` (3.5) |
| `scripts/tests/check-pq-bans.test.py` | Edit |
| `scripts/pq_gate_common.py` | Edit: enforce fails on stale rows; `GATE_FILES` (3.6) |
| `scripts/tests/check-classical-crypto.test.py` | Edit: one test for the stale rule |
| `scripts/classical-crypto-allowlist.tsv` | Regenerated and retagged (3.2) |
| `scripts/crypto-features-allowlist.tsv` | Regenerated; header only |
| `scripts/sdk-crypto-deps-allowlist.tsv` | Regenerated and retagged |
| `scripts/signed-artifact-vectors-allowlist.tsv` | Regenerated; header only |
| `scripts/tls-constructors-allowlist.tsv` | Regenerated; no `cutover` profile |
| `scripts/cargo-deny-duplicate-baseline.txt` | Refreshed from the branch `Cargo.lock` (3.4) |
| `.github/workflows/ci.yml` | Edit: gate lines and one `cargo-deny` step (3.7) |
| `.github/workflows/pq-gates.yml` | Edit: report mode becomes enforce mode (3.7). Kept; the teardown deletes it |
| `scripts/check-security-ci-contract.py` | Edit: pin the new step and gate lines (3.7) |
| `scripts/tests/check-security-ci-contract.test.py` | Edit: tests for those pins |
| `.github/CODEOWNERS` | Edit: remove the `ci-gates/pq-bans.toml` line |

### 3.1 Preconditions (checked, not changed)

On `project/pq-cutover` before any edit:

```
python3 -I scripts/check-classical-crypto.py --mode report | tail -1
python3 -c "import json; d=json.load(open('spec/security/chio-classical-boundary-register.v1.json')); print(len(d['rows']), d['rows'][-1]['tag'])"
git grep -n 'REGISTER_ROWS = ' -- scripts/pq_gate_common.py
```

Expected: a summary line (exit 0); `20 aws-sdk-link`; `REGISTER_ROWS = 20`. Row 20 is added by card a7g, together with the constant and the self-test that counts rows. If the register still has 19 rows, stop: this card does not add a register row.

### 3.2 Allowlists

Formats, as on `origin/pq/a5`:

| File | Columns | Tag vocabulary |
|---|---|---|
| `classical-crypto-allowlist.tsv` | `path class count tag` | `cutover`, or a register tag whose `classes` include the row's class |
| `crypto-features-allowlist.tsv` | `path kind name count` | none; every row is cutover work |
| `sdk-crypto-deps-allowlist.tsv` | `path ecosystem package class tag` | `cutover`, `suite`, or a register tag |
| `signed-artifact-vectors-allowlist.tsv` | `level schema_id` | none; every row is cutover work |
| `tls-constructors-allowlist.tsv` | `path kind count profile` | `chio`, `external`, `test`, `cutover` |

Step 1. Regenerate each file from the tree. `--print` writes the observed keys and counts, keeps the tag of a key that is already committed, and seeds a new key from the script's rules:

```
for g in classical-crypto crypto-features sdk-crypto-deps signed-artifact-vectors tls-constructors; do
  python3 -I "scripts/check-${g}.py" --mode report --print > "/tmp/${g}.tsv" && cp "/tmp/${g}.tsv" "scripts/${g}-allowlist.tsv"
done
```

Step 2. Clear every `cutover` row. A remaining `cutover` row is one of two things:

- A classical reference the cutover should have removed. That is unfinished work of the wave that owns the file. Stop and report the rows to chio-lead. This card deletes no code and no row to make a gate pass.
- A boundary use that was seeded `cutover` because the seed rules are narrow. Retag it by hand to the register tag it belongs to. The gate rejects a tag whose `classes` do not include the row's class. List every retagged row in the pull request description; the second reviewer for allowlists (chio-lead, by the lead ruling on A5) approves each one.

End state per file:

- `classical-crypto-allowlist.tsv`: every row has a register tag. No row sits under a path the plan says is free of classical crypto (`crates/core/`, `crates/kernel/`, `crates/platform/chio-tls/`).
- `crypto-features-allowlist.tsv` and `signed-artifact-vectors-allowlist.tsv`: the header line and nothing else.
- `sdk-crypto-deps-allowlist.tsv`: no row with class `denied`; no tag `cutover`; each `review` row is `suite` or a register tag.
- `tls-constructors-allowlist.tsv`: no profile `cutover`. `external` rows are the `sqlx-tls` rows (D1, register row 17) and links to parties in register rows 12 to 15 and 20. No `external` row is a cross-operator relay or federation HTTP link: by the named cutover item in master plan section 6 those are on the Chio profile since wave 4, and wave 9 does not close while one is still External. If one is, stop and report it.

Tag strings come from `spec/security/chio-classical-boundary-register.v1.json` only. Do not type one from this card or from memory.

### 3.3 Bans move into `deny.toml`

Add one block to `deny.toml` after the existing `chrono` entry (`name = "chrono"`, `version = "<0.4.31"`), between two marker comments:

```toml
# pq-bans: begin. Master plan section 8. scripts/check-pq-bans.py reads this
# block. No `version` key: an unversioned ban is the form that matches every
# version, prereleases included (a0-results row 36). One wrapper per line,
# each tagged with a row of spec/security/chio-classical-boundary-register.v1.json,
# plus ` dev-only` when the edge is a dev-dependency.

[[bans.deny]]
name = "ed25519-dalek"
reason = "Chio signatures are ML-DSA-87. iroh holds an Ed25519 endpoint key as an addressing label."
wrappers = [
    "iroh",       # iroh-endpoint-ed25519
    "iroh-base",  # iroh-endpoint-ed25519
]

[[bans.deny]]
name = "ring"
reason = "Chio TLS and JOSE use the aws-lc-rs provider."

# ... the other eleven entries ...

# pq-bans: end
```

Rules:

- The thirteen names are the ones in `ci-gates/pq-bans.toml`: `ed25519-dalek`, `p256`, `p384`, `frost-ed25519`, `frost-core`, `frost-rerandomized`, `ring`, `openssl`, `bls12_381_plus`, `x25519-dalek`, `bls12_381`, `hpke`, `ml-kem`. One entry each. Keep each `reason` string from that file, except that the two `ed25519-dalek` entries and the two `p256` entries become one each.
- No entry has a `version` key. The two version-split pairs existed only because `deny.toml` skipped those crates; the skips go in 3.4. Never write `version = "*"` and never a range: `>=3.0.0-rc.0` does not match `3.0.1-rc.0`.
- Wrappers are found, not copied. Write every entry with no `wrappers` key, run the first command of section 8, and read the `banned` errors. Each error names a direct parent on an activated edge. A parent becomes a wrapper only if a register row covers it; the tag goes in the line comment. A parent with no register row is unfinished cutover work: stop and report it.
- `ring` has no wrappers. It was allowed under the iroh family until wave 4 and nowhere after (lead ruling). If `aws-sigv4`, `hickory-proto` or anything else still brings it, stop and report; do not add a wrapper under `aws-sdk-link` or any other tag.
- `openssl`, the three `frost-*` crates, `bls12_381_plus`, `x25519-dalek`, `bls12_381`, `hpke` and `ml-kem` are expected to have no wrappers.
- `ed25519-dalek` is expected to keep only `iroh` and `iroh-base`. `p256` and `p384` are expected to keep only parents that serve register rows 5, 6, 7, 12 or 20 (for example `chio-custody-hw` as `# webauthn-es256 dev-only`). These expectations are orientation; the run decides.
- `[graph]` already has `all-features = true`, the same as the old bans file, so the activated edges are the same.

Delete `ci-gates/pq-bans.toml` and its line in `.github/CODEOWNERS`. `deny.toml` already has a CODEOWNERS line.

### 3.4 Skips and the duplicate baseline

cargo-deny refuses a crate that is in `[[bans.skip]]` and in an unversioned `[[bans.deny]]`. In `deny.toml`:

- Remove the `[[bans.skip]]` entries named `ed25519-dalek` (two on main, near lines 309 and 597) and `p256` (near 509).
- Remove the second copy of every skip that appears twice with the same `name` and `version`. On main thirteen names are repeated: `core-foundation`, `curve25519-dalek`, `ed25519`, `ed25519-dalek`, `fiat-crypto`, `lru`, `pem-rfc7468`, `rustls-platform-verifier`, `spin`, `strum`, `strum_macros`, `toml_edit`, `wasm-streams` (the second copies start near line 585). Keep the copy that carries the comment.
- Remove every skip that `cargo deny check bans` reports as matching no duplicate (the cutover removed the second version). Skips that are still needed stay, with their comments.

If the branch `Cargo.lock` still holds two versions of a banned crate, `multiple-versions = "deny"` fails without the skip and cargo-deny rejects the skip with the ban. Do not fall back to a versioned ban. Stop and report the crate with `cargo tree --workspace -e all -i <crate>@<version>` for each version.

An experiment on this case is commissioned ahead of wave 9 (cargo-deny 0.19.4, a lock with two versions of one crate, an unversioned ban with wrappers, `multiple-versions = "deny"`, and an exact-version skip beside the ban). Its result will be recorded in `ASSUMPTIONS.md` and this section updated from it. Until then the stop stands.

`scripts/cargo-deny-duplicate-baseline.txt` is the reviewed inventory of duplicate versions in `Cargo.lock`. No cutover card refreshed it, because the check runs only in `ci.yml`. This card refreshes it once (a stated exception to the rule that only the wave 8 worker regenerates baselines):

```
python3 -c "import importlib.util as u; s=u.spec_from_file_location('d','scripts/check-cargo-deny-duplicate-baseline.py'); m=u.module_from_spec(s); s.loader.exec_module(m); print('\n'.join(m.duplicate_inventory()))" > scripts/cargo-deny-duplicate-baseline.txt
```

The diff of that file goes in the pull request description. It must not add a line that starts with one of the thirteen banned names, and the lines `ed25519-dalek 2.2.0 3.0.0-rc.0` and `p256 0.11.1 0.13.2` must be gone.

### 3.5 `scripts/check-pq-bans.py`

The script keeps its interface (`--mode`, `--config`, `--all-json`, `--runtime-json`, `--root`) and its two passes. Changes:

- `DEFAULT_CONFIG = "deny.toml"`. The docstring's two commands lose `--config ci-gates/pq-bans.toml`.
- `load_config` reads only the `[[bans.deny]]` entries whose `name` is in `BANNED_NAMES`. Other entries (`time`, `chrono`) are not its business and their wrappers, if any, need no tag.
- Each of the thirteen names appears exactly once. More or fewer is exit 2.
- A `version` key on one of the thirteen is exit 2. `VERSION_REQUIRED` is deleted.
- One of the thirteen names in `[[bans.skip]]` or `[[bans.skip-tree]]` is exit 2. The refusal "skips belong in deny.toml, not here" is deleted.
- The line scan that pairs wrapper lines with tags runs only between `# pq-bans: begin` and `# pq-bans: end`. Both markers must be present, in that order, once each, and every one of the thirteen entries must sit between them; otherwise exit 2.
- In `parse_pass`, an `unused-wrapper` diagnostic whose line is outside the block is ignored. A diagnostic of severity `error` with a code other than `banned` or `unmatched-wrapper` stays exit 2: the plain `cargo deny check bans` step runs first in CI and owns those, so reaching this script with one means the job order was changed.
- `enforce` behaviour is unchanged: exit 1 on a `banned` error, an unmatched or unused wrapper, a wrong `dev-only` tag, or a wrapper tagged `cutover`.

### 3.6 `scripts/pq_gate_common.py`

- `finish`: in `enforce`, a stale finding fails for every gate. Today only the bans gate sets `stale_fails`. Without this, a row whose committed count is above the observed count is spare room: someone can add classical references up to the old count and CI stays green. `ratchet` keeps the `stale_fails` switch; `report` still returns 0.
- `GATE_FILES`: remove `ci-gates/pq-bans.toml`. The `.github/workflows/pq-gates.yml` entry stays while the workflow exists; the teardown removes both.
- Nothing else. `REGISTER_ROWS` is a7g's.

### 3.7 CI

`.github/workflows/ci.yml`, job `build-lint`, step `Workspace structural gates`: add these lines after `run_gate python3 scripts/tests/check-cargo-deny-duplicate-baseline.test.py`:

```
          run_gate python3 -I scripts/tests/check-classical-crypto.test.py
          run_gate python3 -I scripts/tests/check-crypto-features.test.py
          run_gate python3 -I scripts/tests/check-pq-bans.test.py
          run_gate python3 -I scripts/tests/check-pq-signer-trait.test.py
          run_gate python3 -I scripts/tests/check-sdk-crypto-deps.test.py
          run_gate python3 -I scripts/tests/check-signed-artifact-vectors.test.py
          run_gate python3 -I scripts/tests/check-tls-constructors.test.py
          run_gate python3 -I scripts/check-classical-crypto.py --mode enforce
          run_gate python3 -I scripts/check-crypto-features.py --mode enforce
          run_gate python3 -I scripts/check-pq-signer-trait.py --mode enforce
          run_gate python3 -I scripts/check-sdk-crypto-deps.py --mode enforce
          run_gate python3 -I scripts/check-signed-artifact-vectors.py --mode enforce
          run_gate python3 -I scripts/check-tls-constructors.py --mode enforce
```

Same file, job `cargo-deny`: one new step directly after `cargo deny check bans`:

```yaml
      - name: Post-quantum ban wrappers
        run: python3 -I scripts/check-pq-bans.py --mode enforce
```

The job already installs cargo-deny 0.19.4 and already runs `python3` with `tomllib`. The plain `cargo deny check bans` step enforces the bans themselves; the new step enforces what cargo-deny only warns about (unused and unmatched wrappers) and the dev-only pass.

`scripts/check-security-ci-contract.py`:

- `EXPECTED_CARGO_DENY_STEPS` (line 1414 on main): add `("Post-quantum ban wrappers", "python3 -I scripts/check-pq-bans.py --mode enforce")` after the `cargo deny check bans` tuple. `validate_exact_steps` then requires the step, its exact body and its position.
- Next to the existing `require_run_markers(check_job, "Workspace structural gates", ...)` call (near line 9213), add a second call that requires the six `--mode enforce` lines above, with the message `required CI omits a post-quantum gate`.

`.github/workflows/pq-gates.yml` is kept and switched to enforce mode, so the gates keep running on `project/pq-cutover` between this card and the pull request to main (`ci.yml` does not run there). A window with no gate is when a late fix can slip a classical reference in. Changes, and nothing else in the file:

- Header comment: the gates block; the workflow is deleted by the wave 9 teardown.
- Job `report`: name becomes `pq-gates (enforce)`; step `Gates (report mode)` becomes `Gates (enforce mode)` and its loop runs `--mode enforce`. The self-test step and the signer-trait step are unchanged.
- Job `bans`: add a step `cargo deny check bans` with `run: cargo deny check bans` before the last step, and the last step runs `python3 -I scripts/check-pq-bans.py --mode enforce`.
- Triggers are unchanged. The file never reaches main in this form: `w9-cutover-teardown.md` deletes it as its sixth file, because on main the same gates are in required CI.

Not edited: `scripts/structural-gates.sh`, `scripts/ci-workspace.sh`, `Makefile`.

## 4. Plan corrections that apply

- Master plan section 8 lists the bans as `deny.toml` bans and the lead instruction for this card says "versioned entries". The result on `pq/a5` settles the form: unversioned. A range leaves prerelease gaps.
- `a5-gates-report-only.md` section 3.3 says the entries "are written so they can move unchanged". They do not: the two version-split pairs merge and every wrapper list is rebuilt from the run.
- `a5-gates-report-only.md` has `enforce` ignore stale rows for five gates. This card changes that (3.6).
- `w9-cutover-teardown.md` section 4 names this card and says it removes "the duplicate skip block". It does (3.4).
- `a7g-sqlx-jwt-ring-removal.md` section 9 leaves open whether `aws-sigv4` keeps `ring` through `sigv4a`. By lead ruling for this card the answer at wave 9 is no `ring` anywhere.

## 5. Dependencies and overlaps

- Blocked by: A5 (PR #2063) on main and merged into the cutover branch; a7g (register row 20); waves 1 to 8; the `project/pq-contracts` merge. Blocks: `w9-cutover-teardown.md`.
- A1 overlap: A1a edits `scripts/check-security-ci-contract.py` (`EXPECTED_CARGO_LOCK_SHA256` at 103 to 105 and `EXPECTED_NONCE_FIPS_JOBS` at 5642 to 5646). This card edits other lines of the same file. A1a does not touch `deny.toml`, `ci.yml`, the allowlists or the gate scripts.
- `deny.toml` is also edited by A6 (exact-version skips for the suite crates) and a8e (licence exceptions, skips for the WebAuthn stack). Both are on the branch before this card starts; keep their entries unless 3.4 removes a skip as unneeded.
- `scripts/check-security-ci-contract.py` is edited again by the teardown (line 104 only), after this card.
- Lockfile-pin rule in `cards/README.md`: `Cargo.lock` and the set of workspace `.rs` files do not change here, so nothing is re-pinned. The teardown re-pins once.
- Lock freeze (lead ruling; master plan section 6 named gate): the freeze starts with this card, not with the teardown. The final merge of main into `project/pq-cutover` happens before this card starts. From then until the cutover pull request merges to main, no pull request that changes `Cargo.lock` or the set of workspace `.rs` files merges to main, and none that changes `Cargo.lock` merges to the cutover branch. chio-lead enforces it. If a lock change on the cutover branch cannot be avoided (a late fix), that pull request reruns section 8 and corrects the wrapper lists, the skips and the duplicate baseline itself; `pq-gates.yml` in enforce mode will fail it otherwise.

## 6. Must not change

- No crate source, manifest or lockfile. A gate that fails is reported, not satisfied by editing code here.
- The register file. Tags, rows and classes are WS6's and a7g's.
- The detection patterns, scan sets and seed rules of the five scanning gates, and `check-pq-signer-trait.py`.
- The other sections of `deny.toml`: `[advisories]`, `[licenses]`, `[sources]`, `multiple-versions = "deny"`, and the `time` and `chrono` bans.
- The four existing `cargo deny check` steps and their order; the job name `cargo-deny (supply-chain bans/advisories/licenses)`, which other contracts pin.
- No gate may exit 0 on a malformed register, allowlist or ban block, in any mode.
- No `version` key, no `cutover` tag and no untagged wrapper in the ban block.

## 7. Tests

`scripts/tests/check-pq-bans.test.py` (its fixtures become `deny.toml`-shaped: a `time` ban outside the block, skips for unrelated crates, the marker comments). New or changed cases:

- `test_reads_only_the_block_between_the_markers`
- `test_missing_or_reordered_marker_is_exit_two`
- `test_banned_name_outside_the_block_is_exit_two`
- `test_version_key_on_a_banned_name_is_exit_two`
- `test_banned_name_in_skip_or_skip_tree_is_exit_two`
- `test_other_deny_entries_need_no_tags`
- `test_unused_wrapper_outside_the_block_is_ignored`
- `test_default_config_is_deny_toml`
- The existing cases for unused wrapper, unmatched wrapper, `banned`, `dev-only` mismatch and `test_enforce_fails_while_a_cutover_wrapper_remains` stay, on the new fixture.
- Deleted: the cases that require a version for `ed25519-dalek` and `p256`, and the case that refuses skips in the config.

`scripts/tests/check-classical-crypto.test.py`: `test_enforce_fails_on_a_stale_row` (count above observed, register tag, `enforce` exits 1, `report` exits 0). If the other gate self-tests assert that `enforce` passes with a stale row, change those assertions; none was seen on `origin/pq/a5`, but they were not all read line by line.

`scripts/tests/check-security-ci-contract.test.py`: one case that removing the `Post-quantum ban wrappers` step fails the contract, one that removing a `--mode enforce` gate line fails it, in the style of the existing mutation cases in that file.

No Rust test is added or removed. No guarded `regression_*.rs` file is touched.

## 8. Acceptance evidence

On the build machine, from the repo root of `pq/w9a-gates`. cargo-deny 0.19.4. A disk-guard refusal is not to be worked around.

Bans:

```
cargo deny --format json check bans 2>&1 | grep -c '"code":"banned"'
cargo deny check bans; echo "exit=$?"
python3 -I scripts/check-pq-bans.py --mode enforce; echo "exit=$?"
cargo tree --workspace -e all -i ring 2>&1 | head -3
python3 scripts/check-cargo-deny-duplicate-baseline.py; echo "exit=$?"
```

Expected: `0`; `exit=0`; a last line `check-pq-bans: mode=enforce new=0 stale=0 cutover=0` and `exit=0`; an error that no package named `ring` matches; `exit=0`.

Ban block shape:

```
python3 - <<'EOF'
import tomllib
d = tomllib.load(open("deny.toml", "rb"))["bans"]
names = {"ed25519-dalek","p256","p384","frost-ed25519","frost-core","frost-rerandomized","ring","openssl","bls12_381_plus","x25519-dalek","bls12_381","hpke","ml-kem"}
pq = [e for e in d["deny"] if e["name"] in names]
skips = [(s["name"], s.get("version")) for s in d.get("skip", [])]
print(len(pq), sorted(e["name"] for e in pq if "version" in e), sorted(names & {n for n, _ in skips}), sorted({k for k in skips if skips.count(k) > 1}))
print([e.get("wrappers", []) for e in pq if e["name"] == "ring"])
EOF
git grep -n '# cutover' -- deny.toml
git ls-files ci-gates/pq-bans.toml
git grep -c 'mode report' -- .github/workflows/pq-gates.yml
git grep -c 'mode enforce' -- .github/workflows/pq-gates.yml
```

Expected: `13 [] [] []`; `[[]]`; no output from the `git grep`; no output from `git ls-files`; no output from the first `pq-gates.yml` grep (no `report` left); `.github/workflows/pq-gates.yml:3` from the second.

On GitHub, on this card's pull request into `project/pq-cutover`: both `pq-gates` jobs run and are green in enforce mode.

Gates:

```
for g in classical-crypto crypto-features sdk-crypto-deps signed-artifact-vectors tls-constructors pq-signer-trait; do
  python3 -I "scripts/check-${g}.py" --mode enforce | tail -1; echo "exit=${PIPESTATUS[0]}"
done
for g in classical-crypto crypto-features sdk-crypto-deps signed-artifact-vectors tls-constructors; do
  python3 -I "scripts/check-${g}.py" --mode report --print 2>/dev/null | diff - "scripts/${g}-allowlist.tsv" && echo "${g}: exact"
done
grep -c . scripts/crypto-features-allowlist.tsv scripts/signed-artifact-vectors-allowlist.tsv
grep -cw 'cutover' scripts/classical-crypto-allowlist.tsv scripts/sdk-crypto-deps-allowlist.tsv scripts/tls-constructors-allowlist.tsv
awk -F'\t' '$4=="denied"' scripts/sdk-crypto-deps-allowlist.tsv
awk -F'\t' '$4=="external"' scripts/tls-constructors-allowlist.tsv
```

Expected: six lines `<gate>: mode=enforce new=0 stale=0 cutover=0`, each with `exit=0`; five lines ending `: exact`; `1` for each of the two header-only files; `0` for each of the three; nothing; the `sqlx-tls` rows and third-party links only, each named in the pull request description with its register row.

Self-tests and contracts:

```
for t in classical-crypto crypto-features pq-bans pq-signer-trait sdk-crypto-deps signed-artifact-vectors tls-constructors; do
  python3 -I "scripts/tests/check-${t}.test.py"
done
python3 scripts/check-security-ci-contract.py
python3 scripts/tests/check-security-ci-contract.test.py
python3 scripts/tests/check-actions-workflow-syntax.test.py
python3 scripts/tests/check-cargo-deny-duplicate-baseline.test.py
python3 scripts/check-review-slices.py
git grep -c 'mode enforce' -- .github/workflows/ci.yml
git diff --name-only project/pq-cutover...HEAD -- crates sdks xtask Cargo.toml Cargo.lock spec
git grep -n $'\xe2\x80\x94' -- deny.toml scripts/check-pq-bans.py scripts/pq_gate_common.py
```

Expected: all exit 0 (give each the arguments `ci.yml` gives it, where it takes any; `check-security-ci-contract.py` fails on the `Cargo.lock` pin until the teardown re-pins, and that is the only failure allowed); `ci.yml:7`; nothing; nothing.

A negative check, in a scratch copy outside the repo: add `"chio-cli",  # cutover` to the `ring` entry of a copy of `deny.toml` and run `python3 -I scripts/check-pq-bans.py --mode enforce --config <copy>`. Expected: exit 1, with an unused-wrapper line and `cutover=1`.

In the pull request description: the retagged allowlist rows, the wrapper list per banned crate with its register row, the removed skips, and the duplicate-baseline diff.

## 9. Unverified

- Nothing was built or run. cargo-deny was not run for this card; its behaviour is taken from `a0-results.md` row 36 and the lead's report of the result on `pq/a5`.
- The state of the tree at wave 9. Which parents of `p256` and `p384` remain, whether `ring` is fully gone, and whether any banned crate still has two versions in `Cargo.lock` are decided by the run in section 8. On `origin/pq/a8e` the lock holds `p256` 0.11.1, 0.13.2 and 0.14.0 and `p384` 0.13.1 and 0.14.0; if two versions of either survive the cutover, 3.4 stops the card and a ruling is needed.
- Whether cargo-deny accepts a `[[bans.skip]]` with an exact `version` beside an unversioned ban of the same crate. Row 36 tested only an unversioned skip. If it does, it is the way out of the case above, but it needs a ruling because it lets one version of a banned crate hide from the duplicate check.
- The diagnostic code cargo-deny 0.19.4 prints for a skip that matches nothing. The worker reads it from the first run.
- That `python3 -I` works for the gate lines inside the `build-lint` job as it does in `pq-gates.yml` (the gates import only the standard library and load `pq_gate_common.py` by path).
- That no line added to `ci.yml` matches a pattern of `check-classical-crypto.py`. `.github` is in that gate's scan set and `ci.yml` is not exempt through `GATE_FILES`. If the gate reports `ci.yml`, report it; do not add `ci.yml` to `GATE_FILES`.
- Whether another contract pins the content of `ci.yml` or `deny.toml` beyond the steps named in 3.7 (`scripts/check-native-protocol-ci.py:103` reads the structural-gates step; `scripts/check-release-source-gates.py:24` and `scripts/audit-security-merge-qualification.py:36` pin the job name only, as far as was read).
- Whether branch protection names `pq-gates (report-only)` or `pq-gates (ban wrappers)` as a required check. If it does, renaming the first job blocks merges until the rule is changed (repository settings, not readable from the tree).
- That the hosted runner finishes the `bans` job of `pq-gates.yml` inside its 20 minute limit with the added plain `cargo deny check bans` step.
- The outcome of the two-version experiment named in 3.4.
- The paths of the relay and federation HTTP clients that must not be `external` in the TLS allowlist were not read; card a7e lists them.
- The line numbers quoted from main (`deny.toml` 309, 509, 585 to 597; `ci.yml` 265 and 1009 to 1010; `check-security-ci-contract.py` 1414 and 9213).

## Tests added for the security-properties page (steward, 2026-12-12)

Row numbers are those of `security-properties-tests.md` in this folder.

- `test_enforce_fails_when_sigstore_or_tough_is_in_the_graph` (`scripts/tests/check-pq-bans.test.py`): with `sigstore` or `tough` in the fixture graph, `enforce` exits non-zero. This needs `sigstore` and `tough` entries in the bans block (MASTER-PLAN section 8 does not list them today), and it turns the one-time acceptance commands of `cutover-wave-items.md` Sigstore item (e) into a standing gate (property row 44).
