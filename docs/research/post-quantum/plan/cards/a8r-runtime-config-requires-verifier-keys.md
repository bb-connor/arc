# A8r: a runtime admission hook cannot hold a runtime configuration artifact without trusted verifier keys

Security hardening, Phase A. Size S. Owner WS1, with WS2 (kernel) reviewing. Part 1 of the lead's addition to card `a8q-federation-passport-signer-pins.md`. Part 2, a production loader, is not built; section 4 says why.

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[U]** not read, or a choice the author confirms against the code.

## 1. Goal

A `ChioRuntimeAdmissionHook` that carries any of the four runtime configuration artifacts cannot be constructed with an empty list of trusted verifier keys. Construction fails with `runtime_trusted_verifier_keys_unconfigured`. A hook with no artifact and no keys still constructs.

The four artifacts and their schema ids [V in `crates/kernel/chio-runtime-core/src`]:

| Artifact | Type | Schema id |
|---|---|---|
| Verifier trust bundle | `SignedRuntimeVerifierTrustBundle` | `chio.runtime.verifier-trust-bundle.v1` |
| Pheromone policy | `SignedRuntimePheromonePolicy` | `chio.runtime.pheromone-policy.v1` |
| Peer weights | `SignedRuntimePeerWeights` | `chio.runtime.peer-weights.v1` |
| Pheromone query report | `SignedRuntimePheromoneQueryReport` | `chio.pheromone.query-report.v1` |

Why: the per-request checks already pin each artifact's signer to `trusted_verifier_keys` and fail closed (`admission.rs:60-82`, `pheromone_policy.rs:50-91, 259-273` [V]). But the hook's builders are independent and infallible (`admission_hook.rs:63-94` [V]), so a caller can set an artifact and leave the key list empty. The mistake then shows only as a refusal on every request, with a code that reads like a bad artifact (`runtime_trust_signer_untrusted`), or, for a query report set alone, not at all. This card moves the mistake to construction, where the operator sees it at start.

This card does not change which artifacts are accepted at request time.

## 2. Branch

`pq/a8r`, from `main`.

## 3. Files and crates

`RC` = `crates/kernel/chio-runtime-core`. `RT` = `crates/kernel/chio-runtime`.

### Design the author implements

**One type that owns the artifacts and the keys.** New in `RC/src/admission_hook.rs`, exported from `RC/src/lib.rs` next to the hook (`:60` [V]):

```rust
#[derive(Debug, Clone)]
pub struct RuntimeVerifierConfiguration { /* private fields */ }

impl RuntimeVerifierConfiguration {
    /// Refuses an empty key list.
    pub fn new(
        trusted_verifier_keys: Vec<RuntimeTrustedVerifierKey>,
    ) -> Result<Self, ChioRuntimeError>;

    #[must_use] pub fn with_runtime_trust_input(self, bundle: SignedRuntimeVerifierTrustBundle) -> Self;
    #[must_use] pub fn with_pheromone_query_report(self, report: SignedRuntimePheromoneQueryReport) -> Self;
    #[must_use] pub fn with_runtime_pheromone_policy(
        self,
        policy: SignedRuntimePheromonePolicy,
        peer_weights: SignedRuntimePeerWeights,
    ) -> Self;
}
```

The fields are private and there is no `Default`, so the only way to hold an artifact is inside a value that `new` accepted. `new` returns `ChioRuntimeError::Rejected { code: "runtime_trusted_verifier_keys_unconfigured", detail }` (`RC/src/error.rs:8` [V]) when the list is empty. The detail text: `a runtime configuration artifact needs at least one trusted verifier key`.

**The hook takes the configuration whole.** On `ChioRuntimeAdmissionHook` in `RC/src/admission_hook.rs`:

- Delete `with_runtime_trust_input` (`:63-71`), `with_pheromone_query_report` (`:73-80`) and `with_runtime_pheromone_policy` (`:82-91`) [V].
- Add `#[must_use] pub fn with_runtime_configuration(mut self, configuration: RuntimeVerifierConfiguration) -> Self`, which moves the five values into the hook's existing private fields (`:30-34` [V]). The fields and every reader of them (`admission_hook/preparation.rs:220`, `admission_hook.rs:258-322, 399`, `admission_hook/dispatch_validity.rs` [V]) are unchanged.

No deprecated alias and no second path: after this card the three old setters do not exist.

**The wrapper hook.** `RT/src/admission_hook.rs` has a second `ChioRuntimeAdmissionHook` with the same five fields and the same three setters (`:5-17, 40-69` [V]), and rebuilds a core hook on every call in `core_hook` (`:86-116` [V]). Change it the same way: the five fields become one `runtime_configuration: Option<chio_runtime_core::RuntimeVerifierConfiguration>`; the three setters are deleted; `with_runtime_configuration` is added; `core_hook` passes a clone to the core hook's `with_runtime_configuration`. `core_hook` stays infallible, which is the reason the check lives in the configuration type and not in a fallible hook setter. Re-export the type from `RT/src/lib.rs` beside the hook (`:132` [V]), in the style of the aliases at `:117-118`.

### Call sites

| File | Change |
|---|---|
| `RC/src/admission_hook.rs` | As above. |
| `RC/src/lib.rs` | Export `RuntimeVerifierConfiguration`. |
| `RC/README.md` | The "Configuration" section (`:5` [V]) names the new type, the rule and the identifier [U: its current text was not read]. |
| `RT/src/admission_hook.rs`, `RT/src/lib.rs` | As above. |
| `crates/kernel/chio-runtime-harness/src/kernel.rs` | `:461-470` [V]: build `RuntimeVerifierConfiguration::new(trusted_keys)?` with the three `with_*` calls, then `.with_runtime_configuration(..)`. The function already returns a `Result`; map the error the way the neighbouring calls do (`:440-444` [V]). |
| `RC/tests/runtime_admission/operation_owned.rs` (`:217-219`), `operation_owned/combined/epoch_ordering.rs` (`:122-124`), `operation_owned/combined/native_validity.rs` (`:303-305`), `preparation.rs` (`:142-144`), `preparation_tests.rs` (`:1293-1295, 1334-1336, 1349-1351`), `request_preparation.rs` (`:57-59`) [V] | Same rewrite. If one of these builds a hook with an empty key list on purpose, to reach `runtime_trust_signer_untrusted`, give it one key that does not match the signer [U: not read case by case]. |
| `crates/platform/chio-control-plane/src/security/adapters/tests/native_flow/support/capture/combined_credentials/runtime_fixture.rs` | `:95-116` [V]: same rewrite. |
| `crates/products/chio-cli/src/cli/process_host/swarm.rs` | No change. `:352-358` [V] sets no artifact. |
| `RT/tests/runtime_boundary.rs` (`:112, 342`), `RT/tests/reserved_caller.rs` (`:186, 359, 413`), `RC/benches` and `benches/fixtures/treaty_admission_fixture.rs` | No change expected: they call `ChioRuntimeAdmissionHook::new`, whose signature does not change, and no file under `RC/benches` or `RT/benches` names the three setters [V by grep]. |

### Pins that record these files

Both hook files are manual mirrors of `formal/apalache/PostAdmissionDropGuard.tla` in `formal/proof-manifest.toml` [V]:

| Manifest entry | What it pins | Effect of this card |
|---|---|---|
| `:1270-1290`, `rust_source = "crates/kernel/chio-runtime-core/src/admission_hook.rs"` | `normalized_sha256` of the file and a `symbol_sha256` for nine methods (`evaluate`, `release_reserved`, the `revalidate_*` family) | The file hash changes. None of the nine methods is edited, so their symbol hashes must not change. |
| `:3588-3598`, `rust_source = "crates/kernel/chio-runtime/src/admission_hook.rs"` | `normalized_sha256` of the file; `symbol_sha256` for `core_hook` and `revalidate_operation_owned_for_native_capture` | The file hash and the `core_hook` hash change. The other symbol must not. |

The manifest says these hashes "record source review" and are enforced by `cargo xtask check formal-mirrors` (`:250-251` [V]). So this card updates the two file hashes and the one `core_hook` hash with `cargo xtask check formal-mirrors --bless` (the command card a1a uses), and the PR says for each that the change is the removal of three setters and the addition of one, with no change to admission, release or revalidation. If any other symbol hash moves, stop: the edit went further than this card allows. Regenerate `docs/formal/COVERAGE.md` (`:1185-1193` list these mirrors [V by WS2 search]) with `cargo xtask gen proof-coverage` and follow the lockfile-pin section of `cards/README.md` if its pinned hash is affected.

`scripts/generate-programmable-sovereignty-artifact.py` names `RC/src/admission_hook.rs` as a source (`:100, 107, 366` [V]) and matches the patterns `pub struct ChioRuntimeAdmissionHook` and `fn evaluate(`, which this card keeps. If the script's output artifact carries a hash of the file, regenerate it [U].

`docs/security/trust-boundary-inventory.json` has rows for `admission_hook/store_artifacts.rs`, `admission_hook/treaty_evidence.rs` and the loopback harness entry point in `chio-runtime-harness/src/lib.rs` [V by search, WS2]. This card edits none of those three files; the harness edit is in `kernel.rs`.

Because of the manifest update this card is at the top of size S; it is still one type, one setter and call-site rewrites.

No dependency is added and no `.rs` file is added or removed, so `Cargo.lock` is unchanged and the lockfile-pin rule in `cards/README.md` does not fire.

## 4. Plan corrections that apply

- chio-lead ruling of 2026-12-12: the four runtime ids take the `OperatorConfig` role at the cutover (card `w1b-keyset-roles-seal.md`, section 3.4). The lead added that a runtime given one of these artifacts must be given `trusted_verifier_keys` and must refuse to start without them.
- Steward ruling of 2026-12-12: this card is part 1 only.
- **Part 2 is not built, and why.** A startup check needs a place where a deployment configures the artifacts, and `main` has none:
  - The process host is the only production site that installs the hook, and it sets no artifact (`crates/products/chio-cli/src/cli/process_host/swarm.rs:352-358` [V]).
  - The loopback harness sets all four, but it makes the artifacts and the verifier key itself in the same function (`crates/kernel/chio-runtime-harness/src/kernel.rs:146-160` [V]). It is a self-contained demonstration, not a loader.
  - The CLI can sign the four artifacts (`crates/products/chio-cli/src/cli/chio/dispatch/runtime/signing.rs:7-80` [V]) and the crate can parse a key list (`runtime_trusted_verifier_keys_from_json`, `RC/src/serde_io.rs:56` [V]), but nothing reads signed artifacts or a key list into a hook.

  A loader would have to decide where the files live, who may replace them, and whether the signed process profile commits to them. That is a design for the process host and is on the owner's list. When it is built, it constructs a `RuntimeVerifierConfiguration`, so it inherits this card's refusal and its identifier with no further work.
- Fail closed, no shims (cards `README.md` house rules): the old setters are deleted, not kept beside the new one.

## 5. Dependencies and overlaps

Must merge first: none.

| Other card | Shared files | Owner and order |
|---|---|---|
| `a8q-federation-passport-signer-pins.md` | none | no order |
| `a8o-certify-signer-pin.md` | none | no order |
| `a1a-delete-floors-features.md` | none expected in `RC` or `RT` [U: a1a's file table was not compared line by line for these two crates] | The steward checks before release. |
| Cutover wave that owns `chio-runtime-core` | `RC/src/admission_hook.rs` | This card merges to `main` first. At the cutover the key list holds `pk1.` keys and the artifacts are signed under `OperatorConfig`; the type and the refusal stay. |

## 6. Must not change

- The per-request checks: `validate_runtime_trust_input` (`RC/src/admission.rs:47-120`), `validate_signed_verifier_material` (`RC/src/pheromone_policy.rs:259-`), and the two "keys configured but no bundle" refusals (`RC/src/admission/preparation.rs:144`, `RC/src/admission_hook.rs:314`) [V].
- `RuntimeAdmissionInput` and `prepare_runtime_admission` (`RC/src/admission.rs:14-26` [V]). That lower-level entry point keeps its separate fields; an empty key list there is still refused per request with `runtime_trust_signer_untrusted`.
- The hook's private fields, `ChioRuntimeAdmissionHook::new`, `with_swarm_witness_keys` and `with_swarm_graph_source`.
- A hook with no runtime configuration: it constructs and behaves as on `main`.
- The artifact bodies, schema ids, signing commands and every wire form.
- The process host (`swarm.rs`) and the signed process profile.
- The existing error codes. `runtime_trusted_verifier_keys_unconfigured` is the only new one.

## 7. Tests

New tests go in existing test modules of `RC` and `RT`; no new file. Each refusal asserts `ChioRuntimeError::Rejected { code: "runtime_trusted_verifier_keys_unconfigured", .. }`.

| File | Tests |
|---|---|
| `RC/tests/runtime_admission/preparation_tests.rs` (or the inline tests of `RC/src/admission_hook.rs` if it has a test module [U]) | `configuration_with_no_keys_is_refused`; `trust_bundle_cannot_be_set_without_keys`; `pheromone_policy_cannot_be_set_without_keys`; `peer_weights_cannot_be_set_without_keys`; `query_report_cannot_be_set_without_keys`. The four per-artifact tests each start from `RuntimeVerifierConfiguration::new(Vec::new())` and assert the refusal, then build the same artifact onto a configuration with one key and assert it constructs. The policy and the weights share one setter, so their two tests differ only in which artifact the assertion names. |
| Same file | `hook_with_no_artifact_and_no_keys_constructs`: `ChioRuntimeAdmissionHook::new(..)` with no configuration builds, and one admission that needs no runtime trust input is decided as on `main`. |
| Same file | `hook_with_keys_and_no_artifact_constructs`: a configuration with one key and no artifact is accepted, and a request is then refused per request with `missing_runtime_trust_input`, as on `main` (`admission/preparation.rs:144-150` [V]). |
| `RT/tests/runtime_boundary.rs` | `wrapper_hook_passes_its_configuration_to_the_core_hook`: a wrapper hook built with a full configuration admits the same request the core hook admits. `wrapper_hook_has_no_artifact_setter_without_keys` is a compile-level fact; assert it with the grep in section 8, not a test. |
| A compile-fail doctest on `RuntimeVerifierConfiguration` | `configuration_fields_are_private`: a struct literal does not compile, so `new` cannot be bypassed. |

Every existing test that used the three setters is rewritten, not deleted. No test is deleted, so no `#2054` line is needed. No guarded `regression_*.rs` file is touched [U: the author confirms with `scripts/check-regression-tests.sh`].

## 8. Acceptance evidence

The build lane runs these on the branch (not on the Mac).

1. `git grep -nE 'fn with_runtime_trust_input|fn with_pheromone_query_report|fn with_runtime_pheromone_policy' -- crates/kernel/chio-runtime-core/src crates/kernel/chio-runtime/src`
   Expected: three lines, all inside `impl RuntimeVerifierConfiguration` in `crates/kernel/chio-runtime-core/src/admission_hook.rs`. None in `crates/kernel/chio-runtime/src`.
2. `git grep -n 'runtime_trusted_verifier_keys_unconfigured' -- crates/kernel/chio-runtime-core/src`
   Expected: one line, in `RuntimeVerifierConfiguration::new`.
3. `git grep -nE '\.with_runtime_configuration\(' -- crates`
   Expected: the wrapper's `core_hook`, the harness, the test files and the fixture named in section 3. No line under `crates/products/chio-cli/src/cli/process_host`.
4. `cargo test -p chio-runtime-core`, `cargo test -p chio-runtime`, `cargo test -p chio-runtime-harness`
   Expected: all pass, including the tests named in section 7.
5. `cargo test -p chio-control-plane --lib -- security::adapters`
   Expected: all pass (the fixture compiles and the native-flow tests still admit).
6. `git diff --stat main -- Cargo.lock` and `git diff --name-status main -- '*.rs' | grep -v '^M'`
   Expected: no output from either.
7. `git diff --stat main -- crates/products/chio-cli/src/cli/process_host`
   Expected: no output.
8. `cargo xtask check formal-mirrors`
   Expected: exit 0 after the three hash updates named in section 3, and `git diff main -- formal/proof-manifest.toml` shows exactly three changed hash lines: two `normalized_sha256` and the `core_hook` `symbol_sha256`.
9. `python3 scripts/check-trust-boundaries.py`
   Expected: exit 0 with no digest refreshed. If it reports a change, stop and report.
10. `cargo clippy -p chio-runtime-core -p chio-runtime -p chio-runtime-harness -p chio-control-plane --all-targets -- -D warnings`
   Expected: clean.

## 9. Unverified

- Whether an existing test builds a hook with an artifact and an empty key list on purpose. Such a test moves to one non-matching key, which reaches the same per-request refusal.
- Whether `RC/src/admission_hook.rs` has an inline test module, and the current text of `RC/README.md`.
- No boundary test pins the hook's setter list by name, and there is no Kani harness under `RC` or `RT` (WS2 search, not a full read). `RT/tests/runtime_boundary.rs:40-54, 309` pins the type name and the store bound only [V].
- No file under `sdks`, `tests`, `fuzz`, `docs`, `formal`, `examples` or `xtask` names the three deleted setters [V by grep].
- Whether `normalized_sha256` covers the whole file after normalization or only the listed symbols. The card assumes the whole file.
- The exact `cargo test` filter for the control-plane fixture; the build lane adjusts the filter, not the tests.

## Found by the worker (2026-12-12), accepted by the plan steward

- `formal/proof-manifest.toml`: two hashes move, not three. `normalized_sha256` is a rollup of the listed symbols only (`xtask/src/formal_mirrors.rs`), and none of the nine pinned core methods is edited, so the core-hook entry is unchanged. Acceptance item 8 expects two changed lines; `COVERAGE.md` changes on one line.
- Acceptance item 2 prints two lines: the `new()` doc comment also names the code.
- The wrapper test is in `tests/reserved_caller.rs` (it has the kernel fixture); the two hook-construction tests are in `request_preparation.rs`.
- The new code is a construction error and is not added to `CHIO_RUNTIME_FAILURE_CODES`, which holds request-time denial codes.
