# W1x: retire the pheromone receiver and relay

Wave 1 deletion, size M, W4D implementation owner. The map's XS estimate counts one cryptographic hit, excluding 61 removed files, direct dependents and the CI changes. Scope approved under Q-A, OQ 19 and the deletion order in `cutover-wave-items.md`. Static review against ARC `2949907fc5`, local w4i `cd7a9815a1` and local w1b `4a714068aa` and `9897f9d648`. The w4i and w1b stacks are separate inputs, with no assumption of integration.

## 1. Goal

Delete `chio-pheromone-runtime` and `chio-pheromone-relay` and their direct execution paths. A checkout resolves without either crate, the relay has no mount and deleted commands are unknown. The separate `chio-pheromone` crate remains temporarily for its dependents.

## 2. Branch

Under the 00:31 ET ruling W4D alone prepares the isolated change on `cd7a9815a1`, which already includes w4i. Coordinate the deletion cards as one integration unit. W4D owns root and both Docker lock regenerations on integration. W4C reviews inventory and behavior, W4E maps documentation. Preserve later registry and generated outputs. No merge approval.

Independent static inventory covered 188 manifests including target, build and dev edges. Root and CLI Docker locks each retain 12 banned iroh names and both transit packages. Proof-room and fuzz locks have neither, though both Docker manifests still declare transit. Require zero banned dependencies, all eleven registry dispositions, clearance of `chio.federation.transport.peer-auth.v1` from both pending lists and catalog reconciliation on the integrated role stack. Run full checks there.

## 3. Files and crates

The pinned file inventory is `skel-w1x-pheromone-transit-deletion.md` sections 2.1 to 2.9. The following instructions settle the boundaries. Paths under a crate are relative to that crate.

### 3.1 Remove transit

- Delete `crates/trust/chio-pheromone-runtime/` (10 files) and `crates/trust/chio-pheromone-relay/` (51 files), including both local schema copies and the receiver and relay stores. Remove the six HTTP handlers under `/v1/chio/pheromone` for batches, catchup, health, ready, observability and metrics. No redirect, empty service or replacement route.
- Remove both member and workspace dependency entries in `Cargo.toml`. Remove both edges in `crates/products/chio-cli/Cargo.toml` and `examples/chio-3vendor/Cargo.toml`. At `cd7a9815a1` these are the two remaining external direct consumers in those manifests. Recheck all target and dev edges with Cargo metadata. The iroh crate and conformance relay dev edge present at `2949907fc5` are gone in the w4i source manifests. **Lock hold:** `cd7a9815a1` still lists both obsolete consumers in the root and CLI Docker locks. Record the corrected lock commit and run the w4i regression below before claiming the transport prerequisite.
- Refresh `Cargo.lock` without unrelated upgrades. Regenerate `deploy/docker/{chio-workspace,proof-room-workspace}/{Cargo.toml,Cargo.lock}` with the repository script. Both Docker manifests named the two crates, even though the proof-room lock did not resolve them. Verify `fuzz/Cargo.lock` separately. Remove obsolete policies in `supply-chain/config.toml`. Report obsolete trusted records in `supply-chain/audits.toml` and any import changes to the lead for disposition. No audit entries by agents.
- Drop only removed paths from `scripts/check-review-slices.py`, `check-self-key-verify.py`, `check-stub-surfaces.py`, `trust_boundary_reader_rules.py` and `security-clock-inventory.json` under `scripts/`. Regenerate the affected inventory through its existing owner. Keep checks for surviving crates.

### 3.2 Remove direct CLI and example callers

- In `crates/products/chio-cli/src/`, move `write_pretty_json` from `cli/chio/dispatch/pheromone/directory.rs:307` to `cli/chio/dispatch/io.rs`, preserving its newline and error handling. Re-export it through `cli/chio/dispatch.rs` for runtime ops, orchestration and signing. Replace the three `unix_now_ms` uses in `cli/dispatch/runtime.rs:93,185,196` with the existing `crate::input::time::millis` function passed to `map_or_else` (same fallible behavior as `pheromone/io.rs:64`). Keep caller-supplied timestamps unchanged.
- Delete `cli/chio/dispatch/pheromone.rs`, its directory, `cli/dispatch/pheromone.rs`, `cli/chio/types/pheromone.rs` and its directory. Remove module wiring, exports and command variants from `cli/chio/{dispatch,types}.rs`, `cli/dispatch/mod.rs`, `cli/types.rs` and `main.rs`. Remove help and examples in the CLI README and architecture notes. The top-level `chio pheromone` tree is gone. The separate `chio runtime` signer removals belong to w6-cli.
- In `examples/chio-3vendor/src/commands.rs`, remove the imports, enum cases, parse branches, usage, execution and exclusive helper chains for `--sign-transit-policy`, `--pheromone-out-dir`, `--pheromone-package` and `--relay-directory-out-dir`. Preserve package verification, reports, authority input and signed negative fixtures. Inspect the helpers after `write_pheromone_fixtures` individually, retaining generic JSON and digest helpers if still referenced. Remove the direct interface to the deleted crates now. The w4-sweep owner rechecks the residual plain crate edge and the example's remaining crypto.

### 3.3 Retire the feature-specific gates and deployments

- Remove `.github/workflows/chio-pheromone-{composite,pinned}.yml`, the two pheromone checks in `.github/workflows/ci.yml:223-224`, their index and stale comment in `.github/workflows/{README.md,chio-runtime.yml}`, `ci-gates/pheromone.toml` and `scripts/check-pheromone-ci.py`. Record deletion of the workflows in the w9 teardown handoff so marked filter counts are computed on surviving files.
- In `xtask/src/fixtures.rs`, remove the 15-entry `KNOWN_FACETS`, associated manifest loading and dispatch. Remove their exclusive handlers and includes in `fixtures_facets{,_alert,_assurance,_meta}.rs`. Retain any shared scratch, command and validation helpers needed by runtime facets. Remove only the corresponding references from `cli.rs`, `error.rs`, `fixtures_regenerate.rs` and `signed_fixtures.rs`. Preserve runtime facet enumeration and unknown-name rejection. Coordinate this mechanical change before w3x takes the same files.
- Remove the relay source root in `scripts/check-sre-metrics-registry.sh:26` and its mirror in `scripts/tests/check-sre-metrics-registry.test.py:27`. Retire `deploy/dashboards/chio-pheromone-relay-observability.json`, `deploy/prometheus/chio-pheromone-relay-observability-rules.yml` and references in `deploy/{prometheus,reference-runtime}/README.md`. Keep non-relay SRE checks. The 17 metric families and snapshot are removed at the last producer by w6-cli per w1-sweep.
- Coordinate with docs on `docs/release/CHIO_PHEROMONE_RELAY_RUNBOOK.md`, `docs/release/chio-pheromone-relay/` (launchd, nginx, systemd), live operations references and the public cuts table. Keep historical records. Remove the feature-specific commands in the same change as the code or record a paired docs SHA.

## 4. Plan corrections that apply

Follow the master plan's no-fallback rule, the iroh deletion ruling, Q-A and the later **Pheromone crate deletion order** and **Owners from the final skeletons** sections in `cutover-wave-items.md`. These settle the skeleton's open questions. No pheromone-specific signing or verification is to be ported.

| Disposition | IDs and last-use checks |
|---|---|
| Eight already pending at `4a714068aa` | `chio.pheromone-deposit.v1`, `chio.pheromone-observation-cost-statement.v1`, `chio.pheromone-observation-cost-verifier-root.v1` (w2-trust-1), `chio.pheromone-transit-policy.v1` (w1x and w2d), `chio.pheromone.peer-directory-bundle.v1`, `chio.pheromone.relay-alert-assurance-archive-package-manifest.v1`, `chio.pheromone.relay-alert-assurance-export-manifest.v1`, `chio.pheromone.relay-http-request.v1` (relay, CLI and fixture cuts). |
| Three still on OperatorConfig at `4a714068aa` | `chio.runtime.pheromone-policy.v1`, `chio.pheromone.query-report.v1`, `chio.runtime.peer-weights.v1` are DELETE. Registry owner removes the signing rows and enforces refusal in the joint freeze. Track residual runtime, harness, CLI and generator references to their owners. |

The same eight pending and three OperatorConfig rows persist at `9897f9d648`. Update the pinned integration expectations in `crates/core/chio-core-types/tests/role_signer.rs` in the same change as the three registry removals. Retain the reviewed deletion inventory for w9. No pending row clears on the strength of a crate deletion alone. The last owner proves zero remaining uses, including generated surfaces. The shared receipt freeze removes `pheromone_advisory` and `pheromone_policy_decision` at VERSION 2.0.0. Unsigned transit, gossip and finding schemas follow the last removed consumers. Do not add them as signed schemas.

## 5. Dependencies and overlaps

1. w4i first prevents a dangling iroh manifest and relay test dependency. If the integration base lacks the equivalent changes, hold the destructive step and report to lead. Do not revive the removed iroh mount.
2. w1x removes the direct edges above before w2-trust-1 strips signing from `chio-pheromone`. Its plain types survive until w6-cli. Do not add frontier rows for deleted crates. w2d owns `chio-federation/src/pheromone_gossip.rs` and its tests (#2054), w2e-3 owns `chio-open-market/src/finding_pheromone.rs`. Preserve unrelated federation, market and workflow logic.
3. w3x and the freeze owner reconcile the generated registry, schema copies, vector emitters and captures. w4-kernel owns runtime policy removal and mandatory denial. w5-sweep removes harness signers. w6-cli deletes runtime signing commands and the final crate. w7 and w8 remove stale fixtures and regenerate retained baselines. Pin each outstanding consumer in the handoff with path and card. w9 runs `no_pheromone_crate_in_the_workspace` over all three crates.
4. a8w owns dashboard calls. Compare against its actual landing SHA before claiming dashboard closure. w9 owns the three lockfile pins under the w0 cutover exception.

## 6. Must not change

No weakening of destructive admission. Keep both `admission/preparation.rs:177` and `admission_hook.rs:394` revalidation enforced until a reviewed replacement covers both. Exercise refusal at both boundaries. The w4-kernel replacement must return `DestructiveAdmissionGateUnavailable` when no replacement exists and enforce the approved durable nonce, action, audience, time and authority checks on the replacement. Keep `ci-gates/runtime.toml` and its runtime checks until their owner migrates the paths. Preserve shared `reqwest-egress` (other users include `chio-link` and `chio-siem`), ordinary CLI output, runtime ops, treaty and proof verification.

### 00:51 ET classification ruling and review of `5a9476f553`

**HOLD deletion and integration.** Isolated additive preparation only. Keep both existing policy checks. Destructive evidence from either the bundle or verified action vetoes admission. Treaty requests stay closed even for a false flag. An absent, ambiguous or stale independent classification must refuse local requests before effects.

- **Write authority.** At this pin `chio-cli/src/cli/process_host/swarm/requests.rs:59–123` builds an admission from a graph call, sets `workflow_grant_id` to the capability ID, sets `destructive` to false and inserts the bundle. This establishes no independent classification. Runtime-core `store/memory.rs:19`, `store/json.rs:62` and `store/sqlite/admission_replay.rs:10–42` expose bundle insertion. SQLite compares duplicate digests and on reload verifies the indexed ID and digest at lines 67–97. These are integrity checks.
- **Preparation and replay.** `admission/preparation.rs:250` calls `require_routine_local` before prepared material. Reserved replay checks authority, source and grant index and re-enters preparation at `admission_hook.rs:506–541`. Dispatch reload compares request, bundle and metadata at lines 187–256 and calls `verify_revalidation_material` at 382. The digest in `admission_hook/operation_owned.rs:293–306` binds authority, qualification, bundle, plan and grant index. Repeating the structural check does not supply an independent policy decision.
- **Independent regression.** W4C compiled the unchanged `admission/destructive_gate.rs` with minimal field stubs under Rust 2021. Both-source vetoes and treaty refusal passed. The unclassified local test expected `UnverifiedActionClass` and received `Ok(())`. Test binary exit 101, one pass and one failure. This isolated predicate result establishes no end-to-end execution.
- **Correction required.** Resolve a verifier-owned policy decision for the exact operation, request including arguments, selected grant and capability, server, tool and host. Bind the authenticated policy revision and decision to prepared material and claims. Revalidate after reload, resume and before dispatch or native capture. Refuse absent, stale, conflicting or changed decisions. Preserve the destructive fixtures as refusals. Use a separate authenticated routine positive and store-level replay, fault and contention controls. A name such as `read_status` cannot establish class.

## 7. Tests

- Add `xtask/tests/no_pheromone_transit.rs` with `transit_crates_are_absent`. Parse the root and both Docker locks and fuzz lock, require nonempty package tables and reject either exact package name as a package or dependency. Exercise both banned names, a malformed lock, an empty lock, a dependent with a stale edge and a positive lock containing only the plain crate. Do not use an unrestricted substring match.
- In `crates/products/chio-cli/src/main_tests_parsing.rs` (#2054) change removed-command positives to `retired_pheromone_commands_are_unknown`. Use `parse_cli` to assert unknown subcommands for receive, query and relay, with a retained runtime command as a positive control. Update `src/main_tests_surfaces.rs` (#2054) preserving every unrelated assertion. Remove `cli/chio/dispatch/pheromone/tests/directory_fixtures.rs` and the relay-only `pheromone/io.rs` tests (#2054).
- In `examples/chio-3vendor/src/commands.rs` (#2054) retain the authority-input and symlink controls at lines 1171 and 1203. Replace `command_parse_sign_transit_policy_preserves_paths` (1149–1167) with `retired_transit_flags_are_unknown` using complete argument lists with each removed flag and a successful `--report` parse. In `xtask/src/fixtures.rs` (#2054) replace removed facet tests with `removed_transit_facets_are_unknown`, checking all 15 formerly accepted names and a surviving runtime facet.
- Delete `scripts/tests/check-pheromone-ci.test.py` (#2054) with its subject. Preserve other workflow and SRE regression controls.
- Remove `crates/trust/chio-pheromone-runtime/tests/{public_surface,runtime_receiver}.rs` (#2054).
- Remove `crates/trust/chio-pheromone-relay/tests/{operator_trace,reader_boundaries,relay}.rs` (#2054).
- Remove `crates/trust/chio-pheromone-relay/tests/relay/{alerts,archive,common,delivery,directory,egress,observability,service}.rs` (#2054).
- Remove `crates/trust/chio-pheromone-relay/src/service/tests/{event_reports,local_failures}.rs` (#2054). List each removed guarded file individually with #2054 in the implementation PR.

## 8. Acceptance evidence

On the build lane only, save the exact SHA, logs, test counts and exit codes. These structural checks must exit zero before handing off the deletion.

```sh
cargo metadata --locked --format-version 1 --no-deps | python3 -c '
import json, sys
packages = json.load(sys.stdin)["packages"]
ban = {"chio-pheromone-runtime", "chio-pheromone-relay"}
assert packages and any(p["name"] == "chio-pheromone" for p in packages)
assert not (ban & {p["name"] for p in packages})
assert not (ban & {d["name"] for p in packages for d in p["dependencies"]})
print("transit members and dependency edges: 0")'
test ! -e crates/trust/chio-pheromone-runtime
test ! -e crates/trust/chio-pheromone-relay
bash deploy/docker/chio-workspace/regenerate.sh --check
bash deploy/docker/chio-workspace/regenerate.sh --proof-room --check
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/tests/check-sre-metrics-registry.test.py
cargo fmt --all -- --check
git diff --check
```

The metadata assertion is specific to w1x. At w6-cli invert the plain-crate expectation. For the committed tree, `git grep -nE 'chio_pheromone_(runtime|relay)|/v1/chio/pheromone' HEAD -- crates/products/chio-cli/src examples/chio-3vendor/src` must exit 1 with no matches. An error is a failure.

```sh
cargo test --locked -p xtask --test no_iroh_package_in_the_lock
cargo test --locked -p xtask --test no_pheromone_transit
cargo test --locked -p xtask removed_transit_facets_are_unknown
cargo test --locked -p chio-three-vendor-example retired_transit_flags_are_unknown
cargo test --locked -p chio-cli --bin chio retired_pheromone_commands_are_unknown
cargo test --locked -p chio-cli -p chio-three-vendor-example -p xtask
cargo clippy --locked -p chio-cli -p chio-three-vendor-example -p xtask --all-targets -- -D warnings
bash scripts/check-sre-metrics-registry.sh
```

Require actual matching tests and zero failures. Record any pre-frontier dependency block with the failing command and owning card in the deferred test ledger. Rerun xtask at w3x, the example at w4-sweep and CLI at w6-cli. No red result counts as a pass. No surviving test may be disabled to clear this unit.

## 9. Unverified

The integration tip, post-rebase dependency graph, generated locks and all lane results require fresh evidence. No build was run for this card. Before integration recheck the conformance relay edge, concurrent CLI and fixture changes and all eleven dispositions against the integrated registry.

## Review bar

Independent review compares the parsed package graph, route and command surfaces, paired negative and positive controls, shared helper behavior and later-wave handoffs against this card. Any residual direct dependency, surviving mount, absent negative control or fail-open change blocks acceptance.
