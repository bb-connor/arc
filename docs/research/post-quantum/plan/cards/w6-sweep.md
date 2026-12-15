# W6 sweep | Authority daemon retirement and arena integration

Two independently reviewable changes. [Inventory](skel-w6-sweep.md) captures the scoped source read at `2949907fc5`. The three authority deletions also appear in `c18fb537ed` under the Wave 5 control-plane owner. This card assigns their consumers. The work below is a design and acceptance contract.

## 1. Retire the daemon with the protocol

The [role decision](role-table-ruled.md) removes the complete `chio-active-response-authority` package. Its production daemon does load a key and sign through the protocol server. The removal follows the explicit feature cut. Preserve the separate `chio.active-response-submission.v1` role and independent security checks on retained operations.

Stage the following together before any change that removes the server API. The first cutover deletion tranche can prepare the package cut. The Wave 5 control-plane owner coordinates the final dependency removal. A later Wave 6 validation does not permit an intervening dangling package reference.

1. **Control-plane owner.** Retire `chio.active-response-policy-authority-request.v1`, `chio.active-response-policy-authority-response.v1` and `chio.active-response-artifact-authority-attestation.v1`. Inventory the public constructor, clients and response/attestation consumers before removing their registrations. Require explicit refusal for a retained call that would otherwise succeed without the former approval. Hold if a live dependent cannot be retired. Keep removal evidence in the Wave 9 inventory.
2. **This owner.** Remove the daemon and library in `crates/security/chio-active-response-authority`, including inherited seed handling, config and store tooling. Remove the member and workspace dependency at Cargo.toml:29,611. Coordinate root lock regeneration with the integration owner. No replacement signing flag, seed or unsigned success path.
3. **CLI and packaging owners.** Eliminate the dependency in `crates/products/chio-cli/Cargo.toml`, the module at `src/main.rs:21`, `src/active_response_authority.rs`, corresponding command variants, parser tests and dispatch in `src/cli/dispatch/mod.rs:348-364`. Check imports of shared deployment config before removal. Update `deploy/docker/{chio-workspace,proof-room-workspace}/Cargo.toml` and affected locks. Remove only the retired package and binary from `.github/workflows/release-binaries.yml:290,405`, the security nextest advisory lane, native staging and reference-runtime instructions. Preserve unrelated binary checks.
4. **Evidence owners.** Pair the specific obsolete cases in `scripts/check-response-recovery.sh` and its tests. Review `scripts/check-committed-receipt-raw-decode.py`, `scripts/trust_boundary_reader_rules.py` and `scripts/negative-assertions-baseline.txt` for path-only entries. Retain checks for surviving readers. Wave 7 removes only the retired authority protocol fuzz path. Regenerate schema examples, references and inventory through their owners.

Acceptance on the integrated tree requires locked workspace metadata without this package, no reverse dependency or released binary, old CLI commands rejected, and no success for malformed or missing authority evidence. Test the three removed ids against every signing entry point. Check live CLI, Docker, release and script paths separately from the historical research records. Record surviving dependencies and stop on any unassigned one.

## 2. Keep arena replay deterministic

`crates/core/chio-arena` depends on the migrated kernel, core types, replay corpus and TEE frame. The corpus in `src/coevolve/seed_corpus.rs` holds scenario inputs. Its seeds are unrelated to private signing keys. The slash-form scenario, leaderboard and bundle tags are data discriminators. Do not turn them into signing authority.

- Preserve the order and typed receipt field of `ArenaReceipt` (`src/runtime.rs:34-43,74,162`). Replace the test-only key generation and receipt construction at lines 294-330 and the integration harnesses with the current role-checked test helpers. Use distinct Receipt and Checkpoint authorities. Do not enroll a test pin in a production loader.
- Keep the exact projection documented in `tests/determinism_gate.rs:1-18`. Compare scheduler order, RNG snapshot, verdicts and canonical deterministic manifest fields twice. Receipt ids generated from the clock stay outside that projection. Verify each receipt independently against its pinned signer and expected request. Reject altered parameters and substituted signers. Do not compare randomized signature bytes or silently discard an additional field to recover equality.
- Replay import must retain its original evidence level. Scenario parsing or a successful deterministic run cannot elevate a captured frame or receipt to verified status. If a fixture claims archive verification require both S-S4 proofs. Reject a changed log id even at equal size. Wave 8 owns any signed fixture regeneration.

## 3. Worker evidence

After prerequisite integration run on the build lane, recording the exact head, outcomes and deferred targets:

```sh
cargo metadata --locked --no-deps --format-version 1
cargo test --locked -p chio-arena --all-targets
LC_ALL=C CARGO_INCREMENTAL=0 cargo test --locked -p chio-arena --test determinism_gate
cargo clippy --locked -p chio-arena --all-targets -- -D warnings
```

Run the reference scenarios, bundle writer, seed corpus loader, multi-kernel routing and replay checks in that suite. Record a deliberate corrupted-receipt refusal and the three deterministic reference scenarios separately. Product removal evidence and arena behavior are distinct gates.
