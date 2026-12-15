# W7 fuzz workspace and continuous runners (#2054)

## 1. Goal

Exercise the migrated public verification and refusal paths with bounded, reproducible inputs. Keep the standalone workspace, both container builders, PR selection, scheduled matrix and indexed seed inventory in agreement.

## 2. Branch

`pq/w7-fuzz` from `project/pq-cutover`. Reconcile prior owners on that head before editing. [Skeleton](skel-w7-fuzz.md) sites rechecked against origin/main `2949907fc5c777906839d5e9eb70dc89437fa073`.

## 3. Files and crates

### Workspace and target ledger

At the pin, `fuzz/Cargo.toml` has 36 bins, 24 in-process smoke targets and 12 explicitly outside that harness. Both `fuzz/{target-map,owners}.toml` key sets equal the bin set. All names occur in both build scripts and the scheduled workflow. I matched all 228 tracked corpus paths to `fuzz/corpus_metadata.toml` and recomputed the SHA-256 of each Git blob, with zero mismatches. These counts include malformed and unsigned cases. They establish no valid signature count.

| Target | Bin source under fuzz/ | Seed count | Baseline smoke |
|---|---|---:|---|
| `a2a_envelope_decode` | `fuzz_targets/a2a_envelope_decode.rs` | 8 | in process |
| `acp_envelope_decode` | `fuzz_targets/acp_envelope_decode.rs` | 7 | in process |
| `anchor_bundle_verify` | `fuzz_targets/anchor_bundle_verify.rs` | 6 | in process |
| `attest_verify` | `fuzz_targets/attest_verify.rs` | 3 | binary |
| `chio_yaml_parse` | `fuzz_targets/chio_yaml_parse.rs` | 7 | in process |
| `did_resolve` | `fuzz_targets/did_resolve.rs` | 6 | in process |
| `jwt_vc_verify` | `fuzz_targets/jwt_vc_verify.rs` | 5 | in process |
| `mcp_envelope_decode` | `fuzz_targets/mcp_envelope_decode.rs` | 7 | in process |
| `oid4vp_presentation` | `fuzz_targets/oid4vp_presentation.rs` | 4 | in process |
| `openapi_ingest` | `fuzz_targets/openapi_ingest.rs` | 9 | in process |
| `receipt_log_replay` | `fuzz_targets/receipt_log_replay.rs` | 7 | in process |
| `eval_receipt_bundle` | `fuzz_targets/eval_receipt_bundle.rs` | 3 | in process |
| `wasm_preinstantiate_validate` | `fuzz_targets/wasm_preinstantiate_validate.rs` | 7 | in process |
| `wasm_guard_escape` | `fuzz_targets/wasm_guard_escape.rs` | 8 | in process |
| `wasm_guard_smith` | `fuzz_targets/wasm_guard_smith.rs` | 5 | in process |
| `wit_host_call_boundary` | `fuzz_targets/wit_host_call_boundary.rs` | 7 | in process |
| `canonical_json` | `fuzz_targets/canonical_json.rs` | 5 | binary |
| `capability_receipt` | `fuzz_targets/capability_receipt.rs` | 14 | binary |
| `manifest_roundtrip` | `fuzz_targets/manifest_roundtrip.rs` | 6 | binary |
| `federation_trust_establishment` | `fuzz_targets/federation_trust_establishment.rs` | 3 | in process |
| `finding_worker_protocol` | `fuzz_targets/finding_worker_protocol.rs` | 3 | in process |
| `underwriting_policy_input` | `fuzz_targets/underwriting_policy_input.rs` | 5 | in process |
| `fuzz_policy_parse_compile` | `fuzz_targets/policy_parse_compile.rs` | 6 | binary |
| `policy_analyze` | `fuzz_targets/policy_analyze.rs` | 3 | binary |
| `fuzz_sql_parser` | `fuzz_targets/sql_parser.rs` | 10 | binary |
| `fuzz_merkle_checkpoint` | `fuzz_targets/merkle_checkpoint.rs` | 3 | binary |
| `revocation_oracle_merkle` | `fuzz_targets/revocation_oracle_merkle.rs` | 3 | binary |
| `rollback_anchor_slots` | `fuzz_targets/rollback_anchor_slots.rs` | 6 | in process |
| `commerce_receipt_verify` | `fuzz_targets/commerce_receipt_verify.rs` | 8 | in process |
| `peers_lock_decode` | `fuzz_targets/peers_lock_decode.rs` | 4 | in process |
| `fuzz_tool_action` | `fuzz_targets/tool_action.rs` | 12 | binary |
| `response_authority_protocol` | `fuzz_targets/response_authority_protocol.rs` | 6 | binary |
| `response_lifecycle` | `fuzz_targets/response_lifecycle.rs` | 4 | binary |
| `frost_round2_envelope` | `fuzz_targets/frost_round2_envelope.rs` | 20 | in process |
| `settlement_approval_witness` | `fuzz_targets/settlement_approval_witness.rs` | 4 | in process |
| `decision_model_artifact` | `fuzz_targets/decision_model_artifact.rs` | 4 | in process |

Expected inventory from these cuts is **37** (36 minus FROST and authority protocol plus two quorum and one model-card targets). Require all three new targets to have reusable smoke entries, giving 26 in-process and 11 binary-only if other classifications stand. Verify the actual diff and document any further changes individually. Keep every unrelated bin and its seeds.

- Reconcile `fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `fuzz/target-map.toml`, `fuzz/owners.toml`, `fuzz/src/entries.rs`, `fuzz/tests/smoke.rs`, `fuzz/oss-fuzz/build.sh`, `.clusterfuzzlite/build.sh`, `.github/workflows/fuzz.yml`, `docs/fuzzing/continuous.md` and wave 8's corpus metadata in lockstep. Require exact set equality and no duplicate entries. Include common sources, manifest changes, per-target corpus and delegated crate paths in PR selection. Verify `scripts/select-fuzz-targets.py` through `scripts/tests/check-fuzz-manifest-selection.test.py`. Neither `.github/workflows/cflite_pr.yml` nor `cflite_batch.yml` carries the three retiring or retargeted names as an explicit matrix. Preserve PR changed-target, full sweep and scheduled budget gates.
- In both builders and the scheduled workflow remove response_authority_protocol from lists and feature dispatch, retaining response_lifecycle with its own feature and dependency. Remove the retired feature and optional chio-control-plane dependency after verifying no new use. In the pinned sources only the retiring FROST entry imports chio_federation_authority. Recheck quorum dependencies before dropping that edge. The standalone lock at baseline includes FROST and Ed25519 packages and lacks ml-dsa and slh-dsa. Have the build lane refresh it for actual migrated dependencies if still stale, inspect the package graph and justify retained external-format dependencies. Preserve earlier a8d/a8e lock and container corrections. Do not edit the root lock to fix the standalone graph.

### Direct surfaces

- `fuzz/fuzz_targets/capability_receipt.rs:15,21` and `tool_action.rs:232-234,449-464`. Route both raw verification branches through independent role and KeyId pins. Exercise plain and aggregate capability issuance and a distinct subject with fixture-only typed signers. Keep raw malformed inputs separate from constructed valid cases. Never take trust anchors from fuzzed envelopes. Preserve the 16 KiB raw and 512-character text bounds for tool actions. Demonstrate a full positive path at the new sizes.
- `fuzz/fuzz_targets/merkle_checkpoint.rs:43-133`. Keep the 64-leaf and 512-byte per-leaf bounds, raw and prehashed roots, valid inclusion and wrong root, leaf, body and range checks. Supply separate Checkpoint and delegated seal signers and a witnessed Receipt head. S-S4 requires both signatures over the exact canonical body including receipt_key_log (log_id, checkpoint_hash, positive u53 tree_size). Reject a foreign log at equal size under the same seal key, inconsistent head, replaced head and missing signature. Keep local integrity distinct from archive success, which also needs independent artifact inclusion and key-status proofs.
- `fuzz/src/entries.rs:66-112`. For eval bundles, verify nested Receipt against a pinned resolver. Preserve placeholder digest semantics. Drop worker-capability signing and decoding with w2-sweep-4's deletion. Verify the result against independent AttestationAuthority and the expected request and store bindings. Correction to skeleton: `crates/platform/chio-finding-worker/src/protocol.rs:12-13,682-685` binds SignedFindingWorkerResult to **chio.finding.worker-attested-result.v1**. The inner chio.finding.worker-result.v1 is a different object.
- `fuzz/src/entries.rs:116-199`. Use separate local and remote FederationIdentity fixtures with a pinned peer and expected kernel identity. `crates/trust/chio-federation/src/trust_establishment.rs:48` sets chio.federation-kernel-handshake.v1. Keep both the raw decoder and constructive exchange, including a correctly signed message from a different peer.
- `fuzz/src/entries/settlement_approval_witness.rs:23-164`. Preserve the bounded 4096-byte binding input and valid USD and USDC examples. Resolve the exact approver and subject separately. Use Subject for chio.governed-approval-token.v1 and Capability for chio.credit.capital-instruction.v1 (`crates/economy/chio-credit/src/lib.rs`, capital_execution.rs:377, registry c18fb537ed:58,173). Rebuild the nested witness from the migrated `docs/standards/CHIO_WEB3_SETTLEMENT_DISPATCH_EXAMPLE.json` under test custody. Verify corruption, cross-role refusal, issuance, replay denial and non-consuming verification. Keep each input isolated from previous replay state.
- Keep `fuzz/mutators/canonical_json.rs` as a structural mutator. Its mutation seed carries no key authority. Avoid per-input live services, wall-clock trust, production custody, global mutable replay state and accidental nondeterministic verdicts. Use frozen fixtures for expensive positive checks and demonstrate mutation reaches verification. No production signing switch for deterministic tests.

## 4. Plan corrections that apply

[Master](../MASTER-PLAN.md) §§5, 8, 12, [role rulings](role-table-ruled.md) and the latest B2 decision apply. Enforce wrapper v2 and body-only identity except specified external signing formats. Preserve the 36-role recovery checkpoint and 39 after B3. Target **40 roles** after EconomicAnchor. Verify the registry separately from target counts. Keep the two ordered, distinct B3 reservation signatures and independent B2 pins wherever covered. Never reinterpret one as a generic authority. See [cutover items](cutover-wave-items.md) for retired Sigstore and deferred generators.

## 5. Dependencies and overlaps

| Owner | Required landed contract |
|---|---|
| w1a/w1b, w2c, w3a | Wrapper, resolver, capability, receipt and checkpoint APIs. At `crates/kernel/chio-kernel-core/src/fuzz.rs:98` baseline uses embedded verification and pushes the parsed receipt even on failure. w2c owns migration to fixed independent Receipt pins for single and NDJSON modes. Keep parsed-chain robustness separate from authenticated replay. |
| w2b, w3d | `crates/trust/chio-{did,credentials}/src/fuzz.rs` drive KeyId resolution and pinned JWT-VC/OID4VP issuer and challenge checks. Refuse embedded trust, substituted issuer, stale challenge and altered audience. Preserve registered external wire domains. |
| w2-trust-3 | Retarget `fuzz/fuzz_targets/attest_verify.rs` to TDX, SEV-SNP and Nitro with fixed test collateral. Add `model_card_verify.rs` for the pinned model-card verifier. Remove three Sigstore seeds. W7 fills missing runner and smoke coverage only. |
| w2d | Retire FROST, introduce quorum_authorization_decode and quorum_roster_link_decode. Check malformed, threshold, duplicate voter, epoch and predecessor cases. W7 reconciles both builders including ClusterFuzzLite. |
| w2-sweep-2/4, w2e, w3e | Eval and worker, credit instruction and approval APIs precede shared entry changes. Verify retirement of the worker-capability row on the actual branch. c18fb537ed still includes it. |
| w4-platform | `crates/platform/chio-commerce-order/src/fuzz.rs` keeps raw and fixture-resign modes under pinned Receipt with slot and action checks. Preserve `scripts/gen-commerce-receipt-fuzz-seeds.py` layout and deterministic drift check. |
| w4-sweep | `crates/economy/chio-anchor/src/fuzz.rs` and anchor_bundle_verify stay. Both bundle and inclusion IDs survive as unsigned containers. Require nested receipt, checkpoint, inclusion, target and operator verification with independent pins. An unsigned container cannot authorize publication. |
| w5-control-plane | Retire `crates/platform/chio-control-plane/src/security/active_response_authority/fuzz.rs` with the request/response flow and daemon. No remaining ActiveResponse submission is exercised by this forwarding bin. Preserve independent submission and lifecycle tests. |
| Wave 8 and final buildable wave | Coordinate signed vectors, corpus provenance, metadata hashes and embedded fixtures. Preserve malformed and promoted regression coverage. Final wave owns workspace generators. Record skips in the PR. |

## 6. Must not change

Do not weaken `MINIMUM_SEED_COUNT = 3`, budget refusal, affected-target selection, sanitizer configuration, crash retention, lock checks or timeout and RSS gates. Never accept an input because it provides its own valid key. Signed and unsigned forms cannot silently fall back to one another. No retained decoder for retired IDs. No deletion of a unique regression without a documented equivalent on the surviving surface or explicit retirement approval.

## 7. Tests

- #2054 `fuzz/tests/smoke.rs` remove `frost_round2_envelope_smoke` with w2d, replace with `quorum_authorization_decode_smoke` and `quorum_roster_link_decode_smoke`. Add `model_card_verify_smoke`, `builders_match_bins_and_smoke_posture` and `positive_seeds_reach_pinned_verifiers`. Assert verdicts in constructed cases. Seed iteration alone measures panic resistance.
- #2054 `fuzz/fuzz_targets/frost_round2_envelope.rs`, `fuzz/src/entries/frost_round2_envelope.rs` and 20 seeds retire through w2d. #2054 `fuzz/fuzz_targets/response_authority_protocol.rs` and six seeds retire with w5 coordination. The latter is binary-only at baseline. Remove stale smoke posture rows.
- `fuzz/src/entries.rs` add `worker_result_rejects_foreign_authority`, `handshake_rejects_other_pinned_peer`, `eval_bundle_refuses_untrusted_receipt`. In `fuzz/src/entries/settlement_approval_witness.rs` retain `valid_seeds_reach_artifact_issuance_and_replay_refusal` and add `instruction_refuses_approval_key`. Add `checkpoint_refuses_foreign_receipt_log` and `capability_cannot_verify_as_receipt` in `fuzz/tests/smoke.rs` via extracted reusable entry helpers.
- `scripts/tests/check-fuzz-manifest-selection.test.py` add `pq_shared_source_selects_all_consumers` and `retired_target_is_never_scheduled`. Include missing, duplicate, unmapped and partial selection negatives.

## 8. Acceptance evidence

Build lane only, with pinned nightly and cargo-fuzz 0.13.1. Run from repository root after corpus refresh. Capture exact SHA and full logs. Use an isolated copy of each corpus for bounded replay.

```sh
set -eu
cargo metadata --locked --manifest-path fuzz/Cargo.toml --format-version 1 --no-deps >/dev/null
cargo +nightly test --locked --manifest-path fuzz/Cargo.toml --lib --test smoke --all-features
python3 scripts/tests/check-fuzz-manifest-selection.test.py
python3 scripts/gen-commerce-receipt-fuzz-seeds.py --check
bash scripts/check-corpus-metadata.sh
bash -n .clusterfuzzlite/build.sh
bash -n fuzz/oss-fuzz/build.sh
tmp=$(mktemp -d)
python3 - <<'PY' > "$tmp/bins"
import tomllib
with open("fuzz/Cargo.toml", "rb") as f:
    bins = tomllib.load(f)["bin"]
assert len(bins) == len({b["name"] for b in bins}) == 37
for b in bins:
    print(b["name"], ",".join(b.get("required-features", [])))
PY
while read -r target features; do
  cp -R "fuzz/corpus/$target" "$tmp/$target"
  cargo +nightly fuzz build --sanitizer address --features "$features" "$target"
  cargo +nightly fuzz run --features "$features" --sanitizer address "$target" "$tmp/$target" -- -runs=0 -timeout=25 -rss_limit_mb=2048
done < "$tmp/bins"
git diff --exit-code -- fuzz/Cargo.lock
```

Require zero exits, all inventory and positive/refusal tests executed, selection cases passed, no commerce drift, `check-corpus-metadata: ok` over 37 corpora, all 37 ASan binaries built and nonempty corpora replayed without crash, timeout, sanitizer error or lock drift. Replay is a smoke gate. Separately require changed-target and full container evidence and the budget-authorized scheduled runs under the workflow limits. Report blocked or skipped jobs explicitly.

## 9. Unverified

Hold final acceptance for actual registry retirement and 40-role projection, merged owner APIs, any target delta, standalone lock resolution, regenerated seed provenance and runtime reachability. Baseline hashes cannot establish signer identity, validity, resource headroom or sanitizer success. No run or release claim.
