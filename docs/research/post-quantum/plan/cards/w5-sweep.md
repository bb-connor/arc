# w5-sweep | Proof Room, runtime, capture, replay and benchmarks

Status: design and acceptance card. No implementation or build evidence is implied. Work only on the lead-designated cutover stack. See [source inventory](skel-w5-sweep.md), [owner map](../crate-migration-order.md), [role table](role-table-ruled.md) and [deletion checks](../deleted-id-reachability.md).

## 1. Order and scope

The map assigns seven packages, 61 initial hits. The map wins over the earlier wave 7 assignment of replay-corpus. Source references below use ARC `2949907fc5` and paths relative to each package unless noted. Role checks use `9897f9d648` (36 roles) and the separate B3 commit `c18fb537ed` (39 roles). Static comparison found 288 native single-role ids, two custody ids, 40 unsigned bodies and 121 pending removals at B3. Preserve these two checkpoints. Lead B2 at 23:43 ET adds EconomicAnchor as role 40 in a separate change. Recompute on the integrated ref. No use of Capability or Subject for an anchor-view, state-batch or effect-dispatch-commit. Require the namespace, epoch, anchor and key from independent policy before crediting any such evidence. D2 vendor and CR-1 holder registrations are separate changes. A proposal or a registry row alone grants no signing authority.

| Unit | Map depth and owner | Prerequisites and hold |
|---|---|---|
| 1 | 18, `crates/products/chio-proof-room` (32 hits) | w1a/b, w1-sweep, w2-sweep, w2-trust, w2e, w3-sweep, w4-platform. Coordinate the early manifest edit with w3-sweep. Freeze trust roots, receipts, passport and DSSE first. Require the B9 and first-run contracts from section 2 on both producer and verifier. |
| 2 | 19, `crates/kernel/chio-runtime` (2) | w1a/b, w2-sweep, w2-trust, w3a-0 and w3a, w4-kernel, w5-store-sqlite. Retained treaty and store tests run on that combined tree. |
| 3 | 19, `crates/kernel/chio-runtime-harness` (6) | w1-sweep, w1a/b, w2d, w3a-0 and w3a, w3d, w3-sweep, w4-kernel, w4-trust, w5-store-sqlite. Coordinate D2 and N6 with w4-trust-5 gates A to C and w6-cli. |
| 4 | 19, `crates/trust/chio-tee` (7) | w1-sweep, w1a/b, w2-trust-1 frame types and w5-store-sqlite. Confirm the seed reader and signing body API in section 4 before implementation. |
| 5 | 20, `crates/trust/chio-replay-corpus` (13) | Unit 4, w1a/b, w2-trust-1 and w2-sweep-2. Coordinate frame callers with w6-cli and the corpus gate with w7 and w8. |
| 6 | 19 then 20, `bench/chio-loadgen` (1), `bench/chio-chaos` (0) | w1a/b, w3a-0 and w3a, w3d, w5-store-sqlite. Land loadgen first. Chaos has a real signing path despite zero map hits. |

Before each removal, apply [Step 1](README.md#deletion-step-1-chio-lead-rule-2026-12-12) on the candidate, including typed consumers, SDKs, examples, demo, CI and release scripts. Record per-id sites and disposition in the PR. Stop on a live signer or D1 production verifier and refer it to lead. A D2 verification path affecting an authorization or payment decision with supplied keys also goes to lead immediately. Record public cuts in owner question 19. Keep surviving bodies as enforced `unsigned-body` and delete only the retired signing path. Coordinate the last consumer and shared definition in one change.

## 2. Unit 1 | Proof Room

### 2.1 Trust and identity

1. `src/verified.rs:18` requires all three verification options, and `src/server.rs:220-226` sends uploads through the public verifier. Preserve that invariant on every public route. `src/bundle_a.rs:394` disables three checks for negative descriptors and `src/fixture_b.rs:1303` skips one for fixture inspection. Separate fixture diagnostics from verified output. No unchecked result, including the branches in `src/source_verifier.rs:1082,1286`, can construct a verified bundle or satisfy a claim. Re-run the full verifier before success. Reject unknown schemas, duplicate JSON members, untrusted paths and oversized uploads before expensive work. Retain the 32 MiB upload limit at `server.rs:232-239` and measure the regenerated largest positive.
2. Replace raw hex sets in `src/lib.rs:141-199` with per-purpose, independently configured role pins. Resolve a KeyId against the expected holder and role before verifying. No embedded key, label, report or manifest entry grants trust. Missing or wrong-role pins yield `UnresolvedSigner { role }` before signature verification. Keep invalid signatures distinct. Follow the wire gate in order: exact encoded byte length, expected label, canonical unpadded base64url including trailing bits, decoded length, key validity. Never normalize. Test wrong length plus wrong label together.
3. Apply [f2-proof-bundles](f2-proof-bundles.md) to the passport and first-run trust roots, both ProofBundleIssuer. At `bundle_a.rs:541-574,886-920` remove capability-proof and guard-report requirements, graph nodes and derived claims together with the CLI producer. Require the one signed trust-roots artifact and exact graph binding. Verify its signer independently, require membership in its strictly sorted 1..16 unique roots and enforce the expected trust domain. Remove `key_digest`, hex key ids and implicit signer lookup. Keep semantic identity over canonical unsigned bodies distinct from the file hash over exact delivered bytes. Re-signing preserves body identity and requires new file pins.
4. **B9, approved 23:43 ET.** `bundle_a.rs:838-920` intersects declared roots with configured DSSE signer keys. Reusing a ProofBundleIssuer key for ExemptDsse violates separation. Add a separate signed `dsse_signer_ids` list of 1..16 unique ascending KeyIds to the trust-roots body, disjoint from its issuer set. Require each detached signer in that list and in the independent ExemptDsse pins. Verify every entry, reject an empty set or duplicates. Coordinate f2, CLI collect/export, quickstart trust configuration, schemas and fixtures together. Use `chio.proof-room.bundle.v1` as the single DSSE payload type per the exempt registry, replacing the MIME literal at `lib.rs:60` in producers and verifiers simultaneously. Keep the manifest schema check separate. Verify DSSE PAE over the exact manifest bytes with exact path and SHA-256, never a native wrapper. No generated signer on missing configuration. Refuse an omitted list, a repeated id, unsorted ids, more than 16 ids, a signer declared only on one side, or a valid signature over another payload type.
5. `bundle_a.rs:42-122,517`, `bundle_b.rs:28-45` and `source_verifier.rs:13-69` must derive claims and verdicts from actual verification of the bound members. An unsigned report is display material only. Compare its claims and verdict to the reconstructed result and refuse a mismatch even with a recomputed manifest hash and a trusted manifest signature. The doctor, upload, UI and release scripts must all exercise verification. Coordinate `scripts/check-chio-proof-room-release-truth.sh` and `scripts/check-chio-proof-room-docker-quickstart.sh` with the script owner.

### 2.2 Receipt matrix

Replace the projected `chio.proof-room.receipt-evidence.v1` and `chio.runtime.terminal-receipt-signature.v1` path at `src/receipt_coverage.rs:72-230` with full typed `chio.receipt.v1` verification. Check manifest digest, expected kernel Receipt key trusted at query time (a8ab), receipt id, action, capability, tenant where present, policy hash and signed decision against the expected case. Reject duplicate categories or reused receipts. A valid foreign receipt with matching file hash fails. Verify independent receipt signatures even when the bundle signature passes. For historical checkpoint evidence apply S-S4: require the exact Receipt `receipt_key_log` coordinate covered by both signatures and a consistent trusted history. No promotion via a later head, another log or the receipt count.

**Matrix approved 23:43 ET.** `lib.rs:859-863` requires allow, denial and failure categories. `receipt_coverage.rs:267-282` requires actual allow and denial artifacts in a full matrix and permits a reasoned failure exclusion. The native `crates/core/chio-core-types/src/receipt/decision.rs:16-35` has Allow, Deny, Cancelled and Incomplete. Require mediated-decision receipts with Allow and Deny respectively. Preserve an explicit failure exclusion with a nonempty reason and no artifact or status until a signed failure discriminator exists. Never infer failure from a status string or relabel cancellation, incompleteness, advisory evaluation or an observation. Remove claims implying failure coverage when excluded.

### 2.3 Family checks and embedded fixtures

| Site in `src/` | Required disposition |
|---|---|
| `source_verifier.rs:633-641,983-1086,1246-1293` | Pin passport issuer and Checkpoint separately. Verify the signed root and authenticated paths before using unsigned graph, claim set or report bodies. No preview bypass. |
| `source_verifier.rs:290-395,513-543,920-925` and `fixture_a.rs:862-1055` | Follow f2 and the migrated family APIs. Keep independently pinned Receipt, Swarm, ProofBundleIssuer and Checkpoint verification for retained members. Remove obsolete runtime-security, risk and commerce signature checks with their claims, fixtures and trust inputs. Never pass a deleted family by skipping its only check. Keep external webhook authentication separate. |
| `source_verifier.rs:567`, `fixture_a.rs:959` | w2e-4 retains the unsigned public settlement bundle header and removes bundle and oracle signatures. Reverify its signed members, pinned beneficiaries, chain and contract context, finality and independent head. Enforce the w3e B8 hold evidence when required. Refuse stale or missing evidence. |
| `crypto_context.rs:46-52,168-183`, `fixture_b.rs:645-680`, `Cargo.toml:33` | Remove the BBS feature request atomically with w3-sweep's manifest change. After buyer proof, remove BBS self-registration, projection branches and claims. Validate inherited disclosure bodies as unsigned. N6 verifies whole receipts and the authorized Subject presentation with nonce and audience. No selective-hiding claim. |

`build.rs` includes `crates/products/proof_fixture_build.rs:7-64`. The shared builder sorts and embeds bytes, without validating signatures. Room embeds `fixtures/proof-room/first-run/single-call-authority` (57 files at the pin). CLI embeds top-level fixture directories except `public-stages`. The full source tree has 7,312 files including non-embedded content. Inventory additions and deletions by path and family. Coordinate the generator with w6-cli, regenerate via w8 from approved fixture keys, rebuild both binaries, and replay disk and embedded bundles. Check positive and negative descriptors, schema and manifest pins, catalog files and release checks. Do not copy an obsolete fixture back to preserve the baseline count. Stable unsigned identities must survive a second signing. Exact signed file bytes are checked against that run's pins.

## 3. Units 2 and 3 | Runtime and harness

**Runtime.** In `src/lib.rs:89-93,121-126,217-266` remove the peer weights and pheromone aliases and readers, the signed admission report type, signer, signed serializers and verifier. Retain ordinary admission report JSON for diagnostics and the signed verifier trust bundle parser. Require the w4-kernel OperatorConfig resolver and issuer pins for that bundle. Reject signed legacy reports. Keep the admission report's unsigned registry disposition aligned with w4-kernel B3. An absent destructive gate must deny, including on resume. An operator's report flag cannot change a decision.

`src/stores.rs:106-111,501-509,703-717` forwards trust checks. Trace through `chio-runtime-core/src/store/sqlite/admission_replay.rs:53-58`, `treaty_epochs/authorization.rs:210-257` and `treaty_epochs/storage.rs:126-148`. The retained path loads a pin, parses with `treaty_epoch_from_wire` and checks digest, verifier, treaty and sequence. Preserve that verification under the treaty-specific OperatorConfig pin, exact source qualification, linked history, participant identities and evidence bindings. Test reload after a valid re-sign, a corrupt signature with unchanged body, substituted source or authority and an old epoch. No DB row, wire hash or cached success replaces verification.

**Harness.** At the pin `src/lib.rs:60-93` consumes static packages and reports. Transitive CLI callers include `src/cli/chio/dispatch/runtime/loopback.rs:20,29`, `src/cli/dispatch/proof/fixture.rs:2197` and `src/main_tests_parsing.rs:608`. Remove the product dependency at CLI `Cargo.toml:32` only with the last consumer. Migrate reusable scenario checks into the test-only path coordinated with w4-trust-5. Remove production fixture constructors, fixed seeds, copied reports and loopback signing from the library. No production feature that restores a test authority. Keep the map row until downstream compilation and test ownership are recorded.

- `kernel.rs:85,150-251,385,446,517,570`: issue fixture capabilities under Capability, resolve the Subject separately, load OperatorConfig verifier pins independently, remove peer weights, pheromone policy and query signing. Use the migrated federation handshake, distinct Receipt, FederationIdentity and bilateral ExemptDsse keys. Delete the per-step Ed25519 backend, raw agent key and release-linked fixture secrets.
- `treaty.rs:61,159,311`, `buyer_closure.rs:244`: sign epoch under OperatorConfig, receipts under Receipt and bilateral evidence under the two independent ExemptDsse participant pins. Require expected participants, treaty, exact receipt subject, approved governance and lineage. Verify the regenerated package in `proof_assembly.rs:174` and `proof_parity.rs:35`. A caller-supplied positive report over different members must fail.
- **Hold removal for buyer proof.** Run both buyer paths on the same isolated candidate per w4-trust-5. D2 requires the separate Subject-signed vendor statement, exact workflow and capability, canonical result excluding signatures and sidecars, each required distinct vendor and every threshold. N6 requires fresh nonce, intended audience, authorized holder and complete verified receipts. Positive and negative results precede the joint removal of loopback, old workflow signing, BBS features and CLI surfaces. No dual reader. Recheck on the integrated ref. Do not delete the harness as a package without confirming all its consumers and obtaining a revised map.

## 4. Units 4 and 5 | Capture and replay

**Capture.** `chio-tee/src/main.rs:78-96,155-178` currently accepts inline seed text, `generate` and an untyped seed file. Replace with a configured tenant-specific CaptureFrame signer from the approved w8k role-bound file loader. Require the configured tenant, expected key identity and CaptureFrame binding before opening the runner. Do not depend on a higher-layer control-plane crate for a utility loader. Use the approved shared lower-layer bounded, zeroizing reader. Refuse unsafe permissions, symlinks, wrong ownership and file identity drift. Require its actual implementation before consuming it. No fallback, generation, key logging or reuse of the tenant at-rest key. Keep persistent blob encryption requirements and redaction unchanged. Remove the `fips` feature in `Cargo.toml:11-16` with its caller in `.github/workflows/chio-tee-fips.yml` if not already gone in preparation. Replace the obsolete feature smoke with normal frame checks.

- `capture.rs:70-93`: consume the a8c event-id change. Draw ten entropy bytes directly from a fallible OS-backed source for the 80 random bits. Keep the 48-bit time field. No signing key as entropy and no zero fallback. Propagate failure before recording an event.
- `capture.rs:174-190`, `runner.rs:256-257,377-383`: remove placeholder signatures, local base64 framing, fixed 32-byte public-key return and direct wrapper calls. Expose KeyId. Sign the frozen body with the w2-trust-1 CaptureFrame signer for `chio.tee-capture-frame.v1`. The signer field, if frozen into the body, must match the externally pinned tenant. Serialize the final `sig1.` signature exactly once. Check frame byte limits after encoding. Verify before writing. **API dependency.** Require a separate unsigned body constructor and a sealing operation in the frame crate before implementing the caller. Do not invent a valid-looking signature to build the input.
- `runner.rs`, `tap.rs`, CLI and persistence tests must cover missing, malformed and swapped tenant credentials, byte limits, failed signing without append, redaction failure and spool backpressure. Keep independent test authorities. Verify both signatures on one re-signed body without comparing signature bytes.

**Replay corpus.** `src/dedupe.rs:8-44` and `src/fixture_writer.rs:159-205` accept ordinary frames. Require a verified frame for each input before deduplication, bound to one independently trusted tenant and capture scope. A malformed duplicate must fail even if a later valid record would replace it. Retain last-wins order by final occurrence, SHA-256 of canonical invocation, re-redaction, the stripped canonical receipt stream, exact fixture layout and checkpoint/root recomputation. The stripped record is a derived replay input, never a signed native receipt. Replace the placeholder at `fixture_writer.rs:501` with a real verified fixture and migrate `chio-cli/src/cli/replay/bless.rs:49` through its owner.

**D1 check.** `src/audit.rs:149-190` signs, verifies and writes `chio.tee-bless-audit.v1`. The library re-exports it, and `tests/audit_log_entry.rs:94-133` exercises the path. Focused reads found no `TeeBlessAuditEntry` or `write_tee_bless_audit_entry` use in CLI, arena, replay gate or scripts. Complete the Step 1 caller check at the candidate. If clean, retire this API and associated registry row, stale docs and test, adding a refusal test. The CLI's fixture writer and the replay gate's independent bless audit log must survive.

**Goldens.** Coordinate the 50 checkpoint files under `tests/replay/goldens`. w2-sweep-2 owns the driver changes, w5-sweep owns the migration and validation handoff, w8 owns the coordinated regeneration. Both `tests/replay/src/gate.rs:638-665` and the independent `tests/replay/tests/golden_byte_equivalence.rs:136-201` encode a raw issuer key. Update both to a fixture-derived ML-DSA-87 KeyId, keep fixed nonce index and clock and recompute the root over canonical receipt then canonical checkpoint. No hedged signature belongs in these byte-equivalence inputs. Regenerate through the guarded `scripts/bless-replay-goldens.sh` process on the approved branch with its rationale, audited log and compatibility record. Never hand-edit outputs or disable the bless gate. Remove the temporary wave 8 ignore and run all 50. Keep the w2-sweep B6 manifest change held until reviewed in-tree SHA-256 pins actually validate the external corpus. A downloaded manifest or unpublished zero pin cannot authorize data.

## 5. Unit 6 | Bench-only identities

At `chio-loadgen/src/stack.rs:86,136-145,247` replace the ad hoc kernel key with isolated benchmark KernelAuthorities. Issue only for the benchmark Subject, separate from Capability and Receipt. Use the migrated subject KeyId representation in `agent_id`. Verify actual successful dispatch before measuring. Preserve the SQLite writer health wait, memory-store rejection for gates, configured deadlines and open-loop pacing. Keep all benchmark authorities outside product configuration and report setup costs separately from the measured interval.

At `chio-chaos/src/lib.rs:109-130` generate a dedicated benchmark Receipt identity once per configured victim run, supply the expected public pin independently to the checker and pass the signer into the workload. Preserve `unique`, time ordering and post-flush acknowledgement semantics. Verify recovered receipts against the expected signer, including after process restart. A durable acknowledgement with a missing, altered or foreign record fails. Run the `chaos-victim` feature only in its isolated test command. No product build may enable SQLite chaos hooks.

## 6. Acceptance and evidence

Required new regressions below are proposed names. Add them to the named suites and run each suite unfiltered. Record executed and ignored counts, exact Git head, lock digest, target, feature set, commands and exits. A zero-match filter, a compile-only result or a stale fixture pass cannot close a unit.

| Package and target | Required cases |
|---|---|
| proof-room library and `minimal_passport_fixtures` | `trusted_distinct_dsse_and_proof_issuer_verify`, `declared_unpinned_dsse_key_is_refused`, `dsse_role_reuse_is_refused`, `skipped_signature_diagnostics_cannot_create_verified_bundle`, `tampered_verdict_in_an_unsigned_report_is_not_trusted`, `full_matrix_requires_two_distinct_pinned_receipts`, `old_terminal_projection_is_rejected`, `wrong_payload_type_or_manifest_bytes_are_refused` |
| runtime `runtime_boundary`, `reserved_caller`, `public_surface` | `retained_epoch_is_reverified_after_reload`, `foreign_treaty_or_source_is_refused`, `unsigned_report_cannot_advance_admission`, `destructive_resume_without_gate_is_refused` |
| harness library tests and buyer suites | `runtime_package_requires_two_independent_dsse_signers`, `copied_positive_report_cannot_replace_package_verification`, `mandatory_vendor_missing_despite_threshold_is_refused`, `whole_receipt_presentation_replay_is_refused` |
| tee library and `cli` | `configured_capture_frame_round_trip`, `tenant_generate_and_inline_seed_are_refused`, `wrong_tenant_capture_frame_is_refused`, `entropy_failure_appends_nothing`, `encoded_length_precedes_label_validation` |
| replay-corpus `dedupe_lastwins`, `e2e_bless_to_replay_gate`, `reredact_stable` | `invalid_shadowed_frame_is_refused_before_dedupe`, `cross_tenant_stream_is_refused`, `verified_frames_preserve_last_wins_and_root`, `retired_bless_audit_schema_is_refused` |
| loadgen `boot`, `sustained` and chaos `store_faults`, `kernel_faults`, `kill_mid_append`, `sigterm_drain` | `benchmark_subject_matches_capability`, `foreign_receipt_after_restart_is_refused`, `every_ack_has_a_verified_durable_receipt` |

Worker lane, from the exact integrated tree, after each package's edges clear:

```sh
set -eu
for package in chio-proof-room chio-runtime chio-runtime-harness chio-tee chio-replay-corpus chio-loadgen chio-chaos
do
    cargo test --locked -p "$package" --all-targets
    cargo clippy --locked -p "$package" --all-targets -- -D warnings
done
cargo test --locked -p chio-proof-room --doc
cargo test --locked -p chio-chaos --features chaos-victim --all-targets
cargo clippy --locked -p chio-chaos --features chaos-victim --all-targets -- -D warnings
python3 scripts/check-pq-cutover-frontier.py validate
```

After regeneration require both commands below, including `all_50_goldens_match_byte_for_byte` running rather than ignored. Repeat the proof-room and CLI embedded and disk suites with the exact regenerated manifest.

```sh
cargo test --locked -p chio-replay-gate --test corpus_smoke
cargo test --locked -p chio-replay-gate --test golden_byte_equivalence
```

Review these scoped product-source checks after the relevant removals. Require exit 1 for no matches. An error is a failed gate. Keep rejection literals in separate tests.

```sh
git grep -nE 'Ed25519Backend|Keypair::from_seed|sign_runtime_admission_report|SignedRuntimeAdmissionReport|SignedRuntimePeerWeights|SignedRuntimePheromone' HEAD -- crates/kernel/chio-runtime/src crates/kernel/chio-runtime-harness/src
git grep -nE 'verify_bbs_projection_manifest|verify_selective_disclosure_with_context|PublicKey::from_hex|Signature::from_hex|verify_.*unchecked_signature' HEAD -- crates/products/chio-proof-room/src
git grep -nE 'decode_seed_low_bytes|seed_hex\(|TeeBlessAuditEntry|write_tee_bless_audit_entry' HEAD -- crates/trust/chio-tee/src crates/trust/chio-replay-corpus/src
```

Hold sign-off for absent wire implementations, buyer replacement proof, role and schema parity, regenerated fixtures and deferred cross-owner test rows. No hosted CI, release or deployment claim follows from these checks.
