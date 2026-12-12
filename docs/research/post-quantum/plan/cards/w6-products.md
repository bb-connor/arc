# w6-products: API Protect, hosted finding, MERCURY and Wall

## 1. Goal

Port the six product packages to the frozen signing and verification contracts. Each signing operation needs configured role custody and each trust decision needs an independent pin for its purpose and holder. Refuse unsupported operations before publishing a receipt, qualification, readiness claim, export or alert.

## 2. Branch

Use `pq/w6-products` off integrated `project/pq-cutover`. Stack three reviewable commits in the order below. Record the integrated parent SHA, Step 1 ledger and exact package list. Hold the hosted commit on section 9 and prepare independent work meanwhile. No merge or release by the author.

## 3. Files and crates

Source anchors below are relative to `crates/products/` at `2949907fc5`. Refresh against the integrated parent. `crate-migration-order.md` rows 236, 238-240 and 242-243 assign six packages, with 72 + 2 + 4 + 0 + 5 + 11 = 94 mechanical hits. These counts include tests and miss indirect signers. Use `skel-w6-products.md` section 2 for the baseline inventory. The skeleton's main-branch roles and deletion conclusions are superseded.

### Commit 1. chio-api-protect

Paths under `chio-api-protect/src/`.

- `proxy/config.rs:46-50,101-109`, `proxy/evidence.rs:7-26,55`, `proxy/state.rs:74,154,174,447,492-507,707`. Replace the single file/inline seed and random fallback, even in non-durable mode. Load distinct enrolled Receipt and Capability signers through the W3 role directory and one immutable authority snapshot. Refuse missing, reused or misbound keys at startup. Keep secrets redacted. Remove automatic issuer, threshold approver, receipt and settlement trust derived from local signing keys. Obtain each from independent configuration for the correct role and operation. Re-sign the SQLite projection as `chio.receipt.v1` under Receipt and check its body identity before persistence.
- `evaluator.rs:91-120,233-240`, `proxy/mediated.rs:96-125`, `proxy/receipts.rs:23-50`. Install the migrated HTTP authority and kernel with explicit issuer trust. Issue manual and evaluated `chio.http-receipt.v1` under Receipt. Supply any required local retry Subject independently. Never add the Receipt key as a CA to make the mediated path work.
- `proxy/sidecar.rs:269-281,592-600` issue `chio.capability.v1` under Capability, and `:422-450,1148-1179` sign HTTP and tool receipts under Receipt. Bind the issuer or kernel field to the actual signer. At `:1213-1257` parse canonical `pk1.` public keys and use the frozen capability ID helper. Keep the presenter-bound random handle separate from the ID. `proxy/approval.rs:196,384-389` binds requester to subject and verifies the governed approval token under the expected Subject, pending request and clock. `proxy/stop_routes.rs:19` uses the frozen host identity representation. Preserve the canonical spec digest pin in `proxy/spec_authority.rs:28-35,88`.
- Coordinate `proxy/sidecar.rs:73-101,828-1032` and the receipt resolver in `proxy/state.rs` with W5V commit 2, the sole owner of these hunks. Exercise both verification routes through that patch. `proxy/retention.rs:182,191,251,256` is test code. Supply distinct Receipt and Checkpoint fixtures there.

### Commit 2. Hosted finding

- `chio-finding-market-canary/src/main.rs:945-1009,1022-1076`. Remove the worker-capability check and kernel-key shortcut in lockstep with W2 B4. The current provisioner calls `store.put_job` on supplied input. A read-back of its own insert cannot establish server authority. Lead 23:43 ET requires a separately authorized market-server row consumed exactly once. Require an atomic single-use claim even on concurrent retries. Require independent issuance, exact pending row, one enabled tenant, matching tenant/job/kind, canonical request and payload digests, profile revision, candidate SHA, nonce, queue isolation and a single attempt enforced by config. Refuse absent, stale, substituted or already consumed rows. Never fall back to a direct insert or a caller-supplied digest.
- Same file `:536-585`. The skeleton misses `chio_finding::verify_finding` at line 562. Verify `chio.finding.v1` against the independently pinned seller Subject before selecting or publishing. Preserve canonical private files, uniqueness, expiry, common issuer and nonce-based selection. The local path list named `NetworkFindingPool` grants no reservation or purchase authority.
- Same file `:1115-1160,1181-1188`. Verify `chio.finding.worker-attested-result.v1` with the enrolled worker's AttestationAuthority for this tenant, job and request. Check the inner result digest, nonce, worker binary, Firecracker, jailer, kernel and rootfs measurements, enforcement, artifacts and closed diagnostics before qualification. Retire the D2 signed canary observation with its profile and CLI owners. Preserve the network canary's TLS and tenant isolation checks.
- `chio-finding-market-server/src/main.rs:121-132,215-217,346-407`. Resolve independent Receipt and GovernanceAuthority pins for kernel receipts and market penalties. Keep API pepper separate. Lead 23:43 ET requires independent target measurements or refusal. The baseline duplicates a projection digest and writes zero lag, differences and security counters. Require independently measured source and target at the bound tenant, authority, epoch and revision, with actual counters. Fail on absent measurements, stale state or incompatible mutation state. Preserve snapshot/conflict retry limits. Sign `chio.finding.hosted-replication-check.v1` only with the dedicated replication AttestationAuthority. Replace the AuthorityStatus loader and the append call's signer-derived pin. Verify through the independently provisioned store resolver. Do not report replication readiness on refusal.
- `chio-finding-worker/src/main.rs:127-144,178-196,481,581` (package `chio-finding-worker-daemon`). Check the configured worker executor, custody, active worker pin, tenant scope and runtime preflight before recording Signer ready. Propagate custody and signing errors. Require the platform executor's checked result before release. Keep tick telemetry unsigned. The daemon has zero map hits yet carries the readiness decision.

### Commit 3. MERCURY and Wall

- `chio-mercury/src/commands/shared/builders.rs:30-66,100,147,188-212`, `core_cli/exports.rs:55,64,83,110,296,316,333,459-503`, `core_cli/commands.rs:18,48,57,91,97`, `assurance_release/assurance_suite.rs:15,51` and `assurance_release/trust_network.rs:148` under the same commands directory. Replace pilot key generation, `run_kernel_key_set` and self-populated `VerifierTrust`. Supply enrolled Capability, Subject identity, Receipt and separate Checkpoint bindings. Load independent Receipt and Checkpoint pins for package, release and assurance verification. Reject unsupported trust-file members. Use the W4 verified ordered identity projection for package comparison. Preserve Merkle membership and bundle-manifest checks.
- `chio-wall/src/commands/evidence.rs:13-75`, `chio-wall/src/commands.rs:360-420,937-941,1168-1182` and `chio-wall/src/commands/siem_pins.rs:16-68`. Use the same purpose separation for capability, subject, receipt and checkpoint creation. Require 1 to 64 unique canonical pins in `CHIO_SIEM_TRUSTED_KERNEL_KEYS` for alerting. Refuse malformed, duplicate and unknown keys. Untrusted metadata must never trigger a page.
- Both product exporters must consume the migrated control-plane export API with independent input verification and a configured Receipt signer for `chio.evidence_export_commitment.v1`. Remove the assumption that one supplied kernel key authenticates both the input and output. Verification-only commands need public trust material alone.

## 4. Plan corrections that apply

Apply MASTER-PLAN sections 3, 5.1, 5.2, 5.4, 6 and 12 (WS1, WS2, WS5, WS7). Use the B3 39-role checkpoint and approved B2 EconomicAnchor follow-up (40-role target), typed wrappers, canonical body bytes and frozen body identities. Resolve unknown IDs and wrong roles before cryptographic verification, then enforce exact holder pins even within a role. No embedded-key trust, raw-key hex compatibility or envelope-derived stable identity. Observe `cutover-wave-items.md` F9 and the one-seed ruling. D2 deletions in `f2-commerce-finding.md` require coordinated registry removal even where a provisional Subject row remains. B4 in `w2-sweep.md` governs worker job authority. Apply the 23:43 ET W6 ruling throughout. Use preprovisioned per-process role directories and independent revocation roots. Never create a random kernel authority.

For S-3 require separate FindingPool reservation and independently enrolled Subject purchase-record keys, each with its own status check. Bind the latter to the configured purchase authority and verify buyer and payer consent separately. Hold purchase qualification until the coordinator, profile, challenge and offline verifier agree. The hosted product consumes this contract through the provider crates.

## 5. Dependencies and overlaps

- Wait for W1 role registry and suite, W2 store/worker B4, W3 custody, W4 kernel and platform, W4 sweep (Mercury core and SIEM), W5 control plane and hosted edge. Consume their interfaces without changing provider crates. Coordinate W6 CLI flags, profile callers and W5V's Wave 6 verification patch on one parent.
- Cross-check `crates/platform/chio-finding-worker/src/{protocol,executor}.rs`, `crates/platform/chio-finding-market-store-postgres/src/replication.rs`, `crates/platform/chio-control-plane/src/trust_control/finding_hosted_profile.rs` and `crates/platform/chio-control-plane/src/evidence_export.rs:489-503,874-917`. Escalate any remaining self-pin or missing resolver to that owner. Keep the platform worker and product daemon package names distinct.
- Preserve Phase A fixes on rebase, including a8ae-1 and a8n. The migrator, hosted MCP, proof room, shared fixture build script, registry and W8 fixture regeneration are outside this card. Follow the README lock and coverage pin rule if dependencies or Rust file membership change.

## 6. Must not change

Preserve the single-replica restriction until its separate release gate clears. Capability validation remains diagnostic only. HTTP projection refuses unsupported restrictions and mediated evaluation retains budget and nonce enforcement. Both receipt verification routes require expected semantics, identity and trust, and can return only typed signature verification or refusal here. No bare validity boolean or archive promotion. Preserve retention, tenant isolation, replay checks and transport boundaries. No legacy readers, generated fallback keys, fixed secrets in binaries or public venue support.

## 7. Tests

Add in existing files under `crates/products/`. Exercise refusal before effects and a matching positive case with independent configured test authorities for every path.

| Path | Required regressions |
|---|---|
| `chio-api-protect/src/proxy/state.rs` | `api_protect_refuses_one_seed_for_receipt_and_capability`, `api_protect_without_seed_refuses`, `local_signing_key_does_not_enroll_an_approver` |
| `chio-api-protect/src/proxy/sidecar.rs` | `both_mint_routes_use_capability_and_both_receipt_formats_use_receipt`, `wrong_subject_or_unpinned_issuer_refuses_before_persist`. Run W5V route tests alongside these. |
| `chio-finding-market-canary/src/main.rs` | `canary_refuses_unpinned_finding_issuer`, `canary_racing_claims_consume_one_authorized_row_once`, `canary_refuses_self_inserted_or_replayed_job`, `canary_requires_bound_payload_and_one_attempt`, `canary_refuses_other_worker_or_changed_measurement` |
| `chio-finding-market-server/src/main.rs` | `unmeasured_target_cannot_attest_replication`, `replication_refuses_status_or_worker_signer`, `measured_divergence_cannot_report_clean`. |
| `chio-finding-worker/src/main.rs` | `worker_missing_or_wrong_custody_never_ready`, `failed_result_verification_never_releases_output` |
| `chio-mercury/src/commands/core_cli/exports.rs` | `mercury_without_seed_refuses`, `export_cannot_pin_itself`, `checkpoint_substitution_fails_even_with_valid_receipts` |
| `chio-wall/src/commands.rs` | `wall_without_seed_refuses`, `untrusted_receipt_metadata_cannot_page` |
| `chio-wall/src/commands/siem_pins.rs` | `siem_pins_enforce_unique_canonical_keys_and_bounds` including 0, 1, 64 and 65. Preserve a1b's prior removal of the obsolete classical test (#2054). |

Port remaining tests in place. No guarded test removal or rename planned here. Cite #2054 on the same line as each affected path if that changes.

## 8. Acceptance evidence

Build lane only, on the integrated candidate with frontier tooling from `8289ac7a64` (absent on the source baseline). Capture SHA, exit codes, named test counts and failures for each package.

```bash
set -eu
git rev-parse HEAD
git diff --check project/pq-cutover...HEAD
cargo fmt --all -- --check
for package in chio-api-protect chio-finding-market-canary chio-finding-market-server chio-finding-worker-daemon chio-mercury chio-wall
do
  cargo test --locked -p "$package" --all-features --all-targets
  cargo clippy --locked -p "$package" --all-features --all-targets -- -D warnings
done
python3 scripts/check-pq-cutover-frontier.py validate
```

Require zero exits, clean formatting, every applicable named regression executed and green, zero test failures, no lint warnings and `frontier: valid rows=N` with the integrated row count. A filtered or zero-test pass does not count. Record this additional source check on committed HEAD.

```bash
set -eu
for product in chio-api-protect chio-finding-market-canary chio-finding-market-server chio-finding-worker chio-mercury chio-wall
do
  if git grep -nE 'SignedFindingWorkerCapability|sign_job_capability|run_kernel_key_set|is_weak_ed25519|to_chio_receipt_with_keypair' HEAD -- "crates/products/$product/src"
  then
    exit 1
  else
    test "$?" -eq 1
  fi
done
```

Expect silence and exit zero. Independently inspect loaded authorities, all production generation sites and store write callers. Match each test-only exception to its compilation guard. Require an authenticated enqueue and isolated worker integration trace before claiming qualification. Unit results alone establish no hosted acceptance.

## 9. Unverified

- **Held.** B4 approves server-issued rows. The canary's baseline direct store write contradicts that requirement. Hosted owners must prove the approved exact-job issuance path, restricted writer and atomic one-time claim. No external worker-capability issuer was established by the scoped search.
- **Held.** Prove independent target measurements or enforced refusal under the S-4/F9 decision. Attach S-3 cross-owner evidence for purchase qualification. Confirm the frozen inner result digest with S-5 and verify both D2 removals across store, profile, registry and CLI before dispatching the hosted changes.
- Confirm integrated role-directory inputs, local retry Subject custody, merged verification routes and final provider signatures at rebase. No runtime, database, KVM, hosted or build evidence is claimed by this card.

## Review bar

An independent reviewer traces each authority from configuration to use, swaps two same-role holders and two different roles, and confirms refusal before effects. Recheck that the verifier, job issuer and target measurement have independent provenance. Keep unresolved hosted paths blocked.
