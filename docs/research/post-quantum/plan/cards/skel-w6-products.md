# skel-w6-products: product crates other than chio-cli

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Read with `git -C /Users/connor/backbay/chio/arc grep` and `git show` on `origin/main`, one crate folder at a time. Paths in section 2 are relative to the crate folder. Sites inside `#[cfg(test)] mod tests` blocks, `src/tests/`, `src/*tests*.rs` and `tests/` are not itemized; each crate has a count line instead.

## 1. Crates

The crate map gives card `w6-products` six crates: `chio-api-protect`, `chio-finding-market-canary`, `chio-finding-market-server`, `chio-finding-worker` (package `chio-finding-worker-daemon`), `chio-mercury` and `chio-wall` (`crate-migration-order.md`:236-243, row count at :49). Only these six are itemized. `chio-hosted-mcp` is not in this family (card `w6-protocol`).

| Crate path | Purpose (Cargo.toml description) | Owning card |
|---|---|---|
| `crates/products/chio-api-protect` | "Zero-code reverse proxy that protects HTTP APIs with Chio receipts" | `w6-products` (`crate-migration-order.md`:236). No other card for the PQ port. Phase A cards touch it on main: a7c, a7e, a7h, a8a, a8a-2, a8a-4, a8a-7, a8c, a8g, a8h, a8h-2, a8i-1a, a8i-1b, a8i-2, a8n, a8n-2, a8t. `w5v-verification-results-server.md` commit 2 is a wave 6 row for this crate and owns `src/proxy/sidecar.rs:73-101` and `:828-1032` and the receipt signer field of `src/proxy/state.rs` (w5v line 131-132). |
| `crates/products/chio-finding-market-canary` | "Exact-job provisioner and verifier for hosted cognition-market qualification" | `w6-products` (`crate-migration-order.md`:238). No other card (a7e names it for its HTTP client only) |
| `crates/products/chio-finding-market-migrator` | "Dedicated schema migrator for the hosted Chio cognition market" | Owned by `w2-sweep` (`crate-migration-order.md`:140). Not itemized here; see the note after section 2. |
| `crates/products/chio-finding-market-server` | "Authenticated PostgreSQL cognition-market HTTP server" | `w6-products` (`crate-migration-order.md`:239). No other card |
| `crates/products/chio-finding-worker` | "Dedicated hosted cognition-market Firecracker worker daemon" (package `chio-finding-worker-daemon`, binary `chio-finding-worker`) | `w6-products` (`crate-migration-order.md`:240). No other card |
| `crates/products/chio-mercury-core` | "Typed MERCURY evidence contracts layered on Chio receipt truth" | Owned by `w4-sweep` (`crate-migration-order.md`:177). Not itemized here; see the note after section 2. |
| `crates/products/chio-mercury` | "MERCURY product app CLI built on Chio" | `w6-products` (`crate-migration-order.md`:242). No other card (a8q names `README.md:21` only) |
| `crates/products/chio-proof-room` | "Focused Proof Room quickstart server" | Owned by `w5-sweep` (`crate-migration-order.md`:224), covered by `skel-w5-proof-room.md`. Not itemized here. |
| `crates/products/chio-wall-core` | "Typed Chio-Wall control-path contracts layered on Chio guard and receipt truth" | Owned by `w1-sweep` (`crate-migration-order.md`:78). Not itemized here; see the note after section 2. |
| `crates/products/chio-wall` | "Chio-Wall companion-product CLI built on Chio" | `w6-products` (`crate-migration-order.md`:243). No other card (a1b deletes one test in `src/commands/siem_pins.rs:178-186`) |
| `crates/products/proof_fixture_build.rs` | Shared build script (109 lines), not a crate. `include!`d by `chio-proof-room/build.rs` and `chio-cli/build.rs`. Embeds `fixtures/proof-room` files into `OUT_DIR/proof_fixture_files.rs`. | None |

## 2. Crypto sites on origin/main

Where a crate has no site the search used these patterns: `.sign(`, `sign_canonical`, `sign_wrapped`, `sign_with`, `::sign`, `sign_*(`, `verify_signature`, `.verify(`, `verify_*signature`, `verify_wrapped`, `Keypair`, `SigningKey`, `VerifyingKey`, `from_seed`, `seed_file`, `seed_hex`, `load_*key`, `generate()`, `ed25519`, `p256`, `p384`, `ecdsa`, `ring::`, `RoleSigner`, `SigningBackend`, `PublicKey::from`, `trusted_*keys`, `sha256_hex`, `canonical_json_bytes`.

### 2.1 chio-api-protect

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/proxy/evidence.rs:7-26` `load_signer` | key-load | `chio_control_plane::load_existing_authority_keypair(path)` from `signer_seed_file` (`:13-15`) | |
| `src/proxy/evidence.rs:23` | key-load | `Keypair::from_seed_hex` from `signer_seed_hex` (non-durable mode only) | |
| `src/proxy/evidence.rs:24` | key-gen | `Keypair::generate()` when no seed is configured and receipts are not durable | |
| `src/proxy/config.rs:46, 48` | key-load (config) | `signer_seed_file: Option<PathBuf>`, `signer_seed_hex: Option<String>` (redacted in Debug, `:101-109`) | |
| `src/proxy/config.rs:50` | verify (trust config) | `trusted_capability_issuers: Vec<PublicKey>` | |
| `src/proxy/state.rs:447` | key-load | calls `evidence::load_signer`; stored as `signer_keypair: Keypair` (`:154`, `:707`) | |
| `src/proxy/state.rs:502-507` | verify (trust set) | own key appended to `trusted_capability_issuers`; `trusted_receipt_signers = vec![signer_public_key]` (field `:174`) | |
| `src/proxy/state.rs:492-497` | verify (trust set) | `ThresholdApprovalCollector::new(.., vec![keypair.public_key()], ..)` | |
| `src/proxy/state.rs:74` | verify (trust set) | `SettlementDrainTrust::from(kernel.public_key())` | |
| `src/proxy/mediated.rs:96-125` `build_mediation_kernel` | sign (kernel key install) | `ChioKernel::new_with_clock(KernelConfig { keypair: signer.clone(), ca_public_keys, .. })`; `ca_public_keys` = own key plus trusted issuers (`:104-108`) | receipts signed inside `chio-kernel` |
| `src/evaluator.rs:91-120, 233-240` | sign (authority install) | `HttpAuthority::new_ephemeral_with_approval_store_and_trusted_issuers(keypair, ..)` (`:111`) and `HttpAuthority::builder().trusted_capability_issuers(..)` (`:233-236`); signing happens in `chio-http-core` | `chio.http-receipt.v1` |
| `src/proxy/receipts.rs:23-50` `build_manual_receipt` | sign | `HttpReceipt::sign(HttpReceiptBody { kernel_key: state.signer_keypair.public_key(), .. }, &state.signer_keypair)` | `chio.http-receipt.v1` |
| `src/proxy/evidence.rs:55` | sign | `receipt.to_chio_receipt_with_keypair(signer)` (HTTP receipt projected to a `ChioReceipt` for the SQLite store) | `chio.receipt.v1` |
| `src/proxy/sidecar.rs:269-281` `sidecar_mint_handler` | sign | `CapabilityToken::sign(CapabilityTokenBody { issuer: state.signer_keypair.public_key(), .. }, &state.signer_keypair)` | `chio.capability.v1` |
| `src/proxy/sidecar.rs:422` `sidecar_submit_receipt_handler` | sign | `HttpReceipt::sign` with `kernel_key: state.signer_keypair.public_key()` (`:450`) | `chio.http-receipt.v1` |
| `src/proxy/sidecar.rs:592-600` `sidecar_capabilities_alias_handler` | sign | `CapabilityToken::sign`, issuer = sidecar key | `chio.capability.v1` |
| `src/proxy/sidecar.rs:1148` `sidecar_evaluate_tool_call_handler` | sign | `ChioReceipt::sign`, `kernel_key: state.signer_keypair.public_key()` (`:1179`) | `chio.receipt.v1` |
| `src/proxy/sidecar.rs:98-99` `sidecar_verify_handler` (`/chio/verify`) | verify | trust decided by hex compare `receipt.kernel_key.to_hex() == state.signer_keypair.public_key().to_hex()`, then `VerifyReceiptResponse::from_http_receipt` | `chio.http-receipt.v1` |
| `src/proxy/sidecar.rs:709-722` `sidecar_validate_capability_handler` | verify | issuer membership in `trusted_capability_issuers`, then `token.verify_integrity_embedded_key()` | `chio.capability.v1` |
| `src/proxy/sidecar.rs:852-860` `sidecar_chio_receipt_report` | verify | `receipt.verify_integrity_embedded_key()`; `chio_receipt_id(&receipt.body())` id recompute (`:857`) | `chio.receipt.v1` |
| `src/proxy/sidecar.rs:951` `sidecar_verify_receipt_handler` (`/v1/receipts/verify`) | verify | `state.trusted_receipt_signers.contains(&receipt.kernel_key)` | `chio.receipt.v1` |
| `src/proxy/sidecar.rs:1213-1219` `parse_sidecar_subject_key` | key-load (peer key parse) | `PublicKey::from_hex`; refuses unless `SigningAlgorithm::Ed25519` and not `is_weak_ed25519()` | |
| `src/proxy/sidecar.rs:1221-1257` `derive_sidecar_capability_id` | hash-for-id | `sha256_hex(serde_json::to_vec(..))`, id `sidecar-<hex>` | |
| `src/proxy/approval.rs:196` | key-load (peer key parse) | `PublicKey::from_hex(&body.requested_by)`, must equal `capability.subject` | |
| `src/proxy/approval.rs:384-389` | verify | `chio_kernel::ApprovalToken { .. }.verify_against(&pending, now)` | governed approval token |
| `src/proxy/stop_routes.rs:19` | key use (identity) | `host_id: state.signer_keypair.public_key().to_hex()` | |
| `src/proxy/spec_authority.rs:28-35, 88` | hash-for-id | `sha256_hex` over canonical JSON of the spec, compared with a configured pin | |

- In-crate tests: 25 `src` test files and 1 file in `tests/` mention sign or verify; not itemized. `src/evaluator.rs` tests (after its `mod tests`) build keys with `Keypair::generate()` and `CapabilityToken::sign` (for example `:839-860`).

### 2.2 chio-finding-market-canary

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/main.rs:999-1009` | verify | `PublicKey::from_hex(&profile.kernel_public_key_hex)`; `capability.signer_key == authority` and `capability.verify_signature(&authority)` | `chio.finding.worker-capability.v1` (`SignedFindingWorkerCapability`, `crates/platform/chio-finding-worker/src/protocol.rs:9, 84`) |
| `src/main.rs:1115-1124` | verify | `SignedFindingWorkerResult`; `envelope.signer_key == signer` and `envelope.verify_signature(&signer)` | `chio.finding.worker-attested-result.v1` (`protocol.rs:13, 682`; body schema `chio.finding.worker-result.v1` checked at `protocol.rs:586`) |
| `src/main.rs:1181-1188` `worker_signer` | key-load (pin) | profile signer with `FindingHostedSigningRole::Worker`, `PublicKey::from_hex(&signer.public_key_hex)` | |
| `src/main.rs:971-987` | hash-for-id | `sha256_hex(canonical_json_bytes(CanaryRequestDigest { schema: "chio.finding.kvm-canary-job.v1", .. }))` | |
| `src/main.rs:336, 359, 394, 423, 437, 464, 609, 631` | hash-for-id | `sha256_hex` of nonce and event-derived request ids | |

- Test module in `src/main.rs` (from `:1291`) uses `Keypair::from_seed(&[seed; 32])` (`:1300`). No `tests/` folder.

### 2.3 chio-finding-market-server

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/main.rs:215-217` | key-load | `profile.load_signer(FindingHostedSigningRole::AuthorityStatus)` returns `Arc<dyn SigningBackend>` | |
| `src/main.rs:375-389` `write_replication_check` | sign | `SignedExportEnvelope::sign_with_backend(HostedReplicationCheckBody { .. }, signer)` | `chio.finding.hosted-replication-check.v1` (`HOSTED_REPLICATION_CHECK_SCHEMA`, `crates/platform/chio-finding-market-store-postgres/src/replication.rs:19`) |
| `src/main.rs:393-398` | key use | `append_replication_check(tenant_id, &signer.public_key()?, &check)` | same |
| `src/main.rs:129-130` | key-load (pin) | `PublicKey::from_hex(&profile.kernel_public_key_hex)` passed as `kernel_receipt_key` | |
| `src/main.rs:131-132` | key-load (pin) | `PublicKey::from_hex(&profile.market.market_penalty.key_hex)` passed as `penalty_authority_key` | `chio.registry.market-penalty.v1` (verified in `chio-finding-hosted-edge`, not here) |
| `src/main.rs:121-123` | key-load (secret) | `profile.load_api_key_pepper()` (API-key hashing pepper, not a signing key) | |

- No tests folder; no test module found.

### 2.4 chio-finding-worker (daemon)

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/main.rs:135-137` | key-load | `profile.load_worker_executor()` (custody of the worker signer lives in `crates/platform/chio-finding-worker`; error maps to `DaemonError::Custody`) | worker results `chio.finding.worker-attested-result.v1` are signed in the platform crate |
| `src/main.rs:187-196` | none (readiness flag) | `HostedDependency::Signer` recorded ready | |

- `src/main.rs:481, 581` build unsigned `chio.finding.worker-tick.v1` reports. No tests folder.

### 2.5 chio-mercury

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/commands/shared/builders.rs:188-190` `populate_mercury_receipt_store` | key-gen | `Keypair::generate()` for issuer, subject and kernel, per run | |
| `src/commands/shared/builders.rs:100` | sign | `CapabilityToken::sign(..)` (`pilot_capability_with_id`) | `chio.capability.v1` |
| `src/commands/shared/builders.rs:147` | sign | `ChioReceipt::sign(..)` (`pilot_receipt`) with the generated kernel key | `chio.receipt.v1` |
| `src/commands/shared/builders.rs:212` | sign | `chio_kernel::build_checkpoint(.., &kernel_keypair)` | `chio.checkpoint_statement.v1` |
| `src/commands/core_cli/exports.rs:459` | sign | `evidence_export::cmd_evidence_export(..)` with the generated kernel key | evidence export package |
| `src/commands/shared/builders.rs:30-52` `trusted_kernel_key_set` | key-load (pin) | `VerifierTrust.kernel_keys` from `chio_bundle_verify::read_trust_file`; refuses a file that sets `checkpoint_keys`, `checkpoint_trust_anchor` or `required_columns` | |
| `src/commands/shared/builders.rs:66` `run_kernel_key_set` | key-load (pin) | set built from the run's own `kernel_public_key` summary string | |
| `src/commands/core_cli/commands.rs:18, 48, 57, 91, 97`; `src/commands/core_cli/exports.rs:64, 83, 110, 296, 316, 333, 490, 503`; `src/commands/assurance_release/assurance_suite.rs:15, 51`; `src/commands/assurance_release/trust_network.rs:148` | verify | `verify_with_trusted_kernel_keys(unix_now(), &keys)` (16 call sites) | |

- Tests: 4 files in `tests/` and 1 `src` test file mention sign or verify; not itemized.

### 2.6 chio-wall

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/commands/evidence.rs:13-15` `create_chio_wall_receipt_db` | key-gen | `Keypair::generate()` for issuer, subject and kernel, per run | |
| `src/commands.rs:360-365` `chio_wall_capability_with_id` | sign | `CapabilityToken::sign` | `chio.capability.v1` |
| `src/commands.rs:393-420` `chio_wall_receipt` | sign | `ChioReceipt::sign` with `kernel_keypair`; metadata `chio.wall.receipt_metadata.v1` (unsigned tag) | `chio.receipt.v1` |
| `src/commands/evidence.rs:27-36` | sign | `chio_kernel::build_checkpoint(.., &kernel)` | `chio.checkpoint_statement.v1` |
| `src/commands/evidence.rs:60-75` | sign | `evidence_export::cmd_evidence_export(.., &kernel)` | evidence export package |
| `src/commands/siem_pins.rs:16-68` | key-load (pin) | env `CHIO_SIEM_TRUSTED_KERNEL_KEYS` (`:11`); `PublicKey::from_hex`; refuses `is_weak_ed25519()` (`:58-60`); 1 to 64 keys | |
| `src/commands.rs:937-941, 1168-1182` | verify (pin) | `chio_siem::AlertingExporter::builder(..).with_trusted_kernel_keys(..)` | |

- Tests: the `src/commands.rs` test module (`:1384` on) and `src/commands/siem_pins.rs` tests (`:222` signs with an attacker key) are not itemized. No `tests/` file mentions sign or verify.

### 2.7 Site counts

| Crate | Itemized non-test sites |
|---|---|
| chio-api-protect | 27 |
| chio-finding-market-canary | 5 |
| chio-finding-market-server | 6 |
| chio-finding-worker | 2 |
| chio-mercury | 8 rows (23 call sites) |
| chio-wall | 7 |

### Crates the map assigns elsewhere (read for this skeleton; not owned here)

- `chio-finding-market-migrator` (`w2-sweep`): no crypto site found with the patterns above. It depends only on `chio-finding-market-store-postgres`.
- `chio-wall-core` (`w1-sweep`): no crypto site found with the patterns above.
- `chio-mercury-core` (`w4-sweep`): sites read for this skeleton, for the w4-sweep author to re-check:

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/proof_package.rs:1454-1510` `verify_chio_bundle` | verify | `verify_integrity_embedded_key()` on tool receipts (`:1472`) and child receipts (`:1503`); `action.verify_hash()` (`:1483`) | `chio.receipt.v1` |
| `src/proof_package.rs:1330-1342` `verified_checkpoint` | verify | `chio_kernel_core::evidence_verify::verify_checkpoint_signature(checkpoint, from_ref(&checkpoint.body.kernel_key))` (the checkpoint's own key); callers `:907, :1320, :1521` | `chio.checkpoint_statement.v1` |
| `src/proof_package.rs:1243-1275` `verify_mercury_kernel_authority` | verify (pin) | `trusted_kernel_keys: &BTreeSet<String>` membership of `receipt.kernel_key.to_hex()` and `checkpoint.body.kernel_key.to_hex()` | |
| `src/proof_package.rs:466-480, 686-694` `verify_with_trusted_kernel_keys` | verify | entry points (two package types) | |
| `src/proof_package.rs:424-432, 654-660` `verify_integrity_only` | verify | self-signature only; doc says "No signer is checked against a trusted kernel key" | |
| `src/proof_package.rs:942, 1615` | verify (Merkle) | `proof.verify(&canonical_receipt, &checkpoint.body.merkle_root)` | |
| `src/proof_package.rs:17-18` | verify (import) | `verify_checkpoint_transparency_records`, `verify_integrity_embedded_key_set` | |
| `src/bundle.rs:65-69` | hash-for-id | `sha256_hex(canonical_json_bytes(manifest))` | `chio.mercury.bundle_manifest.v1` (unsigned) |

- The crate declares about 30 `chio.mercury.*.v1` schema constants (`src/assurance_suite.rs:7-13`, `src/broader_distribution.rs:7-10`, `src/bundle.rs:7`, and others). None is passed to a sign or verify call in this crate.
- Tests: 2 `src` test files mention sign or verify; not itemized.

## 3. cutover-wave-items.md entries naming these crates

- No entry in `cards/cutover-wave-items.md` names `chio-api-protect`, `chio-finding-market-canary`, `chio-finding-market-server`, `chio-finding-worker`, `chio-mercury`, `chio-wall` or `proof_fixture_build.rs` (searched by each name and by "api protect", "sidecar", "mercury", "proof room", "hosted").
- Line 22 (item "Delete four federation export ids", heading line 15): "No match under `crates/platform`, `crates/products`, ...". A negative fact for the products folder.
- Line 70, `## Wave 6`, holds only CR-8 (deployment promotion approval, lines 72-79), which lands in `chio-cli`.
- MASTER-PLAN.md:278 (ownership table): "Sidecar `/chio/verify` (and `POST /v1/receipts/verify`) returns the two verification results of 5.1, never a bare `valid` boolean; found by chio-docs 2026-12-12 against HTTP-SUBSTRATE 2.4 | WS5, in the wave that moves `chio-api-protect`". Card `w5v-verification-results-server.md` section 3.2 carries it (w5v lines 46, 60, 118).
- MASTER-PLAN.md:263 (Phase C): until card a8n-2 lands, `chio api protect` refuses to start when `--declared-replicas` is above 1.
- MASTER-PLAN.md:258: wave 8 regenerates "7,312 proof-room fixture files", the files `proof_fixture_build.rs` embeds.

## 4. Role-table ids

From `cards/role-table-ruled.md` (ids that had no role on main):

| id | Ruled role | Site in these crates |
|---|---|---|
| `chio.http-receipt.v1` | Receipt | built by `chio-api-protect/src/evaluator.rs:111` (role-table line 109); signed directly at `src/proxy/receipts.rs:23` and `src/proxy/sidecar.rs:422` |

Ids with a role on main (`role-table-registry-dump.txt`), not in the ruled table, signed or verified here: `chio.receipt.v1` (receipt, line 331), `chio.capability.v1` (capability, line 44), `chio.checkpoint_statement.v1` (checkpoint, line 58), `chio.finding.hosted-replication-check.v1` (subject, line 193), `chio.finding.worker-capability.v1` (subject, line 215), `chio.finding.worker-attested-result.v1` (subject, line 214).

Deleted ids (CHIO-PQ-1 section 9.34 in `pq-spec`; the brief calls it 9.36): none. A search of each of the six crate folders, the three other crates of section 1 and `proof_fixture_build.rs` on `origin/main` for all 158 ids of section 9.34 matched nothing; the only matches in `crates/products` outside `chio-cli` are in `chio-proof-room`, which `skel-w5-proof-room.md` covers.

## 5. Doc references

None. No deleted id has code in these crates (section 4), so no line of `deleted-id-doc-references.md` belongs to this family.

## 6. Facts the skeleton could not settle

- `chio-api-protect` signs `chio.http-receipt.v1`, `chio.receipt.v1` and `chio.capability.v1` with one key (`signer_keypair`); the role table gives Receipt and Capability different roles. How the one seed maps to two roles is not settled here.
- `chio-api-protect/src/proxy/sidecar.rs:1215` refuses any subject key that is not Ed25519.
- `chio-finding-market-canary` verifies `chio.finding.worker-capability.v1` against `profile.kernel_public_key_hex` (`src/main.rs:999-1005`), while the registry on main lists that id under `subject`. Which key signs it in production was not read (it is signed in `crates/platform`).
- The finding-market server signs `chio.finding.hosted-replication-check.v1` with the `AuthorityStatus` profile signer; the registry lists it under `subject`. Where `load_signer` reads the key (`chio-finding-hosted-edge` or the store crate) was not read.
- `chio-mercury` and `chio-wall` generate fresh issuer, subject and kernel keys per run and sign capabilities, receipts and checkpoints with them; `run_kernel_key_set` then pins the key the same run made (`chio-mercury/src/commands/shared/builders.rs:66`).
- `proof_fixture_build.rs` is shared by `chio-proof-room` and `chio-cli` and only embeds files; the 7,312 fixture files it embeds are regenerated at wave 8. Whether it needs any change was not checked.
