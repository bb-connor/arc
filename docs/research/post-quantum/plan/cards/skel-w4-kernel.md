# skel-w4-kernel: `chio-process` and `chio-runtime-core`

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the two crates `crate-migration-order.md` assigns to `w4-kernel` (card table line 37: wave 4, 2 crates, 111 hits, size M). Read with `git show`, `git ls-tree` and `git grep` on `origin/main`, one crate folder at a time. Nothing was built, run or checked out.

## 1. Crates

Card `w4-kernel`, wave 4. Map hit count 111 (47 + 64).

| crate path | purpose | map line, hits | owning card | written cards that touch it |
|---|---|---|---|---|
| `crates/kernel/chio-process` | "Durable capability-bound agent processes over the Chio kernel" (`Cargo.toml` description) | 182, 47 | `w4-kernel` | `f2-cli-operator-config` (body of `chio.process.container-launch.v1`, `ContainerLaunchRecord` at `src/container_launch.rs:22-43`; finding F1: `SignedContainerLaunchRecord::sha256` at `:135-140` hashes the whole envelope, signature included, and becomes `record_sha256` in `LaunchRef` at `:150-157`; its section 3.2(d) body digest; negative tests in its 3.2(g), placed there under "wave 3 `chio-process`"); `a8c` (line 85 names "the seed-persistence sites in `chio-process`" as real key generation, outside a8c's scope); `w2c` (line 203 lists callers outside kernel-core, not this crate by name); `a7d`, `a8l` (name the Python SDK package `chio-process`, not this crate). |
| `crates/kernel/chio-runtime-core` | "Live Chio runtime admission for kernel-mediated cross-vendor workflows" | 183, 64 | `w4-kernel` | `a8r` (Phase A: `RuntimeVerifierConfiguration` in `src/admission_hook.rs`; refuses a hook that holds a runtime config artifact with no trusted verifier keys; its line 121 hands the cutover change to "the cutover wave that owns `chio-runtime-core`": keys become `pk1.`, artifacts signed under `OperatorConfig`); `f2-cli-operator-config` (body of `chio.runtime.verifier-trust-bundle.v1`, `RuntimeAdmissionProfile` at `src/types.rs:15-24`; verify at `src/admission.rs:60-83`; identity domain over `src/hash.rs:44-50`; negative tests in its 3.5(g) under "wave 3 `chio-runtime-core`"; F9: `revocationAuthorityRoots` required non-empty at `src/admission.rs:101` and read nowhere else); `w1b` (lines 356, 376, 382: the DSSE read, `chio.treaty-epoch.v1` role); `a8q` (line 180 points to a8r). |

Workspace dependencies (map): `chio-process` on `chio-cage-plan`, `chio-core-types`, `chio-kernel`, `chio-manifest`, `chio-security-types`; `chio-runtime-core` on `chio-attest-buyer-core`, `chio-core-types`, `chio-federation`, `chio-kernel`, `chio-runtime-proof-parity`, `chio-security-types`, `chio-sqlite-file-identity`, `chio-swarm-authority`, `chio-weights`, `chio-workflow`. Both have a dev-dependency back edge to `chio-store-sqlite` (`w5-store-sqlite`; map rule 4, lines 261 and 263). Dependents in this family's scope: `chio-attest-buyer` (`w4-trust`) depends on `chio-runtime-core`.

What the written cards above do not cover, by crate:
- `chio-process`: the delegation-key custody in SQLite (`process_delegation_keys`, `src/store/children.rs:19-49, 117-136`, `src/store/prepared.rs:55-59`), the production `Keypair::generate()` for child subjects (`src/store/children.rs:125`), capability and delegation-link verification under embedded keys (`src/lib.rs:685-717`), the `to_hex` kernel bindings (`src/mailboxes/mod.rs:71`, `src/registry.rs:69`, `src/lib.rs:368, 477`, `src/store.rs:159`, `src/store/children.rs:271`), and the verifier side of `SignedContainerLaunchRecord::verify` (`src/container_launch.rs:121-136`). f2-cli-operator-config covers only the container launch body, digest and tests.
- `chio-runtime-core`: the admission report signer and verifier (`src/serde_io.rs:114-148`, id deleted), the treaty epoch signer and verifier (`src/treaty_epoch/update.rs:44-96`), the pheromone policy, peer weights and query report verifies (`src/pheromone_policy.rs`), the bilateral DSSE users (`src/admission_hook/dsse.rs`, `src/buyer/strict_dsse.rs`), the buyer review receipt checks under embedded keys (`src/buyer/proof_package.rs:275, 382`), and the `to_hex`/`from_hex` key text (`src/buyer/strict_dsse.rs:150, 173`, `src/treaty.rs:250`, `src/treaty_epoch/update.rs:120`). a8r covers only hook construction; f2-cli-operator-config covers only the trust bundle body.

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `seed_hex`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`, `from_public_key`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `Signature::from_hex`, `SigningAlgorithm::Ed25519`, `is_weak_ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` names for hash, digest, ABI, WIT or Merkle-only checks. "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions and outside `tests/`, `benches/` and `examples/`. Production rows are listed one per line and include function definitions as well as call sites, so one call chain gives several rows. Test, example and bench sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types; text after `;` and rows marked [R] were read by hand. The schema column of a schema row is the literal on that line (a constant whose value is on the next line is named instead). Rows whose only match is a structural check read by hand and found to verify no signature are marked "no signature check [R]"; they stay listed so the call chain is complete.

### `crates/kernel/chio-process`

Counts: 35 production rows, 100 test, example or bench rows, 0 production lines matching a Sigstore name.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/container_launch.rs:10` |  | schema | _SCHEMA: &str =,"chio.process.container-launch.v1" | `chio.process.container-launch.v1` |
| `src/container_launch.rs:109` | `sign` | sign | sign_wrapped; `SignedContainerLaunchRecord::sign(record, &Keypair)`, `Keypair::sign_wrapped` [R] | `chio.process.container-launch.v1` |
| `src/container_launch.rs:125` | `verify` | verify | verify_wrapped; `&self.signer != trusted_signer` check, then `verify_wrapped` under the caller-supplied `trusted_signer` [R] | `chio.process.container-launch.v1` |
| `src/lib.rs:70` |  | schema | "chio.process.abi.v1" | `chio.process.abi.v1` |
| `src/lib.rs:243` | `create_root` | verify | verify_capability; `create_root`: `require_trusted_issuer` at :242, then `verify_capability` [R] |  |
| `src/lib.rs:263` | `spawn` | verify | verify_capability |  |
| `src/lib.rs:368` | `tool_request` | key-encoding | subject.to_hex |  |
| `src/lib.rs:448` | `invoke_with_recovery` | schema | "chio.process.known-outcome-only.v1" | `chio.process.known-outcome-only.v1` |
| `src/lib.rs:454` | `invoke_with_recovery` | schema | "chio.process.host-route.v1" | `chio.process.host-route.v1` |
| `src/lib.rs:458` | `invoke_with_recovery` | schema | "chio.process.security-context.v1" | `chio.process.security-context.v1` |
| `src/lib.rs:477` | `invoke_with_recovery` | key-encoding | subject.to_hex |  |
| `src/lib.rs:541` | `invoke_with_recovery` | sign | sign_planned_deny_response; `ChioKernel::sign_planned_deny_response` (a `chio-kernel` call; the signature is the kernel's) [R] |  |
| `src/lib.rs:685` | `verify_capability` | verify | verify_capability |  |
| `src/lib.rs:687` | `verify_capability` | verify | verify_integrity_embedded_key; `CapabilityToken::verify_integrity_embedded_key` (signature under the token's own issuer key; issuer trust is a separate call) [R] |  |
| `src/lib.rs:717` | `validate_child` | verify | verify_integrity_embedded_key; `validate_child`: delegation link `verify_integrity_embedded_key` [R] |  |
| `src/mailboxes/mod.rs:71` | `open` | key-encoding | public_key().to_hex; `kernel.public_key().to_hex()` passed to `MailboxStore::open` as the store's kernel binding [R] |  |
| `src/registry.rs:69` | `open` | key-encoding | public_key().to_hex; `kernel.public_key().to_hex()` passed to `Store::open` [R] |  |
| `src/store.rs:159` | `admit` | key-encoding | subject.to_hex |  |
| `src/store/children.rs:19` | `with_process_signer` | key-load | seed_hex; reads `seed_hex` from SQLite table `process_delegation_keys` [R] |  |
| `src/store/children.rs:23` | `with_process_signer` | key-load | Keypair,from_seed,Keypair::from_,seed_hex; `Keypair::from_seed_hex(&seed)`; public key must equal the process capability subject [R] |  |
| `src/store/children.rs:27` | `with_process_signer` | sign | sign; closure `sign(&CapabilityToken, &Keypair)` supplied by the caller [R] |  |
| `src/store/children.rs:42` | `provision_signers` | key-load | seed_hex; `provision_signers` writes `key.seed_hex()` into `process_delegation_keys` [R] |  |
| `src/store/children.rs:45` | `provision_signers` | key-load | seed_hex |  |
| `src/store/children.rs:49` | `provision_signers` | key-load | seed_hex |  |
| `src/store/children.rs:117` | `submit_child` | key-load | seed_hex |  |
| `src/store/children.rs:121` | `submit_child` | key-load | Keypair,from_seed,Keypair::from_,seed_hex; parent delegation key from the stored seed [R] |  |
| `src/store/children.rs:125` | `submit_child` | key-gen | Keypair,generate,Keypair::generate; `Keypair::generate()` makes the child subject key in production code; its seed is stored at :136 [R] |  |
| `src/store/children.rs:127` | `submit_child` | verify | verify_capability |  |
| `src/store/children.rs:136` | `submit_child` | key-load | seed_hex |  |
| `src/store/children.rs:271` | `caller` | key-encoding | subject.to_hex |  |
| `src/store/prepared.rs:55` | `prepare_invocation` | key-load | seed_hex |  |
| `src/store/prepared.rs:59` | `prepare_invocation` | key-load | Keypair,from_seed,Keypair::from_,seed_hex; `Keypair::from_seed_hex` of the stored delegation seed; `prepare(&capability, &key)` [R] |  |
| `src/types.rs:104` |  | schema | "chio.process.blobs.v1" | `chio.process.blobs.v1` |
| `src/worker.rs:24` |  | schema | "chio.process.v1" | `chio.process.v1` |
| `src/worker.rs:144` | `issue_credential` | key-gen | OsRng; `OsRng.try_fill_bytes` for a 256-bit bearer worker credential; only its SHA-256 is stored; not a signing key [R] |  |

Test, example, bench, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `examples/langgraph_report.rs` | example | 0 | 1 | 0 | 1 | 0 | 0 |  |
| `examples/polyglot_support/mod.rs` | example | 0 | 1 | 0 | 1 | 0 | 0 |  |
| `examples/recoverable_swarm.rs` | example | 0 | 1 | 0 | 1 | 0 | 0 |  |
| `src/container_launch_tests.rs` | test | 4 | 3 | 3 | 0 | 0 | 1 | `chio.process.container-launch.v2` |
| `src/integrity_tests.rs` | test | 1 | 2 | 1 | 0 | 0 | 0 |  |
| `tests/aggregate_family.rs` | test | 0 | 1 | 0 | 1 | 0 | 0 |  |
| `tests/child_submission.rs` | test | 0 | 1 | 0 | 1 | 0 | 0 |  |
| `tests/crash_recovery.rs` | test | 3 | 8 | 0 | 0 | 0 | 1 | `chio.admission-receipt.v1` |
| `tests/host_routes.rs` | test | 0 | 3 | 0 | 0 | 0 | 0 |  |
| `tests/mailbox_effect_boundary.rs` | test | 0 | 2 | 0 | 1 | 0 | 0 |  |
| `tests/mailboxes.rs` | test | 0 | 3 | 0 | 2 | 0 | 0 |  |
| `tests/nonce_recovery.rs` | test | 0 | 4 | 0 | 0 | 0 | 0 |  |
| `tests/processes.rs` | test | 2 | 5 | 0 | 13 | 1 | 0 | `chio.capability.v1`, `chio.declassification-grant.v1` |
| `tests/recovery_offer_binding_lab.rs` | test | 1 | 4 | 1 | 0 | 0 | 0 |  |
| `tests/retry_eligibility.rs` | test | 4 | 0 | 0 | 0 | 0 | 1 | `chio.execution-nonce.v1`, `chio.threshold-approval-proposal.v1` |
| `tests/state_blobs.rs` | test | 0 | 0 | 0 | 2 | 0 | 0 |  |
| `tests/support/mod.rs` | test | 1 | 0 | 2 | 0 | 0 | 0 |  |
| `tests/support/supplemental.rs` | test | 1 | 1 | 0 | 0 | 0 | 1 | `chio.declassification-grant.v1` |
| `tests/threshold_recovery.rs` | test | 0 | 1 | 0 | 1 | 0 | 0 |  |
| `tests/worker_protocol.rs` | test | 0 | 4 | 0 | 2 | 0 | 0 |  |

### `crates/kernel/chio-runtime-core`

Counts: 212 production rows, 420 test, example or bench rows, 2 production lines matching a Sigstore name.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/admission.rs:61` | `validate_runtime_trust_input` | verify | verify_signature; `envelope.verify_signature(&envelope.signer_key)` (embedded signer), then the trusted-verifier lookup at :68 [R] |  |
| `src/admission/operation_owned.rs:88` | `resume_operation_owned` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/admission/preparation.rs:250` | `prepare_with_bundle_loader` | schema | "chio.runtime-prepared-material.v1" | `chio.runtime-prepared-material.v1` |
| `src/admission_hook.rs:329` | `revalidate_admitted_request` | verify | verify_swarm_authority_reference |  |
| `src/admission_hook.rs:359` | `revalidate_admitted_request` | verify | verify_treaty_reference_from_store |  |
| `src/admission_hook.rs:386` | `revalidate_admitted_request` | verify | verify_revalidation_material |  |
| `src/admission_hook.rs:475` | `evaluate_operation_owned` | verify | verify_operation_owned_runtime_source |  |
| `src/admission_hook.rs:506` | `revalidate_reserved_operation` | verify | verify_operation_owned_runtime_source |  |
| `src/admission_hook.rs:535` | `revalidate_operation_owned_before_dispatch` | verify | verify_operation_owned_runtime_source |  |
| `src/admission_hook.rs:579` | `revalidate_operation_owned_for_native_capture` | verify | verify_owned_dispatch |  |
| `src/admission_hook/dsse.rs:7` |  | verify | verify_treaty_dsse_evidence |  |
| `src/admission_hook/dsse.rs:125` | `verify_treaty_dsse_evidence` | verify | verify_chio_bilateral_dsse_envelope; `chio_federation::bilateral_dsse::verify_chio_bilateral_dsse_envelope` under the two treaty participant keys, refused if equal (:119) [R] |  |
| `src/admission_hook/operation_owned.rs:51` | `reserve_operation_owned` | verify | verify_operation_owned_runtime_source |  |
| `src/admission_hook/operation_owned.rs:98` | `verify_owned_dispatch` | verify | verify_owned_dispatch |  |
| `src/admission_hook/operation_owned.rs:129` | `resume_operation_owned` | verify | verify_owned_dispatch |  |
| `src/admission_hook/operation_owned.rs:233` | `operation_owned_plan_digest` | schema | "chio.runtime-operation-owned-plan.v1" | `chio.runtime-operation-owned-plan.v1` |
| `src/admission_hook/operation_owned.rs:266` |  | verify | verify_revalidation_material |  |
| `src/admission_hook/preparation.rs:141` | `prepare_request` | verify | verify_swarm_authority_reference |  |
| `src/admission_hook/preparation.rs:169` | `prepare_request` | verify | verify_treaty_reference_from_store |  |
| `src/admission_hook/swarm_authority.rs:12` |  | verify | verify_swarm_authority_reference |  |
| `src/admission_hook/swarm_authority.rs:37` | `verify_swarm_authority_reference` | verify | verify_swarm_reference_hashes; no signature check [R] |  |
| `src/admission_hook/swarm_authority.rs:39` | `verify_swarm_authority_reference` | verify | verify_route_metadata_matches; no signature check [R] |  |
| `src/admission_hook/swarm_authority.rs:40` | `verify_swarm_authority_reference` | verify | verify_swarm_authority_for_admission |  |
| `src/admission_hook/swarm_authority.rs:53` | `verify_swarm_authority_reference` | verify | verify_swarm_request_binding |  |
| `src/admission_hook/swarm_authority.rs:62` | `verify_swarm_authority_reference` | schema | "chio.runtime-prepared-swarm.v1" | `chio.runtime-prepared-swarm.v1` |
| `src/admission_hook/swarm_authority.rs:115` | `verify_swarm_reference_hashes` | verify | verify_swarm_reference_hashes; no signature check [R] |  |
| `src/admission_hook/swarm_authority.rs:119` | `verify_swarm_reference_hashes` | verify | verify_ref_matches; no signature check [R] |  |
| `src/admission_hook/swarm_authority.rs:124` | `verify_swarm_reference_hashes` | verify | verify_ref_matches; no signature check [R] |  |
| `src/admission_hook/swarm_authority.rs:129` | `verify_swarm_reference_hashes` | verify | verify_ref_matches; no signature check [R] |  |
| `src/admission_hook/swarm_authority.rs:134` | `verify_swarm_reference_hashes` | verify | verify_ref_matches; no signature check [R] |  |
| `src/admission_hook/swarm_authority.rs:141` | `verify_swarm_reference_hashes` | verify | verify_ref_matches; no signature check [R] |  |
| `src/admission_hook/swarm_authority.rs:143` | `verify_swarm_reference_hashes` | verify | verify_ref_matches; no signature check [R] |  |
| `src/admission_hook/swarm_authority.rs:148` | `verify_swarm_reference_hashes` | verify | verify_ref_matches; no signature check [R] |  |
| `src/admission_hook/swarm_authority.rs:165` | `verify_route_metadata_matches` | verify | verify_route_metadata_matches; no signature check [R] |  |
| `src/admission_hook/swarm_request_binding.rs:11` |  | verify | verify_swarm_request_binding |  |
| `src/admission_hook/treaty_evidence.rs:144` | `verify_treaty_reference_from_store` | verify | verify_continuation_evidence |  |
| `src/admission_hook/treaty_evidence.rs:153` | `verify_treaty_reference_from_store` | verify | verify_lineage_bundle_evidence |  |
| `src/admission_hook/treaty_evidence.rs:174` | `verify_treaty_reference_from_store` | verify | verify_bilateral_invocation_evidence |  |
| `src/admission_hook/treaty_evidence.rs:194` | `verify_treaty_reference_from_store` | verify | verify_treaty_dsse_evidence |  |
| `src/admission_hook/treaty_evidence.rs:270` | `verify_treaty_reference_from_store` | schema | "chio.runtime-prepared-treaty.v1" | `chio.runtime-prepared-treaty.v1` |
| `src/admission_hook/treaty_evidence.rs:319` | `verified_federation_treaty_material` | verify | verify |  |
| `src/admission_hook/treaty_evidence.rs:346` | `verify_continuation_evidence` | verify | verify_continuation_evidence |  |
| `src/admission_hook/treaty_evidence.rs:385` | `verify_lineage_bundle_evidence` | verify | verify_lineage_bundle_evidence |  |
| `src/admission_hook/treaty_evidence.rs:390` | `verify_lineage_bundle_evidence` | verify | verify_receipt_lineage_bundle |  |
| `src/admission_hook/treaty_evidence.rs:416` | `verify_bilateral_invocation_evidence` | verify | verify_bilateral_invocation_evidence |  |
| `src/buyer/packet.rs:20` | `verify_buyer_attestation_packet` | verify | verify_buyer_attestation_packet |  |
| `src/buyer/packet.rs:27` | `verify_buyer_attestation_packet` | verify | verify_buyer_attestation_packet_with_resolved_dsse |  |
| `src/buyer/packet.rs:37` | `verify_buyer_attestation_packet_with_resolved_dsse` | verify | verify_buyer_attestation_packet_with_resolved_dsse |  |
| `src/buyer/proof_package.rs:13` |  | verify | verify_buyer_review_lineage_binding |  |
| `src/buyer/proof_package.rs:51` |  | verify | verify_buyer_review_proof_package |  |
| `src/buyer/proof_package.rs:60` | `verify_buyer_review_proof_package` | schema | "chio.attest.proof-package.v1" | `chio.attest.proof-package.v1` |
| `src/buyer/proof_package.rs:124` |  | verify | verify_buyer_review_existing_verifier |  |
| `src/buyer/proof_package.rs:163` | `verify_buyer_review_existing_verifier` | verify | verify_package_report |  |
| `src/buyer/proof_package.rs:275` | `proof_package_contains_signed_receipt` | verify | verify_integrity_embedded_key; `ChioReceipt::verify_integrity_embedded_key`; no trusted-key check in this function [R] |  |
| `src/buyer/proof_package.rs:382` | `proof_package_receipt_subject` | verify | verify_integrity_embedded_key; `ChioReceipt::verify_integrity_embedded_key`; no trusted-key check in this function [R] |  |
| `src/buyer/proof_package.rs:474` | `verify_receipt_lineage_bundle` | verify | verify_receipt_lineage_bundle |  |
| `src/buyer/review_package.rs:32` | `verify_buyer_attestation_review_package` | verify | verify_buyer_attestation_review_package |  |
| `src/buyer/review_package.rs:36` | `verify_buyer_attestation_review_package` | verify | verify_buyer_attestation_review_package_internal |  |
| `src/buyer/review_package.rs:39` | `verify_buyer_attestation_review_package_with_trust` | verify | verify_buyer_attestation_review_package_with_trust |  |
| `src/buyer/review_package.rs:44` | `verify_buyer_attestation_review_package_with_trust` | verify | verify_buyer_attestation_review_package_internal |  |
| `src/buyer/review_package.rs:47` | `verify_buyer_attestation_review_package_internal` | verify | verify_buyer_attestation_review_package_internal |  |
| `src/buyer/review_package.rs:196` | `verify_buyer_attestation_review_package_internal` | verify | verify_receipt_lineage_bundle |  |
| `src/buyer/review_package.rs:213` | `verify_buyer_attestation_review_package_internal` | verify | verify_buyer_review_lineage_binding |  |
| `src/buyer/review_package.rs:227` | `verify_buyer_attestation_review_package_internal` | verify | verify_buyer_attestation_packet_with_resolved_dsse |  |
| `src/buyer/review_package.rs:274` | `verify_buyer_attestation_review_package_internal` | verify | verify_buyer_review_proof_package |  |
| `src/buyer/review_package.rs:348` | `verify_buyer_attestation_review_package_internal` | verify | verify_buyer_review_runtime_reports |  |
| `src/buyer/review_package.rs:402` | `verify_buyer_attestation_review_package_internal` | verify | verify_buyer_review_strict_dsse |  |
| `src/buyer/review_package.rs:414` | `verify_buyer_attestation_review_package_internal` | verify | verify_buyer_review_existing_verifier |  |
| `src/buyer/runtime_report.rs:33` |  | verify | verify_buyer_review_runtime_reports |  |
| `src/buyer/runtime_report.rs:90` | `verify_buyer_review_runtime_reports` | verify | verify_runtime_evidence_manifest_artifacts |  |
| `src/buyer/runtime_report.rs:155` | `verify_runtime_evidence_manifest_artifacts` | verify | verify_runtime_evidence_manifest_artifacts |  |
| `src/buyer/strict_dsse.rs:26` |  | verify | verify_buyer_review_strict_dsse |  |
| `src/buyer/strict_dsse.rs:103` | `verify_buyer_review_strict_dsse` | verify | verify_treaty_bound_chio_bilateral_invocation; `chio_federation::bilateral_verifier::verify_treaty_bound_chio_bilateral_invocation` [R] |  |
| `src/buyer/strict_dsse.rs:150` | `buyer_review_signer_public_keys_from_trust_bundle` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex; `PublicKey::from_hex` of a trust-bundle peer `publicKey` string [R] |  |
| `src/buyer/strict_dsse.rs:173` | `buyer_review_signer_public_keys_from_trust_bundle` | key-encoding | _key.to_hex; `trusted_key.to_hex() != public_key_hex` string compare [R] |  |
| `src/computer/branches/records.rs:5` |  | schema | _SCHEMA: &str =,"chio.computer.branch-record.v1" | `chio.computer.branch-record.v1` |
| `src/computer/branches/records.rs:6` |  | schema | _SCHEMA: &str =,"chio.computer.publication-record.v1" | `chio.computer.publication-record.v1` |
| `src/computer/mod.rs:12` |  | schema | _SCHEMA: &str =,"chio.computer.description.v1" | `chio.computer.description.v1` |
| `src/computer/validation.rs:5` |  | schema | "chio.computer.namespace.v1" | `chio.computer.namespace.v1` |
| `src/computer/validation.rs:6` |  | schema | "chio.computer.revision.v1" | `chio.computer.revision.v1` |
| `src/pheromone_policy.rs:54` | `evaluate_runtime_pheromone_policy` | verify | verify_signature; policy envelope, embedded `signer_key`, then trusted set in `validate_signed_verifier_material` [R] |  |
| `src/pheromone_policy.rs:64` | `evaluate_runtime_pheromone_policy` | verify | verify_signature; query report verified under the policy signer key [R] |  |
| `src/pheromone_policy.rs:87` | `evaluate_runtime_pheromone_policy` | verify | verify_signature; peer weights envelope, embedded `signer_key`, then trusted set [R] |  |
| `src/pheromone_policy.rs:267` | `validate_signed_verifier_material` | verify | verify_signature; `verify_signature()` first, trusted-set lookup by `verifier_id`, `key_id`, `public_key` after [R] |  |
| `src/program/compiler.rs:14` |  | schema | "chio.computer.program.v1" | `chio.computer.program.v1` |
| `src/program/compiler.rs:15` |  | schema | "chio.computer.occurrence.v1" | `chio.computer.occurrence.v1` |
| `src/program/compiler.rs:16` |  | schema | "chio.computer.compiled.v1" | `chio.computer.compiled.v1` |
| `src/program/mod.rs:11` |  | schema | _SCHEMA: &str =,"chio.computer.compiled-description.v1" | `chio.computer.compiled-description.v1` |
| `src/schema.rs:7` |  | schema | _SCHEMA: &str =,"chio.runtime.admission-profile.v1" | `chio.runtime.admission-profile.v1` |
| `src/schema.rs:8` |  | schema | _SCHEMA: &str =,"chio.runtime.admission-bundle.v1" | `chio.runtime.admission-bundle.v1` |
| `src/schema.rs:9` |  | schema | _SCHEMA: &str =,"chio.runtime.verifier-trust-bundle.v1" | `chio.runtime.verifier-trust-bundle.v1` |
| `src/schema.rs:10` |  | schema | _SCHEMA: &str =,"chio.runtime.admission-report.v1" | `chio.runtime.admission-report.v1` |
| `src/schema.rs:12` |  | schema | _SCHEMA: &str =,"chio.runtime.step-evidence.v1" | `chio.runtime.step-evidence.v1` |
| `src/schema.rs:14` |  | schema | _SCHEMA: &str =,"chio.runtime.admission-store.v1" | `chio.runtime.admission-store.v1` |
| `src/schema.rs:15` |  | schema | _SCHEMA: &str =,"chio.runtime.trusted-verifiers.v1" | `chio.runtime.trusted-verifiers.v1` |
| `src/schema.rs:16` |  | schema | _SCHEMA: &str =,"chio.runtime.pheromone-policy.v1" | `chio.runtime.pheromone-policy.v1` |
| `src/schema.rs:17` |  | schema | _SCHEMA: &str = | `CHIO_RUNTIME_PHEROMONE_POLICY_DECISION_SCHEMA (value on next line)` |
| `src/schema.rs:18` |  | schema | "chio.runtime.pheromone-policy-decision.v1" | `chio.runtime.pheromone-policy-decision.v1` |
| `src/schema.rs:19` |  | schema | _SCHEMA: &str =,"chio.runtime.peer-weights.v1" | `chio.runtime.peer-weights.v1` |
| `src/schema.rs:20` |  | schema | _SCHEMA: &str =,"chio.pheromone.query-report.v1" | `chio.pheromone.query-report.v1` |
| `src/schema.rs:22` |  | schema | _SCHEMA: &str =,"chio.runtime.orchestration-plan.v1" | `chio.runtime.orchestration-plan.v1` |
| `src/schema.rs:23` |  | schema | _SCHEMA: &str =,"chio.runtime.orchestration-profile.v1" | `chio.runtime.orchestration-profile.v1` |
| `src/schema.rs:24` |  | schema | _SCHEMA: &str =,"chio.runtime.run-contract.v1" | `chio.runtime.run-contract.v1` |
| `src/schema.rs:25` |  | schema | _SCHEMA: &str = | `CHIO_RUNTIME_ORCHESTRATION_RUN_REPORT_SCHEMA (value on next line)` |
| `src/schema.rs:26` |  | schema | "chio.runtime.orchestration-run-report.v1" | `chio.runtime.orchestration-run-report.v1` |
| `src/schema.rs:27` |  | schema | _SCHEMA: &str = | `CHIO_RUNTIME_ORCHESTRATION_RESUME_PLAN_SCHEMA (value on next line)` |
| `src/schema.rs:28` |  | schema | "chio.runtime.orchestration-resume-plan.v1" | `chio.runtime.orchestration-resume-plan.v1` |
| `src/schema.rs:29` |  | schema | _SCHEMA: &str = | `CHIO_RUNTIME_ORCHESTRATION_STATUS_REPORT_SCHEMA (value on next line)` |
| `src/schema.rs:30` |  | schema | "chio.runtime.orchestration-status-report.v1" | `chio.runtime.orchestration-status-report.v1` |
| `src/schema.rs:31` |  | schema | _SCHEMA: &str =,"chio.runtime.proof-drift-report.v1" | `chio.runtime.proof-drift-report.v1` |
| `src/schema.rs:32` |  | schema | _SCHEMA: &str = | `CHIO_RUNTIME_ORCHESTRATION_NEGATIVE_CORPUS_SCHEMA (value on next line)` |
| `src/schema.rs:33` |  | schema | "chio.runtime.orchestration-negative-fixture-corpus.v1" | `chio.runtime.orchestration-negative-fixture-corpus.v1` |
| `src/schema.rs:34` |  | schema | _SCHEMA: &str =,"chio.runtime.supervisor-profile.v1" | `chio.runtime.supervisor-profile.v1` |
| `src/schema.rs:35` |  | schema | _SCHEMA: &str =,"chio.runtime.run-lease.v1" | `chio.runtime.run-lease.v1` |
| `src/schema.rs:36` |  | schema | _SCHEMA: &str =,"chio.runtime.scheduler-tick-report.v1" | `chio.runtime.scheduler-tick-report.v1` |
| `src/schema.rs:37` |  | schema | _SCHEMA: &str = | `CHIO_RUNTIME_EVIDENCE_SINK_HEALTH_REPORT_SCHEMA (value on next line)` |
| `src/schema.rs:38` |  | schema | "chio.runtime.evidence-sink-health-report.v1" | `chio.runtime.evidence-sink-health-report.v1` |
| `src/schema.rs:39` |  | schema | _SCHEMA: &str =,"chio.runtime.recovery-drill-report.v1" | `chio.runtime.recovery-drill-report.v1` |
| `src/schema.rs:40` |  | schema | _SCHEMA: &str = | `CHIO_RUNTIME_ARTIFACT_RETENTION_PROFILE_SCHEMA (value on next line)` |
| `src/schema.rs:41` |  | schema | "chio.runtime.artifact-retention-profile.v1" | `chio.runtime.artifact-retention-profile.v1` |
| `src/schema.rs:42` |  | schema | _SCHEMA: &str = | `CHIO_RUNTIME_ARTIFACT_RETENTION_PLAN_SCHEMA (value on next line)` |
| `src/schema.rs:43` |  | schema | "chio.runtime.artifact-retention-plan.v1" | `chio.runtime.artifact-retention-plan.v1` |
| `src/schema.rs:44` |  | schema | _SCHEMA: &str =,"chio.runtime.provider-bindings.v1" | `chio.runtime.provider-bindings.v1` |
| `src/schema.rs:45` |  | schema | _SCHEMA: &str = | `CHIO_RUNTIME_PROVIDER_HEALTH_REPORT_SCHEMA (value on next line)` |
| `src/schema.rs:46` |  | schema | "chio.runtime.provider-health-report.v1" | `chio.runtime.provider-health-report.v1` |
| `src/schema.rs:47` |  | schema | _SCHEMA: &str =,"chio.runtime.ops-status-report.v1" | `chio.runtime.ops-status-report.v1` |
| `src/schema.rs:48` |  | schema | _SCHEMA: &str = | `CHIO_RUNTIME_OPS_NEGATIVE_CORPUS_SCHEMA (value on next line)` |
| `src/schema.rs:49` |  | schema | "chio.runtime.ops-negative-fixture-corpus.v1" | `chio.runtime.ops-negative-fixture-corpus.v1` |
| `src/schema.rs:50` |  | schema | _SCHEMA: &str =,"chio.runtime.failure-code-registry.v1" | `chio.runtime.failure-code-registry.v1` |
| `src/schema.rs:52` |  | schema | _SCHEMA: &str = | `CHIO_GOVERNANCE_LADDER_MANIFEST_SCHEMA (value on next line)` |
| `src/schema.rs:53` |  | schema | "chio.federation.governance-ladder-manifest.v1" | `chio.federation.governance-ladder-manifest.v1` |
| `src/schema.rs:54` |  | schema | _SCHEMA: &str =,"chio.federation.treaty-scope.v1" | `chio.federation.treaty-scope.v1` |
| `src/schema.rs:55` |  | schema | _SCHEMA: &str = | `CHIO_TREATY_SCOPE_SCHEMA (value on next line)` |
| `src/schema.rs:56` |  | schema | _SCHEMA: &str = | `CHIO_FEDERATION_LADDER_INTERSECTION_SCHEMA (value on next line)` |
| `src/schema.rs:57` |  | schema | "chio.federation.ladder-intersection.v1" | `chio.federation.ladder-intersection.v1` |
| `src/schema.rs:58` |  | schema | _SCHEMA: &str = | `CHIO_LADDER_INTERSECTION_SCHEMA (value on next line)` |
| `src/schema.rs:59` |  | schema | _SCHEMA: &str = | `CHIO_FEDERATION_CROSS_KERNEL_CONTINUATION_SCHEMA (value on next line)` |
| `src/schema.rs:60` |  | schema | "chio.federation.cross-kernel-continuation.v1" | `chio.federation.cross-kernel-continuation.v1` |
| `src/schema.rs:61` |  | schema | _SCHEMA: &str = | `CHIO_CROSS_KERNEL_CONTINUATION_SCHEMA (value on next line)` |
| `src/schema.rs:63` |  | schema | _SCHEMA: &str = | `CHIO_FEDERATION_RECEIPT_LINEAGE_STATEMENT_SCHEMA (value on next line)` |
| `src/schema.rs:64` |  | schema | "chio.federation.receipt-lineage-statement.v1" | `chio.federation.receipt-lineage-statement.v1` |
| `src/schema.rs:65` |  | schema | _SCHEMA: &str = | `CHIO_RECEIPT_LINEAGE_STATEMENT_SCHEMA (value on next line)` |
| `src/schema.rs:67` |  | schema | _SCHEMA: &str = | `CHIO_FEDERATION_CROSS_BOUNDARY_ADMISSION_REPORT_SCHEMA (value on next line)` |
| `src/schema.rs:68` |  | schema | "chio.federation.cross-boundary-admission-report.v1" | `chio.federation.cross-boundary-admission-report.v1` |
| `src/schema.rs:69` |  | schema | _SCHEMA: &str = | `CHIO_CROSS_BOUNDARY_ADMISSION_REPORT_SCHEMA (value on next line)` |
| `src/schema.rs:71` |  | schema | _SCHEMA: &str = | `CHIO_FEDERATION_BILATERAL_INVOCATION_SCHEMA (value on next line)` |
| `src/schema.rs:72` |  | schema | "chio.federation.bilateral-invocation.v1" | `chio.federation.bilateral-invocation.v1` |
| `src/schema.rs:73` |  | schema | _SCHEMA: &str = | `CHIO_BILATERAL_INVOCATION_SCHEMA (value on next line)` |
| `src/schema.rs:74` |  | schema | _SCHEMA: &str = | `CHIO_FEDERATION_RECEIPT_LINEAGE_BUNDLE_SCHEMA (value on next line)` |
| `src/schema.rs:75` |  | schema | "chio.federation.receipt-lineage-bundle.v1" | `chio.federation.receipt-lineage-bundle.v1` |
| `src/schema.rs:76` |  | schema | _SCHEMA: &str = | `CHIO_RECEIPT_LINEAGE_BUNDLE_SCHEMA (value on next line)` |
| `src/schema.rs:77` |  | schema | _SCHEMA: &str = | `CHIO_TREATY_NEGATIVE_CORPUS_SCHEMA (value on next line)` |
| `src/schema.rs:78` |  | schema | "chio.federation.treaty-negative-fixture-corpus.v1" | `chio.federation.treaty-negative-fixture-corpus.v1` |
| `src/schema.rs:79` |  | schema | _SCHEMA: &str = | `CHIO_TREATY_RUNTIME_NEGATIVE_CORPUS_SCHEMA (value on next line)` |
| `src/schema.rs:80` |  | schema | "chio.federation.treaty-runtime-negative-fixture-corpus.v1" | `chio.federation.treaty-runtime-negative-fixture-corpus.v1` |
| `src/schema.rs:82` |  | schema | _SCHEMA: &str = | `CHIO_ATTEST_BUYER_ATTESTATION_PACKET_SCHEMA (value on next line)` |
| `src/schema.rs:83` |  | schema | "chio.attest.buyer-attestation-packet.v1" | `chio.attest.buyer-attestation-packet.v1` |
| `src/schema.rs:84` |  | schema | _SCHEMA: &str = | `CHIO_BUYER_ATTESTATION_PACKET_SCHEMA (value on next line)` |
| `src/schema.rs:85` |  | schema | _SCHEMA: &str = | `CHIO_ATTEST_BUYER_ATTESTATION_VERIFICATION_REPORT_SCHEMA (value on next line)` |
| `src/schema.rs:86` |  | schema | "chio.attest.buyer-attestation-verification-report.v1" | `chio.attest.buyer-attestation-verification-report.v1` |
| `src/schema.rs:87` |  | schema | _SCHEMA: &str = | `CHIO_BUYER_ATTESTATION_VERIFICATION_REPORT_SCHEMA (value on next line)` |
| `src/schema.rs:89` |  | schema | _SCHEMA: &str = | `CHIO_ATTEST_BUYER_ATTESTATION_REVIEW_PACKAGE_SCHEMA (value on next line)` |
| `src/schema.rs:90` |  | schema | "chio.attest.buyer-attestation-review-package.v1" | `chio.attest.buyer-attestation-review-package.v1` |
| `src/schema.rs:91` |  | schema | _SCHEMA: &str = | `CHIO_BUYER_ATTESTATION_REVIEW_PACKAGE_SCHEMA (value on next line)` |
| `src/schema.rs:93` |  | schema | _SCHEMA: &str = | `CHIO_ATTEST_BUYER_ATTESTATION_REVIEW_REPORT_SCHEMA (value on next line)` |
| `src/schema.rs:94` |  | schema | "chio.attest.buyer-attestation-review-report.v1" | `chio.attest.buyer-attestation-review-report.v1` |
| `src/schema.rs:95` |  | schema | _SCHEMA: &str = | `CHIO_BUYER_ATTESTATION_REVIEW_REPORT_SCHEMA (value on next line)` |
| `src/serde_io.rs:114` | `sign_runtime_admission_report` | sign | sign_runtime_admission_report; `sign_runtime_admission_report(report, &Keypair)` [R] |  |
| `src/serde_io.rs:118` | `sign_runtime_admission_report` | sign | sign; `SignedExportEnvelope::sign` of `chio.runtime.admission-report.v1` [R] |  |
| `src/serde_io.rs:138` | `verify_signed_runtime_admission_report` | verify | verify_signed_runtime_admission_report |  |
| `src/serde_io.rs:146` | `verify_signed_runtime_admission_report` | verify | verify_signature; signer equality with `expected_signer`, then `verify_signature` [R] |  |
| `src/store/json.rs:146` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/store/memory.rs:81` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/store/sqlite.rs:52` | `open_with_clock` | verify | verify_source_qualification_on_open; no signature check [R] |  |
| `src/store/sqlite/admission_replay.rs:53` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/store/sqlite/admission_replay.rs:57` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_treaty_authorization |  |
| `src/store/sqlite/admission_replay.rs:60` | `verify_operation_owned_runtime_source` | verify | verify_operation_owned_runtime_source |  |
| `src/store/sqlite/admission_replay.rs:64` | `verify_operation_owned_runtime_source` | verify | verify_runtime_source; no signature check [R] |  |
| `src/store/sqlite/source_qualification.rs:106` | `verify_runtime_source` | verify | verify_runtime_source; no signature check [R] |  |
| `src/store/sqlite/source_qualification.rs:123` | `verify_source_qualification_on_open` | verify | verify_source_qualification_on_open; no signature check [R] |  |
| `src/store/sqlite/source_qualification.rs:186` | `verify_exact` | verify | verify_exact; no signature check [R] |  |
| `src/store/sqlite/source_qualification.rs:190` | `verify_exact` | verify | verify_runtime_source; no signature check [R] |  |
| `src/store/sqlite/treaty_epochs/authorization.rs:18` | `claim_id` | schema | "chio.runtime-treaty-authorization.v1" | `chio.runtime-treaty-authorization.v1` |
| `src/store/sqlite/treaty_epochs/authorization.rs:70` | `verify_authorization_context` | verify | verify_authorization_context; no signature check [R] |  |
| `src/store/sqlite/treaty_epochs/authorization.rs:106` | `authorize_current_treaty` | verify | verify_authorization_context; no signature check [R] |  |
| `src/store/sqlite/treaty_epochs/authorization.rs:210` | `verify_retained_treaty_authorization` | verify | verify_retained_treaty_authorization |  |
| `src/store/sqlite/treaty_epochs/authorization.rs:238` | `verify_retained_treaty_authorization` | verify | verify_authorization_context; no signature check [R] |  |
| `src/store/sqlite/treaty_epochs/storage.rs:73` | `authority_id` | schema | "chio.treaty-epoch-authority.v1" | `chio.treaty-epoch-authority.v1` |
| `src/store/traits.rs:17` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/store/traits.rs:22` | `verify_operation_owned_runtime_source` | verify | verify_operation_owned_runtime_source |  |
| `src/store/traits.rs:151` | `verify_retained_runtime_treaty_authorization` | verify | verify_retained_runtime_treaty_authorization |  |
| `src/treaty.rs:250` | `validate_treaty_scope` | key-encoding | _key.to_hex; `public_key.to_hex()` as a dedup key for participant keys [R] |  |
| `src/treaty/predicate.rs:16` |  | schema | _SCHEMA: &str = | `CHIO_BOUNDED_TREATY_PREDICATE_SCHEMA (value on next line)` |
| `src/treaty/predicate.rs:17` |  | schema | "chio.federation.bounded-treaty-predicate.v1" | `chio.federation.bounded-treaty-predicate.v1` |
| `src/treaty_epoch.rs:15` |  | schema | _SCHEMA: &str =,"chio.treaty-epoch.v1" | `chio.treaty-epoch.v1` |
| `src/treaty_epoch/update.rs:44` | `verify_treaty_epoch_update` | verify | verify_treaty_epoch_update |  |
| `src/treaty_epoch/update.rs:58` | `verify_treaty_epoch_update` | verify | verify_signature; signer equality with `pinned_authority` at :50, then `verify_signature(pinned_authority)` [R] |  |
| `src/treaty_epoch/update.rs:73` | `sign_treaty_epoch_record` | sign | sign_treaty_epoch_record |  |
| `src/treaty_epoch/update.rs:79` | `sign_treaty_epoch_record` | sign | sign_with_backend; `SignedTreatyEpochV1::sign_with_backend(body, &dyn SigningBackend)` [R] |  |
| `src/treaty_epoch/update.rs:81` | `sign_treaty_epoch_record` | verify | verify_treaty_epoch_update |  |
| `src/treaty_epoch/update.rs:94` | `treaty_epoch_from_wire` | verify | verify_treaty_epoch_update | `chio.treaty-epoch.v1` |
| `src/treaty_epoch/update.rs:120` | `validate_record` | key-encoding | _key.to_hex |  |
| `src/work/decode.rs:166` | `check_record_schema` | schema | "chio.work.request.v1" | `chio.work.request.v1` |
| `src/work/decode.rs:167` | `check_record_schema` | schema | "chio.work.response.v1" | `chio.work.response.v1` |
| `src/work/decode.rs:168` | `check_record_schema` | schema | "chio.work.preparation.v1" | `chio.work.preparation.v1` |
| `src/work/decode.rs:169` | `check_record_schema` | schema | "chio.work.command.v1" | `chio.work.command.v1` |
| `src/work/decode.rs:170` | `check_record_schema` | schema | "chio.work.join-inputs.v1" | `chio.work.join-inputs.v1` |
| `src/work/wire.rs:30` |  | schema | "chio.work.request.v1" | `chio.work.request.v1` |
| `src/work/wire.rs:31` |  | schema | "chio.work.response.v1" | `chio.work.response.v1` |
| `src/work/wire.rs:32` |  | schema | "chio.work.preparation.v1" | `chio.work.preparation.v1` |
| `src/work/wire.rs:33` |  | schema | "chio.work.command.v1" | `chio.work.command.v1` |
| `src/work/wire.rs:34` |  | schema | "chio.work.join-inputs.v1" | `chio.work.join-inputs.v1` |

Sigstore, Rekor or cosign matches in production code (grouped by file):

| file | lines | count | functions |
|---|---|---|---|
| `src/schema.rs` | 172-172 | 1 |  |
| `src/treaty.rs` | 796-796 | 1 | `ladder_co_sign_mode` |

Test, example, bench, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `benches/cross_boundary_admission.rs` | test | 0 | 0 | 2 | 0 | 0 | 0 |  |
| `benches/fixtures/treaty_admission_fixture.rs` | test | 4 | 0 | 7 | 0 | 1 | 0 |  |
| `src/admission/preparation/tests.rs` | test | 4 | 1 | 0 | 1 | 0 | 1 | `chio.pheromone.query-report.v1` |
| `src/admission/preparation/tests/pheromone_policy.rs` | test | 19 | 0 | 0 | 7 | 0 | 9 | `chio.pheromone.query-report.v1`, `chio.runtime.admission-bundle.v1`, `chio.runtime.admission-profile.v1`, `chio.runtime.admission-report.v1`, `chio.runtime.peer-weights.v1`, `chio.runtime.pheromone-policy-decision.v1`, `chio.runtime.pheromone-policy.v1`, `chio.runtime.verifier-trust-bundle.v1` |
| `src/admission/preparation/tests/trust.rs` | test | 21 | 1 | 0 | 8 | 0 | 6 | `chio.pheromone.query-report.v1`, `chio.runtime.trust-floor-state.v1`, `chio.runtime.trusted-verifiers.v1` |
| `src/admission_hook/swarm_authority.rs` | test (inline mod) | 0 | 2 | 0 | 0 | 0 | 1 | `chio.swarm.route-plan-receipt.v1` |
| `src/store/sqlite/treaty_epochs/tests.rs` | test | 7 | 5 | 0 | 4 | 0 | 0 |  |
| `src/treaty_epoch/update.rs` | test (inline mod) | 13 | 12 | 0 | 10 | 0 | 1 | `chio.other-domain.v1` |
| `tests/placeholder_verifier_trust_bundle.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 | `chio.runtime.verifier-trust-bundle.v1` |
| `tests/runtime_admission/operation_owned.rs` | test | 0 | 1 | 0 | 1 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/caller.rs` | test | 1 | 1 | 0 | 2 | 0 | 4 | `chio.caller-claim-history.v1`, `chio.caller-claim-intent.v1`, `chio.kernel-caller-return-context.v1` |
| `tests/runtime_admission/operation_owned/caller/authenticated.rs` | test | 1 | 1 | 0 | 2 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/combined.rs` | test | 1 | 2 | 0 | 2 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/combined/authority_commit.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/combined/crash.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/combined/crash/harness.rs` | test | 0 | 0 | 4 | 0 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/combined/epoch_ordering.rs` | test | 1 | 5 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/combined/lifecycle.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/combined/native_validity.rs` | test | 4 | 2 | 1 | 1 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/combined/treaty_epoch.rs` | test | 1 | 4 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/grant_fallback.rs` | test | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/live_swarm.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/operation_owned/live_swarm/evolution.rs` | test | 0 | 1 | 0 | 2 | 1 | 0 |  |
| `tests/runtime_admission/operation_owned/revalidation.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/preparation_faults.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/preparation_fixture_support.rs` | test | 0 | 0 | 0 | 2 | 0 | 0 |  |
| `tests/runtime_admission/preparation_tests.rs` | test | 5 | 2 | 0 | 2 | 2 | 13 | `chio.runtime.admission-bundle.v1`, `chio.runtime.admission-profile.v1`, `chio.runtime.admission-report.v1` |
| `tests/runtime_admission/request_preparation.rs` | test | 0 | 0 | 0 | 0 | 4 | 0 |  |
| `tests/runtime_admission/swarm_binding.rs` | test | 1 | 2 | 0 | 0 | 1 | 0 |  |
| `tests/runtime_admission/swarm_binding/fixtures.rs` | test | 4 | 0 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/swarm_binding/kernel.rs` | test | 1 | 2 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/swarm_binding_preparation.rs` | test | 3 | 3 | 2 | 0 | 2 | 0 |  |
| `tests/runtime_admission/swarm_evolution.rs` | test | 4 | 0 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/swarm_fixtures.rs` | test | 5 | 0 | 2 | 0 | 1 | 0 |  |
| `tests/runtime_admission/swarm_preparation.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_admission/swarm_request_support.rs` | test | 0 | 0 | 0 | 0 | 1 | 0 |  |
| `tests/runtime_buyer_review.rs` | test | 3 | 32 | 5 | 0 | 5 | 10 | `chio.attest.proof-package.v1`, `chio.attest.selective-disclosure-proof.v1`, `chio.attest.verifier-report.v1`, `chio.federation.verification-context.v1`, `chio.federation.verifier-trust-bundle.v1`, `chio.governance-receipt.v1`, `chio.workflow-receipt.v1` |
| `tests/runtime_buyer_review/packet_admission.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_ops.rs` | test | 0 | 0 | 0 | 0 | 0 | 28 | `chio.runtime.artifact-retention-plan.v1`, `chio.runtime.artifact-retention-profile.v1`, `chio.runtime.evidence-manifest.v1`, `chio.runtime.evidence-sink-health-report.v1`, `chio.runtime.ops-status-report.v1`, `chio.runtime.orchestration-plan.v1`, `chio.runtime.orchestration-run-report.v1`, `chio.runtime.orchestration-status-report.v1`, `chio.runtime.proof-drift-report.v1`, `chio.runtime.proof-parity-report.v1`, `chio.runtime.proof-regeneration-input.v1`, `chio.runtime.proof-regeneration-report.v1`, `chio.runtime.provider-bindings.v1`, `chio.runtime.recovery-drill-report.v1`, `chio.runtime.run-lease.v1`, `chio.runtime.scheduler-tick-report.v1`, `chio.runtime.step-evidence.v1`, `chio.runtime.supervisor-profile.v1`, `chio.runtime.workflow-run-report.v1` |
| `tests/runtime_ops_provider_health.rs` | test | 0 | 0 | 0 | 0 | 0 | 2 | `chio.runtime.provider-health-report.v1` |
| `tests/runtime_orchestration.rs` | test | 0 | 0 | 0 | 0 | 0 | 2 | `chio.runtime.orchestration-profile.v1`, `chio.runtime.run-contract.v1` |
| `tests/runtime_source_qualification.rs` | test | 0 | 6 | 0 | 0 | 0 | 0 |  |
| `tests/runtime_store.rs` | test | 0 | 2 | 0 | 2 | 0 | 0 |  |
| `tests/runtime_treaty.rs` | test | 0 | 0 | 0 | 0 | 0 | 4 | `chio.federation.bounded-treaty-predicate.v2`, `chio.federation.cross-boundary-admission-report.v1`, `chio.federation.ladder-intersection.v1`, `chio.federation.treaty-scope.v1` |
| `tests/support/runtime_admission.rs` | test | 16 | 2 | 0 | 6 | 1 | 1 | `chio.pheromone.query-report.v1`, `chio.treaty-epoch.v1` |
| `tests/support/treaty.rs` | test | 0 | 0 | 0 | 2 | 0 | 0 |  |
| `tests/work_contracts.rs` | test | 0 | 0 | 0 | 0 | 0 | 8 | `chio.work.preparation.v9`, `chio.work.request.v2`, `chio.work.response.v1` |
| `tests/work_contracts/positives.rs` | test | 4 | 0 | 1 | 0 | 1 | 6 | `chio.recovery.observation.v1`, `chio.work.command.v1`, `chio.work.join-inputs.v1`, `chio.work.preparation.v1`, `chio.work.request.v1`, `chio.work.response.v1` |
| `tests/work_contracts/rec0a.rs` | test | 0 | 0 | 0 | 0 | 0 | 2 | `chio.work.response.v1` |

The two Sigstore-name matches are false positives: `src/schema.rs:172` is the failure code string `chio_ladder_invalid_cosign_mode` and `src/treaty.rs:796` is in `ladder_co_sign_mode`. Neither names Sigstore or cosign the tool [R].

Of the 212 production rows, 98 are schema constants (`src/schema.rs` lines 7-95 alone hold 64). The signature sites proper are: one signer of an admission report (`serde_io.rs:114-118`), one treaty epoch signer through `SigningBackend` (`treaty_epoch/update.rs:73-79`), wrapper verifies at `admission.rs:61`, `pheromone_policy.rs:54, 64, 87, 267`, `serde_io.rs:146`, `treaty_epoch/update.rs:58`, receipt embedded-key verifies at `buyer/proof_package.rs:275, 382`, and two bilateral DSSE verifies through `chio-federation` (`admission_hook/dsse.rs:125`, `buyer/strict_dsse.rs:103`) [R].

## 3. `cutover-wave-items.md` entries naming these crates

- Line 53, under the bullet at line 51 "**Body freeze: a dedicated `ExemptDsse` key for the bilateral signer**": "**A treaty scope is not signed; a signed treaty epoch record authenticates it.** `TreatyScope` (`crates/kernel/chio-runtime-core/src/types.rs:236`) is hashed, never signed (`treaty.rs:65-82`). The runtime store accepts it only when its treaty id, participant kernel ids, participant public keys, ladder hashes, trust bundle hash and epoch hash equal the current `chio.treaty-epoch.v1` record (`store/sqlite/treaty_epochs/authorization.rs:21-51`). That record is wrapper-signed, and its signer must equal the authority key pinned for that verifier and treaty (`treaty_epoch/update.rs:44-72`; pin in table `runtime_treaty_epoch_pins`, `store/sqlite/treaty_epochs/storage.rs:76-104`, written by `provision_treaty_epoch_authority`, `store/sqlite/treaty_epochs.rs:39`). On main only the loopback harness and tests sign an epoch record or provision a pin (`crates/kernel/chio-runtime-harness/src/treaty.rs:61-90`); no production producer exists."
- Line 51 itself: "Treaty scopes (`treaty_scope.participant_public_keys`) and verifier trust bundles (`peers[].publicKey`) must list that dedicated key." Both lists are read in this crate (`src/treaty.rs:248-250`, `src/buyer/strict_dsse.rs:140-175`).
- Line 55, "**Body freeze: `chio.treaty-epoch.v1` has no role row**": recommends `OperatorConfig`; required tests if ruled so: `operator_config_signs_the_treaty_epoch`, `receipt_and_capability_roles_refuse_the_treaty_epoch`. The verifier and the signer of the id are in this crate (`src/treaty_epoch/update.rs:44, 73`).
- Lines 169-176, "**Callers of the removed `PublicKey` hex and Ed25519 API**": names only `chio-pheromone` and `chio-fiscal`; line 294 widens it to other crates and says "Each owner card's zero-hit grep gate covers them". Both crates here call `to_hex` on keys (section 2, key-encoding rows); neither is named in either line.
- Line 196, "**Hedged signing breaks identity hashes that include a signature**": rule for every wave. Known case in this family: `SignedContainerLaunchRecord::sha256` (`chio-process/src/container_launch.rs:135-140`), recorded as F1 in `f2-cli-operator-config.md`. Not grepped further for this skeleton.
- Lines 250-252, "**Keys generated when a seed is missing**": names `chio-control-plane` and `chio mcp wrap`, not `chio-process`. `chio-process` generates a child subject key at `src/store/children.rs:125` (section 2).
- No other line names `chio-process` or `chio-runtime-core` (checked with `grep -n -i` on the file for both names, `treaty`, `admission-report`, `container-launch`, `process_delegation`).

## 4. Role-table ids

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.process.container-launch.v1` | `Receipt` | `chio-process/src/container_launch.rs:109` (`SignedContainerLaunchRecord::sign`), called by `chio-cli` `process_host/runner/container.rs:627-628` | `src/container_launch.rs:125` (`verify`; RT says "signed, never verified": no production caller of `verify` was checked here) | RT line 158 |
| `chio.runtime.verifier-trust-bundle.v1` | `OperatorConfig` | none in these crates (`chio-cli` `dispatch/runtime/signing.rs:7-19`, per f2-cli-operator-config) | `chio-runtime-core/src/admission.rs:61` | registry dump `operator_config`; f2-cli-operator-config (a) |
| `chio.runtime.peer-weights.v1` | `OperatorConfig` | none in these crates | `chio-runtime-core/src/pheromone_policy.rs:84-91` | registry dump `operator_config` |
| `chio.treaty-epoch.v1` | `OperatorConfig` | `chio-runtime-core/src/treaty_epoch/update.rs:73-79` (`sign_treaty_epoch_record`, through `&dyn SigningBackend`) | `src/treaty_epoch/update.rs:44-72` (`verify_treaty_epoch_update`, pinned authority) | registry dump `operator_config`; `cutover-wave-items.md` line 55 recommended it |
| `chio.receipt.v1` | `Receipt` | none | `chio-runtime-core/src/buyer/proof_package.rs:275, 382` (embedded key) | w1b line 136 |
| `chio.workflow-receipt.v1` | `Subject` | none | none in `src` (test file `tests/runtime_buyer_review.rs:673, 800`) | registry dump `subject`; `cutover-wave-items.md` line 9 |
| bilateral in-toto DSSE statement (no schema id) | `ExemptDsse` | none | `chio-runtime-core/src/admission_hook/dsse.rs:125`, `src/buyer/strict_dsse.rs:103` (both through `chio-federation`) | w1b line 376; `cutover-wave-items.md` line 51 |

- delete: `chio.runtime.admission-report.v1` (`chio-runtime-core/src/schema.rs:10` constant; signer `src/serde_io.rs:114-120`; verifier `src/serde_io.rs:136-148`). RT line 196, DELETE (D1), "signer and verifier"; spec section 9.34.
- delete: `chio.runtime.pheromone-policy.v1` (`src/schema.rs:16`; verified at `src/pheromone_policy.rs:50-58`). Spec section 9.34; RT lead ruling Q-A and flow ruling 1 (owner `wave2:chio-pheromone`, "the deletion is done by w1x").
- delete: `chio.pheromone.query-report.v1` (`src/schema.rs:20`; `src/serde_io.rs:181-187` schema check; verified at `src/pheromone_policy.rs:61-68`). Same rulings as above.
- delete: `chio.swarm.route-plan-receipt.v1` (test only: `src/admission_hook/swarm_authority.rs:320`, inside the inline test module). Spec section 9.34.
- delete: `chio.attest.selective-disclosure-proof.v1` (test only: `tests/runtime_buyer_review.rs:711`). RT line 41, DELETE (not a wrapper); spec section 9.34.

Other schema strings in these crates have no row in `role-table-ruled.md` or `role-table-registry-dump.txt`: in `chio-process`, `chio.process.abi.v1`, `.blobs.v1`, `.host-route.v1`, `.host.v1`, `.known-outcome-only.v1`, `.security-context.v1`, `.v1`; in `chio-runtime-core`, the `chio.computer.*` (9), `chio.work.*` (6), `chio.runtime.*` report and profile ids in `src/schema.rs` other than the three above, the `chio.federation.*` treaty and lineage ids (10), the four `chio.attest.buyer-attestation-*` ids, `chio.attest.proof-package.v1`, and `chio.runtime-*` and `chio.treaty-epoch-authority.v1` domain strings. Not checked whether each is signed.

## 5. Doc references

`chio-process`: none (no deleted id is named in the crate).

`chio-runtime-core`, `chio.runtime.admission-report.v1`:

- `deleted-id-doc-references.md:82`: `docs/security/toolchain/wire-schema-duplicates.md:822:chio.runtime.admission-report.v1`
- `deleted-id-doc-references.md:181`: `spec/CHIO-PQ-1.md:1271:chio.runtime.admission-report.v1`
- `deleted-id-doc-references.md:349`: `spec/fixtures/shared-security-identifiers.json:40:chio.runtime.admission-report.v1`
- `deleted-id-doc-references.md:421`: `spec/schemas/chio-runtime/v1/admission-report.schema.json:31:chio.runtime.admission-report.v1`
- `deleted-id-doc-references.md:687`: `spec/schemas/registry.json:789:chio.runtime.admission-report.v1`
- `deleted-id-doc-references.md:953`: `spec/schemas/signed-artifact-examples/chio.runtime.admission-report.v1/captured-1.json:150:chio.runtime.admission-report.v1`
- `deleted-id-doc-references.md:1251`: `spec/wire-schemas.lock:5183:chio.runtime.admission-report.v1`

`chio-runtime-core`, the two local pheromone ids (owner per RT flow ruling 1 is `wave2:chio-pheromone`, deletion by w1x; listed here because this crate names both ids in production code):

- `deleted-id-doc-references.md:1293`: `spec/fixtures/shared-security-identifiers.json:124:chio.runtime.pheromone-policy.v1`
- `deleted-id-doc-references.md:1294`: `spec/schemas/chio-pheromone/v1/query-report.schema.json:9:chio.pheromone.query-report.v1`
- `deleted-id-doc-references.md:1295`: `spec/schemas/chio-runtime/v1/pheromone-policy.schema.json:29:chio.runtime.pheromone-policy.v1`
- `deleted-id-doc-references.md:1296`: `spec/schemas/chio-wire/v1/README.md:317:chio.pheromone.query-report.v1`
- `deleted-id-doc-references.md:1297`: `spec/schemas/chio-wire/v1/README.md:365:chio.runtime.pheromone-policy.v1`
- `deleted-id-doc-references.md:1298`: `spec/schemas/chio-wire/v1/pheromone/pheromone-query-report-body.schema.json:4:chio.pheromone.query-report.v1`
- `deleted-id-doc-references.md:1299`: `spec/schemas/chio-wire/v1/pheromone/pheromone-query-report-body.schema.json:49:chio.pheromone.query-report.v1`
- `deleted-id-doc-references.md:1300`: `spec/schemas/chio-wire/v1/runtime/runtime-pheromone-policy-body.schema.json:4:chio.runtime.pheromone-policy.v1`
- `deleted-id-doc-references.md:1301`: `spec/schemas/chio-wire/v1/runtime/runtime-pheromone-policy-body.schema.json:100:chio.runtime.pheromone-policy.v1`
- `deleted-id-doc-references.md:1302`: `spec/schemas/registry.json:3910:chio.pheromone.query-report.v1`
- `deleted-id-doc-references.md:1303`: `spec/schemas/registry.json:4217:chio.runtime.pheromone-policy.v1`
- `deleted-id-doc-references.md:1304`: `spec/schemas/signed-artifact-examples/chio.pheromone.query-report.v1/captured-1.json:11:chio.pheromone.query-report.v1`
- `deleted-id-doc-references.md:1305`: `spec/schemas/signed-artifact-examples/chio.runtime.pheromone-policy.v1/captured-1.json:26:chio.runtime.pheromone-policy.v1`
- `deleted-id-doc-references.md:1306`: `spec/schemas/signed-artifact-schemas.json:3190:chio.pheromone.query-report.v1`
- `deleted-id-doc-references.md:1307`: `spec/schemas/signed-artifact-schemas.json:3194:chio.pheromone.query-report.v1`
- `deleted-id-doc-references.md:1308`: `spec/schemas/signed-artifact-schemas.json:3637:chio.runtime.pheromone-policy.v1`
- `deleted-id-doc-references.md:1309`: `spec/schemas/signed-artifact-schemas.json:3641:chio.runtime.pheromone-policy.v1`
- `deleted-id-doc-references.md:1310`: `spec/wire-schemas.lock:4048:chio.pheromone.query-report.v1`
- `deleted-id-doc-references.md:1311`: `spec/wire-schemas.lock:5298:chio.runtime.pheromone-policy.v1`

`chio.swarm.route-plan-receipt.v1` has no line in `deleted-id-doc-references.md`. `chio.attest.selective-disclosure-proof.v1` lines belong to the selective-disclosure family (`w3-sweep`); this crate names it in one test only.

## 6. Facts the skeleton could not settle

- The map puts both crates in wave 4; `f2-cli-operator-config.md` lines 99, 218 and 294 place their tests under "wave 3 `chio-process`" and "wave 3 `chio-runtime-core`".
- The two local pheromone ids are coded in `chio-runtime-core` (wave 4), while RT flow ruling 1 makes the owner `wave2:chio-pheromone` with the deletion done by w1x. Which card removes `src/pheromone_policy.rs` and the pheromone constants in `src/schema.rs` is not stated. `chio.runtime.peer-weights.v1` is evaluated only with the pheromone policy (`src/pheromone_policy.rs:84-91`) and is not on the deleted list.
- a8r is not on main at `2949907fc5`: `git grep` finds neither `RuntimeVerifierConfiguration` nor `runtime_trusted_verifier_keys_unconfigured` in `chio-runtime-core/src`.
- ``cutover-wave-items.md`` line 55 says `chio.treaty-epoch.v1` has no role row; `role-table-registry-dump.txt` line 430 gives it `operator_config`. Which is current was not checked against w1b.
- Whether any production code calls `SignedContainerLaunchRecord::verify` (RT says never verified) was not checked outside `chio-process`.
- Whether `chio-process` child subject keys (`src/store/children.rs:125`) fall under the w3a F9 / w8k rule for generated keys is not stated by any card.
- `chio-runtime-core` `src/admission.rs:61` and `src/pheromone_policy.rs:267` verify under the envelope's own `signer_key` and check trust after; whether the trusted lookup compares the full key was read only at `pheromone_policy.rs:270-274` (it compares `public_key == *signer_key`).
- Test files `tests/runtime_buyer_review.rs` and `tests/runtime_admission/preparation_tests.rs` name schema ids but have no line matching the crypto patterns; they are not in the test table.
- Production row total for the card: 247 (35 + 212).
