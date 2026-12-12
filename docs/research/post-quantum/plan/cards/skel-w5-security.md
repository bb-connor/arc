# skel-w5-security: `chio-secret-broker` (owner card `w5-security`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: `crate-migration-order.md` gives `w5-security` one crate (line 44: wave 5, 1 crate, 249 hits, size M; crate row line 230). Read with `git show`, `git grep` and `git ls-tree` on `origin/main`, scoped to `crates/security/chio-secret-broker/`. Nothing was built, run or checked out. Paths are relative to the crate folder unless they start with `crates/` or `spec/`. `SB/` is the role table's abbreviation for `crates/security/chio-secret-broker/src` (`role-table-ruled.md` line 11).

## 1. Crates

| crate path | purpose (`Cargo.toml` description) | wave, map hits | owning card | other cards that touch it |
|---|---|---|---|---|
| `crates/security/chio-secret-broker` (141 files) | "Broker-mediated credential use with durable authoritative execution coordination" | wave 5, 249 hits (map line 230) | `w5-security` | f2-secret-broker (freeze of the twelve broker wrapper ids; records the Rust changes for "the wave 5 broker card", f2 line 422; tests `tests/freeze_bodies.rs`, f2 line 435); a7d-secret-broker (TLS: `Cargo.toml` rustls `ring`/`tls12`, `webpki-roots`, `rcgen`; `src/generic_https/rustls_transport.rs`; `src/host_https.rs`); a7b (names `rustls_transport.rs:49-68` and the `chio pki pinned-leaf` command a7d uses); a7c line 202 (points to a7d); a7g line 152 (dependency check only); w2a line 184 (`src/process_boundary_tests/native_keyring.rs` breaks when `chio-keyring` changes) |

What the written cards already cover, so this card does not repeat it:
- f2-secret-broker: the body and envelope schemas of the twelve broker wrapper ids, their `KeyId` members, body-digest domains (f2 lines 78-93) and the struct, digest and SQLite column changes in this crate that follow from them. f2 edits only `spec/schemas/`; the Rust is left to this card.
- a7d: all TLS code and TLS dependencies of this crate. Signature sites are not in a7d.
- Not covered by any written card: the key loading and key pins of the daemon (section 2 [R]), the `SigningBackend` / `Ed25519Backend` plumbing that w1a deletes, the governed admin approval check, the `PublicKey::from_hex` / `to_hex` / `is_weak_ed25519` callers, the binaries' key arguments, and the unregistered `chio.*` ids in section 4b.

Binaries (`Cargo.toml` `[[bin]]`): `chio-secret-brokerd`, `chio-broker-mcp`, `chio-docker-adapter`, `chio-repository-adapter`. Features: `kernel-admission`, `native-mcp`, `real-linux-enforcement`.

Dependencies that matter here: `chio-core-types` (all signing and verifying: `Keypair`, `PublicKey`, `Signature`, `SigningBackend`, `Ed25519Backend`, `sign_wrapped`, `verify_integrity_embedded_key`), `chio-security-types`, `chio-secure-ipc`, `chio-store-sqlite`, optional `chio-kernel`, `chio-manifest`, `chio-mcp-adapter`; `hmac` + `sha2` (symmetric credential-blob MAC, `src/encrypted_blob_backend.rs:381`); `rand_core` (`OsRng`); `rustls` with `ring` and `tls12` and `webpki-roots` (a7d). No direct `ed25519-dalek`, `p256` or `ring` signature use. Dev: `chio-control-plane`, `chio-keyring`, `chio-security-kernel`, `chio-cage`, `chio-flow`, `rcgen`. Map back edge: `chio-finding-market-store-postgres` (`w2-sweep`) to `chio-secret-broker` (map line 255).

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain). "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions, and outside `src/fuzz.rs` (feature `fuzz`) and Kani files. Production rows are listed one per line and include function definitions as well as call sites. Test, fuzz and Kani sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows marked [R] were read by hand.

### `crates/security/chio-secret-broker`

Counts: 223 production rows, 509 test, fuzz or Kani rows (plus the 10 rows below that the script put in production), 0 production lines naming Sigstore, Rekor or cosign.

Correction to the script: `src/ipc_client.rs` has its test module at line 749 and `src/migration.rs` at line 263 (`#[cfg(all(test, unix))]`); the script took an earlier `#[cfg(test)]` item as the boundary. Ten rows were moved out of the production table: `src/ipc_client.rs:793, 831, 864, 887, 984, 1000` (`PublicKey::from_hex` in tests) and `src/migration.rs:306, 338, 341, 396` (test `Keypair::from_seed(&[177; 32])` and `sign_enterprise_migration_transition`).

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/audit.rs:6` |  | key-gen | OsRng |  |
| `src/audit.rs:26` |  | schema | _SCHEMA: &str =,"chio.broker-audit-comparison.v1" | `BROKER_AUDIT_RUNNER_AUTHORIZATION_SCHEMA,chio.broker-audit-comparison.v1,chio.broker-audit-runner-authorization.v1` |
| `src/audit.rs:27` |  | schema | _SCHEMA: &str = | `BROKER_AUDIT_RUNNER_AUTHORIZATION_SCHEMA,chio.broker-audit-runner-authorization.v1` |
| `src/audit.rs:28` |  | schema | "chio.broker-audit-runner-authorization.v1" | `chio.broker-audit-runner-authorization.v1` |
| `src/audit.rs:35` |  | schema | _SCHEMA: &str =,"chio.broker-audit-intent.v1" | `chio.broker-audit-intent.v1` |
| `src/audit.rs:59` | `generate` | key-gen | OsRng |  |
| `src/audit.rs:294` | `sign` | sign | sign_wrapped | `BROKER_AUDIT_RUNNER_AUTHORIZATION_SCHEMA` |
| `src/audit.rs:301` | `sign` | verify | verify_wrapped,verify_wrapped_bytes | `BROKER_AUDIT_RUNNER_AUTHORIZATION_SCHEMA` |
| `src/audit.rs:321` | `canonical_bytes` | verify | verify_integrity_embedded_key |  |
| `src/audit.rs:339` | `from_canonical_bytes` | verify | verify_integrity_embedded_key |  |
| `src/audit.rs:345` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key | `BROKER_AUDIT_RUNNER_AUTHORIZATION_SCHEMA` |
| `src/audit.rs:347` | `verify_integrity_embedded_key` | verify | verify_wrapped,verify_wrapped_bytes | `BROKER_AUDIT_RUNNER_AUTHORIZATION_SCHEMA` |
| `src/audit.rs:439` | `verify_broker_audit_runner_authorization` | verify | verify_broker_audit_runner_authorization |  |
| `src/audit.rs:446` | `verify_broker_audit_runner_authorization` | verify | verify_integrity_embedded_key |  |
| `src/audit.rs:625` | `runner_authorization_digest` | verify | verify_integrity_embedded_key |  |
| `src/audit.rs:743` | `canonical_bytes` | verify | verify_integrity_embedded_key |  |
| `src/audit.rs:769` | `from_canonical_bytes` | verify | verify_integrity_embedded_key |  |
| `src/audit.rs:775` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key |  |
| `src/audit.rs:776` | `verify_integrity_embedded_key` | verify | verify_broker_audit_comparison |  |
| `src/audit.rs:780` | `sign_broker_audit_comparison` | sign | sign_broker_audit_comparison |  |
| `src/audit.rs:791` | `sign_broker_audit_comparison` | sign | sign_wrapped | `chio.broker-audit-comparison.v1` |
| `src/audit.rs:796` | `sign_broker_audit_comparison` | verify | verify_wrapped,verify_wrapped_bytes | `chio.broker-audit-comparison.v1` |
| `src/audit.rs:816` | `verify_broker_audit_comparison` | verify | verify_broker_audit_comparison |  |
| `src/audit.rs:832` | `verify_broker_audit_comparison` | verify | verify_wrapped | `chio.broker-audit-comparison.v1` |
| `src/audit.rs:1023` | `verify_broker_audit_evidence` | verify | verify_broker_audit_evidence |  |
| `src/audit.rs:1052` | `verify_broker_audit_evidence` | verify | verify_broker_audit_comparison |  |
| `src/audit.rs:1053` | `verify_broker_audit_evidence` | verify | verify_capability |  |
| `src/audit.rs:1060` | `verify_broker_audit_evidence` | verify | verify_request_proof |  |
| `src/audit.rs:1080` | `verify_broker_audit_evidence` | verify | verify_integrity_embedded_key |  |
| `src/audit.rs:1109` | `verify_broker_audit_evidence` | verify | verify_governed_admin_authorization_evidence |  |
| `src/audit.rs:1153` | `generate` | key-gen | OsRng |  |
| `src/audit.rs:1236` | `broker_audit_authority_context_digest` | verify | verify_authority_exchange |  |
| `src/authority_ipc.rs:17` |  | key-gen | OsRng |  |
| `src/authority_ipc.rs:36` |  | schema | _SCHEMA: &str =,"chio.broker-authority-request.v1" | `chio.broker-authority-request.v1,chio.broker-authority-response.v1` |
| `src/authority_ipc.rs:37` |  | schema | _SCHEMA: &str =,"chio.broker-authority-response.v1" | `chio.broker-authority-response.v1` |
| `src/authority_ipc.rs:190` | `verify_authority_exchange` | verify | verify_authority_exchange |  |
| `src/authority_ipc.rs:197` | `verify_authority_exchange` | verify | verify_authority_request |  |
| `src/authority_ipc.rs:204` | `verify_authority_exchange` | verify | verify_authority_response |  |
| `src/authority_ipc.rs:303` | `call_with_exchange` | sign | sign_authority_request |  |
| `src/authority_ipc.rs:330` | `call_with_exchange` | verify | verify_authority_exchange |  |
| `src/authority_ipc.rs:399` | `verify_live_parent` | verify | verify_live_parent |  |
| `src/authority_ipc.rs:411` | `verify_live_parent_with_audit_evidence` | verify | verify_live_parent_with_audit_evidence |  |
| `src/authority_ipc.rs:585` | `serve_stream` | verify | verify_authority_request |  |
| `src/authority_ipc.rs:598` | `serve_stream` | sign | sign_authority_response |  |
| `src/authority_ipc.rs:632` | `sign_authority_request` | sign | sign_authority_request |  |
| `src/authority_ipc.rs:643` | `sign_authority_request` | key-gen | OsRng |  |
| `src/authority_ipc.rs:654` | `sign_authority_request` | sign | sign_authority_request_body |  |
| `src/authority_ipc.rs:657` | `sign_authority_request_body` | sign | sign_authority_request_body |  |
| `src/authority_ipc.rs:668` | `sign_authority_request_body` | sign | sign_wrapped,sign_wrapped_for_identity | `chio.broker-authority-request.v1` |
| `src/authority_ipc.rs:674` | `sign_authority_request_body` | verify | verify_wrapped,verify_wrapped_bytes | `chio.broker-authority-request.v1` |
| `src/authority_ipc.rs:692` | `verify_authority_request` | verify | verify_authority_request |  |
| `src/authority_ipc.rs:710` | `verify_authority_request` | verify | verify_wrapped | `chio.broker-authority-request.v1` |
| `src/authority_ipc.rs:731` | `sign_authority_response` | sign | sign_authority_response |  |
| `src/authority_ipc.rs:757` | `sign_authority_response` | sign | sign_wrapped,sign_wrapped_for_identity | `chio.broker-authority-response.v1` |
| `src/authority_ipc.rs:763` | `sign_authority_response` | verify | verify_wrapped,verify_wrapped_bytes | `chio.broker-authority-response.v1` |
| `src/authority_ipc.rs:814` | `verify_authority_response` | verify | verify_authority_response |  |
| `src/authority_ipc.rs:841` | `verify_authority_response` | verify | verify_wrapped | `chio.broker-authority-response.v1` |
| `src/bin/chio-broker-mcp.rs:32` | `run` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/capability.rs:18` | `issue_capability` | sign | sign_wrapped,sign_wrapped_for_identity | `BROKER_CAPABILITY_SCHEMA` |
| `src/capability.rs:22` | `issue_capability` | verify | verify_wrapped,verify_wrapped_bytes | `BROKER_CAPABILITY_SCHEMA` |
| `src/capability.rs:40` | `verify_capability` | verify | verify_capability |  |
| `src/capability.rs:63` | `verify_capability` | verify | verify_wrapped | `BROKER_CAPABILITY_SCHEMA` |
| `src/daemon.rs:33` |  | schema | _SCHEMA: &str =,"chio.broker-daemon-admin-intent.v1" | `chio.broker-capability-control.v1,chio.broker-capability-status.v1,chio.broker-credential-mutation.v1,chio.broker-daemon-admin-intent.v1,chio.broker-issue-capability.v1` |
| `src/daemon.rs:34` |  | schema | _SCHEMA: &str =,"chio.broker-issue-capability.v1" | `chio.broker-capability-control.v1,chio.broker-capability-status.v1,chio.broker-credential-mutation.v1,chio.broker-issue-capability.v1` |
| `src/daemon.rs:35` |  | schema | _SCHEMA: &str =,"chio.broker-capability-control.v1" | `chio.broker-capability-control.v1,chio.broker-capability-status.v1,chio.broker-credential-mutation.v1` |
| `src/daemon.rs:36` |  | schema | _SCHEMA: &str =,"chio.broker-capability-status.v1" | `chio.broker-capability-status.v1,chio.broker-credential-mutation.v1` |
| `src/daemon.rs:37` |  | schema | _SCHEMA: &str =,"chio.broker-credential-mutation.v1" | `chio.broker-credential-mutation.v1` |
| `src/daemon.rs:462` | `remote_control` | sign | sign_admin_control_receipt | `ADMIN_CONTROL_RECEIPT_SCHEMA` |
| `src/daemon.rs:547` | `credential_mutation` | sign | sign_admin_mutation_receipt | `ADMIN_MUTATION_RECEIPT_SCHEMA` |
| `src/daemon.rs:584` | `validate_mutation_retry_receipt` | verify | verify_admin_mutation_receipt |  |
| `src/daemon.rs:609` | `register_attempt` | verify | verify_register_attempt_authorization |  |
| `src/daemon.rs:636` | `prepare_dispatch` | verify | verify_register_attempt_authorization |  |
| `src/daemon.rs:673` | `release_attempt` | verify | verify_register_attempt_authorization |  |
| `src/daemon.rs:700` | `issue` | verify | verify_capability |  |
| `src/daemon_runtime.rs:62` |  | schema | _SCHEMA: &str =,"chio.secret-brokerd.runtime-config.v1" | `chio.secret-brokerd.runtime-config.v1` |
| `src/daemon_runtime.rs:927` | `compare` | verify | verify_broker_audit_runner_authorization |  |
| `src/docker_adapter/server.rs:29` | `bind` | schema | "chio.docker-https-adapter.v1" | `chio.docker-https-adapter.v1` |
| `src/encrypted_blob_backend.rs:27` |  | schema | "chio.secret-broker.credentials.v1" | `chio.secret-broker.credentials.v1` |
| `src/encrypted_blob_backend.rs:97` | `into_keypair` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/host_resource.rs:14` |  | schema | "chio.host-resource-invocation.v1" | `chio.host-resource-invocation.v1` |
| `src/ipc_client.rs:140` | `register_attempt` | sign | sign_register_attempt_authorization |  |
| `src/ipc_client.rs:231` | `encode_preparation` | sign | sign_register_attempt_authorization |  |
| `src/ipc_client.rs:260` | `release_attempt` | sign | sign_register_attempt_authorization |  |
| `src/ipc_client.rs:677` | `validate_execute_failure` | verify | verify_failure_receipt |  |
| `src/kernel_admission.rs:25` |  | schema | "chio.secret-broker.kernel-quota-verifier.v1" | `chio.secret-broker.kernel-quota-verifier.v1` |
| `src/kernel_admission.rs:106` | `verify_request` | verify | verify_request |  |
| `src/kernel_admission.rs:156` | `verify_request` | verify | verify_capability |  |
| `src/kernel_admission.rs:165` | `verify_request` | verify | verify_request_proof |  |
| `src/kernel_admission.rs:222` | `verify` | verify | verify_request |  |
| `src/kernel_admission/capture/connection.rs:120` | `execute` | verify | verify_response |  |
| `src/kernel_admission/capture/connection.rs:142` | `validate_delivery` | key-encoding | subject.to_hex |  |
| `src/kernel_admission/capture/connection/mcp.rs:136` | `invoke_with_cost_and_context` | verify | verify_response |  |
| `src/kernel_admission/capture/delivery.rs:107` | `verify_response` | verify | verify_response |  |
| `src/kernel_admission/capture/delivery.rs:149` | `completed_evidence` | verify | verify_response |  |
| `src/kernel_admission/capture/delivery.rs:171` | `verify_completed_response` | verify | verify_completed_response |  |
| `src/kernel_admission/capture/delivery.rs:182` | `verify_completed_response` | verify | verify_response |  |
| `src/kernel_admission/live_authority.rs:102` | `verify_live_parent` | verify | verify_live_parent |  |
| `src/kernel_admission/live_authority.rs:113` | `verify_live_parent` | verify | verify_retained_capability_liveness |  |
| `src/kernel_admission/live_authority.rs:139` | `verify_live_parent` | schema | "chio.secret-broker.native-parent-liveness.v1" | `chio.secret-broker.native-parent-liveness.v1` |
| `src/kernel_admission/live_authority.rs:187` | `handle` | verify | verify_live_parent |  |
| `src/kernel_admission/live_authority.rs:196` | `handle` | verify | verify_live_parent |  |
| `src/kernel_admission/registration.rs:23` |  | schema | "chio.secret-broker.kernel-registration.v1" | `chio.secret-broker.kernel-registration.v1` |
| `src/kernel_admission/registration.rs:162` | `registration_for_original_request` | key-encoding | _key.to_hex |  |
| `src/kernel_admission/registration.rs:218` | `registration_quotas` | schema | "chio.secret-broker.kernel-quota-alias.v1" | `chio.secret-broker.kernel-quota-alias.v1` |
| `src/kernel_admission/registration.rs:250` | `sign_bytes` | sign | Signature,sign_bytes |  |
| `src/kernel_admission/registration.rs:251` | `sign_bytes` | sign | sign_bytes_with_identity |  |
| `src/kernel_admission/registration.rs:254` | `sign_bytes_with_identity` | sign | sign_bytes_with_identity |  |
| `src/kernel_admission/registration.rs:258` | `sign_bytes_with_identity` | sign | sign_bytes_for_identity |  |
| `src/kernel_admission/routes.rs:24` |  | schema | "chio.secret-broker.route-quota-verifier.v1" | `chio.secret-broker.route-quota-verifier.v1,chio.secret-broker.route-registration.v1` |
| `src/kernel_admission/routes.rs:25` |  | schema | "chio.secret-broker.route-registration.v1" | `chio.secret-broker.route-registration.v1` |
| `src/kernel_admission/routes.rs:168` | `verify` | verify | verify |  |
| `src/migration.rs:20` |  | schema | _SCHEMA: &str =,"chio.broker-migration-posture.v1" | `chio.broker-migration-posture.v1` |
| `src/native_mcp.rs:217` | `prepare_broker_delivery` | verify | verify_prepared_broker_stream |  |
| `src/privileged_audit.rs:30` |  | key-gen | OsRng |  |
| `src/privileged_audit.rs:59` |  | schema | _SCHEMA: &str =,"chio.broker-privileged-audit-open.v1" | `BROKER_PRIVILEGED_AUDIT_CHALLENGE_SCHEMA,BROKER_PRIVILEGED_AUDIT_EVIDENCE_SCHEMA,chio.broker-privileged-audit-challenge.v1,chio.broker-privileged-audit-commit.v1,chio.broker-privileged-audit-open.v1` |
| `src/privileged_audit.rs:60` |  | schema | _SCHEMA: &str = | `BROKER_PRIVILEGED_AUDIT_CHALLENGE_SCHEMA,BROKER_PRIVILEGED_AUDIT_EVIDENCE_SCHEMA,chio.broker-privileged-audit-challenge.v1,chio.broker-privileged-audit-commit.v1,chio.broker-privileged-audit-evidence.v1` |
| `src/privileged_audit.rs:61` |  | schema | "chio.broker-privileged-audit-challenge.v1" | `BROKER_PRIVILEGED_AUDIT_EVIDENCE_SCHEMA,chio.broker-privileged-audit-challenge.v1,chio.broker-privileged-audit-commit.v1,chio.broker-privileged-audit-evidence.v1` |
| `src/privileged_audit.rs:62` |  | schema | _SCHEMA: &str =,"chio.broker-privileged-audit-commit.v1" | `BROKER_PRIVILEGED_AUDIT_EVIDENCE_SCHEMA,chio.broker-privileged-audit-commit.v1,chio.broker-privileged-audit-evidence.v1` |
| `src/privileged_audit.rs:63` |  | schema | _SCHEMA: &str = | `BROKER_PRIVILEGED_AUDIT_EVIDENCE_SCHEMA,chio.broker-privileged-audit-evidence.v1` |
| `src/privileged_audit.rs:64` |  | schema | "chio.broker-privileged-audit-evidence.v1" | `chio.broker-privileged-audit-evidence.v1` |
| `src/privileged_audit.rs:277` | `canonical_bytes` | verify | verify_broker_privileged_audit_challenge |  |
| `src/privileged_audit.rs:297` | `from_canonical_bytes` | verify | verify_broker_privileged_audit_challenge |  |
| `src/privileged_audit.rs:302` | `sign_challenge` | sign | sign_challenge |  |
| `src/privileged_audit.rs:313` | `sign_challenge` | sign | sign_wrapped | `BROKER_PRIVILEGED_AUDIT_CHALLENGE_SCHEMA` |
| `src/privileged_audit.rs:320` | `sign_challenge` | verify | verify_wrapped,verify_wrapped_bytes | `BROKER_PRIVILEGED_AUDIT_CHALLENGE_SCHEMA` |
| `src/privileged_audit.rs:339` | `verify_broker_privileged_audit_challenge` | verify | verify_broker_privileged_audit_challenge |  |
| `src/privileged_audit.rs:351` | `verify_broker_privileged_audit_challenge` | verify | verify_wrapped | `BROKER_PRIVILEGED_AUDIT_CHALLENGE_SCHEMA` |
| `src/privileged_audit.rs:374` | `verify_broker_privileged_audit_challenge_reference` | verify | verify_broker_privileged_audit_challenge_reference |  |
| `src/privileged_audit.rs:379` | `verify_broker_privileged_audit_challenge_reference` | verify | verify_broker_privileged_audit_challenge |  |
| `src/privileged_audit.rs:418` | `validate_for` | verify | verify_broker_privileged_audit_challenge |  |
| `src/privileged_audit.rs:502` | `verify` | verify | verify_authority_exchange |  |
| `src/privileged_audit.rs:532` | `validate` | verify | verify_broker_audit_comparison |  |
| `src/privileged_audit.rs:533` | `validate` | verify | verify |  |
| `src/privileged_audit.rs:534` | `validate` | verify | verify |  |
| `src/privileged_audit.rs:542` | `validate` | verify | verify_broker_privileged_audit_challenge |  |
| `src/privileged_audit.rs:567` | `from_canonical_bytes` | verify | verify_broker_privileged_audit_challenge |  |
| `src/privileged_audit.rs:568` | `from_canonical_bytes` | verify | verify_broker_audit_comparison |  |
| `src/privileged_audit.rs:576` | `verified_authority_exchanges` | verify | verify |  |
| `src/privileged_audit.rs:577` | `verified_authority_exchanges` | verify | verify |  |
| `src/privileged_audit.rs:834` | `serve_stream` | sign | sign_challenge | `BROKER_PRIVILEGED_AUDIT_CHALLENGE_SCHEMA` |
| `src/privileged_audit.rs:1166` | `read_privileged_audit_challenge_frame` | verify | verify_broker_privileged_audit_challenge_reference |  |
| `src/privileged_audit.rs:1224` | `generate_session_nonce` | key-gen | OsRng |  |
| `src/proof.rs:68` | `issue_request_proof` | sign | sign_wrapped | `BROKER_PROOF_SCHEMA` |
| `src/proof.rs:76` | `verify_request_proof` | verify | verify_request_proof |  |
| `src/proof.rs:130` | `verify_request_proof` | verify | verify_wrapped | `BROKER_PROOF_SCHEMA` |
| `src/protocol.rs:11` |  | schema | _SCHEMA: &str =,"chio.broker-capability.v1" | `chio.broker-capability.v1,chio.broker-execute.v1,chio.broker-execution-evidence.v1,chio.broker-request-proof.v1` |
| `src/protocol.rs:12` |  | schema | _SCHEMA: &str =,"chio.broker-request-proof.v1" | `chio.broker-execute.v1,chio.broker-execution-evidence.v1,chio.broker-request-proof.v1` |
| `src/protocol.rs:13` |  | schema | _SCHEMA: &str =,"chio.broker-execute.v1" | `chio.broker-execute.v1,chio.broker-execution-evidence.v1` |
| `src/protocol.rs:14` |  | schema | _SCHEMA: &str =,"chio.broker-execution-evidence.v1" | `chio.broker-execution-evidence.v1` |
| `src/protocol.rs:347` | `validate` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/protocol.rs:407` | `validate` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/provision.rs:18` |  | schema | _SCHEMA: &str =,"chio.broker-admin-authorization.v1" | `chio.broker-admin-authorization.v1,chio.broker-admin-control-receipt.v1,chio.broker-admin-intent.v1,chio.broker-admin-mutation-receipt.v1` |
| `src/provision.rs:19` |  | schema | _SCHEMA: &str =,"chio.broker-admin-mutation-receipt.v1" | `chio.broker-admin-control-receipt.v1,chio.broker-admin-intent.v1,chio.broker-admin-mutation-receipt.v1` |
| `src/provision.rs:20` |  | schema | _SCHEMA: &str =,"chio.broker-admin-control-receipt.v1" | `chio.broker-admin-control-receipt.v1,chio.broker-admin-intent.v1` |
| `src/provision.rs:21` |  | schema | _SCHEMA: &str =,"chio.broker-admin-intent.v1" | `chio.broker-admin-intent.v1` |
| `src/provision.rs:91` | `sign_admin_mutation_receipt` | sign | sign_admin_mutation_receipt |  |
| `src/provision.rs:100` | `sign_admin_mutation_receipt` | sign | sign_wrapped | `chio.broker-admin-mutation-receipt.v1` |
| `src/provision.rs:115` | `verify_admin_mutation_receipt` | verify | verify_admin_mutation_receipt |  |
| `src/provision.rs:130` | `verify_admin_mutation_receipt` | verify | verify_wrapped | `chio.broker-admin-mutation-receipt.v1` |
| `src/provision.rs:210` | `sign_admin_control_receipt` | sign | sign_admin_control_receipt |  |
| `src/provision.rs:219` | `sign_admin_control_receipt` | sign | sign_wrapped | `chio.broker-admin-control-receipt.v1` |
| `src/provision.rs:234` | `verify_admin_control_receipt` | verify | verify_admin_control_receipt |  |
| `src/provision.rs:249` | `verify_admin_control_receipt` | verify | verify_wrapped | `chio.broker-admin-control-receipt.v1` |
| `src/provision.rs:613` | `verify_envelope` | verify | verify_envelope |  |
| `src/provision.rs:619` | `verify_envelope` | verify | verify_governed_admin_authorization_inner |  |
| `src/provision.rs:674` | `authorize_intent_digest` | verify | verify_envelope |  |
| `src/provision.rs:710` | `begin_intent_digest` | verify | verify_envelope |  |
| `src/provision.rs:920` | `complete_control_operation` | verify | verify_admin_control_receipt |  |
| `src/provision.rs:1031` | `verify_governed_admin_authorization_evidence` | verify | verify_governed_admin_authorization_evidence |  |
| `src/provision.rs:1038` | `verify_governed_admin_authorization_evidence` | verify | verify_governed_admin_authorization_inner |  |
| `src/provision.rs:1048` | `verify_governed_admin_authorization_inner` | verify | verify_governed_admin_authorization_inner |  |
| `src/provision.rs:1106` | `verify_governed_admin_authorization_inner` | verify | verify_integrity_embedded_key,verify_integrity_embedded_key_at |  |
| `src/provision.rs:1316` | `decode_admin_mutation_receipt` | verify | verify_admin_mutation_receipt |  |
| `src/provision.rs:1325` | `validate_admin_operation_completion` | verify | verify_admin_mutation_receipt |  |
| `src/provision.rs:1370` | `load_admin_control_completion` | verify | verify_admin_control_receipt |  |
| `src/receipt.rs:18` |  | schema | _SCHEMA: &str =,"chio.broker-execution-receipt.v1" | `chio.broker-execution-failure-receipt.v1,chio.broker-execution-receipt.v1` |
| `src/receipt.rs:19` |  | schema | _SCHEMA: &str =,"chio.broker-execution-failure-receipt.v1" | `chio.broker-execution-failure-receipt.v1` |
| `src/receipt.rs:304` | `sign_execution_receipt` | sign | sign_execution_receipt |  |
| `src/receipt.rs:313` | `sign_execution_receipt` | sign | sign_wrapped | `chio.broker-execution-receipt.v1` |
| `src/receipt.rs:316` | `sign_execution_receipt` | verify | verify_wrapped,verify_wrapped_bytes | `chio.broker-execution-receipt.v1` |
| `src/receipt.rs:335` | `verify_execution_receipt` | verify | verify_execution_receipt | `chio.broker-execution-receipt.v1` |
| `src/receipt.rs:350` | `verify_execution_receipt` | verify | verify_wrapped | `chio.broker-execution-receipt.v1` |
| `src/receipt.rs:371` | `sign_failure_receipt` | sign | sign_failure_receipt |  |
| `src/receipt.rs:382` | `sign_failure_receipt` | sign | sign_wrapped | `chio.broker-execution-failure-receipt.v1` |
| `src/receipt.rs:387` | `sign_failure_receipt` | verify | verify_wrapped,verify_wrapped_bytes | `chio.broker-execution-failure-receipt.v1` |
| `src/receipt.rs:407` | `verify_failure_receipt` | verify | verify_failure_receipt | `chio.broker-execution-failure-receipt.v1` |
| `src/receipt.rs:422` | `verify_failure_receipt` | verify | verify_wrapped | `chio.broker-execution-failure-receipt.v1` |
| `src/receipt.rs:673` | `decode_stored_receipt` | verify | verify_execution_receipt |  |
| `src/receipt.rs:704` | `decode_stored_failure_receipt` | verify | verify_failure_receipt |  |
| `src/receipt.rs:711` | `persist` | verify | verify_execution_receipt |  |
| `src/receipt.rs:951` | `persist_failure` | verify | verify_failure_receipt |  |
| `src/receipt.rs:1042` | `validate_durable_completed_response` | verify | verify_execution_receipt |  |
| `src/reconcile.rs:208` | `validate_failure_for_attempt` | verify | verify_failure_receipt |  |
| `src/registration.rs:10` |  | schema | _SCHEMA: &str = | `REGISTER_ATTEMPT_ACKNOWLEDGEMENT_SCHEMA,REGISTER_ATTEMPT_AUTHORIZATION_SCHEMA,RELEASE_ATTEMPT_ACKNOWLEDGEMENT_SCHEMA,chio.broker-register-attempt-acknowledgement.v1,chio.broker-register-attempt-authorization.v1` |
| `src/registration.rs:11` |  | schema | "chio.broker-register-attempt-authorization.v1" | `REGISTER_ATTEMPT_ACKNOWLEDGEMENT_SCHEMA,RELEASE_ATTEMPT_ACKNOWLEDGEMENT_SCHEMA,chio.broker-register-attempt-acknowledgement.v1,chio.broker-register-attempt-authorization.v1,chio.broker-release-attempt-acknowledgement.v1` |
| `src/registration.rs:12` |  | schema | _SCHEMA: &str = | `PREPARE_DISPATCH_ACKNOWLEDGEMENT_SCHEMA,REGISTER_ATTEMPT_ACKNOWLEDGEMENT_SCHEMA,RELEASE_ATTEMPT_ACKNOWLEDGEMENT_SCHEMA,chio.broker-register-attempt-acknowledgement.v1,chio.broker-release-attempt-acknowledgement.v1` |
| `src/registration.rs:13` |  | schema | "chio.broker-register-attempt-acknowledgement.v1" | `PREPARE_DISPATCH_ACKNOWLEDGEMENT_SCHEMA,RELEASE_ATTEMPT_ACKNOWLEDGEMENT_SCHEMA,chio.broker-prepare-dispatch-acknowledgement.v1,chio.broker-register-attempt-acknowledgement.v1,chio.broker-release-attempt-acknowledgement.v1` |
| `src/registration.rs:14` |  | schema | _SCHEMA: &str = | `PREPARE_DISPATCH_ACKNOWLEDGEMENT_SCHEMA,RELEASE_ATTEMPT_ACKNOWLEDGEMENT_SCHEMA,chio.broker-prepare-dispatch-acknowledgement.v1,chio.broker-release-attempt-acknowledgement.v1` |
| `src/registration.rs:15` |  | schema | "chio.broker-release-attempt-acknowledgement.v1" | `PREPARE_DISPATCH_ACKNOWLEDGEMENT_SCHEMA,chio.broker-prepare-dispatch-acknowledgement.v1,chio.broker-release-attempt-acknowledgement.v1` |
| `src/registration.rs:16` |  | schema | _SCHEMA: &str = | `PREPARE_DISPATCH_ACKNOWLEDGEMENT_SCHEMA,chio.broker-prepare-dispatch-acknowledgement.v1` |
| `src/registration.rs:17` |  | schema | "chio.broker-prepare-dispatch-acknowledgement.v1" | `chio.broker-prepare-dispatch-acknowledgement.v1` |
| `src/registration.rs:149` | `sign_register_attempt_authorization` | sign | sign_register_attempt_authorization |  |
| `src/registration.rs:179` | `sign_register_attempt_authorization` | sign | sign_wrapped,sign_wrapped_for_identity | `REGISTER_ATTEMPT_AUTHORIZATION_SCHEMA` |
| `src/registration.rs:191` | `sign_register_attempt_authorization` | verify | verify_wrapped,verify_wrapped_bytes | `REGISTER_ATTEMPT_AUTHORIZATION_SCHEMA` |
| `src/registration.rs:210` | `verify_register_attempt_authorization` | verify | verify_register_attempt_authorization |  |
| `src/registration.rs:253` | `verify_register_attempt_authorization` | verify | verify_wrapped | `REGISTER_ATTEMPT_AUTHORIZATION_SCHEMA` |
| `src/repository_adapter.rs:63` | `bind` | schema | "chio.repository-https-adapter.v1" | `chio.repository-https-adapter.v1` |
| `src/repository_adapter.rs:200` | `start` | schema | "chio.repository-adapter-ready.v1" | `chio.repository-adapter-ready.v1` |
| `src/revocation.rs:34` | `verify_live_parent` | verify | verify_live_parent |  |
| `src/revocation.rs:41` | `verify_live_parent_with_audit_evidence` | verify | verify_live_parent_with_audit_evidence |  |
| `src/service/authorization.rs:38` | `validate_request_core` | verify | verify_capability |  |
| `src/service/authorization.rs:53` | `validate_request_core` | verify | verify_request_proof |  |
| `src/service/authorization.rs:89` | `validate_request_authorities` | verify | verify_live_parent |  |
| `src/service/authorization.rs:151` | `validate_audit_request_authorities` | verify | verify_live_parent_with_audit_evidence |  |
| `src/service/authorization.rs:322` | `audit_compare_outbound_request` | sign | sign_broker_audit_comparison | `chio.broker-audit-comparison.v1` |
| `src/service/authorization.rs:379` | `expected_registration` | key-encoding | _key.to_hex |  |
| `src/service/custody/execution.rs:693` | `execute_inner` | sign | sign_execution_receipt | `chio.broker-execution-receipt.v1` |
| `src/service/custody/execution.rs:837` | `validate_completed_replay` | verify | verify_execution_receipt |  |
| `src/service/failure.rs:347` | `replay_failure_locked` | verify | verify_failure_receipt |  |
| `src/service/failure.rs:708` | `persist_terminal_failure` | sign | sign_failure_receipt | `chio.broker-execution-failure-receipt.v1` |
| `src/service/ipc/response.rs:112` | `validate_signed_broker_execute_failure` | verify | verify_failure_receipt |  |
| `src/sqlite.rs:145` |  | schema | _SCHEMA_KEY: &str = | `BROKER_ATTEMPT_SCHEMA,BROKER_ATTEMPT_SCHEMA_KEY` |
| `src/sqlite.rs:146` |  | schema | _SCHEMA: &str = | `BROKER_ATTEMPT_SCHEMA` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/audit/broker_positive_vector_tests.rs` | test | 3 | 5 | 1 | 0 | 0 | 15 | `chio.broker-audit-comparison.v1`, `chio.broker-audit-runner-authorization.v1`, `chio.broker-authority-request.v1`, `chio.broker-authority-response.v1`, `chio.broker-capability.v1`, `chio.broker-execution-failure-receipt.v1`, `chio.broker-execution-receipt.v1`, `chio.broker-privileged-audit-challenge.v1`, `chio.broker-register-attempt-authorization.v1`, `chio.broker-request-proof.v1` |
| `src/audit/signed_wire_vector_tests.rs` | test | 4 | 3 | 1 | 0 | 0 | 0 |  |
| `src/authority_ipc.rs` | test (cfg(test) fn) | 3 | 1 | 0 | 0 | 0 | 0 |  |
| `src/authority_ipc.rs` | test (inline mod) | 0 | 0 | 7 | 0 | 0 | 0 |  |
| `src/capability.rs` | test (inline mod) | 6 | 4 | 10 | 0 | 0 | 0 |  |
| `src/daemon.rs` | test (inline mod) | 5 | 1 | 8 | 0 | 2 | 19 | `chio.broker-credential-mutation.v1` |
| `src/daemon/tests/credential_unavailable_tests.rs` | test | 1 | 0 | 6 | 0 | 1 | 0 |  |
| `src/daemon/tests/execute_cause_tests.rs` | test | 0 | 1 | 1 | 0 | 1 | 0 |  |
| `src/ipc_client/vector_semantics_tests.rs` | test | 0 | 12 | 3 | 0 | 3 | 2 | `chio.test-vector.broker.index.v1`, `chio.test-vector.broker.mutations.v1` |
| `src/kernel_admission/registration.rs` | test (inline mod) | 2 | 0 | 2 | 0 | 0 | 0 |  |
| `src/kernel_admission/tests.rs` | test | 0 | 14 | 6 | 2 | 0 | 0 |  |
| `src/kernel_admission/tests/kernel.rs` | test | 0 | 0 | 4 | 1 | 1 | 0 |  |
| `src/kernel_admission/tests/original_selection.rs` | test | 1 | 0 | 5 | 2 | 5 | 0 |  |
| `src/kernel_admission/tests/original_selection/selector_controls.rs` | test | 0 | 0 | 2 | 0 | 0 | 0 |  |
| `src/kernel_admission/tests/registration.rs` | test | 0 | 0 | 4 | 0 | 0 | 0 |  |
| `src/kernel_admission/tests/registration_peer.rs` | test | 0 | 1 | 1 | 0 | 0 | 0 |  |
| `src/kernel_admission/tests/routes.rs` | test | 0 | 4 | 5 | 0 | 0 | 0 |  |
| `src/prepared_mcp/tests.rs` | test | 0 | 0 | 1 | 0 | 1 | 0 |  |
| `src/privileged_audit.rs` | test (inline mod) | 2 | 3 | 2 | 0 | 0 | 0 |  |
| `src/process_boundary_tests/consumer_services.rs` | test | 0 | 0 | 5 | 0 | 0 | 1 | `chio.process.host.v1` |
| `src/process_boundary_tests/fixture.rs` | test | 2 | 0 | 4 | 1 | 2 | 0 |  |
| `src/process_boundary_tests/mod.rs` | test | 0 | 0 | 0 | 1 | 0 | 0 |  |
| `src/process_boundary_tests/native.rs` | test | 0 | 10 | 4 | 0 | 0 | 0 |  |
| `src/process_boundary_tests/native_confined.rs` | test | 1 | 4 | 0 | 0 | 1 | 2 | `chio.native-broker-process-cage.v1` |
| `src/process_boundary_tests/native_cutpoints.rs` | test | 0 | 2 | 0 | 0 | 0 | 0 |  |
| `src/process_boundary_tests/native_host.rs` | test | 2 | 0 | 0 | 0 | 3 | 0 |  |
| `src/process_boundary_tests/native_keyring.rs` | test | 2 | 9 | 9 | 0 | 0 | 1 | `chio.keyring.runtime-config.v1` |
| `src/process_boundary_tests/native_keyring_recovery.rs` | test | 0 | 0 | 5 | 0 | 0 | 0 |  |
| `src/process_boundary_tests/native_keyring_services.rs` | test | 1 | 0 | 4 | 0 | 2 | 0 |  |
| `src/process_boundary_tests/native_keyring_trust.rs` | test | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `src/process_boundary_tests/native_mcp.rs` | test | 0 | 0 | 0 | 0 | 1 | 1 | `chio.process-boundary-tool-report.v1` |
| `src/process_boundary_tests/native_process_host.rs` | test | 0 | 1 | 6 | 0 | 1 | 3 | `chio.process.broker-call-observation.v1`, `chio.process.host.v1`, `chio.process.v1` |
| `src/process_boundary_tests/native_response_tests.rs` | test | 1 | 3 | 0 | 0 | 0 | 0 |  |
| `src/process_boundary_tests/orchestration.rs` | test | 0 | 1 | 4 | 0 | 0 | 2 | `chio.process-boundary-tool-report.v1`, `chio.process-boundary-upstream-report.v1` |
| `src/process_boundary_tests/roles.rs` | test | 0 | 0 | 0 | 0 | 0 | 2 | `chio.process-boundary-tool-report.v1`, `chio.process-boundary-upstream-report.v1` |
| `src/proof.rs` | test (inline mod) | 0 | 8 | 3 | 0 | 0 | 0 |  |
| `src/receipt.rs` | test (inline mod) | 6 | 1 | 3 | 0 | 0 | 0 |  |
| `src/reconcile.rs` | test (inline mod) | 3 | 0 | 4 | 0 | 0 | 0 | `chio.broker-execution-failure-receipt.v1`, `chio.broker-execution-receipt.v1` |
| `src/registration.rs` | test (inline mod) | 1 | 3 | 1 | 0 | 0 | 0 |  |
| `src/repository_adapter/native_cause_tests.rs` | test | 0 | 0 | 0 | 0 | 0 | 2 | `chio.repository-https-adapter.v1` |
| `src/revocation.rs` | test (inline mod) | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `src/service/error_wire_tests.rs` | test | 1 | 1 | 2 | 0 | 0 | 0 | `chio.broker-execution-failure-receipt.v1` |
| `src/service/ipc/prepared/tests.rs` | test | 1 | 1 | 1 | 0 | 0 | 0 |  |
| `src/service/tests.rs` | test | 8 | 11 | 13 | 0 | 1 | 0 |  |
| `src/service/tests/audit_reference_custody_cases.rs` | test | 1 | 0 | 1 | 0 | 0 | 0 |  |
| `src/service/tests/authority_time.rs` | test | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/service/tests/custody_cases.rs` | test | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `src/service/tests/ipc_audit_cases.rs` | test | 4 | 17 | 9 | 0 | 0 | 0 |  |
| `src/service/tests/recovery_cases.rs` | test | 0 | 0 | 5 | 0 | 0 | 0 |  |
| `tests/daemon_runtime.rs` | test | 0 | 0 | 17 | 0 | 0 | 0 | `chio.secret-brokerd.runtime-config.v1` |
| `tests/execution.rs` | test | 0 | 15 | 6 | 0 | 0 | 0 |  |
| `tests/no_secret_crossing.rs` | test | 2 | 0 | 8 | 0 | 0 | 0 | `chio.broker-execution-receipt.v1` |
| `tests/production_surfaces.rs` | test | 12 | 3 | 25 | 0 | 0 | 2 | `chio.broker-admin-control-receipt.v1`, `chio.broker-admin-mutation-receipt.v1`, `chio.broker-capability-control.v1`, `chio.broker-capability-status.v1`, `chio.broker-execution-failure-receipt.v1`, `chio.broker-execution-receipt.v1` |
| `tests/support/mod.rs` | test | 1 | 0 | 1 | 0 | 1 | 0 |  |

Read by hand [R]:
- **Broker identity key (SecretBroker).** `SealedSigningKeyFd` (`src/encrypted_blob_backend.rs:72-110`) takes an inherited file descriptor and an expected owner uid; `into_keypair` (`:89`, Linux and Android only; other targets return a custody error at `:102`) reads a sealed 32-byte seed (`read_sealed_32`) and returns `Keypair::from_seed(&seed)` (`:97`). The daemon loads it at `src/daemon_runtime.rs:584-586`, refuses it unless `signing_key.public_key() == config.broker_identity` (`:587-591`), and wraps it as `Arc<dyn SigningBackend>` = `Ed25519Backend::new(signing_key)` (`:592-593`). That one backend is passed to the authority RPC client (`:644-652`, signs `chio.broker-authority-request.v1`), the request handler (`:713`, signs execution, failure, admin mutation, admin control and audit comparison receipts) and the privileged audit endpoint (`:737-755`, signs `chio.broker-privileged-audit-challenge.v1`). The master key for the credential store is a second sealed fd (`SealedKeyFd`, `:597`), symmetric, not a signing key.
- **Pinned public keys in the daemon config.** `trusted_capability_issuer`, `trusted_authority`, `trusted_audit_runner`, `admin.subject` and `admin.trusted_approvers` (`src/daemon_runtime.rs:293-300`, `:647`, `:707-708`, `:733`). Config validation refuses a `trusted_audit_runner` equal to the broker identity, the capability issuer, the authority, the admin subject or any approver (`:293-305`). Config schema `chio.secret-brokerd.runtime-config.v1` (`:62`).
- **Audit runner (AuditRunner).** `verify_broker_audit_runner_authorization` (`src/audit.rs:439-457`) checks `verify_integrity_embedded_key` (`:446`) and then `authorization.signer == trust.trusted_runner` (`:457`); called from `src/daemon_runtime.rs:927-939`. The runner's signer `SignedBrokerAuditRunnerAuthorization::sign` (`src/audit.rs:285-294`, `sign_wrapped`) is public; in this crate it is called only from tests (`src/privileged_audit.rs:1576`, after the test module at `:1530`; `src/audit/signed_wire_vector_tests.rs:60`; `src/service/tests*.rs`). The external runner that signs in production is not in this crate.
- **Signers in this crate**, all through `sign_wrapped` or `sign_wrapped_for_identity` on a `SigningBackend`: capability `src/capability.rs:18` (`issue_capability`); request proof `src/proof.rs:68`; authority request `src/authority_ipc.rs:668` (via `:303`, `:632-657`) and response `:757` (via `:598`); register-attempt authorization `src/registration.rs:179` (callers `src/ipc_client.rs:140, 231, 260`); execution receipt `src/receipt.rs:313` (caller `src/service/custody/execution.rs:693`); failure receipt `src/receipt.rs:382` (caller `src/service/failure.rs:708`); admin mutation receipt `src/provision.rs:100` (caller `src/daemon.rs:547`); admin control receipt `src/provision.rs:219` (caller `src/daemon.rs:462`); audit comparison `src/audit.rs:791` (caller `src/service/authorization.rs:322`); privileged audit challenge `src/privileged_audit.rs:313` (caller `:834`).
- **Verifiers in this crate:** `verify_capability` `src/capability.rs:40-63` (caller `src/kernel_admission.rs:156`, issuer pin `self.config.issuer`); `verify_request_proof` `src/proof.rs:76-130` (caller `src/kernel_admission.rs:165`); `verify_authority_request` `src/authority_ipc.rs:692-710`; `verify_authority_response` `:814-841`; `verify_authority_exchange` `:190-204`; `verify_register_attempt_authorization` (caller `src/daemon.rs:609`, pin `trusted_authority`); `verify_execution_receipt` `src/receipt.rs:335-350`; `verify_failure_receipt` `:407`; `verify_admin_mutation_receipt` `src/provision.rs:115-130`; `verify_admin_control_receipt` `:234-249`; `verify_broker_audit_comparison` `src/audit.rs:816-832`; `verify_broker_audit_evidence` `:1023-1109`; `verify_broker_privileged_audit_challenge` `src/privileged_audit.rs:339-379`.
- **Governed admin approval.** `verify_governed_admin_authorization_inner` (`src/provision.rs:1048-1120`) decodes `GovernedAdminAuthorizationEnvelope`, requires exactly `policy.threshold` approvals, checks each `approval.approver.to_hex()` against `trusted_approvers` (`:1090`) and calls `approval.verify_integrity_embedded_key_at(now)` (`:1105-1116`). The approval token type comes from `chio-core-types` (type not resolved here). The envelope id `chio.broker-admin-authorization.v1` (`:18`) and the intent `chio.broker-admin-intent.v1` (`:21`) are digest domains, not wrapper schemas.
- **Kernel admission signer.** `src/kernel_admission/registration.rs:241-260` `RegistrationSigner` implements `SigningBackend` over the injected `authority_signer` and pins its key (`sign_bytes_for_identity(&self.key, ..)`); it is handed to `BrokerIpcClient` (`:84-92`), which signs register-attempt authorizations (Dispatch key, `role-table-ruled.md` line 61).
- **Key encoding and weak-key checks.** `src/bin/chio-broker-mcp.rs:32` parses `--receipt-signer` with `PublicKey::from_hex`. `src/protocol.rs:347` and `:407` call `is_weak_ed25519()` on the caller key and the capability issuer. `to_hex()` on keys at `src/kernel_admission/capture/connection.rs:142`, `src/kernel_admission/registration.rs:162`, `src/service/authorization.rs:379`, `src/provision.rs:1090`. w1a deletes `PublicKey::from_hex`, `to_hex`, `is_weak_ed25519`, `SigningBackend` and `Ed25519Backend` (`w1a-core-suite-types.md` line 127); `SigningBackend` or `Ed25519Backend` appears on 169 lines in 41 files of `src/` (`git grep -c`), with `impl SigningBackend` at `src/kernel_admission/registration.rs:246` (production) and `src/capability.rs:212, 240`, `src/receipt.rs:1166`, `src/service/tests.rs:527` (tests).
- **`OsRng` rows are not key generation:** `src/audit.rs:59` (precommitment salt), `src/authority_ipc.rs:643` (request id), `src/privileged_audit.rs:1224` (session nonce); `:6`, `:17`, `:30` are `use` lines.
- `src/kernel_admission/live_authority.rs:102-145` `verify_live_parent` calls the kernel's `verify_retained_capability_liveness` and hashes a `chio.secret-broker.native-parent-liveness.v1` record with `sha256_hex`; no signature in this crate.

## 3. `cutover-wave-items.md` entries naming this crate

None. A search of `cutover-wave-items.md` for `secret-broker`, `broker` and `SB/` finds no line. Line 198 (hedged signing rule) applies to every wave and was not checked against this crate.

## 4. Role-table ids

### 4a. Ids in `role-table-ruled.md` with a sign or verify site here

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.broker-admin-control-receipt.v1` | `SecretBroker` | `src/provision.rs:219` via `src/daemon.rs:462` | `src/provision.rs:234-249` | RT line 51 |
| `chio.broker-admin-mutation-receipt.v1` | `SecretBroker` | `src/provision.rs:100` via `src/daemon.rs:547` | `src/provision.rs:115-130` | RT line 52 |
| `chio.broker-audit-comparison.v1` | `SecretBroker` | `src/audit.rs:791` via `src/service/authorization.rs:322-345` | `src/audit.rs:816-832` | RT line 53 |
| `chio.broker-audit-runner-authorization.v1` | `AuditRunner` | external runner (in this crate only tests, section 2 [R]) | `src/audit.rs:439-457` via `src/daemon_runtime.rs:927-939`; independence `:293-300` | RT line 54, line 287 |
| `chio.broker-authority-request.v1` | `SecretBroker` | `src/authority_ipc.rs:668` via `:303` | `src/authority_ipc.rs:692-710` | RT line 55 |
| `chio.broker-authority-response.v1` | `Dispatch` | `src/authority_ipc.rs:757` via `:598`; driven by the host native broker (`crates/products/chio-cli/src/cli/process_host/native_broker/authority.rs:92-98`) | `src/authority_ipc.rs:814-841` | RT line 56; section 6 (lines 332-341) |
| `chio.broker-capability.v1` | `Capability` | `src/capability.rs:18`, driven by `native_broker/preparation.rs:206-245` | `src/capability.rs:40-63` via `src/kernel_admission.rs:156` | RT line 57 |
| `chio.broker-execution-failure-receipt.v1` | `SecretBroker` | `src/receipt.rs:382` via `src/service/failure.rs:708-725` | `src/receipt.rs:407` | RT line 58 |
| `chio.broker-execution-receipt.v1` | `SecretBroker` | `src/receipt.rs:313` via `src/service/custody/execution.rs:693` | `src/receipt.rs:335-350` | RT line 59 |
| `chio.broker-privileged-audit-challenge.v1` | `SecretBroker` | `src/privileged_audit.rs:313` via `:834-844` | `src/privileged_audit.rs:339-379` | RT line 60 |
| `chio.broker-register-attempt-authorization.v1` | `Dispatch` | `src/registration.rs:179` via `src/ipc_client.rs:140`; host signer `crates/products/chio-cli/src/cli/process_host/native_broker.rs:220, 248` | `src/registration.rs:210` via `src/daemon.rs:609` | RT line 61 |
| `chio.broker-request-proof.v1` | `Subject` | `src/proof.rs:47-51, 68` (the caller's own key) | `src/proof.rs:76-130` via `src/kernel_admission.rs:165` | RT line 62 |

Role counts from `role-table-ruled.md`: `SecretBroker` 7 ids (line 284: the `chio-secret-brokerd` sealed identity key loaded from an inherited fd and required to equal `broker_identity`, `SB/daemon_runtime.rs:585-593`); `AuditRunner` 1 id (line 287). The other four ids here take `Dispatch` (2), `Capability` (1) and `Subject` (1). Line 338 (section 6): the daemon pins `trusted_authority` and `trusted_capability_issuer` as separate keys (`SB/daemon_runtime.rs:293-295`). `w1b-keyset-roles-seal.md` names none of these ids. In `role-table-registry-dump.txt` all twelve have role `none` (lines 26-37).

### 4b. `chio.*` ids in this crate that are not in `role-table-ruled.md` and not in the registry dump

From `git grep '"chio\.[a-z0-9_.-]+\.v[0-9]+"'` in the crate folder. Not checked whether any is signed; the [R] notes in section 2 settle the ones marked.
- Production constants: `chio.broker-admin-authorization.v1`, `chio.broker-admin-intent.v1` (`src/provision.rs:18, 21`, digest domains [R]); `chio.broker-daemon-admin-intent.v1`, `chio.broker-issue-capability.v1`, `chio.broker-capability-control.v1`, `chio.broker-capability-status.v1`, `chio.broker-credential-mutation.v1` (`src/daemon.rs:33-37`); `chio.broker-execute.v1`, `chio.broker-execution-evidence.v1` (`src/protocol.rs:13-14`; unsigned per f2 section 3.0); `chio.broker-audit-intent.v1` (`src/audit.rs:35`); `chio.broker-migration-posture.v1` (`src/migration.rs:20`); `chio.broker-register-attempt-acknowledgement.v1`, `chio.broker-release-attempt-acknowledgement.v1`, `chio.broker-prepare-dispatch-acknowledgement.v1` (`src/registration.rs:13-17`); `chio.broker-privileged-audit-open.v1`, `-commit.v1`, `-evidence.v1` (`src/privileged_audit.rs:59-64`); `chio.docker-https-adapter.v1` (`src/docker_adapter/server.rs:29`); `chio.host-resource-invocation.v1` (`src/host_resource.rs:14`); `chio.repository-https-adapter.v1`, `chio.repository-adapter-ready.v1` (`src/repository_adapter.rs:63, 200`); `chio.secret-broker.credentials.v1` (`src/encrypted_blob_backend.rs:27`); `chio.secret-broker.kernel-quota-verifier.v1` (`src/kernel_admission.rs:25`); `chio.secret-broker.kernel-registration.v1`, `chio.secret-broker.kernel-quota-alias.v1` (`src/kernel_admission/registration.rs:23, 218`); `chio.secret-broker.native-parent-liveness.v1` (`src/kernel_admission/live_authority.rs:139`, hashed only [R]); `chio.secret-broker.route-quota-verifier.v1`, `chio.secret-broker.route-registration.v1` (`src/kernel_admission/routes.rs:24-25`); `chio.secret-brokerd.runtime-config.v1` (`src/daemon_runtime.rs:62`).
- Test-only: `chio.keyring.runtime-config.v1`, `chio.native-broker-process-cage.v1`, `chio.process-boundary-tool-report.v1`, `chio.process-boundary-upstream-report.v1`, `chio.process.broker-call-observation.v1`, `chio.process.host.v1`, `chio.process.v1` (all under `src/process_boundary_tests/`); `chio.test-vector.broker.index.v1`, `chio.test-vector.broker.mutations.v1` (`src/ipc_client/vector_semantics_tests.rs:226, 249`).

### 4c. Deleted ids

None. No id in this crate is in spec section 9.34 (checked against the 155-id deleted list).

## 5. Doc references

None: `deleted-id-doc-references.md` lists only deleted ids, and no deleted id lives in this crate.

## 6. Facts the skeleton could not settle

- One `Ed25519Backend` over the sealed identity key signs all seven `SecretBroker` ids, including the authority request sent to the host. Whether `chio.broker-authority-request.v1` stays on the `SecretBroker` key after the cutover is as RT line 55 says; the wiring that carries it (`src/daemon_runtime.rs:644-652`) was not compared with w1b's key-set rules.
- `SealedSigningKeyFd::into_keypair` reads a 32-byte seed (`read_sealed_32`). The sealed seed length and format for an ML-DSA-87 key, and who writes the sealed file, are not in this crate and not in f2 or a7d.
- `into_keypair` works only on Linux and Android (`src/encrypted_blob_backend.rs:88-110`); `chio-file-custody` is an Apple-only dependency. How the Apple path loads the identity key was not read.
- w1a deletes `SigningBackend`, `Ed25519Backend`, `PublicKey::from_hex`, `to_hex` and `is_weak_ed25519` (w1a line 127); 169 lines in 41 files here use the first two. What replaces `Arc<dyn SigningBackend>` and `sign_bytes_for_identity` (identity-qualified signing that `RegistrationSigner` relies on) is not stated in w1a for this crate.
- The governed admin approval token (`src/provision.rs:1105`) is a `chio-core-types` type; its id and role were not resolved here.
- The external audit runner's signer lives outside this crate; which crate or tool signs `chio.broker-audit-runner-authorization.v1` in production was not found in this folder.
- Section 4b ids: whether any of the 29 production ids is signed (beyond those read by hand) was not checked id by id.
- The script's production/test split missed two test modules (section 2 correction); other files were checked for an inline test module after a production row and only these two were wrong.
- Test targets need dev-dependencies `chio-keyring` (`w2a`, map line 104), `chio-security-kernel` (`w4-sweep`, map line 184) and `chio-control-plane` (`w5-control-plane`, level 20, map line 233, one level after this crate's level 19). The map's back-edge list (lines 252-270) does not name `chio-control-plane` to `chio-secret-broker`; whether dev-dependency edges were counted there was not checked.
