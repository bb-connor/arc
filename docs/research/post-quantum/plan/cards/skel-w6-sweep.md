# skel-w6-sweep: wave 6 sweep card (`chio-active-response-authority`, `chio-arena`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the two crates `crate-migration-order.md` assigns to `w6-sweep` (line 51: wave 6, 2 crates, 11 hits, size XS). Read with `git show`, `git grep` and `git ls-tree` on `origin/main`, one crate folder at a time. Nothing was built, run or checked out. Paths in section 2 are relative to the crate folder.

## 1. Crates

| crate path | purpose (`Cargo.toml` description) | map line, wave, hits | owning card | other cards that touch it |
|---|---|---|---|---|
| `crates/security/chio-active-response-authority` | "Pre-admitted active-response policy and artifact authority runtime"; lib `chio_active_response_authority` and bin `chio-active-response-authorityd` (`src/bin/chio-active-response-authorityd.rs`); `publish = false` | 235, wave 6, 5 | `w6-sweep` | No non-skeleton card names the crate. Role-table line 32 cites its `src/runtime.rs:654` (test-only constructor). The protocol code it serves (`AR/` = `crates/platform/chio-control-plane/src/security/active_response_authority`) is in `chio-control-plane` (`w5-control-plane`; its signer and verifier rows are in `skel-w5-control-plane.md` lines 455-464). |
| `crates/core/chio-arena` | "Deterministic Chio arena scenario runner and replay bundle writer" | 237, wave 6, 6 | `w6-sweep` | No card owns code here. a8s line 262 asks whether `src/scenario.rs:28` reads adapter config files. w0 lines 210, 224, 228 and w9 line 47 name only the workflow `chio-arena-determinism.yml`. |

Dependencies that matter: `chio-active-response-authority` depends on `chio-control-plane`, `chio-core`, `chio-secure-ipc` (`InheritedSecretFile`), `chio-security-types`, `chio-sqlite-file-identity`, `sha2`, `zeroize`. `chio-arena` depends on `chio-core-types` (as `chio-core`), `chio-kernel`, `chio-replay-corpus`, `chio-tee-frame`. Neither depends directly on `ed25519-dalek`, `p256` or `ring`.

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain). "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions, and outside `src/fuzz.rs` (feature `fuzz`) and Kani files. Production rows are listed one per line and include function definitions as well as call sites. Test, fuzz and Kani sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows marked [R] were read by hand.

### `crates/security/chio-active-response-authority`

Counts: 14 production rows, 9 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/config.rs:18` |  | schema | _SCHEMA: &str = | `ACTIVE_DEFENSE_DEPLOYMENT_CONFIG_SCHEMA,AUTHORITY_RUNTIME_CONFIG_SCHEMA,chio.active-defense.deployment-config.v1,chio.active-response-authority.runtime-config.v1` |
| `src/config.rs:19` |  | schema | "chio.active-response-authority.runtime-config.v1" | `ACTIVE_DEFENSE_DEPLOYMENT_CONFIG_SCHEMA,chio.active-defense.deployment-config.v1,chio.active-response-authority.runtime-config.v1` |
| `src/config.rs:20` |  | schema | _SCHEMA: &str = | `ACTIVE_DEFENSE_DEPLOYMENT_CONFIG_SCHEMA,chio.active-defense.deployment-config.v1` |
| `src/config.rs:21` |  | schema | "chio.active-defense.deployment-config.v1" | `chio.active-defense.deployment-config.v1` |
| `src/runtime.rs:224` | `read_keypair` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/runtime.rs:385` | `signing_key_reader_requires_exact_file_length_and_ignores_inherited_offset` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/runtime.rs:451` | `active_response_authority_helper_process` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/runtime.rs:504` | `exercise_authority_process` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/runtime.rs:505` | `exercise_authority_process` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/runtime.rs:506` | `exercise_authority_process` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/store.rs:31` |  | schema | _SCHEMA: &str =,"chio.active-response-authority.bundle.v1" | `AUTHORITY_STORE_MANIFEST_SCHEMA,chio.active-response-authority.bundle.v1,chio.active-response-authority.store-manifest.v1` |
| `src/store.rs:32` |  | schema | _SCHEMA: &str = | `AUTHORITY_STORE_MANIFEST_SCHEMA,chio.active-response-authority.store-manifest.v1` |
| `src/store.rs:33` |  | schema | "chio.active-response-authority.store-manifest.v1" | `chio.active-response-authority.store-manifest.v1` |
| `src/store.rs:42` |  | schema | _SCHEMA_SQL: &str = | `AUTHORITY_STORE_SCHEMA_SQL` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/config/tests.rs` | test | 0 | 0 | 3 | 0 | 0 | 2 | `chio.active-defense.deployment-config.v0`, `chio.active-response-authority.runtime-config.v0` |
| `src/store/tests.rs` | test | 0 | 0 | 4 | 0 | 0 | 0 |  |

Read by hand [R]:
- Scope correction: `src/runtime.rs` has `#[cfg(all(test, target_os = "linux"))] mod tests` at `:327-328`, which the script's `#[cfg(test)]` match missed. The rows at `:385`, `:451`, `:504`, `:505`, `:506` are test code (fixed seeds `[7; 32]`, `[0x62; 32]`, `[0x63; 32]`, `[0x64; 32]`). Real production rows: 9 (one key-load, eight schema).
- Key load: `src/runtime.rs:197-224` `read_keypair` reads exactly 32 bytes from an inherited file descriptor into `Zeroizing<[u8; 32]>` and returns `Keypair::from_seed(&seed)`. The binary takes `--signing-key-fd` (`src/bin/chio-active-response-authorityd.rs:14-53`); `AuthorityDaemonRuntime::build` (Linux only, `src/runtime.rs:52-105`) validates the file as private to `trusted_service_uid` (`:55-57`), reads it (`:58`), and refuses unless `keypair.public_key() == config.authority_identity` (`:59-63`).
- Signer: the key becomes `Arc<dyn SigningBackend> = Ed25519Backend::new(keypair)` (`:75`) and is passed to `chio_control_plane`'s `ActiveResponseAuthorityProtocolServer::new` (`:76-91`). This crate calls no sign or verify function itself; the server signs the response (`AR/protocol.rs:295-306`) and the artifact attestation (`AR/protocol.rs:401-404`), per role-table lines 33 and 361.
- Pinned public keys in config (`src/config.rs`): `AuthorityRuntimeConfig.trusted_client` and `authority_identity` (`:37-38`; `:62` refuses them equal); `SecretBrokerDeploymentBinding.active_response_client_identity` and `receipt_signing_identity` (`:121-122`); `validate_structure` refuses overlapping signing roles (`:196-205`); `response_execution_profile` requires the dry-run simulator's `signing_identity()` to equal `receipt_signing_identity` (`:150-155`). Config is read by `load_runtime_config` (`:253`).
- Store: `src/store.rs` binds `authority_identity` into the store manifest and its SHA-256 digest (`:69`, `:80`, `:392-442`, `canonical_json_bytes(&manifest.authority_identity)` at `:441-442`). No signature over the store.
- The five schema tags (`chio.active-response-authority.runtime-config.v1` `src/config.rs:19`, `chio.active-defense.deployment-config.v1` `:21`, `chio.active-response-authority.bundle.v1` `src/store.rs:31`, `chio.active-response-authority.store-manifest.v1` `:33`, plus `AUTHORITY_STORE_SCHEMA_SQL` `:42`, an SQL string) are unsigned config and file tags as read. The `.v0` variants appear only in `src/config/tests.rs:201, 206`.

### `crates/core/chio-arena`

Counts: 10 production rows, 39 test, fuzz or Kani rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/coevolve.rs:51` |  | key-load | load_seed |  |
| `src/coevolve/seed_corpus.rs:186` | `load_seed_corpus` | key-load | load_seed |  |
| `src/coevolve/seed_corpus.rs:236` | `load_directory` | key-load | read_seed |  |
| `src/coevolve/seed_corpus.rs:249` | `read_seed_artifact` | key-load | read_seed |  |
| `src/leaderboard.rs:25` |  | schema | _SCHEMA: &str = | `chio.arena.leaderboard/v1` |
| `src/lib.rs:17` |  | schema | _SCHEMA: &str = | `chio.arena.scenario/v1` |
| `src/lib.rs:33` |  | key-load | load_seed |  |
| `src/promote.rs:19` |  | schema | _SCHEMA: &str = | `chio.arena.adversarial-case/v1,chio.arena.bundle/v1,chio.arena.fixture/v1` |
| `src/promote.rs:21` |  | schema | _SCHEMA: &str = | `chio.arena.adversarial-case/v1,chio.arena.fixture/v1` |
| `src/promote.rs:23` |  | schema | _SCHEMA: &str = | `chio.arena.adversarial-case/v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/coevolve/seed_corpus.rs` | test (inline mod) | 0 | 0 | 3 | 0 | 0 | 0 |  |
| `src/runtime.rs` | test (inline mod) | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/bundle_writer.rs` | test | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/coevolve_driver.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 |  |
| `tests/determinism_gate.rs` | test | 0 | 0 | 0 | 2 | 1 | 0 |  |
| `tests/end_to_end_smoke.rs` | test | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/multi_agent_reference.rs` | test | 0 | 0 | 0 | 2 | 1 | 0 |  |
| `tests/multi_kernel_routing.rs` | test | 0 | 0 | 0 | 2 | 1 | 0 |  |
| `tests/promote_to_adversarial_suite.rs` | test | 2 | 0 | 0 | 2 | 0 | 0 |  |
| `tests/promote_to_fixtures.rs` | test | 1 | 0 | 0 | 1 | 0 | 0 |  |
| `tests/seed_corpus_loader.rs` | test | 0 | 0 | 8 | 0 | 0 | 0 |  |
| `tests/single_agent_runtime.rs` | test | 0 | 0 | 0 | 2 | 1 | 0 |  |
| `tests/walking_skeleton.rs` | test | 0 | 0 | 0 | 2 | 1 | 0 |  |

Read by hand [R]:
- No production signer, verifier or key. The four "key-load" rows (`src/coevolve.rs:51`, `src/coevolve/seed_corpus.rs:186, 236, 249`, `src/lib.rs:33`) load the adversary seed corpus (`load_seed_corpus`, `read_seed_artifact`), not keys.
- Schema rows are unsigned tags with a slash form: `ARENA_SCENARIO_SCHEMA = "chio.arena.scenario/v1"` (`src/lib.rs:17`), `chio.arena.leaderboard/v1` (`src/leaderboard.rs:25`), `chio.arena.bundle/v1`, `chio.arena.fixture/v1`, `chio.arena.adversarial-case/v1` (`src/promote.rs:19-23`). None is a `chio.<name>.vN` id.
- `Keypair` appears in `src/` only in the inline test module of `src/runtime.rs` (`use` at `:294`, `Keypair::generate()` at `:327`). Test files sign with `Keypair::generate()` (counts above).

Totals: production rows 14 + 10 = 24 as matched; after the scope correction and the seed-corpus noise, 1 real key-load site (`chio-active-response-authority/src/runtime.rs:224`, reached from `:58`) and 0 sign or verify calls in these two crates.

## 3. `cutover-wave-items.md` entries naming these crates

No entry names either crate. A search for `active-response`, `active_response`, `chio-arena` and `arena` in `cards/cutover-wave-items.md` finds two related lines:
- Line 164: the `apalache-safety.yml` durable-trace failure cites `active_response/tests/lifecycle_trace.rs:492-497` (an `active_response` test module outside this crate folder; this crate has no `tests/` directory).
- Line 267: "**Fuzz:** delete the `response_authority_protocol` target's active-response signing and the deleted anchor-proof-bundle corpus seeds." The fuzz target is not in this crate (no `fuzz` file in `git ls-tree` of the folder).

## 4. Role-table ids

No id in `role-table-ruled.md` has its sign or verify site inside these two crate folders. The active-response ids are signed and verified in `chio-control-plane` (`AR/`); this crate holds the daemon's signing key and binary.

| id | class | role-table line | link to this crate |
|---|---|---|---|
| `chio.active-response-policy-authority-request.v1` | DELETE (D2) | 32 | Evidence names `crates/security/chio-active-response-authority/src/runtime.rs:654` as the only constructor of `ProductionActiveResponseAuthorityClient`, inside the test module (tests from `:328`). Verifier `AR/validation.rs:71` runs in the daemon this crate hosts. |
| `chio.active-response-policy-authority-response.v1` | DELETE (D1, flow whole) | 33 | Signed by the daemon's server (`AR/protocol.rs:295-306`) with the key this crate loads (`src/runtime.rs:58-75`). |
| `chio.active-response-artifact-authority-attestation.v1` | DELETE (Q-E) | 361, 385 | Signed by the same daemon `authority_signer` (`AR/protocol.rs:401-404`). |

- delete: `chio.active-response-policy-authority-request.v1` (test constructor `crates/security/chio-active-response-authority/src/runtime.rs:653-664`; signer and verifier in `AR/`). Spec 9.34 line 1235.
- delete: `chio.active-response-policy-authority-response.v1` (signing key load `crates/security/chio-active-response-authority/src/runtime.rs:197-224`, server wiring `:75-91`; signer in `AR/protocol.rs`). Spec 9.34 line 1236.
- delete: `chio.active-response-artifact-authority-attestation.v1` (same key and wiring as above). Spec 9.34 line 1237.
- `chio-arena`: no role-table id, no deleted id.

## 5. Doc references

Lines of `deleted-id-doc-references.md` (left number) for the three active-response ids. That file was being edited by another pass; the numbers were read at 2026-12-11 21:56 local time and may shift. The spec line numbers inside the entries are from `684c7d931b` (spec 9.34 now has the ids at lines 1235-1237).
- `chio.active-response-policy-authority-request.v1`: 160 `spec/CHIO-PQ-1.md:1250`; 455 `spec/schemas/chio-wire/v1/README.md:70`; 597 `spec/schemas/chio-wire/v1/kernel/active-response-policy-authority-request.schema.json:45`; 736 `spec/schemas/registry.json:2303`; 830 `spec/schemas/signed-artifact-examples/chio.active-response-policy-authority-request.v1/captured-1.json:42`; 1025 `spec/schemas/signed-artifact-schemas.json:12`; 1154 `spec/wire-schemas.lock:98`.
- `chio.active-response-policy-authority-response.v1`: 161 `spec/CHIO-PQ-1.md:1251`; 456 `spec/schemas/chio-wire/v1/README.md:71`; 598 `spec/schemas/chio-wire/v1/kernel/active-response-policy-authority-response.schema.json:77`; 737 `spec/schemas/registry.json:2309`; 831, 832 `spec/schemas/signed-artifact-examples/chio.active-response-policy-authority-response.v1/captured-1.json:114`, `captured-2.json:47`; 1026 `spec/schemas/signed-artifact-schemas.json:19`; 1155 `spec/wire-schemas.lock:103`.
- `chio.active-response-artifact-authority-attestation.v1`: 162 `spec/CHIO-PQ-1.md:1252`; 454 `spec/schemas/chio-wire/v1/README.md:69`; 596 `spec/schemas/chio-wire/v1/kernel/active-response-artifact-authority-attestation.schema.json:56`; 735 `spec/schemas/registry.json:2297`; 829 `spec/schemas/signed-artifact-examples/chio.active-response-artifact-authority-attestation.v1/captured-1.json:109`; 1024 `spec/schemas/signed-artifact-schemas.json:5`; 1153 `spec/wire-schemas.lock:68`.
- All lines are generated files except the `spec/CHIO-PQ-1.md` lines (the deleted list itself) and the `README.md` lines. These same lines are the `AR/` code's doc references; the `w5-control-plane` card may already cite them.
- `chio-arena`: none.

## 6. Facts the skeleton could not settle

- With all three active-response ids deleted, the daemon's only signing purpose is gone. Whether `chio-active-response-authority` (lib and `chio-active-response-authorityd`) is deleted whole, kept unsigned, or kept with a new id is not stated in the role table, spec 9.34 or the map. The map still lists it as a wave 6 crate to migrate.
- The order between `w5-control-plane` (which deletes the `AR/` signers and verifiers) and this wave 6 crate: if `AR/` loses `ActiveResponseAuthorityProtocolServer`'s signer argument in wave 5, this crate stops compiling until wave 6. Not stated.
- The config pins four public keys and requires them distinct (`src/config.rs:37-38, 121-122, 196-205`). Which of the 32 roles each maps to after the deletions (in particular `receipt_signing_identity`, the secret broker's receipt key) is not stated for this crate.
- The five unsigned schema tags of this crate (section 2) are not in `role-table-ruled.md` or w1b; whether they are registered was not checked.
- `chio-arena` uses slash-form tags (`chio.arena.scenario/v1`); whether the w9 gate or any registry treats them as ids was not checked.
- `chio-arena` reads seeds through `chio-replay-corpus` and `chio-tee-frame` types; whether its replay bundles carry `chio.tee-capture-frame.v1` signatures it must verify was not read (no verify call in `src/`).
