# skel-w1x-pheromone-transit-deletion: delete pheromone transit and local pheromone (2 crates, 1 map hit)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Read with `git grep`, `git show` and `git ls-tree` on `origin/main`, one crate or folder at a time (each of the 165 crate folders under `crates/` was searched separately for `pheromone`). Nothing was built, run or checked out. Paths are relative to the repo root. "RT" is `cards/role-table-ruled.md`.

Scope rulings that apply:
- RT line 381 (Q-A): the five pheromone ids are DELETE under D2, together with `chio pheromone receive` and the relay setup; a visible product cut, OWNER-QUESTIONS item 19 (table row at line 58).
- RT line 405: the three `chio.pheromone.relay-*` ids are DELETE with the relay setup; they move to `IDS_DELETED_PENDING_REMOVAL`, owner `wave2:chio-pheromone`.
- RT line 410: `chio-pheromone-*` (relay, runtime) goes with chio-pheromone, deleted with transit under Q-A.
- RT line 417: DirectoryIssuer is removed; the pheromone peer-directory bundle is deleted under Q-A.
- RT line 419, "Flow rulings for docs" item 1: "**Local pheromone is DELETED whole.**" Only `chio pheromone receive` writes the local store; `query` reads a store nothing fills. `chio.runtime.pheromone-policy.v1` and `chio.pheromone.query-report.v1` go to the deleted list, owner `wave2:chio-pheromone` ("the deletion is done by w1x"). "The `chio-pheromone` crate survives only if a surviving crate needs its types, and w2-trust decides; otherwise it goes too."
- CHIO-PQ-1 section 9.34 (`spec/CHIO-PQ-1.md` lines 1233-1243 in the `project/pq-spec` worktree when read; the file is being edited): ten ids; "The command `chio pheromone` (`receive` and `query`), the local pheromone store and the relay setup go with them."
- Map rule 3: a crate the cutover deletes is deleted before anything migrates it, by its deletion card, at the start of the cutover (wave 1x).

## 1. Crates

`crate-migration-order.md` line 20: card `w1x-pheromone-transit-deletion`, wave 1, 2 crates, 1 hit, size XS, status "to write". Crate rows at map lines 181 and 196. Dev-dependency back edge (map rule-4 table): `chio-pheromone-relay` (this card) needs `chio-pheromone` (`w2-trust`) in its tests.

| Crate | Path | Level | Hits (map) | Files | Purpose (Cargo.toml) | Workspace deps | Owning card / written cards that touch it |
|---|---|---|---|---|---|---|---|
| `chio-pheromone-runtime` | `crates/trust/chio-pheromone-runtime` | 13 | 1 | 10 | "Local Chio pheromone receiver runtime and durable store" | `chio-attest-buyer-core` (w3-sweep), `chio-core-types` (w1a), `chio-federation` (w2d), `chio-pheromone` (w2-trust) | w1x. a3 notes its two schema copies `schemas/transit-policy.schema.json` and `schemas/peer-weights.schema.json` are byte-identical to `spec/schemas/chio-pheromone/v1` (a3 line 373). f2-cli-operator-config sent its ids back as probable DELETE (f2-cli lines 20-22, 358). |
| `chio-pheromone-relay` | `crates/trust/chio-pheromone-relay` | 14 | 0 | 51 | "Live Chio pheromone relay service and durable relay store" | `chio-core-types`, `chio-egress-contract` (w2-sweep, feature `reqwest-egress`), `chio-federation`, `chio-http-serve` (w1-sweep), `chio-pheromone-runtime`; dev: `chio-pheromone` | w1x. a8w lists the relay service, its six routes and every `chio pheromone` command as out of its scope (a8w line 85). a7e names it among reqwest callers (a7e line 233). w2d lists `src/archive/package.rs` (1 hit) as "its wave" (w2d line 241). |

Direct dependencies besides workspace crates: runtime `jsonschema`, `rusqlite`, `serde`, `serde_json`, `thiserror`; relay `async-trait`, `axum` 0.8, `rusqlite`, `serde`, `serde_json`, `sha2`, `subtle` 2.6, `thiserror`, `tokio`, `tracing`, `url`; relay dev `reqwest` (rustls), `tempfile`, `tokio`, `tracing-subscriber`. Each of these is also used by a surviving crate (`subtle` by 8 other crates, for example chio-core-types and chio-cli), so no third-party crate leaves the lock through this card alone.

## 2. Crypto sites on origin/main, and everything the deletion removes

Patterns used: `sign\|verify\|Keypair\|SigningKey\|VerifyingKey\|PublicKey\|ed25519\|p256\|p384\|ecdsa\|ring::\|from_seed\|generate\|load_key\|seed\|schema` (416 raw lines in the two `src/` trees), narrowed with `Keypair|PublicKey|Signature\b|\.sign\(|sign_[a-z_]*\(|verify_[a-z_]*\(|sign_wrapped|verify_wrapped|SignedExportEnvelope|signing_key|seed|Sha256|ct_eq`. Noise removed: `String::`, `Ordering::`, `*Sha256` JSON member names in `delivery/helpers.rs`, `seeded_store` (a test store helper).

### 2.1 chio-pheromone-runtime (production)

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `crates/trust/chio-pheromone-runtime/src/lib.rs:35-45` | schema constant | `PHEROMONE_TRANSIT_POLICY_SCHEMA`; `impl SignedExportPayload for RuntimeTransitPolicyDocument` | `chio.pheromone-transit-policy.v1` |
| `src/lib.rs:305-322` (`runtime_policy_from_json`) | verify | `SignedExportEnvelope::<RuntimeTransitPolicyDocument>::verify_signature(&envelope.signer_key)` (key taken from the envelope) | `chio.pheromone-transit-policy.v1` |
| `src/lib.rs:334-349` | key-load (pin) | signer must be in `trusted_runtime_policy_issuer_keys: &[PublicKey]` (`:308`) and in `admission.runtime_policy_issuer_public_keys` (`:249`; accessor `:160`); `kernel_public_keys: Vec<PublicKey>` at `:245` | same |
| `src/lib.rs:323` | hash-for-id | `runtime_policy_document_sha256` | same |
| `src/lib.rs:636-647` (`VerifiedChioWorkflowResolver::from_verified_package`) | verify (delegated) | `chio_attest_buyer_core::verify_package(package, trust_bundle, context)` | workflow proof package |
| `src/lib.rs:646-647` | hash-for-id | `canonical_sha256` of the workflow receipt and intersection | none |
| `src/store.rs:6-7`, `:654` | verify (delegated) | `chio_federation::pheromone_gossip::verify_pheromone_gossip_batch_envelope` | `chio.pheromone-batch.v1` (in chio-federation) |
| `src/store.rs:669-674` | verify (delegated) | `verify_pheromone_gossip_frame_for_batch` (each frame carries a `chio.pheromone-deposit.v1` deposit, verified in `chio-pheromone`) | `chio.pheromone-deposit-gossip.v1`, `chio.pheromone-deposit.v1` |

Other schema constants (unsigned): `src/lib.rs:32-34` `chio.pheromone.receive-report.v1`, `chio.pheromone.query-report.v1`, `chio.pheromone.peer-weights.v1`; schema copies `schemas/transit-policy.schema.json`, `schemas/peer-weights.schema.json` (included at `src/lib.rs:46-49`).

Tests: `tests/runtime_receiver.rs:108, 148, 164` (`SignedExportEnvelope::sign`), `:192` (`Keypair::from_seed(&[seed; 32])`), `:262` (`sign_wrapped`), `:630, 857, 867, 886, 902, 935, 955, 1040` (`chio_pheromone::sign_deposit`). `tests/public_surface.rs` has no signing.

### 2.2 chio-pheromone-relay (production)

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `crates/trust/chio-pheromone-relay/src/http_signing.rs:138-158` (`sign_relay_http_request`); caller `src/client.rs:57` | sign | `Keypair::sign_wrapped(PHEROMONE_RELAY_HTTP_REQUEST_SCHEMA, ..)` at `:157`; keypair field `src/client.rs:22, 32`; `deliver_due_batches(.., keypair: Keypair, ..)` `src/service.rs:821` | `chio.pheromone.relay-http-request.v1` (`src/schema.rs:7`) |
| `src/http_signing.rs:141` | hash-for-id | `canonical_sha256(&payload)` as signed `body_sha256` | same |
| `src/http_signing.rs:51-95` (`verify_envelope`); callers `src/service.rs:474`, `:556` | verify | `chio_core_types::crypto::verify_wrapped(&peer.public_key, ..)` at `:80-89`, key from the peer directory (`directory.peer(&sender_kernel_id)`, `:78`); body hash check `:90-95` | same |
| `src/directory.rs:263-284` (`sign_peer_directory_bundle`) | sign | `keypair.sign_wrapped(PHEROMONE_PEER_DIRECTORY_BUNDLE_SCHEMA, ..)` at `:281`; RT line 148: no caller | `chio.pheromone.peer-directory-bundle.v1` (`src/schema.rs:2`) |
| `src/directory.rs:325-345` | verify, key-load | issuer found in `trust.issuers` by issuer and `key_id`; `verify_wrapped(&issuer.public_key, ..)` at `:335` | same |
| `src/directory.rs:64`, `:111` | key-load | `PublicKey` fields of a peer and of a directory issuer, parsed from JSON | same |
| `src/assurance/export.rs:3-160` (`sign_relay_alert_assurance_export_bundle`) | sign | `input.signing_key.sign_wrapped(..)` at `:147`; `signer_public_key: input.signing_key.public_key()` `:156`; `signing_key: &Keypair` (`src/assurance/types.rs:240`) | `chio.pheromone.relay-alert-assurance-export-manifest.v1` |
| `src/assurance/export.rs:177-455` (`verify_relay_alert_assurance_export_bundle`); callers `src/assurance/reporting.rs:6, 170`, `src/archive/report/helpers.rs:69`, `src/archive/package.rs:64, 237` | verify, key-load | trusted exporter with validity window (`:440-448`), `verify_wrapped(&exporter.public_key, ..)` at `:449`; `PublicKey` fields `src/assurance/types.rs:60, 99` | same |
| `src/archive/package.rs:23-190` (`sign_relay_alert_assurance_archive_package`) | sign | `input.signing_key.sign_wrapped(..)` at `:176`; `signer_public_key` `:186`; `signing_key: &Keypair` (`src/archive/types.rs:463`) | `chio.pheromone.relay-alert-assurance-archive-package-manifest.v1` |
| `src/archive/package.rs:192-240`, `:800-818` (`verify_relay_alert_assurance_archive_package`) | verify, key-load | trusted packager with validity window (`:806-811`), `verify_wrapped(&packager.public_key, ..)` at `:812`; `PublicKey` fields `src/archive/types.rs:187, 210` | same |
| `src/service.rs:650-661` (`authorize_operator`) | auth (not a signature) | bearer operator token compared with `subtle::ConstantTimeEq::ct_eq` | none |
| `src/service.rs:50` | key-load (path) | `RelaySupervisorProfileDocument.signing_key_path` | `chio.pheromone.relay-supervisor-profile.v1` (`src/schema.rs:114`) |

The relay signing key itself is loaded in chio-cli: `crates/products/chio-cli/src/cli/chio/dispatch/pheromone/io.rs:44-62` (`load_relay_signing_key`: a JSON document with `kernel_id` and `seed_hex`, `Keypair::from_seed_hex`). `src/schema.rs:1-120` defines 67 `chio.pheromone.*` schema constants; four are signed (above), the rest are unsigned reports, profiles and corpora.

Tests: 28 signing call sites, all with `Keypair::from_seed(&[seed; 32])` (`tests/relay/common.rs:90`): `tests/relay/archive.rs:124, 225, 305, 353, 380`; `tests/relay/common.rs:104, 865`; `tests/relay/directory.rs:38, 82, 116, 134, 168, 198, 219, 241, 308`; `tests/relay/observability.rs:26, 56, 68`; `tests/relay/service.rs:296, 356, 413, 485, 584, 643, 732, 952`. `src/service/tests/` has none.

Site count: 8 production rows in 2.1 and 12 in 2.2 (6 sign or verify functions across 4 signed ids, 1 transit-policy verify, 3 delegated verifies, key-load and hash rows), plus 1 key-load in chio-cli; 13 test sign sites in the runtime and 28 in the relay.

### 2.3 Crates

- Delete `crates/trust/chio-pheromone-runtime` (10 files) and `crates/trust/chio-pheromone-relay` (51 files).
- Workspace `Cargo.toml`: members `:126-127`, `[workspace.dependencies]` `:591-592`. The same two entries in `deploy/docker/chio-workspace/Cargo.toml:334-335` and `deploy/docker/proof-room-workspace/Cargo.toml:331-332`, and their `Cargo.lock` files.
- `chio-pheromone` (`crates/trust/chio-pheromone`, member `Cargo.toml:125`, dep `:590`): survives only if a surviving crate needs its types; w2-trust decides (RT line 419). Its normal dependents on main: `chio-open-market` (w2e, `src/finding_pheromone.rs`, id `chio.finding.pheromone-indicator.v1`), `chio-federation` (w2d), `chio-cli`, `examples/chio-3vendor`. Its signed ids are all deleted: `chio.pheromone-deposit.v1` (sign `src/lib.rs:490-497`, verify `src/validation.rs:157-166`), `chio.pheromone-observation-cost-statement.v1` (verify `src/validation.rs:697-712`), `chio.pheromone-observation-cost-verifier-root.v1` (verify `src/validation.rs:657-672`). It also calls `PublicKey::to_hex` and `ed25519_bytes` (`src/lib.rs:729-742`).
- `supply-chain/audits.toml:2297-2314` (`[[trusted.chio-pheromone*]]`), `supply-chain/config.toml:291-297` (`[policy.chio-pheromone*]`), `supply-chain/imports.lock:208-216`, `:962-976`.

### 2.4 Code in crates owned by other cards

| Crate (map owner) | Files | What is pheromone there |
|---|---|---|
| `chio-cli` (w6-cli) | `src/cli/chio/dispatch/pheromone.rs` and the 15 files under `src/cli/chio/dispatch/pheromone/` (`alerts.rs`, `assurance.rs`, `assurance/{archive,package,reports,support}.rs`, `delivery.rs`, `directory.rs`, `io.rs`, `iroh_mount.rs`, `iroh_mount/{lane_parser,reloader}.rs`, `relay.rs`, `runtime.rs`, `tests/directory_fixtures.rs`); `src/cli/dispatch/pheromone.rs`; `src/cli/chio/types/pheromone.rs` and `types/pheromone/{alerts,assurance,delivery,directory,relay,root}.rs`; `src/cli/types.rs:838-841`; `src/cli/dispatch/mod.rs:15, 33, 387`; `src/cli/chio/types.rs:3-20`; `src/main.rs:126-136`; `src/main_tests_parsing.rs`, `src/main_tests_surfaces.rs`; `Cargo.toml` (3 lines), `README.md`, `ARCHITECTURE.md` | the `chio pheromone` command tree (section 2.5); sign and verify sites itemized in `skel-w6-cli.md` lines 164-176 |
| `chio-cli` (w6-cli) | `src/cli/chio/types/runtime.rs:20-37, 381-445`; `src/cli/chio/dispatch/runtime/signing.rs:20-81`; `src/cli/dispatch/runtime.rs:10-33` | `chio runtime policy sign` (signs `chio.runtime.pheromone-policy.v1` with `SignedExportEnvelope::sign`, "Hex-encoded 32-byte Ed25519 signing seed file", `types/runtime.rs:387`) and `chio runtime pheromone sign-query-report` (signs `chio.pheromone.query-report.v1`); `chio runtime peer-weights sign` and `hash` sign `chio.runtime.peer-weights.v1` |
| `chio-cli` (w6-cli) | `dashboard/src/api.ts`, `api.test.ts`, `App.test.tsx`, `components/Relay{AlertAssurance,AlertDelivery,AlertRouting,Observability}Summary.test.tsx` | dashboard calls under `/v1/chio/pheromone/`; card a8w removes them in Phase A |
| `chio-runtime-core` (w4-kernel) | `src/pheromone_policy.rs`, `src/schema.rs:16-20, 638-640`, `src/types.rs:87, 124, 491-524`, `src/serde_io.rs:182-185`, `src/admission.rs`, `src/admission/preparation.rs`, `src/admission_hook.rs`, `src/lib.rs:105-116`, tests `src/admission/preparation/tests/pheromone_policy.rs`, `tests/trust.rs`, `tests/runtime_admission/*` (24 files mention pheromone) | `chio.runtime.pheromone-policy.v1` (`SignedExportPayload` at `types.rs:124`), `chio.pheromone.query-report.v1` (`types.rs:524`), `chio.runtime.peer-weights.v1` (`types.rs:87`), unsigned `chio.runtime.pheromone-policy-decision.v1`; `RuntimeAdmissionReport.pheromone_advisory` and `.pheromone_policy_decision` (`types.rs:491, 493`); the destructive-admission gate (cutover-wave-items line 308) |
| `chio-runtime` (w5-sweep) | `src/lib.rs` (21 lines), `src/admission_hook.rs` (14) | builders `with_pheromone_query_report`, `with_runtime_pheromone_policy` (deleted by card a8r, a8r line 60) |
| `chio-runtime-harness` (w5-sweep) | `src/kernel.rs:184-251, 633` | library code signs pheromone policy (`:226`), peer weights (`:233`) and query report (`:251`) with `SignedExportEnvelope::sign` (cutover-wave-items line 302) |
| `chio-core-types` (w1a) | `src/signed_artifact/schema_specs/ecosystem_artifacts.rs:486-532, 704-719`; `src/_generated/chio_wire_v1.rs` (188 lines, generated) | registry rows for all ten deleted ids |
| `chio-federation` (w2d) | `src/pheromone_gossip.rs` (`verify_pheromone_gossip_frame` `:149`, `_batch` `:190`, `_batch_envelope` `:202`, `_frame_for_batch` `:225`, `verify_direct_frame` `:267`, `verify_relay_frame` `:284`); `tests/pheromone_gossip.rs`; `src/lib.rs`, `Cargo.toml`, `ARCHITECTURE.md` | gossip ids `chio.pheromone-batch.v1`, `chio.pheromone-deposit-gossip.v1`, `chio.pheromone-transit-chain.v1`, and a `chio.pheromone-transit-policy.v1` constant; w2d leaves `pheromone_gossip.rs` logic out of scope (w2d line 283) |
| `chio-open-market` (w2e) | `src/finding_pheromone.rs`, `src/lib.rs`, `Cargo.toml`, tests `finding_admission.rs`, `finding_admission/pheromone_{carrier,freshness}.rs` | `chio.finding.pheromone-indicator.v1`; `SignedExportEnvelope<FindingCurrentListingAssertion>` (`:66`) |
| `chio-federation-transport-iroh` (w4i) | `src/lanes/pheromone.rs`, `LaneAlpn::PheromoneBatch`, `examples/pheromone_exchange.rs` (16 files mention pheromone) | the iroh pheromone lane; w4i deletes iroh whole and says `iroh_mount.rs` goes "together with the pheromone transit deletion (whichever lands first deletes it)" (w4i lines 195, 324, 329) |
| `chio-metrics-spec` (w1-sweep) | `src/lib.rs:157-179` and registry entries; `metrics.snapshot:35-50` | 17 pheromone metric families (queue overflow, receiver, relay) |
| `chio-conformance` (w5-tooling) | `Cargo.toml:231-237` (dev-dependency `chio-pheromone-relay`); `tests/metrics_registry_consumed.rs:1151, 1243-1271` | drives the relay outbox through the iroh lane for the metrics gate |
| `chio-control-plane` (w5-control-plane) | three test support files under `src/security/adapters/tests/native_flow/support/` | test fixtures naming pheromone |
| `chio-reputation` (w2-trust) | `README.md:57` | link to the chio-pheromone README |

### 2.5 CLI commands

Root: `chio pheromone` (`src/cli/types.rs:838-841`, "Receive, query, and relay pheromone artifacts."), enum `ChioPheromoneCommands` (`types/pheromone/root.rs:6`):
- `chio pheromone receive` (`root.rs:8`; `dispatch/pheromone/runtime.rs:8`, `cmd_chio_pheromone_receive`) and `chio pheromone query` (`root.rs:43`; `runtime.rs:60`).
- `chio pheromone relay` (`root.rs:74`), `ChioPheromoneRelayCommands` (`types/pheromone/relay.rs:9`): `lint`, `serve`, `enqueue`, `tick`, `catchup`, `status`, `observe`, `metrics`, `alert`, `trend`, `directory`, `supervisor`.
- `relay directory` (`directory.rs:6`): `inspect`, `promote`, `reject`; `relay supervisor` (`directory.rs:70`): `lint`.
- `relay alert` (`alerts.rs:6`): `evaluate`, `handoff`, `normalize`, `delivery`, `review`, `assurance`; `alert delivery` (`delivery.rs:5`): `import`, `acknowledge`, `drift`, `drift-window`.
- `alert assurance` (`assurance.rs:5`): `package`, `export`, `verify`, `replay`, `retention`, `recovery-drill`, `archive`, `closeout`; `retention` (`:189`): `plan`, `handoff`, `external-review`; `archive` (`:255`): `plan`, `package`, `physical-drill`, `restore-drill`; `closeout` (`:302`): `review`; `archive package` (`:332`): `create`, `verify`, `extract`; `physical-drill review` (`:452`), `restore-drill review` (`:474`), `retention handoff review` (`:508`).

Runtime subcommands that sign deleted ids (`types/runtime.rs`): `chio runtime policy sign` (`:20-24`, `:381-398`) and `chio runtime pheromone sign-query-report` (`:33-37`, `:429-445`). `chio runtime peer-weights` (`:27-31`, `:400`) signs `chio.runtime.peer-weights.v1`, which is not deleted (section 6).

### 2.6 HTTP routes

All in `crates/trust/chio-pheromone-relay`: prefix `/v1/chio/pheromone` (`src/schema.rs:122`); router `src/service.rs:280-289`: `POST /v1/chio/pheromone/batches` (`:281`), `POST /v1/chio/pheromone/catchup` (`:282`), `GET /v1/chio/pheromone/health` (`:283`), `GET /v1/chio/pheromone/ready` (`:284`), `GET /v1/chio/pheromone/observability` (`:285-288`), `GET /v1/chio/pheromone/metrics` (`:289`). No other crate serves a `/v1/chio/pheromone` route (a8w line 21-22). The dashboard's 17 calls are removed by a8w.

### 2.7 Examples

- `examples/chio-3vendor` (map owner w4-sweep): `Cargo.toml:26-28` (deps on all three pheromone crates), `src/commands.rs` (95 lines; `write_pheromone_fixtures` at `:366`), `fixtures/pheromone/` (98 files: `concentration.json`, `deposit.json`, `gossip-batch.json`, `negative-cases.json`, `peer-weights.json`, `query-report.json`, `receive-report.json`, `transit-policy.json`, `relay/`), `fixtures/runtime-spine/` (2 files), `README.md`, `ARCHITECTURE.md`. Sign sites itemized in `skel-w7-examples.md` lines 45-62.
- `examples/EXAMPLE_SURFACE_MATRIX.md:44` (chio-3vendor row names pheromone).
- `crates/trust/chio-federation-transport-iroh/examples/pheromone_exchange.rs` (w4i).

### 2.8 Spec and schemas

- `spec/CHIO_PHEROMONE.md` (60 lines mention pheromone); mentions in `spec/PROTOCOL.md` (9), `spec/CHIO_LADDER.md` (7), `spec/CHIO_SELECTIVE_DISCLOSURE.md` (4), `spec/fixtures/shared-security-identifiers.json` (2).
- `spec/schemas/chio-pheromone/v1/` (85 files).
- `spec/schemas/chio-wire/v1/pheromone/` (8 body schemas: deposit, observation-cost-verifier-root, peer-directory-bundle, query-report, relay-alert-assurance-archive-package-manifest, relay-alert-assurance-export-manifest, relay-http-request, transit-policy); `spec/schemas/chio-wire/v1/runtime/runtime-pheromone-policy-body.schema.json`; `spec/schemas/chio-wire/v1/README.md` (9 lines).
- `spec/schemas/chio-runtime/v1/pheromone-policy.schema.json`, `pheromone-policy-decision.schema.json`, and `admission-report.schema.json` (4 lines); `spec/schemas/chio-wire/v1/receipt/receipt-body.schema.json:3719` (`pheromone_advisory`), `:3763` (`pheromone_policy_decision`).
- `spec/schemas/signed-artifact-examples/` folders for all ten deleted ids; pheromone fields also in `chio.receipt.v1/captured-4.json`, `captured-5.json` and `chio.runtime.admission-report.v1/captured-1.json`.
- Generated: `spec/schemas/registry.json` (350 lines), `spec/schemas/signed-artifact-schemas.json` (52), `spec/schemas/MANIFEST.sha256` (96), `spec/wire-schemas.lock` (175), `spec/schemas/COVERAGE.md` (1).
- SDK generated files (wave 7): `sdks/python/chio-sdk-python/src/chio_sdk/_generated/pheromone/` (9 files), `_generated/runtime/runtime_pheromone_policy_body_schema.py`, `_generated/__init__.py`, `_generated/receipt/`; `sdks/go/chio-go-http/types.go` (67 lines), `sdks/go/chio-go/invariants/signed_artifact_schemas_gen.go`, `sdks/python/chio-py/src/chio/invariants/_generated_signed_artifact_schemas.py`, `sdks/typescript/chio-ts/src/invariants/_generated/signed_artifact_schemas.ts`, `sdks/typescript/packages/conformance/src/_generated/index.ts` (38).
- `tests/bindings/vectors/signing/wrapper/v1.json` (174 lines; wave 8 regenerates).

### 2.9 Docs, deploy, CI, scripts and xtask

- Docs (excluding historical records): `docs/release/CHIO_PHEROMONE_RELAY_RUNBOOK.md`, `docs/release/chio-pheromone-relay/` (`OBSERVABILITY.md`, `README.md`, `launchd/com.chio.pheromone-relay.{serve,tick}.plist`, `reverse-proxy/nginx-pheromone-relay.conf`, `systemd/chio-pheromone-relay{,-tick}.service`, `chio-pheromone-relay-tick.timer`); mentions in `docs/architecture/CHIO_FINAL_ARCHITECTURE.md` (76 lines), `docs/adr/ADR-0014-iroh-federation-transport.md` (27), `docs/adr/ADR-0018-radicle-carrier-not-authority.md` (2), `docs/architecture/reliability/RFC-0009` (6), `RFC-0010` (9), `RFC-0012-federation-transport-hardening.md` (46), `docs/architecture/chio-computer/` (3 files), `docs/formal/plan/FV-D1-distributed-revocation-model.md` (2), `docs/market/ARCHITECTURE.md`, `docs/README.md`, `docs/release/OPERATIONS_RUNBOOK.md`, `docs/release/RISK_REGISTER.md`, `docs/security/trust-boundary-inventory.json` (213, generated), `docs/security/landing-ledger.{json,md}`, `docs/security/m4-local-acceptance.md`, `docs/security/toolchain/wire-schema-duplicates.md`, `docs/security/audits/*.json` (4), `docs/security/clock-scope-evidence-2026-10-02.json`; `AGENTS.md:26`.
- Deploy: `deploy/dashboards/chio-pheromone-relay-observability.json`, `deploy/prometheus/chio-pheromone-relay-observability-rules.yml`, `deploy/prometheus/README.md`, `deploy/reference-runtime/README.md`.
- CI: `.github/workflows/chio-pheromone-composite.yml`, `chio-pheromone-pinned.yml`, `ci.yml:223-224` (runs `scripts/check-pheromone-ci.py` and its test), `chio-runtime.yml:13` (comment), `.github/workflows/README.md`; `ci-gates/pheromone.toml` (137 lines); `ci-gates/runtime.toml:35, 74`.
- Scripts: `scripts/check-pheromone-ci.py`, `scripts/tests/check-pheromone-ci.test.py`; mentions in `check-chio-owned-v1-only.sh`, `check-chio-runtime-spine-fixtures.sh`, `check-chio-schema-registry.sh`, `check-chio-treaty-buyer-hero-loop.sh`, `check-committed-receipt-raw-decode.py`, `check-review-slices.py`, `check-rust-file-hygiene.py`, `check-self-key-verify.py`, `check-sre-metrics-registry.sh`, `check-stub-surfaces.py`, `security-clock-inventory.json`, `tests/check-sre-metrics-registry.test.py`, `trust_boundary_reader_rules.py`.
- xtask (map owner w3x): `src/fixtures.rs`, `fixtures_facets.rs`, `fixtures_facets_alert.rs`, `fixtures_facets_assurance.rs`, `fixtures_facets_meta.rs`, `fixtures_regenerate.rs`, `fixtures_runtime.rs`, `fixtures_runtime_policy.rs`, `signed_fixtures.rs`, `cli.rs`, `error.rs`, `ARCHITECTURE.md`.
- Fixtures: `fixtures/proof-room/` (6 `proof-package.json` files mention pheromone, under `public-stages/recursive-runtime-swarm/` and `swarm-authority/`). `fuzz/Cargo.lock` (3 lines).

## 3. cutover-wave-items.md entries naming these crates

No item names `chio-pheromone-runtime` or `chio-pheromone-relay`. Items on the same feature:
- Line 173, under "## Callers of the removed `PublicKey` hex and Ed25519 API" (line 169): "`chio-pheromone`, `src/lib.rs:733, 740, 742` (`to_hex`, `ed25519_bytes`): move to `KeyId` or the `pk1.` text form".
- Line 269, under "## Wave 7 findings from the chio-docs skeletons" (line 264): "`chio-3vendor`'s five pheromone ids are deleted with pheromone."
- Line 294, under "## Wave 4 findings from the chio-docs skeletons" (line 291): callers of `PublicKey::to_hex` and `ed25519_bytes` also in chio-anchor, chio-http-core, chio-acp-proxy, chio-a2a-edge, "not only chio-pheromone and chio-fiscal".
- Line 302, under "## Findings from the w4 to w6 completion skeletons" (line 300): "**chio-runtime-harness:** a non-test library signs two deleted ids with fixed seeds."
- Lines 307-322, "## Destructive admission after pheromone (w4-kernel, chio-runtime-core; lead hard rule, 2026-12-12)": on main `evaluate_runtime_pheromone_policy` (`pheromone_policy.rs:30-34`) rejects every destructive admission that lacks a signed pheromone policy, peer weights and query report; when pheromone is deleted, destructive admission refuses with `DestructiveAdmissionGateUnavailable` until the replacement gate lands (test `destructive_admission_without_a_gate_is_refused`); replacement approved by the lead: a GovernanceAuthority-signed destructive-action approval, registered in freeze tranche 2 (line 318).

## 4. Role-table ids

Signed or verified in these two crates (RT rows; all deleted):
- delete: `chio.pheromone-transit-policy.v1` (`crates/trust/chio-pheromone-runtime/src/lib.rs:36-45, 305-351`); RT line 147 (OPEN, rec OperatorConfig), ruled DELETE by RT line 381 (Q-A). CLI `dispatch/pheromone/runtime.rs:8-31`.
- delete: `chio.pheromone.peer-directory-bundle.v1` (`crates/trust/chio-pheromone-relay/src/directory.rs:263-281`, `:325-345`); RT line 148, deleted by lines 381 and 417. CLI `dispatch/pheromone/directory.rs:180-196`.
- delete: `chio.pheromone.relay-alert-assurance-archive-package-manifest.v1` (`src/archive/package.rs:23, 175-180`, verify `:812`); RT line 149 (was TransportAuth), deleted by line 405. CLI `assurance/archive.rs:136-137`, key `pheromone/io.rs:44-62`.
- delete: `chio.pheromone.relay-alert-assurance-export-manifest.v1` (`src/assurance/export.rs:146-150`, verify `:449`); RT line 150, deleted by line 405. CLI `assurance/package.rs:134-135`.
- delete: `chio.pheromone.relay-http-request.v1` (sign `src/http_signing.rs:138-158` via `src/client.rs:57`; verify `:51-90`, `src/service.rs:474, 556`); RT line 151 (was TransportAuth), deleted by line 405.

Deleted ids of the same feature whose code is in other crates (RT line 419 assigns the deletion to w1x):
- delete: `chio.pheromone-deposit.v1` (`crates/trust/chio-pheromone/src/lib.rs:490-497`; `src/validation.rs:119-166`); RT line 144.
- delete: `chio.pheromone-observation-cost-statement.v1` (`crates/trust/chio-pheromone/src/validation.rs:640-712`); RT line 145.
- delete: `chio.pheromone-observation-cost-verifier-root.v1` (`crates/trust/chio-pheromone/src/validation.rs:657-672`); RT line 146.
- delete: `chio.runtime.pheromone-policy.v1` (`crates/kernel/chio-runtime-core/src/schema.rs:16`, `src/types.rs:124`; signed by `chio runtime policy sign`, `chio-cli/src/cli/chio/dispatch/runtime/signing.rs:20-37`, and by `chio-runtime-harness/src/kernel.rs:226`); RT line 419.
- delete: `chio.pheromone.query-report.v1` (`crates/kernel/chio-runtime-core/src/schema.rs:20`, `src/types.rs:524`; `crates/trust/chio-pheromone-runtime/src/lib.rs:33`; signed by `chio runtime pheromone sign-query-report`, `signing.rs:55-81`, and by `chio-runtime-harness/src/kernel.rs:251`); RT line 419.

Registry rows for all ten: `crates/core/chio-core-types/src/signed_artifact/schema_specs/ecosystem_artifacts.rs:486-532, 704-719`.

## 5. Doc references

All lines of `deleted-id-doc-references.md` that name a pheromone id (98 lines, read 2026-12-12; the file is being edited, so its own line numbers are not cited). Generated files are regenerated by the deleting card; prose outside `spec/PROTOCOL.md` and the IETF draft is deleted on `project/pq-spec` by chio-docs.

```text
docs/architecture/CHIO_FINAL_ARCHITECTURE.md:652:chio.pheromone-observation-cost-verifier-root.v1
docs/architecture/CHIO_FINAL_ARCHITECTURE.md:689:chio.pheromone-observation-cost-statement.v1
docs/architecture/CHIO_FINAL_ARCHITECTURE.md:695:chio.pheromone-observation-cost-statement.v1
spec/CHIO-PQ-1.md:1243:chio.pheromone-deposit.v1
spec/CHIO-PQ-1.md:1244:chio.pheromone-observation-cost-statement.v1
spec/CHIO-PQ-1.md:1245:chio.pheromone-observation-cost-verifier-root.v1
spec/CHIO-PQ-1.md:1246:chio.pheromone-transit-policy.v1
spec/CHIO-PQ-1.md:1247:chio.pheromone.peer-directory-bundle.v1
spec/CHIO_PHEROMONE.md:3:chio.pheromone-deposit.v1
spec/CHIO_PHEROMONE.md:46:chio.pheromone-deposit.v1
spec/CHIO_PHEROMONE.md:51:chio.pheromone-transit-policy.v1
spec/CHIO_PHEROMONE.md:62:chio.pheromone-deposit.v1
spec/CHIO_PHEROMONE.md:65:chio.pheromone-deposit.v1
spec/CHIO_PHEROMONE.md:71:chio.pheromone-deposit.v1
spec/CHIO_PHEROMONE.md:87:chio.pheromone-deposit.v1
spec/CHIO_PHEROMONE.md:166:chio.pheromone-deposit.v1
spec/CHIO_PHEROMONE.md:209:chio.pheromone-transit-policy.v1
spec/CHIO_PHEROMONE.md:530:chio.pheromone-deposit.v1
spec/schemas/chio-pheromone/v1/cost-commitment.schema.json:97:chio.pheromone-observation-cost-statement.v1
spec/schemas/chio-pheromone/v1/deposit.schema.json:24:chio.pheromone-deposit.v1
spec/schemas/chio-pheromone/v1/deposit.schema.json:88:chio.pheromone-observation-cost-statement.v1
spec/schemas/chio-pheromone/v1/gossip.schema.json:22:chio.pheromone-deposit.v1
spec/schemas/chio-pheromone/v1/observation-cost-verifier-root.schema.json:22:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/chio-pheromone/v1/peer-directory-bundle.schema.json:9:chio.pheromone.peer-directory-bundle.v1
spec/schemas/chio-pheromone/v1/peer-directory-bundle.schema.json:23:chio.pheromone.peer-directory-bundle.v1
spec/schemas/chio-pheromone/v1/peer-directory-state.schema.json:69:chio.pheromone.peer-directory-bundle.v1
spec/schemas/chio-pheromone/v1/peer-directory-state.schema.json:83:chio.pheromone.peer-directory-bundle.v1
spec/schemas/chio-pheromone/v1/transit-policy.schema.json:35:chio.pheromone-transit-policy.v1
spec/schemas/chio-pheromone/v1/transit-policy.schema.json:264:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/chio-wire/v1/README.md:313:chio.pheromone-deposit.v1
spec/schemas/chio-wire/v1/README.md:314:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/chio-wire/v1/README.md:315:chio.pheromone-transit-policy.v1
spec/schemas/chio-wire/v1/README.md:316:chio.pheromone.peer-directory-bundle.v1
spec/schemas/chio-wire/v1/pheromone/pheromone-deposit-body.schema.json:4:chio.pheromone-deposit.v1
spec/schemas/chio-wire/v1/pheromone/pheromone-deposit-body.schema.json:84:chio.pheromone-deposit.v1
spec/schemas/chio-wire/v1/pheromone/pheromone-observation-cost-verifier-root-body.schema.json:4:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/chio-wire/v1/pheromone/pheromone-observation-cost-verifier-root-body.schema.json:49:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/chio-wire/v1/pheromone/pheromone-peer-directory-bundle-body.schema.json:4:chio.pheromone.peer-directory-bundle.v1
spec/schemas/chio-wire/v1/pheromone/pheromone-peer-directory-bundle-body.schema.json:40:chio.pheromone.peer-directory-bundle.v1
spec/schemas/chio-wire/v1/pheromone/pheromone-transit-policy-body.schema.json:4:chio.pheromone-transit-policy.v1
spec/schemas/chio-wire/v1/pheromone/pheromone-transit-policy-body.schema.json:399:chio.pheromone-transit-policy.v1
spec/schemas/registry.json:339:chio.pheromone-observation-cost-statement.v1
spec/schemas/registry.json:3882:chio.pheromone-deposit.v1
spec/schemas/registry.json:3889:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/registry.json:3896:chio.pheromone-transit-policy.v1
spec/schemas/registry.json:3903:chio.pheromone.peer-directory-bundle.v1
spec/schemas/signed-artifact-examples/chio.pheromone-deposit.v1/captured-1.json:12:chio.pheromone-deposit.v1
spec/schemas/signed-artifact-examples/chio.pheromone-deposit.v1/captured-2.json:14:chio.pheromone-deposit.v1
spec/schemas/signed-artifact-examples/chio.pheromone-deposit.v1/captured-3.json:11:chio.pheromone-deposit.v1
spec/schemas/signed-artifact-examples/chio.pheromone-deposit.v1/captured-4.json:17:chio.pheromone-deposit.v1
spec/schemas/signed-artifact-examples/chio.pheromone-observation-cost-statement.v1/captured-1.json:25:chio.pheromone-observation-cost-statement.v1
spec/schemas/signed-artifact-examples/chio.pheromone-observation-cost-verifier-root.v1/captured-1.json:14:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-1.json:31:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-1.json:106:chio.pheromone-transit-policy.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-2.json:31:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-2.json:126:chio.pheromone-transit-policy.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-3.json:31:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-3.json:127:chio.pheromone-transit-policy.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-4.json:30:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-4.json:127:chio.pheromone-transit-policy.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-5.json:32:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-5.json:129:chio.pheromone-transit-policy.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-6.json:31:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-6.json:127:chio.pheromone-transit-policy.v1
spec/schemas/signed-artifact-examples/chio.pheromone.peer-directory-bundle.v1/captured-1.json:8:chio.pheromone.peer-directory-bundle.v1
spec/schemas/signed-artifact-examples/chio.pheromone.peer-directory-bundle.v1/captured-2.json:8:chio.pheromone.peer-directory-bundle.v1
spec/schemas/signed-artifact-schemas.json:3158:chio.pheromone-deposit.v1
spec/schemas/signed-artifact-schemas.json:3162:chio.pheromone-deposit.v1
spec/schemas/signed-artifact-schemas.json:3166:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/signed-artifact-schemas.json:3170:chio.pheromone-observation-cost-verifier-root.v1
spec/schemas/signed-artifact-schemas.json:3174:chio.pheromone-transit-policy.v1
spec/schemas/signed-artifact-schemas.json:3178:chio.pheromone-transit-policy.v1
spec/schemas/signed-artifact-schemas.json:3182:chio.pheromone.peer-directory-bundle.v1
spec/schemas/signed-artifact-schemas.json:3186:chio.pheromone.peer-directory-bundle.v1
spec/wire-schemas.lock:3963:chio.pheromone-deposit.v1
spec/wire-schemas.lock:3973:chio.pheromone-observation-cost-statement.v1
spec/wire-schemas.lock:3983:chio.pheromone-observation-cost-verifier-root.v1
spec/wire-schemas.lock:4003:chio.pheromone-transit-policy.v1
spec/wire-schemas.lock:4023:chio.pheromone.peer-directory-bundle.v1
spec/fixtures/shared-security-identifiers.json:124:chio.runtime.pheromone-policy.v1
spec/schemas/chio-pheromone/v1/query-report.schema.json:9:chio.pheromone.query-report.v1
spec/schemas/chio-runtime/v1/pheromone-policy.schema.json:29:chio.runtime.pheromone-policy.v1
spec/schemas/chio-wire/v1/README.md:317:chio.pheromone.query-report.v1
spec/schemas/chio-wire/v1/README.md:365:chio.runtime.pheromone-policy.v1
spec/schemas/chio-wire/v1/pheromone/pheromone-query-report-body.schema.json:4:chio.pheromone.query-report.v1
spec/schemas/chio-wire/v1/pheromone/pheromone-query-report-body.schema.json:49:chio.pheromone.query-report.v1
spec/schemas/chio-wire/v1/runtime/runtime-pheromone-policy-body.schema.json:4:chio.runtime.pheromone-policy.v1
spec/schemas/chio-wire/v1/runtime/runtime-pheromone-policy-body.schema.json:100:chio.runtime.pheromone-policy.v1
spec/schemas/registry.json:3910:chio.pheromone.query-report.v1
spec/schemas/registry.json:4217:chio.runtime.pheromone-policy.v1
spec/schemas/signed-artifact-examples/chio.pheromone.query-report.v1/captured-1.json:11:chio.pheromone.query-report.v1
spec/schemas/signed-artifact-examples/chio.runtime.pheromone-policy.v1/captured-1.json:26:chio.runtime.pheromone-policy.v1
spec/schemas/signed-artifact-schemas.json:3190:chio.pheromone.query-report.v1
spec/schemas/signed-artifact-schemas.json:3194:chio.pheromone.query-report.v1
spec/schemas/signed-artifact-schemas.json:3637:chio.runtime.pheromone-policy.v1
spec/schemas/signed-artifact-schemas.json:3641:chio.runtime.pheromone-policy.v1
spec/wire-schemas.lock:4048:chio.pheromone.query-report.v1
spec/wire-schemas.lock:5298:chio.runtime.pheromone-policy.v1
```

## 6. Facts the skeleton could not settle

- Whether `chio-pheromone` survives: RT line 419 leaves it to w2-trust. Its normal dependents on main are `chio-open-market` (w2e, `finding_pheromone.rs`), `chio-federation` (w2d, `pheromone_gossip.rs`), `chio-cli` and `examples/chio-3vendor`; whether any of them needs its types after the cut was not read.
- Whether `chio.runtime.peer-weights.v1` survives. CHIO-PQ-1 (lines 412 and 1064 when read) and `role-table-registry-dump.txt:385` give it `OperatorConfig`; f2-cli-operator-config lines 21 and 307 sent it back as "probable DELETE with pheromone transit"; its only verifier on main is the pheromone-policy path (`chio-runtime-core/src/pheromone_policy.rs:204`).
- Whether w1x itself edits code in crates owned by later waves (chio-runtime-core w4-kernel, chio-runtime and chio-runtime-harness w5-sweep, chio-cli w6-cli, chio-federation w2d, chio-core-types w1a), or only deletes the two crates and leaves each owner card to remove its pheromone code. RT line 419 says "the deletion is done by w1x"; map rule 1 says each crate has exactly one owner card.
- `chio-federation/src/pheromone_gossip.rs` (gossip ids `chio.pheromone-batch.v1`, `chio.pheromone-deposit-gossip.v1`, `chio.pheromone-transit-chain.v1`): these ids are not in section 9.34 and not in RT; w2d leaves the module's logic out of scope (w2d line 283). Whether they are registered signed ids was not checked.
- `chio.runtime.pheromone-policy-decision.v1` and `chio.finding.pheromone-indicator.v1` are not in section 9.34 or RT; whether they go with the feature was not settled.
- The receipt body schema carries `pheromone_advisory` and `pheromone_policy_decision` (`spec/schemas/chio-wire/v1/receipt/receipt-body.schema.json:3719, 3763`, from `RuntimeAdmissionReport`, `chio-runtime-core/src/types.rs:491, 493`); whether the body freeze removes these members was not found in any card.
- `chio-pheromone-relay` uses `chio-egress-contract` with feature `reqwest-egress`; whether any other crate still enables that feature after the deletion was not checked.
- `chio-conformance` has `chio-pheromone-relay` as a dev-dependency for the metrics gate (`Cargo.toml:231-237`, `tests/metrics_registry_consumed.rs:1243-1271`); the test must change when the relay goes, and no card names that edit.
- Who removes the 17 pheromone metric families from `chio-metrics-spec` (w1-sweep owns the crate) and the Prometheus rules and Grafana dashboard under `deploy/`.
- The `chio-runtime-harness` library signs pheromone policy, peer weights and query report with a fixed verifier key (`src/kernel.rs:177-251`); cutover-wave-items line 302 says "two deleted ids", while three ids are signed there (one of them, peer weights, is not deleted).
- `docs/security/trust-boundary-inventory.json` (213 lines) and `docs/security/landing-ledger.json` (26) were not checked for whether they are generated.
- CHIO-PQ-1 line numbers move while `project/pq-spec` is edited: section 9.34 began at line 1217 when read, and the `CHIO-PQ-1.md` lines in section 5 come from the commit that `deleted-id-doc-references.md` names.
