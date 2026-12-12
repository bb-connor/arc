# skel-w2-sweep: wave 2 sweep card (26 crates, 223 map hits)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Read with `git grep`, `git show` and `git ls-tree` on `origin/main`, one crate folder at a time. Nothing was built, run or checked out. Paths are relative to the repo root.

## 1. Crates

`crate-migration-order.md` line 21: card `w2-sweep`, wave 2, 26 crates, 223 hits, size M, status "to write". The crates are at map lines 93-94, 97-98, 100-102, 105, 108-110, 112, 114-117, 119-120, 126, 128-129, 131, 136, 138, 140-141. "Hits (map)" counts lines matching the map's classical key API pattern (map header); section 2 counts sites, so the two differ.

| Crate | Path | Level | Hits (map) | Purpose | Owning card / partial owners |
|---|---|---|---|---|---|
| `chio-decoy` | `crates/security/chio-decoy` | 2 | 19 | "Private deception registry and tripwire matching for Chio" (Cargo.toml) | No written card. |
| `chio-lineage` | `crates/observability/chio-lineage` | 2 | 28 | "Chio provenance and lineage DAG indexer" (Cargo.toml) | No owner. `a1a-delete-floors-features.md:330` only says a1a must not change "the free-form signing labels in `chio-weights` and `chio-lineage`". `freeze-README.md:109` lists `chio-lineage/` under body-freeze row T2-12. Everything in section 2 is unowned. |
| `chio-swarm-authority` | `crates/kernel/chio-swarm-authority` | 2 | 30 | "Chio recursive swarm authority verifier" (Cargo.toml) | No written card. |
| `reference-swarm` | `examples/reference-swarm` | 3 | 2 | "An orchestrator and two workers driving the confined reference tools through Chio edges, with the swarm authority verifying the delegation before and after the run" (Cargo.toml) | `a7e-reqwest-clients.md` (section "examples/reference-swarm", lines 92 to 100) owns the TLS edits: `Cargo.toml` gets `chio-tls`, the reqwest builders at `src/edge.rs:106, 290` and `src/trust.rs:23`, and the install block in `src/main.rs:67`. `a8a-3c-capability-by-reference-go-drivers.md:127` names the folder and states it does not edit it. Not covered: the swarm signers and key generation in `src/authority.rs`, the receipt check in `src/scenarios/budget_receipts.rs`, and the key handling in the Python and shell scripts. |
| `chio-replay-gate` | `tests/replay` | 2 | 18 | "Deterministic-replay corpus driver and golden infrastructure for the Chio kernel" (Cargo.toml) | `a2-route-signers.md` (section "tests/replay (package `chio-replay-gate`)", lines 51 to 60) owns these: delete `ed25519-dalek` (`Cargo.toml:22`); move `src/driver.rs` from `SigningKey` to `Keypair`, deleting `sign()` and rewriting the tests at lines 315 and 326; change `src/gate.rs:638`, `tests/corpus_smoke.rs:222`, `tests/golden_byte_equivalence.rs:172` and `tests/rebless_corpus.rs:132` to `public_key().to_hex()`. a2 keeps the bytes the same. `a5-gates-report-only.md:190` lists `chio-replay-gate` as a cutover gate. `w0-cutover-frontier.md:210, 224, 228` and `w9-cutover-teardown.md:47` edit the `push` triggers of `.github/workflows/chio-replay-gate.yml`. Not covered: the Ed25519 seed file `tests/replay/test-key.seed` (and its `.sha256` and `.README`), the PEM file `tests/replay/keys/chio-tee-corpus.pub`, and the 50 goldens that embed the Ed25519 issuer hex. |
| `chio-flow` | `crates/security/chio-flow` | 2 | 8 | "Pure decentralized-label-model lattice for Chio" (Cargo.toml) | No written card. Ruling: `role-table-ruled.md:70` (`chio.declassification-grant.v1` DELETE (D2)) names the verifier `crates/security/chio-flow/src/declassification.rs:305-311` as the branch to remove. No card carries that edit yet. |
| `chio-semantic-contracts` | `crates/security/chio-semantic-contracts` | 2 | 7 | "Pure bounded semantic contract validation for Chio" (Cargo.toml) | No written card. |
| `chio-recovery` | `crates/security/chio-recovery` | 3 | 5 | "Pure bounded recovery explanations and graph planning without execution authority" (Cargo.toml) | No written card. |
| `chio-eval-receipt` | `crates/sdk/chio-eval-receipt` | 2 | 2 | "Reference verifier surface for Chio eval-report receipt bundles." (Cargo.toml) | No written card. |
| `chio-release-evidence` | `crates/tooling/chio-release-evidence` | 2 | 7 | "Signed exact-candidate release qualification evidence" (Cargo.toml) | `c8-project-key-directory.md:27` (finding F5) records the per-run seed signer and its self-verification. It changes nothing here (`c8:227`). `c8:92` uses this crate's `Cargo.toml` only as a template. Everything in section 2 is unowned. |
| `chio-cage-plan` | `crates/security/chio-cage-plan` | 2 | 0 | "Shared confinement plan and enforcement evidence contracts" (Cargo.toml) | `f2-cli-operator-config.md:76` and `f2-edge-guards.md:271` cite its enums (`enforcement.rs:14-20`, native syscall profile) for schema fields only. No crypto to own. |
| `chio-egress-contract` | `crates/protocol/chio-egress-contract` | 2 | 0 | "Typed HTTP egress contract for Chio substrate adapters" (Cargo.toml) | All TLS work is owned. `a7e-reqwest-clients.md` (lines 51 to 60 and 128 to 201) owns the `chio-tls` line, the `reqwest-egress` feature, `src/reqwest_helper.rs`, `src/operator_readiness.rs`, the new test `tests/external_profile_reqwest.rs`, and tests in `src/tests.rs`. `a7f-ureq3-egress-contract.md` (lines 19, 32, 141 to 188) owns the `ureq`, `webpki-roots` and `rcgen` lines, the `ureq-egress` feature, `src/ureq_helper.rs` (which includes the `ring` provider at line 213), and `tests/external_profile_ureq.rs`. `a7h` and `w3r` touch only consumers. No signing sites. |
| `chio-finding-market-port` | `crates/platform/chio-finding-market-port` | 2 | 0 | "Store-neutral ports and identity types for hosted Chio cognition markets" (Cargo.toml) | No written card. |
| `chio-guard-registry` | `crates/guards/chio-guard-registry` | 3 | 37 | "Chio guard OCI registry client with local Sigstore bundle verification and offline cache support" (Cargo.toml:3) | Partial. a1a deletes `Cargo.toml:21-26, 28-31` (the `pq` feature and the `cosign_under_crypto_floor` test target), `tests/cosign_under_crypto_floor.rs`, and doc lines `ARCHITECTURE.md:92-94`, `README.md:36`. a8s names `src/verify.rs:273-295, 332-339` and `src/pull.rs:141` and puts the change at "4 (guards)": `GuardSigstoreVerifier`, `verify_dual_mode`, the OCI Sigstore referrer path and the three cosign test files are removed, and only the `GuardModule` signature remains (a8s:21, :177). a7e covers the reqwest OCI client (TLS, HTTP/1.1). Not covered by a written card: `GuardArtifactConfig.signer_public_key` `ed25519:<base64>` (`src/publish.rs:96-97`), the `Ed25519Only` kind and label (`src/verify.rs:25-39, 222-229, 244-251`), `src/offline.rs` verify wiring, `src/lib.rs:25-27` re-exports of `chio_attest_verify::SigstoreVerifier` etc., and the test fixtures that use `ed25519:` strings |
| `chio-bundle-verify` | `crates/tooling/chio-bundle-verify` | 3 | 8 | "Offline verifier for exported Chio evidence bundles" (Cargo.toml:3) | Partial. a1a deletes `Cargo.toml:31-33` (`pq`), `src/verify.rs:19` (the `ReceiptCryptoFloor` import) and the three `verify_signature_with_floor` sites (514-520, 603-610, 817-823), and deletes `tests/hybrid.rs`. a2 changes `tests/support/mod.rs:109` (context literal `signer:`). a8q adds the signer pin at `src/federation.rs:25-30` and tests in `tests/federation.rs`, `tests/cli.rs` or `tests/support/mod.rs`. w5v N4b part 1 covers `src/verify.rs:322-352, 395-414, 417-426, 502-547, 592-625, 629-684`, a new `verify_archive`, `src/report.rs:96-135`, `src/error.rs:45-72`, `src/bin/chio-verify.rs:72-103` and the per-role trust file. Not covered: `src/package.rs:203-317` (`write_package` / `sign_envelope` with `&Keypair`), `src/verify.rs:86-94` `require_kernel_signer`, `src/verify.rs:369-393` `verify_envelope`, `src/verify.rs:429-445` `verify_transparency`, `src/verify.rs:733-737` and the `src/report.rs:101, 230` `envelope_signer: PublicKey`, plus the test keygen in `tests/package.rs`, `tests/report.rs`, `tests/exit_classes.rs` and `tests/support/mod.rs:34-35, 61-65` |
| `chio-finding-market-store-postgres` | `crates/platform/chio-finding-market-store-postgres` | 5 | 33 | "Tenant-isolated PostgreSQL durability for hosted Chio cognition markets" (Cargo.toml:3) | Partial, transport only. a7g: a doc comment on `src/lib.rs` `connect_options` (240-246, sqlx TLS) and an `ARCHITECTURE.md` paragraph, with no code change. a7d: `examples/agent_jobs/adapter.rs:50, 162` passes `certificate_der` to `HostHttpsServer`, with no edit. a8n-2 copies conventions and does not edit. No written card covers any signer, verifier or key-load site in section 2 |
| `chio-finding-worker` | `crates/platform/chio-finding-worker` | 6 | 17 | "Firecracker-isolated hosted cognition-market job worker" (Cargo.toml:3) | None (no non-skel card names it) |
| `chio-finding-market-migrator` | `crates/products/chio-finding-market-migrator` | 6 | 0 | "Dedicated schema migrator for the hosted Chio cognition market" (Cargo.toml:3) | None |
| `bilateral-invocation` | `examples/bilateral-invocation` | 6 | 2 | "Bilateral co-signed invocation demo with a partial local verifier over the resulting DSSE signature-slice envelope" (Cargo.toml:3) | None by name. a2 changes the types of `InProcessCoSigner::new` and `LocalBilateralInvocationFixtureRequest.tool_host_keypair` in `chio-federation`, which this example calls (see section 6) |
| `chio-cage-init` | `crates/security/chio-cage-init` | 3 | 0 | "Minimal descriptor-bound Linux confinement bootstrap" (Cargo.toml:3) | None. a8e-2:73 names only the release `chio-cage-init` build recipe and does not edit it |
| `chio-quarantine` | `crates/security/chio-quarantine` | 3 | 0 | "Deterministic temporal detection for Chio" (Cargo.toml:3) | None |
| `chio-fixture-rng` | `crates/tooling/chio-fixture-rng` | 2 | 0 | "Deterministic ChaCha20 Rng for Chio fixture generators and tests; never part of a release build" (Cargo.toml:3) | None. a8c:114 uses it and does not edit it |
| `chio-reference-tools` | `crates/tooling/chio-reference-tools` | 2 | 0 | "MCP stdio tools built to run inside the Chio cage: a bounded repository reader, an exact-file artifact writer and a digest tool" (Cargo.toml:3) | None |
| `chio-response-model` | `crates/core/chio-response-model` | 2 | 0 | "Pure response evidence validation, projection and simulation for Chio" (Cargo.toml:3) | None |
| `chio-rollback-anchor` | `crates/platform/chio-rollback-anchor` | 2 | 0 | "External rollback generation anchor for Chio SQLite stores" (Cargo.toml:3) | None |
| `chio-runtime-proof-parity` | `crates/kernel/chio-runtime-proof-parity` | 2 | 0 | "Runtime proof parity report schema and validation" (Cargo.toml:3) | None |

Dev-dependency back edges (from the map): `chio-finding-market-store-postgres` has `chio-secret-broker` (w5-security) as a dev-dependency. It is used only by `examples/agent_jobs/{adapter,fault,main}.rs` (`chio_secret_broker::host_https`, `daemon_runtime`). `chio-quarantine` has `chio-kernel` (w3a-0) as a dev-dependency, used by `tests/response_dispatch.rs:3` and `tests/response_simulation_projection.rs:10`.

Dev-dependency back edge from the map's rule-4 table: `chio-core-types` (`w1a`) needs `chio-semantic-contracts` (this card) in its tests.

## 2. Crypto sites on origin/main

Crates in 2.1 to 2.13:
Patterns used in every crate: `sign\|verify\|Keypair\|SigningKey\|VerifyingKey\|PublicKey\|ed25519\|p256\|p384\|ecdsa\|ring::\|from_seed\|generate\|load_key\|seed\|schema`, then the narrower `ed25519\|Keypair\|SigningKey\|VerifyingKey\|PublicKey\|Signature\b\|sign_canonical\|verify_canonical\|_wrapped\|\.sign(\|\.verify(\|verify_signature\|sign_\w*(\|from_seed\|::generate\|p256\|p384\|ecdsa\|ring::\|load_key\|SigningBackend\|signing_key\|public_key`, plus `::sign(\|verify_integrity\|sign_exempt\|verify_exempt`, plus `"chio[.]...[.]v[0-9]"` for schema ids, plus `encrypt\|aead\|chacha\|hmac\|Sha256\|OsRng` where a crate used symmetric crypto.

Crates in 2.14 to 2.26:
Search patterns for each crate: `sign\|verify\|Keypair\|SigningKey\|VerifyingKey\|PublicKey\|ed25519\|p256\|p384\|ecdsa\|ring::\|from_seed\|generate\|load_key\|seed\|schema`, then a tighter code pattern (`Keypair\|SigningKey\|VerifyingKey\|PublicKey\|ed25519\|Ed25519\|p256\|ecdsa\|from_seed\|generate()\|verify_signature\|verify_wrapped\|sign_wrapped\|::sign(\|\.sign(\|sign_with\|sign_exempt\|SigningBackend\|hybrid`) to remove noise. Hash sites were checked with `Sha256::\|sha256_hex\|blake3`.

### 2.1 chio-decoy (`crates/security/chio-decoy`)

Production:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/security/chio-decoy/src/watermark.rs:215-216` (`WatermarkIssuerDependencies.signer`) | key-load (injected signer) | `Arc<dyn SigningBackend>` | `chio.signed-watermark-envelope.v1` |
| `crates/security/chio-decoy/src/watermark.rs:259-275` (`WatermarkIssuer` issue path) | key-load | trusted key from `WatermarkKeyResolver::resolve(tenant, key_id)`, compared with `signer.public_key()`, plus window and status checks | same |
| `crates/security/chio-decoy/src/watermark.rs:336-341` | sign | `SigningBackend::sign_wrapped(ENVELOPE_SCHEMA, &CanonicalBytes)` | `chio.signed-watermark-envelope.v1` (const at `watermark.rs:24`) |
| `crates/security/chio-decoy/src/watermark.rs:598-618` (tripwire candidate check) | verify | `chio_core_types::crypto::verify_wrapped(&trusted.public_key, ENVELOPE_SCHEMA, ..)`, with the key from the tenant key resolver | same |
| `crates/security/chio-decoy/src/watermark.rs:25-27` | hash-for-id | `sha2::Sha256` with domains `chio.watermark-payload-digest.v1`, `chio.watermark-token-digest.v1`, `chio.watermark-observation-id.v1` | none |
| `crates/security/chio-decoy/src/registry.rs:49-66` (`RegistryKey::from_bytes([u8; 64])`) | key-load (symmetric) | 32-byte ChaCha20Poly1305 key and 32-byte HMAC index key, `Zeroizing` | `chio.decoy-private-envelope.v1` (`registry.rs:34`) |
| `crates/security/chio-decoy/src/registry.rs:1579-1600` | aead encrypt | `chacha20poly1305::ChaCha20Poly1305`, 12-byte nonce from `OsRng` | `chio.decoy-private-envelope.v1` |
| `crates/security/chio-decoy/src/registry.rs:1618-1624` | aead decrypt | `ChaCha20Poly1305` | same |
| `crates/security/chio-decoy/src/registry.rs:1823-1828` (`keyed_digest`) | hash-for-id (keyed) | `Hmac<Sha256>` over framed domains `chio-decoy-*-index-v1` (`registry.rs:35-43`) | none |
| `crates/security/chio-decoy/src/registry.rs:1778-1781` (`generate_public_marker_ref`) | random id | `OsRng.fill_bytes` (24 bytes) to `wmref_<hex>` | none |
| `crates/security/chio-decoy/src/materialize.rs:259-272, 1245, 1260, 1282-1305` | hash-for-id (keyed) | `Hmac<Sha256>` keyed by `OwnershipKey`, `Sha256` | none |

Test:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/security/chio-decoy/tests/watermark.rs:200` | key-gen | `Ed25519Backend::new(Keypair::from_seed(&seed))` | `chio.signed-watermark-envelope.v1` |
| `crates/security/chio-decoy/tests/watermark.rs:210-220` | sign | `impl SigningBackend for CountingSigner` (wraps `Ed25519Backend`) | same |
| `crates/security/chio-decoy/tests/watermark.rs:912` | sign | `Keypair::from_seed(&[99; 32]).sign_exempt(..)` | same |
| `crates/security/chio-decoy/tests/registry_key_rotation.rs:430` | key-gen | `Ed25519Backend::new(Keypair::from_seed(&[0x33; 32]))` | same |
| `crates/security/chio-decoy/tests/watermark_vectors.rs:102, 108, 200-205` | key-gen and sign | `Keypair::from_seed_hex(SIGNING_KEY_SEED_HEX)`, `sign_wrapped` | same (`watermark_vectors.rs:13`) |
| `crates/security/chio-decoy/tests/watermark_vectors.rs:213, 221` | verify | `verify_wrapped_bytes` | same |
| vectors read by the test: `crates/tooling/chio-conformance/vectors/security/watermark/v1.json`, `v1-rejections.json` (`watermark_vectors.rs:16, 18, 148`) | signed fixture | seed hex, public key hex, signature hex | same |

Count: 4 signature sites, 7 symmetric or hash sites, 7 test sites.

### 2.2 chio-lineage (`crates/observability/chio-lineage`)

Production:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/observability/chio-lineage/src/anchor.rs:323-350` (`pin_frontier_signed`) | verify | `verify_wrapped_bytes(trusted_signer, LINEAGE_FRONTIER_SIGNATURE_SCHEMA, ..)`; key is a caller `&PublicKey`; signature is `Signature::from_hex` | `chio.lineage.frontier-signature.v1` (`anchor.rs:18`) |
| `crates/observability/chio-lineage/src/anchor.rs:374-405` (`verify_frontier_signature`) | verify | same | same |
| `crates/observability/chio-lineage/src/anchor.rs:452-453` (`AnchoredFrontier::is_signed_by`) | verify (wrapper) | calls `verify_frontier_signature` | same |
| `crates/observability/chio-lineage/src/anchor.rs:285-301, 314-316` (`pin_frontier`, label check) | label only | free-form `algorithm` string stored as `UnsignedSignerStubbed`; label check is non-empty with no whitespace | `chio.lineage.frontier/v1` (body `schema_version`, `anchor.rs:294`) |
| `crates/observability/chio-lineage/src/anchor.rs:103-112, 126-131, 143-` | hash-for-id | the crate's own FIPS 180-4 SHA-256 (`struct Sha256`, `anchor.rs:143`), not the `sha2` crate; `frontier_digest` algo `"sha256"` | none |
| `crates/observability/chio-lineage/src/ingest_active_defense.rs:45-59, 135-144` | verify | `trusted_signers: BTreeSet<String>` (kernel key hex) membership plus `ChioReceipt::verify_integrity_embedded_key()` and `action.verify_hash()` | `chio.receipt.v1` |
| `crates/observability/chio-lineage/src/ingest_replay_corpus.rs:243-251` | verify | `ReceiptLineageStatement::verify_integrity_embedded_key()`; embedded key, no pinned key | `chio.receipt_lineage_statement.v1` (const in `crates/core/chio-core-types/src/receipt/lineage.rs:244`) |

Test:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/observability/chio-lineage/src/anchor.rs:518-650` (inline tests from `:457`) | key-gen, sign | `Keypair::from_seed(&[7; 32])`, `[8; 32]`, `sign_wrapped` at 601, 618, 635; labels `"ed25519"`, `"ml-dsa-65"` | `chio.lineage.frontier-signature.v1` |
| `crates/observability/chio-lineage/src/ingest_replay_corpus.rs:384-385, 434-435, 483-484` (inline tests from `:293`) | key-gen, sign | `Keypair::generate()`, `ReceiptLineageStatement::sign` | `chio.receipt_lineage_statement.v1` |
| `crates/observability/chio-lineage/tests/active_defense_receipts.rs:187, 247, 372` | key-gen, sign | `Keypair::from_seed(&[41; 32])`, `[42; 32]`; signed `ChioReceipt` | `chio.receipt.v1` |
| `crates/observability/chio-lineage/tests/anchor_pinning.rs:59, 73, 84-94` | key-gen, sign, verify | `Keypair::from_seed(&[7; 32])`, `sign_wrapped`; label `"hybrid-ed25519-mldsa65"` | `chio.lineage.frontier-signature.v1` |

Count: 6 production sites (3 frontier verify, 1 hash, 2 receipt verify) and 1 label site; 4 test files.

### 2.3 chio-swarm-authority (`crates/kernel/chio-swarm-authority`)

Production signers. Each one checks that `witness_issuer_public_key(issuer) == keypair.public_key()` and then calls `Keypair::sign_wrapped`:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/kernel/chio-swarm-authority/src/verifier.rs:236-262` (`sign_swarm_delegation_witness_hop`) | sign | `&Keypair`, `sign_wrapped` | `chio.swarm.delegation-witness-hop-signature.v1` (`verifier/witness.rs:20-21`) |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:265-286` (`sign_swarm_task_graph`) | sign | same | `chio.swarm.task-graph.v1` (`types.rs:4`) |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:288-311` (`sign_swarm_continuation_token`) | sign | same | `chio.swarm.continuation-token.v1` (`types.rs:5`) |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:313-366` (`mint_swarm_continuation_token`) | sign (mint) | issuer `did:chio:<keypair hex>` (`:340`), signs at `:364` | same |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:368-389` (`sign_swarm_join_receipt`) | sign | same | `chio.swarm.join-receipt.v1` (`types.rs:8`) |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:391-435` (`mint_swarm_join_receipt`) | sign (mint) | issuer from keypair (`:415`), signs at `:433` | same |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:547-570` (`sign_swarm_route_plan_receipt`) | sign | same | `chio.swarm.route-plan-receipt.v1` (`types.rs:9`) |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:572-593` (`sign_swarm_revocation_epoch`) | sign | same | `chio.swarm.revocation-epoch.v1` (`types.rs:11`) |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:595-618` (`sign_swarm_terminal_graph_receipt`) | sign | same | `chio.swarm.terminal-graph-receipt.v1` (`types.rs:12`) |
| `crates/kernel/chio-swarm-authority/src/finding_pool.rs:171-182` (`sign_finding_pool_allocation`) | sign | `SignedExportEnvelope::sign(allocation, &Keypair)`; requires `allocation.authority == keypair.public_key()` | `chio.finding.pool-allocation.v1` (`CHIO_FINDING_POOL_ALLOCATION_V1_SCHEMA`, `crates/core/chio-core-types/src/signed_artifact.rs:123`) |

Production verifiers. Each one parses the issuer DID to a key, requires the key to be in `trusted_witness_issuer_keys: &[PublicKey]`, and then calls `verify_wrapped`:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/kernel/chio-swarm-authority/src/verifier.rs:620-643` (`verify_task_graph_signature`; pin `:645`) | verify | `verify_wrapped` | `chio.swarm.task-graph.v1` |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:821-849` (`verify_route_plan_signature`; pin `:851`) | verify | `verify_wrapped` | `chio.swarm.route-plan-receipt.v1` |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:1132-1160` (`verify_join_receipt_signature`; pin `:1162`) | verify | `verify_wrapped` | `chio.swarm.join-receipt.v1` |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:1301-1346` (`verify_revocation_epoch_signature`; pin check `:1307-1310`) | verify | `verify_wrapped` | `chio.swarm.revocation-epoch.v1` |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:1595-1623` (`verify_terminal_graph_receipt_signature`; pin `:1625`) | verify | `verify_wrapped` | `chio.swarm.terminal-graph-receipt.v1` |
| `crates/kernel/chio-swarm-authority/src/verifier/continuation.rs:202-230` (pin `:232`) | verify | `verify_wrapped` | `chio.swarm.continuation-token.v1` |
| `crates/kernel/chio-swarm-authority/src/verifier/witness.rs:191-220` (`verify_witness_signature`; pin `:222`) | verify | `verify_wrapped` | `chio.swarm.delegation-witness-hop-signature.v1` |
| `crates/kernel/chio-swarm-authority/src/finding_pool.rs:186-270` (`verify_finding_pool_allocation`) | verify | `SignedExportEnvelope::verify_signature(pinned_authority)` (`:262`); refuses unless `pinned_authority.algorithm() == SigningAlgorithm::Ed25519` (`:206`); purchaser key must be Ed25519 and pass `!is_weak_ed25519()` (`:235-236`) | `chio.finding.pool-allocation.v1` |

Production key-load and hash:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/kernel/chio-swarm-authority/src/verifier/witness.rs:245-258` (`witness_issuer_public_key`) | key-load | `did:chio:` prefix plus exactly 64 lower-hex chars (32 bytes, Ed25519 length) into `PublicKey::from_hex` | all swarm ids |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:56, 68, 225` (`verify_swarm_authority_for_admission`, `verify_swarm_authority_bundle`, `require_trusted_witness_issuer_keys`) | key-load (entry) | `trusted_witness_issuer_keys: &[PublicKey]` from the caller | all swarm ids |
| `crates/kernel/chio-swarm-authority/src/evolution.rs:23-26` (`verify_swarm_authority_extension`) | key-load (entry) | `trusted_keys: &[PublicKey]` | swarm ids |
| `crates/kernel/chio-swarm-authority/src/finding_pool.rs:110-116, 144-146` | hash-for-id | `sha256_hex` of a canonical projection | `chio.swarm.budget-pool-digest-projection.v1` (`finding_pool.rs:22-23`) |
| `crates/kernel/chio-swarm-authority/src/finding_pool.rs:151-167` | hash-for-id | `sha256_hex` (envelope digest, allocation id) | `chio.finding.pool-allocation.v1` |
| `crates/kernel/chio-swarm-authority/src/verifier.rs:1185-1201, 1348` | hash-for-id | `sha256_hex` (join parent-set hash, revocation list root) | none |

Example (built with the crate):

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/kernel/chio-swarm-authority/examples/agent_os.rs:557-566` | key-gen | `Keypair::from_seed(&[31u8; 32])`; trusted keys and `did:chio:` from it | swarm ids |
| `crates/kernel/chio-swarm-authority/examples/agent_os.rs:196, 269, 282, 377, 410, 440, 470, 524, 527, 533, 552` | sign | `sign_swarm_*` | swarm ids |

Test:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/kernel/chio-swarm-authority/tests/swarm_authority_stage0.rs:1845-1846` | key-gen | `Keypair::from_seed(&[31u8; 32])` | swarm ids |
| `crates/kernel/chio-swarm-authority/tests/swarm_authority_stage0.rs:1707-1836` | sign helpers | `sign_swarm_*` (continuation, task graph, join, route plan, terminal, revocation epoch, witness chain) | swarm ids |
| `crates/kernel/chio-swarm-authority/tests/swarm_authority_stage0/evolution.rs:271` | key-gen | `Keypair::generate()` | none |
| `crates/kernel/chio-swarm-authority/tests/swarm_authority_stage0/live_admission.rs:76` | sign | `sign_swarm_continuation_token` | `chio.swarm.continuation-token.v1` |
| `crates/kernel/chio-swarm-authority/src/finding_pool.rs:430-699` (inline tests from `:415`) | key-gen, sign | `Keypair::from_seed` with seeds 71, 72, 81 to 84; weak key `PublicKey::from_hex("0100..00")` at `:675` | `chio.finding.pool-allocation.v1` |

Count: 10 signers, 8 verifiers, 3 key-load entries, 3 hash groups (24 production sites); 1 example; 5 test groups.

### 2.4 reference-swarm (`examples/reference-swarm`)

Production (example binary):

| site | kind | API / type | schema id |
|---|---|---|---|
| `examples/reference-swarm/src/authority.rs:117-118` | key-gen | `Keypair::generate()` per run; issuer `did:chio:<hex>` | swarm ids |
| `examples/reference-swarm/src/authority.rs:186` | sign | `sign_swarm_task_graph` | `chio.swarm.task-graph.v1` |
| `examples/reference-swarm/src/authority.rs:215` | sign | `sign_swarm_delegation_witness_hop` | `chio.swarm.delegation-witness-hop-signature.v1` |
| `examples/reference-swarm/src/authority.rs:244` | sign | `sign_swarm_route_plan_receipt` | `chio.swarm.route-plan-receipt.v1` |
| `examples/reference-swarm/src/authority.rs:269, 510` | sign | `sign_swarm_continuation_token` | `chio.swarm.continuation-token.v1` |
| `examples/reference-swarm/src/authority.rs:320` | sign | `sign_swarm_join_receipt` | `chio.swarm.join-receipt.v1` |
| `examples/reference-swarm/src/authority.rs:333, 507` | sign | `sign_swarm_revocation_epoch` | `chio.swarm.revocation-epoch.v1` |
| `examples/reference-swarm/src/authority.rs:359, 378-447, 523` (`sign_terminal_receipt`) | sign | `sign_swarm_terminal_graph_receipt` | `chio.swarm.terminal-graph-receipt.v1` |
| `examples/reference-swarm/src/authority.rs:452-460` | verify | `trusted_keys()` is the run's own public key; `verify_swarm_authority_bundle` (called from `src/main.rs:123, 158`, `src/scenarios.rs:440`) | swarm ids |
| `examples/reference-swarm/src/scenarios/budget_receipts.rs:14-31` | verify | `ChioReceipt::verify_integrity_embedded_key()` (embedded key) | `chio.receipt.v1` |
| `examples/reference-swarm/process_matrix_evidence.py:88, 585-591` | key-load | reads `authority.db.kernel.pub`; passes `--trusted-launch-policy-signer server=<key>` | none |
| `examples/reference-swarm/process-prepare.py:144`, `process_qualification.py:108`, `qualify-process-filesystem.py:187` | key-load | `cagePolicyPublicKey` passed as `launch_policy_signer` | none |
| `examples/reference-swarm/process_native_observation.py:58-63`, `qualify-process-network.py:207` | key-load | `trusted_signer_public_key` read from the policy body | none |
| `examples/reference-swarm/run-edge.sh:60` | key-load | `--control-authority-public-key "$(chio_control_authority_public_key ..)"` | none |
| `examples/reference-swarm/Cargo.toml` (reqwest `rustls`), `src/edge.rs:106, 290`, `src/trust.rs:23` | TLS | reqwest blocking builders | none (owned by a7e) |

Test:

| site | kind | API / type | schema id |
|---|---|---|---|
| `examples/reference-swarm/src/scenarios/budget_receipts/tests.rs:7, 19` | key-gen, sign | `Keypair::from_seed(&[19; 32])`, `ChioReceipt::sign` | `chio.receipt.v1` |

Unsigned report ids in the scripts (no signer found): `chio.reference-swarm.*-qualification.v1`, `chio.reference-swarm.run-report.v1` (`src/main.rs:191`), `chio.process.*` (scripts and `PROCESS.md`).

Count: 1 key-gen, 7 signer kinds (11 call sites), 2 verifiers, 4 script key-load groups, plus TLS owned by a7e; 1 test.

### 2.5 chio-replay-gate (`tests/replay`)

The whole package is replay test infrastructure, but it builds a binary (`[[bin]] chio-replay-gate`, `src/main.rs`).

| site | kind | API / type | schema id |
|---|---|---|---|
| `tests/replay/Cargo.toml:22` | dependency | `ed25519-dalek = { workspace = true }` | none |
| `tests/replay/src/driver.rs:29` | import | `ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey}` | none |
| `tests/replay/src/driver.rs:41, 127-171` (`ScenarioDriver::new`) | key-load | reads `<CARGO_MANIFEST_DIR>/test-key.seed` (32 bytes) and calls `SigningKey::from_bytes(&seed)` (`:154`) | none |
| `tests/replay/src/driver.rs:200-201` (`sign`) | sign | `ed25519_dalek::Signer::sign` over raw bytes; no wrapper; no caller outside the file's tests (a2) | none |
| `tests/replay/src/driver.rs:207-215` (`signing_key`, `verifying_key`) | key accessor | `&SigningKey`, `VerifyingKey` | none |
| `tests/replay/src/gate.rs:638` | key-load (hex out) | `hex::encode(driver.verifying_key().to_bytes())` goes into the checkpoint golden `"issuer"` | none |
| `tests/replay/src/gate.rs:663-668, 751-759` | hash-for-id | `sha2::Sha256` root over receipt and checkpoint bytes; `aggregate_root` | none |
| `tests/replay/tests/corpus_smoke.rs:222`, `tests/replay/tests/golden_byte_equivalence.rs:172`, `tests/replay/tests/rebless_corpus.rs:132` | key-load (hex out) | `verifying_key().to_bytes()` hex | none |
| `tests/replay/src/driver.rs:256-257, 315-323` | test | `EXPECTED_VERIFYING_KEY_HEX = "801e0fd6..9c36"` | none |
| `tests/replay/src/driver.rs:253, 326-343` | test verify | `ed25519_dalek::Verifier` | none |
| `tests/replay/test-key.seed`, `test-key.seed.sha256`, `test-key.seed.README` | key material | 32-byte Ed25519 seed; the README says it is derived from `SHA-256("chio-replay-gate-non-production-test-seed-v1")` (`driver.rs:247`) | none |
| `tests/replay/keys/chio-tee-corpus.pub` | key material | Ed25519 SPKI PEM; its 32 raw bytes equal `EXPECTED_VERIFYING_KEY_HEX`; no code in `tests/replay` reads it (only `README.md:50` mentions `keys/`) | none |
| `tests/replay/goldens/` (150 files; 50 contain `"issuer"`) | signed-adjacent golden | Ed25519 public key hex embedded as issuer | none |

Count: 1 key-load, 1 sign, 4 key hex outputs, 1 hash group, 3 key-material files or sets, plus a2's test rewrites.

### 2.6 chio-flow (`crates/security/chio-flow`)

Production:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/security/chio-flow/src/declassification.rs:305-312` (`verify_declassification`) | verify | `SignedDeclassificationGrant::verify_integrity_embedded_key()`, after `verify_common_declassification` checks the embedded key against `trusted_authorities` | `chio.declassification-grant.v1` (const `crates/core/chio-core-types/src/declassification.rs:10`) |
| `crates/security/chio-flow/src/declassification.rs:324-341` (`verify_recovery_declassification`) | verify | `SignedRecoveryGrant::verify_integrity_embedded_key()` through the same common path | `chio.recovery.grant.v1` (`crates/core/chio-core-types/src/recovery/authority.rs:11`) |
| `crates/security/chio-flow/src/declassification.rs:33, 343-396` (`verify_common_declassification`) | key-load (pin) | `trusted_authorities: BTreeMap<RecordId, PublicKey>`; requires `trusted_key == authority_key` (`:387-393`) | both above |
| `crates/security/chio-flow/src/engine.rs:49` | key-load (config) | `trusted_declassification_authorities: BTreeMap<RecordId, PublicKey>` | `chio.declassification-grant.v1` |
| `crates/security/chio-flow/src/recovery_authority.rs:49-53, 403-443` (`verify_recovery_coverage` path) | verify | `RecoveryAuthorityAssignment.key: PublicKey` must equal `attestation.authority_key()`, then `SignedAuthorityCoverageAttestationV1::verify_integrity_embedded_key()` (`:438-443`) | `chio.recovery.signed-authority-coverage.v1` (`recovery/authority.rs:13-14`) |
| `crates/security/chio-flow/src/declassification.rs` (`canonical_request_hash`, `information_label_hash`; `sha256` import at `:5`) | hash-for-id | `chio_core_types::sha256` | none |

Test:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/security/chio-flow/src/declassification.rs:525-860` (inline tests from `:435`) | key-gen, sign | `Keypair::from_seed(&[7; 32])`, `[8; 32]`; `SignedDeclassificationGrant::sign` (`:576`); `sign_wrapped` (`:798`) | `chio.declassification-grant.v1` |
| `crates/security/chio-flow/src/engine.rs:664-711, 1067` (inline tests from `:490`) | key-gen, sign | `Keypair::from_seed(&[9; 32])`, `[10; 32]`; `SignedDeclassificationGrant::sign` | same |
| `crates/security/chio-flow/tests/recovery_authority.rs:120-124, 250, 296, 442-446, 528-555, 622-636, 764-852, 985` | key-gen, sign | `Keypair::from_seed`; `Signed::sign`; `SignedRecoveryGrant::sign` | `chio.recovery.signed-authority-coverage.v1`, `chio.recovery.grant.v1` |
| `crates/security/chio-flow/tests/retained_recovery_authority.rs:82, 106, 215, 240, 307` | key-gen, sign | `Keypair::from_seed`; `SignedAuthorityCoverageAttestationV1::sign`; `SignedRecoveryGrant::sign` | same |

Count: 3 verifiers, 2 pin or config key-loads, 1 hash; 4 test groups.

### 2.7 chio-semantic-contracts (`crates/security/chio-semantic-contracts`)

Production:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/security/chio-semantic-contracts/src/registry.rs:284-305` (`compile_semantic_registry`) | verify | `operator_root: &PublicKey` must equal `deployment.authority_key()`, then `verify_integrity_embedded_key()` | `chio.recovery.signed-semantic-deployment.v1` |
| `crates/security/chio-semantic-contracts/src/registry.rs:319-328` | verify | `publisher_roots: &[PublicKey]` must contain `package.authority_key()`, and it must differ from operator root, then `verify_integrity_embedded_key()` | `chio.recovery.signed-semantic-package.v1` |
| `crates/security/chio-semantic-contracts/src/verification.rs:245-249` | verify | `semantic_key_digest(audience.authority_key()) == route.resolver_key`, then `verify_integrity_embedded_key()` | `chio.recovery.signed-semantic-audience.v1` |
| `crates/security/chio-semantic-contracts/src/verification.rs:296-302` | verify | annotator key digest matched in `annotators`, then `verify_integrity_embedded_key()` | `chio.recovery.signed-semantic-annotation.v1` |
| `crates/security/chio-semantic-contracts/src/verification.rs:403-405` | verify | `== route.endorsement_key` digest, then `verify_integrity_embedded_key()` | `chio.recovery.signed-scoped-endorsement.v1` |
| `crates/security/chio-semantic-contracts/src/verification.rs:443-446` | verify | `== route.transformation_key` digest, then `verify_integrity_embedded_key()` | `chio.recovery.signed-semantic-transformation.v1` |
| `crates/security/chio-semantic-contracts/src/verification.rs:473-476` | verify | `== route.prerequisite_key` digest, then `verify_integrity_embedded_key()` | `chio.recovery.signed-semantic-prerequisite.v1` |
| `crates/security/chio-semantic-contracts/src/verification.rs:10` (`semantic_key_digest` and others, imported from core) | hash-for-id | digest of a public key under domain `chio.semantic.role-key.v1` (`crates/core/chio-core-types/src/recovery/domains.rs:53`) | none |

Schema ids defined here (unsigned): `chio.semantic.effect-contract.v1` (`src/effect.rs:12`), `chio.recovery.dependency-graph.v1` (`src/graph.rs:14`).

Test:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/security/chio-semantic-contracts/tests/semantic_contracts/fixture.rs:103-109` | key-gen | `Keypair::from_seed` with seeds 210 to 216 (publisher, operator, resolver, endorser, annotator, transformer, prerequisite) | semantic ids above |
| `crates/security/chio-semantic-contracts/tests/semantic_contracts/fixture.rs:143, 189, 269, 294, 405, 419, 423, 434, 456` | sign | `Signed*V1::sign` | semantic ids above |
| `crates/security/chio-semantic-contracts/tests/semantic_contracts.rs:40` (`resign_action`) and its callers | sign | re-sign helper | same |

Count: 7 verifiers, 1 hash-for-id; 3 test groups.

### 2.8 chio-recovery (`crates/security/chio-recovery`)

Production:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/security/chio-recovery/src/report.rs:22-23, 233-254` (`verify_explanation_report`) | verify | `ExplanationExpectedTrust.key: &PublicKey` must equal `report.authority_key()`, then `verify_integrity_embedded_key()` | `chio.recovery.signed-explanation-report.v1` (`crates/core/chio-core-types/src/recovery/explanation.rs:8-9`) |
| `crates/security/chio-recovery/src/report.rs:266-288` (`verify_explanation_view`) | verify | `key: &PublicKey` must equal `view.authority_key()`, then `verify_integrity_embedded_key()` | `chio.recovery.signed-explanation-view.v1` (`explanation.rs:11`) |

Test:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/security/chio-recovery/tests/explanations/common.rs:27, 138, 206` | key-gen | `Keypair::from_seed(&[29; 32])` | both above |
| `crates/security/chio-recovery/tests/explanations/verification.rs:27, 126, 255` | key-gen | foreign `Keypair::from_seed(&[28; 32])` | same |
| `crates/security/chio-recovery/tests/explanations/privacy.rs:16, 71` | sign | `SignedRecoveryExplanationViewV1::sign` | `chio.recovery.signed-explanation-view.v1` |

Count: 2 verifiers; 3 test groups.

### 2.9 chio-eval-receipt (`crates/sdk/chio-eval-receipt`)

Production:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/sdk/chio-eval-receipt/src/verify.rs:262-276` (`verify_chio_receipt_payload`) | verify | `UntrustedJsonText::decode_signed` then `ChioReceipt::verify_integrity_embedded_key()`; embedded key, no pinned key | `chio.receipt.v1` |
| `crates/sdk/chio-eval-receipt/src/verify.rs:245-260, 278-285` | verify bypass (fixture mode) | `VerificationMode::Fixture` accepts receipts whose SHA-256 is in `LOCAL_TEST_RECEIPT_FIXTURE_HASHES` | `chio.receipt.v1` |
| `crates/sdk/chio-eval-receipt/src/verify.rs:15, 310-345` (`verify_signatures`) | verify (not crypto) | outer bundle "signature" kind `test-sha256` is `sha256_hex` of the RFC 8785 payload, accepted only in Fixture mode; every other kind returns `UnsupportedSignatureKind` | `chio.eval-report.bundle.v1` (`src/lib.rs:34`) |
| `crates/sdk/chio-eval-receipt/src/verify.rs:556-561` (`test_signature_for_bundle_json`) | sign (not crypto) | `sha256_hex` of the canonical payload | `chio.eval-report.bundle.v1` |
| `crates/sdk/chio-eval-receipt/src/bin/cli.rs:98-129, 196-198` (`verify_memo_path`, `memo_signature`) | verify (not crypto) | `chio-memo-signature.v1` sig file; "signature" is `sha256_hex("memo_sha256:..:signer_identity:..")`; scheme `synthetic-test-sample` (`cli.rs:16`) | `chio-memo-signature.v1` (format tag) |
| `crates/sdk/chio-eval-receipt/src/export.rs:3-5, 227, 250-252` | hash-for-id | export leaves `signatures` empty; `Sha256::digest` | `chio.eval-report.bundle.v1` |

Other ids in `src/lib.rs`: `chio.mediated_spend.v1` (`:44`), `chio.execution_nonce.v1` (`:55`).

Test:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/sdk/chio-eval-receipt/src/verify.rs:890, 915-918, 1082, 1110-1113` (inline tests from `:614`) | key-gen, sign | `Keypair::from_seed(&[42; 32])`, `[43; 32]`; `ChioReceipt::sign` | `chio.receipt.v1` |
| `crates/sdk/chio-eval-receipt/tests/fixtures/*.receipt.json` (3 files) | signed fixture | signed `ChioReceipt` JSON | `chio.receipt.v1` |
| `crates/sdk/chio-eval-receipt/py/` (`Cargo.toml`, `pyproject.toml`, `tests/test_smoke.py`) | binding | Python binding sub-crate; not searched for keys beyond listing | none |

Count: 1 real verifier and 1 fixture bypass; 3 SHA-256 "signature" sites that are not crypto signatures; 1 hash; 2 test groups.

### 2.10 chio-release-evidence (`crates/tooling/chio-release-evidence`)

Production (binary `src/main.rs`):

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/tooling/chio-release-evidence/src/main.rs:60, 92-99` | key-load (path) | `--signing-seed` path; refused if it is inside the artifact root | `chio.release-qualification-manifest.v1` (`main.rs:21`) |
| `crates/tooling/chio-release-evidence/src/main.rs:138-141` | key-load | `Keypair::from_seed_hex(fs::read_to_string(seed))` | same |
| `crates/tooling/chio-release-evidence/src/main.rs:170-171` | sign | `SignedExportEnvelope::sign(manifest, &signer)` | same |
| `crates/tooling/chio-release-evidence/src/main.rs:277-291` (`validate_signed_manifest`) | verify | `signed.verify_signature(&signed.signer_key)`, using the key embedded in the same envelope, with no pin; requires `SigningAlgorithm::Ed25519` and `!is_weak_ed25519()` | same |
| `crates/tooling/chio-release-evidence/src/main.rs:19, 25, 131` (`hash_file`, `Cargo.lock` sha) | hash-for-id | `sha2::Sha256` over artifacts | same |

Test (inline from `:598`):

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/tooling/chio-release-evidence/src/main.rs:637, 738-747` | key-gen | seed file `"11".repeat(32)`; invalid seed `b"secret"` | same |
| `crates/tooling/chio-release-evidence/src/main.rs:760-762` | verify | `verify_signature(&signed.signer_key)` | same |

Outside the crate (cited by `role-table-ruled.md:184`): `scripts/qualify-release.sh:31, 290, 330`.

Count: 2 key-loads, 1 signer, 1 verifier, 1 hash; 2 test sites.

### 2.11 chio-cage-plan (`crates/security/chio-cage-plan`)

No crypto sites (patterns: those listed at the top, plus `sha2\|sha256\|digest\|hash`). The only pattern hit is `src/model.rs:396` (`String::is_empty`). `src/enforcement.rs:90-107, 135-140` carries digest strings (`manifest_digest`, `plan_digest`, `seccomp_filter_digest`, and others) that it validates but does not compute. Schema ids (unsigned): `chio.cage.init-plan.v1` (`model.rs:6`), `chio.cage.launch-envelope.v1`, `chio.cage.status-record.v1` (`launch_protocol.rs:3-4`), `chio.cage.enforcement-prepared.v1`, `chio.cage.exec-transition-observed.v1`, `chio.cage.enforcement-record.v1` (`enforcement.rs:4-6`).

### 2.12 chio-egress-contract (`crates/protocol/chio-egress-contract`)

No signing sites (patterns: those listed at the top). TLS-only crypto, all owned by a7e and a7f:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/protocol/chio-egress-contract/src/ureq_helper.rs:213` | TLS provider | `ureq::rustls::crypto::ring::default_provider()` (a7f) | none |
| `crates/protocol/chio-egress-contract/Cargo.toml:21, 24, 35, 42, 44` | TLS deps | `reqwest` rustls, `webpki-roots` 0.26 (optional), feature `ureq-egress`, dev `rcgen = "0.13"` (a7e, a7f) | none |
| `crates/protocol/chio-egress-contract/src/ureq_tls_tests.rs:29, 34, 41, 62` (test) | key-gen (X.509) | `rcgen::KeyPair::generate()`; `ring::default_provider()` | none |

Schema id (unsigned): `chio.egress.private-network-allowance.v1` (`src/allowance.rs:20`).

### 2.13 chio-finding-market-port (`crates/platform/chio-finding-market-port`)

No signing or verifying sites (patterns: those listed at the top). Key-typed fields only:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/platform/chio-finding-market-port/src/backend.rs:12, 33-34` | key field | `HostedDomainMutation.artifact_signer_key: Option<PublicKey>` | `chio.finding.hosted-authenticated-delivery.v1` (`backend.rs:19-20`) |
| `crates/platform/chio-finding-market-port/src/lib.rs:124` | key field | `HostedPrincipal.capability_public_key_hex: Option<String>` | none |
| `crates/platform/chio-finding-market-port/src/lib.rs:163-169` | key-load (port) | `HostedAuthPort::principal_by_capability_key(tenant, public_key_hex, now)` | none |

Schema id grammar list at `src/grammar.rs:238-259` (21 `chio.finding.*`, `chio.commerce.settlement-packet.v1`, `chio.registry.market-penalty.v1`). This crate holds the names only; signing is elsewhere.


### 2.14 chio-guard-registry (`crates/guards/chio-guard-registry`)

The crate does no signature math of its own. Sigstore verification goes through the injected `chio_attest_verify::AttestVerifier` trait object. The Ed25519 module-signature check is a closure that the caller passes to `verify_dual_mode`.

Production:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/guards/chio-guard-registry/src/lib.rs:25-27` | re-export | `chio_attest_verify::{AttestError, AttestVerifier, ExpectedIdentity, SigstoreVerifier, VerifiedAttestation}` | |
| `crates/guards/chio-guard-registry/src/verify.rs:22-41` | verify mode enum | `GuardVerificationKind::{Ed25519Only, SigstoreOnly, DualVerified}`; wire labels `"ed25519-only"`, `"sigstore-only"`, `"dual-verified"` | event name `chio.guard.verify` (:15, unsigned) |
| `crates/guards/chio-guard-registry/src/verify.rs:244-251` | verify policy | `admits_guard_load`: `Ed25519Only` is admitted with no Rekor requirement | |
| `crates/guards/chio-guard-registry/src/verify.rs:273-284` | verify | `GuardSigstoreVerifier::verify_bundle` -> `AttestVerifier::verify_bundle` plus `require_rekor_inclusion_verified` | Sigstore bundle `application/vnd.dev.sigstore.bundle.v0.3+json` |
| `crates/guards/chio-guard-registry/src/verify.rs:287-295` | verify | `verify_bundle_report_only` -> `AttestVerifier::verify_bundle` | same |
| `crates/guards/chio-guard-registry/src/verify.rs:299-326` | verify | `verify_cached_layout`, `verify_cached_layout_report_only`, `verify_cached_layout_report` (reads `module.wasm` and `sigstore-bundle.json` from the cache) | same |
| `crates/guards/chio-guard-registry/src/verify.rs:332-341` | verify | `verify_bytes(artifact, signature, certificate_pem)` -> `AttestVerifier::verify_bytes` (detached signature plus Fulcio PEM) | |
| `crates/guards/chio-guard-registry/src/verify.rs:348-385` | verify | `verify_dual_mode(verify_ed25519, verify_sigstore)`: reconciles the caller's Ed25519 `GuardVerifiedSignature` (digest and identity) with the Sigstore attestation | |
| `crates/guards/chio-guard-registry/src/verify.rs:222-229` | verify report | `GuardVerificationReport::ed25519_only` | |
| `crates/guards/chio-guard-registry/src/pull.rs:124-141` | verify | `verify_sigstore_bundle_before_cache` -> `GuardSigstoreVerifier::new(..).verify_bundle` (:141) | |
| `crates/guards/chio-guard-registry/src/offline.rs:154, 197-228` | verify (injected) | `verify_cached` closure on the offline / network load path; failures are mapped to `signature-verification-failed` | |
| `crates/guards/chio-guard-registry/src/oci.rs:32-33, 495-520, 526-630` | signature-material fetch | `pull_sigstore_bundle_referrer` over the OCI 1.1 referrers API, `artifactType` = `SIGSTORE_BUNDLE_MEDIA_TYPE` | |
| `crates/guards/chio-guard-registry/src/publish.rs:91-121` | key field (wire) | `GuardArtifactConfig.signer_public_key: String`, doc "Ed25519 signer public key encoded as `ed25519:<base64>`". Stored, never parsed in this crate | `chio.guard.config.v1` (:115, OCI config blob, unsigned) |
| `crates/guards/chio-guard-registry/src/publish.rs:25-26, 136-137, 175-176` | identity annotation | `org.chio.guard.signer_subject` (Sigstore signer subject) | |
| `crates/guards/chio-guard-registry/Cargo.toml:21-26, 28-31` | feature | `pq = ["chio-attest-verify/pq"]`; test `cosign_under_crypto_floor` needs `pq` | |
| `crates/guards/chio-guard-registry/src/cache.rs:261, 390`; `src/download.rs:48`; `src/oci.rs:625` | hash-for-id | `sha2::Sha256` OCI content digests `sha256:<hex>` | |

Tests:

| site | kind | API / type |
|---|---|---|
| `crates/guards/chio-guard-registry/src/pull.rs:187-241` | verify (unit, mock) | mock `AttestVerifier` that counts `verify_bundle` calls |
| `crates/guards/chio-guard-registry/tests/cosign_verify_paths.rs:118-123` | verify | `SigstoreVerifier::with_embedded_root()` (real verifier, malformed bundle) |
| `crates/guards/chio-guard-registry/tests/cosign_verify_paths.rs:13-230` | verify (mock) | mock verifiers for subject, issuer, Rekor and trust-root failures; `verify_bytes` mapping |
| `crates/guards/chio-guard-registry/tests/cosign_under_crypto_floor.rs:47-191` | verify (mock) | `CryptoFloorScenario::{AllowClassical, AllowHybrid, PqRequired}` over `GuardSigstoreVerifier::verify_bundle` |
| `crates/guards/chio-guard-registry/tests/offline_and_dual_mode.rs:202-222, 434-504` | verify (mock) | `GuardVerificationReport::ed25519_only`, `verify_dual_mode`, identity `"ed25519-key"` |
| `crates/guards/chio-guard-registry/tests/zot_integration.rs:83-122, 251, 256, 308-340` | verify (mock) | `GuardSigstoreVerifier` against a zot registry; config key `"ed25519:AAAA...="` |
| `crates/guards/chio-guard-registry/tests/publish_layer_order.rs:26`; `tests/download_boundaries.rs:98` | key field fixture | `"ed25519:..."` strings in `GuardArtifactConfig::new` |

Crypto sites counted: 15 production rows (plus 1 hash row) and 7 test rows.

### 2.15 chio-bundle-verify (`crates/tooling/chio-bundle-verify`)

Production:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/tooling/chio-bundle-verify/src/package.rs:9, 203-207, 280-286` | sign | `write_package(.., signing_key: &Keypair)` -> `sign_envelope` | `chio.evidence_export_commitment.v1` |
| `crates/tooling/chio-bundle-verify/src/package.rs:299-317` | sign | `sign_envelope` -> `SignedExportEnvelope::sign(ExportCommitment{..}, signing_key: &Keypair)` | `chio.evidence_export_commitment.v1` (`EVIDENCE_EXPORT_COMMITMENT_SCHEMA`) |
| `crates/tooling/chio-bundle-verify/src/package.rs:105-127` | hash-for-id | `payload_sha256`, `manifest_sha256` = `sha256_hex(canonical_json_bytes(..))` | manifest `chio.evidence_export_manifest.v1` (unsigned tag) |
| `crates/tooling/chio-bundle-verify/src/trust.rs:12-36` | key-load | `read_trust_file` -> `VerifierTrust::load` (`kernel_keys`, `checkpoint_keys`, `checkpoint_trust_anchor`) | `chio.verifier-trust.v1` |
| `crates/tooling/chio-bundle-verify/src/verify.rs:86-94` | signer pin | `require_kernel_signer` -> `VerifierTrust::is_kernel_key(&PublicKey)` | |
| `crates/tooling/chio-bundle-verify/src/verify.rs:369-393` | verify | `verify_envelope`: `EvidencePackageEnvelope::verify_signature(&envelope.signer_key)` after the trust-set check; schema compare | `chio.evidence_export_commitment.v1` |
| `crates/tooling/chio-bundle-verify/src/verify.rs:395-414` | signer pin | `verify_bundle_signers`: `is_kernel_key` for receipts and child receipts, `is_checkpoint_key` for checkpoints | |
| `crates/tooling/chio-bundle-verify/src/verify.rs:417-426` | key set | `trusted_checkpoint_keys` = `kernel_keys` union `checkpoint_keys` | |
| `crates/tooling/chio-bundle-verify/src/verify.rs:429-445` | verify | `verify_transparency` -> `chio_kernel_core::evidence_verify::{verify_checkpoint_transparency_records, validate_checkpoint_transparency}` with the trusted key set | |
| `crates/tooling/chio-bundle-verify/src/verify.rs:502-547` (call 515-520) | verify | `ChioReceipt::verify_signature_with_floor(&kernel_key, ReceiptCryptoFloor::AllowHybrid)` (embedded key) | `chio.receipt.v1` |
| `crates/tooling/chio-bundle-verify/src/verify.rs:592-625` (call 605-610) | verify | `ChildRequestReceipt::verify_signature_with_floor(.., AllowHybrid)` | `chio.child-request-receipt.v1` |
| `crates/tooling/chio-bundle-verify/src/verify.rs:629-684` (call 646-649) | verify | `is_supported_checkpoint_schema`, then `chio_kernel_core::evidence_verify::verify_checkpoint_signature(checkpoint, [body.kernel_key])` (embedded key) | `chio.checkpoint_statement.v1` |
| `crates/tooling/chio-bundle-verify/src/verify.rs:733-737, 767-770` | signer binding, hash | receipt `kernel_key` == checkpoint `kernel_key`; `ReceiptInclusionProof::verify(canonical, merkle_root)` | |
| `crates/tooling/chio-bundle-verify/src/verify.rs:796-830` (call 817-823) | verify | `receipt_semantic_summary`: `verify_signature_with_floor(.., AllowHybrid)` with `chio_receipt_id` and `verify_hash` | `chio.receipt.v1` |
| `crates/tooling/chio-bundle-verify/src/federation.rs:11-42` (call 25-30) | verify | `chio_core_types::crypto::verify_wrapped(&policy.body.signer_public_key, FEDERATION_POLICY_SCHEMA, ..)`; the signer key is taken from the document, with no pin | `chio.federation-policy.v1` |
| `crates/tooling/chio-bundle-verify/src/report.rs:5, 101, 230` | key field (report) | `VerificationReport.envelope_signer: PublicKey` | `chio.bundle-verify-report.v1` (:18, unsigned) |
| `crates/tooling/chio-bundle-verify/src/bin/chio-verify.rs:68-75` | key-load + verify | `read_trust_file` then `verify_bundle(dir, &trust, None)` | |
| `crates/tooling/chio-bundle-verify/Cargo.toml:31-33` | feature | `pq = ["chio-core-types/pq"]` ("Hybrid post-quantum receipt signatures") | |

Tests:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/tooling/chio-bundle-verify/tests/support/mod.rs:34-35` | key-gen | `Keypair::from_seed(&[72; 32])` (`package_keypair`) | |
| `crates/tooling/chio-bundle-verify/tests/support/mod.rs:61-65` | key-gen, sign | `Keypair::generate()`, `ChioReceipt::sign` | `chio.receipt.v1` |
| `crates/tooling/chio-bundle-verify/tests/support/mod.rs:95-142` | sign | `build_checkpoint_with_previous_at(.., keypair: &Keypair)` (chio-kernel-core) | `chio.checkpoint_statement.v1` |
| `crates/tooling/chio-bundle-verify/tests/hybrid.rs:9-68` | key-gen, sign | `Ed25519Backend`, `HybridBackend`, `MlDsa65Backend::from_seed`, `ChioReceipt::sign_with_backend`, `ChildRequestReceipt::sign_with_backend` | |
| `crates/tooling/chio-bundle-verify/tests/federation.rs:57-75, 97-100` | key-gen, sign | `Keypair::generate`, `sign_wrapped(FEDERATION_POLICY_SCHEMA, ..)`, `sign_exempt(ExemptFormat::JwsSigningInput, ..)` | `chio.federation-policy.v1` |
| `crates/tooling/chio-bundle-verify/tests/package.rs:52-53, 90, 113, 165-174, 219-238, 399, 412, 437-445, 746, 758` | key-gen, sign | `sign_envelope`, `SignedExportEnvelope::sign`, `sign_exempt(JwsSigningInput, ..)`, `ChioReceipt::sign`, `Keypair::generate` | `chio.evidence_export_commitment.v1`; test-only `chio.other_commitment.v1` (:218) |
| `crates/tooling/chio-bundle-verify/tests/report.rs:138` | sign | `ChioReceipt::sign` | `chio.receipt.v1` |
| `crates/tooling/chio-bundle-verify/tests/cli.rs:99`; `tests/exit_classes.rs:115` | key-gen | `Keypair::generate().public_key()` as an untrusted key | |

Crypto sites counted: 17 production rows (plus 1 hash row) and 8 test rows.

### 2.16 chio-finding-market-store-postgres (`crates/platform/chio-finding-market-store-postgres`)

Every verify site below pins the signer to a caller-supplied `expected_signer: &PublicKey`, refuses `is_weak_ed25519()`, and calls `SignedExportEnvelope::verify_signature` (or, through `chio_finding`, its typed verifiers). The crate signs nothing in production.

Production:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/platform/chio-finding-market-store-postgres/src/auth.rs:27, 81` | id | `SignedExportPayload::SCHEMA_ID` | `chio.finding.hosted-principal-lifecycle.v1` |
| `crates/platform/chio-finding-market-store-postgres/src/auth.rs:668-682` (caller `apply_principal_lifecycle` 91-98) | verify | `validate_principal_lifecycle_event`: `signer_key == expected`, `!is_weak_ed25519`, `verify_signature(expected_signer)` | `chio.finding.hosted-principal-lifecycle.v1` |
| `crates/platform/chio-finding-market-store-postgres/src/auth.rs:684-690` | key-load | `PublicKey::from_hex(capability_public_key_hex)`, `is_weak_ed25519`, canonical hex check | |
| `crates/platform/chio-finding-market-store-postgres/src/auth.rs:155-165` | key-load | `get_principal_by_capability_key`: `PublicKey::from_hex`, `is_weak_ed25519`, `to_hex` | |
| `crates/platform/chio-finding-market-store-postgres/src/auth.rs:951-957` | key-load | `principal_from_row`: `PublicKey::from_hex` of the stored `capability_public_key_hex` | |
| `crates/platform/chio-finding-market-store-postgres/src/checkpoints.rs:13, 34` | id | `SCHEMA_ID` | `chio.finding.hosted.aggregate-checkpoint.v1` |
| `crates/platform/chio-finding-market-store-postgres/src/checkpoints.rs:208-222` (callers 43-49 `append_aggregate_checkpoint`, 158-205 `latest_aggregate_checkpoint`) | verify | `validate_checkpoint`: pin, `!is_weak_ed25519`, `verify_signature` | `chio.finding.hosted.aggregate-checkpoint.v1` |
| `crates/platform/chio-finding-market-store-postgres/src/domain.rs:107, 172, 239` | signer pin field | `HostedMarketDomainEvent.expected_signer: Option<PublicKey>` | |
| `crates/platform/chio-finding-market-store-postgres/src/domain.rs:710-716` | verify | `FindingPublished`: `finding.issuer == signer`, `chio_finding::verify_finding` | `chio.finding.v1` |
| `crates/platform/chio-finding-market-store-postgres/src/domain.rs:732-905` | verify | per-kind `parse_signed::<T>` plus `chio_finding::verify_signed_*`: profile 734-735, bond backing 741-742, market terms 748-749, admission 755-757, claim allocation 763, purchase record 772-773, purchase result 780, failed delivery 794-795, challenge 801-802, challenge outcome 808-809, verified fix 815 (seller pin 820-822), voluntary retraction 829 (seller pin 834-836), liability 843, challenge enforcement 853-854, status epoch 886 (operator_key pin 887-889), audit report 900-901 | `chio.finding.challenge-verifier-profile.v1`, `.bond-backing.v1`, `.market-terms.v1`, `.admission.v1`, `.claim-allocation.v1`, `.purchase-record.v1`, `.purchase-result.v1`, `.failed-delivery.v1`, `.challenge.v1`, `.challenge-outcome.v1`, `.verified-fix-submission.v1`, `.voluntary-retraction.v1`, `.liability.v1`, `.challenge-enforcement.v1`, `.status-epoch.v1`, `.audit-report.v1` (ids from `role-table-registry-dump.txt`; the type-to-id mapping lives in `chio-finding`, not read) |
| `crates/platform/chio-finding-market-store-postgres/src/domain.rs:858-875` | verify | `PenaltyAssessed`: `parse_signed::<chio_open_market::penalty::OpenMarketPenaltyArtifact>`, then `issued_by` / `governing_operator_id` == `expected_authority_id` | `chio.registry.market-penalty.v1` (`crates/economy/chio-open-market/src/penalty.rs:17`) |
| `crates/platform/chio-finding-market-store-postgres/src/domain.rs:908-932` | verify | `parse_authenticated_delivery`: `receipt.kernel_key == expected_kernel_key`, `!is_weak_ed25519`, `action.verify_hash`, `receipt.verify_integrity_embedded_key()` | wrapper `chio.finding.hosted-authenticated-delivery.v1` (`crates/platform/chio-finding-market-port/src/backend.rs:19-20`); inner `chio.receipt.v1` |
| `crates/platform/chio-finding-market-store-postgres/src/domain.rs:970-979` | verify | `parse_signed` -> `chio_finding::verify_pinned_envelope(&envelope, expected_signer, "hosted_domain")` | per kind |
| `crates/platform/chio-finding-market-store-postgres/src/replication.rs:16-20, 107, 126, 148, 285` | id | `SCHEMA_ID` | `chio.finding.hosted-replication-event.v1`, `chio.finding.hosted-principal-replication-event.v1`, `chio.finding.hosted-replication-check.v1`, `chio.finding.hosted-authority-transition.v1` |
| `crates/platform/chio-finding-market-store-postgres/src/replication.rs:1108-1130` (callers 327-334, 429-437, 505-512, 766-773) | verify | `validate_signed`: schema, pin, `!is_weak_ed25519`, `verify_signature`, `tenantId` | the four ids above |
| `crates/platform/chio-finding-market-store-postgres/src/replication.rs:99` | key field | `artifact_signer_key: Option<PublicKey>` | |
| `crates/platform/chio-finding-market-store-postgres/src/import.rs:13, 69, 118-131` | verify | `apply_sqlite_import_batch` -> `replication::validate_signed`; `principal_authorities: &BTreeMap<String, PublicKey>` | `chio.finding.hosted-sqlite-import-batch.v1` |
| `crates/platform/chio-finding-market-store-postgres/src/retention.rs:14-19, 69-182` | id | `SCHEMA_ID` | `chio.finding.hosted-journal-checkpoint.v1`, `-archive-manifest.v1`, `-legal-hold.v1`, `-restore-verification.v1`, `-quota-alert.v1`, `-gc-receipt.v1` |
| `crates/platform/chio-finding-market-store-postgres/src/retention.rs:1042-1056` (callers 253-260, 467-474, 599-606, 693-700, 755-762, 800-807) | verify | `validate_signed` (a separate copy of the retention one): schema, `!is_weak_ed25519`, pin, `verify_signature`, `tenantId` | the six ids above |
| `crates/platform/chio-finding-market-store-postgres/src/transactions.rs:238-246` | signer pin | `accept_delivery`: `receipt.kernel_key == expected_kernel_key` | `chio.finding.hosted-authenticated-delivery.v1` |
| `crates/platform/chio-finding-market-store-postgres/src/auth.rs:99`; `src/checkpoints.rs:56, 188`; `src/domain.rs:363`; `src/catalog.rs:493` | hash-for-id | `sha256_hex` of the canonical envelope / `aggregate_event_digest` stored as `event_sha256` / `checkpoint_sha256` | |
| `crates/platform/chio-finding-market-store-postgres/src/auth.rs:248` | hash (API key) | API key stored as `verifier_sha256` (not a signature) | |
| `crates/platform/chio-finding-market-store-postgres/src/lib.rs:240-246` | TLS root load | sqlx `PgSslMode::VerifyFull` with an optional root (a7g) | |
| `crates/platform/chio-finding-market-store-postgres/examples/agent_jobs/adapter.rs:50-51, 159-163` | TLS key-load (example) | `HostHttpsServer::bind` with `certificate_der`, `private_key_file` (`chio_secret_broker::host_https`; a7d) | |

Tests:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/platform/chio-finding-market-store-postgres/src/domain.rs:1006-1370` (`#[cfg(test)]`) | key-gen, sign | `Keypair::from_seed(&[50|51|31|91|92; 32])`, `ChioReceipt::sign` (1066), `SignedExportEnvelope::sign` (1183-1365) | `chio.receipt.v1`, finding ids, `chio.registry.market-penalty.v1` (1329) |
| `crates/platform/chio-finding-market-store-postgres/src/import.rs:176-262` | key-gen, sign, verify | `Keypair::from_seed(&[33; 32])`, `SignedExportEnvelope::sign`, `verify_signature` | `chio.finding.hosted-sqlite-import-batch.v1`, `chio.finding.hosted-replication-event.v1` |
| `crates/platform/chio-finding-market-store-postgres/src/tests.rs:56-70` | key-gen, sign, verify | `Keypair::from_seed(&[34; 32])`, `SignedHostedQuotaAlert::sign`, `verify_signature` | `chio.finding.hosted-quota-alert.v1` |
| `crates/platform/chio-finding-market-store-postgres/tests/postgres_store.rs:7, 597-1585` | key-gen, sign | `Keypair::from_seed(&[85..92; 32])`, about 25 `SignedExportEnvelope::sign` calls | hosted ids |
| `crates/platform/chio-finding-market-store-postgres/tests/support/mod.rs:35-992` | key-gen, sign | `Keypair::from_seed(&[93; 32])`, about 15 `SignedExportEnvelope::sign` calls | hosted and finding ids |

Crypto sites counted: 20 production signature / key rows (plus 2 hash rows and 2 TLS rows) and 5 test rows.

### 2.17 chio-finding-worker (`crates/platform/chio-finding-worker`)

Production:

| site | kind | API / type | schema id |
|---|---|---|---|
| `crates/platform/chio-finding-worker/src/protocol.rs:9-17` | id | constants; signed ones are `SCHEMA_ID` at :86-87 and :684-685 | signed: `chio.finding.worker-capability.v1`, `chio.finding.worker-attested-result.v1`; unsigned tags: `chio.finding.worker-job.v1`, `-request.v1`, `-result.v1`, `-guest-enforcement.v1`, `-input.v1`, `-input-end.v1` |
| `crates/platform/chio-finding-worker/src/protocol.rs:109-116` | sign | `sign_job_capability(body, signer: &dyn SigningBackend)` -> `SignedExportEnvelope::sign_with_backend` (pub; callers in this crate are tests and the README only) | `chio.finding.worker-capability.v1` |
| `crates/platform/chio-finding-worker/src/protocol.rs:118-135` (callers 406, 438) | verify | `verify_job_capability`: `signer_key == expected_signer`, `verify_signature` | `chio.finding.worker-capability.v1` |
| `crates/platform/chio-finding-worker/src/protocol.rs:746-752` | sign | `sign_attested_result` -> `SignedExportEnvelope::sign_with_backend` | `chio.finding.worker-attested-result.v1` |
| `crates/platform/chio-finding-worker/src/protocol.rs:754-768` | verify | `verify_attested_result`: pin plus `verify_signature` | `chio.finding.worker-attested-result.v1` |
| `crates/platform/chio-finding-worker/src/executor.rs:80, 101-102` | key-load (config) | `FirecrackerWorkerConfig.capability_authority: PublicKey`; requires `algorithm() == SigningAlgorithm::Ed25519` and `!is_weak_ed25519()` | |
| `crates/platform/chio-finding-worker/src/executor.rs:283-294` | key-load (signer) | `FirecrackerExecutor::new(config, signer: Arc<dyn SigningBackend>)`; requires an Ed25519, non-weak `signer.public_key()` | |
| `crates/platform/chio-finding-worker/src/executor.rs:466-478` | sign + self-verify | `spawn_blocking(sign_attested_result)`, then `verify_attested_result(&envelope, &request, &signer_key)` | `chio.finding.worker-attested-result.v1` |

Tests and docs:

| site | kind | API / type |
|---|---|---|
| `crates/platform/chio-finding-worker/src/protocol.rs:826, 884-888, 1190-1216` | key-gen, sign, verify | `Ed25519Backend::generate()`, `sign_job_capability`, `sign_attested_result`, `verify_attested_result` |
| `crates/platform/chio-finding-worker/src/executor.rs:1717` | key-gen | `chio_core_types::Keypair::generate().public_key()` |
| `crates/platform/chio-finding-worker/README.md:14-27` | key-gen, sign, verify (doctest) | `Ed25519Backend::generate()`, `sign_job_capability`, `verify_job_capability` |
| `crates/platform/chio-finding-worker/ARCHITECTURE.md:45` | doc | "strong Ed25519 authority" |

Crypto sites counted: 8 production rows and 4 test or doc rows.

### 2.18 chio-finding-market-migrator (`crates/products/chio-finding-market-migrator`)

No crypto sites (patterns: the broad and tight patterns above, and `Sha256::\|sha256_hex`). Files: `src/main.rs` only. Dependencies: `chio-finding-market-store-postgres`, `clap`, `tokio`.

### 2.19 bilateral-invocation (`examples/bilateral-invocation`)

`publish = false`; a workspace member (`Cargo.toml:198`). Depends on `chio-federation` with feature `demo`.

| site | kind | API / type | schema id |
|---|---|---|---|
| `examples/bilateral-invocation/src/lib.rs:48-49` | key-gen | `Keypair::generate()` x2 (origin, tool host) | |
| `examples/bilateral-invocation/src/lib.rs:163-192` (call 191) | sign | `ChioReceipt::sign(body, kp)` with the tool-host key | `chio.receipt.v1` |
| `examples/bilateral-invocation/src/lib.rs:66-76` | key pin | `PeerPinSet` / `PinnedPeer { public_key }` for both kernels | |
| `examples/bilateral-invocation/src/lib.rs:107-111` | sign (delegated) | `InProcessCoSigner::new(ORIGIN_KERNEL_ID, kp_origin.clone(), tool_host_pub)` | DSSE PAE (ExemptDsse) |
| `examples/bilateral-invocation/src/lib.rs:114-124, 137` | sign + verify (delegated) | `LocalBilateralInvocationFixtureRequest { origin_public_key, tool_host_keypair: &kp_tool_host, .. }` -> `execute_local_bilateral_invocation_fixture(request, &config)` (chio-federation: DSSE co-sign, then `bilateral_verifier`) | payloadType `PAYLOAD_TYPE_IN_TOTO` (test :209-219); message tag `chio.bilateral.dsse-cosigning.v1` per w1b |
| `examples/bilateral-invocation/src/lib.rs:182` | hash | `sha256_hex(b"{}")` content hash | |
| `examples/bilateral-invocation/src/lib.rs:205-222` | test | `run_demo` asserts 2 DSSE signatures | |

Crypto sites counted: 5 (plus 1 hash row and 1 test row).

### 2.20 chio-cage-init (`crates/security/chio-cage-init`)

No crypto sites (patterns: as above). Hash only: `chio_cage_plan::sha256_hex` plan and fd-table digest checks at `crates/security/chio-cage-init/src/validation.rs:61, 71, 616` and `src/seccomp.rs:163`. Dependencies: `chio-cage-plan`, `serde`, `serde_json`.

### 2.21 chio-quarantine (`crates/security/chio-quarantine`)

No crypto sites (patterns: as above). `crates/security/chio-quarantine/src/approval.rs:86` says in a comment that the coordinator "does not verify signatures". Unsigned trace tag `chio.response-runtime-trace.v1` at `src/fuzz.rs:272`. Dev-dependency `chio-kernel` (tests only).

### 2.22 chio-fixture-rng (`crates/tooling/chio-fixture-rng`)

No signer, verifier or key site (patterns: as above). `crates/tooling/chio-fixture-rng/src/lib.rs:17, 30-44` derives the seed as `SHA-256("chio.fixture-rng.v1\0" || label || 0x00 || fixture_id)` and builds `ChaCha20Rng::from_seed`. It implements `chio_core_types::rng::Rng`. Fixture RNG only; per Cargo.toml:3 it is "never part of a release build".

### 2.23 chio-reference-tools (`crates/tooling/chio-reference-tools`)

No crypto sites (patterns: as above). Hash only: `crates/tooling/chio-reference-tools/src/lib.rs:281-283` `sha256_hex` (sha2), used by `src/bin/chio-tool-digest.rs:62, 79` and `src/bin/chio-tool-artifact-writer.rs:95, 115`. `ARCHITECTURE.md:74` says it "performs no signature verification".

### 2.24 chio-response-model (`crates/core/chio-response-model`)

No crypto sites (patterns: as above). Hash only: `chio_core_types::sha256` body hashes and `domain_hash` effect ids at `crates/core/chio-response-model/src/state.rs:277, 311, 402, 1171-1190`.

### 2.25 chio-rollback-anchor (`crates/platform/chio-rollback-anchor`)

No crypto sites (patterns: as above). Hash only: `sha256_hex` scope digest and slot checksum at `crates/platform/chio-rollback-anchor/src/lib.rs:107, 347, 533`. The record format tag `chio.sqlite-rollback-generation.v1` (`src/lib.rs:321, 553`) is unsigned. `Cargo.toml:12` takes `chio-core-types` under the package alias `chio-core`.

### 2.26 chio-runtime-proof-parity (`crates/kernel/chio-runtime-proof-parity`)

No crypto sites (patterns: as above). It re-exports the schema constants `CHIO_RUNTIME_EVIDENCE_MANIFEST_SCHEMA`, `CHIO_RUNTIME_PROOF_PARITY_REPORT_SCHEMA`, `CHIO_RUNTIME_PROOF_REGENERATION_INPUT_SCHEMA`, `CHIO_RUNTIME_PROOF_REGENERATION_REPORT_SCHEMA` and `CHIO_RUNTIME_WORKFLOW_RUN_REPORT_SCHEMA` (`crates/kernel/chio-runtime-proof-parity/src/lib.rs:17-21`; schema checks only). Hash only: `sha256_hex` at `src/lib.rs:653, 673`. `ARCHITECTURE.md:14` says it does not "verify workflow signatures".


## 3. cutover-wave-items.md entries naming these crates

- Line 292, under "## Wave 4 findings from the chio-docs skeletons (2026-12-12)" (line 291): "**The guard Sigstore removal is owned by `w2-sweep`,** not "wave 4, guards": `chio-guard-registry` holds the code, and the map places it in w2-sweep. That overrides any wave 4 guards wording above."
- Line 61, item "**Sigstore leaves Chio: four conversions and the deletion**" (line 58), sub-item "**(c) Guard modules** (wave 4, guards; WS6 item 11)": in `crates/guards/chio-guard-registry`, `src/verify.rs` (`GuardSigstoreVerifier` `:255-340`, `verify_dual_mode` `:348`, `GuardVerificationKind`, the Rekor fields and `REKOR_INCLUSION_UNVERIFIED_REASON` are deleted), `src/pull.rs:124-145`, `src/publish.rs:97-117`; tests `cosign_under_crypto_floor.rs`, `cosign_verify_paths.rs`, `oci_referrer_sigstore.rs` are deleted; trusted set `trusted_guard_module_keys`, identifiers `guard_module_trusted_signers_unconfigured`, `guard_module_signer_untrusted`; required test `correctly_signed_module_is_admitted`. Line 292 moves its owner to this card for `chio-guard-registry`.
- Line 46, item "**CR-9, multi-hop delegation path**" (line 42), "Anchor condition, settled": `chio-bundle-verify/src/verify.rs:692` is one of the readers that checks capability provenance first, and keeps that check with a named test at the freeze.
- Line 268, under "## Wave 7 findings from the chio-docs skeletons (2026-12-12)" (line 264), "**Tests:**": "The replay gate's `test-key.seed` moves to the `fixtures` ML-DSA seed." (`tests/replay` is `chio-replay-gate`, this card.)
- Line 8, "**Kani rebuild.** The wave 2 card and the `chio-attest-verify` wave card own rebuilding the Kani harnesses their crates carry." It does not name a wave 2 card. No crate of this card appears in `.kani/harnesses.toml` on main, so the item has nothing here.

## 4. Role-table ids

Crates 2.1 to 2.13, from `role-table-ruled.md`:
- `chio.swarm.delegation-witness-hop-signature.v1`: Swarm. Sign `crates/kernel/chio-swarm-authority/src/verifier.rs:256`; verify `crates/kernel/chio-swarm-authority/src/verifier/witness.rs:205` (row `role-table-ruled.md:216`).
- `chio.release-qualification-manifest.v1`: Subject. `crates/tooling/chio-release-evidence/src/main.rs:138-141, 170, 284-287` (row `:184`).
- delete: `chio.signed-watermark-envelope.v1` (`crates/security/chio-decoy/src/watermark.rs:24, 339, 609`; tests `crates/security/chio-decoy/tests/watermark_vectors.rs:13, 233`; vectors `crates/tooling/chio-conformance/vectors/security/watermark/v1.json`, `v1-rejections.json`). Ruled D1 (`:215`), spec 9.34.
- delete: `chio.lineage.frontier-signature.v1` (`crates/observability/chio-lineage/src/anchor.rs:18, 343, 398, 601-635`; `crates/observability/chio-lineage/tests/anchor_pinning.rs:85`). Ruled D1 (`:112`), spec 9.34.
- delete: `chio.declassification-grant.v1` verifier branch (`crates/security/chio-flow/src/declassification.rs:305-311`, through `engine.rs:714`). Ruled D2 (`:70`), spec 9.34. The id constant and signer live in `crates/core/chio-core-types/src/declassification.rs`.

Ids signed or verified here whose role comes from `w1b-keyset-roles-seal.md` (the table there), not `role-table-ruled.md`:
- Swarm (`w1b:144`): `chio.swarm.task-graph.v1`, `.continuation-token.v1`, `.join-receipt.v1`, `.route-plan-receipt.v1`, `.terminal-graph-receipt.v1`, `.revocation-epoch.v1` (sign and verify in `chio-swarm-authority`; signed in `reference-swarm`). The same row lists `.delegation-witness-chain.v1`, `.budget-pool.v1` and `.authority-verifier-report.v1`. Their types carry no `signature` field in this crate (`types.rs`).
- FindingPool (`w1b:143`, "pool allocation"): `chio.finding.pool-allocation.v1` (`crates/kernel/chio-swarm-authority/src/finding_pool.rs:181, 262`).
- Receipt (`w1b:136`): `chio.receipt.v1` and the receipt lineage statement `chio.receipt_lineage_statement.v1`, verified only (`chio-lineage` ingest, `chio-eval-receipt`, `reference-swarm` budget receipts).
- Recovery (`w1b:150`, "the 19 `signed_authority!` recovery artifacts", tagged [U] for the shared role): `chio.recovery.grant.v1`, `chio.recovery.signed-authority-coverage.v1` (verified in `chio-flow`); the seven `chio.recovery.signed-semantic-*` / `signed-scoped-endorsement` ids (verified in `chio-semantic-contracts`); `chio.recovery.signed-explanation-report.v1`, `chio.recovery.signed-explanation-view.v1` (verified in `chio-recovery`).

Not deleted here: `chio.swarm.route-plan-receipt-signature.v1` is deleted (D2, `role-table-ruled.md:217`), but its code is in `chio-transaction-passport` (`ART:1325, 1786-1797`), not in `chio-swarm-authority`. `chio.proof-room.bundle.v1` does not occur in the crates of 2.1 to 2.13.

Crates 2.14 to 2.26, ids from `role-table-ruled.md` whose sign or verify site is in these crates:

- `chio.registry.market-penalty.v1`: GovernanceAuthority (D5). Verified, with the signer pinned, at `crates/platform/chio-finding-market-store-postgres/src/domain.rs:858-875` through `parse_signed` -> `chio_finding::verify_pinned_envelope` (`:970-979`). It is signed in test code only (`src/domain.rs:1327-1365`).

Ids with a role from elsewhere (not rows of `role-table-ruled.md`), recorded so the coordinator has them:
- `chio.receipt.v1`, `chio.child-request-receipt.v1`, `chio.evidence_export_commitment.v1`: Receipt (w1b 3.4; registry dump `receipt`). Verified in `chio-bundle-verify` (section 2.15). `chio.evidence_export_commitment.v1` is also signed at `crates/tooling/chio-bundle-verify/src/package.rs:299-317`. `chio.receipt.v1` is signed in `examples/bilateral-invocation/src/lib.rs:191` and verified (embedded key) at `crates/platform/chio-finding-market-store-postgres/src/domain.rs:925`.
- `chio.checkpoint_statement.v1`: Checkpoint (w1b). Verified at `crates/tooling/chio-bundle-verify/src/verify.rs:646`.
- `chio.federation-policy.v1`: FederationIdentity (w1b; registry `federation_identity`). Verified at `crates/tooling/chio-bundle-verify/src/federation.rs:25-30`.
- The 15 `chio.finding.hosted*` ids, the 16 `chio.finding.*` domain ids in section 2.16, `chio.finding.v1`, `chio.finding.worker-capability.v1` and `chio.finding.worker-attested-result.v1`: registry role `subject` (`role-table-registry-dump.txt:166-215`). None is a row of `role-table-ruled.md`.
- `chio.wasm-module.v1` (GuardModule): its signer and verifier are not in `chio-guard-registry` (`chio-cli` guard publish and `chio-wasm-guards/src/manifest.rs`, per f2-edge-guards:228).

Deleted ids: none. No section 9.34 id appears in the crates of 2.14 to 2.26 (searched for `signed-security-event`, `guard.decision`, `oracle-conversion`, `activation-receipt`, `portable-agent-passport`, `trace-observation`, `chio.trust.root`, `runtime.terminal-receipt`, `proof-room.`, `capability.proof`). The `CHIO_RUNTIME_*` schemas re-exported by `chio-runtime-proof-parity` are not on the 9.34 list.


## 5. Doc references

Lines of `deleted-id-doc-references.md` for the three deleted ids whose code is in this card (decoy watermark, lineage frontier signature, declassification grant verifier). Each line is the file's `path:line:id` entry; the file's own line numbers are not cited because it is being edited.

```text
spec/CHIO-PQ-1.md:1239:chio.signed-watermark-envelope.v1
spec/CHIO-PQ-1.md:1343:chio.lineage.frontier-signature.v1
spec/CHIO-PQ-1.md:1366:chio.declassification-grant.v1
spec/schemas/chio-wire/v1/README.md:154:chio.declassification-grant.v1
spec/schemas/chio-wire/v1/README.md:270:chio.lineage.frontier-signature.v1
spec/schemas/chio-wire/v1/README.md:376:chio.signed-watermark-envelope.v1
spec/schemas/chio-wire/v1/security/declassification-grant-body.schema.json:4:chio.declassification-grant.v1
spec/schemas/registry.json:2852:chio.declassification-grant.v1
spec/schemas/registry.json:3610:chio.lineage.frontier-signature.v1
spec/schemas/registry.json:4286:chio.signed-watermark-envelope.v1
spec/schemas/signed-artifact-schemas.json:725:chio.declassification-grant.v1
spec/schemas/signed-artifact-schemas.json:729:chio.declassification-grant.v1
spec/schemas/signed-artifact-schemas.json:2244:chio.lineage.frontier-signature.v1
spec/schemas/signed-artifact-schemas.json:3717:chio.signed-watermark-envelope.v1
spec/schemas/signed-artifact-schemas.json:3975:chio.declassification-grant.v1
spec/wire-schemas.lock:1378:chio.declassification-grant.v1
spec/wire-schemas.lock:3103:chio.lineage.frontier-signature.v1
spec/wire-schemas.lock:5623:chio.signed-watermark-envelope.v1
```

The declassification grant's id constant and signer are in `chio-core-types` (w1a); its lines are listed here because the verifier branch to remove is in `chio-flow`. The file lists no doc line for the other ids signed or verified in this card, because none of them is deleted.

## 6. Facts the skeleton could not settle

- `chio.decoy-private-envelope.v1` is an AEAD (ChaCha20Poly1305) envelope with HMAC-SHA256 index keys. It was not checked whether it is in the role table, the registry dump or spec 9.34, or whether the PQ plan covers symmetric registry keys.
- `chio.declassification-grant.v1` is deleted, but `verify_recovery_declassification` (`chio-flow/src/declassification.rs:324-341`) shares `verify_common_declassification` with the deleted grant path. Whether the shared function stays was not settled.
- Whether the Recovery role really covers all 19 `signed_authority!` ids is [U] in `w1b:150`. No row in `role-table-ruled.md` covers them.
- The production callers of the `chio-swarm-authority` signers outside this crate (for example `chio-cli/src/cli/process_host/swarm/graph.rs:151`, cited at `role-table-ruled.md:216`) were not read. They belong to other cards.
- `witness_issuer_public_key` accepts only `did:chio:` plus 64 hex chars (`witness.rs:245-258`), which fits only a 32-byte key. Where the `did:chio` format is specified for PQ keys was not checked.
- Whether any production code builds a `WatermarkIssuer` or a frontier signer was not re-checked. The ruling says test-only (D1).
- `tests/replay/keys/chio-tee-corpus.pub` is the same key as `test-key.seed`, but no reader of it was found in `tests/replay`. Whether a reader exists elsewhere (CI workflows, `chio-replay-corpus`) was not checked.
- The 50 replay goldens embed the Ed25519 issuer hex. Which card regenerates them when the key type changes was not found (a2 keeps the bytes the same; a4 and a4b were not read for `tests/replay`).
- `crates/sdk/chio-eval-receipt/py/` was listed but not searched for key handling.
- The `chio.eval-report.bundle.v1` outer signature and `chio-memo-signature.v1` are SHA-256 placeholders, not signatures. Whether they are in the registry or the role table was not checked.

- Wave of the guard Sigstore removal: the map and cutover-wave-items line 292 give `chio-guard-registry` to this card (wave 2), but a8s:177 and f2-edge-guards:332 put its Sigstore removal and `GuardModule` change in wave 4 (guards).
- The caller that supplies the Ed25519 closure to `verify_dual_mode`, and the code that parses `GuardArtifactConfig.signer_public_key` (`ed25519:<base64>`), are outside this crate and were not read.
- `chio-bundle-verify::package::{write_package, sign_envelope}` signs with `&Keypair`. Its production callers (expected: `chio-control-plane` evidence export) were not read.
- Whether `chio-bundle-verify` must still build with no `pq` feature once a1a deletes `Cargo.toml:31-33` and `tests/hybrid.rs` was not checked against the `AllowHybrid` call sites that a1a also edits.
- The `chio_finding::verify_signed_*` / `verify_pinned_envelope` implementations, and the mapping from each finding type to its schema id, live in `chio-finding` and were not read. The ids in section 2.3 come from the registry dump by name.
- `chio-finding-worker`: where the production `Arc<dyn SigningBackend>` and the `capability_authority` key are loaded (expected: `crates/products/chio-finding-worker`, daemon `chio-finding-worker-daemon`, w6-products) was not read. Who calls `sign_job_capability` in production was not found in this crate.
- `examples/bilateral-invocation` passes `Keypair` values to `InProcessCoSigner::new` and `tool_host_keypair`. a2 retypes both to `SigningBackend` forms. Whether the example still compiles unchanged, and which card edits it, is not settled; no card names the example.
- `chio-finding-market-store-postgres` has two separate `validate_signed` functions (`src/replication.rs:1108`, `src/retention.rs:1042`). Their condition order differs, but the checks are the same.
