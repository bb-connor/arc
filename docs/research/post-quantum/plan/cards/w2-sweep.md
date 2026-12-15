# W2-sweep: the 26 wave 2 sweep crates on ML-DSA-87, role-resolved, with four signed ids deleted

Wave 2 owner card for the crates that `crate-migration-order.md` assigns to `w2-sweep`. The map sizes it M with 223 hits in 26 crates. Read on `origin/main`, it is over M: it holds the guard Sigstore removal (cutover-wave-items line 292), the 12 hosted-store D1 deletions, the worker-capability D2 deletion and three more signed-id deletions. It is split into four ordered cards, w2-sweep-1 to w2-sweep-4, each M. Each one compiles and tests on its own. Owner: one worker per split card.

Evidence tags: **[V]** read by the card author with `git show` or `git grep` on arc `origin/main` at `2949907fc5`, one crate folder at a time; **[W]** read on `origin/pq/w1a` at `a8dbaf718b`; **[A]** read on `origin/pq/a8q` at `ea0152ba9d` (in flight to main); **[R]** taken from a card or ruling in this folder, which is named; **[U]** not verified (section 9). Line numbers are `origin/main` numbers. Everything not tagged is [V].

Abbreviations: `SW` = `crates/kernel/chio-swarm-authority/src`, `LN` = `crates/observability/chio-lineage/src`, `DC` = `crates/security/chio-decoy/src`, `FL` = `crates/security/chio-flow/src`, `SC` = `crates/security/chio-semantic-contracts/src`, `RC` = `crates/security/chio-recovery/src`, `ER` = `crates/sdk/chio-eval-receipt/src`, `RE` = `crates/tooling/chio-release-evidence/src`, `RG` = `tests/replay`, `RS` = `examples/reference-swarm/src`, `GR` = `crates/guards/chio-guard-registry/src`, `BV` = `crates/tooling/chio-bundle-verify/src`, `PG` = `crates/platform/chio-finding-market-store-postgres/src`, `FW` = `crates/platform/chio-finding-worker/src`, `MP` = `crates/platform/chio-finding-market-port/src`, `BI` = `examples/bilateral-invocation/src`.

## 1. Goal

At the end of w2-sweep-4, all 26 crates build and pass their tests on `project/pq-cutover` with the w1a and w1b API. In these crates:

- no signer takes a `Keypair` or a `SigningBackend`: every signer takes a `&RoleSigner` whose role is fixed by the schema (w1b `ensure_schema_role`);
- no verifier verifies under a key the artifact carries: every verifier reads the signer `KeyId`, resolves it under a role constant through a `RoleKeyResolver`, and verifies under the resolved key in one call;
- no id, digest, dedup key or ledger key covers signature bytes;
- no code names an algorithm (`SigningAlgorithm`, `is_weak_ed25519`, `ed25519:` text, Ed25519 dependencies);
- `chio.signed-watermark-envelope.v1`, `chio.lineage.frontier-signature.v1`, `chio.declassification-grant.v1` (verifier branch), `chio.finding.worker-capability.v1` and the 12 hosted-store ids are gone from code, and from `IDS_DELETED_PENDING_REMOVAL` (`crates/core/chio-core-types/src/signed_artifact/roles.rs`, w1b [R]) where this card removes the last code;
- the guard registry carries no Sigstore path.

## 2. Branch, split and order

Each split card starts from `project/pq-cutover` and merges back into it. Branches: `pq/w2-sweep-1` to `pq/w2-sweep-4`. Map rule 2: a crate migrates only after all its workspace dependencies.

| Order | Card | Crates (map hits) | Waits for (owner) | Size |
|---|---|---|---|---|
| 1 | **w2-sweep-1** security leaves and lineage | `chio-lineage` (28), `chio-decoy` (19), `chio-flow` (8), `chio-semantic-contracts` (7), `chio-recovery` (5), and the nine crates with no hits: `chio-cage-plan`, `chio-cage-init`, `chio-egress-contract`, `chio-fixture-rng`, `chio-reference-tools`, `chio-response-model`, `chio-rollback-anchor`, `chio-runtime-proof-parity`, `chio-quarantine` | w1a, w1b including the CR-2 role split; the w1a B1 envelope layer (w2e steward ruling B1 [R]); w1-sweep (`chio-security-types`, `chio-file-custody`, `chio-sqlite-file-identity`, released [R]) | M (67 hits, 14 crates; most lineage and decoy hits are deletions) |
| 2 | **w2-sweep-2** swarm and evidence tooling | `chio-swarm-authority` (30), `reference-swarm` (2), `chio-eval-receipt` (2), `chio-release-evidence` (7), `chio-replay-gate` (18) | w1a, w1b, B1 envelope layer | M (59 hits, 5 crates) |
| 3 | **w2-sweep-3** guards and bundle verify | `chio-guard-registry` (37), `chio-bundle-verify` (8) | w2-trust-1 (`chio-reputation`), w2-trust-3 (`chio-attest-verify`, Sigstore deleted), w2c (`chio-kernel-core`), w1-sweep (`chio-errors`) | M (45 hits; mostly deletion) |
| 4 | **w2-sweep-4** hosted finding | `chio-finding-market-port` (0), `chio-finding-market-store-postgres` (33), `chio-finding-market-migrator` (0), `chio-finding-worker` (17), `bilateral-invocation` (2) | w2e-2 (`chio-finding`), w2e-3 (`chio-open-market`), w2d (`chio-federation`), w1-sweep (`chio-finding-market-migrations`) | M (52 hits; 12 ids deleted) |

Sum: 14 + 5 + 2 + 5 = 26 crates; 67 + 59 + 45 + 52 = 223 hits. `chio-finding-market-port` depends only on `chio-core-types`, so it could move in part 1. It goes in part 4 because its one key field changes together with the store and `chio-finding-hosted-edge` (3.3.4).

**Constraints from w2-trust (steward, w2-trust B4 [R]).** `chio-weights` (w2-trust-4) depends on `chio-lineage` (map row 130), so `chio-lineage` is in w2-sweep-1, and w2-sweep-1 merges before w2-trust-4 starts. `chio-guard-registry` depends on `chio-attest-verify`, where w2-trust-3 deletes Sigstore, so w2-sweep-3 starts only after w2-trust-3 merges (it also waits for w2-trust-1, `chio-reputation`). The resulting order: w2-sweep-1 and w2-sweep-2 (parallel) → w2-trust-1 to w2-trust-3 as the w2-trust card orders them → w2-sweep-3; w2-sweep-1 → w2-trust-4.

Parts 1 and 2 are independent and may run in parallel. Part 3 is off the w3a-0 critical path except through `chio-bundle-verify` (a dependency of `chio-control-plane`, wave 5). Part 4 waits on w2d, which waits on w2e-3.

Commits inside each part, in order. Each commit compiles the crates it touches and their tests pass:

- **w2-sweep-1:** (1a) the nine no-hit crates: no source change; they join the row with `cargo test -p` (quarantine with `--lib` only, section 5). (1a2) `chio-lineage`: delete the frontier signature; ingest role-resolved (first, since w2-trust-4 waits on it). (1b) `chio-decoy`: delete the watermark module. (1c) `chio-semantic-contracts` and `chio-recovery`: `SemanticRootRecovery` and `FlowRecovery` resolution respectively. (1d) `chio-flow`: delete `verify_declassification`; recovery path role-resolved.
- **w2-sweep-2:** (2a) `chio-swarm-authority` signers and verifiers on `RoleSigner` and the Swarm resolver. (2b) `chio-swarm-authority` body refs: graph digest, witness-chain digest, pool allocation ledger key. (2c) `reference-swarm`. (2e) `chio-eval-receipt`. (2f) `chio-release-evidence`. (2g) `chio-replay-gate`.
- **w2-sweep-3:** (3a) `chio-guard-registry`: delete Sigstore, the `pq` feature and the `chio-attest-verify` dependency. (3b) `chio-guard-registry`: transport the signed module sidecar in the v2 config and bind admission to the exact module digest and signer. (3c) `chio-bundle-verify`: package signer, federation policy resolver, envelope signer.
- **w2-sweep-4:** (4a) `chio-finding-market-port`. (4b) `chio-finding-market-store-postgres`: delete the 12 ids' code (one commit, Step 1 record in the body). (4c) store: kept verifiers role-resolved. (4d) `chio-finding-worker`: delete the worker capability. (4e) worker: attested result under AttestationAuthority. (4f) `chio-finding-market-migrator` and `bilateral-invocation`.

## 3. Files and crates

### 3.0 Findings on main: works, but not correct by construction

Each finding is fixed by the design in 3.3, and section 7 names its negative test.

| # | Where | Finding | Fix |
|---|---|---|---|
| F1 | `SW/finding_pool.rs:151-157`; ledger key in `chio-kernel/src/finding_pool.rs:49, 75, 99, 128, 185, 816` and `chio-store-sqlite/src/finding_pool_ledger.rs:200-216` | `finding_pool_allocation_envelope_sha256` hashes the whole signed envelope, signature included. It is returned as `VerifiedFindingPoolAllocation.envelope_sha256` and used as the pool ledger key. With hedged signing, a second signing of one allocation body gets a second ledger key. (Review bar 2.) | The ledger key is the B1 `SignedBodyRef` of the allocation. `compute_finding_pool_allocation_id` (body only, clears `allocation_id`) is correct and stays. |
| F2 | `SW/verifier.rs:88`; `SW/verifier/continuation.rs:192`; `SW/types.rs:57, 116, 122, 142, 146, 186` | `graph_sha256 = canonical_sha256(&task_graph)` covers the graph's `signature` field, and the witness-chain digest covers each hop's `witness_signature`. Continuation tokens and join receipts bind these digests (`continuation.rs:108`). A re-signed graph breaks every token bound to the earlier signing. (Review bar 2.) | Two new body-ref functions over the body with the signature member removed (3.3.2). |
| F3 | `SW/verifier/witness.rs:245-258` | `witness_issuer_public_key` accepts a bare issuer string that is not a `did:chio:` DID and parses it as key hex. The skeleton says it accepts only `did:chio:` plus 64 hex; the code wins. | The issuer is `did:chio:<KeyId text>` only; anything else refuses. |
| F4 | `LN/ingest_replay_corpus.rs:199-209, 243-251` | `signed_lineage_statement_verifies` checks the receipt lineage statement under the key it embeds, with no pin, and a pass marks the edge `EvidenceClass::Verified` and can set a finding dependency. A statement signed by any key is classed as verified. | Ingest takes a `&dyn RoleKeyResolver`; the statement verifies under the resolved Receipt key or the edge stays `Observed`. |
| F5 | `LN/ingest_active_defense.rs:45-59, 139-140` | The trusted signer set is a `BTreeSet<String>` of key hex; membership is a string compare, then the embedded key verifies. Stringly typed keys. (Review bar 7.) | `&dyn RoleKeyResolver`, Receipt role. |
| F6 | `ER/verify.rs:245-285` | Eval receipts verify under the embedded key, unpinned. `verify_bundle` (`:160`, Production mode) refuses every bundle today because only the `test-sha256` kind is accepted, and only in Fixture mode (`:168`, hash allowlist `:74`). The production path is fail closed; the receipt check is not pinned. | Receipt resolver required by both entry points. |
| F7 | `RE/main.rs:277-291` | `--verify` checks the manifest under the manifest's own `signer_key`: it proves integrity, not origin. The scope text says so (`:22-23`). | `--verify` requires `--expected-signer <pk1. file>`; the verifier resolves under Subject from a one-key `KeySet`. |
| F8 | `RG/keys/chio-tee-corpus.pub`, `RG/test-key.seed`, `scripts/pull_tee_corpus.py:25, 209-235, 393, 401`, `.github/workflows/chio-replay-gate.yml:93-98` | The corpus manifest verification key is the key derived from the seed committed next to it. The manifest signature therefore authenticates nothing; integrity rests on the SHA-256 pins that the same workflow checks. | Delete the manifest signature check and the key; keep the SHA-256 pins (B6). |
| F9 | `RS/budget_receipts.rs:31`; `RS/authority.rs:452-460` | Budget receipts verify under the embedded key; the trusted witness key set is the example's own key. An example, but users copy it. | Resolver over the example's pinned `KeySet`, Receipt and Swarm roles. |
| F10 | `FW/protocol.rs:109-135, 431-445`; `FW/service.rs:203`; `FW/executor.rs:314-319, 363` | The worker verifies a signed job capability for every job, under `capability_authority` from operator config (`chio-control-plane/src/trust_control/finding_hosted_profile.rs:620`). No production code signs a capability (`sign_job_capability` is called only at `FW/protocol.rs:888`, a test). So on main every production job is refused at the capability check. Fail closed, but the gate guards nothing real. | D2 deletion (3.4); the job binding moves to the store row (B4). |
| F11 | `FW/executor.rs:466-477` | The attested result is verified only by its producer, under the key that just signed it. (f2 F11 [R].) | The worker keeps no self-check that claims verification; verifiers resolve under AttestationAuthority. |
| F12 | `PG/replication.rs:502, 1109-1118`; caller `chio-finding-market-server/src/main.rs:393` | The replication check is verified under the `expected_signer` that the server passes, which is the key it has just signed with. (f2 F8 [R].) | `append_replication_check` takes a resolver and resolves under AttestationAuthority. |
| F13 | `BV/federation.rs:25-30`, `BV/verify.rs:290-291` | On main the federation policy verifies under `policy.body.signer_public_key`, the key the policy carries. a8q adds `TrustedFederationPolicyKeys` [A]. | FederationIdentity resolver (3.3.3). |
| F14 | `FL/declassification.rs:385-393`; `SC/verification.rs:247-249, 296-302, 403-405, 443-446, 473-476`; `RC/report.rs:240-252, 268-282` | Each verifier compares a pinned key (or its digest) with the embedded key, then verifies under the embedded key. It works, since the two are equal, but the trust step and the signature step are separate calls. (Review bar 7.) | Resolve by `KeyId` under the schema-specific CR-2 role (B1), verify under the resolved key, one call. |

Confirmation asked by cutover-wave-items line 359: `chio.decoy-private-envelope.v1` (`DC/registry.rs:34`) encrypts with ChaCha20-Poly1305 under `RegistryKey` (`DC/registry.rs:49-75`), built by `RegistryKey::from_bytes([u8; 64])` from bytes the caller supplies. The crate has no key exchange. No caller in `chio-control-plane/src`, `chio-cli/src` or `chio-store-sqlite/src` builds a `RegistryKey`. It stays unchanged.

### 3.1 Shared API (from w1a, w1b, w2c and the B1 envelope; nothing new is defined here)

- `RoleSigner::new(role, Arc<dyn Signer>)`; the signer refuses a schema outside its role (w1b [R]). Signing paths in these crates never load a key: the caller passes the `RoleSigner`.
- `RoleKeyResolver::resolve(role, &KeyId) -> Option<PublicKey>`; `KeySet::from_untrusted_keys` for party keys (w1b [R]).
- B1 envelope: `SignedExportEnvelope { body, signer: KeyId, signature }`, `verify(&dyn RoleKeyResolver) -> VerifiedExport<T>`, `verify_as(&KeyId, &KeySet)`, `body_ref() -> SignedBodyRef` (w2e 3.1, steward B1 [R]).
- w2c: `ReceiptSigner`, `verify_checkpoint_signature(checkpoint, &dyn RoleKeyResolver) -> SignatureVerifiedCheckpoint` [R].
- Receipts (`ChioReceipt`, w1a [W]) carry the signer `KeyId`. The rule for a receipt verify in these crates: read the `KeyId`, `resolve(AuthorityRole::Receipt, &id)`, refuse on `None`, then `verify_signature(&resolved)`. The role is a constant in the verifier, never an input.
- Signatures that travel as text (swarm, release manifest) use the `sig1.` encoding; keys use `pk1.`; ids use the `KeyId` text form (MASTER-PLAN 3 [R]).

### 3.2 Mechanical mapping

The rows are those of w2e 3.2 [R]. The codemod `plan/tools/codemods/w1a-signer-api`, committed under `xtask` by the w2e-1 worker (steward B3 [R]), applies them. Each split card runs it first, then makes the semantic changes below by hand and lists every hand-edited file in the PR body.

| On main | After |
|---|---|
| `fn sign_x(.., &Keypair)` / `&dyn SigningBackend` / `Arc<dyn SigningBackend>` | `&RoleSigner` / `Arc<RoleSigner>` |
| `keypair.sign_wrapped(SCHEMA, &bytes)` | `sign_wrapped_bytes(&role_signer, SCHEMA, &bytes)?` [W] |
| `x.verify_signature(&pinned)` on an envelope; `verify_integrity_embedded_key()` | `x.verify(&resolver)` / resolve-then-verify (3.1) |
| `PublicKey` naming a signer in a body | `KeyId` |
| `pk.algorithm() != SigningAlgorithm::Ed25519`, `is_weak_ed25519()` | deleted (one suite) |
| `PublicKey::from_hex`, `to_hex()` of keys | `PublicKey::from_text` (`pk1.`), `KeyId` text |

### 3.3 Per crate

Each table lists every production site (rows), with the change. "Prod sites" in the crate heading is the number of rows. Map hits count every line matching the map's regex, tests included.

#### 3.3.1 w2-sweep-1

**No-hit crates (map hits 0; prod sites 0):** `chio-cage-plan`, `chio-cage-init`, `chio-egress-contract`, `chio-fixture-rng`, `chio-reference-tools`, `chio-response-model`, `chio-rollback-anchor`, `chio-runtime-proof-parity`, `chio-quarantine`. A search of each crate folder for the map regex prints nothing. No source change. They must build and pass tests on the stack (map rule 5). `chio-quarantine` has a dev back edge (section 5).

**`chio-decoy` (map hits 19; prod sites 3).** Role table row 215: `chio.signed-watermark-envelope.v1` DELETE (D1) [R].

| Site | Change |
|---|---|
| `DC/watermark.rs` (whole file, 961 lines: `ENVELOPE_SCHEMA` `:24`, dependencies with `signer: Arc<dyn SigningBackend>` `:215-221`, trusted key check `:259-275`, sign `:336-341`, verify `:598-618`) | Delete the file. |
| `DC/lib.rs:21` (`pub mod watermark`), `:46-55` (watermark re-exports) | Delete. The port re-exports at `:23-26` stay. |
| `DC/registry.rs:645, 742, 1399, 1433` (`DecoySurface::SignedWatermark` branches) | The registry refuses `SignedWatermark` at create, with a typed error. The variant itself lives in `chio-security-types` (w1-sweep); it is removed by the card that removes its last user (shared-definitions rule [R]; users after this card: `chio-security-kernel/src/tripwire.rs:103-140, 155, 230, 437, 708` (w4-sweep), `chio-store-sqlite` `sealed_decoy_registry.rs` (w5-store-sqlite)). |

**`chio-semantic-contracts` (map hits 7; prod sites 7).** Ids: the seven `chio.recovery.signed-semantic-*` and `signed-scoped-endorsement` ids, `SemanticRootRecovery` (CR-2).

| Site | Change |
|---|---|
| `SC/registry.rs:288-300` (operator root) | The root is a `KeyId` checked against a `SemanticRootRecovery` resolver at registry build; an id the resolver does not hold refuses. |
| `SC/registry.rs:321-324` (publisher roots differ from the operator) | Compare `KeyId`s. |
| `SC/verification.rs:247-249, 296-302, 403-405, 443-446, 473-476` | Each: `semantic_key_digest(authority_key) == route digest`, then embedded verify. After: the route holds the signer's `KeyId` (B3); resolve under `SemanticRootRecovery`; verify under the resolved key. |

**`chio-recovery` (map hits 5; prod sites 3).** Ids: `chio.recovery.signed-explanation-report.v1`, `chio.recovery.signed-explanation-view.v1`, `FlowRecovery`.

| Site | Change |
|---|---|
| `RC/report.rs:23` (`key: &'a PublicKey`) | `keys: &'a dyn RoleKeyResolver` and the expected `KeyId`. |
| `RC/report.rs:240-252`, `:268-282` | Resolve under `FlowRecovery`, verify under the resolved key. |

The w1a+ envelope layer (B2) changes `signed_authority!` in `chio-core-types/src/recovery/authority.rs` to carry `signer: KeyId`. Resolve this id against the pinned set for the required schema role before verifying under the resolved key. No embedded-key path survives.

**`chio-flow` (map hits 8; prod sites 9).** Role table row 70: `chio.declassification-grant.v1` DELETE (D2) [R]. Kept: `chio.recovery.grant.v1`, `chio.recovery.signed-authority-coverage.v1`, `FlowRecovery`.

| Site | Change |
|---|---|
| `FL/declassification.rs:305-312` `verify_declassification` | Delete, with its tests. |
| `FL/declassification.rs:4-5` (imports) | Drop the grant type import. |
| `FL/declassification.rs:33` `trusted_authorities: BTreeMap<RecordId, PublicKey>` | `BTreeMap<RecordId, KeyId>` plus a `FlowRecovery` resolver. |
| `FL/declassification.rs:324-341` `verify_recovery_declassification` | Kept; resolves under `FlowRecovery`. |
| `FL/declassification.rs:343-396` common checks (`:385-393` key equality, then signature closure) | Kept for the recovery path only; one resolve-then-verify call replaces the compare and closure (F14). |
| `FL/engine.rs:49` `trusted_declassification_authorities` | `KeyId` values. |
| `FL/engine.rs:309-315` (re-check of authority key equality) | Compares `KeyId`s. |
| `FL/recovery_authority.rs:48-52` `RecoveryAuthorityAssignment { key: PublicKey }` | `key: KeyId`. |
| `FL/recovery_authority.rs:413`, `:438-443` | Resolve under `FlowRecovery`, verify under the resolved key. |
| `FL/recovery_authority.rs:460-469` | At `4a714068aa`, `CanonicalBytes::new(&ordered)` hashes signed attestations, as does `xtask/src/recovery_authority_vectors.rs:127-136`. Require the shared w1a+ helper over ordered body refs with signer ids. Preserve principal and issuer ordering, reject duplicate identities, and remove signatures from the digest preimage. T2-10 approved at 23:43 ET. Use domain `chio.recovery.authority-coverage.v2` over sorted typed canonical body references. Reject duplicate, missing or extra references, ambiguous ordering and wrong domains. Resolve and verify each required proof before counting it. Do not land divergent generator and verifier formats. See [w3x](w3x-binding-helpers-vector-gen.md). |

#### 3.3.2 w2-sweep-2

**`chio-swarm-authority` (map hits 30; prod sites 24).** Ids: the nine Swarm ids (w1b:144 [R]) and `chio.swarm.delegation-witness-hop-signature.v1` (row 216, Swarm [R]); `chio.finding.pool-allocation.v1`, FindingPool (w1b:143 [R]).

| Site | Change |
|---|---|
| `SW/verifier.rs:236` `sign_swarm_delegation_witness_hop` (sign `:256`), `:265` `sign_swarm_task_graph`, `:288` `sign_swarm_continuation_token`, `:313` `mint_swarm_continuation_token`, `:368` `sign_swarm_join_receipt`, `:391` `mint_swarm_join_receipt`, `:547` `sign_swarm_route_plan_receipt`, `:572` `sign_swarm_revocation_epoch`, `:595` `sign_swarm_terminal_graph_receipt` (9 rows) | `&Keypair` becomes `&RoleSigner`; the function refuses a signer whose `role()` is not `Swarm` before reading a key. The issuer written is `did:chio:<KeyId text>` (`:340`). Signatures are written as `sig1.` text. |
| `SW/verifier.rs:225` `require_trusted_witness_issuer_keys` | Takes `&dyn RoleKeyResolver`; an empty resolver still refuses (the error names `CHIO_SWARM_TRUSTED_WITNESS_KEYS`). |
| `SW/verifier.rs:620, 821, 1132, 1301, 1595`; `SW/verifier/continuation.rs:202`; `SW/verifier/witness.rs:191` (7 rows) | Each: parse the issuer to a `KeyId`, resolve under Swarm, verify under the resolved key. `trusted_witness_issuer_keys: &[PublicKey]` (`:81`) becomes the resolver. |
| `SW/verifier/witness.rs:245-258` | Accept `did:chio:<KeyId text>` only; delete the bare-issuer branch (F3). |
| `SW/verifier.rs:88` `graph_sha256` | `swarm_task_graph_ref(&graph)` = SHA-256(`"chio.swarm.task-graph-ref.v1\0"` ‖ SHA-256(schema) ‖ issuer `KeyId` ‖ SHA-256(canonical graph with `signature` removed)). Public, so the minting callers (`chio-cli`, w6-cli) use it (F2). |
| `SW/verifier/continuation.rs:192` witness-chain digest | `swarm_witness_chain_ref(&chain)` = SHA-256(`"chio.swarm.witness-chain-ref.v1\0"` ‖ canonical chain with every hop's `witness_signature` removed) (F2). |
| `SW/finding_pool.rs:171-182` `sign_finding_pool_allocation` | `&RoleSigner`, role FindingPool; B1 `sign`. |
| `SW/finding_pool.rs:186-300` `verify_finding_pool_allocation` | B1 `verify(&resolver)`; `authority` and `purchaser_key` become `KeyId`; the Ed25519 checks at `:206` and `:235-236` are deleted. |
| `SW/finding_pool.rs:151-157` | Deleted; `VerifiedFindingPoolAllocation.envelope_sha256` becomes `body_ref: SignedBodyRef` (F1). |

**`reference-swarm` (map hits 2; prod sites 5).**

| Site | Change |
|---|---|
| `RS/authority.rs:54` keypair field, `:117-118` generate and `did:chio:<hex>` | Holds a `RoleSigner` (Swarm) and a `RoleSigner` (Receipt) built from seeds the example loads; issuer is `did:chio:<KeyId text>`. |
| `RS/authority.rs:186, 215, 244, 269, 320, 333, 447, 507, 510` (sign calls) | Pass the `RoleSigner`. |
| `RS/authority.rs:452-460` trusted keys | A `KeySet` of the example's pinned keys, exposed as a resolver (F9). |
| `RS/budget_receipts.rs:31` | Resolve-then-verify under Receipt (F9). |
| `RS/tests.rs:7` seed `[19; 32]` | `Keypair::from_seed` stays (w1a [W]); nothing asserts signature bytes. |

The Python and shell scripts under `examples/reference-swarm` pass keys to `chio` flags opaquely; no hex-length parsing was found. They change only where `chio-cli` (w6-cli) renames a flag.

**`chio-lineage` (map hits 28; prod sites 12). Lands in w2-sweep-1 (section 2), not w2-sweep-2; its rows are kept here beside the other evidence crates.** Role table row 112: `chio.lineage.frontier-signature.v1` DELETE (D1) [R]. `chio.receipt_lineage_statement.v1` and `chio.receipt.v1` are Receipt (w1b:136 [R]).

| Site | Change |
|---|---|
| `LN/anchor.rs:13` (import), `:18` (schema) | Delete. |
| `LN/anchor.rs:40-60` `SigningState` (`Signed`, `UnsignedSoftDepAbsent`, `UnsignedSignerStubbed`) | Delete the enum. A frontier is unsigned data. |
| `LN/anchor.rs:68-76` `AnchoredFrontier` | Drop the `signing` member; add `deny_unknown_fields`, so a document with a `signing` member refuses. |
| `LN/anchor.rs:285` `pin_frontier(graph, signer_hint)` | `pin_frontier(graph)`; the hint goes. |
| `LN/anchor.rs:323` `pin_frontier_signed`, `:374` `verify_frontier_signature` | Delete. |
| `LN/anchor.rs:447-454` `is_signed` (always false), `is_signed_by` | Delete. |
| `LN/ingest_active_defense.rs:45-59`, `:139-140` | Resolver, Receipt role (F5). |
| `LN/ingest_replay_corpus.rs:199-209`, `:243-251` | Resolver, Receipt role; an unresolved or failing statement leaves the edge `Observed` (F4). |

**`chio-eval-receipt` (map hits 2; prod sites 5).**

| Site | Change |
|---|---|
| `ER/verify.rs:160` `verify_bundle`, `:168` `verify_fixture_bundle` | Both take `keys: &dyn RoleKeyResolver`. |
| `ER/verify.rs:245-285` receipt verify (`decode_signed`, embedded key) | Resolve-then-verify under Receipt (F6). |
| `ER/verify.rs:310-345` bundle "signatures" (`test-sha256` placeholder kind) | Unchanged: they are SHA-256 placeholders, not signatures, and every other kind still refuses. |
| `ER/verify.rs:74` `LOCAL_TEST_RECEIPT_FIXTURE_HASHES` | Unchanged; regenerated at wave 8 with the fixtures (the hashes cover signed fixtures). |

`crates/sdk/chio-eval-receipt/py/` is outside the workspace (root `Cargo.toml:238`); `py/src/lib.rs:9-10` calls `verify_bundle(bundle_json)`. It stops compiling against the new signature and is the wave 7 sdks card's (B11).

**`chio-release-evidence` (map hits 7; prod sites 7).** Role table row 184: `chio.release-qualification-manifest.v1`, Subject [R].

| Site | Change |
|---|---|
| `RE/main.rs:16` `SigningAlgorithm` import | Delete. |
| `RE/main.rs:21-23` schema and `QUALIFICATION_SCOPE` | Unchanged. |
| `RE/main.rs:92-99` seed path checks | Unchanged. |
| `RE/main.rs:138-141` `Keypair::from_seed_hex` | Seed loaded as a Subject `RoleSigner` (the same seed signs `chio.certify.check.v1`, Subject). |
| `RE/main.rs:170-171` sign | B1 `sign(body, &role_signer)`. |
| `RE/main.rs:195-245` `verify` | Requires `--expected-signer <path to pk1. file>`; refuses without it. |
| `RE/main.rs:277-291` `validate_signed_manifest` | `verify_as(&expected.id(), &KeySet::from_untrusted_keys([expected]))`; Ed25519 checks deleted (F7). |

`scripts/qualify-release.sh` (the only caller) writes the public key next to the manifest when it signs and passes it to `--verify`. That script edit is in this commit.

**`chio-replay-gate` (`tests/replay`; map hits 18; prod sites 10).**

| Site | Change |
|---|---|
| `RG/Cargo.toml:22` `ed25519-dalek` | Delete the dependency. |
| `RG/src/driver.rs:29` (import), `:154` (`SigningKey::from_bytes`), `:200` (sign), `:207-215` (`sign`, `signing_key`, `verifying_key`) | The driver derives the issuer as `Keypair::from_seed(test seed)` and exposes only its `KeyId`. The gate signs nothing (gate.rs signs no artifact), so the signing accessors are deleted. |
| `RG/src/driver.rs:256` (expected key hex), `:259` (signature hex) | The expected `KeyId` text; the signature constant goes. |
| `RG/src/gate.rs:638` (issuer hex in the checkpoint golden) | `KeyId` text. The 50 goldens are regenerated by the wave 8 regen card (cutover-wave-items line 268 [R]); until then they carry `#[ignore = "pq-cutover-wave-8"]`. |
| `RG/keys/chio-tee-corpus.pub`, `RG/test-key.seed` | Wave 7 tests deletes the PEM atomically with its script and workflow consumers under B6. The seed moves to the fixtures ML-DSA seed (cutover-wave-items line 268 [R]). |

#### 3.3.3 w2-sweep-3

**`chio-guard-registry` (map hits 37; prod sites 16).** Cutover item (c) and line 292 [R]: the guard Sigstore removal is this card's.

| Site | Change |
|---|---|
| `GR/verify.rs:19` `REKOR_INCLUSION_UNVERIFIED_REASON` | Delete. |
| `GR/verify.rs:24-45` `GuardVerificationKind` | Delete. |
| `GR/verify.rs:191-206` `GuardVerifiedSignature` (`from_sigstore`) | Delete. |
| `GR/verify.rs:210-252` `GuardVerificationReport` (`ed25519_only`, `sigstore_only`, `admits_guard_load`) | Replaced by `GuardModuleAdmission { module_sha256, signer: KeyId }`, private fields. The registry does not verify the module signature (that is `chio-wasm-guards`, w4-guards); the admission is built by the caller's verifier, and the registry refuses it unless `module_sha256` equals the cached module digest and the verified signer matches both config and sidecar. |
| `GR/verify.rs:255-340` `GuardSigstoreVerifier`, `:348-381` `verify_dual_mode`, `:383-389` `require_rekor_inclusion_verified`, `:401-416` `map_attest_error` | Delete. |
| `GR/offline.rs:197-211` (report check and `REKOR_INCLUSION_UNVERIFIED_REASON`) | Pass the same immutable bytes, v2 config sidecar and expected identity to the verifier on every load. The closure returns `GuardModuleAdmission`. A digest mismatch denies with `guard_module_admission_digest_mismatch`. |
| `GR/pull.rs:124-145` `verify_sigstore_bundle_before_cache` | Delete; `GuardPullRequest` loses `sigstore_verifier` and `sigstore_expected_identity`; `GuardPullSigstoreBundleSource` goes. |
| `GR/publish.rs:97-117` `GuardArtifactConfig.signer_public_key` (`ed25519:<base64>`) | Require `signer: KeyId` and `module_signature` containing the exact `SignedWasmModule` object from f2-edge-guards 3.7 in closed `chio.guard.config.v2`. Update the constructor and descriptor writer at :106-179. Retain the three layers. Reject mismatched signer, unknown fields and absent signatures. Keep the wire definition below the W4 loader to avoid a dependency cycle. |
| `GR/cache.rs:26` `CACHE_SIGSTORE_BUNDLE_JSON_FILE`, `:96-99`, `:177-190`, `:220-223` | Delete; retain the exact config bytes through `GR/pull.rs:88` and `GR/cache.rs:89,116-124`. Validate the OCI descriptor digest and size before decoding the closed config. A cache directory that still holds `sigstore-bundle.json` fails `validate_cached_artifact_layout` (no stray file admits or is ignored). |
| `GR/oci.rs:33` `SIGSTORE_BUNDLE_MEDIA_TYPE`, `:191-231` Sigstore error variants, `:275-277` `SigstoreBundleNotFound`, `:495-` `pull_sigstore_bundle_referrer` | Delete. |
| `GR/lib.rs:25-27` (re-export of `chio_attest_verify` types), `:52-56` (verify re-exports) | Delete; export `GuardModuleAdmission`. |
| `crates/guards/chio-guard-registry/Cargo.toml` `pq` feature, `[[test]] cosign_under_crypto_floor`, `chio-attest-verify` dependency | Delete all three. The crate then depends on w2-trust only through `chio-reputation` (feature `marketplace`). |

**`chio-bundle-verify` (map hits 8; prod sites 7).** N4b part 1 (w5v, released [R]) lands at this crate's row and owns `BV/verify.rs:322-352, 395-426, 502-684`, `BV/report.rs:96-135`, `BV/error.rs:45-72`, `BV/bin/chio-verify.rs:72-103` and the trust file. This card owns the rest and the crate's tests (B8 for order).

| Site | Change |
|---|---|
| `BV/package.rs:203-207` `write_package(.., signing_key: &Keypair)` | `signer: &RoleSigner` (Receipt; `chio.evidence_export_commitment.v1` is Receipt, w1b 3.4 [R]). |
| `BV/package.rs:299-317` `sign_envelope` | B1 `sign(body, &role_signer)`. |
| `BV/federation.rs:11-41` `verify_federation_policy` | Takes `&dyn RoleKeyResolver`; the policy body's signer becomes a `KeyId`, resolved under FederationIdentity (F13; cutover-wave-items line 298 [R]; a8q's `TrustedFederationPolicyKeys` [A] becomes that resolver). |
| `BV/verify.rs:86-92` `require_kernel_signer` | Becomes the Receipt-role resolve of the envelope signer `KeyId`. |
| `BV/verify.rs:369` `verify_envelope` | B1 `verify(&resolver)`. |
| `BV/verify.rs:692` `snapshot.validate()` (provenance first) | Unchanged; it keeps its named test (cutover-wave-items line 46 [R]). |
| `BV/verify.rs:736` `receipt.kernel_key != checkpoint.body.kernel_key` | Compare signer `KeyId`s. |

`ReceiptCryptoFloor::AllowHybrid` (`BV/verify.rs:519, 609, 821`) and `tests/hybrid.rs` are removed by a1a before this card [R].

#### 3.3.4 w2-sweep-4

**`chio-finding-market-port` (map hits 0; prod sites 2).** The map regex missed these: `MP/backend.rs:12, 34` (`artifact_signer_key: Option<PublicKey>`) and `MP/lib.rs:123` (`capability_public_key_hex: Option<String>`), `:164-168` (`principal_by_capability_key(.., public_key_hex: &str, ..)`).

| Site | Change |
|---|---|
| `MP/backend.rs:34` | `artifact_signer: Option<KeyId>`; the store resolves it (below). |
| `MP/lib.rs:123, 164-168` | `capability_key: Option<KeyId>`; lookup by `KeyId`. The hosted edge (`chio-finding-hosted-edge/src/auth.rs:636-652` `principal_signer_key`, w4-platform) follows. |

**`chio-finding-market-store-postgres` (map hits 33; prod sites 15).** Deletions in 3.4. Kept:

| Site | Change |
|---|---|
| `PG/replication.rs:502` `append_replication_check`, `:1109-1118` `validate_signed` | Takes a resolver; resolves the check's signer under AttestationAuthority (lead ruling, role-table-ruled lines 443, 454 [R]) (F12). Ed25519 checks deleted. |
| `PG/domain.rs:107`, `:172-180` (`expected_signer: Option<PublicKey>`) | `Option<KeyId>`. |
| `PG/domain.rs:858-875` (penalty, `chio.registry.market-penalty.v1`, GovernanceAuthority [R]), `:970-979` `parse_signed` → `chio_finding::verify_pinned_envelope` | `envelope.verify(&resolver)` per w2e-2's `chio-finding` API; the role comes from the registry for the schema. |
| `PG/domain.rs:908-930` `parse_authenticated_delivery` (`kernel_key` compare, `:925` embedded verify), `:955-956` | Resolve-then-verify the receipt under Receipt. |
| `PG/transactions.rs:238-265` `accept_delivery(.., expected_kernel_key: &PublicKey)` | `expected: &KeyId` plus resolver. |
| `PG/auth.rs:154-170` `get_principal_by_capability_key` (`:162` weak-key check), `:955` | Lookup by `KeyId`; weak-key checks deleted. |
| `PG/domain.rs:55-80` `HostedCommerceSettlementPacket` | Reuses `chio.commerce.settlement-packet.v1` (f2 F16 [R]). Left as is here; the freeze item is f2's. |

**`chio-finding-worker` (map hits 17; prod sites 8).**

| Site | Change |
|---|---|
| `FW/protocol.rs:9, 71-135` capability schema, body, `sign_job_capability`, `verify_job_capability` | Delete (3.4). |
| `FW/protocol.rs:326-345` `capability` members of `FindingWorkerJobPayload` and `FindingWorkerRequest` | Delete; the binding fields move per B4. |
| `FW/protocol.rs:400-445` `validate_authorized`, `authorized_attempt_limit`, `authorized_job_payload` | Bind to the store row (`HostedMarketJob` tenant, job id, `payload_sha256`) and the attempt limit per B4; no signature. |
| `FW/executor.rs:80, 101-102` `capability_authority` and its Ed25519 checks | Delete. |
| `FW/executor.rs:264, 283` `signer: Arc<dyn SigningBackend>` | `Arc<RoleSigner>`, role AttestationAuthority; one key per worker, loaded from its seed and enrolled before first use, never generated (role-table-ruled lines 455, 461 [R]). |
| `FW/protocol.rs:746` `sign_attested_result` | `&RoleSigner`; refuses another role. |
| `FW/protocol.rs:754-768` `verify_attested_result(.., expected_signer: &PublicKey)` | `verify(&resolver)` under AttestationAuthority, then `validate_for(request)`. |
| `FW/executor.rs:466-477` (self-verify after signing) | Delete the self-check (F11). The consumers (`chio-finding-market-canary/src/main.rs:1115`, w6-products) verify with a resolver. |

**`chio-finding-market-migrator` (map hits 0; prod sites 0).** No change; builds on the stack.

**`bilateral-invocation` (map hits 2; prod sites 4).**

| Site | Change |
|---|---|
| `BI/lib.rs:48-49` `Keypair::generate()` (origin, tool host) | Seeded keys wrapped in `RoleSigner`s per w2d's API [U]. |
| `BI/lib.rs:66-76` `PinnedPeer { public_key }` | Per w2d (`KeyId` or resolver) [U]. |
| `BI/lib.rs:107-118` `InProcessCoSigner::new`, `tool_host_keypair` | Per w2d [U]. |
| `BI/lib.rs:191` `sample_receipt` signs a receipt | `ReceiptSigner` (w2c). |

### 3.4 Deletions and Step 1

Step 1 (README "Deletion Step 1" [R]) was run by the author for each id below; the worker re-runs it on the stack and records the result in the PR body.

| Id | Ruling | Step 1 result | Deleted here | Left for |
|---|---|---|---|---|
| `chio.signed-watermark-envelope.v1` | D1 (row 215) | Signer and verifier only in `DC/watermark.rs`. `DecoyTripwireDetectorPort` (`chio-security-kernel/src/tripwire.rs:103-140`) is not constructed in `chio-control-plane`, `chio-cli` or `chio-kernel`. `chio-conformance/tests/active_defense.rs:31` imports registry types only. Vectors `crates/tooling/chio-conformance/vectors/security/watermark/v1.json`, `v1-rejections.json` are read only by `chio-decoy/tests/watermark_vectors.rs:16, 18, 148`. The reachability rows at `chio-kernel/src/authority/replication.rs:55, 314, 323, 327, 377` are a different `ENVELOPE_SCHEMA` (`chio.authority-snapshot.v1`), not this id. No production signer or verifier: deletion proceeds. | `DC/watermark.rs`, `DC/lib.rs` exports, tests `watermark.rs`, `watermark_vectors.rs`, the watermark parts of `registry_key_rotation.rs`, both vector files, the xtask `signed_fixtures.rs` "watermark conformance vector" step (shared file, 3.5) | `DecoySurface::SignedWatermark` and the two watermark ports (`chio-security-types`), tripwire kind (w4-sweep), store (w5-store-sqlite), spec and registry lines (skeleton section 5 list) at the freeze |
| `chio.lineage.frontier-signature.v1` | D1 (row 112) | Signed and verified only in `LN/anchor.rs`; no caller outside the crate. `chio-cli/src/lineage.rs:118` reads `AnchoredFrontier` for `chio lineage roots` (no signature use); `:133` is a test. Deletion proceeds. | 3.3.2 rows; tests `anchor.rs:601, 618, 635` and `tests/anchor_pinning.rs:85` | spec and registry lines at the freeze |
| `chio.declassification-grant.v1` (verifier branch) | D2 (row 70) | Production verifier: `chio-control-plane/src/security/adapters/flow_policy.rs:96-120`, under operator-configured keys, so not caller-supplied (not a live bug). No production signer. D2: deletion proceeds. | `FL/declassification.rs:305-312` and its tests | Core type and signer (`chio-core-types`, w1a follow-up per the shared-definitions rule), control-plane branch (w5-control-plane), kernel sites (`caller_execution.rs:35`, `nested_tool_call.rs:18`, `recovery/request_review.rs:46`, `runtime.rs:119`, `wrapper_refusals.rs:10`; w3a), `chio-store-sqlite` `native_egress.rs:47`, `chio-conformance` `tests/active_defense.rs` |
| `chio.finding.worker-capability.v1` | D2 (steward) | No production signer (`sign_job_capability` only at `FW/protocol.rs:888`, test). Production verifier: `FW/service.rs:203` → `executor.rs:319` → `protocol.rs:438`, key from operator config: not caller-supplied. D2: deletion proceeds. It removes the worker's job gate, so B4 must be ruled before merge. Public API removed: `sign_job_capability`, `verify_job_capability` (`FW/lib.rs:21`); PR body lists them for the OWNER-QUESTIONS 19 cuts table. | 3.3.4 rows | none |
| The 12 hosted-store ids: `hosted-journal-checkpoint`, `archive-manifest`, `legal-hold`, `restore-verification`, `quota-alert`, `gc-receipt` (`PG/retention.rs:250, 464, 596, 690, 752, 797`); `hosted-principal-lifecycle` (`PG/auth.rs:91`); `hosted.aggregate-checkpoint` (`PG/checkpoints.rs:44`); `hosted-sqlite-import-batch` (`PG/import.rs:118`); `hosted-replication-event` and `principal-replication-event` (`PG/replication.rs:324, 426`, called only from `import.rs:139, 146`); `hosted-authority-transition` (`PG/replication.rs:763`) | D1 (steward: "finding hosted store (12) D1 Accepted" [R]) | None of the 12 entry points is called from `crates/products`, `chio-control-plane/src`, `chio-finding-hosted-edge` or `chio-finding-worker`. The only store calls from products are `append_replication_check` (kept), `authority_state` and `target_projection_sha256` (`chio-finding-market-server/src/main.rs:355, 368, 393`). Deletion proceeds. | `PG/retention.rs` (whole module), `PG/checkpoints.rs` (whole module), `PG/import.rs` (whole module), `PG/auth.rs:91-133` and `:668-728` `validate_principal_lifecycle_event`, `PG/replication.rs:324-425, 426-501, 763-` and their validators; their tests in `tests/postgres_store` | SQL tables in `chio-finding-market-migrations` (B5); the ids' registry rows at the freeze |

`hosted-canary-observation` is D2 [R] but its code is not in these crates; it is not deleted here. `chio.swarm.route-plan-receipt-signature.v1` (row 217, D2) is in `chio-transaction-passport`, not here.

### 3.5 Shared files (edited here, owned elsewhere)

| File | Owner | What this card does |
|---|---|---|
| `xtask/src/signed_fixtures.rs` (watermark step, about `:413-428`) | w3x | Deletes the step in commit 1b; w3x is told. |
| `crates/tooling/chio-conformance/vectors/security/watermark/` | w5-tooling | Deletes the two files (their only reader is deleted here). |
| `scripts/qualify-release.sh` | release scripts | Passes `--expected-signer` (3.3.2). |
| `crates/core/chio-core-types/src/signed_artifact/roles.rs` `IDS_DELETED_PENDING_REMOVAL` | w1b | Removes `chio.lineage.frontier-signature.v1`, `chio.finding.worker-capability.v1` and the 12 hosted ids when their last code goes here. The watermark and declassification entries stay until their last users go. |

### 3.6 Consumers that stop compiling (fixed by their owners)

- `chio-cli` (w6-cli): swarm signers (`chio-cli/src/cli/process_host/swarm/graph.rs:151` [R]) and the `graph_sha256` it passes; guard publish and `doctor/cosign.rs`; `chio lineage roots`.
- `chio-kernel` (w3a-0) and `chio-store-sqlite` (w5-store-sqlite): pool ledger key type (F1).
- `chio-security-kernel` (w4-sweep): watermark port users.
- `chio-control-plane` (w5-control-plane): `verify_declassification` caller, `write_package` signer, federation policy resolver.
- `chio-finding-market-server`, `chio-finding-market-canary`, `chio-finding-worker-daemon` (w6-products); `chio-finding-hosted-edge` (w4-platform).
- `crates/sdk/chio-eval-receipt/py` (wave 7 sdks).

## 4. Plan corrections (skeleton or plan versus code; the code wins)

1. `deleted-id-reachability.md` row for the watermark id lists `chio-kernel/src/authority/replication.rs:55, 314, 323, 327, 377`. Those are a different constant named `ENVELOPE_SCHEMA` (`chio.authority-snapshot.v1`).
2. Skeleton 2.6 cites the declassification branch "through `engine.rs:714`". `:714` is inside the test module (from `:490`); the production re-check is `FL/engine.rs:309-315`.
3. Skeleton section 6 says `witness_issuer_public_key` accepts only `did:chio:` plus 64 hex. It also accepts a bare issuer (F3).
4. Skeleton section 6 found no reader of `RG/keys/chio-tee-corpus.pub`. The readers are `scripts/pull_tee_corpus.py:25, 209-235` and `.github/workflows/chio-replay-gate.yml:93-98` (F8).
5. Skeleton 2.13 and the map give `chio-finding-market-port` 0 hits. It has 2 key sites the regex does not catch well (`MP/backend.rs:12, 34`) plus a hex key field (`MP/lib.rs:123`).
6. Skeleton section 6 (wave of the guard Sigstore removal): settled by cutover-wave-items line 292: this card, wave 2.
7. Kani rebuild (cutover-wave-items line 8): none of the 26 crates appears in `.kani/harnesses.toml` (its crates: chio-anchor, chio-attest-verify, chio-credit, chio-decision-model, chio-fixed, chio-kernel-core, chio-open-market, chio-predicate-dag, chio-security-types, chio-web3, chio-weights). Nothing to rebuild here.
8. The required test `correctly_signed_module_is_admitted` (cutover item (c)) runs "through the registry path and through the local sidecar path". The module signature verifier is in `chio-wasm-guards` (w4-guards) and the publisher in `chio-cli` (w6-cli). This card cannot run that test end to end; it provides the registry half (section 7) and the full test is w4-guards' (B7).
9. Map rule 4 as amended by the steward's F-d ruling (w3a-0 [R]): dev-dependencies belong to the package, so no test target of a crate with a later-wave dev-dependency builds early. Section 5 applies it.

## 5. Dependencies and dev back edges (map rule 4, as amended)

Waits: section 2 table. The three back edges that touch this card:

| Edge | Handling |
|---|---|
| `chio-core-types` (w1a) needs `chio-semantic-contracts` in tests (`tests/recovery_contracts.rs`, `tests/recovery_semantic_contracts.rs`) | w2-sweep-1 re-runs `cargo test -p chio-core-types --tests` in its acceptance once `chio-semantic-contracts` compiles. |
| `chio-finding-market-store-postgres` (w2-sweep-4) needs `chio-secret-broker` (w5-security) (used by `examples/agent_jobs`) | w2-sweep-4 commits `--lib` and clippy green, plus the lane probe with `chio-secret-broker` dropped from a scratch manifest (never committed; results in the PR body) running `--test postgres_store`. w5-security re-runs every target of the store. |
| `chio-quarantine` (w2-sweep-1) needs `chio-kernel` (w3a-0) (`src/executor_proof.rs:190` inside `#[cfg(test)]`; `tests/response_dispatch.rs:3`; `tests/response_simulation_projection.rs:10`) | The lib-test build itself needs `chio-kernel`, so w2-sweep-1 commits `cargo build -p chio-quarantine --lib` and clippy `--lib` green, plus the lane probe for the test targets that do not import `chio_kernel`. w3a-0 re-runs every target. |

No `cfg` gate or feature is added to hide a test.

### 5.1 Entries for the deferred test targets ledger (`crate-migration-order.md`)

Exact targets, read from each crate's `tests/` folder and `Cargo.toml` on `origin/main`. The landing card copies these into the ledger rows and adds its lane probe results.

| Crate | Deferred targets (cannot run in the committed tree) | Lane probe runs (later-wave dev-dependency dropped) | Cannot run even in the probe | Blocked by | Re-run owner |
|---|---|---|---|---|---|
| `chio-quarantine` (w2-sweep-1 lands it) | lib unit tests; `tests/correlation.rs`, `response_dispatch.rs`, `response_dry_run.rs`, `response_executor.rs` (with its `response_executor/` modules), `response_scheduler.rs`, `response_simulation_projection.rs`, `rules.rs`, `state_machine.rs` | `correlation`, `response_dry_run`, `response_executor`, `response_scheduler`, `rules`, `state_machine` | lib unit tests (`src/executor_proof.rs:185-190`, `#[cfg(test)]` imports `chio_kernel`), `response_dispatch` (`:3`), `response_simulation_projection` (`:10`) | `chio-kernel` | `w3a-0` (PR-B) |
| `chio-finding-market-store-postgres` (w2-sweep-4 lands it) | lib unit tests; `tests/postgres_store.rs` (`required-features = ["postgres-integration"]`); `tests/worker_lease_api.rs`; example `examples/agent_jobs` | lib unit tests, `worker_lease_api`, `postgres_store` with `--features postgres-integration` where the lane has a PostgreSQL service (otherwise recorded as not run) | example `agent_jobs` (its `main.rs`, `adapter.rs`, `fault.rs` import `chio_secret_broker`) | `chio-secret-broker` | `w5-security` |
| `chio-core-types` (row opened by w1a) | all test targets and benches | not applicable | none | `chio-semantic-contracts` | **w2-sweep-1**: runs `cargo test -p chio-core-types --all-targets` and `cargo bench -p chio-core-types --no-run` in the committed tree once `chio-semantic-contracts` builds (the two targets that import it: `tests/recovery_contracts.rs`, `tests/recovery_semantic_contracts.rs`), and marks the row `cleared` with its commit |

Overlaps: N4b part 1 (w5v) on `chio-bundle-verify` (B8). a8q [A] adds `TrustedFederationPolicyKeys` and bundle-verify tests; this card rebases onto it if it lands first. a1a removes `AllowHybrid` first.

## 6. Must not change

- `chio.decoy-private-envelope.v1` (AEAD) and the decoy registry's HMAC index keys.
- `compute_finding_pool_allocation_id` (body only).
- `verify_recovery_declassification` behaviour, apart from the role-resolved key.
- `chio-bundle-verify` provenance-first check (`BV/verify.rs:692`) and the functions N4b owns.
- `chio-eval-receipt` Production mode refusing every non-fixture bundle.
- The SHA-256 corpus pins in `scripts/pull_tee_corpus.py`.
- Hosted domain replay protection: `expected_revision`, `expected_event_sha256` (`MP/backend.rs:28-32`).

## 7. Tests

Names are new tests unless marked. One negative test per security property; the property is in brackets.

**w2-sweep-1**
- CR-2 evidence from w1b plus local verifier tests: each of the four recovery role sets (including CR-7) accepts its own valid fixture and rejects all three other roles, all twelve ordered mismatches. Refuse cross-role key reuse and unresolved signers before verification. Test that a valid key in the correct role but on the wrong semantic route is also rejected.
- `chio-decoy`: `registry_refuses_signed_watermark_surface` [deleted id unreachable].
- `chio-flow/src/recovery_authority.rs`: `coverage_digest_survives_resigning`, `coverage_digest_binds_signer_and_body`, `coverage_rejects_duplicate_principal_issuer` and `coverage_matches_xtask_vector`. Add `coverage_rejects_missing_extra_or_ambiguous_refs`, `coverage_rejects_wrong_domain` and `coverage_does_not_count_unverified_proofs`. Require the shared w1a+ T2-10 helper before landing this path. Independently verify the vector after w3x generates it.
- `chio-flow`: `recovery_declassification_with_unknown_key_id_is_refused`, `recovery_declassification_signed_by_a_resolver_key_of_another_role_is_refused` [role pinning], `recovery_declassification_with_altered_grant_is_refused` [integrity], `recovery_declassification_verifies_under_resolved_key` (positive).
- `chio-semantic-contracts`: `semantic_artifact_with_unresolvable_signer_is_refused`, `publisher_root_equal_to_operator_root_is_refused` (existing rule, kept), `semantic_artifact_signed_by_operator_key_on_a_publisher_route_is_refused` [confused deputy].
- `chio-recovery`: `explanation_report_with_unknown_signer_is_refused`, `explanation_report_body_changed_after_signing_is_refused`.
- Two signings of one body (hedged) both verify: `recovery_grant_two_signings_both_verify` [no determinism assumption].

**w2-sweep-2** (the `chio-lineage` tests run in w2-sweep-1)
- `chio-swarm-authority`: `task_graph_signed_by_non_swarm_signer_is_refused_before_signing` [role]; `issuer_not_a_did_chio_key_id_is_refused` (F3); `empty_witness_resolver_is_refused`; `task_graph_from_unresolved_issuer_is_refused`; `graph_ref_ignores_signature_bytes` and `witness_chain_ref_ignores_hop_signatures` (F2) [identity over bodies]; `continuation_token_bound_to_graph_survives_re_signing`; `continuation_token_for_another_graph_body_is_refused` [replay]; `pool_allocation_body_ref_ignores_signature_bytes` (F1); `pool_allocation_signed_by_another_role_is_refused`.
- `reference-swarm`: `budget_receipt_from_unpinned_key_is_refused` (F9).
- `chio-lineage`: `anchored_frontier_with_signing_member_is_refused` [deleted format]; `replay_statement_from_unpinned_key_stays_observed` (F4); `active_defense_statement_from_unknown_key_is_refused` (F5).
- `chio-eval-receipt`: `receipt_from_unresolved_signer_is_refused` (F6); `production_mode_refuses_fixture_kind` (existing behaviour, named).
- `chio-release-evidence`: `verify_without_expected_signer_is_refused`, `manifest_signed_by_another_key_is_refused` (F7).
- `chio-replay-gate`: `driver_exposes_issuer_key_id_only` (positive); goldens `#[ignore = "pq-cutover-wave-8"]`.

**w2-sweep-3**
- `chio-guard-registry`: `admission_for_another_module_digest_is_refused`; `leftover_sigstore_bundle_fails_cache_layout`; `config_without_key_id_signer_is_refused`, `config_requires_signed_module_and_matching_signer`, `config_descriptor_round_trips_through_cache`, `offline_rejects_stale_admission_for_changed_bytes`; `pull_has_no_sigstore_mode` (compile-level: the request type has no Sigstore member; asserted by the grep gate). The registry half of `correctly_signed_module_is_admitted`: `admission_with_matching_digest_loads` (positive). The end-to-end test and the seven refusal tests of item (c) are w4-guards'.
- `chio-bundle-verify`: `federation_policy_signed_by_unresolved_key_is_refused` (F13); `federation_policy_signed_by_receipt_key_is_refused` [role]; `export_envelope_signed_by_checkpoint_role_is_refused`; `lineage_snapshot_provenance_checked_first` (existing test, named per item line 46).

**w2-sweep-4**
- Store: `replication_check_signed_by_unenrolled_key_is_refused` (F12); `replication_check_signed_by_receipt_role_key_is_refused` [role]; `delivery_receipt_from_unresolved_kernel_key_is_refused`; `penalty_signed_by_non_governance_key_is_refused`; `stale_expected_revision_is_refused` (existing, named) [replay].
- Worker: `attested_result_signed_by_non_attestation_role_is_refused`; `attested_result_for_another_request_is_refused` [binding]; `job_row_digest_mismatch_is_refused` (B4 binding); `job_attempt_over_limit_is_refused`.

**Deleted tests** (each line names its id):
- `crates/security/chio-decoy/tests/watermark.rs`, `tests/watermark_vectors.rs`, watermark cases of `tests/registry_key_rotation.rs` (`chio.signed-watermark-envelope.v1`, D1).
- `LN/anchor.rs` tests at `:601, 618, 635`; `crates/observability/chio-lineage/tests/anchor_pinning.rs` signature cases (`chio.lineage.frontier-signature.v1`, D1).
- `FL` tests of `verify_declassification` (`chio.declassification-grant.v1`, D2).
- `crates/guards/chio-guard-registry/tests/cosign_under_crypto_floor.rs`, `cosign_verify_paths.rs`, `oci_referrer_sigstore.rs` (Sigstore removal, item (c)); the dual-mode cases of `offline_and_dual_mode.rs`.
- `FW/protocol.rs` capability tests from `:823` (`chio.finding.worker-capability.v1`, D2).
- `crates/platform/chio-finding-market-store-postgres/tests/postgres_store` cases for the 12 hosted ids (D1).
If any of these is a guarded regression test, its line in the PR body carries `refs #2054`.

## 8. Acceptance evidence

Per split card, on the lane:
1. `cargo test -p <crate>` for each crate of the part, except the two back-edge crates (section 5: `--lib`, clippy, lane probe). w2-sweep-1 also runs `cargo test -p chio-core-types --tests`.
2. `cargo clippy -p <crate> --all-targets -- -D warnings` where the targets build; `--lib` for the back-edge crates.
3. Grep gates that must print nothing (run on the branch head):
   - `git grep -n -E 'Keypair|SigningBackend|SigningAlgorithm|is_weak_ed25519|verify_integrity_embedded_key|ed25519' HEAD -- <the part's crate folders>` (except `Keypair::from_seed` and `Keypair::generate` in test code, which the PR lists line by line).
   - w2-sweep-1: `git grep -n -E 'watermark::|WatermarkIssuer|verify_declassification\b|frontier-signature|pin_frontier_signed|is_signed_by' HEAD -- crates/security/chio-decoy crates/security/chio-flow crates/observability/chio-lineage`.
   - w2-sweep-2: `git grep -n -E 'envelope_sha256|ed25519-dalek' HEAD -- crates/kernel/chio-swarm-authority tests/replay`.
   - w2-sweep-3: `git grep -n -i -E 'sigstore|rekor|cosign|chio_attest_verify' HEAD -- crates/guards/chio-guard-registry`. Allow only the named negative tests in section 7 and their rejected filename fixtures after checking each hit is test-only. Production must reject stray files using the closed layout. Also require positive hits for `git grep -n module_signature HEAD -- crates/guards/chio-guard-registry/src/publish.rs` and the descriptor round-trip test.
   - w2-sweep-4: `git grep -n -E 'hosted-journal-checkpoint|archive-manifest|legal-hold|restore-verification|quota-alert|gc-receipt|hosted-principal-lifecycle|aggregate-checkpoint|sqlite-import-batch|replication-event|authority-transition|worker-capability' HEAD -- crates/platform/chio-finding-market-store-postgres crates/platform/chio-finding-worker`.
4. Gates that must print at least one line: `git grep -n 'AuthorityRole::Swarm' HEAD -- crates/kernel/chio-swarm-authority/src`; `git grep -n 'AuthorityRole::AttestationAuthority' HEAD -- crates/platform/chio-finding-worker/src crates/platform/chio-finding-market-store-postgres/src`; `git grep -n 'AuthorityRole::FlowRecovery' HEAD -- crates/security/chio-flow/src`, `git grep -n 'AuthorityRole::FlowRecovery' HEAD -- crates/security/chio-recovery/src`, `git grep -n 'AuthorityRole::SemanticRootRecovery' HEAD -- crates/security/chio-semantic-contracts/src`.
5. PR body: Step 1 result per deleted id; the list of hand-edited files; lane probe results.

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | Every signed id keeps its schema id and role (3.3). New digests are versioned: `chio.swarm.task-graph-ref.v1\0`, `chio.swarm.witness-chain-ref.v1\0`; B1's `chio.signed-body-ref.v1\0`. Recorded at the freeze. |
| 2 | Identity over bodies | F1, F2 closed by body refs; tests `graph_ref_ignores_signature_bytes`, `witness_chain_ref_ignores_hop_signatures`, `pool_allocation_body_ref_ignores_signature_bytes`. |
| 3 | Hedged signing | No test compares signature bytes; `recovery_grant_two_signings_both_verify`, `continuation_token_bound_to_graph_survives_re_signing`. Replay-gate goldens carry only the issuer id. |
| 4 | Constant time, zeroize | Signature and MAC checks are in w1a and the AEAD crate. `RegistryKey` is `Zeroizing` (`DC/registry.rs:50-51`), unchanged. No secret in `Debug` added. |
| 5 | Fail closed | Empty resolver, unknown id, role mismatch each refuse (tests per crate). Eval-receipt Production stays refuse-all. Worker without B4 binding refuses. |
| 6 | Negative test per property | Section 7. |
| 7 | Illegal states | `KeyId` instead of hex strings (F5) and `PublicKey` members; `GuardModuleAdmission` with private fields; `SigningState` deleted; role constants, not inputs. |
| 8 | No TOCTOU | One resolve-then-verify call per artifact (F14); the verified value (`VerifiedExport`) is the one used; guard admission bound to the cached module digest. |
| 9 | Replay, downgrade, confused deputy | Replay: tokens bound to graph body refs; hosted revision checks kept. Downgrade: no algorithm field, Sigstore path deleted. Confused deputy: role per verifier; operator and publisher roots distinct; B1 enforces the CR-2 role split. |

## 9. Unverified and blocked

Unverified [U]:
- w2d's final API for `InProcessCoSigner`, `PinnedPeer` and the tool-host signer (bilateral-invocation rows).
- `chio-cli` swarm callers beyond the one row cited.
- The exact w2e-2 `chio-finding` verify API name that replaces `verify_pinned_envelope`.
- Which `postgres_store` cases touch the 12 ids (the worker lists them).

Blocked or needing a ruling:
- **B1. CR-2 approved.** Replace the single Recovery variant in the 33-role baseline (`4a714068aa`) with three distinct roles, yielding 35 before CR-7. The separate `AuthorityRecovery` for CR-7 brings the recovery checkpoint to 36. B3 then adds three channel roles. Of the original 20 Recovery rows, the six semantic rows and scoped endorsement become `SemanticRootRecovery`, key-log event becomes `KeyLogRecovery`, and the other twelve (including the explanation pair) become `FlowRecovery`. w1b owns the registry and pairwise refusal tests. w2-sweep-1 consumes the split and w2a owns the key-log verifier. Require distinct `RoleKeyResolver` sets and preserve per-route pins within each role.
- **B2. `signed_authority!` macro form.** Does the B1 envelope ruling extend to the macro (`authority_key: PublicKey` to `signer: KeyId`)? Owner w1a. This card works with either (3.3.1).
- **B3. `RoleKeyDigest` versus `KeyId`.** Semantic routes key on `RoleKeyDigest` (`chio-security-types/src/semantic/package.rs:168-171`, from `semantic_key_digest`, `chio-core-types/src/recovery/semantic.rs:117`). Recommended: replace with `KeyId`. `chio-security-types` is w1-sweep's (released); the steward names the commit's owner.
- **B4. What gates a worker job after the capability goes.** Recommended: the store row is the authority (the authenticated enqueue writes tenant, job id and `payload_sha256`); the worker checks the payload digest against the row and takes `max_attempts` from worker config. Steward or chio-lead to confirm before w2-sweep-4 merges.
- **B5. Hosted SQL tables.** Drop the twelve obsolete tables in a migration with w2-sweep-4, coordinating the shared `chio-finding-market-migrations` files with w1-sweep.
- **B6. Replay corpus integrity.** Wave 7 tests removes the PEM, manifest signature check and workflow flag together, subject to the pin requirements below.
- **B7. Guard config and the admit test.** `chio.guard.config.v1` gets a `KeyId` signer: version bump at the freeze. The end-to-end `correctly_signed_module_is_admitted` is placed with w4-guards, which needs this card's `GuardModuleAdmission`.
- **B8. Order with N4b part 1** on `chio-bundle-verify`. Recommended: N4b part 1 stacks on w2-sweep-3.
- **B9. Federation policy body.** `FederationPolicyDocument.body.signer_public_key` is a `chio-core-types` type (w1a); its `KeyId` form is a freeze item (cutover-wave-items line 298).
- **B10. Codemod.** Apply w2e-1 first at any site needing its envelope codemod.
- **B11.** `chio-eval-receipt/py` is outside the workspace; the wave 7 sdks card owns it.

## Steward review (2026-12-12)
**Accepted:**
- the four-card split, with the w2-trust B4 order (lineage in w2-sweep-1, before w2-trust-4; w2-sweep-3 after w2-trust-3 and w2-trust-1);
- every Step 1 result;
- the ledger targets (copied into the map's ledger);
- the F1 to F14 fixes (body refs for the pool ledger and swarm digests, role-pinned verifiers, a DID-only witness issuer).

Blocks:
- **B1.** CR-2 approved as specified above. w2-sweep-1 waits for w1b to deliver the split.
- **B2.** YES: the B1 envelope ruling covers the `signed_authority!` macro. It is part of the w1a+ layer.
- **B3.** KeyId is the only key identity. chio-security-types semantic routes carry the KeyId hex in a text field (the crate cannot depend on chio-core-types), and `RoleKeyDigest` is deleted.
- **B4.** APPROVED: once the worker capability is deleted, a job is gated by its store row (issued by the market server), the payload digest bound in the row, and an attempt limit from config. The worker refuses a job whose payload digest differs from the row. Test: `job_with_a_payload_digest_differing_from_its_row_is_refused`.
- **B5.** The hosted SQL tables for the 12 ids are DROPPED by a migration (no dead data, the chio-process rule).
- **B6.** APPROVED only with SHA-256 pins in the reviewed Git tree (`tests/replay/corpus_pins.toml`, verified at `2949907fc5`). No downloaded manifest may supply or replace the expected hashes. The checked-in unpublished zero hashes grant no integrity evidence. Require positive verification against a real reviewed pin and refusal of an altered asset, missing pin, all-zero published pin, or substituted downloaded digest. Owner: wave 7 tests.
- **B7.** APPROVED: the `chio.guard.config` version bump, and the end-to-end admit test moves to w4-guards. G1 approved at 23:43 ET. Require the embedded signed module object and fresh byte verification for every load and reload. A matching descriptor or previous admission alone cannot authorize execution.
- **B8.** APPROVED: N4b stacks on w2-sweep-3.
- **B9.** At the freeze (noted).
- **B10.** The codemods in `plan/tools/codemods` (w3a-0) exist now. w2e-1's envelope codemod comes first if a site needs it.
- **B11.** `eval-receipt/py` goes to w7-sdks.

**Plan correction accepted:** the reachability row for the watermark id cites a different constant in chio-kernel (`replication.rs`, authority-snapshot). That hit is noise.
