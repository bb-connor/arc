# skel-w5-store-sqlite: chio-store-sqlite cutover (wave 5)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Historical source observations. The 23:43 ET lead rulings and [SQLite implementation card](w5-store-sqlite.md) govern the target. Preserve this inventory as source evidence.

All paths below are relative to `crates/platform/chio-store-sqlite/` unless they are written in full. Every line was read with `git grep`, `git ls-tree` or `git show` on `origin/main` `2949907fc5`, scoped to this crate's folder. Nothing was built or run.

## 1. Crates

| Crate path | Purpose | Owning card |
|---|---|---|
| `crates/platform/chio-store-sqlite` (1,030 tracked files) | "SQLite-backed persistence, query, and report implementations for Chio" (`Cargo.toml` description) | No single card. Parts are owned by existing cards, listed below. This skeleton covers the rest. |

Ownership map: `crate-migration-order.md:225` assigns `chio-store-sqlite` (step 18, wave 5) to `w5-store-sqlite`, the only crate in this family.

Parts already owned by existing cards (this skeleton lists them only for reference):

- **a1a** (`a1a-delete-floors-features.md:198-211`): `Cargo.toml:17` (the `pq` feature), `src/receipt_store.rs:20` (floor import), `src/receipt_store/support/receipt_verify.rs:99-106, 133-140` (`ReceiptCryptoFloor::AllowHybrid`), and the test files listed there.
- **a1b** (`a1b-delete-alt-key-types.md:49`): `tests/finding_pool_ledger.rs` blocks 1087-1105 and 1133-1153.
- **a2** (`a2-route-signers.md:88-95`): context literals at `src/receipt_store.rs:2254-2256` and `src/receipt_store/support/checkpoint_validate.rs:862-864, 1229-1231`. `create_next_receipt_checkpoint(&self, max_batch, keypair: &Keypair)` is left on `&Keypair` by a2 (ruling at `a2-route-signers.md:256`).
- **a8ab** (`a8ab-receipt-admission-enrolled-kernel-keys.md:18`): names the store's admission check (`receipt_verify.rs:91-121`, verifies under the receipt's own embedded `kernel_key`) as context; a8ab's change is in the control plane.
- **a8c** (`a8c-entropy-misuse.md:84-85`): random test public keys and "seed-persistence sites" in this crate.
- **a8n** (`a8n-shared-handle-store.md:127-178`): new file `src/handle_store.rs` and `lib.rs` exports. No crypto.
- **a5** (`a5-gates-report-only.md:150, 212`): the `pq` feature declaration and the `frost-ed25519` dependency (`Cargo.toml:90`, in the dev-dependency block that starts before line 81).
- **w2c** (`w2c-kernel-core.md:188, 203`): the `verify_integrity_embedded_key*` checkpoint functions are deleted in chio-kernel-core; "chio-store-sqlite (wave 5; 15 call sites)" move to a resolver. This skeleton counts 16 free-function call sites (section 2.6).
- **w2d** (`w2d-federation-quorum-roster.md:235`): `src/frost_store/` (16 files) becomes `quorum_store`; `ceremony/`, `signer*`, `connection_recovery.rs` custody and the round-2 inbox are deleted; `channel_release_publisher_store*`, `tests/frost_*.rs`, `tests/support/frost_*.rs`. Wave 5.
- **w3a** (`w3a-kernel-authorities.md:111`): pass the owned thread-safe issuance provider through `create_next_receipt_checkpoint` and `enable_background_checkpoints` to the writer (`src/receipt_store.rs:3860-3863`, `src/receipt_store/support/store_impl.rs:846,873`). Borrow a fresh signer and obtain an independently verified Receipt-role log head on every batch and retry. Never cache either across rotation.
- **w3s** Part B (`w3s-sealer-process.md:14, 167, 296`): the receipt-log head source reads this store directly (`store_impl.rs:858`). It opens when the wave-5 frontier row for this crate is green.
- **a7i** (`a7i-trust-web-listener.md:413, 445`): read-only references to `finding_status_store/trusted_time.rs:23-42` and `finding_market_store.rs`. No crypto.

## 2. Crypto sites on origin/main

Patterns used (production code only; files under `tests/`, `*_tests.rs`, `*_tests/`, `tests.rs`, `test_support`, `benches/` and inline `#[cfg(test)] mod ... {}` blocks were dropped): `Keypair::generate|Keypair::from_seed|from_seed_hex|seed_hex|PublicKey::from_hex|Signature::from_hex|::sign\(|\.sign\(|sign_wrapped|sign_change|verify_wrapped|verify_signature|\.verify\(|verify_[a-z_]+\(|aggregate_frost_authorization|create_frost_signature_share|prepare_frost_signer|load_signer_key_package|build_checkpoint|SigningBackend|Ed25519Backend|current_keypair|local_keypair|transport_key|sha256_hex`, then `(\.|::)(verify|sign|seal)_[a-z_]+\(` to find missed APIs. Store-invariant checks named `verify_*` (owner fences, coverage, row shape) were read and dropped. No direct `ed25519_dalek`, `p256`, `p384`, `ecdsa` or `ring::` use exists in this crate's `src/`; all signing goes through `chio_core` (`chio-core-types`), `chio-kernel`, `chio-kernel-core` and `chio-federation` APIs.

Totals: 112 production site rows below (a row with several line numbers counts once per line).

### 2.1 Capability authority (`src/authority.rs`, `src/authority/`)

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/authority.rs:82` | key-gen | `Keypair::generate()` (bootstrap authority key on first open) | |
| `src/authority.rs:97-98` | key-gen | `INSERT INTO authority_state (seed_hex, public_key_hex, ...)` with `bootstrap.seed_hex()`: the private seed is stored as hex text in SQLite | |
| `src/authority/schema.sql:3` | key-load | `authority_state.seed_hex TEXT NOT NULL` (no length check) | |
| `src/authority.rs:116` | key-load | `Keypair::from_seed_hex(seed_hex.trim())` | |
| `src/authority.rs:483` | key-load | `Keypair::from_seed_hex` (read from connection) | |
| `src/authority.rs:186, 190, 560-572` | key-load | `current_keypair`, `local_keypair`, `read_current_keypair` (compares to `status.public_key`) | |
| `src/authority.rs:525` | key-load | `Signature::from_hex(&signature)` (stored signature) | |
| `src/authority.rs:549, 585, 610` | key-load | `PublicKey::from_hex` (trusted keys) | |
| `src/authority.rs:298` | sign | `keypair.sign_wrapped(..)` | `chio.budget-snapshot-anchor-commitment.v1` |
| `src/authority.rs:745` | sign | `CapabilityToken::sign(body, &keypair)` | `chio.capability.v1` (by type) |
| `src/authority.rs:693-697` | verify (trust set) | `CapabilityAuthority::trusted_public_keys()` returns `status.trusted_public_keys` | |
| `src/authority/boundaries.rs:34` | key-load | `PublicKey::from_hex` | |
| `src/authority/lifecycle.rs:66, 160` | key-load | `PublicKey::from_hex(&key.public_key_hex)` | |
| `src/authority/lifecycle.rs:111-115, 140-141` | sign | `recover_authority(recovery: &Keypair)` with `AuthorityLifecycleChange::Recover` | `chio.authority-lifecycle.v1` transition `Recover` (refused by CHIO-PQ-1 section 9.12, quoted in 9.34) |
| `src/authority/lifecycle.rs:157, 168-169` | key-gen | `Keypair::generate` on rotate or recover; `UPDATE authority_state SET seed_hex` | |
| `src/authority/read_only.rs:231` | key-load | `local_keypair()` | |
| `src/authority/replication.rs:121-128` | sign | `SignedAuthoritySnapshot::sign(.., &signer)` | `chio.authority-snapshot.v1` (by type) |
| `src/authority/replication.rs:135, 160` | verify | `snapshot.verify_with_clock_policy` | `chio.authority-snapshot.v1` (by type) |
| `src/authority/replication.rs:280` | sign | `SignedAuthorityTransition::sign_change` | not confirmed (`chio.authority-lifecycle.v1` likely) |
| `src/authority/replication.rs:243, 336` | verify | `envelope.verify_with_clock_policy` | as above |

### 2.2 Budget, caller execution, enterprise migration, fiscal

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/budget_store/snapshot.rs:122-128` | sign | `leader_node_key: &Keypair`, `.sign_wrapped(CHIO_CLUSTER_BUDGET_ANCHOR_V1_SCHEMA, ..)` | `CHIO_CLUSTER_BUDGET_ANCHOR_V1_SCHEMA` (const in `chio_core::signed_artifact`; registry has `chio.cluster-budget-anchor-signature.v1`) |
| `src/budget_store/snapshot.rs:890-895` | verify | `Signature::from_hex(cluster_authenticator)`, `verify_wrapped` | same |
| `src/budget_store/snapshot.rs:933-939` | verify | `PublicKey::from_hex(body.signer_public_key)`, `verify_wrapped` (signer key taken from the body) | `chio.budget-snapshot-anchor-commitment.v1` |
| `src/caller_execution_ledger.rs:227-230` | key-load | `executor_key: &Keypair` compared to `self.executor.public_key` | |
| `src/caller_execution_ledger.rs:335` | sign | `SignedCallerDeliveryReportV1::sign` | `chio.caller-delivery-report.v1` (`CALLER_DELIVERY_REPORT_SCHEMA`) |
| `src/caller_execution_ledger.rs:269, 354` | verify | `report.verify(..)` | same |
| `src/caller_execution_ledger.rs:281, 324` | verify | `authorization.verify_for_claim(..)` | not read |
| `src/enterprise_migration_state.rs:260-269` | sign | `signer: &Keypair`, `sign_wrapped(ENTERPRISE_MIGRATION_TRANSITION_SCHEMA, ..)` | `chio.enterprise-migration-transition.v1` (`:255`) |
| `src/enterprise_migration_state.rs:288-297` | verify | `PublicKey::from_hex`, `Signature::from_hex`, `verify_wrapped` | same |
| `src/fiscal_store.rs:371-372, 425-431` | sign | `FiscalProposalAdmissionBuilder { .. }.sign(proposal, current_charter, signer)` with `signer: &Keypair` | `chio.fiscal.proposal-admission.v1` (by type name, not confirmed) |
| `src/fiscal_store/fee_schedule_binding.rs:37` | verify | `envelope.verify_signature(&envelope.signer_key)` (embedded key) | not read |

### 2.3 Admission operation store

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/admission_operation_store/execution_nonce.rs:280` | key-load | `PublicKey::from_hex(&issuer_text)` | |
| `src/admission_operation_store/execution_nonce/issuance/record.rs:112` | key-load | `PublicKey::from_hex(&issuer_text)` | |
| `src/admission_operation_store/factor_assignment.rs:163-174` | key-load | `signing_authority.signer: Keypair` | |
| `src/admission_operation_store/factor_assignment.rs:676` | verify (key match) | `signer.public_key() != authority.result_authority_key` | |
| `src/admission_operation_store/factor_assignment/results.rs:56` | sign | `SignedAssignmentAcknowledgementV1::sign` | `chio.factor.assignment-acknowledgement.v1` (by type) |
| `src/admission_operation_store/factor_assignment/results.rs:125` | sign | `SignedAssignmentNotAppliedV1::sign` | `chio.factor.assignment-not-applied.v1` (by type) |
| `src/admission_operation_store/factor_assignment.rs:1116, 1805` | verify | `verify_obligation_status_proof` (chio-credit) | `chio.obligation.status-proof.v1` (deleted) |
| `src/admission_operation_store/participant.rs:193, 365`; `projection.rs:584` | hash-for-id | `execution_nonce_coordinator_id(verified.signer_key())` (id derived from a signer key) | |
| `src/admission_operation_store/participant.rs:1013-1014` | hash-for-id | `sha256_hex(canonical_json_bytes(&receipt))` over a whole signed receipt, signature included | |
| `src/admission_operation_store/runtime_participant/records.rs:84` | verify | `evidence.verify()` (type not read; may be digest-only) | |
| `src/admission_operation_store/security_participant_state/checkpoint.rs:442`; `checkpoint/delta.rs:405` | verify | `image.verify(..)` (type not read; may be digest-only) | |
| `src/admission_operation_store/threshold_approval/nonce_capture.rs:126-131` | hash-for-id | `GovernedApprovalToken::artifact_digest`, `ApprovalSetBody::new(token_digests, &proposal)` (named in cutover-wave-items line 224) | `chio.governed-approval-token.v1`, `chio.threshold-approval-proposal.v1` |
| `src/approval_store.rs:456-457` | verify | `ApprovalToken::from_decision(..).verify_against(..)` | not read |

### 2.4 Finding pool and delegation (deleted ids)

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/finding_pool_ledger.rs:75, 90`; `finding_pool_ledger/qualification.rs:237, 446, 516` | key-load | `store_identity: &dyn SigningBackend` | |
| `src/finding_pool_ledger/qualification.rs:546` | sign | `sign_wrapped_for_identity(&public_key, STORE_IDENTITY_PROOF_SCHEMA, ..)` | `chio.finding-pool.store-identity-proof.v1` (`:511`, deleted) |
| `src/finding_pool_ledger/qualification.rs:549` | verify | `verify_wrapped_bytes` | same |
| `src/delegation_store.rs:252-268` | sign | `seal_dispatch` calls `transition::seal(.., issuer)` with `issuer: &Keypair` (`:256`) | `chio.work-dispatch-permit.v1` (deleted) |
| `src/delegation_store.rs:303` | verify | `transition::verify_historical_permit(..)` | same |

### 2.5 Receipt store and checkpoints

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/receipt_store/support/receipt_verify.rs:103, 137` | verify | `verify_signature_with_floor(&receipt.kernel_key, ReceiptCryptoFloor::AllowHybrid)` (embedded key; owned by a1a) | `chio.receipt.v1` |
| `src/receipt_store.rs:2522` | key-load | `BackgroundCheckpointSigner { keypair: Arc<Keypair> }` | |
| `src/receipt_store.rs:3863`; `support/store_impl.rs:846, 873`; `support/checkpoint_validate.rs:1170, 1183` | key-load | `keypair: &Keypair` / `Keypair` parameters for checkpoint creation | |
| `src/receipt_store.rs:2249` | sign | `build_checkpoint_with_chain_frontier_at` (a2 owns 2254-2256) | `chio.checkpoint_statement.v1` |
| `src/receipt_store/support/checkpoint_validate.rs:857` | sign | `build_checkpoint_with_chain_frontier_at` (a2 owns 862-864) | same |
| `src/receipt_store/support/checkpoint_validate.rs:1224` | sign | `build_checkpoint_with_previous_at` (a2 owns 1229-1231) | same |
| `src/receipt_store/support/checkpoint_projection.rs:1076`; `checkpoint_validate.rs:1435` | verify | `build_checkpoint_publication(checkpoint, &[checkpoint.body.kernel_key])` (trusted key set is the checkpoint's own key) | same |
| `src/receipt_store/support/checkpoint_validate.rs:294` | key-load | `Signature::from_hex(&row.signature_hex)` | same |
| `src/receipt_store/support/store_impl.rs:225-230` | hash-for-id | `receipt_sha256 = sha256_hex(canonical_json_bytes(&receipt))` over the whole receipt, signature included | |
| `src/receipt_store/support/signed_readback.rs:26` | verify | `envelope.verify_signature(&envelope.signer_key)` (embedded key) | any `SignedExportPayload` |
| `src/receipt_store/liability_market.rs:9, 279, 386, 533, 696, 796, 915` | verify | `.verify_signature(&x.signer_key)` (embedded key) on `SignedLiabilityProvider`, `..QuoteRequest`, `..QuoteResponse`, `..Placement`, `..PricingAuthority`, `..BoundCoverage`, `..AutoBindDecision` | `chio.market.provider.v1`, `quote-request`, `quote-response`, `placement`, `pricing-authority`, `bound-coverage`, `auto-bind` (by type) |
| `src/receipt_store/liability_claims.rs:35, 212, 310, 408, 501, 601, 701, 811` | verify | same, on `SignedLiabilityClaimPackage`, `..Response`, `..Dispute`, `..Adjudication`, `..PayoutInstruction`, `..PayoutReceipt`, `..SettlementInstruction`, `..SettlementReceipt` | `chio.market.claim-*.v1` (8, by type) |
| `src/receipt_store/underwriting_credit.rs:9, 408, 597, 790` | verify | same, on `SignedUnderwritingDecision`, `SignedCreditFacility`, `SignedCreditBond`, `SignedCreditLossLifecycle` | `chio.underwriting.decision.v1`, `chio.credit.facility.v1`, `chio.credit.bond.v1`, `chio.credit.loss-lifecycle.v1` (by type) |
| `src/receipt_store/bootstrap/open.rs:1064-1431` (19 tables) | key-load (schema) | `signer_key TEXT NOT NULL` columns, no length check, written from `x.signer_key.to_hex()` (for example `liability_market.rs:96`) | |
| `src/receipt_store.rs:2856, 3047`; `bootstrap/qualification.rs:185`; `evidence_retention.rs:1091`; `support/checkpoint_validate.rs:178`; `src/finding_pool_ledger/qualification.rs:105` | verify | `anchor.verify(generation)` on `chio_rollback_anchor::RollbackGenerationAnchor` (mechanism not read) | |

### 2.6 Embedded-key integrity checks (w2c deletes the free functions)

| Site | Kind | API |
|---|---|---|
| `src/receipt_store.rs:2245, 2771` | verify | `evidence_verify::verify_integrity_embedded_key`, `..._predecessor` |
| `src/receipt_store/support/checkpoint_validate.rs:351, 685, 853, 1064, 1221, 1261, 1265, 1330, 1390` | verify | same family |
| `src/receipt_store/support/checkpoint_projection.rs:1070` | verify | `verify_integrity_embedded_key_predecessor` |
| `src/receipt_query_snapshot/walk.rs:957` | verify | `verify_integrity_embedded_key_predecessor` |
| `src/receipt_query_snapshot/export/metadata.rs:331` | verify | `verify_integrity_embedded_key_set` |
| `src/evidence_export.rs:124, 323` | verify | `verify_integrity_embedded_key_set` |
| Method form `.verify_integrity_embedded_key()` on receipts and envelopes: `src/admission_operation_store.rs:1124, 1656`; `admission_operation_store/participant.rs:12`; `admission_operation_store/security_participant_state/dispatch_ledger/policy.rs:273`; `economic_state_cache.rs:440, 1015, 1113, 1470`; `finding_pool_ledger.rs:1452`; `finding_pool_ledger/outbox.rs:185`; `iou_store.rs:129`; `receipt_store/reports/behavioral.rs:425`; `receipt_store/support/signed_readback.rs:47`; `security_state/native_egress.rs:50` | verify | method on chio-core types (14 sites; w2c's count of 15 covers the free functions) |

### 2.7 FROST store (owned by w2d; deleted ids)

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/frost_store/ceremony.rs:157-170, 299` | key-load | `transport_key: &chio_core::Keypair` | |
| `src/frost_store/ceremony.rs:223` | key-gen | `begin_frost_ceremony(config, transport_key, sealing_key, rng)` | `chio.frost.dkg-package.v1`, `chio.frost.dkg-round2-sealed.v1` |
| `src/frost_store/ceremony.rs:310, 343, 433, 456` | verify / key-gen | `verify_frost_ceremony_round1_transcript`, `advance_frost_ceremony`, `verify_frost_ceremony_transcript` | same |
| `src/frost_store/ceremony/custody_output.rs:57`; `ceremony/inbox.rs:190` | verify | `package.verify(config)`, `envelope.verify(&config)` | same |
| `src/frost_store/signer.rs:170, 366, 628` | key-load | `load_signer_key_package` | |
| `src/frost_store/signer.rs:178, 205` | key-load / key-gen | `inspect_frost_signer_key`, `prepare_frost_signer(&key_package, rng)` (nonces) | |
| `src/frost_store/signer.rs:367` | sign | `create_frost_signature_share` | `chio.frost.authorization.v1` |
| `src/frost_store/signer.rs:184, 714`; `coordinator.rs:185, 482, 519, 595, 890` | verify | `verify_frost_authorization_slot_bind`, `..._completion`, `..._burn` | `chio.frost.authorization-slot-checkpoint.v1` |
| `src/frost_store/coordinator.rs:421`; `coordinator/validation.rs:120` | verify | `verify_frost_signature_share` | `chio.frost.authorization.v1` |
| `src/frost_store/coordinator.rs:474, 827`; `coordinator/validation.rs:139` | sign | `aggregate_frost_authorization` | same |
| `src/frost_store/rotation.rs:117, 338`; `rotation_validation.rs:13-24` | verify | `verify_checkpoint_roster`, `verify_epoch_checkpoint` | `chio.frost.roster.v1`, `chio.frost.epoch-checkpoint.v1` |
| `src/clearing_lifecycle_store.rs:14, 148-175` | verify | `verify_clearing_lifecycle_replay_authority_verification_with_outcome(.., self.frost_trust, ..)` | not read |

### 2.8 Economic state, security state, root exchange

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/channel_lifecycle_store.rs:347, 554, 670`; `channel_lifecycle_store/reservation.rs:361, 366`; `src/economic_state_cache.rs:1105` | verify | `verify_economic_state_batch_advance`, `verify_economic_state_batch_commit`, `verify_economic_state_view` (chio-core `economic_continuity`) | `chio.economy.state-batch.v1`, `chio.economy.anchor-view.v1` (both retained under EconomicAnchor by B2) |
| `src/security_state/flow_state.rs:145` | verify | `self.isolation_epoch_verifier.verify(transition)` (port trait; implementation outside this crate) | not read |
| `src/security_state/correlation.rs:529-537` | hash-for-id | decodes `SignedSecurityEvent` and hashes `canonical_json_bytes(&signed)`; no signature check here | `chio.signed-security-event.v1` (deleted) |
| `src/root_exchange_store/projection.rs:100-118` (callers `mint.rs:102, 375`, `reads.rs:225, 255`, `schema.rs:62`, `projection.rs:289`) | not crypto | `row.verify()` compares stored digests and fields; checks `capability.issuer == context.exchange.exchange_key` | |
| `src/root_exchange_store.rs:15, 332`; `root_exchange_store/maintenance.rs:163`; `reads.rs:130` | key-load (stored) | `IdpKeySnapshot` retained in the store | `chio.idp-key-snapshot.v1` (deleted) |

## 3. cutover-wave-items.md entries naming this crate

- `## Items` (line 5), item "**CR-9, multi-hop delegation path**" (line 42): line 46 cites `chio-store-sqlite/src/receipt_store/support/store_impl.rs:925-941, 944-975` and `receipt_store/bootstrap/federated.rs` as readers that check provenance first; line 47 (freeze question on synthetic anchor rows) cites `receipt_store/reports/authorization.rs:112-224` and `support/claim_log/authorization.rs:71-103`; line 49: "Not read: `chio-store-sqlite/src/authority.rs:693`".
- `## Hedged signing breaks identity hashes that include a signature` (line 196): "Rule for every wave: an identity, digest, id or dedup key is computed over the signed body, never over signature bytes." This crate has such hashes (section 2: `store_impl.rs:225-230`, `participant.rs:1013-1014`, `correlation.rs:529-537`).
- B2 supersedes the signed economic checkpoint exception. Store and compare the core `chio.economy.state-batch.checkpoint.v2` digest over the canonical unsigned batch signing preimage (`src/economic_state_cache.rs:862-876,1105,1619,1658`). Reverify signed evidence and enforce single-use CAS under the mutation fence.
- `## Callers of the new quorum API (from w1a, 2026-12-12)` (line 217): line 222 (`receipt_store.rs:1241` re-verifies stored tokens; this is the chio-kernel file); line 224: "**Wave 5 (`chio-store-sqlite`):** `admission_operation_store/threshold_approval/nonce_capture.rs:126-131` re-verifies through the core verifier. The four SQLite tests move with it. The `UNIQUE(proposal_id, approver_fingerprint)` constraint stays as a second line of defence."; line 226: "Wave 5: a column in `admission_operation_store.sql` (beside `eligible_set_digest`, line 295 on main) stores it."
- `## Per-caller receipt binding (from a8ab, 2026-12-12)` (line 254): names the control-plane append route, not this crate; the store's admission check is `receipt_verify.rs:91-121`.

## 4. Role-table ids

From `role-table-ruled.md` (rows naming this crate):

- delete: `chio.finding-pool.store-identity-proof.v1` (D1; `src/finding_pool_ledger/qualification.rs:511, 546-549`; role-table row 99).
- delete: `chio.obligation.status-proof.v1` (D1; verify entry `src/admission_operation_store/factor_assignment.rs:649, 1116, 1805` per row 137; signer in chio-credit).
- delete: `chio.work-dispatch-permit.v1` (D1; `src/delegation_store.rs:268, 303` per row 232; signer in chio-workflow).

Ids with a role whose sign or verify site is in this crate (role from `role-table-ruled.md` where it has a row, else from `role-table-registry-dump.txt` as registered on main):

| Id | Role | Site here |
|---|---|---|
| `chio.capability.v1` | Capability | sign `src/authority.rs:745` |
| `chio.budget-snapshot-anchor-commitment.v1` | Capability (registry) | sign `src/authority.rs:298`; verify `src/budget_store/snapshot.rs:933-939` |
| `chio.cluster-budget-anchor-signature.v1` | Capability (registry) | sign `src/budget_store/snapshot.rs:128`; verify `:890-895` (match through `CHIO_CLUSTER_BUDGET_ANCHOR_V1_SCHEMA`, value not read) |
| `chio.authority-snapshot.v1` | Capability (registry) | sign `src/authority/replication.rs:123`; verify `:135, 160` |
| `chio.authority-lifecycle.v1` | Capability for ordinary lifecycle | `src/authority/replication.rs:280` |
| `chio.authority-recovery.v1` | Pinned offline AuthorityRecovery for Recover | Migrate `src/authority/lifecycle.rs:111-169` |
| `chio.economy.state-batch.v1`, `chio.economy.anchor-view.v1` | EconomicAnchor | See section 2.8 and `src/admission_operation_store/participant.rs:6,61` for retained state |
| `chio.economy.effect-dispatch-commit.v1` | EconomicAnchor | Core verifies the commit. `src/channel_release_publisher_store.rs:409,489,657-681` consumes the verified dispatch and checks slot and commit id. |
| `chio.enterprise-migration-transition.v1` | OperatorConfig | sign and verify `src/enterprise_migration_state.rs:260-297` |
| `chio.caller-delivery-report.v1` | Subject (registry) | sign `src/caller_execution_ledger.rs:335`; verify `:269, 354` |
| `chio.factor.assignment-acknowledgement.v1` | Receipt (registry) | sign `src/admission_operation_store/factor_assignment/results.rs:56` |
| `chio.factor.assignment-not-applied.v1` | Receipt (registry) | sign `results.rs:125` |
| `chio.fiscal.proposal-admission.v1` | Subject (registry) | sign `src/fiscal_store.rs:431` (by type name) |
| `chio.receipt.v1` | Receipt | verify `src/receipt_store/support/receipt_verify.rs:103, 137` |
| `chio.checkpoint_statement.v1` | Checkpoint | sign `src/receipt_store.rs:2249`, `checkpoint_validate.rs:857, 1224` |
| `chio.market.*` (15 ids: provider, quote-request, quote-response, placement, pricing-authority, bound-coverage, auto-bind, claim-package, claim-response, claim-dispute, claim-adjudication, claim-payout-instruction, claim-payout-receipt, claim-settlement-instruction, claim-settlement-receipt) | Capability (D4, rows 114-128) | verify (embedded key) `src/receipt_store/liability_market.rs`, `liability_claims.rs` (section 2.5) |
| `chio.underwriting.decision.v1` | Capability (D4, underwriting; row 227) | verify `src/receipt_store/underwriting_credit.rs:9` |
| `chio.credit.facility.v1`, `chio.credit.bond.v1`, `chio.credit.loss-lifecycle.v1` | Capability (D4 move from Subject, lines 303-305) | verify `underwriting_credit.rs:408, 597, 790` |
| `chio.governed-approval-token.v1`, `chio.threshold-approval-proposal.v1` | Subject, Capability (registry) | digest and reload `src/admission_operation_store/threshold_approval/nonce_capture.rs:126-131` |

Deleted ids (CHIO-PQ-1 "Deleted ids"; section 9.34 in `spec/CHIO-PQ-1.md` on pq-spec `e75d872c35`, line 1201; the skeleton brief and `deleted-id-doc-references.md` call it 9.36) whose code lives here:

- delete: `chio.finding-pool.store-identity-proof.v1` (`src/finding_pool_ledger/qualification.rs:511, 546, 549`)
- delete: `chio.obligation.status-proof.v1` (`src/admission_operation_store/factor_assignment.rs:21-25, 1116, 1805`; columns `status_proof_*` at `src/admission_operation_store.sql:1134-1144`)
- delete: `chio.work-dispatch-permit.v1` (`src/delegation_store.rs:17, 252-268, 294-303, 509`)
- delete: `chio.frost.authorization.v1`, `chio.frost.authorization-slot-checkpoint.v1`, `chio.frost.dkg-package.v1`, `chio.frost.dkg-round2-sealed.v1`, `chio.frost.epoch-checkpoint.v1`, `chio.frost.roster.v1` (`src/frost_store/`, owned by w2d; `src/clearing_lifecycle_store.rs:14`; `src/serving_owner.rs:1665`)
- delete: `chio.idp-key-snapshot.v1` (`src/root_exchange_store.rs:15, 332`; `root_exchange_store/maintenance.rs:3, 163`; `reads.rs:4, 130`)
- delete: `chio.signed-security-event.v1` (`src/security_state.rs:25`; `security_state/correlation.rs:11, 529`)
- delete: `chio.finding-status-operator-authorization.v1` (stored digest only: `src/finding_market_status_read.rs:46, 67`; `src/finding_market_store.rs:674-768`)
- Also refused: `chio.authority-lifecycle.v1` with transition `Recover` (section 9.12): `src/authority/lifecycle.rs:111-115, 140-141, 155`.

## 5. Doc references

Lines of `deleted-id-doc-references.md` for the deleted ids above (spec and docs prose; the rest are generated files under `spec/schemas/**` and `spec/wire-schemas.lock`, regenerated by the deleting card):

- `chio.finding-pool.store-identity-proof.v1`: 7 lines; prose line 290 (`spec/CHIO-PQ-1.md:1368`); generated lines 500, 599, 790, 923, 1104, 1243.
- `chio.work-dispatch-permit.v1`: 5 lines; prose line 250 (`spec/CHIO-PQ-1.md:1334`); generated 556, 846, 1180, 1329.
- `chio.obligation.status-proof.v1`: 12 lines; prose 72 (`docs/security/toolchain/wire-schema-duplicates.md:737`), 230 (`spec/CHIO-PQ-1.md:1318`); generated 387, 519, 583, 584, 809, 945, 946, 1130, 1131, 1263.
- `chio.finding-status-operator-authorization.v1`: 5 lines; prose 291; generated 501, 791, 1105, 1244.
- `chio.economy.state-batch.v1` (17 lines; prose 229) and `chio.economy.anchor-view.v1` (17 lines; prose 227): owned by the chio-core economic continuity card; listed here because this crate consumes them.
- `chio.idp-key-snapshot.v1`: 24 lines; prose 288. Owned with the root-authority code in chio-core.
- `chio.signed-security-event.v1`: 4 lines; prose 152; generated 751, 1187, 1315.
- `chio.frost.*`: 62 lines; prose 67-70 (`wire-schema-duplicates.md:702-717`), 207-212 (`spec/CHIO-PQ-1.md:1297-1300`). Owned by w2d.

## 6. Facts the skeleton could not settle

- The lead's figure of 371 length constraints (also in `MASTER-PLAN.md:252`, "371 length constraints [V]") was not reproduced. See the Length constraints section for the counts found and the method.
- `deleted-id-doc-references.md` calls the deleted-id section 9.36; in pq-spec `e75d872c35` it is 9.34 (line 1201). The line numbers in `spec/CHIO-PQ-1.md` cited by that file (1297-1369) no longer match the current file (the list now runs from 1201 to 1355).
- `SignedAuthorityTransition::sign_change` (`src/authority/replication.rs:280`): its schema id was not read.
- `CHIO_CLUSTER_BUDGET_ANCHOR_V1_SCHEMA` value was not read (it is defined in chio-core-types, outside this crate).
- `chio_rollback_anchor::RollbackGenerationAnchor::verify` mechanism (signature, MAC or digest) was not read.
- `evidence.verify()` (`runtime_participant/records.rs:84`) and `image.verify()` (`security_participant_state/checkpoint.rs:442`, `checkpoint/delta.rs:405`): not read; they may be digest checks only.
- `isolation_epoch_verifier` (`security_state/flow_state.rs:145`) is a port; its signing scheme is outside this crate.
- Every `.verify_signature(&x.signer_key)` in `receipt_store/liability_*.rs`, `underwriting_credit.rs`, `signed_readback.rs` and `fiscal_store/fee_schedule_binding.rs` uses the key embedded in the artifact. Whether any caller pins the signer against a trusted set was not read.
- `execution_nonce_coordinator_id(signer_key)` (chio-kernel `admission_operation/execution_nonce.rs:21`) derives an id from a public key. Its output length, and the columns that store it, were not read.
- `authority_state.seed_hex` stores the private seed at the source pin (`authority/schema.sql:3`, `authority.rs:97-98`). 5S-1 removes it. Use an externally enrolled Capability handle, persist generation and KeyId only in one atomic operation and forbid lazy generation. Recovery requires independent offline AuthorityRecovery.
- The sign site that writes `operator_key` in `finding_status_store.sql:46, 97` and its encoding (hex or other) were not read.

## Length constraints

**Counts found** (all on `origin/main` `2949907fc5`, scope `crates/platform/chio-store-sqlite/`):

| Measure | Count |
|---|---|
| `git grep -n -i 'length('` lines (the lead's search command) | 1,557 |
| `length(...)` and `octet_length(...)` calls in all files (script; one line can hold two) | 1,927 |
| of those, inside a SQL `CHECK ( ... )` span (parenthesis-matched) | 1,581 |
| distinct constraints: one CHECK span times one column | 1,068 |
| of those, on columns whose name contains `key`, `sig`, `signer`, `public`, `token` or is an id (`*_id`, `identifier`) | **311** |
| for comparison: `git grep -E 'length\([a-z_]*(key|signature|_id|signer)[a-z_]*\) *(=|BETWEEN|<=)'` lines | 356 |
| `varchar(` or `char(N)` type declarations (excluding `char(0)` and `char(10)` calls) | 0 |

The figure 371 was not reproduced by any of these methods. The closest is 356 matching lines. The 311 is the count of distinct constraints on key, signature or id columns; it is listed in full below, by class.

**Rust-side length checks** on key or signature hex (`len() (==|!=) (32|64|128)`, `[u8; 32|64]`, `*_LEN` constants) in production code: none on public keys or signatures. The `[u8; 32]` types found are a tenant encryption key (`src/encrypted_blob.rs:59-160`), a FROST key-byte field (`src/frost_store/mod.rs:68`), SHA-256 hashes (`receipt_query_snapshot/db.rs:120-165, 878`; `security_state/codec.rs:48, 85, 115`) and a salt (`root_exchange_store.rs:234`). `src/receipt_query_snapshot/export/metadata.rs:658` compares `octet_length(subject_key)` against a bound parameter at run time.

**Columns that hold keys or signatures with no length check:** `signer_key TEXT NOT NULL` in 19 tables (`src/receipt_store/bootstrap/open.rs:1064, 1112, 1144, 1172, 1191, 1211, 1230, 1247, 1265, 1286, 1305, 1324, 1339, 1354, 1368, 1381, 1400, 1413, 1431`), and `authority_state.seed_hex`, `authority_state.public_key_hex`, `authority_trusted_keys.public_key_hex` (`src/authority/schema.sql:3-12`).

**Sizes for comparison** (FIPS 204, as hex text): ML-DSA-65 public key 1,952 bytes (3,904 hex), signature 3,309 bytes (6,618 hex); ML-DSA-87 public key 2,592 bytes (5,184 hex), signature 4,627 bytes (9,254 hex). By this arithmetic, the K-class constraints that a hex ML-DSA key exceeds are `kernel_key = 64` (`caller_execution_ledger.sql:13`), `original_subject_key_hex = 64` (`finding_recovery_store.sql:14`), `group_public_key = 64` (`frost_store/schema.rs:52`, FROST, deleted with w2d), and, for ML-DSA-87 only, `operator_key BETWEEN 1 AND 4096` (`finding_status_store.sql:46, 97`) if it holds hex. No S-class constraint is exceeded by one hex ML-DSA-87 signature. Constraints on D (digest) and I (id) columns are affected only where the value is a key or signature, or derived from one with a different length; this was not checked column by column.

Classes: K = key material (7), S = signature or signed payload (9), D = digest named `*digest*`, `*sha256*` or `*hash*` (17), R = row key or token not holding key material by name (27), I = id (251). Total 311. "Limit" lists every bound on that column inside the one CHECK span.

#### K: key-material columns

| file:line | column | limit |
|---|---|---|
| `src/caller_execution_ledger.sql:13` | `kernel_key` | length() = 64; octet_length() <= 256 |
| `src/enterprise_migration_state.rs:39` | `signer_public_key` | length() <= 8192; length() > 0; octet_length() <= 32768 |
| `src/finding_recovery_store.sql:14` | `original_subject_key_hex` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:46` | `operator_key` | length() BETWEEN 1 AND 4096; octet_length() <= 16384 |
| `src/finding_status_store.sql:97` | `operator_key` | length() BETWEEN 1 AND 4096; octet_length() <= 16384 |
| `src/frost_store/schema.rs:52` | `group_public_key` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:328` | `signer_identifier` | length() > 0 |

#### S: signature or signed-payload columns

| file:line | column | limit |
|---|---|---|
| `src/enterprise_migration_state.rs:40` | `signature` | length() <= 16384; length() > 0; octet_length() <= 65536 |
| `src/finding_status_store.sql:43` | `signed_epoch_bytes` | length() BETWEEN 1 AND 262144 |
| `src/fiscal_store.sql:35` | `signed_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:49` | `signed_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:60` | `signed_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:94` | `signed_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:105` | `signed_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:118` | `signed_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:147` | `signed_json` | length() BETWEEN 1 AND 4194304 |

#### D: digest columns (64 hex = SHA-256)

| file:line | column | limit |
|---|---|---|
| `src/admission_operation_store.sql:1119` | `agreement_seller_signature_digest` | length() = 64 |
| `src/admission_operation_store.sql:1123` | `agreement_buyer_signature_digest` | length() = 64 |
| `src/admission_operation_store.sql:1131` | `assignment_authorization_set_digest` | length() = 64 |
| `src/admission_operation_store.sql:1159` | `result_signature_digest` | length() = 64 |
| `src/channel_release_publisher_store.sql:209` | `publication_binding_digest` | length() = 64; octet_length() <= 256 |
| `src/economic_state_cache.sql:81` | `resource_key_digest` | length() = 64; octet_length() <= 256 |
| `src/economic_state_cache.sql:99` | `resource_key_digest` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:36` | `signed_epoch_sha256` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:91` | `signed_epoch_sha256` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:304` | `signing_message_digest` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:354` | `signing_package_digest` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:419` | `signing_message_digest` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:452` | `signing_package_digest` | length() = 64; octet_length() <= 256 |
| `src/root_exchange_store.sql:42` | `replay_key_digest` | length() = 64; octet_length() <= 256 |
| `src/root_exchange_store.sql:120` | `replay_key_digest` | length() = 64; octet_length() <= 256 |
| `src/root_exchange_store.sql:180` | `replay_key_digest` | length() = 64; octet_length() <= 256 |
| `src/root_exchange_store.sql:226` | `key_snapshot_digest` | length() = 64; octet_length() <= 256 |

#### R: row-key and token columns (named key or token, not key material)

| file:line | column | limit |
|---|---|---|
| `src/admission_operation_recovery.sql:3` | `record_key` | length() BETWEEN 1 AND 512 |
| `src/admission_operation_recovery.sql:4` | `scope_key` | length() = 64 |
| `src/admission_operation_recovery.sql:31` | `record_key` | octet_length() <= 2048 |
| `src/admission_operation_recovery.sql:32` | `scope_key` | octet_length() <= 256 |
| `src/admission_operation_recovery.sql:90` | `record_key` | length() BETWEEN 1 AND 512 |
| `src/admission_operation_recovery.sql:113` | `record_key` | octet_length() <= 2048 |
| `src/admission_operation_store.sql:317` | `token_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/approval_store.rs:99` | `token_id` | octet_length() BETWEEN 1 AND 512 |
| `src/economic_state_cache.sql:25` | `descriptor_key` | length() BETWEEN 1 AND 2048; octet_length() <= 8192 |
| `src/economic_state_cache.sql:86` | `resource_key_json` | length() BETWEEN 1 AND 4096 |
| `src/economic_state_cache.sql:104` | `resource_key_json` | length() BETWEEN 1 AND 4096 |
| `src/encrypted_blob.rs:383` | `reference_key` | length() = 32 |
| `src/encrypted_blob.rs:402` | `reference_key` | length() = 32 |
| `src/finding_challenge_store.sql:263` | `liability_key` | length() = 64; octet_length() <= 256 |
| `src/finding_challenge_store.sql:266` | `defect_key` | length() = 64; octet_length() <= 256 |
| `src/finding_challenge_store.sql:583` | `intent_key` | length() = 64; octet_length() <= 256 |
| `src/finding_market_store.sql:137` | `idempotency_key` | length() BETWEEN 1 AND 1024; octet_length() <= 4096 |
| `src/finding_purchase_store.sql:336` | `purchase_key` | length() = 64; octet_length() <= 256 |
| `src/finding_recovery_store.sql:63` | `purchase_key` | length() = 64; octet_length() <= 256 |
| `src/revocation_store.rs:959` | `tag_key_id` | length() = 64 |
| `src/root_exchange_store.sql:165` | `tag_key_id` | length() = 64; octet_length() <= 256 |
| `src/sealed_decoy_registry.rs:338` | `public_ref_token` | length() = 32 |
| `src/sealed_decoy_registry.rs:407` | `result_public_ref_token` | length() = 32 |
| `src/sealed_decoy_registry.rs:467` | `public_ref_token` | length() = 32 |
| `src/sealed_decoy_registry.rs:489` | `public_ref_token` | length() = 32 |
| `src/sealed_decoy_registry.rs:515` | `public_ref_token` | length() = 32 |
| `src/security_state/effect_finality/schema.rs:11` | `remove_idempotency_key` | length()  |

#### I: id columns

| file:line | column | limit |
|---|---|---|
| `src/admission_operation_dpop_authority.sql:6` | `dpop_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_claim.sql:6` | `operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_claim.sql:10` | `episode_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_claim.sql:14` | `dpop_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_claim.sql:39` | `operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_claim.sql:43` | `episode_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_claim.sql:47` | `dpop_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_claim.sql:49` | `capability_id` | length() BETWEEN 0 AND 4096; octet_length() <= 16384 |
| `src/admission_operation_dpop_claim.sql:64` | `operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_claim.sql:68` | `episode_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_replay.sql:6` | `dpop_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_replay.sql:10` | `source_instance_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_replay.sql:14` | `expectation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_replay.sql:32` | `dpop_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_replay.sql:70` | `dpop_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_replay.sql:73` | `capability_id` | length() BETWEEN 0 AND 4096; octet_length() <= 16384 |
| `src/admission_operation_dpop_replay.sql:79` | `source_instance_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_dpop_replay.sql:82` | `expectation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_authority.sql:6` | `approval_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_authority.sql:10` | `expectation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_claim.sql:5` | `operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_claim.sql:9` | `episode_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_claim.sql:13` | `approval_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_claim.sql:38` | `operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_claim.sql:42` | `episode_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_claim.sql:46` | `approval_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_claim.sql:48` | `subject_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_claim.sql:49` | `request_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_claim.sql:64` | `operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_governed_approval_claim.sql:68` | `episode_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_native_dispatch_ledger.sql:4` | `operation_id` | length() = 64 |
| `src/admission_operation_nonce.sql:5` | `nonce_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_nonce.sql:26` | `nonce_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_nonce_preflight.sql:5` | `budget_operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_participant.sql:4` | `operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_participant.sql:8` | `episode_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_participant.sql:12` | `runtime_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_participant.sql:37` | `operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_participant.sql:41` | `episode_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_participant.sql:45` | `runtime_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_participant.sql:52` | `resource_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_participant.sql:69` | `operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_participant.sql:73` | `episode_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_source.sql:3` | `runtime_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_source.sql:7` | `source_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_runtime_source.sql:11` | `qualification_id` | length() = 64; octet_length() <= 128 |
| `src/admission_operation_runtime_source.sql:26` | `store_lease_id` | octet_length() BETWEEN 1 AND 512 |
| `src/admission_operation_runtime_source.sql:55` | `prior_runtime_authority_id` | octet_length() BETWEEN 1 AND 2048 |
| `src/admission_operation_runtime_source.sql:60` | `replacement_runtime_authority_id` | octet_length() BETWEEN 1 AND 2048 |
| `src/admission_operation_security_participant_migration.sql:3` | `security_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_security_participant_migration.sql:4` | `source_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_security_participant_migration.sql:5` | `expectation_id` | length() = 64 |
| `src/admission_operation_security_participant_mutations.sql:5` | `security_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_security_participant_mutations.sql:7` | `operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_security_participant_mutations.sql:8` | `tenant_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_security_participant_mutations.sql:9` | `transition_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_security_participant_state.sql:18` | `expectation_id` | length() = 64 |
| `src/admission_operation_store.sql:5` | `operation_id` | length() = 64 |
| `src/admission_operation_store.sql:9` | `request_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:43` | `recovery_claimant_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:44` | `recovery_coordinator_lease_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:279` | `proposal_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:281` | `request_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:475` | `record_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:504` | `obligation_id` | length() = 64 |
| `src/admission_operation_store.sql:513` | `source_receipt_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:1037` | `operation_id` | length() = 64 |
| `src/admission_operation_store.sql:1041` | `obligation_id` | length() = 64 |
| `src/admission_operation_store.sql:1147` | `result_id` | length() = 64 |
| `src/admission_operation_store.sql:1317` | `authorization_receipt_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:1319` | `consumer_receipt_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:1320` | `request_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:1321` | `session_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:1322` | `tool_call_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:1323` | `tenant_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:1355` | `receipt_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store.sql:1433` | `debtor_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store/caller_budget/schema.sql:11` | `parent_capability_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store/security_participant_state/checkpoint/schema.sql:6` | `security_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/admission_operation_store/security_participant_state/checkpoint/schema.sql:16` | `security_authority_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/approval_replay_store/schema.rs:15` | `request_id` | octet_length() BETWEEN 1 AND 256 |
| `src/approval_store.rs:88` | `operation_id` | length() = 64; octet_length() <= 256 |
| `src/budget_store/composite_schema/payment/schema.sql:2` | `operation_id` | length() <= 512 |
| `src/budget_store/composite_schema/payment/schema.sql:10` | `request_id` | length() <= 512 |
| `src/budget_store/composite_schema/payment/schema.sql:11` | `capability_id` | length() <= 512 |
| `src/budget_store/composite_schema/payment/schema.sql:13` | `hold_id` | length() <= 512 |
| `src/budget_store/composite_schema/payment/schema.sql:24` | `authorization_id` | length() <= 512 |
| `src/budget_store/composite_schema/payment/schema.sql:28` | `transaction_id` | length() <= 512 |
| `src/budget_store/composite_schema/payment/schema.sql:54` | `release_authority_evidence_id` | length() <= 512 |
| `src/budget_store/composite_schema/payment/tests.rs:371` | `hold_id` | length() <= 512; length() <= 513 |
| `src/budget_store/schema.sql:148` | `evidence_id` | length() <= 512 |
| `src/budget_store/schema.sql:258` | `capability_id` | length()  |
| `src/budget_store/schema.sql:272` | `capability_id` | length()  |
| `src/caller_execution_ledger.sql:14` | `operation_id` | length() = 64; octet_length() <= 256 |
| `src/caller_execution_ledger.sql:17` | `claim_id` | length() = 36; octet_length() <= 144 |
| `src/channel_lifecycle_store.sql:36` | `channel_id` | length() = 64; octet_length() <= 256 |
| `src/channel_lifecycle_store.sql:41` | `operation_id` | length() = 64; octet_length() <= 256 |
| `src/channel_lifecycle_store.sql:76` | `channel_id` | length() = 64; octet_length() <= 256 |
| `src/channel_lifecycle_store.sql:153` | `live_reservation_id` | length() = 64; octet_length() <= 256 |
| `src/channel_lifecycle_store.sql:155` | `operation_id` | length() = 64; octet_length() <= 256 |
| `src/channel_lifecycle_store.sql:230` | `operation_id` | length() = 64; octet_length() <= 256 |
| `src/channel_lifecycle_store.sql:235` | `request_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/channel_lifecycle_store.sql:259` | `reservation_id` | length() = 64; octet_length() <= 256 |
| `src/channel_lifecycle_store.sql:363` | `reservation_id` | length() = 64; octet_length() <= 256 |
| `src/channel_lifecycle_store.sql:414` | `stage_batch_id` | length() = 64; octet_length() <= 256 |
| `src/channel_release_publisher_store.sql:28` | `channel_id` | length() = 64; octet_length() <= 256 |
| `src/channel_release_publisher_store.sql:157` | `frost_slot_id` | length() = 64; octet_length() <= 256 |
| `src/channel_release_publisher_store.sql:164` | `frost_authorization_id` | length() = 64; octet_length() <= 256 |
| `src/cluster_peer_replay_store.rs:22` | `node_id` | octet_length() BETWEEN 1 AND 2048 |
| `src/delegation_store.sql:23` | `slot_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/delegation_store.sql:28` | `parent_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/delegation_store.sql:33` | `root_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/delegation_store.sql:87` | `command_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/economic_state_cache.sql:3` | `batch_id` | length() = 64; octet_length() <= 256 |
| `src/enterprise_migration_state.rs:28` | `deployment_id` | length() <= 256; length() > 0; octet_length() <= 1024 |
| `src/enterprise_migration_state.rs:30` | `scope_id` | length() <= 256; length() > 0; octet_length() <= 1024 |
| `src/finding_challenge_store.sql:3` | `challenge_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_challenge_store.sql:5` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_challenge_store.sql:6` | `listing_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_challenge_store.sql:162` | `lock_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_challenge_store.sql:177` | `pool_principal_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_challenge_store.sql:200` | `lock_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_challenge_store.sql:216` | `pool_principal_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_challenge_store.sql:268` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_challenge_store.sql:269` | `listing_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_challenge_store.sql:272` | `allocation_id` | length() = 64; octet_length() <= 256 |
| `src/finding_challenge_store.sql:278` | `venue_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_challenge_store.sql:279` | `chain_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_challenge_store.sql:282` | `vault_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_challenge_store.sql:488` | `case_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_challenge_store.sql:490` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_challenge_store.sql:491` | `listing_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_market_store.sql:3` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_market_store.sql:62` | `allocation_id` | length() = 64; octet_length() <= 256 |
| `src/finding_market_store.sql:65` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_market_store.sql:66` | `listing_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_market_store.sql:149` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_market_store.sql:150` | `listing_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_market_store.sql:213` | `admission_id` | length() = 64; octet_length() <= 256 |
| `src/finding_market_store.sql:215` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_market_store.sql:216` | `listing_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_market_store.sql:219` | `backing_allocation_id` | length() = 64; octet_length() <= 256 |
| `src/finding_market_store.sql:297` | `admission_id` | length() = 64; octet_length() <= 256 |
| `src/finding_market_store.sql:299` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_market_store.sql:300` | `listing_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_market_store.sql:303` | `backing_allocation_id` | length() = 64; octet_length() <= 256 |
| `src/finding_operator_bundle_store.rs:148` | `committed_finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_purchase_store.sql:3` | `reservation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:5` | `purchase_intent_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:7` | `authoritative_payment_operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:10` | `agent_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:12` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_purchase_store.sql:13` | `listing_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:87` | `request_id` | length() = 64; octet_length() <= 256 |
| `src/finding_purchase_store.sql:93` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_purchase_store.sql:113` | `terminal_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:116` | `receipt_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:167` | `authoritative_payment_operation_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:211` | `encumbrance_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:213` | `allocation_id` | length() = 64; octet_length() <= 256 |
| `src/finding_purchase_store.sql:256` | `listing_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:297` | `listing_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:346` | `delivery_receipt_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:364` | `failed_delivery_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:374` | `deny_receipt_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_purchase_store.sql:392` | `allocation_id` | length() = 64; octet_length() <= 256 |
| `src/finding_recovery_store.sql:3` | `recovery_id` | length() = 64; octet_length() <= 256 |
| `src/finding_recovery_store.sql:5` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_recovery_store.sql:6` | `listing_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_recovery_store.sql:8` | `original_capability_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_recovery_store.sql:10` | `original_delivery_receipt_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_recovery_store.sql:37` | `request_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_recovery_store.sql:58` | `recovery_receipt_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_recovery_store.sql:61` | `original_delivery_receipt_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_status_store.sql:3` | `feed_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_status_store.sql:5` | `operator_id` | length() BETWEEN 1 AND 512; octet_length() <= 2048 |
| `src/finding_status_store.sql:31` | `epoch_id` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:86` | `epoch_id` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:148` | `intent_id` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:152` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:191` | `published_epoch_id` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:265` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:280` | `retracted_epoch_id` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:338` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:362` | `first_epoch_id` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:392` | `finding_id` | length() = 64; octet_length() <= 256 |
| `src/finding_status_store.sql:397` | `epoch_id` | length() = 64; octet_length() <= 256 |
| `src/fiscal_store.sql:16` | `policy_id` | length() = 64; octet_length() <= 256 |
| `src/fiscal_store.sql:27` | `charter_id` | length() = 64; octet_length() <= 256 |
| `src/fiscal_store.sql:40` | `schedule_id` | length() = 64; octet_length() <= 256 |
| `src/fiscal_store.sql:54` | `proposal_id` | length() = 64; octet_length() <= 256 |
| `src/fiscal_store.sql:65` | `admission_id` | length() = 64; octet_length() <= 256 |
| `src/fiscal_store.sql:88` | `approval_id` | length() = 64; octet_length() <= 256 |
| `src/fiscal_store.sql:99` | `activation_id` | length() = 64; octet_length() <= 256 |
| `src/fiscal_store.sql:110` | `readiness_id` | length() = 64; octet_length() <= 256 |
| `src/fiscal_store.sql:152` | `transition_id` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:4` | `ceremony_id` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:130` | `roster_id` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:186` | `rotation_id` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:283` | `session_id` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:288` | `authorization_slot_id` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:297` | `authorization_id` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:317` | `ceremony_id` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:399` | `session_id` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:403` | `authorization_slot_id` | length() = 64; octet_length() <= 256 |
| `src/frost_store/schema.rs:412` | `authorization_id` | length() = 64; octet_length() <= 256 |
| `src/receipt_store/openings.rs:18` | `receipt_id` | length() = 64 |
| `src/receipt_store/openings.rs:27` | `receipt_id` | length() = 64 |
| `src/receipt_store/openings.rs:37` | `store_id` | length() = 32 |
| `src/receipt_store/openings.rs:44` | `receipt_id` | length() = 64 |
| `src/receipt_store/openings.rs:45` | `origin_store_id` | length() = 32 |
| `src/receipt_store/openings.rs:52` | `receipt_id` | length() = 64 |
| `src/receipt_store/openings.rs:53` | `origin_store_id` | length() = 32 |
| `src/receipt_store/openings.rs:65` | `origin_store_id` | length() = 32 |
| `src/receipt_store/openings.rs:69` | `stored_receipt_id` | length() = 64 |
| `src/receipt_store/openings.rs:71` | `incoming_receipt_id` | length() = 64 |
| `src/receipt_store/openings.rs:73` | `source_node_id` | length() BETWEEN 1 AND 2048; octet_length() <= 8192 |
| `src/receipt_store/openings.rs:86` | `origin_store_id` | length() = 32 |
| `src/receipt_store/openings.rs:93` | `member_node_id` | length() BETWEEN 1 AND 2048; octet_length() <= 8192 |
| `src/receipt_store/openings.rs:94` | `origin_store_id` | length() = 32 |
| `src/receipt_store/openings.rs:99` | `peer_node_id` | length() BETWEEN 1 AND 2048; octet_length() <= 8192 |
| `src/revocation_store.rs:935` | `entry_id` | length() = 68 |
| `src/root_exchange_store.sql:61` | `capability_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/root_exchange_store.sql:95` | `capability_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/root_exchange_store.sql:139` | `capability_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/root_exchange_store.sql:157` | `capability_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/root_exchange_store.sql:161` | `root_policy_rule_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/root_exchange_store.sql:188` | `client_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/root_exchange_store.sql:379` | `capability_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:332` | `tenant_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:375` | `tenant_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:390` | `tenant_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:462` | `tenant_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:463` | `application_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:464` | `session_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:465` | `tool_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:480` | `tenant_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:481` | `operation_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:485` | `application_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:486` | `session_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:487` | `tool_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:510` | `source_tenant_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:517` | `observation_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/sealed_decoy_registry.rs:519` | `observing_tenant_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/security_state/effect_finality/schema.rs:7` | `tenant_id` | length()  |
| `src/security_state/effect_finality/schema.rs:9` | `effect_id` | length()  |
| `src/security_state/effect_finality/schema.rs:10` | `action_id` | length()  |
| `src/tool_outcome_store.sql:70` | `outcome_id` | length() = 64 |
| `src/tool_outcome_store.sql:73` | `request_id` | length() BETWEEN 1 AND 512 |
| `src/tool_outcome_store.sql:152` | `evaluation_id` | length() = 64 |
| `src/work_graph_store.sql:3` | `graph_id` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |

#### J: serialized artifact columns (supplementary, not in the 311): JSON, bytes, proofs and receipts with a length bound, digest columns excluded (155)

| file:line | column | limit |
|---|---|---|
| `src/admission_operation_dpop_claim.sql:25` | `claim_json` | length() BETWEEN 1 AND 65536 |
| `src/admission_operation_dpop_claim.sql:28` | `operation_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_dpop_claim.sql:75` | `release_json` | length() BETWEEN 1 AND 65536 |
| `src/admission_operation_dpop_claim.sql:78` | `operation_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_governed_approval_claim.sql:24` | `claim_json` | length() BETWEEN 1 AND 16384 |
| `src/admission_operation_governed_approval_claim.sql:27` | `operation_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_governed_approval_claim.sql:75` | `release_json` | length() BETWEEN 1 AND 16384 |
| `src/admission_operation_governed_approval_claim.sql:78` | `operation_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_nonce.sql:7` | `issuance_json` | length() BETWEEN 1 AND 16384 |
| `src/admission_operation_nonce.sql:8` | `operation_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_nonce.sql:28` | `reservation_json` | length() BETWEEN 1 AND 16384 |
| `src/admission_operation_nonce.sql:29` | `ready_operation_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_nonce.sql:45` | `operation_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_nonce_preflight.sql:7` | `ownership_json` | length() BETWEEN 1 AND 4096 |
| `src/admission_operation_nonce_preflight.sql:8` | `operation_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_recovery.sql:7` | `payload` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_runtime_participant.sql:23` | `claim_json` | length() BETWEEN 1 AND 16384 |
| `src/admission_operation_runtime_participant.sql:26` | `operation_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_runtime_participant.sql:80` | `release_json` | length() BETWEEN 1 AND 16384 |
| `src/admission_operation_runtime_participant.sql:83` | `operation_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_security_participant_state.sql:73` | `canonical_body` | length() <= 1048576 |
| `src/admission_operation_security_participant_state.sql:234` | `label_json` | length() <= 1048576 |
| `src/admission_operation_security_participant_state.sql:245` | `label_json` | length() <= 1048576 |
| `src/admission_operation_security_participant_state.sql:257` | `label_json` | length() <= 1048576 |
| `src/admission_operation_store.sql:10` | `operation_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_store.sql:62` | `request_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_store.sql:68` | `context_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:308` | `proposal_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_store.sql:427` | `projection_json` | length() BETWEEN 1 AND 4194304 |
| `src/admission_operation_store.sql:430` | `manifest_json` | length() BETWEEN 1 AND 262144 |
| `src/admission_operation_store.sql:480` | `record_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:519` | `atom_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:569` | `record_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:624` | `record_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1064` | `normalized_request_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1072` | `claim_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1080` | `receipt_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1088` | `iou_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1096` | `offer_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1108` | `bind_authorization_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1128` | `agreement_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1144` | `status_proof_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1164` | `result_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1333` | `record_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1367` | `record_json` | length() BETWEEN 1 AND 1048576 |
| `src/admission_operation_store.sql:1548` | `reservation_json` | length() > 0 |
| `src/admission_operation_store.sql:1626` | `transition_json` | length() > 0 |
| `src/admission_operation_store/stop_epoch.rs:27` | `payload` | length() BETWEEN 1 AND 4096 |
| `src/approval_store.rs:92` | `members_json` | octet_length() BETWEEN 2 AND 262144 |
| `src/caller_execution_ledger.sql:24` | `report` | length() BETWEEN 1 AND 1048576 |
| `src/channel_lifecycle_store.sql:20` | `state_json` | length() BETWEEN 1 AND 1048576 |
| `src/channel_lifecycle_store.sql:88` | `open_intent_json` | length() BETWEEN 1 AND 1048576 |
| `src/channel_lifecycle_store.sql:96` | `open_json` | length() BETWEEN 1 AND 1048576 |
| `src/channel_lifecycle_store.sql:97` | `lifecycle_json` | length() BETWEEN 1 AND 1048576 |
| `src/channel_lifecycle_store.sql:98` | `escrow_json` | length() BETWEEN 1 AND 1048576 |
| `src/channel_lifecycle_store.sql:309` | `plan_json` | length() BETWEEN 1 AND 4194304 |
| `src/channel_lifecycle_store.sql:386` | `reservation_json` | length() BETWEEN 1 AND 1048576 |
| `src/channel_lifecycle_store.sql:396` | `authority_pins_json` | length() BETWEEN 1 AND 262144 |
| `src/channel_lifecycle_store.sql:471` | `replay_json` | length() BETWEEN 1 AND 4194304 |
| `src/channel_release_publisher_store.sql:123` | `closing_lifecycle_json` | length() BETWEEN 1 AND 1048576 |
| `src/channel_release_publisher_store.sql:127` | `closing_escrow_json` | length() BETWEEN 1 AND 1048576 |
| `src/channel_release_publisher_store.sql:205` | `authorization_json` | length() BETWEEN 1 AND 1048576 |
| `src/channel_release_publisher_store.sql:223` | `prepared_call_json` | length() BETWEEN 1 AND 1048576 |
| `src/economic_state_cache.sql:13` | `base_view_json` | length() BETWEEN 1 AND 4194304 |
| `src/economic_state_cache.sql:14` | `batch_json` | length() BETWEEN 1 AND 1048576 |
| `src/economic_state_cache.sql:16` | `committed_view_json` | length() BETWEEN 1 AND 4194304 |
| `src/economic_state_cache.sql:19` | `operation_binding_json` | length() BETWEEN 1 AND 65536 |
| `src/economic_state_cache.sql:36` | `descriptor_json` | length() BETWEEN 1 AND 4194304 |
| `src/economic_state_cache.sql:91` | `head_json` | length() BETWEEN 1 AND 1048576 |
| `src/economic_state_cache.sql:109` | `head_json` | length() BETWEEN 1 AND 1048576 |
| `src/finding_challenge_store.sql:70` | `challenge_envelope_json` | length() BETWEEN 1 AND 1048576 |
| `src/finding_challenge_store.sql:139` | `outcome_envelope_json` | length() BETWEEN 1 AND 1048576 |
| `src/finding_challenge_store.sql:423` | `authorization_json` | length() BETWEEN 1 AND 4194304 |
| `src/finding_challenge_store.sql:460` | `authorization_json` | length() BETWEEN 1 AND 4194304 |
| `src/finding_market_store.sql:6` | `artifact_json` | length() BETWEEN 1 AND 262144; octet_length() <= 1048576 |
| `src/finding_market_store.sql:43` | `blob_bytes` | length() BETWEEN 1 AND 1048576 |
| `src/finding_market_store.sql:76` | `backing_envelope_json` | length() BETWEEN 1 AND 262144; octet_length() <= 1048576 |
| `src/finding_market_store.sql:233` | `admission_envelope_json` | length() BETWEEN 1 AND 262144; octet_length() <= 1048576 |
| `src/finding_market_store.sql:317` | `admission_envelope_json` | length() BETWEEN 1 AND 262144; octet_length() <= 1048576 |
| `src/finding_purchase_store.sql:341` | `record_json` | length() BETWEEN 1 AND 262144 |
| `src/finding_purchase_store.sql:369` | `record_json` | length() BETWEEN 1 AND 262144 |
| `src/finding_status_store.sql:163` | `intent_bytes` | length() BETWEEN 1 AND 262144 |
| `src/finding_status_store.sql:183` | `finality_evidence_bytes` | length() BETWEEN 1 AND 262144 |
| `src/finding_status_store.sql:350` | `status_value_bytes` | length() BETWEEN 1 AND 4096 |
| `src/finding_status_store.sql:407` | `proof_bytes` | length() BETWEEN 1 AND 262144 |
| `src/finding_status_store.sql:422` | `status_value_bytes` | length() BETWEEN 1 AND 4096 |
| `src/fiscal_store.sql:3` | `state_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:22` | `policy_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:74` | `state_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:117` | `registry_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:156` | `proof_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:185` | `activated_admission_json` | length() BETWEEN 1 AND 4194304 |
| `src/fiscal_store.sql:230` | `activated_admission_json` | length() BETWEEN 1 AND 4194304 |
| `src/frost_store/schema.rs:9` | `config_json` | length() > 0 |
| `src/frost_store/schema.rs:115` | `envelope_json` | length() BETWEEN 1 AND 32768 |
| `src/frost_store/schema.rs:136` | `roster_json` | length() > 0 |
| `src/frost_store/schema.rs:142` | `checkpoint_json` | length() > 0 |
| `src/frost_store/schema.rs:202` | `predecessor_checkpoint_json` | length() > 0 |
| `src/frost_store/schema.rs:211` | `target_roster_json` | length() > 0 |
| `src/frost_store/schema.rs:220` | `burn_summary_json` | length() > 0 |
| `src/frost_store/schema.rs:319` | `authorization_body_json` | length() > 0 |
| `src/frost_store/schema.rs:327` | `bound_checkpoint_json` | length() > 0 |
| `src/frost_store/schema.rs:344` | `commitment_bytes` | length() > 0 |
| `src/frost_store/schema.rs:430` | `authorization_body_json` | length() > 0 |
| `src/frost_store/schema.rs:431` | `roster_json` | length() > 0 |
| `src/frost_store/schema.rs:439` | `bound_checkpoint_json` | length() > 0 |
| `src/frost_store/schema.rs:447` | `commitments_json` | length() > 0 |
| `src/frost_store/schema.rs:455` | `shares_json` | length() > 0 |
| `src/root_exchange_store.sql:240` | `root_capability` | length() BETWEEN 1 AND 65536 |
| `src/sealed_decoy_registry.rs:529` | `evidence_ref` | length() BETWEEN 1 AND 256; octet_length() <= 1024 |
| `src/security_state/automatic_preparation.rs:14` | `prepared_binding_body` | length() <= 1048576 |
| `src/security_state/correlation_schema.rs:16` | `body` | length() <= 1048576 |
| `src/security_state/correlation_schema.rs:30` | `body` | length() <= 1048576 |
| `src/security_state/correlation_schema.rs:32` | `source_evidence` | length() <= 1048576 |
| `src/security_state/correlation_schema.rs:84` | `body` | length() <= 1048576 |
| `src/security_state/declassification_schema.rs:83` | `canonical_body` | length() <= 1048576 |
| `src/security_state/effect_finality/schema.rs:12` | `marker_body` | length() BETWEEN 1 AND 16384 |
| `src/security_state/participant_source/schema.rs:27` | `canonical_bytes` | length() BETWEEN 1 AND 65536 |
| `src/security_state/response_schema.rs:52` | `plan_body` | length() <= 1048576 |
| `src/security_state/schema.rs:173` | `label_json` | length() <= 1048576 |
| `src/security_state/schema.rs:182` | `label_json` | length() <= 1048576 |
| `src/security_state/schema.rs:193` | `label_json` | length() <= 1048576 |
| `src/security_state/schema.rs:314` | `canonical_body` | length() <= 1048576 |
| `src/security_state/schema.rs:543` | `body` | length() <= 1048576 |
| `src/security_state/schema.rs:559` | `body` | length() <= 1048576 |
| `src/security_state/schema.rs:561` | `source_evidence` | length() <= 1048576 |
| `src/security_state/schema.rs:601` | `body` | length() <= 1048576 |
| `src/security_state/schema.rs:634` | `body` | length() <= 1048576 |
| `src/security_state/schema.rs:654` | `body` | length() <= 1048576 |
| `src/security_state/schema.rs:677` | `body` | length() <= 1048576 |
| `src/security_state/schema.rs:707` | `body` | length() <= 1048576 |
| `src/security_state/schema.rs:730` | `authorization_body` | length() <= 1048576 |
| `src/security_state/schema.rs:734` | `response_body` | length() <= 1048576 |
| `src/security_state/schema.rs:751` | `prepared_binding_body` | length() <= 1048576 |
| `src/security_state/schema.rs:767` | `body` | length() <= 1048576 |
| `src/security_state/schema.rs:798` | `request_body` | length() <= 2097152 |
| `src/security_state/schema.rs:800` | `result_body` | length() <= 1048576 |
| `src/security_state/schema.rs:802` | `resulting_snapshot_body` | length() <= 2097152 |
| `src/security_state/schema.rs:865` | `request_body` | length() <= 2097152 |
| `src/security_state/schema.rs:867` | `result_body` | length() <= 1048576 |
| `src/security_state/schema.rs:869` | `resulting_snapshot_body` | length() <= 2097152 |
| `src/security_state/schema.rs:892` | `affected_ids_body` | length() <= 1048576 |
| `src/security_state/schema.rs:927` | `request_body` | length() <= 2097152 |
| `src/security_state/schema.rs:929` | `result_body` | length() <= 1048576 |
| `src/security_state/schema.rs:931` | `resulting_snapshot_body` | length() <= 2097152 |
| `src/security_state/schema.rs:954` | `frozen_affected_ids_body` | length() <= 1048576 |
| `src/security_state/schema.rs:990` | `request_body` | length() <= 2097152 |
| `src/security_state/schema.rs:992` | `result_body` | length() <= 1048576 |
| `src/security_state/schema.rs:995` | `resulting_snapshot_body` | length() <= 2097152 |
| `src/security_state/schema.rs:1002` | `pending_contribution_body` | length() <= 2097152 |
| `src/security_state/schema.rs:1067` | `request_body` | length() <= 2097152 |
| `src/security_state/schema.rs:1069` | `result_body` | length() <= 1048576 |
| `src/tool_outcome_store.sql:13` | `canonical_bytes` | length() = |
| `src/tool_outcome_store.sql:84` | `outcome_json` | length() BETWEEN 1 AND 1048576 |
| `src/tool_outcome_store.sql:166` | `evaluation_json` | length() BETWEEN 1 AND 67108864 |
