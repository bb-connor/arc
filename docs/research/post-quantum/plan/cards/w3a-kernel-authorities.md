# W3a: `chio-kernel` KernelAuthorities, role-bound signers, role key resolver

Master plan: section 5.2 (`KernelAuthorities` gives each authority its own `RoleSigner`; lands at wave 3), section 5.1 (two trust modes, two verification results), section 6 wave 3 row, section 12. Design note: `ws2-kernel-authorities.md`. Holding file: `cutover-wave-items.md` (threshold issuance done condition, CR-6, CR-7, bilateral signer, quorum callers, revocation root, model cards (a), subject possession in the adapters). Size **L** after the split below. Owner WS2.

Line numbers are on `origin/pq/a1a` (`0ce57e0a90`) unless marked "main" (`origin/main` = `2949907fc5`). This card starts after a1a merges, so a1a is the base the worker will see.

## Split (scope is above L)

`chio-kernel` has 627 source files; `config.keypair` or `keypair:` appears on 288 lines in 112 files; `KernelConfig {` is built in 19 files inside the crate. The full wave 3 kernel scope (authorities, threshold tests, CR-6, CR-7, the bilateral key, quorum callers, approval verification, continuation and archive types, model cards) is above L. It is split:

- **w3a (this card).** `KernelAuthorities`, the role signers and their slots, the kernel's `RoleKeyResolver`, startup and reload, frozen signer identities for retained work, the five threshold issuance tests, CR-6, CR-7, the dedicated ExemptDsse key, kernel identifiers as `KeyId`, capability pre-admit returning `VerifiedCapability` with one trust snapshot per request, and every identity-over-signature case in kernel-owned bodies.
- **w3b (handed off; specified in section "W3b hand-off" below, to be written as its own card).** The quorum callers, governed approval token verification, `authorization_capability_hash`, continuation and upstream proof role checks, the two-proof archive type, `VerifiedModelCard` in `weights_binding`, and the revocation-root record.
- **Not in w3a or w3b.** Subject possession in `chio-kernel-browser`, `chio-kernel-mobile`, `chio-cpp-kernel-ffi` (w2c F8): separate crates, wave unassigned; proposed as `w3c` for the steward to assign. Presentation envelope `keys`: `chio-http-core`, not this crate.

## 1. Goal

On the branch, `ChioKernel` holds no `Keypair`. It holds one immutable `Arc<KernelAuthorities>` snapshot: one `RoleSigner` per kernel role (Receipt, Dispatch, Capability, Checkpoint, FindingPool, ExemptDsse), no `KeyId` in two slots, built only from supplied seeds or signers and never generated. Every signature the kernel makes goes through the slot for its schema's role; every signature it checks is checked under a key chosen by role and `KeyId` from its resolver, never under the key embedded in the artifact. A reload installs a new snapshot atomically or changes nothing, retained work keeps the signer `KeyId` it was admitted under and is refused rather than re-signed if that changed, and the five threshold issuance tests pass on ML-DSA-87.

## 2. Branch

`pq/w3a`, from `project/pq-cutover` after the wave 2 rows for `chio-kernel-core` (w2c), `chio-federation` (w2d), `chio-keyring` (w2a) and the wave 3 rows for `chio-core` and `chio-settle` are on the frontier. Frontier row added by this card: `chio-kernel`, `cargo test -p chio-kernel --all-targets`.

## 3. Files and crates

All in `crates/kernel/chio-kernel`. No other crate is edited. Downstream crates that build `KernelConfig` (`chio-control-plane`, `chio-cli`, `chio-tower`, `chio-api-protect`, `chio-http-core`, `chio-config`, `chio-conformance`, the edges' fuzz targets) are beyond the frontier and move in their own wave; they appear in "beyond" as `broken` or `blocked` and that is expected.

### 3.1 New: `src/kernel/authorities.rs`

```rust
pub struct KernelAuthorities {
    receipt: RoleSigner,            // AuthorityRole::Receipt
    dispatch: RoleSigner,           // AuthorityRole::Dispatch
    capability: RoleSigner,         // AuthorityRole::Capability
    checkpoint: Option<RoleSigner>, // AuthorityRole::Checkpoint
    finding_pool: Option<RoleSigner>, // AuthorityRole::FindingPool
    exempt_dsse: Option<RoleSigner>,  // AuthorityRole::ExemptDsse
    ids: SlotKeyIds,                // KeyId per slot, read once at build
}

pub struct KernelAuthoritiesSpec {
    pub receipt: RoleSigner,
    pub dispatch: RoleSigner,
    pub capability: RoleSigner,
    pub checkpoint: Option<RoleSigner>,
    pub finding_pool: Option<RoleSigner>,
    pub exempt_dsse: Option<RoleSigner>,
}

pub trait AuthoritySeedSource {
    /// Ok(None) means "this role has no seed". It never creates one.
    fn seed(&self, role: AuthorityRole) -> Result<Option<Zeroizing<[u8; 32]>>, SeedSourceError>;
}

impl KernelAuthorities {
    pub fn new(spec: KernelAuthoritiesSpec, profile: AuthorityProfile) -> Result<Self, KernelAuthoritiesError>;
    pub fn from_seeds(source: &dyn AuthoritySeedSource, profile: AuthorityProfile) -> Result<Self, KernelAuthoritiesError>;
    pub fn derive_local(root: &LocalRootSeed) -> Result<Self, KernelAuthoritiesError>; // single-node profile only
    pub fn receipt(&self) -> ReceiptSigner<'_>;              // w2c type; refuses a non-Receipt role
    pub fn checkpoint(&self) -> Option<CheckpointSigner<'_>>; // w2c type
    pub fn dispatch(&self) -> &RoleSigner;
    pub fn capability(&self) -> &RoleSigner;
    pub fn finding_pool(&self) -> Option<&RoleSigner>;
    pub fn exempt_dsse(&self) -> Option<&RoleSigner>;
    pub fn key_id(&self, role: AuthorityRole) -> Option<KeyId>;
}
```

`AuthorityProfile` is a closed enum: `Local`, `Checkpointing`, `FindingMarket`, `Federated`, and the sets of them a deployment declares. It says which optional slots are required. `KernelAuthorities::new` refuses, each with its own `KernelAuthoritiesError` variant:

1. A slot whose `RoleSigner::role()` is not the slot's role (`SlotRoleMismatch { slot, role }`).
2. Two slots whose signers report the same `KeyId` (`KeyInTwoRoles { first, second }`).
3. A signer whose `public_key()` fails (`SignerUnavailable { role }`).
4. A required slot missing for the profile (`MissingSlot { role }`), for example `Checkpoint` absent while `checkpoint_batch_size > 0`.
5. A slot `KeyId` that is also in the configured Capability trust set (`OwnKeyInTrustSet { role }`), except the Capability slot itself.

`from_seeds` calls `source.seed(role)` once per role the profile needs. `Ok(None)` is `MissingSeed { role }`. It builds each signer with `Keypair::from_seed` (w1a, infallible, seed zeroized) and then calls `new`. There is no path that calls `Keypair::generate`.

`derive_local` keeps the WS2 design: HKDF-SHA-512, salt `chio.authority-seed.v1`, info = the role's label, one 32-byte seed per role. `LocalRootSeed` is a zeroizing newtype whose `Debug` prints `LocalRootSeed(..)`. It is for the single-node profile and tests (`KernelConfig::for_tests(seed)`); `derive_local` still goes through `new`, so the distinct-key check runs.

`Debug` for `KernelAuthorities` prints slot names and `KeyId`s only. No field is `pub`.

### 3.2 New: `src/kernel/key_resolver.rs`

`KernelKeyResolver` implements `RoleKeyResolver` (w1b). It is built from three inputs, each a `KeySet` (w1b; re-hashes untrusted keys): the current snapshot's slot keys, the operator's verify-only keys per role (`KernelConfig.verify_only_keys`, for keys retired by a reload), and the trusted issuers (`KernelConfig.capability_issuers`, replacing `ca_public_keys`). `resolve(role, &KeyId)` returns a key only if that `KeyId` is listed for that role. A key listed for Capability does not resolve for Receipt, and the reverse. It is rebuilt with each snapshot and swapped with it.

### 3.3 Changed files

| File | Change |
|---|---|
| `src/kernel/kernel_struct.rs:247-251` | `KernelConfig.keypair: Keypair` and `ca_public_keys` deleted. New: `authorities: Arc<KernelAuthorities>` (required, no default), `capability_issuers: KeySet`, `verify_only_keys: RoleKeySet`. `ChioKernel` gains `authorities: ArcSwap<AuthoritySnapshot>` (snapshot = authorities + resolver + generation). Deleted fields: `finding_pool_receipt_authority: Option<Keypair>` (main :655), `signing_authority: KernelSigningAuthority`. |
| `src/kernel/signing_authority.rs` | Deleted. `freeze_receipt_signing_identity` and `require_original_receipt_signer` move to `authorities.rs` as `freeze(role) -> FrozenSignerIdentity` and `require_frozen(&FrozenSignerIdentity)`. |
| `src/tool_outcome/receipt_signing.rs:9-21` | `FrozenReceiptSigningIdentityV1 { public_key }` becomes `FrozenSignerIdentityV1 { role: AuthorityRole, key_id: KeyId }`. `supports_compacted_value_replay` (:36-54) loses its `SigningAlgorithm::Ed25519` test and its `public_key == capability.issuer` test (the receipt key is no longer the capability key; see author decision D7). |
| `src/kernel/construction.rs:248, 255, 283, 324` | Build from `config.authorities`; the signing task takes the Receipt slot; `LocalCapabilityAuthority` takes the Capability slot. |
| `src/kernel/construction.rs:929` | `enable_background_checkpoints` takes the same owned issuance provider as explicit creation. |
| `src/kernel/construction.rs:1526` | `federation_local_kernel_id` fallback becomes `kernel:<KeyId text>` of the Receipt slot. |
| `src/kernel/construction.rs:1543-1620` | `apply_federation_cosign` checks participants against, and signs DSSE with, the ExemptDsse slot. Missing slot: refused (`FederationCosignUnavailable`). |
| `src/kernel/construction.rs:1099` | `set_capability_authority` deleted; the Capability slot is the authority. |
| `src/kernel/threshold_issuance.rs:56` | The proposal identity binds the policy authority by `KeyId` (3.5). The proposal is signed with the Capability slot via `sign_wrapped_for_identity(capability, frozen.key_id, ..)`, not the receipt backend. `threshold_proposal_signing_key` reads the Capability slot. `revalidate_pending_threshold_proposal` compares the pending record's frozen Capability `KeyId` with the current snapshot. |
| `src/execution_nonce.rs:153, 356`; `src/admission_operation/execution_nonce/profile.rs:79, 135`; `src/kernel/admission_coordinator/nonce_admission.rs:92-111`; `src/kernel/admission_coordinator/execution_nonce.rs:440-446` | Nonces are signed by the Dispatch slot and verified under the Dispatch `KeyId` of the request's snapshot. |
| `src/kernel/admission_coordinator/return_context/caller.rs:206, 252, 380`; `.../caller/report.rs:77`; `src/caller_delivery.rs:141, 173-190, 253, 301` | Caller dispatch authorization signed by the Dispatch slot; `kernel_public_key: PublicKey` in `CallerDispatchAuthorizationBodyV1` becomes `signer: KeyId` (section 12 field name); checks compare with the operation's frozen Dispatch identity. `caller_authorization_digest` (:190) becomes body-only (see 3.5). |
| `src/kernel/admission_coordinator/federation_context.rs:76, 168` | Local public key from the ExemptDsse slot. |
| `src/receipt_namespace.rs:44`; `src/kernel/validation.rs:761`; `src/kernel/admission_terminal_receipt.rs` (`kernel:{}` at about :876) | `kernel:{hex}` becomes `kernel:<KeyId text>`. |
| `src/kernel/validation.rs:320` | `pub fn public_key()` deleted; callers use `key_id(role)`. |
| `src/kernel/terminal.rs:1649, 1718`; `src/admission_operation/projection/channel_terminal_authority.rs:240-255` | Channel terminal projection takes `ReceiptSigner`, not `&Keypair`; verified under the frozen Receipt `KeyId`, not the embedded key. |
| `src/kernel/dispatch.rs:1075`; `src/kernel/evaluation/nested_flow_evaluation.rs:1650`; `src/kernel/governed_validation.rs:346`; `src/kernel/responses/allow_responses.rs:678, 958-973, 995`; `src/kernel/session_ops.rs:616-622`; `src/kernel/effect_obligation/post_effect.rs:60`; `src/kernel/effect_obligation/runtime.rs:82`; `src/kernel/effect_obligation/recovery.rs:575` | `config.keypair` reads replaced by the Receipt slot (receipts, child receipts, lineage statement, session anchor) or the Checkpoint slot (`create_next_receipt_checkpoint`). `child_keypair` becomes the Receipt slot. |
| `src/kernel/receipt_persistence.rs:49-60` (main) | CR-6: the finding-pool mutation receipt is signed by the FindingPool slot under `chio.finding.pool-mutation-receipt.v1`, no longer under `chio.receipt.v1` by a side `Keypair`. `set_finding_pool_receipt_authority` (`purchase_gate.rs:143`) deleted; the slot is the authority. |
| `src/authority/replication.rs:192-231, 262-272, 296-342` | CR-7: `sign_change` for `Recover` takes a `RoleSigner` of role `AuthorityRecovery` and signs under `chio.authority-recovery.v1`; other changes take the Capability slot and sign under `chio.authority-lifecycle.v1`. `verify_authority_chain` resolves the Recover signer through the pinned recovery root in the distinct `AuthorityRecovery` resolver set and refuses a lifecycle-id body whose change is `Recover`. `recovery_public_key_hex`, `public_key_hex` become `KeyId`. Commitments become body-only (3.5). |
| `src/authority.rs:240-260, 349, 463, 536-581, 590` | `CapabilityAuthority` keeps `authority_key_id`, `trusted_key_ids`, `check_issuer_lifecycle`, issue functions. `LocalCapabilityAuthority` wraps the Capability slot. `GovernedCapabilityAuthority(Arc<dyn SigningBackend>)` becomes `GovernedCapabilityAuthority(RoleSigner)`. `validate_issued_response_at` verifies under the resolved Capability key, not the embedded key. |
| `src/kernel/validation/capability_evidence.rs:28-110` | `verify_capability_full_typed_with_clock` returns the `VerifiedCapability` (w2c). The twelve callers (`active_response_admission.rs:483`, `collection_context.rs:127, 204`, `recovery_actor.rs:110`, `native_dispatch.rs:210`, `dispatch.rs:747`, `async_evaluation_core.rs:232`, `evaluation_entry.rs:74, 426`, `nested_flow_evaluation.rs:248`, `tool_approval.rs:57`) take it by value and read fields only from it. |
| `src/kernel/validation/portable.rs:~113`; `src/kernel/validation/issuer_trust.rs` | `trusted_issuer_keys()` is read once per request, into the request context, from the snapshot taken at admission. `portable.rs` uses that value. |
| `src/checkpoint.rs:32-102`; `src/receipt_store.rs:4, 806-860` | The receipt store trait passes an owned, thread-safe issuance provider through `create_next_receipt_checkpoint` and `enable_background_checkpoints`. The writer calls `build_checkpoint` with a fresh borrowed w2c context for this batch. Supply the verified Receipt-role key-log head for each issued checkpoint, including background batches (S-S4 below). Checkpoint callers that used `verify_integrity_embedded_key*` (deleted by w2c) use the resolver. |
| `src/kernel/settlement_observer.rs:165-195`; `src/kernel/responses/allow_responses.rs:450-460, 605-615, 793-803`; `src/admission_operation/projection.rs:229-232, 1256-1262`; `src/admission_operation/projection/authorization.rs:70-77`; `src/kernel/admission_terminal_receipt.rs:931-943`; `src/response_simulation_report.rs:163`; `src/kernel/active_response_coordinator/execution_validation.inc:428, 545` | Membership check followed by `verify_integrity_embedded_key` becomes one call: verify under the key the caller pinned (resolved by role and `KeyId`). See finding F1. |
| `src/kernel/mod.rs:821-843` | `LocalReceiptArtifact::verify_signature(&[PublicKey])` becomes `verify(&KernelKeyResolver)` resolving `AuthorityRole::Receipt`. The current shape also trusts capability-issuer keys for receipts (cross-role, finding F2); that union is removed here. |
| `src/kernel/tests/threshold_issuance.rs` | Five tests restored (section 7). |
| `src/kernel/tests/support_kernel_config.rs` and the 18 other in-crate `KernelConfig {` sites, `benches/fixtures/dispatch_request_fixture.rs`, `README.md` | `KernelConfig::for_tests(seed)` or explicit `authorities`. |

### 3.4 Kernel signer slots

| Slot | Role | Required | Signs (schema ids from w1b 3.4) | Today |
|---|---|---|---|---|
| receipt | Receipt | always | `chio.receipt.v1`, child receipt, lineage statement, session anchor, terminal projection, channel terminal outcome, compliance certificate, export commitment | `config.keypair` / receipt backend |
| dispatch | Dispatch | always | `chio.execution_nonce.v1`, `chio.operation_execution_nonce.v1`, `chio.caller-dispatch-authorization.v1` | receipt backend (nonces), `config.keypair` (caller dispatch) |
| capability | Capability | always | capability token, aggregate and cumulative root bindings, threshold approval proposal, authority lifecycle transition and snapshot envelope, budget snapshot anchor | `LocalCapabilityAuthority(config.keypair)`; proposal by receipt backend |
| checkpoint | Checkpoint | when `checkpoint_batch_size > 0` | `chio.checkpoint_statement.v1` | `config.keypair` |
| finding_pool | FindingPool | `FindingMarket` profile | `chio.finding.pool-mutation-receipt.v1` (CR-6) | `Option<Keypair>` under `chio.receipt.v1` |
| exempt_dsse | ExemptDsse | `Federated` profile | bilateral DSSE cosign | `config.keypair` |

Not held: `AuthorityRecovery` (the kernel verifies under the pinned recovery root; the recovery key is offline and is passed to `sign_change` by the operator tool only), Subject (approvers, DPoP, caller delivery report), ActiveResponse (signer is in `chio-control-plane`; the kernel verifies). `chio.call_chain_continuation.v1` is DELETE (role-table-part1); the kernel does not sign it.

### 3.5 Identity over bodies: every case found in `chio-kernel`

Grep run: `canonical_json_bytes(` over a signed artifact, `digest(self)`, `sha256_hex(` near `signature`, in `crates/kernel/chio-kernel/src` on a1a. Each row is either fixed in w3a, handed to w3b, or kept with the reason.

| Site | What is hashed | Disposition |
|---|---|---|
| `authority/replication.rs:234-235` `SignedAuthorityTransition::commitment` = `digest(self)` | body + signature; chained into the next body's `previous_commitment` | w3a: `digest(&self.body)` under new domain `chio.authority-transition-commitment.v2\0`. Two signatures over one body now give one chain. |
| `authority/replication.rs:341-342` `envelope_digest` = `digest(self)` | snapshot + proof incl. every transition signature and the envelope signature; used by `admission_operation/projection/factor_assignment.rs:42, 58, 86, 102` and `chio-control-plane` `authority_admission.rs:162` | w3a: body-only over (anchor digest, chain commitment, issued_at, expires_at, snapshot) under `chio.authority-envelope-digest.v2\0`. Control-plane caller moves in its own wave. |
| `caller_delivery.rs:173, 190` `caller_authorization_digest` | signed authorization incl. signature | w3a: body-only, `chio.caller-authorization-digest.v2\0`. |
| `admission_operation/remote_projection.rs:894-899` `channel_terminal_receipt_digest` | full `ChioReceipt` | w3a: `receipt_body_ref` (below). |
| `admission_operation/projection.rs:687-693` `consumer_receipt_digest` | full `ChioReceipt` | w3a: `receipt_body_ref`. |
| `kernel/evaluation/delivery_preparation.rs:44-48` `receipt_sha256` reference in metadata | full `ChioReceipt`; written into another signed body | w3a: `receipt_body_ref`. |
| `kernel/verified_treaty.rs:270-275` `remote_receipt_sha256` | full remote receipt; written into a signed binding | w3a: `receipt_body_ref`. |
| `kernel/effect_obligation.rs:322-337`, `post_effect.rs:81-90`, `recovery.rs:496-505, 590-600` `UnknownAppend.sha256` / `receipt_sha256` | full receipt, as the identity of an append whose outcome is unknown | w3a: `receipt_body_ref` plus a signature check under the frozen Receipt `KeyId`. |
| `kernel/effect_obligation/recovery.rs:643-650` byte equality with the durable copy | full bytes | w3a: compare bodies and verify both signatures. Today a hedged re-sign of the same body is reported as "conflicts with durable evidence" (review bar 3). |
| `admission_operation/remote_projection.rs:1235-1238` byte equality of a record with its stored canonical JSON | same stored instance | Kept: an exact-bytes check of one retained record, not an identity. |
| `stop/config.rs:319-320, 377, 457` `StopOperatorConfig::digest` = digest of `{signature, body}`; chained as `predecessor_digest` | body + signature | w3a: body-only, `chio.stop-operator-config-digest.v2\0`. The signer is an operator root, but the body and chain are in this crate. |
| `kernel/mod.rs:845-856` `LocalReceiptArtifact::artifact_hash` | full receipt; compared with the continuation token's parent hash | w3b (continuation; id is DELETE per D1, so this goes with it). |
| `threshold_approval/verification.rs:122` (main) `authorization_capability_hash` | full capability token incl. signature; lands in `authorizing_capability_digest` | w3b: body-only. |
| `ThresholdApprovalProposal` digest | signed proposal | Consume w1a and f1-approval: SHA-256(`chio.threshold-approval-proposal.v1\0` ‖ canonical unsigned proposal body), including `policy_authority: KeyId`. Resolve and verify the Capability signer independently on issuance, validation and reload. |
| Economic `checkpoint_digest` | chain and lookup identity | Use the v2 unsigned batch preimage (B2). Verify exact signed evidence separately. |

`receipt_body_ref(receipt) = SHA-256("chio.kernel.receipt-body-ref.v1\0" ‖ canonical(receipt.body()))` and the same for `ChildRequestReceipt::body()` under `chio.kernel.child-receipt-body-ref.v1\0`. `ChioReceipt::body()` exists at `chio-core-types/src/receipt/body.rs:459`, `ChildRequestReceipt::body()` at `lineage.rs:182`. A reference is always checked together with a signature verify under a resolved key; a body ref alone is never evidence.

### N6 producer handoff

Audit the signing queue and retry boundaries at `1189e74770`, under `src/kernel/`: `signing_task.rs:212,1002-1028`, `effect_obligation.rs:534`, `effect_obligation/recovery.rs:479`, `kernel_drop_guard.rs:433`, `responses/receipt_persistence.rs:120`, `session_ops/protocol_refusal.rs:262` and `session_ops/reports.rs:137`. Classify each path by the presence of verified effective capability evidence. Pass the bound subject through queueing and recovery with the original operation and tenant. Never synthesize a subject on a denial, report or legacy record that lacks this evidence. Test the same subject and ID through direct, queued and recovered signing, and refuse presentation after a tenant or subject substitution. Follow [W2c](w2c-kernel-core.md) and [N6](f2-disclosure.md).

## 4. Plan corrections that apply

- 5.2: `KernelAuthorities` with one `RoleSigner` per authority, at wave 3. This card.
- 5.1: two trust modes. The kernel's resolver serves pinned role keys (local) and a key directory (via `KeySet` built by the caller); archive verification (two proofs, "do not merge them") is w3b.
- Section 12: no `kind` field; the signer field is `signer` (a `KeyId`); out of scope: C4 backends, C5 sealed files, the C8 CLI family. The self-quote gate is removed with no replacement (section 4), so nothing here replaces `QuoteVerifier`.
- w1b 3.4 role table and CR-6 (`chio.finding.pool-mutation-receipt.v1`), CR-7 (`chio.authority-recovery.v1`, Capability key cannot sign it, lifecycle id refuses `Recover`).
- w1a: `sign_wrapped_for_identity`, `ensure_pinned_signer`, no `SigningBackend`, no `to_hex` on keys, no `verify_integrity_embedded_key`.
- w2c: `ReceiptSigner`, `CheckpointSigner`, `VerifiedCapability`, `EvaluateInput.keys: &dyn RoleKeyResolver`; steward change F10 (revocation root fixed by its producer, wave 3) is in w3b.
- Lead ruling (holding file): the five threshold issuance tests, on ML-DSA-87 `RoleSigner`s, in the `chio-tee-fips.yml` exact inventory.

## 5. Dependencies and overlaps

Must merge first: a1a (deletes floors, hybrid, `boot.rs`, `with_hybrid_signing_backend`), w1a, w1b, w2a, w2c, w2d, and the wave 3 cards for `chio-core` and `chio-settle` (both are `chio-kernel` dependencies; `chio-credentials` is not a dependency of `chio-kernel` on a1a, so the wave 3 `chio-credentials` card is not a prerequisite).

Overlaps:

| File | Owner |
|---|---|
| `src/threshold_approval/*`, `src/approval/collector.rs`, `src/receipt_store.rs:1145-1262` (reservation), `src/runtime.rs:169-207`, `src/kernel/governed_validation.rs` (approval, continuation, upstream proof parts), `src/weights_binding.rs` | w3b |
| `src/kernel/governed_validation.rs:345-369` (cross-role unions) | w3a deletes the receipt key from the proposal-authority union (it no longer signs proposals); w3b replaces the rest with role resolution |
| `src/receipt_store.rs:806-860` (checkpoint trait methods) | w3a |
| `.github/workflows/chio-tee-fips.yml` | w3a adds five names to the "Exact boot-gated threshold issuance" step (lines 107-140) |
| `chio-control-plane` `durable_admission.rs:89, 215`, `lib.rs:479-490` | Not this card; see finding F9 |

## 6. Must not change

- Receipt, nonce and checkpoint bodies other than the `signer: KeyId` field, the required checkpoint `receipt_key_log` binding in f1-kernel-artifacts section 5.6 and the digest domains named in 3.5.
- The admission state machine, `OperationConflict` semantics, and the retained-operation store layout other than the frozen identity type.
- Post-sign self-verification in the signing queue (WS2) stays.
- Preserve checkpoint evidence bytes. Reuse the core body-only proposal digest in section 3.5, with no signed-envelope fallback.
- No crate outside `crates/kernel/chio-kernel` is edited, except the one workflow file above.

## 7. Tests

All new tests are in `crates/kernel/chio-kernel`. Each property has a negative test.

### 7.1 Authorities: one key per role, fail-closed build

`src/kernel/authorities/tests.rs`:

- `one_key_in_two_roles_is_refused_at_install`: same seed in Receipt and Capability gives `KeyInTwoRoles`. Also run for every pair of slots (loop over the 15 pairs of the six slots).
- `slot_with_wrong_role_is_refused`: a `RoleSigner` of role Dispatch in the receipt slot gives `SlotRoleMismatch`.
- `missing_role_seed_refuses_to_build_authorities`: a seed source with no Capability seed gives `MissingSeed { role: Capability }` and calls no generator (the test source counts calls; the generator is not reachable from `from_seeds`).
- `missing_checkpoint_slot_with_batching_is_refused`.
- **Writer lifetime.** At `2cf155dc0e`, evidence_verify.rs:1387 borrows the signer. At `2949907fc5`, chio-store-sqlite receipt_store.rs:3863-3870 moves a clone into a writer task. Use an Arc-owned, Send + Sync issuance provider that acquires a coherent per-batch signing context on the writer, preserving distinct Receipt and Checkpoint keys. The provider owns access to the current authorities, never a cached registration-time checkpoint. Keep the borrow inside the issue call. Avoid re-entering the same writer while holding its transaction. Apply to foreground, background and ACP proxy calls. Queue work, rotate the authority and advance the head before execution. Require fresh verified inputs or refusal without publication. Test unavailable trust, cancellation and the same-key case.
- **S-S4 issuance (lead, 23:27 ET).** `checkpoint_binds_verified_receipt_key_log_before_signing` verifies that the issuer obtains the current witnessed Receipt-role key-log checkpoint from trusted local state for every batch. Pass `receipt_key_log = {log_id, checkpoint_hash, tree_size}` to w2c before signing and persist it in the canonical checkpoint. Verify the Genesis-derived policy id and role, body digest, consistent history and checked zero-based sequence plus one. Reject unavailable trust, stale state, fork or role substitution. Never invent a coordinate in a direct-key setup. The sealer rechecks freshness at seal time. Issuance never waits for it.
- `own_key_in_issuer_trust_set_is_refused`: the Receipt `KeyId` listed in `capability_issuers` gives `OwnKeyInTrustSet`.
- `role_signer_refuses_schema_of_other_role_in_kernel_path`: asking the Dispatch slot to sign `chio.receipt.v1` gives `RoleRefusedSchema` and the inner test signer records zero calls.
- `authorities_debug_prints_no_secret`: `format!("{:?}")` of `KernelAuthorities` and `LocalRootSeed` contains no seed byte hex and no key hex.
- `derive_local_gives_distinct_keys_per_role` and `derive_local_is_domain_separated` (expected seeds recomputed in the test with `hkdf` and `sha2`).
- Grep gate, run in acceptance: no `Keypair::generate` outside `#[cfg(test)]` code in `crates/kernel/chio-kernel/src` (8.3).

### 7.2 Resolver and role binding

`src/kernel/key_resolver/tests.rs`:

- `capability_key_does_not_resolve_as_receipt` and `receipt_key_does_not_resolve_as_capability`.
- `unlisted_key_id_does_not_resolve`.
- `retired_key_resolves_only_when_listed_verify_only`.
- `parent_receipt_signed_by_capability_issuer_is_refused` (`kernel/mod.rs` path; was accepted by the union in F2).

### 7.3 Reload after rotation

`src/kernel/tests/authority_reload.rs`:

- `reload_installs_new_snapshot_atomically`: concurrent requests see either the old or the new snapshot for their whole life, never a mix (a request admitted before the swap signs its nonce and receipt with old slots; one admitted after uses new slots).
- `failed_reload_leaves_previous_snapshot`: a spec with `KeyInTwoRoles` returns `Err` and the generation is unchanged.
- `retained_receipt_after_receipt_rotation_is_refused_not_resigned`: a retained operation frozen under the old Receipt `KeyId` resumes after reload and gets `OperationConflict`; the store holds no new receipt.
- `nonce_signed_before_dispatch_rotation_is_refused_after_reload`.
- `caller_report_after_dispatch_rotation_is_refused`.
- `old_receipt_verifies_after_reload_only_with_verify_only_key`.

### 7.4 The five threshold issuance tests (lead ruling)

Restored in `src/kernel/tests/threshold_issuance.rs` on ML-DSA-87 `RoleSigner`s. They replace main's versions at :551, :584, :617, :731, :742, which a1a deleted with `with_hybrid_signing_backend`, `QuoteVerifier` and `configure(floor)`. They keep main's assertion helper `assert_retained_identity_refused` (expects `KernelError::OperationConflict`, no new receipts, the proposal retained, zero tool invocations, pending unchanged) and the fixtures `approve`, `dispatch_and_retry_once`, `assert_pending_unchanged`, `assert_no_cumulative_reservation`.

| Test | Setup on the branch |
|---|---|
| `rotated_authority_does_not_resign_retained_proposal` | Pending proposal frozen under Capability key A; reload with key B; retry gives `OperationConflict`; no proposal signed by B exists. |
| `missing_seed_preserves_previous_authority` | Reload from a seed source with no Capability seed gives `MissingSeed`; generation unchanged; retained proposal dispatches once under A. |
| `failed_boot_reconfiguration_preserves_previous_authority` | Reload with a spec that fails `new` (same key in Receipt and Capability) gives `Err`; previous snapshot serves; proposal dispatches once. |
| `incompatible_installed_signer_denies_without_publishing_proposal` | The installed Capability `RoleSigner` wraps a test signer whose `sign` returns an outcome for a different public key than its install-time `KeyId`; `sign_wrapped_for_identity` refuses; request denied; no proposal stored or published. |
| `reconstructed_kernel_without_signer_refuses_retained_proposal` | A new `ChioKernel` over the same store with Capability key B (the original signer is absent); the retained proposal frozen under A is refused with `OperationConflict`. |

The five names are added to the "Exact boot-gated threshold issuance" `--expected` list in `.github/workflows/chio-tee-fips.yml`.

### 7.5 TOCTOU

`src/kernel/tests/capability_snapshot.rs`:

- `issuer_removed_between_preadmit_and_evaluation_uses_one_snapshot`: a resolver that drops the issuer after its first read; the request is decided on the first read and the second read never happens (counted).
- `evaluation_reads_capability_fields_from_verified_value`: compile-level: the twelve callers take `VerifiedCapability`; a doc test shows `evaluate(&CapabilityToken)` does not compile (`compile_fail`).

### 7.6 CR-6, CR-7

- `finding_pool_mutation_receipt_uses_its_own_schema_and_slot` and `receipt_slot_cannot_sign_finding_pool_mutation`.
- `capability_key_cannot_sign_authority_recovery` (CR-7, required by w1b).
- `lifecycle_schema_refuses_recover_transition` (CR-7, required by w1b).
- `recover_signed_by_previous_head_is_refused`.
- `authority_recovery_resolver_is_exclusive`: a transition signed by the pinned offline root succeeds. Refuse valid signatures from the other three recovery sets and Capability. Refuse a different root even when it carries a valid signature. Enforce the reverse direction for lifecycle transitions. Reject shared keys on construction and reload, preserving the old resolver after failure.
- `threshold_proposal_identity_survives_hedged_resigning`: two valid signatures over the same proposal have one digest. Changing `policy_authority` changes identity. Refuse a mismatched signer, a forged signature or the old envelope digest on reload.

### 7.7 Identity over bodies and hedged signing

For each w3a row in 3.5: `<name>_is_body_only`: sign the same body twice (two different signatures under ML-DSA-87 hedged), assert the digest is equal and the signatures differ. Names: `authority_transition_commitment_is_body_only`, `authority_envelope_digest_is_body_only`, `caller_authorization_digest_is_body_only`, `stop_config_digest_is_body_only`, `receipt_body_ref_is_body_only`, and `durable_child_receipt_resigned_body_is_not_a_conflict` (recovery.rs:643). Each has a domain test with the expected value recomputed with `sha2`.

### 7.8 Embedded-key verification (F1)

For each site in the F1 list: `<site>_refuses_artifact_signed_by_unpinned_key_that_names_pinned_key`. The artifact carries the pinned key in its key field and a valid signature from another key. Today the membership check passes and the embedded-key verify fails, so the outcome is already refuse; the test pins it so a later refactor cannot verify under the embedded key alone.

### 7.9 Bilateral

- `federation_cosign_without_exempt_dsse_slot_is_refused`.
- `federation_cosign_uses_exempt_dsse_not_receipt_key`.

### 7.10 Tests deleted

None beyond what a1a already deleted. Fixture edits to `KernelConfig` sites are not deletions.

## 8. Acceptance evidence

1. `cargo test -p chio-kernel --all-targets` passes; the frontier row runs it.
2. `bash scripts/run-exact-cargo-test-inventory.sh --label "Boot-gated threshold issuance" --allow-filtered --expected <list>` lists and passes the five names.
3. `git grep -n -E 'Keypair::generate' -- crates/kernel/chio-kernel/src` prints only lines inside `#[cfg(test)]` modules or `tests` files (the worker attaches the list).
4. `git grep -n -E 'config\.keypair|KernelSigningAuthority|SigningBackend|verify_integrity_embedded_key|to_hex\(\)' -- crates/kernel/chio-kernel/src` prints nothing outside the w3b-owned files named in section 5; the worker attaches what remains for w3b.
5. `git grep -n 'kernel:{}' -- crates/kernel/chio-kernel/src` prints nothing.
6. `python3 scripts/check-pq-cutover-frontier.py run` prints `PASS chio-kernel: ...`.
7. Lockfile: this card is lock-changing. `hkdf` (already in `Cargo.lock` at a1a, line 8303) and `zeroize` become direct dependencies of `chio-kernel` (neither is in its `Cargo.toml` today; `arc-swap` already is, line 91), which changes the lock's dependency list for the crate; new `.rs` files are added inside the crate. The three pins are re-pinned, `cargo xtask gen proof-coverage` runs last, and `python3 scripts/check-security-ci-contract.py` passes, per the README rule. The PR merges in lock order.

## 9. Findings: works on main but not correct by construction

F1. **Membership check, then verify under the embedded key.** The pinned key is compared with the artifact's own key field, then the signature is checked under the embedded key. Correct today only because both steps are next to each other; a reorder or a dropped check leaves embedded-key verification. Sites: `settlement_observer.rs:170-181`; `responses/allow_responses.rs:450-455, 605-611, 793-798`; `admission_operation/projection.rs:229-232, 1256-1262`; `projection/authorization.rs:70-77`; `response_simulation_report.rs:161-165`; `active_response_coordinator/execution_validation.inc:423-428, 545`; `authority.rs:240-254`; `approval.rs:186-247` and `approval/collector.rs:264, 540-547` (w3b); `threshold_approval/verification.rs:209-210, 268-270` (main; w3b); `threshold_approval/collector_validation.rs:121, 230` (w3b); `governed_validation.rs:285, 849, 1068` (w3b). `admission_terminal_receipt.rs:931-943` verifies under the embedded key after a key equality at about :899. `receipt_store.rs:1170, 1207` and `admission_operation/governed_approval_claim.rs:118-120` verify under the embedded key with no trust check at all (the latter says so in its doc; w3b).

F2. **Cross-role trust unions.** `governed_validation.rs:345-369` (`trusted_governance_authorities`, `trusted_threshold_proposal_authorities` adds the receipt backend key), `dispatch.rs:1071-1090` (continuation signer: kernel key or any CA or any capability authority key), `governed_validation.rs:964-966` with `kernel/mod.rs:821-843` (a parent receipt is trusted if signed by any capability issuer or the receipt key). A capability issuer can sign a "receipt" the kernel accepts as its own parent (confused deputy).

F3. **The receipt key signs non-receipt artifacts.** Threshold proposals (`threshold_issuance.rs:56`), execution nonces (`nonce_admission.rs:92-111`, `admission_coordinator/execution_nonce.rs:440-446`), caller dispatch authorizations (`return_context/caller.rs:206`), bilateral DSSE (`construction.rs:1608-1619`), checkpoints (`construction.rs:929`). One key in five roles.

F4. **Finding-pool receipts under `chio.receipt.v1`** by a side `Option<Keypair>` (main `kernel_struct.rs:655`, `receipt_persistence.rs:49-60`): a finding-pool mutation receipt and an ordinary receipt differ only by key, not by schema (CR-6).

F5. **Authority chain identity over signatures** (`replication.rs:234-235, 341-342`), see 3.5. Two valid signatures over the same transition body give two different chains.

F6. **Pre-admit discards `VerifiedCapability`** (`capability_evidence.rs:28-110`) and the issuer set is read twice per request (`issuer_trust.rs`, `portable.rs:~113`): the token evaluated is the caller's `&CapabilityToken`, not the verified value, and the two reads can see different trust sets across a reload.

F7. **Kernel identifiers from key hex**: `receipt_namespace.rs:44`, `validation.rs:761`, `construction.rs:1526`, `admission_terminal_receipt.rs` (`kernel:{}`); `stop/config.rs:40-44` `PrincipalId` from `to_hex()` bytes (a hex text, not a `KeyId`; w3a moves it to `KeyId`).

F8. **Compacted replay assumes the receipt key is the capability issuer** (`tool_outcome/receipt_signing.rs:36-54`, `admission_coordinator/terminal/compacted_replay.rs:144-157`): it requires `SigningAlgorithm::Ed25519` and `receipt.kernel_key == request.capability.issuer`. With separate slots no receipt ever qualifies, so compacted value replay is unreachable after this card (decision D7).

F9. **Key generated when a seed is missing (outside this crate).** `chio-control-plane` `lib.rs:479-490` `load_or_create_authority_keypair` writes a new seed when the file is absent; it is used for the durable admission kernel key (`durable_admission.rs:89, 215`) and seven other callers; `rotate_authority_keypair` (`lib.rs:481`) generates. `chio-cli` `cli/mcp/wrap.rs:374` builds a kernel with `Keypair::generate()` each run. This card makes `KernelConfig` impossible to build without supplied authorities; the generating loaders must be removed by the `chio-control-plane` and `chio-cli` wave cards. Reported to the steward for the holding file.

F10. **Hedged re-sign reported as conflict** (`effect_obligation/recovery.rs:643-650`): a resigned child receipt with the same body as the durable one fails closed as "conflicts with durable evidence". Safe but wrong; fixed in 3.5.

F11. **Stop config chain over signatures** (`stop/config.rs:319-320, 457`).

F12. **`RevocationSnapshot.root_hash`** (`chio-kernel-core/src/revocation_view.rs:82-98`): the doc says "Hash of the carried signed root", but its only producers (tests, e.g. `chio-federation/tests/oracle_gossip_e2e.rs:71-75`) copy `EpochRoot.root_hash` (`chio-revocation-oracle/src/api.rs:86-91`), the sparse Merkle tree root inside the signed body. No hedging defect; the doc is wrong (w3b records it).

## 10. Author decisions the plan does not state

- **D1. Six slots, Dispatch separate from Receipt.** The plan's role table puts nonces and caller dispatch under Dispatch; today the receipt key signs them. They get their own slot and key.
- **D2. One immutable snapshot, swapped atomically.** Reload validates the new `KernelAuthorities` and resolver fully, then swaps one `ArcSwap`. A request takes the snapshot once at admission and uses it to the end. No per-slot hot swap.
- **D3. Retained work is refused, never re-signed.** Each retained operation stores `FrozenSignerIdentityV1 { role, key_id }` for each role it will sign with. On resume, a different current `KeyId` gives `OperationConflict`. Nothing re-signs a retained body under a new key.
- **D4. Old keys verify only if the operator lists them.** `verify_only_keys` per role; no automatic retention of previous keys across a reload. Outstanding nonces and caller dispatch authorizations do not survive a Dispatch rotation (short-lived; caller re-requests).
- **D5. `AuthoritySeedSource` in the kernel, file loading outside.** The kernel defines the trait and refuses `None`; reading seed files is the caller's job. `derive_local` is kept from WS2 for the single-node profile and tests.
- **D6. Kernel-owned bodies change field to `signer: KeyId` under their current schema ids** (`CallerDispatchAuthorizationBodyV1`, authority transition and envelope bodies), per section 12 and "no backcompat". If the steward wants new ids for these, they come with the body freeze.
- **D7. Compacted value replay is unreachable after the split** (F8). The card removes the Ed25519 and issuer-equality tests; with the receipt key separate from the issuer, `supports_compacted_value_replay` checks the frozen Receipt identity instead. If the steward wants compaction to stay reachable the new rule is "frozen Receipt `KeyId` equals the current Receipt slot", which this card implements; the test `compacted_replay_requires_frozen_receipt_identity` pins it.
- **D8. `receipt_body_ref` lives in `chio-kernel`** with new domains, because no body-only receipt digest exists in `chio-core-types`. The steward may move it to the `chio-core` wave 3 card.
- **D9. Operator-root artifacts in this crate follow the identity rule too** (stop config), though the kernel does not sign them.

## 11. W3b hand-off (approval and quorum callers)

Separate card, same wave, after w3a (it needs `KernelKeyResolver`). Size M to L. Contents:

1. `threshold_approval/verification.rs:228, 236` (main) and `approval/collector.rs:826`: call `verify_approvals(tokens, proposal, requirement) -> Result<VerifiedApprovals>` (w1a amendment); `ApprovalSetBody` only from `VerifiedApprovals`; eligibility by `KeyId`, not `to_hex()` (:181, :209).
2. `receipt_store.rs:1145-1262`: `ThresholdApprovalReplayReservationV1` stores the `ThresholdApprovalRequirement`; `new()` and reload call `verify_approvals` with it and check the proposal signer through the resolver (today `new()` checks self-consistency only and is built from raw request tokens at `governed_validation.rs:636`). Tests from w1a: tampered stored requirement refused; reload after live policy rotation still verifies.
3. `runtime.rs:169-207` `approval_artifact_digest`: computed only from the verified set; users `receipt_metadata.rs:318, 538, 549`, `validation.rs:1691-1706`, `governed_validation.rs:1573-1638`. Test: one approver signing twice gives no digest and is refused.
4. `authorization_capability_hash` (main :122): body-only.
5. Governed approval tokens (`approval.rs`, `governed_approval_claim.rs`, `governed_validation.rs:278-290`): verify under the roster key by `KeyId` (Subject role); delete the rest of the unions in F2.
6. Deletions ruled in `role-table-ruled.md` that touch this crate: continuation token `chio.call_chain_continuation.v1` (D1; `governed_validation.rs:830-870`, `dispatch.rs:1071-1090`, `kernel/mod.rs:845-856`), upstream proof `chio.governed-upstream-call-chain-proof.v1` (D2; verifier `governed_validation.rs:1053-1083`), passkey capability `chio.passkey-capability.v1` (D1; verifier `custody.rs:103`). The code paths are removed, not converted. `chio.request_lineage_record.v1` (`session_ops.rs:665-690`) is DELETE as a registry row only; the stored JSON stays.
7. **S-S4 archive join (held on B1 and implementation of S-S4).** Construct the artifact-level archive type only from both (a) w2a `KeyStatusArchiveVerified` for this exact receipt hash, signer and verified artifact anchor and (b) proof of inclusion of the canonical signed receipt under w2c's exact verified sealed receipt checkpoint. Match the artifact and independently pinned Receipt log across the proofs. Check the bound `receipt_key_log` tuple against that exact witnessed checkpoint under sealed, consistent history. Verify the original cold-root delegation, same-log revocation and equal policy and checkpoint ids per f1-seal section 10. Let p be its verified key-log tree size and a the verified artifact anchor tree size. Require `grant <= p <= a` and `p < revoke` when revoked. Independently check the receipt signer's status at a. Never use a later head's position, an equal batch count, or a detached anchor alone. A batch sealed only at a position later than a cannot upgrade this receipt.
   - Tests: `backdated_anchor_to_a_sealed_position_is_not_artifact_archive_verified`, `later_grant_or_later_head_cannot_authorize_an_earlier_receipt`, `swapped_same_size_receipt_logs_fail_the_archive_join`. Pass the exact matching historical proofs at p = grant = a, including after a later revocation. Refuse p = revoke, grant > p, p > a, a missing proof, swapped receipt bytes, mismatched delegation target, same-size fork, or a later root without proof of the original head.
8. `weights_binding.rs`: `evaluate_weights_binding` takes `VerifiedModelCard` from `chio-weights` (model cards (a)).
9. Revocation root: record F12; fix the doc string in `chio-kernel-core` only if the steward lets w3b touch that crate.

## 12. Blocked

- **B1 and S-S4** block w3b item 7 until both proof paths are implemented and verified. The w3a issuance work requires the f1-kernel-artifacts binding and w2c signing context.
- CR-6 and CR-7 ids are named in w1b's rulings; whether they are registered in the frozen schema registry at wave 3 is not checked. If not, 7.6 waits for the body freeze.
- `4a714068aa` has 33 roles. The recovery split and separate CR-7 role bring the interim count to 36. The separately approved B3 follow-up adds three channel roles for 39. Require `AuthorityRecovery` and its registered schema before enabling `Recover`. Never infer it from Capability, lifecycle history or another recovery role.
- `pq/w1b` is not on the remote; the `RoleSigner`, `RoleKeyResolver`, `KeySet` signatures are from the w1b card.
- Adapter subject possession: wave owner open (proposed `w3c`).
- F9 must be taken by the `chio-control-plane` and `chio-cli` cards; without that, production builds keep generating keys outside the kernel.

## 13. Unverified

- The `zeroize` version and features the workspace pins (not read; `hkdf` is in the lock at a1a line 8303).
- Exact line of `kernel:{}` in `admission_terminal_receipt.rs` (seen at offset 17 of a read from :860, so about :876).
- `bind_durable_admission_kernel_identity` (`chio-control-plane` `durable_admission.rs:90`) may refuse a regenerated key against a bound database; not read.
- `chio-tee-fips.yml` exact list lines 107-140 are read; whether `scripts/check-security-ci-contract.py` pins that list was grepped in `scripts/` with no hit.
- `portable.rs` line ~113 and the twelve caller lines are from main and were not re-read on a1a.

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | Every signature through a role slot and its schema id (3.4); CR-6, CR-7 new ids; new v2 digest domains listed in 3.5; HKDF salt and per-role info (3.1); domain tests in 7.1 and 7.7. |
| 2 | Identity over bodies | 3.5 lists every case found, with disposition; tests 7.7. `Signature` has no `Hash`/`Ord` (w1a); no new map keyed by a signature. |
| 3 | Hedged signing | 7.7 signs each body twice and asserts equal digests; F10 fixes the one place that assumed determinism. No test compares two signatures for equality. |
| 4 | Constant time, zeroize, no secret in `Debug` | Seeds are `Zeroizing`; `Keypair::from_seed` zeroizes (w1a); `KernelAuthorities` and `LocalRootSeed` `Debug` print no secret (`authorities_debug_prints_no_secret`). No secret or MAC comparison is added; `KeyId` equality is over public data. |
| 5 | Fail closed | Required `authorities` field, no generator, `MissingSeed` and `MissingSlot` (7.1); failed reload keeps the old snapshot (7.3, 7.4); missing ExemptDsse refuses cosign (7.9). |
| 6 | Negative test per property | Section 7: each property has a refusal test (two roles, wrong role, missing seed, cross-role resolve, rotation, TOCTOU, CR-6, CR-7, body-only, embedded key, bilateral). |
| 7 | Illegal states unrepresentable | No `Keypair` in `KernelConfig`; slots typed by role and checked at build; `ReceiptSigner`/`CheckpointSigner` refuse other roles; `VerifiedCapability` by value; `FrozenSignerIdentityV1` carries role and `KeyId`; closed `AuthorityProfile`. |
| 8 | No TOCTOU | One snapshot per request (D2); pre-admit returns `VerifiedCapability` consumed by value; one trust read per request (7.5); F1 sites verify under the pinned key in one call. |
| 9 | Replay, downgrade, confused deputy | Retained work frozen to `KeyId` and refused after rotation (D3); nonces and caller dispatch refused after Dispatch rotation (D4); cross-role unions removed (F2, 7.2); receipt key no longer signs proposals, nonces or DSSE (F3); recovery only under the pinned `AuthorityRecovery` root and its own id (CR-7). No downgrade path: one suite, no algorithm field checked. |

## Steward read (2026-12-12)

The design and the split are accepted. w3a is released at its wave 3 frontier row. w3b is specified in section 11 and is released with it, as a separate branch stacked on w3a.

**Decisions:**
- **D1, D2, D3, D5, D7 and D9: accepted.**
- **D4: accepted.** No automatic retention of old keys. Outstanding nonces and caller dispatch authorizations do not survive a Dispatch rotation, and the operator guide says so. Test: `nonce_issued_before_dispatch_rotation_is_refused_after`.
- **D6: accepted.** With no outside users, kernel-owned bodies take `signer: KeyId` under their current schema ids. Freeze tranche 1 (`f1-kernel-artifacts`) records each changed body.
- **D8: changed.** `receipt_body_ref` and its domain go in `chio-core-types`, beside the receipt type, so every crate computes a receipt's body identity one way. Since w1a is closed to new scope, it lands in the wave 3 `chio-core` work. w3a imports it, and until then w3a's private copy must be byte-identical, with a test against the core function once it exists.

**Findings handed elsewhere:**
- **F9, keys generated when missing**, in `chio-control-plane` `load_or_create_authority_keypair` and in `chio mcp wrap`. These go to the operator key CLI card (`w8k-operator-key-cli.md`), which replaces every generate-on-missing path with an explicit `chio key generate` and a `MissingSeed` refusal. Recorded in `cutover-wave-items.md`.
- **The proposed w3c (subject possession in the browser, mobile and C++ FFI adapters)** is assigned to wave 3 as `w3c`. The steward commissions it as slots free. The `cutover-wave-items.md` entry stands until then.

**F1, the cross-role trust union** (`kernel/mod.rs:821-843`, `governed_validation.rs:964-966`): a trusted capability issuer's key is accepted as the signer of a parent receipt. On main this is a confused deputy among trusted keys, not a bypass by an untrusted party: forging a parent receipt still needs a trusted issuer key. w3a fixes it by structure, because parent receipts resolve under the Receipt role only. Test: `capability_issuer_key_cannot_sign_a_parent_receipt`.

**Lead conditions (2026-12-12):** the PR body names the cross-role union as a fixed confused deputy. The security-properties page gains the row "a capability issuer key cannot sign a kernel receipt", pointing at `capability_issuer_key_cannot_sign_a_parent_receipt`.


## Added scope (steward, 2026-12-12)

- **One DPoP type (from w3c B3).** Delete `chio-kernel/src/dpop.rs`; callers use the kernel-core `chio.dpop_proof.v1` type that w3c adds.
- **Comptroller rename (from chio-docs).** The unsigned response schema string in chio-kernel becomes `chio.comptroller.surface-report-response.v1`.
- **The four deletions** (call_chain_continuation, governed-upstream-call-chain-proof, passkey-capability, request_lineage_record) are w3a's (there is no w3b card).
- **Base:** w3a starts after w3a-0 (mechanical) merges.


## Steward correction (2026-12-12, from w3a-0 F-g)
Section 5: `w2a` is not a dependency (chio-keyring is not a chio-kernel dependency). The owner rows w2e, w2-trust, w2-sweep, w1-sweep and w3-sweep are dependencies too. w3a EXTENDS the `chio-kernel` frontier row that w3a-0 adds; it does not add a second row. w3a's base is w3a-0.
