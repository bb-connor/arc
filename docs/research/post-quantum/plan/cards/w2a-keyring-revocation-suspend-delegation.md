# W2a: `chio-keyring` on ML-DSA-87: status at the anchored log position, provisional revocation, `Suspend`, sealed heads and seal delegations

Master plan section 6, wave 2, the `chio-keyring` row ("provisional revocation, `Suspend`, delegations"). Size L. Owner WS2, one worker.

Evidence tags: **[V]** read by the card author with `git show <ref>:<path>` on arc `origin/main` at `2949907fc5` (the same commit as `origin/project/pq-cutover` on 2026-12-11), or on `origin/pq/w1a` at `a8dbaf718b` where the ref is named; **[U]** not verified (section 9). The crate lives at `crates/security/chio-keyring` [V], not under `crates/trust` or `crates/core`. Line numbers are `origin/main` numbers.

## 1. Goal

On this branch `chio-keyring` keeps its key-log model (genesis, rotate, abort, retire, revoke, recover; witnessed checkpoints; activation commits; router fence) and moves it onto w1a's types: core `KeyId`, ML-DSA-87 `PublicKey` and `Signature`, `Signer`, wrapper v2, and w1b's `RoleSigner` and seal types. A key's status is evaluated at the artifact's anchored position in the key log, not at "now". Unsealed `Revoke` and `Retire` are provisional until a sealed key-log head covers them; a sealed head that disagrees drops them. A new `Suspend` event, signed by the recovery quorum, stops the active key being honoured until a sealed `Recover`. Key-log checkpoints can carry an SLH-DSA seal made by a seal key that the cold root delegated. Every verification entry point returns one of two typed results, signature-verified or archive-verified, and none returns a bare success. The crate's own tests pass, apart from the tests marked for wave 8 or held by the blocked items in section 9.

## 2. Branch

`pq/w2a`, from `project/pq-cutover` after w1b has merged into it (and after the body freeze has delivered the key-log schema files named in section 5). Merges back into `project/pq-cutover`.

## 3. Files and crates

### 3.1 Public API after this card (`chio_keyring`)

```rust
// Deleted, no replacement: chio_keyring::KeyId, derive_key_id, KEY_ID_SCHEMA, KEY_ID_DOMAIN,
// KeyringError::{AlgorithmMismatch, WeakKey}, every `algorithm` member, every `&dyn SigningBackend` parameter.
use chio_core_types::crypto::{AuthorityRole, KeyId, PublicKey, RoleSigner, SealPublicKey, SealSignature, Signature, Signer};

pub enum KeyLogOperation {
    Genesis,
    Rotate { previous_key_id: KeyId, witness_roster_id: WitnessRosterId, witness_roster_binding: Hash },
    AbortRotation { previous_key_id: KeyId, recovery_policy_id: Option<RecoveryPolicyId>, recovery_policy_binding: Option<Hash> },
    Retire,
    Revoke,
    Suspend { recovery_policy_id: RecoveryPolicyId, recovery_policy_binding: Hash },   // new
    Recover { previous_key_id: KeyId, witness_roster_id: WitnessRosterId, witness_roster_binding: Hash,
              recovery_policy_id: RecoveryPolicyId, recovery_policy_binding: Hash },
}

pub enum KeyStatus { Active, Pending, VerificationOnly, Suspended, Retired, Revoked }   // Suspended is new

pub struct KeyRecord {
    pub key_id: KeyId,
    pub public_key: PublicKey,
    pub status: KeyStatus,
    pub activated_at: u64,
    pub activated_position: LogPosition,                  // new: key-log tree size at which the key became usable
    pub deactivated_at: Option<u64>,
    pub deactivated_position: Option<LogPosition>, // first tree size including Retire, Revoke, Suspend or Recover
    pub verify_until: Option<u64>,
}

/// One position in the key log: the tree size of the checkpoint an artifact is anchored to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LogPosition(u64);

/// A checkpoint seal, kept beside the checkpoint and outside its hash.
pub struct SealedKeyLogHead {
    pub checkpoint_sequence: u64,
    pub checkpoint_hash: Hash,
    pub seal_key_id: KeyId,                       // SealPublicKey::id()
    pub seal: SealSignature,                      // over the checkpoint body's own 152-byte wrapper
}

/// The two verification results of master plan 5.1. There is no third.
#[must_use]
pub enum KeyringVerification {
    SignatureVerified(VerifiedKey),
    ArchiveVerified { key: VerifiedKey, sealed_head: KeyLogPin },
}
impl KeyringVerification {
    pub fn key(&self) -> &VerifiedKey;
    pub fn is_archive_verified(&self) -> bool;
    pub fn require_archive_verified(self) -> Result<(VerifiedKey, KeyLogPin)>;   // Err(NotArchiveVerified) otherwise
}
pub struct VerifiedKey { record: KeyRecord, anchor_position: LogPosition, provisional_after: Option<LogPosition> }

impl KeyLogPolicy {
    pub fn new(config: KeyLogPolicyConfig) -> Result<Self>;   // config gains `role: AuthorityRole` and `cold_root: SealPublicKey`
    pub fn role(&self) -> AuthorityRole;
    pub fn cold_root(&self) -> &SealPublicKey;
}

impl KeyLogState {
    pub fn verification_key_for_artifact(&self, key_id: &KeyId, artifact_hash: &Hash, evidence: &ArtifactTimeEvidence)
        -> Result<KeyringVerification>;           // name kept; result type changes
    pub fn sealed_through(&self) -> Option<LogPosition>;
}

impl SqlitePinnedKeyLogVerifier {
    pub fn verify_artifact_signing_evidence(&self, schema_id: &str, artifact: &[u8],
        signature_evidence: &KeyringArtifactSignature, anchor: &SignedArtifactTimeAnchor)
        -> Result<KeyringVerification>;           // gains schema_id; no longer returns a bare KeyRecord
    pub fn verify_key_for_artifact(&self, ..) -> Result<KeyringVerification>;
    pub fn import_seal(&self, head: &SealedKeyLogHead) -> Result<()>;
}

impl SqliteKeyLogStore {
    /// Sealer hook (sealer rule, 5.1): the wrapper to seal is read from this local store, never from the network.
    pub fn checkpoint_wrapper_for_sealing(&self, checkpoint_sequence: u64) -> Result<SigningWrapper>;
    pub fn attach_seal(&self, head: SealedKeyLogHead) -> Result<()>;   // verifies before storing
}
```

Rules behind the API.

- **Key identity.** `KeyId` is w1a's core type (`chio_core_types::crypto::KeyId`, `origin/pq/w1a:crates/core/chio-core-types/src/crypto/key_id.rs:42` [V]); a key's id is `PublicKey::id()` (`origin/pq/w1a:.../crypto.rs:143` [V]). The keyring's own `KeyId(Hash)` (`event.rs:109-141` [V]) and `derive_key_id` over canonical JSON with an algorithm member (`event.rs:194-212` [V]) are deleted. `validate_common` keeps the check that `body.key_id == body.public_key.id()` (today `event.rs:552-554` [V]); the algorithm check (`event.rs:546-548`) and weak-key check (`event.rs:549-551`) go.
- **Status at the anchored position (5.1 rule 1).** Every leaf at sequence `n` first appears at tree size `n + 1` (checked addition). This tree size is its position (`state.rs:374, 409-423` [V]). An artifact's position is the tree size of the key-log checkpoint its time anchor names (`ArtifactTimeAnchorKind::KeyLogCheckpoint`, `time.rs:21-24` [V]). A key verifies an artifact at position `p` iff `activated_position <= p` and (`deactivated_position` is absent or `p < deactivated_position`), and, for `VerificationOnly`, `anchored_at < verify_until` as today. `Pending` never verifies. A `Revoked`, `Retired` or `Suspended` key still verifies artifacts anchored strictly before its deactivation event. This replaces the status-only rule at `state.rs:853-865` [V] ("`Pending | Retired | Revoked => false`" at any time), which is the defect the crypto review calls B1.
- **Anchors without a log position.** `ArtifactTimeAnchorKind::External` and `ReceiptCheckpoint` (`time.rs:16-28` [V]) give no key-log position. No production code builds either: the only producer, `build_local_artifact_time_anchor`, writes `KeyLogCheckpoint` (`sqlite_parts/part_01.rs:811` [V]); `External` is built only in tests (`tests/state.rs:551`, `tests/time.rs:40`, `src/router/signed_wire_vector_tests.rs:154` [V]); `ReceiptCheckpoint` is refused by both verifiers (`verifier.rs:471-473`, `sqlite_parts/part_02.rs:249` [V]). Both variants are deleted. If the body freeze kept them, `verification_key_for_artifact` refuses them with `InvalidArtifactTimeEvidence`.
- **Provisional revocation (rule 3).** `Revoke` and `Retire` keep their authorization (the active key only, `state.rs:725-749`, `event.rs:614-629` [V]) and keep the rule that the active key cannot be retired or revoked (`state.rs:728-733` [V]). They take effect at once at their position. A status change at a position not covered by a sealed head is reported as provisional (`VerifiedKey::provisional_after`, and `chio key inspect` style output "revoked, pending seal" versus "revoked, sealed" through `KeyLogState`). Key ids are never re-used: `insert_pending` (`state.rs:873-876` [V]) and `introduce_key` (`state.rs:946-951` [V]) stay as they are.
- **How a sealed head drops a provisional event.** A sealed head is authoritative for its position. When `apply_sync` or `import_seal` meets a valid seal on a checkpoint whose hash differs from the retained checkpoint at the same sequence or tree size, the verifier records the conflict as `CheckpointEquivocationEvidence` (as `find_checkpoint_conflict` does today, `verifier.rs:591-652` [V]), discards the retained unsealed checkpoints, events and activation commits from that sequence on, keeps the sealed branch, and returns `Ok` with the pin moved back; the next sync re-fetches. Today any conflict persists evidence and fails with `EquivocationDetected` (`verifier.rs:146-158` [V]), which stays the behaviour for a conflict between two unsealed checkpoints and for a sealed checkpoint that conflicts with an earlier sealed one. A sealed head can never be discarded by an unsealed one.
- **`Suspend` (rule 4).** Body: `key_id` and `public_key` name the current active key; authorization is the recovery quorum alone (`KeyLogAuthorizations::is_recovery_authorized(false)`, `event.rs:394-399` [V]), verified by `verify_recovery` (`event.rs:664-709` [V]) under `chio.key-log.event.v1`, which w1b assigns to `KeyLogRecovery` only (w1b section 3.4). It is unsealed and takes effect at its position: the active key becomes `Suspended` with `deactivated_position` set; a pending rotation key, if any, becomes `Retired` (its rotation was authorised by the key now in doubt). While a key is `Suspended` the state has no honoured active key: `active_signing_key()` returns `Err(Suspended)`, the router refuses to sign, `stage_pending` and `activate_rotation` refuse, and replay accepts no event except `Recover` (a second `Suspend`, `Rotate`, `AbortRotation`, `Retire`, `Revoke` are `StateInvariant`).
- **Sealed `Recover`.** `Recover` keeps its checks (`state.rs:643-676` [V]) and its witnessed activation commit, and in addition takes effect only when the checkpoint at the event's sequence, or a later one, carries a valid seal (`KeyLogState::replay` reads the seal set). Until then the event is retained and has no effect; a `Suspended` key stays suspended. When it takes effect, the replaced key becomes `Revoked` and keeps the earlier of its `Suspend` position and the `Recover` position as `deactivated_position`. Unchanged: `Recover` needs a new-key proof of possession (`event.rs:700-707` [V]).
- **`AbortRotation`** stays unsealed with both active and pending keys or the recovery quorum (`state.rs:677-724` [V]); master plan rule 5. Use `active_key` plus `new_key` for the two-key path. Refuse a rotation-only `old_key` slot in an abort, and refuse mixed quorum and leaf authorizations.
- **Leaf enrolment and rotation** (`Genesis`, `Rotate`) stay unsealed (master plan section 12, row `ws2-kernel-authorities.md`: "Leaf-key enrolment and rotation are unsealed"). This overrides the WS2 text that made `Genesis` and `Rotate` sealed ceremonies (`ws2-kernel-authorities.md` line 469).
- **Seals and delegations.** `KeyLogPolicy` pins the cold root `SealPublicKey` (w1b `SealPublicKey`, 64 bytes, kind constant `"rpk1\0"`). A seal on a key-log checkpoint verifies with w1b's `verify_sealed(delegated_key, "chio.key-log.checkpoint.v1", &body, &seal)` where `delegated_key` is a seal key the cold root delegated with a scope that includes `chio.key-log.checkpoint.v1`. The delegation statement is a cold-root-sealed artifact; its `chio.seal.key-delegation.v1` registration is held for the freeze (section 9, B1), so the delegation half of this card is held. Until it lands, nothing in this card accepts a seal: `import_seal` and `attach_seal` refuse every seal with `SealDelegationUnavailable`, which makes every result `SignatureVerified` and leaves every `Recover` without effect. That is fail-closed and is the state the branch may merge in.
- **Two verification results.** `ArchiveVerified` means: the key's status at the artifact's position is computed from a retained log that a sealed head at or after that position covers, and no provisional event decides the verdict. `SignatureVerified` means every check passed but no sealed head covers the position. Every function that verifies an artifact or a key returns `KeyringVerification`, never `Result<()>` or `Result<KeyRecord>`. The keyring's `ArchiveVerified` covers key-log evidence only: the artifact's own inclusion in a sealed receipt log is the receipt-log verifier's result (`chio-kernel-core` and wave 3), which must require both.
- **Roles where signing happens.** Every signing call takes a `RoleSigner` or, for the two any-role ids, `&dyn Signer`:

| Artifact (schema id) | Signer type | Role (w1b section 3.4) | Today [V] |
|---|---|---|---|
| key-log event recovery authorizations, `Suspend` included (`chio.key-log.event.v1`) | `&RoleSigner` | `KeyLogRecovery` | `event.rs:319-331` |
| bootstrap, old-key, new-key, active-key authorizations (`chio.key-log.key-authorization.v1`) | `&dyn Signer`, own custody | any wrapper role | `event.rs:285-310`, under `chio.key-log.event.v1` today |
| checkpoint, activation commit (`chio.key-log.checkpoint.v1`, `.activation-commit.v1`), enterprise receipt (`.enterprise-receipt.v1`) | `&RoleSigner` | `KeyLogOperator` | `checkpoint.rs:192-201, 323-331`; `enterprise_receipt.rs` |
| witness statement (`.witness-statement.v1`), witness readiness (`.witness-readiness.v1`) | `&RoleSigner` | `KeyLogWitness` | `checkpoint.rs:355-369`; `ipc.rs:20` |
| audit readiness (`.audit-readiness.v1`) | `&RoleSigner` | `KeyLogAuditor` | `ipc.rs:23` |
| artifact time anchor (`.artifact-time-anchor.v1`) | `&RoleSigner` | `KeyLogTimeAnchor` | `time.rs:53-61` |
| router fence (`chio.keyring.artifact-signature.v1`) | `&dyn Signer`, own custody | any wrapper role | `router.rs:66-106` |
| router artifact signature (forwarded wrapper) | `&RoleSigner` | the policy's `role` | `router.rs:56-63` |

- **Roles where trust is decided.** Every verifier checks `ensure_schema_role(schema_id, role)` (w1b 3.1) before verifying, with the key the policy pins for that role: `operator_key` for `KeyLogOperator`, `witness_keys` for `KeyLogWitness`, `recovery_keys` for `KeyLogRecovery`, `artifact_time_keys` for `KeyLogTimeAnchor`, `auditor_keys` for `KeyLogAuditor`. The two any-role verifiers call `ensure_own_custody_statement(schema_id, &statement_key_id, &signer_key)` (w1b 3.1 and its steward correction; the call sites "arrive with the keyring wave", w1b 3.1). `verify_artifact_signing_evidence` takes the artifact's `schema_id`, checks that the wrapper's schema digest is SHA-512 of it, and calls `ensure_schema_role(schema_id, policy.role())`.
- **One key log per role.** `KeyLogPolicyConfig` gains `role: AuthorityRole`; it is bound into `configuration_binding` (`state.rs:178-205` [V]) so a verifier for one role refuses a log provisioned for another. The policy refuses `ExemptJws` and `ExemptDsse`.

### 3.2 crates/security/chio-keyring/src

| Path | Change |
|---|---|
| `event.rs` | Delete `KeyId`, `KEY_ID_SCHEMA`, `KEY_ID_DOMAIN`, `KeyIdInput`, `derive_key_id` (16-17, 109-141, 194-212) [V]. Delete `algorithm` from `KeyLogEventBody` (266) [V]. Add `KeyLogOperation::Suspend` and its `name()` arm (216-252) [V]. `key_authorization!` (285-310): `sign(body, signer: &dyn Signer)` signs the key-authorization statement the body freeze delivers under `chio.key-log.key-authorization.v1`; `key_id` is `outcome.public_key.id()`. `RecoveryAuthorization::sign` (319-331) takes `&RoleSigner`. `verify_key_authorization` (712-722) verifies under the new id and calls `ensure_own_custody_statement`. `validate_common` (513-556): drop the algorithm and weak-key checks. `verify_recovery` (664-709): `Suspend` requires no new-key proof. |
| `state.rs` | `KeyLogPolicy`: add `role`, `cold_root`, the delegated seal-key set (empty until item B1); delete the four `is_weak_ed25519` checks (74-76, 215-217, 235-237) and every `derive_key_id(key.algorithm(), key)` (77, 218, 238) in favour of `key.id()` [V]. `KeyRecord` (329-341): delete `algorithm`; add the two position members. `KeyStatus` (319-327): add `Suspended`. `replay` (561-772): record positions; `Suspend` arm; `Recover` effective only when sealed; the `Retire`/`Revoke` arm keeps 725-749 apart from the algorithm comparison at 739. `verification_key_for_artifact` (837-871): position rule of 3.1 and `KeyringVerification` result. `witnessed_verification_keys_at` (815-830): `Suspended` is not live. The end-of-replay invariant (756-767, "exactly one active key") admits zero active keys when the last honoured state change is a `Suspend`. `insert_pending` (873-892) and `introduce_key` (946-951) unchanged. |
| `checkpoint.rs` | `SignedKeyLogCheckpoint::sign`, `SignedKeyActivationCommit::sign`, `WitnessSignature::sign` (192, 323, 355) take `&RoleSigner`; `operator_key_id` from `id()` (194, 325) [V]. `verify_operator` (226-236) maps a key mismatch to `InvalidSignature`, not `AlgorithmMismatch` (228) [V]. Add `SealedKeyLogHead` and `verify_seal(&self, head, delegated_keys)`. |
| `time.rs` | `sign` (53-61) takes `&RoleSigner` for `KeyLogTimeAnchor`; delete `External` and `ReceiptCheckpoint` (16-28) if the freeze removed them; `ArtifactTimeVerifier::new` (73-94) uses `id()`. `ArtifactTimeEvidence` gains `position() -> LogPosition` [V shape]. |
| `router.rs` | Fence `sign_fence` (66-106): `active: &dyn Signer`; delete the four algorithm comparisons (90-98) [V]. The forwarded artifact signature goes through a `RoleSigner` for the policy's role. `KeyringAuthoritySigningBackend` (`router.rs:698`, `impl SigningBackend` at 725 [V]) becomes `impl Signer`; the test backends in `tests/router.rs` (335, 388, 488) and `tests/sqlite.rs` (703) follow [V lines]. The time signer is wrapped in `RoleSigner::new(AuthorityRole::KeyLogTimeAnchor, ..)` (the `cutover-wave-items.md` item "`chio.key-log.artifact-time-anchor.v1` is signed on main", moved into this card). Signing refuses while the active key is `Suspended`. The doc line "the 88 signing-wrapper bytes" (139-140) becomes 152. |
| `signing.rs` | Delete the two algorithm checks (17-19, 62-64) and the `SignatureAlgorithmMismatch` arm (37-39) [V]; helpers take `&dyn Signer`. |
| `error.rs` | Delete `AlgorithmMismatch`, `WeakKey` (18-19, 34-35) [V]. Add `Suspended`, `NotArchiveVerified`, `SealRejected`, `SealDelegationUnavailable`, `RoleRefused`. |
| `verifier.rs` | `verify_artifact_signing_evidence` (239-294) and `verify_key_for_artifact` (216-233) return `KeyringVerification`; the first takes `schema_id`. `verify_verifier_artifact_anchor_context` (461-485): no `External` arm. New table `verifier_seals (checkpoint_sequence PRIMARY KEY, checkpoint_hash, seal_key_id, canonical_seal BLOB CHECK length <= 1048576)` in `VERIFIER_SCHEMA` (16-65). Sealed-branch rule of 3.1 in `apply_sync` (132-174) and the new `import_seal`. |
| `sync.rs` | `KeyLogSyncResponse` (24-41) gains `sealed_heads: Vec<SealedKeyLogHead>` (bounded like the other vectors). `verify_sync_update_inner` (205-318) verifies each seal and passes the seal set to `replay`. `KeyLogPin` unchanged. |
| `sqlite.rs`, `sqlite_parts/part_01.rs`, `sqlite_parts/part_02.rs`, `sqlite/synchronization.rs` | Store table for seals; `checkpoint_wrapper_for_sealing`, `attach_seal`; `part_02.rs:244-252` loses the `External` arm; `build_local_artifact_time_anchor` (part_01 777-824) signs through the `KeyLogTimeAnchor` `RoleSigner` [V lines]. |
| `enterprise_receipt.rs`, `ipc.rs`, `witness.rs`, `gossip.rs`, `service.rs`, `runtime.rs`, `provisioning.rs`, `bin/chio-keylog-audit.rs`, `bin/chio-keylog-witness.rs` | Key ids from `id()`; signing through `RoleSigner` per the table in 3.1; key files and policy documents carry `pk1.` keys (`service.rs` policy document `chio.key-log.policy.v1` gains `role` and `cold_root` as `rpk1.` text). [U: these files were read only by grep for algorithm and weak-key uses.] |
| `lib.rs` | `MAX_CANONICAL_RECORD_BYTES` (57) stays 1 MiB [V]: the largest record is an event with 64 recovery authorizations or an activation commit with 64 witness signatures, about 64 x 6,175 characters plus one 3,460-character key, about 400 KB. Re-exports: no `KeyId`. |

### 3.3 Tests and docs in the crate

| Path | Change |
|---|---|
| `tests/support/mod.rs` and every `fn backend(seed) -> Ed25519Backend` helper (for example `tests/state.rs:19`, `tests/time.rs:13`, `tests/semantic_vectors.rs:425` [V]) | Become `RoleSigner` or `Keypair` helpers built from `Keypair::from_seed`. |
| `tests/state.rs`, `tests/event.rs`, `tests/checkpoint.rs`, `tests/router.rs`, `tests/time.rs`, `tests/history.rs`, `tests/sqlite.rs`, `tests/service*.rs`, `tests/witness_sync.rs`, `tests/independent_services.rs`, `tests/enterprise_receipt.rs`, `tests/accepted_stream_deadlines.rs`, `src/ipc/listener_tests.rs`, `src/sqlite/*_tests.rs`, `src/storage_identity_tests.rs`, `src/native_custody_tests.rs` | Mechanical: key ids from `id()`, no `algorithm` members, `RoleSigner`s, `External` anchors become `KeyLogCheckpoint` anchors. |
| `tests/semantic_vectors.rs`, `src/router/signed_wire_vector_tests.rs` | Compare against committed vectors with Ed25519 bytes: compile-fix, then `#[ignore = "pq-cutover-wave-8: <vector path>"]` (w1a marker rule). |
| `README.md`, `ARCHITECTURE.md` | Statuses, `Suspend`, positions, seals, the two results. |

### 3.4 Outside the crate

| Path | Change |
|---|---|
| `ci-gates/pq-cutover-frontier.toml` | Add the `chio-keyring` row, `wave = "w2a"` (card w0, 3.1). |

## 4. Plan corrections that apply

- Master plan 5.1 in full: key structure, sealer rule, two trust modes, revocation rules 1 to 5, two verification results, what the seal delivers.
- Master plan 3 and 3.1: one `KeyId`, no `algorithm` member, `RoleSigner`, roles enforced where trust is decided, seals are a separate key type and never a `Signer`.
- Section 12, row `ws2-kernel-authorities.md`: revocation and seal rules replaced by 5.1; leaf-key enrolment and rotation unsealed; `RootSeal` is not a role; no `kind` member. The WS2 recommendation to fold the fence into one signature (`ws2-kernel-authorities.md` line 204) is not adopted by the plan; the two signatures stay.
- w1b section 3.4: `chio.key-log.event.v1` is `KeyLogRecovery` only; the leaf signatures move to the any-role `chio.key-log.key-authorization.v1`; the fence is the any-role `chio.keyring.artifact-signature.v1`; both checked with `ensure_own_custody_statement`.
- `cutover-wave-items.md`, "Body freeze: two questions from the w1b worker": the time anchor stays under `KeyLogTimeAnchor` and this wave wraps the time signer in `RoleSigner`, with the required test in section 7. This card takes that item; the steward removes it from the holding file.

**Author decisions the plan does not state** (for the steward to confirm or overturn):

1. A key verifies artifacts anchored strictly before its deactivation event, including a `Revoked` key. The plan states this for revocation (rule 1); the card applies the same rule to `Retire`, `Suspend` and `Recover`.
2. A position is a key-log tree size, taken from the time anchor's `KeyLogCheckpoint`. `External` and `ReceiptCheckpoint` anchors are deleted (or refused if the freeze kept them).
3. A sealed head wins over a conflicting unsealed branch: the verifier records the conflict, discards the unsealed suffix and re-syncs, instead of halting. Two conflicting unsealed checkpoints still halt.
4. `Suspend` retires a pending rotation key, and after a `Suspend` replay accepts only `Recover`.
5. `ArchiveVerified` from the keyring covers the key-log evidence only, not the artifact's inclusion in its own log.
6. Each key log serves one `AuthorityRole`, bound into the configuration binding; `verify_artifact_signing_evidence` takes the schema id.
7. The keyring's `KeyId` type is deleted with no re-export; callers import the core type.
8. `MAX_CANONICAL_RECORD_BYTES` stays at 1 MiB.

## 5. Dependencies and overlaps

- **Must be on `project/pq-cutover` first:** w1a (core types, `Signer`), w1b (`RoleSigner`, `ensure_schema_role`, `ensure_own_custody_statement`, `SealPublicKey`, `SealSignature`, `verify_sealed`), w0 (frontier file).
- **Body freeze** must have delivered, under `spec/schemas/chio-wire/v1/security/`: the key-log event body without `algorithm` and with `suspend`; the key-authorization statement body for `chio.key-log.key-authorization.v1`; `KeyRecord` without `algorithm` and with positions, if `KeyRecord` is on the wire [U]; the sync response with `sealed_heads`; the time-anchor body. If any is missing, the worker stops that item and asks the steward; the code follows the frozen schema, not section 3.1, where they differ.
- **Callers outside the crate** break and are fixed by their own waves: `chio-control-plane` (`keyring_runtime.rs`), `chio-cli` (`process_host/keyring.rs:234`, `verify_artifact_signing_evidence` [V]), `chio-secret-broker` (`process_boundary_tests/native_keyring.rs`, nine calls [V]). The adversarial case `crates/core/chio-adversarial-suite/cases/old_key_backdating/old-key-backdating-001.json:27` names `KeyLogState::verification_key_for_artifact` [V]; the name is kept for that reason.
- **Sealer process** (master plan, ownership table: WS2) is not in this card. This card supplies the store hooks it calls; no card for it is written [U].
- **Receipt-log archive verification** (`chio-kernel-core` wave 2, `chio-core` wave 3) consumes `KeyringVerification::require_archive_verified`.
- No Kani harness names this crate [V: `git grep -i keyring origin/main -- .kani formal/rust-verification` prints nothing].
- Frontier rows are sorted by name; a conflict with another wave-2 row is resolved by keeping both (w0, section 5).

## 6. Must not change

- Key ids are never re-used: `insert_pending` and `introduce_key` keep their `DuplicateIdentifier` checks.
- The active key cannot be retired or revoked (`state.rs:728-733`); `Suspend` is the only unsealed path that stops it.
- Nothing unsealed can reinstate a key, extend `verify_until` or lift a `Suspend`.
- `AbortRotation` authorization; witness majority (`state.rs:113-119`, `checkpoint.rs:238-252`); equivocation evidence and gossip; storage-identity pinning; durable SQLite custody checks; the activation-commit fence.
- The router's two-signature record (artifact plus fence).
- No seal signing code in this crate, and no `Signer` impl on a seal key.
- No feature flag, compatibility reader or migration for old key logs.

## 7. Tests

**Add**

`tests/revocation.rs` (new)
- `forged_unsealed_revoke_does_not_change_the_verdict_under_an_earlier_sealed_head` (master plan 8 negative vector; crypto review B1 test 1)
- `provisional_revocation_omitted_from_the_next_sealed_root_lapses` (B1 test 2)
- `revoked_key_verifies_artifacts_anchored_before_the_revocation`
- `revoked_key_refuses_artifacts_anchored_after_the_revocation`
- `unsealed_revocation_is_reported_provisional_and_sealed_revocation_is_not`
- `retired_key_follows_the_same_position_rule`
- `active_key_still_cannot_be_revoked_or_retired`
- `key_id_cannot_be_reintroduced_after_revocation`
- `two_conflicting_unsealed_checkpoints_still_halt_with_equivocation`
- `sealed_head_conflicting_with_an_earlier_sealed_head_halts`

`tests/suspend.rs` (new)
- `recovery_quorum_suspends_the_active_key`
- `key_log_genesis_role_enum_equals_authority_role`: pin the 36 serde names, reject duplicate or missing variants and the removed `recovery` name. Refuse exempt roles in log policy.
- `suspend_below_threshold_is_refused`, `suspend_signed_by_the_active_key_is_refused`, `suspend_signed_by_the_operator_key_is_refused`
- `key_log_recovery_isolated`: a valid KeyLogRecovery quorum succeeds. The same requests under SemanticRootRecovery, FlowRecovery or AuthorityRecovery keys fail even if the ids are known to their own resolvers. Reject cross-set duplicates on reload.
- `genesis_requires_root_enrolled_bootstrap`: accept the independent f1-key-log vector. Refuse an absent or revoked enrolment, another root, changed role, swapped bootstrap/operator/leaf, wrong derived id or an explicit Genesis log id. No state change on refusal.
- `mixed_log_links_only_key_event_bodies`: Genesis, quorum leaf, key event at sequence 2. Accept only the Genesis body hash as predecessor. Refuse a quorum digest and a later attempt to skip a key event. Repeat across restart and sync.
- `suspended_key_verifies_artifacts_anchored_before_the_suspend_only`
- `router_refuses_to_sign_while_suspended`
- `suspend_retires_a_pending_rotation_key`
- `only_recover_is_accepted_after_suspend`
- `unsealed_recover_does_not_lift_a_suspend` and `sealed_recover_lifts_it` (the second held by item B1, `#[ignore = "pq-cutover-freeze: seal delegation id"]`)

`tests/seal.rs` (new; seals made in test code with `slh-dsa`, on `chio_test_support::stack::on_big_stack`)
- `seal_without_a_delegation_is_refused` (runs now)
- `every_import_seal_is_refused_until_delegations_exist` (runs now; deleted when B1 lands)
- held by B1: `seal_under_a_delegated_key_in_scope_marks_the_head_sealed`, `seal_under_a_key_delegated_for_another_scope_is_refused`, `seal_under_the_cold_root_directly_is_refused_for_heads` [assumption: the cold root signs only delegations, enrolment and succession], `seal_over_another_checkpoint_is_refused`, `attach_seal_verifies_before_storing`, `sealer_hook_reads_the_wrapper_from_the_local_store`

`tests/verification_results.rs` (new)
- `no_public_verifier_returns_a_bare_success` (a compile-time list: each public verifier's return type is `KeyringVerification`)
- `unsealed_evidence_is_signature_verified_only`
- `require_archive_verified_refuses_signature_verified`
- `seal_stripped_head_is_signature_verified_not_archive_verified` (held by B1)

`tests/roles.rs` (new)
- `key_log_operator_key_and_routed_key_cannot_sign_a_time_anchor` (required by `cutover-wave-items.md`)
- `recovery_role_signs_suspend_and_operator_role_cannot`
- `key_authorization_for_another_key_is_refused` (own custody)
- `fence_for_another_key_is_refused` (own custody)
- `verifier_refuses_an_artifact_schema_outside_the_logs_role`
- `policy_refuses_exempt_roles`
- `log_provisioned_for_one_role_is_refused_by_a_verifier_for_another`

`tests/event.rs`: `key_id_is_the_core_key_id` (replaces the deleted test below); `event_with_an_algorithm_member_is_refused`.

`tests/state.rs`: rewrite `trusted_artifact_time_evidence_blocks_post_deactivation_and_preactivation_use` (683) and `historical_and_live_verification_share_a_half_open_window` (754) to the position rule; add `largest_event_and_activation_commit_fit_the_record_limit` (64 authorizations, 64 witness signatures).

**Delete** (PR body: `refs #2054 <path>` per file; none matches the `regression_*.rs` guard)

- #2054 `crates/security/chio-keyring/tests/state.rs`: `review_policy_rejects_weak_identity_keys_in_every_primary_role` (989), `review_policy_rejects_weak_artifact_time_and_auditor_roots` (1015), `policy_rejects_a_small_order_role_key` (1155) [V]. Weak Ed25519 points do not exist for ML-DSA-87.
- #2054 `crates/security/chio-keyring/tests/event.rs`: `key_id_binds_algorithm_and_complete_self_describing_public_key` (302) [V]; replaced.
- #2054 any other test whose only subject is `AlgorithmMismatch` or `WeakKey` [U which; the grep counts per file are in section 9].

**Ignored until later waves**: the two vector files of 3.3 (marker `pq-cutover-wave-8`), and the B1-held tests above (marker `pq-cutover-freeze: seal delegation id`).

## 8. Acceptance evidence

Run by the build lane on `pq/w2a`.

```
cargo test --locked -p chio-keyring
cargo clippy --locked -p chio-keyring --all-targets -- -D warnings
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/check-pq-cutover-frontier.py markers
```

The first command prints the ignored count; it must equal `git grep -c 'pq-cutover-wave-8\|pq-cutover-freeze' HEAD -- crates/security/chio-keyring` summed over files.

Must print nothing:

```
git grep -nE 'Ed25519|ed25519|SigningAlgorithm|SigningBackend|is_weak_ed25519|WeakKey|AlgorithmMismatch|derive_key_id|chio\.key-log\.key-id\.v1|\.algorithm\(\)' HEAD -- crates/security/chio-keyring
git grep -nE 'Result<KeyRecord>|-> Result<\(\)> *\{' HEAD -- crates/security/chio-keyring/src/verifier.rs
git grep -nE 'ArtifactTimeAnchorKind::(External|ReceiptCheckpoint)' HEAD -- crates/security/chio-keyring
git grep -n $'\xe2\x80\x94' HEAD -- crates/security/chio-keyring
```

Must print at least one line each (the call sites w1b expects): `git grep -n 'ensure_own_custody_statement' HEAD -- crates/security/chio-keyring/src`, `git grep -n 'ensure_schema_role' HEAD -- crates/security/chio-keyring/src`.

The frontier workflow's `frontier` job is green with the `chio-keyring` row.

## 9. Unverified and blocked

**Blocked on the role table or registry (w1b names no id for these; none is invented here):**

- **B1. Seal-delegation statement.** The cold root delegates a scoped seal key (master plan 5.1, key structure item 1). The sealed statement needs a registered schema id (seals sign the subject's own wrapper, w1b 3.1), and w1b registers none: its seven new ids are four quorum ids, peer-auth, release-manifest and key-authorization (w1b 3.4). Everything in this card that accepts a seal waits for it; until then every result is `SignatureVerified` and no `Recover` takes effect.
- **B2. Bootstrap enrolment.** The cold root seals `chio.seal.operator-enrolment.v1` out of log for the policy bootstrap key, distinct from the checkpoint `operator_key`. Until registration and verification land, refuse Genesis. A policy pin alone cannot establish enrolment.
- **B3. Checkpoint scope.** f1-seal fixes the exact scope set to `chio.checkpoint_statement.v1` and `chio.key-log.checkpoint.v1`. Both checkpoint grant and revoke require `log_id`. Match it to the original delegation, independently trusted log and target checkpoint. A revoke must name the full original body digest including that id and match key, class and scope. For release grants and revokes reject both position and log id.

**S-S4.** Verify the exact Receipt-role head in `receipt_key_log` against witnessed, consistent sealed history, using its positive tree size p. Convert zero-based leaf indices with checked addition of one. Use only the same log for grant <= p, p < revoke if present and p <= artifact anchor. Neither a receipt batch count nor a later head can stand in. Refuse a missing id, another log with the same seal key and size, a swapped revoke, a fork, a later grant and the exact revocation boundary. Accept the exact grant boundary only with both proofs. Never promote key status alone to archive evidence.
- The key-authorization statement body (`chio.key-log.key-authorization.v1`): id and rule are assigned (w1b); the body is the freeze's. Proposed if the freeze has not fixed it: `{ schema, log_id, event_body_hash, authorizer_key_id, slot }`, `slot` one of `bootstrap`, `old_key`, `new_key`, `active_key`, with `authorizer_key_id` the signer's own id.

**Not verified:**

- Nothing was compiled. The API in 3.1 is a design.
- Files read in full: `state.rs`, `event.rs`, `verifier.rs`, `checkpoint.rs`, `time.rs`, `signing.rs`, `error.rs`, `Cargo.toml`, `sync.rs` lines 1-320, `router.rs` lines 1-140. Read by grep only: `router.rs` beyond 140, `enterprise_receipt.rs`, `ipc.rs`, `witness.rs`, `gossip.rs`, `service.rs`, `runtime.rs`, `provisioning.rs`, both `sqlite_parts` files, the two binaries, every test file. Their line numbers in 3.2 are grep hits.
- Algorithm and weak-key uses per file (grep counts, `origin/main`): `tests/state.rs` 13, `tests/event.rs` 12, `tests/enterprise_receipt.rs` 11, `tests/router.rs` 10, `tests/sqlite.rs` 10, `tests/semantic_vectors.rs` 8, `tests/independent_services.rs` 8, `tests/witness_sync.rs` 8; the worker re-reads each before deciding rewrite or delete.
- Whether `KeyRecord` and `KeyStatus` are part of any wire schema or IPC message (they derive `Serialize` with `deny_unknown_fields`, `state.rs:319-341`).
- Whether `chio-security-types`, `chio-secure-ipc` and `chio-file-custody` are on the frontier when this card runs; the keyring depends on them (`Cargo.toml:15-27` [V]).
- The body of `KeyringAuthoritySigningBackend` (`router.rs:698-760`) was not read; only its location.
- That a `Recover` which waits for a seal cannot deadlock a deployment whose sealer is down: by design the key stays suspended; the runbook text is wave 9's.
- No em dash in this file (checked with the grep in section 8).

## Lead rulings applied (2026-12-12)

- **B3 settled, option (a) with conditions.** A seal-key delegation carries a scope set. The set is closed and exact: the checkpoint-seal key's set is precisely `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}`; a delegation naming any other scope, or an empty set, is refused. Tests: `seal_delegation_scope_set_is_exactly_the_two_checkpoint_kinds` (pins the set) and `seal_delegation_with_any_other_scope_is_refused`. The sealer rule applies per scope: the key-log sealer takes the head from the local key-log store only, never from a received message; test `key_log_sealer_refuses_a_head_not_in_the_local_store`. MASTER-PLAN 5.1 item 2 states the compromise consequence.
- **B1 and B2** go into the role-table batch; they stay blocked here until it lands.

## Steward read, first pass (2026-12-12)

The initial draft mixed sequence and tree size. Section 3.1 now uses `LogPosition` (tree size) throughout. Test `revocation_at_the_anchor_boundary_is_judged_by_tree_size` at one below, exactly at and one above the first tree size including revocation. Only the first passes.

## Steward read, full (2026-12-12), against the review bar

Read in full: sections 1 to 3.1 with every rule, the role tables, and section 9. Accepted with the first-pass unit correction and the four requirements below. Released for the parts not held by B1 and B2 (the seal half stays fail closed, as the card says).

1. **Archive verification must not be claimable from the key log alone (point 7, and the purpose of the seal).** The artifact's position comes from a time anchor signed by an ML-DSA `KeyLogTimeAnchor` key. After a lattice break that key can be forged, so an attacker can anchor a new artifact at an old, sealed position and backdate it before a revocation. The key-log result therefore proves only the key's status. Rename the keyring's variant to `KeyStatusArchiveVerified` (and the enum to `KeyStatusVerification`), so it cannot be mistaken for the artifact-level result. Add a doc rule that an artifact is archive-verified only when its own hash is included in a sealed log at or before that position. The artifact-level type (wave 3) is constructible only from both proofs. Negative test: `backdated_anchor_to_a_sealed_position_is_not_artifact_archive_verified`, an anchor naming a sealed position for an artifact hash that the sealed log does not include.
2. **One boundary comparison (point 5).** With both positions as tree sizes (first-pass correction), the rule is: `activated_position <= p < deactivated_position`, where `deactivated_position` is the tree size that first includes the deactivating event. An artifact anchored at exactly that tree size is refused. Section 3.1 uses the strict upper bound. Tests: the artifact anchored at the revoking tree size is refused, and at one less it is accepted.
3. **A dropped provisional branch is visible (point 9, downgrade).** When a sealed head discards unsealed checkpoints, the verifier persists `CheckpointEquivocationEvidence`, which it does already, and also returns the dropped range in the `Ok` value and emits it through the crate's existing warning path, so an operator sees a revocation being undone. Test: `sealed_head_dropping_a_provisional_revoke_reports_the_dropped_range`.
4. **Suspend cannot be replayed into a later epoch (point 9, replay).** Show that the `Suspend` body binds the key log id, the event sequence and the previous event hash, as the other events do; if it does not, add them. Test: `suspend_from_another_log_or_sequence_is_refused`.

Points met as written: domain separation by schema id and `ensure_schema_role` per verifier; key ids over key bytes (w1a); no secret handled here; fail-closed seal refusal until B1; one key log per role bound into the configuration; no re-use of key ids.

## Federation leaves on the key log (lead ruling B1 for w2d, 2026-12-12)

The key log also carries three federation leaf kinds (card w2d): roster links, epoch checkpoints and completed slots.
- **Hashing.** w2a hashes its own events as leaves under `chio.key-log.leaf.key-event.v1\0`: SHA-256(`0x00` || domain || canonical body), with node hash SHA-256(`0x01` || left || right).
- **The log stays kind-agnostic.** It hashes and seals leaves by kind, interprets only key-event leaves, and exposes inclusion verification by kind for w2d's `SealedLogRoots`. w2d adds no file to `chio-keyring`.
- **Positions.** A federation leaf takes a position in the same sequence as key events. Every position rule in this card (tree size that first includes the leaf) applies to it unchanged.
- **Test** (in w2a): `key_event_leaf_presented_as_a_federation_leaf_fails_inclusion`.

## Ruling on the prerequisite stop (steward, 2026-12-12; option (ii))

The body freeze has not delivered the key-log schemas. w2a goes ahead on w1a types now. Apply the K7 and mixed-log amendments of f1-key-log and the B1/B2 bindings of f1-seal to the bodies below.

- **`chio.key-log.key-authorization.v1` body:** `{ schema, log_id, event_body_hash, authorizer_key_id, slot }`.
  - `slot` is one of `bootstrap`, `old_key`, `new_key`, `active_key`.
  - `event_body_hash` = SHA-256(`"chio.key-log.event-body-digest.v1\0"` || canonical unsigned event body). Every successor carries `log_id`, sequence and the latest prior key event body hash. Genesis carries sequence zero and omits both `log_id` and `previous_event_hash`. Every authorization statement, including bootstrap, carries the derived id. No signature byte is an input.
  - The verifier refuses unless `authorizer_key_id` equals the key independently required for that slot (for bootstrap, the enrolled policy key, distinct from the new leaf), and the signature verifies under that key (own custody, `ensure_own_custody_statement`).
  - Tests:
    - `key_authorization_for_another_event_is_refused`;
    - `key_authorization_in_the_wrong_slot_is_refused`;
    - `key_authorization_by_a_key_other_than_the_slot_key_is_refused`;
    - `two_signings_of_one_authorization_have_one_identity` (hedged).
- **Key-log event body:** `algorithm` is deleted, `suspend` is added, and the leaf domain is `chio.key-log.leaf.key-event.v1\0` (as ruled with w2d).
- **Time anchor:** the `external` AND `receipt_checkpoint` variants are deleted. Neither gives a key-log position, and no production code builds either (finding at line 104). The only time-anchor kind is the key-log checkpoint.
- **Envelopes:** they move to w1a encodings (`pk1.`, `sig1.`).
- **Sync response:** `sealed_heads` waits for the seal half.
- **Items a to g proceed:**
  - `LogPosition`;
  - `KeyStatus::Suspended`;
  - the position rule and its boundary tests;
  - `KeyStatusVerification` and `KeyStatusArchiveVerified`;
  - role and `cold_root` in the binding;
  - `RoleSigner` on the bodies as ruled here;
  - External and ReceiptCheckpoint anchors refused;
  - the seal refusal tests.
- **The seal half stays held.** w2a's own B1 (seal-delegation statement id) and B2 (operator-key enrolment id) are seal-schema registrations from the freeze (lead, 2026-12-12). Until then `SealDelegationUnavailable` refuses every seal, and the sealed-path tests are `#[ignore = "held on w2a B1"]`. Each refusal test still runs.
- **The keyring compiles on the base.** Replacing the removed `SigningBackend` and `Ed25519Backend` with w1a's `Signer` and `RoleSigner` is w2a's scope.

## Tests added for the security-properties page (steward, 2026-12-12)

Row numbers are those of `security-properties-tests.md` in this folder. Tests that need a seal-delegation, enrolment or succession id carry `#[ignore = "pq-cutover-freeze: seal delegation id"]` until B1 and B2 land, as the other held seal tests do.

- `cold_root_signature_over_a_statement_other_than_delegation_enrolment_or_succession_is_refused` (`tests/seal.rs`, held): a cold-root signature over any other subject, a checkpoint head included, is refused. Verifier half of the cold-root rule; the sealer half belongs to the sealer card (property row 15).
- `seal_delegation_not_signed_by_the_pinned_cold_root_is_refused` (`tests/seal.rs`, held): a delegation signed by another SLH-DSA key is refused (property row 16).
- `operator_enrolment_not_signed_by_the_pinned_cold_root_is_refused` (`tests/seal.rs`, held on B2) (property row 16).
- `suite_succession_not_signed_by_the_pinned_cold_root_is_refused` (`tests/seal.rs`, held): no succession id exists yet; the test is written against the id the freeze assigns (property row 16).
- `seal_by_a_key_revoked_before_the_subjects_position_is_refused` (`tests/seal.rs`, held): the seal key's revocation is at a position before the sealed head's position (property row 17).
- `seal_by_a_key_delegated_after_the_subjects_position_is_refused` (`tests/seal.rs`, held): the delegation lands at a position after the head it seals (property row 17).
- `provisional_revocation_refuses_artifacts_anchored_after_it_before_any_sealed_head` (`tests/revocation.rs`): with an unsealed `Revoke` and no later sealed head, an artifact anchored after the revocation is refused and reported provisional (property row 18).
- `abort_rotation_signed_by_the_active_key_alone_is_refused` (`tests/state.rs`) (property row 19).
- `abort_rotation_signed_by_the_pending_key_alone_is_refused` (`tests/state.rs`) (property row 19).
- `abort_rotation_with_both_keys_or_the_recovery_quorum_is_accepted` (`tests/state.rs`): both accepted forms, and the quorum one at threshold minus one is refused (property row 19).

## Consistency check for the sealer (from w3s B-N2-3, steward, 2026-12-12)

w2a adds `SqliteKeyLogStore::verify_extends(older, newer)`, an RFC 6962 consistency proof between two key-log checkpoints, refusing any history rewrite. The sealer (card w3s) calls it before sealing a key-log head. Test: `newer_key_log_head_that_rewrites_history_fails_verify_extends`.

## Crate split for offline verification (from N4 B-N4-1, steward, 2026-12-12)

w2a creates `chio-keylog-verify` (it depends only on `chio-core-types` and has no SQLite) and moves into it the key-log state replay, event and authorization verification, checkpoint, inclusion and consistency proofs (including `verify_extends`), and time. `chio-keyring` keeps storage and the runtime, and calls the new crate. The two-proof `ArchiveVerified` type is defined there once, constructible only by `verify_archive`. Tests: `offline_verifier_has_no_sqlite_in_its_tree` and `archive_verified_cannot_be_built_from_a_key_log_proof_alone`.

## Steward rulings on the worker's gaps (aedb6ab833, 2026-12-12)

- **G1, K7 (lead 23:18 ET).** Prepare canonical unsigned Genesis G with the log's role and initial leaf key at sequence zero, without `log_id` or `previous_event_hash`. Derive `log_id` as `0x` plus lowercase hex SHA-256(`chio.key-log.log-id.v1\0` || G). Compute `event_body_hash` separately under the event domain. Verify the independently pinned cold root's out-of-log enrolment for this id and `bootstrap_key` before signing or accepting the bootstrap authorization. Require distinct bootstrap, leaf and checkpoint operator identities. Reject missing, duplicate, revoked, conflicting or mismatched trust. Enrolment has no leaf or effective position. Verify bootstrap own custody and signature before accepting Genesis at size 1. The separate `KeyLogOperator` signs the checkpoint. Preserve witness and activation checks.
- **Mixed-log replay.** Each leaf takes sequence equal to the prior tree size. Position is the tree size including it. A later key event links to the last authenticated key event's `event_body_hash`, even across intervening quorum leaves. Check its domain and continuity per f1-key-log on append, replay and sync. Refuse missing history. Test: `role_x_verifier_refuses_a_role_y_log_with_the_same_keys`.
- **G3.** Narrow the grep gate to the named verifier functions, listed in the card. `import_seal` is not a verifier.
- **G4.** 24 is right.
- **G6.** Sync paging is by bytes. A page holds as many whole events as fit in 1 MiB, and the cursor continues. `MAX_SYNC_ITEMS` is the per-page item cap, never a total. Test: `log_of_4096_mldsa_events_syncs_completely_over_pages`.
- **Decisions:** accepted, with two conditions.
  - Retire and Revoke may leave `deactivated_at` alone only if the validity check reads lifecycle state together with position. Test: `signature_after_the_revoke_position_is_refused`.
  - `load_service_seed_signer` returns a `RoleSigner` bound to `KeyLogOperator`, not `Arc<dyn Signer>`.
- **G1, lead pre-ruling (extends the above).** Every checkpoint and every non-Genesis event body carries the `log_id` (which binds the role). Syncs, inclusion proofs and consistency proofs from a log of another role are refused even with the same keys. This covers the federation leaves on the key log: their checkpoint carries the log id. Tests: `role_x_verifier_refuses_a_role_y_log_with_the_same_keys` and `inclusion_proof_from_a_log_of_another_role_is_refused`.
- **Seed loaders (2026-12-12; this replaces the KeyLogOperator line above).** `load_witness_seed_signer` returns a `RoleSigner` for KeyLogWitness and `load_auditor_seed_signer` one for KeyLogAuditor. There is no runtime role argument. Tests: a witness-bound signer refuses an audit schema, and the reverse.
- **From freeze tranche 1 (K1 to K4):** the chain link, `checkpoint_hash`, the activation commit and the transaction id are over bodies only, and witness signatures leave the activation commit body.
