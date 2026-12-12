# W2d: `chio-federation` quorum certificate and roster chain; FROST deleted

Master plan section 6, wave 2, the `chio-federation` row ("quorum certificate, roster chain"). Size L (about 6,300 lines of FROST source and 4,000 lines of FROST tests deleted from the two federation crates [V `wc -l`]; about 3,700 lines of new code and tests in `chio-federation`, an estimate). Owner WS3, one worker.

Evidence tags: **[V]** read by the card author with `git show <ref>:<path>` on arc `origin/main` at `2949907fc5`, or on `origin/pq/w1a` at `a8dbaf718b` where the ref is named; `origin/project/pq-cutover` is at `8289ac7a64` (main plus the frontier workflow, #2066; no file under `crates/` differs [V `git diff --stat`]). **[U]** not verified (section 9). Line numbers are `origin/main` numbers. `FED` = `crates/trust/chio-federation`, `FA` = `crates/trust/chio-federation-authority`.

## 1. Goal

On this branch FROST is gone from the workspace's dependency graph and from both federation crates, with no compatibility reader. `chio-federation` authorises a federated action with a **quorum certificate**: exactly `t` independent ML-DSA-87 signatures by distinct roster members, in strictly ascending `member_id`, each over the same wrapper v2 under `chio.quorum.authorization.v1`, never aggregated. A roster is a hash-identified, unsigned body that every member accepts; its successor is valid only with a rotation certificate from the roster that the chain names as its rotation authority, issued inside the predecessor's window, with each link proven by inclusion in the sealed log and ordered predecessor before successor. A member removed by a rotation is retired in the link and refused afterwards, and no roster outlives a fixed maximum. The crate's tests pass, apart from the tests held by the blocked items in section 9 and the wave 8 vector tests.

## 2. Branch

`pq/w2d`, from `project/pq-cutover` after w1b has merged into it, and after w2a (the sealed key log, section 5). Merges back into `project/pq-cutover`.

## 3. Files and crates

### 3.0 Findings on main: works, but not correct by construction

Each is fixed by the design in 3.1 and has a named negative test in section 7.

| # | Where [V] | What merely works |
|---|---|---|
| F1 | `FED/src/frost/roster.rs:143-152` | `roster_digest`, the pinned identity of a roster, hashes `roster_authority_signature`. Identity over signature bytes; with hedged ML-DSA two signings of one roster get two identities. |
| F2 | `roster.rs:394-402`, `verify.rs:202-210` | Epoch and slot `checkpoint_digest` hash `anchor_signature`. Same defect. Predecessor links (`predecessor_digest`) chain over it. |
| F3 | `verify.rs:639, 671, 751`; `rotation.rs:268`; `roster.rs:353` | `proof_digest` and `rotation_authorization_digest` are SHA-256 of the canonical proof including `group_signature`. The epoch checkpoint records it. |
| F4 | `verify.rs:144, 902-908, 922-927`; `slot.rs:296-310` | The Completed slot pins `aggregate_signature_digest` and the exact `authorization_blob` bytes. Under a quorum certificate a valid re-signing by the same members gives different bytes, so equality of blobs is not equality of authorisations. `chio-core-types` `EconomicFrostBindingV1.signed_envelope_digest` (`src/economic_continuity.rs:206-211`) carries the same identity into economic bodies, and `economic_continuity.rs:1219, 1242, 1268` compare it. |
| F5 | `rotation.rs:164-274`, `tests/frost_rotation.rs:540-621` | The rotation authorization's own `scope_id`, `roster_digest` and `key_epoch` are never compared with anything: any roster that may sign `RosterRotate` rotates any scope. The test rotates `settlement.atlantic.v1` with a roster of `governance.rotation.atlantic.v1`, and nothing says that pairing is the permitted one. Confused deputy. |
| F6 | `rotation.rs:194-203` | The rotation quorum is checked against literals `3`, `5`, `"treaty"` that duplicate `registry.rs:235-242`. Agreement by copy, not by construction. |
| F7 | `rotation.rs:204-208` | The rotation certificate must be current at the anchor clock, but nothing requires its `issued_at` inside the predecessor roster's window (master plan 5.3). |
| F8 | `trust.rs:97-106`, `verify.rs:543-608` | A roster is trusted because one `Roster` authority key signed it. The chain to the genesis roster is never walked; the roster authority plus the epoch anchor can seat any group key. WS3 1.2 found this; it stands on main. |
| F9 | `roster.rs:285-314`, `trust.rs:24-29, 65-66` | Member order and distinctness are runtime checks on a `Vec`; a value built in code is unchecked until `validate()` is called. Anchor and roster-authority `key_id` are free-form strings, not derived from the key. |
| F10 | `verify.rs:120-152, 279-316` | Slot checkpoint completion data are three `Option`s whose presence depends on `state`; illegal combinations are representable and refused only by `validate()`. `rotation.rs:21` `live_session_count` is a public field that must always be 0. |
| F11 | `verify.rs:543-641`, `slot.rs:248, 326`, `verify.rs:931-956` | TOCTOU is handled by reading the epoch anchor twice (in `resolve_active_roster_for_execution` and again in `verify_current_epoch`) and comparing. `VerifiedActiveFrostRoster` and `VerifiedFrostAuthorization` are `Clone` and outlive the anchor read; `VerifiedBilateralCoSignInvocation` stores a clone (`bilateral_verifier/config.rs:74`). |
| F12 | `bilateral_verifier/cosign.rs:404-464`; `bilateral_dsse/verify.rs:174-181` | The n-of-m binding checks class, scope and resource but not `domain` or `action_digest`; the DSSE path takes `_authorization` and never reads it (a type gate only). |
| F13 | `verify.rs:643-673` | `verify_historical_evidence` accepts a certificate with no slot, no anchor and no completion. No production caller (callers: `FED/tests/frost_vectors.rs`, `crates/tooling/chio-conformance/tests/frost_quorum.rs:943` [V by grep]). |
| F14 | `trust.rs:89-93` | The trust store requires one root in total, not one per role: a store with only an epoch-anchor root loads and then refuses every slot at use. Fails closed, but late. |
| F15 | `registry.rs:176-180`, `types.rs:21-22` | `AdjudicationPanelDecision` is a reserved enum value that every path refuses at run time. |

### 3.1 Public API after this card (`chio_federation::quorum_cert`)

```rust
use chio_core_types::crypto::{AuthorityRole, KeyId, KeySet, PublicKey, RoleKeyResolver, RoleSigner, Signature};
use chio_core_types::merkle::MerkleProof;

pub const CHIO_QUORUM_AUTHORIZATION_SCHEMA: &str = "chio.quorum.authorization.v1";          // QuorumMember (w1b 3.4)
pub const CHIO_QUORUM_ROSTER_ACCEPTANCE_SCHEMA: &str = "chio.quorum.roster-acceptance.v1";  // QuorumMember
pub const CHIO_QUORUM_EPOCH_CHECKPOINT_SCHEMA: &str = "chio.quorum.epoch-checkpoint.v1";    // EpochAnchor
pub const CHIO_QUORUM_SLOT_CHECKPOINT_SCHEMA: &str = "chio.quorum.authorization-slot-checkpoint.v1"; // SlotAnchor
pub const MAX_ROSTER_LIFETIME_SECS: u64 = 7_776_000;   // 90 days; author decision 7
pub const MAX_ROSTER_CHAIN_DEPTH: usize = 4_096;

/// Closed. No reserved value (F15).
pub enum QuorumAuthorizationDomain { SettleCommitment, ClearingRoundFinalize, ChannelClose,
    PouncerRevokeCredential, GovernanceCaseEnforceSanction, CredentialsPassportRevoke, RosterRotate }

/// The only source of t and n. Private fields; built from the registry table only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct QuorumSize { threshold: u16, members: u16 }
pub fn quorum_registration(domain: QuorumAuthorizationDomain) -> &'static QuorumRegistration; // total: every variant has a row

/// Printable ASCII, 1..=64 bytes, no padding. Ord is byte order.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemberId(String);

/// Strictly ascending by MemberId, ids unique, key ids unique, 2..=255 members.
/// No public constructor except try_from; Deserialize goes through it.
#[serde(try_from = "Vec<QuorumMemberV1>", into = "Vec<QuorumMemberV1>")]
pub struct QuorumMembers(Vec<QuorumMemberV1>);
pub struct QuorumMemberV1 { pub member_id: MemberId, pub key: KeyId }

/// Strictly ascending by MemberId, no repeated id. Length is checked against QuorumSize at verify.
#[serde(try_from = "Vec<QuorumMemberSignatureV1>", into = "Vec<QuorumMemberSignatureV1>")]
pub struct QuorumSignatures(Vec<QuorumMemberSignatureV1>);
pub struct QuorumMemberSignatureV1 { pub member_id: MemberId, pub signature: Signature }

/// chio.quorum.authorization-body.v1: the field set of FrostAuthorizationBodyV1 (types.rs:72-90).
pub struct QuorumAuthorizationBodyV1 { schema, authorization_id, domain, ladder_action_class,
    ladder_contract_digest, quorum_n, quorum_m, quorum_scope, scope_id, resource_id,
    resource_version, resource_fence, action_digest, roster_digest, key_epoch, issued_at, expires_at }

pub struct QuorumAuthorizationV1 { pub schema: String, pub body: QuorumAuthorizationBodyV1, pub signatures: QuorumSignatures }

/// chio.quorum.roster.v1. Unsigned. Its identity is roster_digest over every other field.
pub struct QuorumRosterV1 {
    pub schema: String,
    pub roster_digest: Digest32,         // SHA-256("chio.quorum.roster.digest.v1\0" || canonical(all other fields))
    pub authority_scope: String,
    pub scope_id: String,
    pub rotation_scope_id: String,       // the scope whose roster authorises this roster's successor
    pub allowed_domains: Vec<QuorumAuthorizationDomain>,   // sorted, unique, non-empty
    pub key_epoch: u64,
    pub threshold: u16,                  // must equal QuorumSize of every allowed domain
    pub members: QuorumMembers,
    pub predecessor_roster_digest: Option<Digest32>,      // None iff key_epoch == 1
    pub retired_member_keys: Vec<KeyId>, // ascending; exactly predecessor keys minus own keys; empty at epoch 1
    pub valid_from: u64,
    pub valid_until: u64,                // valid_until - valid_from <= MAX_ROSTER_LIFETIME_SECS
}

/// Resolvers return the complete link. Only its validated roster is the leaf body.
pub struct QuorumRosterLinkV1 {
    pub schema: String,                               // exactly chio.quorum.roster-link.v1
    pub roster: QuorumRosterV1,
    pub keys: KeySet,                                  // unsigned side table; ids must equal the members' key ids exactly
    pub acceptances: QuorumSignatures,                 // exactly every member
    pub rotation: Option<QuorumAuthorizationV1>,       // None iff key_epoch == 1; domain RosterRotate
}

/// A position in the sealed log, read from a verified inclusion proof. Never built from a number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LogPosition(u64); // checked leaf_index + 1. Retain proof tree size separately.
pub struct QuorumLogInclusion { pub proof: MerkleProof, pub leaf_kind: QuorumLogLeafKind }
pub trait SealedLogRoots {           // implemented over the sealed log (section 9, B1); refuses when unsealed
    fn verify_inclusion(&self, leaf_hash: &[u8; 32], inclusion: &QuorumLogInclusion) -> Result<LogPosition, QuorumLogError>;
}

pub struct QuorumTrustStore { /* genesis: BTreeMap<scope_id, Digest32>; anchors: one non-empty KeyId set per anchor role */ }
impl QuorumTrustStore {
    pub fn new(genesis: impl IntoIterator<Item = (String, Digest32)>, anchors: &dyn RoleKeyResolver,
               epoch_anchor_keys: Vec<KeyId>, slot_anchor_keys: Vec<KeyId>) -> Result<Self, QuorumTrustError>;
}

/// Built only by verify_roster_chain. Not Clone, not Serialize, not Deserialize.
pub struct VerifiedQuorumRoster { roster: QuorumRosterV1, keys: KeySet, position: LogPosition, retired: BTreeSet<KeyId> }
pub fn verify_roster_chain(target: &Digest32, resolver: &dyn QuorumRosterLinkResolver, log: &dyn SealedLogRoots,
    trust: &QuorumTrustStore, cache: &mut VerifiedRosterCache) -> Result<VerifiedQuorumRoster, QuorumVerificationError>;

/// One snapshot: chain, anchor read once, slot, signatures. Not Clone. Consumed by the effect.
pub struct VerifiedQuorumAuthorization { body: QuorumAuthorizationBodyV1, slot_id: Digest32,
    signer_set_digest: Digest32, roster_position: LogPosition, epoch_checkpoint_id: Digest32 }
pub fn verify_for_execution(proof: &QuorumAuthorizationV1, expected: &ExpectedQuorumAuthorization<'_>,
    ctx: &QuorumExecutionContext<'_>, now: u64) -> Result<VerifiedQuorumAuthorization, QuorumVerificationError>;
pub fn verify_historical_completed_authorization(proof: &QuorumAuthorizationV1, bound: &QuorumSlotCheckpointV1,
    completed: &QuorumAnchoredSlot, ctx: &QuorumHistoryContext<'_>) -> Result<VerifiedHistoricalQuorumAuthorization, QuorumVerificationError>;
pub fn verify_quorum_epoch_advance(/* same inputs as rotation.rs:164-172, minus artifact trust, plus the chain */)
    -> Result<VerifiedQuorumEpochAdvance, QuorumEpochAdvanceError>;

/// Plain data for records (bilateral invocation, economic bindings). Grants nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct QuorumAuthorizationRef { pub authorization_id: Digest32, pub slot_id: Digest32,
    pub signer_set_digest: Digest32, pub roster_digest: Digest32, pub key_epoch: u64, pub domain: QuorumAuthorizationDomain }

/// Member side (was FA frost_signer.rs; now pure functions here so wave 2 tests them).
pub fn accept_roster(roster: &QuorumRosterV1, expected: &RosterExpectation, member: &RoleSigner) -> Result<QuorumMemberSignatureV1, QuorumSignerError>;
pub fn authorize_and_sign(request: &QuorumSignRequestV1, ctx: &QuorumExecutionContext<'_>, own_seat: &MemberId,
    member: &RoleSigner, sign_once: &dyn SignOnceLedger) -> Result<QuorumMemberSignatureV1, QuorumSignerError>;
pub fn assemble_certificate(body: QuorumAuthorizationBodyV1, received: Vec<QuorumMemberSignatureV1>, roster: &VerifiedQuorumRoster)
    -> Result<QuorumAuthorizationV1, QuorumVerificationError>;   // verifies each, keeps the t lowest valid ids, self-verifies
```

Rules behind the API.

- **Signed message.** Every member signs `sign_wrapped(member, "chio.quorum.authorization.v1", &body)` through a `RoleSigner` of role `QuorumMember` (w1b 3.4) [V w1a `crypto.rs:497-506`]. The member id is not in the message; distinct seats have distinct keys (`QuorumMembers` invariant), so a signature is attributable to one seat. Acceptances sign `("chio.quorum.roster-acceptance.v1", {rosterDigest, memberId})` under the same role.
- **Verification rule** (`verify_quorum_signatures`, private): (1) `ensure_schema_role(CHIO_QUORUM_AUTHORIZATION_SCHEMA, QuorumMember)`; (2) `t = quorum_registration(body.domain).size.threshold`; the roster's `threshold` and the body's `quorum_n` must equal it. Require `members.len() == quorum_m == registration.size.members` and `signatures.len() == t` exactly; (3) every `member_id` is in the roster and the roster's key for it resolves in the link's `KeySet`; (4) every signature verifies under that key; all are checked before the verdict. Order and distinctness are not checked here: `QuorumSignatures` cannot hold anything else.
- **Threshold.** The number of signatures required is read from the registry by domain, never from the roster or the body; those two are required to agree with it. A smaller `t` needs a code change to the registry table (F6 is closed by deleting the literals).
- **Roster identity.** `roster_digest` is SHA-256 over the unsigned body with prefix `chio.quorum.roster.digest.v1\0` (master plan section 3, "Hashes": SHA-256, overruling WS3's SHA-512). No signature is an input to any id, digest or map key in the crate (F1 to F4). `roster_id` and `roster_digest` collapse into one.
- **Chain walk** (`verify_roster_chain`). From the target to the pinned genesis digest of its scope or an authenticated cached prefix in the same log, scope and trust snapshot, at most `MAX_ROSTER_CHAIN_DEPTH` links and cross-scope recursion depth 2. Per link: digest recomputed; `KeySet` ids equal the members' key ids exactly; all `n` acceptances verify (proof of possession and consent: a roster cannot seat a key whose holder did not sign for that seat); `key_epoch = predecessor + 1`; `scope_id`, `authority_scope`, `rotation_scope_id` and `allowed_domains` unchanged from the predecessor (a rotation cannot widen domains or move its rotation authority); `retired_member_keys` equals predecessor keys minus own keys, and no member key is in the cumulative retired set of the chain; window length at most `MAX_ROSTER_LIFETIME_SECS`; inclusion of the link leaf verified through `SealedLogRoots`, and the predecessor's position strictly precedes the successor's; and the rotation certificate (below). Genesis (`key_epoch == 1`) is trusted by the pinned digest and needs no rotation; its inclusion is still verified.
- **Cache hits (Q1).** A cached prefix saves rewalking prior history only. On every supplied link, including a cache hit, independently recompute the roster digest and member key ids, check the exact key table, verify each of the `n` acceptances, and separately verify successor rotation and sealed inclusion. Reject a rotation on genesis. No cache entry substitutes for supplied proofs. Reject a different pinned log, anchor or trust context and require verified continuity before extending the prefix.
- **Per-slot cardinality (Q4).** For every authorization slot, including rotation, require exactly `t` distinct valid signers over one body, with `n` distinct roster members and `n` distinct recomputed member key ids. Reject repeated signer ids before collection, any duplicate acceptance or duplicate seat and any key reused across seats, including a second claimed key id. Assembly may select the lowest `t` from a larger valid pool only after these uniqueness checks. Verification never truncates, silently deduplicates or pools signatures from different slots.
- **Rotation certificate.** `rotation.body.domain == RosterRotate`; `rotation.body.scope_id == predecessor.rotation_scope_id`; `rotation.body.roster_digest` names the roster that the chain of `rotation_scope_id` verifies as active immediately before the successor link position in the same sealed log (require authenticated continuity up to that position, including intervening links, and reject missing history), and `rotation.body.key_epoch` its epoch; the action preimage (`QuorumRosterRotateActionV1`, today `action.rs:116-127`) names the predecessor digest and this roster's digest; `predecessor.valid_from <= rotation.body.issued_at < predecessor.valid_until` (F7); `this.valid_from >= rotation.body.issued_at`. This closes F5.
- **Removed members.** A key in the cumulative retired set is refused as a member of any later roster in the chain, and its acceptance is refused. A certificate under roster `k` is accepted historically only if its completed-slot leaf precedes roster `k + 1`'s link in the log; at execution only the anchored current roster counts. So a removed member's signature never counts after the rotation's position.
- **Replay and domain separation.** The authorization body binds `scope_id`, `roster_digest` (which commits to the scope, epoch, threshold and members) and `key_epoch` explicitly, plus `domain`, `action_digest` and the resource triple. The wrapper's schema digest separates the authorization from the acceptance, which share keys. Slot ids keep their prefix rename (`chio.quorum.authorization.slot.id.v1\0`).
- **Completed slot identity** (F4). The Completed slot checkpoint records `authorization_id` and `signer_set_digest = SHA-256("chio.quorum.signer-set.v1\0" || canonical(ascending member ids))`. The anchored blob is evidence: it must decode, its body must equal the bound body, its signer ids must hash to `signer_set_digest`, and it must verify. `aggregate_signature_digest`, `authorization_blob_digest` and `proof_digest` are deleted.
- **TOCTOU** (F11). `verify_for_execution` takes no pre-verified roster. Inside one call it reads the epoch anchor once, chain-verifies the roster the checkpoint names, checks the body against that roster and the expectation, reads the slot once, verifies the certificate, and returns a value that carries the epoch checkpoint id it used. `VerifiedQuorumAuthorization` is not `Clone`; the effect consumes it, and the slot anchor's Completed compare-and-swap is the exactly-once point. Records keep a `QuorumAuthorizationRef`, which authorises nothing.
- **Checkpoints.** `QuorumEpochCheckpointV1` loses `active_roster_id` and `group_public_key_digest` (`roster.rs:348, 351`); `QuorumSlotCheckpointV1` replaces `state` plus three `Option`s with `enum QuorumSlotState { Bound, Completed { signer_set_digest, availability_receipt }, Burned }` (F10). Checkpoint ids are over the unsigned body; the anchor signature sits beside it. `anchor_key_id` is a `KeyId`, resolved through `RoleKeyResolver` with `EpochAnchor` or `SlotAnchor` after `ensure_schema_role`. Both checkpoints are also log leaves (master plan 5.3).
- **Trust store** (F8, F9, F14). Pins one genesis digest per scope and a non-empty key set per anchor role. The `Roster` authority role is deleted. An anchor key that is also a member key of a verified roster is refused.
- **Bilateral binding** (F12). `bind_quorum_authorization_to_predicate` also requires `domain` and `action_digest` to match the invocation; the DSSE path stops taking the authorization (it never used it). `VerifiedBilateralCoSignInvocation.quorum_authorization: Option<QuorumAuthorizationRef>`. The ladder value `"frost-quorum"` becomes `"quorum-certificate"`.

### 3.2 `FED/src`: FROST replaced

| Path | Change |
|---|---|
| `frost/` (9 files, 3,731 lines [V `wc -l`]) | Deleted. Replaced by `quorum_cert/` with the same split. |
| `quorum_cert/types.rs` | From `frost/types.rs`: body with `chio.quorum.` prefixes (`types.rs:9-10, 15-30, 37-44`); `AdjudicationPanelDecision` deleted (F15); `validate_digest` keeps 64 hex (SHA-256). `signing_bytes` (`:144-151`) becomes the wrapper v2 helper. `validate_identifier` etc. (`:240-344`) kept. |
| `quorum_cert/registry.rs` | From `frost/registry.rs`: `QuorumRegistration { domain, ladder_action_class, size: QuorumSize, quorum_scope, action_preimage_schema }`; table `:186-243` unchanged in values; lookup is total over the closed enum. Ladder entries keep their JSON with `"consistency_anchor": "quorum-certificate"` (`:50, 70, 90, 110, 131, 151, 174`) and `"title": "Quorum roster rotation"` (`:158`). |
| `quorum_cert/action.rs` | From `frost/action.rs`: rename types and the seven `chio.frost.action.*` tags (`:12-23`) to `chio.quorum.action.*`. Logic unchanged. |
| `quorum_cert/members.rs` (new) | `MemberId`, `QuorumMembers`, `QuorumSignatures`, `QuorumSize`. |
| `quorum_cert/roster.rs` | From `frost/roster.rs`: delete `FrostParticipantV1`, `FrostRosterKeyOrigin`, `FROST_ED25519_SHA512_SUITE_ID`, the id and digest preimages over the signature (`:62-72, 17-19, 99-152`), `group_public_key`, `suite_id`, `key_origin`, `ceremony_transcript_digest`, `roster_authority_*`, `validate_for_active_resolution` (`:240-248`), every `frost_ed25519` call (`:5-6, 186-190, 304-311`). Add `QuorumRosterV1`, `QuorumRosterLinkV1`, `verify_roster_chain`, `VerifiedRosterCache` (keyed by `roster_digest`; holds verified links and positions only, never "current"). Resolver traits (`:483-502`) become `QuorumRosterLinkResolver::resolve_link(&Digest32)`. |
| `quorum_cert/log.rs` (new) | `LogPosition`, `QuorumLogInclusion`, `QuorumLogLeafKind` (`RosterLink`, `EpochCheckpoint`, `CompletedSlot`), `SealedLogRoots`, leaf hashing over the unsigned body. Use w2a sealed key-log proofs (B1). Keep `UnavailableSealedLog` exclusively as a negative test double. |
| `quorum_cert/trust.rs` | From `frost/trust.rs`: delete the `Roster` role and the Ed25519 check (`:19, 67-71`); free-form `key_id` (`:27`) becomes `KeyId`; per-role non-empty check replaces `:89-93`; signature text parsing (`:150`) goes to w1a `sig1.` decoding. |
| `quorum_cert/verify.rs` | From `frost/verify.rs`: `FrostAuthorizationV1` (`:67-98`) becomes `QuorumAuthorizationV1`; `verify_group_signature` (`:958-971`) becomes `verify_quorum_signatures`; `resolve_active_roster_for_execution` (`:543-608`) is folded into `verify_for_execution` (`:610-641`) as one snapshot; `verify_current_epoch` (`:931-956`) deleted as a separate step; `verify_historical_evidence` (`:643-673`) deleted (F13); `verify_historical_completed_authorization` (`:675-754`) takes the chain and log context and the position rule of 3.1; `proof_digest` (`:376, 476, 495`) deleted; `verify_completed_slot_artifact` (`:856-929`) checks `signer_set_digest`, not signature or blob digests; `session_id` keeps its preimage (`:983-989`, no signature input). |
| `quorum_cert/slot.rs` | From `frost/slot.rs`: the six transition verifiers (`:226-534`) keep their structure over the new state enum; `FrostAuthorizationSlotCompletion` (`:76-85`) drops `aggregate_signature_digest` and `authorization_blob_digest` and gains `signer_set_digest`. The 4 MiB blob bound (`:301-304`) stays. |
| `quorum_cert/rotation.rs` | From `frost/rotation.rs`: the burn summary keeps its logic under `chio.quorum.session-burn-summary.v1`; `live_session_count` (`:21, 44, 63-65`) is deleted (a summary is built only when zero sessions are live); `verify_quorum_epoch_advance` gains the rotation-certificate rules of 3.1, reads the size from the registry (deletes `:194-203`), deletes the group-key reuse check (`:260-262`), and records the rotation's `authorization_id` and `signer_set_digest` (not `:268`). |
| `quorum_cert/member.rs` (new) | `accept_roster`, `authorize_and_sign`, `assemble_certificate`, `SignOnceLedger` (trait: `record(slot_id, member_id, authorization_id) -> Result<(), AlreadySignedOther>`), `RosterExpectation`. |
| `quorum_cert/mod.rs` | Re-exports; module doc states the one-line security argument (forging needs `t` forgeries under distinct honest keys; no aggregation, so rogue-key attacks do not apply). |
| `lib.rs` | `pub mod frost;` (`:22`) becomes `pub mod quorum_cert;`. |
| `bilateral_verifier/cosign.rs` | `verify_chio_bilateral_invocation_with_frost` (`:19-25`) becomes `..._with_quorum` taking `VerifiedQuorumAuthorization` by value; `bind_frost_authorization_to_predicate` (`:404-464`) per 3.1, strings at `:413-455`. |
| `bilateral_verifier/config.rs` | `:74` field per 3.1. |
| `bilateral_dsse.rs`, `bilateral_dsse/verify.rs` | Delete `verify_chio_bilateral_dsse_envelope_with_frost` (`bilateral_dsse.rs:82`, `verify.rs:174-181`); the `allow_n_of_m` flag (`verify.rs:187`) is passed by the strict verifier directly. |
| `bilateral_verifier/tests.rs` | `:722-733` renamed to the quorum names. |

### 3.3 `FED/src`: the rest of the crate (needed for the frontier row)

The frontier row needs every test in the crate green, so this card also moves the non-FROST modules onto w1a types. These files were read by grep only [U]; algorithm-specific hits per file on main: `bilateral_dsse/sign.rs` 21, `bilateral_dsse/verify.rs` 10, `bilateral_dsse/tests.rs` 57, `bilateral_verifier/tests.rs` 65, `trust_establishment.rs` 16, `bilateral.rs` 6, `bilateral_dsse/typestate_handlers.rs` 5, `bilateral_dsse/types.rs` 3, `revocation_gossip.rs` 2, `treaty.rs` 1, `benches/bilateral_verify.rs` 4; tests `trust_establishment.rs` 38, `bilateral_signing.rs` 13, `distributed_revocation_refinement.rs` 8, `oracle_gossip_e2e.rs` 6, `pheromone_gossip.rs` 3, `treaty.rs` 3.

- **Bilateral DSSE** (`ExemptDsse`, w1b 3.4 and section 11): signing through `sign_exempt(DssePae, ..)` with a `RoleSigner` of role `ExemptDsse`; the predicate's `alg` member is deleted and `passport_key_fingerprint` becomes the `KeyId`, as the freeze item "the bilateral DSSE statement changes form" in `cutover-wave-items.md` says. The code follows the frozen schema.
- **Trust establishment** (`chio.federation-kernel-handshake.v1`, `FederationIdentity`): signing through `RoleSigner`; verifier calls `ensure_schema_role`.
- **Four export ids** (`cutover-wave-items.md`, "Delete four federation export ids", which names this wave): delete the items for `chio.federation-activation-exchange.v1`, `-qualification-matrix.v1`, `-quorum-report.v1`, `-reputation-clearing.v1` in `activation.rs`, `qualification.rs`, `quorum.rs`, `reputation.rs`, `validation.rs`, `lib.rs`, `tests.rs`, `tests/integration_smoke.rs`, and the spec, docs and registry files that item lists. The SDK lines in that item are wave 7's.

### 3.4 `FED` manifest and docs

| Path | Change |
|---|---|
| `Cargo.toml` | Delete `pq` feature (`:16`) and `frost-ed25519` (`:26`). Add `chio-keyring` for the B1 sealed key log. |
| `README.md`, `ARCHITECTURE.md` | FROST sections (`README.md:4, 40, 53`; `ARCHITECTURE.md:6, 27, 51, 102, 108`) rewritten for quorum certificates, the chain and the log rule. |

### 3.5 `FA` (`chio-federation-authority`): FROST deleted, nothing replaces it here

| Path | Change |
|---|---|
| `src/frost_ceremony.rs` and `frost_ceremony/{packages,sealing}.rs`, `sealing/{keys,tests}.rs`, `src/frost_coordinator.rs`, `src/frost_signer.rs` (2,546 lines [V]) | Deleted. DKG, share sealing (X25519 plus ChaCha20-Poly1305), nonce custody and the two-round coordinator have no successor: no secret is shared. |
| `src/lib.rs` | Delete `:39-41` and the re-exports `:51-67`. |
| `tests/frost_ceremony.rs`, `tests/frost_coordinator.rs`, `tests/frost_signer.rs`, `tests/fixtures/frost-round2-{inputs,sealed}-v1.json` | Deleted (7 tests). |
| `Cargo.toml` | Delete `aws-lc-rs` (`:16`), `chacha20poly1305` (`:17`), `frost-ed25519` (`:22`), `frost-core` (`:23`), `rand_core` (`:25`), dev `rand_chacha`. Each is used only by the deleted files [V grep in `FA/src` and `FA/tests`]. |
| `README.md`, `ARCHITECTURE.md` | FROST sections removed (16 and 15 mentions). |

The rest of `FA` (leases, governance receipts, revocation checkpoints, `profile.rs`, `input.rs`) is not changed here. Its frontier row is added by the wave that holds `chio-attest-buyer-core` and `chio-governance`, which `FA` depends on (`Cargo.toml:18, 21` [V]).

### 3.6 Outside the two crates: deleted by this card

| Path | Change |
|---|---|
| `Cargo.toml` (root) | Delete `frost-ed25519` and `frost-core` (`:417-418`). |
| `deny.toml` | Delete the `serdect` skip and its comment (`:328-332`); its only stated reason is `frost-core`. If `cargo deny` then reports two `serdect` versions, the skip comes back with the iroh reason only [U]. |
| `supply-chain/config.toml` | Delete the exemptions whose note is "Bootstrap exemption for the FROST 3.0 dependency chain" (six entries: `const-crc32-nostd`, `derive-getters`, `frost-core`, `frost-ed25519`, `frost-rerandomized` at `:1294-1307`, `litrs` [V]) for every crate the lock no longer holds. |
| `fuzz/fuzz_targets/frost_round2_envelope.rs`, `fuzz/src/entries/frost_round2_envelope.rs`, `fuzz/corpus/frost_round2_envelope/` (20 files) | Deleted; entries in `fuzz/Cargo.toml:331-332`, `fuzz/target-map.toml:454-458`, `fuzz/owners.toml:151`, `fuzz/src/entries.rs`, `fuzz/tests/smoke.rs`, `fuzz/oss-fuzz/build.sh`, `fuzz/corpus_metadata.toml`, `.github/workflows/fuzz.yml:154`. Two new targets in section 7. `fuzz/Cargo.lock` follows. |
| `scripts/verify-frost-sealing-vectors.py` | Deleted, with its callers [U which]. |
| `crates/core/chio-core-types/src/signed_artifact.rs:26-31`, `schema_specs/core_artifacts.rs:43-63`, `schema_specs/ecosystem_artifacts.rs:393`, `src/lib.rs:167-168`; `crates/core/chio-core/src/lib.rs:396-397` | Delete the six registered FROST ids: `chio.frost.authorization.v1`, `.authorization-slot-checkpoint.v1`, `.epoch-checkpoint.v1`, `.roster.v1`, `.dkg-round2-sealed.v1`, `.dkg-package.v1` (all six confirmed at `4a714068aa` in `spec/schemas/registry.json` and `tests/support/ids_deleted_pending_removal.rs`). Remove the six pending entries atomically with the production registrations. `tests/signed_artifact_catalog_order.rs` loses the rows. |
| `crates/core/chio-core-types/src/economic_continuity.rs:206-219, 265, 543, 742`, `economic_continuity/anchor.rs:488, 793-796, 968`, and the two test files | `EconomicFrostBindingV1` becomes `EconomicQuorumBindingV1 { authorization_slot_id, authorization_id, action_digest, signer_set_digest }`; `signed_envelope_digest` is deleted (F4); field `frost` becomes `quorum`. Body change: the freeze delivers the schema. |
| `spec/schemas/chio-frost/v1/` (10 files), `spec/schemas/chio-wire/v1/frost/` (5 files), `spec/schemas/signed-artifact-examples/chio.frost.*/` (5 folders, 8 files) [V `ls-tree`], rows in `spec/schemas/registry.json` and `signed-artifact-schemas.json` | Deleted. The quorum schema files are the body freeze's. `spec/wire-schemas.lock` and `spec/schemas/MANIFEST.sha256` are wave 8's. |

### 3.7 FROST outside the two crates: replaced by later waves

This card deletes the dependency, so these files do not compile from this card on; each owning wave rewrites them against 3.1, with no FROST name surviving. Counts are `git grep -c -i frost` on main [V]; content not read [U].

| Crate | Files | Owner |
|---|---|---|
| `chio-store-sqlite` | `src/frost_store/` (16 files, 8,250 lines [V `wc -l`]) becomes `quorum_store` per WS3 section 7; `ceremony/`, `signer*`, `connection_recovery.rs` custody and the round-2 inbox are deleted; `channel_release_publisher_store*` (125 hits), `tests/frost_*.rs`, `tests/support/frost_*.rs` | wave 5 |
| `chio-control-plane` | `src/trust_control/frost.rs`, `frost/coordinator.rs` (routes `commitments`, `package`, `shares` deleted; `signatures` added), `json_ingress.rs` (8), four `economic_*` files | wave 5 |
| `chio-credit` | `clearing/{abort,finalization,lifecycle,lifecycle/*}.rs`, `tests/clearing*.rs` | wave 2 economy leaves or later [U] |
| `chio-settle`, `chio-market` | `channel/*.rs` (rail.rs 85), `parametric/*.rs` | same [U] |
| `chio-kernel` | two test files | wave 3 |
| `chio-conformance` | `tests/frost_quorum.rs` (196), two others, `Cargo.toml:133` | its wave [U] |
| `chio-pheromone-relay` | `src/archive/package.rs` (1) | its wave |
| `xtask` | `signed_fixtures.rs`, `vector_seeds.rs` | wave 3 (generator) |
| spec text, docs | `spec/PROTOCOL.md` (11), `spec/CHIO_LADDER.md` (20), `spec/CHIO_BILATERAL_COSIGN_INVOCATION.md` (3), `docs/formal/COVERAGE.md:36, 274-278` | wave 9; `COVERAGE.md` is regenerated by the teardown |

## 4. Plan corrections that apply

- Master plan 5.3, every bullet on the quorum certificate and the roster chain; the claim "consistency rests on the anchors and the log; authorisation rests on the quorum".
- Master plan section 3, "Hashes": roster digests are SHA-256. Section 12, row `ws3-federation-threshold.md`: every SHA-512 there becomes SHA-256; the roster chain gains log inclusion and ordering. WS3 2.5's 128-hex validators are not written.
- Master plan 3.1: roles enforced where trust is decided (`ensure_schema_role` before every verify); signing through `RoleSigner`.
- w1b 3.4: `QuorumMember` signs `chio.quorum.authorization.v1` and `chio.quorum.roster-acceptance.v1`; `EpochAnchor` and `SlotAnchor` stay separate; removing `chio.frost.*` is this wave; the four export ids are deleted in the wave that holds `chio-federation`.
- w1a: `Signature` has no `Hash` or `Ord` [V `origin/pq/w1a:crates/core/chio-core-types/src/crypto.rs:230-231`]; `KeyId` is `Copy + Ord + Hash` (`crypto/key_id.rs:41-42`); `PublicKey::id()` (`crypto.rs:143`).
- `cutover-wave-items.md`: "Delete four federation export ids" moves into this card (3.3); the steward removes it from the holding file. The bilateral DSSE form change stays a freeze item that this card implements once frozen.

**Author decisions the plan does not state** (for the steward to confirm or overturn):

1. The required signature count comes from the registry by domain; roster `threshold` and body `quorum_n` must equal it. Exactly `t`, not at least `t`.
2. A Completed slot is identified by `authorization_id` and `signer_set_digest` (member ids), not by the certificate bytes. A re-signed certificate by the same members over the same body is the same authorisation. `EconomicQuorumBindingV1` follows.
3. A rotation may not change `scope_id`, `authority_scope`, `rotation_scope_id` or `allowed_domains`. Changing them needs a new genesis pin.
4. `retired_member_keys` is carried in the successor roster and must equal the recomputed difference; retired keys never return in that chain.
5. A historical certificate under roster `k` counts only if its completed-slot leaf precedes roster `k + 1`'s link in the log.
6. Members may keep a key across epochs (WS3 2.5); this is safe because the body binds `roster_digest` and `key_epoch`.
7. `MAX_ROSTER_LIFETIME_SECS` is 90 days. The plan says "a maximum lifetime" and gives no number.
8. `verify_historical_evidence` (no slot) is deleted; `AdjudicationPanelDecision` is deleted.
9. The member-side functions (`accept_roster`, `authorize_and_sign`, `assemble_certificate`) live in `chio-federation`, not `FA` as WS3 3.2 proposed, so wave 2 can test them; `FA` keeps no federation-quorum code.
10. Member keys are resolved from the roster link's `KeySet`, not through `RoleKeyResolver`; the role check is `ensure_schema_role`. Anchor keys go through `RoleKeyResolver`.
11. The genesis link must still be included in the log, although its trust comes from the pinned digest.

## 5. Dependencies and overlaps

- **Must be on `project/pq-cutover` first:** w1a, w1b (`RoleSigner`, `ensure_schema_role`, `KeySet`, `RoleKeyResolver`, the four `chio.quorum.*` ids registered by `pq_cutover.rs`), w0 (frontier), w2a (sealed key-log heads, B1).
- **Q5.** f1-quorum freezes the authorization body, certificate, roster, link, epoch and slot checkpoints and signer-set digest. T2-1 must supply `EconomicQuorumBindingV1` before the economy edits. T2-2 must supply the bilateral DSSE predicate without `alg` before the bilateral edits. Both are prerequisites to w2d acceptance (`freeze-README.md`, conflict 7). Report any divergence from the frozen schemas.
- **w2a** (`chio-keyring`) owns the sealed log and `KeyLogPin`. Verify inclusion under the expected log id and role, with the authenticated key-log checkpoint, seal, leaf domain and proof. A key-status result alone does not prove inclusion. Keep the w2a leaf implementation with its owner.
- **Shared files:** `crates/core/chio-core-types/src/signed_artifact*` with w1b (w1b added `pq_cutover.rs`; this card deletes FROST rows in `core_artifacts.rs` and `ecosystem_artifacts.rs`, which w1b leaves alone); `economic_continuity*.rs` (this card only); `Cargo.toml`, `deny.toml`, `supply-chain/config.toml` (lock-changing; rebase on the other wave-2 cards); `ci-gates/pq-cutover-frontier.toml` (add the `chio-federation` row, `wave = "w2d"`; rows sorted, keep both on conflict).
- **Lockfile pins:** `Cargo.lock` and the `.rs` file set change. Per w0 and w9 the cutover branch does not re-pin; w9 does it once.
- No Kani harness names either crate [V `git grep chio-federation origin/main -- .kani` empty]. The `formal/` entries for `revocation_gossip.rs` (`formal/proof-manifest.toml:87, 723, 908`) are untouched.

## 6. Must not change

- The slot anchor's exactly-once rule: one Completed or Burned successor per Bound slot; slot id preimage fields (`verify.rs:973-981`).
- The seven registered action classes, their ladder ids and their quorum sizes (`registry.rs:186-243`).
- Burn-before-rotation: no rotation while old-epoch collection sessions are live.
- Action preimage validation (`action.rs:212-385`) and `authorization_id` as SHA-256 of the prefixed body preimage (`types.rs:114-140`).
- `revocation_gossip.rs`, `treaty.rs`, `open_admission.rs` logic. (`pheromone_gossip.rs` is removed by this card under the pheromone deletion order in cutover-wave-items; steward amendment 2026-12-12, from w2-trust B10.)
- No feature flag, compatibility reader or migration for FROST rosters, proofs or stored sessions.

## 7. Tests

**Add.** In `FED/tests/quorum_certificate.rs` (new):

- `exactly_t_signatures_verify` (proptest: any `t`-subset of honest members, ascending)
- `t_minus_one_signatures_are_refused`, `t_plus_one_signatures_are_refused`
- `duplicate_member_id_is_refused_at_decode`, `descending_member_ids_are_refused_at_decode`
- `signature_copied_under_another_member_id_is_refused`
- `non_member_id_is_refused`, `valid_signature_by_a_key_outside_the_roster_is_refused`
- `two_seats_sharing_one_key_are_refused` (roster level; the duplicate-member attack)
- `slot_cardinality_and_member_keys_are_distinct`: run every registered action with exactly `t` valid signers as the control. Reject `t - 1`, `t + 1`, duplicate signer ids even with different valid signatures, fewer than `n` acceptances, extra or duplicate acceptances, two seats sharing one key or a mislabelled key, and signatures combined from two slots. Run against cold and warm caches. Check that a repeated assembly input fails before selecting the lowest `t` ids.
- `rogue_key_has_nothing_to_aggregate` (a roster member's key chosen as a function of the others' keys gains no signature on a body the others did not sign)
- `one_bad_signature_in_any_position_refuses_with_the_same_error`
- `body_field_flip_refuses` (each field), `signature_bit_flip_refuses` (each signature)
- `certificate_for_epoch_k_is_refused_against_epoch_k_plus_one_with_the_same_keys`
- `certificate_replayed_against_another_scope_is_refused`, `certificate_replayed_against_another_roster_digest_is_refused`
- `signatures_reattached_to_another_domain_or_action_digest_are_refused`
- `roster_acceptance_signature_offered_as_an_authorization_is_refused` (cross-schema)
- `roster_threshold_below_the_registry_is_refused`, `body_quorum_n_below_the_registry_is_refused` (downgrade)
- `verifier_reads_t_from_the_registry_not_the_roster` (a roster and body both claiming `t = 1` for a 2-of-3 domain)
- `wrong_length_sig1_text_is_refused`
- `expired_and_clock_behind_high_water_are_refused`
- `bound_or_burned_slot_is_refused_at_execution`
- `completed_slot_with_another_signer_set_is_refused`, `resigned_certificate_by_the_same_members_is_accepted` (hedged signing; the two certificates differ in bytes, which the test does not assert beyond "may differ")
- `no_identifier_depends_on_signature_bytes` (`authorization_id`, `slot_id`, `signer_set_digest`, `roster_digest` and checkpoint ids are unchanged when every signature is replaced by another valid one)
- `member_role_signer_refuses_other_schemas` and `anchor_keys_cannot_sign_member_schemas`

In `FED/tests/quorum_roster_chain.rs` (new):

- `roster_link_leaf_is_the_roster_alone_and_ignores_acceptance_bytes`: independently recompute from the complete roster, repeat with valid re-signed acceptances, change a roster member and recompute the roster digest to prove the leaf changes.
- `cached_roster_cannot_bypass_link_evidence`: warm the cache with a valid successor. Verify it again and count all `n` acceptance verifications and the independent rotation check. Mutate keys, each acceptance, rotation and inclusion separately. Each malformed link fails even when the roster leaf matches. Change log or trust context and verify the prior hit grants nothing.
- `roster_and_link_tags_are_required_and_not_interchangeable`, including missing tags and unsupported values.
- `quorum_leaves_advance_tree_size_without_replacing_the_key_event_tip`: execute the mixed-log fixture in f1-quorum section 8 on w2a append, replay and paginated sync.

- `missing_acceptance_is_refused`, `acceptance_moved_to_another_seat_is_refused`, `acceptance_by_a_non_member_is_refused`
- `key_side_table_with_an_extra_or_missing_key_is_refused`, `mislabelled_key_in_side_table_is_refused`
- `skipped_epoch_is_refused`, `changed_scope_or_domains_or_rotation_scope_is_refused`
- `rotation_from_a_roster_outside_rotation_scope_is_refused` (F5; the main-branch test's pairing, inverted)
- `rotation_from_a_superseded_epoch_of_the_rotation_scope_is_refused`
- `rotation_issued_before_predecessor_window_is_refused`, `rotation_issued_after_predecessor_window_is_refused` (F7)
- `successor_valid_from_before_rotation_issued_at_is_refused`
- `roster_longer_than_max_lifetime_is_refused`
- `removed_member_key_is_recorded_as_retired`, `retired_member_list_that_differs_from_the_difference_is_refused`
- `retired_key_reseated_in_a_later_roster_is_refused`
- `removed_members_signature_completed_after_the_rotation_position_is_refused`, `and_completed_before_it_is_accepted_historically`
- `successor_link_positioned_before_its_predecessor_is_refused`
- `link_without_inclusion_proof_is_refused`, `inclusion_against_an_unsealed_root_is_refused`
- `unpinned_genesis_is_refused`, `chain_deeper_than_the_cap_is_refused`, `cross_scope_recursion_beyond_two_is_refused`
- `fork_two_successors_execution_follows_the_anchor_and_refuses_the_other`
- `anchor_key_equal_to_a_member_key_is_refused`
- `trust_store_with_an_empty_anchor_role_is_refused` (F14)

In `FED/tests/quorum_execution.rs` (new):

- `slot_recomputes_message_and_session_and_rejects_substitution`: mutate each digest separately, change the wrapper domain and replay a different authorization for the same member and slot after restart. All fail. A valid hedged re-sign does not change either digest.
- `registered_sizes_bind_threshold_and_members`: verify both registered sizes, reject mismatches in `quorumN`, `quorumM`, roster threshold and member count separately, reject incompatible allowed domains and check the 1 and 256 bounds.

- `execution_reads_the_epoch_anchor_once_and_binds_its_checkpoint` (the anchor mock counts calls and changes its answer after the first)
- `anchor_change_between_calls_cannot_combine_old_roster_with_new_checkpoint`
- `verified_authorization_is_not_clone` (compile-fail doctest), `quorum_authorization_ref_grants_nothing` (no constructor of `VerifiedQuorumAuthorization` from it, compile-fail doctest)
- `epoch_advance_reads_quorum_size_from_registry`
- `sign_once_refuses_a_second_authorization_for_one_slot`, `member_refuses_a_body_whose_action_preimage_differs`, `member_refuses_when_not_seated`, `assembly_keeps_the_t_lowest_valid_member_ids`

In `FED/src/bilateral_verifier/tests.rs`: `n_of_m_refuses_authorization_for_another_domain`, `n_of_m_refuses_authorization_for_another_action_digest`, rename of `:722`.

Unit tests in `quorum_cert/members.rs`: `members_deserialize_only_strictly_ascending_and_unique`, `member_id_refuses_padding_and_non_printable`.

`crates/core/chio-core-types`: `economic_quorum_binding_has_no_envelope_digest`, `frost_ids_are_not_registered` (the six ids).

Fuzz (`fuzz/fuzz_targets/`): `quorum_authorization_decode`, `quorum_roster_link_decode`, with seed corpora written by the wave 8 worker.

Golden vectors (KAT build only): body wrapper bytes, `authorization_id`, `roster_digest`, `signer_set_digest`, `slot_id`, one 2-of-3 and one 3-of-5 certificate. Marked `#[ignore = "pq-cutover-wave-8: spec/schemas/chio-quorum vectors"]` until wave 8 writes them.

**Delete** (PR body: `refs #2054 <path>` per file; none matches the `regression_*.rs` guard of `scripts/check-regression-tests.sh` [V])

- #2054 `crates/trust/chio-federation/tests/frost_authorization.rs` (5 tests), `frost_roster.rs` (5), `frost_rotation.rs` (1), `frost_vectors.rs` (16). The properties they pin move to the three new files above; `dealer_fixture_roster_is_never_active_resolution_material` and `upstream_official_vector...` have no successor (no dealer, no FROST vector).
- #2054 `crates/trust/chio-federation-authority/tests/frost_ceremony.rs` (4), `frost_coordinator.rs` (1), `frost_signer.rs` (2), and `src/frost_ceremony/sealing/tests.rs`.
- #2054 the tests of the four export ids in `crates/trust/chio-federation/src/tests.rs` and `tests/integration_smoke.rs` [U which, per the holding-file item].

**Inclusion gate.** Run all inclusion tests against the w2a sealed key log. A test double alone cannot clear this gate. Require refusal on unsealed roots and `UnavailableSealedLog`. Only the separately tracked wave 8 fixtures may remain ignored.

## 8. Acceptance evidence

Run by the build lane on `pq/w2d`.

```
cargo test --locked -p chio-federation
cargo test --locked -p chio-core-types
cargo clippy --locked -p chio-federation --all-targets -- -D warnings
cargo build --locked -p chio-federation-authority --lib     # only if its dependencies are on the frontier; else skipped and said so
cargo deny --locked check bans
cargo vet --locked
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/check-pq-cutover-frontier.py markers
```

The first command's ignored count equals the number of wave 8 vector markers in the tested crate. Require zero ignored inclusion tests.

Must print nothing:

```
git grep -n -i 'frost' HEAD -- crates/trust/chio-federation crates/trust/chio-federation-authority crates/core Cargo.toml deny.toml fuzz/Cargo.toml fuzz/target-map.toml .github/workflows/fuzz.yml
grep -n 'name = "frost-' Cargo.lock
git grep -nE 'Ed25519|ed25519|SigningAlgorithm|SigningBackend|x25519|chacha20poly1305|\bdkg\b' HEAD -- crates/trust/chio-federation crates/trust/chio-federation-authority/src
git grep -nE 'proof_digest|aggregate_signature_digest|authorization_blob_digest|signed_envelope_digest|group_public_key' HEAD -- crates/trust/chio-federation crates/core/chio-core-types/src
git grep -nE 'derive\([^)]*Clone[^)]*\)' HEAD -- crates/trust/chio-federation/src/quorum_cert/verify.rs   # reviewer reads each hit: none on VerifiedQuorumAuthorization
git grep -n $'\xe2\x80\x94' HEAD -- crates/trust/chio-federation crates/trust/chio-federation-authority
```

Must print at least one line each: `git grep -n 'ensure_schema_role' HEAD -- crates/trust/chio-federation/src/quorum_cert`, `git grep -n 'AuthorityRole::QuorumMember' HEAD -- crates/trust/chio-federation/src`.

The frontier workflow's `frontier` job is green with the `chio-federation` row.

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | Four signed ids, each with one role (w1b 3.4). Hash prefixes, all versioned and `\0`-terminated: `chio.quorum.authorization.id.v1`, `.roster.digest.v1`, `.signer-set.v1`, `.authorization.slot.id.v1`, `.authorization.session.id.v1`, `.epoch-checkpoint.id.v1`, `.authorization-slot-checkpoint.id.v1`, `.session-burn-root.v1` (the last replaces the non-conforming `CHIO-FROST-SESSION-BURN-ROOT-V1\0`, `rotation.rs:12`). The authorization body binds `scope_id`, `roster_digest` and `key_epoch`. Log leaves are hashed with their `QuorumLogLeafKind` tag (B2). |
| 2 | Identity over bodies | F1 to F4 removed; `no_identifier_depends_on_signature_bytes`. `VerifiedRosterCache` keys on `roster_digest`. `QuorumSignatures` holds `Signature` in a `Vec`, never as a key. |
| 3 | Hedged signing | No test compares two signings' bytes. `resigned_certificate_by_the_same_members_is_accepted` relies on hedging being allowed, not on its output. Golden certificates only in the KAT build. |
| 4 | Constant time, zeroize, `Debug` | No secret remains in either crate after FROST: `FrostSignerNonceSecret`, `FrostCeremonySecret`, `FrostSealingKey` are deleted with their redacted `Debug` impls. Member keys stay behind `Signer`. Comparisons are of public digests and ids; no MAC exists here. Not applicable beyond that. |
| 5 | Fail closed | Every resolver, anchor or log error refuses; `UnavailableSealedLog` refuses; the registry lookup is total over a closed enum; unknown domain or schema fails decode (`deny_unknown_fields` kept). |
| 6 | Negative test per property | Section 7: each of F1 to F15 and each rule of 3.1 has a named test. |
| 7 | Illegal states unrepresentable | `QuorumMembers`, `QuorumSignatures` (order and distinctness by type), `MemberId`, `QuorumSize` from the registry only, slot state enum with data, no `live_session_count`, `KeyId` for anchor keys, `LogPosition` built only from a verified proof, closed domain enum, `VerifiedQuorumRoster` and `VerifiedQuorumAuthorization` with private fields and no `Clone` or `Deserialize`. Still a runtime check, flagged: roster `threshold` and body `quorum_n` equality with the registry (they are wire fields; kept so the signed statement is self-describing). |
| 8 | No TOCTOU | `verify_for_execution` is one snapshot with one anchor read; the verified value is consumed by the effect; records hold `QuorumAuthorizationRef`. Tests in `quorum_execution.rs`. |
| 9 | Replay, downgrade, confused deputy | Replay across scope, roster and epoch: body binding plus tests. Downgrade: registry `t`, exact count, no domain widening at rotation. Confused deputy: `rotation_scope_id` binding (F5); bilateral binding on domain and action digest (F12); acceptance cannot be offered as authorization (schema). |

## 9. Unverified and blocked

**Freeze decisions (f1-quorum section 10, lead design approval 2026-12-11 at 23:27 ET).** Wire acceptance remains open.

- **B1 and B2.** The sealed key log and four distinct leaf domains are ruled below. Reject use of proof tree size as the leaf position, and reject unsealed or wrong-role proofs even for genesis.
- **Q1.** The roster-link leaf hashes only the canonical roster including its validated digest, with the B2 prefix and domain. Verify the signers and all side evidence independently, including when the roster digest is cached. Require rotation authority at the link position. No claim that inclusion proves particular signature bytes existed.
- **B3 and Q2.** Require exact `schema` tags on the unsigned roster (`chio.quorum.roster.v1`) and its unsigned container (`chio.quorum.roster-link.v1`), both registered as `unsigned-body` by f1-quorum. No role may sign them. `chio.quorum.action.*`, `chio.quorum.authorization-body.v1` and `chio.quorum.session-burn-summary.v1` remain internal tags without standalone registration. Reject swapped or missing tags.
- **Q3.** Derive `signingMessageDigest` from SHA-256 of the 152-byte authorization wrapper v2. Recompute `sessionId` from the prefixed canonical three-field object in f1-quorum section 4. Verify bound, completed and burned transitions against the original binding. Persist the sign-once constraint by slot and member regardless of session id before returning a signature.
- **Q4.** Require the same registered `(t, n)` for every allowed domain of a roster. Check both values in the authorization and roster, and exactly `t` signatures. Wire bounds do not grant authority.
- **Q5 and Q6.** Section 5 names the tranche prerequisites. Section 3.6 removes all six ids, with no live or pending row left behind.

**Not verified:**

- Nothing was compiled. The API in 3.1 is a design.
- Read in full on main: every file under `FED/src/frost/`, `FA/src/frost_signer.rs` lines 1-80, `FA/src/frost_coordinator.rs` lines 55-140, `FED/tests/frost_rotation.rs` lines 540-621, `bilateral_verifier/cosign.rs` lines 15-40, 95-110, 386-465, `bilateral_dsse/verify.rs` lines 170-190. Read by grep or line count only: the rest of `FED`, the rest of `FA`, every file in 3.7, the spec and fuzz files of 3.6.
- Whether `chio-credit`, `chio-settle` and `chio-market` are on the frontier in wave 2 (master plan says "economy leaves"); if they are, the wave-2 card that holds them rewrites them against 3.1 before its row.
- That deleting the `serdect` skip leaves `cargo deny` green; that the six FROST-chain vet exemptions are exactly the crates the lock drops.
- Which callers run `scripts/verify-frost-sealing-vectors.py`.
- Whether `FA` can build on the frontier at this wave (it depends on `chio-attest-buyer-core`, which depends on `chio-workflow`).
- That `chio_core_types::merkle::MerkleProof` (`merkle.rs:477-481` [V]) is the proof type the chosen sealed log emits.
- That ML-DSA verification time makes a 3-of-5 certificate plus a cold chain walk acceptable at execution (WS3 2.2 estimate, about 1 ms per certificate portable).
- No em dash in this file (checked with the grep in section 8 pattern on this file).

## Steward read (2026-12-12)

The design is accepted. F1 to F15 are real, and author decisions 1 to 11 are confirmed, subject to the requirements below. B1 and B2 were ruled below. Section 5 dependencies and implementation evidence remain required.

**Required changes:**

1. **`LogPosition` ordering is wrong.** The derived `Ord` over `(tree_size, leaf_index)` is lexicographic. Leaf 10, proven in a tree of size 100, then compares after leaf 50 proven in a tree of size 60, although it precedes it in the log. A leaf's position is its own index only. Use one field, `position = leaf_index + 1` (the tree size that first includes the leaf), which matches w2a's rule. Keep the proof's tree size as evidence beside it, never as part of the order. Test: `earlier_leaf_proven_in_a_larger_tree_still_precedes`.

2. **The rotation authority is judged by log position, not by a timestamp.** "The roster that the chain of `rotation_scope_id` verifies as active immediately before the successor link position in the same sealed log (require authenticated continuity up to that position, including intervening links, and reject missing history)" lets the members of a retired rotation-scope roster backdate `issued_at` into their old window and rotate the scope. This is the backdating attack w2a closes for the key log.
   - The rotation certificate must be signed by the rotation-scope roster that is current at the successor link's log position: the latest roster of that scope whose link precedes that position, with no successor link before it.
   - The `issued_at` window checks (F7) stay as an extra check.
   - Test: `retired_rotation_roster_backdating_issued_at_cannot_rotate`.

3. **Sign-once is durable before release.** `SignOnceLedger::record` makes the record durable before `authorize_and_sign` returns a signature, by the same rule as c1. A crash-injection test proves a crash between the record and the return never lets a member sign a second authorization for that slot.

4. **The registry is checked against itself.** A compile-time or unit check proves that every registry row has `2 <= t <= n <= 255` and `t > n / 2`. At `2949907fc5`, `FED/src/frost/registry.rs:186-243` has five 2-of-3 and two 3-of-5 registrations (governance sanction and roster rotation). Preserve all seven. Test: `every_registered_quorum_is_a_strict_majority`.

5. **Roster expiry fails closed, and the docs say so.** A scope whose roster passes `valid_until` with no rotation is dead until the operator re-pins genesis. The card's docs line says this; it is the price of the lifetime limit.

**B1 recommendation, sent to the lead:** the key log (w2a). Each leaf kind gets its own leaf-hash domain, distinct from key-log events, so no leaf of one kind can decode as another. B2 names the three leaf kinds there.

## Lead rulings B1 and B2 (2026-12-12)

- **B1: the key log (w2a) carries the federation leaves.** `SealedLogRoots` is implemented over w2a's sealed key log. `UnavailableSealedLog` stays only as a test double.
- **B2: three leaf kinds, each with its own leaf-hash domain**, distinct from each other and from key-log events:
  - `chio.key-log.leaf.quorum-roster-link.v1\0`
  - `chio.key-log.leaf.quorum-epoch-checkpoint.v1\0`
  - `chio.key-log.leaf.quorum-completed-slot.v1\0`
  - Key-log events take `chio.key-log.leaf.key-event.v1\0` (w2a).
  - Leaf hash = SHA-256(`0x00` || domain || canonical unsigned body).
  - Node hash = SHA-256(`0x01` || left || right). This is RFC 6962 leaf and node prefix separation, kept with the domain inside the leaf.
- **Tests:**
  - `leaf_of_one_kind_presented_as_another_fails_inclusion`, run for every ordered pair of the four kinds;
  - `interior_node_presented_as_a_leaf_fails_inclusion`.
- The domain strings are body-freeze items. The freeze may rename them, but may not merge any two of them.

## Tests added for the security-properties page (steward, 2026-12-12)

Row numbers are those of `security-properties-tests.md` in this folder. Rows 28 to 32 map to tests already in section 7; these name the restart cases of steward requirement 3.

- `sign_once_record_survives_a_restart_and_refuses_a_second_authorization` (`FED/tests/quorum_execution.rs`): a member signs for a slot, the ledger is reopened from disk, and a second authorization for that slot is refused (property row 33).
- `crash_between_record_and_return_never_yields_a_second_signature` (`FED/tests/quorum_execution.rs`, crash injection): a crash after `SignOnceLedger::record` and before `authorize_and_sign` returns, then a restart, never lets the member sign another authorization for the slot. This names the test of steward requirement 3 (property row 33).
- `completed_slot_is_refused_after_a_restart` (`FED/tests/quorum_execution.rs`): a slot completed before a restart refuses a second completion after it (property row 33).
