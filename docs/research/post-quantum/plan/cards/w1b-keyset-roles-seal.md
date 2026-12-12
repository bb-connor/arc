# W1b: `KeySet`, `AuthorityRole`, `RoleSigner` and the seal types in `chio-core-types`

Master plan section 6, wave 1, second of two cards. Size M. Owner WS1, one worker. WS2 reviews the role table.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5` on 2026-12-11; **[A0]** `a0-results.md`; **[U]** not verified (section 9).

## 1. Goal

On this branch `chio-core-types` has the pieces every later wave builds on: a key set that re-hashes untrusted keys to their ids, a key resolver trait, the closed `AuthorityRole` enum, a `RoleSigner` that refuses a schema outside its role, and verify-only SLH-DSA-SHA2-256s seal types. Nothing in the crate uses them yet except their own tests. The revised enum removes the shared recovery role.

## 2. Branch

`pq/w1b`, from `pq/w1a` (or from `project/pq-cutover` once W1a is merged). Merges into `project/pq-cutover`. The body freeze starts when it merges.

## 3. Files and crates

### 3.1 Public API (`chio_core_types::crypto`)

```rust
pub trait KeyResolver {
    fn resolve(&self, id: &KeyId) -> Option<PublicKey>;
}

/// Keys that arrived beside a signed body, not inside it. Built only from untrusted input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeySet { /* BTreeMap<KeyId, PublicKey> */ }
impl KeySet {
    pub fn from_untrusted_keys<I: IntoIterator<Item = PublicKey>>(keys: I) -> Result<Self>;
    pub fn from_untrusted_entries<I: IntoIterator<Item = (KeyId, PublicKey)>>(entries: I) -> Result<Self>;
    pub fn get(&self, id: &KeyId) -> Option<&PublicKey>;
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn iter(&self) -> impl Iterator<Item = (&KeyId, &PublicKey)>;
}
impl KeyResolver for KeySet { .. }
// Serialize: a JSON object from key-id hex to "pk1." text, in id order.
// Deserialize: goes through from_untrusted_entries; a repeated member is refused.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityRole {          // closed: no non-exhaustive attribute
    Receipt, Dispatch, Capability, Checkpoint, ActiveResponse, FindingPool, Revocation,
    KeyLogOperator, KeyLogAuditor, KeyLogWitness, KeyLogTimeAnchor,
    SemanticRootRecovery, FlowRecovery, KeyLogRecovery, AuthorityRecovery, Manifest,
    GuardModule, CaptureFrame, Swarm, StopRoot, ClusterPeer, Subject,
    QuorumMember, EpochAnchor, SlotAnchor, FederationIdentity,
    ReleaseBuilder, GovernanceAuthority, OperatorConfig, SecretBroker,
    AttestationAuthority, ProofBundleIssuer, AuditRunner, TrustServiceAttestation,
    ChannelFunding, ChannelReservation, ChannelReleasePublisher, EconomicAnchor,
    ExemptJws, ExemptDsse,
}

pub trait RoleKeyResolver {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey>;
}

pub struct RoleSigner { /* role: AuthorityRole, inner: Arc<dyn Signer> */ }
impl RoleSigner {
    pub fn new(role: AuthorityRole, inner: Arc<dyn Signer>) -> Self;
    pub fn role(&self) -> AuthorityRole;
}
impl Signer for RoleSigner { .. }

pub fn registered_wrapper_schema_role(schema_id: &str) -> Option<AuthorityRole>;
pub fn ensure_schema_role(schema_id: &str, role: AuthorityRole) -> Result<()>;
/// For the two any-role schema ids: the statement must describe the signing key itself.
pub fn ensure_own_custody_statement(schema_id: &str, statement_key: &KeyId, signer: &PublicKey) -> Result<()>;

pub const SEAL_PUBLIC_KEY_LEN: usize = 64;
pub const SEAL_SIGNATURE_LEN: usize = 29_792;
pub const SEAL_PUBLIC_KEY_TEXT_LEN: usize = 91;       // "rpk1."  + 86
pub const SEAL_SIGNATURE_TEXT_LEN: usize = 39_729;    // "rsig1." + 39,723

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SealPublicKey { /* 64 bytes, cached KeyId */ }
impl SealPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self>;
    pub fn as_bytes(&self) -> &[u8; SEAL_PUBLIC_KEY_LEN];
    pub fn id(&self) -> KeyId;                         // kind constant "rpk1\0"
    pub fn from_text(text: &str) -> Result<Self>;
    pub fn to_text(&self) -> String;
}

#[derive(Clone, PartialEq, Eq)]
pub struct SealSignature { /* shared 29,792 bytes */ }
impl SealSignature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self>;
    pub fn as_bytes(&self) -> &[u8];
    pub fn from_text(text: &str) -> Result<Self>;
    pub fn to_text(&self) -> String;
}

pub fn verify_seal(pinned: &SealPublicKey, wrapper: &SigningWrapper, seal: &SealSignature) -> Result<()>;
pub fn verify_sealed<T: Serialize>(pinned: &SealPublicKey, schema_id: &str, value: &T, seal: &SealSignature) -> Result<()>;
```

Rules behind the signatures.

- **`KeySet`.** Every key's id is recomputed from its bytes. `from_untrusted_entries` refuses the whole set, with `Error::InvalidKeyId`, when a claimed id differs from the recomputed one, when one id appears with two different keys, or when the same entry appears twice. There is no constructor that trusts a supplied id and no way to insert after construction.
- **`RoleSigner::sign`.** For a wrapper message: read the schema digest (bytes 24..88, `SigningMessage::wrapper_schema_digest`) and look it up in the role's digest set, which is `SHA-512(schema id)` for every schema id the role table assigns to that role, computed once. A digest outside the set is `Error::RoleRefusedSchema { role }` and the inner signer is never called. For an exempt message: only `ExemptJws` signs `JwsSigningInput` and only `ExemptDsse` signs `DssePae`; every other role refuses, and the two exempt roles refuse every wrapper. Which party holds an exempt key (a JWT issuer, a DSSE co-signer) is enrolment data, not a role. After signing, the outcome's key must equal `inner.public_key()`.
- **Role table.** `src/signed_artifact/roles.rs` holds `pub(crate) const SCHEMA_ROLES: &[(&str, AuthorityRole)]`, filled from section 3.4. A schema id with no row has no role, and every `RoleSigner` refuses it. A schema id has one role only; a duplicate row fails a test. A row that names a schema id missing from `KNOWN_SIGNED_ARTIFACT_SCHEMAS` (`src/signed_artifact.rs` [V]) fails a test; stop and ask the owner named in 3.4.
- **`ensure_own_custody_statement`** (chio-lead rule). Each any-role id may only describe the custody of the key that signs it. A verifier of such a statement calls this helper with the key id named in the statement and the signer's `PublicKey`; it returns a dedicated custody-schema error if `schema_id` is not in `ANY_ROLE_SCHEMAS`, and `Error::SignerKeyMismatch` if `statement_key != signer.id()`. Verification of an any-role statement without this check is a defect. The call sites arrive with the keyring wave.
- **`ensure_schema_role`** is what verifiers call (from wave 2 on) before resolving a key through `RoleKeyResolver`; it returns `Error::RoleRefusedSchema` on a mismatch or a missing row.
- **Seals.** SLH-DSA-SHA2-256s (FIPS 205), pure, empty context, over the subject's own 152-byte wrapper. Verification only, through RustCrypto `slh-dsa` `=0.2.0` [A0 row 3]. There is no seal keypair type, no seal signing function and no `Signer` impl in this crate: OpenSSL 3.5 signs on the sealing host. There is no `RootSealBody` and no `chio.root-seal.v1` schema. Text forms `rpk1.` and `rsig1.` follow the W1a decoding rules (length first, label, alphabet, zero trailing bits).
- `SealPublicKey` and `PublicKey` are different types with different id kind constants, so a seal key can never be resolved where a signing key is expected.

### 3.2 crates/core/chio-core-types

| Path | Change |
|---|---|
| `Cargo.toml` | Add `slh-dsa = { version = "=0.2.0", default-features = false }`. |
| `src/crypto/key_set.rs` (new) | `KeyResolver`, `KeySet`. |
| `src/crypto/role.rs` (new) | `AuthorityRole`, `RoleKeyResolver`, `RoleSigner`, `ensure_schema_role`. |
| `src/crypto/seal.rs` (new) | The seal types and `verify_seal`, `verify_sealed`. |
| `src/crypto.rs` | `mod` lines and re-exports for the three files. |
| `src/crypto/suite.rs` | The four seal constants and the labels `rpk1.`, `rsig1.`. |
| `src/crypto/key_id.rs` | The second kind constant `"rpk1\0"`. |
| `src/signed_artifact/roles.rs` (new) | `SCHEMA_ROLES` and `registered_wrapper_schema_role`. |
| `src/signed_artifact/schema_specs/pq_cutover.rs` (new), `src/signed_artifact/schema_specs.rs`, `tests/signed_artifact_catalog_order.rs` | Seven new schema ids (section 3.4) as `(id, None)` rows, the group wired into `SCHEMA_GROUPS` and `SCHEMA_COUNT`; the pinned catalog order test gains the seven rows. |
| `src/signed_artifact.rs` | `mod roles;` and the re-export. The existing registry tuples in `schema_specs/core_artifacts.rs` and `ecosystem_artifacts.rs` (`SignedArtifactSchemaSpec`, `(schema id, Option<(name, vector)>)` [V]) are **not** changed. |
| `src/error.rs` | Add `RoleRefusedSchema { role: AuthorityRole }`, with both message forms. |
| `src/lib.rs` | Re-exports. |
| `README.md`, `ARCHITECTURE.md` | One paragraph each on key sets, roles and seals. |
| `tests/key_set.rs`, `tests/role_signer.rs`, `tests/seal.rs` (new) | Section 7. |

### 3.3 Outside the crate

| Path | Change |
|---|---|
| `supply-chain/audits.toml` | `slh-dsa` 0.2.0 and its dependencies move to `safe-to-deploy`. WS7 reviews. |
| `Cargo.lock` | Regenerated by the build lane. |

### 3.4 The closed role list

**ARC #2054, lead ruling 2026-12-12.** At `4a714068aa`, `src/crypto/role.rs` has 33 roles and `src/signed_artifact/roles.rs` has 286 single-role rows plus two own-custody ids. Use that exact map as the baseline. The table describes responsibilities and later changes. No prefix grants authority. The recovery checkpoint replaces `Recovery` with three roles and adds the separate CR-7 role (33 - 1 + 3 + 1 = 36). Require the exact `role-table-ruled.md` mapping for the 20 old rows (7 semantic, 12 flow, 1 key log). Hold unresolved ids closed. The new kernel recovery id is outside those 20.

**Separate B3 follow-up.** Keep `9897f9d648` intact. Use the exact twelve entries in [the channel table](role-table-ruled.md) and the two distinct signature domains in [w3e](w3e-channel-roles.md). Move the original reservation body to unsigned. Verify a single ordered body under both pins. Refuse partial success and a substituted payer. The three added roles have separate resolver sets. A role-local miss is `UnresolvedSigner { role }` for missing and wrong-role keys alike (w1a). Never use global lookup to differentiate them.

Each recovery role gets its own disjoint `RoleKeyResolver` key set. Reject duplicate key ids across sets at construction and reload. Verification requires the expected role, the corresponding resolver and the local policy pin. The two own-custody exceptions below do not confer recovery authority. Register CR-7 with its role row and tests before the nonempty-role gate. There is no general recovery alias.

The enum is closed and has no non-exhaustive attribute. `RootSeal` is not a role. Source tags: **[WS2 n]** row n of the artifact table in `ws2-kernel-authorities.md`; **[R]** the schema id is a constant in `src/signed_artifact.rs` on main [V]; **[X]** the schema id exists on main in another crate [V by grep], and whether it is in the core registry was not checked; **[U]** not verified, the named owner supplies the ids.

| Role | May sign | Source |
|---|---|---|
| `EconomicAnchor` | Anchor view, state batch and effect dispatch commit only. Separate after B3. | B2 |
| `ChannelFunding` | Funding evidence and acknowledgement | B3 |
| `ChannelReservation` | Reservation authority wrapper only, payer signs separately under Subject | B3 |
| `ChannelReleasePublisher` | Release authorization | B3 |
| `Receipt` | `chio.receipt.v1`; child request receipt; receipt lineage statement; session anchor; signed admission terminal projection; channel terminal outcome commitment; session compliance certificate; factor assignment acknowledgement and not-applied; `chio.evidence_export_commitment.v1` [R]; `chio.compliance.certificate.v1` [R] (`crates/protocol/chio-acp-proxy/src/compliance.rs:339, 512` [V]; the verifier requires the signer to be the kernel key that signed the session receipts, `:599-610`) | WS2 1-4, 6, 9, 10, 33; chio-lead ruling 2026-12-12 |
| `Dispatch` | `chio.execution_nonce.v1`, `chio.operation_execution_nonce.v1`, `chio.caller-dispatch-authorization.v1` [X] | WS2 5, 7; master plan 3.1 |
| `Capability` | capability token (`CHIO_CAPABILITY_SCHEMA`); aggregate budget root and cumulative approval root bindings; threshold approval proposal; authority lifecycle transition and snapshot envelope; budget snapshot anchor commitment; `chio.cluster-budget-anchor-signature.v1` [R]; the federation capability lease `chio.capability-lease.v1` (`crates/trust/chio-governance/src/lease.rs:7` [V]) | WS2 11, 13, 15, 31 |
| `GovernanceAuthority` | `chio.governance-receipt.v1` (`crates/trust/chio-governance/src/authorization.rs:7` [V]) and the registry governance case, charter, market penalty, namespace and trust activation records. It is its own role because under `Capability` the holder of a lease key could approve its own destructive step | chio-lead ruling CR-1, 2026-12-12 |
| `OperatorConfig` | the operator configuration ids (remove pheromone policy, peer weights and query report in w1x from the six below plus treaty epoch, process swarm profile, registry market fee schedule and enterprise migration transition at `4a714068aa`, with later additions in section 11) [R]: `chio.runtime.verifier-trust-bundle.v1`, `chio.runtime.pheromone-policy.v1`, `chio.runtime.peer-weights.v1`, `chio.pheromone.query-report.v1` (signed at `crates/products/chio-cli/src/cli/chio/dispatch/runtime/signing.rs:7-80` [V]), `chio.mcp.cage-launch-policy.v1` (`crates/products/chio-cli/src/cli/mcp/cage_policy.rs:499-511` [V]) and `chio.root-policy.v1` (`src/root_authority/root_policy.rs:24, 480-490` [V]). It is its own role because a kernel's hot key must not sign the configuration that checks that key. The role keeps every other role's key out; it does not tell the three operator keys apart. Each verifier keeps its own pin for that: `trusted_verifier_keys`, the cage policy trust root, and the pinned root policy key | chio-lead ruling CR-3, 2026-12-12 |
| `Checkpoint` | `chio.checkpoint_statement.v1` | WS2 16 |
| `ActiveResponse` | active-response admission and artifact | WS2 19 |
| `FindingPool` | finding-pool mutation receipt; pool allocation | WS2 20 |
| `Swarm` | `chio.swarm.task-graph.v1`, `.continuation-token.v1`, `.delegation-witness-chain.v1`, `.join-receipt.v1`, `.route-plan-receipt.v1`, `.terminal-graph-receipt.v1`, `.budget-pool.v1`, `.revocation-epoch.v1`, `.authority-verifier-report.v1` [R] | WS2 21 |
| `Revocation` | `chio.trust.passport-revocation-root.v1`; `chio.trust.revocation-snapshot.v1` [R]; `chio.finding.status-intent-submission.v1`; `chio.federation.revocation-checkpoint.v1` [kernel author's read] | WS2 27, 34 |
| `KeyLogOperator` | exactly `chio.key-log.checkpoint.v1`, `chio.key-log.activation-commit.v1`, `chio.key-log.enterprise-receipt.v1` [X] | kernel author's code read, 2026-12-12 |
| `KeyLogAuditor` | `chio.key-log.audit-readiness.v1` [X]. **Deliberate change** (chio-lead): the role exists even if main uses one key today, because an operator that audits itself defeats the audit | chio-lead ruling; kernel author's code read |
| `KeyLogWitness` | `chio.key-log.witness-statement.v1`, `chio.key-log.witness-readiness.v1` [X] | WS2 24; kernel author's code read |
| `KeyLogTimeAnchor` | `chio.key-log.artifact-time-anchor.v1` [X] | chio-lead ruling 2026-12-12 |
| `KeyLogRecovery` | `chio.key-log.event.v1` recovery quorum only. Leaf-key signatures use the own-custody id below | w2a, recovery split |
| `SemanticRootRecovery` | semantic authority statements from the pinned semantic root, subject to the exact assignment table | w2-sweep, recovery split |
| `FlowRecovery` | flow authority statements including `chio.recovery.grant.v1` and `chio.recovery.signed-authority-coverage.v1` | w2-sweep, recovery split |
| `AuthorityRecovery` | `chio.authority-recovery.v1` only, signed by the pinned offline kernel recovery root | w3a, CR-7 |
| `Manifest` | `chio.manifest.v1` [R] | WS2 28 |
| `GuardModule` | `chio.wasm-module.v1` [X] | WS2 29 |
| `CaptureFrame` | `chio.tee-capture-frame.v1` | WS2 30 |
| `StopRoot` | stop operator config | WS2 18 |
| `ClusterPeer` | `chio.cluster.peer-signature.v1` [R]; signer readiness probe deleted | WS2 34 |
| `Subject` | 131 explicit rows at `4a714068aa`, including governed approval tokens, DPoP, agent passport presentation response, verifier policy and certify check. The holder-key binding under T2-7 requires a verified Subject holder. The JWS uses a distinct `ExemptJws` key. | WS2 8, 12, 14, 17, 18 and w3d CR-1 |
| `QuorumMember` | `chio.quorum.authorization.v1` (one member's signature inside a quorum certificate), `chio.quorum.roster-acceptance.v1` (the member's consent to a roster). No existing role covers it: member keys are roster keys, distinct from every kernel key | `ws3-federation-threshold.md` lines 100-109, 160, 399 |
| `EpochAnchor` | `chio.quorum.epoch-checkpoint.v1`. Separate from `SlotAnchor`, as main pins them today (`FrostArtifactTrustStore` roles): one role would let a slot-anchor key present an old roster as current | `ws3-federation-threshold.md` lines 29, 181, 399; chio-lead ruling |
| `SlotAnchor` | `chio.quorum.authorization-slot-checkpoint.v1` | same |
| `SecretBroker` | seven broker ids under the pinned broker identity | `4a714068aa` |
| `AttestationAuthority` | runtime attestation evidence, hosted replication check and worker attested result | `4a714068aa` |
| `ProofBundleIssuer` | first-run trust roots and transaction passport | `4a714068aa` |
| `AuditRunner` | broker audit runner authorization | `4a714068aa` |
| `TrustServiceAttestation` | 25 attested fact ids. Pricing authority, auto-bind, claim adjudication, underwriting decision and five money-moving instructions stay under `Capability` | `4a714068aa` |
| `FederationIdentity` | the organisation's federation identity key: `chio.federation-kernel-handshake.v1`, `chio.federated-delegation-policy.v1` (CR-9). `chio.bilateral.dsse-cosigning.v1` is a message tag, not a signed id; the signatures inside it are DSSE PAE and belong to `ExemptDsse`. Also `chio.federation-open-admission-policy.v1` [R] (verified at `crates/platform/chio-control-plane/src/federation_policy.rs:180-194` [V]) and `chio.federation-policy.v1` [R] (signed at `crates/platform/chio-control-plane/src/evidence_export.rs:413-468`, verified at `crates/tooling/chio-bundle-verify/src/federation.rs:11-30` [V]). On main neither verifier pins the signer; card a8q adds the pin | chio-lead rulings 2026-12-12 |
| `ReleaseBuilder` | `chio.release-manifest.v1`, wrapper v2. Not `Manifest`: that key signs a tool manifest (`chio.manifest.v1`); the builder key is a KMS key that only the tagged release workflow can use, and it is never a co-signer key (WS6 confirmed) | `ws6-third-party-boundary.md` line 140 |
| `ExemptJws` | exempt format `JwsSigningInput` only | master plan section 3; steward ruling |
| `ExemptDsse` | exempt format `DssePae` only | master plan section 3; steward ruling |

**Key authorization: a rule, not a role.** `src/signed_artifact/roles.rs` also holds `pub(crate) const ANY_ROLE_SCHEMAS: &[&str] = &["chio.key-log.key-authorization.v1", "chio.keyring.artifact-signature.v1"];`, exactly these two. Every wrapper role may sign them, for its own key only. The first carries the bootstrap, rotation (old-key authorization and new-key proof of possession), retire and revoke authorizations in a key-log event. The second is the keyring's fence statement, signed by every keyring-routed key (`crates/security/chio-keyring/src/router.rs:66-108`). Each may only describe the signing key's own custody: the key id in the statement must equal the signer's `KeyId`, checked at verify time with `ensure_own_custody_statement` (3.1). `ExemptJws` and `ExemptDsse` refuse it. It is the exception to "one schema id, one role"; an id is never in both `SCHEMA_ROLES` and `ANY_ROLE_SCHEMAS`. `registered_wrapper_schema_role` returns `None` for it; `RoleSigner::sign` and `ensure_schema_role` check the set first. The id is new: on main these leaf signatures are made under `chio.key-log.event.v1` (`crates/security/chio-keyring/src/event.rs:285-310, 325`, macro `key_authorization!` [V]). This card registers the first id (the second exists on main [X]); the keyring wave moves the leaf signatures to it.

The four ids `chio.key-log.audit-response.v1`, `chio.key-log.audit-ipc-response.v1`, `chio.key-log.witness-response.v1` and `chio.key-log.witness-ipc-response.v1` are unsigned envelope tags, not in the core registry: no row, and not on the freeze list.

Also unsigned tags with no row, by chio-lead ruling 2026-12-12: the six `chio.finding.effect.*` ids (`fee`, `seller-impair`, `challenge-bond`, `root-intent`, `retraction`, `anchor-evidence`), `chio.evidence_export_manifest.v1`, and every `chio.certify.*` id other than `chio.certify.check.v1` (`registry`, `discovery-network`, `discovery-metadata`, `search`, `transparency`, `consume`). Nothing signs a wrapper under these ids, so every `RoleSigner` refuses them. Model cards: on main they are a cosign bundle (`crates/trust/chio-weights/src/bundle.rs:57-71`). That "no row" ruling was reopened; see section 11, "Rows added after release".

Refused by ruling, with no row: `chio.portable-agent-passport.v1` (verified against pinned authority keys in `chio-kernel-core`, no signer outside tests on main) and `chio.enterprise.evidence-export-bundle.v1` (no production signer on main).

Deleted by ruling: the four federation export ids `chio.federation-activation-exchange.v1`, `chio.federation-qualification-matrix.v1`, `chio.federation-quorum-report.v1` and `chio.federation-reputation-clearing.v1` have no signer and no caller outside `crates/trust/chio-federation/src/tests.rs`. The cutover wave that owns `chio-federation` deletes the types, their registry entries and their spec and doc files. In this card they have no row.

**Workflow receipt.** The D2 deletion in `4a714068aa:crates/core/chio-core-types/tests/support/ids_deleted_pending_removal.rs` supersedes the vendor-only CR-2 design. Every role refuses `chio.workflow-receipt.v1`. Wave 3 (`chio-attest-loopback`) removes the fixture re-sign and `chio runtime loopback` path together. No release binary may contain that seed.

Not roles, by ruling:

- **PKI.** `chio-pki` signs X.509 `TBSCertificate` bytes through rcgen and aws-lc with its own key type. That is neither a wrapper nor an exempt format and never goes through `Signer`.
- **Seals.** Checkpoint heads and key-log heads (by the delegated checkpoint-seal key), release manifests (by the delegated release-seal key), and the cold root's own statements (seal-key delegations, operator-key enrolments and suite succession only, MASTER-PLAN 5.1 item 1; the cold root seals no roster-chain statement) are sealed with a `SealPublicKey` key. A seal key is never a `Signer`, so no role exists for it and none may be added.

**Historical registration step.** Follow [X5](freeze-README.md) for the exact ten B3 exceptions and their exit owners. Clear peer-auth through integrated W4i removal and complete C9 section 3.1 release metadata before W8. Treat SDK catalogs as descriptive only. Test signing and authorization separately for every role, both dedicated custody routes and all pending removals.

The five `chio.quorum.*` and `chio.federation.transport.*` ids, `chio.release-manifest.v1` and `chio.key-log.key-authorization.v1` are not registered on main; `chio.frost.*` is [R]. This card adds the seven ids to the registry with no generated-schema entry (`(id, None)` rows in a new `src/signed_artifact/schema_specs/pq_cutover.rs`, wired into `SCHEMA_GROUPS`), so the role rows pass `role_rows_name_registered_schema_ids_only`. Removing `chio.frost.*` is WS3's wave.

The registry partition tests in `tests/role_signer.rs` govern ids outside the 286 rows. At `4a714068aa` there are 39 unsigned-body ids (6 prior plus 33 reclassified), each refused by every signer. Deleted ids include the iroh peer directory, transport endorsement and peer-auth id. Drop the pending peer-auth registration with w4i. Neither `TransportAuth` nor `DirectoryIssuer` exists in the target. No body or signer may be restored from an earlier freeze list.

## 4. Plan corrections that apply

- Master plan 3.1: `AuthorityRole` and `RoleSigner` live in `chio-core-types`; execution nonces have their own role, `Dispatch`; roles are enforced where trust is decided, so verifiers take the expected role.
- Section 12, row `ws2-kernel-authorities.md`: `RootSeal` is not an `AuthorityRole` (the WS2 enum at its line 42 lists it; it is left out here). No `kind` member.
- Section 12, row `ws1-core-suite.md`: no `RootSealBody`, no `chio.root-seal.v1`, no `RootKeypair`, no `chio.kem-key-binding.v1`; seals are signed by OpenSSL.
- Section 3, "Exempt formats": a key enrolled for an exempt format is refused for every wrapper schema, and the reverse. `ExemptJws` and `ExemptDsse` implement that.
- Preserve 36 roles at `9897f9d648` and add the three B3 roles in the next layer for 39. At `c18fb537ed` freeze that checkpoint and apply B2 for 40 via role-table-ruled. A new role requires lead approval. Cold roots and PKI do not add wrapper roles. The only two own-custody exceptions are the ids in section 3.4. Repeated entries in a `KeySet` are refused.
- A0 ruling: seal verification in wasm has a budget of 3 ms; the differential lane measures it, this card does not gate on it.
- Section 3, "Key identity": two different keys for one id reject the whole set.
- Section 5.1, sealer rule: every seal is verified before release. `verify_seal` is the function a sealer and a verifier both call.
- Lead decision D3: seals use OpenSSL's hedged default; `signature::Signer` is not used on `slh-dsa` keys outside KAT and test code.

## 5. Dependencies and overlaps

- **Must merge first:** W1a.
- **Body freeze** completes the role table (one row per registered schema id) and decides where each envelope carries its `keys` side table. It then un-ignores `every_registered_schema_has_a_role`.
- **Wave 3** builds `KernelAuthorities` from `RoleSigner`.
- **WS6** release signing and **WS2**'s sealer use the seal types.
- No file is shared with another open card. `schema_specs/core_artifacts.rs` and `ecosystem_artifacts.rs` belong to W1a (label rename) and the freeze; this card adds a third group file and edits `schema_specs.rs` only.

## 6. Must not change

- Anything W1a delivered: `Keypair`, `PublicKey`, `Signature`, `Signer`, wrapper v2.
- Signed bodies. Preserve existing assignments outside the approved changes in section 3.4.
- No call site in the crate is moved to `RoleSigner` here.
- No seal signing code and no `fips205` dependency (it stays in `chio-pq-crosscheck`).

## 7. Tests

**Add**

`tests/key_set.rs`
- `keys_are_indexed_by_recomputed_id`
- `claimed_id_that_does_not_match_rejects_the_whole_set`
- `one_id_with_two_keys_rejects_the_whole_set` (built through a mislabelled entry)
- `repeated_entry_rejects_the_whole_set`
- `serde_round_trip_is_in_id_order`
- `deserialize_refuses_repeated_member_and_bad_id_text` (uses `chio_test_support::duplicate_keys`)
- `resolver_returns_none_for_an_unknown_id`

`tests/role_signer.rs`
- `role_signs_its_own_schema`
- `role_refuses_another_roles_schema_without_calling_the_inner_signer` (the inner signer counts calls)
- `role_refuses_a_schema_with_no_row`
- `receipt_role_refuses_execution_nonce_schemas` and `dispatch_role_signs_them`
- `exempt_roles_refuse_every_wrapper` and `wrapper_roles_refuse_exempt_formats`
- `exempt_jws_role_refuses_dsse_and_the_reverse`
- `release_builder_refuses_tool_manifests_and_manifest_refuses_release_manifests`
- `cluster_peer_signs_its_schema_and_not_the_deleted_peer_auth`
- `epoch_anchor_and_slot_anchor_refuse_each_others_schema`
- `anchors_refuse_checkpoint_statements`
- `key_log_operator_signs_exactly_its_three_schemas` (and refuses `chio.key-log.event.v1`, `chio.key-log.audit-readiness.v1`, `chio.key-log.witness-readiness.v1`)
- `key_log_auditor_signs_audit_readiness_only`
- `key_log_recovery_signs_the_key_log_event_and_operator_does_not`
- `recovery_domains_are_pairwise_disjoint`: run all twelve ordered cross-domain pairs across the four recovery roles. A signer refuses every other domain's exclusive ids before calling its inner signer. A resolver returns no key for another domain's id and verification rejects a valid signature from the wrong set. Include a successful sign, resolve and verify in each domain.
- `recovery_key_reuse_is_refused_on_creation_and_reload`: exercise all six unordered pairs and prove a failed reload preserves the old sets.
- `recovery_split_preserves_exact_id_coverage`: compare the old 20 ids with the disjoint union of assigned and explicitly removed ids. Require exact per-id role equality with the reviewed mapping and refusal for each removal. No unassigned row may pass the gate.
- `authority_recovery_is_exclusive`: every other role including `Capability` refuses CR-7. `AuthorityRecovery` refuses every lifecycle, capability and other exclusive wrapper id. Reject an attempted `Recover` under the ordinary lifecycle id even if signed by a current issuer.
- `federation_identity_signs_the_handshake_and_not_the_deleted_transport_endorsement`, `federation_identity_refuses_the_deleted_peer_auth_and_relay_ids`
- `every_wrapper_role_signs_the_key_authorization` (iterates every role except the two exempt ones)
- `exempt_roles_refuse_the_key_authorization`
- `every_wrapper_role_signs_the_keyring_artifact_signature`, `exempt_roles_refuse_the_keyring_artifact_signature`
- `any_role_set_has_exactly_two_schemas_and_no_table_row` (length pinned at 2, both ids named)
- `own_custody_key_authorization_refuses_another_keys_id`, `own_custody_artifact_signature_refuses_another_keys_id`, `own_custody_helper_refuses_a_schema_outside_the_set`
- `capability_refuses_the_governance_receipt_and_governance_authority_refuses_capability_schemas` (both directions; `GovernanceAuthority` also refuses `chio.capability-lease.v1`)
- `governance_authority_signs_exactly_its_schemas`
- `operator_config_signs_exactly_its_schemas` (ten baseline ids plus subsequent reviewed rows)
- `capability_and_receipt_roles_refuse_each_operator_config_schema` (all current ids for both roles)
- `operator_config_refuses_the_receipt_schema` (`chio.receipt.v1`)
- `federation_identity_signs_the_two_federation_policy_schemas`
- `subject_signs_passport_presentation_responses_and_verifier_policy`
- `portable_agent_passport_and_evidence_export_bundle_have_no_role`
- `receipt_role_signs_export_commitment_and_compliance_certificate`
- `subject_signs_certify_check_and_no_role_signs_the_deleted_workflow_receipt`
- `unsigned_tags_from_the_freeze_read_have_no_role` (the six finding-effect ids, the export manifest id, the six other certify ids)
- `key_log_time_anchor_signs_only_its_schema`, `federation_identity_refuses_the_deleted_peer_directory_bundles`
- `unsigned_envelope_tags_have_no_role` (the four response ids)
- `role_table_matches_the_card` (pins the count of rows per role, so a row cannot move between roles unnoticed)
- `role_signer_refuses_an_outcome_from_another_key`
- `no_schema_id_has_two_roles`
- `role_rows_name_registered_schema_ids_only`
- `every_registered_signed_id_has_exactly_one_home`, `role_rows_and_lists_partition_the_registry`, `signing_an_unsigned_body_id_is_refused`
- `authority_role_serde_names_are_snake_case_and_unknown_names_fail`

`tests/seal.rs` (bodies run through `chio_test_support::stack::on_big_stack`; the test makes its seals with `slh-dsa`'s hedged signing entry point, which is test code)
- `seal_over_a_wrapper_verifies`
- `seal_over_another_wrapper_fails`, `seal_under_another_key_fails`
- `seal_with_a_nonempty_context_fails`
- `mutated_seal_fails`, `truncated_and_extended_seals_are_refused_by_length`
- `seal_text_round_trips_and_strict_decoding_holds`
- `seal_key_id_differs_from_a_signing_key_id_over_the_same_bytes_prefix` (the two kind constants give different ids)
- `ml_dsa_signature_is_not_a_seal` (type-level: a compile-fail doctest on `verify_seal`)

**Delete.** None, so no `#2054` line is needed.

## 8. Acceptance evidence

Run by the build lane on `pq/w1b`.

```
cargo test --locked -p chio-core-types
cargo test --locked -p chio-core-types --features kat
cargo clippy --locked -p chio-core-types --all-targets --features kat -- -D warnings
cargo build --locked -p chio-core-types --no-default-features --lib
cargo build --locked -p chio-core-types --no-default-features --lib --target wasm32-unknown-unknown
cargo vet --locked
```

`tests/seal.rs` finishes in under two minutes (SLH-DSA-SHA2-256s signing takes about 0.4 s per seal with the A6 profile overrides [A0 row 3]).

Must print nothing:

```
git grep -nE 'RootSealBody|root-seal\.v1|RootKeypair|KeyKind|kem1\.|non_exhaustive' HEAD -- crates/core/chio-core-types/src/crypto
git grep -nE 'fips205|fips204' HEAD -- crates/core/chio-core-types/Cargo.toml
git grep -nE 'signature::Signer' HEAD -- crates/core/chio-core-types/src
git grep -nE 'impl (crate::crypto::)?Signer for Seal' HEAD -- crates/core/chio-core-types
git grep -niE 'rcgen|TBSCertificate|tbs_certificate|sign_certificate|certificate_sign|x509[-_]cert|x509[-_]parser' HEAD -- crates/core/chio-core-types/src crates/core/chio-core-types/Cargo.toml
```

Require the registry partition tests to run without an ignored role-assignment marker.

`authority_role_serde_names_are_snake_case_and_unknown_names_fail` enumerates the 36 checkpoint names and 39 names after B3 and 40 after B2 and rejects `recovery`, `transport_auth` and `directory_issuer`.

The cutover frontier workflow is green for `chio-core-types`.

## 9. Unverified

- Nothing was compiled.
- The `slh-dsa` 0.2.0 verify call for SHA2-256s with an empty context, its error type, and whether it builds `no_std` for wasm32 without `alloc`-only caveats. A0 measured verification on native and wasm32 but did not record the `no_std` flags.
- Section 3.4 checks the static map and its tests. Signer and verifier reachability requires owner review. Neither the recovery split nor CR-7 was implemented in the pinned baseline.
- The certificate grep in section 8 prints nothing on main today [V]. The plain word `x509` does appear in the crate as data (generated wire types, workload identity), so it is not in the pattern.
- Whether the master plan 5.3 change to the roster chain adds a wrapper-signed statement that needs a role. WS3 file as written needs none beyond the rows above.
- Whether a `KeySet` should refuse an exact duplicate entry or accept it. This card refuses, on the fail-closed rule.
- The seal text lengths were computed by hand: 64 bytes give 86 base64url characters, 29,792 bytes give 39,723.
- Whether verifying a seal on the default 2 MiB test stack overflows without `on_big_stack`. The tests use the helper either way.

## 10. Release notes (steward, 2026-12-11)

- Released early by chio-lead's instruction. Branch `pq/w1b` from `pq/w1a` as soon as W1a's public API in its section 3.1 compiles; do not wait for W1a to be finished.
- Sections 3.1 and 3.4 supersede the original 30-role release. The split is subject to the per-id checks in section 7.
- Whether the lockfile pins in `cards/README.md` are re-pinned on each cutover PR or once before the merge to main is decided by card w0 (cutover frontier). Until that card exists, re-pin on the lane as on main.

## 11. Rows added after release

The following changes are relative to the original 30-role release. Section 3.4 incorporates rows already present at `4a714068aa`. Apply future rows only when registered, without duplicating baseline rows.

### 2026-12-12, chio-lead rulings CR-4, CR-5 and the reopened model-card ruling

| Role | Added schema id | Status on main | Note |
|---|---|---|---|
| `OperatorConfig` | `chio.bedrock.iam-principals.v1` | New id, not on main | CR-5. The Bedrock adapter's IAM principals file moves off a Sigstore bundle and becomes a Chio-signed operator configuration artifact. |
| `OperatorConfig` | The model-card id (named later in this section: `chio.weights.model-card.v1`) | New id, not on main | Model cards become a Chio-signed artifact, no longer a cosign bundle. `pq-ws6-boundary` proposes the id. Until it is named and added here, there is no row and every `RoleSigner` refuses it. |
| `Subject` | `chio.web3-escrow-release-key-offer.v1` | New id, not on main | CR-4. Signed by the operator's own identity key and verified against the exact `KeyId` in the escrow terms. Registered by contracts card `c4-release-authorization-crate.md`. |
| `Subject` | `chio.web3-bond-release-key-offer.v1` | New id, not on main | CR-4. As above. |
| `Subject` | `chio.key-binding-certificate.v1` | Registered on main [R] | Named explicitly; before this it was covered only by the general "own identity key" sentence of the `Subject` row. Its signer was not read for this card [U]. |

Stays refused with no row: `chio.web3-settlement-dispatch.v1` and `chio.web3-settlement-execution-receipt.v1` (registered on main [R]; nothing signs them on main, by the ruling). `chio.web3-settlement-proof-bundle.v1` [R] is decided at the body freeze with the other proof ids and stays on the list in section 3.4 until then.

**Registration.** A role row may only name a registered id (`role_rows_name_registered_schema_ids_only`), so a row and its registration land together. Ruled 2026-12-12; this replaces the earlier text of this paragraph.
- **General rule.** An id that a Phase A card registers on main is inherited by the cutover branch when `project/pq-cutover` is synced from main. Its role row lands in the commit that follows that sync, with its tests. This card does not register such an id.
- `chio.bedrock.iam-principals.v1`: card a8s registers it on main, through `scripts/gen-signed-artifact-schemas.py`, because the registration test on main needs a generated schema file and a recorded body. `pq/w1b` does **not** register it and does not add it to `pq_cutover.rs`; section 3.4's "seven ids" stands. The `OperatorConfig` row for it is added in the commit that follows the sync after a8s merges, with `bedrock_iam_principals_is_refused_by_every_role_but_operator_config`.
- The two web3 offer ids: card c4 registers them and, as c4 now states, adds the two `Subject` rows with its registration and makes `subject_signs_the_web3_release_key_offers` pass (or adds that test if `pq/w1b` merged without the rows).
- `chio.weights.model-card.v1` and `chio.web3.deployment-promotion-approval.v1` (below): row and registration at the body freeze, not before.

**Tests.** In `tests/role_signer.rs`:
- `operator_config_signs_exactly_its_schemas` starts at ten rows at `4a714068aa`. Update it at each registration and removal.
- `capability_and_receipt_roles_refuse_each_operator_config_schema` loops over the same list.
- `subject_signs_the_key_binding_certificate`.
- `subject_signs_the_web3_release_key_offers` and `web3_settlement_dispatch_and_execution_receipt_have_no_role`: the first is added with the two rows, by whichever card adds them; the second is added by this card.
- `role_table_matches_the_card` pins the row counts of this section as well as section 3.4.

**Also noted.** The three DSSE users in `chio-runtime-core` and `chio-attest-buyer-core` are being read by `pq-ws6-boundary` before the body freeze; a finding that touches `ExemptDsse` comes back as a dated entry in this section.


### 2026-12-12, chio-lead ruling CR-9

| Role | Added schema id | Status on main | Note |
|---|---|---|---|
| `FederationIdentity` | `chio.federated-delegation-policy.v1` | Registered on main [R] | CR-9, option (b). On main its signer must equal the signer of the imported share's `chio.federation-policy.v1` (`crates/platform/chio-control-plane/src/trust_control/passport_handlers.rs:1591-1599` [V]) and be a capability authority key (`:1787-1796` [V]), which would need one key in two roles. By the final ruling both policies are signed by a federation identity key; the first test is unchanged, and the second test becomes "one of this organisation's own `FederationIdentity` keys, current or still trusted after rotation", the same meaning as main. A partner's pinned federation key is refused there. Nothing changes on main. |

**Tests.** In `tests/role_signer.rs`: `federation_identity_signs_the_federated_delegation_policy`; `capability_role_refuses_the_federated_delegation_policy`.

**Freeze requirement attached to the ruling.** A federated delegation anchor is a `CapabilitySnapshot` with `provenance: SyntheticAnchor` whose `issuer_key` is the delegation policy signer, so after the cutover it holds a `FederationIdentity` key. Every reader that resolves a snapshot's `issuer_key` through the `Capability` role must refuse or skip synthetic anchors, with a test per reader. The read on main found no reader that fails this (item "CR-9" in `cutover-wave-items.md` lists them), so the lead settled it: no renamed field. Whether synthetic anchor rows count in reputation scoring is a separate freeze question.

### 2026-12-12, later rulings: model-card id, CR-8, and the DSSE read

| Role | Added schema id | Status on main | Note |
|---|---|---|---|
| `OperatorConfig` | `chio.weights.model-card.v1` | New id, not on main | This names the model-card id of the first table in this section. Proposed by `pq-ws6-boundary`, accepted by the steward; the role was ruled earlier. The crate's existing tag is `chio.weights.lineage-anchor/v1`, so `chio.weights.` is its namespace. Row and registration land at the body freeze, not before. |
| `GovernanceAuthority` | `chio.web3.deployment-promotion-approval.v1` | New id, not on main | CR-8. The role's definition is fixed in MASTER-PLAN 3.1 as "an authority approves a consequential action". Row and registration land at the body freeze. Extend `governance_authority_signs_exactly_its_schemas` when the row lands. Added with the row: `capability_and_operator_config_roles_refuse_the_deployment_promotion_approval`. The id replaces the ECDSA security-owner unlock in `contracts/scripts/promote-deployment.mjs:343-362` (boundary author's read); body fields and the verify command are in `cutover-wave-items.md`, "Wave 6". |

**DSSE read (`pq-ws6-boundary`).** No change to `ExemptDsse`. The three DSSE users in `chio-runtime-core` and `chio-attest-buyer-core` all verify one envelope, the bilateral in-toto statement from `chio-federation/src/bilateral_dsse`; none touches Sigstore. Under one key per role the bilateral signer needs a dedicated `ExemptDsse` key; the consequences are body-freeze items in `cutover-wave-items.md`.

### 2026-12-12, chio-lead ruling: the treaty epoch record

| Role | Added schema id | Status on main | Note |
|---|---|---|---|
| `OperatorConfig` | `chio.treaty-epoch.v1` | Registered on main [R] (`src/signed_artifact/schema_specs/ecosystem_artifacts.rs:643` [V]) | Missed by the freeze-list read; found in the DSSE read. The record names the kernels and keys of a treaty and is what authenticates a treaty scope (`crates/kernel/chio-runtime-core/src/store/sqlite/treaty_epochs/authorization.rs:21-51` [V]). Its signer must equal the authority key pinned for that verifier and treaty (`crates/kernel/chio-runtime-core/src/treaty_epoch/update.rs:44-72` [V]); that pin stays. It is under `OperatorConfig` because it lists the keys whose bilateral signatures a kernel accepts, so no kernel key may sign it. |

**Registration.** The id is registered on main, so this is a role row only. This card adds it in `src/signed_artifact/roles.rs` with the tests below; nothing is added to `pq_cutover.rs`.

**Tests.** In `tests/role_signer.rs`: `operator_config_signs_the_treaty_epoch`; `receipt_and_capability_roles_refuse_the_treaty_epoch`. `operator_config_signs_exactly_its_schemas` and `role_table_matches_the_card` gain the id.

## Found by the worker after release (2026-12-12)

Recorded by the plan steward. No row was added for either; both are change requests with chio-lead.

- **CR-6, finding-pool mutation receipt.** It has no schema id of its own. `crates/kernel/chio-kernel/src/kernel/responses/receipt_persistence.rs:49-60` signs it as `chio.receipt.v1` with the separate `finding_pool_receipt_authority` key. `chio.finding.pool-mutation.v1` is an unsigned body tag. `RoleSigner` for `FindingPool` refuses it until ruled.
- **CR-7, authority recovery.** `chio.authority-lifecycle.v1` is signed by the current capability issuer for most transitions and by the pinned recovery root for `Recover` (`crates/kernel/chio-kernel/src/authority/replication.rs:192-231, 262-272`): one id, two roles. No existing role may sign the recovery transition under the lifecycle id.
- Unsigned on main, no row: passport revocation leaves (`chio.trust.passport-revocation-leaves.v1`, a page tag). They stay unsigned; the signed root under `Revocation` covers them.
- Corrected 2026-12-12 (core author's read on `origin/main` `2949907fc5`; this line first said `chio.key-log.artifact-time-anchor.v1` was "registered, nothing signs it"): the time anchor is signed on main by `SignedArtifactTimeAnchor::sign` (`crates/security/chio-keyring/src/time.rs:53-61`) under a dedicated key that the key-log policy pins. The `KeyLogTimeAnchor` row in section 3.4 stands. Both reads are recorded in `cutover-wave-items.md`, section "Body freeze: two questions from the w1b worker".
- The original economy prefix count of 138 is not a grant. Use only the explicit rows in section 3.4.
- **Ruled 2026-12-12 (chio-lead).** CR-6: the mutation receipt gets its own schema id under `FindingPool`; the key separation stays. CR-7 as updated by the lead: `Recover` gets `chio.authority-recovery.v1` under `AuthorityRecovery`, signed by the pinned offline recovery root. Register it together with the new role and the section 7 refusal matrix. Keep signing disabled until the body and trust checks are frozen.
- **Card correction (2026-12-12, steward ruling).** `ensure_own_custody_statement` has no role parameter, so it does not return `RoleRefusedSchema`. It returns a dedicated variant (for example `Error::NotOwnCustodySchema { schema_id }`) for every schema id outside `ANY_ROLE_SCHEMAS`, whether or not the id has a row or is registered.

## Tests added for the security-properties page (steward, 2026-12-12)

Row numbers are those of `security-properties-tests.md` in this folder.

- `revocation_role_signs_the_passport_revocation_root_and_capability_role_refuses_it` (`tests/role_signer.rs`): a `Revocation` `RoleSigner` signs `chio.trust.passport-revocation-root.v1`; a `Capability` `RoleSigner` refuses it without calling the inner signer. The dedicated-key half is a wave test in `cutover-wave-items.md` (property row 10).
