# W1b: `KeySet`, `AuthorityRole`, `RoleSigner` and the seal types in `chio-core-types`

Master plan section 6, wave 1, second of two cards. Size M. Owner WS1, one worker. WS2 reviews the role table.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5` on 2026-12-11; **[A0]** `a0-results.md`; **[U]** not verified (section 9).

## 1. Goal

On this branch `chio-core-types` has the pieces every later wave builds on: a key set that re-hashes untrusted keys to their ids, a key resolver trait, the closed `AuthorityRole` enum, a `RoleSigner` that refuses a schema outside its role, and verify-only SLH-DSA-SHA2-256s seal types. Nothing in the crate uses them yet except their own tests. This card adds; it removes nothing.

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
    KeyLogOperator, KeyLogAuditor, KeyLogWitness, KeyLogTimeAnchor, Recovery, Manifest,
    GuardModule, CaptureFrame, Swarm, StopRoot, ClusterPeer, Subject,
    QuorumMember, EpochAnchor, SlotAnchor, TransportAuth, FederationIdentity, DirectoryIssuer,
    ReleaseBuilder, GovernanceAuthority, OperatorConfig,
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
- **`ensure_own_custody_statement`** (chio-lead rule). Each any-role id may only describe the custody of the key that signs it. A verifier of such a statement calls this helper with the key id named in the statement and the signer's `PublicKey`; it returns `Error::RoleRefusedSchema` if `schema_id` is not in `ANY_ROLE_SCHEMAS`, and `Error::SignerKeyMismatch` if `statement_key != signer.id()`. Verification of an any-role statement without this check is a defect. The call sites arrive with the keyring wave.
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

The enum is closed and has no non-exhaustive attribute. `RootSeal` is not a role. Source tags: **[WS2 n]** row n of the artifact table in `ws2-kernel-authorities.md`; **[R]** the schema id is a constant in `src/signed_artifact.rs` on main [V]; **[X]** the schema id exists on main in another crate [V by grep], and whether it is in the core registry was not checked; **[U]** not verified, the named owner supplies the ids.

| Role | May sign | Source |
|---|---|---|
| `Receipt` | `chio.receipt.v1`; child request receipt; receipt lineage statement; session anchor; signed admission terminal projection; channel terminal outcome commitment; session compliance certificate; factor assignment acknowledgement and not-applied; `chio.evidence_export_commitment.v1` [R]; `chio.compliance.certificate.v1` [R] (`crates/protocol/chio-acp-proxy/src/compliance.rs:339, 512` [V]; the verifier requires the signer to be the kernel key that signed the session receipts, `:599-610`) | WS2 1-4, 6, 9, 10, 33; chio-lead ruling 2026-12-12 |
| `Dispatch` | `chio.execution_nonce.v1`, `chio.operation_execution_nonce.v1`, `chio.caller-dispatch-authorization.v1` [X] | WS2 5, 7; master plan 3.1 |
| `Capability` | capability token (`CHIO_CAPABILITY_SCHEMA`); aggregate budget root and cumulative approval root bindings; threshold approval proposal; authority lifecycle transition and snapshot envelope; budget snapshot anchor commitment; `chio.cluster-budget-anchor-signature.v1` [R]; the federation capability lease `chio.capability-lease.v1` (`crates/trust/chio-governance/src/lease.rs:7` [V]) | WS2 11, 13, 15, 31 |
| `GovernanceAuthority` | `chio.governance-receipt.v1` (`crates/trust/chio-governance/src/authorization.rs:7` [V]) and nothing else. It is its own role because under `Capability` the holder of a lease key could approve its own destructive step | chio-lead ruling CR-1, 2026-12-12 |
| `OperatorConfig` | the operator configuration ids (six on this line; nine in the final table, see section 11) [R]: `chio.runtime.verifier-trust-bundle.v1`, `chio.runtime.pheromone-policy.v1`, `chio.runtime.peer-weights.v1`, `chio.pheromone.query-report.v1` (signed at `crates/products/chio-cli/src/cli/chio/dispatch/runtime/signing.rs:7-80` [V]), `chio.mcp.cage-launch-policy.v1` (`crates/products/chio-cli/src/cli/mcp/cage_policy.rs:499-511` [V]) and `chio.root-policy.v1` (`src/root_authority/root_policy.rs:24, 480-490` [V]). It is its own role because a kernel's hot key must not sign the configuration that checks that key. The role keeps every other role's key out; it does not tell the three operator keys apart. Each verifier keeps its own pin for that: `trusted_verifier_keys`, the cage policy trust root, and the pinned root policy key | chio-lead ruling CR-3, 2026-12-12 |
| `Checkpoint` | `chio.checkpoint_statement.v1` | WS2 16 |
| `ActiveResponse` | active-response admission and artifact | WS2 19 |
| `FindingPool` | finding-pool mutation receipt; pool allocation | WS2 20 |
| `Swarm` | `chio.swarm.task-graph.v1`, `.continuation-token.v1`, `.delegation-witness-chain.v1`, `.join-receipt.v1`, `.route-plan-receipt.v1`, `.terminal-graph-receipt.v1`, `.budget-pool.v1`, `.revocation-epoch.v1`, `.authority-verifier-report.v1` [R] | WS2 21 |
| `Revocation` | `chio.trust.passport-revocation-root.v1`; `chio.trust.revocation-snapshot.v1` [R]; passport revocation leaves; `chio.federation.revocation-checkpoint.v1` [kernel author's read] | WS2 27, 34 |
| `KeyLogOperator` | exactly `chio.key-log.checkpoint.v1`, `chio.key-log.activation-commit.v1`, `chio.key-log.enterprise-receipt.v1` [X] | kernel author's code read, 2026-12-12 |
| `KeyLogAuditor` | `chio.key-log.audit-readiness.v1` [X]. **Deliberate change** (chio-lead): the role exists even if main uses one key today, because an operator that audits itself defeats the audit | chio-lead ruling; kernel author's code read |
| `KeyLogWitness` | `chio.key-log.witness-statement.v1`, `chio.key-log.witness-readiness.v1` [X] | WS2 24; kernel author's code read |
| `KeyLogTimeAnchor` | `chio.key-log.artifact-time-anchor.v1` [X] | chio-lead ruling 2026-12-12 |
| `Recovery` | `chio.key-log.event.v1` (this role only; the leaf-key signatures move to the any-role id below); authority snapshot recovery signature; enterprise migration transition; the 19 `signed_authority!` recovery artifacts in `src/recovery/` [V they exist; U that they share this role] | WS2 15, 22, 32; steward 2026-12-12 |
| `Manifest` | `chio.manifest.v1` [R] | WS2 28 |
| `GuardModule` | `chio.wasm-module.v1` [X] | WS2 29 |
| `CaptureFrame` | `chio.tee-capture-frame.v1` | WS2 30 |
| `StopRoot` | stop operator config | WS2 18 |
| `ClusterPeer` | `chio.cluster.peer-signature.v1` [R]; signer readiness probe | WS2 34 |
| `Subject` | delegation link; `chio.dpop_proof.v1` [R]; governed approval token; `chio.caller-delivery-report.v1` [X]; config approval; the holder-signed passport presentation responses `chio.agent-passport-presentation-response.v1` and `chio.financial-agent-passport-presentation-response.v1` [R] (`crates/trust/chio-credentials/src/presentation.rs:21-22` [V]); `chio.passport-verifier-policy.v1` [R] (`crates/trust/chio-credentials/src/registry.rs:1-38` [V]; card a8q pins its signer in the registry path); `chio.certify.check.v1` [R] (`crates/platform/chio-control-plane/src/certify/artifact.rs:282-296` [V]); the vendor co-signatures on `chio.workflow-receipt.v1` [R], which carries no kernel signature after the cutover; every artifact a party signs with its own identity key, which covers the economy families `chio.finding.*` (other than the six `chio.finding.effect.*` tags below), `chio.commerce.*`, `chio.clearing.*`, `chio.channel.*`, `chio.fiscal.*`, `chio.fincred.*`, `chio.outcome.*`, `chio.risk.*`, `chio.factor.*`, `chio.credit.*`, `chio.transaction.*` (138 registered ids, counted by the w1b worker on main) **[assumed]** | WS2 8, 12, 14, 17, 18; chio-lead rulings 2026-12-12 (passport ids; certify check; CR-2 workflow receipt); the economy rows are [assumed]: not read from code, re-derived at the freeze |
| `QuorumMember` | `chio.quorum.authorization.v1` (one member's signature inside a quorum certificate), `chio.quorum.roster-acceptance.v1` (the member's consent to a roster). No existing role covers it: member keys are roster keys, distinct from every kernel key | `ws3-federation-threshold.md` lines 100-109, 160, 399 |
| `EpochAnchor` | `chio.quorum.epoch-checkpoint.v1`. Separate from `SlotAnchor`, as main pins them today (`FrostArtifactTrustStore` roles): one role would let a slot-anchor key present an old roster as current | `ws3-federation-threshold.md` lines 29, 181, 399; chio-lead ruling |
| `SlotAnchor` | `chio.quorum.authorization-slot-checkpoint.v1` | same |
| `TransportAuth` | `chio.federation.transport.peer-auth.v1` (`PeerAuthV1`). Not `ClusterPeer`: WS3 gives each directory entry a dedicated `transport_auth_key` so that no other key is online per connection (line 277); `ClusterPeer` signs control-plane requests between cluster nodes. Other wrapper-signed transport proofs join this role when their owner names them; WS4's file names none | `ws3-federation-threshold.md` lines 268, 277, 399 |
| `FederationIdentity` | the organisation's federation identity key: `chio.federation-kernel-handshake.v1`, `chio.iroh.transport-endorsement.v1` [kernel author's read]. `chio.bilateral.dsse-cosigning.v1` is a message tag, not a signed id; the signatures inside it are DSSE PAE and belong to `ExemptDsse`. Also `chio.federation-open-admission-policy.v1` [R] (verified at `crates/platform/chio-control-plane/src/federation_policy.rs:180-194` [V]) and `chio.federation-policy.v1` [R] (signed at `crates/platform/chio-control-plane/src/evidence_export.rs:413-468`, verified at `crates/tooling/chio-bundle-verify/src/federation.rs:11-30` [V]). On main neither verifier pins the signer; card a8q adds the pin | chio-lead rulings 2026-12-12 |
| `DirectoryIssuer` | `chio.federation.transport.iroh.peer-directory-bundle.v1` [X] | chio-lead ruling 2026-12-12 |
| `ReleaseBuilder` | `chio.release-manifest.v1`, wrapper v2. Not `Manifest`: that key signs a tool manifest (`chio.manifest.v1`); the builder key is a KMS key that only the tagged release workflow can use, and it is never a co-signer key (WS6 confirmed) | `ws6-third-party-boundary.md` line 140 |
| `ExemptJws` | exempt format `JwsSigningInput` only | master plan section 3; steward ruling |
| `ExemptDsse` | exempt format `DssePae` only | master plan section 3; steward ruling |

**Key authorization: a rule, not a role.** `src/signed_artifact/roles.rs` also holds `pub(crate) const ANY_ROLE_SCHEMAS: &[&str] = &["chio.key-log.key-authorization.v1", "chio.keyring.artifact-signature.v1"];`, exactly these two. Every wrapper role may sign them, for its own key only. The first carries the bootstrap, rotation (old-key authorization and new-key proof of possession), retire and revoke authorizations in a key-log event. The second is the keyring's fence statement, signed by every keyring-routed key (`crates/security/chio-keyring/src/router.rs:66-108`). Each may only describe the signing key's own custody: the key id in the statement must equal the signer's `KeyId`, checked at verify time with `ensure_own_custody_statement` (3.1). `ExemptJws` and `ExemptDsse` refuse it. It is the exception to "one schema id, one role"; an id is never in both `SCHEMA_ROLES` and `ANY_ROLE_SCHEMAS`. `registered_wrapper_schema_role` returns `None` for it; `RoleSigner::sign` and `ensure_schema_role` check the set first. The id is new: on main these leaf signatures are made under `chio.key-log.event.v1` (`crates/security/chio-keyring/src/event.rs:285-310, 325`, macro `key_authorization!` [V]). This card registers the first id (the second exists on main [X]); the keyring wave moves the leaf signatures to it.

The four ids `chio.key-log.audit-response.v1`, `chio.key-log.audit-ipc-response.v1`, `chio.key-log.witness-response.v1` and `chio.key-log.witness-ipc-response.v1` are unsigned envelope tags, not in the core registry: no row, and not on the freeze list.

Also unsigned tags with no row, by chio-lead ruling 2026-12-12: the six `chio.finding.effect.*` ids (`fee`, `seller-impair`, `challenge-bond`, `root-intent`, `retraction`, `anchor-evidence`), `chio.evidence_export_manifest.v1`, and every `chio.certify.*` id other than `chio.certify.check.v1` (`registry`, `discovery-network`, `discovery-metadata`, `search`, `transparency`, `consume`). Nothing signs a wrapper under these ids, so every `RoleSigner` refuses them. Model cards: on main they are a cosign bundle (`crates/trust/chio-weights/src/bundle.rs:57-71`). That "no row" ruling was reopened; see section 11, "Rows added after release".

Refused by ruling, with no row: `chio.portable-agent-passport.v1` (verified against pinned authority keys in `chio-kernel-core`, no signer outside tests on main) and `chio.enterprise.evidence-export-bundle.v1` (no production signer on main).

Deleted by ruling: the four federation export ids `chio.federation-activation-exchange.v1`, `chio.federation-qualification-matrix.v1`, `chio.federation-quorum-report.v1` and `chio.federation-reputation-clearing.v1` have no signer and no caller outside `crates/trust/chio-federation/src/tests.rs`. The cutover wave that owns `chio-federation` deletes the types, their registry entries and their spec and doc files. In this card they have no row.

**Workflow receipt (CR-2).** On main `chio.workflow-receipt.v1` is signed by the kernel and co-signed by vendors, which would give one id two roles. By ruling the kernel signature is removed: only vendor co-signatures remain, under `Subject`. Removing the kernel signature and the `workflow.kernel_signature` verifier report is a separate kernel card, not this one. The ruling as given to the freeze owners (CR-2 option C, body-freeze and cutover work): "chio.workflow-receipt.v1: the receipt carries no kernel signature. Delete `signature` and `kernel_key` from `WorkflowReceipt` and `WorkflowReceiptBody` (crates/platform/chio-workflow/src/receipt.rs), delete `WorkflowReceipt::sign` and `verify_integrity_embedded_key`, and delete `WorkflowAuthority::signing_key` and the signing step at authority.rs:477-481. The receipt is authenticated only by `vendor_signatures`, each made under the `Subject` role over the canonical body and checked against a key pinned by the verifier; a receipt with no required vendor signature is unauthenticated and the verifier says so. In chio-attest-buyer-core, delete the embedded-key check and the `workflow.kernel_signature` check entry (report.rs:143-156); `workflow.vendor_cosignatures` stays and must have at least one required signer. In chio-selective-disclosure, remove `kernel_key` from the message list (lib.rs:254-256, 355-357, 581, 598). The body freeze delivers the new workflow-receipt schema file without `kernel_key`; the registry row maps the id to `Subject`. Wave 8 regenerates the four captured examples, the loopback and 3vendor fixtures and the BBS fixtures. Spec: WORKFLOW.md sections at lines 153 and 224." The paths and lines in that paragraph are the WS2 author's read, not re-checked for this card.

Not roles, by ruling:

- **PKI.** `chio-pki` signs X.509 `TBSCertificate` bytes through rcgen and aws-lc with its own key type. That is neither a wrapper nor an exempt format and never goes through `Signer`.
- **Seals.** Checkpoint heads and key-log heads (by the delegated checkpoint-seal key), release manifests (by the delegated release-seal key), and the cold root's own statements (seal-key delegations, operator-key enrolments and suite succession only, MASTER-PLAN 5.1 item 1; the cold root seals no roster-chain statement) are sealed with a `SealPublicKey` key. A seal key is never a `Signer`, so no role exists for it and none may be added.

The five `chio.quorum.*` and `chio.federation.transport.*` ids, `chio.release-manifest.v1` and `chio.key-log.key-authorization.v1` are not registered on main; `chio.frost.*` is [R]. This card adds the seven ids to the registry with no generated-schema entry (`(id, None)` rows in a new `src/signed_artifact/schema_specs/pq_cutover.rs`, wired into `SCHEMA_GROUPS`), so the role rows pass `role_rows_name_registered_schema_ids_only`. Removing `chio.frost.*` is WS3's wave.

Registered ids with no row yet (the freeze assigns them; until then every `RoleSigner` refuses them): `chio.anchor_batch.v1`, `chio.anchor-inclusion-proof.v1`, `chio.anchor-proof-bundle.v1`, the five `chio.frost.*` ids (deleted by WS3, never assigned), `chio.passkey-capability.v1`, `chio.attestation-verification.v1`, `chio.sd.presentation.v1`, and the families `chio.trust.*` (other than the two above), `chio.disclosure.*`, `chio.transparency.*`, `chio.policy.*`, `chio.runtime.*` (other than the three `OperatorConfig` ids), `chio.enterprise.*`, `chio.agent-web.*`, `chio.proof-room.*`, `chio.proof.*`, `chio.workflow.*` (the two preflight ids; `chio.workflow-receipt.v1` has a row), `chio.guard.decision.v1`, `chio.capability.proof.v1`, `chio.request.digest.v1`, `chio.response.digest.v1`, `chio.crypto.verification-context.v1`, `chio.lineage.signed-subgraph.v1`, `chio.bbs-projection.manifest.v1`, `chio.attest.selective-disclosure-proof.v1`, the web3 settlement ids and the pheromone ids other than `chio.pheromone.query-report.v1`. **Owner:** WS2 with WS1, the body-freeze owners, read the callers of every id on this list, and assign or delete each before the body freeze. Until then they stay refused.

## 4. Plan corrections that apply

- Master plan 3.1: `AuthorityRole` and `RoleSigner` live in `chio-core-types`; execution nonces have their own role, `Dispatch`; roles are enforced where trust is decided, so verifiers take the expected role.
- Section 12, row `ws2-kernel-authorities.md`: `RootSeal` is not an `AuthorityRole` (the WS2 enum at its line 42 lists it; it is left out here). No `kind` member.
- Section 12, row `ws1-core-suite.md`: no `RootSealBody`, no `chio.root-seal.v1`, no `RootKeypair`, no `chio.kem-key-binding.v1`; seals are signed by OpenSSL.
- Section 3, "Exempt formats": a key enrolled for an exempt format is refused for every wrapper schema, and the reverse. `ExemptJws` and `ExemptDsse` implement that.
- Steward and chio-lead rulings, 2026-12-11 and 2026-12-12: the enum is closed and frozen at 30 roles (section 3.4; 28 on 2026-12-12, then `GovernanceAuthority` by change request CR-1 and `OperatorConfig` by CR-3 the same day); a further role finding is a change request to chio-lead, not an edit; two exempt roles, not one per user; `QuorumMember`, `EpochAnchor`, `SlotAnchor`, `TransportAuth`, `FederationIdentity`, `DirectoryIssuer`, `ReleaseBuilder`, `KeyLogAuditor`, `KeyLogTimeAnchor`, `GovernanceAuthority` and `OperatorConfig` are added to the WS2 list; no `RootSeal`; no PKI role, because certificate signing never goes through `Signer`; cold-root statements are seals, not roles; two any-role schema ids exist, not roles; an exact duplicate entry in a `KeySet` is refused.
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
- Signed bodies and the existing registry rows.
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
- `transport_auth_and_cluster_peer_refuse_each_others_schema`
- `epoch_anchor_and_slot_anchor_refuse_each_others_schema`
- `anchors_refuse_checkpoint_statements`
- `key_log_operator_signs_exactly_its_three_schemas` (and refuses `chio.key-log.event.v1`, `chio.key-log.audit-readiness.v1`, `chio.key-log.witness-readiness.v1`)
- `key_log_auditor_signs_audit_readiness_only`
- `recovery_signs_the_key_log_event_and_operator_does_not`
- `federation_identity_signs_handshake_and_transport_endorsement`, `federation_identity_and_transport_auth_refuse_each_others_schema`
- `every_wrapper_role_signs_the_key_authorization` (iterates every role except the two exempt ones)
- `exempt_roles_refuse_the_key_authorization`
- `every_wrapper_role_signs_the_keyring_artifact_signature`, `exempt_roles_refuse_the_keyring_artifact_signature`
- `any_role_set_has_exactly_two_schemas_and_no_table_row` (length pinned at 2, both ids named)
- `own_custody_key_authorization_refuses_another_keys_id`, `own_custody_artifact_signature_refuses_another_keys_id`, `own_custody_helper_refuses_a_schema_outside_the_set`
- `capability_refuses_the_governance_receipt_and_governance_authority_refuses_capability_schemas` (both directions; `GovernanceAuthority` also refuses `chio.capability-lease.v1`)
- `governance_authority_signs_only_the_governance_receipt`
- `operator_config_signs_exactly_its_schemas` (the six ids of section 3.4 plus the `OperatorConfig` ids of section 11; renamed after release from `operator_config_signs_exactly_its_six_schemas`)
- `capability_and_receipt_roles_refuse_each_operator_config_schema` (loops over all six ids for both roles)
- `operator_config_refuses_the_receipt_schema` (`chio.receipt.v1`)
- `federation_identity_signs_the_two_federation_policy_schemas`
- `subject_signs_passport_presentation_responses_and_verifier_policy`
- `portable_agent_passport_and_evidence_export_bundle_have_no_role`
- `receipt_role_signs_export_commitment_and_compliance_certificate`
- `subject_signs_certify_check_and_workflow_receipt_and_receipt_role_refuses_the_workflow_receipt`
- `unsigned_tags_from_the_freeze_read_have_no_role` (the six finding-effect ids, the export manifest id, the six other certify ids)
- `key_log_time_anchor_signs_only_its_schema`, `directory_issuer_signs_only_its_schema`, `directory_issuer_and_federation_identity_refuse_each_others_schema`
- `unsigned_envelope_tags_have_no_role` (the four response ids)
- `role_table_matches_the_card` (pins the count of rows per role, so a row cannot move between roles unnoticed)
- `role_signer_refuses_an_outcome_from_another_key`
- `no_schema_id_has_two_roles`
- `role_rows_name_registered_schema_ids_only`
- `every_registered_schema_has_a_role`, with `#[ignore = "pq-cutover-freeze: role assignment for every schema id"]`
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

Must print exactly one new marker line: `git grep -n 'pq-cutover-freeze: role assignment' HEAD -- crates/core/chio-core-types`.

`AuthorityRole` has 30 variants: `authority_role_serde_names_are_snake_case_and_unknown_names_fail` lists all 30 names and fails on a count mismatch.

The cutover frontier workflow is green for `chio-core-types`.

## 9. Unverified

- Nothing was compiled.
- The `slh-dsa` 0.2.0 verify call for SHA2-256s with an empty context, its error type, and whether it builds `no_std` for wasm32 without `alloc`-only caveats. A0 measured verification on native and wasm32 but did not record the `no_std` flags.
- The role table in 3.4. The WS2 rows were copied from its table, not re-derived from code. Ids tagged [X] were found by grep in their own crates; whether each is in the core registry was not checked. The assignment of the economy families to `Subject` is an assumption that WS4 or the economy owner must confirm row by row. The ids with no row are refused by every `RoleSigner` until the freeze. The rows and unsigned-tag statements added by the 2026-12-12 rulings for the governance receipt, the workflow receipt, the export commitment and manifest and the finding-effect ids rest on the WS2 author's code read; this card's author read only the compliance certificate and certify check signers.
- The certificate grep in section 8 prints nothing on main today [V]. The plain word `x509` does appear in the crate as data (generated wire types, workload identity), so it is not in the pattern.
- Whether the master plan 5.3 change to the roster chain adds a wrapper-signed statement that needs a role. WS3 file as written needs none beyond the rows above.
- Whether a `KeySet` should refuse an exact duplicate entry or accept it. This card refuses, on the fail-closed rule.
- The seal text lengths were computed by hand: 64 bytes give 86 base64url characters, 29,792 bytes give 39,723.
- Whether verifying a seal on the default 2 MiB test stack overflows without `on_big_stack`. The tests use the helper either way.

## 10. Release notes (steward, 2026-12-11)

- Released early by chio-lead's instruction. Branch `pq/w1b` from `pq/w1a` as soon as W1a's public API in its section 3.1 compiles; do not wait for W1a to be finished.
- The role enum is closed and frozen at 30 (chio-lead, 2026-12-12: 28, then `GovernanceAuthority` by CR-1 and `OperatorConfig` by CR-3). Sections 3.1, 3.4 and 7 carry the final list; `role.rs` and `roles.rs` may be written.
- Whether the lockfile pins in `cards/README.md` are re-pinned on each cutover PR or once before the merge to main is decided by card w0 (cutover frontier). Until that card exists, re-pin on the lane as on main.

## 11. Rows added after release

The card was released at 30 roles on 2026-12-12. The rows below were ruled after that. The enum is unchanged at 30. Where this section and section 3.4 differ, this section wins.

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
- `operator_config_signs_exactly_its_schemas` covers the six ids of section 3.4 when `pq/w1b` is written, seven after the Bedrock row lands at the sync, and eight after the model-card row lands at the freeze.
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
| `OperatorConfig` | `chio.weights.model-card.v1` | New id, not on main | This names the model-card id of the first table in this section. Proposed by `pq-ws6-boundary`, accepted by the steward; the role was ruled earlier. The crate's existing tag is `chio.weights.lineage-anchor/v1`, so `chio.weights.` is its namespace. Row and registration land at the body freeze, not before. `OperatorConfig` then holds nine ids (with `chio.treaty-epoch.v1`, ruled 2026-12-12). |
| `GovernanceAuthority` | `chio.web3.deployment-promotion-approval.v1` | New id, not on main | CR-8. The role's definition is fixed in MASTER-PLAN 3.1 as "an authority approves a consequential action". Row and registration land at the body freeze. The role then holds two ids, so `governance_authority_signs_only_the_governance_receipt` is renamed `governance_authority_signs_exactly_its_schemas` when the row lands. Added with the row: `capability_and_operator_config_roles_refuse_the_deployment_promotion_approval`. The id replaces the ECDSA security-owner unlock in `contracts/scripts/promote-deployment.mjs:343-362` (boundary author's read); body fields and the verify command are in `cutover-wave-items.md`, "Wave 6". |

**DSSE read (`pq-ws6-boundary`).** No change to `ExemptDsse`. The three DSSE users in `chio-runtime-core` and `chio-attest-buyer-core` all verify one envelope, the bilateral in-toto statement from `chio-federation/src/bilateral_dsse`; none touches Sigstore. Under one key per role the bilateral signer needs a dedicated `ExemptDsse` key; the consequences are body-freeze items in `cutover-wave-items.md`.

### 2026-12-12, chio-lead ruling: the treaty epoch record

| Role | Added schema id | Status on main | Note |
|---|---|---|---|
| `OperatorConfig` | `chio.treaty-epoch.v1` | Registered on main [R] (`src/signed_artifact/schema_specs/ecosystem_artifacts.rs:643` [V]) | Missed by the freeze-list read; found in the DSSE read. The record names the kernels and keys of a treaty and is what authenticates a treaty scope (`crates/kernel/chio-runtime-core/src/store/sqlite/treaty_epochs/authorization.rs:21-51` [V]). Its signer must equal the authority key pinned for that verifier and treaty (`crates/kernel/chio-runtime-core/src/treaty_epoch/update.rs:44-72` [V]); that pin stays. It is under `OperatorConfig` because it lists the keys whose bilateral signatures a kernel accepts, so no kernel key may sign it. With the Bedrock and model-card ids the role holds nine ids once all rows have landed. |

**Registration.** The id is registered on main, so this is a role row only. This card adds it in `src/signed_artifact/roles.rs` with the tests below; nothing is added to `pq_cutover.rs`.

**Tests.** In `tests/role_signer.rs`: `operator_config_signs_the_treaty_epoch`; `receipt_and_capability_roles_refuse_the_treaty_epoch`. `operator_config_signs_exactly_its_schemas` and `role_table_matches_the_card` gain the id.

## Found by the worker after release (2026-12-12)

Recorded by the plan steward. No row was added for either; both are change requests with chio-lead.

- **CR-6, finding-pool mutation receipt.** It has no schema id of its own. `crates/kernel/chio-kernel/src/kernel/responses/receipt_persistence.rs:49-60` signs it as `chio.receipt.v1` with the separate `finding_pool_receipt_authority` key. `chio.finding.pool-mutation.v1` is an unsigned body tag. `RoleSigner` for `FindingPool` refuses it until ruled.
- **CR-7, authority recovery.** `chio.authority-lifecycle.v1` is signed by the current capability issuer for most transitions and by the pinned recovery root for `Recover` (`crates/kernel/chio-kernel/src/authority/replication.rs:192-231, 262-272`): one id, two roles. `RoleSigner` for `Recovery` refuses the `Recover` transition until ruled.
- Unsigned on main, no row: passport revocation leaves (`chio.trust.passport-revocation-leaves.v1`, a page tag). They stay unsigned; the signed root under `Revocation` covers them.
- Corrected 2026-12-12 (core author's read on `origin/main` `2949907fc5`; this line first said `chio.key-log.artifact-time-anchor.v1` was "registered, nothing signs it"): the time anchor is signed on main by `SignedArtifactTimeAnchor::sign` (`crates/security/chio-keyring/src/time.rs:53-61`) under a dedicated key that the key-log policy pins. The `KeyLogTimeAnchor` row in section 3.4 stands. Both reads are recorded in `cutover-wave-items.md`, section "Body freeze: two questions from the w1b worker".
- The economy prefixes under `Subject` expand to 138 registered ids, not about 110.
- **Ruled 2026-12-12 (chio-lead).** CR-6: the mutation receipt gets its own schema id under `FindingPool`; the key separation stays. CR-7: `Recover` gets its own schema id under `Recovery`, signed by the pinned recovery root, with a test that a `Capability` key can never sign it. Both ids are named at the body freeze; this card leaves both refused.
- **Card correction (2026-12-12, steward ruling).** `ensure_own_custody_statement` has no role parameter, so it does not return `RoleRefusedSchema`. It returns a dedicated variant (for example `Error::NotOwnCustodySchema { schema_id }`) for every schema id outside `ANY_ROLE_SCHEMAS`, whether or not the id has a row or is registered.

## Tests added for the security-properties page (steward, 2026-12-12)

Row numbers are those of `security-properties-tests.md` in this folder.

- `revocation_role_signs_the_passport_revocation_root_and_capability_role_refuses_it` (`tests/role_signer.rs`): a `Revocation` `RoleSigner` signs `chio.trust.passport-revocation-root.v1`; a `Capability` `RoleSigner` refuses it without calling the inner signer. The dedicated-key half is a wave test in `cutover-wave-items.md` (property row 10).
