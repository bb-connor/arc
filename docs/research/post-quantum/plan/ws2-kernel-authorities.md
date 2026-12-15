# WS2: Kernel signing authorities, receipts, capabilities, checkpoints, keyring and custody

Plan against arc `origin/main` (`2949907fc5`). Paths are relative to `crates/` unless they start with `docs/`. Evidence tags: **[V]** = read at the cited path on arc `origin/main`; **[I]** = inferred, not read line by line; **[W]** = vendor or standards page opened on 2026-12-11 by a research sub-agent, summarized in section 1.7.

Aligned to WS1's suite `chio-pq-1` (`ws1-core-suite.md`, section 0) and the orchestrator rulings of 2026-12-11: ML-DSA-87 everywhere (public key 2,592 B, signature 4,627 B, wire text `pk1.` 3,460 and `sig1.` 6,175 characters), pure, hedged, empty context; signing wrapper v2 of 152 bytes; 32-byte `KeyId` in signed bodies; no algorithm enum; a mandatory SLH-DSA-SHA2-256s root seal on key-directory roots and sealed checkpoint heads. Section 9 lists where this plan had to change and the one residual conflict.

---

## 0. What the code already gives us

Three facts make this workstream smaller than the "446 files" headline suggests.

1. **Every Chio signature already covers one fixed-size message** (88 bytes today; 152 bytes under wrapper v2, `"chio.signing-wrapper.v2\0" || SHA-512(schema_id) || SHA-512(body)`). Today: `core/chio-core-types/src/crypto/wrapper.rs:1-7` defines `"chio.signing-wrapper.v1\0" || SHA-256(schema_id) || SHA-256(canonical_body)`. `SigningMessage` can only be built from a wrapper or from a closed `ExemptFormat` list (JWS signing input, DSSE PAE) [V wrapper.rs:95-125]. `Keypair::sign` is `pub(crate)`; outside core types a key can only `sign_wrapped` or `sign_exempt` [V crypto.rs:183-204]. Domain separation per artifact type already exists: it is the schema id inside the wrapper, checked against a registry of about 275 ids [V signed_artifact.rs:356; count I, from tuple lines in `signed_artifact/schema_specs/`].
2. **A signer abstraction exists and is half adopted.** `trait SigningBackend` (crypto.rs:859-931) has `public_key`, `sign_bytes`, and atomic `sign_wrapped_for_identity` for rotating keys [V]. Keyring, compliance certificates, the receipt queue, governed capability issuance and active response use it. Everything else takes `&Keypair`.
3. **The Ed25519-specific surface outside core types is narrow.** In the crates in my scope, 472-file `Keypair` usage is almost all `generate()`, `from_seed(&[u8; 32])`, `public_key()`, `sign_wrapped`. Fixed-size accessors (`public_key_bytes`, `ed25519_bytes`, `Signature::from_bytes(&[u8; 64])`, `is_weak_ed25519`, `SigningAlgorithm::Ed25519`, raw `ed25519_dalek`) appear in about 55 files (table in section 8) [V, grep counts]. An ML-DSA private key is also a 32-byte seed, so the constructor signatures survive.

The real work is therefore not the type swap. It is: (a) one signer per authority role instead of one kernel `Keypair` doing seven jobs, (b) deleting floors and the hybrid boot path, (c) every place a public key is used as an identifier or stored in a size-capped column, (d) custody.

---

## 1. Target design

### 1.1 One signer trait, role-scoped

WS1 owns the trait (agreed shape):

```rust
pub trait Signer: Send + Sync {
    fn public_key(&self) -> Result<PublicKey>;                                  // key id = public_key.key_id()
    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome>;      // { public_key, signature }, one lease
    fn sign_for(&self, expected: &KeyId, message: SigningMessage<'_>) -> Result<SigningOutcome>;
}
impl Signer for Keypair { .. }                    // local ML-DSA key from a 32-byte seed
```

This is today's `SigningBackend` with `sign_bytes` folded into the identity-returning form. `Keypair` implements it, so `&Keypair` coerces to `&dyn Signer` at call sites. Every artifact constructor becomes `X::sign(body, signer: &dyn Signer)`; the 28 `sign` / `sign_with_backend` pairs in 12 core-types files [V, grep] collapse to one function each.

WS2 adds role scoping in `chio-kernel` (new `kernel/authorities.rs`):

```rust
#[non_exhaustive]
pub enum AuthorityRole { Receipt, Capability, Checkpoint, RootSeal, ActiveResponse, FindingPool,
                         Revocation, KeyLogOperator, KeyLogWitness, Recovery, Manifest,
                         GuardModule, CaptureFrame, Swarm, StopRoot, ClusterPeer, Subject }

pub struct RoleSigner { role: AuthorityRole, inner: Arc<dyn Signer> }
impl RoleSigner {
    /// Refuses any schema id the registry does not assign to `self.role`.
    pub fn sign_wrapped(&self, schema_id: &str, body: &CanonicalBytes) -> Result<SigningOutcome>;
}

pub struct KernelAuthorities {
    pub receipt: RoleSigner,             // receipts, child receipts, lineage, anchors, nonces, projections
    pub capability: Arc<dyn CapabilityAuthority>,   // exists today, authority.rs:349
    pub checkpoint: RoleSigner,
    pub finding_pool: Option<RoleSigner>,
    pub active_response: Option<RoleSigner>,
}
```

`KernelConfig.keypair: Keypair` (kernel_struct.rs:248) is replaced by `KernelConfig.authorities: KernelAuthorities`. `KernelSigningAuthority { backend, floor }` (signing_authority.rs:11-14) becomes `authorities.receipt`.

**How roles stay separate.** Two independent mechanisms:

- *Message separation* (exists): the wrapper binds `SHA-256(schema_id)`. A receipt signature can never verify as a checkpoint.
- *Key separation* (new): the schema registry gains a `role` column (WS1 file, WS2 request). `RoleSigner` refuses a schema outside its role before any signing call, and verifiers resolve the trusted key *for that role* from the key log. A key-log `Genesis` event already binds a key to an `AuthorityId` [V keyring/src/state.rs:104]; one key log per role.

Rejected: ML-DSA context strings per role. No managed KMS exposes a `ctx` parameter (section 1.7), and the wrapper already does the job.

**Local single-node profile.** Today one seed file boots a kernel. Keep that ergonomics without sharing a key: `KernelAuthorities::derive(root_seed: &[u8; 32])` computes `role_seed = HKDF-SHA-512(ikm = root_seed, salt = "chio.authority-seed.v1", info = role_label)` and builds one ML-DSA key per role. Distinct key ids, distinct revocation, one file. Production profiles pass independent signers. Rejected: one key for all roles (today's behaviour), because a leaked receipt key would then mint capabilities.

### 1.2 Every signed artifact type in scope

Current signer and anchor, then target role. All anchors [V] unless tagged.

| # | Artifact (schema id) | Current signer | Anchor | Target role |
|---|---|---|---|---|
| 1 | Tool receipt (`chio.receipt.v1`) | `signing_authority.backend`, default `Ed25519Backend(config.keypair)` | `kernel/chio-kernel/src/receipt_support/signing.rs:331`; `kernel/chio-kernel-core/src/receipts.rs:208`; queue `kernel/signing_task.rs` | Receipt |
| 2 | Child request receipt | `config.keypair` | `kernel/effect_obligation/post_effect.rs:60`, `recovery.rs:581`, `kernel/nested_flow_bridge.rs:209` | Receipt |
| 3 | Receipt lineage statement | `config.keypair` | `kernel/responses/allow_responses.rs:958-973` | Receipt |
| 4 | Session anchor | `config.keypair` | `kernel/session_ops.rs:616-622` | Receipt |
| 5 | Execution nonce; operation execution nonce (`chio.operation_execution_nonce.v1`) | receipt backend | `execution_nonce.rs:154`; `admission_operation/execution_nonce/profile.rs:79` | Receipt |
| 6 | Signed admission terminal projection | `&Keypair` | `admission_operation/remote_projection.rs:508-513` | Receipt |
| 7 | Caller dispatch authorization | `config.keypair` | `caller_delivery.rs:132-143`; `kernel/admission_coordinator/return_context/caller.rs:206` | Receipt |
| 8 | Caller delivery report | executor `Keypair` | `caller_delivery.rs:246-256` | Subject (executor) |
| 9 | Channel terminal outcome commitment | kernel `Keypair` | `tool_outcome/release/terminal.rs:255` | Receipt |
| 10 | Session compliance certificate | backend, identity-bound | `compliance_certificate.rs:156` | Receipt |
| 11 | Capability token, aggregate family root | `LocalCapabilityAuthority(Keypair)` or `GovernedCapabilityAuthority(backend)` | `authority.rs:500-530, 539, 642` | Capability |
| 12 | Delegation link | delegating subject's key | core `capability/token.rs`; use at `kernel/delegation.rs:157` | Subject |
| 13 | Threshold approval proposal | receipt backend | `kernel/threshold_issuance.rs:69` | Capability (moved: it authorizes issuance) |
| 14 | Governed approval token | approver key | `approval.rs`, `threshold_approval.rs:811` | Subject (approver roster) |
| 15 | Authority lifecycle transition, authority snapshot envelope | current issuer head `Keypair`; recovery root | `authority/replication.rs:227, 323`; store `platform/chio-store-sqlite/src/authority/replication.rs:123` | Capability, Recovery |
| 16 | Receipt-log checkpoint (`chio.checkpoint_statement.v1`) | `config.keypair` through `CheckpointSigningContext { keypair: &Keypair }` | `kernel/chio-kernel-core/src/evidence_verify/builders.rs:8-11, 130`; `kernel/responses/allow_responses.rs:678, 995`; store `receipt_store/support/checkpoint_validate.rs:1166-1183` | Checkpoint |
| 17 | DPoP proof (`chio.dpop_proof.v1`) | agent `Keypair` or backend | `dpop.rs:133, 150` | Subject |
| 18 | Stop operator config; config approval | config root; principal | `stop/config.rs:302`, `:163` | StopRoot, Subject |
| 19 | Active-response admission and artifact | backend, identity-bound; seed is a raw 32-byte file | `kernel/active_response_admission.rs:100`, `active_response_artifact.rs:146`; `security/chio-active-response-authority/src/runtime.rs:197-224` | ActiveResponse |
| 20 | Finding-pool mutation receipt; pool allocation | `finding_pool_receipt_authority: Option<Keypair>`; allocation authority | `kernel/kernel_struct.rs:655`; `kernel/chio-swarm-authority/src/finding_pool.rs:181` | FindingPool |
| 21 | Swarm task graph, continuation token, join receipt, route-plan receipt, revocation epoch, terminal graph receipt | `Keypair` | `kernel/chio-swarm-authority/src/verifier.rs:256, 283, 307, 386, 566, 590, 614` | Swarm |
| 22 | Key-log event (genesis, rotate, abort, retire, revoke, recover) incl. old-key authorization, new-key proof of possession, recovery authorizations | `dyn SigningBackend` | `security/chio-keyring/src/event.rs:297, 325` | KeyLogOperator, Recovery |
| 23 | Key-log checkpoint; activation commit | operator backend | `keyring/src/checkpoint.rs:192, 323` | KeyLogOperator |
| 24 | Key-log witness statement | witness backend | `keyring/src/checkpoint.rs:355-362` | KeyLogWitness |
| 25 | Keyring artifact signature and epoch fence (`chio.keyring.artifact-signature.v1`) | router's active key | `keyring/src/router.rs:69-100, 454` | role of the routed key |
| 26 | Artifact-time anchor, audit and witness IPC responses, enterprise receipt | keyring roots | `keyring/src/state.rs:207-287` (roots); bodies [I] | KeyLogOperator / auditor |
| 27 | Revocation epoch root (`chio.trust.passport-revocation-root.v1`) | `Ed25519RootSigner { keypair }`, verifier demands exactly 64 bytes | `trust/chio-revocation-oracle/src/signer.rs`, `Ed25519RootSigner::sign_epoch_root`, `Ed25519RootVerifier::verify_epoch_root` | Revocation |
| 28 | Tool manifest (`chio.manifest.v1`) | `Keypair` | `platform/chio-manifest/src/lib_parts/part_01.inc:575` | Manifest |
| 29 | WASM guard module (`chio.wasm-module.v1`) | raw `ed25519_dalek`, 32/64-byte array parsing | `guards/chio-wasm-guards/src/manifest.rs:21, 270-335`; signer `products/chio-cli/src/guards/sign.rs:23, 52` | GuardModule |
| 30 | TEE capture frame (`chio.tee-capture-frame.v1`) | tenant `Keypair`; wire string `ed25519:<base64 of 64 bytes>` | `trust/chio-tee/src/capture.rs:172-190`; key load `main.rs:152-170` | CaptureFrame |
| 31 | Budget snapshot anchor commitment; cluster budget anchor | authority `Keypair` | `platform/chio-store-sqlite/src/authority.rs:298`; `budget_store/snapshot.rs:128` | Capability |
| 32 | Enterprise migration transition | supplied signer | `platform/chio-store-sqlite/src/enterprise_migration_state.rs:269` | Recovery (operator) |
| 33 | Factor assignment acknowledgement / not-applied | `commit.signing_authority.signer` | `platform/chio-store-sqlite/src/admission_operation_store/factor_assignment/results.rs:56, 125` | Receipt |
| 34 | Control-plane artifacts: cluster peer request signature, signer readiness probe, passport revocation leaves, evidence-export bundle, certify records, finding-market effects | mostly `Keypair` | `platform/chio-control-plane/src` (51 non-test files name `Keypair`) [I: not read file by file] | ClusterPeer, Revocation, Receipt, FindingPool |

The registry holds the complete list for the whole workspace. Verification item V1 (section 5) makes the role column exhaustive, so an artifact missing from this table fails the build rather than slipping through.

Not a signature but uses a key as an entropy source: `trust/chio-tee/src/capture.rs:70-76` builds ULIDs from `Keypair::generate().seed_hex()` [V]. Under ML-DSA that runs a full key generation per event id. Replace with the core RNG.

### 1.3 Receipts at ML-DSA cost

**Decision: sign every receipt individually, and rely on Merkle checkpoints for the archive.** Not a batch root with per-receipt proofs as the only signature.

Reasons:

- A receipt must be verifiable the moment it is returned. Child receipts, tool-server acknowledgements, durable replay ("returns the original complete signed envelope byte-for-byte", `docs/security/kernel-signing-authority.md` [V]) and caller dispatch all consume a signed receipt synchronously. A batch-only scheme makes each of those wait for a batch close or carry a second "pending" state.
- CPU cost is acceptable: ML-DSA signing is roughly 0.1 to 0.2 ms per signature with AVX2 and several times that for portable code, verification about a third of that [W, pq-crystals cycle counts; arithmetic mine]. One core signs thousands of receipts per second.
- Size is the real cost, and it is handled by key ids, not by batching: the receipt carries `signer: KeyId` (32 bytes) instead of `kernel_key: PublicKey`. Per-receipt overhead is then one signature: 6,175 characters of `sig1.` text (4,628 B as a BLOB), against about 9.6 KB if the key were embedded.

Rejected: batch-only signing (above). Rejected: stripping per-receipt signatures from the archive once a checkpoint covers them. It halves storage, but the Merkle leaf is the full signed envelope today [I: `receipt_canonical_bytes` from the claim tree, `receipt_store/support/checkpoint_projection.rs:660`], and with randomized ML-DSA signatures that leaf pins exactly one signature per receipt, which is a property worth keeping. Revisit only if archive size becomes a measured problem.

**Size budget (WS1 owns it):** base64url for keys and signatures, key ids in bodies, no embedded public keys in receipts or checkpoints. A typical allowed tool call emits one receipt, one execution nonce and one dispatch authorization: three signatures, about 19 KB of signature text. A capability at delegation depth 3 is about 25 KB (WS1), so capability tokens and DPoP proofs cannot travel in HTTP headers.

**Receipt signing key is always in-process.** A KMS round trip per receipt does not scale (network latency per signature, provider request quotas). The receipt role key is a local epoch key; its authority comes from the key log, whose operator key may live in a KMS or HSM (section 1.7). This keeps one receipt format for every custody profile. Rejected: a second "KMS-batched" receipt format.

**Signing queue.** `SigningTaskHandle` (kernel/signing_task.rs; built at `kernel/construction.rs:281-284`) is one task behind a 256-slot channel with an aggregate byte budget and an inline fallback [V signing_task.rs:1-140]. Keep the structure. Changes: take `RoleSigner` instead of a backend; run `signing_workers` tasks (default `min(4, cores)`) on blocking threads because one signature is now long enough to matter to the async scheduler; delete `reconfigured_with_backend` (only the hybrid boot path calls it, signing_authority.rs:122-124). Keep the post-sign self-verification in `sign_bytes_with_identity` (crypto.rs:873-889): it is the fault-injection countermeasure and costs one verify.

**Receipt structure** (fields WS2 needs; WS1 owns the type):

```text
ChioReceipt { ..body fields unchanged.., signer: KeyId, signature: Signature }
signed bytes = wrapper("chio.receipt.v1", canonical(ChioReceiptSigningBody))      // unchanged
```

`FrozenReceiptSigningIdentityV1::new(key, floor)` (signing_authority.rs:41-45) becomes `new(key_id)`.

### 1.4 Checkpoints and transparency

Hash structure is unchanged: per-batch RFC 6962 SHA-256 tree over receipt envelopes, plus a chain tree over checkpoint leaves with an O(log n) frontier [V evidence_verify/builders.rs:44-110]. Inclusion and consistency proofs are hash-only and stay as they are.

Target body:

```text
KernelCheckpointBody {
  schema: "chio.checkpoint_statement.v1", log_id, checkpoint_seq,
  batch_start_seq, batch_end_seq, tree_size, merkle_root, issued_at,
  signer: KeyId,                    // Checkpoint role key, replaces kernel_key: PublicKey (WS1 field)
  receipt_signers: [KeyId],         // sorted set of Receipt-role keys present in the batch
  previous_checkpoint_sha256?, chain_root?
}
KernelCheckpoint { body, signature }
StoredCheckpoint { checkpoint, cosignatures: [WitnessSignature], seal: Option<RootSeal> }   // seal required on sealed heads
```

- `CheckpointSigningContext { keypair: &Keypair, .. }` becomes `{ signer: &RoleSigner, .. }`.
- The store rule "a checkpoint range has one receipt signer and it equals the checkpoint signer" (`checkpoint_projection.rs:674-690` [V]) is replaced by "every receipt signer in the range is listed in `receipt_signers`, and each was an active Receipt key at `issued_at` per the key log". This is what lets a checkpoint span a receipt-key rotation and lets the checkpoint key differ from the receipt key.
- **Witness cosignatures.** Receipt-log checkpoints have no third-party cosignature today: `CheckpointWitness` is a successor-checkpoint record without a signature field [V receipt/checkpoint.rs]. The keyring already has what is needed: `WitnessSignature`, a pinned witness roster with a threshold, equivocation evidence and gossip [V keyring/src/checkpoint.rs:40, 238-280; state.rs:113-157; witness.rs:71-99]. Reuse it: generalize the witness statement to `{ schema: "chio.log.witness-statement.v1", log_id, tree_size, root, checkpoint_hash }` and use it for both logs.
- **Witness algorithm.** Chio witnesses sign Chio's witness statement through the wrapper with ML-DSA-87. C2SP `tlog-cosignature` v1.1.0 defines only ML-DSA-44 cosignatures over a binary `CosignedSubtree` struct [W]. Per WS1, a C2SP cosignature is third-party evidence: it may be stored beside a checkpoint and exported, and it never counts toward a witness quorum (carrier, not authority, as ADR-0018 already rules).
- **Revocation-oracle epoch roots.** `EpochRootSigner` / `EpochRootVerifier` traits stay. `Ed25519RootSigner` becomes `EpochRootAuthority { signer_id, signer: Arc<dyn Signer> }`; `RootSignature.signature_bytes: Vec<u8>` with a 64-byte length check becomes `signature: Signature` plus `key_id`. The sparse-Merkle proofs are hash-only and unchanged. The `"generate"` literal as a signing-key config value [V signer.rs, `from_signing_key`] is deleted: an ephemeral revocation key is a misconfiguration.
- **Root seal (mandatory, WS1 type).** Two classes in this workstream carry a detached `RootSeal` (SLH-DSA-SHA2-256s, 29,792 B, about 40 KB of text, roughly one second to sign) in addition to their ML-DSA-87 signature:
  - *Key-directory roots*: key-log checkpoints (`chio.key-log.checkpoint.v1`) and authority replication anchors and snapshot heads. Enrolment, rotation and recovery are honoured only from a checkpoint with a valid seal under a pinned `RootPublicKey`; revocation and retirement are honoured unsealed and folded into the next sealed root (section 9).
  - *Sealed checkpoint heads*: a receipt-log checkpoint is sealed when the previous seal is older than `seal_interval` (default one hour), at clean shutdown, and on demand before evidence export. Unsealed checkpoints in between are ordinary ML-DSA-87 artifacts; an offline verifier of archival evidence requires a consistency proof from the receipt's checkpoint to a sealed head.
  - The seal is not a witness and not a roster member. It is stored in its own field (`seal: Option<RootSeal>` on the stored checkpoint record; required by `verify_sealed` for the two classes above), signed by a `RootKeypair` held under the new `RootSeal` authority role, and it never counts toward the witness threshold.
  - Sealing runs off the hot path on a dedicated task: checkpoint issuance does not wait for it, the seal is attached when ready, and a seal that fails its own verification is discarded (WS1 rule: an unverified seal never leaves the process).

**What an offline verifier needs** for one receipt:

1. The receipt envelope.
2. `ReceiptInclusionProof` to a checkpoint (exists, receipt/checkpoint.rs).
3. The signed checkpoint with its witness cosignatures, and a chain consistency proof to a sealed head carrying a valid `RootSeal`.
4. Key-log evidence: the events and witnessed key-log checkpoint (itself root-sealed) showing the receipt `signer` and checkpoint `signer` were active for their roles at the signed times (`KeyLogState::verification_key_for_artifact`, keyring/src/state.rs:840 [V]).
5. Trust anchors, obtained out of band: key-log operator key id per role, witness roster and threshold, and the pinned `RootPublicKey` (64 B).

Without items 2 to 4 a verifier that pins the receipt key directly can still check the signature alone.

### 1.5 Key lifecycle and custody

**Lifecycle.** The keyring model is already right and algorithm-neutral: `Genesis`, `Rotate` (old-key authorization plus new-key proof of possession), `AbortRotation`, `Retire`, `Revoke`, `Recover` (quorum of recovery authorizers), statuses `Active / Pending / VerificationOnly / Retired / Revoked`, signing epochs, witnessed activation [V event.rs:216-240; state.rs:321-327, 798]. `KeyId` is a domain-separated hash over algorithm and public key [V event.rs:196-211]. Changes: the keyring's own `KeyId` and `derive_key_id` (canonical-JSON hash, event.rs:196-211) are replaced by WS1's core `KeyId` = SHA-256(`"chio.key-id.v1\0"` || kind byte || key bytes); the `algorithm` member is deleted from `KeyLogEventBody` (event.rs:266) and `KeyRecord` (state.rs:333) because there is no algorithm enum; the `is_weak_ed25519` checks go (event.rs:549; state.rs:74, 215, 235); `KeyLogPolicy` gains the pinned `RootPublicKey` and key-log checkpoints carry a mandatory `RootSeal`.

The SQLite capability authority keeps its own signed predecessor chain (stream id, anchor digest, predecessor commitment, generation, issuer-set digest, `verify_until`, recovery root; `docs/security/issuer-lifecycle.md` [V]). It carries over unchanged apart from key ids. `verify_until` semantics do not change. Chain limits (1,024 transitions, 4,096 keys, 4 MiB wire; authority/replication.rs:15-17 [V]) need re-sizing: at ML-DSA sizes a full chain of 1,024 signed transitions is about 6.3 MB of signature text alone. Recommended: transitions carry key ids, the snapshot carries each public key once, and `MAX_AUTHORITY_WIRE_BYTES` goes to 16 MiB. The anchor and each snapshot head are key-directory roots and carry a `RootSeal`.

**Key generation.** `Keypair::generate()` draws a 32-byte seed from the OS RNG and expands it. Generation inside an HSM or KMS is the default for operator and recovery roots; AWS KMS and Vault cannot import ML-DSA keys at all [W].

**Seed storage target.** Today: plaintext hex in a `0600` file (`platform/chio-control-plane/src/lib.rs:525-527`), plaintext `seed_hex TEXT` in SQLite (`platform/chio-store-sqlite/src/authority/schema.sql:3`), a raw 32-byte file for active response (`runtime.rs:197-224`), hex in an environment variable for the TEE tenant key (`chio-tee/src/main.rs:152-164`), and a JSON handoff file with `seed_hex` (`platform/chio-control-plane/src/keyring_runtime.rs:1288-1310`) [all V]. Target: **no plaintext seed at rest, one format everywhere.**

```text
chio.key-file.v1 (canonical JSON, file mode 0600 under the existing custody checks)
{ schema, role, kind, keyId, publicKey,          // kind: "signing" | "root", matching the KeyId kind byte
  sealedSeed: { kek: "<kek id>", nonce: b64(12), ciphertext: b64(32 + 16) } }
AEAD = ChaCha20-Poly1305, AAD = canonical({schema, role, kind, keyId}); a root key file seals the 96-byte SLH-DSA seed triple instead of 32 bytes)
```

The key-encryption key is a 32-byte symmetric key from a `CustodyKeySource`: systemd credential (the CLI already has a `supervise` mode that loads credentials, `products/chio-cli/src/cli/types.rs` [V]), a KMS decrypt call, or an operator-supplied file on separate media. `authority_state.seed_hex` becomes `sealed_seed BLOB` with the same AEAD and AAD extended by database identity and generation. `chio-store-sqlite` already has this construction for FROST custody [I, inventory row `frost_store/mod.rs:56-98`]; reuse it. The filesystem custody checks in `docs/security/authority-sqlite-custody.md` stay as defence in depth. Rejected: passphrase-derived keys (services have no operator at boot). Rejected: leaving seeds plaintext because "file modes suffice" (KG3 in the October review already records that they do not).

Environment-variable seeds (`CHIO_TEE_TENANT_KEY`) and the `generate` literal are deleted; only key files and remote signers remain.

**Keyring router and signing epochs.** `KeyringSigningRouter` (keyring/src/router.rs:190-690) keeps its API: `stage_pending`, `activate_rotation`, `sign_wrapped_for_identity`, `signing_epoch`, and the two-signature artifact-plus-fence record [V]. That fence doubles signature bytes per routed artifact (two ML-DSA signatures, about 12.3 KB of text). Recommended change: sign once over a statement that binds both the artifact wrapper digest and the epoch fence, instead of two signatures. `KeyringAuthoritySigningBackend` becomes `impl Signer`.

### 1.6 Remote signer protocol

`chio-signing-remote` already has the right contract: pinned key handle and version, signs only the wrapper (88 bytes today), refuses exempt formats locally, verifies the returned signature locally before accepting it [V lib.rs:1-8, 196-232]. What changes:

- `RemoteSigningKey::new` rejects everything but Ed25519 (lib.rs:73-74); the HTTP and Vault paths hard-code `SigningAlgorithm::Ed25519` (lib.rs:176, 202, 223). Delete the `algorithm` member from request, response and key-probe bodies and pin `key_id` in addition to handle and version.
- **What is sent: the full 152-byte v2 wrapper as the ML-DSA message, pure ML-DSA-87, empty context.** Not a digest, not external mu. `wrapper_message` accepts exactly `SIGNING_WRAPPER_LEN` bytes with `SIGNING_WRAPPER_PREFIX`; both are imported constants, never literals. Request body is about 600 bytes; the response carries a `sig1.` signature of 6,175 characters, well inside `MAX_RESPONSE_BYTES = 64 KiB` (lib.rs:29). 152 bytes is far under the AWS KMS RAW limit of 4,096.
- **Role enforcement at the signer.** A remote signer sees only SHA-512(schema_id) at wrapper bytes 24..88. Each remote key is configured with a role; the signer service holds the digests of the schema ids the registry assigns to that role and refuses any other. The client-side `RoleSigner` check is the same comparison.
- **Root seals are not signed remotely by default.** No KMS surveyed offers SLH-DSA-SHA2-256s (Google Cloud KMS lists only SLH-DSA-SHA2-128s [W]). `RootKeypair` custody is a sealed key file on an offline or dedicated sealing host, or a PKCS#11 3.2 token where the vendor supports the parameter set (not verified).
- **Agreed with WS1:** pure ML-DSA with an empty context string over the wrapper; no HashML-DSA. The wrapper is already the pre-hash, and no managed service accepts a context (section 1.7). If WS1 needs a non-empty context, every remote backend must compute `mu` client-side and use an external-mu API, which Vault, OpenBao and aws-lc-rs do not offer.
- New backends behind cargo features: `AwsKmsSigner` (`MessageType = RAW`, `ML_DSA_SHAKE_256`), `Pkcs11Signer` (PKCS#11 3.2 `CKM_ML_DSA`). The Vault backend is retargeted to Transit `ml-dsa` / OpenBao `mldsa-87`.

### 1.7 HSM and KMS reality, December 2026 [W]

| Service | ML-DSA | Notes that constrain the design |
|---|---|---|
| AWS KMS | 44/65/87, `ML_DSA_SHAKE_256` | RAW message limit 4,096 bytes; `EXTERNAL_MU` available; no context parameter; no key import; runs in FIPS 140-3 L3 HSMs (ML-DSA inside the validated boundary not confirmed) |
| Google Cloud KMS | 44/65/87 and external-mu variants, GA 2026-07-16 | Software protection level only; no HSM level for PQ signing |
| Azure Key Vault / Managed HSM | None documented | Azure operators need Vault, OpenBao or a PKCS#11 HSM |
| Vault Transit | `ml-dsa` with `parameter_set`, Enterprise only | No context, no pre-hash, no import |
| OpenBao 2.7.0 | `mldsa-44/65/87`, community | Generate, import, export; pure ML-DSA |
| PKCS#11 3.2 | OASIS Standard 2026-06-03 | `CKM_ML_DSA`, context and hedge selection, `CKA_SEED` |
| Thales Luna 7 | Firmware 7.9.2+ | Listed FIPS approved |
| AWS CloudHSM | Vendor mechanisms, pure and external-mu | Library is still PKCS#11 2.40 |
| Entrust, Utimaco, Securosys, Marvell | Reported | Not verified from primary pages |
| Apple Secure Enclave, Android Keystore | ML-DSA-65 and -87, so ML-DSA-87 device keys are possible | No ML-DSA-44. Relevant to WS5 and WS6 device keys |

Consequence: operator, recovery and checkpoint roots can live in a KMS or HSM today on AWS, on Luna, or on any PKCS#11 3.2 token. Receipt keys stay local epoch keys.

### 1.8 Storage schema

No migrations; schemas are recreated. Findings [V unless tagged]:

- `authority_state(seed_hex TEXT, public_key_hex TEXT)` and `authority_trusted_keys(public_key_hex TEXT PRIMARY KEY)` (`authority/schema.sql:3-4, 11`): a 3,900-character primary key. Target `key_id BLOB PRIMARY KEY CHECK(length(key_id) = 32)`, `public_key BLOB`, `sealed_seed BLOB`.
- `caller_execution_ledger.sql:13`: `kernel_key TEXT CHECK(length(kernel_key) = 64)`, an Ed25519-hex length. Target `signer_key_id BLOB(32)`.
- `admission_operation_nonce.sql:6, 27`: `issuer TEXT CHECK(octet_length(issuer) BETWEEN 1 AND 4129)`, sized for the hybrid key text. Target key id.
- About 20 tables in `receipt_store/bootstrap/open.rs:1064-1432` carry `signer_key TEXT, signature TEXT`; `capability_lineage` has `issuer_key`, `subject_key` and an index on issuer (`:1671-1684`); `snapshot_signer(kernel_key TEXT UNIQUE)` in `receipt_query_snapshot/db.rs:40`. Target: `signer_key_id BLOB(32)` (indexed), `signature BLOB`.
- `enterprise_migration_state.rs:39-40` caps `signer_public_key` at 8,192 and `signature` at 16,384 characters: large enough, but switch to key id and BLOB for uniformity.
- 51 `CHECK(length(x) BETWEEN 1 AND n)` caps with n between 4,096 and 65,536 on JSON blobs in `chio-store-sqlite` (grep count). Any blob that embeds a signed artifact grows by about 6.2 KB per signature. Each cap is re-derived from the new maximum encoded size by a test (V5), not by hand.
- One shared table `chio_keys(key_id TEXT PRIMARY KEY CHECK(length(key_id) = 64), kind INTEGER, public_key BLOB, first_seen INTEGER)` per database is the local key directory that resolves key ids for verification. Key ids are stored as 64 lowercase hex (WS1 serde), so existing `length = 64` checks such as `caller_execution_ledger.sql:13` keep their shape; read "BLOB(32)" above as that hex column. Signatures are stored as BLOBs (4,628 B with kind byte).
- Receipt-log and key-log checkpoint tables gain `root_seal BLOB NULL` (about 30 KB); 46 KB of text for a sealed checkpoint (WS1) exceeds several current JSON caps.
- Keyring SQLite has no algorithm column [V, grep of `sqlite*.rs` for `algorithm` is empty]; the label lives in the canonical event JSON (event.rs:266) and is deleted there.
- Identifier strings built from key hex, for example `format!("kernel:{}", public_key().to_hex())` (`kernel/admission_coordinator/receipt_namespace.rs:44`, `admission_terminal_receipt.rs:155, 441, 876`, `kernel/validation.rs:771`), feed columns capped at 512 characters. They become `kernel:<key id hex>`.

About 340 non-test lines across `chio-kernel` (70), `chio-store-sqlite` (71), `chio-control-plane` (102) and `chio-cli` (98) call `.to_hex()` on a key [V, grep counts]. Each is a decision between key id (identifiers, columns, log lines) and full key (trust-bundle export, CLI `key inspect`). This is the largest non-mechanical item in the plan.

### 1.9 CLI surface

Today there is no key command: seed files are created as a side effect of `load_or_create_authority_keypair` (`platform/chio-control-plane/src/lib.rs:487-499`) and passed with `--signing-seed-file` / `--authority-seed-file` (`products/chio-cli/src/cli/chio/types/runtime.rs:13, 390, 419, 437`) [V]. `chio guard sign` uses `ed25519_dalek` directly (`guards/sign.rs:23`).

Target:

```text
chio key generate --role <role> --out key.json --kek <source>       # chio.key-file.v1; never prints the seed
chio key derive   --root root-key.json --role <role> --out key.json   # HKDF role key for the local profile
chio key inspect  key.json | --public pub.json                        # role, kind, key id, sizes
chio key export-public key.json --out pub.json                        # chio.public-key.v1 { kind, keyId, publicKey }
chio key verify   --public pub.json --schema <id> --body body.json --signature sig
chio receipt verify --bundle evidence.json --trust anchors.json       # offline path of section 1.4
```

Flags `--signing-seed-file` and `--authority-seed-file` become `--signing-key` and `--authority-key` and accept a key file or a remote-signer URI (`awskms:`, `pkcs11:`, `vault:`, `https:`). Implicit creation on first use is removed: a missing key is an error that names `chio key generate`. `chio federation authority issuer-*` commands (`docs/security/issuer-lifecycle.md`) take `--key-id` where they took `--public-key OLD_ISSUER_HEX`. All human output prints key ids; full keys only with `export-public`.

### 1.10 Capability presentation and DPoP transport

Settled by cross-workstream ruling (2026-12-11). Today the full token is read from the `X-Chio-Capability` header, with a `chio_capability` query parameter as fallback (`protocol/chio-tower/src/evaluator.rs:323-332` [V]; `spec/HTTP-SUBSTRATE.md` section 6 [V]). A depth-3 token is about 25 KB, so the token moves to a body and the header carries an id. WS2 owns the route and its store; WS5 owns SDKs and middleware.

**Route.** `POST /v1/capabilities/present`, inside an authenticated session.

```text
request  { token: CapabilityToken, keys: [PublicKey] }      // keys: unsigned side table for subject and delegation key ids
response { presentationId: "<64 hex>", expiresAt: <unix seconds> }
```

- **Id derivation.** `presentationId = SHA-256("chio.capability-presentation.v1\0" || canonical_json(token))`, over the whole signed envelope including signatures. It is content-derived, so presenting the same token twice is idempotent, and two differently signed envelopes of one body get different ids.
- **Verification at presentation.** The kernel builds a `KeySet` from `keys` (each key re-hashed to its id, mismatches refused), verifies the full chain, issuer lifecycle and revocation, and stores the verified token. A token that fails is refused and nothing is stored. Revocation, issuer lifecycle and expiry are checked again on every use; presentation is a cache of parsing and signature checks, never of authority.
- **Lifetime.** `expiresAt = min(token.expires_at, session end, now + max_presentation_ttl)`, default cap one hour. The entry is deleted at expiry, at session end, and when the token or any issuer in its chain is revoked.
- **Session scoping.** The store key is `(session_id, presentationId)`. An id presented in another session is unknown there. The id is therefore not a bearer credential: use requires the session that presented it, and, where the grant sets `dpop_required`, a DPoP proof from the subject key on each request.
- **Size limits.** Request body at most 256 KiB; delegation depth at most the kernel's `max_delegation_depth`; at most `2 + 2 * depth` keys in the side table; at most 64 live presentations per session and a global entry cap with least-recently-used eviction. All refusals are fail-closed with a distinct error code.
- **Unknown id.** The evaluator denies. It returns a specific "capability presentation unknown or expired" error so the client presents again and retries; it never falls back to treating the header value as a token, never allows the request, and writes a denial receipt as for any other capability failure. An id that is known but whose token has since expired or been revoked is denied with the expiry or revocation error, not as unknown.
- **Header and request field.** `X-Chio-Capability` and `ChioHttpRequest.capability_id` carry exactly 64 lowercase hex characters; any other value is refused before lookup. The `chio_capability` query parameter is deleted: a query string is logged by intermediaries and was only ever a second way to pass the token.
- **Store.** In-memory map for single-node kernels; SQLite table `capability_presentations(session_id TEXT, presentation_id TEXT CHECK(length(presentation_id) = 64), token BLOB, expires_at INTEGER, PRIMARY KEY(session_id, presentation_id))` when sessions are durable. Entries are not replicated across cluster nodes; a client that lands on another node gets "unknown" and presents again.

**DPoP.** Confirmed: a proof (about 6.5 KB) travels in the request body. In the kernel it is already a structured request member (`dpop_proof` in `platform/chio-http-core/src/authority.rs:1047` [V]; that no HTTP path reads it from a header is [I], WS5 to confirm on the middleware side). `DpopProofBody.agent_key: PublicKey` (`dpop.rs:104` [V]) becomes `agent: KeyId`, and the sender constraint at `dpop.rs:507-508` compares key ids against `capability.subject`. The full subject key is resolved from the session's `KeySet`, filled at presentation, so it is sent once per session and not once per proof.

---

## 2. Floors, hybrid boot and the self-quote gate

Delete, with no replacement:

- `KernelCryptoFloor`, `kernel_signing_backend` (both cfg variants), `KernelSigningBackendError`, `SignedHybridReceipt`, `sign_receipt_body_hybrid_canonical` (`receipt_support/signing.rs:21-75, 166, 246, 386-474`). The one useful thing in the last function, returning the shared canonical bytes with the receipt, moves into `sign_receipt_body`.
- `HybridSigningConfig`, `capability_crypto_floor`, `receipt_crypto_floor` and the two floor-mapping functions (`kernel/kernel_struct.rs:337-392, 677`), `with_hybrid_signing_backend`, `SharedSigningBackend`, `receipt_signing_crypto_floor` (`kernel/signing_authority.rs:107-160, 165-213`), `set_capability_crypto_floor`.
- `boot.rs` in full: `load_kernel_signing_backend_after_self_quote`, `KernelSelfQuoteVerifier`, `KernelSelfQuoteOutcome`, `KernelBootError`.
- `guards/chio-policy/src/crypto_floor.rs` and the `crypto_floor` policy field.
- Floor parameters in `kernel/chio-kernel-core/src/capability_verify.rs` (36 references), `evaluate.rs` (24; `evaluate_with_crypto_floor` collapses into `evaluate`), `kernel/chio-kernel-browser/src/pure.rs:101, 117, 224`, `kernel/chio-kernel-mobile/src/lib.rs:442, 690`, `platform/chio-store-sqlite/src/receipt_store/support/receipt_verify.rs:103, 137`, `platform/chio-http-core/src/receipt.rs:381`, and `compliance_certificate.rs` (31). 59 files under `crates/kernel` reference a floor [V, grep]. Verification becomes `receipt.verify(&trusted_key)`.
- Cargo feature `pq` on `chio-kernel` (`Cargo.toml:38`) and the four `required-features = ["pq"]` test targets.

**The self-quote gate: remove it from the kernel.** Three reasons. First, it is not key release: the function receives the PQ seed as an argument (`boot.rs:183-189` [V]), so the secret is already in process memory when the quote is checked. Second, it binds the quote to `kernel_classical_pk`, which no longer exists, and it gates only the PQ half. Third, the quote chain is classical ECDSA from the TEE vendor, so gating a post-quantum key on it would make the PQ key's availability depend on the scheme being retired.

What replaces it is attested key release at the custody boundary, where it actually prevents something: the KEK source or remote signer releases the seed or signs only for an attested workload (KMS key policy conditions, an HSM partition policy). The kernel's part is to publish its Receipt key id in `report_data` so a verifier can check that the key lives in a TEE; that binding (`expect_report_data`) belongs to `chio-attest-verify` and WS6. WS2 keeps one hook: `CustodyKeySource` receives an optional attestation document to forward.

---

## 3. What gets deleted (beyond section 2)

- `Ed25519Backend` use in my crates (`kernel/chio-kernel-browser/src/pure.rs:169, 201`; `kernel/chio-kernel-mobile/src/lib.rs:505`; `kernel/signing_task.rs:52`; `kernel/signing_authority.rs:19`), and `LocalCapabilityAuthority` versus `GovernedCapabilityAuthority` as two types: one `CapabilityAuthority` over `Arc<dyn Signer>`.
- `ed25519-dalek` dependency of `chio-wasm-guards` (`Cargo.toml:45`) and of `chio-cli` guard signing; `signed_module_message` raw-byte path replaced by `verify_wrapped` under `chio.wasm-module.v1`.
- `Ed25519RootSigner`, `Ed25519RootVerifier`, `ED25519_SIGNATURE_LEN`.
- `load_or_create_authority_keypair`, `rotate_authority_keypair`, `authority_public_key_from_seed_file`, `write_authority_seed_file` (plaintext seed files), `AuthoritySeedHandoff.seed_hex` (replaced by a sealed key file).
- Environment-variable and `"generate"` key provisioning in `chio-tee` and `chio-revocation-oracle`.
- `ed25519:` prefix on `tenant_sig` in capture frames; the field becomes a plain `Signature`.
- Docs: `docs/security/kernel-signing-authority.md` (rewrite around `KernelAuthorities`), the "legacy v1" migration section of `issuer-lifecycle.md`, the "Seeds remain plaintext" statements, the floor paragraph in ADR-0018.

---

## 4. Change list

Phase A lands before WS1's primitive swap and removes every algorithm-specific line from WS2 crates while Ed25519 is still underneath. Phase B is WS1's swap. Phase C is what only makes sense at ML-DSA sizes. The workspace compiles after every item.

| # | Item | Crates and anchors | Size | Depends on |
|---|---|---|---|---|
| A1 | Delete floors, hybrid boot, self-quote gate, `pq` feature (section 2) | chio-kernel, chio-kernel-core, -browser, -mobile, chio-policy, chio-store-sqlite, chio-http-core | M | none |
| A2 | Close the fixed-size frontier: replace `to_bytes()` / `from_bytes(&[u8; 64])` / `public_key_bytes()` / `ed25519_bytes()` / `is_weak_ed25519` with opaque `PublicKey` / `Signature` values and serde | the 55 files of section 8; notably `chio-revocation-oracle/src/signer.rs`, `chio-tee/src/capture.rs:172-190`, `chio-tee-frame/src/schema.rs`, `chio-signing-remote/src/lib.rs:73-74`, keyring `event.rs:549` | M | none |
| A3 | Route raw `ed25519_dalek` sites through core: guard module sign and verify | `chio-wasm-guards/src/manifest.rs:270-335`, `wiring.rs:114`, `chio-cli/src/guards/sign.rs` | S | none |
| A4 | `KernelAuthorities` and `RoleSigner`; replace `config.keypair` (46 non-test lines in chio-kernel; `KernelConfig {` is built in 20 non-test and 84 test files, so provide `KernelAuthorities::derive(&seed)` and `KernelConfig::for_tests(seed)`) | `kernel/kernel_struct.rs:248`, `kernel/construction.rs:248-284`, rows 1-10, 13, 16 of the table | L | role column (WS1) |
| A5 | Convert remaining `&Keypair` signers to `&dyn Signer`: checkpoint builders, swarm authority, manifest, capture frames, store authority, revocation oracle, active response | `evidence_verify/builders.rs:8`, `chio-swarm-authority/src/verifier.rs`, `chio-manifest/src/lib_parts/part_01.inc:575`, `chio-store-sqlite/src/authority.rs`, `receipt_store/support/checkpoint_validate.rs:1166-1183` | M | WS1 `Signer` name (or do it on `SigningBackend` and rename) |
| A6 | Key ids: lift `KeyId` use into artifact bodies and identifiers; `chio_keys` table; recreate schemas (section 1.8) | chio-kernel, chio-store-sqlite, chio-control-plane, chio-cli (about 340 lines) | L | WS1 `KeyId` and body fields |
| B | **WS1 swap**: `Keypair`, `PublicKey`, `Signature` become ML-DSA. After A1 to A6 nothing in WS2 crates should need editing except fixtures and size constants | core | - | WS1 |
| C1 | Signing queue workers; delete `reconfigured_with_backend`; benches | `kernel/signing_task.rs`, `kernel/chio-kernel/benches` | S | B |
| C2 | Checkpoint body (`signer`, `receipt_signers`, `log_id`), mixed-signer rule, shared witness statement and cosignatures on receipt-log checkpoints, hourly sealing task and `seal` column | core `receipt/checkpoint.rs` (WS1 type), `evidence_verify.rs`, store `checkpoint_projection.rs:674-690`, keyring `checkpoint.rs` | L | A5, A6 |
| C3 | Keyring: core `KeyId`, delete `algorithm` members, mandatory `RootSeal` on key-log checkpoints with pinned `RootPublicKey` in `KeyLogPolicy`, single fenced signature, `impl Signer`, drop Ed25519 checks, re-size `MAX_CANONICAL_RECORD_BYTES` (1 MiB, lib.rs:57) and `MAX_WITNESS_SIGNATURES` (64) against ML-DSA sizes | chio-keyring | M | B |
| C4 | Remote signer for ML-DSA; Vault/OpenBao retarget; `AwsKmsSigner`; `Pkcs11Signer` | chio-signing-remote | M + M + M | B, WS1 empty-context decision |
| C5 | Sealed key files and sealed SQLite seed; `CustodyKeySource`; delete plaintext paths | chio-control-plane (`lib.rs:471-527`, `signing_custody.rs`, `keyring_runtime.rs:1288-1530`), chio-store-sqlite `authority/`, chio-active-response-authority `runtime.rs`, chio-tee `main.rs` | L | WS4 if the KEK is wrapped asymmetrically |
| C6 | Authority replication chain: key ids in transitions, keys once in the snapshot, new limits | `kernel/chio-kernel/src/authority/replication.rs`, store `authority/replication.rs` | M | A6 |
| C7 | Size caps: regenerate every length `CHECK` and every `MAX_*_BYTES` constant from measured maxima | chio-store-sqlite `*.sql`, kernel `caller_delivery.rs` (`MAX_AUTHORIZATION_BYTES`, `MAX_REPORT_BYTES`) | M | B |
| C8 | CLI `chio key *`, flag renames, offline `receipt verify` | chio-cli | M | C5 |
| C9 | Docs rewrite (section 3) | docs/security, docs/adr | S | all |
| C10 | Capability presentation route and DPoP by key id (section 1.10) | new `kernel/chio-kernel/src/capability_presentation.rs`; new table in chio-store-sqlite; `protocol/chio-tower/src/evaluator.rs:323-332`; `platform/chio-http-core/src/authority.rs`; `kernel/chio-kernel/src/dpop.rs:86-104, 507-508` | M | A6, WS1 `KeyId` and `KeySet`; WS5 for SDK and middleware |

A1, A2 and A3 can start today and in parallel. A4 is the critical path.

---

## 5. Verification

- **V1 Role exhaustiveness.** A const assertion that every registry entry has a role, plus a test that walks the registry and checks `RoleSigner` refuses each schema under every other role.
- **V2 Per-artifact round trip and negatives** for each row of section 1.2: sign, verify; bit flip in body and in signature; wrong role key; right key with a different registered schema id (must fail through the wrapper); unregistered schema id (existing `wrapper_refusals.rs` pattern).
- **V3 Known answers.** ML-DSA primitive vectors are WS1's (NIST ACVP). WS2 adds artifact-level vectors generated with the deterministic signing variant: one fixed seed per role, fixed bodies, expected wrapper bytes and signatures, checked into `tests/bindings/vectors` for WS5.
- **V4a Unsealed suffix.** An unsealed `Revoke` is honoured and reported as pending seal; an unsealed `Rotate`, `Genesis` or `Recover` is not honoured; an unsealed event that would reinstate a revoked key or extend `verify_until` is ignored; after sealing, status reads "revoked, sealed".
- **V4 Checkpoints.** A key-log checkpoint or sealed head without a seal, with a seal under an unpinned root key, or with a seal over a different wrapper digest is refused; a C2SP cosignature never satisfies the witness threshold. Property tests: inclusion and consistency proofs for random batch sizes; a checkpoint spanning a receipt-key rotation verifies; a checkpoint listing a receipt signer that was not active is refused; equivocation evidence is produced for two checkpoints at one sequence. Existing fixtures in `core/chio-core-types/src/merkle_fixtures.rs` are hash-only and must stay byte-identical.
- **V4b Presentation.** Same token twice returns the same id; id from session A is unknown in session B; unknown, malformed, expired and revoked-after-presentation ids each deny with their own error and a denial receipt; a raw token in the header is refused; oversize body, depth and key-table limits refuse; a DPoP proof whose `agent` key id differs from the capability subject is refused.
- **V5 Size budget.** A test builds the maximum-size instance of each stored artifact and asserts it fits its SQLite `CHECK` and its `MAX_*_BYTES` constant, with the numbers printed for WS1.
- **V6 Remote signer contract.** Mock HTTP signer tests: wrong key id, wrong version, signature from another key, oversize response, exempt-format refusal. One opt-in integration test each against OpenBao (container) and a PKCS#11 3.2 software token.
- **V7 Custody.** Sealed key file: wrong KEK, swapped role in AAD, truncated ciphertext all refuse; a `strings`-style scan of a freshly written authority database and WAL finds no seed bytes.
- **V8 Determinism audit.** Tests that assert byte-equal signatures across two signers (`chio-revocation-oracle/src/signer.rs`, `signatures_are_deterministic_for_a_fixed_seed`; `dpop.rs:621`) are rewritten to assert mutual verification. Replay paths must compare stored envelopes, never re-sign.
- **V9 Formal artifacts.** `kernel/chio-kernel-core/src/kani_public_harnesses.rs:336` models `sign_bytes`; update to the new trait. `formal/lean4/Chio/Chio/Core/Receipt.lean` and `Capability.lean` mention signatures [I: matched by grep, not read]; WS7 confirms they are abstract over the scheme.
- **V10 Gates.** CI grep over WS2 crates: zero hits for `ed25519`, `Ed25519`, `dalek`, `SigningAlgorithm`, `signing-wrapper.v1`, a literal `88` or `152` wrapper length, `CryptoFloor`, `crypto_floor`, `Hybrid`, `hybrid`, `self_quote`, `seed_hex`, `P256`, `P384`. `deny.toml` bans for `ed25519-dalek`, `curve25519-dalek`, `ed25519`, `p256` (it currently carries duplicate-version skips for them at lines 301-309, 509) are WS7's.
- **V11 Performance.** Bench in `kernel/chio-kernel/benches`: receipts per second per worker and p99 added latency on the evaluate path, on the pure-Rust and the native ML-DSA implementation.

---

## 6. Risks and open questions

Decisions made here, with the risk each carries:

1. **Key ids replace embedded keys.** A verifier with only a receipt and no key source cannot verify. Accepted: a verifier needs a trusted key anyway. The evidence bundle carries keys once.
2. **Per-receipt signatures, no archive compaction.** Storage grows by about 4.6 KB as a BLOB (6.2 KB as text) per receipt. Accepted; revisit on measurement.
3. **Self-quote gate removed.** A weak control disappears before WS6's attested release replaces it. Mitigation: land the `CustodyKeySource` attestation hook in C5 and say so in the docs.
4. **HKDF-derived role keys in the local profile.** One root seed compromise still yields every role key. Accepted for single-node and development; production profiles use independent keys.
5. **Checkpoint key differs from receipt key.** The store's same-signer rule is replaced by a key-log lookup, which adds a dependency from the receipt store on key-log state. Mitigation: `receipt_signers` in the signed body keeps verification self-contained.

Open questions, with recommended answers:

| Question | Recommendation |
|---|---|
| Seal cadence | One hour, clean shutdown, and on demand before export. A crash loses at most one interval of hedge coverage, not of ML-DSA coverage |
| ML-DSA context string | Settled: empty. Any other answer breaks KMS, Vault and aws-lc-rs signing without external mu [W] |
| Hedged or deterministic signing | Hedged everywhere; deterministic only in vector generation. Browser and mobile kernels must fail closed if the RNG is unavailable rather than fall back |
| ML-DSA stack use in wasm and mobile kernels | Unknown: not measured (no builds allowed). WS5 should measure peak stack for `chio-kernel-browser` signing before committing to in-wasm signing |
| Does `KernelCheckpoint` gain a time-based trigger | Batch size default is 100 receipts (`kernel_struct.rs:679`). A low-volume log leaves receipts unanchored. Recommend a maximum checkpoint age; check ADR-0008 first (not read) |
| DPoP and capability transport | Settled by size: a proof carries a 6.2 KB signature and cannot ride in an HTTP header. WS4/WS5 move DPoP proofs and capability tokens to the request body |
| Rust PKCS#11 3.2 bindings | Not checked. If no maintained crate exposes `CKM_ML_DSA`, ship C4 without `Pkcs11Signer` and cover HSMs through the HTTP signer |
| Azure | No managed ML-DSA [W]. Document OpenBao or an HSM as the supported path |
| Is the AWS KMS ML-DSA implementation inside the FIPS 140-3 boundary | Unverified [W]. Do not claim it |

Genuine unknowns I did not resolve by reading: the bodies of the control-plane artifacts in row 34; whether the Merkle leaf is the full signed envelope (inferred from naming); `chio-kernel`'s 180 files that name `Keypair` include 144 test files whose fixtures hard-code Ed25519 vectors, and their regeneration cost is not estimated here.

---

## 7. Interfaces to other workstreams

**Needs from WS1 (core suite and types):**

- `Signer` trait as in 1.1; `Keypair` keeping `generate`, `from_seed(&[u8; 32])`, `from_seed_hex`, `seed_hex`, `public_key`, `sign_wrapped`, `sign_exempt`.
- Core `KeyId`, and artifact bodies that carry it: receipt `signer`, checkpoint `signer` and `receipt_signers`, capability `issuer`, `subject`, `delegator`, `delegatee`; `KeySet` for unsigned key side tables.
- Pure ML-DSA, empty context, message = wrapper; hedged by default with a deterministic variant for vectors.
- `role` column in the signed-artifact schema registry.
- Wire labels `pk1.` / `sig1.` / `rpk1.` / `rsig1.` and the size table (received).
- `RootKeypair`, `RootSeal`, `verify_sealed`, and item 8a (`authority_role` column and `registered_wrapper_schema_role`). WS2 supplies the role enum of section 1.1 plus `RootSeal`, and the assignment in the last column of the table in 1.2.

**Needs from WS4:** the KEK wrapping primitive if a custody key must be wrapped to a recipient (ML-KEM); confirmation of DPoP transport limits.

**Needs from WS6:** attested key release and the `report_data` binding of the Receipt key id that replaces the self-quote gate; device-key guidance for Secure Enclave and Android Keystore ML-DSA.

**Provides to WS3 (federation):** `RoleSigner`, the shared witness statement and roster machinery for federation checkpoints, the sealed key file format for member keys, the remote-signer backends.

**Provides to WS5 (SDKs, spec, vectors):** artifact-level vectors (V3), the offline verification bundle of section 1.4, `chio.key-file.v1` and `chio.public-key.v1`, the CLI surface, the remote signer wire contract.

**Provides to WS7:** the grep gate list (V10), the size-budget test (V5), the phase A / B / C ordering, and the per-crate counts below.

---

## 8. Counts per crate

From `git grep -l` on arc `origin/main`, scoped per crate. "Non-test" excludes `tests/`, `*_tests*`, `test_support`, `benches`, `fixtures`. "Frontier" is the fixed-size or algorithm-named surface of item A2.

| Crate | `Keypair` files (non-test / all) | `SigningBackend` non-test | Floor files | Frontier files (non-test / all) |
|---|---|---|---|---|
| kernel/chio-kernel | 36 / 180 | 18 | 50 | 10 / 22 |
| kernel/chio-kernel-core | 3 / 12 | 2 | 7 | 2 / 4 |
| kernel/chio-kernel-browser | 1 / 5 | 0 | 1 | 0 / 0 |
| kernel/chio-kernel-mobile | 1 / 4 | 0 | 1 | 0 / 0 |
| kernel/chio-swarm-authority | 3 / 5 | 0 | 0 | 1 / 1 |
| security/chio-keyring | 2 / 17 | 13 | 0 | 2 / 5 |
| security/chio-active-response-authority | 2 / 4 | 1 | 0 | 0 / 0 |
| trust/chio-signing-remote | 2 / 2 | 3 | 0 | 1 / 1 |
| trust/chio-revocation-oracle | 2 / 2 | 0 | 0 | 1 / 1 |
| platform/chio-store-sqlite | 19 / 133 | 2 | 8 | 3 / 4 |
| platform/chio-control-plane | 51 / 199 | 15 | 6 | 3 / 5 |
| platform/chio-manifest | 2 / 7 | 0 | 0 | 0 / 0 |
| guards/chio-wasm-guards | 2 / 6 | 0 | 0 | 2 / 7 |
| guards/chio-policy | 0 / 1 | 0 | 5 | 0 / 0 |
| trust/chio-tee | 4 / 5 | 0 | 0 | 2 / 3 |
| trust/chio-tee-frame | 2 / 2 | 0 | 0 | 2 / 2 |
| products/chio-cli | 45 / 113 | 1 | 0 | 8 / 11 |

Workspace total: 472 non-test files and 1,519 files overall name `Keypair`.

**Choke points, where one change propagates without touching callers:**

1. `Keypair` in `core/chio-core-types/src/crypto.rs:144-215`: keeping its method names and the 32-byte seed keeps about 1,450 of the 1,519 files source-compatible.
2. The artifact `sign` functions in core types (28 functions, 12 files): changing the parameter to `&dyn Signer` needs no call-site edit where callers pass `&keypair`.
3. `KernelConfig.keypair` (`kernel/kernel_struct.rs:248`): a `derive(&seed)` constructor confines the 104 construction sites to a one-line change each.
4. `CheckpointSigningContext` (`evidence_verify/builders.rs:8-11`): the single entry for every checkpoint signature in kernel and store.
5. `verify_wrapped` / `verify_message` (`crypto.rs:972-1049`): every verification in scope already funnels through these, so removing floors does not add a second verify path.

---

## 9. Conflicts with WS1

Everything above is aligned to WS1's suite. What changed in this plan to get there, and what remains open:

| Topic | Earlier WS2 position | Now | Status |
|---|---|---|---|
| Wrapper | 88 bytes, SHA-256 | v2, 152 bytes, SHA-512; length and prefix are imported constants | Resolved, no design impact: still under every KMS raw-message limit |
| Parameter set | Sizes for 65 with 87 in brackets | ML-DSA-87 | Resolved |
| SLH-DSA | Optional extra witness-roster cosigner | Mandatory `RootSeal`, own type and role, never a witness | Resolved; adds the sealing task, a `seal` column, a pinned root key in every trust anchor set, and `RootKeypair` custody |
| Algorithm label | Kept `algorithm` in key-log events and key files | Deleted everywhere; key files carry `kind` only | Resolved |
| `KeyId` | Lift the keyring derivation | WS1's core derivation replaces it; hex text in SQLite | Resolved |
| C2SP ML-DSA-44 | Rejected | Third-party evidence, not counted toward quorum | Same outcome |

**Settled by orchestrator ruling (2026-12-11): revocation is effective without a seal; enrolment and rotation are not.** The conflict was that sealing every key-log checkpoint makes rotation and revocation wait on the SLH-DSA root key, which this plan keeps offline because no managed KMS offers SLH-DSA-SHA2-256s; rotation activation is fenced on a witnessed checkpoint (`router.rs:586-664` [V]). The rule now is:

- `Genesis`, `Rotate` (activation of a new key) and `Recover` take effect for a verifier only when the key-log checkpoint that contains them carries a valid `RootSeal`. They are root-key ceremonies.
- `Revoke` (and `Retire`, `AbortRotation`, which also only remove authority) takes effect at once on its ML-DSA-87 signature and witnessed checkpoint, with no seal.
- **One-way.** Nothing without a root seal can reinstate a revoked key, shorten a revocation, or extend a `verify_until`. The unsealed path can only reduce authority. In `KeyLogState::replay` (state.rs:561) this is a check that every event in an unsealed suffix is authority-reducing; any other event in an unsealed suffix is ignored until sealed.
- **Folding.** Unsealed revocations are included in the next sealed key-directory root. `KeyStatus::Revoked` gains a seal state, and verifiers and `chio key inspect` report "revoked, sealed" or "revoked, pending seal".
- The same split applies to the SQLite capability authority chain: `issuer-revoke` and `issuer-retire` are unsealed and immediate; `issuer-rotate`, `issuer-recover` and `replication-init` need the seal.

**Residual risk, stated plainly.** An attacker who breaks ML-DSA can forge revocations and so deny service by revoking live keys. They cannot enrol or reinstate a key. Recovery is a sealed re-enrolment under the root key. This is accepted: a forged revocation stops work, a forged enrolment would forge everything.

**Confirmed (orchestrator): `KeySet` plan stands.** With `subject`, `delegator` and `delegatee` as key ids, the kernel can no longer verify a DPoP proof or a delegation link from the token alone: `chio-kernel-core` evaluation needs a `KeySet` for agent keys on every request. WS2 plans for the unsigned `keys` side table travelling with the request (re-hashed into a `KeySet`), and a bounded per-session cache keyed by `KeyId` so the 2,592-byte key is sent once per session, not once per call.
