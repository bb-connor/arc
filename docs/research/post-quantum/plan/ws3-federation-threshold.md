# WS3: Federation - threshold authorization, key distribution, envelopes, iroh

Plan against arc `origin/main` (`2949907fc5`). Paths are relative to the arc repo root.

Evidence tags: **[V]** read by me at the cited line on `origin/main`. **[Vd]** read by a delegated reader at the cited line, not re-read by me. **[I]** inferred. **[W]** web source opened and read on 2026-12-11. **[Ws]** search snippet or secondary source only.

Abbreviations: `FED` = `crates/trust/chio-federation/src`, `FA` = `crates/trust/chio-federation-authority`, `FS` = `crates/platform/chio-store-sqlite/src/frost_store`, `CP` = `crates/platform/chio-control-plane/src/trust_control`, `IR` = `crates/trust/chio-federation-transport-iroh`, `MNT` = `crates/products/chio-cli/src/cli/chio/dispatch/pheromone/iroh_mount.rs`.

---

## 0. Decisions in one screen

1. FROST is replaced by a **quorum certificate**: exactly `t` independent ML-DSA signatures by distinct roster members over one domain-separated authorization body. No threshold cryptography.
2. The verifier pins a **genesis roster digest per scope** and walks a hash chain of rosters. Each successor roster is accepted by all of its own members and authorised by a quorum certificate from the predecessor's rotation authority. The single-key "roster authority" is deleted.
3. DKG, share sealing, nonce custody and the two-round coordinator are deleted outright. No confidential key distribution remains in federation, so WS3 uses **no ML-KEM** outside TLS.
4. The slot and epoch anchors (external compare-and-swap, exactly-once) are kept unchanged in logic. They are what gives replay protection today, not FROST.
5. iroh stays, upgraded to 1.7.x on aws-lc-rs with an ML-KEM-only key-exchange list, and peer authentication moves to an application-layer mutual ML-DSA handshake bound to the TLS exporter. The Ed25519 endpoint id becomes a dial address. Removal is the documented fallback (section 5.5).

---

## 1. What Chio relies on from FROST today

### 1.1 Facts

- The authorization body is `FrostAuthorizationBodyV1` (`FED/frost/types.rs:72`) [V]. It binds: domain, ladder action class and contract digest, `quorum_n`/`quorum_m`/`quorum_scope`, `scope_id`, `resource_id`, `resource_version`, `resource_fence`, `action_digest`, `roster_digest`, `key_epoch`, `issued_at`, `expires_at`. `authorization_id` is SHA-256 over a prefixed canonical preimage of all other fields (`types.rs:114`) [V].
- Every share signs the 88-byte signing wrapper over the canonical body under schema `chio.frost.authorization.v1` (`types.rs:144`; wrapper layout `crates/core/chio-core-types/src/crypto/wrapper.rs:1-7`) [V].
- Seven actions are registered; an eighth (`AdjudicationPanelDecision`) is reserved and disabled (`FED/frost/registry.rs:176,186`) [V]. Quorums are constants: 2-of-3 for settle-commitment, clearing-round-finalize, channel-close, pouncer-revoke-credential, passport-revoke; 3-of-5 for sanction enforcement and roster-rotate (`registry.rs:190-238`) [V].
- A roster must have `threshold`/`participant_count` equal to the registered quorum of every domain it allows (`FED/frost/roster.rs:250-279`) [V]. So every roster is 2-of-3 or 3-of-5. **Realistic sizes are n = 3 and n = 5.** Tests use the same (`tests/frost_roster.rs:57-58`, `FA/src/frost_ceremony/sealing/tests.rs:40`) [Vd].
- **Verifiers do not pin the group key.** They pin a `FrostArtifactTrustStore` of three single-key Ed25519 roles: Roster, EpochAnchor, AuthorizationSlotAnchor (`FED/frost/trust.rs:67`, `:97`) [V]. The group key arrives inside a roster signed by the roster authority and is checked against the epoch checkpoint (`FED/frost/verify.rs:543-608`) [V].
- Execution-time verification (`verify.rs:610-641`) checks: body matches the caller's expectation, validity window, roster is the anchored current epoch, roster binding, **slot is Completed at the external anchor with the exact canonical proof blob**, then the group signature (`verify.rs:958-971`, raw `frost_ed25519`) [V].
- Historical verification (`verify.rs:643-754`) needs only the proof, the historical roster, and the bound/completed slot checkpoints. It has no upper time bound [V].
- Replay protection is the slot: `slot_id = H(domain, scope_id, resource_id, resource_version, resource_fence)` (`verify.rs:756-766`, `:973-981`), with anchor states Bound, Completed, Burned (`verify.rs:114-118`) [V].
- Rotation (`FED/frost/rotation.rs:164-274`) requires: a `RosterRotate` authorization of the 3-of-5 class, epoch + 1, predecessor digest match, checkpoint sequence match, a session-burn summary with zero live sessions, an advancing activation fence, and **a new group key** (`rotation.rs:260-262`) [V]. There is no share refresh that keeps the group key.
- `verify_frost_epoch_advance` does not compare the rotation authorization's own `scope_id` or `roster_digest` with the roster being replaced; a grep for those accessors in `FED/frost` and `FS/rotation*.rs` found none [I]. A 2-of-3 roster cannot allow `RosterRotate` (quorum mismatch), so it must be rotated by some 3-of-5 roster, and that relation is not bound in the code I read.
- Nothing on chain verifies the group signature: `chio-settle` stores only `frost_roster_digest` and `frost_key_epoch` (`crates/economy/chio-settle/src/channel/rail.rs:57-64`) [Vd].

### 1.2 Load-bearing versus incidental

| Property | Status | Evidence |
|---|---|---|
| No action executes without `t` of `n` roster members agreeing | **Load-bearing** | registry, `verify_roster_binding` (`verify.rs:816-843`) |
| Offline and historical verification from static artifacts | **Load-bearing** | `verify.rs:643-754`; `chio-credit` replay (`lifecycle/replay.rs:1033-1069`) [Vd] |
| Exactly-once per resource version and fence | **Load-bearing**, supplied by the slot anchor, not by FROST | `verify.rs:845-929` |
| Epoch binding and rotation authorised by the old quorum | **Load-bearing** | `rotation.rs:164-274` |
| No single party ever holds the full key (`key_origin = DistributedDkg`, `roster.rs:240`) | Load-bearing as a goal; trivially true when each member owns its own key | |
| One 64-byte signature | **Incidental.** The proof is stored as a blob at the anchor and referenced elsewhere by digest (`EconomicFrostBindingV1`, `crates/core/chio-core-types/src/economic_continuity.rs:206-211` [Vd]) | |
| One stable group public key that verifiers pin | **Not a property Chio has.** Verifiers pin authority roots; the group key must change at every rotation | `trust.rs`, `rotation.rs:260` |
| Signer privacy (which `t` signed is hidden) | **Incidental.** The coordinator picks the first `t` by sorted id (`FA/src/frost_coordinator.rs:62-101` [Vd]); nothing consumes anonymity | |
| Proactive share refresh | Absent | |

One weakness the migration should fix rather than port: today the whole threshold rests on two single keys. Whoever holds the roster-authority key and the epoch-anchor key can publish a roster with a group key they control, and `verify_for_execution` accepts it, because it checks the roster signature and the checkpoint but never the rotation chain [I from `verify.rs:543-641`].

---

## 2. The replacement

### 2.1 Options

**(b) Threshold ML-DSA. Rejected.** Every scheme is 2026 research. Mithril ("Efficient Threshold ML-DSA", ePrint 2026/013, USENIX Security '26) supports at most 6 parties, takes about 6 rounds on average, has a Go proof of concept using floating point, no identifiable abort, and pending patents [W]. Quorus 2.0, Beskar and Triptych are preprints dated 2026-11-27 to 11-29 [W]. A related line of work (TALUS) had a key-recovery attack on an earlier version [W]. The Rust crates are an ML-DSA-44-only crate with 314 downloads, an "academic-grade prototype", and one self-reported audit with no report located [W]. NIST IR 8214C was finalised 2026-01-20; submissions are due 2027-03; the stated outcome is a characterisation report, with no standardisation date [W]. Nothing here is acceptable in a trust path.

**(c) Hash-based aggregation. Rejected.** leanSig and leanMultisig state they are unaudited and not for production; the aggregation proof system (WHIR) is research-grade with 62-bit quantum soundness; parameters changed on 2026-11-24; signing is stateful [W]. Built for thousands of signers; Chio has five.

**(d) Other lattice threshold schemes (Threshold Raccoon, Ringtail, Hermine). Rejected.** Non-standard signatures needing a custom verifier, no audited implementation [W].

**(a) Quorum certificate. Chosen.** It uses only FIPS 204 sign and verify. Its security argument is one line: forging a certificate needs `t` forgeries under distinct honest keys.

### 2.2 Honest cost of (a)

WS1 fixes ML-DSA-87 for every signature: public key 2,592 B, signature 4,627 B (FIPS 204 via RFC 9964 Table 1 [W]).

| Object | FROST today | ML-DSA-87 raw | As `sig1.`/`pk1.` base64url |
|---|---|---|---|
| Certificate signatures, 2-of-3 | 64 B | 9.3 KB | 12.3 KB |
| Certificate signatures, 3-of-5 | 64 B | 13.9 KB | 18.5 KB |
| Roster body, n = 3 or 5 (key ids only) | ~0.3 KB | under 1 KB | under 1 KB |
| Roster link, n = 3 (3 keys + 3 acceptances) | n/a | 21.7 KB | 28.9 KB |
| Roster link, n = 5 (5 keys + 5 acceptances) | n/a | 36.1 KB | 48.1 KB |

All fit the existing 1 MiB signed-ingress cap (`CP/json_ingress.rs:171-177`) [Vd].

- **Verification:** about 95 µs per ML-DSA-87 verify with AVX2, about 290 µs portable (estimate from pq-crystals Skylake cycle counts: 280k and 872k cycles) [W]. A 3-of-5 certificate verifies in about 1 ms portable. A cold chain walk costs one roster (5 verifies) plus one rotation certificate (3 verifies) per epoch, cached by digest afterwards.
- **Signer privacy is lost.** The certificate names who signed. No code depends on anonymity; accountability is a gain.
- **Certificates are not unique.** Different `t`-subsets, and hedged ML-DSA, give different valid certificates for one body. `authorization_id` (a hash of the body) stays the stable identity; the slot anchor's Completed checkpoint fixes the one canonical blob, as it does today (`verify.rs:909-927`).
- **The threshold becomes a number in the roster**, enforced by the verifier, not by key structure. Roster authenticity therefore carries the whole design. Section 2.5 makes it rest on quorums and a pinned hash, not on a single key.
- **Pinned identity:** `genesis_roster_digest` per scope replaces the roster-authority key.

### 2.3 Naming

`FED/quorum.rs` already exists (listing-observation quorum reports, `quorum.rs:1-70`) [V]. The new module is `chio_federation::quorum_cert`. Type prefix `Quorum…`. Wire prefix `chio.quorum.` replaces `chio.frost.` in every surviving schema id, domain id and digest prefix. The ladder field value `"frost-quorum"` (`registry.rs`, `FED/bilateral_verifier/cosign.rs:430`) [V] becomes `"quorum-certificate"`.

### 2.4 Authorization body and certificate

```rust
// chio.quorum.authorization-body.v1 - field set unchanged from types.rs:72
pub struct QuorumAuthorizationBodyV1 { schema, authorization_id, domain, ladder_action_class,
    ladder_contract_digest, quorum_n, quorum_m, quorum_scope, scope_id, resource_id,
    resource_version, resource_fence, action_digest, roster_digest, key_epoch,
    issued_at, expires_at }

// chio.quorum.authorization.v1
pub struct QuorumAuthorizationV1 {
    pub schema: String,
    pub body: QuorumAuthorizationBodyV1,
    pub signatures: Vec<QuorumMemberSignatureV1>,
}
pub struct QuorumMemberSignatureV1 { pub member_id: String, pub signature: Signature /* WS1 */ }
```

**Signed message, identical for every member:** WS1's 152-byte wrapper v2 over `("chio.quorum.authorization.v1", canonical(body))`, signed with `Signer::sign` (pure hedged ML-DSA-87, empty FIPS 204 context). Signatures are `sig1.` base64url strings. The member id is not in the message: roster keys are unique, so a signature is attributable to exactly one seat, and identical bytes keep collection trivial. Cross-roster and cross-epoch replay is blocked because the body carries `roster_digest` and `key_epoch`; cross-action replay because it carries `domain`, `action_digest` and the resource triple.

**Signer identification: `member_id` strings, not a bitmap.** Rejected a bitmap: signatures are 3.3 KB each, so saving a few bytes buys nothing, and ids are self-describing in audit.

**Verification rule (`verify_quorum_signatures(proof, roster)`), fail closed on any deviation:**

1. `signatures.len() == roster.threshold` exactly. Rejected "at least `t`": it allows padding the anchored blob and gives unbounded verification cost.
2. `member_id` values strictly ascending by byte order. This single pass rejects duplicates and reordering.
3. Every `member_id` is in the roster.
4. Every signature verifies under the public key that the roster's `KeyId` for that member resolves to (section 2.5).
5. No early exit that changes the error on the position of a bad signature (verify all, then decide).

`verify_for_execution`, `verify_historical_evidence` and `verify_historical_completed_authorization` keep their signatures and checks, with step 4 above in place of `verify_group_signature` and a chain-verified roster in place of an authority-signed one. The slot checkpoint drops `aggregate_signature_digest` (`verify.rs:144`); `authorization_blob_digest` already covers the certificate.

**Expiry and replay** are unchanged: `issued_at <= now < expires_at`, clock not behind anchor high-water, slot Completed with the exact blob.

### 2.5 Roster and rotation chain

```rust
// chio.quorum.roster.v1
pub struct QuorumRosterV1 {
    pub schema: String,
    pub roster_digest: String,            // SHA-512("chio.quorum.roster.digest.v1\0" || canonical(all other fields)), 128 hex
    pub authority_scope: String,
    pub scope_id: String,
    pub rotation_scope_id: String,        // scope whose active roster authorises this roster's successor
    pub allowed_domains: Vec<QuorumAuthorizationDomain>,   // sorted, unique
    pub key_epoch: u64,
    pub threshold: u16,
    pub member_count: u16,
    pub members: Vec<QuorumMemberV1>,     // sorted by member_id; key ids unique
    pub predecessor_roster_digest: Option<String>,          // None iff key_epoch == 1
    pub valid_from: u64,
    pub valid_until: u64,
}
pub struct QuorumMemberV1 { pub member_id: String, pub key: KeyId /* WS1: 64 hex */ }

// chio.quorum.roster-link.v1 - what resolvers return and stores keep
pub struct QuorumRosterLinkV1 {
    pub roster: QuorumRosterV1,
    pub keys: Vec<PublicKey>,                        // unsigned side table, exactly member_count, `pk1.` encoded
    pub acceptances: Vec<QuorumMemberSignatureV1>,   // exactly member_count, ascending member_id
    pub rotation: Option<QuorumAuthorizationV1>,     // None iff key_epoch == 1
}
```

- **Key ids in the body, keys beside it.** This follows WS1: signed and hashed bodies carry `KeyId`; full keys travel once in an unsigned side table. The verifier builds a WS1 `KeySet` from `keys`, which re-hashes each key, and requires the set of ids to equal the roster's. Rejected resolving member keys through an external key directory: a historical verifier must be able to check an old certificate from the link alone, with no directory service and no dependence on the directory's own trust root.
- **No suite field.** WS1 has one suite and no run-time agility; a future suite is a new key label and a new roster schema.
- **Trust digests are SHA-512 (ruling by the team lead).** `roster_digest` is a pinned trust digest, and the party that proposes a roster chooses its contents, so it could prepare two rosters with one digest; collision resistance, not second-preimage resistance, is the bound that matters. SHA-512 therefore applies to `roster_digest` everywhere it appears: the genesis pin, `predecessor_roster_digest`, the `roster_digest` field of the authorization body and slot checkpoint, `active_roster_digest` in the epoch checkpoint, and the predecessor and successor digests in the roster-rotate action. The existing 64-hex `validate_digest` (`types.rs`) gains a 128-hex sibling for these fields. `authorization_id`, `action_digest`, `slot_id`, checkpoint digests and the anchored blob digest are content ids and stay SHA-256, as WS1 decided for content hashing.
- **One identifier.** `roster_id` and the signature-covering `roster_digest` (`roster.rs:76-96`) collapse into one digest of the unsigned body. Identity must not depend on randomised signatures.
- **Deleted fields:** `group_public_key`, `suite_id`, `key_origin`, `ceremony_transcript_digest`, `roster_authority_key_id`, `roster_authority_signature`, `verification_share`. From `FrostEpochCheckpointV1` (`roster.rs:340`): `group_public_key_digest`, `active_roster_id`.
- **Acceptance** (proof of possession and consent): each member signs the wrapper over `("chio.quorum.roster-acceptance.v1", canonical({rosterDigest, memberId}))`. All `n` are required. Independent signatures have no rogue-key attack, so this is not needed for soundness; it stops a roster from naming a key its owner never agreed to seat.
- **Rotation authority.** The successor of roster `R` is valid only with a `RosterRotate` certificate whose body has `scope_id == R.rotation_scope_id`, issued by the roster that was active for that scope, and whose action preimage (`FrostRosterRotateActionV1`, `FED/frost/action.rs:116-127` [V], renamed) names `R.roster_digest` and the successor digest. A 3-of-5 governance roster sets `rotation_scope_id` to its own scope. `rotation_scope_id` cannot change across a chain. This binds a relation the current code leaves open (section 1.1).
- **Members may keep a key across epochs.** Rejected the FROST rule that key material must change at rotation: the body binds roster digest and epoch, so reuse is replay-safe, and forcing all members to rekey to add one seat is cost without benefit.
- **Keys are dedicated.** A member key signs only the two `chio.quorum.*` wrapper schemas above. Custody is WS2's keyring; an HSM can hold an ML-DSA key, which it could not do for a FROST share.

**Trust store.**

```rust
pub struct QuorumTrustStore {
    genesis: BTreeMap<String /* scope_id */, String /* genesis roster_digest */>,
    anchors: BTreeMap<(QuorumAnchorRole, String /* key_id */), PublicKey>,   // EpochAnchor, AuthorizationSlotAnchor
}
pub trait QuorumRosterLinkResolver: Send + Sync {
    fn resolve_link(&self, roster_digest: &str) -> Result<Option<QuorumRosterLinkV1>, QuorumRosterResolutionError>;
}
pub fn verify_roster_chain(target_digest: &str, resolver: &dyn QuorumRosterLinkResolver,
    trust: &QuorumTrustStore, cache: &mut VerifiedRosterCache) -> Result<VerifiedQuorumRoster, QuorumVerificationError>;
```

`verify_roster_chain` walks `predecessor_roster_digest` from the target to the pinned genesis digest or a cached verified digest. For each link it checks: digest recomputation, the key side table against the roster's key ids, structural validation (the rules of `roster.rs:166-338` minus FROST decoding), all acceptances, epoch = predecessor + 1, same `scope_id` and `rotation_scope_id`, and the rotation certificate against the chain-verified roster of `rotation_scope_id`. Depth is capped at 4096 links; cross-scope recursion at 2 (a governance scope rotates itself). The role `Roster` in `FrostArtifactAuthorityRole` is deleted.

**What the epoch anchor still does.** A chain proves a roster is legitimate, not that it is the latest. The epoch checkpoint (`chio.quorum.epoch-checkpoint.v1`, ML-DSA-signed by the anchor key) stays as the freshness oracle and the compare-and-swap point. A compromised anchor can now only present an older legitimate roster until its `valid_until`; it can no longer introduce a forged one.

**Root seal (WS1's SLH-DSA-SHA2-256s): not on rosters.** The genesis roster is pinned by SHA-512 digest, which is already hash-based and collision-resistant at the 256-bit level. Sealing later links would need either one SLH-DSA key per member (five 29.8 KB seals per link) or a single root key, and it would not protect what matters: if ML-DSA fell, every action certificate under a genuine roster would be forgeable anyway. What a hash-based seal can protect is **history**. Recommendation: Completed slot checkpoints and epoch checkpoints are appended to a checkpoint chain whose heads carry WS1's root seal at WS2's cadence, so that authorizations completed before a lattice break stay provable. That is an interface request to WS2 (section 11), not a new mechanism here.

**Historical verification.** Unchanged in shape: resolve the link for `body.roster_digest`, chain-verify it, require `issued_at` inside the roster window and `completed_at` inside both windows, verify signatures and the bound and completed slot checkpoints.

---

## 3. Key distribution and ceremony

### 3.1 Deleted outright

No secret is shared, so there is nothing to distribute confidentially. Federation needs no ML-KEM.

- `FA/src/frost_ceremony.rs` (1036 lines), `frost_ceremony/packages.rs`, `frost_ceremony/sealing.rs`, `sealing/keys.rs`, `sealing/tests.rs`, `frost_signer.rs`, `frost_coordinator.rs`; tests `FA/tests/frost_{ceremony,coordinator,signer}.rs`; fixtures `frost-round2-*.json` [Vd for sizes].
- The sealing suite `X25519HkdfSha256ChaCha20Poly1305` (`sealing.rs:14`) and the X25519 sealing key types [Vd].
- `FS/ceremony.rs`, `ceremony/custody_output.rs`, `ceremony/inbox.rs`, `signer.rs`, `signer/persistence.rs`; tables `frost_ceremonies` (`FS/schema.rs:2`) and `frost_round2_acceptances` (`:109`); column `nonce_ciphertext` (`:342`); `FrostCustodyKey` (`FS/mod.rs:50-84`) and both custody AAD schemas [Vd]. After this the store holds no secrets.
- Coordinator states `collecting_commitments` and `package_ready`, routes `commitments`, `package`, `shares` (`CP/frost/coordinator.rs:30-36`) [Vd].
- The DKG coupling in rotation staging (`FS/rotation_validation.rs:127-185`) and signer-tombstone burn checks (`:187-236`) [Vd].

### 3.2 Roster ceremony (pure functions in `FA/src/roster_ceremony.rs`)

1. Each member generates an ML-DSA key in its own custody and publishes `{member_id, public_key}`.
2. A convener calls `propose_roster(config, members) -> QuorumRosterV1`.
3. Each member calls `accept_roster(&roster, expected: &RosterExpectation, signer) -> QuorumMemberSignatureV1`. It refuses unless its own key is at its own seat and scope, threshold, domains, predecessor and window match what its operator configured.
4. `assemble_roster_link(roster, acceptances, rotation) -> QuorumRosterLinkV1` verifies everything it assembles.
5. Epoch 1: operators pin `roster_digest` in verifier configuration and the anchor writes checkpoint 1. Later epochs: collect a `RosterRotate` certificate (3.3), then run the existing stage, anchor-advance, activate machine (`FS/rotation.rs:180-470` [Vd]).

### 3.3 Signature collection: one round

1. The coordinator (leased, as today) builds the body and binds the slot at the anchor.
2. It sends `QuorumSignRequestV1 { body, action_preimage }` to members.
3. Each member, in `FA/src/quorum_signer.rs::authorize_and_sign`, checks: active roster by chain and anchor; own seat and key; `body.validate()`; **`body.validate_action_preimage(preimage)`**; slot is Bound to this `authorization_id`; clock inside the window; and a durable **sign-once record** keyed `(slot_id, member_id)` that refuses a second, different `authorization_id` for the same slot. Then it signs.
4. The coordinator verifies each signature on receipt (a bad signer is identified immediately), takes the `t` lowest valid `member_id`s, assembles, self-verifies, and completes the slot with the blob.

Two changes of substance. Members now see and check the action preimage; today a signer signs body bytes without interpreting the action (`FS/signer.rs:856-867`) [Vd]. The sign-once record replaces nonce custody; it is not needed for key safety, it is equivocation defence if the anchor misbehaves.

Routes become `claim`, `renew`, `signatures`, `complete`, `cancel`. Store states become `collecting`, `certificate_ready`, `completed`, `burned`. The rotation burn summary (`rotation.rs:14-23`) now covers collection sessions of the old epoch only.

---

## 4. Federation envelopes and treaties

Everything below signs through the WS1 signer; no module names an algorithm.

| Artifact | Anchor today | Change |
|---|---|---|
| Bilateral DSSE co-signing | `Ed25519Backend::new` at `FED/bilateral_dsse/sign.rs:66-67,139-140,237`; `decode_ed25519_signature` → `[u8; 64]` at `bilateral_dsse/verify.rs:689`; `alg != "ed25519"` at `verify.rs:312-315,540-543` and `bilateral_verifier/cosign.rs:898` [V] | Take `&dyn Signer` and call `sign_exempt(ExemptFormat::DssePae, ..)`. Decode `sig` as raw 4,627 bytes. The predicate's `alg` members are deleted: WS1 allows no algorithm member in any artifact. |
| Co-signing request/response | `FED/bilateral.rs:15,225`, schema `chio.bilateral.dsse-cosigning.v1` [V] | Signer abstraction; schema id kept. |
| Trust establishment handshake | `FED/trust_establishment.rs:322,403,424,634-637`, schema `chio.federation-kernel-handshake.v1` [V] | Signer abstraction. |
| Authority leases, governance receipts, revocation checkpoints | `FA/src/lib.rs:588,646,702`; seed-hex key document `:152-157,847-860` [Vd] | `SignedExportEnvelope` over WS1 keys; three distinct schema ids already exist (`:576,632,695`). Key loading moves to WS2's keyring. |
| Epoch and slot checkpoints | `FED/frost/trust.rs:67` (Ed25519-only), 128-hex signature checks at `roster.rs` and `verify.rs:89` [V] | ML-DSA-87 anchor keys named by `KeyId` (`anchor_key_id` becomes a WS1 `KeyId`); length checks deleted in favour of WS1 label-and-length parsing. |
| n-of-m bilateral invocation | `bilateral_verifier/cosign.rs:404-433`, `config.rs:74` [V] | Takes `VerifiedQuorumAuthorization`. |

**DSSE.** DSSE has no algorithm registry; an envelope is `payloadType`, `payload`, `signatures[{keyid, sig}]` [W]. The in-toto specification lists only RSA, Ed25519 and ECDSA and calls the list non-exhaustive [W]. securesystemslib defines keytype `ml-dsa` with schemes `ml-dsa-44/1`, `ml-dsa-65/1`, `ml-dsa-87/1` (default-verifiable since 1.6.0) [W]. Sigstore's `PublicKeyDetails` has `ML_DSA_65 = 21`, `ML_DSA_87 = 22`, flagged experimental [W].

Decision: emit a standard DSSE envelope with `sig` = standard base64 (DSSE's own encoding, not the `sig1.` label) of a pure ML-DSA-87 signature with empty context over the PAE bytes, and `keyid` = the WS1 `KeyId` in hex. Today's keyid is a bare SHA-256 of the passport key (`FED/bilateral_dsse.rs:5-17`) [V]; the WS1 derivation adds a prefix and kind byte. PAE remains an `ExemptFormat` (`wrapper.rs:93-98`) [V]; `payloadType` inside PAE is the domain separator. Rejected inventing a Chio wrapper inside DSSE: it would break any generic DSSE verifier. Byte-level interop with securesystemslib `ml-dsa-87/1` is a test to run, not a claim (its source comment mentions pre-hashing).

---

## 5. iroh transport

### 5.1 Facts

- Peer authentication today is iroh's TLS proof of the Ed25519 `EndpointId` plus a signed directory mapping endpoint id to kernel (`IR/src/admission.rs:111-146`; lanes read `conn.remote_id()` at `lanes/pheromone.rs:445`, `revocation.rs:799`, `bilateral.rs:785`). There is no application handshake and no exporter use [Vd].
- The endpoint key is independent of the operator key, loaded from a seed file (`MNT:85-93,227-234`) [Vd].
- Relays are disabled unless a custom URL is given; no discovery is configured (`MNT:212-224,1115-1132`) [Vd]. Chio controls both ends of every direct connection.
- The feature is off by default; the CLI wires only the pheromone lane (`chio-cli/Cargo.toml:45-46,153-159`; `MNT:23-31`) [Vd].
- Lock: iroh 1.0.1 with `tls-ring` [Vd].
- iroh 1.7.0 (2026-12-10): features `tls-ring`, `tls-ring-ml-kem` (default), `tls-aws-lc-rs`; `Builder::crypto_provider(Arc<CryptoProvider>)`; documented fail-closed by restricting `kx_groups`, which also governs relay HTTPS [W].
- Identity is still a 32-byte Ed25519 key, authenticated as an RFC 7250 raw public key with the verifier hard-wired to `ED25519`; a pluggable-identity PR was closed 2026-09-29; iroh 2.0 will change identity, with no date [W].
- `Connection::export_keying_material(&self, output: &mut [u8], label: &[u8], context: &[u8])` exists in 1.0.1 and 1.7.0 [W].
- rustls 0.23.49 aws-lc-rs exposes `MLKEM768` and `MLKEM1024` pure groups, not in defaults; `draft-ietf-tls-mlkem` is in the RFC Editor queue [W].

### 5.2 TLS configuration

- iroh `>= 1.7`, `default-features = false`, `features = ["tls-aws-lc-rs"]`; iroh-gossip and iroh-blobs moved to matching releases.
- One constructor, `IR/src/tls.rs::federation_crypto_provider()`, builds the aws-lc-rs provider with `kx_groups` set to one group. WS1 fixes ML-KEM-1024, so the target is rustls `MLKEM1024` alone. If the pure group fails with `noq` or a custom relay (untested [I]), the only category-5 alternative in rustls 0.23.49 is `SECP384R1MLKEM1024` [W], used alone, where security rests on the ML-KEM half. `X25519MLKEM768`, iroh's default, is below WS1's parameter set and is not used. Both mount paths call `.crypto_provider(...)`. No fallback group; a peer without the group fails the handshake.
- A test asserts the negotiated group. iroh does not expose it yet (issue open [W]); assert by a failing handshake against a classical-only endpoint.

### 5.3 Peer authentication above iroh

New `IR/src/peer_auth.rs`. Runs first on every connection of the three Chio ALPNs (pheromone, revocation, bilateral), on a dedicated bidirectional stream, before any payload.

```
cb = export_keying_material(32 bytes, label = "EXPORTER-chio-federation-peer-auth-v1", context = ALPN bytes)

PeerAuthV1 body (canonical JSON), signed as SigningWrapper("chio.federation.transport.peer-auth.v1", body):
  { role: "dialer" | "acceptor", kernelId, peerKernelId, authKey: KeyId, alpn,
    channelBinding: hex(cb), directoryDigest, endpointId, peerEndpointId }
```

The dialer sends first; the acceptor replies. Each side verifies: `authKey` is the directory's `transport_auth_key` for `kernelId`, and the signature verifies under the key it resolves to; `channelBinding` equals its own exporter value; `role` is the opposite of its own; `peerKernelId` is itself; `directoryDigest` is a directory version it holds; endpoint ids agree with the connection (consistency only). 5-second deadline, close on any failure. The result is `AuthenticatedPeer { kernel_id }`, which replaces every `conn.remote_id()` lookup in lane handlers.

Why it holds if Ed25519 is broken: a man in the middle terminates two TLS sessions with different exporter values, so neither signature verifies on the other leg. `role` stops reflection. The exporter value is fresh per session, so there is no replay.

Directory changes (`IR/src/identity.rs:133-160`) [Vd]: each entry gains `transport_auth_key: KeyId` (a dedicated ML-DSA-87 key, so the passport key is not online per connection), and `passport_public_key`/`oracle_public_key` become `KeyId`s; the bundle carries the full keys once in an unsigned side table checked through `KeySet`. The passport endorsement `chio.iroh.transport-endorsement.v1` (`identity.rs:44`) covers `{kernel_id, transport_endpoint_id, transport_auth_key}`. Issuer, passport and oracle signatures are already algorithm-agnostic in verification (`identity.rs:649,691,723`); the signing helpers take `&Keypair` (`:95-122`) and move to the WS1 signer. `NonEd25519OracleKey` rejection (`:335-349`) and `Ed25519RootVerifier` in `SignerBinding` (`lanes/revocation.rs:51,106,109`) go away with WS2's oracle signer.

The `after_handshake` gate stays as a cheap filter on unknown endpoint ids. It grants nothing.

### 5.4 Residual exposure, stated plainly

- The iroh handshake signature and the endpoint id are Ed25519 and cannot be changed in 1.x. Chio makes no authentication claim on them.
- An attacker who can forge Ed25519 can: deny service; learn connection metadata and the dialer's `kernelId`; impersonate an endpoint to a relay (which sees only ML-KEM-protected ciphertext); and, on the two lanes iroh owns (**iroh-gossip fan-out** and **iroh-blobs catch-up**), pass the admission gate, because `peer_auth` cannot be inserted into third-party protocol streams.
- Those two lanes carry only self-authenticating data: deposits verified against the origin passport key (`lanes/fanout.rs:772-792`) and signed epoch roots re-verified per blob (`catchup.rs:943-967`) [Vd]. Integrity is unaffected. Confidentiality of fan-out content against an active Ed25519 forger is **not claimed**; the code already notes an admitted non-party can observe (`fanout.rs:92-100`) [Vd]. The endpoint-origin pins (`revocation.rs:538-558`, `catchup.rs:359`) are downgraded to routing hints in docs.
- Relay TLS certificates are public WebPKI and classical: WS4/WS6 boundary.
- iroh pulls `ed25519-dalek` and `curve25519-dalek` (via iroh-base) into `Cargo.lock`. WS7's bans need a wrapper exception scoped to iroh-base.

### 5.5 Should iroh stay?

**Recommendation: keep it, on the terms above.** With `peer_auth`, the transport identity carries no trust, which is the right layering whatever iroh 2.0 does; ADR-0014 Option B already separates transport and passport keys (`docs/adr/ADR-0014-iroh-federation-transport.md:258-286`) [Vd], and its "asserted, not validated" cross-algorithm caveat (`:280-282`) closes because the passport key is now always ML-DSA.

**Fallback: delete the crate.** Take it if any of these is true: WS7 requires an exception-free lockfile; the 1.7 aws-lc-rs build still links `ring`; the ML-KEM-only handshake does not work on `noq`. Cost is small: remove `IR`, the CLI feature, the conformance dev-dependency (`crates/tooling/chio-conformance/Cargo.toml:227-228`) and mark ADR-0014 withdrawn. The HTTP relay is already authoritative (`MNT:4-12,334-336`) [Vd]. This is the owner's call; see open question Q1.

---

## 6. Economy and swarm

- **`chio-credit`**: uses `VerifiedFrostAuthorization` for clearing-round finalization (`crates/economy/chio-credit/src/finalization.rs:509-532`), a burned slot for abort (`abort.rs:644-670`), and historical verification with a self-supplied roster in replay (`lifecycle/replay.rs:51-54,393,604,1010-1069`) [Vd]. Changes: type renames; replay carries a `QuorumRosterLinkV1` chain (or a resolver) and a `QuorumTrustStore` with genesis pins instead of authority roots.
- **`chio-core-types`**: `EconomicFrostBindingV1` (`economic_continuity.rs:206-211`) becomes `EconomicQuorumBindingV1`; fields are digests and unchanged [Vd].
- **`chio-settle`**: `frost_roster_digest`, `frost_key_epoch` (`channel/rail.rs:57-64`) renamed [Vd].
- **`chio-swarm-authority`**: no threshold signing. It verifies single-key wrapped signatures from `did:chio:<hex>` issuers (`src/verifier/witness.rs:18,194-256`) and hard-requires Ed25519 for the finding-pool allocation authority and purchaser (`src/finding_pool.rs:206-208,235-239`) [Vd]. Owned by WS1 (key types) and WS4 (DID form); WS3 has no design input.
- **Kernel threshold approval** (`crates/kernel/chio-kernel/src/threshold_approval/verification.rs:134-223`) is a separate mechanism of independent approval tokens with duplicate rejection [V]. WS2 owns it. It is precedent for this design; the two should share the distinct-signer rule's wording in the spec.

---

## 7. Deletions

- **Dependencies:** `frost-ed25519`, `frost-core` (`Cargo.toml:417-418`; `FA/Cargo.toml:22-23`; `crates/trust/chio-federation/Cargo.toml:26`; dev-deps in `chio-credit/Cargo.toml:32`, `chio-store-sqlite/Cargo.toml:90`, `chio-conformance/Cargo.toml:133`); `chacha20poly1305` and `aws-lc-rs` from `FA/Cargo.toml:16-17` (used only by sealing in `src/`); the `serdect` skip in `deny.toml:328-332` [Vd].
- **Feature:** `pq` in `chio-federation/Cargo.toml` (unused) [V].
- **Modules and tables:** section 3.1; `FED/frost/` entirely (replaced by `FED/quorum_cert/`); `frost_store` renamed `quorum_store` with tables `quorum_roster_links`, `quorum_active_rosters`, `quorum_roster_rotations`, `quorum_member_signatures`, `quorum_collection_sessions`, `quorum_projection_commits`.
- **Types:** `FrostRosterKeyOrigin`, `FrostParticipantV1`, `FrostArtifactAuthorityRole::Roster`, `FROST_ED25519_SHA512_SUITE_ID`, `FrostCustodyKey`.
- **Tests, vectors, fuzz:** `FED/../tests/frost_*.rs` (rewritten), `chio-conformance/tests/frost_quorum.rs`, store tests `frost_{coordinator,signer}.rs`, the FROST fuzz target and corpus (`.github/workflows/fuzz.yml:154`) [Vd].
- **Spec:** `spec/PROTOCOL.md:504` (DkgPackage row), `:608-638` (sealed ceremony and suite), `:721-734` (artifact trust roots) [V by grep]. Replaced by a "Quorum certificates" section (text supplied to WS5).
- **Docs:** `FA/ARCHITECTURE.md`, `FA/README.md` FROST sections; ADR-0014 status update.

About 12,500 lines deleted and 10,500 reshaped [Vd].

---

## 8. Change list (ordered)

| # | Item | Files | Size | Depends on |
|---|---|---|---|---|
| 1 | `quorum_cert` core: body, certificate, `verify_quorum_signatures`, registry and action renames. Drop `frost-ed25519`. | `FED/frost/{types,verify,registry,action,mod}.rs` → `FED/quorum_cert/`; anchors `types.rs:72,144`, `verify.rs:69-98,610-641,958-971`, `registry.rs:186` | M | WS1 items 3, 4, 6: wrapper v2, `Signer`, `PublicKey`, `Signature`, `KeyId`/`KeySet`, schema registry (`registered_wrapper_schema`) |
| 2 | Roster, link, `QuorumTrustStore`, `verify_roster_chain`, resolver traits. | `roster.rs:62-338,483-510`, `trust.rs` (whole) | M | 1 |
| 3 | Rotation and slot: `rotation_scope_id` binding, drop group-key checks, drop `aggregate_signature_digest`. | `rotation.rs:164-274`, `slot.rs:398-524`, `verify.rs:120-352,845-929` | M | 2 |
| 4 | Authority crate: delete ceremony, sealing, signer, coordinator; add `roster_ceremony.rs`, `quorum_signer.rs`, `quorum_collector.rs`. | `FA/src/*`, `FA/Cargo.toml` | M | 2 |
| 5 | Store: fresh `quorum_store` schema (no migration), sign-once table, collection sessions, rotation without DKG. | `FS/*` (`schema.rs:2-500`, `rotation.rs`, `rotation_validation.rs`, `coordinator*.rs`, `commit.rs`) | L | 3, 4 |
| 6 | Control plane: five coordinator routes, anchor client renames. | `CP/frost/coordinator.rs:30-36,565-585`, `CP/frost.rs:156-258` | M | 5; WS4 for the HTTP client's TLS |
| 7 | Consumers. | `chio-credit` (`finalization.rs`, `abort.rs`, `lifecycle/replay.rs`), `chio-settle/src/channel/rail.rs`, `chio-core-types/src/economic_continuity.rs`, `FED/bilateral_verifier/{cosign,config}.rs` | S | 3 |
| 8 | Envelopes through the WS1 signer; DSSE suite handling. | `FED/bilateral_dsse/{sign,verify,types}.rs`, `FED/bilateral.rs`, `FED/trust_establishment.rs`, `FA/src/lib.rs:152-157,588-860` | M | WS1; WS2 keyring |
| 9 | iroh: upgrade, `tls.rs`, `peer_auth.rs`, directory field, lane handlers take `AuthenticatedPeer`, CLI mount. | `IR/Cargo.toml`, `IR/src/{identity,admission,catchup}.rs`, `IR/src/lanes/*.rs`, `MNT`, `chio-cli/Cargo.toml:46` | L | WS1; WS4 group choice; WS2 oracle signer |
| 10 | Tests, vectors, conformance, fuzz, Kani (section 9). | `chio-federation/tests/`, `chio-conformance/tests/`, `formal/` | M | 1-6 |
| 11 | Spec, docs, ADR-0014, `deny.toml`. | `spec/PROTOCOL.md`, `docs/adr/ADR-0014-…md`, `deny.toml:328-332` | S | WS5, WS7 |

Items 1 to 3 are self-contained inside `chio-federation` and can start as soon as WS1's type names are fixed.

---

## 9. Verification

**Certificate, negative tests (one named test each, in `tests/quorum_authorization.rs`):** `t - 1` signatures; `t + 1` signatures; duplicate `member_id`; one member's signature copied under another member's id; non-member id; valid signature by a key not in the roster; signatures in descending order; one bit flipped in each signature and in each body field; a certificate for roster epoch `k` presented against epoch `k + 1` with the same member keys (stale roster); same body signatures re-attached to a body with another `domain` or `action_digest` (cross-action replay); a roster-acceptance signature offered as an authorization signature (cross-schema); a key side table whose ids do not match the roster; a `sig1.` string of wrong length; expired; clock behind anchor high-water; slot Bound or Burned; anchored blob differing by a different valid `t`-subset.

**Roster chain:** missing acceptance; acceptance by the wrong seat; rotation certificate from a roster outside `rotation_scope_id`; from the correct scope but a superseded epoch; skipped epoch; fork (two successors of one roster: the anchor decides, the non-anchored one is rejected at execution); changed `rotation_scope_id`; genesis digest not pinned; depth cap.

**Property tests (proptest):** any subset of size `t` of honest signatures verifies; any multiset that is not a strictly ascending `t`-subset of members is rejected; canonical round-trip of every new type.

**Known answers:** ML-DSA correctness is WS1's (NIST ACVP). WS3 adds golden vectors for the body wrapper bytes, `authorization_id`, `roster_digest` (SHA-512), `slot_id`, and one full 2-of-3 and one 3-of-5 certificate generated with deterministic test signing, published through WS5's conformance set (replaces `tests/frost_vectors.rs`).

**Formal.** `formal/` has no threshold, roster or FROST model; the nearest artifact is the Kani harness `verify_threshold_distinct_signers` for kernel approvals (`formal/MAPPING.md:755`) [Vd]. Add (a) a Kani harness over the pure index logic of `verify_quorum_signatures` proving accept implies exactly `t` distinct members; (b) a small TLA+ model `QuorumRosterChain` beside the existing models, with invariants "no successor roster is active without a certificate from its rotation scope's then-active roster" and "at most one Completed authorization per slot". (b) is optional for the first landing.

**Collection and store:** sign-once refuses a second authorization for a slot across restart; a member refuses a body whose action preimage does not match; coordinator identifies a bad signer; SQLite triggers reject illegal state transitions (reuse the trigger tests at `FS/schema.rs:537-856`).

**iroh:** two-endpoint test where the acceptor's TLS identity is substituted (simulated man in the middle: two connections, relayed `PeerAuthV1`) must fail on channel binding; reflection of the dialer's own message fails on `role`; stale directory fails; handshake against a classical-only endpoint fails; no payload byte is read before `peer_auth` completes (loom or ordering test beside `lanes/limits_loom.rs`).

**Fuzz:** targets for `QuorumAuthorizationV1` and `QuorumRosterLinkV1` decoding and for `PeerAuthV1`.

**Gates (hand to WS7):** `git grep -nEi 'frost|x25519|dkg'` empty under `crates/`, `spec/`, `docs/` except ADR history; `deny.toml` bans `frost-ed25519`, `frost-core`, `x25519-dalek`; no `Ed25519` identifier in `chio-federation*` except the iroh endpoint-id type.

---

## 10. Risks and open questions

**Decisions made (flag if you disagree):**

- Exactly-`t` signatures, strict ascending order.
- Roster authority key deleted; genesis pinned by digest.
- Member keys may persist across epochs.
- Members verify the action preimage before signing.
- DSSE signatures use pure ML-DSA-87 with an empty context (matches WS1).
- Roster links carry their own key side table; they do not depend on a key directory.

**Open questions, with recommended answers:**

- **Q1. Keep or delete iroh?** Recommended: keep, with the three fallback triggers in 5.5 checked in the first day of item 9.
- **Q2. Who rotates a 2-of-3 roster?** The code does not bind it. Recommended: the explicit `rotation_scope_id` rule in 2.5. The owner should confirm that a governance roster is meant to control treaty rosters.
- **Q3. Is hybrid key exchange acceptable on iroh if pure `MLKEM1024` does not work?** Recommended: yes, `SECP384R1MLKEM1024` as the only group, documented as resting on ML-KEM. WS4 decides for all transports.
- **Q4. Root seal on rosters?** Recommended: no (section 2.5). Seal the checkpoint chain that records completed authorizations instead.
- **Q5. Should the anchor services themselves be quorum-signed?** Recommended: no. After 2.5 an anchor compromise is bounded to rollback within `valid_until` and to slot equivocation that the members' sign-once records resist.

**Genuine unknowns:**

- Whether iroh 1.7 with `tls-aws-lc-rs` still links `ring`, and whether `noq` negotiates a pure ML-KEM group. Not testable without a build.
- Whether securesystemslib's `ml-dsa-87/1` verifies a pure empty-context signature over PAE.
- Whether any store-layer code outside the files read binds the rotation authorization to the rotated scope (section 1.1).
- iroh 2.0's identity format and date.

**Risks:**

1. **Roster authenticity is the whole security argument.** A bug in `verify_roster_chain` is a total break. Mitigation: small pure function, Kani and TLA+ coverage, exhaustive negative tests.
2. **Operator mispins the genesis digest**, or accepts a roster without checking it. Mitigation: `accept_roster` requires an explicit `RosterExpectation`; the CLI prints the digest for out-of-band comparison.
3. **Scope of item 5.** The store is the largest piece (about 5,000 lines reshaped) and carries the exactly-once guarantees. Mitigation: keep anchor and commit-chain logic byte-for-byte where it is algorithm-independent.

---

## 11. Interfaces

**Needs from WS1:** `Signer`, `PublicKey`, `Signature`, `KeyId`, `KeySet`, wrapper v2 and `sign_exempt(ExemptFormat::DssePae, ..)` as specified in its section 1.5; an `authority_role` for each new schema; no `chio-seal` use. Registration of the new schema ids: `chio.quorum.authorization.v1`, `chio.quorum.roster-acceptance.v1`, `chio.quorum.epoch-checkpoint.v1`, `chio.quorum.authorization-slot-checkpoint.v1`, `chio.federation.transport.peer-auth.v1`; removal of the registered `chio.frost.*` ids.

**Needs from WS2:** a sealed checkpoint chain that can record epoch checkpoints and Completed slot checkpoints (section 2.5, root seal); keyring and custody for quorum member keys, anchor keys, lease/governance/revocation keys and the iroh `transport_auth` key; the ML-DSA revocation-oracle signer replacing `Ed25519RootVerifier` (`crates/trust/chio-revocation-oracle/src/signer.rs:169,212`) [Vd].

**Needs from WS4:** the TLS key-exchange group list and provider constructor (reused in `IR/src/tls.rs` and by the anchor and coordinator HTTP clients); the `did:chio` form used by `chio-swarm-authority`.

**Provides to WS5:** wire schemas and vectors for the certificate, roster link, checkpoints and `PeerAuthV1`; replacement text for `spec/PROTOCOL.md:504,608-638,721-734`.

**Provides to WS6:** confirmation that no quorum certificate is verified on chain; relay WebPKI certificates as a classical boundary.

**Provides to WS7:** the grep and `deny.toml` gates in section 9; the iroh-base exception request; the ordering constraint that items 1-3 follow WS1's type landing and precede items 5-7.

---

## 12. Conflicts with WS1

The plan above is aligned to `ws1-core-suite.md` section 0 (ML-DSA-87, wrapper v2, empty context, `KeyId` in bodies, `pk1.`/`sig1.` encodings, no algorithm members). Remaining points of friction:

1. **iroh key exchange.** WS1 fixes ML-KEM-1024. iroh's default and its relays negotiate `X25519MLKEM768`, which is category 3 and contains X25519. This plan requires `MLKEM1024` alone, with `SECP384R1MLKEM1024` as the only fallback. If neither works on `noq`, iroh cannot meet the WS1 suite and section 5.5's fallback (delete the crate) applies.
2. **iroh identity.** The Ed25519 endpoint key cannot be expressed as a WS1 `KeyId` kind and is outside the suite. It stays as an opaque 32-byte dial address in the directory; no WS1 type wraps it.
3. **DSSE `sig` encoding.** DSSE fixes standard base64 for `sig`, so bilateral envelopes do not use the `sig1.` label. `keyid` is the WS1 `KeyId` hex. This is the exempt-format path WS1 already allows, stated here so WS5 does not apply the label rule to DSSE.
4. **Roster keys are not resolved through the key directory.** WS1 says full keys come from a key directory "or an unsigned side table". This plan uses the side table inside `QuorumRosterLinkV1` and deliberately does not depend on the directory, so historical verification is self-contained.
5. **No root seal on rosters**, although a roster is a root of trust. Reasoned in section 2.5; the request is for the seal to cover the checkpoint chain that records completed authorizations.
6. **WS1's risk note that "WS3 should keep sealed secrets short-lived"** no longer applies: WS3 seals nothing and does not use `chio-seal`.
7. **Digest strength: resolved.** The team lead ruled that `roster_digest` and every pinned trust digest in federation use SHA-512 (section 2.5). Content ids (`authorization_id`, `action_digest`, `slot_id`, checkpoint and blob digests) stay SHA-256 per WS1. The iroh directory's `directory_sha256`, which the issuer signs and peers echo in `PeerAuthV1`, is also a trust digest under this ruling and becomes a SHA-512 `directoryDigest`.
