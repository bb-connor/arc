# Chio Cryptographic Suite `chio-pq-1`

**Status:** Draft for the post-quantum cutover (`project/pq-cutover`, wave 9).
Normative once the cutover merges. Until then the code on `main` does not
implement this document.
**Governs:** every signature Chio makes or checks, every key Chio holds, and
every encoding of a key, key id, signature or seal.
**Source:** `docs/research/post-quantum/plan/MASTER-PLAN.md`, sections 2, 2a,
3, 5 and 7. Where this document and the plan disagree, the plan wins and this
document is corrected.

Markers: `TODO(pq-code)` names a value or path that the implementation fixes
and this text must then match. Each marker is resolved before the cutover
merges.

The key words MUST, MUST NOT, SHOULD and MAY are to be read as described in
RFC 2119 and RFC 8174 when, and only when, they appear in capitals.

---

## 1. Summary

Chio has one cryptographic suite, `chio-pq-1`. It has no algorithm
negotiation, no algorithm member in any artifact, no feature flag that
selects a scheme, and no reader for data written under an earlier suite.

| Purpose | Primitive |
|---|---|
| Every Chio signature | ML-DSA-87 (FIPS 204), pure, hedged, empty context |
| Signed bytes | Signing wrapper v2, 152 bytes (section 3) |
| Hash-based seal | SLH-DSA-SHA2-256s (FIPS 205), on three subject classes only (section 10) |
| Chio-to-Chio key exchange | ML-KEM-1024 inside TLS 1.3 (`MLKEM1024`), pure (section 14) |
| Identifiers and digests | SHA-256 |
| Wrapper digests | SHA-512 |
| Symmetric | ChaCha20-Poly1305, HKDF, HMAC-SHA-256 (unchanged) |
| On-chain release authorisation | LM-OTS `LMOTS_SHA256_N32_W4` (RFC 8554), contracts only (section 15) |

### 1.1 Security claim

Chio makes exactly one claim about its security level:

> **ML-DSA-87 signatures over a 128-bit-collision hash layer.**

Every key id, Merkle root, content id, roster digest and trust pin is a
SHA-256 value, so anything Chio binds by hash is bound at 128-bit collision
strength. The signature's own binding to its body goes through SHA-512 inside
the wrapper. Documents, code comments, papers and marketing MUST NOT describe
Chio as "category 5", "NIST level 5", "256-bit secure" or "quantum-safe", or
make any other security-level claim than the one above.

### 1.2 What the seal protects, and what it does not

The SLH-DSA seal delivers three things and nothing else:

1. A forged builder signature alone cannot authorize a release.
2. Receipts under a sealed checkpoint head stay provable after a break of
   ML-DSA.
3. A cold root survives from which a replacement suite can be enrolled
   (section 13).

The seal does not protect live authorisation. Capabilities, DPoP proofs,
session traffic and unsealed receipts rest on ML-DSA-87 alone. An attacker
who can forge ML-DSA-87 signatures can forge them under keys that are
already enrolled.

---

## 2. Signature scheme

- **Algorithm.** ML-DSA-87 as specified in FIPS 204. Public key 2,592 bytes,
  signature 4,627 bytes.
- **Pure mode.** The message is the signed bytes themselves (section 3 or an
  exempt format of section 4). HashML-DSA MUST NOT be used.
- **Empty context.** The FIPS 204 context string is always the empty string.
  Domain separation lives in the signed bytes.
- **Hedged signing.** Each signature draws a fresh 32-byte `rnd` from the
  operating system's random source. A failed entropy draw is a signing
  error. An implementation MUST NOT fall back to deterministic signing.
  Deterministic signing exists only in the known-answer test build, which
  MUST NOT be reachable from a release build. A signing interface that is
  deterministic by construction (such as the RustCrypto `signature::Signer`
  trait on ML-DSA and SLH-DSA keys) MUST NOT be used outside that build.
- **Private key form.** The 32-byte FIPS 204 seed `xi`. Expanded private keys
  MUST NOT be stored, logged or transported. Import and export between custody
  systems use the 32-byte seed, or PKCS#8 with the seed-only choice of
  RFC 9881.
- **Post-sign check.** A signer MUST verify its own signature before releasing
  it. A signature that fails this check is discarded and the signing call
  fails.
- **Verification.** A verifier applies the FIPS 204 checks in full (fixed
  signature length, hint encoding, norm bounds). There is one verification
  path. No "strict" and "lenient" variants exist.

Two signatures over the same wrapper under the same key are both valid and
differ in their bytes. Identity is therefore computed over the body only,
with no exception: a value used as an artifact's id, a dedup key, a chain
link, a map key or a cache key is a digest of the canonical body under its
own domain string, and never takes signature bytes as input. A commitment
whose only job is to prove that particular signed bytes existed MAY cover
the signed envelope: a log leaf, an evidence-bundle member digest or a
transparency entry. Nothing uses such a commitment as an identity. A digest
kept over a signed artifact is allowed only where it is a commitment of this
kind, and the schema that defines it names the kind. Receipt-log leaves may
cover the signed receipt, and the receipt log refuses a second leaf whose
receipt body id it already holds (test
`second_signature_over_a_logged_receipt_body_is_refused_by_the_log`).

---

## 3. Signing wrapper v2

Every Chio signature, except one over an exempt format (section 4), signs
exactly these 152 bytes:

```text
wrapper = "chio.signing-wrapper.v2" || 0x00        (24 bytes; byte 23 is 0x00)
       || SHA-512(utf8(schema_id))                   (64 bytes)
       || SHA-512(canonical_body)                    (64 bytes)
```

Rules:

1. `schema_id` is the signed artifact's registered schema id (section 3.1).
   A verifier takes `schema_id` from its verification context, meaning the
   artifact type it expects at that call site. It never reads `schema_id`
   from a member of the artifact being verified. A signature over one
   artifact type therefore never verifies as another.
2. `canonical_body` is the RFC 8785 canonical JSON of the artifact's signing
   body. A body that is signed together with its signer is the object
   `{"body": <body>, "signer": <KeyId>}`.
3. The schema id is the only signature domain separation. No signing input
   carries a domain prefix of its own. Domain strings inside hash and
   commitment inputs are not signature prefixes and are unaffected.
4. Wrapper v1 (88 bytes, prefix `chio.signing-wrapper.v1`) is not a Chio
   format. A verifier MUST refuse a message of any length other than 152
   bytes, and any message whose first 24 bytes differ from the v2 prefix,
   before any cryptographic check.
5. The SHA-512 digests appear only here. Every identifier and digest outside
   the wrapper is SHA-256 (section 1).
6. Implementations expose one signing helper and one verification helper for
   the wrapper. No path signs a canonical body directly. Generic signing
   helpers in SDKs and bindings take the schema id as an argument and refuse
   an unregistered id. Catalog membership alone grants no authority.
   Use separate eligibility checks for signing and verification. Both
   must refuse unclassified ids, wrong roles, pending removals, unsigned
   bodies and exempt payload types as wrapper targets. Require the call site's expected
   role and pins for role-bound ids. Enforce the dedicated custody rules
   for own-custody statements through typed entry points only. Reject
   them on generic routes. No helper signs raw caller text.

### 3.1 Schema registry

Each signed artifact type has exactly one registered schema id, and a
request and its response are two artifact types with two ids. Every id is
listed in `spec/schemas/registry.json` with its authority role (section 8)
before an implementation emits it. A seal schema has no role. The
verification helper refuses an id outside the registry, and every id that
the role table deletes (section 9.34). The list of ids is in
`spec/PROTOCOL.md` section 4.5.

New ids introduced by this suite:

| Schema id | Signed by | Purpose |
|---|---|---|
| `chio.suite-succession.v1` | Cold root (SLH-DSA) | Enrols a replacement suite (section 13) |
| `chio.quorum.authorization.v1` | Each federation member (ML-DSA) | One member signature in a quorum certificate |
| `chio.quorum.roster-acceptance.v1` | Each roster member (ML-DSA) | A member accepts its seat in a roster |
| `chio.quorum.epoch-checkpoint.v1` | Epoch anchor key (ML-DSA) | Freshness of the current roster |
| `chio.quorum.authorization-slot-checkpoint.v1` | Slot anchor key (ML-DSA) | Completed authorization slot, a log leaf |
| `chio.sd.presentation.v1` | Receipt holder (ML-DSA, Subject) | Presents receipts to a verifier, bound to its nonce and audience |
| `chio.seal.key-delegation.v1` | Cold root (SLH-DSA seal) | Delegates a scoped seal key; the scope lists the schema ids it may seal (B1) |
| `chio.seal.operator-enrolment.v1` | Cold root (SLH-DSA seal) | Enrols an operator key (B2) |

`TODO(pq-code)`: the body of each new id, fixed at the wave-1 body freeze
(WS2 with WS1), is added to `spec/schemas/chio-crypto/v1/` and linked here.

`chio.seal.key-delegation.v1` and `chio.seal.operator-enrolment.v1` are
seal schemas. The cold root makes them as seals (section 10), not as role
signatures, so they have no role. They are registered at the body freeze,
and their bodies are body-freeze targets (section 9.35).

---

## 4. Exempt formats

Two formats are signed as defined by an external standard and do not use the
wrapper. The list is closed.

| Format | Signing bytes | Shape check at run time |
|---|---|---|
| JWS signing input (RFC 7515), including JWTs, OpenID4VP request and response objects and SD-JWT | `ASCII(BASE64URL(header)) || "." || ASCII(BASE64URL(payload))` | base64url characters with exactly one `.` |
| DSSE pre-authentication encoding | `"DSSEv1" SP ...` as defined by DSSE | starts with `DSSEv1 ` |

Rules:

1. The exempt signing call validates the shape above and refuses anything
   that starts with the wrapper prefix.
2. The message spaces are disjoint: a JWS signing input never contains
   `0x00`, while byte 23 of every wrapper is `0x00`, and a DSSE input opens
   with `DSSEv1 `.
3. A key enrolled for an exempt format is refused for every wrapper schema,
   and a key enrolled for wrapper schemas is refused for every exempt format.
   The enrolment names the format (section 7.2).
4. Chio-issued JWTs use RFC 9964 JOSE: `kty` `AKP`, `alg` `ML-DSA-87`, and
   `kid` equal to the signing key's KeyId in hex. A JWS from an external
   identity provider may use a classical algorithm; that is boundary-register
   row 14 (section 16) and never a Chio signature.
5. A remote signer accepts only a 152-byte message that opens with the
   wrapper prefix, unless it is configured for one exempt format, in which
   case it accepts only that format.

---

## 5. Key identity

A key id names a public key. It is computed over the raw key bytes so SDKs
and on-chain code can derive it without a JSON canonicalizer:

```text
KeyId = SHA-256( "chio.key-id.v1" || 0x00 || kind || key_bytes )
```

- `kind` is one private constant per key type: the four bytes
  `"pk1" || 0x00` for an ML-DSA-87 public key and the five bytes
  `"rpk1" || 0x00` for an SLH-DSA-SHA2-256s public key
  (`crates/core/chio-core-types/src/crypto/key_id.rs`). A seal key and a
  signing key over the same bytes therefore have different ids.
- `kind` is an input to the hash only. It does not appear in any binary or
  text encoding, and no artifact has a `kind` member or column. The encoding
  label (section 6) and the implementation type say which key it is.
- JSON and SQLite text render a KeyId as 64 lowercase hexadecimal characters
  with no prefix. On chain it is a `bytes32`.

**Why 32 bytes is enough.** An honest key needs second-preimage resistance
of its id, which SHA-256 gives at 256 bits. A key owner who builds two keys
with the same id gains nothing, because ML-DSA hashes the full public key into
the message representative (FIPS 204, section 3.1, `tr = H(pk)`): a signature
verifies only under the key that made it.

### 5.1 Keys in signed bodies

Signed bodies carry key ids, never full public keys. The members that name a
signer are:

| Artifact | Member(s) |
|---|---|
| Receipt, kernel checkpoint body | `signer` |
| Capability, delegation link | `issuer`, `subject`, `delegator`, `delegatee` |
| Aggregate-budget and cumulative-approval root bindings | `root_issuer`, `root_subject` |
| Governed approval token | `approver`, `subject` |
| Threshold approval proposal, verified approval set | `subject`, `policy_authority` (proposal only) |
| DPoP proof | `agent_key_id` |
| Key-log event, key authorization | `key_id`, `previous_key_id`, `authorizer_key_id` |
| Key-log checkpoint, activation commit, enterprise receipt envelopes | `operator_key_id` |
| Key-log time anchor envelope | `anchor_key_id` |
| Quorum roster | `members[].key`, `retiredMemberKeys` |
| Quorum epoch and slot checkpoints | `anchorKeyId` |

A quorum certificate entry names its signer by `memberId`, a roster member
name of 1 to 64 printable ASCII bytes, not by key id. The roster maps each
`memberId` to its key id.

`TODO(pq-code)`: the member list for the families of freeze tranche 2 is
added here as each family freezes; this table lists tranche 1.

### 5.2 Resolving a key id

A verifier obtains the full public key for a key id from one of three
sources, and only these:

1. Its pinned configuration (trust mode A, section 7.1).
2. The key directory (trust mode B, section 7.1).
3. An unsigned `keys` side table carried beside the signed artifact on the
   transport envelope.

The side table is untrusted. A verifier MUST build a `KeySet` from it as
follows, and MUST refuse the whole set if any step fails:

1. The table is a JSON object from KeyId text (section 6) to `pk1.` text.
   Decode each value as a `pk1.` key (section 6).
2. Recompute each entry's KeyId from its key bytes. If it differs from the
   entry's name, refuse the set.
3. If two different keys produce the same KeyId, refuse the set.
4. Index the set by the recomputed KeyId.

A key found in the side table only proves which bytes a key id names. It
grants no trust. Trust comes from the role binding of section 8: the key id
must also be pinned, or enrolled in the key directory for the role the call
site expects.

---

## 6. Encodings

Keys and signatures are text in JSON and raw bytes in binary forms. Text form
is a label, a dot, then base64url without padding (RFC 4648 section 5).

| Label | Content | Raw bytes | Text length (characters, with label) | JSON Schema pattern |
|---|---|---|---|---|
| `pk1.` | ML-DSA-87 public key | 2,592 | 3,460 | `^pk1\.[A-Za-z0-9_-]*$` |
| `sig1.` | ML-DSA-87 signature | 4,627 | 6,175 | `^sig1\.[A-Za-z0-9_-]*[AQgw]$` |
| `rpk1.` | SLH-DSA-SHA2-256s public key | 64 | 91 | `^rpk1\.[A-Za-z0-9_-]*[AQgw]$` |
| `rsig1.` | SLH-DSA-SHA2-256s signature (seal) | 29,792 | 39,729 | `^rsig1\.[A-Za-z0-9_-]*[AEIMQUYcgkosw048]$` |

The text length is the label, the dot, and the unpadded base64url
characters: 3,456 for a public key (2,592 = 3 x 864, no partial group);
6,170 for a signature (4,627 = 3 x 1,542 + 1, so the last character carries
4 zero bits); 86 for a seal public key (64 = 3 x 21 + 1); 39,723 for a seal
(29,792 = 3 x 9,930 + 2, so the last character carries 2 zero bits). The
final character class of each pattern admits only the characters whose
unused bits are zero. Schemas pin the length with `minLength` and
`maxLength` equal to the text length, not with a repeat count, because RE2
refuses a repeat count above 1,000. The definitions live once, in
`spec/schemas/crypto-encodings.v1.schema.json` (`publicKey`, `signature`,
`sealPublicKey`, `sealSignature`, `keyId`), and every schema refers to them.

A KeyId (section 5) has no label. Its text form is
`{"type":"string","pattern":"^[0-9a-f]{64}$"}`: 64 lowercase hexadecimal
characters, no `0x`. Hashes that are not key ids keep the text form of their
family. The key-log family writes its hashes and its `log_id` as `0x`
followed by 64 lowercase hexadecimal characters (section 11).

Decoding rule, applied in this order, each step fail-closed:

1. Check the total encoded byte length, including the label and dot,
   against the table. Do not trim or normalize the input.
2. Require the exact label expected at this position. For example,
   when expecting `pk1.`, reject `rpk1.`. If both length and label
   are wrong, the length check fails first.
3. The base64url text is canonical: no padding, no characters outside the
   base64url alphabet, and zero trailing bits.
4. The decoded length equals the raw length in the table.
5. A public key passes the FIPS 204 or FIPS 205 key decoding check.

No binary form carries a kind byte. SQLite stores keys, signatures and seals
as raw BLOBs of the exact lengths above. Key ids, digests and seeds stay hex.

Any other encoding of a Chio key or signature is refused, including bare hex
Ed25519 keys, `p256:` and `p384:` DER hex, and any `hybrid:` value.

---

## 7. Key directory and trust modes

### 7.1 Two trust modes

A verifier uses exactly one of these modes. There is no third.

- **Mode A, pinned role keys.** The verifier's configuration lists, for each
  role it checks, the key ids it trusts. There is no key directory and no
  seal. Tests and single-node development use this mode. Mode A yields at
  most a *signature-verified* result (section 12).
- **Mode B, pinned cold root.** The verifier pins one SLH-DSA cold root public
  key (`rpk1.`) and resolves every other key through the key directory. Mode
  B is required for an *archive-verified* result.

### 7.2 Key structure of a deployment

| Key | Scheme | Custody | Signs |
|---|---|---|---|
| Cold root | SLH-DSA-SHA2-256s | Offline | Delegations of scoped seal keys; enrolment of operator keys; suite succession. Nothing else. |
| Checkpoint-seal key | SLH-DSA-SHA2-256s | Warm, in a separate sealer process | Seals of receipt-log and key-log checkpoint heads (scope set `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}`) |
| Release-seal key | SLH-DSA-SHA2-256s | Release sealing host | Seals of release manifests (section 10.3) |
| Operator key | ML-DSA-87 | Operator custody, may be in a KMS or HSM | Enrolment of leaf keys |
| Leaf keys | ML-DSA-87 | Per role | Receipts, capabilities, checkpoints, TLS certificates, transport authentication, and every other role of section 8 |

The cold root and the seal keys are SLH-DSA keys. They are not authority roles and never act as a role signer.

- A seal key is delegated by the cold root. The delegation carries a closed,
  exact scope set of schema ids. The checkpoint-seal key's set is exactly
  `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}`. A verifier
  refuses a delegation whose set is empty or names any other scope.
  The release-seal key's set is exactly `{chio.release-manifest.v1}`. The
  project key directory's enrolment statements are signed by the cold
  project root itself, not by the release-seal key. `TODO(pq-code)`: the
  Phase C release-signing cards (c8 and later) fix this in code.
- The sealer rule (section 10.2) applies to each scope separately. The
  sealer takes each head from its own local log: a receipt-log head from the
  local receipt-log store, a key-log head from the local key-log store.
- A verifier refuses a seal whose key is not delegated with the subject's
  schema id in its scope set, is not yet delegated at the subject's log
  position, or is revoked.
- Compromise consequence: one compromised checkpoint-seal key can forge seals
  over both kinds of head. It can make a forged receipt-log head and a forged
  key-log head look sealed, and with the second a forged `Recover` or a
  forged revocation. The cold root revokes it like any seal key, and a
  verifier refuses its seals made after the revocation's position.
- An operator key is enrolled by the cold root.
- A leaf key is enrolled by the operator key (`Genesis`, bootstrap slot).
- A leaf key is rotated with two key authorizations, one by the old key and
  one by the new key. The rotation carries no seal and no operator
  co-signature.
- A lost leaf key is replaced with `Recover` under the recovery quorum.
- Leaf enrolment carries no seal. A seal there would add nothing, because an
  attacker who can forge ML-DSA can already forge under enrolled keys.
- An enrolment names exactly one role (section 8) and, for exempt-format
  keys, exactly one exempt format (section 4).

### 7.3 The key directory

The key directory is the key log of `chio-keyring`: an append-only sequence
of signed events (`Genesis`, `Rotate`, `AbortRotation`, `Retire`, `Revoke`,
`Suspend`, `Recover`) whose heads are witnessed checkpoints. Key-log
checkpoints are sealed subjects (section 10.1). The event bodies, the key
authorization, the log id and the digests of the key log are fixed by the
body freeze (section 11). Operator-key enrolment is the seal schema
`chio.seal.operator-enrolment.v1` (section 11, delegations item 7).
`TODO(pq-code)`: card w2a's seal half (B1, B2) consumes both seal schemas.

A verifier in mode B resolves a key id for role R at log position P by
replaying the directory to P and returning the key only if it is enrolled for
R and its status at P permits verification (section 11).

### 7.4 The project key directory

Release keys use a separate, flat project key directory owned by WS6. For
each release key it holds the enrolment statement bytes and the cold project
root's SLH-DSA signature over that statement's wrapper. It is small enough to
verify with OpenSSL 3.5 `openssl pkeyutl -verify` and `sha256sum`.
`TODO(pq-code)`: file name and layout, from the WS6 release runbook.

---

## 8. Authority roles

Each role signing key is enrolled for one role. Each signed native schema
has one role except the two own-custody statements below. Unsigned bodies
and cold-root statements have no wrapper role. Enforce roles in two places:

1. **At signing.** A role signer refuses any wrapper whose schema digest
   (wrapper bytes 24 to 87) is not the digest of a schema id assigned to its
   role. A remote signer applies the same check, because it sees only the
   digest.
2. **At verification.** Every verifier entry point takes the expected role and
   resolves keys for that role only. A key enrolled for one role never
   verifies an artifact of another role, even when the signature is valid.

SDK verifiers require trusted issuers for each role. There is no default
trust set. A scoped lookup `resolve(role, id)` returns the same internal
`UnresolvedSigner { role }` for a missing key and a key enrolled only for
another role. Never search all roles to distinguish them. On either miss,
refuse before invoking signature verification. A resolved key with a bad
signature fails separately. Do not expose internal diagnostics to callers.

The role set is closed. `AuthorityRole` in `chio-core-types` lists it; the
serialized names are the snake_case forms. The roles are:

Receipt, Dispatch, Capability, Checkpoint, ActiveResponse, FindingPool,
Revocation, KeyLogOperator, KeyLogAuditor, KeyLogWitness, KeyLogTimeAnchor,
KeyLogRecovery, FlowRecovery, SemanticRootRecovery, AuthorityRecovery,
Manifest, GuardModule, CaptureFrame, Swarm, StopRoot, ClusterPeer,
Subject, QuorumMember, EpochAnchor, SlotAnchor,
FederationIdentity, ReleaseBuilder, GovernanceAuthority,
OperatorConfig, ExemptJws, ExemptDsse, SecretBroker, AttestationAuthority,
ProofBundleIssuer, AuditRunner, TrustServiceAttestation,
ChannelFunding, ChannelReservation, ChannelReleasePublisher, EconomicAnchor.

The channel checkpoint at `c18fb537ed` has 39 roles. The separate
economic anchor candidate at `beee83ab64` has 40 (section 9.38). The channel migration
follows the recovery checkpoint. Section 9.37 describes
the channel assignments and the checks required before acceptance.

The recovery validation checkpoint at `9897f9d648` has 36 roles
(section 9.12), including two exempt formats. It has 287 single-role
rows. Relative to `4a714068aa` it reassigns 20 rows, adds
`chio.authority-recovery.v1` and removes none. This source comparison
does not establish runtime behavior or acceptance of a final registry.

Rules beside the enum:

- ReleaseBuilder signs only `chio.release-manifest.v1`.
- GovernanceAuthority signs `chio.governance-receipt.v1`, the deployment
  promotion approval, the registry governance charter and case, the registry
  namespace and trust activation, and the market penalty. It is separate from Capability, so a lease-key holder
  cannot approve its own destructive step.
- OperatorConfig signs operator-signed configuration, exactly these ids:
  `chio.runtime.verifier-trust-bundle.v1`,
  `chio.mcp.cage-launch-policy.v1`, `chio.root-policy.v1`,
  `chio.treaty-epoch.v1`, `chio.process.swarm-profile.v1`,
  `chio.registry.market-fee-schedule.v1`, `chio.bedrock.iam-principals.v1`,
  `chio.weights.model-card.v1` and
  `chio.enterprise-migration-transition.v1`. A model card is signed by its publisher; in
  the pinned mode the operator is the publisher. The key is held by the local operator and pinned by each
  verifier; a verifier with no trusted signers configured refuses. A kernel's
  own signing key never signs configuration.
- FederationIdentity signs the federation policy and the federation
  open-admission policy and the federated delegation policy. Subject signs
  the agent passport presentation response and the passport verifier
  policy. Subject also signs
  `chio.key-binding-certificate.v1` and the two release-key offers of
  section 15.2. `TODO(pq-code)`: card a8q makes
  verifiers of these three policies require configured trusted signer keys;
  today each is checked only against the key it carries.
- Multi-hop federated issuance is same organization only. Issuance through
  an imported upstream capability requires the federated delegation policy
  (`chio.federated-delegation-policy.v1`) signer to equal the signer of the
  imported share and to be one of the local organization's own
  FederationIdentity keys. Two organizations with different keys cannot meet
  both rules.
- Revocation signs the passport revocation feed root
  (`chio.trust.passport-revocation-root.v1`) with a dedicated key, not the
  trust service's authority key. Feed pages are unsigned; a mirror rebuilds
  the tree from the leaves and refuses unless it equals the signed root.
  `TODO(pq-code)`: specified, not built (cutover item).
- KeyLogTimeAnchor signs `chio.key-log.artifact-time-anchor.v1` with the
  dedicated key the key-log policy pins. No KeyLogOperator key and no routed
  signing key signs an anchor.
- Receipt also signs `chio.evidence_export_commitment.v1` and
  `chio.compliance.certificate.v1`. `chio.receipt.v1` is Receipt only; a
  Capability key is refused for it.
- SecretBroker signs the secret broker daemon's receipts, audit comparisons,
  authority requests and privileged audit challenges with the
  `chio-secret-brokerd` sealed identity key.
- AttestationAuthority signs runtime-attestation evidence, the finding
  hosted replication check and the finding worker-attested result. The
  holder of runtime-attestation evidence is an outside verifier service whose
  key Chio pins. A verifier refuses the key if it equals the appraisal key.
- Revocation also signs the finding status-intent submission
  (`chio.finding.status-intent-submission.v1`).
- ProofBundleIssuer signs the transaction passport and the proof trust roots
  with the operator's proof-bundle seed.
- AuditRunner signs the broker audit runner authorization. Its holder is an
  external audit runner whose key differs from every broker and operator
  key.
- Subject signs `chio.certify.check.v1`.
- TrustServiceAttestation signs the trust service's signed facts: its
  reports, its credit records and the liability-market records it attests
  (section 9.36). It is separate from Capability, because a key that mints
  capabilities must not sign facts about the world.
- Some schema ids are tags that are never signed. Section 9.33 lists them.
- Some registered ids are deleted. They have no role and every signer and
  verifier refuses them. Section 9.34 lists them.
- ExemptJws and ExemptDsse keys are the keys enrolled for an exempt format
  (section 4). They never sign a wrapper. The proof-room bundle is a DSSE
  envelope with payloadType `chio.proof-room.bundle.v1`, signed under
  ExemptDsse (section 9.28).
- Key-log events (`chio.key-log.event.v1`) are signed by KeyLogRecovery only. The
  KeyLogOperator role signs key-log checkpoints, activation commits and
  enterprise receipts.
- Exactly two schema ids may be signed by every role:
  `chio.key-log.key-authorization.v1` and
  `chio.keyring.artifact-signature.v1`. Each may only describe the signing
  key's own custody: the statement's key id MUST equal the signer's key id,
  and a verifier refuses it otherwise.
- Seal keys and the cold root are a separate key type (section 10) and have
  no role. X.509 certificates are signed outside the role signer and have no
  role either.

The role of each registered schema id is fixed at the wave-1 body freeze.
Section 9 is the role table the freeze delivers against. After the freeze
the table is published from `spec/schemas/registry.json`.
`TODO(pq-code)`: link the published table.

The Dispatch role signs `chio.execution_nonce.v1`,
`chio.operation_execution_nonce.v1`, `chio.caller-dispatch-authorization.v1`,
`chio.broker-authority-response.v1` and
`chio.broker-register-attempt-authorization.v1`. These artifacts authorise a
live execution. A receipt is evidence, and receipt
keys are epoch keys enrolled without a seal, so the Receipt role never signs a
dispatch artifact.

### 8.1 Single-node profile

A single-node deployment MAY derive one ML-DSA seed per role from one root
seed:

```text
role_seed = HKDF-SHA-512(ikm = root_seed, salt = "chio.authority-seed.v1", info = role_label)
```

Each role still has its own key id and its own revocation. Production
deployments use independent keys per role.

---

## 9. Role table (body freeze target)

This section is the document the wave-1 body freeze delivers against.
Sections 9.1 to 9.32 and sections 9.36 to 9.38 are the roles of section 8, with four
separate authorities in section 9.12. At the freeze each
row is checked against code and copied into `spec/schemas/registry.json` and
`SCHEMA_ROLES` (`crates/core/chio-core-types/src/signed_artifact/roles.rs`).

This table applies the ruled role table and the lead rulings of 2026-12-12.
Every registered id has a role (sections 9.1 to 9.32 and 9.36 to 9.38), is a tag
that is never signed (section 9.33), or is deleted (section 9.34). A producer can be removed
while its schema stays registered (section 9.35).

Rules:

- A role maps exact schema ids, never a prefix or a family.
- One schema id has exactly one role. One id with two roles is forbidden. The
  candidate test `every_registered_signed_id_has_exactly_one_home` checks
  registry coverage and counts the deleted list of section 9.34 as a home with no signer. The
  only exceptions are the two own-custody ids available to native wrapper roles (section 8),
  `chio.key-log.key-authorization.v1` and
  `chio.keyring.artifact-signature.v1`. They have no row here.
- A schema id with no row has no role. Every role signer refuses it.
- The freeze must review the ignored test `every_registered_schema_has_a_role`
  against the unsigned-body partition before enabling it.
- An entry marked "open at the freeze" is open. The freeze fills it.
- The freeze checks every row that rests on another author's read against
  code, and records the signer and verifier lines in the row.

Sources, all under `docs/research/post-quantum/plan/`: card
`cards/role-table-ruled.md` and its lead rulings, card
`cards/w1b-keyset-roles-seal.md` (section 3.4 and its section 11),
`MASTER-PLAN.md` sections 3.1 and 5, `ASSUMPTIONS.md`, and
`cards/cutover-wave-items.md`. Change requests CR-6 and CR-7 supersede the
w1b section 3.4 rows for FindingPool, Capability and Recovery (sections 9.3,
9.6 and 9.12). "(unverified)" means the source tags the entry as not
verified, assumed, or read by another author only.

Section 7.2 gives the general enrolment rule. A leaf key is enrolled for one
role by the operator key. It is rotated with old-key and new-key key
authorizations, without a seal and without an operator co-signature. A
verifier gets a role's trusted keys in one of two ways
(section 7.1): pinned role keys (trust mode A) or the key directory (mode B).
SDK verifiers take the trusted issuers for each role as a required argument.
Where a subsection names no other pin, these general rules are the pin rule.

**Registry review baseline.** The source snapshot at `4a714068aa` is
pre-freeze. Its 286 single-role rows include 20 under the former recovery
role (section 9.12). Seven other rows still have a signer there despite
the removal target in section 9.34: the four risk reports under Subject
and the pheromone policy, peer weights and query report under
OperatorConfig. Confirm their removals with the owning waves before
treating the table as final. The 39 unsigned bodies, two own-custody
exceptions and 121 pending deletions are separate from those 286 rows.
Removing a producer alone does not remove its schema.

The corresponding test source in that snapshot is
`crates/core/chio-core-types/tests/role_signer.rs`. Review
`role_rows_and_lists_partition_the_registry` for classification,
`producers_deleted_pending_removal_keep_their_schema_home` for live
schemas and `decision_and_money_ids_stay_on_capability` for the
decision boundary. These references identify test definitions only.
The reviewed freeze needs new evidence against its own revision.

### 9.1 Receipt

- **Schema ids:** `chio.receipt.v1`; `chio.child-request-receipt.v1`;
  `chio.receipt_lineage_statement.v1`; `chio.session_anchor.v1`;
  `chio.signed-admission-terminal-projection.v1`;
  `chio.channel.terminal-outcome-commitment.v1`;
  `chio.session-compliance-certificate.v1`; `chio.compliance.certificate.v1`;
  `chio.evidence_export_commitment.v1`;
  `chio.factor.assignment-acknowledgement.v1`;
  `chio.factor.assignment-not-applied.v1`; `chio.http-receipt.v1`;
  `chio.mcp.operator-approval.v1`; `chio.mcp.session-credential.v1`;
  `chio.mcp.session-credential-call.v1`; `chio.process.container-launch.v1`.
- **Key holder:** The kernel. Receipt keys are epoch keys.
  `chio.http-receipt.v1` is signed by the kernel receipt key of the HTTP
  authority. The three `chio.mcp.*` ids are signed by the kernel key of the
  remote MCP runtime. `chio.process.container-launch.v1` is signed by the
  process host's kernel key.
- **Enrolment and delegation:** Unsealed leaf enrolment by the operator key.
  No seal scope. Receipts are proven through the sealed checkpoint head
  (section 9.4).
- **Pin rule:** Mode A or mode B. The compliance certificate verifier requires
  the signer to be the kernel key that signed the session receipts. No
  `--trusted-<family>-key` flag is named.
- **Open:** `chio.receipt.v1` is Receipt only. A Capability key is refused for
  it (test `capability_key_is_refused_for_chio_receipt_v1`). On main the trust
  service signs a SCIM deprovision receipt as `chio.receipt.v1` with its
  authority key; that path stops (section 9.35). Receipt never signs a
  dispatch artifact (section 9.2). CR-6
  moves the finding-pool mutation receipt off `chio.receipt.v1` (section 9.6).
  On main the kernel signs its half of the bilateral DSSE statement with the
  receipt key; the freeze moves it to a dedicated ExemptDsse key (section
  9.28).

### 9.2 Dispatch

- **Schema ids:** `chio.execution_nonce.v1`;
  `chio.operation_execution_nonce.v1`;
  `chio.caller-dispatch-authorization.v1`;
  `chio.broker-authority-response.v1`;
  `chio.broker-register-attempt-authorization.v1`.
- **Key holder:** Not a Receipt key: these artifacts authorise a live
  execution, and a receipt is evidence. The two broker ids are signed by the
  host broker authority seed (`native_broker.authority_seed_file`), pinned as
  `authority_public_key`. That seed is not the capability seed
  (`keyring.authority_seed_file`). The holder of the three nonce and
  authorization ids is open at the freeze.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. The broker daemon pins the broker authority
  key (`trusted_authority`) apart from the capability issuer
  (`trusted_capability_issuer`).
- **Open:** The holder of the three nonce and authorization ids.

### 9.3 Capability

- **Schema ids:** `chio.capability.v1`; `chio.capability-lease.v1`;
  `chio.authority-lifecycle.v1`; `chio.authority-snapshot.v1`;
  `chio.aggregate-budget-root.v1`; `chio.cumulative-approval-root.v1`;
  `chio.threshold-approval-proposal.v1`;
  `chio.budget-snapshot-anchor-commitment.v1`;
  `chio.cluster-budget-anchor-signature.v1`; `chio.broker-capability.v1`;
  `chio.reputation-credential.v1`; `chio.market.claim-payout-instruction.v1`;
  `chio.market.claim-settlement-instruction.v1`;
  `chio.credit.capital-instruction.v1`; `chio.credit.capital-allocation.v1`;
  `chio.credit.loss-lifecycle.v1`; `chio.market.pricing-authority.v1`;
  `chio.market.auto-bind.v1`; `chio.market.claim-adjudication.v1`;
  `chio.underwriting.decision.v1`. The last nine move money or decide (they
  set prices, bind cover, award amounts and grant underwriting), so they stay
  on Capability, by lead ruling under the facts-versus-decisions principle
  (test `decision_and_money_ids_stay_on_capability`). Whether decisions
  and payouts get their own role is owner question 9.
  `chio.authority-lifecycle.v1` covers every transition except `Recover`.
  The trust service's reports, credit records and liability-market records
  that attest facts are TrustServiceAttestation ids (section 9.36).
- **Threshold proposal identity (review target).** Compute
  `threshold_proposal_hash` as lowercase hexadecimal SHA-256 over
  `"chio.threshold-approval-proposal.v1" || 0x00 || canonical unsigned proposal body`.
  Include the policy authority KeyId. Exclude the signature and envelope
  key material. Verify the signature and require that the stored policy
  authorizes this exact Capability signer before accepting a token.
  Re-signing the same body must preserve its identity and replay state.
- **Finding-market purchase:** `chio.marketplace.ask-response.v1`, signed
  by the seller (`POST /v1/findings/{id}/purchase`).
- **Key holder:** The capability authority (the current capability issuer)
  signs the capability token, lease, lifecycle, snapshot, budget and approval
  ids, and `chio.reputation-credential.v1` (loaded by
  `load_or_create_authority_keypair`). The per-route broker capability issuer
  seed (`issuer_seed_file`) signs `chio.broker-capability.v1`. The capability
  authority key is not the TrustServiceAttestation key.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. The SDK verifier's `trustedIssuers` is
  required, not optional.
- **Open:** CR-7: `chio.authority-lifecycle.v1` refuses a body whose
  transition is `Recover` (section 9.12). CR-9: every reader that resolves a
  snapshot `issuer_key` through Capability refuses or skips synthetic anchors
  (`provenance: SyntheticAnchor`), with a test per reader. Capability refuses
  every GovernanceAuthority id, the federated delegation policy, every
  OperatorConfig id and every TrustServiceAttestation id. The seven ids the
  trust service signs with its public authority key are ruled: five are
  TrustServiceAttestation ids (section 9.36) and the registry namespace and
  trust activation are GovernanceAuthority ids (section 9.25).

### 9.4 Checkpoint

- **Schema ids:** `chio.checkpoint_statement.v1`.
- **Key holder:** The kernel. On main the kernel signs receipt checkpoints
  with its receipt keypair; under one key per role this is a separate key.
- **Enrolment and delegation:** Unsealed leaf enrolment. Checkpoint heads are
  sealed by the checkpoint-seal key, which the cold root delegates. Its scope
  set is closed and exact:
  `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}` (section 7.2).
  Any other scope is refused.
- **Pin rule:** Mode A gives at most *signature-verified*. *Archive-verified*
  needs mode B and a valid seal (sections 7.1 and 10.1).
- **Open:** None.

### 9.5 ActiveResponse

- **Schema ids:** `chio.active-response-submission.v1`.
- **Key holder:** Open at the freeze.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. No role-specific pin is named.
- **Open:** The holder.

### 9.6 FindingPool

- **Schema ids:** `chio.finding.pool-allocation.v1`;
  `chio.finding.pool-mutation-receipt.v1`. The mutation receipt is a new id
  (CR-6, approved 2026-12-12); its row and registration land at the freeze.
- **Finding-market purchase:** `chio.marketplace.reservation-receipt.v1`.
- **Key holder:** The kernel's separate finding-pool receipt key
  (`finding_pool_receipt_authority`). The key separation stays.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. For a reservation, independently pin
  the venue reservation key under FindingPool. Keep it separate from
  the Subject purchase authority in section 9.19.
- **Open:** On main the mutation receipt is signed as `chio.receipt.v1`. Until
  the freeze the FindingPool signer refuses it.

### 9.7 Revocation

- **Schema ids:** `chio.trust.passport-revocation-root.v1`;
  `chio.trust.revocation-snapshot.v1`;
  `chio.federation.revocation-checkpoint.v1` (unverified);
  `chio.finding.status-intent-submission.v1` (lead ruling, freeze tranche 2).
  The leaves page
  `chio.trust.passport-revocation-leaves.v1` is an unsigned page tag, not a
  Revocation id (section 9.33). The signed root covers its leaves.
- **Key holder:** The trust service, with a dedicated Revocation key. It is
  not the trust service's authority key.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** A partner mirror pins the feed key
  (`passport_revocation_root_verifier`). After the cutover that pin is the
  dedicated Revocation key, named by `KeyId`.
- **Open:** Specified, not built (cutover item). Required tests: a Capability
  key cannot sign the root; a page whose leaves do not rebuild the signed root
  is refused. Not read: whether `SignedEpochRoot::sign` signs through the
  wrapper on main. `chio.finding.status-intent-submission.v1` is signed by
  the control-plane revocation service key, the same holder as the other
  Revocation ids.

### 9.8 KeyLogOperator

- **Schema ids:** Exactly `chio.key-log.checkpoint.v1`;
  `chio.key-log.activation-commit.v1`; `chio.key-log.enterprise-receipt.v1`.
- **Key holder:** The key-log operator (`chio-keyring`).
- **Enrolment and delegation:** Unsealed leaf enrolment. Key-log checkpoint
  heads are sealed by the checkpoint-seal key. Its closed, exact scope set
  contains `chio.key-log.checkpoint.v1` (section 7.2, card w2a ruling).
- **Pin rule:** Mode A or mode B. *Archive-verified* needs a valid seal.
- **Open:** KeyLogOperator never signs `chio.key-log.event.v1`,
  `chio.key-log.audit-readiness.v1`, `chio.key-log.witness-readiness.v1` or a
  time anchor.

For a keyring operation, verify the enterprise receipt sidecar under
KeyLogOperator and the outer Chio receipt separately under Receipt.
Require distinct keys and bind the verified sidecar to the same operation.
Retain the first committed canonical body for replay. A regenerated
signature cannot identify a retry. Refuse a different body for that id.

### 9.9 KeyLogAuditor

- **Schema ids:** `chio.key-log.audit-readiness.v1`.
- **Key holder:** An auditor that is not the key-log operator. This is a
  deliberate change: main may use one key today.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. No role-specific pin is named.
- **Open:** None.

### 9.10 KeyLogWitness

- **Schema ids:** `chio.key-log.witness-statement.v1`;
  `chio.key-log.witness-readiness.v1`.
- **Key holder:** The key-log witness. Its custody is open at the freeze.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. No role-specific pin is named.
- **Open:** The witness key custody.

### 9.11 KeyLogTimeAnchor

- **Schema ids:** `chio.key-log.artifact-time-anchor.v1`.
- **Key holder:** A dedicated time-signer key. The only production constructor
  that sets one is `KeyringSigningRouter::open_enterprise`.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** The key-log policy pins the key in
  `artifact_time_public_keys`. An empty map is refused. The verifier refuses
  an empty root set.
- **Open:** Card w2a owns this item. Required test in the keyring wave: a
  KeyLogOperator key and the routed artifact key cannot sign a time anchor.
  Not read: which file or KMS handle supplies `artifact_time_backend`.

### 9.12 Recovery authorities

The four authorities below have separate keys and trust sets. The first
three partition the 20 recovery rows in the wave-1 candidate. CR-7 adds a
separate authority for the offline kernel root. These assignments are
requirements for registry review. The reviewed freeze determines the wire
schemas and enrolment details.

#### 9.12.1 KeyLogRecovery

- **Schema ids:** `chio.key-log.event.v1`.
- The key-log recovery quorum authorizes `Suspend`, `Recover` and the
  recovery path of `AbortRotation`. Leaf-key authorizations use
  `chio.key-log.key-authorization.v1` instead.

#### 9.12.2 FlowRecovery

- **Schema ids:** `chio.recovery-setup-probe.v1`;
  `chio.recovery-setup-report.v1`;
  `chio.recovery.grant.v1`;
  `chio.recovery.signed-archive-manifest.v1`;
  `chio.recovery.signed-artifact-certificate.v1`;
  `chio.recovery.signed-authority-coverage.v1`;
  `chio.recovery.signed-confined-disclosure.v1`;
  `chio.recovery.signed-confined-endorsement.v1`;
  `chio.recovery.signed-explanation-report.v1`;
  `chio.recovery.signed-explanation-view.v1`;
  `chio.recovery.signed-policy-deployment-change.v1`;
  `chio.recovery.signed-provider-finality.v1`.
- Resolve the signer against the configured flow recovery authorities,
  including for explanation reports and views.

For authority coverage, verify the proof before counting any item.
Rebuild the exact set of typed canonical body references in the
`chio.recovery.authority-coverage.v2` domain. Require deterministic
ordering. Reject duplicate, missing or extra references, ambiguous
ordering and a different domain. This digest domain does not replace
the signed attestation schema above.

#### 9.12.3 SemanticRootRecovery

- **Schema ids:** `chio.recovery.signed-scoped-endorsement.v1`;
  `chio.recovery.signed-semantic-annotation.v1`;
  `chio.recovery.signed-semantic-audience.v1`;
  `chio.recovery.signed-semantic-deployment.v1`;
  `chio.recovery.signed-semantic-package.v1`;
  `chio.recovery.signed-semantic-prerequisite.v1`;
  `chio.recovery.signed-semantic-transformation.v1`.
- Resolve the semantic root for the expected route. A valid signature by a
  root for a different route MUST fail.

#### 9.12.4 AuthorityRecovery

- **Schema ids:** `chio.authority-recovery.v1`.
- Only the pinned offline kernel recovery root authorizes the authority
  recovery transition. A Capability key cannot authorize it. Refuse a
  `Recover` body under `chio.authority-lifecycle.v1`.

**Required refusal matrix.** Check each mapped id with its own role as
a positive control. Include Capability alongside the four recovery roles.
For each of the five roles, require refusal of both signing and verification
under each of the other four (20 ordered mismatches). Present valid
signatures under the wrong role. Reject a key shared across recovery sets,
an unresolved signer, a missing root, the former `recovery` role name and
unknown roles. The recovery checkpoint requires 36 distinct names and wire values.
Every native wrapper role must have at least one id.

At `9897f9d648` see `crates/core/chio-core-types/tests/role_signer.rs`,
especially `recovery_and_capability_refuse_every_cross_role_signature`,
`duplicate_role_keys_refuse_construction_and_reload`,
`missing_recovery_root_refuses_valid_signature_after_reload` and
`capability_key_cannot_sign_authority_recovery`. These are test references,
not a passing run.

### 9.13 Manifest

- **Schema ids:** `chio.manifest.v1`.
- **Key holder:** The operator that provisions the tool server: `chio mcp
  provision` signs the manifest through `chio_manifest::sign_manifest`. The
  verifier checks it against the registry's registered key.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. No role-specific pin is named.
- **Open:** Manifest never signs `chio.release-manifest.v1` (section 9.24).

### 9.14 GuardModule

- **Schema ids:** `chio.wasm-module.v1`.
- **Key holder:** The guard publisher, through `chio guard publish`. The host
  pins it in `trusted_guard_module_keys`.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Pinned signer only. `allow_unsigned` and the unpinned-sidecar
  branch are deleted, with no development exception.
- **Open:** The replacement must test that a correctly signed module is
  admitted. The strict path on main admits nothing.

Each load and reload requires a `SignedWasmModule`. Verify the pinned
publisher, its signature and the actual module bytes against the signed
descriptor before activation. Reject substitution after a successful load.

### 9.15 CaptureFrame

- **Schema ids:** `chio.tee-capture-frame.v1`.
- **Key holder:** Open at the freeze.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. No role-specific pin is named.
- **Open:** The holder.

### 9.16 Swarm

- **Schema ids:** `chio.swarm.task-graph.v1`;
  `chio.swarm.continuation-token.v1`;
  `chio.swarm.delegation-witness-chain.v1`;
  `chio.swarm.delegation-witness-hop-signature.v1`;
  `chio.swarm.join-receipt.v1`; `chio.swarm.route-plan-receipt.v1`;
  `chio.swarm.terminal-graph-receipt.v1`; `chio.swarm.budget-pool.v1`;
  `chio.swarm.revocation-epoch.v1`; `chio.swarm.authority-verifier-report.v1`.
- **Key holder:** The swarm witness issuer key. One key signs every Swarm id.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. No role-specific pin is named.
- **Open:** Route plans are signed under `chio.swarm.route-plan-receipt.v1`
  only.

### 9.17 StopRoot

- **Schema ids:** `chio.stop-operator-config.v1`.
- **Key holder:** Open at the freeze.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. No role-specific pin is named.
- **Open:** The holder. The approval of a stop operator configuration
  (`chio.stop-operator-config-approval.v1`) is a Subject id.

### 9.18 ClusterPeer

- **Schema ids:** `chio.cluster.peer-signature.v1`.
- **Key holder:** Each cluster node. It signs control-plane requests between
  cluster nodes.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. No role-specific pin is named.
- **Open:** None.

### 9.19 Subject

- **Schema ids:** `chio.agent-passport-presentation-response.v1`;
  `chio.broker-request-proof.v1`; `chio.caller-delivery-report.v1`;
  `chio.certify.check.v1`; `chio.channel.close.v1`; `chio.channel.dispute.v1`;
  `chio.channel.open-intent.v1`; `chio.channel.open.v1`;
  `chio.channel.reservation-payer.v1`; `chio.channel.state.v1`;
  `chio.clearing.atom-transformation.v1`; `chio.clearing.input-manifest.v1`;
  `chio.clearing.netting-round-core.v1`; `chio.clearing.output-manifest.v1`;
  `chio.clearing.participant-acceptance.v1`;
  `chio.clearing.participant-snapshot-acknowledgement.v1`;
  `chio.clearing.participant-snapshot.v1`;
  `chio.clearing.participant-statement.v1`; `chio.clearing.round-abort.v1`;
  `chio.clearing.round-finalization.v1`;
  `chio.clearing.round-satisfaction.v1`; `chio.clearing.settlement-intent.v1`;
  `chio.clearing.settlement-reconciliation.v1`;
  `chio.clearing.zero-dispatch-proof.v1`;
  `chio.clearing.zero-intent-reconciliation.v1`;
  `chio.commerce.escrow-acceptance.v1`;
  `chio.commerce.federation-trust-bundle.v1`;
  `chio.commerce.payment-lifecycle.v1`;
  `chio.commerce.provider-discovery-snapshot.v1`;
  `chio.commerce.provider-passport.v1`;
  `chio.commerce.provider-selection-report.v1`;
  `chio.commerce.reputation-snapshot.v1`;
  `chio.commerce.reservation-receipt.v1`;
  `chio.commerce.settlement-packet.v1`; `chio.commerce.sla-commitment.v1`;
  `chio.commerce.sla-performance-report.v1`;
  `chio.credit.capital-authority-step-proof.v1`;
  `chio.credit.facility-bind.v1`; `chio.credit.iou-envelope.v1`;
  `chio.credit.receivable-iou-envelope.v1`; `chio.delegation-link.v1`;
  `chio.dpop_proof.v1`; `chio.factor.assignment-agreement.v1`;
  `chio.factor.assignment-bind-authorization.v1`;
  `chio.fincred.credit-scorecard.v1`; `chio.fincred.exposure-history.v1`;
  `chio.fincred.loss-history.v1`; `chio.fincred.premium-history.v1`;
  `chio.fincred.settlement-reliability.v1`;
  `chio.fincred.source-checkpoint.v1`;
  `chio.fincred.source-completeness-attestation.v1`;
  `chio.fincred.source-member.v1`; `chio.finding.admission.v1`;
  `chio.finding.anchor-checkpoint-publication.v1`;
  `chio.finding.audit-epoch.v1`; `chio.finding.audit-report.v1`;
  `chio.finding.audit-round-authorization.v1`;
  `chio.finding.audit-seed-witness.v1`; `chio.finding.authority-status.v1`;
  `chio.finding.bond-backing.v1`; `chio.finding.bond-store-snapshot.v1`;
  `chio.finding.challenge-enforcement.v1`;
  `chio.finding.challenge-outcome.v1`;
  `chio.finding.challenge-verifier-profile.v1`; `chio.finding.challenge.v1`;
  `chio.finding.claim-allocation.v1`;
  `chio.finding.current-listing-assertion.v1`;
  `chio.finding.failed-delivery.v1`;
  `chio.finding.finalized-bond-snapshot.v1`;
  `chio.finding.hosted-api-key-lifecycle.v1`;
  `chio.finding.hosted-archive-manifest.v1`;
  `chio.finding.hosted-authority-transition.v1`;
  `chio.finding.hosted-canary-observation.v1`;
  `chio.finding.hosted-gc-receipt.v1`;
  `chio.finding.hosted-journal-checkpoint.v1`;
  `chio.finding.hosted-legal-hold.v1`;
  `chio.finding.hosted-principal-lifecycle.v1`;
  `chio.finding.hosted-principal-replication-event.v1`;
  `chio.finding.hosted-quota-alert.v1`;
  `chio.finding.hosted-replication-event.v1`;
  `chio.finding.hosted-restore-verification.v1`;
  `chio.finding.hosted-sqlite-import-batch.v1`;
  `chio.finding.hosted.aggregate-checkpoint.v1`;
  `chio.finding.key-revocation.v1`; `chio.finding.liability.v1`;
  `chio.finding.market-terms.v1`;
  `chio.finding.pool-debit-authorization.v1`;
  `chio.finding.purchase-record.v1`; `chio.finding.purchase-result.v1`;
  `chio.finding.seller-authorization.v1`; `chio.finding.status-epoch.v1`;
  `chio.finding.v1`;
  `chio.finding.verified-fix-submission.v1`;
  `chio.finding.verifier-report.v1`;
  `chio.finding.voluntary-retraction-receipt.v1`;
  `chio.finding.voluntary-retraction.v1`;
  `chio.finding.worker-capability.v1`; `chio.fiscal.activation.v1`;
  `chio.fiscal.approval.v1`; `chio.fiscal.charter.v1`;
  `chio.fiscal.consumer-readiness.v1`; `chio.fiscal.continuity-checkpoint.v1`;
  `chio.fiscal.proposal-admission.v1`; `chio.fiscal.proposal.v1`;
  `chio.fiscal.schedule.v1`; `chio.governed-approval-token.v1`;
  `chio.key-binding-certificate.v1`; `chio.outcome.contractual-zero.v1`;
  `chio.outcome.delivery-acknowledgement.v1`;
  `chio.outcome.delivery-checkpoint.v1`;
  `chio.outcome.delivery-nonacceptance.v1`; `chio.outcome.eligibility.v1`;
  `chio.outcome.output-provenance.v1`; `chio.outcome.predicate.v1`;
  `chio.outcome.pricing.v1`; `chio.outcome.sla.v1`;
  `chio.passport-verifier-policy.v1`; `chio.registry.listing.v1`;
  `chio.release-qualification-manifest.v1`; `chio.sd.presentation.v1`; `chio.stop-operator-config-approval.v1`;
  `chio.web3-bond-release-key-offer.v1`;
  `chio.web3-escrow-release-key-offer.v1`.
  `chio.sd.presentation.v1`, `chio.web3-escrow-release-key-offer.v1` and
  `chio.web3-bond-release-key-offer.v1` are new ids, registered with their
  rows at the freeze (the offers by card c4).
- **Finding-market purchase** (`POST /v1/findings/{id}/purchase`):
  `chio.marketplace.bid-request.v1` and `chio.marketplace.accepted-bid.v1`,
  signed by the buyer; `chio.marketplace.listing-pricing-hint.v1`, signed by
  the venue listing key, which carries the price and the good's identity;
  `chio.finding.operator-purchase-job.v1`.
- **Workflow vendor attestation (D2 design).** Each required vendor signs
  `chio.workflow.vendor-attestation.v1` under Subject. Bind the vendor id,
  independently pinned signer KeyId and digest of the complete canonical
  unsigned result, including workflow and capability identity. Exclude
  signatures and sidecars. Domain-separate the result with
  `"chio.workflow.result.v1" || 0x00`. Compare against the expected
  workflow and capability. Enforce every required vendor and threshold.
  A single matching signer cannot satisfy a larger policy. Reject
  duplicate, missing, foreign or unpinned signers.
- **Holder binding (CR-1, review target).** Under
  `chio.holder-key-binding.v1`, the verified Subject key binds the
  holder to a separate ExemptJws key. Issuers and verifiers must match
  both the holder identity and the bound key against the credential and
  its `cnf.jwk`. Reject a substituted holder or key, a shared key, a JWS
  signed with the Subject key or a native binding signed with the JWS key.
  Require the binding sidecar. Check the issuer, passport, subject,
  intended purpose, independently resolved holder key and validity
  interval. Reject a missing sidecar, expired binding, wrong purpose or
  substituted issuer, passport or key. The reviewed freeze controls the
  exact representation.
- **Key holder:** The party itself, with its own identity key: an agent or
  passport holder, a vendor, a caller, a seller, or an operator for the two
  release-key offers. `chio.broker-request-proof.v1` is signed by the caller's
  subject key, which equals `capability.body.proof.caller_public_key`.
  `chio.registry.listing.v1` is signed by the finding venue listing key, which
  must equal the seller's own key. `chio.release-qualification-manifest.v1`
  and `chio.certify.check.v1` are signed by the same per-run qualification
  seed. `chio.sd.presentation.v1` is signed by the holder's own key over the
  presented receipts, the verifier nonce and the audience.
- **Enrolment and delegation:** Open at the freeze. The sources do not say how
  a party's own identity key is enrolled.
- **Pin rule:**
  - Certify check: the signer is pinned (card a8o). The local `chio trust`
    report subcommands take `--trusted-certification-key`, used only without
    `--control-url` (card a8o-2).
  - Passport verifier policy: card a8q pins its signer in the registry path.
  - Release-key offers: verified against the exact `KeyId` in the escrow
    terms.
  - Key-binding certificate: after card c7 deletes the on-chain identity
    registry, every binding verifier takes a configured key id.
  - Registry listing: the trust-control capability-key listing routes stop
    signing listings; only the venue listing key signs them.
  - Otherwise mode A or mode B.
- **Open:** The four `chio.credit.*` ids above and the `chio.commerce.*` ids
  that the trust-market authority key set verifies stay under Subject until
  the freeze reads their signers (section 9.35). The four `chio.risk.*` ids
  are deleted (section 9.34). Open trace (CR-4): whether each caller of the key-binding
  certificate compares its key with an on-chain hash or a configured pin. The
  anchor discovery artifact may become a Subject id (section 9.35).

**Whole-receipt presentation (N6).** For each eligible receipt, derive
the subject KeyId from the verified `capability.subject`. Include it in
both the signed receipt body and the receipt id input. Never infer it
from the actor, capability id or presentation. An older or subjectless
receipt gains no presentation authority. Bind the verified subject before
folding the original caller nonce into receipt metadata once at issuance.
On reload, recompute the receipt id directly over the validated stored
body. Never feed the finished id back into nonce binding. The verifier
challenge below is independent of the original caller nonce.

Verify every whole receipt under its own trusted Receipt authority.
Recompute the ids and compare the complete ordered list against the
verified workflow and grant. Require one common subject, independently
pinned under Subject, to sign `chio.sd.presentation.v1` over that list,
subject, exact audience and verifier-issued nonce. Reject mixed subjects,
duplicates, subsets, additions and reordering. Require all vendor checks.

Bind the challenge to a short verifier-controlled validity interval.
Immediately before success atomically consume the still-valid nonce in
durable replay storage. Refuse missing state, expiry, replay and storage
failure. Concurrent submissions can succeed at most once. Hold acceptance
until the receipt producer and buyer verifier pass these checks together.

A purchase record requires a Subject key independently enrolled for
the configured purchase authority. The reservation requires a distinct
FindingPool key. Check both keys and their status separately. Verify
buyer and payer consent independently. Neither the buyer identity nor
a reservation selects the purchase authority. Hold acceptance until
coordinator, profile, challenge and offline verification agree.

**Finding purchase (S-3 design, on hold).** Before reserving funds,
verify buyer acceptance and payer authorization to debit separately,
even when the same party acts in both capacities. Require an explicit
mandate for sponsorship. Bind both decisions to the buyer, payer,
canonical request and goods identities, amount, currency, operation,
validity and replay protection. A bearer credential, DPoP proof,
receipt or matching identity cannot supply either decision. Settlement
need not precede reservation.

At admission, authenticate the reservation time against the independently
pinned FindingPool authority and bind it to the reservation ID and
operation. Check trusted time, both validity windows and applicable
status evidence. Preserve the signed originals and authenticated
bindings in the purchase context, retained standing and offline proof.
Refuse incomplete evidence. The evidence schema remains under review.


### 9.20 QuorumMember

- **Schema ids:** `chio.quorum.authorization.v1`;
  `chio.quorum.roster-acceptance.v1`.
- **Key holder:** A federation roster member. Member keys are roster keys,
  distinct from every kernel key.
- **Enrolment and delegation:** Open at the freeze.
- **Pin rule:** Resolve each signer against its own roster entry.
  Reject duplicate member identifiers, repeated keys and an unknown
  member. Require exactly the registered threshold of independent
  signatures. Neither an extra valid signature nor an extra roster
  member is allowed.

**Action cardinalities.** The action registry determines both the
threshold `t` and roster size `n`. Require `2 <= t <= n <= 255` and
`t > n / 2`. Verify the roster, signed counts and all permitted domains
against the registered pair. Reject a roster mixing different pairs.

| Action | Required signatures | Roster size |
|---|---:|---:|
| `settle.commitment` | 2 | 3 |
| `clearing.round_finalize` | 2 | 3 |
| `channel.close` | 2 | 3 |
| `pouncer.revoke_credential` | 2 | 3 |
| `credentials.passport_revoke` | 2 | 3 |
| `governance.case_enforce_sanction` | 3 | 5 |
| `governance.roster_rotate` | 3 | 5 |

**Roster and link.** Require distinct schema tags on the roster and its
unsigned link. Recompute the roster digest excluding only its digest
member. Commit the complete canonical unsigned roster, including its tag
and validated digest, as the roster-link leaf. At every verification,
including cache hits, check the key table, all member acceptances and the
rotation certificate independently. Resolve the rotation authority at
the successor's log position. Re-signing a valid acceptance preserves
the leaf. A changed key, bad acceptance or invalid rotation must fail.

**Slot continuity.** Recompute the message hash from the authorization
wrapper and the session identifier from the verified inputs. Enforce
continuity from binding to completion or burn. The durable sign-once
identity is the slot and member. Changing session cannot reset it.
An availability receipt identifier alone proves nothing.

**Integration hold.** Review the economic binding and bilateral DSSE
predicate before accepting dependent federation rows. Account for all
six retired FROST ids (section 9.34), including the pending-removal
entries. The number of example directories is not a registry count.

### 9.21 EpochAnchor

- **Schema ids:** `chio.quorum.epoch-checkpoint.v1`.
- **Key holder:** The epoch anchor key. Its holder is open at the freeze.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. No role-specific pin is named.
- **Open:** EpochAnchor is separate from SlotAnchor, as main pins them today.
  One role would let a slot-anchor key present an old roster as current.

### 9.22 SlotAnchor

- **Schema ids:** `chio.quorum.authorization-slot-checkpoint.v1`.
- **Key holder:** The slot anchor key. Its holder is open at the freeze.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. No role-specific pin is named.
- **Open:** See section 9.21.

### 9.23 FederationIdentity

- **Schema ids:** `chio.federation-kernel-handshake.v1` (unverified);
  `chio.federation-open-admission-policy.v1`; `chio.federation-policy.v1`;
  `chio.federated-delegation-policy.v1` (CR-9).
- **Key holder:** The organisation, with its federation identity key.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Card a8q makes the verifiers of the three policies require
  configured trusted signer keys. The offline verifier reads them from
  `federation_policy_keys` in the trust file; absent or empty refuses. For
  `chio.federated-delegation-policy.v1` the signer must be one of this
  organisation's own FederationIdentity keys, current or still trusted after
  rotation. A partner's pinned key is refused, and an empty own-key set is
  refused.
- **Open:** The delegation path (section 9.35).
  `chio.bilateral.dsse-cosigning.v1` is a message tag, not a signed id
  (section 9.33).

### 9.24 ReleaseBuilder

- **Schema ids:** `chio.release-manifest.v1`, and nothing else.
- **Key holder:** A KMS key that only the tagged release workflow can use. It
  is never a co-signer key.
- **Enrolment and delegation:** Enrolled in the project key directory (section
  7.4). Each release manifest also carries a seal from the release-seal key,
  which the cold root delegates with the scope set
  `{chio.release-manifest.v1}` (sections 7.2 and 10.3).
- **Pin rule:** The verifier checks the manifest against the project key
  directory and enforces the sequence number. `verify-release.sh` is pending
  (section 10.3).
- **Ordering:** Freeze the manifest schema and role checks before W8.
  The production verifier and release operations remain in Phase C.

### 9.25 GovernanceAuthority

- **Schema ids:** `chio.governance-receipt.v1`;
  `chio.web3.deployment-promotion-approval.v1`;
  `chio.registry.governance-charter.v1`; `chio.registry.governance-case.v1`;
  `chio.registry.market-penalty.v1`; `chio.registry.namespace.v1`;
  `chio.registry.trust-activation.v1`. The namespace and trust activation
  carry registry authority and move from Capability by lead ruling (freeze
  tranche 2). The deployment promotion approval is a
  new id (CR-8); its row and registration land at the freeze.
- **Key holder:** An authority that approves a consequential action or imposes
  a sanction. It is not a Capability key, so a lease-key holder cannot approve
  its own destructive step. `chio.registry.market-penalty.v1` is signed by the
  venue market-penalty authority, pinned as `config.market_penalty`. On main
  the deployment unlock is a security-owner ECDSA signature.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** The deployment promotion approval is verified by the `chio`
  binary against a pinned key, and refused when none is configured. The other
  pins are open at the freeze.
- **Open:** Key split: on main the governance charter and case are signed with
  the capability key, and the market penalty is also served by a
  capability-key route. Those paths stop. The test
  `governance_authority_signs_only_the_governance_receipt` is renamed
  `governance_authority_signs_exactly_its_schemas`.

### 9.26 OperatorConfig

- **Schema ids:** `chio.runtime.verifier-trust-bundle.v1`;
  `chio.mcp.cage-launch-policy.v1`;
  `chio.root-policy.v1`; `chio.treaty-epoch.v1`;
  `chio.process.swarm-profile.v1`; `chio.registry.market-fee-schedule.v1`;
  `chio.bedrock.iam-principals.v1` (registered on main by card a8s; the row
  lands at the sync after a8s merges); `chio.weights.model-card.v1` (new id,
  row and registration at the freeze);
  `chio.enterprise-migration-transition.v1`.
- **Key holder:** The local operator. A model card is signed by its publisher;
  in the pinned mode the operator is the publisher. The fee schedule is signed
  by the venue fee-schedule operator key, which is never a key the penalty
  lane signs with. `chio.enterprise-migration-transition.v1` is signed by a
  key loaded from `RoleSeedDirectory`, which is never generated. A kernel's
  own signing key never signs configuration.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:**
  - The role keeps every other role's key out. It does not tell the operator
    keys apart, so each verifier keeps its own pin:
  - `trusted_verifier_keys` for the runtime configuration artifacts. Card a8r
    refuses an artifact on the admission hook without a non-empty key list.
    Destructive admission in `chio-runtime-core` is gated by a
    GovernanceAuthority-signed destructive-action approval (lead ruling): its
    single-use nonce is durable before the grant, its action class is a closed
    enum, and it expires at most 15 minutes after `issued_at`, with the
    30-second not-before allowance and no allowance on expiry. One key signs it;
    a quorum is owner question 22. Until that gate is built, destructive
    admission refuses with `DestructiveAdmissionGateUnavailable`.
  - During migration, a destructive flag on either the admission bundle
    or the verified ladder action vetoes routine admission. Keep treaty
    admission closed
    until trusted independent evidence binds the grant to the action.
    A local routine decision requires verifier-controlled policy evidence
    for the exact authorized operation, request, grant, capability, server
    and tool. Verify the source's authority to write that evidence and
    recheck the binding before effect, on replay and after reload. Refuse
    missing or ambiguous classification at each step. A caller's false
    flag and a grant ID copied from a capability ID prove no classification.
  - The cage policy trust root, and the pinned root policy key.
  - `chio.treaty-epoch.v1`: the authority key pinned for that verifier and
    treaty (table `runtime_treaty_epoch_pins`).
  - `chio.process.swarm-profile.v1`: `install` and `host_routes` verify
    against the pinned OperatorConfig key.
  - Model cards: `trusted_model_card_keys`, flag `--trusted-model-card-key`.
  - Bedrock IAM principals: `trusted_iam_principals_keys`, flag
    `--trusted-bedrock-iam-principals-key`.
  - Migration transition: a key that signs it is refused for key-log events
    (test `migration_transition_key_is_refused_for_key_log_events`).
  - For the files of the Sigstore conversion, an empty trusted set refuses
    before any file is read. The refusals start with
    `<family>_trusted_signers_unconfigured` or `<family>_signer_untrusted`.
- **Open:** On main the swarm profile is signed and verified with the kernel
  key, and the fee schedule is also served by a capability-key route. Both
  paths stop. How a process host loads the runtime configuration artifacts and
  their pinned keys (owner question 8). The anchor discovery artifact may
  become an OperatorConfig id (section 9.35).

### 9.27 ExemptJws

- **Schema ids:** None. The role signs `JwsSigningInput` only and refuses
  every wrapper.
- **Key holder:** Enrolment data, not a role (for example a JWT issuer).
- **Enrolment and delegation:** The enrolment names exactly one exempt format
  (section 7.2).
- **Pin rule:** Mode A or mode B. Chio-issued JWTs name the key by `kid` =
  `KeyId` (section 4).
- **Open:** None.

### 9.28 ExemptDsse

- **Schema ids:** None. The role signs `DssePae` only and refuses every
  wrapper. The proof-room bundle is a DSSE envelope with payloadType
  `chio.proof-room.bundle.v1`, signed under ExemptDsse. The payloadType is not
  a registered schema id.
- **Key holder:** Enrolment data, not a role (for example a DSSE co-signer).
  The bilateral in-toto statement gets a dedicated ExemptDsse key, new for
  every kernel.
- **Enrolment and delegation:** The enrolment names exactly one exempt format
  (section 7.2).
- **Pin rule:** Treaty scopes (`treaty_scope.participant_public_keys`) and
  verifier trust bundles (`peers[].publicKey`) list the dedicated key.
- **Open:** At the freeze the bilateral predicate changes form: the algorithm
  name, the fingerprint (to `KeyId`) and the key text (to `pk1.`). Every
  treaty epoch record and trust bundle that lists a kernel's bilateral key is
  reissued.

For Proof Room, authenticate the trust roots and require a sorted
`dsse_signer_ids` list of 1 to 16 unique ids. Accept a signer only in
the intersection with independently pinned ExemptDsse keys. Require the
exact payload type above. Never reuse a ProofBundleIssuer key.

### 9.29 SecretBroker

- **Schema ids:** `chio.broker-admin-control-receipt.v1`;
  `chio.broker-admin-mutation-receipt.v1`; `chio.broker-audit-comparison.v1`;
  `chio.broker-authority-request.v1`;
  `chio.broker-execution-failure-receipt.v1`;
  `chio.broker-execution-receipt.v1`;
  `chio.broker-privileged-audit-challenge.v1`.
- **Key holder:** The `chio-secret-brokerd` sealed identity key. The daemon
  loads it from an inherited file descriptor and requires it to equal
  `broker_identity`.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. Verifiers pin the broker identity key.
- **Open:** None.

### 9.30 AttestationAuthority

- **Schema ids:** `chio.runtime-attestation-evidence.v1`;
  `chio.finding.hosted-replication-check.v1`;
  `chio.finding.worker-attested-result.v1`. The two finding ids join by lead
  ruling (freeze tranche 2).
- **Key holder:** An outside runtime-attestation verifier service whose key
  Chio pins (`trusted_signer_keys`, `trusted_authority`) signs the evidence.
  `chio.finding.hosted-replication-check.v1` is signed by the attestation key
  of the chio-finding-market-server replication checker.
  `chio.finding.worker-attested-result.v1` is signed by each chio-finding
  worker's own attestation key, one per worker, enrolled in the
  AttestationAuthority key log.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Pinned key only. A verifier refuses the key if it equals the
  appraisal key.

### 9.31 ProofBundleIssuer

- **Schema ids:** `chio.transaction-passport.v1`;
  `chio.proof.first-run.trust-roots.v1`.
- **Key holder:** The operator's proof-bundle seed
  (`CHIO_PROOF_COLLECT_BUNDLE_SIGNER_SEED_HEX` or
  `CHIO_PROOF_EXPORT_BUNDLE_SIGNER_SEED_HEX`).
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Verifiers pin the key as `trusted_root_signer_keys`.
- **Open:** The governed action graph keeps only its trust-roots node.
  `chio proof verify` checks the passport and the trust-roots signature.

### 9.32 AuditRunner

- **Schema ids:** `chio.broker-audit-runner-authorization.v1`.
- **Key holder:** The external audit runner, pinned as `trusted_audit_runner`.
  Its key differs from the broker identity, the capability issuer, the broker
  authority, the admin subject and every approver.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Pinned key only (`trusted_audit_runner`). The broker daemon
  refuses a runner key equal to any of the keys above.
- **Open:** None.

### 9.33 Ids that are never signed

These ids are tags. Nothing signs a wrapper under them, they have no row, and
every role signer refuses them.

- `chio.quorum.authorization-body.v1`, the `schema` tag of the body inside a
  quorum certificate. The members sign that body under
  `chio.quorum.authorization.v1` (section 9.20).
- `chio.finding.effect.fee.v1`, `chio.finding.effect.seller-impair.v1`,
  `chio.finding.effect.challenge-bond.v1`,
  `chio.finding.effect.root-intent.v1`, `chio.finding.effect.retraction.v1`
  and `chio.finding.effect.anchor-evidence.v1`.
- `chio.evidence_export_manifest.v1`.
- `chio.certify.registry.v1`, `chio.certify.discovery-network.v1`,
  `chio.certify.discovery-metadata.v1`, `chio.certify.search.v1`,
  `chio.certify.transparency.v1` and `chio.certify.consume.v1`.
  `chio.certify.check.v1` is signed (section 9.19).
- The envelope tags `chio.key-log.audit-response.v1`,
  `chio.key-log.audit-ipc-response.v1`, `chio.key-log.witness-response.v1` and
  `chio.key-log.witness-ipc-response.v1`. They are not in the core registry.
- `chio.trust.passport-revocation-leaves.v1`, an unsigned page tag. The
  signed root `chio.trust.passport-revocation-root.v1` (section 9.7) covers
  the leaves. A mirror rebuilds the tree from the leaves and refuses a page
  whose leaves do not rebuild the signed root.
- `chio.finding.pool-mutation.v1`, an unsigned body tag.
- `chio.bilateral.dsse-cosigning.v1`, a message tag. The signatures inside it
  are ExemptDsse.

`chio.federation.verifier-trust-bundle.v1` is an unsigned operator input file.
It gets no role row.

**Unsigned bodies.** These ids have registry kind `unsigned-body`. They tag
live bodies that nothing signs, and every signing entry point refuses them.
`chio.lineage.signed-subgraph.v1`, `chio.disclosure.crypto-context-report.v1`,
`chio.disclosure.capsule.v1`, `chio.disclosure.leakage-ledger.v1`,
`chio.disclosure.lineage-verifier-report.v1` and
`chio.disclosure.verifier-privacy-profile.v1` tag the disclosure and lineage
evidence that `chio proof`, the proof room, selective disclosure, the
transaction passport and agent web interop read. `chio.lineage.signed-subgraph.v1`
keeps its name; its body carries no signature member.

The following ids are also registry kind `unsigned-body`, by lead ruling
(freeze tranche 2): their bodies survive and nothing signs them.

- Agent web: `chio.agent-web.external-projection-manifest.v1`,
  `chio.agent-web.interop-verifier-report.v1`.
- Anchoring and settlement: `chio.anchor-inclusion-proof.v1`,
  `chio.anchor-proof-bundle.v1`, `chio.public-settlement-verifier-report.v1`,
  `chio.web3-settlement-dispatch.v1`,
  `chio.web3-settlement-execution-receipt.v1`,
  `chio.oracle-conversion-evidence.v1`. An anchor inclusion proof is a
  composite of a signed receipt, a signed checkpoint statement and a chain
  anchor; its trust comes from those members.
- Enterprise export: `chio.enterprise.control-evidence-map.v1`,
  `chio.enterprise.data-governance-report.v1`,
  `chio.enterprise.telemetry-projection.v1`.
- Proof room and proof evidence: `chio.proof-room.fixture-catalog.v1`,
  `chio.proof-room.fixture-root-catalog.v1`,
  `chio.proof-room.verifier-report.v1`,
  `chio.proof.docker-quickstart-evidence.v1`,
  `chio.proof.first-run.command-log.v1`, `chio.proof.release-truth.v1`.
- Policy, digests and transparency: `chio.policy.bundle.v1`,
  `chio.request.digest.v1`, `chio.response.digest.v1`,
  `chio.transparency.receipt-inclusion-proof.v1`.
- Workflow preflight: `chio.workflow.preflight-plan.v1`,
  `chio.workflow.preflight-report.v1`.
- Transaction passport: `chio.transaction.claim-set.v1`,
  `chio.transaction.evidence-graph.v1`,
  `chio.transaction.verifier-policy.v1`,
  `chio.transaction.verifier-report.v1`,
  `chio.transaction.runtime-security-report.v1`.
- Commerce: `chio.commerce.order-context.v1`, `chio.commerce.event-log.v1`,
  `chio.commerce.mandate-allowance-ledger.v1`,
  `chio.commerce.protocol-payload.v1`, `chio.commerce.order-passport.v1`.

An unsigned body is never evidence of a signed fact. A verifier report's
`verdict` member is display only: a consumer re-runs verification over the
signed members it covers and uses that result, and refuses a report whose
verdict differs from the recomputed one (test
`tampered_verdict_in_an_unsigned_report_is_not_trusted`, per consumer).
Signing any unsigned-body id is refused (test
`signing_an_unsigned_body_id_is_refused`, card w1b).

The freeze also proposes the following unsigned entries beyond the 39
unsigned bodies in the candidate registry. The quorum roster `chio.quorum.roster.v1` and the roster link
`chio.quorum.roster-link.v1`, the verified approval set
`chio.verified-approval-set.v1` and the key-log sync response
`chio.key-log.sync-response.v1` remain subject to registry review. A roster's
identity is its `rosterDigest`, a digest over the roster body, and members
accept it by signing `chio.quorum.roster-acceptance.v1` (QuorumMember).

The channel migration moves `chio.channel.reservation.v1` to
`unsigned-body`. Neither party signs under that id (section 9.37).

**Runtime admission.** Retain `chio.runtime.admission-report.v1` as
an unsigned body while it has no signer. Its presence grants no authority.
Check the evidence behind the report. This change is separate from the
economic anchor projection.

**Bodies retained by the economic migration.** The Web3 settlement
proof bundle and nine autonomy and capital-pool reports retain their
validators. Move these ten ids from pending deletion to unsigned bodies
in the owning change. Remove their signing entry points. Verify the
underlying evidence independently and reject attempts to sign the tags.

- `chio.web3-settlement-proof-bundle.v1`,
  `chio.autonomous-comparison-report.v1`, `chio.autonomous-drift-report.v1`,
  `chio.autonomous-execution-decision.v1`,
  `chio.autonomous-pricing-authority-envelope.v1`,
  `chio.autonomous-pricing-decision.v1`, `chio.autonomous-pricing-input.v1`,
  `chio.autonomous-rollback-plan.v1`, `chio.capital-pool-optimization.v1`,
  `chio.capital-pool-simulation-report.v1`.

### 9.34 Deleted ids

These ids are removal targets. The workflow entry has an explicit hold. Until the wave that
owns each one removes its code, the id is listed in
`IDS_DELETED_PENDING_REMOVAL`, and every role signer and every verifier
refuses it. The cutover does not merge while that list holds any id. The
signer and verifier code of each id is removed with it.

A body of `chio.authority-lifecycle.v1` with transition `Recover` is also
refused (section 9.12).

- **Signed security events and decoy watermarks.**
  `chio.signed-security-event.v1`, `chio.signed-watermark-envelope.v1`.
- **Trace observation.** `chio.trace-observation.v1`. The command
  `chio trust trace-verify` goes with it.
- **Pheromone transit and local pheromone.** `chio.pheromone-deposit.v1`,
  `chio.pheromone-observation-cost-statement.v1`,
  `chio.pheromone-observation-cost-verifier-root.v1`,
  `chio.pheromone-transit-policy.v1`,
  `chio.pheromone.peer-directory-bundle.v1`,
  `chio.pheromone.relay-http-request.v1`,
  `chio.pheromone.relay-alert-assurance-archive-package-manifest.v1`,
  `chio.pheromone.relay-alert-assurance-export-manifest.v1`,
  `chio.runtime.pheromone-policy.v1`, `chio.pheromone.query-report.v1`,
  `chio.runtime.peer-weights.v1`. The
  command `chio pheromone` (`receive` and `query`), the local pheromone store
  and the relay setup go with them.
- **Active-response authority flow.**
  `chio.active-response-policy-authority-request.v1`,
  `chio.active-response-policy-authority-response.v1`,
  `chio.active-response-artifact-authority-attestation.v1`.
- **Runtime-security signatures and their body tags.**
  `chio.policy.activation-receipt-signature.v1`,
  `chio.policy.activation-receipt.v1`,
  `chio.runtime.attack-simulation-report-signature.v1`,
  `chio.runtime.attack-simulation-report.v1`,
  `chio.runtime.chaos-run-report-signature.v1`,
  `chio.runtime.chaos-run-report.v1`,
  `chio.runtime.execution-lease-signature.v1`,
  `chio.runtime.execution-lease.v1`,
  `chio.runtime.revocation-freshness-proof-signature.v1`,
  `chio.runtime.revocation-freshness-proof.v1`,
  `chio.runtime.sandbox-attestation-signature.v1`,
  `chio.runtime.sandbox-attestation.v1`,
  `chio.runtime.terminal-receipt-signature.v1`,
  `chio.runtime.terminal-receipt.v1`,
  `chio.runtime.tool-server-ack-signature.v1`,
  `chio.runtime.tool-server-ack.v1`,
  `chio.runtime.trusted-time-proof-signature.v1`,
  `chio.runtime.trusted-time-proof.v1`.
  The runtime-security claims check
  (`verify_runtime_security_claims_with_trust`) is deleted whole.
- **Capability proof, guard decision and proof-room evidence.**
  `chio.capability.proof.v1`, `chio.proof.first-run.capability-proof.v1`,
  `chio.guard.decision.v1`, `chio.proof.first-run.guard-report.v1`,
  `chio.proof-room.receipt-evidence.v1`, `chio.trust.root.v1`. The
  governed action graph keeps only its trust-roots node (section 9.31). The
  proof room survives: its receipt coverage uses `chio.receipt.v1` under the
  trusted Receipt set (section 9.1).
- **Financial passport flow and cross-issuer trust.**
  `chio.financial-agent-passport-presentation-challenge.v1`,
  `chio.financial-agent-passport-presentation-response.v1`,
  `chio.financial-agent-passport.source-manifest.v1`,
  `chio.financial.cross-issuer-entry-activation-decision.v1`,
  `chio.financial.cross-issuer-migration.v1`,
  `chio.financial.cross-issuer-trust-pack.v1`,
  `chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1`,
  `chio.financial.cross-issuer.lifecycle-checkpoint.v1`,
  `chio.financial.cross-issuer.lifecycle-generation-pin.v1`,
  `chio.financial.cross-issuer.lifecycle-result.v1`,
  `chio.cross-issuer-migration.v1`.
- **Portable agent passport.** `chio.portable-agent-passport.v1`. Its
  verifiers are deleted with it, including the public Swift SDK
  `Chio.verifyPassport` and the mobile and C ABI passport bindings.
- **Workflow receipt (removal held).** Keep the buyer path for
  `chio.workflow-receipt.v1` until the replacement vendor attestation
  (section 9.19) passes both positive and negative buyer-path tests.
  A pending-removal entry alone does not establish that replacement.
- **FROST (card w2d).** `chio.frost.authorization.v1`,
  `chio.frost.authorization-slot-checkpoint.v1`, `chio.frost.dkg-package.v1`,
  `chio.frost.dkg-round2-sealed.v1`, `chio.frost.epoch-checkpoint.v1`,
  `chio.frost.roster.v1`. The quorum ids of sections 9.20 to 9.22 and the
  unsigned `chio.quorum.roster.v1` replace them.
- **Federation exports.** `chio.federation-activation-exchange.v1`,
  `chio.federation-qualification-matrix.v1`,
  `chio.federation-quorum-report.v1`,
  `chio.federation-reputation-clearing.v1`.
- **iroh transport.** `chio.federation.transport.peer-auth.v1`,
  `chio.federation.transport.iroh.peer-directory-bundle.v1`,
  `chio.iroh.revocation-signer-endorsement.v1`,
  `chio.iroh.transport-endorsement.v1`. Chio has no iroh transport, and the
  dependency gates ban the iroh packages (section 14).
- **Web3 settlement and anchoring.**
  `chio.settlement-closure.v1`,
  `chio.anchor_batch.v1`.
- **Obligation status.** `chio.obligation.status-proof.v1`.
- **Conformance report.**
  `chio.econsim.qualification-matrix.v1`.
- **Open marketplace and parametric insurance.**
  `chio.parametric.contest.v1`,
  `chio.parametric.evidence-source-checkpoint.v1`,
  `chio.parametric.payout-intent.v1`, `chio.parametric.policy.v1`.
- **Work delegation.** `chio.work-dispatch-permit.v1`, `chio.work-offer.v1`,
  `chio.work-selection.v1`, `chio.work-subdivision.v1`.
- **Disclosure, lineage, BBS and transparency proofs.**
  `chio.attest.selective-disclosure-proof.v1`,
  `chio.bbs-projection.manifest.v1`, `chio.crypto.verification-context.v1`,
  `chio.lineage.frontier-signature.v1`,
  `chio.transparency.inclusion-proof.v1`, `chio.trust.key-state.v1`.
  `chio.crypto.verification-context.v1`, `chio.trust.key-state.v1` and
  `chio.transparency.inclusion-proof.v1` become unsigned bodies instead if
  their bodies survive the BBS deletion in `chio-selective-disclosure`
  (card w3-sweep, Step 1). Their replacement is the live id `chio.sd.presentation.v1`, signed under
  Subject (section 9.19).
- **Enterprise and regulatory export.** `chio.enterprise.approval-case.v1`,
  `chio.enterprise.evidence-export-bundle.v1`,
  `chio.regulatory.receipt-export.v1`, `chio.comptroller.surface-report.v1`.
- **Agent web and AG-UI.** `chio.agent-web-proof-envelope.v1`,
  `chio.ag-ui-receipt.v1`.
- **Trust market.** `chio.trust.reputation-import-report.v1`,
  `chio.trust.scorecard-snapshot.v1`.
- **Runtime attestation descriptors and replay audit.**
  `chio.runtime-attestation.reference-values.v1`,
  `chio.runtime-attestation.trust-bundle.v1`,
  `chio.runtime-attestation.verifier-descriptor.v1`,
  `chio.tee-bless-audit.v1`.
- **Call chains, declassification and other capability-side artifacts.**
  `chio.call_chain_continuation.v1`,
  `chio.governed-upstream-call-chain-proof.v1`,
  `chio.declassification-grant.v1`, `chio.passkey-capability.v1`,
  `chio.idp-key-snapshot.v1`, `chio.provenance-stamp.v1`.
- **Finding market.** `chio.finding-pool.store-identity-proof.v1`,
  `chio.finding-status-operator-authorization.v1`.
- **Swarm.** `chio.swarm.route-plan-receipt-signature.v1`. Route plans are
  signed under `chio.swarm.route-plan-receipt.v1` (section 9.16).
- **Signer readiness probe.** `chio.signer-readiness-probe.v1`, with its two
  callers. Readiness comes from the post-sign self-check of the first real
  signature (section 2), which fails closed.
- **Risk reports.** `chio.risk.adjudication-jurisdiction-receipt.v1`,
  `chio.risk.collateral-position-report.v1`,
  `chio.risk.comptroller-report.v1`, `chio.risk.guarantee-decision.v1`
  (D2: verified in production, signed only by the proof fixture generator).
  The `chio proof verify` branches that check them go with them.
- **Lineage record and revocation-request tags.**
  `chio.request_lineage_record.v1`, `chio.revocation-request.v1`.

**Exempt payload types.** `chio.proof-room.bundle.v1` is not a wrapper schema
id and has no signed-registry row. It is the DSSE payloadType of the
proof-room bundle, signed under ExemptDsse (section 9.28), and it is listed in
the w1b constant `EXEMPT_PAYLOAD_TYPES`.

### 9.35 Freeze questions

| Item | Question | Owner |
|---|---|---|
| SCIM deprovision receipt | On main the trust service signs it as `chio.receipt.v1` with its authority key. The candidate marks this producer for removal and keeps `chio.receipt.v1` exclusive to Receipt. It has no separate schema id in the candidate registry and adds no entry to `IDS_WITHOUT_ROLE`. | Body freeze |
| Open holders | Name the key holder for the Dispatch nonce and authorization ids, ActiveResponse, KeyLogWitness custody, CaptureFrame, StopRoot, EpochAnchor and SlotAnchor, and the enrolment of the four recovery authorities, Subject and QuorumMember keys. | Body freeze |
| Subject ids not read | Read the signers of `chio.credit.capital-authority-step-proof.v1`, `chio.credit.facility-bind.v1`, `chio.credit.iou-envelope.v1` and `chio.credit.receivable-iou-envelope.v1`, and of the `chio.commerce.*` ids that the trust-market authority key set verifies. Each stays Subject or is deleted. | Body freeze |
| Finalized bond snapshot | `chio.finding.finalized-bond-snapshot.v1` carries identity-registry members that card c7 deletes. Decide what identifies the bond's operator key (expected: the operator's `KeyId` from the escrow offer). | Body freeze, consumer wave 3 `chio-settle` |
| Delegation path | Multi-hop issuance works only within one organisation (CR-9). Whether it should work across organisations is owner question 10. Whether synthetic anchor rows count in reputation scoring. | Body freeze, then the wave that holds `chio-control-plane` |
| Anchor discovery artifact | It is unsigned. Make it a signed id (Subject or OperatorConfig) verified against the pinned operator `KeyId`, or delete the discovery-aware verifier. | Body freeze (card a8u question) |
| Seal schema bodies | The bodies of `chio.seal.key-delegation.v1` (B1) and `chio.seal.operator-enrolment.v1` (B2), registered at the freeze as seal schemas with no role (section 3.1). | Body freeze (card w2a) |
| `keys` side table | Where each envelope carries its `keys` side table. | Body freeze |
| Late rows | `chio.finding.pool-mutation-receipt.v1`, `chio.authority-recovery.v1`, `chio.weights.model-card.v1`, `chio.web3.deployment-promotion-approval.v1`, `chio.sd.presentation.v1` and the two release-key offers land with their registration. | Body freeze |
| Pending list | `PENDING_BODY_FREEZE_IDS` is empty and deleted. | Body freeze |

### 9.36 TrustServiceAttestation

- **Schema ids:** `chio.behavioral-feed.v1`;
  `chio.credit.exposure-ledger.v1`; `chio.credit.scorecard.v1`;
  `chio.credit.bond.v1`; `chio.credit.facility.v1`;
  `chio.credit.provider-risk-package.v1`; `chio.credit.capital-book.v1`;
  `chio.market.bound-coverage.v1`; `chio.market.claim-dispute.v1`;
  `chio.market.claim-package.v1`; `chio.market.claim-payout-receipt.v1`;
  `chio.market.claim-response.v1`; `chio.market.claim-settlement-receipt.v1`;
  `chio.market.placement.v1`; `chio.market.provider.v1`;
  `chio.market.quote-request.v1`; `chio.market.quote-response.v1`;
  `chio.runtime-attestation.appraisal-report.v1`;
  `chio.runtime-attestation.appraisal-result.v1`;
  `chio.underwriting.policy-input.v1`;
  `chio.portable-negative-event.v1`; `chio.portable-reputation-summary.v1`;
  `chio.public-discovery-transparency.v1`; `chio.public-issuer-discovery.v1`;
  `chio.public-verifier-discovery.v1`.
  These 25 ids are attesting facts: 20 from card
  `f2-trust-service-capability.md` (F-10, S-TS5) and five discovery and
  reputation facts published under the trust service's public authority key
  (card f2-control-plane-registry, sections 3.2 to 3.8). All moved from
  Capability by lead ruling (freeze tranche 2). Ids that move money or
  decide (prices, cover, awards, underwriting) stay on Capability (section
  9.3).
- **Key holder:** The trust-service authority key
  (`load_behavioral_feed_signing_keypair`). The role signs the trust
  service's signed facts: reports, credit records and the liability-market
  records the service attests. It is not a Capability key: a key that mints
  capabilities never signs facts about the world, and a TrustServiceAttestation
  key never mints a capability.
- **Enrolment and delegation:** Unsealed leaf enrolment. No seal scope.
- **Pin rule:** Mode A or mode B. Verifiers of these ids resolve keys under
  TrustServiceAttestation only. A TrustServiceAttestation key is refused for
  every other role (test
  `trust_service_attestation_key_is_refused_for_every_other_role`).
- **Open:**
  - On main one key signs capability material, these records and the
    kernel trusted-key set for reputation scoring (F-10). The freeze splits
    the trust-service authority key from the Capability key, and card w1b
    moves the rows.
  - How the trust service loads the key, and how it is generated.

---

### 9.37 Channel migration (B3 design)

The channel protocol survives the cutover. Pin the funding authority,
reservation authority, release publisher and transacting parties
independently. These roles have no aliases or fallback. An exact
implementation and custody review is still required.

#### 9.37.1 ChannelFunding

- **Schema ids:** `chio.channel.funding-evidence.v1`;
  `chio.channel.funding-acknowledgement.v1`.
- **Key holder:** The pinned funding authority (`channel_funding`).

#### 9.37.2 ChannelReservation

- **Schema ids:** `chio.channel.reservation-authority.v1`.
- **Key holder:** The reservation authority (`channel_reservation`).
  The payer signs under Subject using `chio.channel.reservation-payer.v1`.
  The two typed wrappers cover identical canonical unsigned reservation
  bytes including ordered signer bindings. Check each signature separately
  against its own expected party, key, domain and replay context. Require
  distinct parties and keys. Refuse a missing half, a swapped domain,
  a substituted payer, a cross-role key or any difference in body bytes.

#### 9.37.3 ChannelReleasePublisher

- **Schema ids:** `chio.channel.release-authorization.v1`.
- **Key holder:** The release publisher (`channel_release_publisher`).

Open intent, open, state, close and dispute require the expected pinned
Subject party. Only the exact Receipt authority for the associated
receipt can sign `chio.channel.terminal-outcome-commitment.v1`.

Applied alone to the recovery checkpoint, this change projects 288
single-role rows, 40 unsigned bodies, two custody statements and 121
pending removals. This projection excludes both the vendor attestation
and the holder binding. Recount from the reviewed registry at integration.

### 9.38 EconomicAnchor

- **Schema ids:** `chio.economy.anchor-view.v1`,
  `chio.economy.state-batch.v1`, `chio.economy.effect-dispatch-commit.v1`.
- **Key holder:** The configured economic state anchor. Use a distinct
  key from dispatch, receipt, channel funding and channel quorum keys.
- **Pin rule:** Before signature verification, match the anchor id,
  namespace, KeyId and positive key epoch against independent pins.
  Resolve only under `economic_anchor`. Retain authenticated historical
  epochs. A replay descriptor or service response cannot supply trust.

A signed view attests observed state. A signed batch proposes a change.
Only a verified dispatch commit with the matching committed view proves
that the specific effect was committed. Require the expected schema for
each check and reverify the signed evidence during replay.

Recompute roots and batch id from validated fields. Use the canonical
unsigned batch signing preimage including the batch id and excluding
the checkpoint digest and signature. Compute the checkpoint as lowercase
hex SHA-256 over UTF-8(`chio.economy.state-batch.checkpoint.v2`), one
zero byte and the RFC 8785 encoding of that preimage, in that order.
Sign the preimage separately under the state-batch schema. Never include
nested signatures in identity. Verify referenced evidence independently.

Require the next sequence and exact predecessor in a single-use atomic
compare-and-swap. Two concurrent attempts on one predecessor can have
at most one winner. Reject a stale predecessor, replay, changed effect,
wrong pin or substitution of a batch for a commit. Re-signing the same
body must preserve its checkpoint and cannot authorize another effect.

Relative to `c18fb537ed`, move exactly these three existing ids from
pending removal to single-role. The isolated candidate has 291
single-role rows, 118 pending removals, 40 unsigned bodies and two
custody statements. Its `tests/role_signer.rs` defines
`economic_anchor_requires_its_own_role_key_and_exact_domain` in
`chio-core-types`. That test covers role and schema isolation. It cannot
establish remote anchor trust, atomicity or replay behavior. Other
migrations require their own reconciliation.

---

## 10. The SLH-DSA seal

A seal is an SLH-DSA-SHA2-256s signature (FIPS 205, pure, empty context,
hedged with a fresh `opt_rand`) over **the subject's own 152-byte wrapper**,
the same bytes the subject's ML-DSA-87 signature covers. A seal over a
checkpoint head or a release manifest has no separate seal body and no seal
schema id of its own. A cold-root statement is a seal over the wrapper of its
own seal schema id (`chio.seal.key-delegation.v1`,
`chio.seal.operator-enrolment.v1`, `chio.suite-succession.v1`), so a seal over
one statement kind never verifies as another.

```text
SealedSubject {
  subject:    <the signed artifact, with its ML-DSA-87 signature>,
  seal_key:   KeyId,           // SLH-DSA key id (kind "rpk1" || 0x00)
  seal:       "rsig1.<...>"
}
```

`TODO(pq-code)`: member names and placement per stored record, fixed at the
body freeze.

### 10.1 Sealed subject classes

Exactly three classes carry a seal. No other artifact is sealed.

| Class | Sealed by | When |
|---|---|---|
| Checkpoint heads of the receipt log and the key log | Checkpoint-seal key | About hourly, at clean shutdown, and on demand before evidence export |
| Release manifests | Release-seal key, plus the builder's ML-DSA signature | Each release |
| Cold-root statements (operator enrolment, seal-key delegation, suite succession) | Cold root | Each statement; the cold-root signature is itself SLH-DSA |

In mode B a sealed checkpoint or release manifest requires both its
ML-DSA-87 signature and a valid seal. A cold-root statement has only the
SLH-DSA signature, verified under the independently pinned root.

### 10.2 Sealer rule (normative)

1. A sealer takes its subject from an independent source: the local log store
   for checkpoint heads, a human operator for releases and operator keys.
2. A sealer MUST NOT seal a signed message it received over the network.
3. A sealer MUST verify every seal it produces before releasing it. A faulted
   hash-based signature can leak key material, so an unverified seal never
   leaves the sealing process.
4. The checkpoint sealer runs as a separate process from the kernel. Checkpoint
   issuance does not wait for it.
5. Seals are hedged. A sealer MUST NOT request deterministic SLH-DSA signing
   (for example OpenSSL's `deterministic:1` option).

### 10.3 Release manifests

A release manifest carries the release builder's ML-DSA-87 signature (a KMS
key reached from the release workflow) and an SLH-DSA seal from the delegated
release-seal key. Rollback protection is the manifest's sequence number,
which the verifier enforces. Registry-native provenance is not load-bearing.
The manifest's schema id is `chio.release-manifest.v1`, signed under the
ReleaseBuilder role. Before W8, register the canonical schema and metadata,
capture synthetic examples and check the role controls. Require a valid
ReleaseBuilder control and refusal under Manifest or another role.
Phase C owns production verification, signing, the ceremony and publication.
A synthetic capture establishes none of those outcomes.

The draft closed body contains `artifacts`, `builder_key_id`,
`key_directory_version`, `release_line`, `release_tag`, `seal_key_id`,
`sequence`, `source_repository`, `source_sha` and `version`. Sign and
verify the shipped RFC 8785 bytes. Reject noncanonical input. Require a
nonempty array strictly ordered by unique artifact name. Each entry binds
`kind`, `name`, `sha256`, `sha512` and `size`. Sequence numbers are positive
safe integers and increase strictly within each release line.

Only `release_line` permits a colon. Accept the literals `binaries` and
`cpp`, or `npm:<slug>` and `pypi:<slug>` with exactly one ASCII colon.
The slug is `fleet` or a full match of `[a-z0-9]+(-[a-z0-9]+)*`.
Reject whitespace, Unicode lookalikes and additional delimiters without
normalization. Require the exact tag for the line, package and version.
The tag prefixes are `v`, `cpp/v`, `ts/` and `py/` respectively.
SDK fleet tags take `v<version>` after the prefix and package tags take
`<slug>-v<version>`. The version field omits the leading `v`.

Run [shared release identity cases](vectors/pq/release-line.json) through
both the manifest verifier and the installer verifier. Each synthetic row
is `[release_line, release_tag, version, expected_identity_match]`.
A positive row checks only identity. Both signatures, the pinned directory,
sequence and artifact checks remain mandatory.
`TODO(pq-code)`: confirm both consumers against the reviewed schema and
the production `verify-release.sh` interface.

---

## 11. Key status and revocation

Wave 2 target (cards w2a, w2b). Not built.

This section fixes the key log of `chio-keyring`: its events, the status of a
key at a log position, revocation, `Suspend`, sealed heads and seal-key
delegations. The verification-results section defines what a verifier
returns.

**Key log.**

1. Each key log serves exactly one authority role (section 8). The
   `Genesis` event body names the role (`operation.role`, the snake_case
   form of `AuthorityRole`), and the log's id binds it:
   `log_id = "0x" || hex(SHA-256("chio.key-log.log-id.v1" || 0x00 ||
   canonical unsigned Genesis event body))`. Genesis MUST omit `log_id`.
   The digest uses lowercase hexadecimal. Every later
   event, key authorization, checkpoint, activation commit and enterprise
   receipt of the log carries the same `log_id`. A verifier recomputes
   `log_id` from the `Genesis` body it holds and refuses the log if the
   carried value differs. A verifier for one role checks the `Genesis` role
   first and MUST refuse a log of another role, even one with the same keys,
   before any other check. It MUST refuse an inclusion proof, a consistency
   proof or a sync page whose checkpoint carries another `log_id`. An
   operator-chosen log name is not a valid `log_id`. A key-log policy MUST
   refuse the ExemptJws and ExemptDsse roles.
2. The key-log policy pins the cold root (`rpk1.`) and the set of seal keys
   the cold root has delegated.
3. Every event has a `sequence`. The key log has one checkpoint per event, so
   the checkpoint at sequence `n` has tree size `n + 1`.
4. A key's id is its `KeyId` (section 5). An event body carries no algorithm
   member. A verifier MUST refuse an event whose `key_id` is not the id of
   its `public_key`, and an event body with an `algorithm` member.
5. A key id is never re-used. A verifier MUST refuse an event that
   introduces a key id the log already holds, including a revoked one.

**Events.** The event set is closed. `key_id` and `public_key` in the event
body name the key the event acts on.

| Event | Operation members | Authorised by | Sealed | Effect |
|---|---|---|---|---|
| `Genesis` | `role` | Bootstrap key authorization | No | The initial key requires bootstrap verification and the applicable witness and activation checks before use. |
| `Rotate` | `previous_key_id`, `witness_roster_id`, `witness_roster_binding` | Old-key and new-key key authorizations | No | The new key becomes `Pending`; a witnessed activation commit makes it `Active`. |
| `AbortRotation` | `previous_key_id`, optional `recovery_policy_id` and `recovery_policy_binding` | Both the active and the pending key, or the recovery quorum | No | The pending rotation ends. |
| `Retire` | none | Active-key key authorization | No, provisional | The named key becomes `Retired`. |
| `Revoke` | none | Active-key key authorization | No, provisional | The named key becomes `Revoked`. |
| `Suspend` | `recovery_policy_id`, `recovery_policy_binding` | Recovery quorum only | No | The active key becomes `Suspended`. |
| `Recover` | `previous_key_id`, `witness_roster_id`, `witness_roster_binding`, `recovery_policy_id`, `recovery_policy_binding` | Recovery quorum, a new-key proof of possession and a witnessed activation commit | Yes | A new key becomes `Active`; the replaced key becomes `Revoked`. |

- Recovery-quorum signatures sign `chio.key-log.event.v1` and the unsigned
  event body under the KeyLogRecovery role. They sit in the envelope's `recovery`
  slot, ascending by `authorizer_id` with no repeat, at most 64. Key
  authorizations sign `chio.key-log.key-authorization.v1`, which describes the
  signer's own custody only (section 8). Each sits in the envelope slot of its
  name (`bootstrap`, `old_key`, `new_key` or `active_key`) as
  `{key_id, signature}`. The verifier rebuilds the statement from the event;
  the envelope never carries it.
- The slots each event needs are exact: `Genesis` `bootstrap`; `Rotate`
  `old_key` and `new_key`; `Retire` and `Revoke` `active_key`;
  `AbortRotation` `active_key` and `new_key`, or `recovery`; `Recover`
  `recovery` and `new_key`; `Suspend` `recovery`. Any other set is refused.
- `Retire` and `Revoke` MUST NOT name the active key. Only `Suspend` stops
  the active key without a seal.
- Leaf enrolment and rotation (`Genesis`, `Rotate`) are unsealed.

Key statuses: `Active`, `Pending`, `VerificationOnly`, `Suspended`, `Retired`
and `Revoked`. A key record carries `key_id`, `public_key`, `status`,
`activated_at`, `activated_position`, `deactivated_at`,
`deactivated_position` and `verify_until`. Both positions are tree sizes.
`activated_position` is the tree size at which the key became usable.
`deactivated_position` is the tree size that first includes the deactivating
event (`Retire`, `Revoke` or `Suspend`, or the `Recover` that replaces the
key).

The draft uses the following body definitions pending freeze review:

- Key authorization (`chio.key-log.key-authorization.v1`):
  `{ schema, log_id, event_body_hash, authorizer_key_id, slot }`. `slot` is
  one of `bootstrap`, `old_key`, `new_key` or `active_key`.
  `authorizer_key_id` is the signer's own id. `event_body_hash` is
  `SHA-256("chio.key-log.event-body-digest.v1" || 0x00 || canonical
  unsigned event body)`.
- The key-log event body has no `algorithm` member and includes the
  `suspend` operation. `previous_event_hash` is absent if and only if
  `sequence` is 0.
- The time anchor has one kind, the key-log checkpoint. The `external` and
  `receipt-checkpoint` kinds are deleted.
- Key-log leaves use these domains: `chio.key-log.leaf.key-event.v1`, and
  for federation `chio.key-log.leaf.quorum-roster-link.v1`,
  `chio.key-log.leaf.quorum-epoch-checkpoint.v1` and
  `chio.key-log.leaf.quorum-completed-slot.v1`, each followed by `0x00`.
  Leaf hash = `SHA-256(0x00 || domain || canonical body)`, where the body is
  the unsigned key-log event body, the quorum roster alone (not its
  acceptances, keys or rotation certificate), the epoch checkpoint body, or
  the slot checkpoint body whose `state.status` is `completed`. Node hash =
  `SHA-256(0x01 || left || right)`. A leaf carries no `log_id` of its own; the
  checkpoint that commits it carries the log's `log_id`.

**Checking inclusion.** Select the leaf kind required by the operation.
Recompute the leaf from that kind and the canonical unsigned body before
checking the path. A caller-supplied digest can represent an interior
node. Matching a root with that digest alone cannot prove membership
as a particular leaf kind. Verify the body schema and authenticate the
checkpoint, log identity and tree size separately.

**Key-log digests.** Every identity and chain link in the key log is over a
body, never over signature bytes. Each is SHA-256 of the domain, `0x00` and
the canonical body, written as `0x` followed by 64 lowercase hexadecimal
characters:

| Value | Domain | Body |
|---|---|---|
| `event_body_hash` | `chio.key-log.event-body-digest.v1` | Unsigned event body |
| `previous_event_hash` | (the previous event's `event_body_hash`) | |
| `checkpoint_hash`, `previous_checkpoint_hash` | `chio.key-log.checkpoint-body.v1` | Checkpoint body |
| `activation_commit_hash` | `chio.key-log.activation-commit-body.v1` | Activation commit body |
| `log_id` | `chio.key-log.log-id.v1` | `Genesis` event body without `log_id` |

`transaction_id` is `"key-tx:"` followed by the hex SHA-256 of
`"chio.key-log.enterprise-transaction-id.v2" || 0x00 ||` the canonical
unsigned event body. `previous_checkpoint_hash` is absent if and only if
`checkpoint_sequence` is 0. A witness signs
`chio.key-log.witness-statement.v1` over `{schema, checkpoint_hash}`, so it
cosigns a checkpoint body, not an operator signature. The activation commit
body lists its witnesses in `witness_ids`, strictly ascending; their
signatures travel in the envelope, and the verifier refuses unless the
envelope's witness ids equal `witness_ids` exactly. Two signings of one event
have one `previous_event_hash` downstream, and two operator signatures of one
checkpoint have one `checkpoint_hash`.

The key record is not a wire type. `TODO(pq-code)`: the sync response's
`sealed_heads` (freeze tranche 2, T2-0).

**Status at the anchored position.**

1. An artifact's log position `p` is the tree size of the key-log checkpoint
   that its time anchor names. The anchor is
   `chio.key-log.artifact-time-anchor.v1`, signed under KeyLogTimeAnchor.
2. A time anchor of any other kind gives no log position. A verifier MUST
   refuse it. The only time-anchor kind is the
   key-log checkpoint. The `External` and `ReceiptCheckpoint` kinds are
   deleted.
3. An artifact anchored at `p` is judged by the honoured events with
   `sequence < p`, never by the log's current state. The key verifies the
   artifact only if its status in that state is `Active`, or
   `VerificationOnly` with the anchor time before `verify_until`.
4. Positions are tree sizes. A key is valid for an artifact anchored at `p`
   only when `activated_position <= p < deactivated_position`. A key with no
   deactivating event has no upper bound. `Pending` never verifies. An
   artifact anchored exactly at `deactivated_position` is refused, and one
   anchored at `deactivated_position - 1` is judged by the status before the
   deactivating event.
5. An artifact proven under a sealed head that precedes a revocation stays
   valid.

**Provisional revocation.**

1. An unsealed `Revoke` or `Retire` takes effect at once at its position.
   It is provisional until a sealed head at or after its position covers it.
2. A verifier MUST report a verdict that rests on a provisional event as
   provisional: for example "revoked, pending seal" against "revoked,
   sealed".
3. A sealed head is authoritative for its position. When a valid seal covers
   a checkpoint whose hash differs from the retained checkpoint at the same
   sequence, the verifier records the conflict as equivocation evidence,
   discards the retained unsealed checkpoints, events and activation commits
   from that sequence on, keeps the sealed branch and re-syncs. A
   provisional event that the sealed branch omits is dropped.
4. Two conflicting unsealed checkpoints halt the verifier with an
   equivocation error. So does a sealed checkpoint that conflicts with an
   earlier sealed checkpoint. An unsealed checkpoint never discards a sealed
   one.

**Suspend.**

1. `Suspend` names the current active key. Only the recovery quorum
   authorises it. A verifier MUST refuse a `Suspend` signed below the
   quorum threshold, or signed by the active key or a KeyLogOperator key. A
   `Suspend` carries no new-key proof.
2. `Suspend` is unsealed and takes effect at its position. The active key
   becomes `Suspended` with `deactivated_position` set. A pending rotation
   key becomes `Retired`, because the key now in doubt authorised its
   rotation.
3. While a key is `Suspended`, the log has no honoured active key. Signers
   for the log MUST refuse to sign, and rotations cannot be staged or
   activated. The log accepts no event except `Recover`.

**Recover.** A `Recover` takes effect only when the checkpoint at its
sequence, or a later checkpoint, carries a valid seal. Until then the event
is retained and has no effect, and a `Suspended` key stays suspended. When
it takes effect, the replaced key becomes `Revoked`. Its
`deactivated_position` is the earlier of its `Suspend` position and the
`Recover` position.

**AbortRotation** is unsealed. It needs both the active and the pending key,
or the recovery quorum.

**No reinstatement.** No event returns a `Revoked`, `Retired` or `Suspended`
key to `Active`. Nothing unsealed can extend `verify_until` or lift a
`Suspend`. A sealed `Recover` lifts a `Suspend` by activating a new key, and
the suspended key becomes `Revoked`. A provisional event dropped by a sealed
head was never on the authoritative branch, so dropping it reinstates
nothing. A key that must return is enrolled again as a new key with a new
key id.

**Sealed key-log heads.** A sealed head is kept beside its checkpoint and
outside the checkpoint's hash:

```text
SealedKeyLogHead {
  checkpoint_sequence: u64,
  checkpoint_hash:     Hash,
  seal_key_id:         KeyId,          // the seal key's id
  seal:                SealSignature   // over the checkpoint's own 152-byte wrapper
}
```

The seal verifies under `chio.key-log.checkpoint.v1` with a seal key whose
delegation scope set contains that id. A key-log sync response carries the
sealed heads beside the checkpoints. A store MUST verify a seal before it
stores it.

**Delegations.**

1. The cold root signs only seal-key delegations, operator-key enrolments and
   suite succession. A verifier MUST refuse a checkpoint head sealed directly
   by the cold root.
2. The checkpoint-seal key's delegation carries a closed, exact scope set:
   `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}`. A verifier
   MUST refuse a delegation whose scope set is empty or names any other
   scope.
3. A verifier MUST refuse a seal whose key is not delegated, or is delegated
   for a scope set that does not contain the subject's schema id.
4. The sealer rule (in the SLH-DSA seal section) applies to each scope
   separately. The key-log sealer takes a head from the local key-log store
   only. It MUST refuse a head that is not in that store.
5. A delegation ends only when the cold root revokes the seal key. The
   revocation is a `chio.seal.key-delegation.v1` statement with `action`
   `revoke`, sealed by the pinned cold root, never by the revoked key. It
   names the same key, key class and scope set as the delegation it ends,
   and names that delegation by `delegation_body_digest`, the SHA-256
   digest of the original delegation wrapper. Only a revocation carries
   this field. `action` is a closed enum
   in the signed body; a statement with any other action is refused. A
   verifier refuses a seal over a head at or after the revocation's
   `effective_position`, and a seal over a head before the delegation's
   `effective_position`. A delegation has no expiry member. Positions are
   key-log tree sizes, at least 1.
6. A delegation is a cold-root statement and carries only the cold root's
   SLH-DSA signature: `{body, seal}`, where `seal` is `rsig1.` text over the
   wrapper of `chio.seal.key-delegation.v1` and the body. The body carries
   `schema`, `action`, `key_class`, `seal_key` (the `rpk1.` key itself; its
   id is derived), `scopes` and `issued_at`. A `checkpoint_seal` delegation
   and its revocation MUST each carry `log_id` and `effective_position`.
   The checkpoint scope set is exactly
   `["chio.checkpoint_statement.v1", "chio.key-log.checkpoint.v1"]`. A
   `release_seal` grant or revocation MUST omit both fields, even as null.
   The release scope set is
   exactly `["chio.release-manifest.v1"]`. There is no cold-root key class.
   The statement's identity is SHA-256 of its wrapper, never of the seal
   bytes. Its seal schema id is `chio.seal.key-delegation.v1`
   (B1), registered at the body freeze (section 3.1). Until it is
   registered, a verifier MUST refuse every seal on a key-log head. Every
   result is then `signature-verified`, and no `Recover` takes effect.
7. The cold root enrols the bootstrap operator key outside the log under
   `chio.seal.operator-enrolment.v1` (B2). Enrolment has no
   `effective_position` and creates no leaf. The bootstrap operator key
   and the KeyLogOperator checkpoint key MUST be distinct.

**Checkpoint delegation binding.** Verify both cold-root
signatures when applying a revocation. Hash the complete original grant
wrapper, including the original log id, position and issue time in its
body. Match the revocation to that digest and the original key, class,
scope set and log id. Require the independently trusted log, grant,
applicable revocation and checkpoint to agree on one log id. A seal key
and tree size shared by two logs never authorize a substitution.

For a key-log checkpoint use its own log id and tree size. For a receipt
checkpoint use the signed `receipt_key_log` coordinate below. Convert a
zero-based event sequence to a tree size by adding one. Compare only
positions from the same log. Require `grant <= position` and, if revoked,
`position < revoke`. A release seal has no such log coordinate.

**Bootstrap verification order.**

1. Check the expected role and the unsigned `Genesis` body at sequence 0.
   Reject `log_id` or `previous_event_hash` even if null.
   Recompute the initial leaf key id. Derive the log id and the event body hash
   independently using the two domains in the key-log digest table.
2. Verify the out-of-log enrolment under the independently pinned cold
   root. Require the derived log id and the configured bootstrap public
   key to match the enrolment. Refuse missing, conflicting or revoked trust. A key
   presented by the log cannot establish its own authority.
3. Verify the `bootstrap` slot under that enrolled key. Its key
   authorization binds the derived log id and `event_body_hash`. Verify
   the first checkpoint at tree size 1 under the distinct checkpoint
   operator. Reject swaps or reuse among leaf, bootstrap and checkpoint
   keys. Reject a mismatch in
   role, log id or event hash before accepting Genesis. Require witness and
   activation checks before use. Every successor
   binds the same log id and the preceding event body hash.

Conformance cases must vary one input at a time, including an embedded
Genesis log id, a different role, an enrolment for another log, an absent
or revoked enrolment, swapped or identical operator keys and a bootstrap
authorization over a different event. A valid bootstrap must succeed
without an enrolment event. These are required cases pending independent
review of the freeze vectors.

One compromised checkpoint-seal key can forge seals over both receipt-log
and key-log heads. It can therefore make a forged `Recover` or a forged
revocation look sealed. The cold root revokes it like any seal key.

---

## 12. Verification results

Wave 2 target (cards w2a, w2b). Not built.

Every function that verifies an artifact or a key returns exactly one of two
typed results, `signature-verified` or `archive-verified`. There is no
third. No API returns a bare success: no verifier returns a unit value, a
boolean or a bare key record when it succeeds. This rule holds in the spec
and in every SDK.

| Result | Definition | Requires |
|---|---|---|
| `signature-verified` | Every check passed, and the conditions for `archive-verified` do not hold. The checks are: the ML-DSA-87 signature is valid over the expected wrapper; the wrapper's schema digest is the SHA-512 of the artifact's schema id; that schema id belongs to the expected role; the key is trusted for that role; and the key's status at the artifact's anchored log position permits verification. | Mode A or mode B |
| `archive-verified` | Every check of `signature-verified` passed. In addition, the artifact's own hash is included in an SLH-DSA-sealed log at or before its anchored position (item 3). The key's status at the anchored position is computed from a retained key log that a sealed head at or after that position covers, and no provisional event decides the verdict. The head's seal verifies under a seal key that the cold root delegated with `chio.key-log.checkpoint.v1` in its scope set. | Mode B |

1. A `signature-verified` result whose verdict rests on an unsealed status
   change names the log position after which the status is provisional.
2. A caller that needs `archive-verified` MUST ask for it explicitly. The
   request fails with `NotArchiveVerified` when the result is
   `signature-verified`.
3. Archive verification needs two proofs. An artifact is `archive-verified`
   only when its own hash is included in an SLH-DSA-sealed log at or before
   its anchored position. The artifact's position comes from a time anchor
   signed by an ML-DSA key. After a lattice break that key can be forged,
   and a new artifact can be anchored at an old, sealed position. The ML-DSA
   anchor alone is therefore never enough. The key-log result proves only
   the key's status at the position (`KeyStatusArchiveVerified`). For an
   artifact held in a sealed log, such as a receipt, the log's verifier
   MUST also require an inclusion proof to a checkpoint and a consistency
   proof to a sealed head of that log, whose seal verifies under a seal key
   delegated with `chio.checkpoint_statement.v1` in its scope set. That
   verifier returns `archive-verified` only when both proofs hold. The
   artifact-level result is constructible only from both proofs.
   For ordinary receipts, the canonical receipt checkpoint MUST bind
   `receipt_key_log` under both the checkpoint signature and the seal.
   This coordinate contains the Receipt-role `log_id`, `checkpoint_hash`
   and a positive `tree_size` no greater than 9007199254740991. The
   receipt batch count and checkpoint number are not key-log positions.

   At sealing, require the latest independently trusted, witnessed local
   head of that Receipt log and prove consistency with retained history.
   For historical verification, prove that exact head under the sealed
   history. A later head can prove consistency but cannot replace the
   signed coordinate. Apply the delegation interval at that position and
   require it to be no later than the artifact anchor. A future grant
   confers no authority over an earlier artifact. Until these checks are
   implemented and reviewed, do not promote a receipt to
   `archive-verified`.
4. The offline evidence-bundle verifier requires `archive-verified`.
5. A head with its seal stripped yields at most `signature-verified`, so
   stripping a seal is detectable.
6. Until the seal-delegation schema id is assigned (key status and
   revocation section, delegations item 6), every result is
   `signature-verified`.

`TODO(pq-code)`: the evidence-bundle format (WS2) and the error code for each
failed condition.

---

## 13. Suite succession

There is no algorithm agility at run time. A future suite is introduced by a
spec change that adds new labels (for example `pk2.`, `sig2.`) and new
implementation types. It is enrolled by a `chio.suite-succession.v1`
statement signed by the cold root. A verifier that does not implement the
named suite refuses artifacts of that suite. Nothing in `chio-pq-1` reads an
artifact of another suite.

---

## 14. Transport key exchange

- **Scope of the Chio profile.** `Profile::Chio` is for links between
  Chio's own Rust processes: the control client, cluster peers, kernel hosts
  to the trust service, and broker adapters. Every surface that a non-Rust
  client or a browser can reach uses the public profile (`Profile::External`)
  and has a boundary register row. On those surfaces, Chio-native ML-DSA-87
  signatures on the payloads carry post-quantum authenticity. Reason: at the
  runtime versions the SDKs pin, no non-Rust TLS stack completes a
  Chio-profile handshake. This is revisited when the pure ML-KEM and ML-DSA
  TLS drafts are RFCs and the SDK runtimes support them.
- Listeners between Chio processes use `Profile::Chio` by default. A
  listener that serves browsers, SDKs or other third parties uses the public
  profile explicitly. The option is `--tls-profile chio|public` (card a7c).
- **Trust service listeners.** `chio trust serve --listen` and the internal
  listener use `Profile::Chio`. A separate `--web-listen` listener always
  uses the public profile, with its own certificate. It carries the
  dashboard, the routes that take no Chio credential (wallets, browsers,
  third parties), and the bearer-authenticated read routes that the dashboard
  and the SDK receipt-query clients call. No operator write, admin,
  kernel-host or metrics route is on it; every other route answers 404
  there. Without `--web-listen` there is no browser or third-party surface.
  SCIM provisioning is an operator write and stays on the control listener.
  Followers forward requests to the leader's control listener, so every
  forwardable route is served there as well as on the web listener.
  `TODO(pq-code)`: specified in card a7i, not built.
- **Kubernetes admission webhook.** TLS 1.3 only, and it refuses to start
  without a certificate (register row 21). `TODO(pq-code)`: specified in
  card a8v, not built.
- `Profile::External` trusts the Mozilla root set plus any roots the operator
  passes explicitly. It does not read the operating system's trust store. A
  private or corporate root is added by flag or configuration, and the error
  for an unknown root says how. `TODO(pq-code)`: option names, from cards a7a
  and a7e.
- Chio-to-Chio TLS (`Profile::Chio`): TLS 1.3 only, key-exchange group
  `MLKEM1024` only, ML-DSA-87 certificates from `chio-pki` (root and leaf,
  7-day leaves).
- External listeners (`Profile::External`): TLS 1.3, group `X25519MLKEM768`
  or `SECP384R1MLKEM1024` required, WebPKI certificates. Browser-facing
  listeners use P-384 leaf keys. These are register rows 12 and 13.
- `chio-tls` is the only place a TLS configuration is built. At startup it
  asserts that the provider and key-exchange groups are the expected ones.
- Chio has no iroh transport. The dependency gates (`ci-gates/pq-bans.toml`
  and `deny.toml`) ban `iroh`, `iroh-gossip`, `iroh-blobs` and `iroh-relay`.
- Database links are a boundary, not a Chio-to-Chio link (register row 17).
  The database driver uses its default groups, which prefer `X25519MLKEM768`
  but can negotiate a classical group if the server offers nothing else, and
  the negotiated group cannot be checked. Operators SHOULD reach the database
  over a private network or a local socket, and SHOULD run a database server
  built against OpenSSL 3.5 or later so the hybrid group is offered.
- There are no Chio KEM key types outside TLS, no HPKE, and no sealing of
  data to a recipient key.

---

## 15. On-chain release authorisation

`TODO(pq-code)`: this section is specified, not built. Cards c1 (`chio-lms`),
c2 (`ChioLmots.sol`), c3 (escrow and bond vault), c4 (`chio-web3-release`)
and c7 (registries) build it.

### 15.1 Release keys

- Escrow and bond release is authorised on chain by one LM-OTS signature
  (`LMOTS_SHA256_N32_W4`, RFC 8554 section 4).
- Each escrow and each bond has its own release key. A release key signs one
  message.
- LM-OTS is a named exception for contracts only. It is never used for a
  Chio-native artifact. It is not a Chio signer and has no authority role.
- The release key is derived from a master secret with HKDF-SHA-512. The
  HKDF `info` is 137 bytes of fixed-width fields: purpose, chain id, contract
  address, capability id or bond id, depositor or principal, and a fresh
  nonce.

### 15.2 The release-key offer

- The operator binds each release key off chain with an ML-DSA-87-signed
  offer. The schema ids are `chio.web3-escrow-release-key-offer.v1` and
  `chio.web3-bond-release-key-offer.v1`. The Subject role signs both.
- The offer digest is the SHA-256 of the offer's 152-byte signing wrapper.
  The escrow or bond terms carry it as `releaseKeyOfferDigest`. The terms
  also carry `operatorKeyId`, the `KeyId` of the operator's ML-DSA-87 key.
  So the escrow id or vault id commits to the exact offer.
- The chain does not check the offer. The depositor verifies it before
  funding. The beneficiary verifies it before performing.
- Each verifier pins the operator by exact `KeyId`. The depositor uses the
  operator `KeyId` from its own configuration. The beneficiary uses the
  `operatorKeyId` it reads from the terms on chain, and then checks that the
  on-chain terms equal the offered terms. A key that is only a member of the
  Subject set is not enough.

**Bond allocation checks (B8 design).** Require `operator_key_id` to
match the configured operator, the verified release-key offer and the
finalized vault terms. Reject a changed operator for an immutable vault.
Pin the seller and observer independently. Require authenticated hold
evidence binding the held amount to the same chain, contract, vault,
allocation, denomination and finalized snapshot. Reject absent, stale or
mismatched evidence. Never infer zero from an omitted amount. Historical
confirmation requires the original trusted pin and terms and MUST NOT
redispatch the operation.

### 15.3 The release secret store

- The operator's release secret store records each issued key. It records
  the message a key signs before the signature leaves the store.
- The store is bound to the identity of one master secret. A key signs only
  in the store that issued it.
- The store refuses a database file restored from an earlier copy.
- A whole-volume snapshot restore is not detected, and after any restore
  every issued and unsigned key is abandoned. The escrow or bond then returns
  its funds after its deadline.
- The contracts do not check that a release key is unique. Such a check
  would let anyone block a creation by front-running it. The one-message rule
  lives in the store.

### 15.4 On-chain messages

- Every message a release key signs is a Keccak-256 digest. It carries a type
  hash, the chain id and the contract address. A signature made for one
  escrow or bond does not verify for another escrow or bond, on another
  chain, or on another deployment.
- `ecrecover`, EIP-712 release signing and `permit` are deleted. No Chio
  contract contains signature-recovery code or an ERC-1271 call.
- The Solana settlement path is deleted. The `chio-anchor` Solana memo lane
  stays. It is a timestamp memo, and Chio verifies no signature there
  (boundary register row 2).

### 15.5 Contract rules

- **No on-chain operator gate.** Creating an escrow or locking a bond reads
  no registry. The depositor checks the operator through the signed offer.
- **Pause blocks creation only.** The admin account can stop new escrows and
  bonds. Release, settlement and every payment call always work.
- **Each escrow and each bond settles once.** A bond's one settlement carries
  the whole slash distribution.
- **Payees pull.** Settling moves no tokens. It records what each payee is
  owed. Each payee is paid by a separate claim call. Anyone may send that
  call, and it pays only the recorded payee. The depositor or principal
  collects the remainder by its own call.

### 15.6 Registries and anchoring

- The identity registry is deleted and not replaced. No Chio contract holds
  an operator table.
- The root registry is replaced by `ChioAnchorRegistry`. Its `anchor` call is
  permissionless. It records the first block time at which a tuple
  (`operatorKeyId`, checkpoint sequence, Merkle root, tree size) was seen. A
  repeat call changes nothing and does not revert.
- An anchor gives a root no authority. A root is authentic only when the
  verifier holds the ML-DSA-87-signed checkpoint for it (Checkpoint role) and
  the anchor id computed from that checkpoint is on chain.
- Delegate publishers, on-chain sequencing and on-chain Merkle verification
  are deleted. Inclusion proofs are checked off chain with SHA-256.

---

## 16. Boundary register

These classical dependencies are controlled by third parties. They are the
only places classical cryptography appears in a Chio deployment. A Chio
evidence body that records one of them carries the third-party artifact's
digest and its register tag, never an algorithm member.

The machine-readable register,
`spec/security/chio-classical-boundary-register.v1.json`, is the only source
of the tag strings and of each row's algorithm classes. This table copies the
tags from it. Where they differ, the JSON file wins and this table is
corrected. Row numbers are stable identifiers that other documents cite.
Numbers 6 and 11 are not assigned.

| # | Tag | Classical dependency | Controlled by |
|---|---|---|---|
| 1 | `chain-account-secp256k1` | secp256k1 account signatures, including the account that submits `release` and `anchor` transactions | Ethereum, Base |
| 2 | `chain-consensus` | Chain consensus and sequencing, including Solana for the `chio-anchor` memo lane (a timestamp memo; Chio verifies no Ed25519 signature there) | Ethereum, Base, Solana |
| 3 | `erc20-token` | ERC-20 token contracts | Token issuers |
| 4 | `oracle-price-feed` | Price-feed signatures in `chio-link` | Oracle networks |
| 5 | `tee-quote-chain` | TEE quote chains | AMD, Intel, AWS, Azure, Google |
| 7 | `mobile-app-attest` | App Attest, Play Integrity | Apple, Google |
| 8 | `github-oidc` | GitHub Actions OIDC to the builder KMS; trusted publishing | GitHub, registries |
| 9 | `registry-provenance` | Registry signatures and provenance | Registries, Sigstore |
| 10 | `bitcoin-pow-ots` | Bitcoin proof-of-work via OpenTimestamps (no signature) | Bitcoin |
| 12 | `webpki-public` | Public WebPKI chains, and the P-384 leaf keys Chio generates for browser-facing listeners | CAs, browsers |
| 13 | `tls-external-hybrid` | Hybrid groups offered to third parties in `Profile::External` | Peers |
| 14 | `idp-jwt` | External identity-provider JWT algorithms | Identity providers |
| 15 | `kms-vault-transport` | KMS and Vault transport: server authentication is classical WebPKI | Cloud providers |
| 16 | `release-bootstrap` | Distribution of the release root pin, installers and docs | WebPKI, GitHub |
| 17 | `database-link` | Database links: TLS to the operator's Postgres through sqlx with default groups | Operator, database vendor |
| 18 | `quic-initial-aes128` | AES-128-GCM for QUIC Initial packets (a protocol requirement, not a classical public-key dependency). `TODO(pq-code)`: pending card w4i, which checks whether any QUIC user remains | RFC 9001 |
| 19 | `oid4vp-wallet-key-binding` | Holder key-binding algorithms of external wallets in OID4VP presentations | Wallet vendors |
| 20 | `aws-sdk-link` | AWS SDK links: the stable SDK takes no custom TLS provider, so these links cannot use the `chio-tls` constructor. The negotiated provider and groups are recorded by card a7g | AWS |
| 21 | `TODO(pq-code)`: tag from card a8v (specified, not built) | Kubernetes admission webhook: the API server connects with TLS 1.3 to a certificate the operator supplies; the webhook refuses to start without one | Kubernetes |
| 22 | `webpki-public` | Trust service web listener (`chio trust serve --web-listen`): TLS 1.3 with a hybrid ML-KEM key exchange and a classical WebPKI certificate, because browsers, wallets and third-party clients cannot speak the Chio profile. It serves only the routes card a7i lists. No operator write, admin, kernel-host, peer or metrics route is served there. Off unless `--web-listen` is given | WebPKI; closes when browsers accept ML-DSA certificates |
| 23 | `did-resolver-external` | External DID resolvers reading `did:chio` documents: the verification method is a `JsonWebKey` with the JOSE `AKP` key type and `alg` `ML-DSA-87`. A resolver that does not know `AKP` fails closed and gets no key | Third-party DID resolvers; closes for each resolver when it supports `AKP` |

Recorded residual, not a classical dependency: 256-bit hashes bind at 128-bit
collision strength (section 1.1).

Chio holds exactly two classical private keys, and signs no Chio-native
artifact with either of them:

- the P-384 leaf keys of browser-facing listeners (row 12);
- the secp256k1 chain-account key that signs `release` and `anchor`
  transactions (row 1).

Chio holds no Solana key.

---

## 17. Sizes

| Item | Size |
|---|---|
| ML-DSA-87 public key | 2,592 B |
| ML-DSA-87 signature | 4,627 B |
| SLH-DSA-SHA2-256s seal | 29,792 B |
| Receipt | about 6 KB |
| Capability at delegation depth 3 | about 25 KB |
| Sealed checkpoint head | about 46 KB |

Capability tokens do not fit in an HTTP header. A token is presented once in
a request body to `POST /v1/capabilities/present` and referenced afterwards
by a random 32-byte handle, sent as `caph1.` followed by 64 lowercase hex
characters. The request body is an envelope with exactly two members,
`{"capability": <token object>, "caller_proof": "<proof>"}`, capped at
128 KiB, with the token capped at 64 KiB. `TODO(pq-code)`: after the cutover,
tokens carry key ids, and a cutover card adds `keys` as a further member of
the same envelope (card A8a).
That later shape is not current. The server stores only the handle's
SHA-256 hash. The handle is valid only for the verified source of the caller that presented it: the mTLS
peer certificate, or a proof of possession under the capability's subject
key, or both. A caller with neither is refused. A handle lives at most 900
seconds. Its expiry is the smaller of the token's expiry and the configured
lifetime. Operators may lower the lifetime to as little as 30 seconds, but
may not raise it. A content hash may identify a token. It never authorises
one, and a bare 64-hex-character value never parses as a handle. DPoP and
subject proofs never travel in an HTTP header. A per-request proof is
presented in the body of `POST /v1/proofs/present` for a single-use proof
handle, `prfh1.` followed by 64 lowercase hex characters, that lives at most
60 seconds. The next request carries it in `x-chio-proof-handle`. A proof is
accepted only for a capability that the same subject key has already
presented to that process. `GET /v1/proofs/authority` is unauthenticated.
A client compares its value with its own configured value and refuses on
any difference. The commands `chio capability present` and
`chio capability prove` print the two handles. Handles are per process,
so the sidecar runs as exactly one replica for the alpha. `chio api protect`
refuses to start with more than one declared replica until a PostgreSQL
handle store exists. Declaring fewer replicas than are actually running
allows proof replay. `TODO(pq-code)`: card a8n specifies the replica check;
it is specified and not built. `TODO(pq-code)`: cards a8a-6 and a8i-2 specify these routes
and commands. They are specified and not yet shipped. The normative
rules are [HTTP-SUBSTRATE.md](HTTP-SUBSTRATE.md) section 6.1 and
[PROTOCOL.md](PROTOCOL.md) section 5, "Capability Presentation".

---

## 18. Removed

The following are not part of Chio. An implementation MUST refuse them where
they could appear, and MUST NOT contain code that reads them.

- Ed25519 keys and signatures, with no exception.
- The Ed25519 + ML-DSA-65 hybrid and every `hybrid:` encoding.
- ML-DSA-44 and ML-DSA-65.
- ECDSA P-256 and P-384 signatures by Chio keys (except boundary row 12).
- FROST threshold signatures. Federation uses quorum certificates.
- BBS signatures. A receipt presentation carries the full signed receipts
  plus a holder-signed `chio.sd.presentation.v1` statement, and reveals each
  receipt whole.
- X25519 sealing, HPKE and ML-KEM key types outside TLS.
- The crypto-floor policies (`pq_required`, `allow_hybrid`,
  `allow_classical`) and the `crypto_floor` member.
- The `algorithm` member and every other member that names a scheme.
- Signing wrapper v1.
- Sigstore, cosign and Rekor as Chio signing or transparency mechanisms.
- `did:web`, `did:key` and `did:jwk` as inputs. `did:chio:<KeyId>` is the only
  DID method.

---

## 19. Conformance

Conformance vectors are generated by `cargo xtask regen-signed` with the
known-answer test signer and checked into `tests/bindings/vectors/`. Every
SDK reproduces or verifies them. Negative vectors that every verifier MUST
refuse:

1. A body with an `algorithm` member.
2. A signing wrapper v1 message.
3. An Ed25519 key or signature in any position.
4. A seal-stripped head presented for archive verification (must yield at
   most `signature-verified`).
5. A forged unsealed `Revoke` against a receipt under an earlier sealed head
   (the receipt stays `archive-verified`).
6. A provisional revocation omitted from the next sealed head (it is dropped).
7. A roster link with no log inclusion proof.
8. A capability content hash presented as a capability handle.
9. A `keys` side table holding two different keys with one key id.
10. A key enrolled for an exempt format used on a wrapper schema, and the
    reverse.
11. A key or signature with both wrong length and wrong label. Refuse on
    encoded byte length before inspecting the label.
12. A checkpoint delegation or revocation without a log id, a revocation
    swapped between two logs with the same key and tree size, or a release
    delegation or revocation carrying a log id or position.
13. A stale head at sealing, forked history, a substituted later head, a
    receipt count used as a key-log position, a grant after the artifact
    anchor or a seal exactly at revocation. Include a positive control at
    the grant and immediately before revocation.

**Synthetic key-log example.** Use the seven ASCII bytes `{"n":1}`
without a newline for each of four leaves. In order, use the key event,
roster link, epoch checkpoint and completed slot domains above. Hash
each adjacent pair, then hash the two resulting nodes from left to right.
The expected root is
`0x435bfd4e3ac1d4e0cfb1063e296773b3aa97b31f507b2e549b016374e2096660`.
Run [the Python 3 leaf checks](vectors/pq/check_leaf_domains.py) to
replay the four matches and twelve substitutions. The shared input
isolates the kind prefix. It is synthetic and carries no record authority.

Run [the draft digest controls](vectors/pq/check_seal_binding.py) with
Python 3. They hash synthetic grant bodies and model the rejection rules.
They do not exercise the production decoder or verify signatures.

`TODO(pq-code)`: vector file names, from the wave-3 generator.
