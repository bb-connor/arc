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
| Hash-based seal | SLH-DSA-SHA2-256s (FIPS 205), on three subject classes only (section 9) |
| Chio-to-Chio key exchange | ML-KEM-1024 inside TLS 1.3 (`MLKEM1024`), pure (section 13) |
| Identifiers and digests | SHA-256 |
| Wrapper digests | SHA-512 |
| Symmetric | ChaCha20-Poly1305, HKDF, HMAC-SHA-256 (unchanged) |
| On-chain release authorisation | LM-OTS `LMOTS_SHA256_N32_W4` (RFC 8554), contracts only (section 14) |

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

1. Releases cannot be forged.
2. Receipts under a sealed checkpoint head stay provable after a break of
   ML-DSA.
3. A cold root survives from which a replacement suite can be enrolled
   (section 12).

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
differ in their bytes. No identifier is derived from signature bytes, except
where an artifact's id is defined over the whole signed envelope on purpose
(for example a Merkle leaf over a receipt envelope).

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
   an unregistered id. No helper signs raw caller text.

### 3.1 Schema registry

Each signed artifact type has exactly one registered schema id, and a
request and its response are two artifact types with two ids. Every id is
listed in `spec/schemas/registry.json` with its authority role (section 8)
before an implementation emits it. The verification helper refuses an id
outside the registry. The list of ids is in `spec/PROTOCOL.md` section 4.5.

New ids introduced by this suite:

| Schema id | Signed by | Purpose |
|---|---|---|
| `chio.key-enrolment.v1` | Cold root (SLH-DSA) or operator key (ML-DSA), per section 7 | Enrols a key into a role |
| `chio.seal-key-delegation.v1` | Cold root (SLH-DSA) | Delegates a scoped seal key |
| `chio.suite-succession.v1` | Cold root (SLH-DSA) | Enrols a replacement suite (section 12) |
| `chio.quorum.authorization.v1` | Each federation member (ML-DSA) | One member signature in a quorum certificate |
| `chio.quorum.roster-acceptance.v1` | Each roster member (ML-DSA) | A member accepts its seat in a roster |
| `chio.quorum.epoch-checkpoint.v1` | Epoch anchor key (ML-DSA) | Freshness of the current roster |
| `chio.quorum.authorization-slot-checkpoint.v1` | Slot anchor key (ML-DSA) | Completed authorization slot, a log leaf |
| `chio.federation.transport.peer-auth.v1` | Federation peer (ML-DSA) | Exporter-bound mutual authentication (`PeerAuthV1`) |

`TODO(pq-code)`: the body of each new id, fixed at the wave-1 body freeze
(WS2 with WS1), is added to `spec/schemas/chio-crypto/v1/` and linked here.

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
   row 14 (section 15) and never a Chio signature.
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

- `kind` is one private constant byte per key type: `0x01` for an ML-DSA-87
  public key and `0x02` for an SLH-DSA-SHA2-256s public key.
  `TODO(pq-code)`: confirm the two values against
  `crates/core/chio-core-types/src/crypto/key_id.rs`.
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
| Receipt, checkpoint | `signer` |
| Capability, delegation link | `issuer`, `subject`, `delegator`, `delegatee` |
| DPoP proof | `agent_key_id` |
| Quorum certificate entry | `member_id` |

`TODO(pq-code)`: the complete member list per artifact is part of the wave-1
body freeze; this table lists only the members the plan names.

### 5.2 Resolving a key id

A verifier obtains the full public key for a key id from one of three
sources, and only these:

1. Its pinned configuration (trust mode A, section 7.1).
2. The key directory (trust mode B, section 7.1).
3. An unsigned `keys` side table carried beside the signed artifact on the
   transport envelope.

The side table is untrusted. A verifier MUST build a `KeySet` from it as
follows, and MUST refuse the whole set if any step fails:

1. Decode each entry as a `pk1.` key (section 6).
2. Recompute each entry's KeyId from its bytes.
3. If two different keys produce the same KeyId, refuse the set.
4. Index the set by the recomputed KeyId. An entry never names its own id.

A key found in the side table only proves which bytes a key id names. It
grants no trust. Trust comes from the role binding of section 8: the key id
must also be pinned, or enrolled in the key directory for the role the call
site expects.

---

## 6. Encodings

Keys and signatures are text in JSON and raw bytes in binary forms. Text form
is a label, a dot, then base64url without padding (RFC 4648 section 5).

| Label | Content | Raw bytes | Text length (characters, with label) |
|---|---|---|---|
| `pk1.` | ML-DSA-87 public key | 2,592 | 3,460 |
| `sig1.` | ML-DSA-87 signature | 4,627 | 6,175 |
| `rpk1.` | SLH-DSA-SHA2-256s public key | 64 | 91 |
| `rsig1.` | SLH-DSA-SHA2-256s signature (seal) | 29,792 | 39,729 |

Decoding rule, applied in this order, each step fail-closed:

1. The label matches the label expected at that position. A `pk1.` value
   where `rpk1.` is expected, or the reverse, is refused.
2. The total length equals the length in the table.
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
  most a *signature-verified* result (section 11).
- **Mode B, pinned cold root.** The verifier pins one SLH-DSA cold root public
  key (`rpk1.`) and resolves every other key through the key directory. Mode
  B is required for an *archive-verified* result.

### 7.2 Key structure of a deployment

| Key | Scheme | Custody | Signs |
|---|---|---|---|
| Cold root | SLH-DSA-SHA2-256s | Offline | Delegations of scoped seal keys; enrolment of operator keys; suite succession. Nothing else. |
| Checkpoint-seal key | SLH-DSA-SHA2-256s | Warm, in a separate sealer process | Seals of checkpoint heads (scope `chio.checkpoint_statement.v1`) |
| Release-seal key | SLH-DSA-SHA2-256s | Release sealing host | Seals of release manifests (section 9.3) |
| Operator key | ML-DSA-87 | Operator custody, may be in a KMS or HSM | Enrolment and rotation of leaf keys |
| Leaf keys | ML-DSA-87 | Per role | Receipts, capabilities, checkpoints, TLS certificates, transport authentication, and every other role of section 8 |

The cold root and the seal keys are SLH-DSA keys. They are not authority roles and never act as a role signer.

- A seal key is delegated by the cold root with exactly one scope (a schema
  id). A verifier refuses a seal whose key is not delegated for the subject's
  schema id, is not yet delegated at the subject's log position, or is
  revoked.
- An operator key is enrolled by the cold root.
- A leaf key is enrolled and rotated on the operator key's signature alone.
  Leaf enrolment carries no seal. A seal there would add nothing, because an
  attacker who can forge ML-DSA can already forge under enrolled keys.
- An enrolment names exactly one role (section 8) and, for exempt-format
  keys, exactly one exempt format (section 4).

### 7.3 The key directory

The key directory is the key log of `chio-keyring`: an append-only sequence
of signed events (`Genesis`, `Enrol`, `Rotate`, `AbortRotation`, `Retire`,
`Revoke`, `Suspend`, `Recover`) whose heads are witnessed checkpoints. Key-log
checkpoints are sealed subjects (section 9.1). `TODO(pq-code)`: event names
and bodies as fixed at the wave-1 body freeze; `Enrol` and `Suspend` are new.

A verifier in mode B resolves a key id for role R at log position P by
replaying the directory to P and returning the key only if it is enrolled for
R and its status at P permits verification (section 10).

### 7.4 The project key directory

Release keys use a separate, flat project key directory owned by WS6. For
each release key it holds the enrolment statement bytes and the cold project
root's SLH-DSA signature over that statement's wrapper. It is small enough to
verify with OpenSSL 3.5 `openssl pkeyutl -verify` and `sha256sum`.
`TODO(pq-code)`: file name and layout, from the WS6 release runbook.

---

## 8. Authority roles

Every key is enrolled for exactly one role, and every registered schema id is
assigned to exactly one role in `spec/schemas/registry.json`. Roles are
enforced in two places:

1. **At signing.** A role signer refuses any wrapper whose schema digest
   (wrapper bytes 24 to 87) is not the digest of a schema id assigned to its
   role. A remote signer applies the same check, because it sees only the
   digest.
2. **At verification.** Every verifier entry point takes the expected role and
   resolves keys for that role only. A key enrolled for one role never
   verifies an artifact of another role, even when the signature is valid.

SDK verifiers take the trusted issuers for each role as a required argument.
There is no default trust set.

The role set is closed. `AuthorityRole` in `chio-core-types` lists it; the
serialized names are the snake_case forms. The roles are:

Receipt, Dispatch, Capability, Checkpoint, ActiveResponse, FindingPool,
Revocation, KeyLogOperator, KeyLogAuditor, KeyLogWitness, KeyLogTimeAnchor,
Recovery, Manifest, GuardModule, CaptureFrame, Swarm, StopRoot, ClusterPeer,
Subject, QuorumMember, EpochAnchor, SlotAnchor, TransportAuth,
FederationIdentity, DirectoryIssuer, ReleaseBuilder, GovernanceAuthority,
OperatorConfig, ExemptJws, ExemptDsse.

Rules beside the enum:

- ReleaseBuilder signs only `chio.release-manifest.v1`.
- GovernanceAuthority signs `chio.governance-receipt.v1`. It is separate from
  Capability, so a lease-key holder cannot approve its own destructive step.
- OperatorConfig signs operator-signed configuration:
  `chio.runtime.verifier-trust-bundle.v1`, `chio.runtime.pheromone-policy.v1`,
  `chio.runtime.peer-weights.v1`, `chio.pheromone.query-report.v1`,
  `chio.mcp.cage-launch-policy.v1`, `chio.root-policy.v1` and
  `chio.bedrock.iam-principals.v1`, plus model cards (signed by the publisher;
  in the pinned mode the operator is the publisher; `TODO(pq-code)`: the model
  card schema id). The key is held by the local operator and pinned by each
  verifier; a verifier with no trusted signers configured refuses. A kernel's
  own signing key never signs configuration.
- FederationIdentity signs the federation policy and the federation
  open-admission policy. Subject signs the two agent passport presentation
  responses and the passport verifier policy. Subject also signs
  `chio.key-binding-certificate.v1` and the two release-key offers of
  section 14.2. `TODO(pq-code)`: card a8q makes
  verifiers of these three policies require configured trusted signer keys;
  today each is checked only against the key it carries.
- Multi-hop federated issuance is same organization only. Issuance through
  an imported upstream capability requires the federated delegation policy
  (`chio.federated-delegation-policy.v1`) signer to equal the signer of the
  imported share and to be one of the local organization's own
  FederationIdentity keys. Two organizations with different keys cannot meet
  both rules.
- `chio.portable-agent-passport.v1` has no role, and a verifier refuses it.
- Revocation signs the passport revocation feed root
  (`chio.trust.passport-revocation-root.v1`) with a dedicated key, not the
  trust service's authority key. Feed pages are unsigned; a mirror rebuilds
  the tree from the leaves and refuses unless it equals the signed root.
  `TODO(pq-code)`: specified, not built (cutover item).
- KeyLogTimeAnchor signs `chio.key-log.artifact-time-anchor.v1` with the
  dedicated key the key-log policy pins. No KeyLogOperator key and no routed
  signing key signs an anchor.
- Receipt also signs `chio.evidence_export_commitment.v1` and
  `chio.compliance.certificate.v1`.
- Subject signs the vendor co-signatures on `chio.workflow-receipt.v1` (a
  workflow receipt carries no kernel signature) and `chio.certify.check.v1`.
- Some schema ids are tags that are never signed: the six
  `chio.finding.effect.*` ids, `chio.evidence_export_manifest.v1`, and the
  `chio.certify.*` ids other than `chio.certify.check.v1`.
- ExemptJws and ExemptDsse keys are the keys enrolled for an exempt format
  (section 4). They never sign a wrapper.
- Key-log events (`chio.key-log.event.v1`) are signed by Recovery only. The
  KeyLogOperator role signs key-log checkpoints, activation commits and
  enterprise receipts.
- Exactly two schema ids may be signed by every role:
  `chio.key-log.key-authorization.v1` and
  `chio.keyring.artifact-signature.v1`. Each may only describe the signing
  key's own custody: the statement's key id MUST equal the signer's key id,
  and a verifier refuses it otherwise.
- Seal keys and the cold root are a separate key type (section 9) and have
  no role. X.509 certificates are signed outside the role signer and have no
  role either.

The role of each registered schema id is fixed at the wave-1 body freeze.
About 60 ids get their role only then, so the table of ids per role is
published from `spec/schemas/registry.json` after the freeze, not here.
`TODO(pq-code)`: link the published table.

The Dispatch role signs `chio.execution_nonce.v1`,
`chio.operation_execution_nonce.v1` and `chio.caller-dispatch-authorization.v1`.
These artifacts authorise a live execution. A receipt is evidence, and receipt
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

## 9. The SLH-DSA seal

A seal is an SLH-DSA-SHA2-256s signature (FIPS 205, pure, empty context,
hedged with a fresh `opt_rand`) over **the subject's own 152-byte wrapper**,
the same bytes the subject's ML-DSA-87 signature covers. There is no separate
seal body and no seal schema id.

```text
SealedSubject {
  subject:    <the signed artifact, with its ML-DSA-87 signature>,
  seal_key:   KeyId,           // SLH-DSA key id (kind 0x02)
  seal:       "rsig1.<...>"
}
```

`TODO(pq-code)`: member names and placement per stored record, fixed at the
body freeze.

### 9.1 Sealed subject classes

Exactly three classes carry a seal. No other artifact is sealed.

| Class | Sealed by | When |
|---|---|---|
| Checkpoint heads of the receipt log and the key log | Checkpoint-seal key | About hourly, at clean shutdown, and on demand before evidence export |
| Release manifests | Release-seal key, plus the builder's ML-DSA signature | Each release |
| Cold-root statements (operator enrolment, seal-key delegation, suite succession) | Cold root | Each statement; the cold-root signature is itself SLH-DSA |

A verifier of a sealed class in mode B requires both the ML-DSA-87 signature
and a valid seal. Forging a sealed subject therefore needs a break of both
schemes. Cold-root statements have only the SLH-DSA signature.

### 9.2 Sealer rule (normative)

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

### 9.3 Release manifests

A release manifest carries the release builder's ML-DSA-87 signature (a KMS
key reached from the release workflow) and an SLH-DSA seal from the delegated
release-seal key. Rollback protection is the manifest's sequence number,
which the verifier enforces. Registry-native provenance is not load-bearing.
The manifest's schema id is `chio.release-manifest.v1`, signed under the
ReleaseBuilder role. `TODO(pq-code)`: the manifest body and the
`verify-release.sh` interface, from WS6.

---

## 10. Key status and revocation

1. **Anchored evaluation.** A key's status is evaluated at the artifact's
   anchored position in the log, not at the time of verification. A
   revocation carries a log position and denies artifacts anchored after it.
2. **Sealed history holds.** An artifact proven under a sealed head that
   precedes a revocation stays valid.
3. **Provisional revocation.** An unsealed `Revoke` or `Retire` is
   provisional. The next sealed head confirms it or drops it. This is how a
   forged revocation is undone without re-using a key id, which the key log
   forbids. Verifiers report a provisional revocation as such, and a
   provisional revocation denies new artifacts under the key until the next
   sealed head rules on it.
4. **Suspend.** `Suspend` is signed by the recovery quorum's ML-DSA keys and
   is unsealed. It stops new signatures under the active key from being
   honoured until a sealed `Recover`. It is the emergency path for an active
   key that cannot otherwise be revoked.
5. **AbortRotation** stays unsealed. It needs both the active and the pending
   key, or the recovery quorum.
6. **No reinstatement by unsealed event.** Nothing unsealed reinstates a
   revoked key. Reinstating a key means a fresh enrolment.

---

## 11. Verification results

A verifier reports one of two results. No API returns a bare success.

| Result | Meaning | Requires |
|---|---|---|
| `signature-verified` | The ML-DSA-87 signature is valid over the expected wrapper, under a key trusted for the expected role. | Mode A or B |
| `archive-verified` | Signature-verified, and the artifact is included under a checkpoint with a consistency proof to a sealed head whose seal verifies under a delegated checkpoint-seal key, and every signer key was in a permitting status at the artifact's anchored position. | Mode B |

The offline evidence-bundle verifier requires `archive-verified`. A
seal-stripped head presented for archive verification yields at most
`signature-verified`, so stripping a seal is detectable.

`TODO(pq-code)`: the evidence-bundle format (WS2) and the error code for each
failed condition.

---

## 12. Suite succession

There is no algorithm agility at run time. A future suite is introduced by a
spec change that adds new labels (for example `pk2.`, `sig2.`) and new
implementation types. It is enrolled by a `chio.suite-succession.v1`
statement signed by the cold root. A verifier that does not implement the
named suite refuses artifacts of that suite. Nothing in `chio-pq-1` reads an
artifact of another suite.

---

## 13. Transport key exchange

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
  profile explicitly. `TODO(pq-code)`: the option name, from cards a7a and
  a7e.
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
- iroh links use `Profile::Chio`: every endpoint injects the restricted
  provider, so the group is `MLKEM1024`. QUIC cipher suites are AES-256-GCM
  and AES-128-GCM, because RFC 9001 requires AES-128-GCM for Initial packets
  (register row 18). n0 relays and DNS-over-HTTPS are disabled or
  self-hosted.
- Database links are a boundary, not a Chio-to-Chio link (register row 17).
  The database driver uses its default groups, which prefer `X25519MLKEM768`
  but can negotiate a classical group if the server offers nothing else, and
  the negotiated group cannot be checked. Operators SHOULD reach the database
  over a private network or a local socket, and SHOULD run a database server
  built against OpenSSL 3.5 or later so the hybrid group is offered.
- There are no Chio KEM key types outside TLS, no HPKE, and no sealing of
  data to a recipient key.

---

## 14. On-chain release authorisation

`TODO(pq-code)`: this section is specified, not built. Cards c1 (`chio-lms`),
c2 (`ChioLmots.sol`), c3 (escrow and bond vault), c4 (`chio-web3-release`)
and c7 (registries) build it.

### 14.1 Release keys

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

### 14.2 The release-key offer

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

### 14.3 The release secret store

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

### 14.4 On-chain messages

- Every message a release key signs is a Keccak-256 digest. It carries a type
  hash, the chain id and the contract address. A signature made for one
  escrow or bond does not verify for another escrow or bond, on another
  chain, or on another deployment.
- `ecrecover`, EIP-712 release signing and `permit` are deleted. No Chio
  contract contains signature-recovery code or an ERC-1271 call.
- The Solana settlement path is deleted. The `chio-anchor` Solana memo lane
  stays. It is a timestamp memo, and Chio verifies no signature there
  (boundary register row 2).

### 14.5 Contract rules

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

### 14.6 Registries and anchoring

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

## 15. Boundary register

These classical dependencies are controlled by third parties. They are the
only places classical cryptography appears in a Chio deployment. A Chio
evidence body that records one of them carries the third-party artifact's
digest and its register tag, never an algorithm member.

The machine-readable register,
`spec/security/chio-classical-boundary-register.v1.json`, is the only source
of the tag strings and of each row's algorithm classes. This table copies the
tags from it. Where they differ, the JSON file wins and this table is
corrected.

| # | Tag | Classical dependency | Controlled by |
|---|---|---|---|
| 1 | `chain-account-secp256k1` | secp256k1 account signatures, including the account that submits `release` and `anchor` transactions | Ethereum, Base |
| 2 | `chain-consensus` | Chain consensus and sequencing, including Solana for the `chio-anchor` memo lane (a timestamp memo; Chio verifies no Ed25519 signature there) | Ethereum, Base, Solana |
| 3 | `erc20-token` | ERC-20 token contracts | Token issuers |
| 4 | `oracle-price-feed` | Price-feed signatures in `chio-link` | Oracle networks |
| 5 | `tee-quote-chain` | TEE quote chains | AMD, Intel, AWS, Azure, Google |
| 6 | `webauthn-es256` | WebAuthn authenticators (ES256) | Authenticator vendors |
| 7 | `mobile-app-attest` | App Attest, Play Integrity | Apple, Google |
| 8 | `github-oidc` | GitHub Actions OIDC to the builder KMS; trusted publishing | GitHub, registries |
| 9 | `registry-provenance` | Registry signatures and provenance | Registries, Sigstore |
| 10 | `bitcoin-pow-ots` | Bitcoin proof-of-work via OpenTimestamps (no signature) | Bitcoin |
| 11 | `iroh-endpoint-ed25519` | iroh Ed25519 endpoint key: classical key held, no security reliance. An addressing label only; identity is the ML-DSA-87 exporter signature above the transport | iroh |
| 12 | `webpki-public` | Public WebPKI chains, and the P-384 leaf keys Chio generates for browser-facing listeners | CAs, browsers |
| 13 | `tls-external-hybrid` | Hybrid groups offered to third parties in `Profile::External` | Peers |
| 14 | `idp-jwt` | External identity-provider JWT algorithms | Identity providers |
| 15 | `kms-vault-transport` | KMS and Vault transport: server authentication is classical WebPKI | Cloud providers |
| 16 | `release-bootstrap` | Distribution of the release root pin, installers and docs | WebPKI, GitHub |
| 17 | `database-link` | Database links: TLS to the operator's Postgres through sqlx with default groups | Operator, database vendor |
| 18 | `quic-initial-aes128` | AES-128-GCM for QUIC Initial packets on iroh links (a protocol requirement, not a classical public-key dependency) | RFC 9001 |
| 19 | `oid4vp-wallet-key-binding` | Holder key-binding algorithms of external wallets in OID4VP presentations | Wallet vendors |
| 20 | `aws-sdk-link` | AWS SDK links: the stable SDK takes no custom TLS provider, so these links cannot use the `chio-tls` constructor. The negotiated provider and groups are recorded by card a7g | AWS |
| 21 | `TODO(pq-code)`: tag from card a8v (specified, not built) | Kubernetes admission webhook: the API server connects with TLS 1.3 to a certificate the operator supplies; the webhook refuses to start without one | Kubernetes |

Recorded residual, not a classical dependency: 256-bit hashes bind at 128-bit
collision strength (section 1.1).

The P-384 leaf keys of row 12 are the only classical private keys Chio holds.
The iroh endpoint key of row 11 is an addressing label with no security
weight: peers authenticate with an ML-DSA-87 signature over the TLS exporter
(`PeerAuthV1`) before any application data, and `PeerAuthV1` gates every iroh
lane, gossip and blobs included. A lane that cannot be gated is not offered.
No lane admits a peer on its Ed25519 key alone.

---

## 16. Sizes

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

## 17. Removed

The following are not part of Chio. An implementation MUST refuse them where
they could appear, and MUST NOT contain code that reads them.

- Ed25519 keys and signatures (except boundary row 11).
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

## 18. Conformance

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

`TODO(pq-code)`: vector file names, from the wave-3 generator.
