# FROST DKG round-2 packages: sealing design

Status: both steps implemented locally on 2026-09-28. The sealed transport,
durable inbox and focused verification are recorded in
[sealed ceremony execution](../../history/reviews/2026-09-27-frost-sealed-ceremony-execution.md).
The earlier type split is recorded in
[trust-boundary execution](../../history/reviews/2026-09-27-trust-boundary-execution.md).
This design is the precondition for the Wave 3 lane named in the hardening
spec (H7) and the dispatch plan. Its original review was against
`crates/trust/chio-federation-authority/src/frost_ceremony.rs` at integration
`3788269c6a`.

## Original implementation at the reviewed base

A FROST distributed key generation runs in two rounds. Round 1 broadcasts a
commitment package that is public by construction. Round 2 sends each
participant a `frost_ed25519::keys::dkg::round2::Package`, which carries the
recipient's signing share: a secret scalar that, combined with the recipient's
own round-1 secret, becomes its long-term threshold share. The FROST
specification requires round-2 packages to travel over a channel that is both
authenticated and confidential.

`frost_ceremony.rs` provides the first property and not the second. Both rounds
are wrapped in the same type:

```rust
pub struct FrostAuthenticatedDkgPackage {
    schema: String,
    ceremony_id: String,
    participant_set_digest: String,
    key_epoch: u64,
    round: FrostDkgRound,
    sender_participant_id: String,
    recipient_participant_id: Option<String>,
    package_digest: String,
    package_hex: Zeroizing<String>,
    transport_key_id: String,
    transport_signature: String,
}
```

`authenticated_package` hex-encodes `package.serialize()` into `package_hex`,
digests it into `package_digest`, and signs a canonical preimage of every field
except `package_hex` and the signature itself with the sender's transport
`Keypair`, an Ed25519 signing key registered per participant as
`FrostCeremonyParticipant::transport_public_key`. The round-2 branch passes
`Some(recipient)` and nothing else changes. The struct derives `Serialize` and
`Deserialize`; `Debug` redacts the package.

So the round-2 signing share is plaintext inside a signed, serializable value.
No in-tree transport serializes that value (pass 8, U8, confirmed against the
six companion checkouts on this host). One in-tree path does serialize it: the
ceremony store persists a participant's outbound round-2 packages as
`StoredCeremonyOutput::Round2(Vec<FrostAuthenticatedDkgPackage>)`, canonical
JSON that is then encrypted into the store's `EncryptedBlob` with associated
data (`chio-store-sqlite/src/frost_store/ceremony.rs:351`, `mod.rs:560`). That
path is sound because the bytes are encrypted before they rest, and it is the
reason step 1 cannot simply delete the derive: the store needs an explicit,
named way to obtain the secret bytes for encryption. Everything else that could
call `Serialize` on the type is the exposure.

## What is not a design

"Encrypt to the recipient's transport key" is not one. The transport key is an
Ed25519 *signing* key. Reusing it for key agreement (by mapping the Edwards
point to Montgomery form) violates key separation: the same secret would then
authorize signatures and decrypt shares, a compromise of either use exposes the
other, and the proofs for Ed25519 say nothing about the combined use. The
external review of 2026-09-26 made this correction and it stands. A sealing
design needs its own key material, a stated suite, recipient binding,
authenticated metadata, and replay handling. Those five decisions follow.

## Step 1: the immediate boundary (no new cryptography)

Land this first, separately, and before any sealing work:

1. Split the type. `FrostRound1Package` is public: it keeps `Serialize` and
   `Deserialize`. `FrostRound2Package` holds the plaintext share for the local
   process only: no `Serialize`, no `Deserialize`, `Debug` redacted, the share
   in `Zeroizing<Vec<u8>>` rather than hex text. The one way to obtain its
   bytes is an explicitly named accessor in the register of `expose_secret()`
   (`secret_bytes(&self) -> Zeroizing<Vec<u8>>`), so every place the share
   leaves the type is greppable and is the complete inventory. A round-2 value
   that must leave the process is a `SealedFrostRound2Package` (step 2), and
   nothing else.
2. `FrostRound2Transition::packages` becomes `Vec<FrostRound2Package>` until
   step 2 lands, at which point it becomes `Vec<SealedFrostRound2Package>`. The
   ceremony store's at-rest form becomes a private type inside its persistence
   module, built from the public metadata plus `secret_bytes()` immediately
   before `encrypt_blob`, and decoded back into `FrostRound2Package` only after
   `decrypt_blob`; the store never holds the plaintext form in a serializable
   shape outside that function. This is the only permitted call site of the
   accessor until step 2 adds sealing, and a test asserts the call-site count.
   Because this touches `frost_store/mod.rs` and `ceremony.rs`, step 1 waits for
   Lane B's store changes to merge.
3. A test asserts, for every serializable type in the module, that the
   serialized bytes of a round-2 transition do not contain the share bytes.
   Serialization of the plaintext form does not compile, so the test's purpose
   is to catch a future re-derivation or a leak through an enclosing type.

There is no wire compatibility cost, because nothing serializes the round-2
form today. The schema string `chio.frost.dkg-package.v1` (`DKG_PACKAGE_SCHEMA`,
`frost_ceremony.rs:12`) stays with round 1.

## Step 2: sealing

### Implemented custody and transcript contract

The local sealing seed is encrypted beside the DKG secret under version-two
custody associated data. Every transition moves that bundle atomically. All
participants verify the same complete public ciphertext transcript; completion
consumes only recipient-local opened packages from the durable inbox. It also
requires the exact previously recorded round-one transcript and local outbound
envelopes, so re-encryption cannot substitute another delivery transcript.

Inbox acceptance commits the encrypted share, envelope identity and anchored
projection together. Exact retries are idempotent. A different authenticated,
decryptable message for the same directed pair commits terminal failure before
returning an error. Failure also blocks already cached signer material after
completion and survives restart. A fresh epoch is required to retry the ceremony.

Plaintext has no serde implementation. Its two explicitly inventoried byte
borrows are owned by encrypted inbox custody (encrypt and compare). Completion
consumes the opened values and their drop path wipes initialized bytes. The
unshipped SQLite schema is replaced without a compatibility decoder or migration;
an older FROST database fails canonical schema validation.

### Key material

Each participant registers a second public key for sealing, separate from the
signing key:

```rust
pub struct FrostCeremonyParticipant {
    pub participant_id: String,
    pub transport_key_id: String,
    pub transport_public_key: PublicKey,          // Ed25519, signs
    pub sealing_key_id: String,
    pub sealing_public_key: X25519PublicKey,      // X25519, receives
}
```

The sealing key is generated and stored beside the participant's other ceremony
secrets, under the same at-rest protection the ceremony secrets already use, and
appears in the participant roster that `participant_set_digest` covers. A roster
without a sealing key for every participant fails validation before round 1, so
a ceremony cannot reach round 2 with a recipient it cannot seal to.

X25519 is chosen over a post-quantum KEM for the first version because the
vendored `aws-lc-rs` exposes `agreement::X25519` today, the ceremony's
long-term threat is compromise of a participant's stored share rather than
harvest-now-decrypt-later of a one-time DKG message, and the suite identifier
below leaves room for a hybrid. The KEM module in the same crate is the path to
that hybrid when it is wanted.

### Suite

One suite in version 1, named in the sealed value so a second suite is an
additive change:

- Key agreement: X25519, ephemeral sender key against the recipient's static
  sealing key. The ephemeral private key lives in a `Zeroizing` wrapper and is
  dropped after the shared secret is derived.
- Key derivation: HKDF-SHA256. Salt: the participant-set digest bytes (the
  roster carries them hex-encoded; decode, do not hash the text). Info: the canonical bytes of the metadata below. Output: a 32-byte AEAD key
  and a 12-byte nonce. Because the ephemeral key is used once, the derived
  nonce is unique per message without a random source at seal time.
- AEAD: ChaCha20-Poly1305, the primitive already in the tree for at-rest blobs
  and the decoy registry, so no new dependency and one primitive to audit.
- Authenticity: the sender signs the sealed value with its Ed25519 transport
  key, after encryption. The recipient verifies the signature first and
  decrypts only a package whose sender is established. Encrypt-then-sign is
  chosen over sign-then-encrypt because the recipient must be able to attribute
  a rejected package to a sender without decrypting it, and because the
  signature covers the ciphertext and the metadata, which forecloses
  re-labelling a valid ciphertext under a fresh signature.

### Recipient binding and authenticated metadata

The sealed value:

```rust
pub struct SealedFrostRound2Package {
    schema: String,                    // "chio.frost.dkg-round2-sealed.v1"
    suite: SealingSuite,               // X25519HkdfSha256ChaCha20Poly1305
    ceremony_id: String,
    participant_set_digest: String,
    key_epoch: u64,
    sender_participant_id: String,
    recipient_participant_id: String,  // required, not Option
    recipient_sealing_key_id: String,
    sender_ephemeral_public_key: X25519PublicKey,
    ciphertext: Vec<u8>,
    transport_key_id: String,
    transport_signature: Signature,
}
```

Every field except `ciphertext` and `transport_signature` is metadata. The
metadata is canonicalized once (the existing canonical JSON, strict form) and
that byte string serves three roles: the HKDF info, the AEAD associated data,
and, concatenated with the ciphertext, the signing preimage. Using one byte
string for all three means a mismatch anywhere fails both the AEAD tag and the
signature, and there is no second serialization to keep in step.

Binding therefore holds as follows. A package sealed for participant B cannot
be opened by A: A lacks B's sealing private key. A package for B cannot be
re-labelled as being for C: `recipient_participant_id` and
`recipient_sealing_key_id` are in the associated data and the signature. Binding alone does not stop an unmodified envelope from ceremony X being
presented to a participant running ceremony Y with the same keys: its metadata
authenticates, because nothing in it changed. What stops that is the opening
boundary comparing `ceremony_id`, `key_epoch`, `participant_set_digest`, round
and recipient against the validated context of the ceremony the recipient is
actually running, as `validate_package` (`frost_ceremony.rs:784`) already does
for the current type. Authentication proves the metadata is the sender's; the
comparison proves it is this ceremony's. The follow-up review's F1 is the reason
this paragraph says so explicitly.
The plaintext `package_digest` of the current type is dropped from the sealed
form; a digest of the share is not needed for binding once the ciphertext is
signed, and it would otherwise be a stable identifier for a secret.

### Replay: stateful acceptance, not transcript uniqueness

Binding does not stop the same valid sealed package being delivered twice, or a
sender delivering two different valid packages to one recipient in one round.
Today's `validate_round2_transcript` (`frost_ceremony.rs:723`) allocates a fresh
set per invocation, so it detects duplicate sender and recipient pairs inside one
supplied transcript and nothing across calls or restarts; ceremony identifiers
are deterministic from the configuration (`:490`), so a retried configuration
reuses them. The follow-up review's F4 asked which of the two properties is
meant. It is stateful acceptance, owned by the ceremony store:

- **Owner.** `chio-store-sqlite/src/frost_store/ceremony.rs`, which already
  persists the ceremony's encrypted secrets and its round transitions. An
  accepted round-2 package is a row keyed by `(ceremony_id, key_epoch, round,
  sender_participant_id, recipient_participant_id)` carrying the digest of the
  sealed envelope's canonical bytes and the time of acceptance.
- **Atomic acceptance.** Opening and acceptance are one operation: the store
  inserts the acceptance row and persists the opened share (encrypted, as it
  persists the other ceremony secrets) in the same transaction, or neither.
  A second delivery with an equal envelope digest is idempotent: accepted,
  nothing written. A second delivery with a different digest is a ceremony
  failure recorded durably against that ceremony, because a participant who can
  substitute a share after the fact can choose the recipient's long-term key.
- **Restart.** The rows are durable, so the same rule holds after a process
  restart and across separate `open` calls; the in-memory transcript check stays
  as the cheap first line and is not the mechanism.
- **Retry policy.** A ceremony that failed is abandoned durably and terminally
  under its identifier; the store refuses further packages for it. A retry is a
  new ceremony, which means a new `key_epoch` (or whatever configuration field
  feeds `ceremony_id`); reusing a failed ceremony's configuration is refused at
  `begin_ceremony`, not silently accepted as a continuation.
- **Tests.** Replay across two `open` calls; replay across a store close and
  reopen; a differing second package failing the ceremony durably; a retry with
  the same configuration refused; a retry with a new epoch accepted.

### Opening

`open` takes the sealed value and the recipient's validated ceremony context
(the same `ValidatedCeremony` the current code builds from its configuration),
and runs in this order, stopping at the first failure with a distinct error
variant for each step: schema and suite recognized; the envelope's
`ceremony_id`, `key_epoch`, `participant_set_digest` and round equal the
context's, `recipient_participant_id` is the local participant and
`recipient_sealing_key_id` matches the local sealing key (the context check,
before any cryptography, so a foreign ceremony's envelope is refused without
being attributed or decrypted); sender in the context's roster and
`transport_key_id` matches the roster; signature verifies over the canonical
metadata plus ciphertext; X25519 with the local sealing private key, HKDF, AEAD
open with the canonical metadata as associated data; plaintext decodes as a
`round2::Package`; the acceptance row is written with the share, as above. The
plaintext is `Zeroizing` from the AEAD output onward. Error variants name the
step and never carry key or plaintext material.

## Tests the lane must land

Positive: seal then open round-trips for every participant pair in a
three-of-five roster; the recorded test vectors (roster, ephemeral key, share,
sealed bytes) pin the suite so an implementation change that alters the bytes
is a deliberate schema bump.

Negative, each asserting its variant: an unmodified valid envelope presented to
a participant running a different ceremony, a different epoch, and a different
roster, each in turn, refused by the context check before decryption (this is a
different test from mutating authenticated bytes, and both are required); wrong
recipient sealing key; metadata
field altered after sealing (each field in turn, driven by a loop over the
canonical fields so a new field is covered automatically); recipient
re-labelled with a fresh signature from the real sender; ciphertext truncated
or extended by one byte; signature from a sender not in the roster; sender's
`transport_key_id` not matching the roster; replay of an accepted package within one process and across a store reopen;
second distinct package from the same sender for the same recipient and round,
failing the ceremony durably; a retry with the same configuration refused;
schema or suite string unknown.

Leakage: `FrostRound2Transition` and the plaintext round-2 package carry secret
state and implement neither `Serialize` nor `Deserialize`, asserted at compile
time (`static_assertions::assert_not_impl_any!`), so the test does not serialize
them and no serialization is added to make such a test possible. What is
serialized and inspected is the public sealed envelope: its bytes contain no
share, no ephemeral private key and no derived key. `Debug` of every type in the
module prints no such material.

Zeroization: the ephemeral private key, the shared secret, the derived key and
the opened plaintext are `Zeroizing`; a test using a drop-observing wrapper
confirms the plaintext is zeroized after the share is installed.

## Exit for the lane

Step 1 is one commit and may land as soon as it is reviewed and Lane B has merged. Step 2 is a
separate commit series: roster change with validation, the
sealing primitive with vectors, the transition and verifier changes, the
negative suite. The hardening spec's H7 acceptance (no secret-bearing struct
derives `Debug` or `Serialize` on the secret field; `expose_secret()` sites are
the complete inventory) applies to every type this note introduces.

## Execution review (October 1, 2026)

Reviewed at `a2630c20a1` in the [signed input and FROST review](../../history/reviews/2026-10-01-execution-review-signed-input-frost.md). The cross-cutting verdict is in the [pass 9 execution review](../../history/reviews/2026-10-01-execution-review.md).

**Verdict:** Conforms, including the full negative-test matrix and durable replay handling; the independent Python vector check passes.

Open findings against this plan:

- **SF4, Low.** Sealed envelopes are verified with non-strict Ed25519 and roster validation accepts low-order transport keys, so anyone can forge an envelope from such a participant and durably fail a recipient's ceremony.
- **SF5, Low.** The plaintext share leaves its type at a third site, the exit into DKG completion, which the inventory and gate do not see.

**Next:** Use strict verification and reject low-order transport keys at roster validation (SF4).
