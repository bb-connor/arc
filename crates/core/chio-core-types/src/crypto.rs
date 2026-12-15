//! Signing and verification for Chio artifacts.
//!
//! # One suite
//!
//! Every Chio signature is ML-DSA-87 (FIPS 204): pure, hedged, with an empty
//! context. There is no algorithm field and no algorithm choice: the Rust
//! type of a key and its text label say what it is.
//!
//! Every signature covers the 152-byte signing wrapper v2
//! ([`SigningWrapper`]): `"chio.signing-wrapper.v2\0"`, SHA-512 of the schema
//! id and SHA-512 of the canonical JSON body. The only other signed inputs
//! are the two exempt formats whose bytes an outside standard fixes
//! ([`ExemptFormat`]), and those are shape-checked at signing and at
//! verification.
//!
//! # Text forms
//!
//! Public keys are `pk1.` and signatures `sig1.`, each followed by base64url
//! without padding. A [`KeyId`] is SHA-256 over a domain tag, a private kind
//! constant and the key bytes, written as 64 lowercase hex characters.
//!
//! # Backends
//!
//! With the `std` feature on a target that is not wasm32, aws-lc-rs signs
//! and verifies. Without `std`, or on wasm32, RustCrypto `ml-dsa` does,
//! through its hedged `sign_randomized` entry point. Every signature a
//! [`Signer`] returns is verified under the signer's own key before any
//! helper here hands it back.
//!
//! # Private keys
//!
//! A [`Keypair`] keeps its 32-byte FIPS 204 seed, zeroized on drop, and the
//! backend key expanded from that seed. The seed is the only exported form.
//!
//! # Key sets, roles and seals
//!
//! A [`KeySet`] holds keys that travel beside a signed body, indexed by ids
//! recomputed from their bytes. An [`AuthorityRole`] names one job a key
//! does; a [`RoleSigner`] signs only the schema ids the schema-to-role table
//! gives its role, and verifiers check the same table with
//! [`ensure_schema_role`]. Seals ([`SealPublicKey`], [`SealSignature`]) are
//! SLH-DSA-SHA2-256s over a wrapper, made by OpenSSL elsewhere and only
//! verified here ([`verify_seal`]).

#[cfg(not(target_has_atomic = "ptr"))]
use alloc::boxed::Box as Shared;
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as SharedCanonicalBytesInner;
use alloc::string::{String, ToString};
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc as Shared;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc as SharedCanonicalBytesInner;
use alloc::vec::Vec;

use rand_core::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::canonical::{CanonicalBytes, CanonicalJsonWitness};
use crate::error::{Error, Result};
use crate::signed_artifact::registered_wrapper_schema;

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
mod backend_awslc;
#[cfg(any(not(feature = "std"), target_arch = "wasm32", test))]
mod backend_portable;
mod base64url;
mod encoding;
#[cfg(feature = "kat")]
pub mod kat;
mod key_id;
mod key_set;
mod operator_enrolment;
mod pinned_keys;
mod role;
mod seal;
mod seal_delegation;
mod suite;
mod wire;
mod wrapper;

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
use backend_awslc as backend;
#[cfg(not(all(feature = "std", not(target_arch = "wasm32"))))]
use backend_portable as backend;

pub use crate::signed_artifact::{
    capability_schema_use, registered_wrapper_schema_role, CapabilityUse,
};
pub use key_id::KeyId;
pub use key_set::{KeyResolver, KeySet};
pub use operator_enrolment::{
    OperatorEnrolmentAction, OperatorEnrolmentBody, SignedOperatorEnrolment,
    VerifiedOperatorEnrolment, CHIO_SEAL_OPERATOR_ENROLMENT_SCHEMA,
};
pub use pinned_keys::{
    parse_pinned_key_file, parse_pinned_key_file_for_role, parse_pk1_key_list,
    PINNED_KEY_FILE_MAX_BYTES,
};
pub use role::{
    ensure_own_custody_statement, ensure_schema_role, AuthorityRole, DisjointRoleKeys,
    RoleKeyResolver, RoleSigner,
};
pub use seal::{verify_seal, verify_sealed, SealPublicKey, SealSignature};
pub use seal_delegation::{
    SealDelegationAction, SealDelegationBody, SealKeyClass, SignedSealDelegation,
    VerifiedSealDelegation, CHECKPOINT_SEAL_SCOPES, CHIO_SEAL_KEY_DELEGATION_SCHEMA,
    RELEASE_SEAL_SCOPES,
};
pub use suite::{
    PUBLIC_KEY_LEN, PUBLIC_KEY_TEXT_LEN, SEAL_PUBLIC_KEY_LEN, SEAL_PUBLIC_KEY_TEXT_LEN,
    SEAL_SIGNATURE_LEN, SEAL_SIGNATURE_TEXT_LEN, SEED_LEN, SIGNATURE_LEN, SIGNATURE_TEXT_LEN,
};
pub use wrapper::{
    assemble_wrapper, ExemptFormat, SigningMessage, SigningWrapper, SIGNING_WRAPPER_LEN,
    SIGNING_WRAPPER_PREFIX,
};

/// Shared canonical JSON bytes suitable for signing and verification.
pub type SharedCanonicalBytes = SharedCanonicalBytesInner<CanonicalBytes<CanonicalJsonWitness>>;

// ---------------------------------------------------------------------------
// PublicKey
// ---------------------------------------------------------------------------

// Count actual verifier calls on this test thread, including signing self-checks.
#[cfg(test)]
std::thread_local! {
    pub(crate) static VERIFY_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// An ML-DSA-87 public key and its [`KeyId`].
///
/// Equality, hashing and ordering compare the key id only. That is sound
/// because no value of this type can exist whose id was not computed by
/// this crate from its bytes: [`PublicKey::from_bytes`],
/// [`PublicKey::from_text`] and deserialization all recompute it, and no
/// public or crate-visible constructor takes an id. Equality therefore
/// rests on SHA-256 collision resistance (see [`KeyId`]).
#[derive(Clone)]
pub struct PublicKey {
    bytes: Shared<[u8; PUBLIC_KEY_LEN]>,
    id: KeyId,
}

impl PublicKey {
    /// Exactly [`PUBLIC_KEY_LEN`] bytes; the id is computed from them.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| {
            Error::InvalidPublicKey(alloc::format!(
                "expected a {PUBLIC_KEY_LEN}-byte ML-DSA-87 public key, got {} bytes",
                bytes.len()
            ))
        })?;
        Ok(Self::from_array(array))
    }

    pub(crate) fn from_array(bytes: [u8; PUBLIC_KEY_LEN]) -> Self {
        let id = key_id::of_public_key(&bytes);
        Self {
            bytes: Shared::new(bytes),
            id,
        }
    }

    /// Model constructor that skips the SHA-256 linking `id` to `bytes`.
    ///
    /// Proof harnesses cannot afford to hash 2,592 bytes. The link between
    /// a key's id and its bytes is established by this crate's tests, not
    /// by Kani (`formal/assumptions.toml`, `ASSUME-KEYID-FROM-BYTES`).
    #[must_use]
    #[cfg(kani)]
    pub fn from_bytes_with_id(bytes: [u8; PUBLIC_KEY_LEN], id: KeyId) -> Self {
        Self {
            bytes: Shared::new(bytes),
            id,
        }
    }

    /// The encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// The key's id.
    #[must_use]
    pub fn id(&self) -> KeyId {
        self.id
    }

    /// Parse `pk1.` text. Refuses every other spelling.
    pub fn from_text(text: &str) -> Result<Self> {
        Ok(Self::from_array(wire::decode_public_key_text(text)?))
    }

    /// `pk1.` followed by unpadded base64url.
    #[must_use]
    pub fn to_text(&self) -> String {
        wire::labelled_text(
            suite::PUBLIC_KEY_LABEL,
            self.as_bytes(),
            PUBLIC_KEY_TEXT_LEN,
        )
    }

    /// Pure ML-DSA-87 verification with an empty context.
    #[must_use]
    pub(crate) fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        #[cfg(test)]
        VERIFY_CALLS.with(|calls| calls.set(calls.get() + 1));
        backend::verify(self.as_bytes(), message, signature.as_bytes())
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for PublicKey {}

impl core::hash::Hash for PublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

impl PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PublicKey {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.id.cmp(&other.id)
    }
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PublicKey({})", self.id.to_hex())
    }
}

impl core::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_text())
    }
}

impl Serialize for PublicKey {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_text())
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        crate::wire_text::deserialize(deserializer, "a pk1. public key", Self::from_text)
    }
}

// ---------------------------------------------------------------------------
// Signature
// ---------------------------------------------------------------------------

/// An ML-DSA-87 signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    bytes: Shared<[u8; SIGNATURE_LEN]>,
}

impl Signature {
    /// Exactly [`SIGNATURE_LEN`] bytes. Validity is the verifier's question.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; SIGNATURE_LEN] = bytes.try_into().map_err(|_| {
            Error::InvalidSignature(alloc::format!(
                "expected a {SIGNATURE_LEN}-byte ML-DSA-87 signature, got {} bytes",
                bytes.len()
            ))
        })?;
        Ok(Self::from_array(array))
    }

    pub(crate) fn from_array(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Self {
            bytes: Shared::new(bytes),
        }
    }

    /// The encoded signature.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.bytes
    }

    /// Parse `sig1.` text. Refuses every other spelling.
    pub fn from_text(text: &str) -> Result<Self> {
        Ok(Self::from_array(wire::decode_signature_text(text)?))
    }

    /// `sig1.` followed by unpadded base64url.
    #[must_use]
    pub fn to_text(&self) -> String {
        wire::labelled_text(suite::SIGNATURE_LABEL, self.as_bytes(), SIGNATURE_TEXT_LEN)
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Signature(sha256:{})", sha256_hex(self.as_bytes()))
    }
}

impl Serialize for Signature {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_text())
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        crate::wire_text::deserialize(deserializer, "a sig1. signature", Self::from_text)
    }
}

// ---------------------------------------------------------------------------
// Keypair
// ---------------------------------------------------------------------------

/// An ML-DSA-87 signing key: its 32-byte seed, its public key and the
/// backend key expanded from the seed.
///
/// Persist only the seed via [`Self::seed_bytes`] or [`Self::seed_hex`].
/// Expanded key material and PKCS#8 are not exported.
///
/// ```compile_fail,E0599
/// use chio_core_types::crypto::Keypair;
/// let key = Keypair::from_seed(&[7; 32]);
/// let _ = key.expanded_key();
/// ```
///
/// ```compile_fail,E0599
/// use chio_core_types::crypto::Keypair;
/// let key = Keypair::from_seed(&[7; 32]);
/// let _ = key.to_pkcs8();
/// ```
#[derive(Clone)]
pub struct Keypair {
    seed: Zeroizing<[u8; SEED_LEN]>,
    public_key: PublicKey,
    key: Shared<backend::SigningKey>,
}

impl Keypair {
    /// Generate a new random keypair. Ends the process if the operating
    /// system's random source fails.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_seed(&generate_seed())
    }

    /// Expand a 32-byte FIPS 204 seed (`ML-DSA.KeyGen_internal`).
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        match backend::keypair_from_seed(seed) {
            Ok((key, public)) => Self {
                seed: Zeroizing::new(*seed),
                public_key: PublicKey::from_array(public),
                key: Shared::new(key),
            },
            Err(_) => fatal_keygen(),
        }
    }

    /// Create from a hex-encoded seed (with optional `0x` prefix).
    pub fn from_seed_hex(hex_str: &str) -> Result<Self> {
        let seed = Zeroizing::new(wire::seed_from_hex(hex_str)?);
        Ok(Self::from_seed(&seed))
    }

    /// The public key of this keypair.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.public_key.clone()
    }

    /// Hedged signature over `message`, verified under this key before it
    /// is returned.
    pub(crate) fn sign_message(&self, message: SigningMessage<'_>) -> Result<Signature> {
        // Hosted builds draw entropy inside aws-lc. Only the scoped test probe
        // signs through the portable RNG with the same seed and message.
        #[cfg(all(test, feature = "std", not(target_arch = "wasm32")))]
        let signature = if backend_portable::entropy_test::active() {
            let (key, _) = backend_portable::keypair_from_seed(&self.seed)?;
            Signature::from_array(backend_portable::sign_hedged(&key, message.as_bytes())?)
        } else {
            Signature::from_array(backend::sign_hedged(&self.key, message.as_bytes())?)
        };
        #[cfg(not(all(test, feature = "std", not(target_arch = "wasm32"))))]
        let signature = Signature::from_array(backend::sign_hedged(&self.key, message.as_bytes())?);
        if !self.public_key.verify(message.as_bytes(), &signature) {
            return Err(Error::SigningFailed(
                "signature does not verify under the signing key".to_string(),
            ));
        }
        Ok(signature)
    }

    /// Sign the wrapper over `canonical` under `schema_id`; refuses an
    /// unregistered id before signing.
    pub fn sign_wrapped(
        &self,
        schema_id: &str,
        canonical: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<Signature> {
        let wrapper = SigningWrapper::new(schema_id, canonical)?;
        self.sign_message(SigningMessage::wrapper(&wrapper))
    }

    /// Sign bytes whose layout an external standard fixes, after the shape
    /// check of [`SigningMessage::exempt`].
    pub fn sign_exempt(&self, format: ExemptFormat, bytes: &[u8]) -> Result<Signature> {
        self.sign_message(SigningMessage::exempt(format, bytes)?)
    }

    /// The 32-byte seed.
    #[must_use]
    pub fn seed_bytes(&self) -> [u8; 32] {
        *self.seed
    }

    /// The seed in lowercase hex.
    #[must_use]
    pub fn seed_hex(&self) -> String {
        hex::encode(*self.seed)
    }
}

/// A fresh 32-byte FIPS 204 seed from the operating system's random source,
/// filled in place in zeroizing memory. Ends the process if the source fails:
/// no seed is ever derived from a weaker one.
#[must_use]
pub fn generate_seed() -> Zeroizing<[u8; SEED_LEN]> {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    if rand_core::OsRng
        .try_fill_bytes(seed.as_mut_slice())
        .is_err()
    {
        fatal_keygen();
    }
    seed
}

/// Key generation from a seed cannot fail mathematically; a backend error
/// there is handled like a failure of the random source.
#[cfg(feature = "std")]
#[cold]
fn fatal_keygen() -> ! {
    std::process::abort()
}

/// Key generation from a seed cannot fail mathematically; a backend error
/// there is handled like a failure of the random source.
#[cfg(not(feature = "std"))]
#[cold]
#[allow(
    clippy::panic,
    reason = "Without std there is no process to abort; key generation has no error path."
)]
fn fatal_keygen() -> ! {
    panic!("ML-DSA-87 key generation failed")
}

// ---------------------------------------------------------------------------
// Signer
// ---------------------------------------------------------------------------

/// A public key and a detached signature captured as one operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningOutcome {
    /// Public key that produced `signature`.
    pub public_key: PublicKey,
    /// Detached signature over the requested bytes.
    pub signature: Signature,
}

/// Anything that signs Chio artifacts: a [`Keypair`], or a remote or
/// rotating key behind the same interface.
///
/// A rotating signer reports the key it signed with in the outcome, under
/// the same selector lease as the signature. The helpers in this module
/// verify every outcome under its own public key before returning it.
pub trait Signer: Send + Sync {
    /// The identity this signer signs with now. An unreadable identity is
    /// an error.
    fn public_key(&self) -> Result<PublicKey>;

    /// Sign `message` and report the key that signed it.
    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome>;
}

impl Signer for Keypair {
    fn public_key(&self) -> Result<PublicKey> {
        Ok(Keypair::public_key(self))
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        Ok(SigningOutcome {
            public_key: self.public_key.clone(),
            signature: self.sign_message(message)?,
        })
    }
}

/// Sign `message` with `signer` and refuse an outcome whose signature does
/// not verify under the key it reports.
pub(crate) fn sign_checked(
    signer: &dyn Signer,
    message: SigningMessage<'_>,
) -> Result<SigningOutcome> {
    let outcome = signer.sign(message)?;
    if !outcome
        .public_key
        .verify(message.as_bytes(), &outcome.signature)
    {
        return Err(Error::SigningFailed(
            "signer returned a signature that does not verify under its reported key".to_string(),
        ));
    }
    Ok(outcome)
}

/// [`sign_checked`], refusing an outcome from any key but `expected_key`.
pub(crate) fn sign_checked_for_identity(
    signer: &dyn Signer,
    expected_key: &PublicKey,
    message: SigningMessage<'_>,
) -> Result<SigningOutcome> {
    let outcome = sign_checked(signer, message)?;
    if &outcome.public_key != expected_key {
        return Err(Error::InvalidPublicKey(
            "signer identity does not match the requested key".to_string(),
        ));
    }
    Ok(outcome)
}

/// Sign the wrapper over canonical bytes the caller already holds.
pub fn sign_wrapped_bytes(
    signer: &dyn Signer,
    schema_id: &str,
    canonical: &CanonicalBytes<CanonicalJsonWitness>,
) -> Result<SigningOutcome> {
    let wrapper = SigningWrapper::new(schema_id, canonical)?;
    sign_checked(signer, SigningMessage::wrapper(&wrapper))
}

/// Sign the wrapper over the canonical JSON of `value` under `schema_id`.
///
/// Returns the outcome and the canonical body the wrapper hashed.
pub fn sign_wrapped<T: Serialize>(
    signer: &dyn Signer,
    schema_id: &str,
    value: &T,
) -> Result<(SigningOutcome, CanonicalBytes<CanonicalJsonWitness>)> {
    let canonical = CanonicalBytes::from_serializable(value)?;
    let outcome = sign_wrapped_bytes(signer, schema_id, &canonical)?;
    Ok((outcome, canonical))
}

/// [`sign_wrapped`] bound to `expected_key`.
pub fn sign_wrapped_for_identity<T: Serialize>(
    signer: &dyn Signer,
    expected_key: &PublicKey,
    schema_id: &str,
    value: &T,
) -> Result<(SigningOutcome, CanonicalBytes<CanonicalJsonWitness>)> {
    let canonical = CanonicalBytes::from_serializable(value)?;
    let wrapper = SigningWrapper::new(schema_id, &canonical)?;
    let outcome =
        sign_checked_for_identity(signer, expected_key, SigningMessage::wrapper(&wrapper))?;
    Ok((outcome, canonical))
}

/// Sign the wrapper over shared canonical bytes without reserializing them.
pub fn sign_shared_wrapped(
    signer: &dyn Signer,
    schema_id: &str,
    canonical: SharedCanonicalBytes,
) -> Result<SignedCanonicalPayload> {
    let outcome = sign_wrapped_bytes(signer, schema_id, canonical.as_ref())?;
    Ok(SignedCanonicalPayload::new(outcome.signature, canonical))
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// Verify `signature` over the wrapper of the canonical JSON of `value`.
///
/// `pinned` is the key the caller trusts; `schema_id` is the type the call
/// site expects. Order: id registered, then the cryptographic check.
pub fn verify_wrapped<T: Serialize>(
    pinned: &PublicKey,
    schema_id: &str,
    value: &T,
    signature: &Signature,
) -> Result<()> {
    if !registered_wrapper_schema(schema_id) {
        return Err(Error::UnregisteredSchemaId(schema_id.to_string()));
    }
    let canonical = CanonicalBytes::from_serializable(value)?;
    verify_wrapped_bytes(pinned, schema_id, &canonical, signature)
}

/// [`verify_wrapped`] over canonical bytes the caller already holds.
pub fn verify_wrapped_bytes(
    pinned: &PublicKey,
    schema_id: &str,
    canonical: &CanonicalBytes<CanonicalJsonWitness>,
    signature: &Signature,
) -> Result<()> {
    let wrapper = SigningWrapper::new(schema_id, canonical)?;
    verify_message(pinned, wrapper.as_bytes(), signature)
}

/// Verify a signature over a wrapper the caller already holds.
pub fn verify_wrapper(
    pinned: &PublicKey,
    wrapper: &SigningWrapper,
    signature: &Signature,
) -> Result<()> {
    verify_message(pinned, wrapper.as_bytes(), signature)
}

/// Verify a signature over bytes whose layout `format` fixes, after the
/// same shape check [`SigningMessage::exempt`] applies at signing.
pub fn verify_exempt(
    pinned: &PublicKey,
    format: ExemptFormat,
    bytes: &[u8],
    signature: &Signature,
) -> Result<()> {
    wrapper::check_exempt_shape(format, bytes)?;
    verify_message(pinned, bytes, signature)
}

/// Refuses a carried signer key that differs from the pinned key, so a pinned
/// verify never reports a foreign signer as a plain signature failure.
pub fn ensure_pinned_signer(carried: &PublicKey, pinned: &PublicKey) -> Result<()> {
    if carried == pinned {
        Ok(())
    } else {
        Err(Error::SignerKeyMismatch)
    }
}

/// Maps a wrapper verification to the boolean artifact verifiers return: a
/// rejected signature is `Ok(false)`; every other refusal stays an error.
pub(crate) fn wrapped_verdict(result: Result<()>) -> Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(Error::SignatureRejected) => Ok(false),
        Err(error) => Err(error),
    }
}

fn verify_message(pinned: &PublicKey, message: &[u8], signature: &Signature) -> Result<()> {
    if pinned.verify(message, signature) {
        Ok(())
    } else {
        Err(Error::SignatureRejected)
    }
}

// ---------------------------------------------------------------------------
// Signed canonical payloads
// ---------------------------------------------------------------------------

/// Detached signature paired with the shared canonical bytes that were signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCanonicalPayload {
    signature: Signature,
    canonical: SharedCanonicalBytes,
}

impl SignedCanonicalPayload {
    /// Build a signed canonical payload from a signature and shared bytes.
    #[must_use]
    pub fn new(signature: Signature, canonical: SharedCanonicalBytes) -> Self {
        Self {
            signature,
            canonical,
        }
    }

    /// Borrow the detached signature.
    #[must_use]
    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Borrow the shared canonical JSON bytes.
    #[must_use]
    pub fn canonical(&self) -> &SharedCanonicalBytes {
        &self.canonical
    }

    /// Borrow the signed canonical JSON byte slice.
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        self.canonical.as_bytes()
    }

    /// Consume the payload into its signature and shared canonical bytes.
    #[must_use]
    pub fn into_parts(self) -> (Signature, SharedCanonicalBytes) {
        (self.signature, self.canonical)
    }

    /// Consume the payload into the compatibility tuple shape.
    #[must_use]
    pub fn into_signature_and_bytes(self) -> (Signature, Vec<u8>) {
        let (signature, canonical) = self.into_parts();
        (signature, canonical.as_bytes().to_vec())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Compute SHA-256 of the given bytes, returning the hash as lowercase hex.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    encoding::lower_hex(&Sha256::digest(data))
}

/// Write the exact lowercase ASCII bytes of [`sha256_hex`] into a fixed buffer.
#[must_use]
pub fn sha256_hex_bytes(data: &[u8]) -> Option<[u8; 64]> {
    let mut encoded = [0; 64];
    encoding::fill_lower_hex(&Sha256::digest(data), &mut encoded)?;
    Some(encoded)
}

/// Serialize a value to canonical JSON bytes (RFC 8785 / JCS).
///
/// Uses the full RFC 8785 implementation from `crate::canonical`. Object keys
/// are sorted by UTF-16 code unit comparison, numbers follow ECMAScript
/// `JSON.stringify()` rules, and strings use minimal escaping.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    crate::canonical::canonical_json_bytes(value)
}

/// Serialize a value to shared canonical JSON bytes.
pub fn canonical_json_shared_bytes<T: Serialize>(value: &T) -> Result<SharedCanonicalBytes> {
    Ok(SharedCanonicalBytes::new(
        CanonicalBytes::from_serializable(value)?,
    ))
}

/// Serialize a value to a canonical JSON string (RFC 8785 / JCS).
pub fn canonical_json_string<T: Serialize>(value: &T) -> Result<String> {
    crate::canonical::canonical_json_string(value)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Test and proof fixtures deliberately fail on violated setup invariants."
)]
mod tests {
    use super::*;

    // Hedged signing gives a fresh signature on every call, so signature bytes
    // must never order, hash or key anything. Identity is the signed content.
    static_assertions::assert_not_impl_any!(Signature: core::hash::Hash, Ord, PartialOrd);

    const JWS: &[u8] = b"eyJhbGciOiJNTC1EU0EtODcifQ.aGVsbG8gY2hpbw";

    fn raw(bytes: &[u8]) -> SigningMessage<'_> {
        SigningMessage::exempt(ExemptFormat::JwsSigningInput, bytes).unwrap()
    }

    /// Runs `f` on a thread with a 4 MiB stack; the portable verifier needs
    /// more than the default test thread stack in unoptimised builds.
    #[test]
    fn sizes_match_the_suite() {
        assert_eq!(PUBLIC_KEY_LEN, 2592);
        assert_eq!(SIGNATURE_LEN, 4627);
        assert_eq!(PUBLIC_KEY_TEXT_LEN, 3460);
        assert_eq!(SIGNATURE_TEXT_LEN, 6175);
        let kp = Keypair::from_seed(&[1; 32]);
        let sig = kp.sign_exempt(ExemptFormat::JwsSigningInput, JWS).unwrap();
        assert_eq!(kp.public_key().as_bytes().len(), 2592);
        assert_eq!(sig.as_bytes().len(), 4627);
        assert_eq!(kp.public_key().to_text().len(), 3460);
        assert_eq!(sig.to_text().len(), 6175);
    }

    #[test]
    fn sign_and_verify() {
        let kp = Keypair::generate();
        let sig = kp.sign_message(raw(JWS)).unwrap();
        assert!(kp.public_key().verify(JWS, &sig));
        verify_exempt(&kp.public_key(), ExemptFormat::JwsSigningInput, JWS, &sig).unwrap();
    }

    #[test]
    fn wrong_message_fails() {
        let kp = Keypair::generate();
        let sig = kp.sign_message(raw(JWS)).unwrap();
        assert!(!kp.public_key().verify(b"eyJ9.d3Jvbmc", &sig));
        assert!(matches!(
            verify_exempt(
                &kp.public_key(),
                ExemptFormat::JwsSigningInput,
                b"eyJ9.d3Jvbmc",
                &sig
            ),
            Err(Error::SignatureRejected)
        ));
    }

    #[test]
    fn wrong_key_fails() {
        let kp1 = Keypair::generate();
        let kp2 = Keypair::generate();
        let sig = kp1.sign_message(raw(JWS)).unwrap();
        assert!(!kp2.public_key().verify(JWS, &sig));
    }

    #[test]
    fn hedged_signatures_differ_and_both_verify() {
        let kp = Keypair::from_seed(&[3; 32]);
        let first = kp.sign_message(raw(JWS)).unwrap();
        let second = kp.sign_message(raw(JWS)).unwrap();
        assert_ne!(first, second);
        assert!(kp.public_key().verify(JWS, &first));
        assert!(kp.public_key().verify(JWS, &second));
    }

    #[test]
    fn from_seed_is_deterministic_for_the_public_key() {
        let seed = [42u8; 32];
        let kp1 = Keypair::from_seed(&seed);
        let kp2 = Keypair::from_seed(&seed);
        assert_eq!(kp1.public_key().as_bytes(), kp2.public_key().as_bytes());
        assert_eq!(kp1.public_key(), kp2.public_key());
    }

    #[test]
    fn keypair_seed_hex_roundtrip() {
        let kp = Keypair::generate();
        let restored = Keypair::from_seed_hex(&kp.seed_hex()).unwrap();
        assert_eq!(kp.public_key().as_bytes(), restored.public_key().as_bytes());
    }

    #[test]
    fn keypair_exposes_and_persists_only_its_32_byte_seed() -> Result<()> {
        static_assertions::assert_not_impl_any!(Keypair: serde::Serialize);
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let kp = Keypair::from_seed(&seed);
        let bytes: [u8; 32] = kp.seed_bytes();
        let text = kp.seed_hex();
        assert_eq!(bytes, seed);
        assert_eq!(text.len(), 64);
        assert_eq!(text, hex::encode(seed));
        for restored in [Keypair::from_seed(&bytes), Keypair::from_seed_hex(&text)?] {
            assert_eq!(restored.public_key().as_bytes(), kp.public_key().as_bytes());
        }
        assert!(Keypair::from_seed_hex(&text[..62]).is_err());
        assert!(Keypair::from_seed_hex(&format!("{text}00")).is_err());
        Ok(())
    }

    fn reference_key_id(pk: &PublicKey) -> [u8; 32] {
        sha2::Sha256::new()
            .chain_update(b"chio.key-id.v1\0")
            .chain_update(b"pk1\0")
            .chain_update(pk.as_bytes())
            .finalize()
            .into()
    }

    #[test]
    fn key_id_matches_the_definition() -> Result<()> {
        let pk = Keypair::from_seed(&[5; 32]).public_key();
        let expected = reference_key_id(&pk);
        let decoded = PublicKey::from_bytes(pk.as_bytes())?;
        assert_eq!(decoded.id().as_bytes(), &expected);
        assert_eq!(pk.id().as_bytes(), &expected);
        assert_eq!(pk.id().to_hex(), hex::encode(expected));
        assert_eq!(KeyId::from_hex(&hex::encode(expected))?, pk.id());
        Ok(())
    }

    #[test]
    fn different_key_bytes_give_unequal_keys() {
        use core::hash::BuildHasher;
        let base = *Keypair::from_seed(&[6; 32]).public_key().as_bytes();
        let mut flipped = base;
        flipped[PUBLIC_KEY_LEN - 1] ^= 1;
        let a = PublicKey::from_bytes(&base).unwrap();
        let b = PublicKey::from_bytes(&flipped).unwrap();
        assert_ne!(a, b);
        assert_ne!(a.id(), b.id());
        let state = std::collections::hash_map::RandomState::new();
        assert_ne!(state.hash_one(&a), state.hash_one(&b));
        assert_ne!(a.cmp(&b), core::cmp::Ordering::Equal);
    }

    #[test]
    fn deserialization_recomputes_the_key_id() {
        let pk = Keypair::from_seed(&[8; 32]).public_key();
        let json = serde_json::to_string(&pk).unwrap();
        let restored: PublicKey = serde_json::from_str(&json).unwrap();
        let expected = reference_key_id(&pk);
        assert_eq!(restored.id().as_bytes(), &expected);
        assert_eq!(restored, pk);
        let from_text = PublicKey::from_text(&pk.to_text()).unwrap();
        assert_eq!(from_text.id().as_bytes(), &expected);
    }

    #[test]
    fn key_id_hex_is_strict() {
        let id = Keypair::from_seed(&[9; 32]).public_key().id();
        let text = id.to_hex();
        assert_eq!(KeyId::from_hex(&text).unwrap(), id);
        assert!(matches!(
            KeyId::from_hex(&text[..63]),
            Err(Error::InvalidKeyId(_))
        ));
        assert!(KeyId::from_hex(&alloc::format!("{text}0")).is_err());
        assert!(KeyId::from_hex(&text.to_uppercase()).is_err());
        assert!(KeyId::from_hex(&alloc::format!("0x{}", &text[2..])).is_err());
        assert!(KeyId::from_hex(&alloc::format!("0x{text}")).is_err());
        assert!(KeyId::from_hex(&alloc::format!(" {}", &text[1..])).is_err());
    }

    #[test]
    fn pubkey_serde_roundtrip() {
        let pk = Keypair::generate().public_key();
        let json = serde_json::to_string(&pk).unwrap();
        assert!(json.starts_with("\"pk1."));
        let restored: PublicKey = serde_json::from_str(&json).unwrap();
        assert_eq!(pk, restored);
        assert_eq!(pk.as_bytes(), restored.as_bytes());
    }

    #[test]
    fn signature_serde_roundtrip() {
        let kp = Keypair::generate();
        let sig = kp.sign_message(raw(JWS)).unwrap();
        let json = serde_json::to_string(&sig).unwrap();
        assert!(json.starts_with("\"sig1."));
        let restored: Signature = serde_json::from_str(&json).unwrap();
        assert_eq!(sig, restored);
    }

    #[test]
    fn sign_wrapped_roundtrip() -> Result<()> {
        let kp = Keypair::from_seed(&[7u8; 32]);
        let canonical = CanonicalBytes::from_serializable(&serde_json::json!({"b": 2, "a": 1}))?;
        let sig = kp.sign_wrapped("chio.receipt.v1", &canonical)?;
        verify_wrapped_bytes(&kp.public_key(), "chio.receipt.v1", &canonical, &sig)?;
        let wrapper = SigningWrapper::new("chio.receipt.v1", &canonical)?;
        assert!(kp.public_key().verify(wrapper.as_bytes(), &sig));
        assert!(!kp.public_key().verify(canonical.as_bytes(), &sig));
        Ok(())
    }

    #[test]
    fn signing_reuses_supplied_shared_canonical_bytes() -> Result<()> {
        let kp = Keypair::from_seed(&[9u8; 32]);
        let value = serde_json::json!({"z": 0, "a": [true]});
        let canonical = canonical_json_shared_bytes(&value)?;
        let signed = sign_shared_wrapped(&kp, "chio.receipt.v1", canonical.clone())?;

        assert!(SharedCanonicalBytes::ptr_eq(&canonical, signed.canonical()));
        verify_wrapped(
            &kp.public_key(),
            "chio.receipt.v1",
            &value,
            signed.signature(),
        )?;
        let (outcome, bytes) = sign_wrapped(&kp, "chio.receipt.v1", &value)?;
        // Hedged signatures differ; both verify over the same bytes.
        verify_wrapped(
            &kp.public_key(),
            "chio.receipt.v1",
            &value,
            &outcome.signature,
        )?;
        assert_eq!(bytes.as_bytes(), signed.canonical_bytes());
        Ok(())
    }

    #[test]
    fn signer_trait_round_trip() -> Result<()> {
        let kp = Keypair::from_seed(&[21_u8; 32]);
        let signer: &dyn Signer = &kp;
        assert_eq!(signer.public_key()?, kp.public_key());
        let canonical = CanonicalBytes::from_serializable(&serde_json::json!({"k": 1}))?;
        let outcome = sign_wrapped_bytes(signer, "chio.receipt.v1", &canonical)?;
        assert_eq!(outcome.public_key, kp.public_key());
        verify_wrapped_bytes(
            &kp.public_key(),
            "chio.receipt.v1",
            &canonical,
            &outcome.signature,
        )?;
        Ok(())
    }

    #[test]
    fn sign_wrapped_for_identity_refuses_another_key() {
        let kp = Keypair::from_seed(&[21_u8; 32]);
        let other = Keypair::from_seed(&[22_u8; 32]).public_key();
        let value = serde_json::json!({"k": 1});
        assert!(
            sign_wrapped_for_identity(&kp, &kp.public_key(), "chio.receipt.v1", &value).is_ok()
        );
        assert!(matches!(
            sign_wrapped_for_identity(&kp, &other, "chio.receipt.v1", &value),
            Err(Error::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn signer_returning_a_bad_signature_is_refused() {
        struct Lying {
            advertised: Keypair,
            actual: Keypair,
        }

        impl Signer for Lying {
            fn public_key(&self) -> Result<PublicKey> {
                Ok(self.advertised.public_key())
            }

            fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
                Ok(SigningOutcome {
                    public_key: self.advertised.public_key(),
                    signature: self.actual.sign_message(message)?,
                })
            }
        }

        let signer = Lying {
            advertised: Keypair::from_seed(&[23_u8; 32]),
            actual: Keypair::from_seed(&[24_u8; 32]),
        };
        let value = serde_json::json!({"k": 1});
        assert!(matches!(
            sign_wrapped(&signer, "chio.receipt.v1", &value),
            Err(Error::SigningFailed(_))
        ));
    }

    #[test]
    fn unregistered_schema_is_refused_before_signing() {
        let kp = Keypair::from_seed(&[25_u8; 32]);
        let value = serde_json::json!({"k": 1});
        assert!(matches!(
            sign_wrapped(&kp, "chio.not-registered.v1", &value),
            Err(Error::UnregisteredSchemaId(_))
        ));
    }

    #[test]
    fn exempt_shape_is_checked_at_signing_and_verification() {
        let kp = Keypair::from_seed(&[26_u8; 32]);
        assert!(matches!(
            kp.sign_exempt(ExemptFormat::JwsSigningInput, b"not a jws"),
            Err(Error::ExemptFormatRejected(_))
        ));
        let sig = kp.sign_exempt(ExemptFormat::JwsSigningInput, JWS).unwrap();
        assert!(matches!(
            verify_exempt(&kp.public_key(), ExemptFormat::DssePae, JWS, &sig),
            Err(Error::ExemptFormatRejected(_))
        ));
    }

    #[test]
    fn failed_entropy_draw_returns_entropy_unavailable_and_never_signs_deterministically(
    ) -> Result<()> {
        use backend_portable::entropy_test::with_one_draw;

        fn exercise(sign: impl Fn() -> Result<Signature>) -> Result<Signature> {
            assert!(matches!(
                with_one_draw(true, &sign),
                Err(Error::EntropyUnavailable)
            ));
            // Repeat the identical operation with a real draw after the fault.
            with_one_draw(false, sign)
        }

        chio_test_support::stack::on_big_stack(|| {
            let kp = Keypair::from_seed(&[27; 32]);
            let public = kp.public_key();
            let schema = "chio.receipt.v1";
            let canonical = CanonicalBytes::from_serializable(&serde_json::json!({"a": 1}))?;
            let wrapped = exercise(|| kp.sign_wrapped(schema, &canonical))?;
            verify_wrapped_bytes(&public, schema, &canonical, &wrapped)?;

            for (format, bytes) in [
                (ExemptFormat::JwsSigningInput, JWS),
                (ExemptFormat::DssePae, b"DSSEv1 4 type 2 {}".as_slice()),
            ] {
                let signature = exercise(|| kp.sign_exempt(format, bytes))?;
                verify_exempt(&public, format, bytes, &signature)?;
            }
            Ok(())
        })
    }

    #[test]
    fn backends_agree() {
        chio_test_support::stack::on_big_stack(|| {
            let seed = [0x2a_u8; 32];
            let production = Keypair::from_seed(&seed);
            let (portable, portable_public) = backend_portable::keypair_from_seed(&seed).unwrap();
            assert_eq!(production.public_key().as_bytes(), &portable_public);

            let message = b"chio backends agree";
            let from_production = production.sign_message(raw(b"Y2hpbw.YmFja2VuZHM")).unwrap();
            assert!(backend_portable::verify(
                &portable_public,
                b"Y2hpbw.YmFja2VuZHM",
                from_production.as_bytes()
            ));
            let from_portable = backend_portable::sign_hedged(&portable, message).unwrap();
            assert!(backend::verify(&portable_public, message, &from_portable));
            assert!(!backend::verify(&portable_public, b"other", &from_portable));
        });
    }

    #[test]
    fn canonical_json_key_order() {
        let value = serde_json::json!({"z": 1, "a": 2, "m": 3});
        let s = canonical_json_string(&value).unwrap();
        let a_pos = s.find("\"a\"").unwrap();
        let m_pos = s.find("\"m\"").unwrap();
        let z_pos = s.find("\"z\"").unwrap();
        assert!(a_pos < m_pos);
        assert!(m_pos < z_pos);
    }

    #[test]
    fn sha256_hex_bytes_are_the_sha256_hex_wire_bytes() {
        for data in [&b""[..], b"hello", &[0xff; 200]] {
            let encoded = sha256_hex_bytes(data);
            assert_eq!(
                encoded.as_ref().map(|bytes| &bytes[..]),
                Some(sha256_hex(data).as_bytes())
            );
        }
    }

    #[test]
    fn sha256_hex_known_value() {
        // SHA-256("hello") is well-known
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }
}
