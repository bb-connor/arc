//! Identifier, public key, signature and secret key types.

use std::fmt;

use zeroize::Zeroizing;

use crate::error::LmsError;
use crate::lmots;
use crate::params::{IDENTIFIER_LEN, LMOTS_SHA256_N32_W4, N, PUBLIC_KEY_LEN, SIGNATURE_LEN};

/// The 16-byte LM-OTS identifier `I`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LmotsIdentifier([u8; IDENTIFIER_LEN]);

impl LmotsIdentifier {
    /// Wraps 16 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; IDENTIFIER_LEN]) -> Self {
        Self(bytes)
    }

    /// The 16 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; IDENTIFIER_LEN] {
        &self.0
    }
}

impl fmt::Debug for LmotsIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LmotsIdentifier({})", hex::encode(self.0))
    }
}

/// An LM-OTS public key: `I`, `q` and the 32-byte hash `K`.
///
/// The typecode is not stored: this crate compiles one parameter set, and
/// [`LmotsPublicKey::from_bytes`] refuses every other typecode.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LmotsPublicKey {
    identifier: LmotsIdentifier,
    q: u32,
    k: [u8; N],
}

impl LmotsPublicKey {
    /// Assembles a public key from its parts.
    #[must_use]
    pub const fn new(identifier: LmotsIdentifier, q: u32, k: [u8; N]) -> Self {
        Self { identifier, q, k }
    }

    /// Parses `u32str(3) || I || u32str(q) || K`: exactly 56 bytes with
    /// typecode `LMOTS_SHA256_N32_W4`.
    ///
    /// # Errors
    ///
    /// [`LmsError::Length`] or [`LmsError::UnsupportedTypecode`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LmsError> {
        let length = || LmsError::Length {
            what: "LM-OTS public key",
            expected: PUBLIC_KEY_LEN,
            actual: bytes.len(),
        };
        let typecode = bytes.first_chunk::<4>().ok_or_else(length)?;
        lmots::check_typecode(*typecode)?;
        let bytes = <&[u8; PUBLIC_KEY_LEN]>::try_from(bytes).map_err(|_| length())?;
        let (_typecode, rest) = bytes.split_at(4);
        let (identifier, rest) = rest.split_at(IDENTIFIER_LEN);
        let (q, k) = rest.split_at(4);
        let identifier = <[u8; IDENTIFIER_LEN]>::try_from(identifier).map_err(|_| length())?;
        let q = <[u8; 4]>::try_from(q).map_err(|_| length())?;
        let k = <[u8; N]>::try_from(k).map_err(|_| length())?;
        Ok(Self {
            identifier: LmotsIdentifier(identifier),
            q: u32::from_be_bytes(q),
            k,
        })
    }

    /// Serialises as `u32str(3) || I || u32str(q) || K` (56 bytes).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0_u8; PUBLIC_KEY_LEN];
        let (typecode, rest) = out.split_at_mut(4);
        typecode.copy_from_slice(&LMOTS_SHA256_N32_W4.to_be_bytes());
        let (identifier, rest) = rest.split_at_mut(IDENTIFIER_LEN);
        identifier.copy_from_slice(self.identifier.as_bytes());
        let (q, k) = rest.split_at_mut(4);
        q.copy_from_slice(&self.q.to_be_bytes());
        k.copy_from_slice(&self.k);
        out
    }

    /// The identifier `I`.
    #[must_use]
    pub const fn identifier(&self) -> &LmotsIdentifier {
        &self.identifier
    }

    /// The leaf number `q`. Chio's own keys always use 0.
    #[must_use]
    pub const fn q(&self) -> u32 {
        self.q
    }

    /// The hash `K`.
    #[must_use]
    pub const fn k(&self) -> &[u8; N] {
        &self.k
    }
}

impl fmt::Debug for LmotsPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LmotsPublicKey")
            .field("identifier", &self.identifier)
            .field("q", &self.q)
            .field("k", &hex::encode(self.k))
            .finish()
    }
}

/// A well-formed LM-OTS signature: exactly 2,180 bytes with typecode
/// `LMOTS_SHA256_N32_W4`. Well-formed is not valid; use [`crate::verify`].
#[derive(Clone, PartialEq, Eq)]
pub struct LmotsSignature(Box<[u8; SIGNATURE_LEN]>);

impl LmotsSignature {
    /// Parses a signature encoding.
    ///
    /// # Errors
    ///
    /// [`LmsError::Length`] or [`LmsError::UnsupportedTypecode`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LmsError> {
        let checked = lmots::parse_signature(bytes)?;
        Ok(Self(Box::new(*checked)))
    }

    /// Wraps bytes the signer produced with the typecode already written.
    pub(crate) fn from_checked(bytes: Box<[u8; SIGNATURE_LEN]>) -> Self {
        Self(bytes)
    }

    /// The 2,180 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

impl fmt::Debug for LmotsSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (_typecode, body) = self.0.split_at(4);
        let (c, _) = body.split_at(N);
        write!(
            f,
            "LmotsSignature(C = {}, {SIGNATURE_LEN} bytes)",
            hex::encode(c)
        )
    }
}

/// One LM-OTS private key, held as its 32-byte seed (RFC 8554 Appendix A).
///
/// Not `Clone`, not `Debug`, not serialisable. The seed is zeroized on drop.
/// There is no public signing method: signing goes through
/// [`crate::OneTimeSigner`], which enforces the one-time rule.
pub struct LmotsSecret {
    seed: Zeroizing<[u8; N]>,
    identifier: LmotsIdentifier,
    q: u32,
}

impl LmotsSecret {
    /// The key `(I, q, SEED)`. Chio's own keys come from
    /// [`crate::derive_release_key`] with `q = 0`; other values of `q` exist
    /// so the RFC 8554 test data runs through the same code.
    #[must_use]
    pub fn from_seed(identifier: LmotsIdentifier, q: u32, seed: [u8; N]) -> Self {
        Self {
            seed: Zeroizing::new(seed),
            identifier,
            q,
        }
    }

    /// RFC 8554 Algorithm 1.
    #[must_use]
    pub fn public_key(&self) -> LmotsPublicKey {
        let k = lmots::public_key_from_seed(&self.identifier, self.q, &self.seed);
        LmotsPublicKey::new(self.identifier, self.q, k)
    }

    /// The identifier `I`.
    #[must_use]
    pub const fn identifier(&self) -> &LmotsIdentifier {
        &self.identifier
    }

    /// RFC 8554 Algorithm 3. Only [`crate::OneTimeSigner`] calls this.
    pub(crate) fn sign(&self, message: &[u8]) -> LmotsSignature {
        lmots::sign(&self.identifier, self.q, &self.seed, message)
    }
}
