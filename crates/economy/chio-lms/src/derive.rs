//! Release keys derived from one master secret (master plan section 5.5).
//!
//! `okm = HKDF-SHA-512(ikm = master, salt = "chio.lms.release-key.v1",
//! info = context.to_info(), L = 48)`, then `SEED = okm[0..32]`,
//! `I = okm[32..48]`, `q = 0`. The identifier comes from the same HKDF output
//! as the seed, so it is unique per key.

use std::fmt;

use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::LmsError;
use crate::key::{LmotsIdentifier, LmotsSecret};
use crate::params::{IDENTIFIER_LEN, N};

/// HKDF salt for release keys.
const RELEASE_KEY_SALT: &[u8] = b"chio.lms.release-key.v1";

/// HKDF salt and hash prefix label for the master identity.
const MASTER_ID_LABEL: &[u8] = b"chio.lms.master-id.v1";

/// Length of [`ReleaseKeyContext::to_info`].
pub const CONTEXT_INFO_LEN: usize = 137;

/// Length of the HKDF output for one release key: seed then identifier.
const RELEASE_OKM_LEN: usize = N + IDENTIFIER_LEN;

/// The release master secret: 32 bytes, behind every release key of one
/// operator. Not `Clone`, not `Debug`; zeroized on drop.
pub struct MasterSecret {
    secret: Zeroizing<[u8; 32]>,
    id: MasterId,
}

impl MasterSecret {
    /// Wraps 32 secret bytes and computes their identity.
    ///
    /// # Errors
    ///
    /// [`LmsError::KeyDerivation`] if HKDF refuses the output length, which
    /// the fixed 32-byte length cannot cause.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, LmsError> {
        let secret = Zeroizing::new(bytes);
        let id = master_id(&secret)?;
        Ok(Self { secret, id })
    }

    /// The identity of this master secret, which binds a state store to it.
    #[must_use]
    pub const fn id(&self) -> MasterId {
        self.id
    }
}

/// `SHA-256("chio.lms.master-id.v1\0" || HKDF-SHA-512(ikm = master,
/// salt = "chio.lms.master-id.v1", info = "", L = 32))`.
///
/// Public, so it never exposes the secret: it is a hash of a one-way
/// derivation of it, not a hash of the secret itself.
fn master_id(secret: &[u8; 32]) -> Result<MasterId, LmsError> {
    let hkdf = Hkdf::<Sha512>::new(Some(MASTER_ID_LABEL), secret);
    let mut okm = Zeroizing::new([0_u8; 32]);
    hkdf.expand(&[], okm.as_mut_slice())
        .map_err(|_| LmsError::KeyDerivation)?;
    let digest: [u8; 32] = Sha256::new()
        .chain_update(MASTER_ID_LABEL)
        .chain_update([0_u8])
        .chain_update(okm.as_slice())
        .finalize()
        .into();
    Ok(MasterId(digest))
}

/// The public identity of a [`MasterSecret`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MasterId([u8; 32]);

impl MasterId {
    /// Wraps 32 bytes, for a store that reads a recorded identity back.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for MasterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MasterId({})", hex::encode(self.0))
    }
}

/// What a release key authorises.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReleasePurpose {
    /// Release of one escrow.
    Escrow = 1,
    /// Settlement of one bond.
    Bond = 2,
}

impl ReleasePurpose {
    /// The one-byte code that starts the HKDF `info`.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Everything one release key is bound to. Every field has a fixed width.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReleaseKeyContext {
    /// Escrow or bond.
    pub purpose: ReleasePurpose,
    /// EVM chain id, a `uint256`, big-endian.
    pub chain_id: [u8; 32],
    /// The escrow or bond contract address.
    pub contract: [u8; 20],
    /// `capabilityId` (escrow) or `bondId` (bond).
    pub subject: [u8; 32],
    /// The depositor (escrow) or the principal (bond).
    pub party: [u8; 20],
    /// A fresh random value per key, chosen by the caller.
    pub nonce: [u8; 32],
}

impl ReleaseKeyContext {
    /// `purpose (1) || chain_id (32) || contract (20) || subject (32) ||
    /// party (20) || nonce (32)`: 137 bytes, fixed widths, no length
    /// prefixes, no separators.
    #[must_use]
    pub fn to_info(&self) -> [u8; CONTEXT_INFO_LEN] {
        let mut out = [0_u8; CONTEXT_INFO_LEN];
        let (purpose, rest) = out.split_at_mut(1);
        purpose.copy_from_slice(&[self.purpose.code()]);
        let (chain_id, rest) = rest.split_at_mut(32);
        chain_id.copy_from_slice(&self.chain_id);
        let (contract, rest) = rest.split_at_mut(20);
        contract.copy_from_slice(&self.contract);
        let (subject, rest) = rest.split_at_mut(32);
        subject.copy_from_slice(&self.subject);
        let (party, nonce) = rest.split_at_mut(20);
        party.copy_from_slice(&self.party);
        nonce.copy_from_slice(&self.nonce);
        out
    }
}

/// Derives the release key for `context`: `q = 0`, seed and identifier from
/// one HKDF-SHA-512 output.
///
/// # Errors
///
/// [`LmsError::KeyDerivation`] if HKDF refuses the output length, which the
/// fixed 48-byte length cannot cause.
pub fn derive_release_key(
    master: &MasterSecret,
    context: &ReleaseKeyContext,
) -> Result<LmotsSecret, LmsError> {
    let hkdf = Hkdf::<Sha512>::new(Some(RELEASE_KEY_SALT), master.secret.as_slice());
    let mut okm = Zeroizing::new([0_u8; RELEASE_OKM_LEN]);
    hkdf.expand(&context.to_info(), okm.as_mut_slice())
        .map_err(|_| LmsError::KeyDerivation)?;
    let (seed, identifier) = okm.split_at(N);
    let seed = Zeroizing::new(<[u8; N]>::try_from(seed).map_err(|_| LmsError::KeyDerivation)?);
    let identifier =
        <[u8; IDENTIFIER_LEN]>::try_from(identifier).map_err(|_| LmsError::KeyDerivation)?;
    Ok(LmotsSecret::from_seed(
        LmotsIdentifier::from_bytes(identifier),
        0,
        *seed,
    ))
}
