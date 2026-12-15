//! One canonical, role-bound ML-DSA seed format. Custody checks belong to
//! the reader. The bootstrap key is never an ordinary signing role.
use chio_core_types::crypto::{AuthorityRole, KeyId, Keypair, PublicKey, RoleSigner, SEED_LEN};
use std::{fmt, sync::Arc};
use zeroize::Zeroizing;

/// Upper bound for custody reads, including the terminating LF.
pub const SEED_FILE_MAX_BYTES: usize = 128;
const PREFIX: &[u8] = b"chio-seed.v1 ";
const BOOTSTRAP: &str = "key_log_bootstrap";

mod derivation;
pub use derivation::SUBJECT_DERIVATION_VERSION;

/// The complete set of destinations a seed may be provisioned for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedBinding {
    Role(AuthorityRole),
    KeyLogBootstrap,
}

impl SeedBinding {
    /// Stable label used in the seed file and in operator diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Role(role) => role.as_str(),
            Self::KeyLogBootstrap => BOOTSTRAP,
        }
    }

    fn parse(label: &[u8]) -> Result<Self, SeedFileError> {
        if label == BOOTSTRAP.as_bytes() {
            return Ok(Self::KeyLogBootstrap);
        }
        AuthorityRole::ALL
            .into_iter()
            .find(|role| role.as_str().as_bytes() == label)
            .map(Self::Role)
            .ok_or(SeedFileError::Malformed)
    }
}

/// Diagnostics never retain input bytes or unrecognized labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SeedFileError {
    #[error("malformed signing seed file")]
    Malformed,
    #[error("signing seed binding mismatch: expected {expected:?}, found {found:?}")]
    BindingMismatch {
        expected: SeedBinding,
        found: SeedBinding,
    },
}

/// A parsed seed. Only the binding and the derived public identifier are shown.
pub struct RoleSeed {
    binding: SeedBinding,
    seed: Zeroizing<[u8; SEED_LEN]>,
    key_id: KeyId,
}

impl fmt::Debug for RoleSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoleSeed")
            .field("binding", &self.binding)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl RoleSeed {
    /// Parse a single line. No trimming, text normalization or legacy forms.
    pub fn parse(bytes: &[u8]) -> Result<Self, SeedFileError> {
        use SeedFileError::Malformed;
        if bytes.len() > SEED_FILE_MAX_BYTES {
            return Err(Malformed);
        }
        let line = bytes
            .strip_prefix(PREFIX)
            .and_then(|rest| rest.strip_suffix(b"\n"))
            .ok_or(Malformed)?;
        let mut parts = line.splitn(2, |b| *b == b' ');
        let binding = SeedBinding::parse(parts.next().ok_or(Malformed)?)?;
        let digits = parts
            .next()
            .filter(|s| s.len() == 2 * SEED_LEN)
            .ok_or(Malformed)?;
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        for (dst, pair) in seed.iter_mut().zip(digits.chunks_exact(2)) {
            let [hi, lo] = pair else {
                return Err(Malformed);
            };
            *dst = (nibble(*hi) << 4) | nibble(*lo);
        }
        // Compare all digits with the one accepted spelling before key
        // expansion. An invalid byte has no representation in the encoder.
        let canonical = Self::encode(binding, &seed);
        let mismatch = canonical
            .iter()
            .zip(bytes)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b));
        if canonical.len() != bytes.len() || mismatch != 0 {
            return Err(Malformed);
        }
        let key_id = Keypair::from_seed(&seed).public_key().id();
        Ok(Self {
            binding,
            seed,
            key_id,
        })
    }

    #[must_use]
    pub const fn binding(&self) -> SeedBinding {
        self.binding
    }

    #[must_use]
    pub const fn key_id(&self) -> KeyId {
        self.key_id
    }

    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        Keypair::from_seed(&self.seed).public_key()
    }

    /// Require the destination configured by the caller.
    pub fn require(&self, expected: SeedBinding) -> Result<(), SeedFileError> {
        if self.binding != expected {
            return Err(SeedFileError::BindingMismatch {
                expected,
                found: self.binding,
            });
        }
        Ok(())
    }

    /// Consume only a seed enrolled for this exact signing role.
    pub fn role_signer(self, expected: AuthorityRole) -> Result<RoleSigner, SeedFileError> {
        self.require(SeedBinding::Role(expected))?;
        Ok(RoleSigner::new(
            expected,
            Arc::new(Keypair::from_seed(&self.seed)),
        ))
    }

    /// The separate cold bootstrap key cannot be loaded as a role signer.
    pub fn bootstrap_signer(self) -> Result<Keypair, SeedFileError> {
        self.require(SeedBinding::KeyLogBootstrap)?;
        Ok(Keypair::from_seed(&self.seed))
    }

    /// The one `chio-seed.v1` text form of `seed` bound to `binding`, the
    /// exact bytes [`RoleSeed::parse`] accepts. The only encoder of a seed
    /// file; the buffer is wiped on drop.
    #[must_use]
    pub fn encode(binding: SeedBinding, seed: &[u8; SEED_LEN]) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(SEED_FILE_MAX_BYTES));
        bytes.extend_from_slice(PREFIX);
        bytes.extend_from_slice(binding.as_str().as_bytes());
        bytes.push(b' ');
        for byte in seed {
            bytes.push(lower_hex(byte >> 4));
            bytes.push(lower_hex(byte & 15));
        }
        bytes.push(b'\n');
        bytes
    }
}

// No secret-indexed table. Non-hex bytes map to zero here and are rejected
// by the canonical comparison over the whole line.
fn nibble(byte: u8) -> u8 {
    let digit = byte.wrapping_sub(b'0');
    let letter = byte.wrapping_sub(b'a');
    (digit & u8::from(digit < 10).wrapping_neg())
        | (letter.wrapping_add(10) & u8::from(letter < 6).wrapping_neg())
}

fn lower_hex(value: u8) -> u8 {
    b'0' + value + u8::from(value >= 10) * (b'a' - b'0' - 10)
}
