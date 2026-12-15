//! Public-key-only child keys from a dedicated Subject-bound parent seed.
//!
//! The parent seed never leaves this module, and neither does a child seed:
//! callers receive only the derived ML-DSA-87 public key. Nothing here returns
//! a signer. A parent file used for derivation must be dedicated to it and is
//! never loaded as a signer anywhere.

use chio_core_types::crypto::{AuthorityRole, Keypair, PublicKey, SEED_LEN};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{RoleSeed, SeedBinding, SeedFileError};

/// Version of the derivation domain. Bump it to rotate every child key.
pub const SUBJECT_DERIVATION_VERSION: &str = "chio.subject-derivation.v1";

impl RoleSeed {
    /// The public key of the child of this Subject-bound seed for `label`
    /// and `principal`, with HKDF-SHA256 domain separation over
    /// `version || 0x00 || role || 0x00 || label || 0x00 || principal`.
    ///
    /// # Errors
    /// Refuse a seed bound to anything but the Subject role, and refuse an
    /// empty or NUL-bearing label or principal.
    pub fn derive_subject_public_key(
        &self,
        label: &str,
        principal: &str,
    ) -> Result<PublicKey, SeedFileError> {
        self.require(SeedBinding::Role(AuthorityRole::Subject))?;
        if label.is_empty()
            || principal.is_empty()
            || label.contains('\0')
            || principal.contains('\0')
        {
            return Err(SeedFileError::Malformed);
        }
        let mut info = Vec::with_capacity(
            SUBJECT_DERIVATION_VERSION.len() + label.len() + principal.len() + 32,
        );
        for part in [
            SUBJECT_DERIVATION_VERSION,
            AuthorityRole::Subject.as_str(),
            label,
        ] {
            info.extend_from_slice(part.as_bytes());
            info.push(0);
        }
        info.extend_from_slice(principal.as_bytes());
        let mut child = Zeroizing::new([0u8; SEED_LEN]);
        Hkdf::<Sha256>::new(None, &self.seed[..])
            .expand(&info, &mut child[..])
            .map_err(|_| SeedFileError::Malformed)?;
        Ok(Keypair::from_seed(&child).public_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject_seed(byte: u8) -> Result<RoleSeed, SeedFileError> {
        RoleSeed::parse(&RoleSeed::encode(
            SeedBinding::Role(AuthorityRole::Subject),
            &[byte; SEED_LEN],
        ))
    }

    #[test]
    fn derivation_is_deterministic_and_separates_principals() -> Result<(), SeedFileError> {
        let parent = subject_seed(7)?;
        let alice = parent.derive_subject_public_key("label", "alice")?;
        assert_eq!(alice, parent.derive_subject_public_key("label", "alice")?);
        assert_ne!(alice, parent.derive_subject_public_key("label", "bob")?);
        assert_ne!(alice, parent.derive_subject_public_key("other", "alice")?);
        assert_ne!(
            alice,
            subject_seed(8)?.derive_subject_public_key("label", "alice")?
        );
        assert_ne!(alice, parent.public_key());
        Ok(())
    }

    #[test]
    fn label_and_principal_cannot_run_together() -> Result<(), SeedFileError> {
        let parent = subject_seed(7)?;
        assert_ne!(
            parent.derive_subject_public_key("ab", "c")?,
            parent.derive_subject_public_key("a", "bc")?
        );
        for (label, principal) in [("", "alice"), ("label", ""), ("la\0bel", "alice")] {
            assert_eq!(
                parent.derive_subject_public_key(label, principal),
                Err(SeedFileError::Malformed)
            );
        }
        Ok(())
    }

    #[test]
    fn only_a_subject_seed_derives() -> Result<(), SeedFileError> {
        let receipt = RoleSeed::parse(&RoleSeed::encode(
            SeedBinding::Role(AuthorityRole::Receipt),
            &[7; SEED_LEN],
        ))?;
        assert_eq!(
            receipt.derive_subject_public_key("label", "alice"),
            Err(SeedFileError::BindingMismatch {
                expected: SeedBinding::Role(AuthorityRole::Subject),
                found: SeedBinding::Role(AuthorityRole::Receipt),
            })
        );
        Ok(())
    }
}
