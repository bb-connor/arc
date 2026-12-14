//! A feed binds one independently pinned Revocation key to its epoch roots.
use std::sync::Arc;

use chio_core_types::crypto::{
    ensure_schema_role, sign_wrapped_for_identity, verify_wrapped_bytes, AuthorityRole, KeyId,
    Keypair, PublicKey, RoleKeyResolver, RoleSigner, Signer,
};
use chio_core_types::CanonicalBytes;
use sha2::{Digest, Sha256};

use crate::{EpochRoot, Result, RevocationOracleError as Error, RootSignature, SignedEpochRoot};

pub const PASSPORT_REVOCATION_ROOT_SCHEMA: &str = "chio.trust.passport-revocation-root.v1";
const ROOT_BODY_REF_DOMAIN: &[u8] = b"chio.trust.passport-revocation-root.body-digest.v1\0";
const ROLE: AuthorityRole = AuthorityRole::Revocation;

pub struct EpochRootAuthority {
    signer: RoleSigner,
    key: PublicKey,
}

impl EpochRootAuthority {
    pub fn new(signer: RoleSigner) -> Result<Self> {
        if signer.role() != ROLE {
            return Err(Error::RoleMismatch);
        }
        ensure_schema_role(PASSPORT_REVOCATION_ROOT_SCHEMA, ROLE)
            .map_err(|_| Error::RoleMismatch)?;
        let key = signer.public_key().map_err(|_| Error::SignerRejected)?;
        Ok(Self { signer, key })
    }

    pub fn from_seed_text(text: &str) -> Result<Self> {
        if text.len() != 64 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Error::InvalidSeed);
        }
        let pair = Keypair::from_seed_hex(text).map_err(|_| Error::InvalidSeed)?;
        Self::new(RoleSigner::new(ROLE, Arc::new(pair)))
    }

    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.key.id()
    }

    pub fn sign(&self, root: &EpochRoot) -> Result<SignedEpochRoot> {
        let (outcome, _) = sign_wrapped_for_identity(
            &self.signer,
            &self.key,
            PASSPORT_REVOCATION_ROOT_SCHEMA,
            root,
        )
        .map_err(|_| Error::SignerRejected)?;
        Ok(SignedEpochRoot {
            root: root.clone(),
            signature: RootSignature {
                signer: self.key_id(),
                signature: outcome.signature,
            },
        })
    }
}

pub struct RevocationFeedPin(PublicKey);

impl RevocationFeedPin {
    #[must_use]
    pub fn new(key: PublicKey) -> Self {
        Self(key)
    }
}

impl RoleKeyResolver for RevocationFeedPin {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        (role == ROLE && self.0.id() == *id).then(|| self.0.clone())
    }
}

/// Only signature verification can construct this value.
/// ```compile_fail
/// use chio_revocation_oracle::{SignedEpochRoot, VerifiedEpochRoot};
/// fn forge(signed: SignedEpochRoot) -> VerifiedEpochRoot {
///     VerifiedEpochRoot { signed, body_ref: [0; 32] }
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedEpochRoot {
    signed: SignedEpochRoot,
    body_ref: [u8; 32],
}

impl VerifiedEpochRoot {
    #[must_use]
    pub fn root(&self) -> &EpochRoot {
        &self.signed.root
    }
    #[must_use]
    pub fn signer(&self) -> KeyId {
        self.signed.signature.signer
    }
    #[must_use]
    pub fn signed(&self) -> &SignedEpochRoot {
        &self.signed
    }
    #[must_use]
    pub fn body_ref(&self) -> [u8; 32] {
        self.body_ref
    }
}

/// Identity of an epoch body, independent of how often it was signed.
/// Comparing this digest checks stored consistency. Trust still requires
/// [`verify_epoch_root`] with an independently enrolled key.
pub(crate) fn root_body_ref(body: &CanonicalBytes) -> [u8; 32] {
    Sha256::new()
        .chain_update(ROOT_BODY_REF_DOMAIN)
        .chain_update(body.as_bytes())
        .finalize()
        .into()
}

pub fn verify_epoch_root(
    signed: &SignedEpochRoot,
    keys: &dyn RoleKeyResolver,
) -> Result<VerifiedEpochRoot> {
    ensure_schema_role(PASSPORT_REVOCATION_ROOT_SCHEMA, ROLE).map_err(|_| Error::RoleMismatch)?;
    let id = signed.signature.signer;
    let key = keys
        .resolve(ROLE, &id)
        .filter(|key| key.id() == id)
        .ok_or(Error::UnknownSigner)?;
    let body = CanonicalBytes::from_serializable(&signed.root)
        .map_err(|e| Error::Serialization(e.to_string()))?;
    verify_wrapped_bytes(
        &key,
        PASSPORT_REVOCATION_ROOT_SCHEMA,
        &body,
        &signed.signature.signature,
    )
    .map_err(|_| Error::SignatureVerificationFailed)?;
    let body_ref = root_body_ref(&body);
    Ok(VerifiedEpochRoot {
        signed: signed.clone(),
        body_ref,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_test_support::prelude::*;

    // A second matching impl makes type inference ambiguous if the bound holds.
    macro_rules! assert_not_impl_any {
        ($ty:ty: $($bound:path),+) => {$(
            const _: fn() = || {
                trait Probe<A> { fn check() {} }
                impl<T> Probe<()> for T {}
                impl<T: $bound> Probe<u8> for T {}
                let _ = <$ty as Probe<_>>::check;
            };
        )+};
    }
    assert_not_impl_any!(RootSignature: core::hash::Hash, Ord, PartialOrd);
    assert_not_impl_any!(SignedEpochRoot: core::hash::Hash, Ord, PartialOrd);

    fn root() -> EpochRoot {
        EpochRoot {
            epoch: 1,
            leaf_count: 1,
            root_hash: [42; 32],
            issued_at_unix_ms: 100,
        }
    }

    fn feed(seed: u8) -> (EpochRootAuthority, RevocationFeedPin) {
        let pair = Keypair::from_seed(&[seed; 32]);
        let pin = RevocationFeedPin::new(pair.public_key());
        (
            EpochRootAuthority::new(RoleSigner::new(ROLE, Arc::new(pair))).test_unwrap(),
            pin,
        )
    }

    #[test]
    fn capability_key_cannot_sign_the_passport_revocation_root() {
        struct Inaccessible;
        impl Signer for Inaccessible {
            fn public_key(&self) -> chio_core_types::Result<PublicKey> {
                panic!("a wrong role must be refused before key access")
            }

            fn sign(
                &self,
                _: chio_core_types::crypto::SigningMessage<'_>,
            ) -> chio_core_types::Result<chio_core_types::crypto::SigningOutcome> {
                panic!("the wrong role must never reach the signer")
            }
        }
        let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(Inaccessible));
        assert!(chio_core_types::crypto::sign_wrapped(
            &signer,
            PASSPORT_REVOCATION_ROOT_SCHEMA,
            &root()
        )
        .is_err());
        assert!(matches!(
            EpochRootAuthority::new(signer),
            Err(Error::RoleMismatch)
        ));
    }

    #[test]
    fn generate_keyword_is_refused() {
        for seed in [
            concat!("gen", "erate").to_owned(),
            "AB".repeat(32),
            "ff".repeat(31),
            "0x".to_owned() + &"ff".repeat(32),
        ] {
            assert!(EpochRootAuthority::from_seed_text(&seed)
                .err()
                .test_unwrap()
                .to_string()
                .contains("chio key generate"));
        }
    }

    #[test]
    fn two_signings_of_one_root_both_verify() {
        let (authority, pin) = feed(1);
        for _ in 0..2 {
            let signed = authority.sign(&root()).test_unwrap();
            assert_eq!(
                verify_epoch_root(&signed, &pin).test_unwrap().root(),
                &root()
            );
        }
    }

    #[test]
    fn root_signed_by_an_unpinned_key_is_refused() {
        let (authority, _) = feed(1);
        assert_eq!(
            verify_epoch_root(&authority.sign(&root()).test_unwrap(), &feed(2).1),
            Err(Error::UnknownSigner)
        );
    }

    #[test]
    fn root_naming_the_pinned_key_id_but_signed_by_another_key_is_refused() {
        let (authority, pin) = feed(1);
        let mut signed = feed(2).0.sign(&root()).test_unwrap();
        signed.signature.signer = authority.key_id();
        assert_eq!(
            verify_epoch_root(&signed, &pin),
            Err(Error::SignatureVerificationFailed)
        );
    }

    #[test]
    fn root_key_resolvable_only_under_another_role_is_refused() {
        struct CapabilityOnly(PublicKey);
        impl RoleKeyResolver for CapabilityOnly {
            fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
                (role == AuthorityRole::Capability && self.0.id() == *id).then(|| self.0.clone())
            }
        }
        let (authority, pin) = feed(1);
        assert_eq!(
            verify_epoch_root(
                &authority.sign(&root()).test_unwrap(),
                &CapabilityOnly(pin.0)
            ),
            Err(Error::UnknownSigner)
        );
    }

    #[test]
    fn root_signature_under_another_schema_id_is_refused() {
        let (authority, pin) = feed(1);
        let mut signed = authority.sign(&root()).test_unwrap();
        signed.signature.signature = Keypair::from_seed(&[1; 32])
            .sign_wrapped(
                "chio.trust.revocation-snapshot.v1",
                &CanonicalBytes::from_serializable(&root()).test_unwrap(),
            )
            .test_unwrap();
        assert_eq!(
            verify_epoch_root(&signed, &pin),
            Err(Error::SignatureVerificationFailed)
        );
    }

    #[test]
    fn each_root_field_change_is_refused() {
        let (authority, pin) = feed(1);
        let mut signed = authority.sign(&root()).test_unwrap();
        for changed in [
            EpochRoot { epoch: 2, ..root() },
            EpochRoot {
                leaf_count: 2,
                ..root()
            },
            EpochRoot {
                root_hash: [1; 32],
                ..root()
            },
            EpochRoot {
                issued_at_unix_ms: 101,
                ..root()
            },
        ] {
            signed.root = changed;
            assert_eq!(
                verify_epoch_root(&signed, &pin),
                Err(Error::SignatureVerificationFailed)
            );
        }
    }

    #[test]
    fn wrong_length_sig1_text_is_refused() {
        let mut wire = serde_json::to_value(feed(1).0.sign(&root()).test_unwrap()).test_unwrap();
        for len in [86, 6169, 6171] {
            wire["signature"]["signature"] = format!("sig1.{}", "A".repeat(len)).into();
            assert!(serde_json::from_value::<SignedEpochRoot>(wire.clone()).is_err());
        }
    }
}
