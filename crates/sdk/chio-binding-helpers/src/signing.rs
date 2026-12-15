use chio_core::{
    canonical::{CanonicalBytes, UntrustedJsonError, UntrustedJsonText},
    crypto::{
        self, AuthorityRole, KeyId, Keypair, PublicKey, RoleKeyResolver, RoleSigner, Signature,
        SigningWrapper, SIGNING_WRAPPER_LEN,
    },
    signed_artifact::{registered_wrapper_schema, registered_wrapper_schema_role},
    Error,
};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::{trust::resolve, Result};

/// Detached wrapper evidence. No assertion about the body's application semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WrappedJsonSignature {
    pub schema_id: String,
    pub canonical_json: String,
    pub key_id: String,
    pub signature: String,
}

#[must_use]
pub fn is_valid_public_key(value: &str) -> bool {
    PublicKey::from_text(value).is_ok()
}

#[must_use]
pub fn is_valid_signature(value: &str) -> bool {
    Signature::from_text(value).is_ok()
}

#[must_use]
pub fn is_valid_key_id(value: &str) -> bool {
    KeyId::from_hex(value).is_ok()
}

/// The length of an ML-DSA-87 seed (FIPS 204 `xi`).
pub const SEED_LEN: usize = 32;

/// A fresh seed from the operating system's random source. A failed draw
/// ends the process, as [`Keypair::generate`] does: no seed is ever derived
/// from a weaker source.
#[must_use]
pub fn generate_seed() -> Zeroizing<[u8; SEED_LEN]> {
    Zeroizing::new(Keypair::generate().seed_bytes())
}

#[must_use]
pub fn public_key_from_seed(seed: &[u8; SEED_LEN]) -> String {
    Keypair::from_seed(seed).public_key().to_text()
}

pub fn key_id(public_key: &str) -> Result<String> {
    Ok(PublicKey::from_text(public_key)?.id().to_hex())
}

fn body(schema_id: &str, json: &str) -> Result<CanonicalBytes> {
    // Any-role custody statements need a typed statement-key check.
    if !registered_wrapper_schema(schema_id) || registered_wrapper_schema_role(schema_id).is_none()
    {
        return Err(Error::UnregisteredSchemaId(schema_id.into()).into());
    }
    let value = UntrustedJsonText::from_wire(json.as_bytes(), crate::MAX_JSON_INPUT_BYTES)
        .and_then(|text| text.decode_external::<serde_json::Value>())
        .map_err(|error| {
            // Strict I-JSON validation is the input check here. Preserve its public refusal code.
            let failure = match error {
                UntrustedJsonError::Canonicalization(inner) => {
                    UntrustedJsonError::SignedInput(inner)
                }
                other => other,
            };
            Error::UntrustedInput(failure.into())
        })?;
    Ok(CanonicalBytes::from_value(&value)?)
}

/// Construct the registered single-role wrapper. This supplies no authority.
pub fn signing_input(schema_id: &str, json: &str) -> Result<[u8; SIGNING_WRAPPER_LEN]> {
    Ok(*SigningWrapper::new(schema_id, &body(schema_id, json)?)?.as_bytes())
}

fn evidence(
    schema_id: &str,
    canonical: CanonicalBytes,
    id: KeyId,
    signature: &Signature,
) -> Result<WrappedJsonSignature> {
    Ok(WrappedJsonSignature {
        schema_id: schema_id.into(),
        canonical_json: String::from_utf8(canonical.into_vec())
            .map_err(|error| Error::CanonicalJson(error.to_string()))?,
        key_id: id.to_hex(),
        signature: signature.to_text(),
    })
}

/// Sign under `role` with the key `seed` expands to. The role signer refuses
/// a schema whose registered role is not `role`, before any signing.
pub fn sign_json_with_seed(
    schema_id: &str,
    json: &str,
    role: AuthorityRole,
    seed: &[u8; SEED_LEN],
) -> Result<WrappedJsonSignature> {
    let signer = RoleSigner::new(role, std::sync::Arc::new(Keypair::from_seed(seed)));
    sign_json(schema_id, json, &signer)
}

pub fn sign_json(schema_id: &str, json: &str, signer: &RoleSigner) -> Result<WrappedJsonSignature> {
    let canonical = body(schema_id, json)?;
    crypto::ensure_schema_role(schema_id, signer.role())?;
    let outcome = crypto::sign_wrapped_bytes(signer, schema_id, &canonical)?;
    evidence(
        schema_id,
        canonical,
        outcome.public_key.id(),
        &outcome.signature,
    )
}

/// The operation supplies the expected role and signer independently of the JSON.
/// The signer id is the detached envelope identity. Typed consumers additionally
/// check body-specific signer fields, purpose, scope and policy.
pub fn attach_signature(
    schema_id: &str,
    json: &str,
    role: AuthorityRole,
    signer: &KeyId,
    resolver: &dyn RoleKeyResolver,
    signature: &str,
) -> Result<WrappedJsonSignature> {
    let (canonical, signature) = verified(schema_id, json, role, signer, resolver, signature)?;
    evidence(schema_id, canonical, *signer, &signature)
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static VERIFY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn verified(
    schema_id: &str,
    json: &str,
    role: AuthorityRole,
    signer: &KeyId,
    resolver: &dyn RoleKeyResolver,
    signature: &str,
) -> Result<(CanonicalBytes, Signature)> {
    let canonical = body(schema_id, json)?;
    let signature = Signature::from_text(signature)?;
    let key = resolve(schema_id, role, signer, resolver)?;
    #[cfg(test)]
    VERIFY_CALLS.with(|calls| calls.set(calls.get() + 1));
    crypto::verify_wrapped_bytes(&key, schema_id, &canonical, &signature)?;
    Ok((canonical, signature))
}

pub fn verify_json(
    schema_id: &str,
    json: &str,
    role: AuthorityRole,
    signer: &KeyId,
    resolver: &dyn RoleKeyResolver,
    signature: &str,
) -> Result<()> {
    verified(schema_id, json, role, signer, resolver, signature).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::crypto::{DisjointRoleKeys, Signer, SigningMessage, SigningOutcome};
    use sha2::{Digest, Sha512};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    const SCHEMA: &str = "chio.receipt.v1";
    const ROLE: AuthorityRole = AuthorityRole::Receipt;

    #[test]
    fn strict_text_roundtrip_and_malformed_refusals() -> Result<()> {
        let seed = Zeroizing::new([9; 32]);
        let text = public_key_from_seed(&seed);
        let id = key_id(&text)?;
        assert_eq!(text.len(), 3460);
        assert!(is_valid_public_key(&text));
        assert_eq!(PublicKey::from_text(&text)?.to_text(), text);
        assert!(is_valid_key_id(&id));
        assert_eq!(KeyId::from_hex(&id)?.to_hex(), id);
        assert!(!is_valid_key_id(&"A".repeat(64)));
        assert!(!is_valid_key_id(&format!("0x{id}")));
        assert!(!is_valid_public_key(&format!(" {text}")));
        let wrong_label = text.replacen("pk1.", "PK1.", 1);
        assert!(!is_valid_public_key(&wrong_label));
        assert!(matches!(
            key_id(&wrong_label),
            Err(crate::Error::Core(Error::InvalidPublicKey(reason)))
                if reason == "public key text must start with pk1."
        ));
        assert!(!is_valid_public_key(&format!("{}=", &text[..3459])));
        assert!(matches!(
            key_id("bad."),
            Err(crate::Error::Core(Error::InvalidPublicKey(reason)))
                if reason == "public key text has the wrong length"
        ));
        let signature = sign_json(SCHEMA, "{}", &crate::tests::signer(ROLE, 9))?.signature;
        assert_eq!(signature.len(), 6175);
        assert!(is_valid_signature(&signature));
        assert_eq!(Signature::from_text(&signature)?.to_text(), signature);
        assert!(!is_valid_signature(&signature.replace("sig1.", "sIg1.")));
        assert!(!is_valid_signature(&format!("{}B", &signature[..6174])));
        assert!(!is_valid_signature(&format!("{signature}=")));
        Ok(())
    }

    #[test]
    fn wrapper_matches_frozen_152_bytes() -> Result<()> {
        let actual = signing_input(SCHEMA, r#"{"z":1,"a":2}"#)?;
        let mut expected = b"chio.signing-wrapper.v2\0".to_vec();
        expected.extend_from_slice(&Sha512::digest(SCHEMA.as_bytes()));
        expected.extend_from_slice(&Sha512::digest(br#"{"a":2,"z":1}"#));
        assert_eq!(actual.len(), 152);
        assert_eq!(actual.as_slice(), expected);
        Ok(())
    }

    #[test]
    fn attachment_rejects_changed_body_schema_or_pin() -> Result<()> {
        let signer = RoleSigner::new(ROLE, Arc::new(Keypair::from_seed(&[9; 32])));
        let key = signer.public_key()?;
        let id = key.id();
        let pins = DisjointRoleKeys::from_pins([(ROLE, key)])?;
        for _ in 0..2 {
            let signed = sign_json(SCHEMA, "{ }", &signer)?;
            assert_eq!(signed.key_id, id.to_hex());
            assert_eq!(signed.canonical_json, "{}");
            verify_json(SCHEMA, "{}", ROLE, &id, &pins, &signed.signature)?;
            let attach = |schema, json, pin| {
                attach_signature(schema, json, ROLE, pin, &pins, &signed.signature)
            };
            assert_eq!(attach(SCHEMA, "{}", &id)?, signed);
            assert!(matches!(
                attach(SCHEMA, "[]", &id),
                Err(crate::Error::Core(Error::SignatureRejected))
            ));
            assert!(matches!(
                attach("chio.http-receipt.v1", "{}", &id),
                Err(crate::Error::Core(Error::SignatureRejected))
            ));
            assert!(matches!(
                attach("chio.capability.v1", "{}", &id),
                Err(crate::Error::Core(Error::RoleRefusedSchema { .. }))
            ));
            assert!(matches!(
                attach(SCHEMA, "{}", &KeyId::from_bytes([0; 32])),
                Err(crate::Error::Core(Error::UnresolvedSigner { .. }))
            ));
        }
        Ok(())
    }

    struct Counted {
        key: Keypair,
        pins: DisjointRoleKeys,
        signs: AtomicUsize,
        lookups: AtomicUsize,
    }

    impl Signer for Counted {
        fn public_key(&self) -> chio_core::error::Result<PublicKey> {
            Ok(self.key.public_key())
        }

        fn sign(&self, message: SigningMessage<'_>) -> chio_core::error::Result<SigningOutcome> {
            self.signs.fetch_add(1, Ordering::Relaxed);
            self.key.sign(message)
        }
    }

    impl RoleKeyResolver for Counted {
        fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
            self.lookups.fetch_add(1, Ordering::Relaxed);
            self.pins.resolve(role, id)
        }
    }

    #[test]
    fn generic_signing_refuses_custody_and_unsigned_ids() -> Result<()> {
        let key = Keypair::from_seed(&[9; 32]);
        let pin = key.public_key();
        let id = pin.id();
        let counted = Arc::new(Counted {
            key,
            pins: DisjointRoleKeys::from_pins([(ROLE, pin)])?,
            signs: AtomicUsize::new(0),
            lookups: AtomicUsize::new(0),
        });
        let signer = RoleSigner::new(ROLE, counted.clone());
        let resolver = counted.as_ref();
        VERIFY_CALLS.set(0);
        let signature = sign_json(SCHEMA, "{}", &signer)?.signature;
        verify_json(SCHEMA, "{}", ROLE, &id, resolver, &signature)?;
        assert_eq!(counted.signs.swap(0, Ordering::Relaxed), 1);
        assert_eq!(counted.lookups.swap(0, Ordering::Relaxed), 1);
        assert_eq!(VERIFY_CALLS.replace(0), 1);

        let attempts = |schema: &str, json: &str, signer: &RoleSigner| {
            let role = signer.role();
            [
                sign_json(schema, json, signer).map(drop),
                attach_signature(schema, json, role, &id, resolver, &signature).map(drop),
                verify_json(schema, json, role, &id, resolver, &signature),
            ]
        };
        for schema in chio_core::signed_artifact::any_role_schemas()
            .iter()
            .copied()
            .chain([
                "chio.federation.transport.peer-auth.v1",
                "chio.federation.transport.iroh.peer-directory-bundle.v1",
                "chio.agent-web.external-projection-manifest.v1",
                "chio.unregistered-fixture.v1",
                "chio.proof-room.bundle.v1",
                "JWS",
                "DSSE",
            ])
        {
            for result in std::iter::once(signing_input(schema, "{}").map(drop))
                .chain(attempts(schema, "{}", &signer))
            {
                assert!(matches!(
                    result,
                    Err(crate::Error::Core(Error::UnregisteredSchemaId(name))) if name == schema
                ));
            }
        }
        for (schema, role) in [
            ("chio.capability.v1", ROLE),
            (SCHEMA, AuthorityRole::Manifest),
            (SCHEMA, AuthorityRole::ExemptDsse),
            (SCHEMA, AuthorityRole::ExemptJws),
        ] {
            let wrong = RoleSigner::new(role, counted.clone());
            for result in attempts(schema, "{}", &wrong) {
                assert!(matches!(
                    result,
                    Err(crate::Error::Core(Error::RoleRefusedSchema { role: refused })) if refused == role
                ));
            }
        }
        for json in [
            r#"{"a":{"b":1,"b":2}}"#,
            "9007199254740992",
            "0.123456789012345678901",
        ] {
            for result in std::iter::once(signing_input(SCHEMA, json).map(drop))
                .chain(attempts(SCHEMA, json, &signer))
            {
                assert!(matches!(
                    result,
                    Err(crate::Error::Core(Error::UntrustedInput(_)))
                ));
            }
        }
        let wrong_label = signature.replacen("sig1.", "SIG1.", 1);
        for (text, message) in [
            ("bad.", "signature text has the wrong length"),
            (wrong_label.as_str(), "signature text must start with sig1."),
        ] {
            for result in [
                attach_signature(SCHEMA, "{}", ROLE, &id, resolver, text).map(drop),
                verify_json(SCHEMA, "{}", ROLE, &id, resolver, text),
            ] {
                assert!(matches!(
                    result,
                    Err(crate::Error::Core(Error::InvalidSignature(reason))) if reason == message
                ));
            }
        }
        assert_eq!(counted.signs.load(Ordering::Relaxed), 0);
        assert_eq!(counted.lookups.load(Ordering::Relaxed), 0);
        assert_eq!(VERIFY_CALLS.get(), 0);
        Ok(())
    }

    #[test]
    fn custody_guards_require_the_signing_keys_own_id() -> Result<()> {
        let signer = crate::tests::signer(ROLE, 9);
        let public = signer.public_key()?;
        let other = Keypair::from_seed(&[10; 32]).public_key().id();
        for schema in [
            "chio.key-log.key-authorization.v1",
            "chio.keyring.artifact-signature.v1",
        ] {
            assert!(registered_wrapper_schema(schema));
            assert_eq!(registered_wrapper_schema_role(schema), None);
            crypto::ensure_schema_role(schema, signer.role())?;
            crypto::ensure_own_custody_statement(schema, &public.id(), &public)?;
            assert!(matches!(
                crypto::ensure_own_custody_statement(schema, &other, &public),
                Err(Error::SignerKeyMismatch)
            ));
            assert!(matches!(
                crypto::ensure_schema_role(schema, AuthorityRole::ExemptDsse),
                Err(Error::RoleRefusedSchema {
                    role: AuthorityRole::ExemptDsse
                })
            ));
        }
        Ok(())
    }

    #[test]
    fn entropy_failure_returns_no_signature() {
        struct NoEntropy;
        impl Signer for NoEntropy {
            fn public_key(&self) -> chio_core::error::Result<PublicKey> {
                Ok(Keypair::from_seed(&[9; 32]).public_key())
            }
            fn sign(&self, _: SigningMessage<'_>) -> chio_core::error::Result<SigningOutcome> {
                Err(Error::EntropyUnavailable)
            }
        }
        let signer = RoleSigner::new(ROLE, Arc::new(NoEntropy));
        assert!(matches!(
            sign_json(SCHEMA, "{}", &signer),
            Err(crate::Error::Core(Error::EntropyUnavailable))
        ));
    }
}
