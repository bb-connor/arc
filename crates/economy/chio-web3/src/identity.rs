use serde::{Deserialize, Deserializer, Serialize};

use crate::canonical::JsonObject;
use crate::crypto::{
    ensure_schema_role, verify_wrapped, AuthorityRole, KeyId, RoleKeyResolver, Signature,
};
use crate::error::Web3ContractError;
use crate::validation::{ensure_non_empty, ensure_unique_copy_values, ensure_unique_strings};

pub const CHIO_KEY_BINDING_CERTIFICATE_SCHEMA: &str = "chio.key-binding-certificate.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Web3KeyBindingPurpose {
    Anchor,
    Settle,
}

#[derive(Debug, Clone, Serialize)]
pub struct Web3IdentityBindingCertificate {
    pub schema: String,
    pub chio_identity: String,
    pub chio_key: KeyId,
    pub chain_scope: Vec<String>,
    pub purpose: Vec<Web3KeyBindingPurpose>,
    pub settlement_address: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: String,
}

impl<'de> Deserialize<'de> for Web3IdentityBindingCertificate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            chio_identity: String,
            chio_key: KeyId,
            chain_scope: Vec<String>,
            purpose: Vec<Web3KeyBindingPurpose>,
            settlement_address: String,
            issued_at: u64,
            expires_at: u64,
            nonce: String,
        }

        let JsonObject(wire) = JsonObject::<Wire>::deserialize(deserializer)?;
        Ok(Self {
            schema: wire.schema,
            chio_identity: wire.chio_identity,
            chio_key: wire.chio_key,
            chain_scope: wire.chain_scope,
            purpose: wire.purpose,
            settlement_address: wire.settlement_address,
            issued_at: wire.issued_at,
            expires_at: wire.expires_at,
            nonce: wire.nonce,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SignedWeb3IdentityBinding {
    pub certificate: Web3IdentityBindingCertificate,
    pub signature: Signature,
}

impl<'de> Deserialize<'de> for SignedWeb3IdentityBinding {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            certificate: Web3IdentityBindingCertificate,
            signature: Signature,
        }

        let JsonObject(wire) = JsonObject::<Wire>::deserialize(deserializer)?;
        Ok(Self {
            certificate: wire.certificate,
            signature: wire.signature,
        })
    }
}

/// Validate the certificate fields without authenticating the signer.
pub fn validate_web3_identity_binding(
    binding: &SignedWeb3IdentityBinding,
) -> Result<(), Web3ContractError> {
    if binding.certificate.schema != CHIO_KEY_BINDING_CERTIFICATE_SCHEMA {
        return Err(Web3ContractError::UnsupportedSchema(
            binding.certificate.schema.clone(),
        ));
    }
    let certificate = &binding.certificate;
    ensure_non_empty(&certificate.chio_identity, "binding.chio_identity")?;
    if certificate.chio_identity != format!("did:chio:{}", certificate.chio_key) {
        return Err(Web3ContractError::InvalidBinding(
            "binding.chio_identity must be the canonical DID of binding.chio_key".to_string(),
        ));
    }
    ensure_non_empty(
        &certificate.settlement_address,
        "binding.settlement_address",
    )?;
    ensure_non_empty(&certificate.nonce, "binding.nonce")?;
    if certificate.chain_scope.is_empty() {
        return Err(Web3ContractError::MissingField("binding.chain_scope"));
    }
    if certificate.purpose.is_empty() {
        return Err(Web3ContractError::MissingField("binding.purpose"));
    }
    ensure_unique_strings(&certificate.chain_scope, "binding.chain_scope")?;
    ensure_unique_copy_values(&certificate.purpose, "binding.purpose")?;
    if certificate.issued_at >= certificate.expires_at {
        return Err(Web3ContractError::InvalidBinding(
            "identity binding issued_at must be earlier than expires_at".to_string(),
        ));
    }
    Ok(())
}

/// Verify the binding against the Subject selected by the caller's trusted policy.
pub fn verify_web3_identity_binding(
    binding: &SignedWeb3IdentityBinding,
    expected: &KeyId,
    keys: &dyn RoleKeyResolver,
) -> Result<(), Web3ContractError> {
    if binding.certificate.chio_key != *expected {
        return Err(Web3ContractError::SignerKeyMismatch);
    }
    validate_web3_identity_binding(binding)?;
    let role = AuthorityRole::Subject;
    ensure_schema_role(CHIO_KEY_BINDING_CERTIFICATE_SCHEMA, role)
        .map_err(|_| Web3ContractError::RoleRefused { role })?;
    let subject = crate::resolve_role_key(keys, role, expected)?;
    if verify_wrapped(
        &subject,
        CHIO_KEY_BINDING_CERTIFICATE_SCHEMA,
        &binding.certificate,
        &binding.signature,
    )
    .is_err()
    {
        return Err(Web3ContractError::BindingSignatureInvalid(
            "identity binding signature verification failed".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{fixture_keys, operator_pins, sample_anchor_inclusion_proof};
    use chio_test_support::duplicate_keys::assert_repeated_member_refused;
    use serde_json::json;

    #[test]
    fn signed_binding_requires_closed_objects() -> Result<(), Box<dyn std::error::Error>> {
        let binding = sample_anchor_inclusion_proof().key_binding_certificate;
        let wire = serde_json::to_string(&binding)?;
        let decoded: SignedWeb3IdentityBinding = serde_json::from_str(&wire)?;
        assert_eq!(serde_json::to_string(&decoded)?, wire);
        verify_web3_identity_binding(&decoded, &operator_pins().subject, &fixture_keys())?;

        let cert = &binding.certificate;
        assert_repeated_member_refused::<SignedWeb3IdentityBinding>(&wire, &wire);
        assert_repeated_member_refused::<SignedWeb3IdentityBinding>(
            &wire,
            &serde_json::to_string(cert)?,
        );
        let positional_binding = json!([cert, binding.signature]);
        assert!(serde_json::from_value::<SignedWeb3IdentityBinding>(positional_binding).is_err());
        let positional_certificate = json!([
            cert.schema,
            cert.chio_identity,
            cert.chio_key,
            cert.chain_scope,
            cert.purpose,
            cert.settlement_address,
            cert.issued_at,
            cert.expires_at,
            cert.nonce
        ]);
        let nested = json!({"certificate": positional_certificate, "signature": binding.signature});
        assert!(serde_json::from_value::<SignedWeb3IdentityBinding>(nested).is_err());
        let extra = json!({"certificate": cert, "signature": binding.signature, "extra": null});
        assert!(serde_json::from_value::<SignedWeb3IdentityBinding>(extra).is_err());
        let mut certificate = serde_json::to_value(cert)?;
        let Some(fields) = certificate.as_object_mut() else {
            return Err("certificate must serialize as an object".into());
        };
        fields.insert("extra".to_string(), serde_json::Value::Null);
        assert!(serde_json::from_value::<Web3IdentityBindingCertificate>(certificate).is_err());
        Ok(())
    }

    #[test]
    fn binding_requires_the_canonical_did_of_its_subject() {
        let mut binding = sample_anchor_inclusion_proof().key_binding_certificate;
        let pins = operator_pins();
        for other in [
            format!("did:chio:{}", pins.receipt),
            format!("did:chio:0x{}", pins.subject),
            format!("did:chio:{}#key-1", pins.subject),
        ] {
            binding.certificate.chio_identity = other;
            assert!(matches!(
                validate_web3_identity_binding(&binding),
                Err(Web3ContractError::InvalidBinding(_))
            ));
        }
    }
}
