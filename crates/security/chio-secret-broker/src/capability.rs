use chio_core_types::crypto::verify_wrapped;
use chio_core_types::{canonical_json_bytes, sign_wrapped_for_identity, Signer};
use sha2::{Digest, Sha256};

use crate::protocol::{BrokerCapabilityBody, SignedBrokerCapability, BROKER_CAPABILITY_SCHEMA};
use crate::{BrokerError, Result};

pub fn issue_capability(
    body: BrokerCapabilityBody,
    signer: &dyn Signer,
    production: bool,
) -> Result<SignedBrokerCapability> {
    body.validate(production)?;
    let (signed, _) =
        sign_wrapped_for_identity(signer, &body.issuer, BROKER_CAPABILITY_SCHEMA, &body).map_err(
            |error| BrokerError::Invariant(format!("capability signing failed: {error}")),
        )?;
    Ok(SignedBrokerCapability {
        body,
        signature: signed.signature,
    })
}

pub fn verify_capability(
    capability: &SignedBrokerCapability,
    trusted_issuer: &chio_core_types::PublicKey,
    audience: &str,
    now_unix_seconds: u64,
    production: bool,
) -> Result<()> {
    capability.body.validate(production)?;
    if &capability.body.issuer != trusted_issuer || capability.body.audience != audience {
        return Err(BrokerError::AuthorizationDenied(
            "broker capability issuer, algorithm, or audience is invalid".to_string(),
        ));
    }
    if now_unix_seconds < capability.body.not_before_unix_seconds
        || now_unix_seconds >= capability.body.expires_at_unix_seconds
    {
        return Err(BrokerError::AuthorizationDenied(
            "broker capability is outside its validity interval".to_string(),
        ));
    }
    match verify_wrapped(
        trusted_issuer,
        BROKER_CAPABILITY_SCHEMA,
        &capability.body,
        &capability.signature,
    ) {
        Ok(()) => {}
        Err(chio_core_types::Error::SignatureRejected) => {
            return Err(BrokerError::AuthorizationDenied(
                "broker capability signature is invalid".to_string(),
            ));
        }
        Err(error) => {
            return Err(BrokerError::AuthorizationDenied(format!(
                "capability verification failed: {error}"
            )));
        }
    }
    Ok(())
}

pub fn capability_digest(capability: &SignedBrokerCapability) -> Result<String> {
    let canonical = canonical_json_bytes(capability).map_err(|error| {
        BrokerError::Invariant(format!("capability canonicalization failed: {error}"))
    })?;
    Ok(hex::encode(Sha256::digest(canonical)))
}

#[cfg(test)]
mod tests {
    use chio_core_types::{Keypair, PublicKey, SigningMessage, SigningOutcome};
    use chio_test_support::prelude::*;

    use super::*;
    use crate::protocol::{
        AttemptConsumption, BrokerDestination, BrokerScheme, CredentialRef, ProofBinding,
        ProofMode, RedirectPolicy, RequestConstraints,
    };

    fn body(signer: &Keypair) -> BrokerCapabilityBody {
        BrokerCapabilityBody {
            schema: BROKER_CAPABILITY_SCHEMA.to_string(),
            issuer: signer.public_key(),
            capability_id: "broker-capability-1".to_string(),
            parent_capability_id: "parent-capability-1".to_string(),
            subject: Keypair::from_seed(&[2; 32]).public_key(),
            audience: "broker-service".to_string(),
            issued_at_unix_seconds: 10,
            not_before_unix_seconds: 10,
            expires_at_unix_seconds: 100,
            credential: CredentialRef {
                provider: "generic-https".to_string(),
                credential_id: "credential-a".to_string(),
                version: 1,
            },
            provider_adapter_id: "generic-bearer".to_string(),
            provider_adapter_version: 1,
            destination: BrokerDestination {
                scheme: BrokerScheme::Https,
                normalized_host: "example.com".to_string(),
                explicit_port: 443,
                exact_path_and_query: "/v1?x=1".to_string(),
                method: "POST".to_string(),
            },
            constraints: RequestConstraints {
                allowed_caller_headers: vec!["content-type".to_string()],
                provider_owned_headers: vec!["authorization".to_string()],
                maximum_body_bytes: 128,
                required_body_sha256: hex::encode(Sha256::digest(b"body")),
                required_preview_sha256: None,
                redirect_policy: RedirectPolicy::Disabled,
                maximum_response_bytes: 256,
                streaming_allowed: false,
                maximum_timeout_ms: 1_000,
            },
            broker_quota_key_id: "broker-quota-1".to_string(),
            maximum_executions: 2,
            consumption: AttemptConsumption::CaptureBeforeDispatch,
            revocation_id: "broker-revocation-1".to_string(),
            proof: ProofBinding {
                mode: ProofMode::PublicKey,
                caller_public_key: Keypair::from_seed(&[2; 32]).public_key(),
                nonce_ttl_seconds: 30,
            },
        }
    }

    #[test]
    fn broker_capability_rejects_weak_key_issuer_forgery() {
        let signer = Keypair::from_seed(&[1; 32]);
        let mut body = body(&signer);
        let mut identity = [0_u8; 32];
        identity[0] = 1;
        let weak = PublicKey::from_bytes(&identity).test_expect("identity point");
        body.issuer = weak.clone();
        let mut signature = [0_u8; 64];
        signature[0] = 1;
        let capability = SignedBrokerCapability {
            body,
            signature: Signature::from_bytes(&signature),
        };
        assert!(matches!(
            verify_capability(&capability, &weak, "broker-service", 20, true),
            Err(BrokerError::InvalidRequest(_))
        ));
    }

    #[test]
    fn broker_capability_refuses_weak_key_caller_at_issuance() {
        let signer = Keypair::from_seed(&[1; 32]);
        let mut body = body(&signer);
        let mut identity = [0_u8; 32];
        identity[0] = 1;
        let weak = PublicKey::from_bytes(&identity).test_expect("identity point");
        body.subject = weak.clone();
        body.proof.caller_public_key = weak;
        assert!(matches!(
            issue_capability(body, &signer, true),
            Err(BrokerError::InvalidRequest(_))
        ));
    }

    #[test]
    fn every_body_byte_is_covered_by_canonical_signature() {
        let signer = Keypair::from_seed(&[1; 32]);
        let backend = signer.clone();
        let capability = issue_capability(body(&signer), &backend, true).test_expect("issue");
        verify_capability(
            &capability,
            &signer.public_key(),
            "broker-service",
            20,
            true,
        )
        .test_expect("verify");
        let mut changed = capability.clone();
        changed.body.destination.exact_path_and_query = "/other".to_string();
        assert!(
            verify_capability(&changed, &signer.public_key(), "broker-service", 20, true).is_err()
        );
    }

    struct SelectorCutoverBackend {
        selected_before_sign: Keypair,
        selected_during_sign: Keypair,
    }

    impl Signer for SelectorCutoverBackend {
        fn public_key(&self) -> chio_core_types::Result<PublicKey> {
            Ok(self.selected_before_sign.public_key())
        }

        fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
            Signer::sign(&self.selected_during_sign, message)
        }
    }

    #[test]
    fn capability_issuance_fails_closed_across_selector_cutover() {
        let selected_before_sign = Keypair::from_seed(&[4; 32]);
        let backend = SelectorCutoverBackend {
            selected_before_sign: selected_before_sign.clone(),
            selected_during_sign: Keypair::from_seed(&[5; 32]),
        };

        assert!(issue_capability(body(&selected_before_sign), &backend, true).is_err());
    }
}
