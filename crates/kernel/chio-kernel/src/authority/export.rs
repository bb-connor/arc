//! Capability-role exports: the decisions and money movers a trust service
//! signs under its enrolled Capability head.
//!
//! Issuance schemas (tokens, family roots, leases, authority lifecycle and
//! budget anchors) share the Capability role but are never exports. Only the
//! issuance methods of [`super::CapabilityAuthority`] sign them.
use chio_core::canonical::{CanonicalBytes, CanonicalJsonWitness};
use chio_core::crypto::{
    registered_wrapper_schema_role, sign_wrapped_bytes, AuthorityRole, RoleSigner, SigningOutcome,
};

use crate::KernelError;

/// Every schema a Capability head may sign as an export. Each id has the
/// Capability row in the schema-to-role table. A schema absent from this
/// list is refused even when its role is Capability.
pub const CAPABILITY_EXPORT_SCHEMAS: &[&str] = &[
    "chio.market.claim-payout-instruction.v1",
    "chio.market.claim-settlement-instruction.v1",
    "chio.credit.loss-lifecycle.v1",
    "chio.credit.capital-instruction.v1",
    "chio.credit.capital-allocation.v1",
    "chio.market.pricing-authority.v1",
    "chio.market.auto-bind.v1",
    "chio.market.claim-adjudication.v1",
    "chio.underwriting.decision.v1",
];

/// Refuse a schema that is not a registered Capability-role export.
///
/// # Errors
/// [`KernelError::CapabilityIssuanceDenied`] for a schema whose registered
/// role is not Capability, an any-role or unregistered id, and a
/// Capability-role issuance schema.
pub fn ensure_capability_export_schema(schema_id: &str) -> Result<(), KernelError> {
    if CAPABILITY_EXPORT_SCHEMAS.contains(&schema_id)
        && registered_wrapper_schema_role(schema_id) == Some(AuthorityRole::Capability)
    {
        Ok(())
    } else {
        Err(KernelError::CapabilityIssuanceDenied(format!(
            "schema {schema_id} is not a Capability-role export"
        )))
    }
}

/// Sign the wrapper over `canonical` under `schema_id` with an enrolled
/// Capability head. The schema check runs before the signer is used.
///
/// # Errors
/// Refuse a schema [`ensure_capability_export_schema`] refuses, and a
/// signer that refuses or returns a signature that does not verify.
pub fn sign_capability_export_with(
    signer: &RoleSigner,
    schema_id: &str,
    canonical: &CanonicalBytes<CanonicalJsonWitness>,
) -> Result<SigningOutcome, KernelError> {
    ensure_capability_export_schema(schema_id)?;
    sign_wrapped_bytes(signer, schema_id, canonical)
        .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
}

/// The one reputation credential schema. It is a Capability-role issuance
/// artifact, never an export, so it is signed only through
/// [`super::CapabilityAuthority::sign_reputation_credential`].
pub const REPUTATION_CREDENTIAL_SCHEMA: &str = "chio.reputation-credential.v1";

/// Sign `canonical` as a reputation credential body with an enrolled
/// Capability head. The schema is fixed; its role comes from the one
/// schema-to-role table and must be Capability, as must the signer's.
///
/// # Errors
/// Refuse when the table does not bind the schema to Capability, a signer of
/// another role, and a signer that refuses or does not produce a signature.
pub fn sign_reputation_credential_with(
    signer: &RoleSigner,
    canonical: &CanonicalBytes<CanonicalJsonWitness>,
) -> Result<SigningOutcome, KernelError> {
    if registered_wrapper_schema_role(REPUTATION_CREDENTIAL_SCHEMA)
        != Some(AuthorityRole::Capability)
        || signer.role() != AuthorityRole::Capability
    {
        return Err(KernelError::CapabilityIssuanceDenied(format!(
            "{REPUTATION_CREDENTIAL_SCHEMA} requires a Capability signer"
        )));
    }
    sign_wrapped_bytes(signer, REPUTATION_CREDENTIAL_SCHEMA, canonical)
        .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{CapabilityAuthority, GovernedCapabilityAuthority, SystemClock};
    use chio_core::capability::token::CHIO_CAPABILITY_SCHEMA;
    use chio_core::crypto::{verify_wrapped_bytes, Keypair};
    use std::sync::Arc;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn capability_signer() -> RoleSigner {
        RoleSigner::new(
            AuthorityRole::Capability,
            Arc::new(Keypair::from_seed(&[61; 32])),
        )
    }

    fn body() -> Result<CanonicalBytes<CanonicalJsonWitness>, Box<dyn std::error::Error>> {
        Ok(CanonicalBytes::from_serializable(&serde_json::json!({
            "decision": "approve"
        }))?)
    }

    #[test]
    fn every_listed_export_is_registered_under_capability() {
        for schema in CAPABILITY_EXPORT_SCHEMAS {
            assert_eq!(
                registered_wrapper_schema_role(schema),
                Some(AuthorityRole::Capability),
                "{schema}"
            );
        }
    }

    #[test]
    fn a_capability_export_verifies_under_the_signing_head() -> TestResult {
        let signer = capability_signer();
        let canonical = body()?;
        let schema = "chio.underwriting.decision.v1";
        let outcome = sign_capability_export_with(&signer, schema, &canonical)?;
        assert_eq!(
            outcome.public_key,
            Keypair::from_seed(&[61; 32]).public_key()
        );
        verify_wrapped_bytes(&outcome.public_key, schema, &canonical, &outcome.signature)?;
        Ok(())
    }

    #[test]
    fn non_export_schemas_are_refused_before_signing() -> TestResult {
        let signer = capability_signer();
        let canonical = body()?;
        for schema in [
            // Trust-service attestation facts.
            "chio.credit.facility.v1",
            "chio.credit.exposure-ledger.v1",
            // Capability-role issuance schemas.
            CHIO_CAPABILITY_SCHEMA,
            "chio.authority-lifecycle.v1",
            "chio.capability-lease.v1",
            // Unregistered.
            "chio.unregistered-export-fixture.v1",
        ] {
            assert!(
                matches!(
                    sign_capability_export_with(&signer, schema, &canonical),
                    Err(KernelError::CapabilityIssuanceDenied(_))
                ),
                "{schema}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_reputation_credential_verifies_only_under_its_own_schema() -> TestResult {
        let signer = capability_signer();
        let canonical = body()?;
        let outcome = sign_reputation_credential_with(&signer, &canonical)?;
        verify_wrapped_bytes(
            &outcome.public_key,
            REPUTATION_CREDENTIAL_SCHEMA,
            &canonical,
            &outcome.signature,
        )?;
        for other in [
            "chio.underwriting.decision.v1",
            CHIO_CAPABILITY_SCHEMA,
            "chio.authority-lifecycle.v1",
        ] {
            assert!(
                matches!(
                    verify_wrapped_bytes(
                        &outcome.public_key,
                        other,
                        &canonical,
                        &outcome.signature
                    ),
                    Err(chio_core::Error::SignatureRejected)
                ),
                "{other}"
            );
        }
        assert!(!CAPABILITY_EXPORT_SCHEMAS.contains(&REPUTATION_CREDENTIAL_SCHEMA));
        assert!(matches!(
            sign_capability_export_with(&signer, REPUTATION_CREDENTIAL_SCHEMA, &canonical),
            Err(KernelError::CapabilityIssuanceDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn a_reputation_credential_requires_a_capability_signer() -> TestResult {
        let receipt = RoleSigner::new(
            AuthorityRole::Receipt,
            Arc::new(Keypair::from_seed(&[61; 32])),
        );
        assert!(matches!(
            sign_reputation_credential_with(&receipt, &body()?),
            Err(KernelError::CapabilityIssuanceDenied(reason))
                if reason == "chio.reputation-credential.v1 requires a Capability signer"
        ));
        Ok(())
    }

    #[test]
    fn authorities_refuse_reputation_credentials_unless_they_opt_in() -> TestResult {
        let authority =
            GovernedCapabilityAuthority::new(capability_signer(), Arc::new(SystemClock));
        assert!(matches!(
            authority.sign_reputation_credential(&body()?),
            Err(KernelError::CapabilityIssuanceDenied(reason))
                if reason == "this authority does not sign reputation credentials"
        ));
        Ok(())
    }

    #[test]
    fn authorities_refuse_exports_unless_they_opt_in() -> TestResult {
        let authority =
            GovernedCapabilityAuthority::new(capability_signer(), Arc::new(SystemClock));
        let refused = authority.sign_capability_export("chio.underwriting.decision.v1", &body()?);
        assert!(matches!(
            refused,
            Err(KernelError::CapabilityIssuanceDenied(_))
        ));
        Ok(())
    }
}
