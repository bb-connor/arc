//! Signed recovery authority: grants, coverage attestations and provider finality.
use alloc::{collections::BTreeSet, vec::Vec};
use chio_security_types::recovery::{
    AuthorityCoverageAttestationV1, CoverageDigest, RecoveryGrantBindingV1, SafeInteger, VersionV1,
    MAX_RECOVERY_APPROVAL_ATTESTATIONS,
};
use chio_security_types::DeclassificationGrantBody;
use serde::{Deserialize, Serialize};

use super::RecoveryDigestDomain;
use crate::{
    AuthorityRole, CanonicalBytes, Error, KeyId, PublicKey, Result, RoleKeyResolver, Signature,
};

/// Signing-wrapper schema id of a recovery grant.
pub const CHIO_RECOVERY_GRANT_SCHEMA: &str = "chio.recovery.grant.v1";
/// Signing-wrapper schema id of an authority coverage attestation.
pub const CHIO_RECOVERY_AUTHORITY_COVERAGE_SCHEMA: &str =
    "chio.recovery.signed-authority-coverage.v1";
/// Signing-wrapper schema id of a recovery provider finality statement.
pub const CHIO_RECOVERY_PROVIDER_FINALITY_SCHEMA: &str =
    "chio.recovery.signed-provider-finality.v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RecoveryGrantSchema {
    #[serde(rename = "chio.recovery.grant.v1")]
    V1,
}

/// Declassification claims bound to one exact recovery action. The claims keep
/// their declassification field meanings and are signed only inside this body.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryGrantBody {
    pub schema: RecoveryGrantSchema,
    pub version: VersionV1,
    pub claims: DeclassificationGrantBody,
    pub recovery: RecoveryGrantBindingV1,
}
impl RecoveryGrantBody {
    pub fn validate(&self) -> Result<()> {
        self.claims.validate().map_err(|_| invalid())?;
        let issued = self.claims.issued_at_unix_seconds();
        let expires = self.claims.expires_at_unix_seconds();
        if expires > SafeInteger::MAX / 1000
            || expires.saturating_sub(issued) > 60
            || self.recovery.isolation_epoch.get() == 0
        {
            return Err(invalid());
        }
        Ok(())
    }
}
pub(super) fn invalid() -> Error {
    Error::InvalidSignature("invalid recovery authority".into())
}

macro_rules! signed_authority {
    ($name:ident, $body:ty, $schema:ident, $validate:expr) => {
        #[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            body: $body,
            authority_key: PublicKey,
            signature: Signature,
        }
        impl $name {
            pub fn sign(body: $body, signer: &dyn $crate::crypto::Signer) -> Result<Self> {
                ($validate)(&body)?;
                let signed = $crate::crypto::sign_wrapped_bytes(
                    signer,
                    $schema,
                    &$crate::CanonicalBytes::from_serializable(&body)?,
                )?;
                Ok(Self {
                    body,
                    authority_key: signed.public_key,
                    signature: signed.signature,
                })
            }
            /// Verify the signature under `pinned`, a key the caller trusts. A carried
            /// signer key that differs from `pinned` is refused before the signature check.
            pub fn verify_signature(&self, pinned: &$crate::crypto::PublicKey) -> Result<bool> {
                $crate::crypto::ensure_pinned_signer(&self.authority_key, pinned)?;
                ($validate)(&self.body)?;
                $crate::crypto::wrapped_verdict($crate::crypto::verify_wrapped(
                    pinned,
                    $schema,
                    &self.body,
                    &self.signature,
                ))
            }

            /// Verifies integrity under the embedded key; the caller must bind that key
            /// to a trusted source before acting on the result.
            pub fn verify_integrity_embedded_key(&self) -> Result<bool> {
                self.verify_signature(&self.authority_key)
            }
            pub const fn body(&self) -> &$body {
                &self.body
            }
            pub const fn authority_key(&self) -> &PublicKey {
                &self.authority_key
            }
            pub const fn signature(&self) -> &Signature {
                &self.signature
            }
        }
        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "([redacted])"))
            }
        }
    };
}
pub(super) use signed_authority;
signed_authority!(
    SignedRecoveryGrant,
    RecoveryGrantBody,
    CHIO_RECOVERY_GRANT_SCHEMA,
    RecoveryGrantBody::validate
);
signed_authority!(
    SignedAuthorityCoverageAttestationV1,
    AuthorityCoverageAttestationV1,
    CHIO_RECOVERY_AUTHORITY_COVERAGE_SCHEMA,
    |body: &AuthorityCoverageAttestationV1| {
        if body.issued_at_unix_ms >= body.expires_at_unix_ms
            || body.expires_at_unix_ms.get() - body.issued_at_unix_ms.get() > 900_000
        {
            return Err(invalid());
        }
        Ok(())
    }
);
impl core::fmt::Debug for RecoveryGrantBody {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryGrantBody([redacted])")
    }
}

signed_authority!(
    SignedRecoveryProviderFinalityV1,
    chio_security_types::recovery::RecoveryProviderFinalityV1,
    CHIO_RECOVERY_PROVIDER_FINALITY_SCHEMA,
    |body: &chio_security_types::recovery::RecoveryProviderFinalityV1| {
        if body.observed_at_unix_ms >= body.expires_at_unix_ms
            || body.expires_at_unix_ms.get() - body.observed_at_unix_ms.get() > 60_000
            || body.applied_effects.get() != 1
        {
            return Err(invalid());
        }
        Ok(())
    }
);

/// A proof checked against a configured FlowRecovery pin. This establishes
/// signature validity only. Assignment, context, time and obligation checks
/// remain the responsibility of the authority verifier.
pub struct CoverageBodyRef<'a> {
    proof: &'a SignedAuthorityCoverageAttestationV1,
    signer_id: KeyId,
}

impl<'a> CoverageBodyRef<'a> {
    pub fn verify(
        proof: &'a SignedAuthorityCoverageAttestationV1,
        assigned: KeyId,
        keys: &dyn RoleKeyResolver,
    ) -> Result<Self> {
        let role = AuthorityRole::FlowRecovery;
        crate::crypto::ensure_schema_role(CHIO_RECOVERY_AUTHORITY_COVERAGE_SCHEMA, role)?;
        let pinned = keys
            .resolve(role, &assigned)
            .ok_or(Error::UnresolvedSigner { role })?;
        let carried = proof.authority_key();
        if pinned.id() != assigned
            || carried.id() != assigned
            || carried.as_bytes() != pinned.as_bytes()
        {
            return Err(Error::SignerKeyMismatch);
        }
        if !proof.verify_signature(&pinned)? {
            return Err(invalid());
        }
        Ok(Self {
            proof,
            signer_id: assigned,
        })
    }
}

/// Hash exactly one checked reference per presented proof. No caller-selected
/// domain, carried public key or signature enters the canonical array.
pub fn authority_coverage_digest(
    proofs: &[SignedAuthorityCoverageAttestationV1],
    checked: &[CoverageBodyRef<'_>],
) -> Result<CoverageDigest> {
    #[derive(Serialize)]
    struct BodyRef<'a> {
        body: &'a AuthorityCoverageAttestationV1,
        signer_id: KeyId,
    }
    if proofs.is_empty()
        || proofs.len() > MAX_RECOVERY_APPROVAL_ATTESTATIONS
        || proofs.len() != checked.len()
    {
        return Err(invalid());
    }
    let mut principals = BTreeSet::new();
    let mut issuers = BTreeSet::new();
    let mut refs = Vec::with_capacity(checked.len());
    for reference in checked {
        let body = reference.proof.body();
        // Unique issuers and equal cardinality make membership a bijection.
        // PublicKey equality compares IDs, so also match the encoded key.
        if !principals.insert(&body.principal)
            || !issuers.insert(&body.issuer_id)
            || !proofs.iter().any(|proof| {
                proof == reference.proof
                    && proof.authority_key().as_bytes()
                        == reference.proof.authority_key().as_bytes()
            })
        {
            return Err(invalid());
        }
        refs.push(BodyRef {
            body,
            signer_id: reference.signer_id,
        });
    }
    refs.sort_unstable_by(|a, b| {
        a.body
            .principal
            .cmp(&b.body.principal)
            .then(a.body.issuer_id.cmp(&b.body.issuer_id))
    });
    let canonical = CanonicalBytes::new(&refs)?;
    Ok(CoverageDigest::from_bytes(
        *RecoveryDigestDomain::AuthorityCoverage
            .digest(&canonical)
            .as_bytes(),
    ))
}
