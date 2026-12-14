use super::typestate_handlers::{self, Origin, Profile};
use super::*;

/// The host's ExemptDsse signer and its independently trusted Receipt public key.
/// The receipt is verified with this pin before either kernel signs a statement.
#[derive(Clone, Copy, Debug)]
pub struct ToolHostSigningKeys<'a> {
    pub dsse: &'a RoleSigner,
    pub receipt: &'a PublicKey,
}

pub fn sign_dsse_envelope(
    receipt: &ChioReceipt,
    org_a_signer: &RoleSigner,
    host: ToolHostSigningKeys<'_>,
    org_a_kernel_id: &str,
    org_b_kernel_id: &str,
    tool_name: &str,
    timestamp_unix_ms: u64,
) -> Result<DsseEnvelope, BilateralCoSigningError> {
    sign_dsse_envelope_full(
        receipt,
        org_a_signer,
        host,
        org_a_kernel_id,
        org_b_kernel_id,
        tool_name,
        timestamp_unix_ms,
        BilateralPredicateExtensions::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_dsse_envelope_full(
    receipt: &ChioReceipt,
    org_a_signer: &RoleSigner,
    host: ToolHostSigningKeys<'_>,
    org_a_kernel_id: &str,
    org_b_kernel_id: &str,
    tool_name: &str,
    timestamp_unix_ms: u64,
    extensions: BilateralPredicateExtensions,
) -> Result<DsseEnvelope, BilateralCoSigningError> {
    produce(typestate_handlers::draft(
        Profile::Slice,
        receipt,
        Origin::Local(org_a_signer),
        host,
        org_a_kernel_id,
        org_b_kernel_id,
        tool_name,
        timestamp_unix_ms,
        extensions,
    )?)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_chio_bilateral_dsse_envelope(
    receipt: &ChioReceipt,
    org_a_signer: &RoleSigner,
    host: ToolHostSigningKeys<'_>,
    org_a_kernel_id: &str,
    org_b_kernel_id: &str,
    tool_name: &str,
    timestamp_unix_ms: u64,
    extensions: BilateralPredicateExtensions,
) -> Result<DsseEnvelope, BilateralCoSigningError> {
    produce(typestate_handlers::draft(
        Profile::Strict,
        receipt,
        Origin::Local(org_a_signer),
        host,
        org_a_kernel_id,
        org_b_kernel_id,
        tool_name,
        timestamp_unix_ms,
        extensions,
    )?)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_dsse_envelope_with_cosigner(
    receipt: &ChioReceipt,
    org_a_public_key: &PublicKey,
    host: ToolHostSigningKeys<'_>,
    org_a_kernel_id: &str,
    org_b_kernel_id: &str,
    tool_name: &str,
    timestamp_unix_ms: u64,
    extensions: BilateralPredicateExtensions,
    cosigner: &dyn BilateralCoSigningProtocol,
) -> Result<DsseEnvelope, BilateralCoSigningError> {
    crate::metrics::observe_federation_hop(|| {
        produce(typestate_handlers::draft(
            Profile::Slice,
            receipt,
            Origin::Remote {
                public_key: org_a_public_key,
                cosigner,
            },
            host,
            org_a_kernel_id,
            org_b_kernel_id,
            tool_name,
            timestamp_unix_ms,
            extensions,
        )?)
    })
}

#[allow(clippy::too_many_arguments)]
pub fn sign_chio_bilateral_dsse_envelope_with_cosigner(
    receipt: &ChioReceipt,
    org_a_public_key: &PublicKey,
    host: ToolHostSigningKeys<'_>,
    org_a_kernel_id: &str,
    org_b_kernel_id: &str,
    tool_name: &str,
    timestamp_unix_ms: u64,
    extensions: BilateralPredicateExtensions,
    cosigner: &dyn BilateralCoSigningProtocol,
) -> Result<DsseEnvelope, BilateralCoSigningError> {
    crate::metrics::observe_federation_hop(|| {
        produce(typestate_handlers::draft(
            Profile::Strict,
            receipt,
            Origin::Remote {
                public_key: org_a_public_key,
                cosigner,
            },
            host,
            org_a_kernel_id,
            org_b_kernel_id,
            tool_name,
            timestamp_unix_ms,
            extensions,
        )?)
    })
}

fn produce(
    drafted: typestate_handlers::DraftedData<'_>,
) -> Result<DsseEnvelope, BilateralCoSigningError> {
    #[cfg(feature = "typestate")]
    {
        Ok(super::typestate::Drafted::from_data(drafted)
            .sign_host()?
            .request_cosignature()?
            .verify_envelope()?
            .into_envelope())
    }

    #[cfg(not(feature = "typestate"))]
    {
        let host_signed = typestate_handlers::sign_host(drafted)?;
        let cosigned = typestate_handlers::request_cosignature(host_signed)?;
        typestate_handlers::verify_envelope(cosigned)
    }
}
