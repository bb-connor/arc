use super::*;

pub(super) enum Profile {
    Slice,
    Strict,
}

pub(super) enum Origin<'a> {
    Local(&'a RoleSigner),
    Remote {
        public_key: &'a PublicKey,
        cosigner: &'a dyn BilateralCoSigningProtocol,
    },
}

// Carry the same three identities through every state transition.
struct StatementData<'a> {
    profile: Profile,
    origin: PublicKey,
    host: PublicKey,
    receipt: &'a PublicKey,
    statement_bytes: Vec<u8>,
}

pub(crate) struct DraftedData<'a> {
    statement: StatementData<'a>,
    origin: Origin<'a>,
    host_signer: &'a RoleSigner,
    org_a_kernel_id: &'a str,
    org_b_kernel_id: &'a str,
}

pub(crate) struct HostSignedData<'a> {
    statement: StatementData<'a>,
    origin: Origin<'a>,
    request: DsseCoSigningRequest,
}

pub(crate) struct CosignedData<'a> {
    statement: StatementData<'a>,
    org_a_signature: Signature,
    org_b_signature: Signature,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draft<'a>(
    profile: Profile,
    receipt: &ChioReceipt,
    origin: Origin<'a>,
    host: ToolHostSigningKeys<'a>,
    org_a_kernel_id: &'a str,
    org_b_kernel_id: &'a str,
    tool_name: &str,
    timestamp_unix_ms: u64,
    extensions: BilateralPredicateExtensions,
) -> Result<DraftedData<'a>, BilateralCoSigningError> {
    let org_a_public_key = match &origin {
        Origin::Local(signer) => select_dsse_key(signer)?,
        Origin::Remote { public_key, .. } => (*public_key).clone(),
    };
    let org_b_public_key = select_dsse_key(host.dsse)?;
    verify::require_independent_keys(&org_a_public_key, &org_b_public_key, host.receipt)?;
    let org_a = KernelIdentity {
        kernel_id: org_a_kernel_id.to_string(),
        passport_key_fingerprint: org_a_public_key.id(),
    };
    let org_b = KernelIdentity {
        kernel_id: org_b_kernel_id.to_string(),
        passport_key_fingerprint: org_b_public_key.id(),
    };
    let statement = match profile {
        Profile::Slice => {
            let predicate = build_predicate_full(
                receipt,
                org_a,
                org_b,
                tool_name,
                timestamp_unix_ms,
                extensions,
            )?;
            verify::validate_signature_slice_predicate(&predicate)?;
            build_statement(receipt, predicate)?
        }
        Profile::Strict => {
            let predicate = build_chio_bilateral_invocation_predicate(
                receipt,
                org_a,
                org_b,
                tool_name,
                timestamp_unix_ms,
                extensions,
            )?;
            verify::validate_chio_predicate(&predicate, false)?;
            build_chio_bilateral_invocation_statement(receipt, predicate)?
        }
    };
    verify::verify_host_receipt(receipt, host.receipt)?;
    Ok(DraftedData {
        statement: StatementData {
            profile,
            origin: org_a_public_key,
            host: org_b_public_key,
            receipt: host.receipt,
            statement_bytes: statement.canonical_bytes()?,
        },
        origin,
        host_signer: host.dsse,
        org_a_kernel_id,
        org_b_kernel_id,
    })
}

pub(crate) fn sign_host(
    drafted: DraftedData<'_>,
) -> Result<HostSignedData<'_>, BilateralCoSigningError> {
    let bytes = pae(PAYLOAD_TYPE_IN_TOTO, &drafted.statement.statement_bytes);
    let signature = sign_pae(drafted.host_signer, &drafted.statement.host, &bytes)?;
    let request = DsseCoSigningRequest::new(
        drafted.org_a_kernel_id.to_string(),
        drafted.org_b_kernel_id.to_string(),
        bytes,
        signature,
    );
    Ok(HostSignedData {
        statement: drafted.statement,
        origin: drafted.origin,
        request,
    })
}

pub(crate) fn request_cosignature(
    host_signed: HostSignedData<'_>,
) -> Result<CosignedData<'_>, BilateralCoSigningError> {
    let HostSignedData {
        statement,
        origin,
        request,
    } = host_signed;
    let org_a_signature = match origin {
        Origin::Local(signer) => sign_pae(signer, &statement.origin, &request.pae_bytes)?,
        Origin::Remote { cosigner, .. } => {
            let response = cosigner.request_dsse_cosignature(&request)?;
            if response.schema != crate::bilateral::BILATERAL_DSSE_COSIGNING_SCHEMA {
                return Err(BilateralCoSigningError::UnsupportedSchema(response.schema));
            }
            verify_exempt(
                &statement.origin,
                ExemptFormat::DssePae,
                &request.pae_bytes,
                &response.org_a_signature,
            )
            .map_err(|_| BilateralCoSigningError::OrgASignatureInvalid)?;
            response.org_a_signature
        }
    };
    Ok(CosignedData {
        statement,
        org_a_signature,
        org_b_signature: request.org_b_signature,
    })
}

pub(crate) fn verify_envelope(
    cosigned: CosignedData<'_>,
) -> Result<DsseEnvelope, BilateralCoSigningError> {
    let statement = cosigned.statement;
    let envelope = DsseEnvelope {
        payload_type: PAYLOAD_TYPE_IN_TOTO.to_string(),
        payload: BASE64_STANDARD.encode(&statement.statement_bytes),
        signatures: vec![
            DsseSignature {
                keyid: statement.origin.id(),
                sig: BASE64_STANDARD.encode(cosigned.org_a_signature.as_bytes()),
            },
            DsseSignature {
                keyid: statement.host.id(),
                sig: BASE64_STANDARD.encode(cosigned.org_b_signature.as_bytes()),
            },
        ],
    };
    match statement.profile {
        Profile::Slice => verify_dsse_envelope(
            &envelope,
            &statement.origin,
            &statement.host,
            statement.receipt,
        )?,
        Profile::Strict => {
            verify_chio_bilateral_dsse_envelope(&envelope, &statement.origin, &statement.host)?
        }
    };
    Ok(envelope)
}
