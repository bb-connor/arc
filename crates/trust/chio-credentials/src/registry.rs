/// Sign a verifier policy under the `Subject` role. The body names the
/// signer by key id only.
pub fn create_signed_passport_verifier_policy(
    signer: &RoleSigner,
    policy_id: impl Into<String>,
    verifier: impl Into<String>,
    created_at: u64,
    expires_at: u64,
    policy: PassportVerifierPolicy,
) -> Result<SignedPassportVerifierPolicy, CredentialError> {
    let body = SignedPassportVerifierPolicyBody {
        schema: PASSPORT_VERIFIER_POLICY_SCHEMA.to_string(),
        policy_id: policy_id.into(),
        verifier: verifier.into(),
        signer: signer.public_key()?.id(),
        created_at,
        expires_at,
        policy,
    };
    verify_signed_passport_verifier_policy_body(&body)?;
    let (outcome, _) =
        chio_core::crypto::sign_wrapped(signer, PASSPORT_VERIFIER_POLICY_SCHEMA, &body)?;
    if outcome.public_key.id() != body.signer {
        return Err(chio_core::Error::SignerKeyMismatch.into());
    }
    Ok(SignedPassportVerifierPolicy {
        body,
        signature: outcome.signature,
    })
}

/// Verify a signed verifier policy under the key `keys` enrolls for the
/// `Subject` role with the body's `signer` id. An unresolved signer is
/// refused before any signature check.
pub fn verify_signed_passport_verifier_policy(
    document: &SignedPassportVerifierPolicy,
    keys: &dyn RoleKeyResolver,
) -> Result<(), CredentialError> {
    verify_signed_passport_verifier_policy_body(&document.body)?;
    verify_for_role(
        keys,
        AuthorityRole::Subject,
        PASSPORT_VERIFIER_POLICY_SCHEMA,
        &document.body.signer,
        &document.body,
        &document.signature,
    )
    .map_err(|error| signature_error(error, CredentialError::InvalidSignedVerifierPolicySignature))
}

pub fn ensure_signed_passport_verifier_policy_active(
    document: &SignedPassportVerifierPolicy,
    now: u64,
) -> Result<(), CredentialError> {
    if now < document.body.created_at {
        return Err(CredentialError::SignedVerifierPolicyNotYetValid);
    }
    if now > document.body.expires_at {
        return Err(CredentialError::SignedVerifierPolicyExpired);
    }
    Ok(())
}
