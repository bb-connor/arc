/// Answer a challenge as the passport subject. `holder` signs under the
/// `Subject` role; the response carries the holder key in its unsigned `keys`
/// side table. `keys` resolves the credential issuers of `passport`.
pub fn respond_to_passport_presentation_challenge(
    holder: &RoleSigner,
    passport: &AgentPassport,
    challenge: &PassportPresentationChallenge,
    keys: &dyn RoleKeyResolver,
    now: u64,
) -> Result<PassportPresentationResponse, CredentialError> {
    verify_passport_presentation_challenge(challenge, now)?;
    verify_agent_passport(passport, keys, now)?;

    let holder_key = holder.public_key()?;
    let holder_did = DidChio::for_public_key(&holder_key);
    if holder_did.to_string() != passport.subject {
        return Err(CredentialError::PresentationHolderMismatch);
    }

    let passport = present_agent_passport(passport, &challenge_presentation_options(challenge))?;
    let unsigned = UnsignedPassportPresentationResponse {
        schema: PASSPORT_PRESENTATION_RESPONSE_SCHEMA.to_string(),
        challenge: challenge.clone(),
        passport: passport.clone(),
    };
    let (outcome, _) =
        chio_core::crypto::sign_wrapped(holder, PASSPORT_PRESENTATION_RESPONSE_SCHEMA, &unsigned)?;
    if outcome.public_key != holder_key {
        return Err(chio_core::Error::SignerKeyMismatch.into());
    }

    Ok(PassportPresentationResponse {
        schema: PASSPORT_PRESENTATION_RESPONSE_SCHEMA.to_string(),
        challenge: challenge.clone(),
        passport,
        proof: PresentationProof {
            proof_type: PROOF_TYPE.to_string(),
            created: rfc3339_from_unix(now)?,
            proof_purpose: PRESENTATION_PROOF_PURPOSE.to_string(),
            verification_method: holder_did.verification_method_id(),
            proof_value: outcome.signature,
        },
        keys: KeySet::from_untrusted_keys([holder_key])?,
    })
}

/// Verify a presentation response against the challenge the verifier issued
/// and the policy the verifier owns.
///
/// The response's own challenge must equal `expected_challenge`, so the
/// holder can choose neither the challenge nor the policy; a policy embedded
/// in the challenge is never used for evaluation. The response verifies under
/// the `Subject` role with the key the side table holds under the passport
/// subject's key id. `keys` resolves the credential issuers. `accepted` is
/// true only when `policy` accepts the passport.
pub fn verify_passport_presentation_response(
    response: &PassportPresentationResponse,
    expected_challenge: &PassportPresentationChallenge,
    policy: &PassportVerifierPolicy,
    keys: &dyn RoleKeyResolver,
    now: u64,
) -> Result<PassportPresentationVerification, CredentialError> {
    if !is_supported_passport_presentation_response_schema(&response.schema) {
        return Err(CredentialError::InvalidPresentationSchema);
    }
    verify_passport_presentation_challenge(&response.challenge, now)?;
    if expected_challenge != &response.challenge {
        return Err(CredentialError::ChallengeMismatch);
    }
    if response.proof.proof_type != PROOF_TYPE {
        return Err(CredentialError::InvalidPresentationProofType);
    }
    if response.proof.proof_purpose != PRESENTATION_PROOF_PURPOSE {
        return Err(CredentialError::InvalidPresentationProofPurpose);
    }

    let passport_verification = verify_agent_passport(&response.passport, keys, now)?;
    let subject_did = DidChio::from_str(&response.passport.subject)?;
    if response.proof.verification_method != subject_did.verification_method_id() {
        return Err(CredentialError::PresentationVerificationMethodMismatch);
    }

    if !response.challenge.issuer_allowlist.is_empty() {
        for credential in &response.passport.credentials {
            if !response
                .challenge
                .issuer_allowlist
                .contains(&credential.unsigned.issuer)
            {
                return Err(CredentialError::PresentationIssuerNotAllowed(
                    credential.unsigned.issuer.clone(),
                ));
            }
        }
    }
    if let Some(max_credentials) = response.challenge.max_credentials {
        let actual = response.passport.credentials.len();
        if actual > max_credentials {
            return Err(CredentialError::PresentationCredentialLimitExceeded {
                max: max_credentials,
                actual,
            });
        }
    }

    let challenge_issued_at = unix_from_rfc3339(&response.challenge.issued_at)?;
    let challenge_expires_at = unix_from_rfc3339(&response.challenge.expires_at)?;
    let proof_created = unix_from_rfc3339(&response.proof.created)?;
    if proof_created > now {
        return Err(CredentialError::PresentationProofFromFuture);
    }
    if proof_created < challenge_issued_at || proof_created > challenge_expires_at {
        return Err(CredentialError::PresentationProofOutsideChallengeWindow);
    }

    let unsigned = UnsignedPassportPresentationResponse {
        schema: response.schema.clone(),
        challenge: response.challenge.clone(),
        passport: response.passport.clone(),
    };
    // The side table holds exactly the subject's key; a key under any other
    // id, or a second key, is refused before any signature check.
    if response.keys.len() != 1 {
        return Err(CredentialError::PresentationHolderMismatch);
    }
    let holder_key = response
        .keys
        .get(subject_did.key_id())
        .ok_or(CredentialError::PresentationHolderMismatch)?;
    chio_core::crypto::ensure_schema_role(
        PASSPORT_PRESENTATION_RESPONSE_SCHEMA,
        AuthorityRole::Subject,
    )?;
    chio_core::crypto::verify_wrapped(
        holder_key,
        PASSPORT_PRESENTATION_RESPONSE_SCHEMA,
        &unsigned,
        &response.proof.proof_value,
    )
    .map_err(|error| signature_error(error, CredentialError::InvalidPresentationSignature))?;

    let policy_evaluation = evaluate_agent_passport(&response.passport, keys, now, policy)?;
    let accepted = policy_evaluation.accepted;

    Ok(PassportPresentationVerification {
        subject: passport_verification.subject,
        verifier: response.challenge.verifier.clone(),
        challenge_id: response.challenge.challenge_id.clone(),
        nonce: response.challenge.nonce.clone(),
        verified_at: now,
        passport_id: passport_verification.passport_id,
        credential_count: passport_verification.credential_count,
        valid_until: passport_verification.valid_until,
        challenge_expires_at: response.challenge.expires_at.clone(),
        accepted,
        enterprise_identity_provenance: passport_verification.enterprise_identity_provenance,
        passport_lifecycle: passport_verification.passport_lifecycle,
        policy_id: response
            .challenge
            .policy_ref
            .as_ref()
            .map(|reference| reference.policy_id.clone()),
        policy_evaluated: true,
        policy_source: Some("verifier".to_string()),
        replay_state: None,
        policy_evaluation: Some(policy_evaluation),
    })
}
