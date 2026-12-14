use super::*;

#[test]
fn portable_sd_jwt_passport_projection_roundtrip_verifies() {
    let issuer = Keypair::from_seed(&[6u8; 32]);
    let subject = Keypair::from_seed(&[9u8; 32]);
    let keys = pins(&[&issuer], &[&subject]);
    let issuer_jws = Keypair::from_seed(&[106u8; 32]);
    let holder_jws = Keypair::from_seed(&[156u8; 32]);
    let credential = issue_reputation_credential(
        &capability_signer(&issuer),
        sample_scorecard(&subject.public_key().id().to_string()),
        sample_evidence(),
        1_710_000_000,
        1_710_086_400,
    )
    .expect("credential");
    let subject_did = did_for(subject.public_key());
    let passport =
        build_agent_passport(&subject_did.to_string(), vec![credential]).expect("passport");
    let passport_id = passport_artifact_id(&passport).expect("passport id");

    let (holder_key, binding, keys) = portable_holder(&[&issuer], &subject, &holder_jws, &passport);
    let envelope = issue_chio_passport_sd_jwt_vc(
        &passport,
        "https://trust.example.com",
        &jws_signer(&issuer_jws),
        PortableHolder {
            key: &holder_key,
            binding: &binding,
        },
        &keys,
        1_710_000_100,
        None,
    )
    .expect("portable envelope");
    let verification = verify_chio_passport_sd_jwt_vc(
        &envelope.compact,
        &jws_keys(&[&issuer_jws]),
        &binding,
        &keys,
        1_710_000_200,
    )
    .test_ok("portable verification");
    assert_eq!(verification.passport_id, passport_id);
    assert_eq!(verification.subject_did, passport.subject);
    assert_eq!(verification.issuer, "https://trust.example.com");

    let (jwt, disclosures) = envelope.compact.split_once('~').expect("disclosures");
    let parts: Vec<_> = jwt.split('.').collect();
    let kid = issuer_jws.public_key().id();
    let unpinned = subject.public_key().id();
    for (header, expected) in [
        (
            format!(r#"{{"alg":"none","typ":"dc+sd-jwt","kid":"{kid}"}}"#),
            "alg must be `ML-DSA-87`",
        ),
        (
            format!(r#"{{"alg":"ES256","typ":"dc+sd-jwt","kid":"{kid}"}}"#),
            "alg must be `ML-DSA-87`",
        ),
        (
            format!(r#"{{"alg":"ML-DSA-87","typ":"JWT","kid":"{kid}"}}"#),
            "typ must be dc+sd-jwt",
        ),
        (
            r#"{"alg":"ML-DSA-87","typ":"dc+sd-jwt"}"#.to_string(),
            "must name its signer `kid`",
        ),
        (
            format!(r#"{{"alg":"ML-DSA-87","typ":"dc+sd-jwt","kid":"{unpinned}"}}"#),
            "not a pinned key",
        ),
        (
            format!(r#"{{"alg":"ML-DSA-87","alg":"ML-DSA-87","typ":"dc+sd-jwt","kid":"{kid}"}}"#),
            "header is not valid JSON",
        ),
    ] {
        let signing_input = format!("{}.{}", URL_SAFE_NO_PAD.encode(&header), parts[1]);
        let signature = URL_SAFE_NO_PAD.encode(
            issuer_jws
                .sign_exempt(
                    chio_core::crypto::ExemptFormat::JwsSigningInput,
                    signing_input.as_bytes(),
                )
                .expect("sign jws")
                .as_bytes(),
        );
        let malformed = format!("{signing_input}.{signature}~{disclosures}");
        let error = verify_chio_passport_sd_jwt_vc(
            &malformed,
            &jws_keys(&[&issuer_jws]),
            &binding,
            &keys,
            1_710_000_200,
        )
        .expect_err("valid signature cannot bypass the header contract");
        assert!(error.to_string().contains(expected), "{error}");
    }
    let oversized = "!".repeat(jwt_decode::MAX_ENCODED_JSON_BYTES + 1);
    assert!(parse_sd_jwt_disclosure(&oversized)
        .expect_err("bound before decoding")
        .to_string()
        .contains("disclosure exceeds size limit"));

    let response = Oid4vciCredentialResponse::new_portable_sd_jwt(
        CHIO_PASSPORT_SD_JWT_VC_FORMAT,
        envelope.compact.clone(),
        envelope.passport_id.clone(),
        envelope.subject_did.clone(),
        None,
    )
    .expect("portable response");
    response
        .validate(
            1_710_000_200,
            Some(CHIO_PASSPORT_SD_JWT_VC_FORMAT),
            Some(&passport.subject),
            &keys,
            &jws_keys(&[&issuer_jws]),
            Some(&binding),
        )
        .expect("portable response valid");
    assert_eq!(response.subject_hint(), Some(passport.subject.as_str()));
    assert_eq!(response.passport_id_hint(), Some(passport_id.as_str()));
    assert_eq!(
        response
            .credential
            .write_output_bytes()
            .expect("portable output bytes"),
        envelope.compact.as_bytes()
    );
}
