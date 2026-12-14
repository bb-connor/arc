//! CR-1 holder key binding: the named cases of the T2-7 card, section 5.

use super::*;

const ISSUER: &str = "https://trust.example.com";
/// The binding window: issuance and verification run inside it.
const NOT_BEFORE: u64 = 1_710_000_150;
const EXPIRES_AT: u64 = 1_710_000_300;

struct Fixture {
    issuer: Keypair,
    subject: Keypair,
    issuer_jws: Keypair,
    holder_jws: Keypair,
    passport: AgentPassport,
    passport_id: String,
}

fn fixture() -> Fixture {
    let issuer = Keypair::from_seed(&[51u8; 32]);
    let subject = Keypair::from_seed(&[52u8; 32]);
    let credential = issue_reputation_credential(
        &capability_signer(&issuer),
        sample_scorecard(&subject.public_key().id().to_string()),
        sample_evidence(),
        1_710_000_000,
        1_710_086_400,
    )
    .expect("credential");
    let passport =
        build_agent_passport(&did_for(subject.public_key()).to_string(), vec![credential])
            .expect("passport");
    let passport_id = passport_artifact_id(&passport).expect("passport id");
    Fixture {
        issuer,
        subject,
        issuer_jws: Keypair::from_seed(&[151u8; 32]),
        holder_jws: Keypair::from_seed(&[152u8; 32]),
        passport,
        passport_id,
    }
}

impl Fixture {
    /// A binding the native `subject` signs for `holder` with the passport,
    /// issuer and window the relying party expects.
    fn bind(&self, subject: &Keypair, holder: &Keypair) -> SignedHolderKeyBinding {
        sign_holder_key_binding(
            &subject_signer(subject),
            &holder.public_key(),
            &self.passport_id,
            ISSUER,
            NOT_BEFORE,
            EXPIRES_AT,
        )
        .expect("holder key binding")
    }

    /// The fixture's binding, with `edit` applied and re-signed by the
    /// fixture subject, so only the edited constraint is wrong.
    fn resigned(&self, edit: impl FnOnce(&mut HolderKeyBindingBody)) -> SignedHolderKeyBinding {
        let mut binding = self.bind(&self.subject, &self.holder_jws);
        edit(&mut binding.body);
        let (outcome, _) = chio_core::crypto::sign_wrapped(
            &subject_signer(&self.subject),
            HOLDER_KEY_BINDING_SCHEMA,
            &binding.body,
        )
        .expect("re-sign binding");
        binding.signature = outcome.signature;
        binding
    }

    /// Issuer under Capability, `subjects` under Subject, `holders` under
    /// ExemptJws.
    fn keys(
        &self,
        subjects: &[&Keypair],
        holders: &[&Keypair],
    ) -> chio_core::crypto::DisjointRoleKeys {
        chio_core::crypto::DisjointRoleKeys::from_pins(
            [(AuthorityRole::Capability, self.issuer.public_key())]
                .into_iter()
                .chain(
                    subjects
                        .iter()
                        .map(|key| (AuthorityRole::Subject, key.public_key())),
                )
                .chain(
                    holders
                        .iter()
                        .map(|key| (AuthorityRole::ExemptJws, key.public_key())),
                ),
        )
        .expect("disjoint pins")
    }

    fn default_keys(&self) -> chio_core::crypto::DisjointRoleKeys {
        self.keys(&[&self.subject], &[&self.holder_jws])
    }

    fn issue_sd_jwt(
        &self,
        holder_key: &PublicKey,
        binding: &SignedHolderKeyBinding,
        keys: &dyn RoleKeyResolver,
    ) -> Result<ChioPassportSdJwtVcEnvelope, CredentialError> {
        issue_chio_passport_sd_jwt_vc(
            &self.passport,
            ISSUER,
            &jws_signer(&self.issuer_jws),
            PortableHolder {
                key: holder_key,
                binding,
            },
            keys,
            NOT_BEFORE,
            None,
        )
    }

    fn issue_jwt_vc(
        &self,
        binding: &SignedHolderKeyBinding,
    ) -> Result<ChioPassportJwtVcJsonEnvelope, CredentialError> {
        issue_chio_passport_jwt_vc_json(
            &self.passport,
            ISSUER,
            &jws_signer(&self.issuer_jws),
            PortableHolder {
                key: &self.holder_jws.public_key(),
                binding,
            },
            &self.default_keys(),
            NOT_BEFORE,
            None,
        )
    }

    fn verify_sd_jwt(
        &self,
        compact: &str,
        binding: &SignedHolderKeyBinding,
        keys: &dyn RoleKeyResolver,
        now: u64,
    ) -> Result<ChioPassportSdJwtVcVerification, CredentialError> {
        verify_chio_passport_sd_jwt_vc(compact, &jws_keys(&[&self.issuer_jws]), binding, keys, now)
    }
}

fn assert_binding_refused<T: std::fmt::Debug>(result: Result<T, CredentialError>, reason: &str) {
    match result {
        Err(CredentialError::InvalidHolderKeyBinding(message)) => {
            assert!(message.contains(reason), "{message}");
        }
        other => panic!("expected a holder binding refusal ({reason}), got {other:?}"),
    }
}

#[test]
fn holder_binding_distinct_keys_round_trip() {
    let f = fixture();
    let binding = f.bind(&f.subject, &f.holder_jws);
    let keys = f.default_keys();
    let sd_jwt = f
        .issue_sd_jwt(&f.holder_jws.public_key(), &binding, &keys)
        .expect("issue sd-jwt");
    let jwt_vc = f.issue_jwt_vc(&binding).expect("issue jwt vc");
    for now in [NOT_BEFORE, EXPIRES_AT - 1] {
        let verified = f
            .verify_sd_jwt(&sd_jwt.compact, &binding, &keys, now)
            .expect("sd-jwt verifies inside the binding window");
        assert_eq!(verified.passport_id, f.passport_id);
        verify_chio_passport_jwt_vc_json(
            &jwt_vc.compact,
            &jws_keys(&[&f.issuer_jws]),
            &binding,
            &keys,
            now,
        )
        .expect("jwt vc verifies inside the binding window");
    }
}

#[test]
fn holder_binding_rejects_invalid_window() {
    let f = fixture();
    let binding = f.bind(&f.subject, &f.holder_jws);
    let keys = f.default_keys();
    let sd_jwt = f
        .issue_sd_jwt(&f.holder_jws.public_key(), &binding, &keys)
        .expect("issue sd-jwt");
    for now in [NOT_BEFORE - 1, EXPIRES_AT] {
        assert_binding_refused(
            f.verify_sd_jwt(&sd_jwt.compact, &binding, &keys, now),
            "validity window",
        );
    }
    // A binding may not outlive the passport.
    let outliving = f.resigned(|body| body.expires_at = 1_710_086_401);
    assert_binding_refused(
        f.verify_sd_jwt(&sd_jwt.compact, &outliving, &keys, NOT_BEFORE),
        "outlives the passport",
    );
    // A changed window without a new signature is a forgery.
    let mut forged = binding.clone();
    forged.body.expires_at = EXPIRES_AT + 10;
    assert_binding_refused(
        f.verify_sd_jwt(&sd_jwt.compact, &forged, &keys, NOT_BEFORE),
        "signature is invalid",
    );
}

#[test]
fn holder_binding_rejects_substitution() {
    let f = fixture();
    let binding = f.bind(&f.subject, &f.holder_jws);
    let keys = f.default_keys();
    let holder_key = f.holder_jws.public_key();
    let sd_jwt = f
        .issue_sd_jwt(&holder_key, &binding, &keys)
        .expect("issue sd-jwt");

    // Another valid, pinned subject signs a binding for the same holder key.
    let other_subject = Keypair::from_seed(&[53u8; 32]);
    let other_keys = f.keys(&[&f.subject, &other_subject], &[&f.holder_jws]);
    let by_other_subject = f.bind(&other_subject, &f.holder_jws);
    assert_binding_refused(
        f.verify_sd_jwt(&sd_jwt.compact, &by_other_subject, &other_keys, NOT_BEFORE),
        "subject does not match",
    );
    assert_binding_refused(
        f.issue_sd_jwt(&holder_key, &by_other_subject, &other_keys),
        "subject does not match",
    );

    // Another passport, another issuer.
    let other_passport = f.resigned(|body| body.passport_id = "0".repeat(64));
    assert_binding_refused(
        f.verify_sd_jwt(&sd_jwt.compact, &other_passport, &keys, NOT_BEFORE),
        "passportId",
    );
    let other_issuer = f.resigned(|body| body.issuer = "https://other.example".to_string());
    assert_binding_refused(
        f.verify_sd_jwt(&sd_jwt.compact, &other_issuer, &keys, NOT_BEFORE),
        "issuer does not match",
    );
    assert_binding_refused(
        f.issue_sd_jwt(&holder_key, &other_issuer, &keys),
        "issuer does not match",
    );

    // The binding binds a different pinned holder key than `cnf.jwk`.
    let other_jws = Keypair::from_seed(&[153u8; 32]);
    let two_holders = f.keys(&[&f.subject], &[&f.holder_jws, &other_jws]);
    let bound_elsewhere = f.bind(&f.subject, &other_jws);
    assert_binding_refused(
        f.verify_sd_jwt(&sd_jwt.compact, &bound_elsewhere, &two_holders, NOT_BEFORE),
        "does not match the bound holder key",
    );

    // At issuance the supplied JWK is not the bound key.
    assert_binding_refused(
        f.issue_sd_jwt(&other_jws.public_key(), &binding, &two_holders),
        "does not match the bound holder key",
    );

    // The verifier does not independently pin the bound key for ExemptJws.
    let unpinned_holder = f.keys(&[&f.subject], &[]);
    assert_binding_refused(
        f.verify_sd_jwt(&sd_jwt.compact, &binding, &unpinned_holder, NOT_BEFORE),
        "not pinned for ExemptJws",
    );

    // A correctly re-signed credential with a substituted `cnf.jwk`.
    let substituted = rewrite_portable_compact(&sd_jwt.compact, &f.issuer_jws, |payload, _| {
        let jwk = PortableAkpJwk::for_public_key(&other_jws.public_key());
        payload.insert(
            "sub".to_string(),
            json!(jwk.thumbprint().expect("thumbprint")),
        );
        payload.insert("cnf".to_string(), json!({ "jwk": jwk }));
    });
    assert_binding_refused(
        f.verify_sd_jwt(&substituted, &binding, &two_holders, NOT_BEFORE),
        "does not match the bound holder key",
    );
}

#[test]
fn holder_binding_rejects_substituted_presentation_proof_key() {
    let f = fixture();
    let binding = f.bind(&f.subject, &f.holder_jws);
    let keys = f.default_keys();
    let sd_jwt = f
        .issue_sd_jwt(&f.holder_jws.public_key(), &binding, &keys)
        .expect("issue sd-jwt");
    let request = Oid4vpRequestObject {
        client_id: "https://verifier.example.com".to_string(),
        client_id_scheme: OID4VP_CLIENT_ID_SCHEME_REDIRECT_URI.to_string(),
        response_uri: "https://verifier.example.com/direct-post".to_string(),
        response_mode: OID4VP_RESPONSE_MODE_DIRECT_POST_JWT.to_string(),
        response_type: OID4VP_RESPONSE_TYPE_VP_TOKEN.to_string(),
        nonce: "nonce-1".to_string(),
        state: "state-1".to_string(),
        iat: NOT_BEFORE,
        exp: EXPIRES_AT,
        jti: "oid4vp-1".to_string(),
        request_uri: "https://verifier.example.com/requests/oid4vp-1".to_string(),
        dcql_query: Oid4vpDcqlQuery {
            credentials: vec![Oid4vpRequestedCredential {
                id: "chio-passport".to_string(),
                format: CHIO_PASSPORT_SD_JWT_VC_FORMAT.to_string(),
                vct: CHIO_PASSPORT_SD_JWT_VC_TYPE.to_string(),
                claims: vec!["chio_issuer_dids".to_string()],
                issuer_allowlist: vec![ISSUER.to_string()],
            }],
        },
        identity_assertion: None,
    };
    let response = respond_to_oid4vp_request(
        &jws_signer(&f.holder_jws),
        &sd_jwt.compact,
        &request,
        &binding,
        &jws_keys(&[&f.issuer_jws]),
        &keys,
        NOT_BEFORE + 10,
    )
    .expect("respond");
    // The holder refuses to answer with a binding another valid subject
    // signed for its key: the credential's native subject must sign it.
    let other_subject = Keypair::from_seed(&[55u8; 32]);
    assert_binding_refused(
        respond_to_oid4vp_request(
            &jws_signer(&f.holder_jws),
            &sd_jwt.compact,
            &request,
            &f.bind(&other_subject, &f.holder_jws),
            &jws_keys(&[&f.issuer_jws]),
            &f.keys(&[&f.subject, &other_subject], &[&f.holder_jws]),
            NOT_BEFORE + 10,
        ),
        "subject does not match",
    );
    verify_oid4vp_direct_post_response(
        &response,
        &request,
        &jws_keys(&[&f.issuer_jws]),
        &binding,
        &keys,
        NOT_BEFORE + 20,
    )
    .expect("the bound holder's presentation verifies");

    // The same response payload signed by another key does not verify.
    let other_jws = Keypair::from_seed(&[154u8; 32]);
    let (signing_input, _) = response.rsplit_once('.').expect("compact jws");
    let swapped_signature = URL_SAFE_NO_PAD.encode(
        other_jws
            .sign_exempt(
                chio_core::crypto::ExemptFormat::JwsSigningInput,
                signing_input.as_bytes(),
            )
            .expect("sign jws")
            .as_bytes(),
    );
    assert!(verify_oid4vp_direct_post_response(
        &format!("{signing_input}.{swapped_signature}"),
        &request,
        &jws_keys(&[&f.issuer_jws]),
        &binding,
        &keys,
        NOT_BEFORE + 20,
    )
    .is_err());
}

#[test]
fn holder_binding_rejects_wrong_purpose() {
    let f = fixture();
    let binding = f.bind(&f.subject, &f.holder_jws);
    let keys = f.default_keys();
    let sd_jwt = f
        .issue_sd_jwt(&f.holder_jws.public_key(), &binding, &keys)
        .expect("issue sd-jwt");
    let other_use = f.resigned(|body| body.purpose = "credential-issuer".to_string());
    assert_binding_refused(
        f.verify_sd_jwt(&sd_jwt.compact, &other_use, &keys, NOT_BEFORE),
        "purpose",
    );
    assert_binding_refused(
        f.issue_sd_jwt(&f.holder_jws.public_key(), &other_use, &keys),
        "purpose",
    );

    // The issuer's JWS key supplied as the holder key.
    let issuer_as_holder = f.bind(&f.subject, &f.issuer_jws);
    let issuer_pinned = f.keys(&[&f.subject], &[&f.issuer_jws]);
    assert_binding_refused(
        f.issue_sd_jwt(
            &f.issuer_jws.public_key(),
            &issuer_as_holder,
            &issuer_pinned,
        ),
        "differ from the issuer JWS key",
    );

    // The native subject key reused as the holder JWS key.
    assert_binding_refused(
        sign_holder_key_binding(
            &subject_signer(&f.subject),
            &f.subject.public_key(),
            &f.passport_id,
            ISSUER,
            NOT_BEFORE,
            EXPIRES_AT,
        ),
        "differ from the native subject key",
    );
    let native_as_holder = f.resigned(|body| body.holder_key_id = f.subject.public_key().id());
    assert_binding_refused(
        f.verify_sd_jwt(&sd_jwt.compact, &native_as_holder, &keys, NOT_BEFORE),
        "differ from the native subject key",
    );
}

#[test]
fn holder_binding_requires_sidecar() {
    let f = fixture();
    let binding = f.bind(&f.subject, &f.holder_jws);
    let keys = f.default_keys();
    let sd_jwt = f
        .issue_sd_jwt(&f.holder_jws.public_key(), &binding, &keys)
        .expect("issue sd-jwt");
    let response = Oid4vciCredentialResponse::new_portable_sd_jwt(
        CHIO_PASSPORT_SD_JWT_VC_FORMAT,
        sd_jwt.compact.clone(),
        sd_jwt.passport_id.clone(),
        sd_jwt.subject_did.clone(),
        None,
    )
    .expect("portable response");
    let validate = |binding| {
        response.validate(
            NOT_BEFORE,
            Some(CHIO_PASSPORT_SD_JWT_VC_FORMAT),
            Some(&f.passport.subject),
            &keys,
            &jws_keys(&[&f.issuer_jws]),
            binding,
        )
    };
    validate(Some(&binding)).expect("valid with its sidecar");
    assert_binding_refused(validate(None), "requires the holder key binding");

    // The reciprocal case: a valid sidecar does not stand in for `cnf.jwk`.
    let without_cnf = rewrite_portable_compact(&sd_jwt.compact, &f.issuer_jws, |payload, _| {
        payload.remove("cnf");
    });
    let error = f
        .verify_sd_jwt(&without_cnf, &binding, &keys, NOT_BEFORE)
        .expect_err("cnf.jwk is required");
    assert!(error.to_string().contains("cnf.jwk"), "{error}");
}
