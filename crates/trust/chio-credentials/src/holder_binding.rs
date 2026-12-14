// CR-1 holder key binding. The holder's native subject key signs, under
// Subject, the separate ExemptJws key it holds for portable credentials. The
// binding is a mandatory sidecar at portable issuance and at every portable
// verification; it proves no possession on its own.

/// Wrapper schema of the holder key binding.
pub const HOLDER_KEY_BINDING_SCHEMA: &str = "chio.holder-key-binding.v1";

/// The only purpose a holder key binding carries. It never grants issuance.
pub const HOLDER_KEY_BINDING_PURPOSE: &str = "portable-passport-holder";

/// The signed body. The wrapper is signed by the key of `subject`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HolderKeyBindingBody {
    pub schema: String,
    /// The native `did:chio` subject whose key signs the binding.
    pub subject: String,
    /// The holder's ExemptJws key, distinct from the subject key.
    pub holder_key_id: KeyId,
    pub passport_id: String,
    /// The credential issuer identifier the relying party expects.
    pub issuer: String,
    pub purpose: String,
    pub not_before: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedHolderKeyBinding {
    pub body: HolderKeyBindingBody,
    pub signature: Signature,
}

/// The holder's proposed portable JWS key and the binding its native subject
/// signed for that key, supplied together at portable issuance.
#[derive(Debug, Clone, Copy)]
pub struct PortableHolder<'a> {
    pub key: &'a PublicKey,
    pub binding: &'a SignedHolderKeyBinding,
}

/// Sign a holder key binding with the native subject key `subject` (role
/// Subject) for the holder's separate JWS key `holder_key`.
pub fn sign_holder_key_binding(
    subject: &RoleSigner,
    holder_key: &PublicKey,
    passport_id: &str,
    issuer: &str,
    not_before: u64,
    expires_at: u64,
) -> Result<SignedHolderKeyBinding, CredentialError> {
    let subject_key = subject.public_key()?;
    if holder_key.id() == subject_key.id() {
        return Err(invalid_holder_binding(
            "the holder JWS key must differ from the native subject key",
        ));
    }
    if not_before >= expires_at {
        return Err(invalid_holder_binding("notBefore must precede expiresAt"));
    }
    let body = HolderKeyBindingBody {
        schema: HOLDER_KEY_BINDING_SCHEMA.to_string(),
        subject: DidChio::for_public_key(&subject_key).to_string(),
        holder_key_id: holder_key.id(),
        passport_id: passport_id.to_string(),
        issuer: issuer.to_string(),
        purpose: HOLDER_KEY_BINDING_PURPOSE.to_string(),
        not_before,
        expires_at,
    };
    let (outcome, _) = chio_core::crypto::sign_wrapped(subject, HOLDER_KEY_BINDING_SCHEMA, &body)?;
    Ok(SignedHolderKeyBinding {
        body,
        signature: outcome.signature,
    })
}

/// What a binding must name. Every field comes from verified state (a
/// verified passport or an issuer-authenticated credential), never from the
/// binding itself.
struct HolderBindingExpectation<'a> {
    subject: &'a str,
    passport_id: &'a str,
    issuer: &'a str,
    /// The passport's expiry; a binding may not outlive it.
    valid_until: u64,
    /// The holder key the credential binds or the holder proposes.
    holder_key: &'a PublicKey,
}

/// Verify `binding` against `expected`. The subject verifies under the key
/// `keys` pins for Subject and the holder key must be the key `keys` pins
/// for ExemptJws under `holderKeyId`; a key pinned for one role never
/// resolves for the other.
fn verify_holder_key_binding(
    binding: &SignedHolderKeyBinding,
    expected: &HolderBindingExpectation<'_>,
    keys: &dyn RoleKeyResolver,
    now: u64,
) -> Result<(), CredentialError> {
    let body = &binding.body;
    if body.schema != HOLDER_KEY_BINDING_SCHEMA {
        return Err(invalid_holder_binding("unsupported schema"));
    }
    if body.purpose != HOLDER_KEY_BINDING_PURPOSE {
        return Err(invalid_holder_binding("purpose is not portable-passport-holder"));
    }
    if body.subject != expected.subject {
        return Err(invalid_holder_binding("subject does not match the passport subject"));
    }
    if body.passport_id != expected.passport_id {
        return Err(invalid_holder_binding("passportId does not match the passport"));
    }
    if body.issuer != expected.issuer {
        return Err(invalid_holder_binding("issuer does not match the credential issuer"));
    }
    if body.not_before > now || now >= body.expires_at {
        return Err(invalid_holder_binding("binding is outside its validity window"));
    }
    if body.expires_at > expected.valid_until {
        return Err(invalid_holder_binding("binding outlives the passport"));
    }
    let subject_key_id = *DidChio::from_str(&body.subject)
        .map_err(CredentialError::Did)?
        .key_id();
    if body.holder_key_id == subject_key_id {
        return Err(invalid_holder_binding(
            "the holder JWS key must differ from the native subject key",
        ));
    }
    verify_for_role(
        keys,
        AuthorityRole::Subject,
        HOLDER_KEY_BINDING_SCHEMA,
        &subject_key_id,
        body,
        &binding.signature,
    )
    .map_err(|error| signature_error(error, invalid_holder_binding("signature is invalid")))?;
    let pinned = keys
        .resolve(AuthorityRole::ExemptJws, &body.holder_key_id)
        .ok_or_else(|| invalid_holder_binding("holder key is not pinned for ExemptJws"))?;
    if pinned != *expected.holder_key {
        return Err(invalid_holder_binding(
            "holder key does not match the bound holder key",
        ));
    }
    Ok(())
}

fn invalid_holder_binding(reason: &str) -> CredentialError {
    CredentialError::InvalidHolderKeyBinding(reason.to_string())
}

/// Check a portable issuance's holder: its proposed JWS key is not the
/// issuer's, and the binding names this passport, subject and issuer and
/// binds exactly that key.
fn verify_issuance_holder(
    holder: PortableHolder<'_>,
    issuer: &RoleSigner,
    projection: &ChioPassportPortableProjection,
    credential_issuer: &str,
    valid_until: u64,
    keys: &dyn RoleKeyResolver,
    now: u64,
) -> Result<(), CredentialError> {
    if holder.key.id() == issuer.public_key()?.id() {
        return Err(invalid_holder_binding(
            "the holder JWS key must differ from the issuer JWS key",
        ));
    }
    verify_holder_key_binding(
        holder.binding,
        &HolderBindingExpectation {
            subject: &projection.subject_did,
            passport_id: &projection.passport_id,
            issuer: credential_issuer,
            valid_until,
            holder_key: holder.key,
        },
        keys,
        now,
    )
}

/// Check a verified portable credential's holder: the `cnf.jwk` key is not
/// a pinned issuer key, and the binding names the issuer-authenticated
/// subject, passport and issuer and binds exactly that key.
fn verify_credential_holder(
    binding: &SignedHolderKeyBinding,
    expected: &HolderBindingExpectation<'_>,
    issuer_keys: &KeySet,
    keys: &dyn RoleKeyResolver,
    now: u64,
) -> Result<(), CredentialError> {
    if issuer_keys.get(&expected.holder_key.id()).is_some() {
        return Err(invalid_holder_binding(
            "the holder JWS key must differ from every issuer JWS key",
        ));
    }
    verify_holder_key_binding(binding, expected, keys, now)
}
