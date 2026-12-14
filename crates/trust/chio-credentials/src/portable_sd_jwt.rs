use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Map, Value};
use sha2::Digest;

pub const CHIO_PASSPORT_SD_JWT_VC_CREDENTIAL_CONFIGURATION_ID: &str =
    "chio_agent_passport_sd_jwt_vc";
pub const CHIO_PASSPORT_SD_JWT_VC_FORMAT: &str = "application/dc+sd-jwt";
pub const CHIO_PASSPORT_SD_JWT_VC_TYPE: &str =
    "https://chio.world/credentials/types/chio-passport-sd-jwt-vc/v1";
pub const CHIO_PASSPORT_SD_JWT_VC_TYPE_METADATA_PATH: &str = "/.well-known/chio-passport-sd-jwt-vc";
pub const OID4VCI_JWKS_PATH: &str = "/.well-known/jwks.json";
const SD_JWT_VC_TYP: &str = "dc+sd-jwt";
const SD_JWT_VC_HASH_ALG: &str = "sha-256";

/// JWK key type of an ML-DSA public key (draft-ietf-cose-dilithium).
const AKP_KTY: &str = "AKP";
/// JOSE algorithm name of every Chio JWS and JWK.
pub const JOSE_ALG_ML_DSA_87: &str = "ML-DSA-87";
/// Unpadded base64url length of one ML-DSA-87 public key: 3456 characters.
const PUBLIC_KEY_B64URL_LEN: usize = (chio_core::crypto::PUBLIC_KEY_LEN * 4).div_ceil(3);

/// An ML-DSA-87 public key as an `AKP` JWK.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PortableAkpJwk {
    pub kty: String,
    pub alg: String,
    #[serde(rename = "pub")]
    pub public: String,
}

impl PortableAkpJwk {
    #[must_use]
    pub fn for_public_key(public_key: &PublicKey) -> Self {
        Self {
            kty: AKP_KTY.to_string(),
            alg: JOSE_ALG_ML_DSA_87.to_string(),
            public: URL_SAFE_NO_PAD.encode(public_key.as_bytes()),
        }
    }

    pub fn to_public_key(&self) -> Result<PublicKey, CredentialError> {
        if self.kty != AKP_KTY || self.alg != JOSE_ALG_ML_DSA_87 {
            return Err(CredentialError::InvalidOid4vciCredentialResponse(format!(
                "portable JWK must be kty `{AKP_KTY}` with alg `{JOSE_ALG_ML_DSA_87}`"
            )));
        }
        if self.public.len() != PUBLIC_KEY_B64URL_LEN {
            return Err(CredentialError::InvalidOid4vciCredentialResponse(format!(
                "portable JWK pub must contain {PUBLIC_KEY_B64URL_LEN} base64url characters"
            )));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(self.public.as_bytes())
            .map_err(|error| {
                CredentialError::InvalidOid4vciCredentialResponse(format!(
                    "portable JWK pub is not valid base64url: {error}"
                ))
            })?;
        PublicKey::from_bytes(&bytes).map_err(|error| {
            CredentialError::InvalidOid4vciCredentialResponse(format!(
                "portable JWK pub is not an ML-DSA-87 public key: {error}"
            ))
        })
    }

    /// RFC 7638 thumbprint over the required members `alg`, `kty`, `pub`.
    pub fn thumbprint(&self) -> Result<String, CredentialError> {
        let thumbprint_value = json!({
            "alg": self.alg,
            "kty": self.kty,
            "pub": self.public,
        });
        let bytes = canonical_json_bytes(&thumbprint_value)?;
        Ok(URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&bytes)))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PortableJwkSet {
    pub keys: Vec<PortableJwkSetEntry>,
}

/// One published JWS key. `kid` is the key's Chio key id.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PortableJwkSetEntry {
    #[serde(flatten)]
    pub jwk: PortableAkpJwk,
    #[serde(rename = "use")]
    pub use_: String,
    pub kid: KeyId,
}

/// Publish `public_keys`, the signer's `ExemptJws` keys, as a JWKS whose
/// `kid` values are their key ids.
#[must_use]
pub fn build_portable_jwks(public_keys: &[PublicKey]) -> PortableJwkSet {
    PortableJwkSet {
        keys: public_keys
            .iter()
            .map(|public_key| PortableJwkSetEntry {
                jwk: PortableAkpJwk::for_public_key(public_key),
                use_: "sig".to_string(),
                kid: public_key.id(),
            })
            .collect(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChioPassportSdJwtVcTypeMetadata {
    pub vct: String,
    pub format: String,
    pub subject_binding: String,
    pub issuer_identity: String,
    #[serde(default)]
    pub portable_claim_catalog: ChioPortableClaimCatalog,
    #[serde(default)]
    pub portable_identity_binding: ChioPortableIdentityBinding,
    pub type_metadata_url: String,
    pub jwks_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub always_disclosed_claims: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selectively_disclosable_claims: Vec<String>,
    pub status_reference_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChioPassportPortableProjection {
    pub passport_id: String,
    pub subject_did: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuer_dids: Vec<String>,
    pub credential_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merkle_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enterprise_identity_provenance: Vec<EnterpriseIdentityProvenance>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChioPassportSdJwtVcEnvelope {
    pub compact: String,
    pub passport_id: String,
    pub subject_did: String,
    pub issuer: String,
    /// The key id of the issuer's `ExemptJws` key, the JWS header `kid`.
    pub issuer_kid: KeyId,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum Oid4vciIssuedCredential {
    AgentPassport(AgentPassport),
    Compact(String),
}

impl Oid4vciIssuedCredential {
    pub fn native_passport(&self) -> Option<&AgentPassport> {
        match self {
            Self::AgentPassport(passport) => Some(passport),
            Self::Compact(_) => None,
        }
    }

    pub fn is_compact(&self) -> bool {
        matches!(self, Self::Compact(_))
    }

    pub fn write_output_bytes(&self) -> Result<Vec<u8>, CredentialError> {
        match self {
            Self::AgentPassport(passport) => serde_json::to_vec_pretty(passport).map_err(|error| {
                CredentialError::InvalidOid4vciCredentialResponse(error.to_string())
            }),
            Self::Compact(value) => Ok(value.as_bytes().to_vec()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChioPassportSdJwtVcVerification {
    pub passport_id: String,
    pub subject_did: String,
    pub issuer: String,
    pub subject_thumbprint: String,
    pub holder_jwk: PortableAkpJwk,
    pub credential_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disclosure_claims: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passport_status: Option<Oid4vciChioPassportStatusReference>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChioPassportSdJwtVcUnverified {
    pub issuer: String,
    pub passport_id: String,
    pub subject_did: String,
    pub subject_thumbprint: String,
    pub holder_jwk: PortableAkpJwk,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disclosure_claims: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passport_status: Option<Oid4vciChioPassportStatusReference>,
}

pub fn build_chio_passport_sd_jwt_type_metadata(
    credential_issuer: &str,
) -> Result<ChioPassportSdJwtVcTypeMetadata, CredentialError> {
    let credential_issuer = normalize_credential_issuer(credential_issuer)?;
    let portable_claim_catalog = ChioPortableClaimCatalog::default();
    let portable_identity_binding = ChioPortableIdentityBinding::default();
    Ok(ChioPassportSdJwtVcTypeMetadata {
        vct: CHIO_PASSPORT_SD_JWT_VC_TYPE.to_string(),
        format: CHIO_PASSPORT_SD_JWT_VC_FORMAT.to_string(),
        subject_binding: portable_identity_binding.subject_binding.clone(),
        issuer_identity: portable_identity_binding.issuer_identity.clone(),
        portable_claim_catalog: portable_claim_catalog.clone(),
        portable_identity_binding: portable_identity_binding.clone(),
        type_metadata_url: format!(
            "{credential_issuer}{CHIO_PASSPORT_SD_JWT_VC_TYPE_METADATA_PATH}"
        ),
        jwks_url: format!("{credential_issuer}{OID4VCI_JWKS_PATH}"),
        always_disclosed_claims: portable_claim_catalog.always_disclosed_claims,
        selectively_disclosable_claims: portable_claim_catalog.selectively_disclosable_claims,
        status_reference_kind: portable_claim_catalog.status_reference_kind,
    })
}

/// Project a passport after verifying it; `keys` resolves its credential
/// issuers.
pub fn build_chio_passport_portable_projection(
    passport: &AgentPassport,
    keys: &dyn RoleKeyResolver,
    now: u64,
) -> Result<ChioPassportPortableProjection, CredentialError> {
    let verification = verify_agent_passport(passport, keys, now)?;
    let issuer_dids = verification.issuers;
    Ok(ChioPassportPortableProjection {
        passport_id: verification.passport_id,
        subject_did: verification.subject,
        issuer_dids,
        credential_count: passport.credentials.len(),
        merkle_roots: passport.merkle_roots.clone(),
        enterprise_identity_provenance: passport.enterprise_identity_provenance.clone(),
    })
}

/// Issue the SD-JWT VC projection of `passport`. `issuer` signs under the
/// `ExemptJws` role. `holder.key` is the holder's own JWS key, bound as
/// `cnf.jwk`; `keys` pins it for ExemptJws and the passport subject for
/// Subject, and `holder.binding` must bind exactly that key.
pub fn issue_chio_passport_sd_jwt_vc(
    passport: &AgentPassport,
    credential_issuer: &str,
    issuer: &RoleSigner,
    holder: PortableHolder<'_>,
    keys: &dyn RoleKeyResolver,
    now: u64,
    passport_status: Option<Oid4vciChioPassportStatusReference>,
) -> Result<ChioPassportSdJwtVcEnvelope, CredentialError> {
    let credential_issuer = normalize_credential_issuer(credential_issuer)?;
    let projection = build_chio_passport_portable_projection(passport, keys, now)?;
    let valid_until = unix_from_rfc3339(&passport.valid_until)?;
    verify_issuance_holder(
        holder,
        issuer,
        &projection,
        &credential_issuer,
        valid_until,
        keys,
        now,
    )?;
    let holder_jwk = PortableAkpJwk::for_public_key(holder.key);
    let holder_thumbprint = holder_jwk.thumbprint()?;

    let mut payload = Map::new();
    payload.insert("iss".to_string(), Value::String(credential_issuer.clone()));
    payload.insert("sub".to_string(), Value::String(holder_thumbprint.clone()));
    payload.insert("iat".to_string(), Value::Number(now.into()));
    payload.insert("nbf".to_string(), Value::Number(now.into()));
    payload.insert("exp".to_string(), Value::Number(valid_until.into()));
    payload.insert(
        "vct".to_string(),
        Value::String(CHIO_PASSPORT_SD_JWT_VC_TYPE.to_string()),
    );
    payload.insert(
        "_sd_alg".to_string(),
        Value::String(SD_JWT_VC_HASH_ALG.to_string()),
    );
    payload.insert(
        "cnf".to_string(),
        json!({
            "jwk": holder_jwk,
        }),
    );
    payload.insert(
        "chio_passport_id".to_string(),
        Value::String(projection.passport_id.clone()),
    );
    payload.insert(
        "chio_subject_did".to_string(),
        Value::String(projection.subject_did.clone()),
    );
    payload.insert(
        "chio_credential_count".to_string(),
        Value::Number(
            u64::try_from(projection.credential_count)
                .unwrap_or(u64::MAX)
                .into(),
        ),
    );
    if let Some(status) = passport_status {
        payload.insert(
            "chio_passport_status".to_string(),
            serde_json::to_value(status).map_err(|error| {
                CredentialError::InvalidOid4vciCredentialResponse(error.to_string())
            })?,
        );
    }

    let disclosures = ChioPortableClaimCatalog::default()
        .selectively_disclosable_claims
        .into_iter()
        .map(|claim| {
            let value = match claim.as_str() {
                "chio_issuer_dids" => serde_json::to_value(&projection.issuer_dids),
                "chio_merkle_roots" => serde_json::to_value(&projection.merkle_roots),
                "chio_enterprise_identity_provenance" => {
                    serde_json::to_value(&projection.enterprise_identity_provenance)
                }
                other => {
                    return Err(CredentialError::InvalidOid4vciCredentialResponse(format!(
                        "portable claim catalog includes unsupported disclosure claim `{other}`"
                    )));
                }
            }
            .map_err(|error| {
                CredentialError::InvalidOid4vciCredentialResponse(error.to_string())
            })?;
            Ok(disclosure_entry(&claim, value))
        })
        .collect::<Result<Vec<_>, _>>()?;
    payload.insert(
        "_sd".to_string(),
        Value::Array(
            disclosures
                .iter()
                .map(|entry| Value::String(entry.digest.clone()))
                .collect(),
        ),
    );

    let compact_jwt = sign_jwt_value(SD_JWT_VC_TYP, &Value::Object(payload), issuer)?;
    let compact = format!(
        "{}~{}~{}~{}~",
        compact_jwt, disclosures[0].encoded, disclosures[1].encoded, disclosures[2].encoded
    );

    Ok(ChioPassportSdJwtVcEnvelope {
        compact,
        passport_id: projection.passport_id,
        subject_did: projection.subject_did,
        issuer: credential_issuer,
        issuer_kid: issuer.public_key()?.id(),
    })
}

/// Verify an SD-JWT VC under the issuer key `issuer_keys` pins for the JWS
/// header `kid`. No key the credential or its envelope carries is used.
/// `holder_binding` must bind the `cnf.jwk` key to the issuer-authenticated
/// subject and passport; `keys` pins the subject for Subject and the holder
/// key for ExemptJws.
pub fn verify_chio_passport_sd_jwt_vc(
    compact: &str,
    issuer_keys: &KeySet,
    holder_binding: &SignedHolderKeyBinding,
    keys: &dyn RoleKeyResolver,
    now: u64,
) -> Result<ChioPassportSdJwtVcVerification, CredentialError> {
    if compact.len() > 16 * 1024 * 1024 {
        return Err(CredentialError::InvalidOid4vciCredentialResponse(
            "portable credential exceeds size limit".to_string(),
        ));
    }
    let (compact_jwt, disclosure_text) = compact.split_once('~').ok_or_else(|| {
        CredentialError::InvalidOid4vciCredentialResponse(
            "portable credential must include a compact JWT plus disclosures".to_string(),
        )
    })?;
    let disclosures = disclosure_text.split('~').filter(|value| !value.is_empty());
    let (header, payload, signing_input, signature) = decode_compact_jwt_without_signature(
        compact_jwt,
        "portable credential",
        CredentialError::InvalidOid4vciCredentialResponse,
    )?;
    if header.get("typ").and_then(Value::as_str) != Some(SD_JWT_VC_TYP) {
        return Err(CredentialError::InvalidOid4vciCredentialResponse(
            "portable credential JWT header typ must be dc+sd-jwt".to_string(),
        ));
    }
    verify_jws_signature(
        &header,
        &signing_input,
        &signature,
        issuer_keys,
        CredentialError::InvalidOid4vciCredentialResponse,
    )?;

    let payload_object = payload.as_object().ok_or_else(|| {
        CredentialError::InvalidOid4vciCredentialResponse(
            "portable credential payload must be a JSON object".to_string(),
        )
    })?;
    let issuer = payload_object
        .get("iss")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            CredentialError::InvalidOid4vciCredentialResponse(
                "portable credential must include a non-empty `iss`".to_string(),
            )
        })?;
    let issued_at = payload_object
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            CredentialError::InvalidOid4vciCredentialResponse(
                "portable credential must include `iat`".to_string(),
            )
        })?;
    let expires_at = payload_object
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            CredentialError::InvalidOid4vciCredentialResponse(
                "portable credential must include `exp`".to_string(),
            )
        })?;
    if issued_at > expires_at {
        return Err(CredentialError::InvalidOid4vciCredentialResponse(
            "portable credential iat must be before or equal to exp".to_string(),
        ));
    }
    if now >= expires_at {
        return Err(CredentialError::InvalidOid4vciCredentialResponse(
            "portable credential has expired".to_string(),
        ));
    }
    let vct = payload_object
        .get("vct")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if vct != CHIO_PASSPORT_SD_JWT_VC_TYPE {
        return Err(CredentialError::InvalidOid4vciCredentialResponse(format!(
            "portable credential vct `{vct}` does not match Chio passport profile"
        )));
    }
    let subject_did = payload_object
        .get("chio_subject_did")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            CredentialError::InvalidOid4vciCredentialResponse(
                "portable credential must include `chio_subject_did`".to_string(),
            )
        })?;
    DidChio::from_str(subject_did).map_err(CredentialError::Did)?;
    let passport_id = payload_object
        .get("chio_passport_id")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            CredentialError::InvalidOid4vciCredentialResponse(
                "portable credential must include `chio_passport_id`".to_string(),
            )
        })?;
    let credential_count = payload_object
        .get("chio_credential_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let subject_thumbprint = payload_object
        .get("sub")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            CredentialError::InvalidOid4vciCredentialResponse(
                "portable credential must include a non-empty `sub`".to_string(),
            )
        })?;
    let holder_jwk_value = payload_object
        .get("cnf")
        .and_then(Value::as_object)
        .and_then(|value| value.get("jwk"))
        .ok_or_else(|| {
            CredentialError::InvalidOid4vciCredentialResponse(
                "portable credential must include `cnf.jwk`".to_string(),
            )
        })?;
    let holder_jwk: PortableAkpJwk =
        serde_json::from_value(holder_jwk_value.clone()).map_err(|error| {
            CredentialError::InvalidOid4vciCredentialResponse(format!(
                "portable credential cnf.jwk is invalid: {error}"
            ))
        })?;
    let computed_thumbprint = holder_jwk.thumbprint()?;
    if computed_thumbprint != subject_thumbprint {
        return Err(CredentialError::InvalidOid4vciCredentialResponse(
            "portable credential `sub` does not match cnf.jwk thumbprint".to_string(),
        ));
    }
    verify_credential_holder(
        holder_binding,
        &HolderBindingExpectation {
            subject: subject_did,
            passport_id,
            issuer,
            valid_until: expires_at,
            holder_key: &holder_jwk.to_public_key()?,
        },
        issuer_keys,
        keys,
        now,
    )?;
    let disclosure_digests = payload_object
        .get("_sd")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            CredentialError::InvalidOid4vciCredentialResponse(
                "portable credential must include `_sd`".to_string(),
            )
        })?;
    let expected_digests = disclosure_digests
        .iter()
        .map(|value| {
            value.as_str().map(str::to_string).ok_or_else(|| {
                CredentialError::InvalidOid4vciCredentialResponse(
                    "portable credential `_sd` entries must be strings".to_string(),
                )
            })
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    let actual_digests = disclosures
        .clone()
        .map(sd_jwt_disclosure_digest)
        .collect::<BTreeSet<_>>();
    if !actual_digests.is_subset(&expected_digests) {
        return Err(CredentialError::InvalidOid4vciCredentialResponse(
            "portable credential disclosures do not match `_sd` digests".to_string(),
        ));
    }
    let portable_claim_catalog = ChioPortableClaimCatalog::default();
    let mut disclosure_claims = Vec::new();
    for disclosure in disclosures {
        let (_, key, _) = parse_sd_jwt_disclosure(disclosure)?;
        if portable_claim_catalog.supports_selective_disclosure(&key) {
            disclosure_claims.push(key);
        } else {
            return Err(CredentialError::InvalidOid4vciCredentialResponse(format!(
                "portable credential disclosure `{key}` is not part of the supported Chio profile"
            )));
        }
    }
    let passport_status = payload_object
        .get("chio_passport_status")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|error| {
            CredentialError::InvalidOid4vciCredentialResponse(format!(
                "portable credential chio_passport_status is invalid: {error}"
            ))
        })?;

    Ok(ChioPassportSdJwtVcVerification {
        passport_id: passport_id.to_string(),
        subject_did: subject_did.to_string(),
        issuer: issuer.to_string(),
        subject_thumbprint: subject_thumbprint.to_string(),
        holder_jwk,
        credential_count: usize::try_from(credential_count).unwrap_or(usize::MAX),
        disclosure_claims,
        passport_status,
    })
}

#[derive(Debug, Clone)]
struct SdJwtDisclosureEntry {
    encoded: String,
    digest: String,
}

fn disclosure_entry(key: &str, value: Value) -> SdJwtDisclosureEntry {
    let encoded = {
        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        let payload = json!([URL_SAFE_NO_PAD.encode(salt), key, value,]);
        let bytes = match serde_json::to_vec(&payload) {
            Ok(bytes) => bytes,
            Err(_) => unreachable!("sd-jwt disclosure payload is always serializable"),
        };
        URL_SAFE_NO_PAD.encode(bytes)
    };
    let digest = sd_jwt_disclosure_digest(&encoded);
    SdJwtDisclosureEntry { encoded, digest }
}

fn sd_jwt_disclosure_digest(disclosure: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(disclosure.as_bytes()))
}

fn parse_sd_jwt_disclosure(disclosure: &str) -> Result<(String, String, Value), CredentialError> {
    if disclosure.len() > jwt_decode::MAX_ENCODED_JSON_BYTES {
        return Err(CredentialError::InvalidOid4vciCredentialResponse(
            "portable credential disclosure exceeds size limit".to_string(),
        ));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(disclosure.as_bytes())
        .map_err(|error| {
            CredentialError::InvalidOid4vciCredentialResponse(format!(
                "portable credential disclosure is not valid base64url: {error}"
            ))
        })?;
    let array: Vec<Value> =
        chio_core::canonical::UntrustedJsonText::from_wire(&bytes, jwt_decode::MAX_JSON_BYTES)
            .and_then(|input| input.decode_signed())
            .map_err(|error| {
                CredentialError::InvalidOid4vciCredentialResponse(format!(
                    "portable credential disclosure is not valid JSON: {error}"
                ))
            })?;
    if array.len() != 3 {
        return Err(CredentialError::InvalidOid4vciCredentialResponse(
            "portable credential disclosures must be [salt, key, value] arrays".to_string(),
        ));
    }
    let salt = array[0].as_str().unwrap_or_default().to_string();
    let key = array[1].as_str().unwrap_or_default().to_string();
    if salt.trim().is_empty() || key.trim().is_empty() {
        return Err(CredentialError::InvalidOid4vciCredentialResponse(
            "portable credential disclosures must include non-empty salt and key".to_string(),
        ));
    }
    Ok((salt, key, array[2].clone()))
}

#[cfg(test)]
mod key_algorithm_tests {
    use super::*;

    #[test]
    fn portable_akp_jwk_round_trips_and_refuses_other_key_types() -> Result<(), CredentialError> {
        let key = chio_core::Keypair::from_seed(&[7; 32]).public_key();
        let jwk = PortableAkpJwk::for_public_key(&key);
        assert_eq!(jwk.public.len(), 3456);
        assert_eq!(jwk.to_public_key()?, key);
        let other_kty = PortableAkpJwk {
            kty: "EC".to_string(),
            ..jwk.clone()
        };
        assert!(other_kty.to_public_key().is_err());
        let short = PortableAkpJwk {
            public: jwk.public[..43].to_string(),
            ..jwk
        };
        assert!(short.to_public_key().is_err());
        Ok(())
    }
}
