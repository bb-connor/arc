//! Compact JWS parsing and signature verification against pinned JWKs.
//!
//! Sanctioned boundary (PQ plan section 3.1, boundary row 14, "External IdP JWT
//! algorithms | IdPs"): external identity providers sign JWTs with RS256, PS256
//! and ES256/ES384. Chio only VERIFIES those here, behind JwsAlgorithm; it never
//! signs with a classical algorithm, and nothing outside the IdP JWT path uses them.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chio_core::crypto::{verify_exempt, ExemptFormat, PublicKey, Signature as ChioSignature};
use chio_core::root_authority::{Identifier, Jwk, JwkCurve, JwkKeyType, Sha256Digest};
use chio_core::sha256;
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use rsa::pkcs1v15::{Signature as Pkcs1v15Signature, VerifyingKey as Pkcs1v15VerifyingKey};
use rsa::pss::{Signature as PssSignature, VerifyingKey as PssVerifyingKey};
use rsa::signature::Verifier as _;
use rsa::traits::PublicKeyParts as _;
use rsa::{BigUint, RsaPublicKey};
use serde_json::{Map, Value};
use sha2::{Sha256, Sha384, Sha512};

use super::error::RootExchangeError;
use crate::jws_algorithm::{rsa_modulus_admitted, JwsAlgorithm};

/// Upper bound on a compact JWS and on each decoded JSON part.
pub const MAX_JWS_BYTES: usize = 16 * 1024;

const FORBIDDEN_HEADER_MEMBERS: [&str; 5] = ["jku", "x5u", "jwk", "x5c", "crit"];

/// The protected header members the exchange reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwsHeader {
    pub alg: JwsAlgorithm,
    pub kid: Identifier,
    pub typ: Option<String>,
}

/// A parsed compact JWS whose signature is not yet verified.
///
/// The header and claims are read-only views of the signed bytes; only
/// [`CompactJws::verify_with`] turns them into a [`VerifiedJws`].
///
/// ```compile_fail
/// use chio_mcp_remote::root_exchange::jws::CompactJws;
/// fn tamper(jws: &mut CompactJws) {
///     jws.claims.insert("iss".into(), "https://attacker.example".into());
/// }
/// ```
#[derive(Debug, Clone)]
pub struct CompactJws {
    header: JwsHeader,
    claims: Map<String, Value>,
    signing_input: String,
    signature: Vec<u8>,
    artifact_digest: Sha256Digest,
}

/// A JWS whose signature verified. Its header and claims are exactly the
/// signed ones and cannot be changed.
#[derive(Debug, Clone)]
pub struct VerifiedJws {
    header: JwsHeader,
    claims: Map<String, Value>,
    artifact_digest: Sha256Digest,
}

impl VerifiedJws {
    #[must_use]
    pub fn header(&self) -> &JwsHeader {
        &self.header
    }

    #[must_use]
    pub fn claims(&self) -> &Map<String, Value> {
        &self.claims
    }

    /// SHA-256 of the exact compact bytes received.
    #[must_use]
    pub fn artifact_digest(&self) -> &Sha256Digest {
        &self.artifact_digest
    }
}

fn decode_part(part: &str, what: &'static str) -> Result<Map<String, Value>, RootExchangeError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| RootExchangeError::MalformedJws(what))?;
    let value: Value = crate::input::decode(&bytes, MAX_JWS_BYTES)
        .map_err(|_| RootExchangeError::MalformedJws(what))?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(RootExchangeError::MalformedJws(what)),
    }
}

impl CompactJws {
    /// Parse `token`, refusing key-location and `crit` header members and
    /// any `alg` outside the admitted set.
    pub fn parse(token: &str) -> Result<Self, RootExchangeError> {
        if token.len() > MAX_JWS_BYTES {
            return Err(RootExchangeError::MalformedJws(
                "token exceeds the size bound",
            ));
        }
        let mut parts = token.split('.');
        let (Some(header_part), Some(payload_part), Some(signature_part), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(RootExchangeError::MalformedJws("token is not three parts"));
        };
        let header = decode_part(header_part, "header")?;
        for member in FORBIDDEN_HEADER_MEMBERS {
            if header.contains_key(member) {
                return Err(RootExchangeError::ForbiddenHeaderMember(member));
            }
        }
        let alg = match header.get("alg") {
            Some(Value::String(alg)) => {
                JwsAlgorithm::parse(alg).map_err(|_| RootExchangeError::AlgorithmNotAdmitted)?
            }
            _ => return Err(RootExchangeError::AlgorithmNotAdmitted),
        };
        let kid = match header.get("kid") {
            Some(Value::String(kid)) => Identifier::new(kid.as_str())
                .map_err(|_| RootExchangeError::MalformedJws("kid is not an identifier"))?,
            Some(_) => return Err(RootExchangeError::MalformedJws("kid is not an identifier")),
            None => return Err(RootExchangeError::KidMissing),
        };
        let typ = match header.get("typ") {
            Some(Value::String(typ)) => Some(typ.clone()),
            Some(_) => return Err(RootExchangeError::MalformedJws("typ is not a string")),
            None => None,
        };
        let claims = decode_part(payload_part, "payload")?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature_part)
            .map_err(|_| RootExchangeError::MalformedJws("signature"))?;
        Ok(Self {
            header: JwsHeader { alg, kid, typ },
            claims,
            signing_input: format!("{header_part}.{payload_part}"),
            signature,
            artifact_digest: Sha256Digest::from_hash(sha256(token.as_bytes())),
        })
    }

    /// The unverified header, for key selection only.
    #[must_use]
    pub fn header(&self) -> &JwsHeader {
        &self.header
    }

    /// The unverified claims, for rule and key selection only.
    #[must_use]
    pub fn claims(&self) -> &Map<String, Value> {
        &self.claims
    }

    /// Verify the signature with `key`, which must admit the header `alg`.
    pub fn verify_with(self, key: &VerifyingKey) -> Result<VerifiedJws, RootExchangeError> {
        if !key.admits(self.header.alg) {
            return Err(RootExchangeError::KeyAlgorithmMismatch);
        }
        if !key.verify(
            self.header.alg,
            self.signing_input.as_bytes(),
            &self.signature,
        ) {
            return Err(RootExchangeError::SignatureInvalid);
        }
        Ok(VerifiedJws {
            header: self.header,
            claims: self.claims,
            artifact_digest: self.artifact_digest,
        })
    }
}

#[derive(Debug, Clone)]
enum KeyMaterial {
    Rsa(RsaPublicKey),
    P384(P384VerifyingKey),
    MlDsa87(PublicKey),
}

/// Verification material for one admitted algorithm family. A JWK decodes
/// only to RSA, P-384 or AKP ML-DSA-87 material. ML-DSA-87 verifies through
/// the exempt JWS signing-input path.
#[derive(Debug, Clone)]
pub struct VerifyingKey {
    material: KeyMaterial,
    alg: Option<JwsAlgorithm>,
}

fn component(value: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value).ok()
}

fn fixed<const N: usize>(value: &str) -> Option<[u8; N]> {
    component(value)?.try_into().ok()
}

impl VerifyingKey {
    /// Decode `jwk`. `None` when the key is unusable: a key type or curve
    /// outside RSA, P-384 and AKP ML-DSA-87, a JWK `alg` this boundary
    /// refuses, undecodable material or an RSA modulus under 3072 bits.
    #[must_use]
    pub fn from_jwk(jwk: &Jwk) -> Option<Self> {
        let alg = match &jwk.alg {
            Some(label) => Some(JwsAlgorithm::from_label(label).ok()?),
            None => None,
        };
        let material = match (jwk.kty, jwk.crv) {
            (JwkKeyType::Rsa, None) => {
                let n = BigUint::from_bytes_be(&component(jwk.n.as_ref()?.as_str())?);
                let e = BigUint::from_bytes_be(&component(jwk.e.as_ref()?.as_str())?);
                let key = RsaPublicKey::new(n, e).ok()?;
                if !rsa_modulus_admitted(key.n().bits()) {
                    return None;
                }
                KeyMaterial::Rsa(key)
            }
            (JwkKeyType::Ec, Some(JwkCurve::P384)) => {
                let point = sec1_point::<48, 97>(jwk)?;
                KeyMaterial::P384(P384VerifyingKey::from_sec1_bytes(&point).ok()?)
            }
            (JwkKeyType::Akp, None) if alg == Some(JwsAlgorithm::MlDsa87) => {
                let public = component(jwk.akp_public.as_ref()?.as_str())?;
                KeyMaterial::MlDsa87(PublicKey::from_bytes(&public).ok()?)
            }
            _ => return None,
        };
        let key = Self { material, alg };
        if alg.is_some_and(|alg| !key.material_admits(alg)) {
            return None;
        }
        Some(key)
    }

    /// RSA material. `None` under 3072 bits.
    #[must_use]
    pub fn rsa(key: RsaPublicKey) -> Option<Self> {
        rsa_modulus_admitted(key.n().bits()).then_some(Self {
            material: KeyMaterial::Rsa(key),
            alg: None,
        })
    }

    /// P-384 material. It admits only `ES384`.
    #[must_use]
    pub fn p384(key: P384VerifyingKey) -> Self {
        Self {
            material: KeyMaterial::P384(key),
            alg: None,
        }
    }

    /// Pin a Chio ML-DSA-87 key. It admits only `ML-DSA-87`.
    #[must_use]
    pub fn ml_dsa_87(key: PublicKey) -> Self {
        Self {
            material: KeyMaterial::MlDsa87(key),
            alg: Some(JwsAlgorithm::MlDsa87),
        }
    }

    fn material_admits(&self, alg: JwsAlgorithm) -> bool {
        match &self.material {
            KeyMaterial::Rsa(_) => alg.is_rsa(),
            KeyMaterial::P384(_) => alg == JwsAlgorithm::Es384,
            KeyMaterial::MlDsa87(_) => alg == JwsAlgorithm::MlDsa87,
        }
    }

    /// Whether this key verifies `alg`, honouring the JWK's own `alg`.
    #[must_use]
    pub fn admits(&self, alg: JwsAlgorithm) -> bool {
        if self.alg.is_some_and(|pinned| pinned != alg) {
            return false;
        }
        self.material_admits(alg)
    }

    /// Verify `signature` over the exact compact signing `input`. False
    /// when this key does not admit `alg`.
    #[must_use]
    pub fn verify(&self, alg: JwsAlgorithm, input: &[u8], signature: &[u8]) -> bool {
        if !self.admits(alg) {
            return false;
        }
        match (&self.material, alg) {
            (KeyMaterial::Rsa(key), JwsAlgorithm::Rs256) => {
                pkcs1v15::<Sha256>(key, input, signature)
            }
            (KeyMaterial::Rsa(key), JwsAlgorithm::Rs384) => {
                pkcs1v15::<Sha384>(key, input, signature)
            }
            (KeyMaterial::Rsa(key), JwsAlgorithm::Rs512) => {
                pkcs1v15::<Sha512>(key, input, signature)
            }
            (KeyMaterial::Rsa(key), JwsAlgorithm::Ps256) => pss::<Sha256>(key, input, signature),
            (KeyMaterial::Rsa(key), JwsAlgorithm::Ps384) => pss::<Sha384>(key, input, signature),
            (KeyMaterial::Rsa(key), JwsAlgorithm::Ps512) => pss::<Sha512>(key, input, signature),
            (KeyMaterial::P384(key), JwsAlgorithm::Es384) => P384Signature::from_slice(signature)
                .is_ok_and(|signature| key.verify(input, &signature).is_ok()),
            (KeyMaterial::MlDsa87(key), JwsAlgorithm::MlDsa87) => {
                ChioSignature::from_bytes(signature).is_ok_and(|signature| {
                    verify_exempt(key, ExemptFormat::JwsSigningInput, input, &signature).is_ok()
                })
            }
            _ => false,
        }
    }
}

fn sec1_point<const COORD: usize, const POINT: usize>(jwk: &Jwk) -> Option<[u8; POINT]> {
    let x = fixed::<COORD>(jwk.x.as_ref()?.as_str())?;
    let y = fixed::<COORD>(jwk.y.as_ref()?.as_str())?;
    let mut point = [0_u8; POINT];
    let (tag, coordinates) = point.split_first_mut()?;
    *tag = 0x04;
    let (x_out, y_out) = coordinates.split_at_mut(COORD);
    x_out.copy_from_slice(&x);
    y_out.copy_from_slice(&y);
    Some(point)
}

fn pkcs1v15<D>(key: &RsaPublicKey, input: &[u8], signature: &[u8]) -> bool
where
    D: sha2::Digest + rsa::pkcs8::AssociatedOid,
{
    Pkcs1v15Signature::try_from(signature).is_ok_and(|signature| {
        Pkcs1v15VerifyingKey::<D>::new(key.clone())
            .verify(input, &signature)
            .is_ok()
    })
}

fn pss<D>(key: &RsaPublicKey, input: &[u8], signature: &[u8]) -> bool
where
    D: sha2::Digest + sha2::digest::FixedOutputReset,
{
    PssSignature::try_from(signature).is_ok_and(|signature| {
        PssVerifyingKey::<D>::new(key.clone())
            .verify(input, &signature)
            .is_ok()
    })
}
