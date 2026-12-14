//! Public JSON Web Keys and bounded JWS algorithm labels.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::wire::{check_items, validated_type, Base64Text, Base64UrlText, Identifier, Uri};
use super::RootAuthorityShapeError;

/// A bounded JWS `alg` label: 1 to 16 ASCII uppercase letters, digits or
/// hyphens. Core carries only the label. Which algorithms are admitted, and
/// how each one verifies, is decided at the protocol boundary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JwsAlgLabel(String);

impl JwsAlgLabel {
    const MAX: usize = 16;

    /// Validate `value` as a label.
    pub fn new(value: impl Into<String>) -> Result<Self, RootAuthorityShapeError> {
        let value = value.into();
        let actual = value.len();
        if actual == 0 || actual > Self::MAX {
            return Err(RootAuthorityShapeError::Length {
                field: "alg",
                min: 1,
                max: Self::MAX,
                actual,
            });
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(RootAuthorityShapeError::Pattern {
                field: "alg",
                expected: "^[A-Z0-9-]{1,16}$",
            });
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for JwsAlgLabel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for JwsAlgLabel {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for JwsAlgLabel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JwkKeyType {
    #[serde(rename = "RSA")]
    Rsa,
    #[serde(rename = "EC")]
    Ec,
    #[serde(rename = "OKP")]
    Okp,
    /// An algorithm key pair (ML-DSA): the `alg` names the scheme and `pub`
    /// carries the encoded public key.
    #[serde(rename = "AKP")]
    Akp,
}

impl JwkKeyType {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Rsa => "RSA",
            Self::Ec => "EC",
            Self::Okp => "OKP",
            Self::Akp => "AKP",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JwkCurve {
    #[serde(rename = "P-256")]
    P256,
    #[serde(rename = "P-384")]
    P384,
    #[serde(rename = "P-521")]
    P521,
    Ed25519,
}

/// The only admitted `use` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JwkUse {
    #[serde(rename = "sig")]
    Sig,
}

/// The members of [`Jwk`]; [`Jwk::new`] validates them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwkFields {
    pub kid: Identifier,
    pub kty: JwkKeyType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<JwsAlgLabel>,
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub key_use: Option<JwkUse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<Base64UrlText<1400>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<Base64UrlText<16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<JwkCurve>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<Base64UrlText<128>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<Base64UrlText<128>>,
    /// The `AKP` public key. 3456 characters holds an unpadded ML-DSA-87 key.
    #[serde(rename = "pub", default, skip_serializing_if = "Option::is_none")]
    pub akp_public: Option<Base64UrlText<3456>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x5c: Option<Vec<Base64Text<16384>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x5t: Option<Base64UrlText<64>>,
    #[serde(rename = "x5t#S256", default, skip_serializing_if = "Option::is_none")]
    pub x5t_s256: Option<Base64UrlText<64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<Uri>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_instance_name: Option<Identifier>,
}

validated_type!(
    /// A public JSON Web Key. Private key members are not admitted.
    ///
    /// `RSA` keys carry `n` and `e` and no curve members; `EC` keys carry a
    /// NIST curve, `x` and `y`; `OKP` keys carry `Ed25519` and `x` only; `AKP`
    /// keys carry `alg` and `pub` only.
    #[derive(Debug, Clone, PartialEq, Eq)]
    Jwk(JwkFields)
);

impl JwkFields {
    pub fn validate(&self) -> Result<(), RootAuthorityShapeError> {
        if let Some(chain) = &self.x5c {
            check_items("x5c", chain.len(), 0, 8)?;
        }
        let kind = self.kty.as_str();
        let required = |field: &'static str, present: bool| {
            if present {
                Ok(())
            } else {
                Err(RootAuthorityShapeError::RequiredFor { field, kind })
            }
        };
        let forbidden = |field: &'static str, present: bool| {
            if present {
                Err(RootAuthorityShapeError::ForbiddenFor { field, kind })
            } else {
                Ok(())
            }
        };
        let curve_admitted = |admitted: bool| {
            if admitted {
                Ok(())
            } else {
                Err(RootAuthorityShapeError::NotAdmittedFor { field: "crv", kind })
            }
        };
        match self.kty {
            JwkKeyType::Rsa => {
                required("n", self.n.is_some())?;
                required("e", self.e.is_some())?;
                forbidden("crv", self.crv.is_some())?;
                forbidden("x", self.x.is_some())?;
                forbidden("y", self.y.is_some())?;
                forbidden("pub", self.akp_public.is_some())?;
            }
            JwkKeyType::Ec => {
                required("crv", self.crv.is_some())?;
                required("x", self.x.is_some())?;
                required("y", self.y.is_some())?;
                forbidden("n", self.n.is_some())?;
                forbidden("e", self.e.is_some())?;
                forbidden("pub", self.akp_public.is_some())?;
                curve_admitted(self.crv != Some(JwkCurve::Ed25519))?;
            }
            JwkKeyType::Okp => {
                required("crv", self.crv.is_some())?;
                required("x", self.x.is_some())?;
                forbidden("n", self.n.is_some())?;
                forbidden("e", self.e.is_some())?;
                forbidden("y", self.y.is_some())?;
                forbidden("pub", self.akp_public.is_some())?;
                curve_admitted(self.crv == Some(JwkCurve::Ed25519))?;
            }
            JwkKeyType::Akp => {
                required("alg", self.alg.is_some())?;
                required("pub", self.akp_public.is_some())?;
                forbidden("n", self.n.is_some())?;
                forbidden("e", self.e.is_some())?;
                forbidden("crv", self.crv.is_some())?;
                forbidden("x", self.x.is_some())?;
                forbidden("y", self.y.is_some())?;
            }
        }
        Ok(())
    }
}
