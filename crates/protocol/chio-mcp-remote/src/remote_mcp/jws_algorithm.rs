//! The JWS algorithms this boundary admits, and the RSA modulus floor.
//!
//! Core carries only a bounded `alg` label. Admission and dispatch live
//! here: ML-DSA-87 for Chio-issued tokens, and ES384, RS256/384/512 and
//! PS256/384/512 for explicitly pinned external providers. ES256, ES512,
//! EdDSA, `none`, HMAC and every unknown label are refused.

use chio_core::root_authority::JwsAlgLabel;

/// An admitted JWS algorithm. Parsing is exact and fails closed.
///
/// Sanctioned boundary (PQ plan section 3.1, boundary row 14, "External IdP JWT
/// algorithms | IdPs"): external identity providers sign JWTs with RS256, PS256
/// and ES256/ES384. Chio only VERIFIES those here, behind JwsAlgorithm; it never
/// signs with a classical algorithm, and nothing outside the IdP JWT path uses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JwsAlgorithm {
    MlDsa87,
    Es384,
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
}

/// A label outside the admitted set.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("JWS alg is not admitted")]
pub struct JwsAlgorithmRefused;

impl JwsAlgorithm {
    /// Every admitted algorithm, in a fixed order.
    pub const ALL: [Self; 8] = [
        Self::MlDsa87,
        Self::Es384,
        Self::Rs256,
        Self::Rs384,
        Self::Rs512,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
    ];

    /// Parse an exact JOSE `alg` value. No case folding or trimming.
    pub fn parse(label: &str) -> Result<Self, JwsAlgorithmRefused> {
        Self::ALL
            .into_iter()
            .find(|alg| alg.as_str() == label)
            .ok_or(JwsAlgorithmRefused)
    }

    /// Parse a core label.
    pub fn from_label(label: &JwsAlgLabel) -> Result<Self, JwsAlgorithmRefused> {
        Self::parse(label.as_str())
    }

    /// The JOSE `alg` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ML-DSA-87",
            Self::Es384 => "ES384",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
        }
    }

    /// Whether this algorithm verifies under an RSA key.
    #[must_use]
    pub const fn is_rsa(self) -> bool {
        matches!(
            self,
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 | Self::Ps384 | Self::Ps512
        )
    }
}

impl std::fmt::Display for JwsAlgorithm {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The smallest RSA modulus an external key may carry. The floor is fixed:
/// no policy lowers it.
pub const MIN_RSA_MODULUS_BITS: usize = 3072;

/// Whether an RSA modulus of `bits` meets the fixed floor.
#[must_use]
pub const fn rsa_modulus_admitted(bits: usize) -> bool {
    bits >= MIN_RSA_MODULUS_BITS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admitted_labels_round_trip_exactly() {
        for alg in JwsAlgorithm::ALL {
            assert_eq!(JwsAlgorithm::parse(alg.as_str()), Ok(alg));
        }
    }

    #[test]
    fn es256_es512_and_eddsa_are_refused() {
        for label in ["ES256", "ES512", "EdDSA"] {
            assert_eq!(JwsAlgorithm::parse(label), Err(JwsAlgorithmRefused));
        }
    }

    #[test]
    fn unknown_symmetric_and_case_variant_labels_are_refused() {
        for label in [
            "",
            "none",
            "HS256",
            "HS512",
            "ml-dsa-87",
            "ML-DSA-65",
            "ML-DSA-44",
            "rs256",
            " RS256",
            "RS256 ",
            "PS256\0",
        ] {
            assert_eq!(JwsAlgorithm::parse(label), Err(JwsAlgorithmRefused));
        }
    }

    #[test]
    fn core_labels_parse_through_the_same_gate() {
        let admitted = JwsAlgLabel::new("ML-DSA-87").map_err(|_| JwsAlgorithmRefused);
        assert_eq!(
            admitted.and_then(|label| JwsAlgorithm::from_label(&label)),
            Ok(JwsAlgorithm::MlDsa87)
        );
        let refused = JwsAlgLabel::new("ES256").map_err(|_| JwsAlgorithmRefused);
        assert_eq!(
            refused.and_then(|label| JwsAlgorithm::from_label(&label)),
            Err(JwsAlgorithmRefused)
        );
    }

    #[test]
    fn rsa_floor_is_fixed_at_3072_bits() {
        assert_eq!(MIN_RSA_MODULUS_BITS, 3072);
        assert!(!rsa_modulus_admitted(2048));
        assert!(!rsa_modulus_admitted(3071));
        assert!(rsa_modulus_admitted(3072));
        assert!(rsa_modulus_admitted(4096));
    }
}
