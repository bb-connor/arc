//! Serde models and loaders for the post-quantum vector files vendored under
//! `vectors/`.
//!
//! This library does no cryptography. The cross-check tests under `tests/`
//! load the vendored NIST ACVP and C2SP Wycheproof files through these models
//! and run them against every pinned post-quantum library. The models refuse
//! unknown fields, so a changed upstream schema fails the load instead of being
//! read in part.

#![forbid(unsafe_code)]

pub mod acvp;
pub mod wycheproof;

/// Hex decoding shared by every vector model.
pub mod hexfield {
    use serde::{Deserialize, Deserializer};

    /// Why a hex field was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum HexError {
        /// The text has an odd number of digits.
        OddLength,
        /// The text holds a character that is not a hex digit.
        NotHex,
    }

    impl core::fmt::Display for HexError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::OddLength => f.write_str("hex field has an odd number of digits"),
                Self::NotHex => f.write_str("hex field holds a character that is not a hex digit"),
            }
        }
    }

    impl std::error::Error for HexError {}

    /// Decode a hex string, upper or lower case, into bytes. An odd number of
    /// digits or any character that is not a hex digit is an error.
    pub fn decode(text: &str) -> Result<Vec<u8>, HexError> {
        if !text.len().is_multiple_of(2) {
            return Err(HexError::OddLength);
        }
        hex::decode(text).map_err(|error| match error {
            hex::FromHexError::OddLength => HexError::OddLength,
            _ => HexError::NotHex,
        })
    }

    /// Serde adapter for a required hex field.
    pub fn bytes<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        decode(&text).map_err(serde::de::Error::custom)
    }

    /// Serde adapter for an optional hex field. An absent field (with
    /// `#[serde(default)]`) and a JSON `null` both give `None`.
    pub fn optional_bytes<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = Option::<String>::deserialize(deserializer)?;
        text.map(|text| decode(&text).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::hexfield::{decode, HexError};

    #[test]
    fn hex_decodes_both_cases() {
        assert_eq!(decode("00aB"), Ok(vec![0x00, 0xab]));
        assert_eq!(decode(""), Ok(Vec::new()));
    }

    #[test]
    fn hex_refuses_odd_length() {
        assert_eq!(decode("abc"), Err(HexError::OddLength));
    }

    #[test]
    fn hex_refuses_non_hex() {
        assert_eq!(decode("zz"), Err(HexError::NotHex));
        assert_eq!(decode("0x00"), Err(HexError::NotHex));
    }
}
