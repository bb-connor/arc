//! Models for the C2SP Wycheproof ML-DSA vector files, vendored unmodified
//! from `C2SP/wycheproof` `testvectors_v1/`.
//!
//! Every struct refuses unknown fields. Hex fields decode to bytes through
//! [`crate::hexfield`].

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::Deserialize;

/// One Wycheproof vector file. `G` is the test-group type of the schema.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WycheproofFile<G> {
    pub algorithm: String,
    pub schema: String,
    pub number_of_tests: u64,
    pub header: Vec<String>,
    pub notes: BTreeMap<String, Note>,
    pub test_groups: Vec<G>,
}

/// The meaning of one test flag.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Note {
    pub bug_type: String,
    pub description: String,
}

/// Where a test group comes from.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Source {
    pub name: String,
    pub version: String,
}

/// Group of `mldsa_sign_seed_schema.json`: a private seed, the public key it
/// gives (absent or null when the seed is malformed), and signing cases.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlDsaSignSeedGroup {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub private_seed: Vec<u8>,
    #[serde(default, deserialize_with = "crate::hexfield::optional_bytes")]
    pub private_key_pkcs8: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "crate::hexfield::optional_bytes")]
    pub public_key: Option<Vec<u8>>,
    pub source: Source,
    pub tests: Vec<WycheproofCase>,
}

/// Group of `mldsa_verify_schema.json`: a public key and verification cases.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlDsaVerifyGroup {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub public_key: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub public_key_der: Vec<u8>,
    pub source: Source,
    pub tests: Vec<WycheproofCase>,
}

/// One Wycheproof case.
///
/// `msg` is absent in the sign cases flagged `Internal`, which give the
/// message representative `mu` instead. `rnd` is present only in the case
/// flagged `Randomized`. An absent `ctx` is the empty context.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WycheproofCase {
    pub tc_id: u64,
    pub comment: String,
    pub flags: Vec<String>,
    #[serde(default, deserialize_with = "crate::hexfield::optional_bytes")]
    pub msg: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "crate::hexfield::optional_bytes")]
    pub ctx: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "crate::hexfield::optional_bytes")]
    pub mu: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "crate::hexfield::optional_bytes")]
    pub rnd: Option<Vec<u8>>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub sig: Vec<u8>,
    pub result: Verdict,
}

/// The expected outcome of a Wycheproof case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Valid,
    Invalid,
    Acceptable,
}

/// Parse one Wycheproof vector file.
pub fn parse<G: DeserializeOwned>(text: &str) -> Result<WycheproofFile<G>, serde_json::Error> {
    serde_json::from_str(text)
}

#[cfg(test)]
mod tests {
    use super::{parse, MlDsaVerifyGroup, Verdict};

    const MINIMAL: &str = r#"{"algorithm":"ML-DSA-87","schema":"mldsa_verify_schema.json",
        "numberOfTests":1,"header":[],"notes":{"ValidSignature":{"bugType":"BASIC",
        "description":"ok"}},"testGroups":[{"type":"MlDsaVerify","publicKey":"00",
        "publicKeyDer":"00","source":{"name":"n","version":"1"},"tests":[{"tcId":1,
        "comment":"","flags":["ValidSignature"],"msg":"","sig":"00","result":"valid"}]}]}"#;

    #[test]
    fn well_formed_file_parses() {
        match parse::<MlDsaVerifyGroup>(MINIMAL) {
            Ok(file) => {
                let case = &file.test_groups[0].tests[0];
                assert_eq!(case.result, Verdict::Valid);
                assert_eq!(case.msg, Some(Vec::new()));
                assert_eq!(case.ctx, None);
            }
            Err(error) => panic!("well-formed Wycheproof file refused: {error}"),
        }
    }

    #[test]
    fn unknown_verdict_is_refused() {
        let text = MINIMAL.replace(r#""result":"valid""#, r#""result":"maybe""#);
        assert!(parse::<MlDsaVerifyGroup>(&text).is_err());
    }

    #[test]
    fn unknown_case_field_is_refused() {
        let text = MINIMAL.replace(r#""result":"valid""#, r#""result":"valid","extra":"00""#);
        assert!(parse::<MlDsaVerifyGroup>(&text).is_err());
    }
}
