//! Models for the trimmed NIST ACVP-Server vector files.
//!
//! The upstream files are `gen-val/json-files/<name>/internalProjection.json`
//! in `usnistgov/ACVP-Server`, trimmed by `scripts/trim-pq-acvp-vectors.py`.
//! Every struct refuses unknown fields. Hex fields decode to bytes through
//! [`crate::hexfield`], which refuses odd lengths and non-hex characters.

use serde::de::DeserializeOwned;
use serde::Deserialize;

/// One ACVP vector file. `G` is the test-group type of the file kind.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcvpFile<G> {
    pub vs_id: u64,
    pub algorithm: String,
    pub mode: String,
    pub revision: String,
    pub is_sample: bool,
    pub test_groups: Vec<G>,
}

/// Parse one ACVP vector file.
pub fn parse<G: DeserializeOwned>(text: &str) -> Result<AcvpFile<G>, serde_json::Error> {
    serde_json::from_str(text)
}

// ----- ML-DSA (FIPS 204) -----

/// ML-DSA keyGen test group.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlDsaKeyGenGroup {
    pub tg_id: u64,
    pub test_type: String,
    pub parameter_set: String,
    pub tests: Vec<MlDsaKeyGenCase>,
}

/// ML-DSA keyGen case: the 32-byte seed and the encoded key pair it gives.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlDsaKeyGenCase {
    pub tc_id: u64,
    pub deferred: bool,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub seed: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub pk: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub sk: Vec<u8>,
}

/// ML-DSA sigGen test group.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlDsaSigGenGroup {
    pub tg_id: u64,
    pub test_type: String,
    pub parameter_set: String,
    pub deterministic: bool,
    pub signature_interface: String,
    pub pre_hash: String,
    pub external_mu: bool,
    pub corner_case: String,
    pub tests: Vec<MlDsaSigGenCase>,
}

/// ML-DSA sigGen case. `rnd` is present in the non-deterministic groups only.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlDsaSigGenCase {
    pub tc_id: u64,
    pub deferred: bool,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub message: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub pk: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub sk: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub context: Vec<u8>,
    pub hash_alg: String,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub signature: Vec<u8>,
    #[serde(default, deserialize_with = "crate::hexfield::optional_bytes")]
    pub rnd: Option<Vec<u8>>,
}

/// ML-DSA sigVer test group.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlDsaSigVerGroup {
    pub tg_id: u64,
    pub test_type: String,
    pub parameter_set: String,
    pub signature_interface: String,
    pub pre_hash: String,
    pub external_mu: bool,
    pub tests: Vec<MlDsaSigVerCase>,
}

/// ML-DSA sigVer case. `test_passed` is the expected verdict.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MlDsaSigVerCase {
    pub tc_id: u64,
    pub test_passed: bool,
    pub deferred: bool,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub pk: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub sk: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub message: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub context: Vec<u8>,
    pub hash_alg: String,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub signature: Vec<u8>,
    pub reason: String,
}

// ----- SLH-DSA (FIPS 205) -----

/// SLH-DSA keyGen test group.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SlhDsaKeyGenGroup {
    pub tg_id: u64,
    pub test_type: String,
    pub parameter_set: String,
    pub tests: Vec<SlhDsaKeyGenCase>,
}

/// SLH-DSA keyGen case: the three seeds and the encoded key pair they give.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SlhDsaKeyGenCase {
    pub tc_id: u64,
    pub deferred: bool,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub sk_seed: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub sk_prf: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub pk_seed: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub sk: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub pk: Vec<u8>,
}

/// SLH-DSA sigGen test group.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SlhDsaSigGenGroup {
    pub tg_id: u64,
    pub test_type: String,
    pub parameter_set: String,
    pub deterministic: bool,
    pub signature_interface: String,
    pub pre_hash: String,
    pub tests: Vec<SlhDsaSigGenCase>,
}

/// SLH-DSA sigGen case. `additional_randomness` is present in the
/// non-deterministic groups only.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SlhDsaSigGenCase {
    pub tc_id: u64,
    pub deferred: bool,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub sk: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub pk: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub message: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub context: Vec<u8>,
    pub hash_alg: String,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub signature: Vec<u8>,
    #[serde(default, deserialize_with = "crate::hexfield::optional_bytes")]
    pub additional_randomness: Option<Vec<u8>>,
}

/// SLH-DSA sigVer test group.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SlhDsaSigVerGroup {
    pub tg_id: u64,
    pub test_type: String,
    pub parameter_set: String,
    pub signature_interface: String,
    pub pre_hash: String,
    pub tests: Vec<SlhDsaSigVerCase>,
}

/// SLH-DSA sigVer case. `test_passed` is the expected verdict.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SlhDsaSigVerCase {
    pub tc_id: u64,
    pub test_passed: bool,
    pub deferred: bool,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub sk: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub pk: Vec<u8>,
    #[serde(default, deserialize_with = "crate::hexfield::optional_bytes")]
    pub additional_randomness: Option<Vec<u8>>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub message: Vec<u8>,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub context: Vec<u8>,
    pub hash_alg: String,
    #[serde(deserialize_with = "crate::hexfield::bytes")]
    pub signature: Vec<u8>,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::{parse, MlDsaKeyGenGroup};

    #[test]
    fn unknown_field_is_refused() {
        let text = r#"{"vsId":1,"algorithm":"ML-DSA","mode":"keyGen","revision":"FIPS204",
            "isSample":false,"testGroups":[],"extra":1}"#;
        assert!(parse::<MlDsaKeyGenGroup>(text).is_err());
    }

    #[test]
    fn odd_length_hex_is_refused() {
        let text = r#"{"vsId":1,"algorithm":"ML-DSA","mode":"keyGen","revision":"FIPS204",
            "isSample":false,"testGroups":[{"tgId":1,"testType":"AFT","parameterSet":"ML-DSA-87",
            "tests":[{"tcId":1,"deferred":false,"seed":"abc","pk":"00","sk":"00"}]}]}"#;
        assert!(parse::<MlDsaKeyGenGroup>(text).is_err());
    }

    #[test]
    fn well_formed_file_parses() {
        let text = r#"{"vsId":1,"algorithm":"ML-DSA","mode":"keyGen","revision":"FIPS204",
            "isSample":false,"testGroups":[{"tgId":1,"testType":"AFT","parameterSet":"ML-DSA-87",
            "tests":[{"tcId":7,"deferred":false,"seed":"0A0b","pk":"00","sk":"ff"}]}]}"#;
        match parse::<MlDsaKeyGenGroup>(text) {
            Ok(file) => {
                assert_eq!(file.test_groups.len(), 1);
                assert_eq!(file.test_groups[0].tests[0].tc_id, 7);
                assert_eq!(file.test_groups[0].tests[0].seed, vec![0x0a, 0x0b]);
            }
            Err(error) => panic!("well-formed ACVP file refused: {error}"),
        }
    }
}
