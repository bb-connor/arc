use alloc::string::String;

use serde::{Deserialize, Serialize};

pub const CHIO_ORACLE_CONVERSION_EVIDENCE_SCHEMA: &str = "chio.oracle-conversion-evidence.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleConversionEvidence {
    pub schema: String,
    pub base: String,
    pub quote: String,
    pub authority: String,
    pub rate_numerator: u64,
    pub rate_denominator: u64,
    pub source: String,
    pub feed_address: String,
    pub updated_at: u64,
    pub max_age_seconds: u64,
    pub cache_age_seconds: u64,
    pub converted_cost_units: u64,
    pub original_cost_units: u64,
    pub original_currency: String,
    pub grant_currency: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversion_is_unsigned_and_refuses_retired_signature_fields() -> serde_json::Result<()> {
        let record = serde_json::json!({
            "schema": CHIO_ORACLE_CONVERSION_EVIDENCE_SCHEMA,
            "base": "A", "quote": "B", "authority": "oracle",
            "rate_numerator": 2, "rate_denominator": 1, "source": "sample",
            "feed_address": "feed", "updated_at": 30, "max_age_seconds": 10,
            "cache_age_seconds": 0, "converted_cost_units": 2, "original_cost_units": 1,
            "original_currency": "A", "grant_currency": "B"
        });
        let parsed: OracleConversionEvidence = serde_json::from_value(record.clone())?;
        assert_eq!(serde_json::to_value(parsed)?, record);
        for field in ["oracle_public_key", "signature"] {
            for value in [serde_json::Value::Null, serde_json::json!("retired")] {
                let mut changed = record.clone();
                if let Some(object) = changed.as_object_mut() {
                    object.insert(field.into(), value);
                }
                assert!(serde_json::from_value::<OracleConversionEvidence>(changed).is_err());
            }
        }
        Ok(())
    }
}
