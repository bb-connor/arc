use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{PheromoneError, PheromoneScarcityPolicy};

pub(crate) fn scarcity_windows_overlap(
    left: &PheromoneScarcityPolicy,
    right: &PheromoneScarcityPolicy,
) -> bool {
    left.window_start_unix_ms < right.window_end_unix_ms
        && right.window_start_unix_ms < left.window_end_unix_ms
}

pub(crate) fn canonical_sha256<T: Serialize>(value: &T) -> Result<String, PheromoneError> {
    let canonical = chio_core_types::canonical::canonical_json_bytes(value)
        .map_err(|error| PheromoneError::CanonicalJson(error.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical);
    Ok(hex::encode(hasher.finalize()))
}
