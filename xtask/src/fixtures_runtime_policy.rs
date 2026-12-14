//! Deterministic schema fixtures for the runtime policy facet.

use serde_json::Value;

pub(super) fn policy_trust_floor_fixture() -> Value {
    serde_json::json!({
        "schema": "chio.runtime.trust-floor-state.v1",
        "entries": [
            {
                "verifierId": "did:chio:buyer-verifier",
                "keyId": "verifier-key-1",
                "highestVersion": 2,
                "latestBundleSha256": "a".repeat(64),
                "latestRevocationCheckpointSha256": "d".repeat(64)
            }
        ]
    })
}
