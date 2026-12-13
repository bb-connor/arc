use super::*;
use serde_json::json;

fn mutation() -> serde_json::Value {
    json!({"aggregateId":"a", "eventId":"e", "expectedRevision":0, "payload":{}})
}

#[test]
fn signer_claim_round_trips_without_authority() -> Result<(), serde_json::Error> {
    let key = KeyId::from_bytes([0xab; 32]);
    let mut input = mutation();
    let mut parsed: HostedDomainMutation = serde_json::from_value(input.clone())?;
    assert_eq!(parsed.artifact_signer, None);
    parsed.artifact_authority_id = Some("server-only".to_owned());
    assert_eq!(serde_json::to_value(parsed)?, input);

    input["artifactSigner"] = json!(key.to_hex());
    let claimed: HostedDomainMutation = serde_json::from_value(input.clone())?;
    assert_eq!(claimed.artifact_signer, Some(key));
    assert_eq!(claimed.artifact_authority_id, None);
    assert_eq!(serde_json::to_value(claimed)?, input);
    Ok(())
}

#[test]
fn signer_claim_rejects_legacy_fields_noncanonical_ids_and_injected_authority() {
    for (field, value) in [
        ("artifactSignerKey", "ab".repeat(32)),
        ("artifactSigner", "AB".repeat(32)),
        ("artifactSigner", "pk1.invalid".to_owned()),
        ("artifactAuthorityId", "client-chosen".to_owned()),
    ] {
        let mut input = mutation();
        input[field] = json!(value);
        assert!(serde_json::from_value::<HostedDomainMutation>(input).is_err());
    }
}
