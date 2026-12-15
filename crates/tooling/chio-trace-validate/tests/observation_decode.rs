mod support;

use chio_core_types::crypto::Keypair;
use chio_trace_validate::{
    decode_observations, encode_observations, Observation, ObservationBody, ObservationEvent,
    TraceError, TRACE_OBSERVATION_SCHEMA,
};

fn authority() -> Keypair {
    Keypair::from_seed(&[23; 32])
}

fn revoke(sequence: u64) -> Result<Observation, TraceError> {
    revoke_in_trace(sequence, sequence, "decode-trace")
}

fn revoke_in_trace(
    sequence: u64,
    trace_length: u64,
    trace_id: &str,
) -> Result<Observation, TraceError> {
    Ok(Observation {
        body: ObservationBody {
            schema: TRACE_OBSERVATION_SCHEMA.to_string(),
            trace_id: trace_id.to_string(),
            trace_length,
            sequence,
            runtime_event_count: trace_length,
            source_sequence: sequence,
            delegation_depth_limit: 4,
            authority: authority().public_key().id(),
            event: ObservationEvent::Revoke {
                capability_id: "cap-1".to_string(),
                epoch: sequence,
            },
        },
    })
}

#[test]
fn strict_decode_rejects_a_prefix_and_mixed_trace_identity() -> Result<(), TraceError> {
    let prefix = encode_observations(&[revoke_in_trace(1, 2, "trace-a")?])?;
    let truncated = decode_observations(&prefix)
        .err()
        .ok_or_else(|| TraceError::InvalidInput("trace prefix was accepted".to_string()))?;
    assert!(truncated.to_string().contains("declares 2 events"));

    let mixed = encode_observations(&[
        revoke_in_trace(1, 2, "trace-a")?,
        revoke_in_trace(2, 2, "trace-b")?,
    ])?;
    let mismatch = decode_observations(&mixed)
        .err()
        .ok_or_else(|| TraceError::InvalidInput("mixed trace was accepted".to_string()))?;
    assert!(mismatch.to_string().contains("disagrees on trace identity"));
    Ok(())
}

#[test]
fn strict_decode_accepts_an_unsigned_observation() -> Result<(), TraceError> {
    let encoded = encode_observations(&[revoke(1)?])?;
    let decoded = decode_observations(&encoded)?;

    assert_eq!(decoded.observations().len(), 1);
    assert_eq!(decoded.observations()[0].body.sequence, 1);
    Ok(())
}

#[test]
fn strict_decode_rejects_noncanonical_json() -> Result<(), TraceError> {
    let mut encoded = encode_observations(&[revoke(1)?])?;
    let newline = encoded
        .pop()
        .ok_or_else(|| TraceError::InvalidInput("encoded trace is empty".to_string()))?;
    assert_eq!(newline, b'\n');
    encoded.extend_from_slice(b" \n");

    let error = decode_observations(&encoded).err().ok_or_else(|| {
        TraceError::InvalidInput("noncanonical observation was accepted".to_string())
    })?;
    assert!(error.to_string().contains("canonical JSON"));
    Ok(())
}

/// A well-formed JWS signing input, BASE64URL(`{"alg":"ML-DSA-87"}`) and
/// BASE64URL(`observation`) joined by one '.', so the signature is real and
/// the refusal comes from the signed observation shape.
const OBSERVATION_JWS_SIGNING_INPUT: &[u8] = b"eyJhbGciOiJNTC1EU0EtODcifQ.b2JzZXJ2YXRpb24";

#[test]
fn signed_observation_shape_is_refused() -> Result<(), TraceError> {
    let signer = Keypair::from_seed(&[17; 32]);
    let body = serde_json::to_value(revoke(1)?.body)?;
    let signed = serde_json::json!({
        "body": body,
        "observerKey": signer.public_key().to_text(),
        "signature": signer
            .sign_exempt(
                chio_core_types::crypto::ExemptFormat::JwsSigningInput,
                OBSERVATION_JWS_SIGNING_INPUT,
            )?
            .to_text(),
    });
    let mut encoded = chio_core_types::canonical::canonical_json_bytes(&signed)?;
    encoded.push(b'\n');
    let error = decode_observations(&encoded)
        .err()
        .ok_or_else(|| TraceError::InvalidInput("signed observation was accepted".to_string()))?;
    assert!(error.to_string().contains("line 1"));
    Ok(())
}

#[test]
fn unsigned_sequence_gap_is_refused() -> Result<(), TraceError> {
    let encoded =
        encode_observations(&[revoke_in_trace(1, 3, "gap")?, revoke_in_trace(3, 3, "gap")?])?;
    let error = decode_observations(&encoded)
        .err()
        .ok_or_else(|| TraceError::InvalidInput("sequence gap was accepted".to_string()))?;
    assert!(error.to_string().contains("expected sequence 2"));
    Ok(())
}

#[test]
fn unsigned_trace_never_reports_authenticated_origin() -> Result<(), TraceError> {
    let fixture = support::good_trace()?;
    let decoded = decode_observations(&fixture.ndjson)?;
    for line in fixture
        .ndjson
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let value: serde_json::Value = serde_json::from_slice(line)?;
        let object = value
            .as_object()
            .ok_or_else(|| TraceError::InvalidInput("observation is not an object".to_string()))?;
        assert_eq!(object.keys().collect::<Vec<_>>(), vec!["body"]);
    }
    let projection =
        chio_trace_validate::project_revocation_trace(&decoded, &fixture.receipt_keys)?;
    // Only the caller's pinned Receipt keys are reported; no observer origin.
    assert_eq!(
        projection.receipt_signers(),
        [support::authority().public_key().id().to_hex()]
    );
    Ok(())
}

#[test]
fn strict_decode_rejects_malformed_lines_and_sequence_gaps() -> Result<(), TraceError> {
    let malformed = decode_observations(b"not-json\n")
        .err()
        .ok_or_else(|| TraceError::InvalidInput("malformed line was accepted".to_string()))?;
    assert!(malformed.to_string().contains("line 1"));

    let encoded = encode_observations(&[revoke(2)?])?;
    let gap = decode_observations(&encoded)
        .err()
        .ok_or_else(|| TraceError::InvalidInput("sequence gap was accepted".to_string()))?;
    assert!(gap.to_string().contains("expected sequence 1"));
    Ok(())
}

#[test]
fn evaluation_source_presence_matches_the_seen_epoch() -> Result<(), TraceError> {
    let fixture = support::good_trace()?;
    let decoded = decode_observations(&fixture.ndjson)?;
    let mut missing_source = decoded.observations()[2].body.clone();
    let ObservationEvent::Evaluate {
        revocation_source_id,
        ..
    } = &mut missing_source.event
    else {
        return Err(TraceError::InvalidInput(
            "fixture event is not an evaluation".to_string(),
        ));
    };
    *revocation_source_id = None;
    let error = missing_source
        .validate()
        .err()
        .ok_or_else(|| TraceError::InvalidInput("missing source was accepted".to_string()))?;
    assert!(error.to_string().contains("present exactly"));

    let mut unexpected_source = decoded.observations()[0].body.clone();
    let ObservationEvent::Evaluate {
        revocation_source_id,
        ..
    } = &mut unexpected_source.event
    else {
        return Err(TraceError::InvalidInput(
            "fixture event is not an evaluation".to_string(),
        ));
    };
    *revocation_source_id = Some("cap-trace-parent".to_string());
    let error = unexpected_source
        .validate()
        .err()
        .ok_or_else(|| TraceError::InvalidInput("unexpected source was accepted".to_string()))?;
    assert!(error.to_string().contains("present exactly"));
    Ok(())
}

#[test]
fn admitted_evaluation_may_retain_a_prior_revocation_source() -> Result<(), TraceError> {
    let fixture = support::bad_trace()?;
    let decoded = decode_observations(&fixture.ndjson)?;
    let ObservationEvent::Evaluate {
        seen_epoch,
        revocation_source_id,
        revocation_admitted,
        ..
    } = &decoded.observations()[2].body.event
    else {
        return Err(TraceError::InvalidInput(
            "fixture event is not an evaluation".to_string(),
        ));
    };
    assert!(*revocation_admitted);
    assert!(*seen_epoch > 0);
    assert!(revocation_source_id.is_some());
    Ok(())
}

#[test]
fn evaluation_source_must_belong_to_the_checked_lineage() -> Result<(), TraceError> {
    let fixture = support::good_trace()?;
    let decoded = decode_observations(&fixture.ndjson)?;
    let mut body = decoded.observations()[2].body.clone();
    let ObservationEvent::Evaluate {
        revocation_source_id,
        ..
    } = &mut body.event
    else {
        return Err(TraceError::InvalidInput(
            "fixture event is not an evaluation".to_string(),
        ));
    };
    *revocation_source_id = Some("cap-trace-unrelated".to_string());
    let error = body
        .validate()
        .err()
        .ok_or_else(|| TraceError::InvalidInput("unrelated source was accepted".to_string()))?;
    assert!(error.to_string().contains("outside the checked lineage"));
    Ok(())
}

#[test]
fn evaluation_subjects_must_match_depth_and_remain_unique() -> Result<(), TraceError> {
    let fixture = support::good_trace()?;
    let decoded = decode_observations(&fixture.ndjson)?;
    let mut wrong_depth = decoded.observations()[2].body.clone();
    let ObservationEvent::Evaluate {
        revocation_subject_ids,
        ..
    } = &mut wrong_depth.event
    else {
        return Err(TraceError::InvalidInput(
            "fixture event is not an evaluation".to_string(),
        ));
    };
    revocation_subject_ids.pop();
    let error = wrong_depth
        .validate()
        .err()
        .ok_or_else(|| TraceError::InvalidInput("short subject list was accepted".to_string()))?;
    assert!(error.to_string().contains("delegation depth"));

    let mut duplicate = decoded.observations()[2].body.clone();
    let ObservationEvent::Evaluate {
        revocation_subject_ids,
        ..
    } = &mut duplicate.event
    else {
        return Err(TraceError::InvalidInput(
            "fixture event is not an evaluation".to_string(),
        ));
    };
    revocation_subject_ids[1] = revocation_subject_ids[0].clone();
    let error = duplicate.validate().err().ok_or_else(|| {
        TraceError::InvalidInput("duplicate subject list was accepted".to_string())
    })?;
    assert!(error.to_string().contains("must be unique"));
    Ok(())
}

#[test]
fn strict_decode_rejects_visible_events_out_of_runtime_source_order() -> Result<(), TraceError> {
    let fixture = support::good_trace()?;
    let decoded = decode_observations(&fixture.ndjson)?;
    let mut bodies = decoded
        .observations()
        .iter()
        .map(|observation| observation.body.clone())
        .collect::<Vec<_>>();
    bodies[0].source_sequence = 3;
    bodies[1].source_sequence = 2;
    let observations = bodies
        .into_iter()
        .map(|body| Observation { body })
        .collect::<Vec<_>>();
    let encoded = encode_observations(&observations)?;

    let error = decode_observations(&encoded)
        .err()
        .ok_or_else(|| TraceError::InvalidInput("out-of-order trace was accepted".to_string()))?;
    assert!(error
        .to_string()
        .contains("increasing runtime source order"));
    Ok(())
}

#[test]
fn strict_decode_rejects_an_unbounded_runtime_count_without_allocating_its_range(
) -> Result<(), TraceError> {
    let mut body = revoke(1)?.body;
    body.runtime_event_count = u64::MAX;
    let observation = Observation { body };
    let encoded = encode_observations(&[observation])?;

    let error = decode_observations(&encoded).err().ok_or_else(|| {
        TraceError::InvalidInput("unbounded runtime count was accepted".to_string())
    })?;
    assert!(error
        .to_string()
        .contains("every runtime callback exactly once"));
    Ok(())
}
