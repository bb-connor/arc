mod support;

use chio_replay_corpus::{dedupe_last_wins, invocation_hash, DEFAULT_REDACTION_PASS_ID};
use chio_tee_frame::{FrameInputs, Otel, Provenance, Upstream, UpstreamSystem, Verdict};
use serde_json::json;
use support::TestResult;

fn inputs(event_id: &str, invocation: serde_json::Value) -> FrameInputs {
    FrameInputs {
        event_id: event_id.to_string(),
        ts: "2026-04-25T18:02:11.418Z".to_string(),
        tee_id: "tee-test-1".to_string(),
        upstream: Upstream {
            system: UpstreamSystem::Openai,
            operation: "responses.create".to_string(),
            api_version: "2025-10-01".to_string(),
        },
        invocation,
        provenance: Provenance {
            otel: Otel {
                trace_id: "0".repeat(32),
                span_id: "0".repeat(16),
            },
            supply_chain: None,
        },
        request_blob_sha256: "a".repeat(64),
        response_blob_sha256: "b".repeat(64),
        redaction_pass_id: DEFAULT_REDACTION_PASS_ID.to_string(),
        verdict: Verdict::Allow,
        deny_reason: None,
        would_have_blocked: false,
    }
}

fn frame(
    event_id: &str,
    invocation: serde_json::Value,
) -> TestResult<chio_tee_frame::VerifiedFrame> {
    support::verified_frame(1, inputs(event_id, invocation))
}

#[test]
fn canonical_invocation_hash_uses_last_wins() -> Result<(), Box<dyn std::error::Error>> {
    let first = frame(
        "01H7ZZZZZZZZZZZZZZZZZZZZZA",
        json!({"tool":"read","args":{"path":"/tmp/a","limit":10}}),
    )?;
    let distinct = frame(
        "01H7ZZZZZZZZZZZZZZZZZZZZZB",
        json!({"tool":"write","args":{"path":"/tmp/b","body":"ok"}}),
    )?;
    let duplicate_last = frame(
        "01H7ZZZZZZZZZZZZZZZZZZZZZC",
        json!({"args":{"limit":10,"path":"/tmp/a"},"tool":"read"}),
    )?;

    let first_hash = invocation_hash(&first.frame().invocation)?;
    let last_hash = invocation_hash(&duplicate_last.frame().invocation)?;
    assert_eq!(first_hash, last_hash);

    let deduped = dedupe_last_wins(vec![first, distinct, duplicate_last])?;

    assert_eq!(deduped.len(), 2);
    assert_eq!(
        deduped[0].frame.frame().event_id,
        "01H7ZZZZZZZZZZZZZZZZZZZZZB"
    );
    assert_eq!(
        deduped[1].frame.frame().event_id,
        "01H7ZZZZZZZZZZZZZZZZZZZZZC"
    );
    assert_eq!(deduped[1].invocation_hash, first_hash);
    Ok(())
}

#[test]
fn invalid_shadowed_frame_is_refused_before_dedupe() -> TestResult<()> {
    let shadowed = support::signed_frame(
        1,
        inputs("01H7ZZZZZZZZZZZZZZZZZZZZZA", json!({"tool":"read"})),
    )?;
    let mut tampered = shadowed;
    tampered.would_have_blocked = true;
    // The tampered duplicate never becomes a VerifiedFrame, so a later valid
    // record with the same invocation cannot launder it through dedupe.
    assert!(support::verify(1, tampered).is_err());

    let foreign = support::signed_frame(
        2,
        inputs("01H7ZZZZZZZZZZZZZZZZZZZZZB", json!({"tool":"read"})),
    )?;
    assert!(support::verify(1, foreign).is_err());
    Ok(())
}

#[test]
fn verified_frames_preserve_last_wins_order() -> TestResult<()> {
    let frames = vec![
        frame("01H7ZZZZZZZZZZZZZZZZZZZZZA", json!({"tool":"a"}))?,
        frame("01H7ZZZZZZZZZZZZZZZZZZZZZB", json!({"tool":"b"}))?,
        frame("01H7ZZZZZZZZZZZZZZZZZZZZZC", json!({"tool":"a"}))?,
    ];
    let tenant = frames[0].tenant();

    let deduped = dedupe_last_wins(frames)?;

    let ids: Vec<&str> = deduped
        .iter()
        .map(|retained| retained.frame.frame().event_id.as_str())
        .collect();
    assert_eq!(
        ids,
        ["01H7ZZZZZZZZZZZZZZZZZZZZZB", "01H7ZZZZZZZZZZZZZZZZZZZZZC"]
    );
    assert!(deduped
        .iter()
        .all(|retained| retained.frame.tenant() == tenant));
    Ok(())
}
