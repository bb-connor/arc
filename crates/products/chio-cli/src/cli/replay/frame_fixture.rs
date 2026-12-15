// Signed TEE capture frames shared by the replay tests.
//
// Frames are built through `UnsignedFrame::build` and signed by a
// `CaptureFrame` role signer, the same path a tee uses.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner};
use chio_tee_frame::{
    FrameInputs, Otel, Provenance, UnsignedFrame, UnverifiedFrame, Upstream, UpstreamSystem,
    Verdict,
};
use chio_tool_call_fabric::{Principal, ProvenanceStamp, ProviderId, ToolInvocation};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

/// A deterministic tenant `CaptureFrame` key.
pub(crate) fn tenant_key(seed: u8) -> Keypair {
    Keypair::from_seed(&[seed; 32])
}

/// A canonical OpenAI `ToolInvocation` value with the given tool and
/// argument bytes.
pub(crate) fn invocation(tool_name: &str, arguments: &[u8]) -> serde_json::Value {
    let invocation = ToolInvocation {
        provider: ProviderId::OpenAi,
        tool_name: tool_name.to_string(),
        arguments: arguments.to_vec(),
        provenance: ProvenanceStamp {
            provider: ProviderId::OpenAi,
            request_id: "req_abc".to_string(),
            api_version: "2025-10-01".to_string(),
            principal: Principal::OpenAiOrg {
                org_id: "org_42".to_string(),
            },
            received_at: SystemTime::UNIX_EPOCH,
        },
        bridge_security: None,
    };
    let bytes = chio_core::canonical::canonical_json_bytes(&invocation).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// Valid allow-verdict capture fields for `event_id`.
pub(crate) fn frame_inputs(event_id: &str, invocation: serde_json::Value) -> FrameInputs {
    FrameInputs {
        event_id: event_id.to_string(),
        ts: "2026-04-25T18:02:11.418Z".to_string(),
        tee_id: "tee-prod-1".to_string(),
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
        redaction_pass_id: chio_replay_corpus::DEFAULT_REDACTION_PASS_ID.to_string(),
        verdict: Verdict::Allow,
        deny_reason: None,
        would_have_blocked: false,
    }
}

/// Sign `inputs` under `tenant` as a `CaptureFrame` signer.
pub(crate) fn sign(inputs: FrameInputs, tenant: &Keypair) -> UnverifiedFrame {
    let signer = RoleSigner::new(AuthorityRole::CaptureFrame, Arc::new(tenant.clone()));
    chio_tee_frame::sign_frame_body(UnsignedFrame::build(inputs).unwrap(), &signer).unwrap()
}

/// A signed frame carrying a canonical `search` invocation.
pub(crate) fn signed_frame(tenant: &Keypair, event_id: &str) -> UnverifiedFrame {
    sign(
        frame_inputs(event_id, invocation("search", br#"{"q":"hello"}"#)),
        tenant,
    )
}

/// Write the tenant's canonical `pk1.` key file and return its path.
pub(crate) fn write_tenant_pubkey(dir: &Path, tenant: &Keypair) -> PathBuf {
    let path = dir.join("tenant.pub");
    std::fs::write(&path, tenant.public_key().to_text()).unwrap();
    path
}

/// Write `frames` as an NDJSON capture and return its path.
pub(crate) fn write_capture(dir: &Path, frames: &[UnverifiedFrame]) -> PathBuf {
    let path = dir.join("capture.ndjson");
    let mut buf = String::new();
    for frame in frames {
        buf.push_str(&serde_json::to_string(frame).unwrap());
        buf.push('\n');
    }
    std::fs::write(&path, buf).unwrap();
    path
}
