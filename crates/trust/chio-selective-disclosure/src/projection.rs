use chio_core_types::receipt::{body::ChioReceiptBody, kinds::TrustLevel};
use chio_workflow::receipt::{StepRecord, WorkflowReceiptBody};

use crate::encoding::{
    bool_byte, canonical_bytes, decode_hx_field, hash_canonical, opt_string_bytes, push_message,
    sha256_hex_bytes, subject_sha256_hex, u64_le,
};
use crate::{
    Projection, SelectiveDisclosureError, PROJECTION_VERSION_RECEIPT_V1,
    PROJECTION_VERSION_STEP_V1, PROJECTION_VERSION_WORKFLOW_V1,
};

/// Project a receipt body using the Chio receipt v1 BBS table.
pub fn project_receipt_body(
    body: &ChioReceiptBody,
) -> Result<Projection, SelectiveDisclosureError> {
    if let Some(version) = &body.bbs_projection_version {
        if version != PROJECTION_VERSION_RECEIPT_V1 {
            return Err(SelectiveDisclosureError::ProjectionVersionMismatch(
                version.clone(),
            ));
        }
    }
    let mut messages = Vec::with_capacity(14);
    push_message(
        &mut messages,
        "action",
        "H",
        hash_canonical(&body.action)?,
        true,
    );
    push_message(
        &mut messages,
        "capability_id",
        "S",
        body.capability_id.as_bytes().to_vec(),
        false,
    );
    push_message(
        &mut messages,
        "content_hash",
        "Hx",
        decode_hx_field("content_hash", &body.content_hash)?,
        false,
    );
    push_message(
        &mut messages,
        "decision",
        "H",
        hash_canonical(&body.decision)?,
        true,
    );
    push_message(
        &mut messages,
        "evidence",
        "H",
        hash_canonical(&body.evidence)?,
        true,
    );
    push_message(&mut messages, "id", "S", body.id.as_bytes().to_vec(), false);
    push_message(
        &mut messages,
        "kernel_key",
        "H",
        hash_canonical(&body.kernel_key)?,
        false,
    );
    push_message(
        &mut messages,
        "metadata",
        "H",
        hash_canonical(&body.metadata)?,
        true,
    );
    push_message(
        &mut messages,
        "policy_hash",
        "Hx",
        decode_hx_field("policy_hash", &body.policy_hash)?,
        false,
    );
    push_message(
        &mut messages,
        "tenant_id",
        "Opt<S>",
        opt_string_bytes(&body.tenant_id),
        false,
    );
    push_message(
        &mut messages,
        "timestamp",
        "U64",
        u64_le(body.timestamp),
        false,
    );
    push_message(
        &mut messages,
        "tool_name",
        "S",
        body.tool_name.as_bytes().to_vec(),
        false,
    );
    push_message(
        &mut messages,
        "tool_server",
        "S",
        body.tool_server.as_bytes().to_vec(),
        false,
    );
    push_message(
        &mut messages,
        "trust_level",
        "S",
        trust_level_bytes(body.trust_level),
        false,
    );
    Ok(Projection {
        version: PROJECTION_VERSION_RECEIPT_V1.to_string(),
        subject_sha256_hex: subject_sha256_hex(body)?,
        messages,
    })
}

fn trust_level_bytes(trust_level: TrustLevel) -> Vec<u8> {
    trust_level.as_str().as_bytes().to_vec()
}

/// Project a workflow receipt body using the Chio workflow v1 BBS table.
pub fn project_workflow_receipt_body(
    body: &WorkflowReceiptBody,
) -> Result<Projection, SelectiveDisclosureError> {
    let mut messages = Vec::with_capacity(14);
    push_message(
        &mut messages,
        "agent_id",
        "S",
        body.agent_id.as_bytes().to_vec(),
        false,
    );
    push_message(
        &mut messages,
        "capability_id",
        "S",
        body.capability_id.as_bytes().to_vec(),
        false,
    );
    push_message(
        &mut messages,
        "completed_at",
        "U64",
        u64_le(body.completed_at),
        false,
    );
    push_message(
        &mut messages,
        "duration_ms",
        "U64",
        u64_le(body.duration_ms),
        false,
    );
    push_message(&mut messages, "id", "S", body.id.as_bytes().to_vec(), false);
    push_message(
        &mut messages,
        "kernel_key",
        "H",
        hash_canonical(&body.kernel_key)?,
        false,
    );
    push_message(
        &mut messages,
        "outcome",
        "H",
        hash_canonical(&body.outcome)?,
        true,
    );
    push_message(
        &mut messages,
        "schema",
        "S",
        body.schema.as_bytes().to_vec(),
        false,
    );
    push_message(
        &mut messages,
        "session_id",
        "Opt<S>",
        opt_string_bytes(&body.session_id),
        false,
    );
    push_message(
        &mut messages,
        "skill_id",
        "S",
        body.skill_id.as_bytes().to_vec(),
        false,
    );
    push_message(
        &mut messages,
        "skill_version",
        "S",
        body.skill_version.as_bytes().to_vec(),
        false,
    );
    push_message(
        &mut messages,
        "started_at",
        "U64",
        u64_le(body.started_at),
        false,
    );
    push_message(
        &mut messages,
        "steps",
        "H",
        hash_canonical(&body.steps)?,
        true,
    );
    push_message(
        &mut messages,
        "total_cost",
        "H",
        hash_canonical(&body.total_cost)?,
        true,
    );
    Ok(Projection {
        version: PROJECTION_VERSION_WORKFLOW_V1.to_string(),
        subject_sha256_hex: subject_sha256_hex(body)?,
        messages,
    })
}

/// Project an individual step, including its parent workflow id as context.
pub fn project_step_record(
    workflow_id: &str,
    step: &StepRecord,
) -> Result<Projection, SelectiveDisclosureError> {
    let mut messages = Vec::with_capacity(10);
    push_message(
        &mut messages,
        "allowed",
        "Bool",
        bool_byte(step.allowed),
        false,
    );
    push_message(
        &mut messages,
        "cost",
        "H",
        hash_canonical(&step.cost)?,
        true,
    );
    push_message(
        &mut messages,
        "duration_ms",
        "U64",
        u64_le(step.duration_ms),
        false,
    );
    push_message(
        &mut messages,
        "outcome",
        "H",
        hash_canonical(&step.outcome)?,
        false,
    );
    push_message(
        &mut messages,
        "output_hash",
        "Opt<S>",
        opt_string_bytes(&step.output_hash),
        false,
    );
    push_message(
        &mut messages,
        "server_id",
        "S",
        step.server_id.as_bytes().to_vec(),
        false,
    );
    push_message(
        &mut messages,
        "step_index",
        "U64",
        u64_le(step.step_index as u64),
        false,
    );
    push_message(
        &mut messages,
        "tool_name",
        "S",
        step.tool_name.as_bytes().to_vec(),
        false,
    );
    push_message(
        &mut messages,
        "tool_receipt_id",
        "Opt<S>",
        opt_string_bytes(&step.tool_receipt_id),
        false,
    );
    push_message(
        &mut messages,
        "workflow_id",
        "S",
        workflow_id.as_bytes().to_vec(),
        false,
    );
    Ok(Projection {
        version: PROJECTION_VERSION_STEP_V1.to_string(),
        subject_sha256_hex: sha256_hex_bytes(&canonical_bytes(&(workflow_id, step))?),
        messages,
    })
}

#[cfg(feature = "bbs")]
pub(super) fn ensure_supported_projection_version(
    version: &str,
) -> Result<(), SelectiveDisclosureError> {
    match version {
        PROJECTION_VERSION_RECEIPT_V1
        | PROJECTION_VERSION_WORKFLOW_V1
        | PROJECTION_VERSION_STEP_V1 => Ok(()),
        other => Err(SelectiveDisclosureError::ProjectionVersionMismatch(
            other.to_string(),
        )),
    }
}
