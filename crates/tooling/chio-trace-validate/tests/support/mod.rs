#![allow(dead_code)]

use chio_core_types::crypto::kat::KatSigner;
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey, Signer};
use chio_core_types::receipt::{
    body::{ChioReceipt, ChioReceiptBody},
    decision::{Decision, ToolCallAction},
    kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
};
use chio_kernel::receipt_store::TrustedKernelKeys;
use chio_trace_validate::{
    encode_observations, Observation, ObservationBody, ObservationEvent, TraceError,
    TRACE_OBSERVATION_SCHEMA,
};

pub struct TraceFixture {
    pub ndjson: Vec<u8>,
    /// The Receipt pins for the fixture kernel, supplied by the caller and
    /// never read from the trace.
    pub receipt_keys: TrustedKernelKeys,
}

/// The fixture kernel's Receipt signer. It signs with the deterministic
/// ML-DSA-87 variant so the checked fixtures are byte-stable across runs.
pub fn authority() -> KatSigner {
    KatSigner::from_seed(&[43; 32])
}

/// The fixture kernel's Receipt public key.
pub fn authority_public_key() -> Result<PublicKey, TraceError> {
    authority().public_key().map_err(TraceError::from)
}

/// Pin `keys` as the only trusted Receipt keys.
pub fn receipt_pins(keys: &[&dyn Signer]) -> Result<TrustedKernelKeys, TraceError> {
    let keys = keys
        .iter()
        .map(|key| key.public_key())
        .collect::<Result<Vec<_>, _>>()?;
    let enrolled = DisjointRoleKeys::from_pins(
        keys.iter()
            .cloned()
            .map(|key| (AuthorityRole::Receipt, key)),
    )?;
    TrustedKernelKeys::new(keys, &enrolled)
        .map_err(|error| TraceError::InvalidInput(error.to_string()))
}

impl TraceFixture {
    pub fn tamper_last_receipt_tool_name(&mut self) -> Result<(), TraceError> {
        let mut values = self
            .ndjson
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(serde_json::from_slice::<Observation>)
            .collect::<Result<Vec<_>, _>>()?;
        let last = values
            .last_mut()
            .ok_or_else(|| TraceError::InvalidInput("trace is empty".to_string()))?;
        let ObservationEvent::Evaluate { receipt, .. } = &mut last.body.event else {
            return Err(TraceError::InvalidInput(
                "last trace event is not an evaluation".to_string(),
            ));
        };
        receipt.tool_name = "tampered".to_string();
        self.ndjson = encode_observations(&values)?;
        Ok(())
    }
}

pub fn good_trace() -> Result<TraceFixture, TraceError> {
    trace(false, "cap-trace-parent", "revocation-good-fixture")
}

pub fn bad_trace() -> Result<TraceFixture, TraceError> {
    trace(true, "cap-trace-child", "allow-after-revoke-fixture")
}

pub fn invalid_action_hash_trace() -> Result<TraceFixture, TraceError> {
    let authority = authority();
    let observation = Observation {
        body: ObservationBody {
            schema: TRACE_OBSERVATION_SCHEMA.to_string(),
            trace_id: "invalid-action-hash".to_string(),
            trace_length: 1,
            sequence: 1,
            runtime_event_count: 2,
            source_sequence: 2,
            delegation_depth_limit: 4,
            authority: authority.public_key()?.id(),
            event: ObservationEvent::Evaluate {
                receipt: Box::new(receipt(
                    &authority,
                    "cap-trace-1",
                    Decision::Allow,
                    1,
                    true,
                )?),
                receipt_time: 1,
                seen_epoch: 0,
                revocation_subject_ids: vec!["cap-trace-1".to_string()],
                revocation_source_id: None,
                request_id: "trace-request-1".to_string(),
                admission_sequence: 1,
                delegation_depth: 0,
                revocation_admitted: true,
            },
        },
    };
    Ok(TraceFixture {
        ndjson: encode_observations(&[observation])?,
        receipt_keys: receipt_pins(&[&authority])?,
    })
}

fn trace(
    allow_after_revoke: bool,
    revoked_capability_id: &str,
    trace_id: &str,
) -> Result<TraceFixture, TraceError> {
    let authority = authority();
    let capability_id = "cap-trace-child";
    let mut observations = Vec::new();
    observations.push(Observation {
        body: ObservationBody {
            schema: TRACE_OBSERVATION_SCHEMA.to_string(),
            trace_id: trace_id.to_string(),
            trace_length: 3,
            sequence: 1,
            runtime_event_count: 5,
            source_sequence: 2,
            delegation_depth_limit: 4,
            authority: authority.public_key()?.id(),
            event: ObservationEvent::Evaluate {
                receipt: Box::new(receipt(
                    &authority,
                    capability_id,
                    Decision::Allow,
                    1,
                    false,
                )?),
                receipt_time: 1,
                seen_epoch: 0,
                revocation_subject_ids: vec![
                    capability_id.to_string(),
                    "cap-trace-parent".to_string(),
                ],
                revocation_source_id: None,
                request_id: "trace-request-1".to_string(),
                admission_sequence: 1,
                delegation_depth: 1,
                revocation_admitted: true,
            },
        },
    });
    observations.push(Observation {
        body: ObservationBody {
            schema: TRACE_OBSERVATION_SCHEMA.to_string(),
            trace_id: trace_id.to_string(),
            trace_length: 3,
            sequence: 2,
            runtime_event_count: 5,
            source_sequence: 3,
            delegation_depth_limit: 4,
            authority: authority.public_key()?.id(),
            event: ObservationEvent::Revoke {
                capability_id: revoked_capability_id.to_string(),
                epoch: 2,
            },
        },
    });
    observations.push(Observation {
        body: ObservationBody {
            schema: TRACE_OBSERVATION_SCHEMA.to_string(),
            trace_id: trace_id.to_string(),
            trace_length: 3,
            sequence: 3,
            runtime_event_count: 5,
            source_sequence: 5,
            delegation_depth_limit: 4,
            authority: authority.public_key()?.id(),
            event: ObservationEvent::Evaluate {
                receipt: Box::new(receipt(
                    &authority,
                    capability_id,
                    if allow_after_revoke {
                        Decision::Allow
                    } else {
                        Decision::Deny {
                            reason: "capability revoked".to_string(),
                            guard: "revocation_store".to_string(),
                        }
                    },
                    3,
                    false,
                )?),
                receipt_time: 3,
                seen_epoch: 2,
                revocation_subject_ids: vec![
                    capability_id.to_string(),
                    "cap-trace-parent".to_string(),
                ],
                revocation_source_id: Some(revoked_capability_id.to_string()),
                request_id: "trace-request-3".to_string(),
                admission_sequence: 4,
                delegation_depth: 1,
                revocation_admitted: allow_after_revoke,
            },
        },
    });

    Ok(TraceFixture {
        ndjson: encode_observations(&observations)?,
        receipt_keys: receipt_pins(&[&authority])?,
    })
}

pub fn receipt(
    authority: &dyn Signer,
    capability_id: &str,
    decision: Decision,
    nonce: u64,
    invalid_action_hash: bool,
) -> Result<ChioReceipt, TraceError> {
    let mut action = ToolCallAction::from_parameters(serde_json::json!({"nonce": nonce}))?;
    if invalid_action_hash {
        action.parameter_hash = "0".repeat(64);
    }
    Ok(ChioReceipt::sign(
        ChioReceiptBody {
            id: format!("trace-receipt-{nonce}"),
            timestamp: 1_700_000_000 + nonce,
            capability_id: capability_id.to_string(),
            tool_server: "conformance".to_string(),
            tool_name: "echo".to_string(),
            action,
            decision: Some(decision),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: Vec::new(),
            content_hash: chio_core_types::sha256_hex(b"trace-output"),
            policy_hash: chio_core_types::sha256_hex(b"trace-policy"),
            evidence: Vec::new(),
            metadata: Some(serde_json::json!({
                "receipt_context": {
                    "request_id": format!("trace-request-{nonce}")
                }
            })),
            trust_level: TrustLevel::Mediated,
            tenant_id: None,
            signer: authority.public_key()?.id(),
            subject: None,
        },
        authority,
    )?)
}
