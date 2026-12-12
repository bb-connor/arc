#![forbid(unsafe_code)]

mod artifacts;
mod claims;
mod evidence;
mod interop;
mod policy;
mod protocols;

pub use interop::{
    agent_web_passport_scope_sha256, registered_source_protocol_ids, verify_agent_web_interop,
    verify_agent_web_interop_with_trust, verify_agent_web_interop_with_trust_and_consume_replays,
    verify_agent_web_interop_with_trust_and_consume_replays_if_report_matches,
    AgentWebClaimEvidence, AgentWebInteropBundle, AgentWebInteropReport, AgentWebProjectionResult,
    AgentWebReplayEntry, AgentWebReplayScope, AgentWebReplayStore, AgentWebReplayStoreError,
    AgentWebVerifierTrust, InMemoryAgentWebReplayStore, AGENT_WEB_REPLAY_SCOPE_HEX_LENGTH,
    DEFAULT_AGENT_WEB_REPLAY_GLOBAL_CAPACITY, DEFAULT_AGENT_WEB_REPLAY_PER_SCOPE_CAPACITY,
    MAX_STANDARD_WEBHOOK_ID_BYTES,
};
use interop::{claim_failed, validate_standard_webhook_id};
