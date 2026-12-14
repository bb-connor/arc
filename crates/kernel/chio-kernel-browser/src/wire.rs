//! Browser JSON records. A Serde struct alone also accepts positional arrays.
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use chio_core_types::{
    canonical::JsonObject,
    capability::{attenuation::ScopeHash, features::CapabilityNegotiation, token::CapabilityToken},
    crypto::KeyId,
    receipt::body::ChioReceiptBody,
};
use chio_kernel_core::{PortableToolCallRequest, VerifiedCapability};
use serde::{Deserialize, Deserializer, Serialize};

// Use the same field list for both directions. JsonObject passes the original
// map to Serde, preserving duplicate-member diagnostics and unsigned arguments.
macro_rules! input_record {
    ($(#[$meta:meta])* $name:ident { $($(#[$attr:meta])* $field:ident : $ty:ty),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Serialize)]
        pub struct $name { $($(#[$attr])* pub $field: $ty,)* }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Fields { $($(#[$attr])* $field: $ty,)* }
                let JsonObject(fields) = JsonObject::<Fields>::deserialize(de)?;
                Ok(Self { $($field: fields.$field,)* })
            }
        }
    };
}

fn optional_peer<'de, D: Deserializer<'de>>(
    de: D,
) -> Result<Option<CapabilityNegotiation>, D::Error> {
    Ok(Option::<JsonObject<CapabilityNegotiation>>::deserialize(de)?.map(|peer| peer.0))
}

input_record! {
    /// Request identity is supplied only after checking the subject proof.
    ToolCallRequestJson {
        request_id: String,
        tool_name: String,
        server_id: String,
        arguments: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        governed_intent: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_token: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        approval_tokens: Vec<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        threshold_approval_proposal: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        supplemental_authorization: Option<serde_json::Value>,
    }
}

impl ToolCallRequestJson {
    pub(crate) fn has_unsupported_authorization_extensions(&self) -> bool {
        self.governed_intent.is_some()
            || self.approval_token.is_some()
            || !self.approval_tokens.is_empty()
            || self.threshold_approval_proposal.is_some()
            || self.supplemental_authorization.is_some()
    }

    pub(crate) fn into_proven_request(self, subject: KeyId) -> PortableToolCallRequest {
        PortableToolCallRequest {
            request_id: self.request_id,
            tool_name: self.tool_name,
            server_id: self.server_id,
            agent_id: subject.to_hex(),
            arguments: self.arguments,
        }
    }
}

input_record! {
    /// Missing proof fields receive a distinct binding error before evaluation.
    EvaluateRequestJson {
        request: ToolCallRequestJson,
        capability: CapabilityToken,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subject_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller_proof: Option<String>,
        #[serde(default)]
        session_filesystem_roots: Option<Vec<String>>,
        #[serde(default, deserialize_with = "optional_peer")]
        peer_capabilities: Option<CapabilityNegotiation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        direct_root_capability: Option<CapabilityToken>,
        #[serde(default)]
        capability_trust_roots: BTreeMap<KeyId, ScopeHash>,
        #[serde(default)]
        parent_budget_snapshots: Vec<ParentBudgetSnapshotJson>,
    }
}

input_record! {
    ParentBudgetSnapshotJson {
        parent_token_id: String,
        parent_share_bps: u16,
        #[serde(default)]
        admitted_children: Vec<AdmittedChildBudgetJson>,
    }
}

input_record! {
    AdmittedChildBudgetJson {
        child_token_id: String,
        share_bps: u16,
    }
}

input_record! {
    /// The public signing path requires the exact evaluated content preimage.
    /// The explicit relay accepts a trusted upstream body without that preimage.
    SignReceiptRequestJson {
        body: ChioReceiptBody,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        canonical_content: Option<Vec<u8>>,
    }
}

input_record! {
    VerifyCapabilityRequestJson {
        token: CapabilityToken,
        #[serde(default, deserialize_with = "optional_peer")]
        peer_capabilities: Option<CapabilityNegotiation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        direct_root_capability: Option<CapabilityToken>,
        #[serde(default)]
        capability_trust_roots: BTreeMap<KeyId, ScopeHash>,
        #[serde(default)]
        parent_budget_snapshots: Vec<ParentBudgetSnapshotJson>,
    }
}

/// The inner capability verdict is diagnostic. This adapter never authorizes execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationVerdictJson {
    pub verdict: String,
    pub capability_verdict: String,
    pub reason: Option<String>,
    pub authorized: bool,
    pub authorization_basis: String,
    pub guards_evaluated: bool,
    pub matched_grant_index: Option<usize>,
    pub subject_key_id: Option<String>,
    pub issuer_key_id: Option<String>,
    pub capability_id: Option<String>,
    pub evaluated_at: Option<u64>,
}

impl EvaluationVerdictJson {
    pub(crate) fn from_core(value: chio_kernel_core::EvaluationVerdict) -> Self {
        use chio_kernel_core::Verdict;
        let (verdict, capability_verdict, basis, reason) = match value.verdict {
            Verdict::Allow => (
                "pending_approval",
                "allow",
                "capability_only",
                Some("capability-only browser evaluation requires a mediated prevent receipt before execution".to_string()),
            ),
            Verdict::Deny => ("deny", "deny", "denied", value.reason),
            Verdict::PendingApproval => ("pending_approval", "pending_approval", "pending_approval", value.reason),
        };
        let verified = value.verified.as_ref();
        Self {
            verdict: verdict.into(),
            capability_verdict: capability_verdict.into(),
            reason,
            authorized: false,
            authorization_basis: basis.into(),
            guards_evaluated: false,
            matched_grant_index: value.matched_grant_index,
            subject_key_id: verified.map(|v| v.subject().to_hex()),
            issuer_key_id: verified.map(|v| v.issuer().to_hex()),
            capability_id: verified.map(|v| v.id().to_string()),
            evaluated_at: verified.map(VerifiedCapability::evaluated_at),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityVerificationJson {
    pub id: String,
    pub subject_key_id: String,
    pub issuer_key_id: String,
    pub scope: chio_core_types::capability::scope::ChioScope,
    pub issued_at: u64,
    pub expires_at: u64,
    pub evaluated_at: u64,
}

impl From<VerifiedCapability> for CapabilityVerificationJson {
    fn from(value: VerifiedCapability) -> Self {
        Self {
            id: value.id().to_string(),
            subject_key_id: value.subject().to_hex(),
            issuer_key_id: value.issuer().to_hex(),
            scope: value.scope().clone(),
            issued_at: value.issued_at(),
            expires_at: value.expires_at(),
            evaluated_at: value.evaluated_at(),
        }
    }
}

/// Signature verification under a pinned Receipt key. Failures return a binding error.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReceiptResultJson {
    pub verification: String,
    pub signer_key_id: String,
    pub receipt_id: String,
    pub receipt_id_valid: bool,
    pub decision: String,
    pub receipt_kind: String,
    pub boundary_class: String,
    pub result: String,
    pub authorized: bool,
    pub parameter_hash_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindingError {
    pub code: String,
    pub message: String,
}

impl BindingError {
    pub(crate) fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }
}
