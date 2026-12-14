//! Provider-native adapter that mediates Anthropic Messages API tool-use
//! traffic through the Chio kernel. Pinned upstream API version:
//! `anthropic-version: 2023-06-01` (see [`transport::ANTHROPIC_VERSION`]).
//!
//! The adapter is a mediation gateway: [`AnthropicAdapter::send_messages`]
//! forwards a native `messages.create` request body to
//! `https://api.anthropic.com/v1/messages` over the shared HTTP transport with
//! `x-api-key` plus `anthropic-version` headers, then
//! [`lift_batch`](AnthropicAdapter::lift_batch) lifts every `tool_use` content
//! block in the response into a [`chio_tool_call_fabric::ToolInvocation`].
//! [`lower_tool_result_block`](AnthropicAdapter::lower_tool_result_block) lowers
//! a kernel verdict back into the `tool_result` block returned on the next
//! turn, and [`gate_sse_stream`](AnthropicAdapter::gate_sse_stream) gates the
//! streaming path.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod loaded_weights;
pub mod manifest;
pub mod native;
pub mod transport;

use std::sync::Arc;

use chio_provider_adapter_core::http::map_transport_error;
use chio_tool_call_fabric::{
    ProviderError, ProviderId, ProviderRequest, ToolInvocation, VerdictResult,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use adapter::streaming::GatedSseStream;
pub use manifest::AnthropicServerToolGate;
pub use native::{ToolResultBlock, ToolUseBlock};
pub use transport::{
    anthropic_transport, anthropic_transport_from_env, AuthScheme, HttpTransport, MockTransport,
    Transport, ANTHROPIC_MESSAGES_PATH, ANTHROPIC_VERSION, COMPUTER_USE_BETA,
};

/// Provider label used in transport-failure messages.
const PROVIDER_LABEL: &str = "Anthropic";

/// Configuration for the Anthropic Messages adapter.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnthropicAdapterConfig {
    /// Stable identifier for this adapter instance.
    pub server_id: String,
    /// Human-readable name surfaced in logs and the manifest.
    pub server_name: String,
    /// Adapter version string (independent of the upstream API version).
    pub server_version: String,
    /// Manifest signer selected by the operator for this server.
    pub signer: chio_core::KeyId,
    /// Provider selected by the operator, independent of the manifest.
    pub provider: ProviderId,
    /// Pinned upstream API version, always [`ANTHROPIC_VERSION`].
    pub api_version: String,
    /// Anthropic workspace identifier (populates
    /// [`chio_tool_call_fabric::Principal::AnthropicWorkspace`] on every
    /// emitted [`chio_tool_call_fabric::ProvenanceStamp`]).
    pub workspace_id: String,
}

impl AnthropicAdapterConfig {
    /// Construct a configuration with the API version pinned to
    /// [`ANTHROPIC_VERSION`]. Other fields are passed through verbatim.
    pub fn new(
        server_id: impl Into<String>,
        server_name: impl Into<String>,
        server_version: impl Into<String>,
        signer: chio_core::KeyId,
        workspace_id: impl Into<String>,
    ) -> Self {
        Self {
            server_id: server_id.into(),
            server_name: server_name.into(),
            server_version: server_version.into(),
            signer,
            provider: ProviderId::Anthropic,
            api_version: ANTHROPIC_VERSION.to_string(),
            workspace_id: workspace_id.into(),
        }
    }

    fn matches_provider(&self) -> bool {
        self.provider == ProviderId::Anthropic && self.api_version == ANTHROPIC_VERSION
    }
}

/// Keep the exact configuration admitted with this registry snapshot.
#[derive(Clone)]
struct ManifestAdmission {
    config: AnthropicAdapterConfig,
    registry: chio_manifest::VerifiedManifestRegistry,
}

/// Adapter handle.
#[derive(Clone)]
pub struct AnthropicAdapter {
    config: AnthropicAdapterConfig,
    transport: Arc<dyn Transport>,
    server_tool_gate: AnthropicServerToolGate,
    admission: Option<ManifestAdmission>,
}

impl AnthropicAdapter {
    /// Build a transport and projection adapter without tool admission.
    pub fn new(config: AnthropicAdapterConfig, transport: Arc<dyn Transport>) -> Self {
        Self {
            config,
            transport,
            server_tool_gate: AnthropicServerToolGate::deny_all(),
            admission: None,
        }
    }

    /// Project an unsigned description into a local server-tool allowlist.
    /// Only a verified registry can supply the sidecar required to lift a call.
    pub fn new_with_manifest(
        config: AnthropicAdapterConfig,
        transport: Arc<dyn Transport>,
        manifest: &chio_manifest::ToolManifest,
    ) -> Result<Self, AnthropicAdapterError> {
        Ok(Self {
            config,
            transport,
            server_tool_gate: AnthropicServerToolGate::from_manifest(manifest)?,
            admission: None,
        })
    }

    /// Build an adapter from a registry that has authenticated the publisher,
    /// operator policy, and runtime topology for every exposed tool.
    pub fn new_with_registry(
        config: AnthropicAdapterConfig,
        transport: Arc<dyn Transport>,
        registry: &chio_manifest::VerifiedManifestRegistry,
    ) -> Result<Self, AnthropicAdapterError> {
        let manifest = registry
            .verified_manifest(&config.server_id)
            .map(|signed| &signed.manifest)
            .ok_or_else(|| AnthropicAdapterError::RegistryManifestUnavailable {
                server_id: config.server_id.clone(),
            })?;
        if !config.matches_provider()
            || manifest.server_id != config.server_id
            || manifest.name != config.server_name
            || manifest.version != config.server_version
            || manifest.signer != config.signer
        {
            return Err(AnthropicAdapterError::ConfigManifestMismatch {
                server_id: config.server_id.clone(),
            });
        }
        Ok(Self {
            admission: Some(ManifestAdmission {
                config: config.clone(),
                registry: registry.clone(),
            }),
            config,
            transport,
            server_tool_gate: AnthropicServerToolGate::from_manifest(manifest)?,
        })
    }

    fn require_current_config(&self) -> Result<(), ProviderError> {
        if !self.config.matches_provider()
            || self
                .admission
                .as_ref()
                .is_some_and(|admitted| admitted.config != self.config)
        {
            return Err(ProviderError::Malformed(
                "Anthropic adapter configuration does not match its provider or admission".into(),
            ));
        }
        Ok(())
    }

    /// Provider identifier for this adapter.
    pub fn provider(&self) -> ProviderId {
        ProviderId::Anthropic
    }

    /// Pinned upstream API version (always [`ANTHROPIC_VERSION`]).
    pub fn api_version(&self) -> &str {
        &self.config.api_version
    }

    /// Borrow the configuration.
    pub fn config(&self) -> &AnthropicAdapterConfig {
        &self.config
    }

    /// Borrow the transport handle.
    pub fn transport(&self) -> &Arc<dyn Transport> {
        &self.transport
    }

    /// Borrow the manifest-derived server-tool gate.
    pub fn server_tool_gate(&self) -> &AnthropicServerToolGate {
        &self.server_tool_gate
    }

    pub(crate) fn bridge_security_for_tool(
        &self,
        tool_name: &str,
    ) -> Option<chio_manifest::BridgeSecurityMetadata> {
        self.require_current_config().ok()?;
        let registry = &self.admission.as_ref()?.registry;
        if chio_manifest::ServerTool::from_anthropic_wire_name(tool_name).is_some() {
            registry.bridge_security_for_server_tool(&self.config.server_id, tool_name)
        } else {
            registry.bridge_security(&self.config.server_id, tool_name)
        }
    }

    /// Forward a native `messages.create` request to the upstream Anthropic
    /// endpoint and lift the tool-use blocks in the response.
    ///
    /// `request_body` is the Messages API JSON body
    /// (`{ model, messages, tools, max_tokens, .. }`). It is POSTed to
    /// [`ANTHROPIC_MESSAGES_PATH`] over the configured transport with the
    /// `x-api-key` and `anthropic-version` headers; a non-2xx status, timeout,
    /// or transport failure is mapped into the fabric [`ProviderError`]
    /// taxonomy and fails closed. On success the response body is handed to
    /// [`lift_batch`](Self::lift_batch).
    pub async fn send_messages(
        &self,
        request_body: &[u8],
    ) -> Result<Vec<ToolInvocation>, ProviderError> {
        let response = self.post_messages(request_body).await?;
        self.lift_batch(ProviderRequest(response.body))
    }

    /// Forward a streaming `messages.create` request and gate the SSE response.
    ///
    /// The request is POSTed to [`ANTHROPIC_MESSAGES_PATH`]; the buffered
    /// `text/event-stream` body is then run through
    /// [`gate_sse_stream`](Self::gate_sse_stream) with the supplied evaluator so
    /// every buffered `tool_use` block is gated at `content_block_stop` before
    /// any bytes are released.
    pub async fn send_messages_stream<F>(
        &self,
        request_body: &[u8],
        evaluate: F,
    ) -> Result<GatedSseStream, ProviderError>
    where
        F: FnMut(&ToolInvocation) -> Result<VerdictResult, ProviderError>,
    {
        self.require_current_config()?;
        let body = self
            .transport
            .post_sse(ANTHROPIC_MESSAGES_PATH, request_body)
            .await
            .map_err(|error| map_transport_error(PROVIDER_LABEL, error))?;
        self.gate_sse_stream(&body, evaluate)
    }

    /// Perform the raw upstream POST and return the buffered response, mapping
    /// any transport failure into the fabric error taxonomy.
    async fn post_messages(
        &self,
        request_body: &[u8],
    ) -> Result<transport::HttpResponse, ProviderError> {
        self.require_current_config()?;
        self.transport
            .post_json(ANTHROPIC_MESSAGES_PATH, request_body)
            .await
            .map_err(|error| map_transport_error(PROVIDER_LABEL, error))
    }

    /// Whether this build was compiled with the `computer-use` cargo
    /// feature. Surfaced here so callers can refuse to start a session that
    /// requests server tools without the feature flag set, without having
    /// to thread `cfg` macros through their own code.
    pub fn computer_use_enabled() -> bool {
        cfg!(feature = "computer-use")
    }
}

impl chio_provider_adapter_core::Provider for AnthropicAdapter {
    fn provider_id(&self) -> ProviderId {
        self.provider()
    }

    fn api_version(&self) -> &str {
        self.api_version()
    }
}

/// Adapter-local error taxonomy.
#[derive(Debug, Error)]
pub enum AnthropicAdapterError {
    /// Bubbled up from the shared HTTP transport layer.
    #[error(transparent)]
    Transport(#[from] transport::HttpTransportError),
    /// The upstream response could not be lifted into the canonical fabric
    /// types.
    #[error(transparent)]
    Provider(#[from] ProviderError),
    /// The `computer-use` cargo feature is required but not enabled.
    #[error("server-tool surface requires the `computer-use` cargo feature")]
    ComputerUseFeatureDisabled,
    /// Raised when the manifest used to build the server-tool gate is invalid.
    #[error(transparent)]
    Manifest(#[from] chio_manifest::ManifestError),
    /// The configured server has no admitted signed manifest.
    #[error("verified manifest registry has no Anthropic server {server_id}")]
    RegistryManifestUnavailable { server_id: String },
    /// Runtime configuration must identify the exact admitted publisher.
    #[error("Anthropic adapter config does not match admitted manifest for {server_id}")]
    ConfigManifestMismatch { server_id: String },
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use chio_core::{AuthorityRole, Keypair, RoleSigner};
    use chio_manifest::VerifiedManifestRegistry;
    use chio_tool_call_fabric::{ProviderAdapter, ReceiptId, ToolResult};

    const SERVER: &str = "anthropic-1";

    fn manifest() -> chio_manifest::ToolManifest {
        chio_manifest::ToolManifest {
            schema: chio_manifest::TOOL_MANIFEST_SCHEMA.to_string(),
            server_id: "anthropic-1".to_string(),
            name: "Anthropic Messages".to_string(),
            description: None,
            version: "0.1.0".to_string(),
            tools: vec![chio_manifest::ToolDefinition {
                name: "get_weather".to_string(),
                description: "Get weather".to_string(),
                input_schema: serde_json::json!({"type": "object"}),
                output_schema: None,
                pricing: None,
                annotations: chio_manifest::ToolAnnotations {
                    read_only: true,
                    destructive: false,
                    idempotent: false,
                    requires_approval: false,
                },
                latency_hint: None,
                flow: None,
            }],
            server_tools: Vec::new(),
            required_permissions: None,
            signer: Keypair::from_seed(&[17; 32]).public_key().id(),
        }
    }

    fn registry() -> VerifiedManifestRegistry {
        let key = Keypair::from_seed(&[17; 32]);
        let registered_key = key.public_key();
        let signer = RoleSigner::new(AuthorityRole::Manifest, Arc::new(key));
        let signed = chio_manifest::sign_manifest(&manifest(), &signer)
            .expect("sign explicit Anthropic unit manifest");
        let mut registry = VerifiedManifestRegistry::default();
        registry
            .register_public_only(
                signed,
                SERVER,
                &registered_key,
                chio_manifest::RuntimeToolTopology::remote(),
            )
            .expect("admit explicit Anthropic unit manifest");
        registry
    }

    fn registry_adapter(transport: Arc<dyn Transport>) -> AnthropicAdapter {
        AnthropicAdapter::new_with_registry(config(), transport, &registry())
            .expect("build registry-backed Anthropic unit adapter")
    }

    fn config() -> AnthropicAdapterConfig {
        AnthropicAdapterConfig::new(
            SERVER,
            "Anthropic Messages",
            "0.1.0",
            Keypair::from_seed(&[17; 32]).public_key().id(),
            "wks_test",
        )
    }

    #[test]
    fn config_pins_api_version() {
        let cfg = config();
        assert_eq!(cfg.api_version, ANTHROPIC_VERSION);
        assert_eq!(cfg.api_version, "2023-06-01");
    }

    #[test]
    fn adapter_reports_provider_and_pin() {
        let cfg = config();
        let transport = transport::MockTransport::new();
        let adapter = AnthropicAdapter::new(cfg, Arc::new(transport));
        assert_eq!(adapter.provider(), ProviderId::Anthropic);
        assert_eq!(adapter.api_version(), "2023-06-01");
    }

    #[test]
    fn config_round_trips_canonical_json() {
        let cfg = config();
        let bytes = serde_json::to_vec(&cfg).unwrap();
        let back: AnthropicAdapterConfig = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(cfg, back);
        for field in ["provider", "signer"] {
            let mut incomplete = serde_json::to_value(&cfg).unwrap();
            incomplete.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<AnthropicAdapterConfig>(incomplete).is_err());
        }
        let mut extra = serde_json::to_value(&cfg).unwrap();
        extra["public_key"] = serde_json::json!("unexpected");
        assert!(serde_json::from_value::<AnthropicAdapterConfig>(extra).is_err());
    }
    #[test]
    fn computer_use_flag_matches_cfg() {
        // Whatever the cargo feature is set to in this build, the helper
        // must reflect it. Both branches are covered: the gate-check builds
        // the crate with and without `--features computer-use`.
        assert_eq!(
            AnthropicAdapter::computer_use_enabled(),
            cfg!(feature = "computer-use")
        );
    }

    fn tool_use_response() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "id": "msg_01outbound",
            "type": "message",
            "role": "assistant",
            "content": [{
                "type": "tool_use",
                "id": "toolu_weather_1",
                "name": "get_weather",
                "input": { "location": "Paris" }
            }]
        }))
        .unwrap()
    }

    const STREAM: &[u8] = br#"event: message_start
data: {"type":"message_start","message":{"content":[]}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_weather_1","name":"get_weather","input":{}}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_stop
data: {"type":"message_stop"}

"#;

    // No tool lookup runs for this stream, so its release needs an entry check.
    const EMPTY_STREAM: &[u8] =
        b"event: message_start\ndata: {}\n\nevent: message_stop\ndata: {}\n\n";

    fn allow() -> VerdictResult {
        VerdictResult::Allow {
            redactions: vec![],
            receipt_id: ReceiptId("rcpt_weather".into()),
        }
    }

    fn pending_result() -> ToolResult {
        ToolResult(br#"{"tool_use_id":"toolu_weather_1","content":"sunny"}"#.to_vec())
    }

    #[tokio::test]
    async fn verified_manifest_matches_configured_provider() {
        let registry = registry();
        let mock = Arc::new(MockTransport::new());
        let adapter =
            AnthropicAdapter::new_with_registry(config(), mock.clone(), &registry).unwrap();
        let invocation = adapter
            .lift(ProviderRequest(tool_use_response()))
            .await
            .unwrap();
        assert_eq!(invocation.provider, ProviderId::Anthropic);
        assert_eq!(invocation.provenance.provider, adapter.config().provider);
        assert_eq!(
            registry.verified_manifest(SERVER).unwrap().manifest.signer,
            adapter.config().signer
        );
        let metadata = invocation.bridge_security.as_ref().unwrap();
        assert_eq!(metadata.server_id(), Some(SERVER));
        assert_eq!(metadata.tool_name(), Some("get_weather"));
        assert!(metadata.has_registry_coordinates());
        registry
            .validate_bridge_security(SERVER, "get_weather", metadata)
            .unwrap();

        mock.push_response(transport::HttpResponse::new(
            200,
            STREAM,
            Some("text/event-stream".into()),
        ));
        let mut evaluations = 0;
        let gated = adapter
            .send_messages_stream(b"{}", |call| {
                evaluations += 1;
                assert_eq!(call.bridge_security.as_ref(), Some(metadata));
                Ok(allow())
            })
            .await
            .unwrap();
        assert_eq!(mock.calls().len(), 1);
        assert_eq!(evaluations, 1);
        assert_eq!(gated.bytes, STREAM);
        assert!(adapter.lower(allow(), pending_result()).await.is_ok());
        assert!(adapter
            .lower_tool_result_block("toolu_weather_1", allow(), ToolResult(b"{}".to_vec()))
            .is_ok());
    }

    #[tokio::test]
    async fn manifest_signer_or_provider_substitution_is_refused() {
        let registry = registry();
        let mock = Arc::new(MockTransport::new());
        let accepted = config();
        let mut wrong_signer = accepted.clone();
        wrong_signer.signer = Keypair::from_seed(&[18; 32]).public_key().id();
        let mut wrong_provider = accepted.clone();
        wrong_provider.provider = ProviderId::Gemini;
        for wrong in [&wrong_signer, &wrong_provider] {
            assert!(matches!(
                AnthropicAdapter::new_with_registry(wrong.clone(), mock.clone(), &registry),
                Err(AnthropicAdapterError::ConfigManifestMismatch { .. })
            ));
        }

        let mut changed_workspace = accepted.clone();
        changed_workspace.workspace_id = "other-workspace".into();
        for replaced in [wrong_signer, wrong_provider, changed_workspace] {
            let mut adapter =
                AnthropicAdapter::new_with_registry(accepted.clone(), mock.clone(), &registry)
                    .unwrap();
            adapter.config = replaced;
            assert!(adapter.bridge_security_for_tool("get_weather").is_none());
            assert!(adapter
                .lift_batch(ProviderRequest(tool_use_response()))
                .is_err());
            assert!(adapter
                .lift(ProviderRequest(tool_use_response()))
                .await
                .is_err());
            assert!(adapter
                .lower_tool_result_block("toolu_weather_1", allow(), ToolResult(b"{}".to_vec()))
                .is_err());
            assert!(adapter.lower(allow(), pending_result()).await.is_err());
            assert!(adapter.send_messages(b"{}").await.is_err());
            let mut evaluations = 0;
            let mut evaluate = |_: &ToolInvocation| {
                evaluations += 1;
                Ok(allow())
            };
            assert!(adapter.gate_sse_stream(STREAM, &mut evaluate).is_err());
            assert!(adapter
                .gate_sse_stream(EMPTY_STREAM, &mut evaluate)
                .is_err());
            assert!(adapter
                .send_messages_stream(b"{}", &mut evaluate)
                .await
                .is_err());
            assert_eq!(evaluations, 0);
            assert!(mock.calls().is_empty());
        }
    }

    #[test]
    fn unsigned_descriptions_cannot_admit_calls() {
        let mock = Arc::new(MockTransport::new());
        let mut description = manifest();
        description
            .server_tools
            .push(chio_manifest::ServerTool::Bash);
        let unsigned =
            AnthropicAdapter::new_with_manifest(config(), mock.clone(), &description).unwrap();
        assert_eq!(
            unsigned.server_tool_gate().allowed(),
            &[chio_manifest::ServerTool::Bash]
        );
        assert!(unsigned.bridge_security_for_tool("bash_20241022").is_none());
        for adapter in [unsigned, AnthropicAdapter::new(config(), mock)] {
            assert!(adapter.bridge_security_for_tool("get_weather").is_none());
            assert!(adapter
                .lift_batch(ProviderRequest(tool_use_response()))
                .is_err());
            let mut evaluations = 0;
            assert!(adapter
                .gate_sse_stream(STREAM, |_| {
                    evaluations += 1;
                    Ok(allow())
                })
                .is_err());
            assert_eq!(evaluations, 0);
            let projected = adapter
                .gate_sse_stream(EMPTY_STREAM, |_| Ok(allow()))
                .unwrap();
            assert_eq!(projected.bytes, EMPTY_STREAM);
            assert!(projected.invocations.is_empty());
        }
    }

    #[tokio::test]
    async fn send_messages_posts_and_lifts() {
        let mock = Arc::new(transport::MockTransport::new());
        mock.push_json_response(tool_use_response());
        let adapter = registry_adapter(mock.clone());

        let request = b"{\"model\":\"claude\",\"messages\":[]}";
        let invocations = adapter.send_messages(request).await.unwrap();

        // The lifted invocation came back from the real outbound parse path.
        assert_eq!(invocations.len(), 1);
        assert_eq!(invocations[0].tool_name, "get_weather");
        assert_eq!(invocations[0].provenance.request_id, "toolu_weather_1");

        // The adapter posted the request body to the Messages path.
        let calls = mock.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].path, ANTHROPIC_MESSAGES_PATH);
        assert_eq!(calls[0].body, request);
    }

    #[tokio::test]
    async fn send_messages_maps_upstream_status() {
        let mock = Arc::new(transport::MockTransport::new());
        mock.push_error(transport::HttpTransportError::Status { code: 429 });
        let adapter = AnthropicAdapter::new(config(), mock);

        let error = adapter
            .send_messages(b"{}")
            .await
            .expect_err("a 429 must fail closed");
        assert!(matches!(error, ProviderError::RateLimited { .. }));
    }

    #[tokio::test]
    async fn send_messages_timeout_fails_closed() {
        let mock = Arc::new(transport::MockTransport::new());
        mock.push_error(transport::HttpTransportError::Timeout {
            timeout_ms: 60_000,
            source: Box::new(std::io::Error::from(std::io::ErrorKind::TimedOut)),
        });
        let adapter = AnthropicAdapter::new(config(), mock);

        let error = adapter
            .send_messages(b"{}")
            .await
            .expect_err("a timeout must fail closed");
        assert!(matches!(
            error,
            ProviderError::TransportTimeout { ms: 60_000, .. }
        ));
    }

    #[tokio::test]
    async fn send_messages_exhausted_mock_fails_closed() {
        let mock = Arc::new(transport::MockTransport::new());
        let adapter = AnthropicAdapter::new(config(), mock);

        let error = adapter
            .send_messages(b"{}")
            .await
            .expect_err("an empty mock script must fail closed");
        // An exhausted mock surfaces through the transport-error mapping as a
        // malformed upstream payload rather than a silent empty success.
        assert!(matches!(error, ProviderError::Transport { .. }));
    }
}
