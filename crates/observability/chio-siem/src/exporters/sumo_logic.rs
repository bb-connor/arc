//! Sumo Logic HTTP Source exporter for Chio receipts.
//!
//! Sends batches of Chio receipts to a Sumo Logic collector's HTTP Source URL.
//! Authentication is embedded in the URL token itself (no separate auth
//! header). The exporter supports three on-the-wire formats:
//!
//! - [`SumoLogicFormat::Json`]: newline-delimited JSON, one receipt per line.
//! - [`SumoLogicFormat::Text`]: compact one-line text string per event.
//! - [`SumoLogicFormat::KeyValue`]: Splunk-style `k=v` pairs per event.
//!
//! Metadata headers (`X-Sumo-Category`, `X-Sumo-Name`, `X-Sumo-Host`) attach
//! Sumo Logic metadata for routing and parser selection.
//!
//! Gzip compression is intentionally omitted to avoid adding a `flate2`
//! dependency to `chio-siem`.

use std::time::Duration;

use crate::event::SiemEvent;
use crate::exporter::{ExportError, ExportFuture, Exporter};
use crate::exporters::require_https_endpoint;
use crate::redaction::redact_for_operator_log;
use chio_egress_contract::{
    client_builder_with_contract, send_with_contract, ContractClient, HttpEgressContract,
};

/// On-the-wire format for the Sumo Logic batch body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SumoLogicFormat {
    /// Newline-delimited JSON, one unsigned sink projection per line.
    #[default]
    Json,
    /// Compact single-line text per event.
    Text,
    /// Splunk-style `key=value` pairs per event.
    KeyValue,
}

/// Configuration for the Sumo Logic exporter.
#[derive(Debug, Clone)]
pub struct SumoLogicConfig {
    /// Sumo Logic HTTP Source collector URL (includes the auth token).
    ///
    /// Must start with `https://`. HTTP is rejected because the URL carries
    /// the collector's secret token.
    pub http_source_url: String,
    /// `X-Sumo-Category` header. Default: `"security/chio"`.
    pub source_category: String,
    /// `X-Sumo-Name` header. Default: `"chio"`.
    pub source_name: String,
    /// Optional `X-Sumo-Host` header. When `None`, falls back to the
    /// `HOSTNAME` environment variable, then to `"unknown"`.
    pub source_host: Option<String>,
    /// On-the-wire format. Default: [`SumoLogicFormat::Json`].
    pub format: SumoLogicFormat,
    /// HTTP request timeout. Default: 30 seconds.
    pub timeout: Duration,
    /// Typed HTTP egress contract enforced before every dispatch and on
    /// every redirect hop. Required in production.
    pub egress_contract: Option<HttpEgressContract>,
}

impl Default for SumoLogicConfig {
    fn default() -> Self {
        Self {
            http_source_url: String::new(),
            source_category: "security/chio".to_string(),
            source_name: "chio".to_string(),
            source_host: None,
            format: SumoLogicFormat::Json,
            timeout: Duration::from_secs(30),
            egress_contract: None,
        }
    }
}

/// SIEM exporter that POSTs Chio receipt batches to a Sumo Logic HTTP Source.
pub struct SumoLogicExporter {
    config: SumoLogicConfig,
    client: ContractClient,
    allow_plaintext: bool,
}

impl SumoLogicExporter {
    /// Create a new `SumoLogicExporter`.
    ///
    /// Returns an error if the HTTP source URL is empty, uses a scheme other
    /// than `https://`, or if the HTTP client cannot be built.
    pub fn new(mut config: SumoLogicConfig) -> Result<Self, ExportError> {
        config.http_source_url = config.http_source_url.trim().to_string();

        if config.http_source_url.is_empty() {
            return Err(ExportError::HttpError(
                "Sumo Logic http_source_url must not be empty".to_string(),
            ));
        }
        // RFC 3986 schemes are case-insensitive; parse the URL and require an
        // exact `https` scheme to prevent `HTTP://` (uppercase) endpoints
        // from bypassing the cleartext check.
        require_https_endpoint(
            &config.http_source_url,
            "Sumo Logic http_source_url must use https:// -- the collector \
             token is embedded in the URL and must not travel over cleartext",
        )?;
        // HttpEgressContract: every Sumo Logic dispatch must run through
        // the typed egress contract.
        let contract = config.egress_contract.as_ref().ok_or_else(|| {
            ExportError::HttpError("Sumo Logic exporter requires an HttpEgressContract".to_string())
        })?;
        contract
            .enforce_url(&config.http_source_url, 0)
            .map_err(|err| {
                ExportError::HttpError(format!("HttpEgressContract rejects Sumo URL: {err}"))
            })?;

        let client = client_builder_with_contract(contract)
            .timeout(config.timeout)
            .build()
            .map_err(|e| ExportError::HttpError(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            config,
            client,
            allow_plaintext: false,
        })
    }

    /// Construct a `SumoLogicExporter` that accepts `http://` URLs. Intended
    /// for integration tests against `wiremock`; do not use in production
    /// because the Sumo Logic collector token is embedded in the URL.
    pub fn new_plaintext_for_tests(mut config: SumoLogicConfig) -> Result<Self, ExportError> {
        config.http_source_url = config.http_source_url.trim().to_string();
        if config.http_source_url.is_empty() {
            return Err(ExportError::HttpError(
                "Sumo Logic http_source_url must not be empty".to_string(),
            ));
        }
        if config.egress_contract.is_none() {
            let url = url::Url::parse(&config.http_source_url).map_err(|e| {
                ExportError::HttpError(format!("invalid Sumo URL for test contract: {e}"))
            })?;
            let host = url.host_str().unwrap_or("localhost");
            let authority = match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            };
            config.egress_contract = Some(HttpEgressContract::permissive_for_tests(&authority));
        }
        let contract = config.egress_contract.as_ref().ok_or_else(|| {
            ExportError::HttpError(
                "Sumo Logic test exporter requires an HttpEgressContract".to_string(),
            )
        })?;
        let client = client_builder_with_contract(contract)
            .timeout(config.timeout)
            .build()
            .map_err(|e| ExportError::HttpError(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            config,
            client,
            allow_plaintext: true,
        })
    }

    fn hostname(&self) -> String {
        if let Some(h) = &self.config.source_host {
            return h.clone();
        }
        std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string())
    }

    fn format_event(&self, event: &SiemEvent) -> Result<String, ExportError> {
        let projection = event.sink_projection();
        match self.config.format {
            SumoLogicFormat::Json => serde_json::to_string(&projection).map_err(|error| {
                ExportError::SerializationError(format!("failed to serialize receipt projection: {error}"))
            }),
            SumoLogicFormat::Text => Ok(format!(
                "ts={} id={} tool_sha256={} tool_server_sha256={} receipt_kind={} boundary_class={} authorized={} decision={} result={} parameter_hash={} payload_included=false original_retrieval_required=true projection_signed=false signature_scope=original_receipt",
                projection.timestamp, projection.event_reference(),
                projection.tool_name_sha256.as_str(), projection.tool_server_sha256.as_str(),
                projection.receipt_kind.as_str(), projection.boundary_class.as_str(),
                projection.authorized, projection.decision_label(), projection.result_label(),
                projection.parameter_hash.as_ref().map(|hash| hash.as_str()).unwrap_or("absent"),
            )),
            SumoLogicFormat::KeyValue => Ok(format!(
                "receipt_id={} timestamp={} tool_sha256={} tool_server_sha256={} capability_sha256={} receipt_kind={} boundary_class={} authorized={} decision={} result=\"{}\" parameter_hash={} payload_included=false original_retrieval_required=true projection_signed=false signature_scope=original_receipt",
                projection.event_reference(), projection.timestamp,
                projection.tool_name_sha256.as_str(), projection.tool_server_sha256.as_str(),
                projection.capability_id_sha256.as_str(), projection.receipt_kind.as_str(),
                projection.boundary_class.as_str(), projection.authorized,
                projection.decision_label(), projection.result_label(),
                projection.parameter_hash.as_ref().map(|hash| hash.as_str()).unwrap_or("absent"),
            )),
        }
    }

    fn build_body(&self, events: &[SiemEvent]) -> Result<String, ExportError> {
        let mut out = String::new();
        for event in events {
            out.push_str(&self.format_event(event)?);
            out.push('\n');
        }
        Ok(out)
    }

    fn content_type(&self) -> &'static str {
        match self.config.format {
            SumoLogicFormat::Json => "application/json",
            SumoLogicFormat::Text | SumoLogicFormat::KeyValue => "text/plain",
        }
    }
}

impl Exporter for SumoLogicExporter {
    fn name(&self) -> &str {
        "sumo-logic"
    }

    fn export_batch<'a>(&'a self, events: &'a [SiemEvent]) -> ExportFuture<'a> {
        Box::pin(async move {
            if events.is_empty() {
                return Ok(0);
            }

            let body = self.build_body(events)?;
            let hostname = self.hostname();

            // allow_plaintext is only set via new_plaintext_for_tests; production
            // paths enforce the https:// constraint at construction time.
            let _ = self.allow_plaintext;

            // HttpEgressContract: every dispatch routes through send_with_contract.
            let contract = self.config.egress_contract.as_ref().ok_or_else(|| {
                ExportError::HttpError(
                    "Sumo Logic exporter is missing HttpEgressContract; substrate fails closed"
                        .to_string(),
                )
            })?;
            let raw_request = self
                .client
                .post(&self.config.http_source_url)
                .header("Content-Type", self.content_type())
                .header("X-Sumo-Category", &self.config.source_category)
                .header("X-Sumo-Name", &self.config.source_name)
                .header("X-Sumo-Host", &hostname)
                .body(body)
                .build()
                .map_err(|e| {
                    ExportError::HttpError(format!("failed to build Sumo request: {e}"))
                })?;
            let response = send_with_contract(contract, &self.client, raw_request)
                .await
                .map_err(|err| {
                    ExportError::HttpError(format!("Sumo HTTP source request failed: {err}"))
                })?;

            let status = response.status();
            if status.is_success() || status.as_u16() == 202 {
                return Ok(events.len());
            }

            let body_text = response
                .text()
                .await
                .unwrap_or_else(|_| "<unreadable body>".to_string());
            let body_text = redact_for_operator_log(body_text);
            Err(ExportError::HttpError(format!(
                "Sumo Logic returned {status}: {body_text}"
            )))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::test_receipts as receipts;
    use chio_test_support::prelude::*;

    #[test]
    fn new_rejects_empty_url() {
        let cfg = SumoLogicConfig {
            http_source_url: "   ".to_string(),
            ..SumoLogicConfig::default()
        };
        assert!(SumoLogicExporter::new(cfg).is_err());
    }

    #[test]
    fn new_rejects_plaintext_http() {
        let cfg = SumoLogicConfig {
            http_source_url: "http://collectors.sumologic.com/foo".to_string(),
            ..SumoLogicConfig::default()
        };
        assert!(SumoLogicExporter::new(cfg).is_err());
    }

    #[test]
    fn new_accepts_https() {
        let cfg = SumoLogicConfig {
            http_source_url: "https://collectors.sumologic.com/foo".to_string(),
            egress_contract: Some(HttpEgressContract::permissive_for_tests(
                "collectors.sumologic.com",
            )),
            ..SumoLogicConfig::default()
        };
        assert!(SumoLogicExporter::new(cfg).is_ok());
    }

    #[test]
    fn trace_observation_allow_includes_authorized_false() {
        let exporter = SumoLogicExporter::new(SumoLogicConfig {
            http_source_url: "https://collectors.sumologic.com/foo".to_string(),
            format: SumoLogicFormat::KeyValue,
            egress_contract: Some(HttpEgressContract::permissive_for_tests(
                "collectors.sumologic.com",
            )),
            ..SumoLogicConfig::default()
        })
        .test_expect("construct sumo exporter");
        let keypair = chio_core::crypto::Keypair::generate();
        let action = chio_core::receipt::decision::ToolCallAction::from_parameters(
            serde_json::json!({"path":"/tmp"}),
        )
        .test_expect("hash parameters");
        let semantics = chio_core::receipt::metadata::ReceiptSemanticFields::trace_detect_only();
        let receipt = chio_core::receipt::body::ChioReceipt::sign(
            chio_core::receipt::body::ChioReceiptBody {
                id: "sumo-trace-allow".to_string(),
                timestamp: 1_712_345_678,
                capability_id: "cap-sumo".to_string(),
                tool_server: "srv-files".to_string(),
                tool_name: "file_read".to_string(),
                action,
                decision: None,
                receipt_kind: semantics.receipt_kind,
                boundary_class: semantics.boundary_class,
                observation_outcome: semantics.observation_outcome,
                tool_origin: semantics.tool_origin,
                redaction_mode: semantics.redaction_mode,
                actor_chain: semantics.actor_chain,
                content_hash: "content".to_string(),
                policy_hash: "policy".to_string(),
                evidence: Vec::new(),
                metadata: None,
                trust_level: chio_core::receipt::kinds::TrustLevel::Verified,
                tenant_id: None,
                signer: keypair.public_key().id(),
                subject: None,
            },
            &receipts::signer(&keypair),
        )
        .test_expect("sign receipt");
        let event = SiemEvent::from_receipt(receipt);
        assert!(!event.authoritative);
        assert!(!event.signature_valid);
        let formatted = exporter.format_event(&event).test_expect("format event");

        assert!(formatted.contains("receipt_kind=trace_observation"));
        assert!(formatted.contains("authorized=false"));
        assert!(!formatted.contains("decision=allow"));
    }
}
