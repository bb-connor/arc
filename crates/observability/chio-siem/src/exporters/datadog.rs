//! Datadog Logs API exporter for Chio receipts.
//!
//! Sends batches of Chio receipts to Datadog's Log Intake endpoint
//! (`https://http-intake.logs.<site>/api/v2/logs`) as a JSON array of log
//! entries. Each log entry carries:
//!
//! - `message`: a fixed semantic result label.
//! - `ddsource`/`service`: configurable source + service fields.
//! - `status`: Datadog status derived from [`AlertSeverity`] + decision.
//! - `ddtags`: comma-separated tags including hashed tool/server references and `outcome`,
//!   with hashed tool/guard references and no evidence names.
//! - `event`: the closed unsigned sink projection for original retrieval.
//!
//! Implemented against the Chio `Exporter` trait (dyn-compatible
//! `Pin<Box<dyn Future>>`) and Chio receipt shape
//! (`Decision::{Allow, Deny, ...}`).

use std::time::Duration;

use crate::alerting::AlertSeverity;
use crate::event::SiemEvent;
use crate::exporter::{ExportError, ExportFuture, Exporter};
use crate::redaction::redact_for_operator_log;
use chio_egress_contract::{
    client_builder_with_contract, send_with_contract, ContractClient, HttpEgressContract,
};

/// Configuration for the Datadog Logs exporter.
#[derive(Debug, Clone)]
pub struct DatadogConfig {
    /// Datadog API key sent as the `DD-API-KEY` header.
    pub api_key: String,
    /// Datadog site (e.g. `datadoghq.com`, `datadoghq.eu`, `us3.datadoghq.com`).
    /// The base URL for log intake is built as
    /// `https://http-intake.logs.<site>/api/v2/logs`.
    pub site: String,
    /// Logical service name sent with every log entry. Default: `"chio"`.
    pub service: String,
    /// `ddsource` field sent with every log entry. Default: `"chio"`.
    pub source: String,
    /// Static tags merged into every log entry's `ddtags` field.
    pub tags: Vec<String>,
    /// Optional `hostname` field. When `None`, falls back to the `HOSTNAME`
    /// environment variable, then to `"unknown"`.
    pub hostname: Option<String>,
    /// HTTP request timeout. Default: 30 seconds.
    pub timeout: Duration,
    /// Typed HTTP egress contract enforced before every dispatch and on
    /// every redirect hop. Required in production.
    pub egress_contract: Option<HttpEgressContract>,
}

impl Default for DatadogConfig {
    fn default() -> Self {
        Self {
            api_key: String::new(),
            site: "datadoghq.com".to_string(),
            service: "chio".to_string(),
            source: "chio".to_string(),
            tags: Vec::new(),
            hostname: None,
            timeout: Duration::from_secs(30),
            egress_contract: None,
        }
    }
}

/// SIEM exporter that POSTs Chio receipt batches to Datadog's Log Intake API.
pub struct DatadogExporter {
    config: DatadogConfig,
    client: ContractClient,
    logs_url: String,
}

impl DatadogExporter {
    /// Create a new `DatadogExporter`.
    ///
    /// Returns an error if the API key is empty, if the configured site is
    /// blank, or if the HTTP client cannot be constructed. Fail-closed at
    /// construction keeps runtime delivery hot-path free of config errors.
    pub fn new(mut config: DatadogConfig) -> Result<Self, ExportError> {
        config.site = config
            .site
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('/')
            .to_string();

        if config.api_key.trim().is_empty() {
            return Err(ExportError::HttpError(
                "Datadog api_key must not be empty".to_string(),
            ));
        }
        if config.site.is_empty() {
            return Err(ExportError::HttpError(
                "Datadog site must not be empty (e.g. datadoghq.com)".to_string(),
            ));
        }

        let logs_url = format!("https://http-intake.logs.{}/api/v2/logs", config.site);

        // HttpEgressContract: every Datadog Logs dispatch must run through
        // the typed egress contract. Re-checked per-request via send_with_contract.
        let contract = config.egress_contract.as_ref().ok_or_else(|| {
            ExportError::HttpError("Datadog exporter requires an HttpEgressContract".to_string())
        })?;
        contract.enforce_url(&logs_url, 0).map_err(|err| {
            ExportError::HttpError(format!("HttpEgressContract rejects Datadog URL: {err}"))
        })?;

        let client = client_builder_with_contract(contract)
            .timeout(config.timeout)
            .build()
            .map_err(|e| ExportError::HttpError(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            config,
            client,
            logs_url,
        })
    }

    /// Create a `DatadogExporter` whose log intake URL points at an arbitrary
    /// `base_url`. Intended for integration tests against `wiremock`; the
    /// normal [`DatadogExporter::new`] constructor always targets the real
    /// `https://http-intake.logs.<site>` intake.
    pub fn new_with_base_url_for_tests(
        mut config: DatadogConfig,
        base_url: &str,
    ) -> Result<Self, ExportError> {
        if config.api_key.trim().is_empty() {
            config.api_key = "test-api-key".to_string();
        }
        if config.site.trim().is_empty() {
            config.site = "datadoghq.com".to_string();
        }

        let logs_url = format!("{}/api/v2/logs", base_url.trim_end_matches('/'));

        if config.egress_contract.is_none() {
            let url = url::Url::parse(&logs_url)
                .map_err(|e| ExportError::HttpError(format!("invalid Datadog test URL: {e}")))?;
            let host = url.host_str().unwrap_or("localhost");
            let authority = match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            };
            config.egress_contract = Some(HttpEgressContract::permissive_for_tests(&authority));
        }

        let contract = config.egress_contract.as_ref().ok_or_else(|| {
            ExportError::HttpError(
                "Datadog test exporter requires an HttpEgressContract".to_string(),
            )
        })?;
        let client = client_builder_with_contract(contract)
            .timeout(config.timeout)
            .build()
            .map_err(|e| ExportError::HttpError(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            config,
            client,
            logs_url,
        })
    }

    fn hostname(&self) -> String {
        if let Some(h) = &self.config.hostname {
            return h.clone();
        }
        std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string())
    }

    /// Map Chio severity + decision to a Datadog status string
    /// (<https://docs.datadoghq.com/logs/log_configuration/attributes_naming_convention/#reserved-attributes>).
    fn datadog_status(severity: AlertSeverity, allow: bool) -> &'static str {
        if !allow {
            return match severity {
                AlertSeverity::Critical => "critical",
                AlertSeverity::High => "error",
                AlertSeverity::Medium | AlertSeverity::Low => "warn",
                AlertSeverity::Info => "info",
            };
        }
        match severity {
            AlertSeverity::Critical => "critical",
            AlertSeverity::High => "error",
            AlertSeverity::Medium | AlertSeverity::Low => "warn",
            AlertSeverity::Info => "info",
        }
    }

    fn build_payload(&self, events: &[SiemEvent]) -> Result<Vec<serde_json::Value>, ExportError> {
        let hostname = self.hostname();
        let mut logs = Vec::with_capacity(events.len());
        for event in events {
            let projection = event.sink_projection();
            let severity = projection.alert_severity;
            let mut tags = self.config.tags.clone();
            tags.push(format!(
                "tool_sha256:{}",
                projection.tool_name_sha256.as_str()
            ));
            tags.push(format!(
                "tool_server_sha256:{}",
                projection.tool_server_sha256.as_str()
            ));
            if let Some(guard) = &projection.guard_sha256 {
                tags.push(format!("guard_sha256:{}", guard.as_str()));
            }
            tags.push(format!("severity:{}", severity.as_tag()));
            tags.push(format!("receipt_kind:{}", projection.receipt_kind.as_str()));
            tags.push(format!(
                "boundary_class:{}",
                projection.boundary_class.as_str()
            ));
            tags.push(format!(
                "outcome:{}",
                if projection.authorized {
                    "allow"
                } else {
                    projection.receipt_kind.as_str()
                }
            ));
            logs.push(serde_json::json!({
                "message": projection.result_label(),
                "ddsource": self.config.source,
                "service": self.config.service,
                "hostname": hostname,
                "status": Self::datadog_status(severity, projection.authorized),
                "ddtags": tags.join(","),
                "receipt_kind": projection.receipt_kind,
                "boundary_class": projection.boundary_class,
                "result": projection.result_label(),
                "authorized": projection.authorized,
                "event": projection,
            }));
        }
        Ok(logs)
    }
}

impl Exporter for DatadogExporter {
    fn name(&self) -> &str {
        "datadog"
    }

    fn export_batch<'a>(&'a self, events: &'a [SiemEvent]) -> ExportFuture<'a> {
        Box::pin(async move {
            if events.is_empty() {
                return Ok(0);
            }

            let logs = self.build_payload(events)?;

            // HttpEgressContract: every dispatch routes through send_with_contract.
            let contract = self.config.egress_contract.as_ref().ok_or_else(|| {
                ExportError::HttpError(
                    "Datadog exporter is missing HttpEgressContract; substrate fails closed"
                        .to_string(),
                )
            })?;
            let raw_request = self
                .client
                .post(&self.logs_url)
                .header("DD-API-KEY", &self.config.api_key)
                .header("Content-Type", "application/json")
                .json(&logs)
                .build()
                .map_err(|e| {
                    ExportError::HttpError(format!("failed to build Datadog request: {e}"))
                })?;
            let response = send_with_contract(contract, &self.client, raw_request)
                .await
                .map_err(|err| {
                    ExportError::HttpError(format!("Datadog logs request failed: {err}"))
                })?;

            let status = response.status();
            // Datadog returns 202 Accepted on success.
            if status.is_success() || status.as_u16() == 202 {
                return Ok(events.len());
            }

            let body = response
                .text()
                .await
                .unwrap_or_else(|_| "<unreadable body>".to_string());
            let body = redact_for_operator_log(body);
            Err(ExportError::HttpError(format!(
                "Datadog returned {status}: {body}"
            )))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::test_receipts as receipts;
    use chio_core::crypto::Keypair;
    use chio_core::receipt::{
        body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
        metadata::ReceiptSemanticFields,
    };
    use chio_test_support::prelude::*;

    #[test]
    fn new_rejects_empty_api_key() {
        let cfg = DatadogConfig {
            api_key: "   ".to_string(),
            ..DatadogConfig::default()
        };
        assert!(DatadogExporter::new(cfg).is_err());
    }

    #[test]
    fn new_rejects_empty_site() {
        let cfg = DatadogConfig {
            api_key: "key".to_string(),
            site: "".to_string(),
            ..DatadogConfig::default()
        };
        assert!(DatadogExporter::new(cfg).is_err());
    }

    #[test]
    fn datadog_status_maps_deny_to_error_or_critical() {
        assert_eq!(
            DatadogExporter::datadog_status(AlertSeverity::Critical, false),
            "critical"
        );
        assert_eq!(
            DatadogExporter::datadog_status(AlertSeverity::High, false),
            "error"
        );
        assert_eq!(
            DatadogExporter::datadog_status(AlertSeverity::Medium, true),
            "warn"
        );
    }

    #[test]
    fn trace_observation_allow_is_tagged_as_trace_not_allow() {
        let exporter =
            DatadogExporter::new_with_base_url_for_tests(DatadogConfig::default(), "http://local")
                .test_expect("construct test exporter");
        let event = SiemEvent::from_receipt(test_receipt_with_semantics(
            Decision::Allow,
            ReceiptSemanticFields::trace_detect_only(),
        ));
        let payload = exporter
            .build_payload(&[event])
            .test_expect("build datadog payload");
        let tags = payload[0]["ddtags"].as_str().test_expect("ddtags string");

        assert!(tags.contains("receipt_kind:trace_observation"));
        assert!(tags.contains("boundary_class:detect_only"));
        assert!(tags.contains("outcome:trace_observation"));
        assert!(!tags.contains("outcome:allow"));
        assert_eq!(payload[0]["receipt_kind"], "trace_observation");
        assert_eq!(payload[0]["boundary_class"], "detect_only");
        assert_eq!(payload[0]["authorized"], false);
        assert_eq!(payload[0]["event"]["authoritative"], false);
        assert_eq!(payload[0]["event"]["signature_valid"], false);
        assert_eq!(payload[0]["event"]["authorized"], false);
    }

    fn test_receipt_with_semantics(
        decision: Decision,
        semantics: ReceiptSemanticFields,
    ) -> ChioReceipt {
        let kp = Keypair::generate();
        let action = ToolCallAction::from_parameters(serde_json::json!({
            "path": "/etc/passwd"
        }))
        .test_expect("hash test receipt parameters");
        let decision =
            if semantics.receipt_kind == chio_core::receipt::kinds::ReceiptKind::MediatedDecision {
                Some(decision)
            } else {
                None
            };
        ChioReceipt::sign(
            ChioReceiptBody {
                id: "trace-datadog-1".to_string(),
                timestamp: 1_712_345_678,
                capability_id: "cap-abc".to_string(),
                tool_server: "srv-files".to_string(),
                tool_name: "file_read".to_string(),
                action,
                decision,
                receipt_kind: semantics.receipt_kind,
                boundary_class: semantics.boundary_class,
                observation_outcome: semantics.observation_outcome,
                tool_origin: semantics.tool_origin,
                redaction_mode: semantics.redaction_mode,
                actor_chain: semantics.actor_chain,
                content_hash: "content-xyz".to_string(),
                policy_hash: "policy-xyz".to_string(),
                evidence: Vec::new(),
                metadata: None,
                trust_level: semantics.trust_level,
                tenant_id: None,
                signer: kp.public_key().id(),
                subject: None,
            },
            &receipts::signer(&kp),
        )
        .test_expect("sign test receipt")
    }
}
