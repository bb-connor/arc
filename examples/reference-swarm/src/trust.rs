//! The trust-control service as the orchestrator reads it: health and the
//! receipts every edge forwarded.

use std::error::Error;

use reqwest::blocking::Client;
use reqwest::header::AUTHORIZATION;
use serde_json::Value;

type Fallible<T> = Result<T, Box<dyn Error>>;

pub struct TrustClient {
    http: Client,
    base_url: String,
    bearer: String,
}

impl TrustClient {
    /// `base_url` serves `/health` and `/v1/receipts/query`, which the trust
    /// service answers on its control listener and on its web listener. The
    /// client is the `External` TLS profile, so over TLS `base_url` must be
    /// the web listener (`chio trust serve --web-listen`); the control
    /// listener speaks the `chio` profile and refuses it. Plain HTTP on
    /// loopback reaches either.
    pub fn new(base_url: &str, service_bearer: &str) -> Fallible<Self> {
        let tls = chio_tls::external_client(
            &chio_tls::ExternalTrust::from_environment()?,
            None,
            &[b"http/1.1"],
        )?;
        Ok(Self {
            // CHIO_EGRESS_LINT_ALLOW_DIRECT_REQWEST: operator-run example reaching the
            // trust-control service of its own reference stack.
            http: Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .tls_backend_preconfigured(tls)
                .build()?,
            base_url: base_url.trim_end_matches('/').to_string(),
            bearer: service_bearer.to_string(),
        })
    }

    pub fn healthy(&self) -> bool {
        self.http
            .get(format!("{}/health", self.base_url))
            // CHIO_EGRESS_LINT_ALLOW_DIRECT_REQWEST: paired with builder above.
            .send()
            .is_ok_and(|response| response.status().is_success())
    }

    /// The receipts recorded for one capability, newest last.
    pub fn receipts(&self, capability_id: &str) -> Fallible<Vec<Value>> {
        let payload: Value = self
            .http
            .get(format!("{}/v1/receipts/query", self.base_url))
            .query(&[("capabilityId", capability_id), ("limit", "200")])
            .header(AUTHORIZATION, format!("Bearer {}", self.bearer))
            // CHIO_EGRESS_LINT_ALLOW_DIRECT_REQWEST: paired with builder above.
            .send()?
            .error_for_status()?
            .json()?;
        Ok(payload["receipts"].as_array().cloned().unwrap_or_default())
    }
}
