//! Ignored end-to-end gate for the guard platform.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chio_core::capability::{
    scope::ChioScope,
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core::crypto::{AuthorityRole, Keypair, PublicKey, RoleSigner};
use chio_kernel::{Guard, GuardContext, ToolCallRequest, Verdict};
use chio_wasm_guards::manifest::{
    sign_module, verify_signed_module, verify_wit_world, SignedWasmModule, TrustedGuardModuleKeys,
    VerifiedModule, REQUIRED_WIT_WORLD,
};
use chio_wasm_guards::runtime::mock_backend::MockWasmBackend;
use chio_wasm_guards::{
    Engine, EvalTrace, IncidentWriter, WasmGuard, WasmGuardAbi, WasmGuardError, WatchdogConfig,
};

const GUARD_NAME: &str = "tool-gate";
const GUARD_VERSION: &str = "1.4.0";

/// The guard module publisher. Its key reaches the host only through
/// [`TrustedGuardModuleKeys`], never through the artifact.
fn guard_module_publisher() -> (RoleSigner, PublicKey) {
    let keypair = Keypair::generate();
    let key = keypair.public_key();
    (
        RoleSigner::new(AuthorityRole::GuardModule, Arc::new(keypair)),
        key,
    )
}

#[derive(Clone, Debug)]
struct GuardArtifact {
    digest: String,
    bytes: Vec<u8>,
    module_signature: SignedWasmModule,
}

#[derive(Debug, Default)]
struct FakeGuardRegistry {
    artifacts: HashMap<String, GuardArtifact>,
    cache_hits: HashSet<String>,
}

impl FakeGuardRegistry {
    fn publish(&mut self, publisher: &RoleSigner, name: &str, bytes: &[u8]) -> GuardArtifact {
        let module_signature = sign_module(publisher, bytes, name, GUARD_VERSION)
            .unwrap_or_else(|err| panic!("module signing failed: {err}"));
        let artifact = GuardArtifact {
            digest: module_signature.module_hash.clone(),
            bytes: bytes.to_vec(),
            module_signature,
        };
        self.artifacts.insert(name.to_string(), artifact.clone());
        artifact
    }

    fn pull(&mut self, name: &str) -> Result<(GuardArtifact, bool), String> {
        let artifact = self
            .artifacts
            .get(name)
            .cloned()
            .ok_or_else(|| format!("guard artifact {name} not found"))?;
        let cache_hit = !self.cache_hits.insert(name.to_string());
        Ok((artifact, cache_hit))
    }
}

/// Admit pulled bytes under the host pin, as every load path must.
fn admit(
    artifact: &GuardArtifact,
    trusted: &TrustedGuardModuleKeys,
    pin: &PublicKey,
) -> Result<VerifiedModule, WasmGuardError> {
    verify_signed_module(
        artifact.bytes.clone(),
        &artifact.module_signature,
        GUARD_NAME,
        GUARD_VERSION,
        &pin.id(),
        trusted,
    )
}

#[derive(Debug, Default)]
struct ObservedMetricValues {
    eval_count: u64,
    fuel_total: u64,
    verdict_total: u64,
    deny_total: u64,
    reload_total: u64,
    host_call_count: u64,
    module_bytes: u64,
}

impl ObservedMetricValues {
    fn from_prometheus(scrape: &str) -> Result<Self, String> {
        let mut values = Self::default();
        for (line_number, line) in scrape.lines().enumerate() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let Some((sample, value)) = line.rsplit_once(' ') else {
                continue;
            };
            let parsed = value.parse::<f64>().map_err(|error| {
                format!(
                    "invalid Prometheus sample value on line {}: {value}: {error}",
                    line_number + 1
                )
            })?;
            if !parsed.is_finite() {
                return Err(format!(
                    "invalid Prometheus sample value on line {}: {value}",
                    line_number + 1
                ));
            }
            if parsed < 0.0 {
                return Err(format!(
                    "negative Prometheus sample value on line {}: {value}",
                    line_number + 1
                ));
            }
            let parsed = parsed as u64;
            let metric = sample.split_once('{').map_or(sample, |(name, _)| name);
            match metric {
                "chio_guard_eval_duration_seconds_count" => values.eval_count += parsed,
                "chio_guard_fuel_consumed_total" => values.fuel_total += parsed,
                "chio_guard_verdict_total" => values.verdict_total += parsed,
                "chio_guard_deny_total" => values.deny_total += parsed,
                "chio_guard_reload_total" => values.reload_total += parsed,
                "chio_guard_host_call_duration_seconds_count" => {
                    values.host_call_count += parsed;
                }
                "chio_guard_module_bytes" => values.module_bytes += parsed,
                _ => {}
            }
        }
        Ok(values)
    }

    fn assert_activity(&self) {
        assert!(self.eval_count > 0);
        assert!(self.fuel_total > 0);
        assert!(self.verdict_total > 0);
        assert!(self.reload_total > 0);
        assert!(self.module_bytes > 0);
    }
}

#[test]
fn prometheus_metric_parser_rejects_invalid_sample_value() {
    let error =
        ObservedMetricValues::from_prometheus("chio_guard_eval_duration_seconds_count invalid")
            .expect_err("invalid metric values should fail the metrics gate");

    assert!(error.contains("invalid"));
}

#[test]
fn prometheus_metric_parser_counts_known_guard_samples() {
    let scrape = "\
chio_guard_eval_duration_seconds_count{guard_id=\"tool-gate\",verdict=\"allow\"} 32
chio_guard_fuel_consumed_total{guard_id=\"tool-gate\"} 512
chio_guard_verdict_total{guard_id=\"tool-gate\",verdict=\"allow\"} 32
chio_guard_reload_total{guard_id=\"tool-gate\",outcome=\"success\"} 1
chio_guard_module_bytes{guard_id=\"tool-gate\",epoch=\"2\"} 9
";

    match ObservedMetricValues::from_prometheus(scrape) {
        Ok(values) => values.assert_activity(),
        Err(error) => panic!("synthetic scrape parse failed: {error}"),
    }
}

fn loaded_allowing_backend(bytes: &[u8]) -> Result<Box<dyn WasmGuardAbi>, WasmGuardError> {
    let mut backend = MockWasmBackend::allowing();
    backend.load_module(bytes, 1_000_000)?;
    Ok(Box::new(backend))
}

fn capability_request() -> (ToolCallRequest, ChioScope, String, String) {
    // Separate capability issuer and subject keys; the issuer signs under
    // the Capability role and the subject is named by KeyId only.
    let issuer = Keypair::generate();
    let subject = Keypair::generate().public_key();
    let scope = ChioScope::default();
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-guard-platform".to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.id(),
            scope: scope.clone(),
            issued_at: 0,
            expires_at: u64::MAX,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer)),
    )
    .unwrap_or_else(|err| panic!("capability signing failed: {err}"));
    let agent_id = subject.id().to_hex();

    let request = ToolCallRequest {
        request_id: "req-guard-platform".to_string(),
        capability,
        tool_name: "guarded_tool".to_string(),
        server_id: "srv".to_string(),
        agent_id: agent_id.clone(),
        arguments: serde_json::json!({"path": "/tmp/example"}),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };

    (request, scope, agent_id, "srv".to_string())
}

fn temp_incident_root() -> PathBuf {
    std::env::temp_dir().join(format!("chio-guard-platform-e2e-{}", std::process::id()))
}

#[test]
#[ignore = "e2e gate: requires the full guard-platform harness; run explicitly"]
fn publish_pull_verify_swap_rollback_and_metrics_gate() {
    let manifest_wit_world = Some(REQUIRED_WIT_WORLD.to_string());
    verify_wit_world(manifest_wit_world.as_deref())
        .unwrap_or_else(|err| panic!("WIT world verification failed: {err}"));
    assert!(verify_wit_world(Some("chio:guard/wrong@9.9.9")).is_err());

    let (publisher, publisher_key) = guard_module_publisher();
    let (_, foreign_key) = guard_module_publisher();
    let trusted = TrustedGuardModuleKeys::new([publisher_key.clone()])
        .unwrap_or_else(|err| panic!("host trust failed: {err}"));

    let mut registry = FakeGuardRegistry::default();
    let published = registry.publish(&publisher, GUARD_NAME, b"module-v1");

    let (pulled_first, first_cache_hit) = registry
        .pull("tool-gate")
        .unwrap_or_else(|err| panic!("first pull failed: {err}"));
    let (pulled_second, second_cache_hit) = registry
        .pull("tool-gate")
        .unwrap_or_else(|err| panic!("second pull failed: {err}"));
    assert!(!first_cache_hit);
    assert!(second_cache_hit);
    assert_eq!(pulled_first.digest, pulled_second.digest);
    assert_eq!(pulled_first.bytes, pulled_second.bytes);

    // A cache hit is not admission: both pulls verify against the host pin.
    let verified = admit(&pulled_first, &trusted, &publisher_key)
        .unwrap_or_else(|err| panic!("first pull admission failed: {err}"));
    admit(&pulled_second, &trusted, &publisher_key)
        .unwrap_or_else(|err| panic!("cached pull admission failed: {err}"));
    assert_eq!(verified.signer(), &publisher_key.id());
    assert_eq!(verified.module_hash(), published.digest);
    assert!(matches!(
        admit(&pulled_first, &trusted, &foreign_key),
        Err(WasmGuardError::SignatureVerification(_))
    ));
    let mut swapped = pulled_second.clone();
    swapped.bytes = b"module-evil".to_vec();
    assert!(matches!(
        admit(&swapped, &trusted, &publisher_key),
        Err(WasmGuardError::HashMismatch { .. })
    ));

    let engine = Engine::new(|bytes: &[u8]| loaded_allowing_backend(bytes)).without_blocklist();
    let guard = WasmGuard::new_with_metadata(
        GUARD_NAME.to_string(),
        GUARD_VERSION.to_string(),
        loaded_allowing_backend(verified.bytes())
            .unwrap_or_else(|err| panic!("initial backend failed: {err}")),
        false,
        Some(published.digest.clone()),
    );
    let guard = engine
        .register_guard("tool-gate", guard)
        .unwrap_or_else(|err| panic!("guard registration failed: {err}"));
    let prior_epoch = guard.current_epoch_id();

    let (request, scope, agent_id, server_id) = capability_request();
    let ctx = {
        let mut constructed_guard_context = GuardContext::new(&request, &scope);
        constructed_guard_context.agent_id = &agent_id;
        constructed_guard_context.server_id = &server_id;
        constructed_guard_context
    };

    let mut canary_verdicts = Vec::new();
    for index in 0..32 {
        let verdict = guard
            .evaluate(&ctx)
            .unwrap_or_else(|err| panic!("canary {index} evaluation failed: {err}"));
        assert!(matches!(verdict.verdict, Verdict::Allow));
        canary_verdicts.push(format!("{verdict:?}"));
    }

    let incident_root = temp_incident_root();
    let _ = std::fs::remove_dir_all(&incident_root);
    let replacement = registry.publish(&publisher, GUARD_NAME, b"module-v2");
    let replacement = admit(&replacement, &trusted, &publisher_key)
        .unwrap_or_else(|err| panic!("replacement admission failed: {err}"));
    let mut watchdog = engine
        .reload_with_watchdog(
            "tool-gate",
            replacement.bytes(),
            7,
            WatchdogConfig {
                max_errors: 5,
                window: Duration::from_secs(60),
                incident_writer: IncidentWriter::new(&incident_root),
            },
        )
        .unwrap_or_else(|err| panic!("reload with watchdog failed: {err}"));
    assert_ne!(guard.current_epoch_id(), prior_epoch);

    let mut dropped = 0u64;
    for index in 0..100 {
        match guard.evaluate(&ctx) {
            Ok(decision) if matches!(decision.verdict, Verdict::Allow) => {}
            Ok(other) => panic!("request {index} produced unexpected verdict {other:?}"),
            Err(_) => dropped += 1,
        }
    }
    assert_eq!(dropped, 0);

    for index in 0..5 {
        let incident = watchdog
            .record_error(EvalTrace::new(
                format!("req-{index}"),
                "trap",
                "redacted e2e canary failure",
            ))
            .unwrap_or_else(|err| panic!("watchdog record failed: {err}"));
        if index < 4 {
            assert!(incident.is_none());
        } else {
            assert!(incident.is_some());
        }
    }
    assert_eq!(guard.current_epoch_id(), prior_epoch);

    for (index, expected) in canary_verdicts.iter().enumerate() {
        let verdict = guard
            .evaluate(&ctx)
            .unwrap_or_else(|err| panic!("post-rollback canary {index} failed: {err}"));
        assert_eq!(&format!("{verdict:?}"), expected);
    }

    let metrics_body = chio_kernel::render_guard_metrics_prometheus();
    for family in [
        "chio_guard_eval_duration_seconds",
        "chio_guard_fuel_consumed_total",
        "chio_guard_verdict_total",
        "chio_guard_deny_total",
        "chio_guard_reload_total",
        "chio_guard_host_call_duration_seconds",
        "chio_guard_module_bytes",
    ] {
        assert!(
            metrics_body.contains(family),
            "metrics scrape missing {family}"
        );
    }

    match ObservedMetricValues::from_prometheus(&metrics_body) {
        Ok(_values) => {}
        Err(error) => panic!("metrics scrape parse failed: {error}"),
    }

    let evidence = guard.guard_evidence_metadata();
    assert!(evidence
        .get("epoch_id")
        .and_then(|value| value.as_u64())
        .is_some());

    let _ = std::fs::remove_dir_all(&incident_root);
}
