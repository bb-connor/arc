use std::error::Error;
use std::sync::{Arc, Mutex};

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner};
use chio_core::receipt::{
    body::ChioReceipt,
    kinds::{BoundaryClass, ObservationOutcome, ReceiptKind},
    lineage::ChildRequestReceipt,
};
use chio_kernel::otel::{
    ATTR_CHIO_AGENT_ID, ATTR_CHIO_RECEIPT_ID, ATTR_CHIO_SERVER_ID, ATTR_GEN_AI_TOOL_CALL_ID,
    ATTR_GEN_AI_TOOL_NAME,
};
use chio_kernel::receipt_store::{
    ReceiptStore, ReceiptStoreError, ReceiptTrustController, ReceiptTrustError, ReceiptTrustSource,
    TrustedKernelKeys,
};
use chio_otel_receipt_exporter::{
    OTelReceiptExportError, OtlpGrpcIngress, OtlpGrpcTraceExport, OtlpSpan, ReceiptStoreSink,
    ReceiptStoreSinkConfig, RECEIPT_EXPORT_MAX_SPANS,
};

const SOURCE_RECEIPT_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Default)]
struct MemoryReceiptStore {
    receipts: Mutex<Vec<ChioReceipt>>,
}

impl MemoryReceiptStore {
    fn receipts(&self) -> Result<Vec<ChioReceipt>, std::io::Error> {
        let guard = self
            .receipts
            .lock()
            .map_err(|_| std::io::Error::other("receipt mutex poisoned"))?;
        Ok(guard.clone())
    }
}

impl ReceiptStore for MemoryReceiptStore {
    fn opening_status(
        &self,
        _receipt_id: &str,
    ) -> Result<
        chio_kernel::receipt_store::OpeningStatus,
        chio_kernel::receipt_store::ReceiptStoreError,
    > {
        Ok(chio_kernel::receipt_store::OpeningStatus::Unknown)
    }
    fn read_openings(
        &self,
        _receipt_id: &str,
        _scope: &chio_kernel::receipt_store::OpeningReadScope,
    ) -> Result<
        chio_kernel::receipt_store::OpeningState,
        chio_kernel::receipt_store::ReceiptStoreError,
    > {
        Ok(chio_kernel::receipt_store::OpeningState::Unknown)
    }
    fn erase_openings(
        &self,
        _receipt_id: &str,
        _erased_at: u64,
    ) -> Result<(), chio_kernel::receipt_store::ReceiptStoreError> {
        Err(chio_kernel::receipt_store::ReceiptStoreError::Unsupported(
            "test double holds no receipt openings".to_string(),
        ))
    }
    fn append_chio_receipt(&self, receipt: &ChioReceipt) -> Result<(), ReceiptStoreError> {
        let mut guard = self
            .receipts
            .lock()
            .map_err(|_| ReceiptStoreError::Pool("receipt mutex poisoned".to_string()))?;
        guard.push(receipt.clone());
        Ok(())
    }

    fn append_child_receipt(
        &self,
        _receipt: &ChildRequestReceipt,
    ) -> Result<(), ReceiptStoreError> {
        Ok(())
    }
}

struct IngressKeys {
    key: Arc<Keypair>,
    pin: PublicKey,
    enrolled: DisjointRoleKeys,
    decisions: TrustedKernelKeys,
}

impl IngressKeys {
    fn new() -> Result<Self, Box<dyn Error>> {
        let key = Arc::new(Keypair::generate());
        let pin = key.public_key();
        let decision_pin = Keypair::generate().public_key();
        let enrolled = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, pin.clone()),
            (AuthorityRole::Receipt, decision_pin.clone()),
        ])?;
        let decisions = TrustedKernelKeys::new([decision_pin], &enrolled)?;
        Ok(Self {
            key,
            pin,
            enrolled,
            decisions,
        })
    }

    fn signer(&self) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Receipt, self.key.clone())
    }

    fn config(&self) -> Result<ReceiptStoreSinkConfig, OTelReceiptExportError> {
        ReceiptStoreSinkConfig::new(
            self.signer(),
            self.pin.id(),
            &self.enrolled,
            ReceiptTrustSource::fixed(self.decisions.clone()),
        )
    }
}

fn test_config() -> Result<ReceiptStoreSinkConfig, Box<dyn Error>> {
    Ok(IngressKeys::new()?.config()?)
}

fn allow_export() -> OtlpGrpcTraceExport {
    let span = OtlpSpan::new(
        "0123456789abcdef0123456789abcdef",
        "0123456789abcdef",
        "gen_ai.tool.call",
    )
    .with_attribute("chio.verdict", serde_json::json!("allow"));
    OtlpGrpcTraceExport::from_spans(vec![span])
}

#[test]
fn wrong_role_refused_before_append() -> Result<(), Box<dyn Error>> {
    let keys = IngressKeys::new()?;
    let store = Arc::new(MemoryReceiptStore::default());
    let export = allow_export();
    let configure = |signer, decisions| {
        ReceiptStoreSinkConfig::new(signer, keys.pin.id(), &keys.enrolled, decisions)
    };
    let decisions = ReceiptTrustSource::fixed(keys.decisions.clone());
    let wrong_role = RoleSigner::new(AuthorityRole::Capability, keys.key.clone());
    let wrong_key = RoleSigner::new(AuthorityRole::Receipt, Arc::new(Keypair::generate()));
    let overlap = TrustedKernelKeys::new([keys.pin.clone()], &keys.enrolled)?;
    let unassigned = DisjointRoleKeys::from_pins([])?;
    let different_role =
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, keys.pin.clone())])?;
    let (controller, withdrawn) = ReceiptTrustController::new(keys.decisions.clone());
    controller.withdraw()?;
    for rejected in [
        ReceiptStoreSinkConfig::new(keys.signer(), keys.pin.id(), &unassigned, decisions.clone()),
        ReceiptStoreSinkConfig::new(
            keys.signer(),
            keys.pin.id(),
            &different_role,
            decisions.clone(),
        ),
        configure(wrong_role, decisions.clone()),
        configure(wrong_key, decisions.clone()),
        configure(keys.signer(), ReceiptTrustSource::fixed(overlap)),
        configure(keys.signer(), withdrawn),
    ] {
        assert!(matches!(
            rejected,
            Err(OTelReceiptExportError::IngressAuthority)
        ));
    }
    assert!(store.receipts()?.is_empty());
    let sink = ReceiptStoreSink::new(store.clone(), configure(keys.signer(), decisions)?);
    assert_eq!(sink.export_traces(&export)?.appended_receipts, 1);
    assert_eq!(store.receipts()?.len(), 1);
    Ok(())
}

#[test]
fn trace_ingress_cannot_issue_kernel_decisions() -> Result<(), Box<dyn Error>> {
    let keys = IngressKeys::new()?;
    let config = keys.config()?;
    let verifier = config.verifier();
    let store = Arc::new(MemoryReceiptStore::default());
    let sink = ReceiptStoreSink::new(store.clone(), config);
    let summary = sink.export_traces(&allow_export())?;
    assert_eq!(summary.appended_receipts, 1);
    let receipts = store.receipts()?;
    let receipt = receipts
        .first()
        .ok_or_else(|| std::io::Error::other("missing trace"))?;
    assert_eq!(receipt.signer, keys.pin.id());
    assert_eq!(receipt.receipt_kind, ReceiptKind::TraceObservation);
    assert_eq!(receipt.boundary_class, BoundaryClass::DetectOnly);
    assert_eq!(
        receipt.observation_outcome,
        Some(ObservationOutcome::Observed)
    );
    assert!(receipt.subject.is_none());
    assert!(receipt.decision.is_none());
    assert!(!receipt.is_allowed());
    assert!(receipt.verify_signature(&keys.pin)?);
    assert!(receipt.action.verify_hash()?);
    verifier.verify(receipt)?;
    assert!(matches!(
        keys.decisions.verify_tool_receipt(receipt),
        Err(ReceiptTrustError::UnenrolledKernelKey { receipt_id }) if receipt_id == receipt.id
    ));

    // Separate signature verification from the action hash check.
    let mut changed = receipt.body();
    changed.action.parameters["span_name"] = serde_json::json!("other.call");
    let inconsistent = ChioReceipt::sign(changed, &keys.signer())?;
    assert!(inconsistent.verify_signature(&keys.pin)?);
    assert!(!inconsistent.action.verify_hash()?);
    assert!(matches!(
        verifier.verify(&inconsistent),
        Err(OTelReceiptExportError::IngressAuthority)
    ));
    let mut substituted = receipt.clone();
    substituted.signature = inconsistent.signature;
    assert!(substituted.action.verify_hash()?);
    assert!(matches!(
        verifier.verify(&substituted),
        Err(OTelReceiptExportError::IngressAuthority)
    ));
    Ok(())
}

#[test]
fn withdrawn_decision_trust_stops_prepared_trace_before_append() -> Result<(), Box<dyn Error>> {
    let keys = IngressKeys::new()?;
    let (controller, decisions) = ReceiptTrustController::new(keys.decisions.clone());
    let config =
        ReceiptStoreSinkConfig::new(keys.signer(), keys.pin.id(), &keys.enrolled, decisions)?;
    let verifier = config.verifier();
    let store = Arc::new(MemoryReceiptStore::default());
    let sink = ReceiptStoreSink::new(store.clone(), config);
    let prepared = sink.prepare_receipts(&allow_export())?;
    assert_eq!(prepared.len(), 1);
    verifier.verify(prepared[0].receipt())?;
    controller.withdraw()?;
    let mut appended = 0;
    assert!(matches!(
        sink.append_from(&prepared, &mut appended),
        Err(OTelReceiptExportError::IngressAuthority)
    ));
    assert_eq!(appended, 0);
    assert!(store.receipts()?.is_empty());
    assert!(matches!(
        verifier.verify(prepared[0].receipt()),
        Err(OTelReceiptExportError::IngressAuthority)
    ));
    Ok(())
}

#[test]
fn otlp_trace_span_is_signed_and_appended_to_receipt_store() -> Result<(), Box<dyn Error>> {
    let store = Arc::new(MemoryReceiptStore::default());
    let keys = IngressKeys::new()?;
    let mut config = keys.config()?;
    config.policy_hash = "policy-otel-test".to_string();
    config.default_capability_id = "cap-default".to_string();
    config.default_tool_server = "srv-default".to_string();
    config.default_tool_name = "tool-default".to_string();
    config.tenant_id = Some("tenant-authenticated".to_string());
    let verifier = config.verifier();
    let sink = ReceiptStoreSink::new(store.clone(), config);
    let trace_id = "0123456789abcdef0123456789abcdef";
    let span_id = "0123456789abcdef";
    let span = OtlpSpan::new(trace_id, span_id, "gen_ai.tool.call")
        .with_attribute(ATTR_CHIO_RECEIPT_ID, serde_json::json!(SOURCE_RECEIPT_ID))
        .with_attribute("chio.capability.id", serde_json::json!("cap-otel"))
        .with_attribute(ATTR_CHIO_SERVER_ID, serde_json::json!("srv-otel"))
        .with_attribute(ATTR_CHIO_AGENT_ID, serde_json::json!("agent-otel"))
        .with_attribute(ATTR_GEN_AI_TOOL_CALL_ID, serde_json::json!("call-otel"))
        .with_attribute(ATTR_GEN_AI_TOOL_NAME, serde_json::json!("search_web"))
        .with_attribute("chio.verdict", serde_json::json!("allow"))
        .with_attribute("gen_ai.system", serde_json::json!("openai"));

    let ingress = OtlpGrpcIngress::new(sink);
    let summary = ingress.export(&OtlpGrpcTraceExport::from_spans(vec![span]))?;
    let receipts = store.receipts()?;

    assert_eq!(summary.accepted_spans, 1);
    assert_eq!(summary.appended_receipts, 1);
    assert_eq!(receipts.len(), 1);

    let receipt = receipts
        .first()
        .ok_or_else(|| std::io::Error::other("missing appended receipt"))?;
    assert_eq!(receipt.id.len(), 64);
    assert!(receipt.id.chars().all(|value| value.is_ascii_hexdigit()));
    assert_eq!(receipt.capability_id, "cap-otel");
    assert_eq!(receipt.tool_server, "srv-otel");
    assert_eq!(receipt.tool_name, "search_web");
    assert_eq!(receipt.tenant_id.as_deref(), Some("tenant-authenticated"));
    verifier.verify(receipt)?;
    assert!(receipt.verify_signature(&keys.pin)?);
    assert!(receipt.action.verify_hash()?);
    assert!(!receipt.is_allowed());

    let semantics = receipt.semantic_fields();
    assert_eq!(semantics.receipt_kind.as_str(), "trace_observation");
    assert_eq!(semantics.boundary_class.as_str(), "detect_only");

    let metadata = receipt
        .metadata
        .as_ref()
        .ok_or_else(|| std::io::Error::other("missing receipt metadata"))?;
    assert_eq!(metadata["provenance"]["otel"]["trace_id"], trace_id);
    assert_eq!(metadata["provenance"]["otel"]["span_id"], span_id);
    assert_eq!(
        metadata["correlation"]["source_chio_receipt_id"],
        SOURCE_RECEIPT_ID
    );
    assert!(metadata["otel"]["attributes"]
        .get(ATTR_CHIO_RECEIPT_ID)
        .is_none());
    assert!(metadata["otel"]["attributes"]
        .get(ATTR_GEN_AI_TOOL_CALL_ID)
        .is_none());
    assert_eq!(metadata["otel"]["attributes"]["gen_ai.system"], "openai");
    assert_eq!(metadata["otel"]["source_verdict"], "allow");

    Ok(())
}

#[test]
fn malformed_correlation_receipt_id_prevents_receipt_append() -> Result<(), Box<dyn Error>> {
    let store = Arc::new(MemoryReceiptStore::default());
    let sink = ReceiptStoreSink::new(store.clone(), test_config()?);
    let span = OtlpSpan::new(
        "0123456789abcdef0123456789abcdef",
        "0123456789abcdef",
        "gen_ai.tool.call",
    )
    .with_attribute("chio.verdict", serde_json::json!("allow"))
    .with_attribute(ATTR_CHIO_RECEIPT_ID, serde_json::json!("not-a-receipt-id"));

    let error = match sink.export_traces(&OtlpGrpcTraceExport::from_spans(vec![span])) {
        Ok(_) => {
            return Err(std::io::Error::other(
                "malformed receipt correlation unexpectedly exported",
            )
            .into());
        }
        Err(error) => error,
    };

    assert!(matches!(error, OTelReceiptExportError::InvalidSpan(_)));
    assert!(
        error.to_string().contains(ATTR_CHIO_RECEIPT_ID),
        "unexpected error: {error}"
    );
    assert!(store.receipts()?.is_empty());

    Ok(())
}

#[test]
fn span_tenant_attribute_does_not_set_receipt_tenant() -> Result<(), Box<dyn Error>> {
    let store = Arc::new(MemoryReceiptStore::default());
    let sink = ReceiptStoreSink::new(store.clone(), test_config()?);
    let span = OtlpSpan::new(
        "0123456789abcdef0123456789abcdef",
        "0123456789abcdef",
        "gen_ai.tool.call",
    )
    .with_attribute("chio.verdict", serde_json::json!("allow"))
    .with_attribute("chio.tenant.id", serde_json::json!("spoofed-tenant"));

    let summary = sink.export_traces(&OtlpGrpcTraceExport::from_spans(vec![span]))?;
    let receipts = store.receipts()?;

    assert_eq!(summary.appended_receipts, 1);
    assert_eq!(
        receipts
            .first()
            .and_then(|receipt| receipt.tenant_id.as_deref()),
        None
    );
    let metadata = receipts
        .first()
        .and_then(|receipt| receipt.metadata.as_ref())
        .ok_or_else(|| std::io::Error::other("missing receipt metadata"))?;
    assert!(metadata["otel"]["attributes"]
        .get("chio.tenant.id")
        .is_none());

    Ok(())
}

#[test]
fn invalid_span_prevents_partial_batch_append() -> Result<(), Box<dyn Error>> {
    let store = Arc::new(MemoryReceiptStore::default());
    let sink = ReceiptStoreSink::new(store.clone(), test_config()?);
    let valid = OtlpSpan::new(
        "0123456789abcdef0123456789abcdef",
        "0123456789abcdef",
        "gen_ai.tool.call",
    )
    .with_attribute("chio.verdict", serde_json::json!("allow"));
    let invalid = OtlpSpan::new(
        "00000000000000000000000000000000",
        "0123456789abcdef",
        "gen_ai.tool.call",
    )
    .with_attribute("chio.verdict", serde_json::json!("allow"));

    let error = match sink.export_traces(&OtlpGrpcTraceExport::from_spans(vec![valid, invalid])) {
        Ok(_) => {
            return Err(std::io::Error::other("invalid batch unexpectedly exported").into());
        }
        Err(error) => error,
    };

    assert!(
        error.to_string().contains("trace_id"),
        "unexpected error: {error}"
    );
    assert!(store.receipts()?.is_empty());

    Ok(())
}

#[test]
fn export_traces_rejects_span_count_over_cap_before_processing() -> Result<(), Box<dyn Error>> {
    let store = Arc::new(MemoryReceiptStore::default());
    let sink = ReceiptStoreSink::new(store.clone(), test_config()?);
    let invalid = OtlpSpan::new("not-a-trace-id", "0123456789abcdef", "gen_ai.tool.call")
        .with_attribute("chio.verdict", serde_json::json!("allow"));
    let over_cap_span_count = RECEIPT_EXPORT_MAX_SPANS + 1;

    let error = match sink.export_traces(&OtlpGrpcTraceExport::from_spans(vec![
        invalid;
        over_cap_span_count
    ])) {
        Ok(_) => return Err(std::io::Error::other("oversized batch was accepted").into()),
        Err(error) => error,
    };

    assert!(matches!(error, OTelReceiptExportError::Queue(_)));
    assert!(
        error.to_string().contains("span count"),
        "unexpected error: {error}"
    );
    assert!(store.receipts()?.is_empty());

    Ok(())
}

#[test]
fn missing_verdict_prevents_receipt_append() -> Result<(), Box<dyn Error>> {
    let store = Arc::new(MemoryReceiptStore::default());
    let sink = ReceiptStoreSink::new(store.clone(), test_config()?);
    let span = OtlpSpan::new(
        "0123456789abcdef0123456789abcdef",
        "0123456789abcdef",
        "gen_ai.tool.call",
    );

    let error = match sink.export_traces(&OtlpGrpcTraceExport::from_spans(vec![span])) {
        Ok(_) => {
            return Err(std::io::Error::other("missing verdict unexpectedly exported").into());
        }
        Err(error) => error,
    };

    assert!(
        error.to_string().contains("chio.verdict"),
        "unexpected error: {error}"
    );
    assert!(store.receipts()?.is_empty());

    Ok(())
}

#[test]
fn unknown_or_malformed_verdict_prevents_receipt_append() -> Result<(), Box<dyn Error>> {
    for (name, verdict) in [
        ("unknown", serde_json::json!("blocked")),
        ("uppercase", serde_json::json!("DENY")),
        ("non-string", serde_json::json!(false)),
    ] {
        let store = Arc::new(MemoryReceiptStore::default());
        let sink = ReceiptStoreSink::new(store.clone(), test_config()?);
        let span = OtlpSpan::new(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef",
            "gen_ai.tool.call",
        )
        .with_attribute("chio.verdict", verdict);

        let error = match sink.export_traces(&OtlpGrpcTraceExport::from_spans(vec![span])) {
            Ok(_) => {
                return Err(
                    std::io::Error::other(format!("{name} verdict unexpectedly exported")).into(),
                );
            }
            Err(error) => error,
        };

        assert!(
            error.to_string().contains("chio.verdict"),
            "unexpected error for {name}: {error}"
        );
        assert!(store.receipts()?.is_empty());
    }

    Ok(())
}

#[test]
fn explicit_allow_verdict_maps_to_trace_observation() -> Result<(), Box<dyn Error>> {
    let store = Arc::new(MemoryReceiptStore::default());
    let sink = ReceiptStoreSink::new(store.clone(), test_config()?);
    let span = OtlpSpan::new(
        "0123456789abcdef0123456789abcdef",
        "0123456789abcdef",
        "gen_ai.tool.call",
    )
    .with_attribute("chio.verdict", serde_json::json!("allow"));

    sink.export_traces(&OtlpGrpcTraceExport::from_spans(vec![span]))?;
    let receipts = store.receipts()?;
    let receipt = receipts
        .first()
        .ok_or_else(|| std::io::Error::other("missing appended receipt"))?;
    assert!(receipt.decision.is_none());
    let semantics = receipt.semantic_fields();
    assert_eq!(semantics.receipt_kind.as_str(), "trace_observation");
    assert_eq!(semantics.boundary_class.as_str(), "detect_only");
    assert!(!receipt.is_allowed());

    Ok(())
}

#[test]
fn explicit_deny_and_incomplete_verdicts_map_to_trace_observations() -> Result<(), Box<dyn Error>> {
    for verdict in ["deny", "incomplete"] {
        let store = Arc::new(MemoryReceiptStore::default());
        let sink = ReceiptStoreSink::new(store.clone(), test_config()?);
        let span = OtlpSpan::new(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef",
            "gen_ai.tool.call",
        )
        .with_attribute("chio.verdict", serde_json::json!(verdict));

        sink.export_traces(&OtlpGrpcTraceExport::from_spans(vec![span]))?;
        let receipts = store.receipts()?;
        let receipt = receipts
            .first()
            .ok_or_else(|| std::io::Error::other("missing appended receipt"))?;
        assert!(receipt.decision.is_none());
        let semantics = receipt.semantic_fields();
        assert_eq!(semantics.receipt_kind.as_str(), "trace_observation");
        assert_eq!(semantics.boundary_class.as_str(), "detect_only");
        assert!(!receipt.is_allowed());
        assert_eq!(
            receipt
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.get("otel"))
                .and_then(|otel| otel.get("source_verdict"))
                .and_then(serde_json::Value::as_str),
            Some(verdict)
        );
    }

    Ok(())
}

#[test]
fn invalid_otel_ids_fail_before_receipt_append() -> Result<(), Box<dyn Error>> {
    let store = Arc::new(MemoryReceiptStore::default());
    let sink = ReceiptStoreSink::new(store.clone(), test_config()?);
    let span = OtlpSpan::new(
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef",
        "gen_ai.tool.call",
    );

    let error = match sink.export_traces(&OtlpGrpcTraceExport::from_spans(vec![span])) {
        Ok(_) => {
            return Err(std::io::Error::other("invalid span unexpectedly exported").into());
        }
        Err(error) => error,
    };

    assert!(
        error.to_string().contains("trace_id"),
        "unexpected error: {error}"
    );
    assert!(store.receipts()?.is_empty());

    Ok(())
}

#[test]
fn malformed_routing_attributes_prevent_receipt_append() -> Result<(), Box<dyn Error>> {
    for (key, value) in [
        ("chio.capability.id", serde_json::json!(" cap-otel")),
        (ATTR_CHIO_SERVER_ID, serde_json::json!("")),
        (ATTR_GEN_AI_TOOL_NAME, serde_json::json!(false)),
    ] {
        let store = Arc::new(MemoryReceiptStore::default());
        let sink = ReceiptStoreSink::new(store.clone(), test_config()?);
        let span = OtlpSpan::new(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef",
            "gen_ai.tool.call",
        )
        .with_attribute("chio.verdict", serde_json::json!("allow"))
        .with_attribute(key, value);

        let error = match sink.export_traces(&OtlpGrpcTraceExport::from_spans(vec![span])) {
            Ok(_) => {
                return Err(std::io::Error::other(format!("{key} unexpectedly exported")).into());
            }
            Err(error) => error,
        };

        assert!(matches!(error, OTelReceiptExportError::InvalidSpan(_)));
        assert!(
            error.to_string().contains(key),
            "unexpected error for {key}: {error}"
        );
        assert!(store.receipts()?.is_empty());
    }

    Ok(())
}
