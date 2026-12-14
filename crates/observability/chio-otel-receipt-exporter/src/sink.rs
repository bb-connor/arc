use std::sync::Arc;

use chio_core::canonical::CanonicalBytes;
use chio_core::crypto::DisjointRoleKeys;
use chio_core::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::ToolCallAction, kinds::BoundaryClass,
    kinds::ObservationOutcome, kinds::ReceiptKind, kinds::RedactionMode, kinds::ToolOrigin,
    kinds::TrustLevel,
};
use chio_core::{sha256_hex, AuthorityRole, KeyId, PublicKey, RoleKeyResolver, RoleSigner, Signer};
use chio_kernel::otel::{
    ATTR_CHIO_AGENT_ID, ATTR_CHIO_KERNEL_ID, ATTR_CHIO_RECEIPT_ID, ATTR_CHIO_SERVER_ID,
    ATTR_GEN_AI_TOOL_NAME,
};
use chio_kernel::receipt_store::{
    ReceiptStore, ReceiptStoreError, ReceiptTrustSource, TrustedKernelKeys,
};
use uuid::Uuid;

use crate::denylist::strip_denied_attributes;
use crate::ingress::{attributes_to_map, OtlpGrpcTraceExport, OtlpSpan};

pub const RECEIPT_EXPORT_MAX_RESOURCE_SPANS: usize = 4_096;
pub const RECEIPT_EXPORT_MAX_SPANS: usize = 65_536;
pub const RECEIPT_EXPORT_MAX_ESTIMATED_BYTES: usize = 64 * 1024 * 1024;

/// Immutable operator selection. The decision snapshot excludes the independently
/// enrolled observation key even though both signers have the Receipt role.
struct IngressSelection {
    pin: PublicKey,
    decisions: ReceiptTrustSource,
    selected: Arc<TrustedKernelKeys>,
}

impl IngressSelection {
    fn require_current(&self) -> Result<(), OTelReceiptExportError> {
        self.decisions
            .require_current(&self.selected)
            .map_err(|_| OTelReceiptExportError::IngressAuthority)
    }

    fn check_signer(&self, signer: &RoleSigner) -> Result<(), OTelReceiptExportError> {
        self.require_current()?;
        let key = signer
            .public_key()
            .map_err(|_| OTelReceiptExportError::IngressAuthority)?;
        if key.id() != self.pin.id() || key.as_bytes() != self.pin.as_bytes() {
            return Err(OTelReceiptExportError::IngressAuthority);
        }
        self.require_current()
    }
}

/// Read-only verifier for one trace ingress, its tenant and its policy.
/// A withdrawn or replaced decision enrollment requires a new selection.
#[derive(Clone)]
pub struct TraceIngressVerifier {
    selection: Arc<IngressSelection>,
    tenant_id: Option<String>,
    policy_hash: String,
}

impl TraceIngressVerifier {
    /// Authenticate the complete observation before using any lookup attributes.
    pub fn verify(&self, receipt: &ChioReceipt) -> Result<(), OTelReceiptExportError> {
        self.selection.require_current()?;
        if receipt.signer != self.selection.pin.id()
            || receipt.tenant_id != self.tenant_id
            || receipt.policy_hash != self.policy_hash
            || receipt.receipt_kind != ReceiptKind::TraceObservation
            || receipt.boundary_class != BoundaryClass::DetectOnly
            || receipt.observation_outcome != Some(ObservationOutcome::Observed)
            || receipt.decision.is_some()
            || receipt.subject.is_some()
            || receipt.tool_origin != ToolOrigin::HostExecutedProviderReported
            || receipt.redaction_mode != RedactionMode::Summary
            || receipt.trust_level != TrustLevel::Verified
            || !matches!(receipt.verify_signature(&self.selection.pin), Ok(true))
            || !matches!(receipt.action.verify_hash(), Ok(true))
        {
            return Err(OTelReceiptExportError::IngressAuthority);
        }
        self.selection.require_current()
    }
}

#[derive(Clone)]
pub struct ReceiptStoreSinkConfig {
    signer: Arc<RoleSigner>,
    selection: Arc<IngressSelection>,
    pub policy_hash: String,
    pub default_capability_id: String,
    pub default_tool_server: String,
    pub default_tool_name: String,
    pub tenant_id: Option<String>,
}

impl ReceiptStoreSinkConfig {
    /// The host supplies a dedicated observation signer and its independent
    /// enrollment. The decision trust source must be the one the host uses
    /// for kernel decisions. Never enroll the observation key there.
    pub fn new(
        signer: RoleSigner,
        ingress_id: KeyId,
        enrolled: &DisjointRoleKeys,
        decisions: ReceiptTrustSource,
    ) -> Result<Self, OTelReceiptExportError> {
        if signer.role() != AuthorityRole::Receipt {
            return Err(OTelReceiptExportError::IngressAuthority);
        }
        let pin = enrolled
            .resolve(AuthorityRole::Receipt, &ingress_id)
            .filter(|key| key.id() == ingress_id)
            .ok_or(OTelReceiptExportError::IngressAuthority)?;
        let selected = decisions
            .snapshot()
            .map_err(|_| OTelReceiptExportError::IngressAuthority)?;
        if selected.ids().any(|id| *id == ingress_id) {
            return Err(OTelReceiptExportError::IngressAuthority);
        }
        let selection = Arc::new(IngressSelection {
            pin,
            decisions,
            selected,
        });
        selection.check_signer(&signer)?;
        Ok(Self {
            signer: Arc::new(signer),
            selection,
            policy_hash: "otel-receipt-exporter".to_string(),
            default_capability_id: "otel-ingress".to_string(),
            default_tool_server: "otel-collector".to_string(),
            default_tool_name: "gen_ai.tool.call".to_string(),
            tenant_id: None,
        })
    }

    /// Capture the configured tenant and policy without handing out the signer.
    #[must_use]
    pub fn verifier(&self) -> TraceIngressVerifier {
        TraceIngressVerifier {
            selection: Arc::clone(&self.selection),
            tenant_id: self.tenant_id.clone(),
            policy_hash: self.policy_hash.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReceiptStoreSinkSummary {
    pub accepted_spans: usize,
    pub appended_receipts: usize,
}

#[derive(Clone, Debug)]
pub struct CanonicalChioReceipt {
    receipt: ChioReceipt,
    canonical: Arc<CanonicalBytes>,
    // Process-local binding only. A retry cannot silently cross a withdrawal
    // and re-enrollment, including publication of the same decision keys.
    decisions: std::sync::Weak<TrustedKernelKeys>,
}

impl CanonicalChioReceipt {
    fn from_receipt(
        receipt: ChioReceipt,
        decisions: &Arc<TrustedKernelKeys>,
    ) -> Result<Self, OTelReceiptExportError> {
        let canonical = Arc::new(
            CanonicalBytes::from_serializable(&receipt)
                .map_err(|error| OTelReceiptExportError::Canonical(error.to_string()))?,
        );
        Ok(Self {
            receipt,
            canonical,
            decisions: Arc::downgrade(decisions),
        })
    }

    #[must_use]
    pub fn receipt(&self) -> &ChioReceipt {
        &self.receipt
    }

    /// The signed receipt id (stable across retries once prepared).
    #[must_use]
    pub fn receipt_id(&self) -> &str {
        &self.receipt.id
    }

    #[must_use]
    pub fn canonical(&self) -> &Arc<CanonicalBytes> {
        &self.canonical
    }

    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        self.canonical.as_bytes()
    }

    #[must_use]
    pub fn into_receipt(self) -> ChioReceipt {
        self.receipt
    }

    #[must_use]
    pub fn into_parts(self) -> (ChioReceipt, Arc<CanonicalBytes>) {
        (self.receipt, self.canonical)
    }
}

pub trait CanonicalReceiptSink: Send + Sync {
    fn append_chio_receipt_canonical(
        &self,
        receipt: CanonicalChioReceipt,
    ) -> Result<(), ReceiptStoreError>;
}

struct ReceiptStoreCanonicalAdapter {
    store: Arc<dyn ReceiptStore>,
}

impl ReceiptStoreCanonicalAdapter {
    fn new(store: Arc<dyn ReceiptStore>) -> Self {
        Self { store }
    }
}

impl CanonicalReceiptSink for ReceiptStoreCanonicalAdapter {
    fn append_chio_receipt_canonical(
        &self,
        receipt: CanonicalChioReceipt,
    ) -> Result<(), ReceiptStoreError> {
        self.store
            .append_chio_receipt_canonical(receipt.receipt(), receipt.canonical().as_ref())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum OTelReceiptExportError {
    #[error("OTEL trace ingress authority unavailable or mismatched")]
    IngressAuthority,
    #[error("invalid OTLP span provenance: {0}")]
    InvalidSpan(String),
    #[error("failed to canonicalize OTLP span: {0}")]
    Canonical(String),
    #[error("failed to sign Chio receipt: {0}")]
    Sign(chio_core::error::Error),
    #[error("OTEL exporter queue error: {0}")]
    Queue(String),
    #[error("failed to append Chio receipt: {0}")]
    ReceiptStore(#[from] ReceiptStoreError),
}

impl OTelReceiptExportError {
    pub(crate) fn is_retryable_batch_error(&self) -> bool {
        matches!(
            self,
            Self::ReceiptStore(ReceiptStoreError::Pool(_)) | Self::Queue(_)
        )
    }
}

pub struct ReceiptStoreSink {
    sink: Arc<dyn CanonicalReceiptSink>,
    config: ReceiptStoreSinkConfig,
    verifier: TraceIngressVerifier,
}

impl ReceiptStoreSink {
    pub fn new(store: Arc<dyn ReceiptStore>, config: ReceiptStoreSinkConfig) -> Self {
        Self::from_receipt_store(store, config)
    }

    /// Use a store that accepts independently verified trace observations.
    /// A decision-only store rejects this signer. Never add the ingress key
    /// to its kernel trust set to make an append succeed.
    pub fn from_receipt_store(
        store: Arc<dyn ReceiptStore>,
        config: ReceiptStoreSinkConfig,
    ) -> Self {
        Self::new_canonical(Arc::new(ReceiptStoreCanonicalAdapter::new(store)), config)
    }

    pub fn new_canonical(
        sink: Arc<dyn CanonicalReceiptSink>,
        config: ReceiptStoreSinkConfig,
    ) -> Self {
        Self {
            sink,
            verifier: config.verifier(),
            config,
        }
    }

    /// Generate the signed receipts for a batch once (pure, no store append).
    /// The caller caches the result so a retry never re-signs and never mints a
    /// fresh id for a span that was already prepared.
    pub fn prepare_receipts(
        &self,
        export: &OtlpGrpcTraceExport,
    ) -> Result<Vec<CanonicalChioReceipt>, OTelReceiptExportError> {
        validate_export_batch_limits(export)?;
        self.config.selection.require_current()?;
        export
            .spans()
            .map(|span| self.canonical_receipt_for_span(span))
            .collect()
    }

    /// Append `receipts[*appended..]`, advancing `*appended` after each success.
    /// Returns Err on the first failed append (with `*appended` = how many
    /// succeeded), so the caller can resume at exactly that cursor with the
    /// SAME ids.
    pub fn append_from(
        &self,
        receipts: &[CanonicalChioReceipt],
        appended: &mut usize,
    ) -> Result<(), OTelReceiptExportError> {
        let selection = &self.config.selection;
        selection.require_current()?;
        if *appended > receipts.len() {
            return Err(OTelReceiptExportError::IngressAuthority);
        }
        let decisions = Arc::downgrade(&selection.selected);
        while *appended < receipts.len() {
            let prepared = &receipts[*appended];
            if !prepared.decisions.ptr_eq(&decisions) {
                return Err(OTelReceiptExportError::IngressAuthority);
            }
            selection.check_signer(&self.config.signer)?;
            self.verifier.verify(prepared.receipt())?;
            self.sink.append_chio_receipt_canonical(prepared.clone())?;
            *appended += 1;
        }
        Ok(())
    }

    pub fn export_traces(
        &self,
        export: &OtlpGrpcTraceExport,
    ) -> Result<ReceiptStoreSinkSummary, OTelReceiptExportError> {
        let receipts = self.prepare_receipts(export)?;
        let mut appended = 0usize;
        self.append_from(&receipts, &mut appended)?;
        Ok(ReceiptStoreSinkSummary {
            accepted_spans: appended,
            appended_receipts: appended,
        })
    }

    pub fn receipt_for_span(&self, span: &OtlpSpan) -> Result<ChioReceipt, OTelReceiptExportError> {
        Ok(self.canonical_receipt_for_span(span)?.into_receipt())
    }

    pub fn canonical_receipt_for_span(
        &self,
        span: &OtlpSpan,
    ) -> Result<CanonicalChioReceipt, OTelReceiptExportError> {
        validate_trace_id(&span.trace_id)?;
        validate_span_id(&span.span_id)?;
        let source_receipt_id = optional_source_receipt_id(span)?;

        let sanitized_attributes = strip_denied_attributes(&span.attributes);
        let sanitized_attribute_map = attributes_to_map(&sanitized_attributes);
        let source_attribute_map = span.attribute_map();
        let source_payload = serde_json::json!({
            "trace_id": span.trace_id,
            "span_id": span.span_id,
            "name": span.name,
            "attributes": source_attribute_map,
            "started_at_unix_nano": span.started_at_unix_nano,
            "ended_at_unix_nano": span.ended_at_unix_nano,
        });
        let canonical_span = CanonicalBytes::from_value(&source_payload)
            .map_err(|error| OTelReceiptExportError::Canonical(error.to_string()))?;
        let action = ToolCallAction::from_parameters(serde_json::json!({
            "span_name": span.name,
            "attributes": sanitized_attribute_map,
        }))
        .map_err(OTelReceiptExportError::Sign)?;
        validate_span_verdict(span)?;
        let capability_id = optional_routing_attribute(span, "chio.capability.id")?
            .unwrap_or_else(|| self.config.default_capability_id.clone());
        let tool_server = optional_routing_attribute(span, ATTR_CHIO_SERVER_ID)?
            .unwrap_or_else(|| self.config.default_tool_server.clone());
        let tool_name = optional_routing_attribute(span, ATTR_GEN_AI_TOOL_NAME)?
            .unwrap_or_else(|| self.config.default_tool_name.clone());

        let selection = &self.config.selection;
        selection.check_signer(&self.config.signer)?;
        let body = ChioReceiptBody {
            id: next_receipt_id(),
            timestamp: timestamp_from_span(span),
            capability_id,
            tool_server,
            tool_name,
            action,
            decision: None,
            receipt_kind: ReceiptKind::TraceObservation,
            boundary_class: BoundaryClass::DetectOnly,
            observation_outcome: Some(ObservationOutcome::Observed),
            tool_origin: ToolOrigin::HostExecutedProviderReported,
            redaction_mode: RedactionMode::Summary,
            actor_chain: Vec::new(),
            content_hash: sha256_hex(canonical_span.as_bytes()),
            policy_hash: self.config.policy_hash.clone(),
            evidence: Vec::new(),
            metadata: Some(receipt_metadata(
                span,
                &sanitized_attributes,
                source_receipt_id,
            )),
            trust_level: TrustLevel::Verified,
            tenant_id: self.config.tenant_id.clone(),
            signer: selection.pin.id(),
            subject: None,
        };

        let receipt = ChioReceipt::sign(body, self.config.signer.as_ref())
            .map_err(OTelReceiptExportError::Sign)?;
        self.verifier.verify(&receipt)?;
        CanonicalChioReceipt::from_receipt(receipt, &selection.selected)
    }
}

fn optional_source_receipt_id(span: &OtlpSpan) -> Result<Option<&str>, OTelReceiptExportError> {
    match span.attribute_value(ATTR_CHIO_RECEIPT_ID) {
        None => Ok(None),
        Some(serde_json::Value::String(value)) if is_chio_receipt_id(value) => {
            Ok(Some(value.as_str()))
        }
        Some(serde_json::Value::String(_)) => Err(OTelReceiptExportError::InvalidSpan(format!(
            "{ATTR_CHIO_RECEIPT_ID} must be a 64-character lowercase hex receipt id"
        ))),
        Some(value) => Err(OTelReceiptExportError::InvalidSpan(format!(
            "{ATTR_CHIO_RECEIPT_ID} must be a string, got {value}"
        ))),
    }
}

fn optional_routing_attribute(
    span: &OtlpSpan,
    key: &str,
) -> Result<Option<String>, OTelReceiptExportError> {
    match span.attribute_value(key) {
        None => Ok(None),
        Some(serde_json::Value::String(value)) if is_non_empty_unpadded(value) => {
            Ok(Some(value.clone()))
        }
        Some(serde_json::Value::String(_)) => Err(OTelReceiptExportError::InvalidSpan(format!(
            "{key} must be a non-empty unpadded string"
        ))),
        Some(value) => Err(OTelReceiptExportError::InvalidSpan(format!(
            "{key} must be a string, got {value}"
        ))),
    }
}

fn is_non_empty_unpadded(value: &str) -> bool {
    !value.is_empty() && value.trim() == value
}

fn is_chio_receipt_id(value: &str) -> bool {
    value.len() == 64
        && value
            .chars()
            .all(|char| matches!(char, '0'..='9' | 'a'..='f'))
}

fn validate_export_batch_limits(
    export: &OtlpGrpcTraceExport,
) -> Result<(), OTelReceiptExportError> {
    let resource_spans = export.resource_spans.len();
    if resource_spans > RECEIPT_EXPORT_MAX_RESOURCE_SPANS {
        return Err(OTelReceiptExportError::Queue(format!(
            "OTLP export resource span group count {resource_spans} exceeds max {RECEIPT_EXPORT_MAX_RESOURCE_SPANS}"
        )));
    }

    let span_count = export.span_count();
    if span_count > RECEIPT_EXPORT_MAX_SPANS {
        return Err(OTelReceiptExportError::Queue(format!(
            "OTLP export span count {span_count} exceeds max {RECEIPT_EXPORT_MAX_SPANS}"
        )));
    }

    let estimated_bytes = export.estimated_bytes();
    if estimated_bytes > RECEIPT_EXPORT_MAX_ESTIMATED_BYTES {
        return Err(OTelReceiptExportError::Queue(format!(
            "OTLP export estimated byte size {estimated_bytes} exceeds max {RECEIPT_EXPORT_MAX_ESTIMATED_BYTES}"
        )));
    }

    Ok(())
}

fn receipt_metadata(
    span: &OtlpSpan,
    sanitized_attributes: &[crate::ingress::OtlpAttribute],
    source_receipt_id: Option<&str>,
) -> serde_json::Value {
    let mut metadata = serde_json::json!({
        "provenance": {
            "otel": {
                "trace_id": span.trace_id,
                "span_id": span.span_id
            }
        },
        "otel": {
            "schema": "otlp.grpc.trace.v1",
            "span_name": span.name,
            "kernel_id": span.attribute_string(ATTR_CHIO_KERNEL_ID),
            "agent_id": span.attribute_string(ATTR_CHIO_AGENT_ID),
            "source_verdict": span.attribute_string("chio.verdict"),
            "attributes": attributes_to_map(sanitized_attributes)
        }
    });

    if let Some(source_receipt_id) = source_receipt_id {
        if let Some(object) = metadata.as_object_mut() {
            object.insert(
                "correlation".to_string(),
                serde_json::json!({
                    "source_chio_receipt_id": source_receipt_id
                }),
            );
        }
    }

    metadata
}

fn validate_span_verdict(span: &OtlpSpan) -> Result<(), OTelReceiptExportError> {
    match span.attribute_value("chio.verdict") {
        None => Err(OTelReceiptExportError::InvalidSpan(
            "chio.verdict is required".to_string(),
        )),
        Some(serde_json::Value::String(verdict))
            if verdict == "allow" || verdict == "deny" || verdict == "incomplete" =>
        {
            let _ = observation_reason(span, verdict);
            Ok(())
        }
        Some(serde_json::Value::String(verdict)) => Err(OTelReceiptExportError::InvalidSpan(
            format!("chio.verdict must be allow, deny, or incomplete, got {verdict:?}"),
        )),
        Some(value) => Err(OTelReceiptExportError::InvalidSpan(format!(
            "chio.verdict must be a string, got {value}"
        ))),
    }
}

fn observation_reason(span: &OtlpSpan, verdict: &str) -> String {
    match verdict {
        "deny" => span
            .attribute_string("chio.deny.reason")
            .unwrap_or("otel span reported deny observation")
            .to_string(),
        "incomplete" => span
            .attribute_string("chio.incomplete.reason")
            .unwrap_or("otel span reported incomplete observation")
            .to_string(),
        _ => "otel span reported allow observation".to_string(),
    }
}

fn timestamp_from_span(span: &OtlpSpan) -> u64 {
    span.ended_at_unix_nano
        .or(span.started_at_unix_nano)
        .map(|nanos| nanos / 1_000_000_000)
        .unwrap_or(0)
}

fn next_receipt_id() -> String {
    format!("otel-{}", Uuid::now_v7())
}

fn validate_trace_id(value: &str) -> Result<(), OTelReceiptExportError> {
    if is_nonzero_lower_hex(value, 32) {
        Ok(())
    } else {
        Err(OTelReceiptExportError::InvalidSpan(format!(
            "trace_id must be 32 non-zero lowercase hex chars, got {value:?}"
        )))
    }
}

fn validate_span_id(value: &str) -> Result<(), OTelReceiptExportError> {
    if is_nonzero_lower_hex(value, 16) {
        Ok(())
    } else {
        Err(OTelReceiptExportError::InvalidSpan(format!(
            "span_id must be 16 non-zero lowercase hex chars, got {value:?}"
        )))
    }
}

fn is_nonzero_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value.chars().any(|char| char != '0')
        && value
            .chars()
            .all(|char| matches!(char, '0'..='9' | 'a'..='f'))
}

#[cfg(test)]
mod tests {
    use chio_core::Keypair;
    use std::error::Error;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct RecordingCanonicalSink {
        receipts: Mutex<Vec<CanonicalChioReceipt>>,
    }

    impl RecordingCanonicalSink {
        fn receipts(&self) -> Result<Vec<CanonicalChioReceipt>, ReceiptStoreError> {
            let guard = self
                .receipts
                .lock()
                .map_err(|_| ReceiptStoreError::Pool("receipt mutex poisoned".to_string()))?;
            Ok(guard.clone())
        }
    }

    impl CanonicalReceiptSink for RecordingCanonicalSink {
        fn append_chio_receipt_canonical(
            &self,
            receipt: CanonicalChioReceipt,
        ) -> Result<(), ReceiptStoreError> {
            let mut guard = self
                .receipts
                .lock()
                .map_err(|_| ReceiptStoreError::Pool("receipt mutex poisoned".to_string()))?;
            guard.push(receipt);
            Ok(())
        }
    }

    struct RotatingSigner {
        original: Keypair,
        replacement: Keypair,
        rotate_on_sign: AtomicBool,
        rotated: AtomicBool,
    }

    impl Signer for RotatingSigner {
        fn public_key(&self) -> Result<PublicKey, chio_core::Error> {
            if self.rotated.load(Ordering::SeqCst) {
                Ok(self.replacement.public_key())
            } else {
                Ok(self.original.public_key())
            }
        }

        fn sign(
            &self,
            message: chio_core::SigningMessage<'_>,
        ) -> Result<chio_core::crypto::SigningOutcome, chio_core::Error> {
            if self.rotate_on_sign.load(Ordering::SeqCst) {
                self.rotated.store(true, Ordering::SeqCst);
            }
            if self.rotated.load(Ordering::SeqCst) {
                Signer::sign(&self.replacement, message)
            } else {
                Signer::sign(&self.original, message)
            }
        }
    }

    #[test]
    fn rotating_backend_cannot_substitute_another_enrolled_ingress() -> Result<(), Box<dyn Error>> {
        let backend = Arc::new(RotatingSigner {
            original: Keypair::generate(),
            replacement: Keypair::generate(),
            rotate_on_sign: AtomicBool::new(false),
            rotated: AtomicBool::new(false),
        });
        let pin = backend.public_key()?;
        let decision = Keypair::generate().public_key();
        let enrolled = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, pin.clone()),
            (AuthorityRole::Receipt, backend.replacement.public_key()),
            (AuthorityRole::Receipt, decision.clone()),
        ])?;
        let decisions = ReceiptTrustSource::fixed(TrustedKernelKeys::new([decision], &enrolled)?);
        let config = ReceiptStoreSinkConfig::new(
            RoleSigner::new(AuthorityRole::Receipt, backend.clone()),
            pin.id(),
            &enrolled,
            decisions,
        )?;
        let store = Arc::new(RecordingCanonicalSink::default());
        let sink = ReceiptStoreSink::new_canonical(store.clone(), config);
        let span = OtlpSpan::new(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef",
            "gen_ai.tool.call",
        )
        .with_attribute("chio.verdict", serde_json::json!("allow"));
        let batch = OtlpGrpcTraceExport::from_spans(vec![span]);
        let prepared = sink.prepare_receipts(&batch)?;
        assert_eq!(prepared.len(), 1);
        assert!(prepared[0].receipt().verify_signature(&pin)?);

        // The replacement signs correctly and reports its own key. It is
        // enrolled for Receipt but was not the configured ingress.
        backend.rotate_on_sign.store(true, Ordering::SeqCst);
        assert!(matches!(
            sink.export_traces(&batch),
            Err(OTelReceiptExportError::Sign(
                chio_core::Error::InvalidSignature(_)
            ))
        ));
        assert!(backend.rotated.load(Ordering::SeqCst));
        assert!(matches!(
            sink.prepare_receipts(&batch),
            Err(OTelReceiptExportError::IngressAuthority)
        ));
        let mut cursor = 0;
        assert!(matches!(
            sink.append_from(&prepared, &mut cursor),
            Err(OTelReceiptExportError::IngressAuthority)
        ));
        assert_eq!(cursor, 0);
        assert!(store.receipts()?.is_empty());
        Ok(())
    }

    #[test]
    fn export_traces_passes_canonical_receipt_bytes_to_sink() -> Result<(), Box<dyn Error>> {
        let canonical_sink = Arc::new(RecordingCanonicalSink::default());
        let key = Keypair::generate();
        let pin = key.public_key();
        let decision = Keypair::generate().public_key();
        let enrolled = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, pin.clone()),
            (AuthorityRole::Receipt, decision.clone()),
        ])?;
        let decisions = ReceiptTrustSource::fixed(TrustedKernelKeys::new([decision], &enrolled)?);
        let config = ReceiptStoreSinkConfig::new(
            RoleSigner::new(AuthorityRole::Receipt, Arc::new(key)),
            pin.id(),
            &enrolled,
            decisions,
        )?;
        let sink = ReceiptStoreSink::new_canonical(canonical_sink.clone(), config);
        let span = OtlpSpan::new(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef",
            "gen_ai.tool.call",
        )
        .with_attribute("chio.verdict", serde_json::json!("allow"));

        let summary = sink.export_traces(&OtlpGrpcTraceExport::from_spans(vec![span]))?;
        let receipts = canonical_sink.receipts()?;
        let receipt = receipts
            .first()
            .ok_or_else(|| std::io::Error::other("missing canonical receipt"))?;
        let expected = CanonicalBytes::from_serializable(receipt.receipt())?;

        assert_eq!(summary.appended_receipts, 1);
        assert_eq!(receipt.canonical_bytes(), expected.as_bytes());
        assert_eq!(receipt.receipt().signer, pin.id());
        assert!(receipt.receipt().verify_signature(&pin)?);
        assert!(receipt.receipt().action.verify_hash()?);

        Ok(())
    }
}
