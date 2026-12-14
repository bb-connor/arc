//! Keep a receipt page or snapshot under one local publication.
//! A full snapshot has two streams that must pass before either is written.

use super::*;
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};

pub(in super::super) struct ReceiptSelection<'a> {
    source: &'a ReceiptTrustSource,
    trusted: Arc<TrustedKernelKeys>,
    store: &'a SqliteReceiptStore,
}

pub(in super::super) struct AdmittedReceipts<'a> {
    selection: ReceiptSelection<'a>,
    tools: Vec<ChioReceipt>,
    children: Vec<ChildRequestReceipt>,
}

fn local_failure() -> CliError {
    CliError::cli_other_error("local receipt replication unavailable")
}

impl<'a> ReceiptSelection<'a> {
    pub(in super::super) fn new(
        state: &'a TrustServiceState,
        store: &'a SqliteReceiptStore,
    ) -> Result<Self, CliError> {
        let source = &state.config.receipt_trust;
        let trusted = source.snapshot().map_err(|_| local_failure())?;
        Ok(Self {
            source,
            trusted,
            store,
        })
    }

    pub(in super::super) fn current(&self) -> Result<(), CliError> {
        self.source
            .require_current(&self.trusted)
            .map_err(|_| local_failure())
    }

    /// Never attribute a refusal under a withdrawn or superseded local
    /// selection to the peer, including when decoding failed.
    pub(super) fn checked<T>(&self, result: Result<T, PeerProtocolError>) -> Result<T, PullError> {
        self.current()?;
        result.map_err(PullError::Protocol)
    }

    pub(super) fn received(
        &self,
        response: Result<ReceiptDeltaResponse, CliError>,
    ) -> Result<ReceiptDeltaResponse, PullError> {
        match response {
            Ok(page) if page.records.len() <= MAX_LIST_LIMIT => self.checked(Ok(page)),
            Ok(_) | Err(CliError::SignedJson(_)) => {
                self.checked(Err(PeerProtocolError::RejectedReceiptPage))
            }
            Err(_) => Err(PullError::Transient(CliError::cli_other_error(
                "peer receipt page unavailable",
            ))),
        }
    }

    pub(super) fn preflight(
        self,
        tools: Vec<StoredReceiptView>,
        children: Vec<StoredReceiptView>,
    ) -> Result<AdmittedReceipts<'a>, PullError> {
        let decode = || {
            // A snapshot can contain many tiny malformed values. Allocate
            // typed receipt storage only as records pass admission.
            let mut verified_tools = Vec::new();
            for record in tools {
                let receipt: ChioReceipt = serde_json::from_value(record.receipt)
                    .map_err(|_| PeerProtocolError::RejectedReceiptPage)?;
                self.trusted
                    .verify_tool_receipt(&receipt)
                    .map_err(|_| PeerProtocolError::RejectedReceiptPage)?;
                verified_tools.push(receipt);
            }
            let mut verified_children = Vec::new();
            for record in children {
                let receipt: ChildRequestReceipt = serde_json::from_value(record.receipt)
                    .map_err(|_| PeerProtocolError::RejectedReceiptPage)?;
                self.trusted
                    .verify_child_receipt(&receipt)
                    .map_err(|_| PeerProtocolError::RejectedReceiptPage)?;
                verified_children.push(receipt);
            }
            Ok((verified_tools, verified_children))
        };
        let (tools, children) = self.checked(decode())?;
        Ok(AdmittedReceipts {
            selection: self,
            tools,
            children,
        })
    }
}

impl AdmittedReceipts<'_> {
    pub(in super::super) fn current(&self) -> Result<(), CliError> {
        self.selection.current()
    }

    pub(in super::super) fn append(&self) -> Result<(), CliError> {
        self.current()?;
        let ReceiptSelection { store, trusted, .. } = &self.selection;
        for receipt in &self.tools {
            store
                .append_enrolled_chio_receipt(receipt, trusted)
                .map_err(|_| local_failure())?;
        }
        for receipt in &self.children {
            store
                .append_enrolled_child_receipt(receipt, trusted)
                .map_err(|_| local_failure())?;
        }
        self.current()
    }
}

pub(in super::super) fn snapshot<'a>(
    state: &'a TrustServiceState,
    heads: &ClusterReplicationHeadsView,
    tools: Vec<StoredReceiptView>,
    children: Vec<StoredReceiptView>,
) -> Result<Option<AdmittedReceipts<'a>>, PullError> {
    if tools.is_empty() && children.is_empty() && heads.tool_seq == 0 && heads.child_seq == 0 {
        return Ok(None);
    }
    let store = state.receipt_store.as_deref().ok_or_else(local_failure)?;
    let selection = ReceiptSelection::new(state, store)?;
    // Snapshot heads describe the actual emitted records, not the independent
    // status watermark. Receipt sequences can have legitimate retention gaps.
    for (records, head) in [(&tools, heads.tool_seq), (&children, heads.child_seq)] {
        let seqs = records.iter().map(|record| record.seq).collect::<Vec<_>>();
        selection.checked(require_forward_progress(0, &seqs))?;
        if seqs.into_iter().max().unwrap_or(0) != head {
            return selection.checked(Err(PeerProtocolError::RejectedReceiptPage));
        }
    }
    selection.preflight(tools, children).map(Some)
}
