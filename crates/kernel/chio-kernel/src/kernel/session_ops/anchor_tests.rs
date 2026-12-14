use super::*;
use crate::receipt_store::{
    OpeningReadScope, OpeningState, OpeningStatus, ReceiptStore, ReceiptStoreError,
};
use chio_core_types::receipt::{body::ChioReceipt, lineage::ChildRequestReceipt};
use chio_core_types::session::{RequestLineageRecord, SessionAnchor, CHIO_SESSION_ANCHOR_SCHEMA};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Default)]
struct AnchorStore {
    reject: AtomicBool,
    anchors: Mutex<Vec<SessionAnchor>>,
    requests: Mutex<Vec<RequestLineageRecord>>,
}

fn refused() -> ReceiptStoreError {
    ReceiptStoreError::Conflict("session test write refused".into())
}

impl ReceiptStore for AnchorStore {
    fn opening_status(&self, _: &str) -> Result<OpeningStatus, ReceiptStoreError> {
        Ok(OpeningStatus::Unknown)
    }
    fn read_openings(
        &self,
        _: &str,
        _: &OpeningReadScope,
    ) -> Result<OpeningState, ReceiptStoreError> {
        Ok(OpeningState::Unknown)
    }
    fn erase_openings(&self, _: &str, _: u64) -> Result<(), ReceiptStoreError> {
        Err(refused())
    }
    fn append_chio_receipt(&self, _: &ChioReceipt) -> Result<(), ReceiptStoreError> {
        Err(refused())
    }
    fn append_child_receipt(&self, _: &ChildRequestReceipt) -> Result<(), ReceiptStoreError> {
        Err(refused())
    }
    fn record_session_anchor(
        &self,
        session: &str,
        id: &str,
        hash: &str,
        issued_at: u64,
        supersedes: Option<&str>,
        value: &serde_json::Value,
    ) -> Result<(), ReceiptStoreError> {
        if self.reject.load(Ordering::SeqCst) {
            return Err(refused());
        }
        let anchor: SessionAnchor = serde_json::from_value(value.clone()).map_err(|_| refused())?;
        let mut records = self.anchors.lock().map_err(|_| refused())?;
        if anchor.id != id
            || anchor.session_id.as_str() != session
            || anchor.auth_context_hash != hash
            || anchor.issued_at != issued_at
            || supersedes
                != records
                    .iter()
                    .rev()
                    .find(|record| record.session_id == anchor.session_id)
                    .map(|record| record.id.as_str())
        {
            return Err(refused());
        }
        records.push(anchor);
        Ok(())
    }
    fn record_request_lineage(
        &self,
        _: &str,
        _: &str,
        _: Option<&str>,
        anchor: Option<&str>,
        _: u64,
        _: Option<&str>,
        value: &serde_json::Value,
    ) -> Result<(), ReceiptStoreError> {
        let record: RequestLineageRecord =
            serde_json::from_value(value.clone()).map_err(|_| refused())?;
        if Some(record.session_anchor.session_anchor_id.as_str()) != anchor {
            return Err(refused());
        }
        self.requests.lock().map_err(|_| refused())?.push(record);
        Ok(())
    }
}

fn kernel() -> TestResult<(ChioKernel, Arc<AnchorStore>)> {
    let mut config = crate::kernel::tests::settlement_test_config();
    config.checkpoint_batch_size = 0;
    let mut kernel = ChioKernel::new(config)?;
    let store = Arc::new(AnchorStore::default());
    kernel.set_receipt_store_handle(store.clone())?;
    Ok((kernel, store))
}

fn auth(principal: &str) -> SessionAuthContext {
    SessionAuthContext::streamable_http_static_bearer(principal, "credential", None)
}

#[test]
fn losing_and_failed_anchor_transitions_preserve_the_committed_epoch() -> TestResult {
    let (kernel, store) = kernel()?;
    let id = SessionId::new("anchor-race");
    let first = OpeningSession::reserve(&kernel, &id)?;
    assert!(kernel
        .open_session_with_id(id.clone(), "loser".into(), vec![])
        .is_err());
    assert!(kernel.session(&id).is_none());
    drop(first);
    store.reject.store(true, Ordering::SeqCst);
    assert!(kernel
        .open_session_with_id(id.clone(), "agent".into(), vec![])
        .is_err());
    assert!(kernel.session(&id).is_none());
    store.reject.store(false, Ordering::SeqCst);
    kernel.open_session_with_id(id.clone(), "agent".into(), vec![])?;
    let live = kernel.with_session(&id, |session| Ok(Arc::clone(session)))?;
    let initial = live.session_anchor_snapshot();
    let winning = auth("winner");
    {
        let _pending = live
            .reserve_anchor_transition(&initial.session_anchor, Some(&winning))?
            .ok_or("missing transition reservation")?;
        assert!(kernel.set_session_auth_context(&id, auth("loser")).is_err());
        assert!(kernel.close_session(&id).is_err());
        assert_eq!(live.session_anchor(), initial.session_anchor);
        assert_eq!(store.anchors.lock().map_err(|_| "store lock")?.len(), 1);
    }
    store.reject.store(true, Ordering::SeqCst);
    assert!(kernel
        .set_session_auth_context(&id, auth("failed"))
        .is_err());
    assert_eq!(live.auth_context(), initial.auth_context);
    assert_eq!(live.session_anchor(), initial.session_anchor);
    store.reject.store(false, Ordering::SeqCst);
    kernel.set_session_auth_context(&id, winning.clone())?;
    kernel.set_session_auth_context(&id, winning.clone())?;
    assert!(live
        .reserve_anchor_transition(&initial.session_anchor, Some(&auth("stale")))
        .is_err());
    assert_eq!(live.auth_context(), winning);
    assert_eq!(live.session_anchor().auth_epoch(), 1);
    let active = live.session_anchor();
    store.reject.store(true, Ordering::SeqCst);
    assert!(kernel.close_session(&id).is_err());
    assert_eq!(live.session_anchor(), active);
    store.reject.store(false, Ordering::SeqCst);
    kernel.close_session(&id)?;
    kernel.close_session(&id)?;
    let anchors = store.anchors.lock().map_err(|_| "store lock")?;
    assert_eq!(anchors.len(), 3);
    let (key, _) = initial
        .session_anchor
        .committed()
        .ok_or("unbound initial anchor")?;
    for (epoch, anchor) in anchors.iter().enumerate() {
        assert_eq!(anchor.schema, CHIO_SESSION_ANCHOR_SCHEMA);
        assert_eq!(anchor.auth_epoch, u64::try_from(epoch)?);
        assert_eq!(anchor.agent_id, "agent");
        assert_eq!(anchor.kernel_key.as_bytes(), key.as_bytes());
        assert!(anchor.verify_signature(key)?);
    }
    assert_eq!(anchors[1].reference()?, active.reference());
    assert_eq!(
        anchors[2].auth_context,
        SessionAuthContext::in_process_anonymous()
    );
    assert_eq!(anchors[2].reference()?, live.session_anchor().reference());
    Ok(())
}

#[test]
fn rotation_never_resigns_a_request_or_replaces_its_anchor() -> TestResult {
    let (kernel, store) = kernel()?;
    let id =
        kernel.open_session_with_id(SessionId::new("anchor-rotate"), "agent".into(), vec![])?;
    kernel.activate_session(&id)?;
    let before = kernel.authority_snapshot();
    let replacement = crate::kernel::tests::settlement_test_config();
    let rotate = || {
        kernel.reload_authorities(
            &before,
            Arc::clone(&replacement.authorities),
            &replacement.verify_only_keys,
            &replacement.capability_issuers,
            &replacement.capability_trust_roots,
        )
    };
    let selected = Selection::capture(&kernel)?;
    assert!(rotate().is_err());
    drop(selected);
    let after = rotate()?;
    let reference = store.anchors.lock().map_err(|_| "store lock")?[0].reference()?;
    let root = OperationContext::new(id.clone(), RequestId::new("root"), "agent".into());
    kernel.begin_session_request(&root, OperationKind::Heartbeat, true)?;
    kernel.begin_child_request(
        &root,
        RequestId::new("child"),
        OperationKind::Heartbeat,
        None,
        true,
    )?;
    let requests = store.requests.lock().map_err(|_| "store lock")?;
    assert_eq!(requests.len(), 2);
    assert!(requests
        .iter()
        .all(|request| request.session_anchor == reference));
    assert_eq!(
        requests[1].parent_request_id.as_ref(),
        Some(&root.request_id)
    );
    drop(requests);
    assert!(kernel
        .set_session_auth_context(&id, auth("foreign-key"))
        .is_err());
    let live = kernel.session(&id).ok_or("missing session")?;
    let mut epoch = live.session_anchor_snapshot();
    assert_eq!(committed_reference(&epoch)?, &reference);
    epoch.agent_id = "substitution".into();
    assert!(committed_reference(&epoch).is_err());
    let anchors = store.anchors.lock().map_err(|_| "store lock")?;
    assert_eq!(anchors.len(), 1);
    assert!(!after.matches_active_key(AuthorityRole::Receipt, &anchors[0].kernel_key));
    Ok(())
}

#[test]
fn anchor_slot_rejects_foreign_owner_key_or_schema() -> TestResult {
    let (kernel, store) = kernel()?;
    let id = kernel.open_session_with_id(SessionId::new("anchor-slot"), "agent".into(), vec![])?;
    let live = kernel.session(&id).ok_or("missing session")?;
    let selected = Selection::capture(&kernel)?;
    let owner = selected.snapshot.authorities();
    let foreign = crate::kernel::tests::settlement_test_config();
    let body = epoch_body(&live.session_anchor_snapshot(), &selected.key)?;
    assert!(owner
        .sign_session_anchor(SessionAnchorAttempt {
            owner: foreign.authorities.as_ref(),
            body: body.clone(),
        })
        .is_err());
    let mut wrong_schema = body.clone();
    wrong_schema.schema = "chio.invalid.v1".into();
    assert!(owner
        .sign_session_anchor(SessionAnchorAttempt {
            owner,
            body: wrong_schema,
        })
        .is_err());
    let mut wrong_key = body;
    wrong_key.kernel_key = selected.snapshot.dispatch_key().clone();
    assert!(owner
        .sign_session_anchor(SessionAnchorAttempt {
            owner,
            body: wrong_key,
        })
        .is_err());
    assert_eq!(store.anchors.lock().map_err(|_| "store lock")?.len(), 1);
    Ok(())
}
