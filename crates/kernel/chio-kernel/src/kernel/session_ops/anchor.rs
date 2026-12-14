//! Only an opening or a reserved change of the live session may sign an
//! anchor. A request references the committed epoch without signing it again.

use super::*;
use crate::kernel::authorities::{
    publication::{acquire_original_use, OriginalUsePermit},
    KernelAuthorities,
};
use chio_core_types::crypto::{canonical_json_bytes, sha256_hex, AuthorityRole, PublicKey};
use chio_core_types::session::{
    SessionAnchorBody, SessionAnchorContext, SessionAnchorReference, SessionProofBinding,
};

#[cfg(test)]
#[path = "anchor_tests.rs"]
mod tests;

fn mismatch() -> KernelError {
    KernelError::ReceiptSigningFailed(
        "session anchor conflicts with its original transition".into(),
    )
}

fn same_key(a: &PublicKey, b: &PublicKey) -> bool {
    a.id() == b.id() && a.as_bytes() == b.as_bytes()
}

/// A vacancy reservation is separate from the live map. Neither a signer
/// nor a store callback can observe a partially opened session or hold a
/// shard lock while calling back into the kernel.
struct OpeningSession<'a> {
    kernel: &'a ChioKernel,
    id: &'a SessionId,
}

impl<'a> OpeningSession<'a> {
    fn reserve(kernel: &'a ChioKernel, id: &'a SessionId) -> Result<Self, KernelError> {
        match kernel.opening_sessions.entry(id.clone()) {
            Entry::Occupied(_) => return Err(KernelError::SessionAlreadyExists(id.clone())),
            Entry::Vacant(entry) => drop(entry.insert(())),
        }
        let reserved = Self { kernel, id };
        if kernel.sessions.contains_key(id) {
            return Err(KernelError::SessionAlreadyExists(id.clone()));
        }
        Ok(reserved)
    }
}

impl Drop for OpeningSession<'_> {
    fn drop(&mut self) {
        self.kernel.opening_sessions.remove(self.id);
    }
}

struct Selection {
    snapshot: Arc<KernelAuthoritySnapshot>,
    key: PublicKey,
    _permit: OriginalUsePermit,
}

impl Selection {
    fn capture(kernel: &ChioKernel) -> Result<Self, KernelError> {
        let snapshot = kernel.authority_snapshot();
        let permit = acquire_original_use(&snapshot).ok_or_else(mismatch)?;
        let authorities = snapshot.authorities();
        let key = authorities
            .freeze(AuthorityRole::Receipt)
            .map_err(|_| mismatch())?
            .original_receipt_key(authorities)
            .ok_or_else(mismatch)?;
        if !snapshot.matches_active_key(AuthorityRole::Receipt, key)
            || key.id() == snapshot.dispatch_id()
            || key.as_bytes() == snapshot.dispatch_key().as_bytes()
        {
            return Err(mismatch());
        }
        Ok(Self {
            key: key.clone(),
            snapshot,
            _permit: permit,
        })
    }

    fn require_previous(&self, previous: &SessionAnchorSnapshot) -> Result<(), KernelError> {
        let (key, _) = previous.session_anchor.committed().ok_or_else(mismatch)?;
        if !same_key(key, &self.key) {
            return Err(mismatch());
        }
        committed_reference(previous).map(|_| ())
    }
}

// No public constructor, Clone or decoder. The owner consumes the exact
// independently derived body and cannot substitute a new subject or epoch.
pub(in crate::kernel) struct SessionAnchorAttempt<'a> {
    owner: &'a KernelAuthorities,
    body: SessionAnchorBody,
}

impl SessionAnchorAttempt<'_> {
    pub(in crate::kernel) fn into_body(
        self,
        owner: &KernelAuthorities,
    ) -> Result<SessionAnchorBody, KernelError> {
        if !std::ptr::eq(self.owner, owner) {
            return Err(mismatch());
        }
        Ok(self.body)
    }
}

fn epoch_body(
    epoch: &SessionAnchorSnapshot,
    key: &PublicKey,
) -> Result<SessionAnchorBody, KernelError> {
    let state = &epoch.session_anchor;
    let body = SessionAnchorBody::new(
        state.id(),
        SessionAnchorContext::new(
            epoch.session_id.clone(),
            epoch.agent_id.clone(),
            epoch.auth_context.clone(),
            SessionProofBinding::from_auth_context(&epoch.auth_context),
        ),
        state.auth_epoch(),
        state.issued_at(),
        key.clone(),
    )
    .map_err(|_| mismatch())?;
    if body.auth_context_hash != state.auth_context_hash()
        || body.id
            != format!(
                "{}:anchor:{}:{}",
                body.session_id,
                body.auth_epoch,
                body.auth_context_hash.get(..12).ok_or_else(mismatch)?
            )
    {
        return Err(mismatch());
    }
    Ok(body)
}

fn committed_reference(
    epoch: &SessionAnchorSnapshot,
) -> Result<&SessionAnchorReference, KernelError> {
    let (key, reference) = epoch.session_anchor.committed().ok_or_else(mismatch)?;
    let body = epoch_body(epoch, key)?;
    if reference.session_anchor_id != body.id
        || reference.session_anchor_hash
            != sha256_hex(&canonical_json_bytes(&body).map_err(|_| mismatch())?)
    {
        return Err(mismatch());
    }
    Ok(reference)
}

pub(super) fn request_reference(
    start: &SessionRequestStart,
) -> Result<SessionAnchorReference, KernelError> {
    if start.lineage.session_anchor_id != start.session.session_anchor.id()
        || start.lineage.auth_epoch != start.session.session_anchor.auth_epoch()
        || start.lineage.started_at < start.session.session_anchor.issued_at()
        || start.lineage.terminal_state.is_some()
    {
        return Err(mismatch());
    }
    committed_reference(&start.session).cloned()
}

impl ChioKernel {
    pub(super) fn open_anchored_session(
        &self,
        id: SessionId,
        agent_id: AgentId,
        capabilities: Vec<CapabilityToken>,
    ) -> Result<SessionId, KernelError> {
        let selected = Selection::capture(self)?;
        let opening = OpeningSession::reserve(self, &id)?;
        let mut session =
            Session::new_with_clock(id.clone(), agent_id, capabilities, Arc::clone(&self.clock))?;
        let candidate = session.session_anchor_snapshot();
        let reference = self.persist_anchor(
            &selected,
            &session,
            &candidate,
            None,
            &SessionAuthContext::in_process_anonymous(),
        )?;
        session.commit_initial_anchor(selected.key.clone(), reference);
        match self.sessions.entry(id.clone()) {
            Entry::Vacant(entry) => drop(entry.insert(Arc::new(session))),
            Entry::Occupied(_) => return Err(KernelError::SessionAlreadyExists(id.clone())),
        }
        drop(opening);
        Ok(id)
    }

    pub(super) fn change_session_anchor(
        &self,
        id: &SessionId,
        next: Option<SessionAuthContext>,
    ) -> Result<(), KernelError> {
        self.with_session(id, |session| {
            if next.is_none() && session.state() == crate::session::SessionState::Closed {
                return Ok(());
            }
            let previous = session.session_anchor_snapshot();
            let selected = Selection::capture(self)?;
            selected.require_previous(&previous)?;
            let Some(change) =
                session.reserve_anchor_transition(&previous.session_anchor, next.as_ref())?
            else {
                return Ok(());
            };
            let expected = next.unwrap_or_else(SessionAuthContext::in_process_anonymous);
            let reference = self.persist_anchor(
                &selected,
                session,
                change.candidate(),
                Some(&previous),
                &expected,
            )?;
            change.commit(selected.key.clone(), reference);
            Ok(())
        })
    }

    fn persist_anchor(
        &self,
        selected: &Selection,
        session: &Session,
        candidate: &SessionAnchorSnapshot,
        previous: Option<&SessionAnchorSnapshot>,
        expected_auth: &SessionAuthContext,
    ) -> Result<SessionAnchorReference, KernelError> {
        let state = &candidate.session_anchor;
        if &candidate.session_id != session.id()
            || candidate.agent_id != session.agent_id()
            || &candidate.auth_context != expected_auth
            || state.committed().is_some()
            || session
                .capabilities()
                .iter()
                .any(|cap| cap.subject.to_hex() != session.agent_id())
        {
            return Err(mismatch());
        }
        let supersedes = match previous {
            None if state.auth_epoch() == 0 && session.session_anchor() == *state => None,
            Some(prior)
                if prior.session_id == candidate.session_id
                    && prior.agent_id == candidate.agent_id
                    && session.session_anchor() == prior.session_anchor
                    && prior.session_anchor.auth_epoch().checked_add(1)
                        == Some(state.auth_epoch())
                    && prior.session_anchor.issued_at() <= state.issued_at() =>
            {
                Some(prior.session_anchor.id())
            }
            _ => return Err(mismatch()),
        };
        let owner = selected.snapshot.authorities();
        let attempt = SessionAnchorAttempt {
            owner,
            body: epoch_body(candidate, &selected.key)?,
        };
        let anchor = owner.sign_session_anchor(attempt)?;
        let reference = anchor.reference().map_err(|_| mismatch())?;
        let anchor_json = serde_json::to_value(&anchor).map_err(|_| mismatch())?;
        self.with_receipt_store(|store| {
            Ok(store.record_session_anchor(
                session.id().as_str(),
                &anchor.id,
                &anchor.auth_context_hash,
                anchor.issued_at,
                supersedes,
                &anchor_json,
            )?)
        })?;
        Ok(reference)
    }
}
