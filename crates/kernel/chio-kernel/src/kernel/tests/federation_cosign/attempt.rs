//! One-use file-read requests for these sessionless federation tests.
use super::*;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::evaluation::{EvaluationAuthority, OriginalEvaluationAuthority};
use crate::kernel::receipt_identity::ReceiptTenant;
use chio_core_types::capability::attenuation::scope_hash;
use chio_core_types::crypto::{AuthorityRole, RoleKeyResolver};
use std::collections::VecDeque;
use std::sync::Arc;

fn policy(server: &str) -> ChioScope {
    make_scope(vec![make_grant(server, "file_read")])
}

pub(super) fn file_kernel(mut config: KernelConfig, server: &str) -> ChioKernel {
    let issuer = config
        .authorities
        .key_id(AuthorityRole::Capability)
        .expect("Capability slot");
    let root = scope_hash(&policy(server)).expect("independent file-read policy");
    assert!(config.capability_trust_roots.insert(issuer, root).is_none());
    config.policy_hash = chio_core::crypto::sha256_hex(b"file-read-test-policy");
    make_kernel(config)
}

pub(super) fn local_file_call(
    owner: &ChioKernel,
    id: &str,
) -> Result<ToolCallResponse, KernelError> {
    let snapshot = owner.authority_snapshot();
    let subject = make_keypair().public_key();
    let capability = owner.issue_capability(&subject, policy("srv-local"), 300)?;
    assert_eq!(capability.subject, subject.id());
    let request = make_request_with_arguments(
        id,
        &capability,
        "file_read",
        "srv-local",
        serde_json::json!({"path":"/data/local.txt"}),
    );
    let original = OriginalEvaluationAuthority::for_test_evaluation(
        owner,
        &snapshot,
        &request,
        ReceiptTenant::LocalSystem,
    )?;
    owner.evaluate_tool_call_blocking(original, &request)
}

#[derive(Clone, Copy)]
pub(super) enum Case {
    Envelope,
    Unverified,
    NoStore,
    MissingPeer,
    MissingPeerAndCosigner,
    MissingCosigner,
    Eviction,
    Bounded,
}

impl Case {
    fn requests(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Envelope => &[("req-fed-1", "/data/fed.txt")],
            Self::Unverified => &[("req-forged-runtime-treaty", "/data/fed.txt")],
            Self::NoStore => &[("req-fed-v1-no-store", "/data/fed.txt")],
            Self::MissingPeer => &[("req-fed-missing-peer", "/data/fed.txt")],
            Self::MissingPeerAndCosigner => &[("req-fed-no-peer", "/data/fed.txt")],
            Self::MissingCosigner => &[("req-fed-no-cosigner", "/data/fed.txt")],
            Self::Eviction => &[
                ("req-fed-evict-a", "/data/fed-a.txt"),
                ("req-fed-evict-b", "/data/fed-b.txt"),
            ],
            Self::Bounded => &[
                ("req-fed-bounded-a", "/data/fed-a.txt"),
                ("req-fed-bounded-b", "/data/fed-b.txt"),
            ],
        }
    }
}

struct Attempt {
    request: ToolCallRequest,
    original: Vec<u8>,
}

pub(super) struct FileCalls<'a> {
    owner: &'a ChioKernel,
    snapshot: Arc<KernelAuthoritySnapshot>,
    subject: PublicKey,
    keys: &'a CosignKeys,
    pending: VecDeque<Attempt>,
    missing_peer: bool,
}

fn mismatch() -> KernelError {
    KernelError::DurableAdmission("unbound federation file-read test attempt".into())
}

impl<'a> FileCalls<'a> {
    pub(super) fn new(owner: &'a ChioKernel, keys: &'a CosignKeys, case: Case) -> Self {
        let snapshot = owner.authority_snapshot();
        let subject = make_keypair().public_key();
        let capability = owner
            .issue_capability(&subject, policy("srv-fed"), 300)
            .expect("file capability");
        let pending = case
            .requests()
            .iter()
            .map(|&(id, path)| {
                let mut request = make_request_with_arguments(
                    id,
                    &capability,
                    "file_read",
                    "srv-fed",
                    serde_json::json!({"path": path}),
                );
                request.agent_id = subject.id().to_hex();
                request.federated_origin_kernel_id = Some("kernel.org-a".into());
                let original = chio_core::canonical::canonical_json_bytes(&request)
                    .expect("original file request");
                Attempt { request, original }
            })
            .collect();
        Self {
            owner,
            snapshot,
            subject,
            keys,
            pending,
            missing_peer: matches!(case, Case::MissingPeer | Case::MissingPeerAndCosigner),
        }
    }

    pub(super) fn run(&mut self) -> Result<ToolCallResponse, KernelError> {
        self.consume(self.owner)
    }

    fn consume(&mut self, owner: &ChioKernel) -> Result<ToolCallResponse, KernelError> {
        let Attempt { request, original } = self.pending.pop_front().ok_or_else(mismatch)?;
        let snapshot = &self.snapshot;
        let now = owner.read_authority_time()?.as_secs();
        let expected = scope_hash(&policy("srv-fed")).map_err(|_| mismatch())?;
        let issuer = self.keys.issuer();
        if !std::ptr::eq(owner, self.owner)
            || !Arc::ptr_eq(snapshot, &owner.authority_snapshot())
            || owner.federation_local_kernel_id() != "kernel.org-b"
            || chio_core::canonical::canonical_json_bytes(&request).map_err(|_| mismatch())?
                != original
            || request.agent_id != self.subject.id().to_hex()
            || request.capability.subject != self.subject.id()
            || AuthorityRole::ALL
                .into_iter()
                .any(|role| snapshot.resolve(role, &self.subject.id()).is_some())
            || !snapshot.matches_active_key(AuthorityRole::Capability, &issuer)
            || !snapshot.matches_active_key(AuthorityRole::Receipt, &self.keys.receipt)
            || snapshot.trusted_scope_hash(&issuer.id()).as_ref() != Some(&expected)
            || scope_hash(&request.capability.scope).map_err(|_| mismatch())? != expected
            || !request
                .capability
                .verify_signature_at(&issuer, now)
                .map_err(|_| mismatch())?
        {
            return Err(mismatch());
        }
        let identity = self.keys.origin_identity.public_key();
        let enrolled = snapshot
            .authorities()
            .federation_peer_dsse_key("kernel.org-a", &identity);
        let peer = owner.federation_peer("kernel.org-a", now);
        if self.missing_peer {
            // Only the two rejection controls may enter without a handshake.
            // They have no enrolled bilateral peer and no runtime treaty.
            if peer.is_some()
                || enrolled.is_some()
                || snapshot.authorities().exempt_dsse().is_some()
                || owner.runtime_admission_hook.is_some()
                || owner
                    .capability_negotiation_for_remote(Some("kernel.org-a"), now)
                    .is_ok()
            {
                return Err(mismatch());
            }
        } else {
            let peer = peer.ok_or_else(mismatch)?;
            let enrolled = enrolled.ok_or_else(mismatch)?;
            let dsse = self.keys.origin_dsse.public_key();
            let verified = owner
                .verify_capability_full_pre_admit(
                    snapshot,
                    &request.capability,
                    Some("kernel.org-a"),
                    now,
                )
                .map_err(KernelError::DurableAdmission)?;
            if !snapshot.matches_active_key(AuthorityRole::ExemptDsse, &self.keys.local_dsse)
                || peer.kernel_id != "kernel.org-a"
                || peer.established_at > now
                || peer.public_key.id() != identity.id()
                || peer.public_key.as_bytes() != identity.as_bytes()
                || enrolled.id() != dsse.id()
                || enrolled.as_bytes() != dsse.as_bytes()
                || verified.subject() != self.subject.id()
                || verified.issuer() != issuer.id()
                || !verified.matches_verified_token_body(&request.capability)
            {
                return Err(mismatch());
            }
        }
        let response = owner.evaluate_tool_call_sync_with_session_and_security_context(
            EvaluationAuthority {
                snapshot,
                tenant: ReceiptTenant::LocalSystem,
            },
            &request,
            None,
            None,
            None,
            None,
        )?;
        if response.verdict == Verdict::Allow {
            assert!(response
                .receipt
                .verify_signature_for_subject(&self.keys.receipt, &self.subject.id())
                .expect("original Receipt and subject pins"));
        } else {
            assert!(response
                .receipt
                .verify_signature(&self.keys.receipt)
                .expect("original Receipt pin"));
        }
        if self.missing_peer {
            assert_eq!(response.verdict, Verdict::Deny);
            assert!(owner
                .federation_dsse_envelope(&response.receipt.id)
                .is_none());
        }
        Ok(response)
    }
}

#[test]
fn file_attempt_rejects_another_owner_mutated_request_and_replay_before_delivery() {
    let keys = CosignKeys::new();
    let first = keys.attach(file_kernel(keys.config(), "srv-fed"));
    let other = keys.attach(file_kernel(keys.config(), "srv-fed"));
    let mut wrong_owner = FileCalls::new(&first, &keys, Case::Envelope);
    assert!(matches!(
        wrong_owner.consume(&other),
        Err(KernelError::DurableAdmission(_))
    ));
    assert!(matches!(
        wrong_owner.run(),
        Err(KernelError::DurableAdmission(_))
    ));
    let mut changed = FileCalls::new(&first, &keys, Case::Envelope);
    changed
        .pending
        .front_mut()
        .expect("original call")
        .request
        .arguments = serde_json::json!({"path":"/data/substitution.txt"});
    assert!(matches!(
        changed.run(),
        Err(KernelError::DurableAdmission(_))
    ));
    let mut changed = FileCalls::new(&first, &keys, Case::Envelope);
    changed
        .pending
        .front_mut()
        .expect("original call")
        .request
        .capability
        .subject = make_keypair().public_key().id();
    assert!(matches!(
        changed.run(),
        Err(KernelError::DurableAdmission(_))
    ));
    assert!(first.receipt_log().is_empty());
    assert!(other.receipt_log().is_empty());
}
