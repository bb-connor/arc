//! Test-owned signing backends and original verification pins. Neither
//! handshake evidence nor a signed receipt can populate these selections.
use super::*;
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use chio_core_types::crypto::{AuthorityRole, KeySet, RoleSigner};
use std::sync::Arc;

struct HostSlots {
    receipt: Arc<Keypair>,
    dispatch: Arc<Keypair>,
    capability: Arc<Keypair>,
    checkpoint: Arc<Keypair>,
    dsse: Arc<Keypair>,
}

impl HostSlots {
    fn install(&self, dsse: Option<Arc<Keypair>>) -> KernelAuthorities {
        let profile = if dsse.is_some() {
            AuthorityProfile::CheckpointingFederated
        } else {
            AuthorityProfile::Checkpointing
        };
        KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: RoleSigner::new(AuthorityRole::Receipt, self.receipt.clone()),
                dispatch: RoleSigner::new(AuthorityRole::Dispatch, self.dispatch.clone()),
                capability: RoleSigner::new(AuthorityRole::Capability, self.capability.clone()),
                checkpoint: Some(RoleSigner::new(
                    AuthorityRole::Checkpoint,
                    self.checkpoint.clone(),
                )),
                finding_pool: None,
                exempt_dsse: dsse.map(|key| RoleSigner::new(AuthorityRole::ExemptDsse, key)),
            },
            profile,
        )
        .expect("distinct host roles")
    }
}

pub(in crate::kernel::tests) struct CosignKeys {
    host: HostSlots,
    authorities: Arc<KernelAuthorities>,
    local_identity: Keypair,
    pub(in crate::kernel::tests) origin_identity: Keypair,
    pub(in crate::kernel::tests) origin_dsse: Arc<Keypair>,
    pub(in crate::kernel::tests) local_dsse: PublicKey,
    pub(in crate::kernel::tests) receipt: PublicKey,
}

impl CosignKeys {
    pub(in crate::kernel::tests) fn new() -> Self {
        let host = HostSlots {
            receipt: Arc::new(make_keypair()),
            dispatch: Arc::new(make_keypair()),
            capability: Arc::new(make_keypair()),
            checkpoint: Arc::new(make_keypair()),
            dsse: Arc::new(make_keypair()),
        };
        let origin_identity = make_keypair();
        let origin_dsse = Arc::new(make_keypair());
        let authorities = host
            .install(Some(host.dsse.clone()))
            .with_federation_peer(
                "kernel.org-a".into(),
                origin_identity.public_key(),
                origin_dsse.public_key(),
            )
            .expect("explicit peer enrollment");
        Self {
            receipt: host.receipt.public_key(),
            local_dsse: host.dsse.public_key(),
            host,
            authorities: Arc::new(authorities),
            local_identity: make_keypair(),
            origin_identity,
            origin_dsse,
        }
    }

    pub(in crate::kernel::tests) fn config(&self) -> KernelConfig {
        let mut config = make_config();
        config.authorities = self.authorities.clone();
        for (role, key) in [
            (
                AuthorityRole::FederationIdentity,
                self.origin_identity.public_key(),
            ),
            (AuthorityRole::ExemptDsse, self.origin_dsse.public_key()),
        ] {
            let keys = KeySet::from_untrusted_keys([key]).expect("test role pin");
            assert!(config.verify_only_keys.insert(role, keys).is_none());
        }
        config
    }

    pub(in crate::kernel::tests) fn config_with_rotated_dsse(&self) -> KernelConfig {
        let mut config = self.config();
        config.authorities = Arc::new(
            self.host
                .install(Some(Arc::new(make_keypair())))
                .with_federation_peer(
                    "kernel.org-a".into(),
                    self.origin_identity.public_key(),
                    self.origin_dsse.public_key(),
                )
                .expect("unchanged original peer enrollment"),
        );
        config
    }

    pub(super) fn without_peer(&self) -> KernelConfig {
        let mut config = make_config();
        config.authorities = Arc::new(self.host.install(None));
        config
    }

    pub(super) fn issuer(&self) -> PublicKey {
        self.host.capability.public_key()
    }

    pub(in crate::kernel::tests) fn peer(&self, now: u64) -> FederationPeer {
        let trust = KernelTrustExchange::new("kernel.org-b", self.local_identity.clone())
            .with_trusted_peer("kernel.org-a", self.origin_identity.public_key());
        handshake_and_pin(&trust, "kernel.org-a", &self.origin_identity, now)
    }

    pub(super) fn attach(&self, kernel: ChioKernel) -> ChioKernel {
        kernel.set_federation_local_kernel_id("kernel.org-b");
        let now = kernel
            .read_authority_time()
            .expect("peer admission clock")
            .as_secs();
        kernel.with_federation_peers(vec![self.peer(now)])
    }

    pub(super) fn t1_peer(&self, now: u64) -> FederationPeer {
        let trust = KernelTrustExchange::new("kernel.org-b", self.local_identity.clone())
            .with_trusted_peer("kernel.org-a", self.origin_identity.public_key());
        let signer = RoleSigner::new(
            AuthorityRole::FederationIdentity,
            Arc::new(self.origin_identity.clone()),
        );
        let envelope = PeerHandshakeEnvelope::sign_with_backend_and_capabilities(
            "kernel.org-a",
            "kernel.org-b",
            "nonce-cosign",
            now,
            Default::default(),
            &signer,
            CapabilityNegotiation::t1_default(),
        )
        .expect("signed T1 negotiation");
        trust
            .accept_envelope(&envelope, "kernel.org-a", now)
            .expect("original identity pin")
    }

    pub(in crate::kernel::tests) fn hook(
        &self,
        snapshot: Arc<KernelAuthoritySnapshot>,
    ) -> TreatyDsseAdmissionHook {
        TreatyDsseAdmissionHook::new(
            self.origin_dsse.clone(),
            snapshot,
            self.receipt.clone(),
            self.local_dsse.clone(),
        )
    }

    pub(in crate::kernel::tests) fn cosigner(&self) -> Arc<InProcessCoSigner> {
        Arc::new(
            InProcessCoSigner::new(
                "kernel.org-a",
                RoleSigner::new(AuthorityRole::ExemptDsse, self.origin_dsse.clone()),
                self.local_dsse.clone(),
                self.receipt.clone(),
            )
            .expect("independent cosigner pins"),
        )
    }
}

#[test]
fn rotating_only_local_dsse_preserves_the_original_peer_and_other_slots() {
    let keys = CosignKeys::new();
    let first = keys.config();
    let second = keys.config();
    assert!(Arc::ptr_eq(&first.authorities, &second.authorities));
    let rotated = keys.config_with_rotated_dsse();
    let snapshot = KernelAuthoritySnapshot::new(
        rotated.authorities,
        &rotated.verify_only_keys,
        &rotated.capability_issuers,
    )
    .expect("rotated role installation");
    for (role, original) in first.authorities.slot_keys() {
        assert_eq!(
            snapshot.matches_active_key(role, original),
            role != AuthorityRole::ExemptDsse,
        );
    }
    let peer = snapshot
        .authorities()
        .federation_peer_dsse_key("kernel.org-a", &keys.origin_identity.public_key())
        .expect("same peer enrollment");
    assert_eq!(peer.id(), keys.origin_dsse.public_key().id());
    assert_eq!(peer.as_bytes(), keys.origin_dsse.public_key().as_bytes());
}
