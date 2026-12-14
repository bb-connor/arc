//! One immutable election and issuer installation, independent of transport.
//! No peer message or target database supplies an approval or verification key.
use super::*;
use crate::issuance::{
    BudgetAnchorSource, CapabilityIssuanceSource, SelectedBudgetAnchor, SqliteAuthorityHost,
};
use crate::{build_kernel_with_clock, policy, KernelAuthorityInputs};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner};
use chio_kernel::authority::{
    lifecycle::AuthorityKeyLifecycle, replication::AuthorityReplicationAnchor,
};
use chio_kernel::{
    AuthorityProfile, AuthoritySnapshot, AuthorityStoreError, AuthorityTrustedKeySnapshot,
    BudgetStoreError, ChioKernel, KernelAuthorities, KernelAuthoritiesSpec,
};
use chio_security_types::clock::{Clock, FixedClock};
use chio_store_sqlite::authority::{
    AuthorityEnrollment, AuthorityHeadLease, AuthorityHeadSource, AuthorityPublication,
    AuthorityRotationGuard, AuthoritySignerSource, SqliteCapabilityAuthority,
};
use chio_store_sqlite::budget_store::{
    budget_snapshot_anchor_chain_digest, budget_snapshot_anchor_set_digest,
    BudgetAnchorAuthorization, BudgetSnapshotAnchorCommitment,
};
use std::num::NonZeroU64;

struct Issuer {
    publication: Arc<AuthorityPublication>,
    backend: Arc<Keypair>,
}

struct Held(Arc<AuthorityPublication>);

impl AuthorityRotationGuard for Held {
    fn require_current(
        &self,
        publication: &AuthorityPublication,
    ) -> Result<(), AuthorityStoreError> {
        if !std::ptr::eq(self.0.as_ref(), publication) {
            return Err(AuthorityStoreError::Fence(
                "different test installation".into(),
            ));
        }
        Ok(())
    }
}

impl AuthorityHeadSource for Issuer {
    fn observe_head(&self) -> Result<AuthorityHeadLease, AuthorityStoreError> {
        self.publication
            .acquire(Box::new(Held(Arc::clone(&self.publication))))
    }
}

impl AuthoritySignerSource for Issuer {
    fn acquire(&self, head: &AuthorityHeadLease) -> Result<RoleSigner, AuthorityStoreError> {
        if head.publication_id() != self.publication.publication_id()
            || head.generation() != self.publication.generation()
            || head.election() != self.publication.election()
            || head.issuer().as_bytes() != self.backend.public_key().as_bytes()
        {
            return Err(AuthorityStoreError::Fence("different test issuer".into()));
        }
        Ok(RoleSigner::new(
            AuthorityRole::Capability,
            self.backend.clone(),
        ))
    }
}

#[derive(Clone)]
struct Approval {
    pins: Arc<DisjointRoleKeys>,
    history: AuthoritySnapshot,
    permitted: [(BudgetSnapshotAnchorCommitment, PublicKey); 1],
    leader: PublicKey,
    clock: FixedClock,
}

impl BudgetAnchorAuthorization for Approval {
    fn policy(&self) -> &DisjointRoleKeys {
        &self.pins
    }

    fn authority(&self) -> &AuthoritySnapshot {
        &self.history
    }

    fn commitments(&self) -> &[(BudgetSnapshotAnchorCommitment, PublicKey)] {
        &self.permitted
    }

    fn elected_leader(&self) -> (&str, u64, &PublicKey) {
        let body = &self.permitted[0].0;
        (&body.leader_url, body.election_term, &self.leader)
    }

    fn require_current(&self) -> Result<u64, BudgetStoreError> {
        // The selection and both hosts share one fixed instant. There is no
        // mutable provider or callback into the store while the lease is held.
        self.clock
            .unix_millis()
            .map(|now| now.as_secs())
            .map_err(|_| BudgetStoreError::Invariant("budget approval clock unavailable".into()))
    }
}

struct Anchors {
    approval: Approval,
    signer: Option<Arc<Keypair>>,
}

impl BudgetAnchorSource for Anchors {
    fn select(&self) -> Result<SelectedBudgetAnchor, AuthorityStoreError> {
        let signer = self
            .signer
            .as_ref()
            .map(|key| RoleSigner::new(AuthorityRole::Capability, key.clone()));
        Ok(SelectedBudgetAnchor::new(
            Box::new(self.approval.clone()),
            signer,
        ))
    }
}

fn kernel(issuer: Arc<Keypair>, clock: FixedClock) -> (ChioKernel, Arc<KernelAuthorities>) {
    let role = |role| RoleSigner::new(role, Arc::new(Keypair::generate()));
    let slots = Arc::new(
        KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: role(AuthorityRole::Receipt),
                dispatch: role(AuthorityRole::Dispatch),
                capability: RoleSigner::new(AuthorityRole::Capability, issuer),
                checkpoint: Some(role(AuthorityRole::Checkpoint)),
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Checkpointing,
        )
        .test_unwrap(),
    );
    let inputs = KernelAuthorityInputs {
        authorities: Arc::clone(&slots),
        verify_only_keys: Default::default(),
        capability_issuers: Default::default(),
        capability_trust_roots: Default::default(),
    };
    let policy = policy::LoadedPolicy {
        format: policy::PolicyFormat::ChioYaml,
        identity: policy::PolicyIdentity {
            source_hash: "budget-source".into(),
            runtime_hash: "budget-runtime".into(),
        },
        kernel: policy::KernelPolicyConfig::default(),
        default_capabilities: Vec::new(),
        guard_pipeline: chio_guards::GuardPipeline::new(),
        post_invocation_pipeline: chio_kernel::PostInvocationPipeline::new(),
        issuance_policy: None,
        runtime_assurance_policy: None,
        threshold_approval: None,
    };
    let kernel = build_kernel_with_clock(policy, inputs, Arc::new(clock)).test_unwrap();
    assert!(kernel.has_installed_authorities(&slots));
    (kernel, slots)
}

fn approve(
    source: &TrustServiceState,
    history: &AuthoritySnapshot,
    issuer: PublicKey,
    leader: PublicKey,
    term: NonZeroU64,
    clock: FixedClock,
) -> Approval {
    // The operator approves the source baseline before any cluster export.
    let baseline = source
        .budget_store
        .as_ref()
        .test_unwrap()
        .export_budget_snapshot()
        .test_unwrap();
    assert_eq!(baseline.usage_history_anchors.len(), 1);
    let mut body = BudgetSnapshotAnchorCommitment {
        schema: "chio.budget-snapshot-anchor-commitment.v1".into(),
        commit_sequence: 1,
        previous_chain_digest: "0".repeat(64),
        chain_digest: String::new(),
        anchor_set_digest: budget_snapshot_anchor_set_digest(&baseline.usage_history_anchors)
            .test_unwrap(),
        leader_url: "https://node-a".into(),
        election_term: term.get(),
        committed_at: clock.unix_millis().test_unwrap().as_secs(),
        signer: issuer.id(),
    };
    body.chain_digest = budget_snapshot_anchor_chain_digest(&body).test_unwrap();
    let pins = DisjointRoleKeys::from_pins([
        (AuthorityRole::Capability, issuer.clone()),
        (AuthorityRole::Capability, leader.clone()),
    ])
    .test_unwrap();
    Approval {
        pins: Arc::new(pins),
        history: history.clone(),
        permitted: [(body, issuer)],
        leader,
        clock,
    }
}

pub(super) fn install(
    source: &mut TrustServiceState,
    target: &mut TrustServiceState,
) -> Result<(ChioKernel, BudgetSnapshotAnchorCommitment), AuthorityStoreError> {
    update_peer_reachable(source, "https://node-b");
    update_peer_reachable(target, "https://node-a");
    let elected = cluster_consensus_view(source).test_unwrap();
    let follower = cluster_consensus_view(target).test_unwrap();
    assert!(elected.has_quorum && follower.has_quorum);
    assert_eq!(elected.role, "leader");
    assert_eq!(follower.role, "follower");
    assert_eq!(elected.leader_url.as_deref(), Some("https://node-a"));
    assert_eq!(follower.leader_url, elected.leader_url);
    assert_eq!(follower.election_term, elected.election_term);
    let term = NonZeroU64::new(elected.election_term).test_unwrap();
    let at = source
        .finding_challenge_clock
        .unix_millis()
        .test_unwrap()
        .as_secs();
    let clock = FixedClock::new(at);
    let backend = Arc::new(Keypair::generate());
    let issuer = backend.public_key();
    let leader = Arc::new(Keypair::generate());
    for state in [&*source, &*target] {
        for peer in state.config.access.peers().iter() {
            assert_ne!(issuer.id(), peer.public_key.id());
            assert_ne!(leader.public_key().id(), peer.public_key.id());
        }
    }

    let history = AuthoritySnapshot {
        key_id: issuer.id(),
        generation: 1,
        rotated_at: at,
        trusted_keys: vec![AuthorityTrustedKeySnapshot {
            key_id: issuer.id(),
            generation: 1,
            activated_at: at,
            lifecycle: AuthorityKeyLifecycle::Active,
        }],
    };
    let approval = approve(
        source,
        &history,
        issuer.clone(),
        leader.public_key(),
        term,
        clock,
    );
    let anchor = AuthorityReplicationAnchor::new("budget-anchor-test".into(), history)?;
    let pins =
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, issuer.clone())]).test_unwrap();
    let enrollment = AuthorityEnrollment::new(anchor, pins)?;
    let observer = Arc::new(enrollment.observer());
    let publication = AuthorityPublication::new(&enrollment, issuer.id(), NonZeroU64::MIN)?
        .elected("https://node-a".into(), term)?;
    let owner = Arc::new(Issuer {
        publication: Arc::new(publication),
        backend: Arc::clone(&backend),
    });
    let enrollment = Arc::new(enrollment.with_local_head(owner.clone()));
    let (kernel, slots) = kernel(backend, clock);
    let path = source.config.authority_db_path.clone().test_unwrap();
    let policy = source
        .config
        .authority_replication_clock_policy()
        .test_unwrap();
    let issuance = Arc::new(
        CapabilityIssuanceSource::new_sqlite(
            &kernel,
            |clock| {
                SqliteAuthorityHost::issuer(path, clock, policy, enrollment, owner.clone())?
                    .with_budget_anchors(Arc::new(Anchors {
                        approval: approval.clone(),
                        signer: Some(leader),
                    }))
            },
            move || Ok(Arc::clone(&slots)),
            None,
        )
        .test_unwrap(),
    );
    let host = issuance.sqlite_host().test_unwrap();
    let authority = SqliteCapabilityAuthority::provision(
        host.path(),
        host.clock(),
        host.policy(),
        host.enrollment(),
        Some(owner),
    )?;
    assert!(authority.seed_cluster_fence(Some("https://node-a"), term.get())?);
    source.config.sqlite_authority = Some(Arc::clone(host));
    source.config.capability_issuance = Some(issuance);
    source.finding_challenge_clock = source.config.authority_clock();
    source.config.validate_sqlite_authority().test_unwrap();

    let path = target.config.authority_db_path.clone().test_unwrap();
    let policy = target
        .config
        .authority_replication_clock_policy()
        .test_unwrap();
    target.finding_challenge_clock = Arc::new(clock);
    let observer_host = || {
        SqliteAuthorityHost::observer(
            path.clone(),
            Arc::clone(&target.finding_challenge_clock),
            policy,
            Arc::clone(&observer),
        )
        .test_unwrap()
    };
    drop(SqliteCapabilityAuthority::provision(
        &path,
        Arc::clone(&target.finding_challenge_clock),
        policy,
        Arc::clone(&observer),
        None,
    )?);
    let approved = approval.permitted[0].0.clone();
    let mut wrong = approval.clone();
    let body = &mut wrong.permitted[0].0;
    body.anchor_set_digest = "ab".repeat(32);
    assert_ne!(body.anchor_set_digest, approved.anchor_set_digest);
    body.chain_digest = budget_snapshot_anchor_chain_digest(body).test_unwrap();

    // Both negative controls see a genuine source export. Neither may leave a
    // partial baseline on the same observer that accepts the approved import.
    let observer_with = |approval| {
        observer_host()
            .with_budget_anchors(Arc::new(Anchors {
                approval,
                signer: None,
            }))
            .test_unwrap()
    };
    assert_unapproved_imports_refused(
        source,
        target,
        &approved,
        [(observer_host(), true), (observer_with(wrong), false)],
    );
    target.config.sqlite_authority = Some(observer_with(approval));
    target.config.validate_sqlite_authority().test_unwrap();
    update_peer_reachable(source, "https://node-b");
    update_peer_reachable(target, "https://node-a");
    Ok((kernel, approved))
}

fn assert_unapproved_imports_refused(
    source: &TrustServiceState,
    target: &TrustServiceState,
    approved: &BudgetSnapshotAnchorCommitment,
    cases: [(Arc<SqliteAuthorityHost>, bool); 2],
) {
    let store = target.budget_store.as_ref().test_unwrap();
    let before = store.export_budget_snapshot().test_unwrap();
    assert!(before.usage_history_anchors.is_empty());
    for (refused, missing) in cases {
        let mut unapproved = target.clone();
        unapproved.config.sqlite_authority = Some(refused);
        unapproved.config.validate_sqlite_authority().test_unwrap();
        update_peer_reachable(source, "https://node-b");
        let snapshot = build_cluster_state_snapshot(source).test_unwrap();
        assert_eq!(
            snapshot
                .budget_anchor_provenance
                .as_ref()
                .test_unwrap()
                .chain[0]
                .body,
            *approved
        );
        update_peer_reachable(&unapproved, "https://node-a");
        let error =
            apply_cluster_snapshot(&unapproved, "https://node-a", snapshot).test_unwrap_err();
        if missing {
            assert!(matches!(
                error,
                CliError::AuthorityStore(AuthorityStoreError::Fence(_))
            ));
        } else {
            assert!(matches!(error, CliError::Chio(_)));
        }
        assert_eq!(store.export_budget_snapshot().test_unwrap(), before);
    }
}
