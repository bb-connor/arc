use super::*;

#[path = "swarm_binding/fixtures.rs"]
mod fixtures;
use fixtures::{join_bundle, resign};

#[path = "swarm_binding/live_admission.rs"]
mod live_admission;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct BindingFixture {
    hook: ChioRuntimeAdmissionHook<InMemoryRuntimeAdmissionStore>,
    request: ToolCallRequest,
    swarm: SwarmAuthorityBundle,
}

impl BindingFixture {
    fn route_metadata(&self) -> serde_json::Value {
        let route = &self.swarm.route_plan_receipts[0];
        serde_json::json!({"route": {
            "bridge": route.bridge_id,
            "protocolTarget": route.protocol_target,
            "selectedRoute": route.selected_route
        }})
    }

    fn new() -> TestResult<Self> {
        Self::with_swarm(runtime_swarm_bundle(false)?)
    }

    fn with_swarm(swarm: SwarmAuthorityBundle) -> TestResult<Self> {
        Self::with_capability(
            swarm,
            swarm_fixtures::runtime_swarm_capability("task-child-a")?,
        )
    }

    fn with_capability(
        swarm: SwarmAuthorityBundle,
        capability: CapabilityToken,
    ) -> TestResult<Self> {
        chio_swarm_authority::verify_swarm_authority_for_admission(
            &swarm,
            &swarm_witness_pins()?,
        )?;
        let store = InMemoryRuntimeAdmissionStore::new();
        let mut admission = bundle();
        admission.destructive = false;
        admission.lease_id = None;
        admission.governance_receipt_id = None;
        let args = serde_json::json!({"record": "vendor-ledger-7", "value": "closed"});
        admission.binding.tool_args_sha256 = tool_args_sha256(&args)?;
        admission.binding.origin_kernel_id = None;
        admission.binding.capability_id = capability.id.clone();
        let bundle_hash = runtime_admission_bundle_sha256(&admission)?;
        store.insert_bundle(admission)?;
        let graphs = retained_swarm_graphs(&swarm);
        let mut request =
            chio_swarm_runtime_request(args, bundle_hash, swarm_runtime_context(&swarm)?)?;
        request.agent_id = capability.subject.to_hex();
        request.capability = capability;
        let hook = allowing_chio_policy_hook(store)?
            .with_swarm_witness_keys(trusted_swarm_witness_keys())
            .with_swarm_graph_source(graphs);
        Ok(Self {
            hook,
            request,
            swarm,
        })
    }

    fn prepared(
        &self,
        request: &ToolCallRequest,
    ) -> TestResult<
        super::super::preparation::PreparedHookAdmission<'_, InMemoryRuntimeAdmissionStore>,
    > {
        let route_metadata = self.route_metadata();
        match self.hook.prepare_request(&RuntimeAdmissionContext {
            request,
            extra_metadata: Some(&route_metadata),
            now_unix_secs: 1_800_000_001,
            now_unix_ms: 1_800_000_001_000,
            matched_grant_index: Some(0),
            local_kernel_id: "kernel.vendor-b".to_string(),
        })? {
            super::super::preparation::HookAdmissionPreparation::Prepared(prepared) => {
                Ok(*prepared)
            }
            super::super::preparation::HookAdmissionPreparation::Immediate(_) => {
                Err("valid swarm evidence did not prepare".into())
            }
        }
    }

    fn denied(
        &self,
        request: &ToolCallRequest,
    ) -> TestResult<chio_kernel::RuntimeAdmissionDecision> {
        prepare_denial(
            &self.hook,
            &RuntimeAdmissionContext {
                request,
                extra_metadata: Some(&self.route_metadata()),
                now_unix_secs: 1_800_000_001,
                now_unix_ms: 1_800_000_001_000,
                matched_grant_index: Some(0),
                local_kernel_id: "kernel.vendor-b".to_string(),
            },
        )
        .map_err(Into::into)
    }

    fn assert_denied_without_consuming(&self, request: &ToolCallRequest, code: &str) -> TestResult {
        let decision = self.denied(request)?;
        let metadata = decision.metadata.ok_or("missing denial metadata")?;
        assert_eq!(metadata["chio_runtime"]["failure_code"], code);
        assert!(metadata["chio_runtime"]
            .get("reserved_swarm_continuation_id")
            .is_none());
        self.prepared(&self.request)?;
        Ok(())
    }
}

#[test]
fn swarm_binding_denies_same_id_same_scope_reissued_capability() -> TestResult {
    let fixture = BindingFixture::new()?;
    let mut request = fixture.request.clone();
    let mut body = request.capability.body();
    body.expires_at -= 1;
    request.capability = CapabilityToken::sign(
        body,
        &chio_core_types::crypto::RoleSigner::new(
            chio_core_types::crypto::AuthorityRole::Capability,
            std::sync::Arc::new(swarm_witness_keypair()),
        ),
    )?;
    assert!(request
        .capability
        .verify_signature(&swarm_witness_keypair().public_key())?);
    assert_eq!(request.capability.id, fixture.request.capability.id);
    assert_eq!(
        scope_hash(&request.capability.scope)?,
        scope_hash(&fixture.request.capability.scope)?
    );
    fixture.assert_denied_without_consuming(&request, "chio_swarm_authority_rejected")
}

#[test]
fn swarm_binding_denies_referenced_sibling_witness() -> TestResult {
    let fixture = BindingFixture::new()?;
    let mut request = fixture.request.clone();
    let context = request
        .governed_intent
        .as_mut()
        .and_then(|intent| intent.context.as_mut())
        .ok_or_else(|| io::Error::other("missing fixture context"))?;
    let sibling = &fixture.swarm.witness_chains[1];
    context["chioSwarm"]["delegationWitness"] = serde_json::json!({
        "id": sibling.chain_id,
        "sha256": canonical_test_hash(sibling)?
    });
    fixture.assert_denied_without_consuming(&request, "chio_swarm_authority_ref_mismatch")
}

#[test]
fn swarm_binding_denies_changed_subject_issuer_scope_and_signature() -> TestResult {
    for mutation in ["subject", "issuer", "scope", "signature"] {
        let fixture = BindingFixture::new()?;
        let mut request = fixture.request.clone();
        let mut body = request.capability.body();
        let mut signer = swarm_witness_keypair();
        match mutation {
            "subject" => body.subject = Keypair::from_seed(&[57; 32]).public_key().id(),
            "issuer" => {
                signer = Keypair::from_seed(&[58; 32]);
                body.issuer = signer.public_key().id();
            }
            "scope" => body.scope.grants[0].max_invocations = Some(2),
            _ => {}
        }
        request.capability = CapabilityToken::sign(
            body,
            &chio_core_types::crypto::RoleSigner::new(
                chio_core_types::crypto::AuthorityRole::Capability,
                std::sync::Arc::new(signer.clone()),
            ),
        )?;
        request.agent_id = request.capability.subject.to_hex();
        if mutation == "signature" {
            request.capability.signature = signer.sign_exempt(
                chio_core_types::crypto::ExemptFormat::JwsSigningInput,
                b"unrelated payload",
            )?;
        } else {
            assert!(request.capability.verify_signature(&signer.public_key())?);
        }
        fixture.assert_denied_without_consuming(&request, "chio_swarm_authority_rejected")?;
    }
    Ok(())
}

#[test]
fn swarm_binding_checks_graph_scope_even_when_witness_digest_matches_request() -> TestResult {
    let capability = capability("cap-live-1")?;
    let mut swarm = runtime_swarm_bundle(false)?;
    swarm.witness_chains[0].hops[0].child_capability_digest = canonical_test_hash(&capability)?;
    resign(&mut swarm)?;
    let fixture = BindingFixture::with_capability(swarm, capability)?;
    let decision = fixture.denied(&fixture.request)?;
    assert!(
        !decision.allowed,
        "matching digest must not authorize a different graph scope"
    );
    assert_eq!(
        decision
            .metadata
            .ok_or_else(|| io::Error::other("missing denial"))?["chio_runtime"]["failure_code"],
        "chio_swarm_authority_rejected"
    );
    Ok(())
}

#[test]
fn swarm_preparation_pins_leaf_of_multihop_witness() -> TestResult {
    let fixture = BindingFixture::with_swarm(multihop_bundle()?)?;
    let prepared = fixture.prepared(&fixture.request)?;
    let binding = prepared
        .verified_swarm_request_binding
        .as_ref()
        .ok_or("missing prepared binding")?;
    assert_eq!(binding["task_id"], "task-child-a");
    assert_eq!(binding["graph_id"], fixture.swarm.task_graph.graph_id);
    assert_eq!(
        binding["capability_sha256"],
        canonical_test_hash(&fixture.request.capability)?
    );
    assert_eq!(
        binding["scope_sha256"],
        scope_hash(&fixture.request.capability.scope)?
    );
    Ok(())
}

#[test]
fn swarm_binding_join_root_requires_consistent_capability_on_every_outgoing_edge() -> TestResult {
    let root_cap = swarm_fixtures::runtime_swarm_capability("task-root")?;
    let valid = BindingFixture::with_capability(join_bundle()?, root_cap.clone())?;
    valid.prepared(&valid.request)?;

    let mut swarm = join_bundle()?;
    swarm.witness_chains[1].hops[0].parent_capability_digest = sha256_hex(b"different root");
    resign(&mut swarm)?;
    let invalid = BindingFixture::with_capability(swarm, root_cap)?;
    let decision = invalid.denied(&invalid.request)?;
    assert!(!decision.allowed, "{decision:#?}");
    assert_eq!(
        decision
            .metadata
            .ok_or_else(|| io::Error::other("missing denial"))?["chio_runtime"]["failure_code"],
        "chio_swarm_authority_rejected"
    );
    Ok(())
}

fn multihop_bundle() -> TestResult<SwarmAuthorityBundle> {
    let mut swarm = runtime_swarm_bundle(false)?;
    swarm.task_graph.multi_hop_witness_chains = true;
    let chain = &mut swarm.witness_chains[0];
    let intermediate_scope = runtime_swarm_scope(2);
    let intermediate_digest = sha256_hex(b"intermediate capability");
    let mut first = chain.hops[0].clone();
    first.child_scope_hash = scope_hash(&intermediate_scope)?;
    first.child_capability_digest = intermediate_digest.clone();
    first.scope_subset_proof =
        compute_attenuation_witness(&runtime_swarm_scope(3), &intermediate_scope)?;
    let mut last = chain.hops[0].clone();
    last.parent_scope_hash = scope_hash(&intermediate_scope)?;
    last.parent_capability_digest = intermediate_digest;
    last.scope_subset_proof =
        compute_attenuation_witness(&intermediate_scope, &runtime_swarm_scope(1))?;
    chain.hops = vec![first, last];
    resign(&mut swarm)?;
    Ok(swarm)
}
