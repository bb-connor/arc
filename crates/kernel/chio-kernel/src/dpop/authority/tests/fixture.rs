//! Provision the Subject pin and independent Capability issuer before signing.

use super::*;

pub(super) struct Fixture {
    pub(super) subject: Arc<Keypair>,
    pub(super) subject_keys: DisjointRoleKeys,
    pub(super) capability: CapabilityToken,
    pub(super) proof: DpopProof,
    pub(super) action_hash: String,
}

impl Fixture {
    pub(super) fn new() -> TestResult<Self> {
        let subject = Arc::new(Keypair::from_seed(&[11; 32]));
        let issuer = Arc::new(Keypair::from_seed(&[12; 32]));
        let subject_keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Subject, subject.public_key()),
            (AuthorityRole::Capability, issuer.public_key()),
        ])?;
        let capability = CapabilityToken::sign(
            CapabilityTokenBody {
                id: "private-capability".into(),
                issuer: issuer.public_key().id(),
                subject: subject.public_key().id(),
                scope: ChioScope {
                    grants: vec![ToolGrant {
                        server_id: SERVER.into(),
                        tool_name: TOOL.into(),
                        operations: vec![Operation::Invoke],
                        constraints: vec![],
                        max_invocations: None,
                        max_cost_per_invocation: None,
                        max_total_cost: None,
                        dpop_required: Some(true),
                    }],
                    ..ChioScope::default()
                },
                issued_at: NOW - 1,
                expires_at: NOW + 3600,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            &RoleSigner::new(AuthorityRole::Capability, issuer.clone()),
        )?;
        assert!(capability.verify_signature(&issuer.public_key())?);
        let action_hash = sha256_hex(b"{}");
        let proof = sign_dpop_proof(
            DpopProofBody {
                schema: DPOP_SCHEMA.into(),
                replay_authority: authority().proof_authority(),
                capability_id: capability.id.clone(),
                tool_server: SERVER.into(),
                tool_name: TOOL.into(),
                action_hash: action_hash.clone(),
                nonce: NONCE.into(),
                issued_at: NOW,
                agent_key_id: subject.public_key().id(),
            },
            &RoleSigner::new(AuthorityRole::Subject, subject.clone()),
        )?;
        Ok(Self {
            subject,
            subject_keys,
            capability,
            proof,
            action_hash,
        })
    }

    pub(super) fn signer(&self) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Subject, self.subject.clone())
    }

    pub(super) fn invocation(&self) -> DpopInvocation<'_> {
        DpopInvocation {
            capability: &self.capability,
            subject_keys: &self.subject_keys,
            tool_server: SERVER,
            tool_name: TOOL,
            action_hash: &self.action_hash,
        }
    }

    pub(super) fn verify(&self, proof: &DpopProof) -> Result<VerifiedDpopReplayProof, KernelError> {
        verify_dpop_proof_stateless(proof, self.invocation(), &authority(), NOW)
    }
}

// The verifier must also reject a correctly signed, out-of-profile body
// submitted by a caller who did not use the hosted signing helper.
pub(super) fn signed_envelope(body: DpopProofBody, signer: &RoleSigner) -> TestResult<DpopProof> {
    let (outcome, _) = sign_wrapped(signer, DPOP_SCHEMA, &body)?;
    Ok(DpopProof {
        body,
        signature: outcome.signature,
    })
}
