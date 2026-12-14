//! Authority roles and the signer that is bound to one.
//!
//! An [`AuthorityRole`] names one job a signing key does. The schema-to-role
//! table (`signed_artifact/roles.rs`) gives every wrapper schema id at most
//! one role. A [`RoleSigner`] signs only the schema ids of its role, and a
//! verifier calls [`ensure_schema_role`] before it resolves a key for a role
//! through a [`RoleKeyResolver`]. The list of roles is closed.

use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use super::{ExemptFormat, KeyId, PublicKey, Shared, Signer, SigningMessage, SigningOutcome};
use crate::error::{Error, Result};
use crate::signed_artifact::{
    is_any_role_schema, registered_wrapper_schema_role, schema_role_rows,
};

/// The job a signing key does. Closed: a new role is a change to this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityRole {
    /// Kernel receipts and the statements bound to them.
    Receipt,
    /// Execution nonces and caller dispatch authorization.
    Dispatch,
    /// Capability issuance, its roots and bindings, the issuer lifecycle, and
    /// the decisions and instructions that set price, bind cover, award
    /// amounts, grant underwriting or move money.
    Capability,
    /// Receipt-log checkpoints.
    Checkpoint,
    /// Active-response admission.
    ActiveResponse,
    /// Finding-pool allocation.
    FindingPool,
    /// Revocation roots, snapshots and checkpoints.
    Revocation,
    /// Key-log operator statements.
    KeyLogOperator,
    /// Key-log auditor readiness. Separate from the operator, which must not
    /// audit itself.
    KeyLogAuditor,
    /// Key-log witness statements.
    KeyLogWitness,
    /// Key-log artifact time anchors.
    KeyLogTimeAnchor,
    /// Flow recovery grants, setup and supporting statements.
    FlowRecovery,
    /// Recovery quorum signatures on key-log events.
    KeyLogRecovery,
    /// Semantic recovery statements under the pinned semantic root.
    SemanticRootRecovery,
    /// Kernel Recover transitions under the offline authority recovery root.
    AuthorityRecovery,
    /// Tool manifests.
    Manifest,
    /// WASM guard modules.
    GuardModule,
    /// TEE capture frames.
    CaptureFrame,
    /// Swarm authority artifacts.
    Swarm,
    /// Stop operator configuration.
    StopRoot,
    /// Requests between cluster nodes.
    ClusterPeer,
    /// Channel funding evidence and acknowledgement.
    ChannelFunding,
    /// Independent approval of a payer's channel reservation.
    ChannelReservation,
    /// Publication of a channel release authorization.
    ChannelReleasePublisher,
    /// A party's own identity key.
    Subject,
    /// One member of a quorum.
    QuorumMember,
    /// Quorum epoch checkpoints.
    EpochAnchor,
    /// Quorum authorization-slot checkpoints.
    SlotAnchor,
    /// The organisation's federation identity.
    FederationIdentity,
    /// Release manifests.
    ReleaseBuilder,
    /// Governance receipts, governance charters and cases, market penalties,
    /// and the registry namespace and trust activation.
    GovernanceAuthority,
    /// Operator configuration that checks other roles' keys.
    OperatorConfig,
    /// The `chio-secret-brokerd` sealed identity key, which must equal the
    /// pinned `broker_identity`.
    SecretBroker,
    /// An outside runtime-attestation verifier service, pinned; never the
    /// appraisal key.
    AttestationAuthority,
    /// The operator's proof-bundle seed, pinned by verifiers as
    /// `trusted_root_signer_keys`.
    ProofBundleIssuer,
    /// The external audit runner, pinned as `trusted_audit_runner`; never a
    /// broker, operator or approver key.
    AuditRunner,
    /// The trust service's attesting facts: reports, credit records and
    /// liability-market records. Never the capability key: a key that mints
    /// capabilities or decides must not sign facts about the world.
    /// Decisions and money-moving instructions stay on `Capability`.
    TrustServiceAttestation,
    /// JWS signing input only (RFC 7515), never a wrapper.
    ExemptJws,
    /// DSSE pre-authentication encoding only, never a wrapper.
    ExemptDsse,
    /// Economic state views, proposed batches and effect dispatch commits.
    EconomicAnchor,
}

impl AuthorityRole {
    /// Every role, in declaration order.
    pub const ALL: [AuthorityRole; 40] = [
        Self::Receipt,
        Self::Dispatch,
        Self::Capability,
        Self::Checkpoint,
        Self::ActiveResponse,
        Self::FindingPool,
        Self::Revocation,
        Self::KeyLogOperator,
        Self::KeyLogAuditor,
        Self::KeyLogWitness,
        Self::KeyLogTimeAnchor,
        Self::FlowRecovery,
        Self::KeyLogRecovery,
        Self::SemanticRootRecovery,
        Self::AuthorityRecovery,
        Self::Manifest,
        Self::GuardModule,
        Self::CaptureFrame,
        Self::Swarm,
        Self::StopRoot,
        Self::ClusterPeer,
        Self::ChannelFunding,
        Self::ChannelReservation,
        Self::ChannelReleasePublisher,
        Self::Subject,
        Self::QuorumMember,
        Self::EpochAnchor,
        Self::SlotAnchor,
        Self::FederationIdentity,
        Self::ReleaseBuilder,
        Self::GovernanceAuthority,
        Self::OperatorConfig,
        Self::SecretBroker,
        Self::AttestationAuthority,
        Self::ProofBundleIssuer,
        Self::AuditRunner,
        Self::TrustServiceAttestation,
        Self::ExemptJws,
        Self::ExemptDsse,
        Self::EconomicAnchor,
    ];

    /// The role's wire name, as serde writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Receipt => "receipt",
            Self::Dispatch => "dispatch",
            Self::Capability => "capability",
            Self::Checkpoint => "checkpoint",
            Self::ActiveResponse => "active_response",
            Self::FindingPool => "finding_pool",
            Self::Revocation => "revocation",
            Self::KeyLogOperator => "key_log_operator",
            Self::KeyLogAuditor => "key_log_auditor",
            Self::KeyLogWitness => "key_log_witness",
            Self::KeyLogTimeAnchor => "key_log_time_anchor",
            Self::FlowRecovery => "flow_recovery",
            Self::KeyLogRecovery => "key_log_recovery",
            Self::SemanticRootRecovery => "semantic_root_recovery",
            Self::AuthorityRecovery => "authority_recovery",
            Self::Manifest => "manifest",
            Self::GuardModule => "guard_module",
            Self::CaptureFrame => "capture_frame",
            Self::Swarm => "swarm",
            Self::StopRoot => "stop_root",
            Self::ClusterPeer => "cluster_peer",
            Self::ChannelFunding => "channel_funding",
            Self::ChannelReservation => "channel_reservation",
            Self::ChannelReleasePublisher => "channel_release_publisher",
            Self::Subject => "subject",
            Self::QuorumMember => "quorum_member",
            Self::EpochAnchor => "epoch_anchor",
            Self::SlotAnchor => "slot_anchor",
            Self::FederationIdentity => "federation_identity",
            Self::ReleaseBuilder => "release_builder",
            Self::GovernanceAuthority => "governance_authority",
            Self::OperatorConfig => "operator_config",
            Self::SecretBroker => "secret_broker",
            Self::AttestationAuthority => "attestation_authority",
            Self::ProofBundleIssuer => "proof_bundle_issuer",
            Self::AuditRunner => "audit_runner",
            Self::TrustServiceAttestation => "trust_service_attestation",
            Self::ExemptJws => "exempt_jws",
            Self::ExemptDsse => "exempt_dsse",
            Self::EconomicAnchor => "economic_anchor",
        }
    }

    /// Whether the role signs an exempt format instead of wrappers.
    #[must_use]
    pub const fn is_exempt(self) -> bool {
        matches!(self, Self::ExemptJws | Self::ExemptDsse)
    }
}

impl core::fmt::Display for AuthorityRole {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resolves the trusted key a verifier pins for `role` under `id`.
pub trait RoleKeyResolver {
    /// The key enrolled for `role` with id `id`, or `None`.
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey>;
}

/// Disjoint role sets supplied by local policy. Never populate this resolver
/// from keys attached to the message. An absent role has no trusted keys.
pub struct DisjointRoleKeys {
    keys: BTreeMap<KeyId, (AuthorityRole, PublicKey)>,
}

impl DisjointRoleKeys {
    /// Reject repeated keys, including repetitions within a single role.
    pub fn from_pins(pins: impl IntoIterator<Item = (AuthorityRole, PublicKey)>) -> Result<Self> {
        let mut keys = BTreeMap::new();
        for (role, key) in pins {
            let id = key.id();
            if keys.insert(id, (role, key)).is_some() {
                return Err(Error::InvalidKeyId(alloc::format!(
                    "duplicate role key {id}"
                )));
            }
        }
        Ok(Self { keys })
    }

    /// Replace the entire policy only after validating the proposed sets.
    pub fn reload(
        &mut self,
        pins: impl IntoIterator<Item = (AuthorityRole, PublicKey)>,
    ) -> Result<()> {
        *self = Self::from_pins(pins)?;
        Ok(())
    }

    /// Verify a single-role wrapper against the caller's expected role and
    /// independently pinned key. Custody statements require separate checks.
    /// Callers still enforce body semantics, purpose, scope and quorum.
    pub fn verify_single_role<T: Serialize>(
        &self,
        expected: AuthorityRole,
        pinned: &PublicKey,
        schema_id: &str,
        value: &T,
        signature: &super::Signature,
    ) -> Result<()> {
        if registered_wrapper_schema_role(schema_id) != Some(expected) {
            return Err(Error::RoleRefusedSchema { role: expected });
        }
        if self.resolve(expected, &pinned.id()).as_ref() != Some(pinned) {
            return Err(Error::SignerKeyMismatch);
        }
        super::verify_wrapped(pinned, schema_id, value, signature)
    }
}

impl RoleKeyResolver for DisjointRoleKeys {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        let (assigned, key) = self.keys.get(id)?;
        (*assigned == role).then(|| key.clone())
    }
}

/// Refuses `role` for `schema_id` unless the schema-to-role table gives the
/// id that role, or the id is an any-role id and `role` is a wrapper role.
/// A schema id with no row is refused for every role. Verifiers call this
/// before they resolve a key for `role`.
pub fn ensure_schema_role(schema_id: &str, role: AuthorityRole) -> Result<()> {
    let permitted = if is_any_role_schema(schema_id) {
        !role.is_exempt()
    } else {
        registered_wrapper_schema_role(schema_id) == Some(role)
    };
    if permitted {
        Ok(())
    } else {
        Err(Error::RoleRefusedSchema { role })
    }
}

/// For the two any-role schema ids: the statement must describe the key
/// that signs it. A verifier passes the key id the statement names and the
/// signer's key.
///
/// Returns [`Error::SignerKeyMismatch`] when `statement_key` is not
/// `signer`'s id, and [`Error::NotOwnCustodySchema`] for every schema id
/// outside the any-role set, whether or not it is registered or has a row.
pub fn ensure_own_custody_statement(
    schema_id: &str,
    statement_key: &KeyId,
    signer: &PublicKey,
) -> Result<()> {
    if !is_any_role_schema(schema_id) {
        return Err(Error::NotOwnCustodySchema {
            schema_id: schema_id.to_string(),
        });
    }
    if *statement_key == signer.id() {
        Ok(())
    } else {
        Err(Error::SignerKeyMismatch)
    }
}

/// SHA-512 of a schema id: the digest a wrapper carries at bytes 24..88.
fn schema_digest(schema_id: &str) -> [u8; 64] {
    Sha512::digest(schema_id.as_bytes()).into()
}

/// The schema digests `role` may sign: its table rows and, for a wrapper
/// role, the any-role ids. Empty for an exempt role.
fn role_schema_digests(role: AuthorityRole) -> Vec<[u8; 64]> {
    if role.is_exempt() {
        return Vec::new();
    }
    schema_role_rows()
        .iter()
        .filter(|(_, row_role)| *row_role == role)
        .map(|(schema_id, _)| *schema_id)
        .chain(crate::signed_artifact::any_role_schemas().iter().copied())
        .map(schema_digest)
        .collect()
}

/// A [`Signer`] bound to one [`AuthorityRole`].
///
/// A wrapper is signed only when its schema digest is in the role's digest
/// set, computed once at construction. An exempt format is signed only by
/// its exempt role, and an exempt role signs no wrapper. A refused message
/// never reaches the inner signer. The outcome must name the inner signer's
/// current key.
pub struct RoleSigner {
    role: AuthorityRole,
    inner: Shared<dyn Signer>,
    digests: Vec<[u8; 64]>,
}

impl RoleSigner {
    /// Bind `inner` to `role`.
    #[must_use]
    pub fn new(role: AuthorityRole, inner: Shared<dyn Signer>) -> Self {
        Self {
            role,
            inner,
            digests: role_schema_digests(role),
        }
    }

    /// The role this signer is bound to.
    #[must_use]
    pub fn role(&self) -> AuthorityRole {
        self.role
    }

    fn permits(&self, message: &SigningMessage<'_>) -> bool {
        match message.exempt_format() {
            Some(ExemptFormat::JwsSigningInput) => self.role == AuthorityRole::ExemptJws,
            Some(ExemptFormat::DssePae) => self.role == AuthorityRole::ExemptDsse,
            None => message
                .wrapper_schema_digest()
                .is_some_and(|digest| self.digests.iter().any(|allowed| allowed == digest)),
        }
    }
}

impl core::fmt::Debug for RoleSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RoleSigner")
            .field("role", &self.role)
            .field("schemas", &self.digests.len())
            .finish()
    }
}

impl Signer for RoleSigner {
    fn public_key(&self) -> Result<PublicKey> {
        self.inner.public_key()
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        if !self.permits(&message) {
            return Err(Error::RoleRefusedSchema { role: self.role });
        }
        let outcome = self.inner.sign(message)?;
        if outcome.public_key != self.inner.public_key()? {
            return Err(Error::SignerKeyMismatch);
        }
        Ok(outcome)
    }
}
