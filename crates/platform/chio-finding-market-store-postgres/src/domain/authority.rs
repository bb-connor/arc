//! Event authorization comes from the host independently of the submitted or stored bytes.
use std::sync::Arc;

use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver};
use chio_core_types::{registered_wrapper_schema_role, sha256_hex};
use chio_finding::FindingStatusOperatorAuthorization;

use super::{
    HostedMarketDomainEventKind as Kind, HostedMarketStoreError as Error, HostedTenantId,
    PostgresFindingMarketStore,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostedDomainUse {
    Fresh,
    Retained,
}

/// Exact lookup coordinates. Hosts must match all five fields against policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedDomainScope {
    pub tenant: HostedTenantId,
    pub event_kind: Kind,
    pub aggregate_id: String,
    pub event_id: String,
    pub usage: HostedDomainUse,
}

/// Additional authority required by the artifact's own verification contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostedDomainIdentity {
    Signer,
    Admission { venue_id: String },
    Penalty { authority_id: String },
    BuyerChallenge { audit_authority: KeyId },
    VenueChallenge,
    Status(Box<FindingStatusOperatorAuthorization>),
}

/// A retained authorization must commit to the exact canonical artifact bytes,
/// including the original signature. A fresh authorization may also constrain them.
#[derive(Clone)]
pub struct HostedDomainPin {
    pub scope: HostedDomainScope,
    pub signer: KeyId,
    pub keys: Arc<DisjointRoleKeys>,
    pub identity: HostedDomainIdentity,
    pub payload_sha256: Option<String>,
}

/// Supply a current grant or a retained event record from independent host state.
/// The store never passes an artifact's claimed identity or digest to the host.
pub trait HostedDomainAuthority: Send + Sync {
    fn pin(&self, scope: &HostedDomainScope) -> Option<HostedDomainPin>;
}

#[derive(Clone, Copy)]
pub struct HostedDomainContext<'a> {
    pub(super) tenant: &'a HostedTenantId,
    pub(super) usage: HostedDomainUse,
    pub(super) policy: Option<&'a dyn HostedDomainAuthority>,
}

impl PostgresFindingMarketStore {
    /// Without a provider signed events are refused on both append and readback.
    #[must_use]
    pub fn with_domain_authority(mut self, policy: Arc<dyn HostedDomainAuthority>) -> Self {
        self.domain_authority = Some(policy);
        self
    }

    #[must_use]
    pub fn domain_context<'a>(
        &'a self,
        tenant: &'a HostedTenantId,
        usage: HostedDomainUse,
    ) -> HostedDomainContext<'a> {
        HostedDomainContext {
            tenant,
            usage,
            policy: self.domain_authority.as_deref(),
        }
    }
}

/// Limit every downstream verifier to the one independently selected role and key.
pub(super) struct DomainSigner {
    pub id: KeyId,
    pub identity: HostedDomainIdentity,
    role: AuthorityRole,
    key: PublicKey,
}

impl RoleKeyResolver for DomainSigner {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        (role == self.role && *id == self.id).then(|| self.key.clone())
    }
}

pub(super) fn unsigned(kind: Kind) -> bool {
    matches!(kind, Kind::RecipeRegistered | Kind::SettlementTerminal)
}

impl HostedDomainContext<'_> {
    pub(super) fn select(
        self,
        event_kind: Kind,
        aggregate_id: &str,
        event_id: &str,
        payload: &[u8],
    ) -> Result<Option<DomainSigner>, Error> {
        if unsigned(event_kind) {
            return Ok(None);
        }
        let scope = HostedDomainScope {
            tenant: self.tenant.clone(),
            event_kind,
            aggregate_id: aggregate_id.to_owned(),
            event_id: event_id.to_owned(),
            usage: self.usage,
        };
        let denied = || Error::Invalid("domain artifact authority");
        let pin = self
            .policy
            .and_then(|policy| policy.pin(&scope))
            .ok_or_else(denied)?;
        if pin.scope != scope {
            return Err(denied());
        }
        match pin.payload_sha256 {
            Some(digest) if digest != sha256_hex(payload) => return Err(Error::DigestMismatch),
            None if self.usage == HostedDomainUse::Retained => return Err(denied()),
            _ => {}
        }
        let role = match event_kind {
            Kind::DeliveryAccepted => AuthorityRole::Receipt,
            _ => registered_wrapper_schema_role(event_kind.artifact_schema()).ok_or_else(denied)?,
        };
        let key = pin
            .keys
            .resolve(role, &pin.signer)
            .filter(|key| key.id() == pin.signer)
            .ok_or_else(denied)?;
        use HostedDomainIdentity as Identity;
        let allowed = match event_kind {
            Kind::AdmissionAdmitted => matches!(&pin.identity, Identity::Admission { .. }),
            Kind::PenaltyAssessed => matches!(&pin.identity, Identity::Penalty { .. }),
            Kind::ChallengeSubmitted => matches!(
                &pin.identity,
                Identity::BuyerChallenge { .. } | Identity::VenueChallenge
            ),
            Kind::StatusPublished => matches!(&pin.identity, Identity::Status(_)),
            _ => pin.identity == Identity::Signer,
        };
        if !allowed {
            return Err(denied());
        }
        Ok(Some(DomainSigner {
            id: pin.signer,
            identity: pin.identity,
            role,
            key,
        }))
    }
}
