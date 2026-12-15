//! Budget election and signing custody supplied independently by the operator.
use super::{Arc, AuthorityStoreError, SqliteAuthorityHost};
use chio_core::{AuthorityRole, RoleSigner};
use chio_store_sqlite::budget_store::BudgetAnchorAuthorization;

/// Select an authenticated budget anchor lease from the operator's current
/// publication. Peer messages, transport keys and database rows cannot supply
/// the election, issuer history, approvals or signing identity.
///
/// Selection and all lease callbacks must be nonblocking. They can run while
/// other guards are held and must never enter a store or acquire issuer locks.
pub trait BudgetAnchorSource: Send + Sync {
    /// # Errors
    /// Refuse an unavailable, stale or incomplete publication.
    fn select(&self) -> Result<SelectedBudgetAnchor, AuthorityStoreError>;
}

/// One operation's budget authorization and optional signing handle. Keep
/// this selection alive through signing or the verification transaction.
pub struct SelectedBudgetAnchor {
    // Release the signing handle before relinquishing the authorization.
    signer: Option<RoleSigner>,
    authorization: Box<dyn BudgetAnchorAuthorization>,
}

impl SelectedBudgetAnchor {
    /// Omit the signer for verification. Only an issuer may supply a signing
    /// handle, and it must belong to the independently elected Capability key.
    #[must_use]
    pub fn new(
        authorization: Box<dyn BudgetAnchorAuthorization>,
        signer: Option<RoleSigner>,
    ) -> Self {
        Self {
            signer,
            authorization,
        }
    }

    pub(crate) fn authorization(&self) -> &dyn BudgetAnchorAuthorization {
        self.authorization.as_ref()
    }

    pub(crate) fn signer(&self) -> Option<&RoleSigner> {
        self.signer.as_ref()
    }
}

fn refused(reason: &'static str) -> AuthorityStoreError {
    AuthorityStoreError::Fence(reason.into())
}

impl SqliteAuthorityHost {
    /// Install the operator's budget source exactly once during host setup.
    /// This retains the provider without requesting an operation or signer.
    ///
    /// # Errors
    /// Refuse shared hosts, operation bindings and a second installation.
    pub fn with_budget_anchors(
        mut self: Arc<Self>,
        source: Arc<dyn BudgetAnchorSource>,
    ) -> Result<Arc<Self>, AuthorityStoreError> {
        if self.is_bound() {
            return Err(refused("cannot install budget anchors on a bound host"));
        }
        let inputs = Arc::get_mut(&mut self)
            .and_then(|host| Arc::get_mut(&mut host.origin))
            .ok_or_else(|| refused("budget anchors require an exclusive host"))?;
        if inputs.budget_anchors.is_some() {
            return Err(refused("budget anchor source is already installed"));
        }
        inputs.budget_anchors = Some(source);
        Ok(self)
    }

    /// The caller must verify the selected key, commitments and election
    /// against the operation and recheck freshness through the final effect.
    pub(crate) fn select_budget_anchor(&self) -> Result<SelectedBudgetAnchor, AuthorityStoreError> {
        let source = self
            .origin
            .budget_anchors
            .as_ref()
            .ok_or_else(|| refused("budget anchor source is not configured"))?;
        let selected = source
            .select()
            .map_err(|_| refused("budget anchor source is unavailable"))?;
        if let Some(signer) = selected.signer() {
            if !self.is_issuer() || signer.role() != AuthorityRole::Capability {
                return Err(refused(
                    "budget signing requires a Capability signer on an issuing host",
                ));
            }
        }
        selected
            .authorization()
            .require_current()
            .map_err(|_| refused("budget anchor authorization is stale"))?;
        Ok(selected)
    }
}
