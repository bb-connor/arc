//! The proxy's role custody and its single durable receipt sink.
use super::*;
use chio_core_types::crypto::{
    AuthorityRole, DisjointRoleKeys, KeySet, RoleKeyResolver, RoleSigner, Signer,
};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_kernel::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use std::collections::BTreeMap;
use std::time::Duration;

const APPEND_BUDGET: Duration = Duration::from_secs(5);

/// The sidecar's role signers, loaded once from operator custody, and the one
/// authority installation every kernel of this sidecar shares. Each signer
/// has its own role and key; none is derived from another.
pub(crate) struct ProtectSigners {
    receipt: Arc<RoleSigner>,
    dispatch: Arc<RoleSigner>,
    capability: Arc<RoleSigner>,
    receipt_key: PublicKey,
    capability_key: PublicKey,
    enrolled: DisjointRoleKeys,
    authorities: Arc<KernelAuthorities>,
}

impl ProtectSigners {
    /// Load the Receipt, Dispatch and Capability signers from the configured
    /// role directory. Refuses absent custody, a key enrolled for two roles,
    /// a missing or unsafe seed file, and a seed whose key differs from its
    /// enrollment. Never generates a key.
    pub(crate) fn load(config: &ProtectConfig) -> Result<Self, ProtectError> {
        let custody = config.role_custody.as_ref().ok_or_else(|| {
            ProtectError::Config(
                "chio api protect requires role custody: the Receipt, Dispatch and \
                 Capability role seed files and their enrolled keys"
                    .into(),
            )
        })?;
        let enrolled = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, custody.receipt.clone()),
            (AuthorityRole::Dispatch, custody.dispatch.clone()),
            (AuthorityRole::Capability, custody.capability.clone()),
        ])
        .map_err(|error| {
            ProtectError::Config(format!(
                "role custody must enroll a distinct key for each role: {error}"
            ))
        })?;
        let load = |path: &std::path::Path, role: AuthorityRole, pin: &PublicKey| {
            chio_control_plane::load_pinned_role_seed_file(path, role, pin, &enrolled)
                .map(Arc::new)
                .map_err(|error| ProtectError::SigningCustody(Box::new(error)))
        };
        Self::assemble(
            load(
                &custody.receipt_seed_file,
                AuthorityRole::Receipt,
                &custody.receipt,
            )?,
            load(
                &custody.dispatch_seed_file,
                AuthorityRole::Dispatch,
                &custody.dispatch,
            )?,
            load(
                &custody.capability_seed_file,
                AuthorityRole::Capability,
                &custody.capability,
            )?,
        )
    }

    /// Install three role signers as one authority set. Refuses a signer in
    /// the wrong slot and one key in two slots.
    pub(crate) fn assemble(
        receipt: Arc<RoleSigner>,
        dispatch: Arc<RoleSigner>,
        capability: Arc<RoleSigner>,
    ) -> Result<Self, ProtectError> {
        let receipt_key = receipt.public_key()?;
        let capability_key = capability.public_key()?;
        let enrolled = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, receipt_key.clone()),
            (AuthorityRole::Dispatch, dispatch.public_key()?),
            (AuthorityRole::Capability, capability_key.clone()),
        ])
        .map_err(|error| {
            ProtectError::Config(format!(
                "role custody must hold a distinct key for each role: {error}"
            ))
        })?;
        let authorities = KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: share(AuthorityRole::Receipt, &receipt),
                dispatch: share(AuthorityRole::Dispatch, &dispatch),
                capability: share(AuthorityRole::Capability, &capability),
                checkpoint: None,
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Local,
        )
        .map_err(|error| ProtectError::Config(format!("role custody refused: {error}")))?;
        Ok(Self {
            receipt,
            dispatch,
            capability,
            receipt_key,
            capability_key,
            enrolled,
            authorities: Arc::new(authorities),
        })
    }

    /// Signs `chio.http-receipt.v1` and `chio.receipt.v1`.
    pub(crate) fn receipt(&self) -> &RoleSigner {
        &self.receipt
    }

    /// Signs capabilities the sidecar mints.
    pub(crate) fn capability(&self) -> &RoleSigner {
        &self.capability
    }

    /// The enrolled Receipt key: the `kernel_key` of every receipt signed here.
    pub(crate) fn receipt_key(&self) -> &PublicKey {
        &self.receipt_key
    }

    /// The enrolled Capability key: the issuer of every capability minted here.
    pub(crate) fn capability_key(&self) -> &PublicKey {
        &self.capability_key
    }

    /// The authority installation shared by the mediation kernel.
    pub(crate) fn authorities(&self) -> Arc<KernelAuthorities> {
        Arc::clone(&self.authorities)
    }

    /// Receipt trust for the durable store: the enrolled Receipt key alone.
    pub(crate) fn receipt_trust(&self) -> Result<ReceiptTrustSource, ProtectError> {
        let keys = TrustedKernelKeys::new([self.receipt_key.clone()], &self.enrolled)
            .map_err(chio_kernel::ReceiptStoreError::from)?;
        Ok(ReceiptTrustSource::fixed(keys))
    }

    /// The role resolver of this installation, read by the verify routes.
    /// It resolves the Receipt role to the installed Receipt key only.
    pub(crate) fn receipt_signers(
        &self,
    ) -> Result<Arc<dyn RoleKeyResolver + Send + Sync>, ProtectError> {
        let snapshot =
            KernelAuthoritySnapshot::new(self.authorities(), &BTreeMap::new(), &KeySet::default())
                .map_err(|error| ProtectError::Config(format!("role custody refused: {error}")))?;
        Ok(Arc::new(snapshot))
    }

    /// The same three signers for the HTTP authority's embedded kernel.
    pub(crate) fn http_authority_signers(&self) -> chio_http_core::HttpAuthoritySigners {
        chio_http_core::HttpAuthoritySigners {
            receipt: share(AuthorityRole::Receipt, &self.receipt),
            dispatch: share(AuthorityRole::Dispatch, &self.dispatch),
            capability: share(AuthorityRole::Capability, &self.capability),
        }
    }
}

/// A second handle on one loaded signer, bound to the same role.
fn share(role: AuthorityRole, signer: &Arc<RoleSigner>) -> RoleSigner {
    RoleSigner::new(role, Arc::clone(signer) as Arc<dyn Signer>)
}

pub(crate) struct SqliteReceiptStore {
    pub(crate) core: Arc<chio_store_sqlite::SqliteReceiptStore>,
}

impl SqliteReceiptStore {
    #[cfg(test)]
    pub(crate) fn open(path: &str, trust: ReceiptTrustSource) -> Result<Self, ProtectError> {
        Ok(Self::from_shared(Arc::new(
            chio_store_sqlite::SqliteReceiptStore::open(path, trust)?,
        )))
    }

    pub(crate) fn from_shared(core: Arc<chio_store_sqlite::SqliteReceiptStore>) -> Self {
        Self { core }
    }

    pub(crate) fn is_reachable(&self) -> bool {
        self.core
            .receipt_store_health()
            .is_ok_and(|health| health.healthy)
    }

    /// Persist the `chio.receipt.v1` projection of `receipt`, re-signed under
    /// the Receipt signer. The projection must carry the receipt's exact body
    /// and verify under a key `keys` pins for the Receipt role.
    pub(crate) fn append(
        &self,
        receipt: &HttpReceipt,
        signer: &RoleSigner,
        keys: &dyn RoleKeyResolver,
    ) -> Result<(), ProtectError> {
        let projection = receipt.to_chio_receipt(signer)?;
        // Verifies the HTTP receipt and the projection under `keys` and
        // compares the exact bodies.
        if !receipt.verify_chio_receipt_projection(&projection, keys)? {
            return Err(ProtectError::ReceiptSign(
                "receipt projection does not verify under the pinned Receipt keys or does not carry the signed HTTP receipt body".into(),
            ));
        }
        self.append_tool_receipt(&projection)
    }

    pub(crate) fn append_tool_receipt(&self, receipt: &ChioReceipt) -> Result<(), ProtectError> {
        self.core.append_new_chio_receipt(receipt, APPEND_BUDGET)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn load_tool_receipts(&self) -> Result<Vec<ChioReceipt>, ProtectError> {
        let page = self.core.query_receipts(&chio_kernel::ReceiptQuery {
            limit: 128,
            ..chio_kernel::ReceiptQuery::default().local_operator_admin()
        })?;
        Ok(page
            .receipts
            .into_iter()
            .map(|row| row.receipt)
            .filter(|receipt| {
                receipt
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("chio_http_receipt_v1"))
                    .is_none()
            })
            .collect())
    }

    #[cfg(test)]
    pub(crate) fn load_receipts(&self) -> Result<Vec<HttpReceipt>, ProtectError> {
        let page = self.core.query_receipts(&chio_kernel::ReceiptQuery {
            limit: 128,
            ..chio_kernel::ReceiptQuery::default().local_operator_admin()
        })?;
        page.receipts
            .iter()
            .filter_map(|row| {
                row.receipt
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("chio_http_receipt_v1"))
            })
            .map(|value| -> Result<_, ProtectError> {
                Ok(input::decode(
                    &chio_core_types::canonical_json_bytes(value)?,
                    input::MAX_RECEIPT_BYTES,
                )?)
            })
            .collect()
    }
}
