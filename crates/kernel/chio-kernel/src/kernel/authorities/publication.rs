//! Request selection and single-attempt publication of kernel authorities.

use std::collections::BTreeMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use chio_core_types::capability::attenuation::ScopeHash;
use chio_core_types::crypto::{AuthorityRole, KeyId, KeySet};

use super::{KernelAuthorities, KernelAuthoritiesError, KernelAuthoritySnapshot};

#[cfg(test)]
mod executor_tests;
mod original_use;
pub(crate) use original_use::{OriginalUseFence, OriginalUsePermit};

/// A rejected candidate is distinct from losing a race to another publisher.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AuthorityPublicationError {
    #[error("authority snapshot validation failed")]
    Build(#[from] KernelAuthoritiesError),
    #[error("the original authority snapshot is stale or in use")]
    Stale,
}

/// Pin a previously enrolled selection against local publication through
/// commit. The host must still hold its independent rotation guard.
pub(crate) fn acquire_original_use(
    snapshot: &KernelAuthoritySnapshot,
) -> Option<OriginalUsePermit> {
    snapshot.original_use.try_acquire()
}

/// Select once at request entry and retain this Arc throughout the request.
#[must_use]
pub(crate) fn select_request(
    current: &ArcSwap<KernelAuthoritySnapshot>,
) -> Arc<KernelAuthoritySnapshot> {
    current.load_full()
}

/// Validate the complete candidate against the original selection and
/// publish only if that exact allocation is still current. A losing writer
/// discards its candidate without retrying against a newer policy.
pub(in crate::kernel) fn publish_reload(
    kernel: &crate::kernel::ChioKernel,
    original: &Arc<KernelAuthoritySnapshot>,
    authorities: Arc<KernelAuthorities>,
    verify_only_keys: &BTreeMap<AuthorityRole, KeySet>,
    capability_issuers: &KeySet,
    roots: &BTreeMap<KeyId, ScopeHash>,
) -> Result<Arc<KernelAuthoritySnapshot>, AuthorityPublicationError> {
    let candidate = Arc::new(original.next_with_roots(
        authorities,
        verify_only_keys,
        capability_issuers,
        roots,
    )?);
    // The executor remains installed even while plan execution is disabled.
    // Check the frozen identity against the exact allocation we will publish.
    if let Some(installed) = kernel.active_response_executor.as_ref() {
        kernel
            .validate_active_response_executor_enrollment(&candidate, &installed.identity)
            .map_err(|_| KernelAuthoritiesError::InvalidResolverKeys)?;
    }
    publish_candidate(&kernel.authorities, original, candidate)
}

/// Exercise standalone snapshot publication without an installed kernel.
#[cfg(test)]
pub(crate) fn publish_next(
    current: &ArcSwap<KernelAuthoritySnapshot>,
    original: &Arc<KernelAuthoritySnapshot>,
    authorities: Arc<KernelAuthorities>,
    verify_only_keys: &BTreeMap<AuthorityRole, KeySet>,
    capability_issuers: &KeySet,
    roots: &BTreeMap<KeyId, ScopeHash>,
) -> Result<Arc<KernelAuthoritySnapshot>, AuthorityPublicationError> {
    let candidate =
        original.next_with_roots(authorities, verify_only_keys, capability_issuers, roots)?;
    publish_candidate(current, original, Arc::new(candidate))
}

/// Replace the entire scope-root map against the selection that authorized
/// its issuers. A concurrent rotation invalidates that selection.
pub(crate) fn publish_roots(
    current: &ArcSwap<KernelAuthoritySnapshot>,
    original: &Arc<KernelAuthoritySnapshot>,
    roots: &BTreeMap<KeyId, ScopeHash>,
) -> Result<Arc<KernelAuthoritySnapshot>, AuthorityPublicationError> {
    let candidate = original.replace_roots(roots)?;
    publish_candidate(current, original, Arc::new(candidate))
}

fn publish_candidate(
    current: &ArcSwap<KernelAuthoritySnapshot>,
    original: &Arc<KernelAuthoritySnapshot>,
    candidate: Arc<KernelAuthoritySnapshot>,
) -> Result<Arc<KernelAuthoritySnapshot>, AuthorityPublicationError> {
    // Reject foreign selections before touching their fences. Every writer
    // must retire this exact allocation from zero readers before swapping.
    // A concurrent fresh use or another publisher wins immediately.
    if !Arc::ptr_eq(&current.load_full(), original) || !original.original_use.try_retire() {
        return Err(AuthorityPublicationError::Stale);
    }
    let previous = current.compare_and_swap(original, Arc::clone(&candidate));
    if Arc::ptr_eq(&previous, original) {
        Ok(candidate)
    } else {
        Err(AuthorityPublicationError::Stale)
    }
}
