//! Request selection and single-attempt publication of kernel authorities.

use std::collections::BTreeMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use chio_core_types::capability::attenuation::ScopeHash;
use chio_core_types::crypto::{AuthorityRole, KeyId, KeySet};

use super::{KernelAuthorities, KernelAuthoritiesError, KernelAuthoritySnapshot};

/// A rejected candidate is distinct from losing a race to another publisher.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AuthorityPublicationError {
    #[error("authority snapshot validation failed")]
    Build(#[from] KernelAuthoritiesError),
    #[error("the original authority snapshot is no longer current")]
    Stale,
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
    publish_candidate(current, original, candidate)
}

/// Replace the entire scope-root map against the selection that authorized
/// its issuers. A concurrent rotation invalidates that selection.
pub(crate) fn publish_roots(
    current: &ArcSwap<KernelAuthoritySnapshot>,
    original: &Arc<KernelAuthoritySnapshot>,
    roots: &BTreeMap<KeyId, ScopeHash>,
) -> Result<Arc<KernelAuthoritySnapshot>, AuthorityPublicationError> {
    let candidate = original.replace_roots(roots)?;
    publish_candidate(current, original, candidate)
}

fn publish_candidate(
    current: &ArcSwap<KernelAuthoritySnapshot>,
    original: &Arc<KernelAuthoritySnapshot>,
    candidate: KernelAuthoritySnapshot,
) -> Result<Arc<KernelAuthoritySnapshot>, AuthorityPublicationError> {
    let candidate = Arc::new(candidate);
    let previous = current.compare_and_swap(original, Arc::clone(&candidate));
    if Arc::ptr_eq(&previous, original) {
        Ok(candidate)
    } else {
        Err(AuthorityPublicationError::Stale)
    }
}
