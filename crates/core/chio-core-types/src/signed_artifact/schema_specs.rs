//! Signed-artifact catalogs grouped by schema ownership.

use super::SignedArtifactSchemaSpec;

#[path = "schema_specs/core_artifacts.rs"]
mod core_artifacts;
#[path = "schema_specs/ecosystem_artifacts.rs"]
mod ecosystem_artifacts;
#[path = "schema_specs/pq_cutover.rs"]
mod pq_cutover;

pub(super) const SCHEMA_GROUPS: &[&[SignedArtifactSchemaSpec]] = &[
    core_artifacts::SCHEMAS,
    ecosystem_artifacts::SCHEMAS,
    pq_cutover::SCHEMAS,
];
pub(super) const SCHEMA_COUNT: usize =
    core_artifacts::SCHEMAS.len() + ecosystem_artifacts::SCHEMAS.len() + pq_cutover::SCHEMAS.len();
