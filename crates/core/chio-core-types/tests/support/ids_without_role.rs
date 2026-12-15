//! Registered wrapper ids that no role may sign yet.
//!
//! Every `RoleSigner` refuses an id on this list, and `ensure_schema_role`
//! refuses it for every role. No id joins or leaves this list without a
//! ruling. The body freeze and the wave cards shrink it, each by moving an
//! id to a role row or deleting the id.
//!
//! This list is about roles. `pending_body_freeze.rs` is separate: it names
//! the ids that have no registry metadata yet.
//!
//! `every_registered_signed_id_has_exactly_one_home` checks it against the
//! compiled registry: each registered id is in exactly one of a role row,
//! the any-role set, or this list.

/// `(schema id, why it has no role)`.
///
/// Empty after the ruled role table (2026-12-12): every registered id has a
/// row, is an any-role id, or is in `IDS_DELETED_PENDING_REMOVAL`. The SCIM
/// deprovision receipt (lead ruling Q-C) has no schema id of its own; it is
/// signed as `chio.receipt.v1`, which stays Receipt-only. Its producer is in
/// `PRODUCERS_DELETED_PENDING_REMOVAL`.
pub const IDS_WITHOUT_ROLE: &[(&str, &str)] = &[];
