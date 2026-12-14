//! Behavioral and schema coverage for the challenge and audit artifact families.

#[path = "challenge_families/audit.rs"]
mod audit;
#[path = "challenge_families/challenge.rs"]
mod challenge;
#[path = "challenge_families/helpers.rs"]
mod helpers;
#[path = "challenge_families/outcome.rs"]
mod outcome;
#[path = "support/reference.rs"]
mod refs;
#[path = "challenge_families/schema.rs"]
mod schema;
#[path = "challenge_families/settlement.rs"]
mod settlement;
mod support;
