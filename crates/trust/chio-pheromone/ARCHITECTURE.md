# chio-pheromone architecture

## Responsibility and boundary

The crate owns plain pheromone types: scarcity policies and admissions,
subject-class policies, workflow references, concentration reports, observation
cost amounts, and the runtime trust-floor state. It owns no signed artifact,
no key, no signature, and no store. Network transit, persistence and runtime
decisions belong to other crates.

## Structure

| Module | Responsibility |
|--------|----------------|
| `lib` | Plain types, tag constants, scarcity window id and policy digest |
| `validation` | Canonical SHA-256 helper and the window-overlap predicate |

## Trust and invariants

Every digest in the crate is SHA-256 over canonical JSON of a plain body:
the scarcity window id preimage and the scarcity policy without its own
`policySha256` member. No digest covers signature bytes. The tag constants
name those digest domains and the plain types; none is a signing schema.

## Dependencies

`chio-core-types` supplies canonical JSON and the runtime trust-floor schema
tag. `sha2` and `hex` produce digests. `serde` and `serde_json` encode policy
material. `thiserror` derives the error type.

## Verification

Run `cargo test -p chio-pheromone` from the workspace root.
`tests/public_surface.rs` checks ownership of exported schema constants.
