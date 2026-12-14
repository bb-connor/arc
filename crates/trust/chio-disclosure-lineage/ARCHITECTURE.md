# chio-disclosure-lineage architecture

## Responsibility and boundary

The crate owns typed capsule, lineage, ledger, privacy-profile, crypto-context,
and verifier-report artifacts. Its public bundle verifier accepts these supplied
objects and checks their structure and the bindings between them.

No artifact here carries a signature, and no check here is cryptographic. A
crypto-context report carries a producer's verdict and claims; this crate binds
its references and checks its claim names, but does not authenticate it. BBS
proof computation lives in the sibling selective-disclosure crate.

## Structure

| Source | Responsibility |
| --- | --- |
| `src/types.rs` | Strict Serde artifact shapes, schema constants, verdicts, errors. |
| `src/verifier.rs` | Digests, graph and privacy checks, report assembly. |
| `src/lib.rs` | Re-exports the public artifact and verifier surface. |
| `tests/disclosure_lineage.rs` | Fixtures and adversarial bundle mutations. |

There are no Cargo feature switches. The library unit-test target is disabled;
integration tests exercise the exported surface.

## Data and control flow

The bundle verifier validates capsule and profile, checks lineage and ledger,
binds their references, applies reveal policy, and verifies leakage coverage.
It returns a report containing counts and the two claims it checked itself
(lineage subgraph bound, leakage ledger complete).

Lineage validation checks unique nodes, roots, edges, declared parent closure,
increasing depths, maximum depth, supported kinds, and node evidence floors.
It checks redaction reasons and recomputes the frontier and subgraph digests.

Ledger validation checks classification, duplicate entries, audience, total
score, maximum score, and residual-inference notes for sensitive entries.
Coverage requires entries for each disclosed field and hidden predicate.
When either is present, three derived crypto facts must also be recorded.

## Trust and invariants

The subgraph digest is SHA-256 of the canonical selected subgraph fields.
Node artifact and source-ID digests are hashes of `receipt_ref` strings.
Edge digests hash edge IDs and `from|to|kind` strings. Checkpoint inclusion is a
hash of `checkpoint_ref|frontier_sha256`. These checks do not load receipt bodies
or authenticate an external Merkle checkpoint.

The evidence floor applies to nodes. Edge evidence labels are checked against
supported values, without applying that floor to each edge.
The accepted labels are `asserted`, `observed`, `verified`, and `derived`.

The hidden-predicate validator recognizes the fixed `amount_lte_100` descriptor,
including USD, slot 2, and a true result. It checks descriptor equality without
computing a cryptographic range proof.
Profile key, epoch, timing, replay, and transparency requirements need a trusted
crypto-context producer; this verifier does not retrieve those inputs.

## Dependencies

`chio-core-types` supplies canonical JSON bytes and SHA-256.
Serde rejects unknown artifact fields; semantic checks remain in the verifier.
`thiserror` exposes `DisclosureLineageError::InvalidArtifact`, `DigestMismatch`
and `UnsupportedSchema`, each with failure detail.

## Verification

Run `cargo test -p chio-disclosure-lineage --test disclosure_lineage` for budget,
sensitivity, reference, depth, digest, and redaction cases. Source receipt
validation and externally authenticated checkpoint membership need integration
at the consumer boundary.
