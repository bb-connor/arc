# chio-selective-disclosure architecture

## Responsibility and boundary

The crate is the disclosure surface that consumers depend on. It re-exports
the unsigned disclosure-lineage types and their verifier from
`chio-disclosure-lineage` and adds no logic of its own.

## Removed

BBS signing and proofs (`affinidi-bbs` and the `bbs` feature), receipt,
workflow and step projections, the projection manifest, the crypto
verification context with its key-state and revocation-snapshot bodies, and
the transparency inclusion check bound to a BBS proof package. Nothing replaces
them here. A whole-receipt presentation signed by the receipt subject is a
separate design (f2-disclosure, N6) and lands only after its schema freeze.

## Trust and invariants

Lineage bundles carry no signatures. Their verifier reports structural and
binding checks only, never a cryptographic one.
