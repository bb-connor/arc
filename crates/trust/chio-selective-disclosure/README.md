# chio-selective-disclosure

`chio-selective-disclosure` re-exports the disclosure-lineage artifacts and
their structural verifier from `chio-disclosure-lineage`.

BBS projections, signatures, proofs, projection manifests, the crypto
verification context and the transparency inclusion check over a BBS proof are
deleted with the post-quantum cutover. There is no feature flag and no
cryptographic disclosure path in this crate.

## Guarantees

- `verify_disclosure_lineage_bundle` checks schemas, digests, graph closure,
  leakage coverage and the bindings between the bundle's artifacts.
- Nothing in a lineage bundle is signed, so a verifier report never claims a
  cryptographic check. A bundle alone cannot produce a verified disclosure
  verdict.
