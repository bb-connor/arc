# Post-quantum migration: replace all Chio-controlled classical cryptography (chio-pq-1)

## Why

Recent disclosures and the ecosystem's response have moved planning dates for classical public-key cryptography forward. Two examples are the NIST statement on a more aggressive deprecation timeline and Chrome's plan to stop trusting P-256 CA keys on 2027-03-15. Chio has not shipped to external users, so we can migrate in full, with no backward compatibility.

## What changes

- Every signature that Chio makes or checks becomes **ML-DSA-87** (FIPS 204), signed over signing wrapper v2 (152 bytes).
- **SLH-DSA-SHA2-256s** (FIPS 205) seals three things: release manifests, sealed checkpoint heads, and a cold root key that can enrol a successor suite.
- Chio-to-Chio TLS uses pure **ML-KEM-1024** through aws-lc-rs.
- The following are deleted: Ed25519, the Ed25519 + ML-DSA-65 hybrid, P-256 and P-384, FROST, BBS, X25519 sealing, the three crypto-floor enums, and the `pq`, `pq-kat` and `fips` features.
- The only classical cryptography left is at third-party boundaries, as listed in the boundary register.
- Security claim: "ML-DSA-87 signatures over a 128-bit-collision hash layer".

## Shape

1. **Phase A:** green preparation PRs on main (A0-A8), including the whole TLS track.
2. **Phase B:** the red branch `project/pq-cutover` (waves 1-9), fed by `project/pq-contracts`. It merges into main once.
3. **Phase C:** release signing, then the satellite repos, then the first mirror to chio as `0.2.0-alpha.1`.

The mirror to chio freezes at A1. Every test or regression-test deletion in this migration cites this issue.

## Phase A checklist

- [ ] A0: run the build experiments in plan section 9 (1, 2, 3, 5-9, 13, 17, 18, 23, 36)
- [ ] A1: delete the crypto floors, the hybrid, P-256/P-384, and the `pq`, `pq-kat` and `fips` features, plus everything that depends on them
- [ ] A2: route every direct classical signer through the signing trait
- [ ] A3: add a shared `encodings.schema.json` and `$ref` it from every schema
- [ ] A4: add `cargo xtask regen-signed`
- [ ] A5: add the gates in report-only mode
- [ ] A6: add the suite crates as dev-dependencies of `chio-pq-crosscheck`, with pins, cargo-vet entries and vendored ACVP/Wycheproof vectors
- [ ] A7: TLS track: `chio-tls` and `chio-pki`, all clients and servers, and removal of `ring` and `ureq` 2
- [ ] A8: capability-by-reference, opaque OAuth handles, entropy-misuse fixes, Solana deletion, and the `webauthn-rs` bump

## Open decisions (these block release signing only)

- Which KMS account holds the release-builder key?
- Who holds the cold project root and the release-seal key, and how many copies exist?

The plan is in `docs/research/post-quantum/plan/MASTER-PLAN.md`. The plan files are local for now and are not yet committed.
