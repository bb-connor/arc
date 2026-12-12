# ADR-0040: Post-Quantum Cutover: ML-DSA-87, SLH-DSA, ML-KEM-1024, No Classical, No Compatibility

- Status: Accepted (2026-12-12)
- Decision owner: chio-lead, for the post-quantum migration
- Normative text: [spec/CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) (the `chio-pq-1` suite)
- Plan of record: the post-quantum master plan,
  `docs/research/post-quantum/plan/MASTER-PLAN.md` on the plan branch
- Supersedes: ADR-0014, ADR-0017, ADR-0021

## Context

Chio signed its native artifacts with Ed25519, offered classical and hybrid
key exchange, and carried several classical or pairing-based constructions:
BBS selective disclosure, FROST threshold signatures, Sigstore and cosign
release signing, and the iroh transport, whose peers were named by Ed25519
endpoint keys. A quantum adversary breaks every one of these. Chio had no
external users when the cutover was decided, so there was no installed base
to stay compatible with.

## Decision

1. **One suite, `chio-pq-1`.** Native role signers use ML-DSA-87
   (FIPS 204), hedged, with an empty context, over the 152-byte signing
   wrapper v2 (CHIO-PQ-1 sections 2 and 3). Key ids are SHA-256 (section 5).
   The security claim is ML-DSA-87 signatures over a 128-bit-collision hash
   layer.
2. **A hash-based second line where it matters.** Checkpoint heads, release
   manifests carry an additional SLH-DSA-SHA2-256s seal. Cold-root
   statements carry only the SLH-DSA signature
   (CHIO-PQ-1 section 10). Live authorisation has no second line.
3. **Key exchange.** Internal links between Chio Rust processes negotiate ML-KEM-1024
   only (the Chio TLS profile, CHIO-PQ-1 section 14). Surfaces that browsers
   and non-Rust SDKs reach use the public profile.
4. **No classical, no compatibility.** Native signatures have no hybrid mode, no fallback,
   no algorithm negotiation in signed bodies and no reader for the classical
   formats. Classical cryptography remains only where a third party controls
   it, and each such dependency is a row of the boundary register (CHIO-PQ-1
   section 16). Chio holds exactly two classical private keys: the P-384 leaf
   keys of browser-facing listeners and the secp256k1 chain-account key.
5. **Authority roles.** Each native signing key serves one role. Native
   wrapper schemas have a single role except for the two restricted
   own-custody statements (CHIO-PQ-1 sections 8 and 9). Unsigned body
   tags can retain their validators without granting signing authority.
6. **Deleted constructions.** BBS selective disclosure, FROST, Sigstore and
   cosign, and the iroh transport are deleted, together with the flows built
   only on them (CHIO-PQ-1 section 9.34).

## Consequences

- Signatures and keys are much larger (CHIO-PQ-1 section 17), and stores,
  wire formats and limits change with them.
- A receipt presentation reveals whole receipts. Selective hiding of fields
  is not offered (CHIO-PQ-1 section 18).
- The superseded ADRs below remain as decision history.

## Superseded ADRs

- ADR-0014 (iroh federation transport): iroh is deleted; its peer identity
  rested on Ed25519 endpoint keys.
- ADR-0017 (cognition-market finding artifacts): its disclosure design rests
  on BBS, a pairing-based and therefore classical signature scheme.
- ADR-0021 (hosted market storage authority): it is built on the signed hosted
  authority-transition artifact, which the cutover deletes.
