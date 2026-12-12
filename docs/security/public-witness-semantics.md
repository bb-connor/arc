# Public Witness Semantics

This page follows [PROTOCOL.md](../../spec/PROTOCOL.md) section 6.5.1. Where
they differ, the spec wins.

`chio.anchor_batch.v1` is additive evidence. It does not replace local receipt
signatures, receipt body hashes, or checkpoint inclusion proofs. The batch
signer signs the batch with ML-DSA-87 over signing wrapper v2 and names itself
by `KeyId` ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) sections 2 and 3).

The long-term protection of the receipt archive is the sealed checkpoint head,
not a batch or a witness lane. A checkpoint head of the receipt log carries an
SLH-DSA-SHA2-256s seal ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 10), and
an `archive-verified` result requires a consistency proof to a sealed head
(section 11). No witness lane contributes to that result.

## No public-witness claim

This version makes no public-witness claim. A verifier policy has no
`require_public_witness` setting. No witness state upgrades a batch to a
stronger claim. The executable subset of `claim.anchor.batch_continuity` covers
only the batch structure checks below.

## Witness lanes

There are two witness lanes. Both are outside Chio's control, and both are
advisory telemetry only:

- `ots`: an OpenTimestamps calendar commitment of the batch body hash, backed
  by Bitcoin proof-of-work. It carries no signature. It is boundary-register
  row 10 ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 16).
- `solana_memo`: a timestamp memo carrying the batch body hash on Solana. Chio
  verifies no Ed25519 signature on this lane. The chain's consensus is
  boundary-register row 2.

A local parse of an OpenTimestamps proof with a Bitcoin attestation marker, or
of a Solana memo transaction, is self-assertable without trusted chain
evidence. This version has no verifier for that evidence, so a witness receipt
from either lane never changes whether a batch is accepted.

## Guarantees

- Batch structure: the executable verifier detects local batch-root and
  witness body-hash substitution.
- Claim completeness: every checkpoint named by the batch must have an inclusion
  proof whose leaf verifies against `treeRoot`.
- Local validity stays local: a receipt remains locally verifiable when its
  batch witness is pending or unavailable.

## Failure Modes

- Forged root: reject the batch when recomputed leaves do not produce `treeRoot`.
- Mis-ordered proof: reject the batch when an inclusion entry does not match the
  checkpoint at the same index.
- Witness mismatch: reject the batch when the witness entry resolves to a
  different root or to a lane outside the verifier allow-list.
- Witness outage: a batch whose witness is `Pending` or `Stale` is accepted on
  its structure checks alone. The `WitnessState` lifecycle (`Pending`,
  `Witnessed`, `Stale`) is telemetry. Producer-signed `last_verified` is
  telemetry only.

`TODO(pq-code)`: confirm that `chio-anchor` drops the `require_public_witness`
policy setting and the asynchronous witness-policy entry point.

## Operator Defaults

Production verifiers should use an allow-list of witness lanes and keep receipt
acceptance separate from batch-level checks. A witness outage then never turns
into receipt data loss. For tamper evidence over the archive, require
`archive-verified` results under a pinned cold root (trust mode B,
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 7.1).
