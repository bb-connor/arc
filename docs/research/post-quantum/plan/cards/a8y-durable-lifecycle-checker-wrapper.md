# A8y: the durable lifecycle checker verifies the bytes that were signed

Found 2026-12-12 on the a3 lane; classified by the plan steward (see `cutover-wave-items.md`, "Durable lifecycle checker"). Normal priority, but it unblocks a red required check on main. Size S. Owner WS7.

## 1. Goal

`apalache-safety.yml` passes on main. The durable lifecycle trace carries, per receipt, the exact bytes the kernel key signed and the canonical signing body; the Python checker verifies the signature over the signed bytes and proves they wrap the canonical body under `chio.receipt.v1`.

## 2. Branch

`pq/a8y`, from `main`. Independent of other cards.

## 3. Files

| Path | Change |
|---|---|
| `crates/platform/chio-control-plane/src/security/active_response/tests/lifecycle_trace.rs` | At lines 496-497 [V], export `{"signed_bytes": <hex of the wrapper bytes the key signed>, "signing_body": <hex of canonical_json_bytes(ChioReceiptSigningBody)>, "signature": ..}`. Build the wrapper bytes with the crate's own wrapper function (the one `verify_wrapped` uses; find it in `chio-core-types/src/crypto.rs`), not by hand. Use `ChioReceiptSigningBody::from_body_and_bbs` as the verifier does (`receipt/body.rs:514-515` [V]), not `from`. |
| `scripts/formal/durable_lifecycle.py` | `signed_receipt` requires exactly those three fields; verifies Ed25519 over `signed_bytes`; rebuilds the wrapper from the schema id and `signing_body` per the wrapper's documented layout and requires equality with `signed_bytes`; then runs the existing checks on `signing_body`. |
| `scripts/tests/check-durable-lifecycle.test.py` | Keep every mutant. Add `wrapper_body_mismatch` (change one byte of `signing_body`, keep `signed_bytes`): refused with "receipt wrapper does not cover the signing body". |

## 4. Plan corrections that apply

None. The cutover rewrite of this checker belongs to w1a (`cutover-wave-items.md`).

## 5. Dependencies and overlaps

a3's CI shows this failure; a3 does not wait on this card. w1a later moves the same two files to wrapper v2 and ML-DSA-87.

## 6. Must not change

Kernel receipt signing and verification. The checker's other refusals.

## 7. Tests

The existing mutation suite plus `wrapper_body_mismatch`. The CI job runs both steps.

## 8. Acceptance evidence

`apalache-safety.yml` green on the PR; the lane runs the Rust test with `CHIO_DURABLE_LIFECYCLE_TRACE` set and then the Python test.

## 9. Unverified

- **[U]** The name of the wrapper-building function and whether it is public to the test module.
- **[U]** Whether the wrapper layout is documented in a spec file the Python side can cite; if not, the checker cites the Rust function and its test vector.
