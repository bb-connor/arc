# a8ab: receipt admission and consumers require enrolled kernel keys

Size M. Phase A fast-track card, on arc `main`. Steward card, 2026-12-12, scope ruled by chio-lead. It jumps the merge queue.

Public wording rule: arc is public. The PR title and body say "receipt admission and consumers now require enrolled kernel keys" and describe the change as hardening. There is no exploit walkthrough. The tests carry the detail.

## 1. Goal

A stored tool receipt counts for any consumer only when its `kernel_key` is in the trust service's current trusted kernel set. A signed artifact never covers a receipt whose signature has not been verified under that trusted key. Storage is not trust.

## 2. Branch

`pq/a8ab`, from arc `main`. It does not wait for any other card.

## 3. Facts on main (read by the steward, 2026-12-12, origin/main)

- **The append route.** `POST /v1/receipts/tools` (`crates/platform/chio-control-plane/src/trust_control/receipt_handlers.rs:120-137`) checks the caller's bearer scope `ReceiptsAppend` and decodes strict JSON (`json_ingress.rs:195-235`, `SignedJson`). It then calls `append_chio_receipt`.
- **The store's admission check** (`crates/platform/chio-store-sqlite/src/receipt_store/support/receipt_verify.rs:91-121`) verifies the signature under the receipt's own embedded `kernel_key`. That is a self-consistency check, not a trust check.
- **Cluster replication** appends peer records the same way (`trust_control/cluster/deltas.rs:788-792`, `cluster/snapshots.rs:388`).
- **Consumers that read stored receipts with no signer check:**
  - underwriting policy input (`trust_control/underwriting_and_support/policy_support.rs:3-75`): `query_receipt_analytics`, `query_shared_evidence_report` and `query_behavioral_feed_receipts`;
  - the signed behavioral feed report (`trust_control/reports.rs:214-260`), the same three queries;
  - `chio trust receipt checkpoint create` (`crates/products/chio-cli/src/cli/trust/receipt/health.rs:21-127`, via `create_next_receipt_checkpoint`), and the process host's checkpointing (`cli/process_host/state.rs:716`).
- **Consumers that already verify against trusted kernel keys and fail closed:** reputation (`chio-reputation` `lib.rs:38-40`; `chio-control-plane/src/issuance/reputation.rs:416`), `chio-credit` `local_account.rs:59-80` and `receivable_iou.rs:93`.
- **The trusted kernel set today:** `trusted_kernel_keys_from_service_config` (`policy_support.rs:699-711`) returns only the trust service's own authority key. Kernels that post receipts sign with their own keys, so enrolment needs a real set (section 4.1).
- **The SCIM deprovision receipt** (`trust_control/config_and_public.rs:1515-1575`) is a plain `ChioReceipt`, which makes it `chio.receipt.v1`, signed with the trust-service authority key and appended to the tool receipt store.

## 4. Changes

### 4.1 The enrolled kernel set

- **Configuration.** The trust service takes `--trusted-kernel-key <pk>` (repeatable) and its config-file equivalent. The set is the explicit list, plus the service's own authority key only if the operator lists it. Nothing is added implicitly.
- **Startup.** The route `POST /v1/receipts/tools` and cluster replication are enabled only with a non-empty set. An empty set with either enabled refuses to start (`StartupError::EmptyTrustSet`, the a8aa rule).
- **Caller binding.** If main can bind a `ReceiptsAppend` token to one kernel's service identity, the route requires `receipt.kernel_key` to be the key bound to that caller. The first worker step reads `validate_caller` and the token model, and records the result in the PR. If main cannot express the binding, the route uses the enrolled set alone, and the PR names the binding as a w3a item (Receipt role resolution per caller).

### 4.2 Admission

- **Append route.** It refuses, before any storage, a receipt whose `kernel_key` is not in the current set, and verifies the signature under the enrolled key (`verify_signature`, not the embedded key). The refusal is `403` with a fixed message that does not echo the key.
- **Cluster replication.** Each replicated receipt gets the same check against the local trusted set. A refused record stops that peer's page and is reported, the same as the existing forward-progress failure handling. It is never skipped silently.
- **Store column.** The store records `kernel_key_id` (SHA-256 of the key bytes, hex) as a new indexed column of `chio_tool_receipts` (`receipt_store/bootstrap/open.rs:935`). It is added by the store's existing schema step and filled for existing rows from their stored receipt JSON at open.

### 4.3 Consumers: trust is checked at query time

- **Every consumer query filters by current membership.** `query_receipt_analytics`, `query_shared_evidence_report` and `query_behavioral_feed_receipts`, and the checkpoint range builder, take the current trusted kernel set and filter on `kernel_key_id IN (set)` each time they run.
  - The column only makes the filter efficient. Membership is never a flag fixed at insert.
  - A kernel removed from the set drops out of every later query.
  - Rows already in an existing database, including any stored before this card, are excluded with no data migration.
- **An empty set fails closed.** With an empty trusted set, no receipt reaches any consumer. Reports and underwriting input return an explicit error (`TrustedKernelSetEmpty`), never an empty report that looks clean.
- **Signed artifacts re-verify each receipt's signature.** Before the behavioral feed is signed, and before a checkpoint is signed, every included receipt is verified under its trusted key: the full signature, not just set membership. One failure refuses the whole artifact with `UnverifiedReceiptInSignedArtifact { receipt_id }`. A signed artifact never covers an unverified receipt.
- **Checkpoint commands.** `chio trust receipt checkpoint create` and the process host's checkpointing take the trusted kernel set too. The CLI adds a required `--trusted-kernel-key` (repeatable), and the process host passes its own kernel key.

### 4.4 The SCIM deprovision receipt

Pick the smaller of the two options, consistent with role-table Q-C:
- **(a)** stop writing it to the tool receipt store, and log the deprovision as the trust service's own audit event; or
- **(b)** give it its own type and schema id, signed by the trust-service key, in its own table.

If nothing verifies it as a distinct artifact, take (a). The worker reports which in the PR. Either way, the SCIM path writes no `chio.receipt.v1`.

## 5. Must not change

- Kernel receipt signing.
- The `ChioReceipt` format.
- The reputation and credit verifiers, which already fail closed.
- The route paths and scopes.

## 6. Tests (each named, each a refusal or an invariant)

- `receipt_signed_by_an_unenrolled_key_is_refused_at_append`
- `replicated_receipt_from_an_unenrolled_kernel_is_refused`
- `scim_deprovision_does_not_write_a_kernel_receipt`
- `append_route_and_replication_refuse_to_start_with_an_empty_kernel_set`
- `receipt_with_a_valid_self_signature_under_an_unenrolled_key_is_refused` (self-consistent but untrusted)
- **The direct-insert test, the core of the lead's constraint 1:** `receipt_inserted_directly_under_an_unenrolled_key_is_absent_from_every_consumer`. Insert a receipt into the SQLite store directly, bypassing the route, under an unenrolled key. Show it is absent from analytics, shared evidence, the behavioral feed, the underwriting policy input and the checkpoint range.
- `kernel_removed_from_the_set_drops_its_receipts_from_later_queries`
- `empty_trusted_set_gives_an_explicit_error_not_an_empty_report`, for each consumer
- `behavioral_feed_refuses_to_sign_over_a_receipt_with_a_bad_signature`, where the row is in the set but its signature was tampered in storage
- `checkpoint_refuses_to_cover_a_receipt_with_a_bad_signature`
- `receipt_from_an_enrolled_kernel_reaches_every_consumer` (positive control)
- If 4.1's caller binding is expressible: `caller_cannot_append_a_receipt_for_another_enrolled_kernel`

## 7. Acceptance

- All tests pass in the chio-store-sqlite, chio-control-plane and chio-cli lanes.
- The PR body lists the CLI flags added and the behaviour changes (empty set refuses start, explicit error for consumers), in hardening terms only.
- The operator guide (chio-docs) gets the `--trusted-kernel-key` flag and the startup error.
- The security-properties page gets the row "stored receipts count only under a currently trusted kernel key", pointing at the direct-insert test.

## 8. Cutover

In the cutover, the same rule holds by role. w3a resolves receipt signers through the Receipt role resolver, and the wave 5 store and control-plane work keeps the query-time filter over `KeyId`. This card's tests move with those waves.

## Review bar

| Point | Where met |
|---|---|
| 1 Domain separation | No new signed or hashed artifact. The `kernel_key_id` column is an index, not an identity over signatures. |
| 2 Identity over bodies | The column is derived from the key, never from signature bytes. |
| 3 Hedged signing | Not affected: verification only. |
| 4 Constant time, zeroize | No secrets handled. Key comparisons are over public keys. |
| 5 Fail closed | An empty set refuses start, and consumers return an explicit error. One unverified receipt refuses a whole signed artifact. |
| 6 Negative tests | Section 6, one per property, including the direct-insert test. |
| 7 Illegal states | Signing a feed or checkpoint is reachable only through the re-verify step. |
| 8 TOCTOU | The trusted set is read once per query or signing operation and used for both the filter and the re-verify. |
| 9 Replay, downgrade, confused deputy | A token holder can no longer append as another kernel, or under its own key, unless enrolled. A revoked kernel drops out at query time. |

## Steward rulings (2026-12-12, from the worker's step-1 read)

1. **CLI-local reports.** Every CLI-local command that reads stored receipts into a report or a signed artifact takes a required, repeatable `--trusted-kernel-key`, the same as the checkpoint CLI. This covers `trust_reports.rs:159, 450, 516` and the control-plane callers at reports.rs, credit_and_loss.rs and risk_finance_handlers when they run without the trust service. The authority signing key is never trusted implicitly. An operator whose kernel signs under that key names it explicitly. An absent flag is an explicit error before any read. Test: `local_report_without_a_trusted_kernel_key_is_refused`. Trust-service callers use the enrolled set, and that includes reputation and credit.
2. **Store column.** Accepted. `kernel_key_id` goes into the CREATE TABLE only, and a database created before this change fails the catalog check and refuses to open. There is no backfill, and the "filled for existing rows" line above is superseded. The PR body states that existing receipt databases must be recreated.
3. **Checkpoints.** Accepted. The builder refuses the whole range if any receipt's key is outside the set or fails verification. It never filters, because a Merkle range cannot skip rows. Test: `checkpoint_range_with_one_untrusted_receipt_is_refused_whole`.
4. **Per-caller binding** is deferred, as recorded in cutover-wave-items.
