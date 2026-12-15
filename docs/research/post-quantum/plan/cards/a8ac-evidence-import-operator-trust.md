# a8ac: evidence import verifies only under operator-configured trust

Phase A fast-track (chio-lead pre-ruling, 2026-12-12; same pattern and priority as a8ab). Size **M**. Owner WS3. Branch `pq/a8ac` from `origin/main`. It lands on main before the cutover. Source: card N4 (`w5v-verification-results-server.md`), finding F5.

## 1. Goal

The caller must never supply the trust that decides what enters server state. An evidence share is admitted only if it verifies under trust that the operator configured. Shares already stored are used only while their signer is still trusted.

## 2. What main does (read 2026-12-12, `origin/main` `2949907fc5`)

- `POST /v1/evidence/import` (`trust_control/receipt_handlers.rs:432-468`) requires `Scope::EvidenceWrite`. It decodes the request, including a `trust` member (`evidence_export.rs:45-60`: "Explicit administrative trust input"). It verifies the package under that caller-supplied trust (`verify_import_package`) and stores it (`store.import_federated_evidence_share`, `chio-store-sqlite/src/receipt_store/bootstrap/federated.rs:118-133`).
- **Stored shares are used in an authorization decision.** In federated issuance with an upstream capability, `passport_handlers.rs:1589-1606` loads the imported share for the parent capability (`get_federated_share_for_capability`, `federated.rs:315`). The new capability is bounded by that parent snapshot (`ensure_requested_capability_within_parent_snapshot`). The delegation-policy signer is compared with `share.signer_public_key`, a value that came from the caller's own trust file. Shares also feed the shared-evidence and lineage reports (`reports/read_boundary/lineage.rs:12`, `federated.rs:434, 721, 749`) and the export snapshot metadata (`receipt_query_snapshot/export/metadata.rs:532`).
- `chio evidence import` (`evidence_export.rs:78-105`) takes its trust from a file given on the operator's own command line. That is operator-supplied, and it stays.

So the route is not a pure verify service. It is admission into server state, and the pre-ruled fix applies.

## 3. Change

1. **Operator trust for import.** The trust service takes `--evidence-import-trust <path>`, a `VerifierTrust` file loaded and validated at startup. That validation already refuses an empty `kernel_keys` and a key pinned in two roles. Without the flag, the import route answers 403 `evidence_import_not_configured` before reading the body, and the server does not start in a mode that admits shares without trust. The file is reloaded only at restart.
2. **The request's `trust` member is deleted.** `RemoteImportRequest` loses `trust`, and decoding refuses a request that carries it, as an unknown member. `decode_remote_import_request` no longer loads trust. The client (`service_runtime/client/operations.rs:594` `import_evidence`) stops sending it. The leader-forwarding path (`forward_post_to_leader`) verifies under the leader's own configured trust, never under a value it was forwarded.
3. **Record what decided admission.** Each `federated_evidence_shares` row stores the share signer's key id and the SHA-256 of the trust file that admitted it (`admitted_under_trust_sha256`), in new NOT NULL columns. As in a8ab, they go into CREATE TABLE only, with no backfill, so an old database fails the catalog check and refuses to open. The PR body says so.
4. **Trusted at query time.** `get_federated_share_for_capability`, `list_federated_share_subject_corpora`, `get_combined_lineage`, `get_combined_delegation_chain`, the lineage read boundary and the export metadata query take the current import trust set. They return only shares whose signer is in it. An empty set is an explicit error, never an empty result. A share whose signer was removed from the configured trust stops grounding issuance at once.
5. **Federated issuance.** `passport_handlers.rs:1589` passes the current trust set, and treats a share excluded by it as not found (404, the existing message). The delegation-policy signer comparison stays, and is now against a signer the operator trusts.
6. **CLI.** `chio evidence import` keeps its operator-supplied `--trust` and records the same two columns. Its local reports apply rule 4 with a required `--trusted-share-signer` set, matching the a8ab CLI ruling.

## 4. Must not change

- The bundle verifier (`chio-bundle-verify`), and N4's later changes to it.
- `EvidenceWrite` stays the required scope. The scope alone never decides trust.
- Export routes.

## 5. Tests (each a security property)

- `import_request_carrying_a_trust_member_is_refused`
- `import_without_configured_import_trust_is_refused_before_reading_the_body`
- `share_signed_by_a_key_outside_the_configured_trust_is_refused`
- `stored_share_whose_signer_left_the_trust_is_not_returned_for_issuance`
- `federated_issuance_with_an_untrusted_parent_share_is_refused`
- `forwarded_import_is_verified_under_the_leaders_own_trust`
- `lineage_report_excludes_shares_outside_the_current_trust`
- `empty_import_trust_set_at_query_is_an_explicit_error`
- `pre_change_database_refuses_to_open` (catalog check)

## 6. Acceptance

- The tests above pass on the ws2 lane.
- `git grep -n '"trust"' crates/platform/chio-control-plane/src/evidence_export.rs` shows no request-side trust decode.
- Every caller of the share queries in section 3 item 4 passes a trust set. The PR lists them.

## 7. Dependencies and overlaps

- a8ab (trusted-at-query pattern, the `kernel_key_id` column precedent). Rebase on it if it merges first. The two touch different tables.
- N4b (`w5v`) later replaces the bundle verifier's success level. This card does not touch levels.
- The cutover replaces `signer_public_key` hex with a KeyId (w5-store-sqlite, w5-control-plane). This card stores the key id form main already has.

## Review bar

Each item of the cards/README review bar applies. In particular:
- No trust input comes from the request.
- Admission and use are each checked against current operator trust (no TOCTOU between import and use).
- An empty set fails closed.
- The PR body uses hardening language only.

## Steward rulings after the worker's step-1 read (2026-12-12)

1. **Typed share trust: accepted.** `ShareTrust::{Operator(NonEmptyTrustedShareSigners), LocalLineageOnly}`. `LocalLineageOnly` never reads the federated tables, and a chain that reaches a federated parent is refused (the existing conflict). The process host's evidence export and `chio passport create` use `LocalLineageOnly`. The trust service uses `Operator` from `--evidence-import-trust`. CLI local readers use `Operator` from a required, repeatable `--trusted-share-signer`, which covers `trust_reports.rs:159`, `reputation.rs:114, 269, 281, 459`, `evidence_export.rs:540` and the rest of the B-list. `ShareTrust` stays a separate type from a8ab's kernel trust set, so share signers and kernel keys cannot be confused.
2. **Section 4 is amended.** Export route paths and scopes are unchanged. Internal function signatures may change.
3. **Order.** a8ac starts after a8ab's store-side signature commit is on its branch, and rebases on it.
4. **TOCTOU.** The share check and `persist_federated_delegation_lineage` run in ONE write transaction, re-checking the signer key id against the same trust snapshot. Test: `share_removed_from_trust_between_check_and_persist_is_refused`.
5. **Lead rule applied (2026-12-12): no trust configured means refuse, never accept.** The process host and `chio passport create` take an optional operator-configured share trust (a config entry for the process host, and `--trusted-share-signer` for passport create). When it is configured, they use `Operator`. When it is absent, they use `LocalLineageOnly`: any lineage that reaches a federated parent is refused with the named error `FederatedShareTrustNotConfigured`, and purely local lineage is unaffected. No path reads a federated share without explicit operator trust. Test: `federated_parent_without_configured_share_trust_is_refused_by_name`.
