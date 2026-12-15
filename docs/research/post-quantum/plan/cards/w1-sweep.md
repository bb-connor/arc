# w1-sweep: wave 1 sweep (33 crates, no signing or verifying call)

Wave 1 owner card. Size **S**. Owner WS7. Steward-written 2026-12-12 from `skel-w1-sweep.md` (chio-docs, `origin/main` `2949907fc5`). Branch `pq/w1-sweep` on the cutover stack.

## 1. Scope

The map (`crate-migration-order.md`, card `w1-sweep`) gives this card 33 crates. No crate here calls a signing, verifying, key-loading or key-generating API (skeleton section 2). The work is test data, text shapes, and two shared-definition rules. Twenty-five crates need no change; the card lists them in the PR and runs their tests.

**Order within wave 1:** `chio-security-types` is a normal dependency of `chio-core-types` (w1a). Commit 1 of this card (section 2.3) touches only text-shape checks and has no new dependency, so it lands before w1a or with it. The rest of the card has no order constraint.

## 2. Changes

### 2.1 chio-adversarial-suite (attack corpus)
- **Signature placeholders.** Each `"signature": "ed25519:<case id>"` label in `cases/{anchor_grafted, clock_rewound, future_dated, partial_signature, replayed_nonce}` (21 lines in 19 files, skeleton 2.1) becomes `"sig1.<case id>"`.
- **Algorithm members.** `partial-signature-001.json:18-20` and `-002.json:17-18`: the `"algorithm": "ed25519"` member is deleted (no algorithm fields in Chio-native bodies), and `"bytes"` takes the `sig1.` placeholder.
- **Key ids.** `did:chio:authority:home#signing` and `did:chio:authority:*#anchor` become `did:chio:<KeyId>` placeholders, because that is the only DID form.
- **Manifest.** `manifest.json` `content_sha256` is regenerated with `hash_case`.
- **The a4b label test** is updated to the new labels. a4b's "no case edits" rule was a main-era rule, and the cutover supersedes it. The labels stay labels: the crate verifies nothing (`ARCHITECTURE.md:11`).
- **The Sigstore class is deleted.** Sigstore is deleted completely (lead ruling). The crate is this card's under the map, so this card deletes `cases/sigstore_bundle_payload_mismatch/` (5 files) and the class at `src/lib.rs:32, 205, 248, 364`, `src/bundled.rs:289-315`, `schema/case.schema.json:37` and `cases/README.md:17`. cutover-wave-items line 34 had proposed the `chio-attest-verify` card; the map wins, and w2-trust deletes only `src/sigstore` in its own crate.
- **Test:** `adversarial_corpus_names_no_classical_algorithm`, which fails on any `ed25519`, `p256`, `p384`, `secp256r1`, `hybrid:` or `sigstore` string in `cases/**` or `schema/**`.

### 2.2 chio-spec-validate (test code only)
- `src/lib.rs:588-733`: convert both tests for `chio.transparency.receipt-inclusion-proof.v1`. Its registry kind at `4a714068aa` is `unsigned-body`. The outer proof is unsigned, but its nested checkpoint remains signed. Replace the classical positive matrix with one valid frozen checkpoint fixture. Starting from that valid fixture, mutate only the checkpoint key or signature to a classical, hybrid or malformed value and require schema rejection for each case. An unsigned outer body must never make the checkpoint optional or bypass its validation. The local sweep commit `f3f10e7bd7` restores both tests after `d318f279ff`. Re-run against the schema tranche (B1) before closing the deferral.
- `src/lib.rs:535`: the anchor-inclusion-proof document test becomes a test of the unsigned composite body (it survives unsigned, steward Step 1 read).
- **`tests/scenarios.rs:27-44` `good_token`:** `issuer` and `subject` become `pk1.` texts, and `signature` becomes a `sig1.` text of ML-DSA-87 length. The comment at `:42` is corrected.
- **`tests/ws2_protocol_ladder.rs:153-158`:** the manifest signature becomes `{signer: KeyId, signature: sig1.}`, and `alg` is deleted.
- **`tests/ws2_protocol_ladder.rs:15`:** `chio.obligation.status-proof.v1` is removed from `SIGNED_SCHEMAS`, because w2e-4 deletes it.
- **New test:** `schemas_refuse_classical_signature_text_forms`. Every re-stamped schema refuses `ed25519:`, `p256:`, `p384:` and `hybrid:` forms in signature and key members.
- These tests run against the freeze's re-stamped schemas (VERSION 2.0.0). Where a schema is not yet re-stamped, the test waits for that freeze tranche (block B1).

### 2.3 chio-security-types (text shapes, no crypto dependency)
- **Role.** `EnterpriseMigrationTransition` is ruled OperatorConfig, signed by a key from RoleSeedDirectory and never generated (role-table-ruled).
- **Text forms.** `signer_public_key: String` (`src/migration.rs:155-216`, `:279`) carries a `pk1.` text, and `signature: String` (`:222-237`) carries a `sig1.` text. The shape checks require those prefixes and refuse any other form.
- **Caps.** `MAX_ENTERPRISE_MIGRATION_SIGNER_BYTES = 8_192` and `MAX_ENTERPRISE_MIGRATION_SIGNATURE_BYTES = 16_384` stay; they hold the ML-DSA-87 text forms. Parsing and verification belong to the verifier's owner card (control-plane, wave 5), since this crate cannot depend on chio-core-types.
- **Tests:** `migration_transition_with_a_non_pk1_signer_is_refused` and `migration_transition_with_a_non_sig1_signature_is_refused`.
- **Hashes.** The `Sha256` hash-for-id sites (`migration.rs:99-101`, the port records) do not change.
- **Active-response constants.** The two active-response schema constants (`src/response_domains.rs:11-17`) are NOT deleted here (rule in section 3).

### 2.4 Unchanged, with tests run
- **No change:** chio-envoy-ext-authz (SHA-256 for bearer and body hashes, which is PQ-adequate) and chio-workflow-preflight (its two ids lose only their registry wrapper rows, which the freeze does, and the schema constants stay as unsigned body schemas).
- **Kani:** the harnesses in chio-fixed, chio-decision-model, chio-predicate-dag and chio-security-types are arithmetic and touch no crypto. They are re-run, not rebuilt.
- **The other crates** of skeleton section 2.8 have no change. Their tests run.

## 3. Shared definitions whose users are deleted later

A definition in an earlier-wave crate whose only users are deleted in a later wave is removed **by the card that removes its last user**, in the same PR, so every step compiles. This applies to:
- **chio-errors** (`spec/errors/registry.yaml`, regenerated with `chio-spec-codegen -- --errors-only`):
  - `CLI_DOCTOR_COSIGN_STALE` goes with the cosign doctor check;
  - the cosign text of `WEIGHTS_BUNDLE_REJECTED` goes with the weights Sigstore removal (w2-trust);
  - `TRANSPORT_RESPONSE_AUTHORITY_ALGORITHM` goes with its producer.
- **chio-metrics-spec:**
  - the pheromone names (`src/lib.rs:157-179`, the registry entries, `metrics.snapshot:35-50`) go with the last pheromone producer (w6-cli under the pheromone deletion order);
  - the iroh names (`:128-141`, `metrics.snapshot:11-19`) go with w4i;
  - `chio-conformance/tests/metrics_registry_consumed.rs` is updated in the same PR.
- **chio-security-types** active-response constants go with the last user (the control-plane wave 5 card, which also deletes `chio-active-response-authority`).

w9's gates (no deleted id, no cosign or sigstore string outside the history allowlist) confirm that nothing is left behind.

## 4. Acceptance

- `cargo test` for every crate of the card, with the lane probe of map rule 4 where a later-wave dev-dependency exists.
- The Kani harnesses of the four crates pass.
- `adversarial_corpus_names_no_classical_algorithm` passes, and so does `schemas_refuse_classical_signature_text_forms` against the re-stamped schemas.
- The PR lists the 25 unchanged crates, records the Step 1 results for the transparency proof and obligation status proof, and links the passing nested-checkpoint cases or records their explicit B1 deferral.

## 5. Blocks

- **B1.** The freeze tranches re-stamp the schemas that chio-spec-validate tests (VERSION 2.0.0).
- **B2.** None for the corpus and the shapes.

## Review bar

Each item of the cards/README review bar applies. This card adds no signer or verifier.
