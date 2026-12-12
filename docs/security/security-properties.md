# Security properties of chio-pq-1 and the checks that enforce them

This page lists each security property Chio claims after the `chio-pq-1`
cutover. Each property names the check that enforces it, so every claim
traces to a test, a gate, or an explicit gap.

The only security-level claim Chio makes is "ML-DSA-87 signatures over a
128-bit-collision hash layer" ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md)
section 1.1). No row below makes any other.

## Scope

- The rows describe the target state after the cutover merges. They do not
  describe the code on `main` today.
- Sources: [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md),
  [SECURITY.md](../../spec/SECURITY.md) (threat register) and
  [PQ-CUTOVER-OPERATOR-NOTES.md](../operations/PQ-CUTOVER-OPERATOR-NOTES.md),
  plus the migration plan on branch `pq/plan` in
  `docs/research/post-quantum/plan/`: `MASTER-PLAN.md`, `ASSUMPTIONS.md`,
  `review-crypto.md` and the cards in `cards/`.
- Checked against arc `origin/main` at `2949907fc5`. No cutover card and no
  Phase A card has merged there, so almost every test below is specified and
  not built.

## How to read the tables

- **Property.** One sentence. Each one is a claim a test can confirm or
  refute.
- **Enforced by.** The check, cited exactly:
  - a card file name and the test names it lists (cards live in
    `docs/research/post-quantum/plan/cards/` on branch `pq/plan`);
  - a test file path and function, for a test on `main`;
  - a gate name and its script.
  "NV n" names negative vector n of CHIO-PQ-1 section 19. Those vectors have
  no file names yet (`TODO(pq-code)` there), so an NV is never the only
  check a row cites.
- **Status.** One of six values:

| Status | Meaning |
|---|---|
| test exists on main | The named test was found by `git grep` in the crate on `origin/main`. |
| specified in card X | Card X names the test. It is not built. |
| gate | A CI gate named in MASTER-PLAN section 8, or the signer-trait gate that MASTER-PLAN section 2a (D3) adds. The gate scripts are on branch `pq/a5` (card `a5-gates-report-only.md`) and are not on `main`. |
| specified in draft card X | Draft card X names the test. The card is paused until after the cutover. |
| card commissioned (N) | No existing card owns the property. New card N is being written, and the test name is proposed. |
| NO TEST | Nothing enforces the property. |

A test marked "held" in its card is written with `#[ignore]` until the body
freeze supplies a schema id. It does not run until then.

## 1. Signatures and the wrapper

| Property | Enforced by | Status |
|---|---|---|
| Every Chio signature is ML-DSA-87 with a 2,592-byte public key and a 4,627-byte signature. | `w1a-core-suite-types.md`: `sizes_match_the_suite`. `a6-suite-crates-crosscheck.md`: `wrong_length_key_and_signature_are_rejected`. | specified in card w1a |
| Signing is hedged: two signatures over one message differ and both verify. | `w1a-core-suite-types.md`: `hedged_signatures_differ_and_both_verify`. `a6-suite-crates-crosscheck.md`: `hedged_signatures_differ_and_cross_verify`. | specified in card w1a |
| No code outside the known-answer build uses the deterministic RustCrypto `signature::Signer` trait on ML-DSA or SLH-DSA keys. | Signer-trait gate, `scripts/check-pq-signer-trait.py` (card a5 section 3.9). Feature gate rule `kat-outside-dev`, `scripts/check-crypto-features.py`. | gate |
| A failed entropy draw makes signing fail and never falls back to deterministic signing. | `w1a-core-suite-types.md`: `failed_entropy_draw_returns_entropy_unavailable_and_never_signs_deterministically`. | specified in card w1a |
| A signer refuses to return a signature that does not verify under its own key. | `w1a-core-suite-types.md`: `signer_returning_a_bad_signature_is_refused`. | specified in card w1a |
| A signature made with a non-empty FIPS 204 context does not verify. | `w1a-core-suite-types.md`: `nonempty_context_signature_is_refused`. `a6-suite-crates-crosscheck.md`: `nonempty_context_signature_is_rejected_with_empty_context`. | specified in card w1a |
| Every ML-DSA-87 backend passes the NIST ACVP and Wycheproof cases with no case skipped. | `a6-suite-crates-crosscheck.md`: `acvp_sigver_mldsa87`, `acvp_mldsa87_no_case_is_skipped`, `wycheproof_mldsa87_verify`. | specified in card a6 |
| Every backend rejects a valid signature mutated in its challenge, `z` or hint region. | `a6-suite-crates-crosscheck.md`: `mutated_signatures_are_rejected_by_every_backend`. | specified in card a6 |
| The known-answer signer uses the external pure interface, so a `Sign_internal` output is rejected. | `a6-suite-crates-crosscheck.md`: `sign_internal_output_is_rejected_by_pure_verifiers`, `kat_signer_matches_reference_digests`. | specified in card a6 |
| The signed message is 152 bytes: the v2 prefix with `0x00` at byte 23, SHA-512 of the schema id, then SHA-512 of the canonical body. | `w1a-core-suite-types.md`: `wrapper_is_152_bytes_with_nul_at_23`, `wrapper_matches_the_reference_bytes`. | specified in card w1a |
| A verifier refuses a v1 wrapper before any cryptographic check. | `w1a-core-suite-types.md`: `v1_wrapper_bytes_are_refused`. NV 2. | specified in card w1a |
| A signature over the bare canonical body, without the wrapper, does not verify. | `w1a-core-suite-types.md`: `signature_over_the_bare_body_is_refused`. | specified in card w1a |
| A signature over one artifact type never verifies as another, because the verifier takes the schema id from its call site. | `w1a-core-suite-types.md`: `signature_wrapped_for_one_schema_fails_under_every_other_schema_id`. | specified in card w1a |
| An artifact with an `algorithm` member is refused. | `crates/core/chio-core-types/tests/signing_wrapper_negatives.rs`: `capability_with_algorithm_member_fails_decoding`, `receipt_with_algorithm_member_fails_decoding` (card w1a keeps both). `w2a-keyring-revocation-suspend-delegation.md`: `event_with_an_algorithm_member_is_refused`. NV 1. | test exists on main |
| The exempt signing call refuses input with the wrapper prefix, a JWS input without exactly one `.`, and a PAE without the `DSSEv1 ` prefix. | `w1a-core-suite-types.md`: `exempt_refuses_wrapper_prefixed_input`, `exempt_jws_requires_exactly_one_dot`, `exempt_pae_requires_the_dsse_prefix`. | specified in card w1a |
| A key enrolled for an exempt format never signs a wrapper, and a wrapper key never signs an exempt format. | `w1b-keyset-roles-seal.md`: `exempt_roles_refuse_every_wrapper`, `wrapper_roles_refuse_exempt_formats`, `exempt_jws_role_refuses_dsse_and_the_reverse`. NV 10. | specified in card w1b |
| Wrapper and exempt-format message spaces are disjoint. | `w1a-core-suite-types.md`: existing: `exempt_refuses_wrapper_prefixed_input`, `exempt_jws_requires_exactly_one_dot`, `exempt_pae_requires_the_dsse_prefix`; added: `no_byte_string_is_both_a_wrapper_and_an_exempt_message`. Kani layout: w2c rebuilds `verify_signing_wrapper_layout` (existing + added). | specified in card w1a |
| A remote signer accepts only a 152-byte message with the v2 prefix, or only its one configured exempt format. | New card N1 (commissioned): `remote_signer_refuses_a_message_that_is_not_a_v2_wrapper_or_its_configured_exempt_format` (proposed). | card commissioned (N1) |
| No build feature selects a signature scheme. | Feature gate, `scripts/check-crypto-features.py` (bans the `pq`, `pq-kat`, `fips` and `tls-ring` features). | gate |
| A configuration that contains a crypto-floor setting is refused at load. | `a1c-floor-member-refusal-test.md`: `policy_with_a_retired_floor_member_is_refused_at_load` (added (follow-up card after a1a merges)). | specified in card a1c |

## 2. Key identity and KeySet

| Property | Enforced by | Status |
|---|---|---|
| A KeyId is SHA-256 of `"chio.key-id.v1"`, `0x00`, the kind constant and the key bytes. | `w1a-core-suite-types.md`: `key_id_matches_the_definition`. | specified in card w1a |
| An ML-DSA key id and an SLH-DSA key id over the same bytes differ. | `w1b-keyset-roles-seal.md`: `seal_key_id_differs_from_a_signing_key_id_over_the_same_bytes_prefix`. | specified in card w1b |
| KeyId text is exactly 64 lowercase hex characters with no prefix. | `w1a-core-suite-types.md`: `key_id_hex_is_strict`. | specified in card w1a |
| A key read from JSON or a side table is indexed by the id recomputed from its bytes, never by a claimed id. | `w1a-core-suite-types.md`: `deserialization_recomputes_the_key_id`. `w1b-keyset-roles-seal.md`: `keys_are_indexed_by_recomputed_id`, `claimed_id_that_does_not_match_rejects_the_whole_set`. | specified in card w1b |
| A `keys` side table with two different keys for one id, or a repeated entry, is refused whole. | `w1b-keyset-roles-seal.md`: `one_id_with_two_keys_rejects_the_whole_set`, `repeated_entry_rejects_the_whole_set`. NV 9. | specified in card w1b |
| A key found only in the side table grants no trust unless its id is pinned or enrolled for the expected role. | `w2d-federation-quorum-roster.md`, `w2c-kernel-core.md`: existing (w2d): `key_side_table_with_an_extra_or_missing_key_is_refused`, `mislabelled_key_in_side_table_is_refused`, `valid_signature_by_a_key_outside_the_roster_is_refused`; added (w2c): `issuer_key_carried_only_in_a_side_table_is_untrusted` (existing + added). | specified in card w2d and w2c |
| A resolver that returns a key other than the one the id names is refused. | `w2b-did.md`: `resolve_refuses_a_resolver_that_returns_another_key`. | specified in card w2b |
| Key and signature text is refused when its label, total length, base64url form or trailing bits are wrong. | `w1a-core-suite-types.md`: `oversized_text_is_refused_before_decoding`, `wrong_label_padding_whitespace_and_case_are_refused`, `nonzero_trailing_bits_are_refused`. | specified in card w1a |
| Bare hex keys and signatures and `p256:` and `hybrid:` values are refused. | `w1a-core-suite-types.md`: `hex_and_legacy_prefixed_forms_are_refused`. NV 3. The card names no `p384:` case. | specified in card w1a |
| A private key is stored only as its 32-byte seed. | `w1a-core-suite-types.md`: `keypair_exposes_and_persists_only_its_32_byte_seed` (TLS keys: a7b `private_key_pem_is_seed_only_pkcs8`). | specified in card w1a |
| `did:chio:<KeyId>` is the only DID method, and its text is the KeyId hex. | `w2b-did.md`: `did_text_is_the_key_id_hex`, `uppercase_0x_and_wrong_length_suffixes_are_refused`, `pre_cutover_did_text_is_unresolved`. | specified in card w2b |

## 3. Roles

### Candidate test sources

The following functions are in
`crates/core/chio-core-types/tests/role_signer.rs` at the revisions shown.
These are source checks. A passing runtime result, generated registry
parity and an approved schema freeze each need separate evidence.

| Revision | Property | Test |
|---|---|---|
| `9897f9d648` | Four recovery authorities and Capability refuse cross-role signatures | `recovery_and_capability_refuse_every_cross_role_signature` |
| `9897f9d648` | Duplicate role keys cannot be installed or reloaded | `duplicate_role_keys_refuse_construction_and_reload` |
| `9897f9d648` | An absent recovery root cannot verify a valid signature | `missing_recovery_root_refuses_valid_signature_after_reload` |
| `9897f9d648` | A Capability key cannot sign the authority recovery body | `capability_key_cannot_sign_authority_recovery` |
| `da59ace017` | Channel roles and their pins remain distinct | `channel_rows_and_authority_pins_are_isolated` |
| `da59ace017` | A failed reservation reload replaces neither pin | `rejected_reservation_reload_installs_neither_replacement` |
| `da59ace017` | The two reservation domains require independent pins on identical bytes | `reservation_domains_require_independent_pins_on_the_same_bytes` |
| `beee83ab64` | EconomicAnchor requires its own role key and the expected view, batch or dispatch domain | `economic_anchor_requires_its_own_role_key_and_exact_domain` |

The first revision has 36 roles. The second adds three channel roles.
It does not establish that the production channel path requires both
signatures. The unsigned reservation tag is present in the second
revision's JSON registry, but its manifest still records a different
registry digest. At `c18fb537ed` the same registry bytes match the
updated manifest, including its self-hash. This repairs the pin only.

The economic anchor candidate `beee83ab64` is a direct child of
`c18fb537ed`. It moves three existing ids from pending removal to the
40th role and leaves the registry bytes unchanged. Verify the independent
anchor pins, unsigned checkpoint identity and single-use compare-and-swap
separately, including concurrent requests and stale predecessors.

The generator reads a separate Python list,
`sdks/python/chio-py/src/chio/invariants/_generated_signed_artifact_schemas.py`.
At `c18fb537ed` its 442 ids include 40 unsigned bodies and the exempt
`chio.proof-room.bundle.v1` DSSE payload type. Ten ids in the candidate
wrapper catalog are absent from the list. The generator therefore asks
for an example of an exempt payload as if it were wrapper-signed.
Reconcile the generated projection with the reviewed registry before
checking example completeness. An invented signature example would
misrepresent the trust boundary.

**Generator candidate.** At `f666cc93d0` the generated Go, Python and
TypeScript catalogs each contain the same 411 wrapper ids. Relative to
the channel checkpoint, these are 288 single-role ids, two own-custody
statements and 121 pending removals. The unsigned bodies and DSSE payload
are absent. The three economic anchor ids change classification in the
separate anchor candidate without changing the set of wrapper ids.

Check `check_projection` in
`scripts/tests/gen-signed-artifact-schemas.test.py` for rejection of
duplicate, invalid, unsigned and exempt entries. In
`crates/core/chio-core-types/tests/signed_artifact_registration.rs`,
`pending_body_freeze_ids_are_exactly_the_ids_without_registry_metadata`
checks that the ten missing rows match the explicit exceptions. Passing
that check would still leave ten bodies to register. Before release,
verify that SDK callers cannot use catalog membership to authorize a
pending removal such as `chio.federation.transport.peer-auth.v1` or to
select the previous signing wrapper.

**Session certificate.** At the same revision, the manifest pins
`spec/schemas/chio-wire/v1/kernel/session-compliance-certificate.schema.json`
correctly, but its required `crypto_floor` has no counterpart in
`SessionComplianceCertificateBody` or the captured example under
`spec/schemas/signed-artifact-examples/chio.session-compliance-certificate.v1/`.
The separate correction at `dc9e73ab4f` removes only the obsolete
property and requirement and refreshes the schema pin and manifest
self-hash. The captured five-field body validates against the corrected
schema. Restoring the removed field, adding an unknown property or
omitting any required field fails validation. Recheck these controls
after integration with the generator candidate.

**Top-level capability restrictions (A8AE, acceptance held).** Check
direct, delegated, cached and resumed decisions. Present independently
valid signatures and lineage, then vary the signed top-level list and
re-sign each input. Require the existing typed refusal for a nonempty
list before any authorization, budget mutation or dispatch. Apply this
unconditionally on portable paths. Keep the full kernel closed until
independent review confirms every requested operation against the
authenticated parent and child.

Use an expiry request stricter than the child expiry while keeping an
otherwise valid subset proof. Include a conflicting link and top-level
request. Check zero effects on refusal. Compare with absent and empty
inputs that produce the same canonical omission and with a valid link-only
control that retains its previous verdict. Require a producer inventory
and evidence that no path silently strips a nonempty request before
landing. The [shared restriction cases](../reference/BINDINGS_API.md#shared-capability-restriction-cases)
cover only part of this matrix.

**Buyer path.** The existing vendor check at `447a39bd8d` has controls
in `crates/trust/chio-attest-buyer-core/src/tests.rs` named
`package_with_no_required_vendor_signer_is_refused` and
`package_with_one_required_vendor_signer_still_verifies`. These cover
the empty and single-vendor cases only. Before retiring the workflow
receipt path, test complete and incomplete multi-vendor sets, duplicate
identities, substituted workflow or capability, untrusted keys and
threshold failures against the new Subject attestation.

### Target properties

| Property | Enforced by | Status |
|---|---|---|
| A role signer refuses a wrapper whose schema digest belongs to another role, and never calls the inner signer. | `w1b-keyset-roles-seal.md`: `role_refuses_another_roles_schema_without_calling_the_inner_signer`, `role_signer_refuses_an_outcome_from_another_key`. | specified in card w1b |
| An id outside both the role table and the two native own-custody exceptions cannot be wrapper-signed. | `w1b-keyset-roles-seal.md`: `role_refuses_a_schema_with_no_row`. | specified in card w1b |
| No schema id belongs to two roles, and the row count per role is pinned. | `w1b-keyset-roles-seal.md`: `no_schema_id_has_two_roles`, `role_table_matches_the_card`, `role_rows_name_registered_schema_ids_only`. | specified in card w1b |
| Every live native signed id has one role or a restricted own-custody exception. Unsigned tags have no signer. | `w1b-keyset-roles-seal.md`: `every_registered_schema_has_a_role`, held until the body freeze. | specified in card w1b |
| The role set is closed, and an unknown role name fails to parse. | `w1b-keyset-roles-seal.md`: `authority_role_serde_names_are_snake_case_and_unknown_names_fail`. | specified in card w1b |
| Every role has a non-empty signing scope: at least one wrapper schema id, or its one exempt format (JWS for ExemptJws, DSSE for ExemptDsse). | `w1b-keyset-roles-seal.md`: `every_role_has_at_least_one_signed_id`. | specified in card w1b |
| A SecretBroker key is refused for every other role. | `w1b-keyset-roles-seal.md`: `secret_broker_key_is_refused_for_every_other_role`. | specified in card w1b |
| An AttestationAuthority key is refused for every other role. | `w1b-keyset-roles-seal.md`: `attestation_authority_key_is_refused_for_every_other_role`. | specified in card w1b |
| A ProofBundleIssuer key is refused for every other role. | `w1b-keyset-roles-seal.md`: `proof_bundle_issuer_key_is_refused_for_every_other_role`. | specified in card w1b |
| An AuditRunner key is refused for every other role. | `w1b-keyset-roles-seal.md`: `audit_runner_key_is_refused_for_every_other_role`. | specified in card w1b |
| A TrustServiceAttestation key is refused for every other role. The trust service's reports, credit records and liability-market records are signed under TrustServiceAttestation, never under Capability (CHIO-PQ-1 section 9.36). | `w1b-keyset-roles-seal.md` (lead ruling, freeze tranche 2): `trust_service_attestation_key_is_refused_for_every_other_role`. | card commissioned (w1b) |
| A Receipt key cannot sign an execution nonce or a caller dispatch authorization, and a Dispatch key can. | `w1b-keyset-roles-seal.md`: `receipt_role_refuses_execution_nonce_schemas`, `dispatch_role_signs_them`. | specified in card w1b |
| A Capability key cannot sign a GovernanceAuthority schema (the governance receipt, the deployment promotion approval, the registry governance charter and case, and the market penalty), and a GovernanceAuthority key cannot sign a capability schema. | `w1b-keyset-roles-seal.md`: `capability_refuses_the_governance_receipt_and_governance_authority_refuses_capability_schemas`, `governance_authority_signs_exactly_its_schemas`. | specified in card w1b |
| Receipt and Capability keys cannot sign operator configuration. | `w1b-keyset-roles-seal.md`: `capability_and_receipt_roles_refuse_each_operator_config_schema`, `operator_config_signs_exactly_its_schemas`. | specified in card w1b |
| A runtime configuration hook with no trusted signer keys refuses an artifact. | `a8r-runtime-config-requires-verifier-keys.md`: `configuration_with_no_keys_is_refused`, `trust_bundle_cannot_be_set_without_keys`. | specified in card a8r |
| Only KeyLogRecovery signs recovery quorum statements for key-log events. | `w1b-keyset-roles-seal.md`: `key_log_recovery_signs_the_key_log_event_and_operator_does_not`. | specified in card w1b |
| Neither a KeyLogOperator key nor the routed signing key can sign a key-log time anchor. | `crates/security/chio-keyring/tests/time.rs`: `artifact_time_root_cannot_overlap_any_independent_role` (today's form). `w2a-keyring-revocation-suspend-delegation.md`: `key_log_operator_key_and_routed_key_cannot_sign_a_time_anchor`. | test exists on main |
| The two schema ids every native wrapper role may sign only describe the signing key's own custody. | `w1b-keyset-roles-seal.md`: `own_custody_key_authorization_refuses_another_keys_id`, `own_custody_artifact_signature_refuses_another_keys_id`, `any_role_set_has_exactly_two_schemas_and_no_table_row`. | specified in card w1b |
| An id that the role table deletes has no role, and every role signer refuses it until its code is removed. The cutover does not merge while any such id is registered. | `w1b-keyset-roles-seal.md`: `deleted_ids_have_no_role_and_every_signer_refuses_them`. `w9-cutover-teardown.md`: hard gate "Pending removals". | specified in card w1b |
| A key-log verifier refuses an artifact whose schema is outside the role it expects. | `w2a-keyring-revocation-suspend-delegation.md`: `verifier_refuses_an_artifact_schema_outside_the_logs_role`, `log_provisioned_for_one_role_is_refused_by_a_verifier_for_another`. No card names a test for verifiers outside `chio-keyring`. | specified in card w2a |
| An SDK verifier requires the trusted issuers for each role and has no default trust set. | New card N5 (commissioned): `sdk_verifier_without_trusted_issuers_for_a_role_refuses` (proposed). | card commissioned (N5) |
| A remote signer refuses a wrapper whose schema digest is outside its role. | New card N1 (commissioned): `remote_signer_refuses_a_wrapper_whose_schema_digest_is_outside_its_role` (proposed). | card commissioned (N1) |
| The passport revocation root is signed by a dedicated Revocation key, and a Capability key cannot sign it. | `w1b-keyset-roles-seal.md`, `cutover-wave-items.md`: `revocation_role_signs_the_passport_revocation_root_and_capability_role_refuses_it` (w1b); `capability_key_cannot_sign_the_passport_revocation_root`, `revocation_page_whose_leaves_do_not_rebuild_the_signed_root_is_refused` (holding file). | specified in card w1b and cutover-wave-items |
| A guard module loads only under a signature by a pinned GuardModule key. | `cutover-wave-items.md`, Sigstore item (c): `correctly_signed_module_is_admitted`. Its seven refusal tests are required but not named. | specified in card cutover-wave-items |
| A model card is accepted only under a pinned OperatorConfig key. | `cutover-wave-items.md` (Sigstore item (a)): eight names, led by `model_card_signed_outside_the_trusted_set_is_refused` and `model_card_signed_under_another_role_is_refused`. | specified in card cutover-wave-items |

## 4. Seals and the sealer

| Property | Enforced by | Status |
|---|---|---|
| A seal verifies only over the subject's own 152-byte wrapper and only under its own key. | `w1b-keyset-roles-seal.md`: `seal_over_a_wrapper_verifies`, `seal_over_another_wrapper_fails`, `seal_under_another_key_fails`. | specified in card w1b |
| A seal with a non-empty context, a mutated seal, or a seal of the wrong length is refused. | `w1b-keyset-roles-seal.md`: `seal_with_a_nonempty_context_fails`, `mutated_seal_fails`, `truncated_and_extended_seals_are_refused_by_length`. | specified in card w1b |
| An ML-DSA signature cannot be passed where a seal is expected. | `w1b-keyset-roles-seal.md`: `ml_dsa_signature_is_not_a_seal` (compile-fail doctest). | specified in card w1b |
| The SLH-DSA-SHA2-256s verifier passes the NIST ACVP cases with no case skipped. | `a6-suite-crates-crosscheck.md`: `acvp_sigver_slhdsa_sha2_256s`, `acvp_slhdsa_no_case_is_skipped`, `mutated_seal_is_rejected_by_both`. | specified in card a6 |
| A seal under a key with no delegation is refused. | `w2a-keyring-revocation-suspend-delegation.md`: `seal_without_a_delegation_is_refused`. | specified in card w2a |
| A seal under a key delegated for another scope, or by the cold root directly, is refused for a checkpoint head. | `w2a-keyring-revocation-suspend-delegation.md`: `seal_under_a_key_delegated_for_another_scope_is_refused`, `seal_under_the_cold_root_directly_is_refused_for_heads` (both held). | specified in card w2a |
| The checkpoint-seal key's delegation scope set is exactly `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}`. | `w2a-keyring-revocation-suspend-delegation.md`: `seal_delegation_scope_set_is_exactly_the_two_checkpoint_kinds`, `seal_delegation_with_any_other_scope_is_refused`. See note 1. | specified in card w2a |
| A seal is stored only after it verifies. | `w2a-keyring-revocation-suspend-delegation.md`: `attach_seal_verifies_before_storing` (held). | specified in card w2a |
| The checkpoint sealer seals only a head it reads from the local log store, never one received over the network. | `w2a-keyring-revocation-suspend-delegation.md`: `sealer_hook_reads_the_wrapper_from_the_local_store` (held), `key_log_sealer_refuses_a_head_not_in_the_local_store`. | specified in card w2a |
| A sealer verifies every seal it makes before the seal leaves the sealing process. | New card N2 (commissioned): `sealer_verifies_each_seal_before_it_leaves_the_sealing_process` (proposed). | card commissioned (N2) |
| The checkpoint sealer runs as a separate process, and checkpoint issuance does not wait for it. | New card N2 (commissioned): `checkpoint_issuance_completes_while_the_sealer_is_stopped`; `kernel_process_holds_no_seal_key` (proposed). | card commissioned (N2) |
| A sealer never requests deterministic SLH-DSA signing from OpenSSL. | New card N2 (commissioned): `sealer_never_requests_deterministic_slh_dsa_signing` (proposed). | card commissioned (N2) |
| The cold root signs only seal-key delegations, operator enrolments and suite succession. | `w2a-keyring-revocation-suspend-delegation.md` (verifier half); new card N2 (signer half): `cold_root_signature_over_a_statement_other_than_delegation_enrolment_or_succession_is_refused` (w2a, held B1); `cold_root_sealer_refuses_any_other_statement_kind` (N2) The verifier test is added to w2a (held until B1); the signer test goes to new card N2. | specified in card w2a |
| A mode B verifier refuses an operator enrolment, seal-key delegation or suite succession that does not verify under the pinned cold root. | `w2a-keyring-revocation-suspend-delegation.md`: `seal_delegation_not_signed_by_the_pinned_cold_root_is_refused`, `operator_enrolment_not_signed_by_the_pinned_cold_root_is_refused`, `suite_succession_not_signed_by_the_pinned_cold_root_is_refused` (all held on B1/B2). | specified in card w2a |
| A verifier refuses a seal whose key was revoked, or not yet delegated, at the subject's log position. | `w2a-keyring-revocation-suspend-delegation.md`: `seal_by_a_key_revoked_before_the_subjects_position_is_refused`, `seal_by_a_key_delegated_after_the_subjects_position_is_refused` (held B1). | specified in card w2a |

## 5. Revocation and the key log

| Property | Enforced by | Status |
|---|---|---|
| A revoked key verifies artifacts anchored before the revocation and refuses artifacts anchored after it. | `w2a-keyring-revocation-suspend-delegation.md`: `revoked_key_verifies_artifacts_anchored_before_the_revocation`, `revoked_key_refuses_artifacts_anchored_after_the_revocation`. | specified in card w2a |
| A forged unsealed `Revoke` does not change the verdict on a receipt under an earlier sealed head. | `w2a-keyring-revocation-suspend-delegation.md`: `forged_unsealed_revoke_does_not_change_the_verdict_under_an_earlier_sealed_head`. NV 5. | specified in card w2a |
| A provisional revocation that the next sealed head omits lapses. | `w2a-keyring-revocation-suspend-delegation.md`: `provisional_revocation_omitted_from_the_next_sealed_root_lapses`. NV 6. | specified in card w2a |
| A verifier reports an unsealed revocation as provisional and a sealed one as final. | `w2a-keyring-revocation-suspend-delegation.md`: `unsealed_revocation_is_reported_provisional_and_sealed_revocation_is_not`. | specified in card w2a |
| A provisional revocation denies new artifacts under the key until the next sealed head rules on it. | `w2a-keyring-revocation-suspend-delegation.md`: existing: `unsealed_revocation_is_reported_provisional_and_sealed_revocation_is_not`, `provisional_revocation_omitted_from_the_next_sealed_root_lapses`; added: `provisional_revocation_refuses_artifacts_anchored_after_it_before_any_sealed_head` (existing + added). | specified in card w2a |
| A `Retire` follows the same anchored-position rule as a `Revoke`. | `w2a-keyring-revocation-suspend-delegation.md`: `retired_key_follows_the_same_position_rule`. | specified in card w2a |
| A revoked key id cannot be enrolled again, so reinstatement needs a fresh key. | `w2a-keyring-revocation-suspend-delegation.md`: `key_id_cannot_be_reintroduced_after_revocation`. | specified in card w2a |
| A sealed head that conflicts with an earlier sealed head halts the log. | `w2a-keyring-revocation-suspend-delegation.md`: `sealed_head_conflicting_with_an_earlier_sealed_head_halts`, `two_conflicting_unsealed_checkpoints_still_halt_with_equivocation`. | specified in card w2a |
| Only the recovery quorum can `Suspend` a key. | `w2a-keyring-revocation-suspend-delegation.md`: `recovery_quorum_suspends_the_active_key`, `suspend_below_threshold_is_refused`, `suspend_signed_by_the_active_key_is_refused`, `suspend_signed_by_the_operator_key_is_refused`. | specified in card w2a |
| A suspended key verifies only artifacts anchored before the `Suspend`, and the router refuses to sign under it. | `w2a-keyring-revocation-suspend-delegation.md`: `suspended_key_verifies_artifacts_anchored_before_the_suspend_only`, `router_refuses_to_sign_while_suspended`. | specified in card w2a |
| Only a sealed `Recover` lifts a `Suspend`. | `w2a-keyring-revocation-suspend-delegation.md`: `unsealed_recover_does_not_lift_a_suspend`, `sealed_recover_lifts_it` (held). | specified in card w2a |
| `AbortRotation` needs both the active and the pending key, or the recovery quorum. | `w2a-keyring-revocation-suspend-delegation.md`: `abort_rotation_signed_by_the_active_key_alone_is_refused`, `abort_rotation_signed_by_the_pending_key_alone_is_refused`, `abort_rotation_with_both_keys_or_the_recovery_quorum_is_accepted`. | specified in card w2a |
| A partner mirror commits passport revocation leaves only when they rebuild the signed root. | `crates/trust/chio-revocation-oracle/src/sqlite/partner_mirror_tests.rs`: `a_refused_apply_leaves_the_tree_and_the_accepted_root_unchanged`. | test exists on main |

## 6. Verification results

| Property | Enforced by | Status |
|---|---|---|
| No public key-log verifier returns a bare success. | `w2a-keyring-revocation-suspend-delegation.md`: `no_public_verifier_returns_a_bare_success` (covers `chio-keyring` only). | specified in card w2a |
| Unsealed evidence yields at most `signature-verified`. | `w2a-keyring-revocation-suspend-delegation.md`: `unsealed_evidence_is_signature_verified_only`. | specified in card w2a |
| A seal-stripped head yields `signature-verified`, not `archive-verified`. | `w2a-keyring-revocation-suspend-delegation.md`: `seal_stripped_head_is_signature_verified_not_archive_verified` (held). NV 4. | specified in card w2a |
| A caller that requires `archive-verified` refuses a `signature-verified` result. | `w2a-keyring-revocation-suspend-delegation.md`: `require_archive_verified_refuses_signature_verified`. | specified in card w2a |
| The offline evidence-bundle verifier refuses a bundle that reaches only `signature-verified`. | New card N4 (commissioned): `evidence_bundle_reaching_only_signature_verified_is_refused` (proposed). | card commissioned (N4) |
| A trust mode A verifier never reports `archive-verified`. | `w2c-kernel-core.md`: `pinned_role_key_verification_never_reports_archive_verified`. | specified in card w2c |
| The sidecar `/chio/verify` route and `POST /v1/receipts/verify` return one of the two results, never a bare `valid` boolean. | New card N4 (commissioned): `sidecar_verify_routes_return_a_verification_result_never_a_bare_valid_boolean` (proposed). | card commissioned (N4) |
| An SDK that cannot verify SLH-DSA never reports `archive-verified`. | New card N5 (commissioned): `sdk_without_slh_dsa_never_reports_archive_verified` (proposed). | card commissioned (N5) |

## 7. Transport (TLS profiles)

| Property | Enforced by | Status |
|---|---|---|
| `Profile::Chio` offers only the `MLKEM1024` group, one AES-256 suite, and ML-DSA-87 signatures. | `a7a-chio-tls.md`: `chio_provider_is_mlkem1024_aes256_ml_dsa_87_only`, `chio_handshake_negotiates_mlkem1024_and_passes_ensure_negotiated`. | specified in card a7a |
| A `Profile::Chio` server refuses a stock rustls client and an X25519-only client. | `a7a-chio-tls.md`: `chio_server_refuses_stock_rustls_client`, `chio_server_refuses_x25519_only_client`. | specified in card a7a |
| A client that offers X25519 first ends on `MLKEM1024` after a HelloRetryRequest. | `a7a-chio-tls.md`: `chio_server_moves_x25519_first_client_to_mlkem1024_by_hello_retry`. | specified in card a7a |
| A `Profile::Chio` endpoint refuses a P-384 key, an ML-DSA-65 chain and an External-profile server. | `a7a-chio-tls.md`: `chio_server_refuses_p384_private_key`, `chio_client_refuses_ml_dsa_65_chain`, `chio_client_refuses_external_profile_server`. | specified in card a7a |
| `Profile::External` offers only `X25519MLKEM768` and `SECP384R1MLKEM1024`, and refuses classical-only peers. | `a7a-chio-tls.md`: `external_provider_is_two_hybrid_groups_and_tls13_suites`, `external_client_refuses_classical_only_server`, `public_server_refuses_classical_only_client`. | specified in card a7a |
| The `Profile::External` trust set is the Mozilla roots plus the roots the operator passes. | `a7a-chio-tls.md`: `external_provider_parts_end_with_the_operator_roots`. No test shows that the operating system's store is not read. | specified in card a7a |
| A connection that fails on an unknown root tells the operator how to add the root. | `a7e-reqwest-clients.md`: `unknown_root_hint_names_the_way_to_add_a_root`. | specified in card a7e |
| `chio-tls` refuses a configuration or process default it did not build, and checks the negotiated group. | `a7a-chio-tls.md`: `ensure_client_profile_refuses_a_stock_config`, `ensure_negotiated_refuses_the_other_profile`, `install_process_default_refuses_a_stock_default`. | specified in card a7a |
| No TLS configuration is built outside `chio-tls`, except the sqlx driver, which the gate allows by name. | TLS-constructor gate, `scripts/check-tls-constructors.py`. | gate |
| A root-signed ML-DSA-87 TLS leaf is valid for at most seven days. | `a7b-chio-pki.md`: `leaf_validity_is_capped_at_seven_days`, `root_signed_leaf_above_seven_days_is_refused_even_at_the_pinned_bound`. | specified in card a7b |
| The trust service web listener serves no operator write, admin, kernel-host, peer or metrics route. | `a7i-trust-web-listener.md`: `no_operator_write_kernel_host_peer_or_metrics_row_is_on_web`, `every_route_not_marked_web_is_404_on_the_web_router`, `metrics_is_404_on_web`. | specified in card a7i |
| The control and internal listeners speak only `Profile::Chio`, and the web listener speaks only `Profile::External`. | `a7i-trust-web-listener.md`: `three_listeners_negotiate_their_profiles`, `chio_client_is_refused_on_web_and_external_client_on_control`. | specified in card a7i |
| Without `--web-listen` the trust service opens no browser or third-party listener. | `a7i-trust-web-listener.md`: `no_web_listen_binds_two_listeners`. | specified in card a7i |
| The Kubernetes admission webhook serves TLS 1.3 only and refuses to start without a certificate. | `a8v-k8s-webhook-tls13.md`: `TestWebhookTLSConfigIsTLS13Only`, `TestTLS12ClientIsRefused`, `TestRunServerRefusesWithoutCertificate`. | specified in card a8v |
| No iroh transport exists in the product: the dependency gates ban `iroh`, `iroh-gossip`, `iroh-blobs` and `iroh-relay`. | `w4i-iroh-peer-auth.md`: `no_iroh_package_in_the_lock`. Dependency bans gate, `ci-gates/pq-bans.toml` and `deny.toml`. | specified in card w4i |
| A cluster peer request is accepted only in a fresh, signed envelope from a known node. | `a8j-cluster-peer-signed-envelope.md`: `peer_envelope_unknown_node_refuses`, `peer_envelope_replayed_nonce_refuses`, `peer_envelope_stale_issued_at_refuses`, `peer_envelope_tampered_inner_bytes_refuse_as_bad_signature`. | specified in card a8j |

## 8. Capability presentation (handles, proof handles, DPoP)

| Property | Enforced by | Status |
|---|---|---|
| A capability handle is `caph1.` plus 64 lowercase hex characters, and a content hash, token JSON or upper-case hex is malformed. | `a8a-capability-by-reference.md`: `handle_wire_form_is_label_plus_64_hex`, `content_hash_presented_as_handle_is_malformed`, `token_json_presented_as_handle_is_malformed`, `uppercase_hex_handle_is_malformed`. NV 8. | specified in card a8a |
| The server stores only the SHA-256 hash of a handle. | `a8a-capability-by-reference.md`: `store_keeps_only_the_handle_hash`. | specified in card a8a |
| Handles are random: one token presented twice gets two handles, and an entropy failure is an error. | `a8a-capability-by-reference.md`: `same_token_presented_twice_yields_distinct_handles`, `entropy_failure_is_an_error`. | specified in card a8a |
| A caller with no verified source, or with only a bearer, cannot present a capability. | `a8a-capability-by-reference.md`: `anonymous_caller_cannot_present`, `bearer_only_caller_cannot_present`, `verified_flag_without_a_source_cannot_present`. | specified in card a8a |
| Every presentation carries a proof by the capability's subject key, mTLS callers included. | `a8a-capability-by-reference.md`: `mtls_peer_without_a_proof_cannot_present`, `subject_proof_key_other_than_capability_subject_cannot_present`, `presentation_without_caller_proof_is_400`. | specified in card a8a |
| A handle resolves only for the verified source that presented it. | `a8a-capability-by-reference.md`: `resolve_rejects_a_different_subject_proof_key`, `resolve_rejects_a_different_mtls_fingerprint`, `certificate_bound_handle_is_unknown_on_another_peer`, `service_denies_handle_presented_by_another_credential`. | specified in card a8a |
| A handle expires at the earlier of the token's expiry and a lifetime between 30 and 900 seconds. | `a8a-capability-by-reference.md`: `handle_expires_at_token_expiry_when_sooner_than_ttl`, `handle_expires_at_ttl_when_sooner_than_token_expiry`, `registry_refuses_ttl_below_30_and_above_900`. | specified in card a8a |
| A token revoked after presentation is denied on its next use. | `a8a-capability-by-reference.md`: `token_revoked_after_presentation_is_denied_on_use`. | specified in card a8a |
| A rejected token, a failed proof and a missing source get the same 401 body. | `a8a-capability-by-reference.md`: `rejected_token_failed_proof_and_no_source_get_one_answer`. | specified in card a8a |
| A raw token in a header and the `chio_capability` query parameter never authorise a request. | `a8a-capability-by-reference.md`: `service_denies_post_with_raw_token_in_header`, `service_ignores_chio_capability_query_parameter`. | specified in card a8a |
| The presentation envelope is capped at 128 KiB and the token at 64 KiB. | `a8a-capability-by-reference.md`: `envelope_over_cap_is_refused_413_and_token_over_64_kib_is_refused`. | specified in card a8a |
| A full handle store fails closed and evicts no live handle. | `a8a-capability-by-reference.md`: `full_store_fails_closed_without_evicting_live_handles`. `a8i-2-subject-proof.md`: `full_handle_store_fails_closed_without_evicting`. | specified in card a8a |
| Debug output never prints a handle or a token. | `a8a-capability-by-reference.md`: `debug_output_redacts_handle_and_token`. | specified in card a8a |
| A proof handle is `prfh1.` plus 64 hex characters, is single use, and lives at most 60 seconds. | `a8i-2-subject-proof.md`: `presented_proof_returns_a_handle_of_the_wire_form`, `used_handle_is_refused`, `expired_handle_is_refused`. | specified in card a8i-2 |
| A proof handle is bound to the request's method, path, query and body. | `a8i-2-subject-proof.md`: `handle_with_a_different_body_is_refused`, `handle_with_a_different_method_is_refused`, `handle_with_a_different_path_is_refused`, `handle_with_a_different_query_is_refused`. | specified in card a8i-2 |
| A replayed proof or proof handle is refused. | `a8i-2-subject-proof.md`: `replayed_proof_is_refused`, `sidecar_refuses_a_replayed_proof_and_a_replayed_handle`. | specified in card a8i-2 |
| A proof is accepted only for a capability that the same subject key has presented to that process. | `a8i-2-subject-proof.md`: `proof_for_an_unknown_capability_is_refused_and_nothing_is_stored`, `proof_signed_by_a_key_that_is_not_the_subject_is_refused`. `a8a-capability-by-reference.md`: `proof_for_a_capability_never_presented_is_refused`. | specified in card a8i-2 |
| A proof in an HTTP header, an identity header, or a body flag never verifies a caller. | `a8i-2-subject-proof.md`: `a_signature_in_a_header_is_never_read`, `identity_headers_and_body_fields_never_verify`. | specified in card a8i-2 |
| A proof bound to another replay authority is refused. | `a8i-2-subject-proof.md`: `proof_for_another_authority_is_refused`. | specified in card a8i-2 |
| The server signs and checks proofs only under its configured proof authority; no client fetches the served authority. No SDK signs proofs, and the CLI never calls `GET /v1/proofs/authority`. | `a8a-6-cli-present.md`: `capability_present_never_requests_the_served_authority_and_signs_the_configured_one` (server side: a8i-2 `proof_for_another_authority_is_refused`). | specified in cards a8a-6 and a8i-2 |
| mTLS alone does not satisfy a capability that requires proof of possession. | `a8i-2-subject-proof.md`: `mtls_alone_does_not_satisfy_a_proof_required_capability`. | specified in card a8i-2 |
| `chio api protect` refuses to start with more than one declared replica. | `a8n-shared-handle-store.md`: `two_declared_replicas_refuse_to_start_without_a_handle_db`, `two_declared_replicas_refuse_to_start_with_a_handle_db`. | specified in card a8n |
| A failed handle store denies the request and never falls back to memory. | `a8n-shared-handle-store.md`: `failed_store_refuses_and_never_uses_memory`, `sidecar_answers_503_when_the_handle_db_fails`. | specified in card a8n |
| A local OAuth access token is an opaque 32-byte handle, and its sender binding is checked on every lookup. | `a8b-opaque-oauth-handles.md`: `handle_is_43_base64url_characters_and_not_a_jwt`, `sender_bound_handle_is_checked_on_every_lookup`. | specified in card a8b |
| An unbound OAuth grant is refused unless a flag is set, and the flag works on loopback only. | `a8b-opaque-oauth-handles.md`: `unbound_grant_is_refused_by_default`, `unbound_grant_is_refused_with_the_flag_on_a_non_loopback_listener`. | specified in card a8b |
| A capability is accepted from 30 seconds before its `issued_at`, and its expiry gets no tolerance. | `a8x-not-before-clock-skew.md`: `token_is_refused_beyond_the_not_before_skew`, `expiry_gets_no_skew`. | specified in card a8x |
| Embedded adapters (browser, mobile and the C ABI) require proof of possession of the subject key before evaluation. | `w3c-kernel-adapters.md`, in each adapter: `evaluate_without_subject_proof_is_refused`, `subject_proof_under_another_key_is_refused`, `replayed_subject_proof_is_refused`. | specified in card w3c |
| Exported adapter APIs take no caller-chosen clock. | `w3c-kernel-adapters.md`: `exported_api_has_no_clock_parameter`. | specified in card w3c |

## 9. Federation and quorum

| Property | Enforced by | Status |
|---|---|---|
| A quorum certificate verifies only with exactly `t` signatures from distinct roster members in ascending `member_id` order. | `w2d-federation-quorum-roster.md`: `exactly_t_signatures_verify`, `t_minus_one_signatures_are_refused`, `t_plus_one_signatures_are_refused`, `duplicate_member_id_is_refused_at_decode`, `descending_member_ids_are_refused_at_decode` (existing test). | specified in card w2d |
| A quorum certificate for one action or roster epoch does not verify for another. | `w2d-federation-quorum-roster.md`: `certificate_for_epoch_k_is_refused_against_epoch_k_plus_one_with_the_same_keys`, `signatures_reattached_to_another_domain_or_action_digest_are_refused`, `certificate_replayed_against_another_roster_digest_is_refused` (existing test). | specified in card w2d |
| A roster-acceptance signature is not accepted as an authorization signature. | `w2d-federation-quorum-roster.md`: `roster_acceptance_signature_offered_as_an_authorization_is_refused` (existing test). | specified in card w2d |
| Epoch-anchor and slot-anchor keys cannot sign each other's checkpoints or a checkpoint statement. | `w1b-keyset-roles-seal.md`: `epoch_anchor_and_slot_anchor_refuse_each_others_schema`, `anchors_refuse_checkpoint_statements`. | specified in card w1b |
| A roster link without a log inclusion proof is refused. | `w2d-federation-quorum-roster.md`: `link_without_inclusion_proof_is_refused` (and `inclusion_against_an_unsealed_root_is_refused`) (existing test). | specified in card w2d |
| A member removed by a rotation is refused afterwards. | `w2d-federation-quorum-roster.md`: `removed_members_signature_completed_after_the_rotation_position_is_refused`, `retired_key_reseated_in_a_later_roster_is_refused` (existing test). | specified in card w2d |
| An authorization slot completes at most once, across restarts. | `w2d-federation-quorum-roster.md`: existing: `sign_once_refuses_a_second_authorization_for_one_slot`, `bound_or_burned_slot_is_refused_at_execution`; added: `sign_once_record_survives_a_restart_and_refuses_a_second_authorization`, `crash_between_record_and_return_never_yields_a_second_signature`, `completed_slot_is_refused_after_a_restart` (existing + added). | specified in card w2d |
| Federation policies and passport verifier policies are accepted only from pinned signer keys, and an empty set refuses. | `a8q-federation-passport-signer-pins.md`: `upsert_refuses_untrusted_signer`, `upsert_refuses_when_no_signer_is_trusted`, `federation_policy_refuses_when_no_signer_is_trusted`, `evaluate_refuses_policy_from_untrusted_signer_already_in_registry`. | specified in card a8q |
| A multi-hop delegation policy is accepted only from one of the local organization's own FederationIdentity keys. | `cutover-wave-items.md` (CR-9): `federated_delegation_policy_signed_by_a_partner_pinned_federation_key_is_refused` and three siblings. | specified in card cutover-wave-items |
| The bilateral DSSE statement is signed by a dedicated ExemptDsse key, not the kernel's receipt key. | `cutover-wave-items.md` (body freeze, dedicated `ExemptDsse` key): `bilateral_dsse_statement_signed_by_the_kernel_receipt_key_is_refused`; `receipt_role_key_cannot_sign_the_bilateral_dsse_statement`. | specified in card cutover-wave-items |

## 10. Receipts and presentations

| Property | Enforced by | Status |
|---|---|---|
| The Receipt role signs evidence export commitments and compliance certificates. | `w1b-keyset-roles-seal.md`: `receipt_role_signs_export_commitment_and_compliance_certificate`. | specified in card w1b |
| `chio.receipt.v1` is Receipt only: a Capability key cannot sign it. | `w1b-keyset-roles-seal.md`: `capability_key_is_refused_for_chio_receipt_v1`. | specified in card w1b |
| A capability issuer key cannot sign a kernel receipt: parent receipts resolve under the Receipt role only. On `main` a trusted capability issuer key is accepted as the signer of a parent receipt. | `w3a-kernel-authorities.md`: `capability_issuer_key_cannot_sign_a_parent_receipt`. | specified in card w3a |
| The trust service counts a stored tool receipt only when its kernel key is in the current `--trusted-kernel-key` set. Append and cluster replication refuse other receipts before storage and verify under the enrolled key. Every consumer filters by the current set at query time. With an empty set, consumers return `TrustedKernelSetEmpty`, and start is refused if append or replication is enabled. | `a8ab-receipt-admission-enrolled-kernel-keys.md` (tests named in the card). | specified in card a8ab (on `main` once it merges) |
| The SCIM deprovision path writes no kernel receipt. | `a8ab-receipt-admission-enrolled-kernel-keys.md`, section 4.4. | specified in card a8ab |
| A receipt presentation is signed by the key the receipt names as subject. | New card N6 (commissioned): `presentation_signed_by_a_key_other_than_the_receipt_subject_is_refused` (proposed). | card commissioned (N6) |
| The finding-pool mutation receipt has its own schema id under the FindingPool role. | `cutover-wave-items.md` (CR-6): `finding_pool_role_signs_the_mutation_receipt_and_receipt_role_refuses_it`; `finding_pool_mutation_receipt_signed_as_chio_receipt_v1_is_refused`. | specified in card cutover-wave-items |
| Every registered schema id has a wrapper vector. | Vector completeness gate, `scripts/check-signed-artifact-vectors.py`. | gate |
| In the finding-market purchase chain (pricing hint, bid request, ask response, accepted bid, reservation receipt), a change to the price or the good's identity anywhere in the chain is refused. | Card w2e (the economy crates); test name pending the card. | card commissioned (w2e) |

## 11. Contracts (LM-OTS, single settlement, pull payments)

| Property | Enforced by | Status |
|---|---|---|
| The off-chain and on-chain LM-OTS verifiers accept RFC 8554 test case 2. | `c1-chio-lms-crate.md`: `test_case_2_sig0_verifies_under_the_derived_key`. `c2-lmots-solidity-verifier.md`: `rfc 8554 test case 2 sig[0] verifies`. | specified in card c1 |
| The off-chain verifier agrees with a second implementation in both directions. | `c1-chio-lms-crate.md`: `second_implementation_signatures_verify_here`, `signatures_from_here_verify_in_the_second_implementation`. | specified in card c1 |
| A one-bit change in the typecode, the randomizer or any chain element is rejected, off chain and on chain. | `c1-chio-lms-crate.md`: `flipped_bit_in_each_chain_element_is_rejected`, `flipped_bit_in_randomizer_is_rejected`. `c2-lmots-solidity-verifier.md`: `one flipped bit in each of the 67 chain elements is rejected`. | specified in card c2 |
| The on-chain verifier rejects malformed input without reverting. | `c2-lmots-solidity-verifier.md`: `wrong lengths are rejected without reverting`, `verify never reverts on 512 random byte strings of random length`. | specified in card c2 |
| A release key signs one message, and a second message is refused with no signature returned. | `c1-chio-lms-crate.md`: `second_message_is_refused_and_no_signature_is_returned`, `concurrent_signers_release_one_message`. | specified in card c1 |
| The store records a release key's use durably before it releases the signature. | `c1-chio-lms-crate.md`: `signature_is_durable_before_it_is_returned`, `crash_after_commit_leaves_the_key_used`. | specified in card c1 |
| The release secret store refuses a database restored from an earlier copy, another master secret, and keys issued elsewhere. | `c1-chio-lms-crate.md`: `database_restored_from_an_earlier_copy_is_refused`, `store_refuses_another_master`, `fresh_store_refuses_keys_issued_elsewhere`. | specified in card c1 |
| A release key derivation binds purpose, chain id, contract, subject, party and nonce in a 137-byte HKDF `info`. | `c1-chio-lms-crate.md`: `info_is_137_bytes_with_fixed_offsets`, `each_context_field_changes_the_key`. | specified in card c1 |
| A release-key offer is verified against the exact operator KeyId, not any Subject key. | `c4-release-authorization-crate.md`: `offer_from_a_different_valid_subject_key_is_refused`, `bond_offer_from_a_different_valid_subject_key_is_refused`, `offer_signed_under_a_non_subject_role_is_refused`. | specified in card c4 |
| The offer digest is the SHA-256 of the offer's 152-byte wrapper. | `c4-release-authorization-crate.md`: `offer_digest_is_the_sha256_of_the_152_byte_wrapper`. | specified in card c4 |
| The escrow id changes with every terms field, the chain id and the contract address. | `c3-escrow-bond-release.md`: `escrow id matches the independent computation and changes with every terms field`, `escrow id differs across chain id and contract address`. | specified in card c3 |
| A release signature made for one escrow, amount, receipt, chain or contract does not verify for another. | `c3-escrow-bond-release.md`: `release rejects a signature over another amount`, `release rejects a signature made for the same terms on another chain id or contract address`. `c4-release-authorization-crate.md`: `digest_changes_with_chain_id_contract_escrow_id_receipt_and_amount`. | specified in card c3 |
| Each escrow and each bond settles once. | `c3-escrow-bond-release.md`: `second release with a second valid signature is rejected`, `second settle with the same or with a second valid signature is rejected`. | specified in card c3 |
| Pause blocks creation only. | `c3-escrow-bond-release.md`: `create is blocked while paused`, `release is not blocked by pause`, `settle is not blocked by pause and can be sent by any caller`, `refund is not blocked by pause`. | specified in card c3 |
| Settlement moves no tokens, and a claim pays only the recorded payee, once. | `c3-escrow-bond-release.md`: `release with a valid signature from any caller settles and moves no tokens`, `claim pays only the recorded payee when a third party sends the call`, `a claim cannot be paid twice`. | specified in card c3 |
| A payee that cannot receive tokens blocks no other payee and no remainder. | `c3-escrow-bond-release.md`: `one blocked bond beneficiary does not block settlement, the other fifteen, or the principal's remainder`, `a blocked depositor does not block release or the beneficiary's claim`. | specified in card c3 |
| No Chio contract contains signature-recovery, typed-data or `permit` code. | `c3-escrow-bond-release.md`: `the abi has no permit, proof, partial-release or signature-recovery function`. `c7-registries-directory-anchor.md`: `no source file contains signature-recovery or typed-data code`. | specified in card c3 |
| Anyone can anchor a root, and a repeat anchor keeps the first time without reverting. | `c7-registries-directory-anchor.md`: `anchor can be sent by any account`, `repeat anchor keeps the first time, emits nothing and does not revert`. | specified in card c7 |
| The production contract set is exactly the four contracts and the verifier library. | `c7-registries-directory-anchor.md`: `the production artifact set is exactly the four contracts and the verifier library`. | specified in card c7 |
| Every key-binding verifier compares the configured operator or kernel KeyId before it verifies a signature. | `cutover-wave-items.md` (binding certificates are pinned): per crate: `binding_signed_by_an_unpinned_key_is_refused`, `empty_trusted_operator_key_set_is_refused`, `operator_key_id_mismatch_is_refused_before_any_signature_is_verified`. | specified in card cutover-wave-items |
| A non-testnet deployment needs an ML-DSA-87 approval that verifies under a pinned GovernanceAuthority key. | `cutover-wave-items.md` (Wave 6, CR-8): `deployment_approval_signer_outside_the_set_is_refused`, `promote_script_refuses_without_a_verified_approval` and eight siblings. | specified in card cutover-wave-items |

## 12. Release signing

| Property | Enforced by | Status |
|---|---|---|
| ReleaseBuilder keys sign only release manifests, and Manifest keys cannot sign one. | `w1b-keyset-roles-seal.md`: `release_builder_refuses_tool_manifests_and_manifest_refuses_release_manifests`. | specified in card w1b |
| A release manifest verifies only with the builder's ML-DSA-87 signature and a seal from an enrolled release-seal key. | Card c9: `manifest_without_a_builder_signature_or_without_a_seal_is_refused`, `builder_key_not_in_the_directory_is_refused`. Card c11: `unenrolled_seal_key_is_refused_by_both_tools`. | specified in draft cards c9 and c11 |
| A release verifier refuses a manifest whose sequence number does not advance. | Card c9: `rollback_below_the_high_water_mark_is_refused`, `same_sequence_with_different_bytes_is_refused_as_equivocation`. | specified in draft card c9 |
| A release key is trusted only when the cold project root's SLH-DSA signature over its enrolment verifies. | Card c8: `directory_sealed_by_another_root_is_refused`. Card c9: `builder_key_not_in_the_directory_is_refused`. | specified in draft cards c8 and c9 |
| `verify-release.sh` verifies a release with only OpenSSL 3.5: digests come from `openssl dgst` (ruling C8-2). | Card c11: `verify_release_sh_runs_with_only_openssl_3_5_on_path` (a CI job with a minimal image, not a one-time check). | specified in draft card c11 |
| Sigstore, cosign and Rekor are not in the product or its dependency graph. | `w9a-gate-promotion.md`: `test_enforce_fails_when_sigstore_or_tough_is_in_the_graph` (needs `sigstore` and `tough` in the bans block). | specified in card w9a |

### Known gaps on `main` until Phase C

These hold on `main` today and stay listed until the Phase C release cards
(c8 to c11) land. No release ships from `main`, and `0.2.0-alpha.1` is not
cut, until Phase C is in (MASTER-PLAN, Phase C).

1. **No release rollback protection.** The release identity check derives
   the signer identity from the tag the consumer types, so an older signed
   release passes for its own tag (card c8 section 3.0, F1).
2. **Signatures before acceptance.** Every tag push produces valid release
   signatures inside the build jobs, before anyone accepts the release
   (card c8 section 3.0, F2; card c10).
3. **Image tags before acceptance.** The sidecar image's version and
   `major.minor` tags are published at tag push, before acceptance, and a
   later-pushed older patch can move `major.minor` backwards (card c8
   section 3.0, F3; fixed in card c10).

## 13. The boundary register

| Property | Enforced by | Status |
|---|---|---|
| Classical cryptography appears in code only on allowlist lines that carry a boundary-register tag whose classes include the line's class. | Classical-crypto gate, `scripts/check-classical-crypto.py`, with `spec/security/chio-classical-boundary-register.v1.json` as its vocabulary. | gate |
| Chio holds classical private keys only at register rows 1 and 12. | Classical-crypto gate. See note 2. | gate |
| `ed25519-dalek`, `frost-*`, `ring`, `p256`, `p384`, `x25519-dalek`, `bls12_381`, `hpke`, `ml-kem` and `openssl` are absent from the dependency graph outside register rows. | Dependency bans gate, `cargo deny` with `ci-gates/pq-bans.toml`, moved into `deny.toml` by card w9a. | gate |
| No SDK depends on a classical-only crypto package, and each general crypto library carries a register tag or `suite`. | SDK dependency check, `scripts/check-sdk-crypto-deps.py`. | gate |
| The database driver is built with `tls-rustls-aws-lc-rs` and no other TLS feature. | TLS-constructor gate, `sqlx-provider` finding. | gate |
| A malformed register, allowlist or ban block fails every gate in every mode. | Gate self-tests under `scripts/tests/` (card a5 section 3.10; card w9a section 7). | gate |
| A Chio evidence body records a third-party artifact by digest and register tag, never by an algorithm member. | `w1a-core-suite-types.md`: `evidence_body_with_an_algorithm_member_is_refused` (refusal half; the digest-and-tag form is a body-freeze item). | specified in card w1a |

## 14. Stated limits

These are known non-properties. The docs state them so that readers do not
infer the opposite. "Enforced by" names the check that bounds the limit, if
one exists.

| Property | Enforced by | Status |
|---|---|---|
| A receipt presentation reveals each receipt whole and hides no field from its verifier (CHIO-PQ-1 section 17). | New card N6 (commissioned): `presentation_carries_each_receipt_whole_and_verifies_over_the_full_body` (proposed). | card commissioned (N6) |
| Anyone who can read a pod can copy its `chio.world/capability-token` annotation to another pod, and RBAC on pod read is the only control. | `cutover-wave-items.md` (Kubernetes webhook item): `copied_capability_annotation_is_admitted_so_pod_read_rbac_is_the_only_control`. | specified in card cutover-wave-items |
| The release secret store does not detect a whole-volume snapshot restore, and after any restore every issued, unsigned key is abandoned. | `c1-chio-lms-crate.md`: `abandoned_keys_cannot_sign`. No test exercises the undetected snapshot case. | specified in card c1 |
| The sidecar runs as one replica for the alpha, and declaring fewer replicas than are running allows proof replay. | `a8n-shared-handle-store.md`: `two_declared_replicas_refuse_to_start_with_a_handle_db`, `known_limit_unshared_files_accept_a_replayed_proof_once_per_replica`. Nothing detects an undeclared replica. | specified in card a8n |
| Multi-hop federated delegation works within one organization only. | `cutover-wave-items.md` (CR-9): `federated_delegation_policy_signed_by_a_partner_pinned_federation_key_is_refused`. | specified in card cutover-wave-items |
| The seal does not protect live authorisation: capabilities, DPoP proofs, session traffic and unsealed receipts rest on ML-DSA-87 alone. | `w2c-kernel-core.md`: `live_capability_and_unsealed_receipt_verification_never_report_archive_verified`. | specified in card w2c |
| Key ids and Merkle roots are SHA-256, so bindings through them hold at 128-bit collision strength. The wrapper v2 digests of the schema id and body are SHA-512. | `w1a-core-suite-types.md`: existing: `key_id_matches_the_definition`; added: `key_id_and_merkle_root_are_32_byte_sha256_outputs` (existing + added). | specified in card w1a |
| A database link can negotiate a classical group if the server offers nothing else, and Chio cannot check which group it got (register row 17). | TLS-constructor gate pins the driver's provider feature. The negotiated group is not checked. | gate |
| AWS SDK links do not use `chio-tls`, so Chio does not choose their groups (register row 20). | `a7g-sqlx-jwt-ring-removal.md`: `aws_sdk_clients_are_constructed_only_in_register_row_20_paths` (with the ignored `aws_sdk_tls_negotiation_report`). | specified in card a7g |
| On the web listener, an attacker who can forge the classical certificate in real time can read and replay a bearer for the read routes (register row 22). | `a7i-trust-web-listener.md`: `web_rows_are_exactly_the_reviewed_set` bounds the exposed routes. | specified in card a7i |
| Browser and third-party surfaces rest on hybrid key exchange and classical WebPKI certificates (register rows 12 and 13). | `a7a-chio-tls.md`: `external_provider_is_two_hybrid_groups_and_tls13_suites` bounds the groups. | specified in card a7a |

### Notes

1. **Seal scope.** The checkpoint-seal key's scope set is exactly two schema
   ids, `chio.checkpoint_statement.v1` and `chio.key-log.checkpoint.v1`
   (MASTER-PLAN section 5.1, card w2a, CHIO-PQ-1 section 7.2).
2. **Classical keys held.** MASTER-PLAN section 1 and CHIO-PQ-1 section 16
   name two classical private keys: the P-384 leaf keys (row 12) and the
   secp256k1 chain-account key (row 1).

## Properties waiting on a commissioned card

For chio-lead. Every property above now has an owner, mapped in
`cards/security-properties-tests.md` on the plan branch. These 11 wait on a
card that is not written yet:

- N1, remote signer on ML-DSA-87 (wave 3): accepts only a 152-byte v2
  wrapper or its one exempt format; refuses a schema digest outside its role.
- N2, sealer process: verifies every seal before release; runs as a
  separate process that issuance does not wait for; never requests
  deterministic SLH-DSA; the cold-root sealer signs only its three
  statement kinds (the verifier half is in w2a).
- N4, verification results outside the keyring: the offline evidence-bundle
  verifier requires `archive-verified`; the sidecar verify routes return the
  two results.
- N5, SDK verification (wave 7): trusted issuers per role with no default;
  an SDK without SLH-DSA never reports `archive-verified`.
- N6, receipt presentation: `chio.sd.presentation.v1` is a Subject id
  signed by the receipt's subject key; a presentation carries each receipt
  whole.

Stated limits with no bounding check: presentations hide nothing; the
Kubernetes annotation can be copied; multi-hop delegation is same
organization only; the seal does not cover live authorisation; the
128-bit collision residual; AWS SDK link groups.
