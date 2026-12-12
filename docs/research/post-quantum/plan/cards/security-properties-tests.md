# Security-properties page: a named test for every NO TEST row

Source: `docs/security/security-properties.md` on `origin/project/pq-spec` (fetched 2026-12-12). The page marks 53 lines NO TEST; one is the legend of the status table and one sits in prose, so 51 table rows carry the status. Rows are numbered here 1 to 51 in page order; "section" is the page's section number. Cards cite these numbers as "property row N".

Status values:

- **existing test**: a card already names a test that enforces the property.
- **added**: a test name was appended to the card, in its section "Tests added for the security-properties page (steward, 2026-12-12)". For `cutover-wave-items.md` the names sit in the holding file and move with their item into the wave card.
- **existing + added**: a card covers part of the property and a test was added for the rest.
- **Phase C pending**: release signing; the Phase C release cards (`c8-*` and later) are being written by another author. The test name is proposed, not written into any card.
- **needs new card**: no card owns the behaviour. The proposed test name goes into the new card listed at the end.

## Table

| # | Section | Property (short) | Card file | Test name | Status |
|---|---|---|---|---|---|
| 1 | 1 | Failed entropy draw makes signing fail, no deterministic fallback | `w1a-core-suite-types.md` | `failed_entropy_draw_returns_entropy_unavailable_and_never_signs_deterministically` | added |
| 2 | 1 | Signature for one artifact type never verifies as another (verifier takes schema id from call site) | `w1a-core-suite-types.md` | `signature_wrapped_for_one_schema_fails_under_every_other_schema_id` | added |
| 3 | 1 | Wrapper and exempt-format message spaces are disjoint | `w1a-core-suite-types.md` | existing: `exempt_refuses_wrapper_prefixed_input`, `exempt_jws_requires_exactly_one_dot`, `exempt_pae_requires_the_dsse_prefix`; added: `no_byte_string_is_both_a_wrapper_and_an_exempt_message`. Kani layout: w2c rebuilds `verify_signing_wrapper_layout` | existing + added |
| 4 | 1 | Remote signer accepts only a 152-byte v2 wrapper or its one exempt format | new card N1 | `remote_signer_refuses_a_message_that_is_not_a_v2_wrapper_or_its_configured_exempt_format` | needs new card |
| 5 | 1 | Configuration with a crypto-floor setting is refused at load | `a1c-floor-member-refusal-test.md` | `policy_with_a_retired_floor_member_is_refused_at_load` | added (follow-up card after a1a merges) |
| 6 | 2 | Side-table key grants no trust unless pinned or enrolled for the role | `w2d-federation-quorum-roster.md`, `w2c-kernel-core.md` | existing (w2d): `key_side_table_with_an_extra_or_missing_key_is_refused`, `mislabelled_key_in_side_table_is_refused`, `valid_signature_by_a_key_outside_the_roster_is_refused`; added (w2c): `issuer_key_carried_only_in_a_side_table_is_untrusted` | existing + added |
| 7 | 2 | Private key stored only as its 32-byte seed | `w1a-core-suite-types.md` | `keypair_exposes_and_persists_only_its_32_byte_seed` (TLS keys: a7b `private_key_pem_is_seed_only_pkcs8`) | added |
| 8 | 3 | SDK verifier requires trusted issuers per role, no default trust set | new card N5 | `sdk_verifier_without_trusted_issuers_for_a_role_refuses` | needs new card |
| 9 | 3 | Remote signer refuses a wrapper whose schema digest is outside its role | new card N1 | `remote_signer_refuses_a_wrapper_whose_schema_digest_is_outside_its_role` | needs new card |
| 10 | 3 | Passport revocation root signed by a dedicated Revocation key; Capability key cannot | `w1b-keyset-roles-seal.md`, `cutover-wave-items.md` | `revocation_role_signs_the_passport_revocation_root_and_capability_role_refuses_it` (w1b); `capability_key_cannot_sign_the_passport_revocation_root`, `revocation_page_whose_leaves_do_not_rebuild_the_signed_root_is_refused` (holding file) | added |
| 11 | 3 | Model card accepted only under a pinned OperatorConfig key | `cutover-wave-items.md` (Sigstore item (a)) | eight names, led by `model_card_signed_outside_the_trusted_set_is_refused` and `model_card_signed_under_another_role_is_refused` | added |
| 12 | 4 | Sealer verifies every seal before it leaves the sealing process | new card N2 | `sealer_verifies_each_seal_before_it_leaves_the_sealing_process` | needs new card |
| 13 | 4 | Checkpoint sealer is a separate process; issuance does not wait for it | new card N2 | `checkpoint_issuance_completes_while_the_sealer_is_stopped`; `kernel_process_holds_no_seal_key` | needs new card |
| 14 | 4 | Sealer never requests deterministic SLH-DSA from OpenSSL | new card N2 | `sealer_never_requests_deterministic_slh_dsa_signing` | needs new card |
| 15 | 4 | Cold root signs only seal-key delegations, operator enrolments and suite succession | `w2a-keyring-revocation-suspend-delegation.md` (verifier half); new card N2 (signer half) | `cold_root_signature_over_a_statement_other_than_delegation_enrolment_or_succession_is_refused` (w2a, held B1); `cold_root_sealer_refuses_any_other_statement_kind` (N2) | added (verifier) + needs new card (signer) |
| 16 | 4 | Mode B verifier refuses enrolment, delegation or succession not under the pinned cold root | `w2a-keyring-revocation-suspend-delegation.md` | `seal_delegation_not_signed_by_the_pinned_cold_root_is_refused`, `operator_enrolment_not_signed_by_the_pinned_cold_root_is_refused`, `suite_succession_not_signed_by_the_pinned_cold_root_is_refused` (all held on B1/B2) | added |
| 17 | 4 | Verifier refuses a seal whose key was revoked or not yet delegated at the subject's position | `w2a-keyring-revocation-suspend-delegation.md` | `seal_by_a_key_revoked_before_the_subjects_position_is_refused`, `seal_by_a_key_delegated_after_the_subjects_position_is_refused` (held B1) | added |
| 18 | 5 | Provisional revocation denies new artifacts until the next sealed head rules | `w2a-keyring-revocation-suspend-delegation.md` | existing: `unsealed_revocation_is_reported_provisional_and_sealed_revocation_is_not`, `provisional_revocation_omitted_from_the_next_sealed_root_lapses`; added: `provisional_revocation_refuses_artifacts_anchored_after_it_before_any_sealed_head` | existing + added |
| 19 | 5 | `AbortRotation` needs both keys or the recovery quorum | `w2a-keyring-revocation-suspend-delegation.md` | `abort_rotation_signed_by_the_active_key_alone_is_refused`, `abort_rotation_signed_by_the_pending_key_alone_is_refused`, `abort_rotation_with_both_keys_or_the_recovery_quorum_is_accepted` | added |
| 20 | 6 | Offline evidence-bundle verifier refuses a bundle that reaches only `signature-verified` | new card N4 | `evidence_bundle_reaching_only_signature_verified_is_refused` | needs new card |
| 21 | 6 | Trust mode A verifier never reports `archive-verified` | `w2c-kernel-core.md` | `pinned_role_key_verification_never_reports_archive_verified` | added |
| 22 | 6 | Sidecar `/chio/verify` and `POST /v1/receipts/verify` return one of the two results, never a bare `valid` | new card N4 | `sidecar_verify_routes_return_a_verification_result_never_a_bare_valid_boolean` | needs new card |
| 23 | 6 | SDK that cannot verify SLH-DSA never reports `archive-verified` | new card N5 | `sdk_without_slh_dsa_never_reports_archive_verified` | needs new card |
| 24 | 7 | `PeerAuthV1` completes before application data on every iroh lane, gossip and blobs included | new card N3 | `no_payload_byte_is_read_before_peer_auth_completes_on_any_lane`; `gossip_and_blobs_lanes_are_gated_by_peer_auth` | needs new card |
| 25 | 7 | Relayed `PeerAuthV1` fails on channel binding; reflected fails on role | new card N3 | `relayed_peer_auth_fails_on_channel_binding`; `reflected_peer_auth_fails_on_role` | needs new card |
| 26 | 7 | No iroh lane admits a peer on its Ed25519 endpoint key alone | new card N3 | `ed25519_only_peer_is_refused_on_every_lane` | needs new card |
| 27 | 8 | Client refuses a served proof authority that differs from its configured value | `a8a-6-cli-present.md` | `capability_present_never_requests_the_served_authority_and_signs_the_configured_one` (server side: a8i-2 `proof_for_another_authority_is_refused`) | added |
| 28 | 9 | Quorum certificate verifies only with exactly `t` distinct members, ascending | `w2d-federation-quorum-roster.md` | `exactly_t_signatures_verify`, `t_minus_one_signatures_are_refused`, `t_plus_one_signatures_are_refused`, `duplicate_member_id_is_refused_at_decode`, `descending_member_ids_are_refused_at_decode` | existing test |
| 29 | 9 | Certificate for one action or roster epoch does not verify for another | `w2d-federation-quorum-roster.md` | `certificate_for_epoch_k_is_refused_against_epoch_k_plus_one_with_the_same_keys`, `signatures_reattached_to_another_domain_or_action_digest_are_refused`, `certificate_replayed_against_another_roster_digest_is_refused` | existing test |
| 30 | 9 | Roster-acceptance signature not accepted as an authorization signature | `w2d-federation-quorum-roster.md` | `roster_acceptance_signature_offered_as_an_authorization_is_refused` | existing test |
| 31 | 9 | Roster link without a log inclusion proof is refused | `w2d-federation-quorum-roster.md` | `link_without_inclusion_proof_is_refused` (and `inclusion_against_an_unsealed_root_is_refused`) | existing test |
| 32 | 9 | Member removed by a rotation is refused afterwards | `w2d-federation-quorum-roster.md` | `removed_members_signature_completed_after_the_rotation_position_is_refused`, `retired_key_reseated_in_a_later_roster_is_refused` | existing test |
| 33 | 9 | Authorization slot completes at most once, across restarts | `w2d-federation-quorum-roster.md` | existing: `sign_once_refuses_a_second_authorization_for_one_slot`, `bound_or_burned_slot_is_refused_at_execution`; added: `sign_once_record_survives_a_restart_and_refuses_a_second_authorization`, `crash_between_record_and_return_never_yields_a_second_signature`, `completed_slot_is_refused_after_a_restart` | existing + added |
| 34 | 9 | Multi-hop delegation policy accepted only from the organization's own FederationIdentity keys | `cutover-wave-items.md` (CR-9) | `federated_delegation_policy_signed_by_a_partner_pinned_federation_key_is_refused` and three siblings | added |
| 35 | 9 | Bilateral DSSE statement signed by a dedicated ExemptDsse key, not the receipt key | `cutover-wave-items.md` (body freeze, dedicated `ExemptDsse` key) | `bilateral_dsse_statement_signed_by_the_kernel_receipt_key_is_refused`; `receipt_role_key_cannot_sign_the_bilateral_dsse_statement` | added |
| 36 | 10 | Receipt presentation signed by the key the receipt names as subject | new card N6 | `presentation_signed_by_a_key_other_than_the_receipt_subject_is_refused` | needs new card |
| 37 | 10 | Finding-pool mutation receipt has its own schema id under FindingPool | `cutover-wave-items.md` (CR-6) | `finding_pool_role_signs_the_mutation_receipt_and_receipt_role_refuses_it`; `finding_pool_mutation_receipt_signed_as_chio_receipt_v1_is_refused` | added |
| 38 | 11 | Every key-binding verifier compares the configured KeyId before verifying | `cutover-wave-items.md` (binding certificates are pinned) | per crate: `binding_signed_by_an_unpinned_key_is_refused`, `empty_trusted_operator_key_set_is_refused`, `operator_key_id_mismatch_is_refused_before_any_signature_is_verified` | added |
| 39 | 11 | Non-testnet deployment needs an ML-DSA-87 approval under a pinned GovernanceAuthority key | `cutover-wave-items.md` (Wave 6, CR-8) | `deployment_approval_signer_outside_the_set_is_refused`, `promote_script_refuses_without_a_verified_approval` and eight siblings | added |
| 40 | 12 | Release manifest verifies only with builder signature and an enrolled release-seal seal | Phase C release card | `release_manifest_without_builder_signature_and_enrolled_release_seal_is_refused` | Phase C pending |
| 41 | 12 | Release verifier refuses a manifest whose sequence does not advance | Phase C release card | `release_manifest_whose_sequence_does_not_advance_is_refused` | Phase C pending |
| 42 | 12 | Release key trusted only under the cold project root's SLH-DSA enrolment | Phase C release card | `release_key_without_a_verifying_project_root_enrolment_is_untrusted` | Phase C pending |
| 43 | 12 | `verify-release.sh` verifies with only OpenSSL 3.5 and `sha256sum` | Phase C release card | `verify_release_sh_succeeds_with_only_openssl_3_5_and_sha256sum_on_path` (a CI job with a minimal image, not a one-time check) | Phase C pending |
| 44 | 12 | Sigstore, cosign and Rekor are not in the product or its graph | `w9a-gate-promotion.md` | `test_enforce_fails_when_sigstore_or_tough_is_in_the_graph` (needs `sigstore` and `tough` in the bans block) | added |
| 45 | 13 | Evidence body records a third-party artifact by digest and register tag, never an algorithm member | `w1a-core-suite-types.md` | `evidence_body_with_an_algorithm_member_is_refused` (refusal half; the digest-and-tag form is a body-freeze item) | added |
| 46 | 14 | Receipt presentation reveals each receipt whole (limit) | new card N6 | `presentation_carries_each_receipt_whole_and_verifies_over_the_full_body` | needs new card |
| 47 | 14 | A pod's capability annotation can be copied; RBAC on pod read is the only control (limit) | `cutover-wave-items.md` (Kubernetes webhook item) | `copied_capability_annotation_is_admitted_so_pod_read_rbac_is_the_only_control` | added |
| 48 | 14 | Multi-hop federated delegation works within one organization only (limit) | `cutover-wave-items.md` (CR-9) | `federated_delegation_policy_signed_by_a_partner_pinned_federation_key_is_refused` | added |
| 49 | 14 | Seal does not protect live authorisation (limit) | `w2c-kernel-core.md` | `live_capability_and_unsealed_receipt_verification_never_report_archive_verified` | added |
| 50 | 14 | Key ids, Merkle roots and digests are SHA-256: 128-bit collision layer (limit) | `w1a-core-suite-types.md` | existing: `key_id_matches_the_definition`; added: `key_id_and_merkle_root_are_32_byte_sha256_outputs` | existing + added |
| 51 | 14 | AWS SDK links do not use `chio-tls`; Chio does not choose their groups (limit) | `a7g-sqlx-jwt-ring-removal.md` | `aws_sdk_clients_are_constructed_only_in_register_row_20_paths` (with the ignored `aws_sdk_tls_negotiation_report`) | added |

## Counts

| Status | Rows | Count |
|---|---|---|
| existing test | 28, 29, 30, 31, 32 | 5 |
| existing + added | 3, 6, 18, 33, 50 | 5 |
| added | 1, 2, 5, 7, 10, 11, 15, 16, 17, 19, 21, 27, 34, 35, 37, 38, 39, 44, 45, 47, 48, 49, 51 | 23 |
| needs new card | 4, 8, 9, 12, 13, 14, 20, 22, 23, 24, 25, 26, 36, 46 | 14 |
| Phase C pending | 40, 41, 42, 43 | 4 |
| **Total** | | **51** |

Row 15 is counted as added; its signer half also needs card N2.

Cards edited (one appended section each): `w1a-core-suite-types.md`, `w1b-keyset-roles-seal.md`, `w2a-keyring-revocation-suspend-delegation.md`, `w2c-kernel-core.md`, `w2d-federation-quorum-roster.md`, `a1a-delete-floors-features.md`, `a8a-6-cli-present.md`, `a7g-sqlx-jwt-ring-removal.md`, `w9a-gate-promotion.md`, `cutover-wave-items.md` (holding file).

## New cards needed

- **N1. `chio-signing-remote` on ML-DSA-87 (wave 3, WS2; a2 says the crate is replaced whole at wave 3).** The remote signer protocol carries only a 152-byte v2 wrapper or the one exempt format the signer is configured for, and the signing service checks the wrapper's schema digest against its role before signing. Rows 4 and 9.
- **N2. Sealer process (WS2 owns it per MASTER-PLAN section 6; OpenSSL 3.5 SLH-DSA, experiment 18).** Separate process; takes heads only from the local log store; verifies every seal before release; never passes `deterministic:1`; the cold-root sealer signs only delegations, enrolments and succession; checkpoint issuance does not wait for it. Rows 12, 13, 14 and the signer half of 15.
- **N3. iroh transport in wave 4 (WS3, `chio-federation-transport-iroh`; ws3 section 5.3 and MASTER-PLAN D2 (e)).** iroh 1.7 with `tls-aws-lc-rs` and `MLKEM1024` only; `PeerAuthV1` on every lane, gossip and blobs included, or the lane is dropped; relay, reflection, stale-directory and classical-only negatives; no admission on the Ed25519 endpoint key. Rows 24, 25, 26.
- **N4. Verification results outside the keyring, server side (WS5 with WS2).** The offline evidence-bundle verifier (`chio-bundle-verify`, bundle format still `TODO(pq-code)` in CHIO-PQ-1 section 11) requires `archive-verified`; the sidecar `/chio/verify` and `POST /v1/receipts/verify` return one of the two results, in the wave that moves `chio-api-protect`. Rows 20 and 22. These could be two cards if the bundle format lands later than the sidecar wave.
- **N5. SDK verification (wave 7, WS5).** Per-role trusted issuer sets with no default; an SDK without SLH-DSA reports at most `signature-verified`. Rows 8 and 23.
- **N6. Receipt presentation (`chio-selective-disclosure`; disclosure logic is WS4 per MASTER-PLAN section 6; role row at the body freeze).** `chio.sd.presentation.v1` gets a role row and is signed by the receipt's subject key; the presentation carries each receipt whole. Rows 36 and 46.
- **Phase C release cards (pending, other author).** Rows 40 to 43 with the names above.

## Notes for the steward

- **Row 50 wording.** Wrapper v2 hashes the schema id and the body with SHA-512 (w1a section 3.1), so "every digest is SHA-256" is not literally true. The residual still holds (key ids and Merkle roots are SHA-256, which sets the 128-bit bound). The page row should say "key ids and Merkle roots".
- **Row 27 has no fetching client.** No SDK signs, and the CLI never calls `GET /v1/proofs/authority` (a8a-6). The added test pins that rule. If a future client fetches the value, a8i-2 already requires it to compare and refuse; that client's card then owns a comparison test.
- **Row 5 grep.** a1a's acceptance grep forbids the old floor identifiers anywhere under `crates`. Card a1c allowlists its one test file by path in that grep, so the test names the member plainly (steward and lead, 2026-12-12).
- **Row 44 needs a deny change.** The w9a test only passes if the bans block lists `sigstore` and `tough`; MASTER-PLAN section 8 does not list them today.
- **Held tests.** Rows 15, 16 and 17 sit behind w2a's B1 and B2 (no delegation, enrolment or succession id yet), so they are written as ignored tests with the freeze marker until the ids land.

## Added 2026-12-12 (chio-lead)

| Property | Tests | Card |
|---|---|---|
| Embedded adapters require proof of subject-key possession before evaluate | `evaluate_without_subject_proof_is_refused` (browser, mobile, C ABI); subject proof under another key refused; replayed subject proof refused | w3c |
| Exported adapter APIs take no caller-chosen clock | `exported_api_has_no_clock_parameter` | w3c |
| Known gap on main until w4-kernel: chio-process persists delegation seeds (`process_delegation_keys.seed_hex`) and generates keys in production. Not exposed through any API or export (steward read, 2026-12-12) | w4-kernel | `no_seed_or_secret_column_in_any_store_schema_or_migration`; the migration drops the column |
