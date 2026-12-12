# w4-trust | Federation issuance, buyer verification and finding challenges

ARC #2054. Wave 4, five crates, 62 map hits. Source review on 2026-12-12 UTC. This is an implementation card. No crate build, wire acceptance or buyer replay is claimed.

## 1. Authority and order

All crate paths below are under `crates/trust/` unless qualified. Main source evidence uses `2949907fc5`. See `skel-w4-trust.md` for the per-file inventory. Registry references use `9897f9d648`, `crates/core/chio-core-types/src/signed_artifact/roles.rs`. This is the 36-role implementation checkpoint. The 39-role checkpoint `c18fb537ed` adds ChannelFunding, ChannelReservation and ChannelReleasePublisher. The 23:43 ET target is **40** including EconomicAnchor. None of those four may sign an existing id in these five crates. The D2 vendor statement uses Subject. Derive test cases from the integrated role registry and record the tested revision. A pass on 36 or 39 does not certify 40.

| Layer | Owner | Inputs and status |
|---|---|---|
| w4-trust-1 | `chio-federation-authority` | After w2d, w2-trust and the w3-sweep-4 buyer types. Issuance and role checks can proceed independently of workflow replacement. Bundle acceptance waits for the buyer contract. |
| w4-trust-2 | `chio-finding-verifier` | After w2e, w3a and w3d, frozen receipt/checkpoint, attestation and finding bodies. Receipt and checkpoint work can proceed separately from pending hosted authority decisions. |
| w4-trust-3 | `chio-finding-challenge` | After 2 and the open-market types in w2e. Receipt consumers move with 2. Hold final purchase standing on the two-authority implementation in section 4. |
| w4-trust-4 | `chio-attest-buyer` | After w4-kernel runtime-core and w3-sweep-4 buyer-core. Stage strict input and failure propagation first. Positive package acceptance needs the D2 and N6 gates. |
| w4-trust-5 | `chio-attest-loopback` | Author the replacement test harness on the isolated candidate after 1, w3-platform and w3-sweep-3/4. **No old-path deletion before buyer proof.** Coordinate the deletion with w6-cli and w4-sweep. |

Use the lead's cutover base. Record each owner handoff and the precise policy, schema, vector and implementation commits. Keep changes to shared generated files, manifests and lockfiles with one integration owner. Prove each independently testable layer before combining. If mutually dependent tests cannot run separately, test them on the joint candidate and report the dependency.

## 2. w4-trust-1 | Federation authority

**Boundary with w2d.** w2d section 3.5 owns FROST removal, including the authority crate's ceremony, sealing, coordinator, signer, test and fixture files. Confirm that change is present before claiming this crate migrated. Do not restore those modules or reintroduce a threshold signing dependency to fix an outdated test. This layer owns the remaining `src/lib.rs`, `src/profile.rs`, readers and tests.

| Body | Required signer | Baseline evidence |
|---|---|---|
| `chio.capability-lease.v1` | Capability pinned for the configured issuer | `lib.rs:486-502,555-588` |
| `chio.governance-receipt.v1` | GovernanceAuthority pinned for the configured kernel | `lib.rs:590-646` |
| `chio.federation.revocation-checkpoint.v1` | Revocation pinned in the active profile | `lib.rs:663-702` |

1. Replace untyped Keypair lookup at `lib.rs:803-859` with role-scoped signers. Bind every signer to the exact independently provisioned profile entry before signing. Preserve zeroization, redacted errors and duplicate-field refusal. Replace the profile's `to_hex` key comparisons (`profile.rs:129-146`) and the fingerprint helper at `lib.rs:882-894` with canonical KeyId comparisons. Reject missing, conflicting or overlapping keys across the lease, governance, revocation and runtime-policy pin sets. A named seed or envelope does not grant trust.
2. Apply w2-trust's issuer bindings. Preserve the scope digest over workflow, grant, action class, peer, tool arguments, destructive flag and lifetime. Require valid authority windows before issuing any part of a bundle. A destructive step cannot succeed without its independent governance receipt. Reject a stale or nonmonotonic revocation checkpoint. Apply the frozen signer id, expiry and canonical revoked-id rules consistently to the producer and buyer.
3. `assemble_verifier_trust_bundle` (`lib.rs:706-735`) hashes the supplied intersection and builds an unsigned operator document. Only a trusted operator can provide the expected intersection. Never reconstruct that pin from the package being verified. Carry independently provisioned Revocation keys through to buyer-core. Dedicated ExemptDsse peer keys cannot double as vendor Subject or receipt-signing keys. Replace BBS issuer and policy inputs together with the approved buyer package contract. Reject duplicate peers, unbound vendor ids and empty mandatory requirements. A document hash is a file reference only.

Retain `inactive_authority_fails_before_signing`, `profile_rejects_authority_key_ids_that_do_not_match_public_keys`, `checkpoint_rejects_non_monotonic_epoch`, `authority_readers_reject_duplicate_fields_before_validation` and custody coverage in `src/tests.rs:359-579`. Convert successful empty-signer bundle fixtures into real pinned-vendor cases. Add `lease_key_cannot_sign_governance`, `wrong_issuer_refused_before_signing`, `revocation_key_cannot_be_supplied_by_checkpoint`, `aliased_profile_roles_refused` and `package_intersection_cannot_install_its_own_pin`.

## 3. w4-trust-2 | Finding evidence verifier

**Receipt trust.** `src/receipts.rs:28-51` currently verifies the embedded key. The caller subsequently checks admitted kernel keys, canonical bytes and active profile policy (`verify.rs:440-504,635,705-753`). Move the required role and purpose pin into the verification boundary. Accept an authenticated role resolver and the expected production, delivery or replay policy. Resolve under Receipt, check KeyId, key status and validity at the required times, recompute the canonical receipt id and verify the frozen signing body. Remove the classical algorithm, weak-key and BBS-specific paths. Retain nonce, action hash, accounting, chronology, profile status and evidence-byte checks. Update the `lib.rs` export and all challenge callers. Do not expose an unpinned success path.

**Checkpoint trust.** `src/checkpoints.rs:24-33,184-224` already passes a pinned set to structural validation, then separately verifies under the embedded key and matches the log profile. Use the pinned Checkpoint signer for the exact log and epoch throughout. Preserve both index checks, signed size/range, duplicate rejection, proof path, reference grammar, issuance ceiling and trusted status. Hash the exact canonical receipt envelope where the frozen receipt log requires a byte commitment. Use only body identity for deduplication. Missing or altered canonical bytes cannot support an affirmative challenge.

For archive claims apply f1-seal S-S4. The signed receipt checkpoint binds `receipt_key_log` with the independently trusted Receipt log id, exact checkpoint hash and positive u53 tree size. Check both signatures, same-log grant and revoke coordinates and the witnessed history for that precise head. Do not use a later head, receipt count or another log with the same size. Leave archive status unproven when the necessary proof is unavailable. Ordinary signature verification alone cannot promote it.

**Other bindings.** Use the following actual role rows, subject to any explicit later lead decisions. Do not copy the skeleton's appraisal assignment.

| Id | Role at the pinned stack | Required independent check |
|---|---|---|
| `chio.runtime-attestation-evidence.v1` | AttestationAuthority | `verify.rs:638-645,1566` pinned runtime authority, distinct from appraisal |
| `chio.runtime-attestation.appraisal-report.v1` | TrustServiceAttestation | `verify.rs:1578` pinned appraisal authority. Reject Capability, even if its key is valid. |
| `chio.finding.bond-store-snapshot.v1` | Subject | `verify.rs:1333` exact collateral authority, never the report signer |
| `chio.finding.market-terms.v1` | Subject | `verify/bond.rs:30-62` bind seller, listing, finding, validity and backing |
| `chio.registry.market-fee-schedule.v1` | OperatorConfig | `verify/bond.rs:64-85` nonempty deployment pins must authorize the signer before verification |
| `chio.finding.verifier-report.v1` | Subject | `verify.rs:2030-2079` active report signer and epoch pinned by the independently verified profile |

`verify.rs:1358,1701-1704,1870,1920-1926,1981-1987,2038-2044` and `verify/bond.rs:44,77` include signed envelopes in references. Classify each with the producing owner. Where the reference identifies a profile, record, report input, backing, schedule or chain member, use the frozen domain-separated body reference including signer id and migrate the producer, reader and fixture together. Preserve exact byte hashes only for explicit byte-evidence commitments outside identity. Never derive a report id from its own signature. Keep report drafts and verified evidence distinct.

Require positive and negative cases for active profile pins, substituted appraisal authority, fee schedule and collateral substitution, empty resolver, stale proof, changed checkpoint and changed receipt bytes. Add `appraisal_report_capability_signer_refused`, `resigned_profile_preserves_report_input_identity`, `checkpoint_same_size_wrong_log_refused` and `later_head_cannot_upgrade_archive_claim`. Retain `revoked_production_receipt_signer_is_rejected`, `production_receipt_rejects_self_signed_status`, `missing_delivery_receipt_signer_status_is_rejected` and nonce expiry tests in `tests/verifier/receipt_security_regressions.rs`.

## 4. w4-trust-3 | Finding challenge

**Preserve the distinction between unavailable evidence and invalid signatures.** In `src/digest_mismatch.rs:186-201`, `evidence_invalid.rs:176,203-224,266`, `replay_contradiction.rs:207-222` and `standing.rs:127-146`, pass the authenticated purpose-specific policy into the new verifier. A missing or wrong-role key returns the same unresolved-signer refusal without a signature verification attempt. Do not infer affirmative evidence invalidity from failed lookup, missing membership, a mismatched id or unavailable bytes. Only a failed signature under a resolved expected key on the exact established evidence can support a signature-invalid finding. Keep challenges fail-closed on both outcomes. Preserve the action, timing, delivery, replay and status checks specific to each path.

**Standing.** `src/standing.rs:48-67` verifies the purchase record and checks authority status before settlement. Lines 212-214 use the bid and acceptance's own keys. Lines 241-253 then require both signatures to correspond to the same buyer and payer as the authenticated record. This is an indirect binding. Resolve the expected buyer from the authenticated record and authorized token subject first. Verify both `chio.marketplace.bid-request.v1` and `chio.marketplace.accepted-bid.v1` with that Subject pin. Preserve ask, reservation, listing, price, payment, payout, delivery and encumbrance bindings. Compare canonical body references with w2e's producer, never an accepted-bid envelope identity.

**Coordinated implementation required for purchase standing.** The producer in `crates/platform/chio-control-plane/src/trust_control/finding_purchase_coordinator.rs:1179,1618` signs the marketplace reservation and purchase record with the same purchase authority. `standing.rs:49,220` checks both under the same key. The registry assigns `chio.marketplace.reservation-receipt.v1` to FindingPool but `chio.finding.purchase-record.v1` to Subject. Lead S-3, 23:43 ET. Pin a FindingPool reservation signer and a distinct independently enrolled Subject purchase-record signer bound to the configured purchase authority. Never infer the latter from buyer identity. Verify both statuses separately and require independent buyer and payer consent. Hold purchase standing until coordinator, profile, challenge and offline verifier agree. Separate challenge policy and status inputs at `input.rs:63,70` and `evaluate.rs:39-41,163-165`. At `23b56d176c`, `chio-finding-verifier/src/verify.rs:257–279` checks aliases and profile compatibility only. Require independent external pins and authenticated history for both policies. See the [S-3 evidence proposal](../s3-purchase-evidence-proposal.md) for the 00:47 review hold. Never infer one role from success under the other or register a shared key under both. Require matching changes in the issuing coordinator, challenge `input.rs` and `evaluate.rs`, profile loader and offline verifier before accepting a purchase challenge. Other challenge cases can proceed.

Retain `standing_must_be_signed_by_the_profiles_purchase_authority` and `standing_must_name_the_purchase_key_the_record_carries` in `tests/admission.rs`. Add `valid_bid_pair_from_foreign_subject_refused`, `unresolved_key_does_not_establish_signature_invalidity`, `resolved_signature_failure_requires_exact_logged_bytes`, `reservation_key_cannot_authorize_purchase_record` `record_key_cannot_authorize_reservation`, `each_purchase_authority_must_be_current`, `missing_buyer_or_payer_consent_refused` and `resigned_valid_bid_preserves_standing_identity`. Require successful standing with the approved pins and denial on a wrong role, revoked signer, untrusted record, mismatched settlement or wrong token subject.

## 5. w4-trust-4 | Buyer boundary

The map has zero direct crypto hits in this crate. It still exposes verification APIs and copies workflow identities.

1. `src/api.rs:115-166` delegates packet, review and lineage checks to runtime-core. Coordinate `conversions.rs:120`, `types.rs:101` and `validation.rs:51` with w4-kernel. Replace workflow envelope hashes used as identity with the w3-platform section 4 result digest. Require the expected workflow and capability independently of the supplied package. A format or lineage check alone cannot establish buyer acceptance.
2. `src/api.rs:170-222,229-270` builds a trust context and invokes buyer-core's report verifier. Preserve the difference between a parsed report and an accepted one. Never upgrade a rejected outer review, even when inner proof replay would succeed. Reject a missing or malformed evidence source, negative replay, inconsistent source bytes, substituted trust document or mismatched workflow. No positive decision based solely on a carried report boolean. Require the real operator input and the independent trust context for a successful replay.
3. Preserve the buyer's typed failure code and the exact trusted document reference. Reject unknown or duplicate fields and stale context. Keep `tests/{buyer_packet,buyer_review,public_surface,runtime_manifest}.rs` aligned with the new contract. Add `rejected_outer_review_cannot_be_promoted_by_replay`, `successful_parse_of_rejected_report_is_not_acceptance`, `foreign_trust_bundle_cannot_replace_operator_context` and `complete_pinned_package_passes_both_buyer_apis`.

## 6. w4-trust-5 | Isolated buyer proof and loopback teardown

**Baseline.** `src/lib.rs:89-98,336-351,459,747-752` and `src/package.rs:54,200,243-268` include fixed key material, BBS projection generation, receipt and DSSE generation and workflow re-signing. `src/runtime_validation.rs:64-76` compares the vendor key then verifies the receipt with its embedded key. The CLI and three-vendor example depend on this library (`crates/products/chio-cli/Cargo.toml:29`, `examples/chio-3vendor/Cargo.toml:23`). The package's unpublished status does not remove compiled secrets from a consuming executable.

**Gate A, isolated candidate.** Keep the integration base unchanged until proof. Build a candidate that accepts only the new format. Generate test inputs in test-only code or the approved w3x fixture generator, with distinct role keys and independently distributed trust inputs. No seeds in library or production paths, including example binaries. Verify tool receipts under the configured Receipt signer for the intended kernel. Preserve server, tool, capability, decision, payload and metadata checks. Bilateral DSSE uses separately pinned ExemptDsse keys. Preserve the verified statement-body digest links of w3-platform section 4 and validate every envelope independently.

**Gate B, D2 and N6 together.**

- D2 uses Subject-signed `chio.workflow.vendor-attestation.v1` with exactly `schema`, `vendor_id`, `signer` (KeyId) and `workflow_digest`. Compute lowercase hex SHA-256 of UTF-8 `chio.workflow.result.v1`, a zero byte and the RFC 8785 canonical execution result, including workflow id and capability id, excluding all signatures and sidecars. Require operator-pinned workflow, capability, intersection and vendor identities. Verify every mandatory vendor and threshold over distinct authorized signers. Reject duplicate ids or keys, extra or missing signers, valid foreign keys, wrong role, altered step, changed grant and insufficient threshold. One matching signer does not satisfy a larger policy.
- [N6](f2-disclosure.md), 00:01 ET approval. Each whole receipt must carry its verified `capability.subject` KeyId as signed, ID-covered `subject`. Never infer it or elevate legacy or subjectless receipts. Verify each independent Receipt key and the common subject's `chio.sd.presentation.v1` proof under an independent Subject pin. Require audience and exact ordered equality between the verified workflow and grant requirements, IDs recomputed in received order and the signed list. Reject mixed subjects, duplicates, subsets, extras and reorder without sorting incoming arrays. Ascending order and package fields remain proposed. Share one durable verifier nonce store across both buyer paths. After all checks, consume once atomically within the short verifier-controlled validity window and require durable commit before success. Avoid a second consumption by the facade. Test parallel acceptance, restart replay, expiry during verification and storage failure. No selective-hiding claim. Run `presentation_signed_by_a_key_other_than_the_receipt_subject_is_refused` and `presentation_carries_each_receipt_whole_and_verifies_over_the_full_body` from `security-properties-tests.md` plus omitted receipt, replay, wrong audience and altered payload cases. Require the approved buyer disclosure contract and vectors. A whole-receipt presentation cannot satisfy a retained BBS claim.
- Require the full positive package to pass both buyer-core and the buyer facade with independent trust, real signatures and a fresh challenge per positive run. Reuse across paths must fail. Run a one-vendor positive when one is required and a two-required-vendor positive. Demonstrate a failure even when a numeric threshold is met but a mandatory vendor is missing. Re-signing unchanged bodies must preserve identity. Reject a corrupted signature over the same body. Preserve stale lease, mismatched governance, tampered predecessor, vendor signature and tool receipt mismatch regressions from `src/tests.rs:463-549`.

**Gate C, coordinated removal only after A and B.** Remove the obsolete workflow wrapper and fixture re-sign path with w3-platform, the BBS feature and projection paths with w3-sweep, the CLI dependency and `src/cli/chio/dispatch/runtime/loopback.rs` command with w6-cli, and the example dependency with w4-sweep. Update `scripts/check-chio-proof-package.sh` with its owner so the new package and negative matrix are actually replayed. Replace old package, context, trust and report fixtures from the approved generator. No dual-format fallback, embedded signing seed or stale production entry point. Re-run the buyer proof on the exact integrated result. If the replacement is missing any gate, keep removal held.

## 7. Build and handoff evidence

The designated build lane runs the commands below. Run each package as its prerequisites land, then repeat on the integrated candidate. Report the commit, dependency lock, target, command, exit status and test counts separately. Empty filtered suites are failures.

```bash
set -euo pipefail
for package in chio-federation-authority chio-finding-verifier chio-finding-challenge \
  chio-attest-buyer chio-attest-loopback
do
  cargo test --locked -p "$package"
  cargo clippy --locked -p "$package" --all-targets -- -D warnings
done
cargo test --locked -p chio-finding-verifier --test verifier
cargo test --locked -p chio-finding-challenge --test admission --test digest_mismatch --test evidence_invalid --test replay_contradiction
cargo test --locked -p chio-attest-buyer --test buyer_packet --test buyer_review --test public_surface --test runtime_manifest
cargo test --locked -p chio-attest-buyer-core -p chio-workflow -p chio-selective-disclosure
bash scripts/check-chio-proof-package.sh
```

Require the registry matrix on the integrated 40-role target (39 wrong roles per signed id), exact D2 and N6 vectors, the deleted-id gate and release dependency evidence that the CLI no longer pulls the fixture signer. Keep a separate result for any earlier 36-role checkpoint. Require static and build evidence for FROST, BBS, old key parsing and embedded-verifier removals. Report held purchase-authority integration, pending freeze or buyer proof, and unrelated integration failures explicitly. No independent layer pass authorizes a merge or release.
