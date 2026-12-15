# W5v (N4): verification results outside the keyring, server side

Security-properties rows 20 and 22 (`security-properties-tests.md`, entry N4). Owner WS5 with WS2 (MASTER-PLAN section 6, "Ownership of items no plan claimed"). Author: fresh card author, 2026-12-11, for the plan steward. Facts on arc `origin/main` at `2949907fc5`.

## Split: two cards in this file

N4 is two cards, N4a and N4b, on two branches. Why:

- **The sidecar routes have no blocker.** They can never reach `archive-verified`: a single posted receipt carries no inclusion proof, no sealed head and no key-log segment. So N4a only has to name `signature-verified` on the wire and refuse everything else. Its crates move at wave 4 (`chio-http-core`) and wave 6 (`chio-api-protect`, "the wave that moves `chio-api-protect`", MASTER-PLAN section 6).
- **The bundle verifier's one success state is blocked.** The offline verifier must require `archive-verified` (MASTER-PLAN 5.1; CHIO-PQ-1 section 12 item 4). That needs four things, and none of them exists yet:
  - the seal-delegation id (w2a B1);
  - the evidence-bundle format (`TODO(pq-code)` in CHIO-PQ-1 section 12, owned by WS2);
  - the two-proof artifact type (w3b item 7, held on B1);
  - a home for that type inside the offline closure (block B-N4-1 below).

  Its exporter and import route sit in `chio-control-plane` at wave 5. The format lands later than the sidecar wave and possibly after the cutover merge. Tying the sidecar to it would hold an unblocked fix behind four blocked items.

| Card | Scope | Waves | Size | State |
|---|---|---|---|---|
| N4a | `/chio/verify` and `POST /v1/receipts/verify` return a typed result naming its level, bound to the artifact's body digest; refusals are typed and never 200 | commit 1 at the wave 4 row, commit 2 at the wave 6 row | M | Ready when its rows open |
| N4b | `chio-bundle-verify`, the evidence exporter, `chio evidence verify/import`, `POST /v1/evidence/import`: archive-verified or refused | part 1 at the `chio-bundle-verify` frontier row (fail-closed port); part 2 at wave 5 | L | Part 1 ready; archive success path held on B1, the bundle format and B-N4-1 |

Both cards rely on one rule (MASTER-PLAN 5.1, "Why archive verification needs two proofs"; w2a steward read item 1; CHIO-PQ-1 section 12):

- A result is `signature-verified` or `archive-verified`. There is no third result. A refusal is an error, not a result.
- `archive-verified` needs both proofs:
  - the key-status proof (`KeyStatusArchiveVerified`: the key is trusted for the role at the artifact's anchored position, under a sealed key-log head);
  - the artifact's own hash included in an SLH-DSA-sealed log at or before that position.
- No path builds `archive-verified` from the ML-DSA check, the anchor or the key log alone.
- With no seal (B1 held, or the seal stripped), the highest result is `signature-verified`.
- The wire result names its level in a closed member. No boolean on the wire means "verified".

---

# Card N4a: sidecar verify routes return a typed result

## 1. Goal

`POST /chio/verify` (an `HttpReceipt`) and `POST /v1/receipts/verify` (a `ChioReceipt`) verify the receipt under a key that the sidecar trusts for the `Receipt` role. The key is resolved by role, never taken from the receipt. A success answers 200 with `"level": "signature-verified"` and the server-computed body digest of the receipt it verified. Any failure answers 422 with a closed refusal reason. No response member is a verification boolean, and no code path in these routes can produce `archive-verified`.

## 2. Branch

`pq/n4a`, from `project/pq-cutover`.

- **Commit 1 (wave 4 row):** `chio-http-core`.
- **Commit 2 (wave 6 row):** `chio-api-protect`.

The branch rebases on the cutover branch between the two rows. While its crate is above the frontier, `chio-api-protect` may stay red after commit 1.

## 3. Files and crates

### 3.1 `crates/platform/chio-http-core` (commit 1, wave 4)

| File | Change |
|---|---|
| `src/evaluation.rs:31-77` | Delete `VerifyReceiptResponse` and `from_http_receipt`. That function verifies under the receipt's embedded `kernel_key` (`:50`) and reports `ok: bool` (`:53`). Add the wire types in 3.3. |
| `src/lib.rs:61` | Re-export the new types in place of `VerifyReceiptResponse`. |
| `src/receipt.rs` (beside `HttpReceipt`) | Add `http_receipt_body_ref(&HttpReceipt) -> BodyRef` = SHA-256(`"chio.http-receipt-body-ref.v1\0"` ‖ canonical(`receipt.body()`)), the same construction as w3a D8's `receipt_body_ref`. Add `verify_http_receipt(&HttpReceipt, keys: &dyn RoleKeyResolver) -> Result<SignatureVerifiedHttpReceipt<'_>, HttpReceiptVerifyError>`. It reads the signer `KeyId`, calls `ensure_schema_role("chio.http-receipt.v1", Receipt)` (role per `role-table-ruled.md` row `chio.http-receipt.v1`), resolves `keys.resolve(Receipt, &id)`, refuses `None` as `UntrustedSigner`, and verifies under the resolved key. If the wave 4 port of `chio-http-core` has already added a pinned verifier for this id, N4a uses that one and adds only the typed wrapper. |

### 3.2 `crates/products/chio-api-protect` (commit 2, wave 6)

| File | Change |
|---|---|
| `src/proxy/sidecar.rs:73-101` `sidecar_verify_handler` | Replace the hex string compare against the sidecar's own key (`:98`) and `from_http_receipt` (`:99`) with `verify_http_receipt(&receipt, &*state.receipt_signers)`. Then build `ReceiptVerification::signature_verified(&verified)`. |
| `src/proxy/sidecar.rs:828-1032` | Delete `SidecarVerifyReceiptRequest`'s flattened shape, `SidecarVerifyReceiptResponse` (`valid: bool` at `:842` beside the flattened report's `ok`), `sidecar_chio_receipt_report` (embedded-key verify at `:856`), `sidecar_verify_receipt_response` and `sidecar_receipt_report_reason`. The handler (`:930`) decodes `{ receipt, expected_decision?, expected_capability_id? }` (members named, not flattened). It verifies with the role-resolved `ChioReceipt` verifier from w1a/w2c (see 9, Unverified) and builds the result from that verified value only. Expectation mismatches and non-authoritative semantics become refusals. |
| `src/proxy/state.rs:174, 507` | `trusted_receipt_signers: Vec<PublicKey>`, built as the sidecar's own key alone (`:507`), becomes `receipt_signers: Arc<dyn RoleKeyResolver>` over the embedded kernel's `KernelAuthorities` snapshot (w3a). It is read once per request. Configured extra receipt signers, if any, enter only through the same resolver. The construction refuses an empty `Receipt` set (`TrustedSetError::Empty`), the a8aa rule. |
| `src/proxy/router.rs:62, 93` | Paths unchanged. Update the comment at `:91-92` ("against the embedded kernel public key"). |
| `src/proxy/tests.rs:1174, 1225, 2840, 3018, 3083, 3147, 3210`; `src/proxy/tests/receipt_evidence.rs:28` | Rewrite the assertions onto the new body (section 7). Names are kept where the property is the same. None of these files is a guarded `regression_*.rs`. |

### 3.3 Wire types (`chio-http-core`, serialized; not signed)

```rust
/// The two verification results of CHIO-PQ-1 section 12. On these routes only the first is constructible.
#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationLevel { SignatureVerified }      // ArchiveVerified is added only with the two-proof type (N4b, w3b)

#[derive(Serialize)]
pub struct ReceiptVerification {                       // fields private; no Deserialize on the server type
    level: VerificationLevel,
    artifact_schema: &'static str,                     // "chio.http-receipt.v1" or "chio.receipt.v1"
    artifact_digest: BodyRef,                          // http_receipt_body_ref / receipt_body_ref of the verified value
    receipt_id: String,                                // from the verified value
    signer: KeyId,                                     // the resolved key's id
    decision: DecisionLabel,                           // closed: allow, deny, cancelled, incomplete, observed
    receipt_kind: ReceiptKind, boundary_class: BoundaryClass, trust_level: TrustLevel,
    authorization: AuthorizationLabel,                 // closed: authorizes, does-not-authorize
}
impl ReceiptVerification {
    pub fn signature_verified(v: &SignatureVerifiedHttpReceipt<'_>) -> Self;
    pub fn signature_verified_chio(v: &SignatureVerifiedChioReceipt<'_>) -> Self;
}

#[derive(Serialize)]
pub struct ReceiptRefusal { error: &'static str /* "chio_receipt_refused" */, reason: RefusalReason, artifact_digest: Option<BodyRef> }
#[serde(rename_all = "snake_case")]
pub enum RefusalReason { SignatureInvalid, SignerUntrusted, RoleMismatch, ReceiptIdMismatch,
    ParameterHashMismatch, NotAuthoritative, ExpectedDecisionMismatch, ExpectedCapabilityMismatch }
```

Rules:

- **Level and status.** A 200 body always carries `level`. A refusal is 422 with a `RefusalReason`. A malformed body stays 400. A client that checks only the status code therefore fails closed.
- **Refusal reasons.** The reasons are a closed set. A refusal does not echo the key.
- **Refusal digest.** `artifact_digest` is present on a refusal only when the body decoded.
- **The digest binds the body.** `artifact_digest` covers the canonical signing body of the verified value. It never covers signature bytes, never covers the request bytes, and is never taken from a client-supplied field.
  - Two signings of one body give one digest.
  - Two receipts that differ in any body member give two digests.
  - `artifact_schema` keeps the two routes' results apart.
- **The response is not an attestation.** It is unsigned. HTTP-SUBSTRATE (wave 9) says it must not be stored or forwarded as evidence. Evidence is the receipt itself, or an archive-verified bundle.
- **These routes are trust mode A only.** They resolve pinned `Receipt` keys and never read a key log, an anchor or a seal. So they are never archive-verified. A caller that needs archive evidence uses the offline bundle verifier (HTTP-SUBSTRATE 2.4 already says so on `project/pq-spec`).

## 4. Plan corrections that apply

- MASTER-PLAN 5.1, "Two verification results": no API returns a bare success for the first result.
- MASTER-PLAN 5.1, "Why archive verification needs two proofs": not reachable on these routes. Section 3.3 makes it unconstructible.
- MASTER-PLAN 5.1, "Two trust modes": these routes use mode A only.
- MASTER-PLAN section 6 ownership row: "Sidecar `/chio/verify` (and `POST /v1/receipts/verify`) returns the two verification results of 5.1, never a bare `valid` boolean"; WS5, in the wave that moves `chio-api-protect`.
- a8ab section 8: the trusted kernel set is read at query time, by role. a8aa: an empty set refuses.
- w3a F1: never check membership and then verify under the embedded key. Verify under the resolved key in one call.
- w3a D8 as changed by the steward: body refs are over the body, with a versioned domain.

## 5. Dependencies and overlaps

- **Must merge first.**
  - w1a: `KeyId`, `RoleKeyResolver`, and the pinned verify on `ChioReceipt`.
  - w1b: `ensure_schema_role` and the `Receipt` role row for `chio.http-receipt.v1` and `chio.receipt.v1`.
  - w3a: `KernelAuthorities`, the resolver snapshot, and `receipt_body_ref` once the `chio-core` wave 3 work moves it into `chio-core-types` (D8). N4a imports it and does not copy it.
  - The wave 4 `chio-http-core` port, for `HttpReceipt` on `KeyId`.
- **Shared files.**
  - `chio-api-protect/src/proxy/sidecar.rs` is also touched by a8h, a8a-2 and a8n on main. N4a owns `:73-101` and `:828-1032` only.
  - `state.rs` is shared with the wave 6 `chio-api-protect` port. N4a owns the receipt signer field.
- **Consumers that change elsewhere.**
  - SDK clients parse `VerifyReceiptResponse` booleans today:
    - `sdks/python/chio-sdk-python/src/chio_sdk/client.py:446-470`;
    - `sdks/python/chio-sdk-python/src/chio_sdk/models_supplemental.py:301-317` (`authorizes`);
    - `sdks/python/chio-django/src/chio_django/middleware.py:113-136`;
    - `sdks/go/chio-go-http/sidecar.go`, `sdks/jvm/chio-sdk-jvm`, `sdks/dotnet/ChioMiddleware`, `sdks/cpp/chio-cpp/src/http_substrate.cpp`, `sdks/typescript/packages/ai-sdk`.

    All of them move to the new body in card N5 (wave 7). N5 must also compare `artifact_digest` with its own recomputed body ref.
  - The spec text of HTTP-SUBSTRATE 2.4 (its `TODO(pq-code)` on `valid`) is wave 9 (chio-docs). This card supplies the body above as the answer.

## 6. Must not change

- Route paths, methods, the `MAX_BODY_BYTES` cap (`input.rs`), and the absence of a control token on the two verify routes. They are read-only.
- `/chio/evaluate`, `/v1/receipts` and `/v1/capabilities/validate`. The last of these also answers `valid: bool` (`sidecar.rs:654-662`), but that is capability validation, not an artifact verification result. Its embedded-key verify (`:722`) belongs to the capability-by-reference cards (a8a), not this one.
- The receipt formats.

## 7. Tests

In `crates/products/chio-api-protect/src/proxy/tests.rs` unless named:

- `sidecar_verify_routes_return_a_verification_result_never_a_bare_valid_boolean` (property row 22). For both routes and for a valid, an untrusted, a tampered and an expectation-mismatched receipt, the JSON body has no boolean member at any depth. A 200 body has `level == "signature-verified"`, and every other answer is 422 or 400.
- `sidecar_verify_routes_never_report_archive_verified`. The same input sweep, including a receipt that carries a checkpoint reference in its metadata. No body contains `archive-verified`. A `compile_fail` doctest in `chio-http-core` shows that `VerificationLevel` has no `ArchiveVerified` variant to name.
- `chio_verify_refuses_a_receipt_signed_by_an_untrusted_key`. Today this is 200 with `signature_valid: true`, `signer_trusted: false` (old name `sidecar_verify_does_not_authorize_self_signed_receipts`, `:1225`, kept and rewritten). After: 422 `signer_untrusted`.
- `receipts_verify_refuses_a_self_signed_receipt_under_an_unenrolled_key` (rewrites `sidecar_verify_receipt_rejects_untrusted_signer`, `:3018`).
- `sidecar_verify_receipt_rejects_capability_issuer_as_receipt_signer` (`:3083`, kept). Now 422 `signer_untrusted` via role resolution: a `Capability` key is not in the `Receipt` set.
- `receipt_verification_uses_the_resolved_key_not_the_embedded_key`. A receipt whose embedded key field names an untrusted key, carrying a valid signature by that key, is refused. A receipt whose signer id resolves is verified under the resolved key (TOCTOU, review bar 8).
- `receipt_signer_set_cannot_be_built_empty` (`state.rs` tests). An empty `Receipt` set gives `TrustedSetError::Empty`.
- `sidecar_refuses_to_start_with_an_empty_receipt_signer_set`. This is an explicit startup error, never a running sidecar that refuses every receipt.
- `verify_response_binds_the_body_ref_of_the_verified_receipt`. `artifact_digest` equals `receipt_body_ref` / `http_receipt_body_ref` recomputed with `sha2` from the domain and canonical body (domain test).
- `verify_response_for_one_receipt_does_not_carry_the_digest_of_another`. Receipts A and B differ in one body member. A's response digest differs from B's ref, and the test asserts that a client comparing digests rejects A's response for B.
- `verify_response_digest_is_equal_for_two_signings_of_one_body` (hedged signing). Two signatures, one digest, both 200.
- `chio_verify_and_receipts_verify_name_different_artifact_schemas`. The same verified bytes cannot be read as the other route's result.
- `refused_verification_is_never_http_200`. Every `RefusalReason` maps to 422.
- `sidecar_verify_receipt_rejects_action_parameter_hash_mismatch` (`:3147`) and `sidecar_verify_receipt_rejects_expected_decision_mismatch` (`:3210`), kept. Each asserts the 422 reason.
- `sidecar_verify_reports_signature_validity` (`:1174`), kept. Asserts 200, `level`, `signer` and `artifact_digest`.
- `sidecar_verify_receipt_round_trips_a_signed_chio_receipt` (`:2840`), kept as the positive control.
- `submitted_observation_verifies_without_authorizing_execution` (`tests/receipt_evidence.rs`), kept. Asserts 200 `signature-verified` with `authorization: "does-not-authorize"`.

No test is deleted.

## 8. Acceptance evidence

1. `cargo test -p chio-http-core` at the wave 4 row passes. `cargo test -p chio-api-protect` at the wave 6 row passes.
2. `git grep -n -E 'VerifyReceiptResponse|signer_trusted|signature_valid|verify_integrity_embedded_key' -- crates/products/chio-api-protect/src crates/platform/chio-http-core/src` prints nothing.
3. `git grep -n -E '\bvalid: bool|\bok: bool' -- crates/products/chio-api-protect/src/proxy/sidecar.rs` prints only `SidecarValidateCapabilityResponse` (section 6).
4. `git grep -n 'archive' -- crates/products/chio-api-protect/src` prints only test assertions of absence.
5. No em dash (U+2014): `git grep -n -P '\x{2014}' -- <changed files>` prints nothing.

## 9. Unverified

- The exact name of the role-resolved `ChioReceipt` verifier that w1a or w2c expose, and whether it already returns a typed signature-verified value. If it returns `Result<()>` or `bool`, N4a adds `SignatureVerifiedChioReceipt<'a>` (private field, built only inside that verify call) in `chio-api-protect`, and the steward decides whether it moves to `chio-core-types`.
- Whether the wave 4 `chio-http-core` port adds its own `HttpReceipt` verifier. N4a uses it if it does.
- The extra receipt signers a deployment configures. Main has none (`state.rs:507`). N4a adds no flag. If one is needed, it is a8aa-shaped.

---

# Card N4b: the offline evidence-bundle verifier requires archive-verified

## 1. Goal

`chio-bundle-verify`, `chio evidence verify`, `chio evidence import`, `chio-verify` and `POST /v1/evidence/import` succeed only for a bundle in which every receipt is `archive-verified`. Each receipt needs both of these:

- its signer key's status, under a sealed key-log head, permits it at the receipt's anchored position;
- its own body ref is included in a receipt log whose head is sealed at or before that position.

Anything less is refused with a typed reason. Nothing prints or returns "verified" for it. Each artifact class resolves its keys by role from a verifier-owned trust file that pins a cold root. Until w2a B1 lands, every bundle is refused with `NotArchiveVerified`, which is the fail-closed state the branch may merge in.

## 2. Branch

`pq/n4b`, from `project/pq-cutover`.

- **Part 1:** at the `chio-bundle-verify` frontier row (depth after `chio-kernel-core`, wave 2; expected wave 3).
- **Part 2:** at the wave 5 row with `chio-control-plane`.
- **Archive success path:** a third commit, held until B1, the bundle-format freeze and B-N4-1 land.

## 3. Files and crates

### 3.1 Part 1: `crates/tooling/chio-bundle-verify` and the trust file

| File | Change |
|---|---|
| `crates/core/chio-core-types/src/root_authority/verifier_trust.rs:56-75, 221-231` | The trust file becomes per-role. It holds `receipt_keys` (role `Receipt`: receipts, child receipts and `chio.evidence_export_commitment.v1`, per w1b 3.4) and `checkpoint_keys` (role `Checkpoint`). It also gains `cold_root: SealPublicKey` (required) and the key-log policy pins that w2a's `KeyLogPolicyConfig` needs. It is exposed as a `RoleKeyResolver`. Delete `is_kernel_key` and `is_checkpoint_key`: the latter accepts any kernel key as a checkpoint signer (`:229-231`). `kernel_keys` is renamed, not kept, and its minimum of 1 (`:164`) carries over to `receipt_keys` and `checkpoint_keys`. The schema id changes version at the body freeze (bundle format, B-N4-2). |
| `src/verify.rs:417-426` `trusted_checkpoint_keys` | Delete it. It is the receipt-key and checkpoint-key union. |
| `src/verify.rs:395-414` `verify_bundle_signers`, `:502-547` `verify_tool_receipts`, `:592-625` `verify_child_receipts`, `:629-684` `verify_checkpoints` | Each verifies under the key resolved by role from the receipt's or checkpoint's signer `KeyId`, in one call. Today membership is checked in one function and the signature is verified under the embedded key in another (`:515-521`, `:606-610`, `:646-649`). The three `pub` verifiers take `&dyn RoleKeyResolver` or become `pub(crate)`. Today `verify_tool_receipts` and `verify_child_receipts` are `pub` with no trust input at all. `ReceiptCryptoFloor::AllowHybrid` (`:519`, `:609`, `:821`) is gone with a1a. |
| `src/verify.rs:322-352` | A bundle with any uncheckpointed receipt is refused (`NotArchiveVerified { receipt_id }`). Today it is accepted when the uncheckpointed inventory matches proof coverage, and only a federation policy with `require_proofs` forces coverage (`:300`). |
| `src/verify.rs` (new) | `verify_archive(...)`. For each receipt it requires the following, with nothing else as a success path:<br>(a) an inclusion proof of its body ref into a `SignatureVerifiedCheckpoint` (w2c);<br>(b) a consistency proof from that checkpoint to a sealed head, via `verify_checkpoint_seal` → `SealedCheckpoint` (w2c, refuses every seal until B1);<br>(c) the key-status proof `KeyStatusArchiveVerified` at the receipt's anchored position (w2a);<br>(d) the anchored position at or after the inclusion's tree size.<br>Before B1, (b) returns `SealDelegationUnavailable`, which maps to `NotArchiveVerified`. |
| `src/report.rs:96-135`, `src/lib.rs` | `VerificationReport` is built only from an `ArchiveVerifiedBundle` (private fields; the only constructor is `verify_archive`). It gains `level: "archive-verified"` and `artifact_digests` (each receipt's body ref, beside the existing `manifest_sha256`). `verify_bundle` returns `Result<ArchiveVerifiedBundle, BundleVerifyError>`. `VerifiedPackage` (`verify.rs:70-78`) becomes crate-private, so no caller holds a signature-level package as if it were final. There is no public signature-level bundle API. |
| `src/error.rs:45-72` | Add `BundleVerifyErrorKind::NotArchiveVerified`. Its registry code is `TODO` at the format freeze (B-N4-2). Exit class `Integrity` (20). |
| `src/bin/chio-verify.rs:72-103` | Prints `bundle archive-verified: N receipt(s)` only on success. Today it prints "bundle verified" (`:86`) for a signature-only bundle and exits 0. |
| `tests/hybrid.rs` | Deleted with a1a's `pq` feature; not this card. |

### 3.2 Part 2: wave 5, `chio-control-plane` and `chio-cli`

| File | Change |
|---|---|
| `crates/platform/chio-control-plane/src/evidence_export.rs:723-822` `cmd_evidence_verify` | Calls `verify_bundle` and prints only after it succeeds. Today it prints "evidence package verified" at `:763` and returns the required-columns refusal afterwards (`:733`, `:821`). The JSON result gains `level`. |
| `evidence_export.rs:634-658`, `:661-721` (`verify_import_package`, `verify_evidence_bundle`, `cmd_evidence_import`) | Require `ArchiveVerifiedBundle`. Import records a share only from it. |
| `evidence_export.rs:53-57`, `:607-631`; `trust_control/receipt_handlers.rs:432-468` (`POST /v1/evidence/import`) | `RemoteEvidenceImportRequest.trust` is deleted. The route verifies under the trust service's operator-configured `chio.verifier-trust` file, loaded at startup and read once per request. It never uses a trust file supplied in the request body. Today any `EvidenceWrite` caller supplies the keys that decide trust (finding F5). If the operator file is absent, the import route refuses to start (a8aa rule). |
| `evidence_export.rs:489-595` `cmd_evidence_export`, `prepare_evidence_export` | Format change (B-N4-2). The export carries each receipt's inclusion proof, the checkpoints, the sealed heads with their seals, and the key-log segment with its sealed key-log head. The range ends at the last sealed receipt-log head. Receipts after it are left out, and the summary states the count left out. `--require-proofs` is deleted: coverage is always required. |
| `crates/products/chio-cli/src/cli/dispatch/receipt_evidence.rs:211-240` | `--trust` names the per-role trust file. No other change. |

## 4. Plan corrections that apply

- MASTER-PLAN 5.1: "The offline bundle verifier requires the second." Also "Why archive verification needs two proofs (... do not merge them)", and "Two trust modes": the bundle verifier is mode B only, because archive needs the cold root.
- CHIO-PQ-1 section 12 (on `project/pq-spec`), items 3 to 6: two proofs; the bundle verifier requires archive; a seal-stripped head yields at most signature-verified; until B1 every result is signature-verified.
- w2a section 3.1 and its steward read item 1 (`KeyStatusArchiveVerified` covers key status only), item 2 (`activated_position <= p < deactivated_position`), and the federation-leaves section (a key-event leaf presented as another kind fails inclusion).
- w2c 3.1 and decision 10: `SignatureVerifiedCheckpoint`, `IntegrityOnlyCheckpoint` (never accepted here), `SealedCheckpoint`; the two-proof type lives in a `std` crate.
- w3a section 11 item 7: the two-proof type and `backdated_anchor_to_a_sealed_position_is_not_artifact_archive_verified` are w3b's. N4b consumes that type and does not define a second one (B-N4-1).
- a8ab: trust is decided by the verifier's configuration, never by the data or the caller. That is the ground for deleting the request-supplied trust file.
- `role-table-ruled.md`: `chio.enterprise.evidence-export-bundle.v1` is deleted and not covered here. `chio.evidence_export_manifest.v1` is an unsigned tag (w1b). `chio.federation-policy.v1` is FederationIdentity, pinned by a8q, and unchanged here. `chio.anchor-proof-bundle.v1` and `chio.proof-room.bundle.v1` are deleted ids or not wrapper ids, and are not covered.
- ws7 R9: the offline closure gains no network resolver. `scripts/check-offline-verifier-deps.py` keeps its allowlist (`chio-core-types`, `chio-errors`, `chio-kernel-core`, `chio-security-types`), extended only by the B-N4-1 decision.

## 5. Dependencies and overlaps

- **Must merge first.** w1a, w1b, w2a (key-status types, position rule), w2c (checkpoint types).
- **Held items.**
  - Archive success path: w2a B1 and w3b item 7.
  - Part 2 format: the body freeze entry for the bundle format (WS2).
- **Overlaps.**
  - a8q, a8u and a8ab touch `chio-control-plane` on main first. N4b rebases.
  - The wave 5 `chio-control-plane` port owns the mechanical key-type changes in `evidence_export.rs`. N4b owns the functions named in 3.2.
  - The sealer card (w3s Part B, receipt-log source) produces the receipt-log seals that the exporter reads.
- **SDK verifiers that read bundles** are N5 (row 23).

## 6. Must not change

- The verifier's offline property: no clock, network or database (`lib.rs:13`).
- Strict decoding and the exact inventory and digest checks of `read_package`.
- The column report's axes (`identity_root`, `delegation_chain`, `decision`, `content`, `settlement`). Their class `verified` is a semantic axis, not a crypto level. The doc comment says so, and the report's `level` member carries the crypto level.

## 7. Tests

In `crates/tooling/chio-bundle-verify/tests/` unless named. "(held)" means `#[ignore = "held on w2a B1"]`, as w2a's held tests are. Each refusal test that does not need a successful seal runs now.

- `evidence_bundle_reaching_only_signature_verified_is_refused` (property row 20). Every receipt signature, checkpoint signature and inclusion proof is valid, but there is no sealed head. The result is `NotArchiveVerified`, exit class 20, and no stdout line from `chio-verify`.
- `bundle_with_its_head_seal_stripped_is_refused`. The same bundle with the seal removed is refused, so stripping is detectable (held for the sealed original; the stripped half runs now).
- `bundle_with_an_uncheckpointed_receipt_is_refused`. Today this is accepted.
- `seal_over_a_head_that_does_not_include_this_receipt_does_not_make_it_archive_verified` (held). The sealed head is valid and the receipt's inclusion proof targets another checkpoint whose chain does not reach the sealed head.
- `inclusion_proof_for_another_receipt_body_is_refused`. The proof is for receipt A and is presented at B's sequence, or B's body is changed after A's proof.
- `bundle_receipt_anchored_at_its_keys_deactivation_position_is_refused` and `bundle_receipt_anchored_one_before_deactivation_is_archive_verified` (held), using w2a's boundary rule.
- `bundle_receipt_anchored_at_a_sealed_position_without_inclusion_is_refused`. This is the bundle-level form of w3b's backdating test. The anchor names a sealed position and the sealed log does not include the receipt's body ref.
- `bundle_receipt_under_a_key_outside_the_receipt_role_set_is_refused` (`TrustMissing`). A self-consistent signature under its own embedded key does not count.
- `checkpoint_signed_by_a_receipt_role_key_is_refused`. This test pins the removal of the role union.
- `integrity_only_checkpoint_is_never_accepted` (`compile_fail` doctest). `verify_archive` takes `SignatureVerifiedCheckpoint`, and an `IntegrityOnlyCheckpoint` does not convert.
- `archive_verified_bundle_cannot_be_built_from_signature_verified_parts` (`compile_fail` doctest). `ArchiveVerifiedBundle` has no public constructor, `Deserialize` or `From`.
- `trust_file_with_an_empty_receipt_key_set_is_refused` and `trust_file_with_an_empty_checkpoint_key_set_is_refused` (`chio-core-types` tests). Each is explicit `TrustInvalid`, never an empty pass.
- `trust_file_without_a_cold_root_is_refused`.
- `verify_tool_receipts_without_a_resolver_does_not_compile` (`compile_fail` doctest), or the function is private and the doctest shows that.
- `bundle_report_binds_manifest_digest_and_each_receipt_body_ref` (held). The report for bundle X, checked against bundle Y with one receipt body changed, mismatches on `artifact_digests`.
- `chio_verify_prints_no_success_line_for_a_refused_bundle` (`tests/cli.rs`).
- `evidence_verify_prints_nothing_before_a_refusal` (`chio-control-plane`, `evidence_export/tests`).
- `evidence_import_route_ignores_a_request_supplied_trust_file` (`chio-control-plane` trust-control tests). The request carries a `trust` member and is refused by strict decode. A bundle signed by a key that only a request-supplied file would pin is never imported.
- `evidence_import_route_refuses_to_start_without_an_operator_trust_file`.
- `exporter_stops_at_the_last_sealed_head_and_reports_the_receipts_left_out` (held).
- `key_event_leaf_presented_as_a_receipt_leaf_fails_inclusion`. The leaf kinds are disjoint (w2a federation-leaves rule).

Existing tests rewritten in place onto the per-role trust file: `tests/package.rs`, `tests/report.rs`, `tests/exit_classes.rs`, `tests/federation.rs`, `tests/cli.rs`. Tests that pass today on a bundle with no seal now assert `NotArchiveVerified`. Their positive twins are held.

## 8. Acceptance evidence

1. `cargo test -p chio-bundle-verify` at its row and `cargo test -p chio-control-plane` at wave 5 pass, with only the B1-held tests ignored.
2. `python3 scripts/check-offline-verifier-deps.py` passes.
3. `git grep -n -E 'is_kernel_key|is_checkpoint_key|trusted_checkpoint_keys|kernel_keys|verify_integrity_embedded_key|"bundle verified"|"evidence package verified"' -- crates/tooling/chio-bundle-verify crates/platform/chio-control-plane/src/evidence_export.rs crates/core/chio-core-types/src/root_authority` prints nothing.
4. `git grep -n 'pub trust: VerifierTrust' -- crates/platform/chio-control-plane/src` prints nothing.
5. No em dash in changed files.

## 9. Unverified

- That `chio-keyring`'s `state.rs`, `event.rs`, `checkpoint.rs` and `time.rs` use no SQLite. The grep for `rusqlite` in `crates/security/chio-keyring/src` on main lists only `error.rs`, `lib.rs`, `sqlite/*`, `sqlite_parts/part_01.rs`, `verifier.rs` and `witness.rs`. B-N4-1 relies on this.
- Whether any consumer treats an imported federated evidence share (`import_federated_evidence_share`) as trusted evidence. That decides how serious F5 is on main.
- `chio-proof-room`'s verifier (`chio proof verify`, which shares the exit classes) and the Mercury evidence commands were not read. Whether either reports anything archive-grade is open (see Blocks).

---

# Findings on main: works but not correct by construction

| # | Where | What |
|---|---|---|
| F1 | `crates/products/chio-api-protect/src/proxy/sidecar.rs:98-100`; `crates/platform/chio-http-core/src/evaluation.rs:49-53` | `/chio/verify` decides trust by a hex string compare with the sidecar's own key. It then verifies under the receipt's embedded key, and answers 200 with `ok`, `signature_valid`, `signer_trusted`, `authorized` booleans. An untrusted but self-consistent receipt gets 200 with `signature_valid: true`. Nothing names a level. |
| F2 | `sidecar.rs:839-851, 1019` | `/v1/receipts/verify` returns `valid: bool` and the flattened report's `ok: bool` in one body (two success booleans), always with HTTP 200. Membership (`:951`) and the embedded-key verify (`:856`) are separate steps. |
| F3 | `evaluation.rs:33-45`; `sidecar.rs:902` | The `/chio/verify` response carries no artifact identity at all. `/v1/receipts/verify` echoes the client's `receipt.id`. A response can be replayed against another receipt by a client that does not re-derive the binding. |
| F4 | `crates/products/chio-api-protect/src/proxy/state.rs:507` | The trusted receipt set is the sidecar's own key only, fixed at boot. Receipts from another kernel, or from before a rotation, never verify, and the set is not a role resolver. |
| F5 | `crates/platform/chio-control-plane/src/evidence_export.rs:53-57, 607-640`; `trust_control/receipt_handlers.rs:432-468` | `POST /v1/evidence/import` verifies the bundle against a trust file that the request body supplies. Any holder of `EvidenceWrite` chooses the keys that decide trust. This is a confused deputy, the same class as a8ab. Candidate for a Phase A fast-track card (steward's call). |
| F6 | `crates/tooling/chio-bundle-verify/src/verify.rs:322-352, 300`; `report.rs:108-124`; `src/bin/chio-verify.rs:86` | A bundle whose receipts have no inclusion proof at all verifies, exits 0 and prints "bundle verified". Proof coverage is enforced only under a federation policy with `require_proofs`. No code in the crate reads a seal. On main, "verified" therefore means signature-only, and it can be read as archive-grade. |
| F7 | `evidence_export.rs:733, 763, 821` | `chio evidence verify` prints "evidence package verified" and the full result, then returns the required-columns refusal. |
| F8 | `verify.rs:395-403` against `:515-521`, `:606-610`, `:646-649` | The membership check and the embedded-key verify live in different functions. `verify_tool_receipts` and `verify_child_receipts` are `pub` and take no trust input, so a new caller verifies under whatever key the receipt names (the w3a F1 pattern, with a call boundary between the two steps). |
| F9 | `crates/core/chio-core-types/src/root_authority/verifier_trust.rs:221-231`; `verify.rs:417-426` | `kernel_keys` sign receipts, checkpoints and the export envelope, and `is_checkpoint_key` accepts any kernel key. This is a cross-role union that the w1b roles (`Receipt` and `Checkpoint`) forbid. |
| F10 | `verify.rs:447-476`, `evidence_export.rs:804-809` | `trust_anchor` and `publication_state` describe a classical publication binding (`signer_cert_ref`). A reader can take "trust anchored" for archive-grade. The report must carry `level` so the two cannot be confused. N4b leaves the publication claims as they are, labelled. |

Good on main, kept:

- `VerifierTrust` refuses an empty `kernel_keys` (`verifier_trust.rs:164`) and a key in two roles (`:185-196`).
- The verifier is offline and strict.
- `/v1/receipts/verify` refuses a capability-issuer key as a receipt signer (test `:3083`).

# Author decisions

- **D1. Two cards** (see "Split").
- **D2. A refusal is 422, not 200 with a flag.** HTTP-SUBSTRATE says 200 means "verification completed". Under the new rule a 200 must always carry a level, so a client that checks only status fails closed. A malformed body stays 400.
- **D3. No booleans on the wire.** The derived authorization fact becomes a closed string (`authorizes` / `does-not-authorize`), so no `true` can be misread as "verified".
- **D4. The sidecar routes are trust mode A and can never be archive.** The enum has no `ArchiveVerified` variant there. It is added only together with the two-proof type, and only where a route can carry both proofs.
- **D5. The response digest is the body ref.** It is never a digest of the request bytes or the signature. The two routes carry different `artifact_schema` values. Responses are unsigned and are not evidence.
- **D6. No public signature-level bundle API.** A bundle is archive-verified or refused. A bundle with any uncheckpointed receipt is refused, and the exporter stops at the last sealed head instead of exporting receipts it cannot prove.
- **D7. The import route's trust comes from operator configuration only.** The request member is deleted, with no fallback.
- **D8. Before B1, every bundle is refused.** From the cutover merge until B1 lands, `chio evidence verify/import` and `/v1/evidence/import` refuse everything. That is fail closed, and it is a functional gap that the steward should weigh against the B1 schedule.

# Blocks

- **B-N4-1 (steward; plan level). Where the two-proof type lives.**
  - The offline verifier may reach only `chio-core-types`, `chio-errors`, `chio-kernel-core` and `chio-security-types` (`scripts/check-offline-verifier-deps.py`). It refuses `rusqlite`, async runtimes and HTTP stacks.
  - w2c decision 10 and w3a section 11 put the two-proof type in a `std` crate, w3b in `chio-kernel`. `chio-kernel` is outside that closure, and so is `chio-keyring` (it depends on `rusqlite` and `chio-secure-ipc`: `crates/security/chio-keyring/Cargo.toml:14-24`).
  - Recommendation: split `chio-keyring` into a portable crate (event, state, checkpoint, time, seal verification; no SQLite, no IPC) and the store and IPC crate. Define the artifact-level type once, in a portable crate that depends on that crate and on `chio-kernel-core`. w3b and N4b both import it. Add the crate to the allowlist. That is an amendment to w2a and w3b.
  - Without this decision, N4b's archive path cannot be written without a second constructor.
- **B-N4-2 (WS2; body freeze). The evidence-bundle format and its error codes** (CHIO-PQ-1 section 12 `TODO(pq-code)`): per-role trust file schema version, inclusion proof by receipt body ref, sealed heads, key-log segment.
- **w2a B1.** The seal-delegation id. Every archive success test is held on it.
- **Out of scope, to place.** `chio proof verify` (`chio-proof-room`) shares the exit classes. The Mercury evidence commands also export bundles. Neither was read. If either reports a success that could be read as archive-grade, it needs this rule too, in its wave 5 or wave 6 card.

# Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | Receipts verify under their own schema id and role (`chio.http-receipt.v1`, `chio.receipt.v1`, `Receipt`), and checkpoints under `Checkpoint`. The new digest `chio.http-receipt-body-ref.v1\0` is versioned and recorded at the freeze. N4a reuses `chio.kernel.receipt-body-ref.v1\0` (w3a D8). Leaf kinds are disjoint (N4b test). The response carries `artifact_schema`. |
| 2 | Identity over bodies | `artifact_digest` and `artifact_digests` are body refs, never over signature bytes or request bytes. Hedged test in N4a. No map is keyed by a signature. |
| 3 | Hedged signing | No test compares signatures. `verify_response_digest_is_equal_for_two_signings_of_one_body`. |
| 4 | Constant time, zeroize, no secret in `Debug` | No secret handled: verification only. Key comparisons are over public `KeyId`s. Refusals do not echo keys. |
| 5 | Fail closed | Refusal is 422. An empty set refuses at construction and at startup. Before B1, every bundle is refused. Unknown wire levels or reasons are refused by the closed enums. The import route never falls back to a request-supplied trust file. |
| 6 | Negative test per property | N4a section 7 and N4b section 7 cover each of the six required negatives: ML-DSA-only never archive; a seal over another artifact does not upgrade; anchored after deactivation refused; untrusted key refused; empty set explicit; response bound to the body digest. Rows 20 and 22 use the page's test names. |
| 7 | Illegal states unrepresentable | No `ArchiveVerified` variant on the sidecar. `ArchiveVerifiedBundle` has no public constructor (compile_fail doctests). `IntegrityOnlyCheckpoint` does not convert. Results and refusals are closed enums. The trust set is non-empty by construction. |
| 8 | No TOCTOU | Verification resolves and verifies in one call under the resolved key. The response is built from the verified value only. The trusted set is read once per request. |
| 9 | Replay, downgrade, confused deputy | A response cannot be reused for another receipt or route (digest and schema). Seal stripping is downgraded to a refusal, never to signature-level success. Request-supplied trust is deleted (F5). A capability or receipt key cannot stand in for another role (F9). Responses are unsigned and stated not to be evidence. |

## Steward read (2026-12-12)

Accepted. Author decisions 1 to 7 are confirmed. N4a (the sidecar routes) is released at its wave 4 and wave 6 rows. N4b part 1 (refuse every bundle) is released at its frontier row, and part 2 stays held as written.

- **F5 is fast-tracked** as Phase A card `a8ac` (evidence import under operator-configured trust). N4b part 2 builds on a8ac's operator trust and does not re-solve it.
- **B-N4-1, ruled:** w2a splits the SQLite-free key-log verification out of `chio-keyring` into a new crate, `chio-keylog-verify`: state replay, event and authorization verification, checkpoint and inclusion and consistency proofs, and time. It depends only on `chio-core-types`. `chio-keyring` re-exports nothing from it and calls it. The two-proof type, `ArchiveVerified`, is defined once in `chio-keylog-verify`. It is constructible only by `verify_archive(key_log_proof, sealed_inclusion)`, and it is used by both w3a (kernel) and N4b. `scripts/check-offline-verifier-deps.py` adds `chio-keylog-verify` to its allowlist, and the gate test `offline_verifier_has_no_sqlite_in_its_tree` parses `cargo tree`. This amends w2a (crate split) and w3a section 11 (the type's home).
- **Unplaced commands:** `chio proof verify` (proof-room) and the Mercury bundle exports go to their owner cards in the crate map (w5-sweep or w6-products). Each prints a level from the closed set, never a bare "verified". The rule is added to cutover-wave-items.
