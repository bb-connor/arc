# F2 commerce and finding: body freeze, tranche 2

- **Covers:** freeze-README section 6 rows T2-8 (`chio-commerce/`) and T2-12 (`chio-finding/`, `chio-wire/v1/finding/`, `chio-wire/v1/commerce/`), limited to the 65 candidate ids of this card: the 16 `chio.commerce.*` ids and the 49 `chio.finding.*` ids that have a row in `role-table-registry-dump.txt` (`chio.finding.pool-allocation.v1` is out of scope).
- **Result of scope:** 5 ids are frozen here (section 3). 29 ids belong to another tranche (section 5.1). 5 unsigned bodies survive and 26 ids are deleted (section 5.2). 5 + 29 + 31 = 65.
- **Waves served:** 5 (`crates/platform/chio-control-plane`, `crates/platform/chio-finding-worker`, `crates/platform/chio-finding-market-store-postgres`) and 6 (`crates/products/chio-finding-market-server`, `crates/products/chio-cli`).
- **Owning crates (production signing call):** `chio-control-plane` (TC) for `status-intent-submission`, `voluntary-retraction-receipt`, `operator-purchase-job`; `chio-finding-worker` (FW) for `worker-attested-result`; `chio-finding-market-server` (MS) for `hosted-replication-check`, whose body type is in `chio-finding-market-store-postgres` (PG).
- **Ref read:** arc `origin/main` at `2949907fc5`. Evidence tags: **[V]** read with `git show` or `git grep` in a named folder; **[R]** from a ruling or card in this folder; **[U]** not verified.
- **Status:** Final per author; not yet reviewed by the steward.

Path short forms: TC = `crates/platform/chio-control-plane/src/trust_control`; FW = `crates/platform/chio-finding-worker/src`; PG = `crates/platform/chio-finding-market-store-postgres/src`; MS = `crates/products/chio-finding-market-server/src`; CLI = `crates/products/chio-cli/src/cli/dispatch`; CF = `crates/economy/chio-finding/src`; SAS = `spec/schemas/signed-artifact-schemas.json`.

## 1. Goal

On the freeze branch the five finding ids that a wave 5 or 6 crate signs in production have frozen body and envelope schemas. Each schema is closed, carries no algorithm text and no embedded `PublicKey`, bounds every integer to the JSON-safe range and every array with `maxItems`, and names a body-digest domain that never takes signature bytes. The other 60 candidates are listed with their tranche or with the unsigned-body or deletion ruling; this card changes none of their schemas or roles.

## 2. Branch

`pq/freeze-f2-commerce-finding`, from `project/pq-cutover`, after the freeze-README section 4 shared step (encodings table and example harness). One PR. No Rust, Go, TypeScript or Python source is edited by hand (freeze-README section 1). The Rust changes in section 3 are recorded for the wave 5 control-plane, worker and store cards and the wave 6 market-server card.

## 3. Files and crates

### 3.0 Files touched

All five body schemas are generator-owned: each id has an `artifacts` row in SAS with a `schemaFile` [V SAS lines 1862, 1929, 1983, 2014, 2029]. They change only through `freeze-<n>.json` examples and `overrides` on those rows (freeze-README rule 8).

| Path | Owner | Change |
|---|---|---|
| SAS row `chio.finding.hosted-replication-check.v1` (:1862) | generator input | `overrides` for 3.2 |
| SAS row `chio.finding.operator-purchase-job.v1` (:1929) | generator input | `overrides` that replace the body with 3.6 |
| SAS row `chio.finding.status-intent-submission.v1` (:1983) | generator input | `overrides` for 3.5 |
| SAS row `chio.finding.voluntary-retraction-receipt.v1` (:2014) | generator input | `overrides` for 3.4 |
| SAS row `chio.finding.worker-attested-result.v1` (:2029) | generator input | existing override `/result/diagnostics` (`items: {"type":"object"}`) replaced by the closed item of 3.3; further overrides for 3.3 |
| `chio-wire/v1/finding/{hosted-replication-check,operator-purchase-job,status-intent-submission,voluntary-retraction-receipt,worker-attested-result}.schema.json` | generator output | regenerated, never hand-edited |
| `signed-artifact-examples/<id>/captured-*.json` for the five ids | captured | deleted: they carry Ed25519 hex keys and signatures and cannot validate [U count] |
| `signed-artifact-examples/<id>/freeze-1.json` (5 new) | hand | one valid envelope per id (`{body, signer, signature}`) |
| `signed-artifact-examples/chio.finding.status-intent-submission.v1/freeze-2.json` | hand | the `enforcement` source variant |
| `chio-wire/v1/finding/examples/schemas.json` | hand (new or extended) | stem map for the invalid files of section 7 |
| `chio-wire/v1/finding/examples/invalid/*.json`, `invalid-expectations.json` | hand | one invalid file per pinned `{path, keyword}` in section 7 |
| `chio-wire/v1/finding/status-intent-request.schema.json` | hand, new, unsigned | carrier for 3.5 (moves the source receipt out of the signed body) |

### 3.1 Shared envelope and rules for the five ids

**3.1.1 Envelope.** All five are `SignedExportEnvelope<T>` today (`crates/core/chio-core-types/src/receipt/lineage.rs:456-520` [V]: `{body, signerKey, signature}`, camelCase, `deny_unknown_fields`). Tranche 2 convention 1 applies unchanged: `{ "body": T, "signer": keyId, "signature": signature }`, `additionalProperties: false`, all three required. `signer` is `$ref crypto-encodings.v1.schema.json#/$defs/keyId` (64 lowercase hex [R brief; the `keyId` def is added by the shared step, it is not on `origin/pq/a3` V]). `signature` is `$ref ...#/$defs/signature`. `signerKey` is deleted. The verifier resolves `signer` through its pinned `RoleKeyResolver` for the id's role and refuses an unknown id. The signature is wrapper v2 over the canonical body under `T::SCHEMA_ID`.

**3.1.2 `keys` placement.** None of the five needs a key to travel. Every verifier already has the signer key pinned in its profile (sections 3.2 to 3.6 name the pin). No `keys` side table is added.

**3.1.3 Identity.** Each id has one body-digest domain, `"chio.finding.<artifact>.body-digest.v1"` || 0x00, and its identity is SHA-256 of that domain followed by the RFC 8785 canonical body. No identity in the five takes signature bytes; section "Findings on main" lists the sites on main that do and their fixes.

**3.1.4 Bounds.** Integers: `minimum 0`, `maximum 9007199254740991`, unless the code is tighter (named per row). Strings: ids and names `maxLength 256`, URLs 2048, free text 4096. Digests: `pattern ^[0-9a-f]{64}$`. No float member exists in any of the five bodies [V].

**3.1.5 Generated wire types.** The Rust types are generated by typify (=0.4.3) from the schemas. Every generated object carries `deny_unknown_fields`. The hand-written Rust types that hold a `Signature` (the five `SignedExportEnvelope<T>` instantiations and `FindingOperatorPurchaseJob` after 3.6) get `static_assertions::assert_not_impl_any!(T: Hash, Ord, PartialOrd)` in the owning crate's test module. typify drops `if`/`then`; no rule in this card uses a conditional, so the codegen carries every rule.

### 3.2 `chio.finding.hosted-replication-check.v1`

**(a) Id and role.** `AttestationAuthority` (S-2). Production signer on main: MS `main.rs:376-391` (`SignedExportEnvelope::sign_with_backend`), key loaded at `main.rs:215-217` as hosted signing role `AuthorityStatus`. Production verifier: PG `replication.rs:502` `append_replication_check`, signature check `replication.rs:1119`, called at MS `main.rs:393-397`.

**(b) Body `HostedReplicationCheckBody`** (PG `replication.rs:129-143` [V], `deny_unknown_fields` at :130).

| Member | JSON type | Bound | Req | Change from main | Cited |
|---|---|---|---|---|---|
| `schema` | string | `const` the id | yes | const added | :132 |
| `tenantId` | string | 1..256 | yes | maxLength added | :133 |
| `sourceAuthority` | string | `enum ["sqlite","postgres"]` | yes | enum added (generated schema has plain `string` [V]) | :134, enum :26-29 |
| `authorityEpoch` | integer | 0..2^53-1 | yes | bound | :135 |
| `throughSequence` | integer | 0..2^53-1 | yes | bound | :136 |
| `sourceProjectionSha256` | string | 64-hex | yes | pattern | :137 |
| `targetProjectionSha256` | string | 64-hex | yes | pattern | :138 |
| `lagSeconds` | integer | 0..2^53-1 | yes | bound | :139 |
| `projectionDifferenceCount` | integer | 0..2^53-1 | yes | bound | :140 |
| `securityCounterCount` | integer | 0..2^53-1 | yes | bound | :141 |
| `checkedAt` | integer | 0..2^53-1 | yes | bound | :142 |

`additionalProperties: false`. The serde casing of `HostedMarketAuthority` is read from the generated schema, which has no enum; the two values above are the variant names lower-cased [U serde attribute at :24-25].

**(c) `keys`.** None. The verifier pins the key passed by the caller.

**(d) Identity.** `"chio.finding.hosted-replication-check.body-digest.v1"` || 0x00 || canonical body. PG `replication.rs:544-545` currently hashes the signed envelope. Replace with the canonical unsigned body digest and verify that re-signing preserves identity.

**(e) Binding members.**
- Audience: absent. The check is written to the same tenant's store by the same service; `tenantId` scopes it.
- Purpose: the schema id.
- Subject KeyId: absent. The signer is a service key, not a party.
- Expiry: absent. `checkedAt` carries freshness; the reader decides the window [U reader].
- Sequence: present as (`authorityEpoch`, `throughSequence`).

**(f) Wire type.** Generated `HostedReplicationCheckBody` with `deny_unknown_fields`; `SignedHostedReplicationCheck` gets `assert_not_impl_any!(Hash, Ord, PartialOrd)`.

**(g) Negative tests.** `replication_check_refuses_unknown_member`, `replication_check_refuses_unknown_source_authority`, `replication_check_refuses_epoch_above_2_53`, `replication_check_refuses_signer_not_pinned`, `replication_check_refuses_signer_key_member` (old `signerKey` shape).

### 3.3 `chio.finding.worker-attested-result.v1`

**(a) Id and role.** `AttestationAuthority` (S-2). Production signer on main: FW `executor.rs:468` (`sign_attested_result`, FW `protocol.rs:746-752`), key loaded by `TC/finding_hosted_profile.rs:589` as hosted signing role `Worker`, reached from `crates/products/chio-finding-worker/src/main.rs:135-136` [V]. Production verifier: FW `executor.rs:477` (`verify_attested_result`, `protocol.rs:754-770`) [V]. A consumer after the producer's own check was not found [U]; see Findings F11.

**(b) Body `FindingWorkerAttestedResult`** (FW `protocol.rs:665-680`, `deny_unknown_fields` :666).

| Member | JSON type | Bound | Req | Change from main | Cited |
|---|---|---|---|---|---|
| `schema` | string | const | yes | const | :668 |
| `tenantId` | string | 1..256 | yes | maxLength | :669 |
| `jobId` | string | 1..256 | yes | maxLength | :670 |
| `requestSha256` | string | 64-hex | yes | pattern | :671 |
| `guestResultSha256` | string | 64-hex | yes | pattern; description names the domain change below | :672 |
| `workerBinarySha256`, `firecrackerSha256`, `jailerSha256`, `kernelSha256`, `rootfsSha256` | string | 64-hex each | yes | pattern | :673-677 |
| `completedAtUnixSecs` | integer | 1..2^53-1 | yes | bound (code refuses 0, :739) | :678 |
| `result` | object `FindingWorkerResult` | closed | yes | see below | :679 |

`result` (`protocol.rs:569-582`, `deny_unknown_fields` :570): `schema` const `chio.finding.worker-result.v1` (:12); `tenantId`, `jobId` 1..256; `requestSha256` 64-hex; `classification` enum `succeeded|policy_denied|command_failed|resource_exhausted|timed_out` (:479-485); `findingArtifactSha256` 64-hex or null; `outputArtifacts` array `maxItems 256` (`MAX_OUTPUT_ARTIFACTS` :65) of `{name 1..256 [U exact cap in validate_artifacts], sha256 64-hex, sizeBytes 0..2^53-1}` (:157-161); `diagnostics` array `maxItems 64` (`MAX_DIAGNOSTICS` :66) of `{code 1..128 (:597), message 0..1024 (MAX_DIAGNOSTIC_BYTES :67)}` (:501-504); `guestEnforcement` (:523-536): `schema` const `FINDING_WORKER_GUEST_ENFORCEMENT_SCHEMA` (:14) [U value on :15], `processBoundary` enum `cgroup_v2`, `processLimit`, `processLimitHits`, `openFilesSoftLimit`, `openFilesHardLimit`, `openFilesLimitHits` integers 0..4294967295 (u32), `processLimitProbePassed`, `openFilesLimitProbePassed` boolean, `openFilesBoundary` enum `rlimit_nofile`; `resourceUsage` (:487-497): five u64 members 0..2^53-1, `processPeak` and `openFilesPeak` 0..4294967295. Every nested object `additionalProperties: false`. Change from main: the SAS override at :2029 that opens `diagnostics` items is replaced by the closed item.

**(c) `keys`.** None. The verifier is the executor that holds the worker signer (`executor.rs:473-477`).

**(d) Identity.** `"chio.finding.worker-attested-result.body-digest.v1"` || 0x00 || canonical body. The inner `guestResultSha256` stays SHA-256 over the canonical `result` (`protocol.rs:713-714`, `:743-745`): the result holds no signature, so rule 5 is met; the description names it "SHA-256 of the RFC 8785 canonical `result` member, no domain prefix (kept: the guest computes it and holds no Chio domain table)". [Author choice; the steward may require a domain, S-5.]

**(e) Binding members.**
- Audience: absent. The result binds to the request by `requestSha256`, and the request names the tenant and job.
- Purpose: the schema id.
- Subject KeyId: absent. The signer is the worker host key.
- Expiry: present as a check, not a member: `completedAtUnixSecs <= request.deadline_unix_secs` (`protocol.rs:739-740`).
- Sequence: absent. One result per `jobId`; replay of a result for another job fails the `jobId` and `requestSha256` equality (`:731-734`).

**(f) Wire type.** Generated types for the result tree with `deny_unknown_fields`; `SignedFindingWorkerResult` gets `assert_not_impl_any!`. The hand Rust type keeps `validate_for` (`:726-750`) as the place for the cross-member rules typify cannot carry (artifact present iff succeeded, usage within limits).

**(g) Negative tests.** `worker_result_refuses_open_diagnostic_item`, `worker_result_refuses_257_output_artifacts`, `worker_result_refuses_65_diagnostics`, `worker_result_refuses_process_peak_above_u32`, `worker_result_refuses_signer_not_pinned`, `worker_result_refuses_other_job_request_digest`.

### 3.4 `chio.finding.voluntary-retraction-receipt.v1`

**(a) Id and role.** Role row: Subject. Production signer: TC `finding_status_handlers.rs:202-212` with the seller keypair, inside `build_operator_voluntary_retraction` (:184), re-exported at `TC.rs:421` and called by `CLI/finding/operator.rs:453` [V]. Production verifier: TC `finding_status_handlers.rs:497-515`, reached from the HTTP ingress at :820. Key holder: the seller's own key. Subject is correct.

**(b) Body `FindingVoluntaryRetractionReceipt`** (TC `finding_status_handlers.rs:37-46`, `rename_all = "snake_case"`, `deny_unknown_fields` :38).

| Member | JSON type | Bound | Req | Change from main | Cited |
|---|---|---|---|---|---|
| `schema` | string | const | yes | const | :40 |
| `feed_id` | string | 1..256 | yes | maxLength | :41 |
| `key_domain_nonce` | integer | 0..2^53-1 | yes | bound | :42 |
| `finding_id` | string | 64-hex | yes | pattern (code requires 64 lowercase hex, :196, :240-251) | :43 |
| `source_authority_id` | string | `keyId` | yes | **redefined**: the seller's KeyId, not the seller `PublicKey` hex (`:199`) | :44 |
| `issued_at` | integer | 0..2^53-1 | yes | bound | :45 |

Snake case is kept (section 6).

**(c) `keys`.** None. After this card the verifier resolves the seller key from the retained Finding's issuer, which the route already reloads (comment at :180-183), and checks `signer == source_authority_id`.

**(d) Identity.** `"chio.finding.voluntary-retraction-receipt.body-digest.v1"` || 0x00 || canonical body. `source_receipt_sha256` in 3.5 is this digest (fixes F2).

**(e) Binding members.**
- Audience: present as `feed_id` (the status feed that must include the retraction).
- Purpose: the schema id.
- Subject KeyId: present as `source_authority_id`, equal to the envelope `signer`.
- Expiry: absent. The operator's `inclusion_deadline` (3.5) bounds the use; a retraction does not expire.
- Sequence: absent. A retraction is idempotent per (`feed_id`, `finding_id`); `key_domain_nonce` is the feed's domain constant (`FINDING_STATUS_KEY_DOMAIN_NONCE`), not a counter [V :204].

**(f) Wire type.** Generated body with `deny_unknown_fields`; the envelope type gets `assert_not_impl_any!`.

**(g) Negative tests.** `retraction_receipt_refuses_public_key_text_as_source_authority`, `retraction_receipt_refuses_signer_not_finding_issuer`, `retraction_receipt_refuses_uppercase_finding_id`, `retraction_receipt_refuses_unknown_member`.

### 3.5 `chio.finding.status-intent-submission.v1`

**(a) Id and role.** `Revocation` (S-2). Production signer on main: TC `finding_status_handlers.rs:236-237` with the configured status-feed operator key (pin check :192-197), same call chain as 3.4. Production verifier: TC `:490` (`verify_pinned_envelope` against the operator pin), ingress `:255` and `:820`. Key holder: the status-feed operator service key.

**(b) Body `FindingStatusIntentSubmission`** (TC `:69-85`, snake_case, `deny_unknown_fields` :70).

| Member | JSON type | Bound | Req | Change from main | Cited |
|---|---|---|---|---|---|
| `schema` | string | const | yes | const | :72 |
| `intent_id` | string | 64-hex | yes | **redefined** (F3): SHA-256(`"chio.finding.status-intent-id.v2"` \|\| 0x00 \|\| canonical preimage), preimage as `:158-170` less its `domain` member | :73 |
| `feed_id` | string | 1..256 | yes | maxLength | :74 |
| `key_domain_nonce` | integer | 0..2^53-1 | yes | bound | :75 |
| `finding_id` | string | 64-hex | yes | pattern | :76 |
| `source` | string | `enum ["voluntary","enforcement"]` | yes | none | :77, :32-35 |
| `source_authority_id` | string | `keyId` | yes | **redefined** as KeyId (3.4) | :78 |
| `source_receipt_sha256` | string | 64-hex | yes | **redefined** (F2): the 3.4 body digest, not SHA-256 of the whole signed envelope | :79 |
| `source_receipt` | | | | **deleted from the body** (F4); travels in the unsigned carrier below | :80 |
| `operator_id` | string | 1..256 | yes | maxLength | :81 |
| `operator_key_epoch` | integer | 0..2^53-1 | yes | bound | :82 |
| `issued_at` | integer | 0..2^53-1 | yes | bound | :83 |
| `inclusion_deadline` | integer | 0..2^53-1 | yes | bound | :84 |

New unsigned carrier `chio-wire/v1/finding/status-intent-request.schema.json`: `{ "submission": <3.5 envelope>, "source_receipt": <3.4 envelope> }`, `additionalProperties: false`, both required, whole request still capped at `FINDING_STATUS_INTENT_MAX_BODY_BYTES` (256 KiB, :22). The CLI writes this carrier (`CLI/finding/operator.rs:453`), `strict_intent_ingress` (:255) parses it, and the check at :497-529 compares `source_receipt_sha256` with the receipt's body digest.

**(c) `keys`.** None. The operator key is pinned (`market.status_feed_operator.authority`, :192-197); the seller key is resolved as in 3.4.

**(d) Identity.** Body digest `"chio.finding.status-intent-submission.body-digest.v1"` || 0x00 || canonical body. With `source_receipt` out of the body, the digest takes no signature bytes. `intent_id` stays the dedup key.

**(e) Binding members.**
- Audience: present as `feed_id`.
- Purpose: schema id plus `source`. The HTTP route refuses `enforcement` (comment :63-67).
- Subject KeyId: present as `source_authority_id`.
- Expiry: present as `inclusion_deadline`.
- Sequence: present as `operator_key_epoch`; replay is closed by `intent_id` dedup in the outbox [U store key].

**(f) Wire type.** Generated body and carrier with `deny_unknown_fields`; `assert_not_impl_any!` on the envelope and the carrier.

**(g) Negative tests.** `status_intent_refuses_embedded_source_receipt` (old shape), `status_intent_refuses_envelope_digest_as_source_receipt_sha256`, `status_intent_refuses_intent_id_v1_preimage`, `status_intent_refuses_enforcement_at_http_route`, `status_intent_refuses_signer_not_operator_pin`, `status_intent_refuses_deadline_above_2_53`.

### 3.6 `chio.finding.operator-purchase-job.v1`

**(a) Id and role.** Role row: Subject. Production signer: TC `finding_operator_purchase.rs:850-853`, calling `sign_buyer_ask` (TC `finding_purchase_coordinator.rs:76-84`) with the operator-installed buyer credential key (`FindingOperatorBuyerCredential`, `finding_operator_purchase.rs:88`). Production verifier: `finding_operator_purchase.rs:664-675` and `:889` [V], via `verify_buyer_ask` (`finding_purchase_coordinator.rs:87-99`). Key holder: the buyer's key, held in custody by the operator (S-2).

**What main signs.** The id is used as a signing domain (`FINDING_BUYER_ASK_SIGNATURE_SCHEMA`, `finding_purchase_coordinator.rs:73`) over the open-market `AskResponse` body (`crates/economy/chio-open-market/src/bidding.rs:174-188`). The generated schema for this id is that `AskResponse` shape [V `chio-wire/v1/finding/operator-purchase-job.schema.json`], including a full `CapabilityToken` with its `signature`. The stored job (`FindingOperatorPurchaseJob`, `finding_operator_purchase.rs:75-85`) is unsigned and carries the buyer signature as hex text (`:852`).

**Decision.** The id gets its own body, so it no longer re-signs a foreign, signature-holding type (F6, F7):

**00:47 ET review hold.** The following candidate alone cannot authorize a debit. Reconcile the [S-3 evidence proposal](../s3-purchase-evidence-proposal.md) before freezing versions or fields. Preserve separate buyer acceptance and payer mandate even for one principal.

**(b) Body `FindingBuyerAskAcceptance`** (new, TC; generated from SAS overrides on row :1929).

| Member | JSON type | Bound | Req | Change from main | Cited |
|---|---|---|---|---|---|
| `schema` | string | const the id | yes | new | |
| `principalId` | string | 1..256 | yes | new (from job :79) | :79 |
| `requestSha256` | string | 64-hex | yes | new (from job :80) | :80 |
| `listingId` | string | 1..256 | yes | new (from ask `listing_id`) | `bidding.rs:178` |
| `bidBodyDigest` | string | 64-hex | yes | new: body digest of the signed bid under the open-market bid domain [U name, open-market card] | job :82 |
| `askBodyDigest` | string | 64-hex | yes | new: body digest of the signed ask under the open-market ask domain [U name] | job :83 |
| `preparedAt` | integer | 0..2^53-1 | yes | new (equals `bid.body.issued_at`, :667) | :81 |
| `expiresAt` | integer | 0..2^53-1 | yes | new (equals ask `expires_at`) | `bidding.rs:187` |

The stored job record becomes `{schema, principalId, requestSha256, preparedAt, bid, ask, buyerAcceptance}` where `buyerAcceptance` is the 3.1.1 envelope over this body, and `buyerSignature` (hex) is deleted. The job record stays unsigned and is not a wire schema [U whether a schema file exists for it; none found under `chio-wire/v1/finding/`].

**(c) `keys`.** None. The verifier resolves the buyer KeyId from the installed credential for `principalId`, and checks it equals the bid's `signer`.

**(d) Identity.** `"chio.finding.operator-purchase-job.body-digest.v1"` || 0x00 || canonical body. No member takes signature bytes; the two digests are body digests.

**(e) Binding members.**
- Audience: present as `listingId` (the listing whose seller minted the ask).
- Purpose: the schema id.
- Subject KeyId: the envelope `signer` is the buyer; it must equal the bid's `signer`. No separate subject member.
- Expiry: present as `expiresAt`.
- Sequence: absent. One job per (`principalId`, `requestSha256`); `put_purchase_job` is keyed by request id (`:866-872`).

**(f) Wire type.** Generated body with `deny_unknown_fields`; the acceptance envelope and the job record get `assert_not_impl_any!`.

**(g) Negative tests.** `buyer_acceptance_refuses_ask_body_as_signed_body` (old shape), `buyer_acceptance_refuses_hex_buyer_signature`, `buyer_acceptance_refuses_signer_not_bid_signer`, `buyer_acceptance_refuses_ask_digest_mismatch`, `buyer_acceptance_refuses_expired`, `buyer_acceptance_refuses_unknown_member`.

## 4. Plan corrections

- **Convention 5 versus the library ids.** Convention 5 makes the owner the crate with the production signing call. For 20 or more `chio.finding.*` ids that call is in TC (wave 5), but the body type, sign helpers and first verifier are in CF (`crates/economy/chio-finding`, wave 2). freeze-README section 6 puts a family "in the tranche before the first wave that signs or verifies it", which is wave 2. This card follows section 6 and lists them as OTHER TRANCHE (5.1). Steward to confirm (S-1).
- **T2-12 split.** freeze-README section 6 recommends splitting T2-12 by crate owner. This card is one such split (TC, FW, PG, MS finding ids).
- **D5** touches none of the five ids. It concerns `chio.registry.listing.v1`, `market-fee-schedule`, `market-penalty` (`role-table-ruled.md:178-180, 344-346` [R]). Of this card's candidates only `chio.finding.admission.v1` is a venue-key artifact; it is OTHER TRANCHE.
- **finalized-bond-snapshot** (T2-8 known item): OTHER TRANCHE. Body in CF `finalized_bond_snapshot.rs:100`; consumed by `crates/economy/chio-settle/src/finding_enforcement/verify.rs:323`; no production signer found in TC, products or PG [V grep, none]. Its registry members belong to the T2-8 settle card.

## 5. Dependencies and overlaps

- Merge after the freeze-README section 4 shared step and after w1b (`KNOWN_SIGNED_ARTIFACT_SCHEMAS`, role table).
- The open-market card (other tranche) owns `AskResponse` and `BidRequest` and their body-digest domains, which 3.6 references by name [U name]. If it lands later, 3.6's two digest descriptions carry "[open-market domain]" until it merges.
- The capability card (T2-6) owns the `CapabilityToken` inside `AskResponse`.
- Wave 5 control-plane card implements 3.4 to 3.6; wave 5 worker card implements 3.3; wave 5 store card and wave 6 market-server card implement 3.2.

### 5.1 OTHER TRANCHE (29 ids; body type in an economy, trust, kernel or core crate)

| Id | Body crate | Production sign site(s) |
|---|---|---|
| `chio.finding.v1` | CF `validate.rs:347` (`sign_finding`) | TC `finding_verified_fix.rs:1005` |
| `chio.finding.admission.v1` | CF `admission.rs:149` | TC `finding_verified_fix.rs:686` (venue key) |
| `chio.finding.market-terms.v1` | CF `terms.rs:157` | TC `finding_verified_fix.rs:1097` |
| `chio.finding.seller-authorization.v1` | CF `authorization.rs:80` | TC `finding_verified_fix.rs:1133` |
| `chio.finding.bond-backing.v1` | CF `backing.rs:97` | TC `finding_verified_fix.rs:1187` (collateral key) |
| `chio.finding.challenge-verifier-profile.v1` | CF `profile.rs` | TC `finding_verified_fix.rs:957` (governance root) |
| `chio.finding.authority-status.v1` | CF `key_revocation.rs:75` | TC `finding_verified_fix.rs:1443`, `finding_operator_status.rs:58`; CLI `finding/verified_fix.rs:1128`, `finding/verify.rs:945` |
| `chio.finding.key-revocation.v1` | CF `key_revocation.rs:58` | none found [U] |
| `chio.finding.challenge.v1` | CF `challenge.rs:544` | CLI `finding/challenge.rs:388` |
| `chio.finding.challenge-outcome.v1` | CF `challenge_outcome.rs:400` | TC `finding_challenge_coordinator/evaluation.rs:224` |
| `chio.finding.challenge-enforcement.v1` | CF `challenge_enforcement.rs:163` | TC `.../enforcement_settlement.rs:347`, `.../finalization.rs:142` |
| `chio.finding.purchase-record.v1` | CF `purchase_record.rs:69` | TC `finding_purchase_coordinator.rs:1618` |
| `chio.finding.failed-delivery.v1` | CF `failed_delivery.rs:77` | TC `finding_purchase_coordinator.rs:1810` |
| `chio.finding.status-epoch.v1` | CF `status.rs:105` | TC `finding_status_publisher.rs:199`; CLI `finding/verify.rs:933` |
| `chio.finding.audit-epoch.v1` | CF `audit_epoch.rs:151` | none found in TC or products [U] |
| `chio.finding.audit-seed-witness.v1` | CF `audit_epoch.rs:91-109` | none found [U] |
| `chio.finding.audit-report.v1` | CF `audit_report.rs:61` | none found [U] |
| `chio.finding.audit-round-authorization.v1` | CF `audit_round_authorization.rs` | none found [U] |
| `chio.finding.finalized-bond-snapshot.v1` | CF `finalized_bond_snapshot.rs:100` | none found [U] |
| `chio.finding.claim-allocation.v1` | CF `hosted.rs:65` | built in PG `domain.rs:1184`, signed only in tests [U] |
| `chio.finding.purchase-result.v1` | CF `hosted.rs:167` | built TC `finding_operator_purchase.rs:969, 1015, 1480`; signing not confirmed [U] |
| `chio.finding.verified-fix-submission.v1` | CF `hosted.rs:248` | built PG `domain.rs:1249`, tests only [U] |
| `chio.finding.voluntary-retraction.v1` | CF `hosted.rs:284` | built PG `domain.rs:1264`, tests only [U] |
| `chio.finding.liability.v1` | CF `hosted.rs:340` | built PG `domain.rs:1303`, tests only [U] |
| `chio.finding.verifier-report.v1` | CF `report.rs:205` | `chio-finding-verifier` `verify.rs:2027` [R summary; crate path U] |
| `chio.finding.bond-store-snapshot.v1` | `chio-finding-verifier` `verify.rs:64, 162` | same [U] |
| `chio.finding.current-listing-assertion.v1` | `chio-open-market` `finding_pheromone.rs:36` | [U] |
| `chio.finding.anchor-checkpoint-publication.v1` | `chio-settle` `finding_enforcement/plan.rs:41` | TC `finding_operator_status.rs:79` [U] |
| `chio.finding.pool-debit-authorization.v1` | `chio-kernel` `finding_pool.rs:29` | kernel [U] |

The rows marked "none found" or "tests only" may turn out to be D1 or D2 when their tranche checks them.

### 5.2 Excluded from wrapper freeze (5 unsigned bodies and 26 deletions)

Apply `../deleted-id-reachability.md` and Step 1 before removing code. The five unsigned rows are present at `4a714068aa`. The other 26 are removal targets, not evidence of completed deletion.

**Commerce, unsigned-body (5):** `order-context`, `event-log`, `mandate-allowance-ledger`, `protocol-payload`, `order-passport`. Each is a digest-bound body with no signing call; `order-passport` is built as a report at `crates/platform/chio-commerce-order/src/lib.rs:185` [V]. Keep the body schemas. Refuse each id at every signing entry point and as signed evidence.

**Commerce, D2 (8):** `payment-lifecycle` (verify `chio-commerce-order/src/payment.rs:172-201`), `provider-passport`, `reputation-snapshot`, `federation-trust-bundle` (verify `provider.rs:261`), `provider-discovery-snapshot`, `provider-selection-report`, `sla-commitment`, `sla-performance-report` (verify `chio-trust-market-context/src/lib.rs:117-147`, `evidence.rs:308`). All verified in production through `verify_commerce_order` (`lib.rs:66`) from `chio proof verify` (`CLI/proof.rs:1228`); all signed only by fixtures (`CLI/proof/fixture.rs:5208-5241`).

**Commerce, D1 (3):** `reservation-receipt`, `escrow-acceptance`, `settlement-packet`. Signer `escrow::accept` (`escrow.rs:417`, sign :464) and `release` (:498), and the verifiers at :658-661, :722, :834, have no production caller in TC or CLI [V grep].

**Finding hosted store, D1 (12):** `hosted-journal-checkpoint`, `hosted-archive-manifest`, `hosted-legal-hold`, `hosted-restore-verification`, `hosted-quota-alert`, `hosted-gc-receipt` (appenders PG `retention.rs:250, 464, 596, 690, 752, 797`); `hosted-principal-lifecycle` (PG `auth.rs:91`); `hosted.aggregate-checkpoint` (PG `checkpoints.rs:44`); `hosted-sqlite-import-batch` (PG `import.rs:118`; signed only in tests, `import.rs:176, 191, 258`); `hosted-replication-event` and `hosted-principal-replication-event` (PG `replication.rs:324, 426`, called only from `import.rs:139, 146`); `hosted-authority-transition` (PG `replication.rs:763`). No caller of any of these functions in `crates/products`, TC or `chio-finding-hosted-edge` [V grep per folder]. Each verifies inside a function nobody calls, and nothing signs.

**Finding, D1 (1):** `hosted-api-key-lifecycle`. Signer `HostedApiKeyManager` (`crates/platform/chio-finding-hosted-edge/src/lifecycle.rs:165-171`) is built only at `lifecycle.rs:480, 519` [U whether both are test code]; no construction in products or TC [V grep].

**Finding, D2 (2):** `hosted-canary-observation`: verified at TC `finding_hosted_profile.rs:673-686, 1208-1215` and read by `CLI/finding/hosted.rs:25`; signed only at `:1677, :1700`, inside `#[cfg(test)] mod tests` from `:1420` [V]. `worker-capability`: verified at FW `protocol.rs:406, 438`; signed only at `protocol.rs:888`, inside tests from `:823`; no `sign_job_capability` call in products or TC [V]. If a production issuer exists elsewhere, the worker card must say where [U].

## 6. Must not change

- Snake-case member names of 3.4 and 3.5 (TC `:38`, `:70`). The family elsewhere is camelCase; the freeze does not rename members it does not otherwise change.
- The cross-member rules of the worker result (`protocol.rs:584-650`, `:726-750`): they stay in Rust.
- The HTTP refusal of `enforcement` intents (TC comment `:63-67`).
- The replication-check refusal of a tenant whose authority state does not accept mutations (MS `main.rs:358-366`).
- `AskResponse`, `BidRequest` and `CapabilityToken` schemas: other cards.
- Every OTHER TRANCHE and excluded schema and role row.

## 7. Tests

**Rust (recorded for the wave cards; names from sections 3.2 to 3.6 (g)).** Plus, in each owning crate: `signed_<artifact>_is_not_hash_or_ord` (`assert_not_impl_any!`), and `<artifact>_body_digest_ignores_signature` (two hedged signatures over one body give one body digest).

**Role tests** in w1b `tests/role_signer.rs`: for each of the five ids, `role_signer_signs_<artifact>_under_its_row_role` and `role_signer_refuses_<artifact>_under_other_role`, using S-2. Exercise all 39 wrong roles per id against the 40-role target including EconomicAnchor. For the two `AttestationAuthority` ids, also swap checker and worker keys and try an unrelated worker pin. Require refusal despite the shared role. Test `finding_worker_without_an_enrolled_attestation_seed_refuses_to_start`.

**Schema examples** (section 4 harness, `chio-wire/v1/finding/examples/invalid/`, pinned `{path, keyword}`):
- `replication-check-signer-key.json` (`/`, `additionalProperties`)
- `replication-check-bad-authority.json` (`/body/sourceAuthority`, `enum`)
- `replication-check-epoch-max.json` (`/body/authorityEpoch`, `maximum`)
- `worker-result-open-diagnostic.json` (`/body/result/diagnostics/0`, `additionalProperties`)
- `worker-result-65-diagnostics.json` (`/body/result/diagnostics`, `maxItems`)
- `worker-result-process-peak.json` (`/body/result/resourceUsage/processPeak`, `maximum`)
- `retraction-receipt-public-key-authority.json` (`/body/source_authority_id`, `pattern`)
- `status-intent-embedded-receipt.json` (`/body`, `additionalProperties`)
- `status-intent-bad-source.json` (`/body/source`, `enum`)
- `status-intent-request-missing-receipt.json` (`/`, `required`)
- `buyer-acceptance-ask-body.json` (`/body`, `additionalProperties`)
- `buyer-acceptance-hex-signature.json` (`/signature`, `minLength`)

Tests deleted: none.

## 8. Acceptance evidence

The freeze-README section 5 commands, in order, each exiting 0; `--check` prints nothing. Then these greps on the freeze branch must print nothing:

```sh
F=spec/schemas/chio-wire/v1/finding
S="$F/hosted-replication-check.schema.json $F/worker-attested-result.schema.json $F/status-intent-submission.schema.json $F/voluntary-retraction-receipt.schema.json $F/operator-purchase-job.schema.json $F/status-intent-request.schema.json"
grep -n -E '"(signerKey|algorithm|alg|suite|publicKey)"' $S
grep -n '"type": "number"' $S
grep -n '"additionalProperties": true' $S
grep -n -E 'tokenOffer|buyerSignature|source_receipt"' $F/operator-purchase-job.schema.json $F/status-intent-submission.schema.json
python3 - $S <<'EOF'
import json,sys
def walk(n,p):
    if isinstance(n,dict):
        if n.get("type")=="object" and n.get("additionalProperties") is not False: print(p,"open object")
        if n.get("type")=="array" and "maxItems" not in n: print(p,"array without maxItems")
        if n.get("type")=="integer" and "maximum" not in n: print(p,"integer without maximum")
        for k,v in n.items(): walk(v,p+"/"+k)
    elif isinstance(n,list):
        for i,v in enumerate(n): walk(v,p+"/"+str(i))
for f in sys.argv[1:]: walk(json.load(open(f)),f)
EOF
```

## 9. Unverified

- `keyId` def in `crypto-encodings.v1.schema.json`: from the brief; not on `origin/pq/a3` [V absent].
- `HostedMarketAuthority` serde casing (PG `replication.rs:24-25`) and the PG table key for replication checks.
- `FINDING_WORKER_GUEST_ENFORCEMENT_SCHEMA` value (FW `protocol.rs:15`) and the artifact name cap in `validate_artifacts`.
- Any consumer of `SignedFindingWorkerResult` after the executor's own check.
- Whether `lifecycle.rs:480, 519` are test code.
- Open-market body-digest domain names used in 3.6.
- The count of captured examples per id under `signed-artifact-examples/`.
- Sign sites marked [U] in 5.1.

## Findings on main

- **F1. Seller receipt verified under its own embedded key.** TC `finding_status_handlers.rs:510` verifies `source` under `source.signer_key`; the only binding is hex equality with `source_authority_id` (:503). Fix: 3.4 (c), resolve the seller from the retained Finding.
- **F2. Digest over a signed envelope.** `source_receipt_sha256` is `signed_envelope_sha256` (CF `envelope.rs:24-28`: SHA-256 of the canonical envelope, signature included), set at TC `:215` and checked at `:516`. With hedged signing a re-signed receipt gets a new digest. Fix: the 3.4 body digest. The same helper is used across TC (`finding_operator_bundle.rs:178-214`, `finding_operator_filing_resolver.rs:189-191, 331-338, 372`, `enforcement_settlement.rs:705`) and CLI (`finding/challenge.rs:488`): the CF owner card must redefine `signed_envelope_sha256` as a body digest.
- **F3. Domain as a JSON member.** `compute_intent_id` (TC `:157-177`) hashes canonical JSON with `domain` as a field. Fix: `"chio.finding.status-intent-id.v2"` || 0x00 prefix (3.5).
- **F4. Signed body embeds a signed envelope.** `source_receipt` (TC `:80`) puts the seller's signature inside the operator's signed body, so any digest of that body covers signature bytes. Fix: move it to the unsigned carrier (3.5).
- **F5. Bid and ask verified under their own embedded keys.** TC `finding_operator_purchase.rs:668-669` checks `job.bid.verify_signature(&job.bid.signer_key)` and the same for `ask`; the buyer signature is then checked under the bid's own key (:670-674). Fix: resolve the buyer from the installed credential and the seller from the listing, then compare KeyIds (3.6 (c)).
- **F6. Schema id reused as a signing domain over a foreign body; hex signature text.** `FINDING_BUYER_ASK_SIGNATURE_SCHEMA` equals the job id (`finding_purchase_coordinator.rs:73`) and signs `AskResponse` (:76-84); the job stores `to_hex()` (`finding_operator_purchase.rs:852`). Fix: 3.6.
- **F7. `AskResponse` is not closed and holds a signature.** `bidding.rs:174-175` has no `deny_unknown_fields`, and `token_offer` (:185) is a signed `CapabilityToken`. Fix: open-market card; 3.6 stops signing it here.
- **F8. Replication check verified under the key that just signed it.** MS `main.rs:393-397` passes `signer.public_key()` as the expected signer to PG `replication.rs:502`, which checks at `:1119`. The check cannot fail on a wrong key. Fix: the store resolves the signer through its pinned resolver.
- **F9. Replication check attests nothing about a target.** MS `main.rs:381-385` sets `targetProjectionSha256` to the source digest and `lagSeconds`, `projectionDifferenceCount`, `securityCounterCount` to 0. Lead W6, 23:43 ET. Require independent target measurements or refuse attestation. Test `replication_refuses_missing_target_measurements` and `resigning_replication_check_preserves_identity`.
- **F10. One hosted key for two artifacts.** The replication check is signed with the hosted `AuthorityStatus` key (MS `main.rs:215-217`), which also signs `authority-status` (TC `finding_verified_fix.rs:1443` [U same key]). Fix: separate role and key per S-2.
- **F11. Worker result checked only by its producer.** FW `executor.rs:468-477` signs then verifies with the same backend's key. Fix: the consumer of the result verifies under its pin [U consumer].
- **F12. Open generated item.** SAS `:2029` override sets `/result/diagnostics` items to `{"type":"object"}`. Fix: 3.3.
- **F13. Enum emitted as string.** Generated `hosted-replication-check.schema.json` types `sourceAuthority` as `string`. Fix: 3.2 override.
- **F14. Ed25519 pins in verifiers.** CF `envelope.rs:31-39` (`verify_pinned_envelope`), `chio-finding-hosted-edge/src/lifecycle.rs` (`verify_signed_hosted_api_key_lifecycle_event`, `SigningAlgorithm::Ed25519` check), TC `finding_hosted_profile.rs:1212`. Fix: the wave cards delete the algorithm checks with the key type.
- **F15. Fixture signature text with algorithm and key.** `CLI/proof/fixture.rs:5208-5241` writes `"sig-ed25519:<key hex>:<sig hex>"`. Fix: the fixture card regenerates with `sig1.` and `signer` KeyIds.
- **F16. Commerce id reused for an unsigned body.** `HostedCommerceSettlementPacket` (PG `domain.rs:55-80`) uses `chio.commerce.settlement-packet.v1`; `migrations/0001_hosted_market.sql:3118` marks it unsigned. Fix: give it its own unsigned id or delete with the commerce D1 row.
- **F17. Commerce verifier checks membership, then verifies under the envelope's key.** `chio-commerce-order/src/escrow.rs:876-889`. Fix: falls away with the D1 send-back; otherwise resolver.
- **F18. Id naming.** `chio.finding.hosted.aggregate-checkpoint.v1` uses a dot where the family uses a dash. Fix: falls away with the D1 send-back.

## For the steward

- **S-1. Library ids: tranche.** Section 4 first item. Confirm that the 29 ids in 5.1 freeze in the wave 2 tranche with CF, not here, although TC holds most production sign calls.
- **S-2. Resolved role and holder assignments** [R, `role-table-ruled.md`, checked against `4a714068aa`]. Resolve each signer through the pinned set for that role and the expected holder. Refuse lookup failure or cross-use.
  - `hosted-replication-check`: `AttestationAuthority`, dedicated market-server replication checker key.
  - `worker-attested-result`: `AttestationAuthority`, one enrolled key per worker. Require its `RoleSeedDirectory` seed and key-log enrollment before startup. No generation at startup.
  - `status-intent-submission`: `Revocation`, control-plane revocation service key.
  - `voluntary-retraction-receipt`: seller's own key. Subject is correct.
  - `operator-purchase-job`: `Subject`, buyer credential under operator custody. Load the buyer seed from `RoleSeedDirectory`, never generate it.
- **S-3. Hosted authority assignments.** Lead S-3, 23:43 ET. Pin a FindingPool reservation signer and a distinct independently enrolled Subject purchase-record signer bound to the configured purchase authority. Never infer the latter from buyer identity. Verify both statuses separately and require independent buyer and payer consent. Hold purchase standing until coordinator, profile, challenge and offline verifier agree. Split the shared key at TC `finding_purchase_coordinator.rs:1179,1618` and challenge `standing.rs:49,220`. Historical review list follows. `admission` (venue key), `authority-status` (hosted authority-status key), `challenge-verifier-profile` (governance root; GovernanceAuthority), `status-epoch` (status-feed operator; Revocation), `purchase-record` (purchase authority), `failed-delivery` (failed-delivery authority), `bond-backing` (collateral authority), `challenge-outcome` (challenge evaluator), `challenge-enforcement` (venue finalization). All are hosted profile keys (`TC/finding_hosted_profile.rs:144-156, 860-882`), not party keys.
- **S-4. Design changes needing approval.** 3.5 moves `source_receipt` out of the signed body and adds an unsigned carrier. 3.6 replaces the signed `AskResponse` with a new acceptance body. F9 is resolved above. The W6 worker canary must consume an independently authorized market-server row exactly once. Reject self-provisioning, retries and concurrent reuse. This does not restore the D2 observation id.
- **S-5.** `guestResultSha256` keeps a plain SHA-256 with no domain (3.3 (d)). Rule it, or require a domain the guest must also use.
- **S-6. Resolved.** Section 5.2 distinguishes surviving unsigned bodies from removals.

## Review bar

1. **Domain separation:** met in 3.1.3 and each (d); F3 fixes the intent id; 3.6 ends the reuse of one id over a foreign body (F6).
2. **Identity over bodies:** met in each (d); F2 and F4 remove the two signature-including digests in scope; F2 names the CF helper for its owner.
3. **Hedged signing:** met; section 7 adds `<artifact>_body_digest_ignores_signature` per id. No test here compares signature bytes.
4. **Constant time, zeroize, Debug:** n/a for schemas; no secret is a member of any of the five bodies. The buyer credential's custody is specified in S-2.
5. **Fail closed:** met; every verifier in 3.2 to 3.6 refuses an unknown `signer`, an unknown member and an out-of-range integer; F8 and F11 close the two self-verify paths.
6. **Negative test per property:** met in each (g), section 7 schema examples and the role tests.
7. **Illegal states unrepresentable:** met by closed enums (`sourceAuthority`, `source`, `classification`, boundaries), `keyId` patterns for authorities, const `schema`; cross-member rules that typify cannot express stay in `validate_for` (section 6).
8. **No TOCTOU:** met; 3.5 checks the carrier's receipt against `source_receipt_sha256` before use, and the verified envelopes are the values used (TC `:497-529`; FW `executor.rs:477`).
9. **Replay, downgrade, confused deputy:** each (e) names audience, expiry and sequence or why they are absent; no algorithm member remains, so no downgrade field; F5 and F8 are the confused-deputy fixes.
