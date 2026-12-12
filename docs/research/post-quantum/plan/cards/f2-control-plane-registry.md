# F2 control-plane and registry: body freeze, tranche 2

- **Freeze-README rows covered:** parts of T2-7 (`chio-wire/v1/trust/`, `chio-wire/v1/trust-control/`, `chio-trust/`), T2-11 (`chio-wire/v1/registry/`, `chio-wire/v1/runtime-attestation/`), T2-12 (`chio-wire/v1/finding/registry-market-penalty-body`, `chio-finding/v1/market-penalty`, `chio-wire/v1/certify/`), and one file each under T2-2 (`chio-wire/v1/federation/enterprise-migration-transition`) and T2-5 (`chio-wire/v1/kernel/signer-readiness-probe`). The ids are placed here by their production signer, not by schema directory (section "For the steward", S-C1).
- **Waves served:** 5 (`chio-control-plane`, `chio-store-sqlite`), and 6 for the `chio-cli` callers.
- **Owning crates (production signing call):** `crates/platform/chio-control-plane` (16 ids), `crates/platform/chio-store-sqlite` (1 id), an outside attestation verifier service (1 id, verified in `chio-control-plane` and `chio-appraisal`). Body types live in earlier-wave crates: `chio-credentials`, `chio-governance`, `chio-revocation-oracle` (wave 3), `chio-listing`, `chio-fiscal`, `chio-open-market` (wave 2), `chio-core-types` (wave 1), `chio-security-types` (wave 5).
- **Ref read:** arc `origin/main` at `2949907fc5`, with `git show` and `git grep` in named folders. Nothing built or run.
- **Evidence tags:** [V] read on `origin/main` by this author; [R] taken from a ruling or card in this folder, named; [U] not verified.
- **Status:** Final per author; not yet reviewed by the steward.

## 1. Goal

The 18 ids below each have one frozen v2 signed body, one envelope shape with its `keys` placement, one role, and one body-digest domain. No body or envelope carries a full public key, an algorithm member, a hex key or a hex signature. Every verifier named in section 3 resolves the signer `KeyId` through a pinned resolver for the id's role; no verifier on this list checks a signature under a key taken from the artifact it verifies. Two ids are sent back with a role question (`chio.signer-readiness-probe.v1`, `chio.enterprise-migration-transition.v1`); their bodies are frozen conditionally (section "For the steward").

## 2. Branch

`pq/freeze-f2-control-plane-registry`, from `project/pq-cutover` after the freeze-README section 4 shared step has landed. One PR into `project/pq-cutover`. No Rust, Go, TypeScript or Python source is edited by hand; codegen outputs come from the freeze-README section 5 commands.

## 3. Files and crates

### 3.0 Files touched

Every body schema below is generator-owned (listed under `artifacts` in `spec/schemas/signed-artifact-schemas.json` [V]). Per freeze-README rule 8 the card changes it only through `overrides` in that file and through examples; the generator rewrites the schema file. Envelope schemas (`envelopeSchemaFile`) are hand-written and are edited directly.

| File | Change |
|---|---|
| `spec/schemas/signed-artifact-schemas.json` | `overrides` for each id in 3.2 to 3.19 (the members whose type or bound changes, and the deleted members); no new `artifacts` entry. For `chio.signer-readiness-probe.v1`, no edit until the steward rules (S-C2). |
| `spec/schemas/chio-wire/v1/trust/public-issuer-discovery.schema.json`, `public-verifier-discovery.schema.json`, `public-discovery-transparency.schema.json`, `portable-negative-event.schema.json`, `portable-reputation-summary.schema.json`, `trust-passport-revocation-root-body.schema.json` | Regenerated |
| `spec/schemas/chio-wire/v1/registry/namespace.schema.json`, `trust-activation.schema.json`, `listing.schema.json`, `market-fee-schedule.schema.json`, `governance-case.schema.json`, `governance-charter.schema.json` | Regenerated |
| `spec/schemas/chio-wire/v1/finding/registry-market-penalty-body.schema.json` | Regenerated |
| `spec/schemas/chio-wire/v1/certify/check.schema.json` | Regenerated |
| `spec/schemas/chio-wire/v1/runtime-attestation/evidence.schema.json` | Regenerated |
| `spec/schemas/chio-wire/v1/trust-control/cluster-peer-request-body.schema.json` | Regenerated |
| `spec/schemas/chio-wire/v1/kernel/signer-readiness-probe.schema.json` | Held (S-C2) |
| `spec/schemas/chio-wire/v1/federation/enterprise-migration-transition.schema.json` | Regenerated (held on S-C3 for the role row only; the body does not change with the role) |
| `spec/schemas/chio-finding/v1/market-penalty.schema.json` (envelope) | Hand edit: `signerKey` (`$defs/ed25519PublicKey`) deleted, `signer` (`keyId`) added, `signature` from `^[0-9a-f]{128}$` to `$ref ...#/$defs/signature`; body members as 3.13; `$defs/ed25519PublicKey` deleted |
| `spec/schemas/chio-trust/v1/passport-revocation-root.schema.json` (envelope) | Hand edit: `signedRoot.signature` from `{signer_id, signature_bytes[<=64 bytes]}` to `{signer: keyId, signature: signature}`; `root` as 3.14 |
| New: `spec/schemas/chio-wire/v1/trust/signed-export-envelope.schema.json` | The shared `SignedExportEnvelope` shape of 3.1, with `body` as a `$ref` parameter per id (one `$defs` entry per id in this card that uses it). If tranche 1 or another f2 card lands the same file first, this card adds its `$defs` entries only (S-C4) |
| `spec/schemas/signed-artifact-examples/<id>/freeze-1.json` (valid) for each of the 18 ids | New, hand-written, one per id. `chio.trust.passport-revocation-root.v1` and `chio.registry.market-penalty.v1` also get `freeze-2.json` with an optional member present |
| `spec/schemas/signed-artifact-examples/<id>/captured-*.json` | Deleted for every id here (they carry `signerPublicKey`, hex keys or floats and would keep the old members admitted). Wave 8 may capture again beside the freeze files |
| `spec/schemas/chio-wire/v1/{trust,registry,certify,runtime-attestation,trust-control,federation,finding}/examples/` | Valid and invalid examples per section 7, each family directory with its `schemas.json` stem map (freeze-README section 4 step 4) and `invalid-expectations.json` |
| `scripts/schema-encoding-sites.json` | Remap: every site that held an Ed25519 key or a 128-hex signature in the files above maps to `keyId` (where the member becomes a `KeyId`) or `signature` |
| `spec/schemas/COVERAGE.md` | Per S2 of freeze-README (option (b): one row per changed file, by hand) |

### 3.1 Shared envelope for this family

Thirteen of the 18 ids use `chio_core_types::receipt::lineage::SignedExportEnvelope<T>` on main (`crates/core/chio-core-types/src/receipt/lineage.rs:462-474` [V]: `{body, signerKey: PublicKey, signature}`, `rename_all = "camelCase"`, `deny_unknown_fields`). After the freeze (tranche 2 convention 1):

| Member | Type | Bound | Required | Change from main |
|---|---|---|---|---|
| `body` | object | the id's body schema, `additionalProperties: false` | yes | none |
| `signer` | string | `keyId` def (64 lowercase hex) | yes | replaces `signerKey` (a full `PublicKey`) |
| `signature` | string | `signature` def (`sig1.`, 6175 chars) | yes | text form `sig1.` |

`deny_unknown_fields` on the envelope stays. The verifier: (1) `ensure_schema_role(T::SCHEMA_ID, <role>)`; (2) resolves `signer` through its pinned `RoleKeyResolver` for that role, refusing an unknown id before any signature work; (3) `verify_wrapped(key, T::SCHEMA_ID, &body, &signature)`; (4) returns a verified type that carries the body and the signer `KeyId`, and only that type reaches the caller (Review bar item 8). `SignedExportEnvelope::verify_signature(&self.signer_key)` (the self-verify pattern, Findings F1 to F4) has no equivalent after the freeze: the envelope has no key to verify under.

`keys` placement for every `SignedExportEnvelope` id in this card: **none.** Every verifier on this list has a configured trust set (or must gain one, Findings F1 to F4); a key that travels beside the artifact would grant nothing (security-properties row 6). The `keys` side table is not added.

Ids with their own envelope shape: the three public discovery documents (`{body, signature}` with the key inside the body, `crates/trust/chio-credentials/src/discovery.rs:67-71, 92-96, 133-137` [V]), certify check (`{body, signerPublicKey, signature}`, `crates/platform/chio-control-plane/src/certify/types.rs` struct `SignedCertificationCheck` [V]), passport revocation root (`SignedEpochRoot {root, signature: RootSignature}`, `crates/trust/chio-revocation-oracle/src/epoch.rs:13-16` [V]), cluster peer request (signature in an HTTP header, no envelope, `caller_credentials.rs:1420-1454` [V]), readiness probe (signature discarded, `crates/platform/chio-control-plane/src/security.rs:92-103` [V]) and enterprise migration transition (`{body, signature: String}`, `crates/security/chio-security-types/src/migration.rs:223-227` [V]). Each keeps its shape; its key member becomes a `signer` `KeyId` (MASTER-PLAN 5.2 [R]) and its signature becomes `sig1.` text.

Common rules for every body below (tranche 2 conventions 2 and 3):
- `#[serde(deny_unknown_fields)]` on every body struct and every nested struct; `additionalProperties: false` on every object, except the one open member named in 3.16 (`claims`).
- An `Option` member with `skip_serializing_if` is optional in the schema and is never `null`. Absent means absent.
- Integers: `minimum 0`, `maximum 9007199254740991` unless stated. Timestamps named `*_at` are unix seconds unless the name says `_unix_ms`.
- Strings: identifiers, names and ids `minLength 1`, `maxLength 256`; URLs `maxLength 2048`, `format uri` not relied on (typify drops it), the existing http(s) checks stay in Rust; free text (`note`, `message`, `description`) `maxLength 4096`.
- SHA-256 hex members: `^[0-9a-f]{64}$` (Findings F8: several are only checked for non-empty on main).
- Closed enums: every Rust `enum` member is a JSON `enum` listing exactly the serde names; arrays of enum values are `uniqueItems: true` with `maxItems` equal to the variant count.
- Body-digest domain: `"chio.<family>.<artifact>.body-digest.v1"` || 0x00 over the canonical body bytes (RFC 8785, as `CanonicalBytes::from_serializable`). No id, digest, dedup key or map key in this family takes signature bytes or a signed envelope as input after the freeze.
- Generated wire type: `#[serde(deny_unknown_fields)]`; no envelope type and no type holding a `Signature` derives `Hash`, `Ord` or `PartialOrd` (`static_assertions::assert_not_impl_any!` beside each, per cutover-wave-items "Generated wire types over signature text" [R]). typify `=0.4.3` emits `String` newtypes for the `signature` def; the codegen setting of that item stops deriving `Hash`/`Ord` on them. No schema here uses `if`/`then`; every cross-member rule (for example `expiresAt > publishedAt`) stays in the Rust `validate` that exists today.

### 3.2 `chio.public-issuer-discovery.v1`

(a) **Role:** `Capability` (role-table-ruled row, D4 discovery [R]). Signed by the trust-service public authority key, `TC/config_and_public.rs:1051, 1065` [R], body built at `config_and_public.rs:1037-1084` [V], signer `chio_credentials::create_signed_public_issuer_discovery` (`crates/trust/chio-credentials/src/discovery.rs:154-191` [V]).

(b) **Body** (`SignedPublicIssuerDiscoveryBody`, `discovery.rs:45-64` [V]; camelCase):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.public-issuer-discovery.v1` | yes | none |
| `discoveryId` | string | 1..256 | yes | none |
| `issuer` | string | URL, ..2048 | yes | none |
| `signer` | string | `keyId` | yes | replaces `signerPublicKey` (full `PublicKey`) |
| `version` | integer | 1..2^53-1 | yes | minimum 1 (main writes `generation.max(1)`, `config_and_public.rs:1070` [V]) |
| `publishedAt` | integer | u64 range | yes | none |
| `expiresAt` | integer | u64 range; Rust: `> publishedAt` | yes | none |
| `metadataUrl` | string | URL ..2048 | yes | none |
| `metadataSha256` | string | `^[0-9a-f]{64}$` | yes | pattern added (main checks non-empty only, `discovery.rs:382, 491-498` [V]) |
| `jwksUri` | string | URL ..2048 | no | none |
| `credentialConfigurationIds` | array of string 1..256 | `maxItems 64`, `uniqueItems` | no | bounds added |
| `passportStatusDistribution` | object | `{resolveUrls: array of URL ..2048, maxItems 16; cacheTtlSecs: integer u64}`, both optional, `deny_unknown_fields` (already, `crates/trust/chio-credentials/src/passport.rs:40-47` [V]) | no | `maxItems` added |
| `importGuardrails` | object | `{informationalOnly, requiresExplicitPolicyImport, requiresManualReview}`: each `const true` | yes | `const true` replaces the Rust-only check (`discovery.rs:23-41` [V]); `#[serde(default)]` deleted so the member is required |

Envelope `SignedPublicIssuerDiscovery {body, signature}`: `signature` becomes the `signature` def. The `signer` member sits in the body on purpose (unlike 3.1): the document is published standalone and the signer id is part of what the publisher asserts.

(c) **`keys`:** none. The verifier resolves `body.signer` through the importer's pinned `Capability` resolver for the publishing trust service.

(d) **Identity:** `SHA-256("chio.trust.public-issuer-discovery.body-digest.v1" || 0x00 || canonical body)`. The transparency entry (3.4) cites this digest, not a hash of the signed document (Finding F5).

(e) **Binding members:** audience absent (a public, informational document; `importGuardrails` const true is what stops it from granting trust). Purpose: carried by the schema id. Subject: `issuer` (URL), plus `signer`. Expiry: `expiresAt` present. Sequence: `version` present; an importer refuses a document whose `version` is below the last imported one for the same `discoveryId` (rollback). Downgrade: none possible, one suite.

(f) **Wire type:** `deny_unknown_fields` on body, envelope, guardrails; `SignedPublicIssuerDiscovery` gets `assert_not_impl_any!(Hash, Ord, PartialOrd)`.

(g) **Tests:** section 7.

### 3.3 `chio.public-verifier-discovery.v1`

(a) **Role:** `Capability` (D4 [R]); signed at `TC/config_and_public.rs:1107, 1111` [R], built `:1092-1126` [V].

(b) **Body** (`SignedPublicVerifierDiscoveryBody`, `discovery.rs:74-89` [V]):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.public-verifier-discovery.v1` | yes | none |
| `discoveryId` | string | 1..256 | yes | none |
| `verifier` | string | URL ..2048 | yes | none |
| `signer` | string | `keyId` | yes | replaces `signerPublicKey` |
| `version` | integer | 1..2^53-1 | yes | minimum 1 |
| `publishedAt`, `expiresAt` | integer | u64; Rust `expiresAt > publishedAt` | yes | none |
| `metadataUrl`, `jwksUri`, `requestUriPrefix` | string | URL ..2048 | yes | none |
| `metadataSha256` | string | `^[0-9a-f]{64}$` | yes | pattern added (`discovery.rs:416` [V]) |
| `importGuardrails` | object | three `const true` booleans | yes | as 3.2 |

(c) none, as 3.2. (d) `"chio.trust.public-verifier-discovery.body-digest.v1"`. (e) as 3.2. (f) as 3.2. (g) section 7.

### 3.4 `chio.public-discovery-transparency.v1`

(a) **Role:** `Capability` (D4 [R]); signed at `TC/config_and_public.rs:1149, 1177` [R], built `:1135-1188` [V].

(b) **Body** (`SignedPublicDiscoveryTransparencyBody`, `discovery.rs:116-130`; entry `:105-114` [V]):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `transparencyId` | string | 1..256 | yes | none |
| `publisher` | string | URL ..2048 | yes | none |
| `signer` | string | `keyId` | yes | replaces `signerPublicKey` |
| `version` | integer | 1..2^53-1 | yes | minimum 1 |
| `publishedAt`, `expiresAt` | integer | u64 | yes | none |
| `entries` | array | `minItems 1` (main refuses empty, `discovery.rs:441-446` [V]), `maxItems 16` | yes | bounds; `skip_serializing_if = "Vec::is_empty"` deleted |
| `entries[].kind` | string | enum `issuer`, `verifier` | yes | none |
| `entries[].discoveryId` | string | 1..256 | yes | none |
| `entries[].metadataUrl` | string | URL ..2048 | yes | none |
| `entries[].documentBodyDigest` | string | `^[0-9a-f]{64}$`: the body digest of 3.2 or 3.3 under its domain | yes | **renamed and redefined** from `documentSha256`, which main computes over the whole signed document, signature included (Finding F5) |
| `entries[].publishedAt`, `entries[].expiresAt` | integer | u64 | yes | none |
| `importGuardrails` | object | three `const true` | yes | as 3.2 |

(c) none. (d) `"chio.trust.public-discovery-transparency.body-digest.v1"`. (e) as 3.2; the entry digest binds each listed document's exact body. (f) as 3.2. (g) section 7.

### 3.5 `chio.portable-negative-event.v1`

(a) **Role:** `Capability` (D4 reputation [R]); signed at `TC/service_runtime/reputation.rs:65-77` [R]; verified at `crates/trust/chio-credentials/src/portable_reputation.rs:672` [R], read at `:670-700` [V].

(b) **Body** (`PortableNegativeEventArtifact`, `portable_reputation.rs:231-249` [V]; evidence ref `:138-146`):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.portable-negative-event.v1` | yes | none |
| `eventId` | string | 1..256 | yes | none |
| `subject` | string | `keyId` | yes | replaces `subjectKey` (free `String`, compared as text, `:775` region [V]) |
| `issuerOperatorId` | string | 1..256 | yes | none; it is a label, it authenticates nothing (Finding F2) |
| `issuerOperatorName` | string | 1..256 | no | none |
| `kind` | string | enum `policy_violation`, `availability_incident`, `payment_default`, `fraud_signal`, `dispute_loss` | yes | none |
| `severityPpm` | integer | 0..1000000 | yes | **was `severity: f64`** (Finding F9); renamed so an old float body cannot parse |
| `observedAt`, `publishedAt` | integer | u64 | yes | none |
| `expiresAt` | integer | u64 | no | none |
| `evidenceRefs` | array | `maxItems 32` | no | bound added |
| `evidenceRefs[].kind` | string | enum `receipt`, `governance_case`, `listing`, `external` | yes | none |
| `evidenceRefs[].referenceId` | string | 1..256 | yes | none |
| `evidenceRefs[].uri` | string | URL ..2048 | no | none |
| `evidenceRefs[].sha256` | string | `^[0-9a-f]{64}$` | no | pattern added; where the reference is a Chio signed artifact it is that artifact's body digest |
| `note` | string | ..4096 | no | none |

Envelope: 3.1.

(c) none. Resolver: the evaluator's pinned `Capability` keys per allowed issuer; `issuerOperatorId` selects nothing.

(d) `"chio.trust.portable-negative-event.body-digest.v1"`.

(e) Audience absent: portable by design; the importer's weighting profile is the acceptance policy. Subject present (`subject` `KeyId`; was free text). Expiry `expiresAt` optional, as on main; the evaluator's staleness window (`NegativeEventStale`) applies. Sequence absent: events are independent facts, deduplicated by body digest (Finding F2 fix). Confused deputy: the issuer is now the resolved signer `KeyId`, not the self-declared `issuerOperatorId`.

(f) 3.1. (g) section 7.

### 3.6 `chio.portable-reputation-summary.v1`

(a) **Role:** `Capability` (D4 [R]); signed at `TC/service_runtime/reputation.rs:14-54` [R]; verified at `portable_reputation.rs:551` [R], read `:529-560` [V].

(b) **Body** (`PortableReputationSummaryArtifact`, `portable_reputation.rs:161-183` [V]; scorecard `crates/trust/chio-reputation/src/model.rs:250-264` [V]; `MetricValue` `model.rs:63-68` [V]; window `crates/trust/chio-credentials/src/artifact.rs:231-237` [V]):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `summaryId` | string | 1..256 | yes | none |
| `subject` | string | `keyId` | yes | replaces `subjectKey` |
| `issuerOperatorId` | string | 1..256 | yes | label only |
| `issuerOperatorName` | string | 1..256 | no | none |
| `issuedAt` | integer | u64 | yes | none |
| `expiresAt` | integer | u64, Rust `> issuedAt` | no | none |
| `window` | object | `{since?: u64, until: u64}`, `deny_unknown_fields` (already) | yes | none |
| `probationary` | boolean | | yes | none |
| `effectiveScorePpm` | integer | 0..1000000 | yes | **was `effectiveScore: f64`** (F9) |
| `scorecard` | object | below | yes | every `f64` to ppm integer; `subject_key` to `subject` `KeyId` and must equal the top-level `subject` (main checks text equality, `:203-207` [V]) |
| `importedSignalCount`, `acceptedImportedSignalCount` | integer | u64 | no | was `usize` |
| `note` | string | ..4096 | no | none |

`scorecard` (snake_case on main, kept): `subject` (`keyId`); `computed_at` (u64); `boundary_pressure {deny_ratio, policies_observed?, receipts_observed?}`; `resource_stewardship {average_utilization, fit_score, capped_grants_observed?}`; `least_privilege {score, capabilities_observed?}`; `history_depth {score, activity_ratio, receipt_count?, active_days?, span_days?, first_seen?, last_seen?}`; `specialization {score, distinct_tools?}`; `delegation_hygiene {score, scope_reduction_rate, ttl_reduction_rate, budget_reduction_rate, delegations_observed?}`; `reliability {score, completion_rate, cancellation_rate, incompletion_rate, receipts_observed?}`; `incident_correlation {score, incidents_observed?}`; `composite_score`; `effective_weight_sum_ppm` (integer, was `effective_weight_sum: f64`; the generated schema on main types it `integer` because the captured fixture held a whole number [V], a mismatch with the Rust type). Each metric is `{state: "known", value_ppm: 0..1000000}` or `{state: "unknown"}` (closed, `oneOf` of two closed objects); counts are u64. The nested member list is copied from the generated schema and `model.rs` [V]; optionality of each count follows the Rust `Option` (only `incidents_observed` read directly, `model.rs:245-248` [V]; the others [U] and the worker checks each against `model.rs`).

(c) none. (d) `"chio.trust.portable-reputation-summary.body-digest.v1"`. (e) as 3.5; `window` and `issuedAt` bound the period; the evaluator keeps one accepted summary per issuer, keyed by signer `KeyId` (F2 fix). (f) 3.1. (g) section 7.

### 3.7 `chio.registry.namespace.v1`

(a) **Role:** `Capability` (D4 [R]); signed at `TC/config_and_public/generic_listing.rs:78, 98` and served by `TC/service_runtime/public_registry.rs:41` [R]; no verifier on main [R]. Consequence of D5 (role-table-ruled section 8 [R]): the namespace names an owner whose listings only the venue (or the seller) signs.

(b) **Body** (`GenericNamespaceArtifact`, `crates/economy/chio-listing/src/listing.rs:151-158`; ownership `:102-113`; boundary `:66-71` [V]):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.registry.namespace.v1` | yes | none |
| `namespaceId` | string | 1..256 | yes | none |
| `lifecycleState` | string | enum `active`, `transferred`, `retired` | yes | none |
| `ownership.namespace` | string | 1..2048 (a URL-shaped namespace) | yes | none |
| `ownership.ownerId` | string | 1..256 | yes | none |
| `ownership.ownerName` | string | 1..256 | no | none |
| `ownership.registryUrl` | string | URL ..2048 | yes | none |
| `ownership.signer` | string | `keyId`: the key that signs listings in this namespace (a `Subject` key under D5) | yes | replaces `signerPublicKey` |
| `ownership.registeredAt` | integer | u64 | yes | none |
| `ownership.transferredFromOwnerId` | string | 1..256 | no | none |
| `boundary.visibilityOnly`, `boundary.explicitTrustActivationRequired` | boolean | const `true` | yes | `const` replaces the Rust check (`listing.rs:83-98` [V]) |
| `boundary.automaticTrustAdmission` | boolean | const `false` | yes | as above |

(c) none; `Capability` resolver of the trust service. (d) `"chio.registry.namespace.body-digest.v1"`. (e) Audience absent (public registry record). Subject: `ownership.signer` names exactly which listing key the namespace admits. Expiry absent: lifecycle is carried by a newer record with `lifecycleState`; sequence absent on main, so an old `active` record can be replayed after a `retired` one. **Not added** here, because no verifier reads this id on main and none is planned; recorded as S-C5. (f) 3.1. (g) section 7.

### 3.8 `chio.registry.trust-activation.v1`

(a) **Role:** `Capability` (D4 [R]); signed at `TC/service_runtime/issuance.rs:149, 167-173` [R]; verified at `crates/economy/chio-open-market/src/authority.rs:18-23` [R] (self-verify, Finding F3) and pinned in `authority.rs:79-123` [V] against one mixed trusted list (Finding F4).

(b) **Body** (`GenericTrustActivationArtifact`, `crates/economy/chio-listing/src/trust_activation.rs:120-145`; eligibility `:55-71`; review context `:105-109`; publisher `listing.rs:125-134`; freshness `crates/economy/chio-listing/src/search.rs:100-108` [V]):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `activationId` | string | 1..256 | yes | none |
| `localOperatorId` | string | 1..256 | yes | none |
| `localOperatorName` | string | 1..256 | no | none |
| `listingId` | string | 1..256 | yes | none |
| `namespace` | string | 1..2048 | yes | none |
| `listingBodyDigest` | string | `^[0-9a-f]{64}$` = body digest of 3.9 | yes | renamed from `listingSha256`; main already hashes the body only (`crates/economy/chio-listing/src/util.rs:19-25` [V]); the rename names the new domain |
| `listingPublishedAt` | integer | u64 | yes | none |
| `admissionClass` | string | enum `public_untrusted`, `reviewable`, `bond_backed`, `role_gated` | yes | none |
| `disposition` | string | enum `pending_review`, `approved`, `denied` | yes | none |
| `eligibility.allowedActorKinds` | array | enum `tool_server`, `credential_issuer`, `credential_verifier`, `liability_provider`; unique, max 4 | yes | bounds |
| `eligibility.allowedPublisherRoles` | array | enum `origin`, `mirror`, `indexer`; unique, max 3 | yes | bounds |
| `eligibility.allowedStatuses` | array | enum `active`, `suspended`, `superseded`, `revoked`, `retired`; unique, max 5 | yes | bounds |
| `eligibility.requireFreshListing`, `eligibility.requireBondBacking` | boolean | | yes | none |
| `eligibility.requiredListingOperatorIds` | array of 1..256 | max 256, unique | no | bounds |
| `eligibility.policyReference` | string | 1..256 | yes on the generated schema; `Option` in Rust | the worker keeps the Rust optionality [U which is right] |
| `reviewContext.publisher` | object | `{role: enum as above, operatorId 1..256, operatorName? 1..256, registryUrl URL, upstreamRegistryUrls?: array of URL, max 16}` | yes | bounds |
| `reviewContext.freshness` | object | `{state: enum fresh, stale, divergent; ageSecs, maxAgeSecs (>=1), validUntil, generatedAt: u64}` | yes | `maxAgeSecs` minimum 1 (Rust check `search.rs:111-113` [V]) |
| `requestedAt` | integer | u64 | yes | none |
| `reviewedAt` | integer | u64 | no | none |
| `expiresAt` | integer | u64 | yes on the generated schema, `Option` in Rust [U] | none |
| `requestedBy` | string | 1..256 | yes | none |
| `reviewedBy` | string | 1..256 | no | none |
| `note` | string | ..4096 | no | none |

(c) none. (d) `"chio.registry.trust-activation.body-digest.v1"`. (e) Audience: `localOperatorId` names the activating operator; it is a label, and the binding that counts is the signer `KeyId` resolved under the local operator's `Capability` key set. Subject: the exact listing body by digest. Expiry: `expiresAt`. Sequence absent: an activation is superseded by a governance case (3.11), not by a counter. (f) 3.1. (g) section 7.

### 3.9 `chio.registry.listing.v1`

(a) **Role:** `Subject` (D5 [R]). Signed by the finding venue's listing key, which must equal the seller's own key (`TC/finding_operator_profile.rs:275-280` [R]); venue sign `TC/finding_verified_fix.rs:335-345, 1195-1204` [R], read `:1192-1240` [V]. **Signing path that must stop (D5):** the trust-control capability-key listing routes `TC/config_and_public/generic_listing.rs:185, 237, 284, 332` (key `:346`) [R]; the wave 5 card deletes them.

(b) **Body** (`GenericListingArtifact`, `listing.rs:223-236`; subject `:198-210`; compatibility `:178-183` [V]):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.registry.listing.v1` | yes | none |
| `listingId` | string | 1..256 | yes | none |
| `namespace` | string | 1..2048; Rust: equals `namespaceOwnership.namespace` | yes | none |
| `publishedAt` | integer | u64 | yes | none |
| `expiresAt` | integer | u64, Rust `> publishedAt` | no | none |
| `status` | string | enum `active`, `suspended`, `superseded`, `revoked`, `retired` | yes | none |
| `namespaceOwnership` | object | as 3.7 `ownership`; `signer` is `keyId` and must equal the envelope `signer` | yes | `signerPublicKey` to `signer` |
| `subject.actorKind` | string | enum as 3.8 | yes | none |
| `subject.actorId` | string | 1..256 | yes | none |
| `subject.displayName` | string | 1..256 | no | none |
| `subject.metadataUrl`, `subject.resolutionUrl`, `subject.homepageUrl` | string | URL ..2048 | no | none |
| `compatibility.sourceSchema` | string | a registered schema id, 1..256 | yes | none |
| `compatibility.sourceArtifactId` | string | 1..256 | yes | none |
| `compatibility.sourceArtifactBodyDigest` | string | `^[0-9a-f]{64}$`: the source artifact's body digest under its own domain | yes | renamed from `sourceArtifactSha256`; main hashes whatever value the caller passes, a signed `Finding` at `TC/finding_verified_fix.rs:1232, 1674-1678` [V] (Finding F6) |
| `boundary` | object | as 3.7 (consts) | yes | none |

(c) none. The verifier resolves the envelope `signer` through the venue's `Subject` resolver for seller keys, then requires `signer == namespaceOwnership.signer` (main does this between two embedded keys, `util.rs:27-42` [V], Finding F3).

(d) `"chio.registry.listing.body-digest.v1"`. Every reader that compares listings uses this digest. `chio-open-market`'s `signed_envelope_sha256` over the whole envelope (`crates/economy/chio-finding/src/envelope.rs:24-29`, used at `crates/economy/chio-open-market/src/finding_pheromone.rs:197, 621` [V]) is Finding F7; that code is wave 2 economy, outside this card, and its fix is recorded here so the listing digest has one definition.

(e) Audience absent (public listing). Subject: `subject.actorId` and the source artifact digest. Expiry: `expiresAt`. Sequence: absent; supersession is `status` plus a newer `publishedAt`; the venue's current-listing assertion (economy, other tranche) carries the ordering. Confused deputy: a capability-key listing is refused by role (`Capability` cannot sign it after D5).

(f) 3.1. (g) section 7.

### 3.10 `chio.registry.market-fee-schedule.v1`

(a) **Role:** `OperatorConfig` (D5 [R]). Venue fee-schedule operator key, `TC/finding_verified_fix.rs:1040-1051` [R]; the roster forbids any key the penalty lane signs with (`TC/finding_challenge_coordinator.rs:1018-1030` [R]). **Must stop (D5):** capability-key route `TC/service_runtime/issuance.rs:318` [R].

(b) **Body** (`OpenMarketFeeScheduleArtifact`, `crates/economy/chio-fiscal/src/fee_schedule.rs:67-87`; scope `:22-33`; bond requirement `:47-53` [V]; already `deny_unknown_fields`):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `feeScheduleId` | string | 1..256 | yes | none |
| `namespace` | string | 1..2048; equals `scope.namespace` (Rust) | yes | none |
| `governingOperatorId` | string | 1..256 | yes | none |
| `governingOperatorName` | string | 1..256 | no | none |
| `scope.namespace` | string | 1..2048 | yes | none |
| `scope.allowedListingOperatorIds` | array of 1..256 | max 256, unique | no | bounds |
| `scope.allowedActorKinds` | array | enum (4), unique | no | bounds |
| `scope.allowedAdmissionClasses` | array | enum (4, as 3.8), unique | no | bounds |
| `scope.policyReference` | string | 1..256 | no | none |
| `publicationFee`, `disputeFee`, `marketParticipationFee` | object | `{units: u64, currency: ^[A-Z]{3}$}` (`MonetaryAmount`, `crates/core/chio-core-types/src/capability/scope.rs:87-92` [V]) | yes | currency pattern added [U whether main enforces it] |
| `bondRequirements` | array | `minItems 1`, `maxItems 3`, one per `bondClass` (Rust uniqueness check) | yes | bounds |
| `bondRequirements[].bondClass` | string | enum `publication`, `listing`, `dispute` | yes | none |
| `bondRequirements[].requiredAmount` | object | `MonetaryAmount` | yes | none |
| `bondRequirements[].collateralReferenceKind` | string | enum `credit_bond`, `external_reference` | yes | none |
| `bondRequirements[].slashable` | boolean | | yes | none |
| `issuedAt` | integer | u64 | yes | none |
| `expiresAt` | integer | u64, Rust `> issuedAt` | no | none |
| `issuedBy` | string | 1..256 | yes | none |
| `note` | string | ..4096 | no | none |

(c) none; the penalty lane's pinned `OperatorConfig` resolver for fee schedules. (d) `"chio.registry.market-fee-schedule.body-digest.v1"`; a penalty cites it (3.13). (e) Audience: `governingOperatorId` plus `scope.namespace`. Expiry `expiresAt` optional. Sequence absent; a penalty pins the exact schedule by body digest, so replay of an older schedule cannot change a penalty already issued against a newer one. (f) 3.1. (g) section 7.

### 3.11 `chio.registry.governance-case.v1`

(a) **Role:** `GovernanceAuthority` (D4 [R]). **Key split on main:** today signed with the capability key at `TC/service_runtime/issuance.rs:108, 229` [R]; that path stops and a `GovernanceAuthority` key signs. Verified at `crates/economy/chio-open-market/src/authority.rs:44-47` [R] (self-verify, F3).

(b) **Body** (`GenericGovernanceCaseArtifact`, `crates/trust/chio-governance/src/generic.rs:186-214` [V]; evidence ref `generic.rs` `GenericGovernanceEvidenceReference` [V]):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `caseId` | string | 1..256 | yes | none (derived from body fields, not signatures, `generic.rs:465-477` [V]) |
| `charterId` | string | 1..256 | yes | none |
| `charterBodyDigest` | string | `^[0-9a-f]{64}$` = body digest of 3.12 | yes | **new** (see e) |
| `governingOperatorId` | string | 1..256 | yes | none |
| `kind` | string | enum `dispute`, `freeze`, `sanction`, `appeal` | yes | none |
| `state` | string | enum `open`, `escalated`, `enforced`, `resolved`, `denied`, `superseded` | yes | none |
| `namespace` | string | 1..2048 | yes | none |
| `listingId` | string | 1..256 | yes | none |
| `listingBodyDigest` | string | `^[0-9a-f]{64}$` = body digest of 3.9 | yes | **new** (see e) |
| `activationId` | string | 1..256 | no | none |
| `subjectOperatorId` | string | 1..256 | no | none |
| `openedAt`, `updatedAt` | integer | u64 | yes | none |
| `expiresAt` | integer | u64 | no | none (the generated schema marks it required [V]; the Rust is `Option` [V]; the worker follows Rust) |
| `escalatedToOperatorIds` | array of 1..256 | max 32, unique | no | bounds; missing from the generated schema [V] because no captured example had it |
| `evidenceRefs` | array | `maxItems 32` | yes | bound |
| `evidenceRefs[].kind` | string | enum `listing`, `trust_activation`, `certification`, `registry_search`, `operator_report`, `external` | yes | none |
| `evidenceRefs[].referenceId` | string | 1..256 | yes | none |
| `evidenceRefs[].uri` | string | URL ..2048 | no | none |
| `evidenceRefs[].sha256` | string | `^[0-9a-f]{64}$` (Rust `is_sha256_hex` already) | no | none |
| `appealOfCaseId`, `supersedesCaseId` | string | 1..256 | no | none |
| `issuedBy` | string | 1..256 | yes | none |
| `note` | string | ..4096 | no | none |

(c) none; the evaluator's pinned `GovernanceAuthority` resolver. (d) `"chio.registry.governance-case.body-digest.v1"`. (e) Confused deputy: on main a case names its charter and listing by string id only, so a case signed under one charter could be evaluated against a different charter object with the same id string (ids are deterministic over a few fields, `generic.rs:424-435` [V], not over the whole charter). The two new digest members pin the exact charter and listing bodies; this is the one binding addition in this card's governance bodies. Audience: `governingOperatorId`. Expiry: `expiresAt`. Sequence: `updatedAt` plus `supersedesCaseId`; the evaluator refuses a case whose `updatedAt` is older than the newest accepted case with the same `caseId` (test in section 7). (f) 3.1. (g) section 7.

### 3.12 `chio.registry.governance-charter.v1`

(a) **Role:** `GovernanceAuthority` (D4 [R]); key split: today capability key at `TC/service_runtime/issuance.rs:204` [R]; verified `chio-open-market/src/authority.rs:31-36` [R].

(b) **Body** (`GenericGovernanceCharterArtifact`, `generic.rs:131-149`; scope `GenericGovernanceAuthorityScope` [V]):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `charterId` | string | 1..256 | yes | none |
| `governingOperatorId` | string | 1..256 | yes | none |
| `governingOperatorName` | string | 1..256 | no | none |
| `authorityScope.namespace` | string | 1..2048 | yes | none |
| `authorityScope.allowedListingOperatorIds` | array of 1..256 | max 256, unique | no | bounds |
| `authorityScope.allowedActorKinds` | array | enum (4), unique | no | bounds |
| `authorityScope.policyReference` | string | 1..256 | no | none |
| `allowedCaseKinds` | array | enum (4, as 3.11), `minItems 1` (Rust), unique | yes | bounds |
| `escalationOperatorIds` | array of 1..256 | max 32, unique | no | bounds |
| `issuedAt` | integer | u64 | yes | none |
| `expiresAt` | integer | u64 | no | none |
| `issuedBy` | string | 1..256 | yes | none |
| `note` | string | ..4096 | no | none |

(c) none. (d) `"chio.registry.governance-charter.body-digest.v1"`. (e) Audience `governingOperatorId` and `authorityScope`; expiry `expiresAt`; sequence absent (a charter is replaced by a new `charterId`; cases pin the body digest). (f) 3.1. (g) section 7.

### 3.13 `chio.registry.market-penalty.v1`

(a) **Role:** `GovernanceAuthority` (D5 [R]). Venue market-penalty authority pinned as `config.market_penalty`; signed at `TC/finding_challenge_coordinator/enforcement_settlement.rs:527`, pin `TC/finding_challenge_coordinator.rs:1006, 1015-1017` [R]. **Must stop (D5):** capability-key route `TC/service_runtime/issuance.rs:408` [R].

(b) **Body** (`OpenMarketPenaltyArtifact`, `crates/economy/chio-open-market/src/penalty.rs:55-84` [V]; evidence `OpenMarketEvidenceReference` in `src/evidence.rs` [V]):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `penaltyId` | string | 1..256 | yes | none |
| `feeScheduleId` | string | 1..256 | yes | none |
| `feeScheduleBodyDigest` | string | `^[0-9a-f]{64}$` (3.10 digest) | yes | **new** |
| `charterId` | string | 1..256 | yes | none |
| `caseId` | string | 1..256 | yes | none |
| `caseBodyDigest` | string | `^[0-9a-f]{64}$` (3.11 digest) | yes | **new** |
| `governingOperatorId` | string | 1..256 | yes | none |
| `namespace` | string | 1..2048 | yes | none |
| `listingId` | string | 1..256 | yes | none |
| `activationId` | string | 1..256 | no | none |
| `subjectOperatorId` | string | 1..256 | no | none |
| `abuseClass` | string | enum `spam_publication`, `fraudulent_listing`, `replay_publication`, `unverifiable_listing_behavior` | yes | none |
| `bondClass` | string | enum `publication`, `listing`, `dispute` | yes | none |
| `action` | string | enum `hold_bond`, `slash_bond`, `reverse_slash` | yes | none |
| `state` | string | enum `proposed`, `enforced`, `reversed`, `denied`, `superseded` | yes | none |
| `penaltyAmount` | object | `MonetaryAmount` | yes | none |
| `openedAt`, `updatedAt` | integer | u64 | yes | none |
| `expiresAt` | integer | u64 | no | none |
| `evidenceRefs` | array | `maxItems 32` | yes | bound |
| `evidenceRefs[].kind` | string | enum `governance_case`, `trust_activation`, `listing`, `portable_negative_event`, `external` | yes | none |
| `evidenceRefs[].referenceId` | string | 1..256 | yes | none |
| `evidenceRefs[].sha256` | string | `^[0-9a-f]{64}$` | no | none |
| `supersedesPenaltyId` | string | 1..256 | no | none |
| `issuedBy` | string | 1..256 | yes | none |
| `note` | string | ..4096 | no | none; present in Rust and the hand-written envelope but absent from the generated body schema [V], the worker checks |

Envelope `spec/schemas/chio-finding/v1/market-penalty.schema.json`: `{body, signer: keyId, signature: signature}` (3.1); `$defs/ed25519PublicKey` and the 128-hex signature pattern are deleted.

(c) none; the penalty lane's `config.market_penalty` pin as a `GovernanceAuthority` resolver. (d) `"chio.registry.market-penalty.body-digest.v1"`. (e) A slash moves money: the two new digests pin the exact fee schedule (which sets the bond and fee amounts) and the exact case (which authorises the sanction); on main both are matched by id string only, and a replayed older schedule with the same id would change the slash limit. Audience `governingOperatorId`. Expiry `expiresAt`. Sequence `updatedAt` plus `supersedesPenaltyId`. (f) 3.1. (g) section 7.

### 3.14 `chio.trust.passport-revocation-root.v1`

(a) **Role:** `Revocation` (w1b 3.4 [R]). Today signed by the trust service's public authority key through `Ed25519RootSigner` (`crates/platform/chio-control-plane/src/trust_control/passport_handlers/revocation_feed.rs:79-89`, `passport_revocation_feed.rs:191-225` [R]); the signer moves to a dedicated `Revocation` key (cutover-wave-items, "Passport revocation leaves stay unsigned" [R]). Signing body: canonical `EpochRoot` under the wrapper (`crates/trust/chio-revocation-oracle/src/signer.rs:58-62, 104-112` [V]).

(b) **Body** (`EpochRoot`, `crates/trust/chio-revocation-oracle/src/api.rs:85-92` [V]; snake_case, already `deny_unknown_fields`):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `epoch` | integer | u64 range | yes | none |
| `root_hash` | array | exactly 32 integers 0..255 (`bytes32` def of the envelope schema) | yes | bounds made exact (the generated body schema has an unbounded array [V]); the form is kept (freeze-README rule 2, last sentence) |
| `leaf_count` | integer | 0..2^53-1 | yes | was `usize` in Rust; becomes `u64` |
| `issued_at_unix_ms` | integer | u64 range | yes | none |

Envelope (`chio-trust/v1/passport-revocation-root.schema.json`, `SignedEpochRoot`, `epoch.rs:11-16` [V]): `{schema: const, signedRoot: {root: EpochRoot, signature: {signer: keyId, signature: signature}}}`. `signer_id` (today the hex of the Ed25519 public key, `passport_revocation_feed.rs:120-123` [V]) becomes `signer`, the `KeyId`; `signature_bytes` (an integer array, `maxItems 64`) becomes `sig1.` text. `RootSignature` keeps `deny_unknown_fields`.

(c) none. The partner pins the feed's `Revocation` `KeyId` (`passport_revocation_root_verifier`, `passport_revocation_feed.rs:126-129` [V], which today takes a full key).

(d) `"chio.trust.passport-revocation-root.body-digest.v1"`. The partner mirror stores the offered signed root as JSON (`crates/trust/chio-revocation-oracle/src/sqlite/partner_mirror.rs:145-146` [V], `encode_root`) for its conflict log; that is storage, not identity, and stays. Its conflict comparison uses `same_tree` over `epoch`, `root_hash`, `leaf_count` (`api.rs:94-100` [V]), not the signature: correct.

(e) Audience absent: the root is public and the partner pins the key per feed. Sequence present: `epoch` and `leaf_count`; the mirror accepts only forward movement (`check_history`, `partner_mirror.rs:154-156` [V]) and leaves in sequence (`:162-168` [V]). Expiry absent: freshness is the partner's polling policy, and a stale root never removes a revocation (revocations only accumulate). Confused deputy: the dedicated key and the role stop the capability authority from signing it (security-properties row 10 [R]).

(f) `RootSignature` and `SignedEpochRoot` derive `PartialEq, Eq` today (`epoch.rs:11` [V]); they get `assert_not_impl_any!(Hash, Ord, PartialOrd)`. (g) section 7.

### 3.15 `chio.certify.check.v1`

(a) **Role:** `Subject` (MASTER-PLAN 3.1 CR list [R]; w1b 3.4 [R]). Signed at `crates/platform/chio-control-plane/src/certify/artifact.rs:282-296` [V] with the operator's certification seed (`chio certify check`); verified at `certify/verify.rs:12-29` [V] (self-verify under `signer_public_key`, Finding F3).

(b) **Body** (`CertificationCheckBody`, `crates/platform/chio-control-plane/src/certify/types.rs` [V], members as read; criterion, finding, summary, evidence and target structs in the same file [V]):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.certify.check.v1` | yes | none |
| `criteriaProfile` | string | 1..256 | yes | none |
| `checkedAt` | integer | u64 | yes | none |
| `target.toolServerId` | string | 1..256 | yes | none |
| `target.toolServerName` | string | 1..256 | no | none |
| `verdict` | string | enum `pass`, `fail` | yes | none |
| `summary.*` (10 counts) | integer | 0..2^53-1 | yes | were `usize` |
| `criteria` | array | `maxItems 256` | yes | bound |
| `criteria[].id` | string | 1..256 | yes | none |
| `criteria[].description` | string | ..4096 | yes | none |
| `criteria[].status` | string | enum `pass`, `fail` | yes | none |
| `evidence.evidenceProfile`, `evidence.provenanceMode`, `evidence.generatedReportMediaType` | string | 1..256 | yes | none |
| `evidence.scenariosDir`, `evidence.resultsDir` | string | 1..4096 | yes | none |
| `evidence.normalizedScenariosSha256`, `evidence.normalizedResultsSha256`, `evidence.generatedReportSha256` | string | `^[0-9a-f]{64}$` | yes | pattern |
| `evidence.generatedReportBytes` | integer | 0..2^53-1 | yes | was `usize` |
| `evidence.reportOutput` | string | 1..4096 | no | in Rust, absent from the generated schema [V] |
| `findings` | array | `maxItems 4096` (one per scenario result at most [U count]) | yes | bound |
| `findings[].kind` | string | 1..256 | yes | none |
| `findings[].message` | string | ..4096 | yes | none |
| `findings[].scenarioId`, `.peer`, `.deploymentMode`, `.transport` | string | 1..256 | no | in Rust, absent from the generated schema [V] |
| `findings[].status` | string | closed enum of `chio_conformance::ResultStatus` serde names [U list] | no | as above |

Envelope `SignedCertificationCheck {body, signer, signature}`: `signerPublicKey` becomes `signer` (`keyId`).

(c) none. The registry and any consumer resolve `signer` through a pinned `Subject` set of certification operators (new trust set, Finding F3).

(d) `"chio.certify.check.body-digest.v1"`. The registry's `artifact_id` today is SHA-256 over the whole signed artifact (`certify/verify.rs:31-35` [V]); after the freeze it is this body digest (Finding F5).

(e) Subject: `target.toolServerId`. Expiry absent: a certification is time-stamped evidence (`checkedAt`) and is superseded or revoked in the registry. Sequence absent: the registry orders entries. Audience absent (public). (f) `deny_unknown_fields` on all certify structs (none today [V]); `SignedCertificationCheck` gets `assert_not_impl_any!`. (g) section 7.

### 3.16 `chio.runtime-attestation-evidence.v1`

(a) **Role:** `AttestationAuthority` (role-table-ruled section 3 [R]). The signer is an outside runtime-attestation verifier service whose key Chio pins (`trusted_signer_keys`, `trusted_authority`); verified at `crates/platform/chio-control-plane/src/attestation/model.rs:283-305` and `crates/economy/chio-appraisal/src/attestation_verification.rs:36-53`; a key equal to the appraisal key is refused at `crates/trust/chio-finding-verifier/src/verify.rs:638-645` [R]. Not signed in-tree: there is no production signing call in this card's crates; the body is a Chio-defined format that the outside service signs with an ML-DSA-87 key, wrapper v2.

(b) **Body** (`RuntimeAttestationEvidence`, `crates/core/chio-core-types/src/capability/runtime_attestation.rs` struct at `:34` [V]; snake_case):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.runtime-attestation-evidence.v1` | yes | const added (the generated schema types it as free `string` [V]) |
| `verifier` | string | 1..256 | yes | none |
| `tier` | string | enum `none`, `basic`, `attested`, `verified` | yes | none |
| `issued_at`, `expires_at` | integer | u64; Rust `issued_at <= now < expires_at` | yes | none |
| `evidence_sha256` | string | `^[0-9a-f]{64}$` | yes | pattern |
| `runtime_identity` | string | 1..2048 | no | none |
| `workload_identity` | object | `{scheme, trustDomain, path, uri, credentialKind}` as `WorkloadIdentity` [U member list beyond the generated schema], strings bounded 1..2048 | no | bounds |
| `claims` | object | **open by design** (third-party claim set: `azureMaa`, `awsNitro`, `enterpriseVerifier`, `googleConfidentialVm` shapes); `maxProperties 32`; total canonical size of `claims` at most 65,536 bytes, checked in Rust | no | listed for freeze-README S1 |

Rule 1: no member names a classical algorithm today [V]; a vendor claim that carries a third-party algorithm name stays inside `claims` as third-party data (boundary register, MASTER-PLAN 5.5 [R]).

Envelope: 3.1 (`SignedExportPayload` impl, `runtime_attestation.rs` [V]).

(c) none; the verifier's pinned `AttestationAuthority` set.

(d) `"chio.runtime-attestation.evidence.body-digest.v1"`.

(e) Subject: `workload_identity` or `runtime_identity`. Expiry present. Audience absent; **replay risk noted:** evidence is not bound to a verifier nonce, so a captured evidence statement can be presented by another workload that claims the same identity until `expires_at`. Adding a nonce is a protocol change with the outside service; recorded as S-C6, not added. Sequence absent.

(f) 3.1; `RuntimeAttestationEvidence` gains `deny_unknown_fields` except inside `claims`. (g) section 7.

### 3.17 `chio.cluster.peer-signature.v1`

(a) **Role:** `ClusterPeer` (w1b 3.4 [R]). Signed at `crates/platform/chio-control-plane/src/trust_control/caller_credentials.rs:1420-1454` [V] with the node key file (`ClusterNodeIdentity`, `:909-913` [V]); verified at `:1040-1110` [V] against `ClusterPeerPins` (`:893-907` [V]), node id to key.

(b) **Body** (JSON built by `peer_signature_payload`, `caller_credentials.rs:1382-1401` [V]; no Rust struct; camelCase):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `scheme` | string | const `chio.cluster.peer-signature.v1` | yes | none (redundant with the wrapper; kept, not an algorithm) |
| `deployment` | string | 1..256 | yes | none |
| `recipient` | string | normalized cluster URL ..2048 | yes | none |
| `nodeId` | string | normalized cluster URL ..2048 | yes | none |
| `method` | string | enum `GET`, `POST`, `PUT`, `PATCH`, `DELETE` [U the set main uses] | yes | closed |
| `path` | string | 1..2048 | yes | none |
| `query` | string | ..8192 | yes | bound |
| `bodySha256` | string | `^[0-9a-f]{64}$` | yes | pattern |
| `nonce` | string | `^[0-9a-f]{64}$` (32 random bytes) | yes | pattern |
| `issuedAt` | integer | 0..2^53-1 | yes | **was `i64`** in Rust (`:1428` [V]); negative refused |
| `term` | integer or null | u64 | yes | none (null means no leader term) |

A typed struct `ClusterPeerRequestBody` with `deny_unknown_fields` replaces the `json!` literal in the wave 5 card, so the signer and the verifier build one type.

(c) none. Signature travels in `CLUSTER_AUTH_SIGNATURE_HEADER` as `sig1.` text (6,175 bytes; was 128 hex): the wave 5 card confirms the server's header size limit admits it [U]. The key is resolved by `nodeId` in `ClusterPeerPins`, which holds a `KeyId` and the key in config.

(d) `"chio.cluster.peer-request.body-digest.v1"`; no store keys on it today. The nonce cache keys on `(node_id, nonce)` (`:1313-1325` [V]), not on signature bytes: correct.

(e) All present on main and kept: audience `recipient` and `deployment` (checked against own configuration, `:1414-1418` doc [V]); purpose `method` and `path` and `query` and `bodySha256`; replay `nonce` plus `issuedAt` window (60 s, `:37-38` [V]); sequence `term`. Subject KeyId: absent; the pin is per `nodeId`.

(f) `PeerRequestSignature` (`:1404-1409` [V]) holds the signature as `String`; it gets `assert_not_impl_any!` once it holds a `Signature`. (g) section 7.

### 3.18 `chio.signer-readiness-probe.v1` (sent back, S-C2)

(a) **Registered role:** `ClusterPeer` (registry dump [R]). **Read on main:** the probe is signed by `sign_signer_readiness_probe` (`crates/platform/chio-control-plane/src/security.rs:92-103` [V]) with the **security receipt signer**: `NativeSecurityReceiptSink::ensure_receipts_ready` (`security/adapters/native_evidence.rs:135-139` [V]), whose same `signer` signs `ChioReceipt` (`:110-127` [V]), and the response simulation service's `signer` (`security/response_simulation.rs:234` [V]). The signature is discarded (`.map(|_| ())`); no code verifies it. No `ClusterPeer` key signs it. Under w1b the probe would be refused by the receipt key's `RoleSigner`, and the readiness check would fail closed at startup.

(b) **Body if kept** (`security.rs:96-99` [V]): `{schema: const "chio.signer-readiness-probe.v1", probe: enum "native_security_receipt", "response_simulation"}`; no change from main except the closed enum.

(c) to (f): n/a until ruled. (g) If deleted: `readiness_check_signs_no_artifact` (the readiness path calls `Signer::public_key()` and the post-sign self check of the first real signature instead). If kept under `Receipt`: `receipt_role_signs_the_readiness_probe_and_cluster_peer_refuses_it`.

Recommendation: DELETE (D1 pattern: signed, never verified, no reader). The author does not invent a role.

### 3.19 `chio.enterprise-migration-transition.v1` (role sent back, S-C3)

(a) **Registered role:** `Recovery` (registry dump [R]). **Read on main:** signed by `sign_enterprise_migration_transition` (`crates/platform/chio-store-sqlite/src/enterprise_migration_state.rs:255-281` [V]) with a dedicated **cage migration signer** that `chio mcp provision` generates (`crates/products/chio-cli/src/cli/mcp/provision.rs:68-69, 233, 501` [V]) and pins as the ledger's only trusted signer (`:559` [V]); also called from `crates/platform/chio-control-plane/src/keyring_runtime.rs:1797` [V] with a signer not read [U]. Verified against `trusted_signers` in `validate_transition` (`enterprise_migration_state.rs:322` [V]). The key is not the recovery root. Placing it under `Recovery` would let the migration key sign `chio.key-log.event.v1` and the 19 recovery artifacts (w1b 3.4 [R]), a confused deputy. The body is frozen below; only the role is held.

(b) **Body** (`EnterpriseMigrationTransitionBody`, `crates/security/chio-security-types/src/migration.rs:155-166` [V]; key `:136-142`; already `deny_unknown_fields`; snake_case):

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `signature_domain` | string | const `chio.enterprise-migration-transition.v1` | yes | none (redundant with the wrapper schema digest; kept, it is not an algorithm) |
| `schema_version` | integer | const 1 | yes | none |
| `key.deployment_id`, `key.scope_id` | string | `RecordId` bounds [U] | yes | none |
| `key.scope_kind` | string | enum `deployment`, `provider`, `tool_server` | yes | none |
| `key.control` | string | enum `key_log_verification`, `broker_credential_custody`, `broker_quota_enforcement`, `cage_enforcement`; Rust pairing check `:144-154` [V] | yes | none |
| `posture_digest`, `evidence_digest`, `authorization_digest`, `intent_digest` | array | exactly 32 integers 0..255, non-zero (Rust) | yes | bounds made exact (form kept, rule 2) |
| `trusted_at_unix_ms` | integer | 1..2^53-1 | yes | minimum 1 (Rust refuses 0) |
| `signer` | string | `keyId` | yes | replaces `signer_public_key` (hex text up to 8,192 bytes, `MAX_ENTERPRISE_MIGRATION_SIGNER_BYTES`, `:9` [V]) |

Envelope `EnterpriseMigrationTransition {body, signature}`: `signature` from hex `String` (up to 16,384 bytes) to the `signature` def; `MAX_ENTERPRISE_MIGRATION_SIGNER_BYTES` and `MAX_ENTERPRISE_MIGRATION_SIGNATURE_BYTES` are deleted.

(c) none; `trusted_signers` holds `KeyId`s resolved through the held role's resolver.

(d) `"chio.enterprise-migration.transition.body-digest.v1"`. Main's `enterprise_migration_transition_digest` hashes the whole transition, signature included (`enterprise_migration_state.rs:283-311` [V]), and the result is written as `migration_transition_digest` in the provision output (`provision.rs:121` [V]). Finding F5.

(e) Audience: `key.deployment_id` and `key.scope_*`. Purpose: `key.control`. Sequence: the store's head per key (`head`, `:248-251` [V]). Expiry absent: a transition records a one-way enforcement step. Subject: the scope.

(f) `EnterpriseMigrationTransition` derives `Eq, PartialEq` (`:221` [V]); gets `assert_not_impl_any!`. `EnterpriseMigrationKey` derives `Ord, Hash` and holds no signature: fine. (g) section 7.

## 4. Plan corrections that apply

- MASTER-PLAN 3 (one suite, `KeyId`, `pk1.`/`sig1.`, wrapper v2, SHA-256 identifiers) and 3.1 (closed role list; roles enforced where trust is decided; verifiers take the expected role) [R].
- MASTER-PLAN 5.2: signer members are `KeyId`s [R]. MASTER-PLAN 5.5: no algorithm members in Chio-native evidence bodies; third-party data stays as data [R].
- role-table-ruled rows for each id (section 1), D4 (Capability and GovernanceAuthority moves), D5 (venue keys; the capability-key routes stop: `generic_listing.rs:185, 237, 284, 332`, `issuance.rs:318, 408`), section 3 (`AttestationAuthority`), section 8 bullet "D5 deletes the trust-control public-registry listing routes" [R].
- w1b 3.4 rows for `Revocation`, `ClusterPeer`, `Subject` (certify check) [R].
- cutover-wave-items: "Passport revocation leaves stay unsigned" (dedicated `Revocation` key; tests); "Hedged signing breaks identity hashes"; "Generated wire types over signature text" [R].
- freeze-README rules 1 to 9 [R].
- CR-9 (synthetic anchors): touches none of these bodies. A federated delegation anchor is a `CapabilitySnapshot`, not a registry or reputation artifact. The CR-9 scoring question (anchor rows in reputation scoring, `chio-control-plane/src/reputation.rs:476-490` [R]) affects the inputs of 3.6's scorecard, not its body; it stays with the CR-9 item.

## 5. Dependencies and overlaps

- **Must land first:** freeze-README section 4 shared step (encodings table, example harness). f1-kernel-artifacts for the shared `SignedExportEnvelope` definition if it freezes one (S-C4).
- **Other f2 cards:** `f2-trust-service-capability` uses the same `SignedExportEnvelope` (3.1) and the same trust-service `Capability` key; the two cards must state the envelope identically. `f2-commerce-finding` owns the venue's other `chio.finding.*` and current-listing ids that cite the listing body digest (3.9); it must use `chio.registry.listing.body-digest.v1`.
- **Tranche 2 rows by directory:** T2-2 lists `chio-wire/v1/federation/` and T2-5 lists `chio-wire/v1/kernel/`; this card takes one file from each (S-C1).
- **Wave cards that change the Rust** (they follow these schemas, freeze-README rule 9): wave 2 (`chio-listing`, `chio-fiscal`, `chio-open-market`: body structs and Findings F3, F4, F7); wave 3 (`chio-credentials`, `chio-governance`, `chio-revocation-oracle`, `chio-reputation`: F1, F2, F9); wave 5 (`chio-control-plane`: signers, D5 route deletion, F5, F6, the readiness probe; `chio-store-sqlite`: migration digest; `chio-security-types`); wave 6 (`chio-cli` provision output field).

## 6. Must not change

- The passport revocation leaves stay unsigned; the signed root covers them (cutover-wave-items [R]).
- The cluster peer request keeps every binding member it has; none is dropped.
- `importGuardrails` and `boundary` stay informational-only and explicit-activation-only.
- The `same_tree` comparison and `check_history` forward-only rule of the partner mirror.
- No role is added; the enum stays at 33.
- Schema directories of these ids do not move.

## 7. Tests

Examples (freeze-README section 4): each id gets `freeze-1.json` (valid) and, in its family `examples/invalid/`, the invalid files below with `{path, keyword}` pins.

| Id | Invalid example | Pin `{path, keyword}` |
|---|---|---|
| each `SignedExportEnvelope` id | `<stem>-signer-key-member.json` (envelope with `signerKey`) | `{"", "additionalProperties"}` |
| each id | `<stem>-hex-signature.json` (128-hex signature) | `{"/signature", "minLength"}` |
| 3.2 to 3.4 | `public-issuer-discovery-signer-public-key.json` | `{"/body", "additionalProperties"}` |
| 3.2 | `public-issuer-discovery-guardrail-false.json` | `{"/body/importGuardrails/informationalOnly", "const"}` |
| 3.4 | `public-discovery-transparency-document-sha256.json` | `{"/body/entries/0", "additionalProperties"}` |
| 3.5, 3.6 | `portable-negative-event-float-severity.json` (`severity: 0.5`) | `{"/body", "additionalProperties"}` |
| 3.6 | `portable-reputation-summary-ppm-over-range.json` | `{"/body/effectiveScorePpm", "maximum"}` |
| 3.7, 3.9 | `listing-automatic-trust-admission.json` | `{"/body/boundary/automaticTrustAdmission", "const"}` |
| 3.11 | `governance-case-missing-charter-digest.json` | `{"/body", "required"}` |
| 3.13 | `market-penalty-missing-fee-schedule-digest.json` | `{"/body", "required"}` |
| 3.14 | `passport-revocation-root-signature-bytes.json` | `{"/signedRoot/signature", "additionalProperties"}` |
| 3.14 | `passport-revocation-root-short-root-hash.json` (31 bytes) | `{"/signedRoot/root/root_hash", "minItems"}` |
| 3.16 | `runtime-attestation-evidence-unknown-member.json` | `{"", "additionalProperties"}` |
| 3.17 | `cluster-peer-request-negative-issued-at.json` | `{"/issuedAt", "minimum"}` |
| 3.19 | `enterprise-migration-transition-signer-public-key.json` | `{"/body", "additionalProperties"}` |

Rust negative tests (written by the wave card named in section 5; names fixed here):

- **Shared (each `SignedExportEnvelope` verifier in this card):** `<id>_signed_by_a_key_outside_the_pinned_set_is_refused`; `<id>_with_an_empty_trusted_set_is_refused_before_any_signature_is_verified` (counting verifier records no call); `<id>_signed_under_another_role_is_refused`; `<id>_with_one_changed_body_byte_is_refused`; `<id>_with_an_unknown_body_member_is_refused`; `<id>_body_digest_is_unchanged_by_resigning` (sign twice, hedged: same body digest, different signatures).
- **3.2 to 3.4:** `public_discovery_document_is_not_verified_under_its_embedded_key` (an attacker-key document with `signer` set to the attacker's id is refused); `public_discovery_transparency_entry_digest_matches_the_served_document_body`; `public_discovery_import_refuses_a_lower_version_for_the_same_discovery_id`; `public_discovery_metadata_sha256_must_be_64_lowercase_hex`.
- **3.5, 3.6:** `portable_reputation_issuer_is_the_resolved_signer_not_issuer_operator_id`; `two_summaries_from_one_signer_with_different_issuer_operator_ids_count_once`; `summary_from_an_allowed_issuer_operator_id_but_unlisted_key_is_refused`; `portable_negative_event_with_a_float_severity_does_not_parse`; `scorecard_subject_differing_from_summary_subject_is_refused`.
- **3.7, 3.9:** `listing_signed_by_the_capability_key_is_refused` (D5); `listing_signer_differing_from_namespace_ownership_signer_is_refused`; `listing_signed_by_a_key_outside_the_seller_set_is_refused`; `listing_source_artifact_digest_is_the_source_body_digest`.
- **3.8:** `trust_activation_listing_digest_mismatch_is_refused`.
- **3.10, 3.13:** `fee_schedule_signed_by_the_penalty_key_is_refused`; `penalty_signed_by_the_capability_key_is_refused` (D5); `penalty_against_a_fee_schedule_body_other_than_the_pinned_digest_is_refused`; `penalty_against_a_case_body_other_than_the_pinned_digest_is_refused`.
- **3.11, 3.12:** `governance_case_signed_by_the_capability_key_is_refused` (D4 key split); `governance_case_evaluated_against_a_different_charter_with_the_same_id_is_refused`; `governance_case_older_than_the_accepted_case_with_the_same_id_is_refused`.
- **3.13 to F4:** `open_market_authority_set_per_role_refuses_a_governance_key_as_fee_schedule_signer`.
- **3.14:** `capability_key_cannot_sign_the_passport_revocation_root`; `revocation_page_whose_leaves_do_not_rebuild_the_signed_root_is_refused` (both from cutover-wave-items, property row 10 [R]); `passport_revocation_root_with_a_lower_epoch_is_refused`; `passport_revocation_root_signer_is_a_key_id_not_a_hex_key`.
- **3.15:** `certification_artifact_id_is_the_body_digest`; `certification_check_signed_outside_the_pinned_operator_set_is_refused`; `certification_registry_entry_survives_resigning_with_the_same_id` (hedged).
- **3.16:** `attestation_evidence_signed_by_the_appraisal_key_is_refused` (existing alias rule kept); `attestation_evidence_claims_over_the_size_cap_are_refused`; `expired_attestation_evidence_is_refused`.
- **3.17:** `cluster_peer_request_for_another_recipient_is_refused`; `cluster_peer_request_for_another_deployment_is_refused`; `cluster_peer_request_replayed_nonce_is_refused`; `cluster_peer_request_with_negative_issued_at_is_refused`; `cluster_peer_key_cannot_sign_a_receipt`.
- **3.19:** `enterprise_migration_transition_digest_is_the_body_digest`; `enterprise_migration_signer_cannot_sign_a_key_log_event` (whatever role S-C3 rules); `enterprise_migration_transition_signed_outside_trusted_signers_is_refused`.

w1b `tests/role_signer.rs` additions: `capability_signs_the_discovery_reputation_and_registry_ids_of_f2_control_plane`; `governance_authority_signs_exactly_its_schemas` gains the case, charter and penalty; `capability_role_refuses_governance_case_charter_and_penalty`; `operator_config_signs_exactly_its_schemas` gains the fee schedule; `subject_signs_the_registry_listing_and_capability_refuses_it`; `attestation_authority_signs_only_runtime_attestation_evidence`; `cluster_peer_signs_only_the_peer_request` (after S-C2). `role_table_matches_the_card` row counts follow.

## 8. Acceptance evidence

The freeze-README section 5 commands, in order, each exiting 0, and `python3 scripts/gen-signed-artifact-schemas.py --check` printing nothing.

Must print nothing on the freeze branch:

```
git grep -nE 'signerPublicKey|signer_public_key|signerKey|signature_bytes|documentSha256|listingSha256|sourceArtifactSha256' HEAD -- spec/schemas/chio-wire/v1/trust spec/schemas/chio-wire/v1/registry spec/schemas/chio-wire/v1/certify spec/schemas/chio-wire/v1/finding/registry-market-penalty-body.schema.json spec/schemas/chio-finding/v1/market-penalty.schema.json spec/schemas/chio-trust/v1/passport-revocation-root.schema.json spec/schemas/chio-wire/v1/federation/enterprise-migration-transition.schema.json
git grep -nE '"type": *"number"' HEAD -- spec/schemas/chio-wire/v1/trust/portable-negative-event.schema.json spec/schemas/chio-wire/v1/trust/portable-reputation-summary.schema.json
git grep -nE '\{128\}|ed25519' HEAD -- spec/schemas/chio-finding/v1/market-penalty.schema.json spec/schemas/chio-trust/v1/passport-revocation-root.schema.json
```

Must list only `freeze-*.json` files: `git ls-tree --name-only HEAD spec/schemas/signed-artifact-examples/<id>/` for each of the 18 ids (17 if S-C2 deletes the probe).

## 9. Unverified

- The optionality of each scorecard count (3.6) beyond `incidents_observed`; the `WorkloadIdentity` member list (3.16); `RecordId` bounds (3.19); the closed list of `ResultStatus` names (3.15); the HTTP method set of cluster peer requests (3.17); whether main enforces the ISO 4217 currency pattern.
- The signer behind `keyring_runtime.rs:1797` (3.19).
- The server header size limit for a 6,175-byte `sig1.` header (3.17).
- Rust `Option` versus generated `required` mismatches flagged in 3.8, 3.11 and 3.13: the generated schemas reflect captured fixtures, the Rust is authoritative; each was read in the Rust, not traced through every caller.
- The `findings` cap of 3.15 (4,096) is not derived from a measured maximum.
- Line numbers cited [R] from role-table-ruled were not re-read by this author.

## Findings on main

- **F1. Public discovery documents verify under their own embedded key.** `verify_signed_public_issuer_discovery` (`crates/trust/chio-credentials/src/discovery.rs:193-208` [V]), and the verifier and transparency twins (`:268-279`, `:334-345` region [V]) call `verify_wrapped(&document.body.signer_public_key, ..)`. Any key verifies its own document. Fix: 3.2 to 3.4, `signer` resolved through a pinned `Capability` set.
- **F2. Portable reputation issuer identity is a self-declared string.** `evaluate_portable_reputation` verifies each summary and event under its own `signer_key` (`portable_reputation.rs:551, 672` [V]) and then trusts `issuer_operator_id` for the allow list (`:622-633` region), the per-issuer weight (`:658-662`) and the one-per-issuer dedup (`:647-655`, `accepted_issuers` a `BTreeSet<String>`) [V]. Any key can claim an allowed issuer id. Fix: allow list, weights and dedup keyed by the resolved signer `KeyId`.
- **F3. Self-verify across the registry family.** `chio-open-market/src/authority.rs:11-77` verifies listing, activation, charter, case, fee schedule and penalty each under its own `signer_key` [V]; `chio-listing/src/util.rs:27-42` compares two embedded keys [V]; `certify/verify.rs:12-29` verifies under `signer_public_key` [V]. The open-market issue and evaluation paths do then pin (F4); the listing-only and certify paths do not. Fix: 3.1 verifier steps.
- **F4. One trusted list for three roles.** `ensure_open_market_issue_authority_signers` and `ensure_open_market_evaluation_authority_signers` (`chio-open-market/src/authority.rs:79-123` [V]) accept a fee schedule, a charter, a case, a penalty and an activation from any key in one `trusted_signers: &[PublicKey]`. A governance key passes as a fee-schedule signer. Fix: per-role resolvers (`OperatorConfig`, `GovernanceAuthority`, `Capability`).
- **F5. Identity over signed bytes (hedged-signing breakage).**
  - `TC/config_and_public.rs:1164, 1172`: `document_sha256 = sha256(canonical_json(issuer))`, the whole signed document [V]. Worse, `build_public_discovery_transparency_with_status` re-signs both documents on each call (`:1147-1148` [V]), so under hedged ML-DSA the digest never matches the document served by the separate issuer route. Fix: 3.4 `documentBodyDigest`.
  - `certify/verify.rs:31-35`: `certification_artifact_id` over the signed artifact; registry keyed by it (`certify/commands.rs:31, 169` [V]). Fix: 3.15 body digest.
  - `chio-store-sqlite/src/enterprise_migration_state.rs:283-311`: transition digest over the signed transition [V]; emitted as `migration_transition_digest` (`chio-cli/src/cli/mcp/provision.rs:121` [V]). Fix: 3.19 body digest.
- **F6. Listing compatibility digest over a signed value.** `TC/finding_verified_fix.rs:1232` sets `source_artifact_sha256: digest(finding)`, and `digest` is SHA-256 over the canonical JSON of whatever it is given (`:1674-1678` [V]); whether `Finding` holds a signature was not read [U]. Fix: 3.9 `sourceArtifactBodyDigest` under the source id's own domain.
- **F7. Listing envelope digest (economy, outside this card).** `chio-finding/src/envelope.rs:24-29` `signed_envelope_sha256` hashes the whole envelope, signature included, and `chio-open-market/src/finding_pheromone.rs:197, 206, 210, 621, 631` compare listings by it [V]. Under hedged signing a re-signed identical listing no longer matches. Fix: compare by `chio.registry.listing.body-digest.v1`. Owner: the wave 2 economy card and `f2-commerce-finding`.
- **F8. SHA-256 members checked for non-empty only.** `validate_non_empty_sha256` (`discovery.rs:491-498` [V]) accepts any non-blank text (tests use `"abc123"`, `:538` [V]). Fix: the `^[0-9a-f]{64}$` pattern in 3.2 to 3.4.
- **F9. Floats in signed bodies.** `severity: f64` (`portable_reputation.rs:240` [V]), `effective_score: f64` (`:174` [V]), every `MetricValue::Known(f64)` and `effective_weight_sum: f64` of the scorecard (`crates/trust/chio-reputation/src/model.rs:63-68, 263` [V]). Canonical JSON of floats depends on the number serializer of each SDK; a value that round-trips differently breaks the signature. Fix: integer parts per million (3.5, 3.6), S-C7.
- **F10. Readiness probe signs with the receipt key and nobody verifies it** (3.18).
- **F11. Migration signer filed under `Recovery`** (3.19): would grant a provision-generated key the recovery root's ids.
- **F12. Generated schemas lag the Rust.** `escalatedToOperatorIds` (governance case), `note` (penalty body), `reportOutput` and four `findings[]` members (certify) exist in Rust and are missing from the generated body schemas [V], because no captured example held them; with `additionalProperties: false` a valid artifact with those members fails schema validation today. The freeze examples include them.

## For the steward

- **S-C1. Placement by signer, not by directory.** freeze-README section 6 assigns tranche 2 rows by schema directory. This card takes ids by production signer (tranche 2 convention 5), so it pulls `chio-wire/v1/federation/enterprise-migration-transition` out of T2-2 and `chio-wire/v1/kernel/signer-readiness-probe` out of T2-5, and splits `chio-wire/v1/trust/`, `registry/` and `finding/` with other cards. Please confirm, or reassign by directory.
- **S-C2. `chio.signer-readiness-probe.v1`: role looks wrong (sent back).** Signed only by the security receipt signer, never verified (3.18). Recommendation: DELETE and replace the probe with `Signer::public_key()`. Alternative: `Receipt`. Not `ClusterPeer`.
- **S-C3. `chio.enterprise-migration-transition.v1`: role looks wrong (sent back).** A dedicated provision-generated migration key signs it (3.19); `Recovery` would let that key sign the key-log event and the recovery artifacts. Candidates within the 33: `OperatorConfig` (an operator records an enforcement posture), with its `trusted_signers` pin kept as the per-verifier pin. The author does not pick.
- **S-C4. One `SignedExportEnvelope` schema.** Several f2 cards use it. One file, `chio-wire/v1/trust/signed-export-envelope.schema.json`, is proposed; the location is the steward's call if tranche 1 or another card defines it first.
- **S-C5. Namespace sequence.** `chio.registry.namespace.v1` has no sequence, so an older `active` record can be replayed after `retired`. No verifier reads it on main, so nothing was added. If a reader is added, it needs `revision` (u64) first.
- **S-C6. Attestation evidence replay.** 3.16 has no verifier nonce; adding one changes the outside service's protocol.
- **S-C7. Floats to ppm integers.** 3.5 and 3.6 replace floats with integer parts per million and rename the members (`severityPpm`, `effectiveScorePpm`, `value_ppm`, `effective_weight_sum_ppm`). Please confirm the unit; the alternative is `number` with `minimum 0, maximum 1` and a canonical-number rule for every SDK.
- **S-C8. New binding members.** 3.11 adds `charterBodyDigest`, `listingBodyDigest`; 3.13 adds `feeScheduleBodyDigest`, `caseBodyDigest`. These are body changes beyond the key-id cutover, justified in each (e). Confirm.
- **S-C9. Renamed digest members.** `documentSha256` to `documentBodyDigest`, `listingSha256` to `listingBodyDigest`, `sourceArtifactSha256` to `sourceArtifactBodyDigest`. The rename makes the new meaning visible and makes an old body fail to parse. Confirm, or keep names and change meaning only.

## Review bar

1. **Domain separation:** met. Each id has its wrapper schema id and a named body-digest domain (3.2 to 3.19); the cluster request and migration body keep their in-body scheme strings.
2. **Identity over bodies:** met for every id here; three main sites fixed (F5), one recorded for the economy owner (F7). `assert_not_impl_any!` on every signature-bearing type (3.1 and per id f).
3. **Hedged signing:** met. `<id>_body_digest_is_unchanged_by_resigning` and `certification_registry_entry_survives_resigning_with_the_same_id`; F5 names the transparency re-sign defect.
4. **Constant time, zeroize, Debug:** n/a to schemas; no secret member in any body here (none of these ids is in `secretShapedMembers` [V]).
5. **Fail closed:** met. Empty trusted sets refuse before verification (shared tests); unknown members refused (`additionalProperties: false`, `deny_unknown_fields`); `const` guardrails.
6. **A negative test per property:** met in section 7, per id.
7. **Illegal states unrepresentable:** met where the schema can: closed enums, `const` booleans, `KeyId` not free text for subjects and signers (3.5, 3.6, 3.7, 3.9), integers not floats (F9). The verified-type rule is in 3.1 step 4.
8. **No TOCTOU:** met by 3.1 step 4 (the verified type is the one used); the open-market evaluator must consume the verified bodies, tested by the digest-pinning tests of 3.11 and 3.13.
9. **Replay, downgrade, confused deputy:** considered per id in (e). Gaps left open and named: S-C5 (namespace sequence), S-C6 (attestation nonce). Confused-deputy fixes: F2, F4, S-C3, the D4 and D5 key splits.
