# F2 secret broker: body freeze, tranche 2

- **Covers:** freeze-README section 6 row T2-10, the broker part of `spec/schemas/chio-wire/v1/security/` (the twelve broker wrapper ids and the three unsigned broker shapes that embed them). The rest of T2-10 (cage, active defense, detector, declassification, recovery) is not in this card.
- **Waves served:** 5 (`chio-secret-broker`, `crates/security`, directory default; `chio-store-sqlite` holds no broker table) and 6 (`chio-cli` native broker host, which signs the capability, the authority response and the register-attempt authorization).
- **Owning crates (production signing call):** `crates/security/chio-secret-broker` (SB) provides all twelve helpers, seven driven by the SecretBroker identity; `crates/products/chio-cli/src/cli/process_host/native_broker` (NB) drives the signer for `chio.broker-capability.v1`, `chio.broker-authority-response.v1` and `chio.broker-register-attempt-authorization.v1`; the caller (any Chio SDK or the CLI) signs `chio.broker-request-proof.v1`; the external audit runner signs `chio.broker-audit-runner-authorization.v1`.
- **Ref read:** arc `origin/main` at `2949907fc5`. Evidence tags: **[V]** read with `git show` or `git grep` in a named folder; **[R]** from a ruling or card in this folder; **[U]** not verified.
- **Status:** ARC #2054 lead approved Q1-Q8 at 23:43 ET. Typed projection vectors, frame capacity and implementation evidence remain open.

## 1. Goal

On the freeze branch the twelve broker wrapper ids have frozen body and envelope schemas: no algorithm or key-kind text, every embedded `PublicKey` replaced by a `KeyId` (`signer`, `issuer`, `subject`, `audience`), every digest that names another broker artifact computed over that artifact's body under a named domain and never over signature bytes, JSON-safe integer bounds, and the binding members that close cross-daemon and cross-authority replay. The one key that must travel (the caller's subject key, needed to verify the request proof) moves to an unsigned `keys` side table in the execute request. Each id's role row is the one in `role-table-ruled.md` [R].

## 2. Branch

`pq/freeze-f2-secret-broker`, from `project/pq-cutover` after the freeze-README section 4 shared step (encodings table and example harness). One PR. No Rust, Go, TypeScript or Python source is edited by hand (freeze-README section 1); the Rust changes in section 3 are recorded for the wave 5 broker card and the wave 6 CLI card.

## 3. Files and crates

### 3.0 Files touched

All paths under `spec/schemas/`. "Hand" means the file is not generator-owned: none of the eleven `broker-*-body-v1` / `-envelope-v1` pairs is listed under `artifacts` in `signed-artifact-schemas.json` [V, `grep broker` finds only the privileged audit challenge row at lines 165-170], so the card edits them directly. Their `registry.json` rows are hand rows with `schemaFile` (envelope) and `payloadSchemaFile` (body) [V].

| Path | Owner | Change |
|---|---|---|
| `chio-wire/v1/security/broker-capability-body-v1.schema.json` | hand | 3.2 |
| `chio-wire/v1/security/broker-capability-envelope-v1.schema.json` | hand | `signature` to `$ref` encodings `signature`; local `$defs/signature` deleted |
| `chio-wire/v1/security/broker-request-proof-body-v1.schema.json`, `-envelope-v1` | hand | 3.3 |
| `chio-wire/v1/security/broker-authority-request-body-v1.schema.json`, `-envelope-v1` | hand | 3.4 |
| `chio-wire/v1/security/broker-authority-response-body-v1.schema.json`, `-envelope-v1` | hand | 3.5 |
| `chio-wire/v1/security/broker-register-attempt-authorization-body-v1.schema.json`, `-envelope-v1` | hand | 3.6 |
| `chio-wire/v1/security/broker-execution-receipt-body-v1.schema.json`, `-envelope-v1` | hand | 3.7 |
| `chio-wire/v1/security/broker-execution-failure-receipt-body-v1.schema.json`, `-envelope-v1` | hand | 3.8 |
| `chio-wire/v1/security/broker-admin-mutation-receipt-body-v1.schema.json`, `-envelope-v1` | hand | 3.9 |
| `chio-wire/v1/security/broker-admin-control-receipt-body-v1.schema.json`, `-envelope-v1` | hand | 3.10 |
| `chio-wire/v1/security/broker-audit-runner-authorization-body-v1.schema.json`, `-envelope-v1` | hand | 3.11 |
| `chio-wire/v1/security/broker-audit-comparison-body-v1.schema.json`, `-envelope-v1` | hand | 3.12 |
| `chio-wire/v1/security/broker-privileged-audit-challenge-body.schema.json` | **generator** (`signed-artifact-schemas.json:165-170`) | changed only through `overrides` on that row (3.13) |
| `chio-wire/v1/security/broker-privileged-audit-challenge-v1.schema.json` (envelope) | hand | 3.13 |
| `chio-wire/v1/security/broker-execute-request-v1.schema.json` (unsigned, `chio.broker-execute.v1`) | hand | gains `keys` (3.1.3) |
| `chio-wire/v1/security/broker-execution-evidence-v1.schema.json` (unsigned) | hand | `capabilityDigest` description names the body domain (3.7); integer maxima |
| `chio-wire/v1/security/broker-attempt-registration-v1.schema.json` (unsigned) | hand | `proofDigest` redefined, `requestCanonicalDigest` redefined, `proofKeyId` to `keyId` (3.6) |
| `signed-artifact-schemas.json` | hand | `overrides` on the `chio.broker-privileged-audit-challenge.v1` row |
| `signed-artifact-examples/chio.broker-*/captured-*.json` (23 files [V]) | captured | deleted and replaced by `freeze-1.json` per id (freeze-README section 5): captured files carry hex Ed25519 keys and signatures and cannot validate |
| `signed-artifact-examples/chio.broker-*/freeze-1.json` (12 new) | hand | one valid envelope per id |
| `chio-wire/v1/security/examples/schemas.json` (new or extended) | hand | stem map for the invalid examples of section 7 |
| `chio-wire/v1/security/examples/invalid/broker-*.json` and `invalid-expectations.json` | hand | one invalid file per pinned `{path, keyword}` in section 7 |
| `scripts/schema-encoding-sites.json` | hand | every broker site remapped: `publicKey` sites to `keyId` (all of them; no broker body keeps a full key), `signature` sites to `signature` |
| `COVERAGE.md` | per steward S2 | one row per changed file if option (b) |

`registry.json` rows keep their `schemaFile` and `payloadSchemaFile` paths; nothing is renamed.

### 3.1 Shared rules for the family

**3.1.1 Envelopes.** The family has two envelope shapes on main [V]:

- `{body, signature}`, `deny_unknown_fields`: capability (`protocol.rs:430-435`), request proof (`proof.rs:32-37`), authority request and response (`authority_ipc.rs:110-133`), register-attempt authorization (`registration.rs:49-54`). The signer is named inside the body (`issuer`, `authorityKey`, `broker`, `authority`).
- `{body, signer: PublicKey, signature}`, `deny_unknown_fields`: execution receipt and failure receipt (`receipt.rs:288-302`), admin mutation and control receipts (`provision.rs:83-89, 202-208`), audit runner authorization (`audit.rs:278-284`), audit comparison (`audit.rs:733-739`), privileged audit challenge (`privileged_audit.rs:267-273`).

Both shapes stay (tranche 2 convention 1: an artifact with its own envelope keeps its shape). Frozen forms:

- Shape A: `{ "body": <body>, "signature": <signature> }`; the body names its signer as a `keyId` member (the name is fixed per id below). The verifier resolves that id through its pinned `RoleKeyResolver` for the id's role and refuses an unknown id.
- Shape B: `{ "body": <body>, "signer": <keyId>, "signature": <signature> }`. `signer` is outside the signed bytes, exactly as on main. Because a KeyId names a key, swapping `signer` can only point to another key the verifier already pins for the same role; the signature then fails. No member of shape B carries a full key.

Every envelope: `additionalProperties: false`, `required` lists every member. `signature` is `$ref` `crypto-encodings.v1.schema.json#/$defs/signature`; every key id is `#/$defs/keyId`. The signature is ML-DSA-87 over wrapper v2 (152 bytes) of the canonical body under the id's schema string [R w1a 3.1].

**3.1.2 Local `$defs` that go.** Every broker schema carries its own `publicKey` def (`^([0-9a-f]{64}|p256:...|hybrid:...:(ed25519|p256|p384)\+mldsa65)$`) and `signature` def [V, e.g. `broker-capability-body-v1.schema.json` `$defs/publicKey`, `broker-capability-envelope-v1.schema.json` `$defs/signature`]. Both are deleted in every file (freeze-README rule 1: the `(ed25519|p256|p384)\+mldsa65` suffix is an algorithm member). Every use becomes `$ref` to the encodings table.

**3.1.3 The `keys` side table.** Only one key must travel in this family: the caller's subject key, which the broker needs to verify `chio.broker-request-proof.v1` and which no broker or authority pins (the caller is whoever holds the capability). It travels beside the signed artifacts, in the unsigned execute request:

```
chio.broker-execute.v1  { schema, invocationId, capability, proof, request, keys }
keys: { "<keyId hex>": "<pk1. text>" }   propertyNames keyId, additionalProperties publicKey,
                                          minProperties 1, maxProperties 1
```

Reject duplicate JSON names before map construction. Verify the capability under the independently pinned route issuer and configured audience first. The broker builds a `KeySet` with `KeySet::from_untrusted_entries` (w1b 3.1: re-hash every key, refuse a mismatched or doubled id), then requires `keys` to hold exactly `capability.body.subject`, and verifies the proof under that key. The side table grants no trust (security-properties row 6): the key is trusted only because the capability, signed by the pinned `Capability` issuer, names its id as `subject`. Resolve all other signers from independent tenant and route pins. Never use `keys` for issuer, daemon, authority, runner or approver trust. In particular, replace the self-pin in `SB/authority_ipc.rs:190-211` that takes its trusted broker from the signed request. Require both external pins in live exchanges and offline verification including `audit.rs:1230-1243` and `privileged_audit.rs:455-508`. Carry the bundle’s `trustedAuthority` as a KeyId only. Never derive the expected authority, verification time or permitted skew from the bundle. Check against independent evidence and enforce the 30-second cap.

**3.1.4 Identity domains.** Each id has one body-digest domain, `"chio.secret-broker.<artifact>.body-digest.v1"` || 0x00, and its identity is SHA-256 of that domain followed by the canonical body (RFC 8785 canonical JSON as `CanonicalBytes` produces it). Every broker member that today stores a digest of another signed broker artifact is redefined to this body digest (section "Findings on main" lists each site). No identity digest in the family takes signature bytes.

**Nested inputs.** Sign and verify the full canonical wire body. For identity use its typed canonical projection, identical to that body except for these replacements. In `prepare_execution` replace the embedded execute request with its section 3.6 v2 request registration digest. In `control` use verified F6 authorization identity and the typed command payload. Bind operation, tenant, target and result variant. Replace a signed issue result with the verified capability body digest in both authority response and admin `responseDigest`. Preserve all other fields. Refuse unknown shapes, opaque fallbacks and invalid nested signatures, including on retries. Keep the signed transport for evidence. Freeze exact projections and independent re-signing vectors before use (`authority_ipc.rs:40-60,88-126`, `daemon.rs:455-471,693-710`).

For `authoritySnapshotDigest`, replace signed parent serialization (`kernel_admission/live_authority.rs:111-154`) with a versioned domain over verified parent and ordered delegation body references, audience, store, epoch, commit cut and verification time. Preserve mixed-cut rejection. Trace the operation request binding in `kernel_admission/registration.rs:171` through its producer before admitting `authorityMetadataDigest`. Recompute all four audit exchange digests from verified projections (`audit.rs:1324-1355`). For issue responses change the stored and replayed digest checks too (`provision.rs:926-931,976,1372`). Preserve separate exact transport commitments in supplemental quota checks. Require the kernel integration vectors in `w5-security.md` section 5.

| Id | Body-digest domain |
|---|---|
| `chio.broker-capability.v1` | `chio.secret-broker.capability.body-digest.v1` |
| `chio.broker-request-proof.v1` | `chio.secret-broker.request-proof.body-digest.v1` |
| `chio.broker-authority-request.v1` | `chio.secret-broker.authority-request.body-digest.v1` |
| `chio.broker-authority-response.v1` | `chio.secret-broker.authority-response.body-digest.v1` |
| `chio.broker-register-attempt-authorization.v1` | `chio.secret-broker.register-attempt-authorization.body-digest.v1` |
| `chio.broker-execution-receipt.v1` | `chio.secret-broker.execution-receipt.body-digest.v1` |
| `chio.broker-execution-failure-receipt.v1` | `chio.secret-broker.execution-failure-receipt.body-digest.v1` |
| `chio.broker-admin-mutation-receipt.v1` | `chio.secret-broker.admin-mutation-receipt.body-digest.v1` |
| `chio.broker-admin-control-receipt.v1` | `chio.secret-broker.admin-control-receipt.body-digest.v1` |
| `chio.broker-audit-runner-authorization.v1` | `chio.secret-broker.audit-runner-authorization.body-digest.v1` |
| `chio.broker-audit-comparison.v1` | `chio.secret-broker.audit-comparison.body-digest.v1` |
| `chio.broker-privileged-audit-challenge.v1` | `chio.secret-broker.privileged-audit-challenge.body-digest.v1` |

Existing domains that already hash bodies, not signatures, are kept unchanged [V]: `chio.broker-caller-headers.v1`, `chio.broker-caller-options.v1` (`proof.rs:12-13`), `chio.broker-canonical-request.v1` (`service/request_digest.rs:6`, over `request.request` only, `:21-28`), `chio.broker-credential-reference.v1` (`receipt.rs:20`), `chio.broker-privileged-audit-session-commitment.v1` (`privileged_audit.rs:66`, over the runner authorization body, `:1196-1215`), `chio.broker-audit-id.v1`, `chio.broker-audit-reference-source.v1`, `chio.broker-audit-reference-request.v1`, `chio.broker-audit-intent.v1` (`audit.rs:36-39`), `chio.broker-attempt-identifiers.v1` (`store.rs:8`), `chio.revocation-set.v1` (`revocation.rs:9`). Domains whose input changes are listed in "Findings on main" with their new version string.

**3.1.5 Integer bounds.** Main writes `positiveU64` as `maximum 18446744073709551615` and `u64` likewise in the authority schemas and the challenge envelope [V]. Every such member becomes `maximum 9007199254740991` (tranche 2 convention 2): the Python, TypeScript and Go generated validators and the JSON parsers in the SDKs do not hold a `u64` above 2^53 exactly. Members bounded tighter on main (`u32` adapter versions, `maximumExecutions`, byte counts, ports, TTL) keep their bound. No float member exists in the family [V].

**3.1.6 Identifiers.** The family's `identifier` def (`minLength 1, maxLength 512`) is kept: it is the code's own bound (`validate_identifier(.., 512)`, e.g. `provision.rs:77`, `registration.rs` via `validate_identifier`) and is tighter than nothing; tranche 2's 256 default yields to the code.

**3.1.7 Generated wire types.** Every broker body and envelope struct keeps `#[serde(rename_all = "camelCase", deny_unknown_fields)]` (all have it on main [V]). The envelope structs (`SignedBrokerCapability`, `RequestProof`, `SignedAuthorityRequest`, `SignedAuthorityResponse`, `SignedRegisterAttemptAuthorization`, `SignedBrokerReceipt`, `SignedBrokerFailureReceipt`, `SignedAdminMutationReceipt`, `SignedAdminControlReceipt`, `SignedBrokerAuditRunnerAuthorization`, `SignedBrokerAuditComparison`, `SignedBrokerPrivilegedAuditChallenge`) and every struct that contains one (`BrokerExecuteRequest`, `BrokerExecuteResponse`, `BrokerExecuteFailure`, `AuthenticatedAttemptRequest`, `BrokerPrivilegedAuditEvidenceBundle`) retain only their necessary existing traits, never `Hash`, `Ord` or `PartialOrd`. In particular the privileged bundle at `privileged_audit.rs:443-453` keeps just Serialize and Deserialize; the wave 5 card adds `static_assertions::assert_not_impl_any!(T: Hash, Ord, PartialOrd)` for each. Keep `VerifiedAuthorityExchange` private-field and constructible only by verification (`authority_ipc.rs:135-146`). Assert it lacks `Deserialize`, `Hash`, `Ord` and `PartialOrd`. None derives them on main [V for the twelve listed at their lines above]. The typify module regenerated by `cargo xtask codegen --lang rust` stays test-only (cutover-wave-items, "Generated wire types" [R]); the codegen setting that stops `Hash`/`Ord` on signature-text types covers the `signature` def these schemas now reference.

### 3.2 `chio.broker-capability.v1`

**(a) Role.** `Capability` [R role-table-ruled, row `chio.broker-capability.v1`]: the per-route broker capability issuer seed (`issuer_seed_file`), signed at `SB/capability.rs:18` via `NB/preparation.rs:206-245` (key `:82-83`), verified at `SB/kernel_admission.rs:156` against `trusted_capability_issuer` [R].

**(b) Body.** Rust `BrokerCapabilityBody`, `SB/protocol.rs:366-388` [V]; `deny_unknown_fields`. Schema shape A, signer member `issuer`.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.broker-capability.v1` | yes | none |
| `issuer` | string | `keyId` | yes | was `PublicKey` (hex or prefixed text); now the issuer's KeyId |
| `capabilityId` | string | identifier (1..512) | yes | none |
| `parentCapabilityId` | string | identifier | yes | none |
| `subject` | string | `keyId` | yes | was `PublicKey`; now KeyId of the caller key that signs the request proof |
| `audience` | string | identifier | yes | none |
| `issuedAtUnixSeconds` | integer | 0..9007199254740991 | yes | maximum added |
| `notBeforeUnixSeconds` | integer | 0..9007199254740991 | yes | maximum added |
| `expiresAtUnixSeconds` | integer | 1..9007199254740991 | yes | maximum added |
| `credential` | object `credentialRef` {`provider` identifier, `credentialId` identifier, `version` integer 1..9007199254740991} | closed | yes | `version` maximum added |
| `providerAdapterId` | string | identifier | yes | none |
| `providerAdapterVersion` | integer | 1..4294967295 | yes | none |
| `destination` | object {`scheme` enum `https`,`http`; `normalizedHost` 1..253, no upper case, space, `/`, `*`; `explicitPort` 1..65535; `exactPathAndQuery` 1..16384; `method` enum GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS} | closed | yes | none |
| `constraints` | object {`allowedCallerHeaders`, `providerOwnedHeaders` arrays maxItems 64 unique, item 1..128 `^[a-z0-9-]+$`; `maximumBodyBytes` 0..524288; `requiredBodySha256` 64-hex; `requiredPreviewSha256` 64-hex or null; `redirectPolicy` const `disabled`; `maximumResponseBytes` 1..2097152; `streamingAllowed` boolean; `maximumTimeoutMs` 1..120000} | closed | yes | none |
| `brokerQuotaKeyId` | string | identifier | yes | none (a quota key, not a crypto key) |
| `maximumExecutions` | integer | 1..4294967295 | yes | none |
| `consumption` | string | const `capture_before_dispatch` | yes | none |
| `revocationId` | string | identifier | yes | none |
| `proof` | object {`mode` const `public_key`; `nonceTtlSeconds` 1..300} | closed | yes | **`callerPublicKey` deleted.** On main it must equal `subject` (`protocol.rs:412`, check `self.subject != self.proof.caller_public_key`); with both as KeyIds the duplicate carries nothing, and one member cannot disagree with itself |

**(c) `keys`.** None in the capability envelope: `issuer` is resolved through the pinned `Capability` resolver (`trusted_capability_issuer`). The subject's full key travels in the execute request's `keys` (3.1.3).

**(d) Identity.** `capability_digest` = SHA-256(`"chio.secret-broker.capability.body-digest.v1"` || 0x00 || canonical body). Main hashes the whole signed capability, signature included (`SB/capability.rs:84-89`) and uses it as the hold's `authorization_artifact_digest`, the evidence `capabilityDigest`, the failure receipt `capabilityDigest` and the audit `capabilitySha256` (Findings F1).

**(e) Binding members.** Audience: present (`audience`, the configured identifier checked in `service/authorization.rs:32-62` and `capability.rs:40-63`). Purpose: present as the closed `destination`, `constraints` and `credential` triple, which together name the single upstream call it authorises. Subject KeyId: present (`subject`). Expiry: present (`notBefore`, `expiresAt`; main refuses `issuedAt > notBefore` and `notBefore >= expiresAt`, `protocol.rs:408-409`). Sequence: absent by design: use is counted by `maximumExecutions` under `brokerQuotaKeyId` and stopped by `revocationId`, both enforced by the authority's hold ledger, so a counter in the body would add nothing.

**(f) Wire type.** `BrokerCapabilityBody`, `ProofBinding`, `CredentialRef`, `BrokerDestination`, `RequestConstraints` keep `deny_unknown_fields` [V]. `SignedBrokerCapability` derives no `Hash`/`Ord` (3.1.7). `ProofBinding::validate` loses its `is_weak_ed25519` check (`protocol.rs:347`) with the field.

**(g) Negative tests.** Section 7.

### 3.3 `chio.broker-request-proof.v1`

**(a) Role.** `Subject` [R]: the caller's own key, equal to `capability.body.proof.caller_public_key` on main (`SB/proof.rs:47-51` sign, `:68`; verify `SB/kernel_admission.rs:165` [R]). After the freeze: equal to `capability.body.subject`.

**(b) Body.** Rust `RequestProofBody`, `SB/proof.rs:15-30` [V]; `deny_unknown_fields`. Shape A, signer member `signer`.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.broker-request-proof.v1` | yes | none |
| `brokerCapabilityId` | string | identifier | yes | none |
| `parentCapabilityId` | string | identifier | yes | none |
| `credential` | `credentialRef` | as 3.2 | yes | none |
| `capabilityExpiresAtUnixSeconds` | integer | 1..9007199254740991 | yes | maximum added |
| `destination` | `destination` | as 3.2 | yes | none |
| `bodySha256` | string | 64-hex | yes | none (SHA-256 of the raw request body, `proof.rs:152-154`) |
| `callerHeadersSha256` | string | 64-hex | yes | none (domain `chio.broker-caller-headers.v1`) |
| `callerOptionsSha256` | string | 64-hex | yes | none (domain `chio.broker-caller-options.v1`) |
| `nonce` | string | 16..128, `^[A-Za-z0-9_-]+$` | yes | none |
| `issuedAtUnixSeconds` | integer | 0..9007199254740991 | yes | maximum added |
| `signer` | string | `keyId` | yes | **renamed from `authorityKey`** and changed from `PublicKey` to KeyId (MASTER-PLAN 5.2 naming). Must equal `capability.body.subject` |

New member considered and refused: `capabilityDigest`. The proof already binds `brokerCapabilityId`, `parentCapabilityId`, `credential`, `capabilityExpiresAt` and is checked field by field against the presented capability (`proof.rs:113-123`); with the issuer pinned and capability ids unique per issuer [U uniqueness enforced], a digest adds nothing.

**(c) `keys`.** The subject key travels in `chio.broker-execute.v1` `keys` (3.1.3). The proof envelope itself carries none.

**(d) Identity.** `proof_digest` = SHA-256(`"chio.secret-broker.request-proof.body-digest.v1"` || 0x00 || canonical body). Main hashes the signed proof (`proof.rs:167-171`) and stores it in the attempt registration (`kernel_admission/registration.rs:161`, `service/authorization.rs:378`, SQLite `proof_digest` column `sqlite.rs:155`) and the audit `proofSha256` (Findings F2).

**(e) Binding.** Audience: absent in the proof, present transitively: the proof names `brokerCapabilityId`, whose capability names `audience`. Purpose: present (destination plus the three request digests bind one exact request). Subject KeyId: present (`signer`, must equal the capability subject). Expiry: present (`issuedAt` + `nonceTtlSeconds` of the capability, and inside the capability interval, `proof.rs:89-108`). Sequence: replaced by the single-use `nonce`, recorded in the attempt registration (`proofNonce`, `nonceExpiresAtUnixSeconds`, `store.rs:105-106`). Downgrade: the check `proof.signature.algorithm() != proof.body.authority_key.algorithm()` (`proof.rs:123`) is deleted with the algorithm API; one suite leaves nothing to downgrade.

**(f) Wire type.** `RequestProof` derives no `Hash`/`Ord` (3.1.7).

### 3.4 `chio.broker-authority-request.v1`

**(a) Role.** `SecretBroker` [R]: the broker daemon's sealed identity key, signed at `SB/authority_ipc.rs:668` via `:303` (key `SB/daemon_runtime.rs:644-652`), verified by the authority server against `trusted_broker` (`authority_ipc.rs:495, 587` [V]).

**(b) Body.** Rust `AuthorityRequestBody`, `SB/authority_ipc.rs:100-108` [V]; `deny_unknown_fields`. Shape A, signer member `signer`.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.broker-authority-request.v1` | yes | none |
| `requestId` | string | `authorityRpcIdentifier` (1..512, no control characters, no leading or trailing space) | yes | none (32 random bytes hex on main, `authority_ipc.rs:649`) |
| `issuedAtUnixSeconds` | integer | 1..9007199254740991 | yes | `positiveU64` maximum lowered from 2^64-1 |
| `signer` | string | `keyId` | yes | **renamed from `broker`**, `PublicKey` to KeyId |
| `audience` | string | `keyId` | yes | **new**: KeyId of the authority (`Dispatch` key) the request is addressed to |
| `operation` | object, `oneOf` closed by `kind` | see below | yes | nested changes below |

`operation` keeps its nine variants and `kind` tags (`authority_ipc.rs:40-52`): `capabilities`; `prepare_execution` (`request`: `chio.broker-execute.v1`, which now carries `keys`); `verify_live_parent` (`capabilityLivenessRequest`: `expectedSubject` changes from `publicKey` to `keyId`; `nowUnixSeconds` maximum 2^53-1); `check_broker_revocation`; `query_execution_hold`, `authorize_execution_hold` (`quotas` 1..8, `authorityMetadataDigest`), `reverse_execution_hold` (`proofDispatchDidNotBegin` const true), `capture_execution_hold` (`revocationIds` 1..128 unique, `revocationSetDigest`, `authorizationArtifactDigest` now the capability body digest of 3.2 (d), `authorityMetadataDigest`); `control` (`operation` enum `issue`,`revoke`,`status`; `authorization` byte array 1..65536; `payload` byte array 1..1048576). The byte arrays stay arrays of integers 0..255 as on main [V]; see Q4 below.

**(c) `keys`.** None: `signer` resolved through the pinned `SecretBroker` resolver (`trusted_broker`); `audience` is compared with the server's own key id.

**(d) Identity.** SHA-256(`"chio.secret-broker.authority-request.body-digest.v1"` || 0x00 || canonical projection in 3.1.4). Main's `signed_request_digest` hashes the signed request (`authority_ipc.rs:897-902`) and the response binds it as `requestDigest` (Findings F3).

**(e) Binding.** Audience: **added**. On main the body names only the broker; a request a broker signs for authority A verifies at any authority that pins the same broker key, and the result it obtains (a live-parent check, a revocation snapshot, a hold capture) is then attributed to A. The member closes that confused-deputy path; the server refuses `audience != own key id` before acting. Purpose: present (`operation`). Subject KeyId: present (`signer`). Expiry: present as freshness, `issuedAt` within `maximum_clock_skew_seconds` (at most 30, `authority_ipc.rs:38, 241, 513`). Sequence: absent; `requestId` is a 256-bit random nonce. Main keeps no seen-set of `requestId` on the server [V: no such store in `authority_ipc.rs`], so a captured request replays inside the 30-second window; the hold operations are idempotent by their event ids [U], but `control` is not shown to be. Atomically reserve the verified `requestId` under trusted broker and authority pins before handler entry. Share a durable bounded set across workers and restarts through the inclusive validity interval, at least twice skew from first acceptance. Refuse replay, saturation, clock rollback, storage error or ambiguous completion. No live eviction. Offline verification consumes no live entry.

**(f) Wire type.** `SignedAuthorityRequest` derives no `Hash`/`Ord`.

### 3.5 `chio.broker-authority-response.v1`

**(a) Role.** `Dispatch` [R role-table-ruled section 6]: the host broker authority seed `native_broker.authority_seed_file`, pinned by the daemon as `authority_public_key`; signed at `SB/authority_ipc.rs:757` via `:598`; signer bound at `NB/authority.rs:92-98`, `NB/config.rs:11-12, 228-229` [R].

**(b) Body.** Rust `AuthorityResponseBody`, `SB/authority_ipc.rs:117-126` [V]. Shape A, signer member `signer`.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.broker-authority-response.v1` | yes | none |
| `requestId` | string | `authorityRpcResponseIdentifier` (1..512) | yes | none |
| `requestDigest` | string | 64-hex | yes | **redefined**: body digest of the request (3.4 d), not the signed-request digest |
| `issuedAtUnixSeconds` | integer | 1..9007199254740991 | yes | maximum lowered |
| `signer` | string | `keyId` | yes | **renamed from `authority`**, `PublicKey` to KeyId |
| `result` | object, `oneOf` by `kind` | closed | yes | nested changes below |

`result` keeps its seven variants (`authority_ipc.rs:88-98`): `capabilities` (`profile` const `authoritative_hold_event`, four booleans); `prepared` (`trustedExecutionContext`: `quotas` 1..8, `authorityMetadataDigest`, `revocationAuthorityDomain`, `sourceReceiptIds` 0..64 unique); `live_parent` (`liveParent.subject` from `publicKey` to `keyId`; `delegationAncestorIds` 0..128 unique; `authoritySnapshotDigest` 64-hex (3.1.4)); `revocation` (`commitIndex` 0..2^53-1); `hold` (`holdState` enum `unknown`,`denied`,`held`,`reversed` or `{captured}` with four commit indices and `leaderEpoch`, each 0..2^53-1); `control` (byte array 0..1048576); `rejected` (`code` identifier).

**(c) `keys`.** None: `signer` resolved through the pinned `Dispatch` resolver (`authority_public_key`).

**(d) Identity.** SHA-256(`"chio.secret-broker.authority-response.body-digest.v1"` || 0x00 || canonical projection in 3.1.4). `VerifiedAuthorityExchange::response_sha256` hashes the signed response (`authority_ipc.rs:178-185`) and is retained as audit evidence (Findings F3).

**(e) Binding.** Audience: present transitively: `requestDigest` binds the request body, which names the broker (`signer`) and, after this card, the authority (`audience`). Purpose: present (`result` kind must match the request `operation` kind [U where checked]). Subject: n/a. Expiry: freshness by `issuedAt` within the same skew. Sequence: `requestId` plus `requestDigest` make it a reply to exactly one request; a reply cannot be moved to another request. No member added.

### 3.6 `chio.broker-register-attempt-authorization.v1`

**(a) Role.** `Dispatch` [R]: the same host broker authority seed as 3.5; signed at `SB/registration.rs:179` via `SB/ipc_client.rs:140`, signer `chio-cli/src/cli/process_host/native_broker.rs:220, 248`; verified at `SB/daemon.rs:609` (and `:636` for `prepare`) against `trusted_authority` [V daemon.rs:598-650].

**(b) Body.** Rust `RegisterAttemptAuthorizationBody`, `SB/registration.rs:38-47` [V]. Shape A, signer member `signer`.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.broker-register-attempt-authorization.v1` | yes | none |
| `action` | string | enum `register`, `prepare`, `release` | yes | none |
| `tenantScope` | string | identifier | yes | none |
| `registrationDigest` | string | 64-hex | yes | **input changes**: domain `chio.broker-register-attempt.v1` (`registration.rs:18, 92-101`) becomes `chio.broker-register-attempt.v2`, because the registration it covers now carries body digests (below) |
| `issuedAtUnixSeconds` | integer | 1..9007199254740991 | yes | maximum added |
| `signer` | string | `keyId` | yes | **renamed from `authority`**, `PublicKey` to KeyId |
| `audience` | string | `keyId` | yes | **new**: KeyId of the broker daemon's `SecretBroker` identity the authorization is for |

The unsigned registration it covers, `chio.broker-attempt-registration.v1` (`store.rs:94-110`), changes with it: `proofDigest` becomes the proof body digest (3.3 d); `requestCanonicalDigest` (domain `chio.broker-execute-request-registration.v1`, `registration.rs:19-20, 103-120`) is computed over `invocationId`, the capability body digest, the proof body digest and the canonical `request`, not over the whole `BrokerExecuteRequest` with its two signatures, and its domain becomes `chio.broker-execute-request-registration.v2`; `proofKeyId` becomes a `keyId` (the proof signer).

**(c) `keys`.** None: `signer` resolved through the pinned `Dispatch` resolver (`trusted_authority`).

**(d) Identity.** SHA-256(`"chio.secret-broker.register-attempt-authorization.body-digest.v1"` || 0x00 || canonical body). Nothing on main hashes this envelope [V: no digest function over `SignedRegisterAttemptAuthorization` in `SB`].

**(e) Binding.** Audience: **added**. One host authority key may front several broker daemons for one tenant [U: whether a host runs more than one daemon per tenant]; the body names only the tenant, so an authorization for daemon A is accepted by daemon B with the same tenant and pin. Purpose: present (`action`; main passes the expected action to the verifier, `daemon.rs:612, 639`). Subject: present through `registrationDigest`, which binds the attempt ids, capability ids and proof. Expiry: require a positive `issuedAt` and trusted time within inclusive `issuedAt.saturating_sub(skew)` and `issuedAt.checked_add(skew)`, refusing overflow (`registration.rs:210-264`). Sequence: the registration's attempt ids are single-use in the broker store [U]; no member added.

### 3.7 `chio.broker-execution-receipt.v1`

**(a) Role.** `SecretBroker` [R]: signed at `SB/receipt.rs:313` via `SB/service/custody/execution.rs:693`.

**(b) Body.** Rust `BrokerReceiptBody`, `SB/receipt.rs:169-196` [V]. Shape B.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `receiptId` | string | identifier | yes | none |
| `issuedAtUnixSeconds` | integer | 1..9007199254740991 | yes | maximum added |
| `evidence` | object `chio.broker-execution-evidence.v1` {`schema` const; `attemptId`, `invocationId`, `holdId` identifier; `requestDigest`, `capabilityDigest`, `revocationSetDigest`, `responseBodySha256`, `responseHeadersSha256` 64-hex; `budgetCommitIndex`, `revocationCommitIndex`, `authorityCommitIndex`, `leaderEpoch` 0..9007199254740991; `upstreamStatus` 100..599} (`protocol.rs:527-544`) | closed | yes | `capabilityDigest` **redefined** as the capability body digest; four index maxima added |
| `operationId`, `authorizeEventId`, `captureEventId`, `parentCapabilityId`, `brokerCapabilityId` | string | identifier | yes | none |
| `subject` | string | `keyId` | yes | `PublicKey` to KeyId |
| `credentialReferenceHash` | string | 64-hex | yes | none |
| `credentialVersion` | integer | 1..9007199254740991 | yes | maximum added |
| `normalizedDestination` | `destination` | as 3.2 | yes | none |
| `requestBodySha256`, `callerHeadersSha256`, `callerOptionsSha256` | string | 64-hex | yes | none |
| `quotas` | array of {`keyId` identifier, `maximumExecutions` 1..4294967295} | 1..8, unique | yes | none (`keyId` here is a quota key name, not a KeyId; see Q5 below) |
| `brokerQuotaKeyId`, `providerAdapterId` | string | identifier | yes | none |
| `providerAdapterVersion` | integer | 1..4294967295 | yes | none |
| `requestBodyBytes` | integer | 0..524288 | yes | none |
| `responseBodyBytes` | integer | 0..2097152 | yes | none |
| `sourceReceiptIds` | array of identifier | 0..64, unique | yes | none |
| `outcome` | string | const `completed` | yes | none |

Envelope: `{body, signer: keyId, signature}`; `signer` was `PublicKey`.

**(c) `keys`.** None: `signer` resolved through the pinned `SecretBroker` resolver (the caller's `ipc_client` and the reconciler pin the broker identity [U exact pin line]).

**(d) Identity.** SHA-256(`"chio.secret-broker.execution-receipt.body-digest.v1"` || 0x00 || canonical body). Main's `receipt_digest` hashes the signed receipt (`receipt.rs:443-447`), stores it in a `UNIQUE` column (`receipt.rs:540, 561`), and builds the caller-facing `receipt_reference` `broker-receipt-sha256-<digest>` from it (`service/custody/execution.rs:735`) (Findings F4).

**(e) Binding.** Audience: n/a (evidence, verified by anyone pinning the broker). Purpose: present (`outcome` const and the evidence). Subject: present. Expiry: n/a (a receipt records a past fact). Sequence: `receiptId` plus `operationId`, unique in the store. No member added.

### 3.8 `chio.broker-execution-failure-receipt.v1`

**(a) Role.** `SecretBroker` [R]: signed at `SB/receipt.rs:382` via `SB/service/failure.rs:708-725`.

**(b) Body.** Rust `BrokerFailureReceiptBody`, `SB/receipt.rs:61-78` [V]. Shape B.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `receiptId` | string | identifier | yes | none (`broker-failure-terminal-<digest>`, `service/failure.rs:298-301`) |
| `issuedAtUnixSeconds` | integer | 1..9007199254740991 | yes | maximum added |
| `stage` | string | enum `admission`, `hold`, `capture`, `dispatch`, `response`, `receipt_persistence` | yes | none |
| `outcome` | string | enum `denied`, `reversed`, `failed`, `unknown` | yes | none |
| `diagnosticCode` | string | 6..128, `^chio\.[a-z0-9._-]+$` | yes | none |
| `requestDigest` | string | 64-hex | yes | none in form; its fallback input changes (Findings F5) |
| `capabilityDigest` | string or null | 64-hex | yes | **redefined** as capability body digest |
| `attemptId`, `invocationId`, `holdId`, `parentCapabilityId`, `brokerCapabilityId` | string or null | identifier | yes | none |
| `dispatchKnowledge` | string | enum `not_started`, `not_committed`, `committed`, `unknown` | yes | none |

Nullable members stay `oneOf [x, null]` and stay required, so absence is never confused with null (main serialises `Option` as null, no `skip_serializing_if` [V `receipt.rs:71-76`]).

**(c) `keys`.** None, as 3.7.

**(d) Identity.** SHA-256(`"chio.secret-broker.execution-failure-receipt.body-digest.v1"` || 0x00 || canonical body). Main's `failure_receipt_digest` hashes the signed receipt (`receipt.rs:449-454`) and the caller checks `receipt_reference == "broker-failure-receipt-sha256-<digest>"` (`service/ipc/response.rs:108-111`) (Findings F4).

**(e) Binding.** As 3.7. No member added.

### 3.9 `chio.broker-admin-mutation-receipt.v1`

**(a) Role.** `SecretBroker` [R]: signed at `SB/provision.rs:100` via `SB/daemon.rs:547`.

**(b) Body.** Rust `AdminMutationReceiptBody`, `SB/provision.rs:42-55` [V]. Shape B.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `operationId` | string | 64-hex | yes | **input changes** (Findings F6): `chio.broker-admin-operation.v1` becomes `.v2` over the new authorization digest |
| `requestId` | string | identifier | yes | none |
| `intentDigest` | string | 64-hex | yes | none (domain `chio.broker-admin-intent.v1`, over the intent) |
| `authorizationDigest` | string | 64-hex | yes | **redefined**: domain `chio.broker-admin-authorization.v2` over the ascending list of the approval tokens' body digests (`GovernedApprovalToken::artifact_digest`, body-only v2 by w1a [R cutover-wave-items, "digests changed or kept"]), not over the raw authorization bytes |
| `operation` | string | enum `provision`, `rotate`, `disable`, `delete` | yes | none |
| `tenantScope` | string | identifier | yes | none |
| `credential` | `credentialRef` | as 3.2 | yes | `version` maximum added |
| `completedAtUnixSeconds` | integer | 1..9007199254740991 | yes | maximum added |
| `outcome` | string | const `applied` | yes | none |

**(c) `keys`.** None.

**(d) Identity.** SHA-256(`"chio.secret-broker.admin-mutation-receipt.body-digest.v1"` || 0x00 || canonical body). Main's `admin_mutation_receipt_digest` hashes the signed receipt (`provision.rs:151-157`) into a `UNIQUE` `receipt_digest` column (`provision.rs:544, 553`) (Findings F4).

**(e) Binding.** Audience: n/a. Purpose: present (`operation`, `intentDigest`). Subject: n/a. Expiry: n/a. Sequence: `operationId`, unique per applied admin operation, which is why its input must not include signatures (F6).

### 3.10 `chio.broker-admin-control-receipt.v1`

**(a) Role.** `SecretBroker` [R]: signed at `SB/provision.rs:219` via `SB/daemon.rs:462`.

**(b) Body.** Rust `AdminControlReceiptBody`, `SB/provision.rs:159-172` [V]. Shape B. Members as 3.9 except: `operation` enum `issue`, `revoke`, `status` (schema already closed [V]; **Rust type is `String`** checked by `matches!` at `provision.rs:179`; the wave card makes it a closed enum, Findings F9); `responseDigest` 64-hex (3.1.4 projection); no `credential`.

**(c)-(e).** As 3.9, domain `chio.secret-broker.admin-control-receipt.body-digest.v1`; main's `admin_control_receipt_digest` hashes the signed receipt (`provision.rs:270-276`) (F4).

### 3.11 `chio.broker-audit-runner-authorization.v1`

**(a) Role.** `AuditRunner` [R]: the external audit runner, pinned as `trusted_audit_runner`, required to differ from every broker and operator key (`SB/daemon_runtime.rs:293-300, 927-939` [R]); verified at `SB/audit.rs:439-457`.

**(b) Body.** Rust `BrokerAuditRunnerAuthorizationBody`, `SB/audit.rs:172-192` [V]. Shape B.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `auditId`, `deploymentId`, `brokerInstanceId`, `tenantScope`, `runnerId`, `referenceSource` | string | identifier | yes | none |
| `referenceCommitmentSha256` | string | 64-hex | yes | none |
| `capabilitySha256` | string | 64-hex | yes | **redefined**: capability body digest |
| `proofSha256` | string | 64-hex | yes | **redefined**: proof body digest |
| `canonicalRequestSha256` | string | 64-hex | yes | none (domain `chio.broker-canonical-request.v1`) |
| `providerAdapterId`, `credentialProvider`, `revocationAuthorityDomain` | string | identifier | yes | none |
| `providerAdapterVersion` | integer | 1..4294967295 | yes | none |
| `issuedAtUnixSeconds`, `expiresAtUnixSeconds` | integer | 1..9007199254740991 | yes | maxima added |

**(c) `keys`.** None: `signer` resolved through the pinned `AuditRunner` resolver.

**(d) Identity.** SHA-256(`"chio.secret-broker.audit-runner-authorization.body-digest.v1"` || 0x00 || canonical body). Main's `runner_authorization_digest` hashes the signed authorization under `BROKER_AUDIT_RUNNER_AUTHORIZATION_DIGEST_DOMAIN` (`audit.rs:622-635`), and that digest is the input of the governed audit intent the threshold operators approve (`audit.rs:639-644`) (Findings F7).

**(e) Binding.** Audience: present (`brokerInstanceId`, `deploymentId`, `tenantScope`). Purpose: present (`auditId`, the exact capability, proof and request digests). Subject: n/a (the runner is the signer). Expiry: present (`issuedAt`, `expiresAt`). Sequence: `auditId`, single-use [U]. No member added.

### 3.12 `chio.broker-audit-comparison.v1`

**(a) Role.** `SecretBroker` [R]: signed at `SB/audit.rs:791` via `SB/service/authorization.rs:322-345`.

**(b) Body.** Rust `BrokerAuditComparisonBody`, `SB/audit.rs:493-513` [V]. Shape B.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `issuedAtUnixSeconds` | integer | 1..9007199254740991 | yes | maximum added |
| `capabilitySha256`, `proofSha256` | string | 64-hex | yes | **redefined** (body digests) |
| `canonicalRequestSha256`, `authorityContextSha256`, `auditIdSha256`, `governedAuditIntentSha256`, `referenceSourceSha256`, `brokerOutboundProjectionCommitmentSha256`, `referenceOutboundProjectionCommitmentSha256` | string | 64-hex | yes | none in form; `governedAuditIntentSha256` and `authorityContextSha256` change input through F7 and F3 |
| `auditAuthorizationSha256` | string | 64-hex | yes | **redefined** as 3.9's authorization digest (approval token body digests) |
| `runnerAuthorizationSha256` | string | 64-hex | yes | **redefined**: runner authorization body digest |
| `projectionsEqual` | boolean | | yes | none |
| `networkDispatchCount`, `accountingMutationCount` | integer | const 0 | yes | none |
| `rawCredentialReturned` | boolean | const false | yes | none |

**(c) `keys`.** None.

**(d) Identity.** SHA-256(`"chio.secret-broker.audit-comparison.body-digest.v1"` || 0x00 || canonical body). Main exposes `SignedBrokerAuditComparison::canonical_bytes` over the whole envelope (`audit.rs:741-750`) for evidence bundles [U whether hashed downstream].

**(e) Binding.** Audience: n/a (evidence). Purpose and subject: present through the eleven digests. Expiry: n/a. Sequence: bound to one `auditIdSha256`. No member added.

### 3.13 `chio.broker-privileged-audit-challenge.v1`

**(a) Role.** `SecretBroker` [R]: signed at `SB/privileged_audit.rs:313` via `:834-844`, key `SB/daemon_runtime.rs:737-755`.

**(b) Body.** Rust `BrokerPrivilegedAuditChallengeBody`, `SB/privileged_audit.rs:222-231` [V]. Shape B.

| Member | JSON type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `sessionNonce` | string | 64-hex | yes | none in the envelope schema; **override** in the generated body |
| `sessionCommitmentSha256` | string | 64-hex | yes | as above |
| `runnerAuthorizationBody` | object | `$ref broker-audit-runner-authorization-body-v1.schema.json` (3.11) | yes | override replaces the generated loose object |
| `issuedAtUnixSeconds`, `expiresAtUnixSeconds` | integer | 1..9007199254740991, `expiresAt - issuedAt <= MAX_SESSION_LIFETIME_SECONDS` (Rust check, `privileged_audit.rs:237-241`; not expressible in the schema) | yes | maxima lowered from 2^64-1 |

Two schemas describe this body on main: the generator-owned `broker-privileged-audit-challenge-body.schema.json`, captured from one example, with `{"type":"string"}` and `{"type":"integer"}` members and no bounds [V], and the hand-written `$defs/challengeBody` inside the envelope, with digests and `$ref` to the runner body [V]. The freeze keeps the generator file as the body of record (freeze-README rule 8) and adds `overrides` on the `signed-artifact-schemas.json` row: `/sessionNonce`, `/sessionCommitmentSha256` to the 64-hex digest; `/runnerAuthorizationBody` to `{"$ref": "broker-audit-runner-authorization-body-v1.schema.json"}`; `/issuedAtUnixSeconds`, `/expiresAtUnixSeconds` to `{"type":"integer","minimum":1,"maximum":9007199254740991}`. The envelope's inline `challengeBody` def is deleted and `body` becomes `$ref` to the generator file, so one body schema remains.

**(c) `keys`.** None.

**(d) Identity.** SHA-256(`"chio.secret-broker.privileged-audit-challenge.body-digest.v1"` || 0x00 || canonical body). Main's `canonical_bytes` returns the whole signed envelope (`privileged_audit.rs:275-283`) [U whether hashed downstream; F8].

**(e) Binding.** Audience: present through the embedded runner body (`brokerInstanceId`). Purpose: present (`sessionCommitmentSha256`). Expiry: present and tied to the runner body's (`:242-244`). Sequence: `sessionNonce`, 256-bit. No member added.

## 4. Plan corrections that apply

- MASTER-PLAN 3: no algorithm field; `KeyId` in bodies; `pk1.`/`sig1.` texts; SHA-256 for every identifier outside the wrapper.
- MASTER-PLAN 5.2: signer members are `KeyId` and named `signer` where the body names its signer (3.3 to 3.6 rename `authorityKey`, `broker`, `authority`); capability-style `issuer` and `subject` keep their names.
- Steward ruling, part 1 Q2 (role-table-ruled section 6): the host `authority_seed_file` is `Dispatch`, distinct from the capability seed and the per-route issuer seed [R].
- D3 adds `SecretBroker` and `AuditRunner`. The 36-role checkpoint `9897f9d648` becomes 39 at B3 `c18fb537ed` and targets 40 with B2 EconomicAnchor after removal of `TransportAuth`, the three-way Recovery split and the separate `AuthorityRecovery` role for CR-7 [R].
- cutover-wave-items, "Hedged signing breaks identity hashes": every digest in section "Findings on main" moves to body-only.
- freeze-README rules 1 to 9.

## 5. Dependencies and overlaps

- **Before:** freeze-README section 4 shared step (X1: card a3 merged); w1b registry rows for all twelve ids as mapped in `w5-security.md` section 3.1.
- **f1-approval:** owns `GovernedApprovalToken` and its body-only `artifact_digest` (v2). 3.9's `authorizationDigest` consumes that digest; use the exact domain in Q8.
- **f1-kernel-artifacts:** no shared file. The broker capability is not `chio.capability.v1`.
- **Wave 5 broker card** (`chio-secret-broker`): makes every Rust change recorded here (struct members, digest functions, the request seen-set, `AdminControlReceiptBody.operation` enum, SQLite columns `proof_digest`, `proof_key_id` (to a 32-byte BLOB), `receipt_digest`). No migration code: old rows are not read (house rule).
- **Wave 6 CLI card** (`chio-cli` native broker): `NB/preparation.rs`, `NB/authority.rs`, `NB/config.rs` sign through `RoleSigner`s for `Capability` and `Dispatch`; `native_broker.rs:220, 248` passes the daemon's KeyId as `audience`.
- **SDK wave:** any SDK that builds a request proof sets `signer` and sends `keys` [U which SDKs do today].

## 6. Must not change

- The wire envelope shapes A and B, member order-independence (canonical JSON), and all existing closed enum values except the removal in Q6.
- The kept domains listed in 3.1.4.
- The `quotas[].keyId` member name (it is a quota key, not a crypto key; renaming is out of scope).
- No new broker wrapper id is registered; no id changes role.

## 7. Tests

Wave 5 broker card, `crates/security/chio-secret-broker/tests/freeze_bodies.rs` (new), unless noted. Each "refused" test asserts the error before any state change.

- **Capability:** `capability_with_a_full_public_key_as_issuer_is_refused_at_decode`; `capability_with_caller_public_key_member_is_refused_at_decode` (unknown member); `capability_signed_by_an_unpinned_issuer_is_refused`; `capability_signed_under_dispatch_role_is_refused`; `capability_digest_is_stable_across_two_hedged_signatures` (sign one body twice, signatures differ, digest equal); `capability_digest_ignores_the_signature_bytes`.
- **Request proof:** `proof_signer_differing_from_capability_subject_is_refused`; `proof_with_authority_key_member_is_refused_at_decode`; `execute_request_without_keys_is_refused`; `execute_request_with_a_key_whose_id_is_not_the_subject_is_refused`; `execute_request_with_two_keys_is_refused`; `mislabelled_key_in_execute_request_keys_is_refused`; `proof_digest_is_stable_across_two_hedged_signatures`; `replayed_proof_nonce_is_refused`.
- **Authority request and response:** `authority_request_for_another_authority_is_refused` (audience); `authority_request_replayed_within_the_skew_window_is_refused`; `authority_request_signed_by_a_dispatch_key_is_refused` (role); `authority_response_bound_to_another_request_body_is_refused`; `authority_response_request_digest_ignores_request_signature_bytes`; `authority_response_signed_by_the_broker_identity_is_refused`; `issued_at_above_2_pow_53_is_refused_at_decode`.
- **Register-attempt authorization:** `register_attempt_authorization_for_another_broker_is_refused` (audience); `register_attempt_authorization_for_another_action_is_refused`; `register_attempt_authorization_signed_by_the_capability_issuer_is_refused` (Dispatch versus Capability); `registration_digest_is_stable_when_proof_and_capability_are_resigned`.
- **Receipts:** `execution_receipt_digest_is_stable_across_two_hedged_signatures`; `failure_receipt_digest_is_stable_across_two_hedged_signatures`; `receipt_store_refuses_a_second_receipt_with_the_same_body_and_a_new_signature` (UNIQUE on body digest); `receipt_envelope_with_a_full_public_key_signer_is_refused_at_decode`; `receipt_signed_by_a_receipt_role_kernel_key_is_refused`.
- **Admin:** `admin_operation_id_is_stable_when_approvals_are_resigned` and `resigned_approval_set_does_not_apply_the_admin_operation_twice` (F6); `admin_control_receipt_with_an_unknown_operation_is_refused_at_decode`.
- **Audit:** `runner_authorization_signed_by_a_broker_key_is_refused`; `runner_authorization_digest_is_stable_across_two_hedged_signatures`; `audit_comparison_with_signature_bound_capability_digest_is_refused`; `privileged_audit_challenge_body_with_an_unbounded_nonce_is_refused_at_decode`.
- **Schema examples** (section 4 harness, `examples/invalid/` with pinned `{path, keyword}`): `broker-capability-loopback.json` (`/body/proof/mode`, `const`), `broker-register-attempt-missing-audience.json` (`/body`, `required`), `broker-capability-hex-issuer.json` (`/body/issuer`, `pattern`); `broker-capability-caller-public-key.json` (`/body/proof`, `additionalProperties`); `broker-request-proof-authority-key.json` (`/body`, `additionalProperties`); `broker-authority-request-missing-audience.json` (`/body`, `required`); `broker-authority-request-u64-max.json` (`/body/issuedAtUnixSeconds`, `maximum`); `broker-execution-receipt-hex-signature.json` (`/signature`, `minLength`); `broker-execute-two-keys.json` (`/keys`, `maxProperties`); `broker-privileged-audit-challenge-short-nonce.json` (`/body/sessionNonce`, `pattern`).
- **w1b `tests/role_signer.rs`:** `secret_broker_signs_exactly_its_seven_schemas`; `audit_runner_signs_only_the_runner_authorization`; `dispatch_signs_the_broker_authority_response_and_register_attempt_authorization`; `capability_role_signs_the_broker_capability_and_refuses_broker_receipts`; `subject_signs_the_broker_request_proof`; `secret_broker_key_is_refused_for_every_other_role` and `audit_runner_key_is_refused_for_every_other_role` (role-table-ruled "How the table is applied" item 1 [R]).

- **W5 regressions.** Run `w5-security.md` section 7 including independent pin failures on both legs live and offline, wrong roles across the 40-role target, nested re-signing and tamper controls, concurrent replay after restart, fresh approval verification on cache hits, duplicate subject names, quota identifiers, frame overflow before effects and refusal of loopback in every profile. Test invalid byte values and item and encoded size boundaries independently.

Preserve negative coverage when replacing legacy weak-key and algorithm checks with key validation and role mismatch tests (`proof.rs:123`, `protocol.rs:347`).

## 8. Acceptance evidence

The freeze-README section 5 commands, in order, all exit 0. Plus, each must print nothing:

```sh
git grep -nE 'loopback_bearer|p256:|p384:|hybrid:|mldsa65|ed25519' -- 'spec/schemas/chio-wire/v1/security/broker-*'
git grep -nE '18446744073709551615' -- 'spec/schemas/chio-wire/v1/security/broker-*'
git grep -nE '"(authorityKey|callerPublicKey|broker|authority)"' -- 'spec/schemas/chio-wire/v1/security/broker-*-body-v1.schema.json'
git grep -nE '"\$defs"[^}]*"(publicKey|signature)"' -- 'spec/schemas/chio-wire/v1/security/broker-*'
ls spec/schemas/signed-artifact-examples/chio.broker-*/captured-*.json 2>/dev/null
```

Must print exactly 12 lines: `ls spec/schemas/signed-artifact-examples/chio.broker-*/freeze-1.json`.

## 9. Unverified

- Nothing was built or run.
- Whether hold operations on the authority server are idempotent by event id, and whether `control` is (3.4 e).
- Whether a host runs more than one broker daemon per tenant under one authority key (3.6 e).
- Whether `SignedBrokerAuditComparison::canonical_bytes` and `SignedBrokerPrivilegedAuditChallenge::canonical_bytes` are hashed downstream (3.12 d, 3.13 d).
- Exact nested projection vectors and signature-free metadata producer, replay-store integration and largest supported approval envelope after encoding.
- Which SDKs build request proofs today.
- Signer and verifier lines tagged [R] are role-table-ruled's reads, not re-read here (cutover-wave-items "Body freeze rule": the worker re-checks them before freezing).

## Findings on main

Every site below computes an identity, a stored digest, a dedup key or a map key over bytes that include a signature. ML-DSA-87 signing is hedged, so each one changes when the same body is signed twice. Fix in every case: use the verified identity projection in 3.1.4 or the derived domain specified below.

- **F1. `capability_digest` over the signed capability** (`SB/capability.rs:84-89`). Used as the hold's `authorization_artifact_digest` (`kernel_admission/capture/authority.rs:87`, `capture/delivery.rs:211`, `service/custody/execution.rs:372`), the evidence `capability_digest` compared on return (`ipc_client.rs:640, 695`; `service/custody/execution.rs:864`; `kernel_admission/capture.rs:113`), the failure receipt member (`service/failure.rs:355-358, 639`), and the audit `capabilitySha256` (`audit.rs:213, 465, 1094, 1123`; `service/authorization.rs:268`). A capability re-signed by its issuer (same body) gets a new digest, so a captured hold no longer matches the capability that authorised it.
- **F2. `proof_digest` over the signed proof** (`SB/proof.rs:167-171`). Stored in the attempt registration and its SQLite column (`kernel_admission/registration.rs:161`, `service/authorization.rs:378`, `daemon.rs:1242`, `sqlite.rs:155, 588-605`) and in the audit digests (`audit.rs:214, 466, 1095, 1124`). The caller holds the proof key, so a caller can produce a second proof with the same body and a different digest; the nonce still stops reuse, but every digest comparison is over the wrong bytes.
- **F3. `signed_request_digest` and `response_sha256` over signed authority messages** (`SB/authority_ipc.rs:897-902, 174-185`). The response's `requestDigest` binds the request's signature bytes; the audit `authorityContextSha256` is built from both [U exact input, `audit.rs:1210`].
- **F4. Receipt digests over signed receipts, used as UNIQUE keys and caller references.** `receipt_digest` and `failure_receipt_digest` (`SB/receipt.rs:443-454`) back `receipt_digest TEXT NOT NULL UNIQUE` (`receipt.rs:540, 561`) and the reference `broker-receipt-sha256-<digest>` (`service/custody/execution.rs:735`; checked at `service/ipc/response.rs:108-111`, `service/custody/execution.rs:850`, `daemon.rs:1341, 1371`). `admin_mutation_receipt_digest` and `admin_control_receipt_digest` (`SB/provision.rs:151-157, 270-276`) back `UNIQUE` columns (`provision.rs:544, 553`). A receipt re-signed after a crash between signing and persisting is a second row, not a duplicate.
- **F5. Fallback request digests over the whole execute request.** `failure_receipt_key_digest` falls back to SHA-256 of the full `BrokerExecuteRequest` (capability and proof signatures included) under `FAILURE_RECEIPT_REQUEST_DOMAIN` (`service/failure.rs:283-296`), and that digest becomes the failure receipt id (`:298-301`); `failure_bound_request_digest` falls back to an undomained SHA-256 of the full request (`:303-310`). Fix: the fallback covers the capability and proof body digests plus the canonical `request`; the undomained hash gets a domain (`chio.broker-failure-bound-request.v1`).
- **F6. Admin operation identity over approval signatures (security defect, not only hygiene).** `authorization_digest` is SHA-256 over the raw authorization bytes, i.e. the governed approval tokens with their signatures (`SB/provision.rs:1137-1140, 1200-1212`), and the admin `operation_id` is derived from it (`:1215-1222`). The operation id is the idempotency key of an applied admin operation. With hedged signing, the same approvers re-signing the same approvals yield a new operation id, so an operation could be applied twice unless the approval tokens themselves are single-use [U]. The per-token body digests are already computed at `:1133` and discarded. Fix: `authorization_digest` = SHA-256(`"chio.broker-admin-authorization.v2"` || 0x00 || ascending token body digests), and `chio.broker-admin-operation.v2`. Also, approvals are sorted by `approver.to_hex()` (`:385-389`) and trusted approvers by `PublicKey::to_hex` (`audit.rs:903`); `to_hex` is deleted by w1a, so both sort by `KeyId`.

  Reauthorize before any operation lookup or pending-status return (`provision.rs:682-716,1105-1153,1200-1222`). On every retry verify the presented signatures, current trusted time and revocation state, independent tenant and role pins, policy, intent, proposal and request binding, eligibility, threshold and distinct approver and token ids. Reject expired, revoked or altered evidence even on a cache hit. Sort a copy of token body digests for lookup and insert, preserving consumed approval-id/digest pairs (`:744`). Atomically compare prior operation, context and consumption records. Permit only the identical reauthorized operation to reuse its record, never a second effect. Fail closed on ambiguity. Historical verification cannot authorize a live retry.

- **F7. Runner authorization digest over the signed authorization** (`SB/audit.rs:622-635`), the input of the governed audit intent the threshold operators approve (`:639-644`). Re-signing the runner body changes the intent the operators must approve.
- **F8. `canonical_bytes()` over signed envelopes** (`audit.rs:741-750`, `privileged_audit.rs:275-283`). Not an identity by itself; flagged so the wave worker checks every caller [U].
- **F9. `AdminControlReceiptBody.operation` is a `String`** (`provision.rs:167`) checked by `matches!` (`:179`) and `validate_identifier(.., 64)` (`:197`). The schema is closed; the Rust type should be a closed enum (Review bar 7).
- **F10. `u64` maxima above 2^53** in the authority and challenge schemas (3.1.5).
- **F11. Two schemas for one body** (3.13): a loose generator-owned body and a tight inline body in the envelope.
- **F12. No replay set on the authority server** (3.4 e).

## Broker decisions approved by lead at 23:43 ET

- **Q1.** Require a signed Dispatch audience on the authority request and a signed SecretBroker audience on the register-attempt authorization. Compare both with independent route and tenant configuration. Keep the broker capability audience an identifier.
- **Q2.** Remove `callerPublicKey` from the capability proof. Refuse the old member. Use the verified capability subject.
- **Q3.** Require exactly one rehashed Subject entry under unsigned execute `keys` as in 3.1.3.
- **Q4.** Keep integer arrays of bytes 0..255 within 3.4 and 3.5 item bounds. Also limit each encoded frame to 1,048,576 bytes including all overhead (`protocol.rs:15`, `chio-secure-ipc/src/lib.rs:45`). Check the request and worst-case response before effects, then the actual response before release. Prove the largest supported authorization fits 65,536 bytes without weakening the threshold.
- **Q5.** Retain `quotas[].keyId` as a quota name with identifier bounds. Never use it for key resolution.
- **Q6.** Delete `ProofMode::LoopbackBearer`. Refuse `loopback_bearer` everywhere, including test profiles. Main already requires public-key proof in production (`protocol.rs:357-361`).
- **Q7.** Keep all twelve assignments in `w5-security.md` section 3.1. A shared role never substitutes for an independently pinned route issuer, broker, authority or runner.
- **Q8.** Use f1-approval section 4 exactly. Token identity is SHA-256(`"chio.governed-approval-token-digest.v2"` || 0x00 || canonical token body without `signature`). Apply F6 to verified tokens only.

## Review bar

1. **Domain separation.** Met: each id has its wrapper schema id and a distinct body-digest domain (3.1.4); changed derived digests get new versioned domains (3.6, 3.9, F5, F6).
2. **Identity over bodies.** Require 3.1.4 vectors for nested references in addition to F1-F8. 3.1.7 states the no-`Hash`/`Ord` rule.
3. **Hedged signing.** Met: the `*_is_stable_across_two_hedged_signatures` tests (section 7) assume non-deterministic signing; none assumes equal signatures.
4. **Constant-time, zeroize, Debug.** Not applicable to schemas; the broker's secrets (credentials, seeds) are not in any body. The wave card keeps its existing handling.
5. **Fail closed.** Met: `additionalProperties: false` everywhere, required members, unknown key ids refused, missing or extra `keys` refused.
6. **Negative test per property.** Met: section 7, one per binding member, per digest change and per role boundary.
7. **Illegal states unrepresentable.** Met for the schemas (closed enums, consts); one Rust gap recorded (F9); `callerPublicKey` duplicate removed (Q2).
8. **No TOCTOU.** The proof is verified under the key from `keys` only after that key's id is matched to the verified capability's `subject`; the verified capability is the one whose body digest is held and captured (F1 fix).
9. **Replay, downgrade, confused deputy.** Considered per id in each (e): two audience members added, one replay set added (F12), the algorithm downgrade check removed with the algorithm.
