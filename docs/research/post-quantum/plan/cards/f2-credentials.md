# T2-7. Native credentials, presentations and portable holder binding

**Status.** ARC #2054 lead ruling at 23:27 ET approves the CR-1 Subject binding fields and mandatory sidecar in section 4 as design. Wire acceptance remains open. The native proof literal is pending a separate decision. The schema and registry changes must land together before **any** w3d-2 unit, including PR-A. This document alone does not clear B1.

**Evidence.** [V] Direct reads of ARC `2949907fc5`, where CD means `crates/trust/chio-credentials/src`. [W] Direct read of the w1b layer `4a714068aa`, `crates/core/chio-core-types/src/signed_artifact/roles.rs`. [R] MASTER-PLAN sections 3 and 5, freeze-README, w2b, w3d sections 3.1 and 3.4 and its steward review. [P] Proposed wire details. No implementation or build result claimed.

## 1. Ownership and inputs

Use the freeze shared step on `project/pq-cutover`. The schema owner edits `spec/schemas/signed-artifact-schemas.json`, examples, overrides, envelope definitions, coverage and generated outputs. The w1b owner registers CR-1 in Rust and regenerates the wrapper inventory in the same change. w3d-2 implements producers and verification. Wave 5 owns challenge persistence, resolver wiring, revocation projections and replay consumption. No verifier can accept an unverified intermediate during the transition.

These three generated body schemas are under `spec/schemas/chio-wire/v1/trust/` [V]. Change generator inputs, never generated bodies by hand. Add the fourth in that directory. Existing single-role rows are checked against [W].

| Body schema filename | Wrapper id | Only accepted role |
|---|---|---|
| `reputation-credential.schema.json` | `chio.reputation-credential.v1` | Capability |
| `agent-passport-presentation-response.schema.json` | `chio.agent-passport-presentation-response.v1` | Subject |
| `passport-verifier-policy.schema.json` | `chio.passport-verifier-policy.v1` | Subject, verifier's pinned policy signer |
| `holder-key-binding.schema.json` [P] | `chio.holder-key-binding.v1` | Subject, independently verified native holder |

For each row above, add its full envelope schema under `spec/schemas/chio-trust/v1/` with the same basename and link it by `envelopeSchemaFile`. Add `agent-passport.schema.json` and `agent-passport-presentation-challenge.schema.json` there for surviving unsigned bodies. Register `chio.agent-passport.v1` and `chio.agent-passport-presentation-challenge.v1` as `unsigned-body`, with all signing paths refusing both. Remove `chio.cross-issuer-portfolio.v1` with the last consumer under w3d B4. Refuse it as a signing target throughout. Do not restore the deleted portable passport wrapper.

Discovery, portable summary and negative event shapes belong to f2-control-plane-registry. Financial-source roles stay with f2-trust-service-capability and w3d B2. Do not infer their signer from this table. This card changes no cluster or trust-control authority.

## 2. Common rules

Require closed objects and unique member names at every depth before deserialization. String maps have constrained names and typed values. Apply freeze-README section 2 encodings to every occurrence including nested credentials. KeyId and digest strings are 64 lowercase hex characters. A DID is `did:chio:` followed by KeyId, a verification method appends `#key-1`. Use strict RFC 8785 bytes for canonical JSON. In hash expressions below, `H(domain, body)` means lowercase hex SHA-256 of UTF-8 domain, one zero byte, then canonical JSON bytes of body. This notation does not change wrapper v2 signing.

Use the full native proof shape `{type, created, proofPurpose, verificationMethod, proofValue}` [V CD/artifact.rs:357-375, challenge.rs:46-63]. All five members required. [P] Pending lead approval, the proposed `type` is `ChioSignature` for both proof kinds, a Chio-specific constant without a year. `proofValue` uses the shared `signature` definition, strictly decoded `sig1.` text. Refuse any other type or purpose, and require the method to equal the expected signer's method. Proof timestamps outside the signed body cannot establish freshness. Validate the signed time window and trusted clock independently.

## 3. Native wire shapes and identity

1. **Reputation credential.** Retain the flattened body and sibling `proof`. Required body fields are `@context`, `type`, `issuer`, `issuanceDate`, `expirationDate`, `credentialSubject` and `evidence`. Optional `enterpriseIdentityProvenance` is omitted when absent. Resolve issuer DID under Capability before checking the wrapper on this body. Purpose is `assertionMethod`. Require proof creation to equal issuance, validate the issuer, subject DID and temporal window. The scorecard subject and any provenance `subjectKey` equal the subject KeyId. Use f2-control-plane-registry section 3.6 for the shared scorecard integer units. Preserve typed string maps such as provenance `attributeSources`. [V CD/artifact.rs:256-282,333-392, challenge.rs:160-226]
2. **Passport.** Keep `{schema, subject, credentials, merkleRoots, issuedAt, validUntil, enterpriseIdentityProvenance?, trustTier?}`. Verify a nonempty ordered credential array for the same subject. Recompute sorted distinct checkpoint roots, aggregate provenance and minimum issuance time. Reject an inconsistent projection or validity beyond the earliest credential expiration. A supplied unsigned `trustTier` cannot raise authorization. A relying party needing it must obtain it from trusted state. [V CD/passport.rs:1-16, challenge.rs:234-274,302-344]
3. **Identity.** [R w3d 3.1] For each credential, `credential_digest = H("chio.reputation-credential.body-digest.v1", credential.unsigned)`. [P] Define a dedicated projection with literal keys `schema`, `subject`, `valid_until`, `merkle_roots`, `enterprise_identity_provenance` and `credential_digests`, all present. Use the wire values, an empty provenance list when absent, and the ordered lowercase credential digests. `PassportId = H("chio.agent-passport.body-id.v1", projection)`. No proof, side key, issue timestamp or tier enters that projection. Use the same function at issuance, revocation, SD-JWT, JWT VC and OID4VCI boundaries. Re-signing an unchanged credential must not evade a revocation. If a presentation discloses a subset, never use its recomputed subset id to clear a revocation of the parent passport. Require the authoritative parent reference or refuse that check.
4. **Challenge and response.** Keep the challenge's required `schema, verifier, nonce, issuedAt, expiresAt` and optional `challengeId, issuerAllowlist, maxCredentials, policyRef, policy` [V CD/challenge.rs:25-43]. Compare to a stored, unexpired, unused challenge for this verifier and transaction. Require a verifier-owned verified policy. An embedded copy, if present, must agree and cannot select the policy. Retain the signed response body `{schema, challenge, passport}`, including nested credential proofs as transmitted. Add two required envelope siblings `proof` (purpose `authentication`) and `keys`. Validate proof creation within the challenge window and no later than now. Verify all credential proofs independently. The outer signature authenticates the actual response bytes, while passport identity uses step 3. Require policy evaluation success and atomic single use before admission. [V CD/presentation.rs:4-36,65-144]
5. **Party key table.** [P] Require exactly one property under `/keys`, named by the verified passport subject KeyId, value the corresponding `pk1.` public key. Reject duplicate names before constructing a map. Recompute KeyId using the w1a public-key domain and compare with both the map key and expected subject. Verify as that subject through the checked KeySet. A side key cannot authorize an issuer, policy signer or unrelated subject. Forbid `keys` in the signed body.
6. **Policy.** Preserve `{body, signature}`. Require `schema, policyId, verifier, signer, createdAt, expiresAt, policy` inside the body. Replace `signerPublicKey` with KeyId `signer`. Resolve only the expected policy authority pinned for the verifier and policy id. Require a current interval. [P] Use optional `minCompositeScorePpm, minReliabilityPpm, minLeastPrivilegePpm, minDelegationHygienePpm, maxBoundaryPressurePpm`, each an integer in [0, 1000000]. Reject old float members. Preserve count bounds and required boolean switches, compare issuer allowlists by KeyId. Apply the same policy shape inside challenges. [V CD/passport.rs:449-515]

## 4. CR-1 binding and JOSE boundary

[R] Require the signed binding as a mandatory sidecar argument to native portable issuance and presentation verification. Carry it alongside the credential request and alongside the direct-post submission at the Chio boundary. No optional fallback, unsigned authority flag, or proprietary member inside a standard JWK. The signed wrapper is `{body, signature}`. All body fields below are required. The body identifies its signer through `subject` as in w2b.

| Member | Type and constraint |
|---|---|
| `schema` | Constant `chio.holder-key-binding.v1` |
| `subject` | Native DID whose KeyId signs the wrapper under Subject |
| `holderKeyId` | Distinct KeyId for the holder's ExemptJws public key |
| `passportId` | Verified passport identity from section 3 |
| `issuer` | Exact canonical credential issuer identifier expected by the relying party |
| `purpose` | Constant `portable-passport-holder`, never an issuer grant |
| `notBefore`, `expiresAt` | Nonnegative interoperable JSON integers in Unix seconds. Require `notBefore <= now < expiresAt` and expiry no later than passport expiry |

At issuance, obtain the native subject from the independently verified passport and authenticated issuance context. At presentation, verify the credential with the expected pinned issuer first, then compare its issuer-authenticated native subject and passport id with the expected context and binding. For SD-JWT use `chio_subject_did` and `chio_passport_id`. For JWT VC use `vc.credentialSubject.id` and `vc.credentialSubject.chioPassportId`, also requiring the latter equal `jti`. Do not derive the expected subject from the sidecar itself. In both paths independently resolve the subject under Subject, verify its wrapper, check purpose, interval, issuer, passport and active key status. No unknown, revoked or mismatched signer passes. [V CD/portable_sd_jwt.rs:279-327, portable_jwt_vc.rs:80-99,326-335]

Independently resolve `holderKeyId` under ExemptJws for the holder purpose at both issuance and presentation. Refuse an unresolved, expired, revoked, wrong-purpose or native signing key. Neither the binding nor a JWK is the resolver. Validate the proposed holder JWK at issuance and the issuer-signed `cnf.jwk` at verification. Match both the derived KeyId and decoded public key to the independently resolved holder key. Require the actual holder proof under that same ExemptJws key at presentation. A binding alone proves no possession. Preserve request signature, audience, nonce, state, expiry, disclosure and response checks. Pin issuer and verifier JOSE keys independently by use. Reject reuse of a wrapper key for any exempt format and vice versa. No unverified wallet may select a less restrictive path. Third-party wallet evidence remains at boundary row 19.

Use a closed public JWK `{kty:"AKP", alg:"ML-DSA-87", pub:<unpadded base64url of 2592 raw bytes>}`. Validate exact length 3456 characters and canonical decoding. Chio JWKS entries also require `use:"sig"` and `kid`. Chio-issued protected headers and JWKS use the canonical Chio KeyId as `kid` [R MASTER-PLAN 5.4]. Compute the separate holder thumbprint over the canonical three-member JWK only, using SHA-256 and unpadded base64url. Match credential `sub` and holder response `iss` and `sub` to this thumbprint [V CD/oid4vp.rs:986-1008]. Enforce [RFC 9964 sections 5 and 6](https://www.rfc-editor.org/rfc/rfc9964.html#section-5) for empty context, raw signature and thumbprint inputs. JOSE algorithm members are confined to exempt JOSE data. Keep them out of Chio wrapper bodies.

[V CD/oid4vp.rs:686-721] Change replay anchors from `requestObjectHash` to `requestObjectRef` (Rust `request_object_ref`). Compute `H("chio.wallet-exchange.request-object-ref.v1", verified request object)` on the complete canonical payload after verifying the protected JWS and checking expected verifier. Never hash the compact token for replay identity. Reject a separately supplied request object that differs from the verified payload. Preserve request id, nonce and state checks.

## 5. Acceptance and holds

Run freeze-README sections 4 and 5 on the worker lane. For each wrapper row in section 1 require a signed-body example `spec/schemas/signed-artifact-examples/<id>/freeze-1.json`, full valid envelope and exact registry/role match. Add full examples under `spec/schemas/chio-trust/v1/examples/{valid,invalid}/`. Use valid basenames from section 1 without `.schema`. Pin single mutations in `invalid-expectations.json`.

| Invalid filename | JSON pointer | Keyword |
|---|---|---|
| `holder-key-binding.missing-subject.json` | `/body` | required |
| `holder-key-binding.wrong-purpose.json` | `/body/purpose` | const |
| `holder-key-binding.raw-key.json` | `/body/holderKeyId` | pattern |
| `agent-passport-presentation-response.missing-keys.json` | `""` | required |
| `agent-passport-presentation-response.extra-key.json` | `/keys` | maxProperties |
| `reputation-credential.wrong-type.json` | `/proof/type` | const |
| `passport-verifier-policy.float.json` | `/body/policy/minReliabilityPpm` | type |
| `passport-verifier-policy.over-limit.json` | `/body/policy/minReliabilityPpm` | maximum |

Require independent fixed preimages and expected hashes for the credential, passport, JOSE thumbprint, KeyId and request object. Exercise two valid signatures per identical body, a reordered credential list, a changed authority, and a changed nonce. Check stable identity only for re-signing. Cross-check Rust and SDK output in wave 8.

w3d-2 tests must accept a fully verified distinct-key round trip. At issuance and verification reject missing, expired, wrong-purpose or forged bindings, another valid subject, passport or issuer, and a native key reused for JOSE. At presentation reject a substituted proof key, swapped `cnf.jwk`, invalid signature on the same payload, caller-selected policy, replayed challenge, wrong verifier, absent expected challenge and untrusted JWKS. Exercise duplicate JSON keys before ordinary map parsing. Verify that changing proof timestamps cannot extend any validity window.

Run the following named cases at issuance and verification, with SD-JWT and JWT VC where supported. For semantic negatives, use independently valid signatures and alter one constraint at a time. Keep schema-only mutations separate.

- `holder_binding_distinct_keys_round_trip` succeeds at `notBefore` and one second before `expiresAt`. Reject one second before `notBefore` and exactly at `expiresAt` in `holder_binding_rejects_invalid_window`.
- `holder_binding_rejects_substitution` covers subject, passport, issuer, bound holder, supplied JWK, independently resolved key and actual presentation proof key separately. Include a correctly re-signed credential with a substituted JWK.
- `holder_binding_rejects_wrong_purpose` refuses a signed body for a different use and an issuer-only key supplied as holder.
- `holder_binding_requires_sidecar` refuses omission despite a valid `cnf.jwk`. Retain the reciprocal missing-`cnf.jwk` refusal with a valid sidecar. [V CD/tests.rs:1474-1508] The existing test removes `cnf` only.

**Outstanding gates.** Lead review of the remaining [P] details including the native proof literal, approved schema and examples, registered CR-1 role and unsigned tags, generator parity and worker checks precede w3d-2. Wave 5 must demonstrate end-to-end challenge and revocation handling before admission. Financial-source role confirmation remains separate under w3d B2. No new authority follows from these schemas.
