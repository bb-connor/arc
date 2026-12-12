# W3d: `chio-core` and `chio-credentials` on ML-DSA-87, role-pinned and identified by body

Wave 3 owner card for the two crates that `crate-migration-order.md` gives to `w3d` (row 32: 2 crates, 147 hits, sized M). The card is over M once the eleven deletions and the JOSE lane are counted, so it is split into w3d-1 (`chio-core`, S) and w3d-2 (`chio-credentials`, L, three stacked PRs). Owner: the wave 3 credentials author, one worker per split card.

Evidence tags: **[V]** read by the card author with `git show` or `git grep` on arc `origin/main` at `2949907fc5`, one crate folder at a time; **[W]** read on `origin/pq/w1a` or `origin/pq/a1a`; **[R]** taken from a card or ruling in this folder, which is named; **[U]** not verified (section 9). Line numbers are `origin/main` numbers. a1a deletes the `pq` and `pq-kat` features, `ed25519-dalek`, `tests/pq_kats.rs`, `tests/hybrid_canonical_roundtrip.rs` and their fixtures from `chio-core` (`git diff --stat origin/main origin/pq/a1a -- crates/core/chio-core`: 8 files, 398 lines out [W]). After a1a, `chio-core/src/lib.rs` lines after 33 shift up by 2 and lines after 179 by 4. a1a does not touch `chio-credentials` [W].

Abbreviations: `CO` = `crates/core/chio-core/src`. `CD` = `crates/trust/chio-credentials/src`. `CP` = `crates/platform/chio-control-plane/src`, `TC` = `CP/trust_control`. `CLI` = `crates/products/chio-cli/src`.

## 1. Goal

At the end of w3d-2, both crates build and pass their tests on `project/pq-cutover` with the w1a and w1b API, and both join the frontier. `chio-core` re-exports no deleted constant, no deleted crypto name and no unregistered signed alias. In `chio-credentials`, every verifier takes its expected role and resolves the signer's `KeyId` (through a `RoleKeyResolver`, or a `KeySet` for a party key named in an already verified body) before it verifies. No verifier uses a key that the artifact carries. No id, digest, revocation key or replay anchor covers signature bytes. The eleven deleted ids are gone from code. The JOSE lane signs and verifies ML-DSA-87 under RFC 9964 with `ExemptJws` keys only.

## 2. Branch, split and order

Each split card starts from `project/pq-cutover` and merges back into it. Branch names: `pq/w3d-1`, `pq/w3d-2`.

| Order | Card | Crates | Waits for (owner) | Size |
|---|---|---|---|---|
| 1 | **w3d-1** | `chio-core` | w1a including D8 from w1a+, w1b; every `chio-core` dependency: `chio-appraisal`, `chio-underwriting` (w2e-2), `chio-open-market` (w2e-3), `chio-credit`, `chio-market`, `chio-web3`, `chio-autonomy` (w2e-4), `chio-listing` (w2e-1), `chio-federation` (w2d), `chio-governance` (w2-trust) (map line 145 [R]) | S |
| 2 | **w3d-2** | `chio-credentials` | w3d-1; `chio-credit` (w2e-4), `chio-did` (w2b), `chio-fincred` (w2e-1), `chio-reputation`, `chio-revocation-oracle` (w2-trust), `chio-security-types` (w1-sweep) (map line 147 [R]); T2-7 including the registered CR-1 holder binding before starting any part of w3d-2. Resolve B2 before B5 of PR-B | L |

`chio-core` is at map level 9. It waits on w2e-4, the last wave 2 card. w3a needs w3d-1 merged first (D8 helpers supplied separately by w1a+).

**w3d-1 commits.** (1a) Remove the 18 flat re-exports and deleted crypto names, add the w1b names. The unsigned schema rows remain registered. (1b) `identity_network`: delete the four unregistered signed aliases, the three non-`did:chio` methods and the Ed25519 proof family. (1c) Benches and tests onto `RoleSigner`. Consume D8 from w1a+ (B7).

**w3d-2 is one crate, so it cannot compile part-way.** `chio-credentials` does not compile on the cutover branch until every file is on the w1a API (w1a deletes `Signature::from_hex`, `PublicKey::ed25519_bytes`, `to_hex`, and w2b deletes `DidChio::public_key`). The work is cut into three stacked review units. Only the tip compiles. The three merge into `project/pq-cutover` together, when PR-C is green (B5).

- **PR-A, deletions (Step 1 in the PR body per id):** (A1) the financial agent passport flow; (A2) `financial/authority/*` (the seven `chio.financial.cross-issuer.*` ids) and the evaluator, policy registry and trust registry that only it uses (B4); (A3) `cross_issuer.rs` migration; (A4) the cross-issuer portfolio (B4, held as its own commit). Tests deleted with `#2054`.
- **PR-B, native lane:** (B1) mechanical onto w1a (`Signature` text form `sig1.`, `KeyId` for subject keys, `DidChio` through `resolve`); (B2) reputation credential, passport and the presentation response role-pinned; body-only passport id (F1); required challenge and policy (F2); (B3) verifier policy and discovery role-pinned; `documentBodyDigest` (F6); (B4) portable reputation role-pinned and keyed by signer `KeyId` (F7), ppm (F5); (B5) financial credential and its source evidence role-pinned; bundle digests become `SignedBodyRef` (F8).
- **PR-C, JOSE lane and frontier:** (C1) `PortableAkpJwk`, `ML-DSA-87` headers, ML-DSA JWT segment bounds, 32-byte salts, metadata; (C2) JWS verifiers take a resolver or a pinned `KeySet` (`*_with_any_*` deleted); `request_object_hash` body-only (F4); (C3) holder binding (B3); (C4) `fuzz.rs` and dudect harness; (C5) frontier row, lib docs.

## 3. Files and crates

### 3.0 Findings on main: works, but not correct by construction

Each is reported in hardening terms. The fix is in the commit named.

- **F1. The passport id covers signature bytes.** `passport_artifact_id` is `sha256_hex(canonical_json_bytes(passport))` over the whole `AgentPassport`, credential proofs included (`CD/challenge.rs:277-279` [V]). The control plane uses it as a revocation key (`TC/config_and_public/partner_revocation_door.rs:155-157` [V]), and the SD-JWT and OID4VCI lanes publish it as `chio_passport_id`. Under hedged signing, re-issuing one passport body gives a new id, so a revocation keyed on the old id stops matching. Fix (B2): body-only id (3.1).
- **F2. The presentation verifier lets the holder choose the challenge and the policy.** `verify_passport_presentation_response_with_policy` takes `expected_challenge: Option<..>` (`CD/presentation.rs:48` [V]); with `None`, the response's own challenge passes after a field check (`:56-61`). The policy is `resolved_policy.or(response.challenge.policy)` (`:125`), which is the holder's copy. `accepted` is `policy_evaluation.is_none_or(..)` (`:142-144`), so no policy means accepted. Fix (B2): the expected challenge is required, the policy comes only from the verifier, and no policy is a refusal.
- **F3. Verifiers use the key the artifact carries.** The reputation credential verifies under the key inside the issuer DID (`CD/challenge.rs:219-226`); the presentation response under the subject DID key (`CD/presentation.rs:113-123`); the verifier policy under `body.signer_public_key` (`CD/registry.rs:30-36`, `CD/policy.rs:19-36`); the three discovery documents under their own `signer_public_key` (`CD/discovery.rs:193-208, 268-279, 334-345`; f2-control-plane-registry F1 [R]); portable summaries and events under `signer_key` (`CD/portable_reputation.rs:551, 672`); the cross-issuer migration (`CD/cross_issuer.rs:171, 406`); the financial credential under the DID key (`CD/financial.rs:349-360`); the source completeness attestations (`CD/financial/validation.rs:318`); the bundled source artifacts (`:421-456`, f2-trust-service-capability F-8 [R]); the OID4VCI response verifies its credential under the `issuer_jwk` carried in the same response (`CD/oid4vci.rs:732-747`); and `verify_signed_oid4vp_request_object_with_any_key` (`CD/oid4vp.rs:645`) and `verify_oid4vp_direct_post_response_with_any_issuer_key` (`:1028`) accept any key from a caller list. Each check proves only that some key signed the bytes. Fix: every verifier resolves under a role (3.1). This is the embedded-key class (F8 of w2e) the lead ruled on.
- **F4. The OID4VP replay anchor covers signature bytes.** `request_object_hash: sha256_hex(request_jwt.as_bytes())` (`CD/oid4vp.rs:716` [V]) hashes the compact JWS, signature included. Fix (C2): a domain-separated hash of the canonical request object (3.1).
- **F5. Floats in signed bodies.** `PassportVerifierPolicy` thresholds (`CD/passport.rs:449-490`, `validate_unit_interval` at `CD/policy.rs:10-17`), `PortableReputationSummaryArtifact.effective_score` (`CD/portable_reputation.rs:174`), `PortableNegativeEventArtifact.severity` (`:240`), and `severity` inside the event id preimage (`:505`). f2-control-plane-registry F9 [R]: integer parts per million.
- **F6. A digest member accepts any non-empty string.** `validate_non_empty_sha256` (`CD/discovery.rs:491-498`) checks only non-empty; the module tests use `"abc123"`. The freeze pattern is `^[0-9a-f]{64}$` (f2-control-plane-registry F8 [R]).
- **F7. Portable reputation trusts a self-declared issuer.** The allow list, the weights and the one-summary-per-issuer rule are keyed by `body.issuer_operator_id` (`CD/portable_reputation.rs:622-663, 743-763`), a string the signer writes. With F3, any key can sign as any issuer. f2-control-plane-registry F2 [R]: key by the resolved signer `KeyId`.
- **F8. Financial bundle digests cover signature bytes.** `artifact_digest` is `domain_digest_bytes(FINANCIAL_SOURCE_ARTIFACT_DIGEST_DOMAIN, canonical_artifact)` over the whole signed artifact (`CD/financial/validation.rs:360` [V]). It binds artifacts to attestations and is the sort and uniqueness key (`:370-375`). `signed_envelope_digest` (`CD/financial/authority.rs:37-41`) hashes a whole envelope and feeds `BundledFinancialEvidenceSourceResolver` (`authority/evaluation.rs:57`). f2-trust-service-capability F-2 [R]. Fix (B5): `SignedBodyRef`; `signed_envelope_digest` is deleted in A2.
- **F9. Unregistered signed aliases in `chio-core`.** `SignedPublicIdentityProfile`, `SignedPublicWalletDirectoryEntry`, `SignedPublicWalletRoutingManifest`, `SignedIdentityInteropQualificationMatrix` (`CO/identity_network/types.rs:120, 164-165, 206-207, 251-252` [V]) are `SignedExportEnvelope` aliases with no `SignedExportPayload` impl and no registry row; nothing signs them, and no crate outside `chio-core` names them (grep in `chio-control-plane`, `chio-cli`, `chio-credentials`, `chio-kernel` [V]). After w1b every `RoleSigner` refuses them. Fix (1b): delete.
- **F10. One key for a wrapper role and for JWS.** The holder keypair signs the native presentation response (wrapper, `Subject`; `CD/presentation.rs:21-22`) and the OID4VP response JWS (`CD/oid4vp.rs:829-874`). The issuer keypair signs reputation credentials (wrapper, `Capability`) and the SD-JWT and JWT VC (`CD/portable_sd_jwt.rs:377-381`, `CD/portable_jwt_vc.rs:96`). Master plan section 3: a key enrolled for an exempt format is refused for every wrapper schema, and the reverse [R]. The lane as written cannot run on the cutover. B3.
- **Skeleton correction.** skel-w3d section 6 says the presentation challenge is signed. It is not: `verify_passport_presentation_challenge` (`CD/challenge.rs:497-521`) checks fields only, and the challenge carries no signature [V]. `chio.agent-passport.v1`, `chio.agent-passport-presentation-challenge.v1` and `chio.cross-issuer-portfolio.v1` are unsigned shape tags.
- **Outside this card, reported to the owner (w5):** `TC/passport_handlers.rs:660` makes a challenge nonce from `Keypair::generate().public_key().to_hex()` (a keypair as a random source); `:1534` passes `payload.expected_challenge`, a challenge the caller supplies, to the presentation verifier. After F2 the verifier needs the stored challenge; w5 must read it from its challenge store. `TC/config_and_public/portable_issuer_fetch.rs:186-213` fetches issuer JWKS from a URL and then accepts any fetched key (w5; after C2 it must build a pinned `KeySet` and name the expected issuer).

### 3.1 Shared API decisions

**Envelope and body refs (reused from w2e, not reinvented).** `SignedExportEnvelope<T>` is `{ body, signer: KeyId, signature }` with `verify(&dyn RoleKeyResolver) -> VerifiedExport<T>`, `verify_as(&KeyId, &KeySet)` and `body_ref() -> SignedBodyRef` (w2e 3.1; steward B1: a w1a layer). `SignedBodyRef` is `SHA-256("chio.signed-body-ref.v1\0" || SHA-256(schema id) || signer KeyId || SHA-256(canonical body))`. This card uses it for every portable summary, event and financial source artifact. It adds no new envelope type.

**Native credentials keep their own shape, with these changes:**

```rust
pub struct CredentialProof {           // CD/artifact.rs:357
    pub r#type: String,                // CHIO_CREDENTIAL_PROOF_TYPE (no year; B1), checked as equal
    pub created: String,
    pub verification_method: String,   // "did:chio:<KeyId hex>#key-1" (w2b verification_method_id)
    pub proof_purpose: String,
    pub proof_value: Signature,        // sig1. text through serde; was hex String
}
/// Issuer: resolve(Capability, issuer_did.key_id()); unknown id refuses before any verify.
pub fn verify_reputation_credential(c: &ReputationCredential, keys: &dyn RoleKeyResolver, now: u64)
    -> Result<VerifiedReputationCredential, CredentialError>;
/// Private fields, no Clone, no Deserialize. Built only by the verify functions.
pub struct VerifiedReputationCredential { body: UnsignedReputationCredential, issuer: KeyId, digest: CredentialDigest }
pub struct VerifiedAgentPassport { passport_id: PassportId, subject: DidChio, issuers: BTreeSet<KeyId>, .. }
```

**Body-only passport id (F1).** `PassportId` is a newtype over `[u8; 32]`: `SHA-256("chio.agent-passport.body-id.v1\0" || canonical({schema, subject, valid_until, merkle_roots, enterprise_identity_provenance, credential_digests}))`, where `credential_digests` is the ordered list of `credential_digest` values. `credential_digest` stays body-only over `credential.unsigned` (`CD/challenge.rs:284-286`) and gains the domain `chio.reputation-credential.body-digest.v1\0` (B1 freeze item; the control plane's revocation leaves move with it, w5). No proof member enters either digest.

**Party keys.** The subject of a passport is `DidChio(KeyId)`. The holder's key travels once in an unsigned `keys` side table on the presentation response, loaded through `KeySet::from_untrusted_keys`. The response verifies with `verify_as(subject_did.key_id(), &keys)` under `Subject` (w1b row for `chio.agent-passport-presentation-response.v1` [R]). `EnterpriseIdentityProvenance.subject_key: String` (`CD/artifact.rs:264`) and the scorecard check `subject.public_key().to_hex() != metrics.subject_key` (`CD/challenge.rs:200`) become `KeyId` equality.

**DID resolution.** Every `DidChio` read here is resolved through the caller's `RoleKeyResolver` (or `KeySet` for a party key); `DidChio::from_public_key` becomes `DidChio::for_public_key` on the signing side only (w2b 3.2 [R]). Production wiring of w2a's status-aware resolver is the control plane's (w5): `chio-credentials` takes a trait object and never builds a resolver.

**Roles per verifier (w1b and role-table-ruled [R]).**

| Artifact | Role | Resolved by |
|---|---|---|
| `chio.reputation-credential.v1` | `Capability` (D4) | issuer DID `KeyId` through `RoleKeyResolver` |
| `chio.agent-passport-presentation-response.v1` | `Subject` | `verify_as(subject KeyId, side keys)` |
| `chio.passport-verifier-policy.v1` | `Subject` (w1b; a8q pins) | body `signer: KeyId` through `RoleKeyResolver` |
| three `chio.public-*-discovery*.v1` | `TrustServiceAttestation` (`4a714068aa`) | body `signer: KeyId` (f2-control-plane-registry) |
| `chio.portable-reputation-summary.v1`, `chio.portable-negative-event.v1` | `TrustServiceAttestation` (`4a714068aa`) | envelope `signer` |
| `chio.fincred.*` credential families | `Subject` in `4a714068aa`, pending production signer check | B2 |
| bundled `chio.credit.scorecard.v1`, `chio.credit.exposure-ledger.v1` | `TrustServiceAttestation` (`4a714068aa`) | envelope `signer` |
| bundled `chio.credit.loss-lifecycle.v1`, `chio.underwriting.decision.v1` | `Capability` (`4a714068aa`) | envelope `signer` |
| `chio.fincred.source-member.v1`, `source-completeness-attestation.v1`, `source-checkpoint.v1` | `Subject` in the registry dump; F-10 may move them to `TrustServiceAttestation` | B2 |
| JWS issuer (SD-JWT VC, JWT VC), OID4VP request object | `ExemptJws` | pinned `KeySet` or `RoleKeyResolver` |
| `chio.holder-key-binding.v1` (CR-1, T2-7) | `Subject` | expected native subject DID key and independently resolved subject authority |
| OID4VP response JWS (native holder) | `ExemptJws` | validated CR-1 binding and matching `cnf.jwk` |

**Fail closed.** An empty resolver, an unknown id, a role mismatch, a side key that hashes to another id, a duplicate side key, a DID that does not resolve, a missing expected challenge and a missing policy each refuse with their own error variant. No path defaults to accept.

### 3.2 Mechanical mapping

The w2e-1 codemod `w1a-signer-api` (steward B3 on w2e: committed under `xtask` by the w2e-1 worker) is run first on both crates. Its rows (w2e 3.2) cover `&Keypair` to `&RoleSigner`, `to_hex`/`from_hex`, `sign_wrapped` to `sign_wrapped_bytes` on a signer, and `verify_signature(&x.signer_key)`. The rows it does not cover here: `DidChio::from_public_key` (sign side: `for_public_key`; verify side: `resolve`), `PortableEd25519Jwk` (C1), the JWT bounds (C1).

### 3.3 `chio-core` (w3d-1) [V unless marked]

| Site | Change |
|---|---|
| `crates/core/chio-core/Cargo.toml:37, 42-45, 52-54` | `ed25519-dalek`, `pq`, `pq-kat`, `[[test]] pq_kats`: a1a deletes them [W]. If a1a has not merged at the cutover base, this commit deletes them. |
| `CO/lib.rs:33-34`, `:178-179` | `#[cfg(feature = "pq")]` re-exports: a1a [W]. |
| `CO/lib.rs:172-177` | Delete from the flat `crypto` list: `Ed25519Backend`, `SigningAlgorithm`, `SigningBackend` (w1a deletes them). Keep `canonical_json_shared_bytes, sha256_hex, sign_shared_wrapped, sign_wrapped, sign_wrapped_for_identity, verify_exempt, verify_wrapped, verify_wrapped_bytes, ExemptFormat, Keypair, PublicKey, SharedCanonicalBytes, Signature, SignedCanonicalPayload, SigningMessage, SigningWrapper` (all present on w1a, `crypto.rs:73-700` [W]). Add `KeyId, Signer, sign_wrapped_bytes` [W] and, when w1b lands, `KeySet, KeyResolver, RoleKeyResolver, RoleSigner, AuthorityRole`. |
| `CO/lib.rs:105-110` | Delete the nine autonomy constants (`chio.autonomous-*`, `chio.capital-pool-*`). |
| `CO/lib.rs:101-105` | Delete the nine autonomy `Signed*` aliases that w2e-4 deletes (w2e 3.3 [R]). |
| `CO/lib.rs:352, 354` | Delete `CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA`, `CHIO_ORACLE_CONVERSION_EVIDENCE_SCHEMA`. `OracleConversionEvidence` and `validate_oracle_conversion_evidence` stay as names if w2e-4 keeps the unsigned type (it deletes only the signature members [R]). |
| `CO/lib.rs:379-380` | Delete `CHIO_WEB3_SETTLEMENT_DISPATCH_SCHEMA`, `CHIO_WEB3_SETTLEMENT_RECEIPT_SCHEMA`. The `SignedWeb3Settlement*` aliases (`:375`) follow what w2e-4 leaves in `chio-web3` [U]. |
| `CO/lib.rs:391` | Delete `CHIO_ANCHOR_BATCH_V1_SCHEMA`. |
| `CO/lib.rs:396-397` | Delete the four `CHIO_FROST_*` constants. |
| `CO/lib.rs:48-80` | `RuntimeAttestationVerifierDescriptor` is defined at `chio-appraisal/src/types.rs:402`, not in the descriptor module that w2e-2 deletes; it stays if w2e-2 keeps the type [U]. Any flat name w2e-2 removes is removed here. |
| `CO/identity_network/types.rs:120, 164-165, 206-207, 251-252`; `CO/identity_network.rs:23-24` | Delete the four aliases (F9). The unsigned artifact structs stay. |
| `CO/identity_network/types.rs:39-47` | Delete `IdentityDidMethod::{DidWeb, DidKey, DidJwk}` (master plan section 4: inputs deleted, not deferred [R]). |
| `CO/identity_network/types.rs:61-63` | `IdentityProofFamily::Ed25519Signature2020` becomes the no-year native proof family with the B1 string. |
| `CO/identity_network/tests.rs:45-111, 337, 754` | Tests on the deleted methods and family move to `did:chio` and the new family. |
| `crates/core/chio-core/benches/core_primitives.rs:83-85, 181, 189, 200` | `Keypair::from_seed` to a test `RoleSigner`; `verify_integrity_embedded_key` (w2e deletes the class) to `verify(&resolver)`. |
| `crates/core/chio-core/tests/monetary_types.rs`, `property_invariants.rs`, `unknown_fields.rs` | Signing calls onto `RoleSigner`; fixture-bound cases marked `#[ignore = "pq-cutover-wave-8: <path>"]`. |
| `crates/core/chio-core-types/src/receipt/` (D8) | `receipt_body_ref` and `child_receipt_body_ref` with domains `chio.kernel.receipt-body-ref.v1\0` and `chio.kernel.child-receipt-body-ref.v1\0` (w3a 3.5 [R]), beside `ChioReceipt::body()` (`body.rs:459`) and `ChildRequestReceipt::body()` (`lineage.rs:182`) [R]. Dependency only. w1a+ owns the implementation and its tests (B7). |

The 18 removals are flat re-exports only. Surviving unsigned ids, including the anchor proof, oracle evidence and two web3 bodies at `4a714068aa`, retain their defining schema constants. Their consumers import by module path (`chio_core::web3::anchors::..` in `chio-link/src/lib.rs:16-18`, `chio_core::web3::settlement::..` in `chio-settle/src/evm/mod.rs:23-31` and `observe.rs:1-8`, `chio_core::signed_artifact::CHIO_ANCHOR_BATCH_V1_SCHEMA` in `chio-anchor/src/lib.rs:40-44`, `bundle.rs:2-4`, `batch.rs:4`). No crate uses a flat `chio_core::CHIO_*` name for any of the 18 [V, one dependent folder at a time]. Removing them breaks no consumer. Their defining code goes with the defining crates' cards (w2e-4, w2d, w3e, wave 4 anchor) under the shared-definitions rule.

### 3.4 `chio-credentials` (w3d-2) [V unless marked]

**PR-B, native lane.**

| Site | Change |
|---|---|
| `CD/lib.rs:4` | Doc: ML-DSA-87 under wrapper v2, role-resolved. |
| `CD/lib.rs:48` `PROOF_TYPE = "Ed25519Signature2020"` | `CHIO_CREDENTIAL_PROOF_TYPE`, fixed, no year (master plan section 12, review-consistency R10 [R]); B1 proposes `ChioSignature` pending lead approval, outside the CR-1 ruling. The verifier refuses any other value. |
| `CD/challenge.rs:136-183` issue | `&RoleSigner` (Capability). `DidChio::for_public_key(signer.public_key())` (`:151`). `PublicKey::from_hex(&scorecard.subject_key)` (`:153`) becomes `KeyId` parse of the scorecard subject. `sign_wrapped_bytes` (`:171-172`). `proof_value: Signature` (`:180`). |
| `CD/challenge.rs:185-231` verify | Signature 3.1: resolve `Capability` for the issuer DID `KeyId`, then `verify_wrapped`. Subject check by `KeyId` (`:200`). `Signature::from_hex` (`:219`) deleted (serde text). |
| `CD/challenge.rs:233-361` | `build_agent_passport` unchanged in shape; `passport_artifact_id` (`:277-279`) becomes the 3.1 `PassportId` (F1); `verify_agent_passport` (`:297-361`) takes `&dyn RoleKeyResolver` and returns `VerifiedAgentPassport`. |
| `CD/challenge.rs:363-440` | `present_agent_passport`, `evaluate_agent_passport` take `VerifiedAgentPassport`; issuer allow lists compare `KeyId`s. |
| `CD/presentation.rs:1-36` respond | `&RoleSigner` (Subject); holder DID from `for_public_key` (`:10`); signature text (`:33`); response carries the holder `keys` side table. |
| `CD/presentation.rs:38-169` verify | `expected_challenge: &PassportPresentationChallenge` (required); `policy: &VerifiedPassportVerifierPolicy` (required; `response.challenge.policy` is ignored for evaluation and must equal the expected one); `verify_as(subject KeyId, &keys)` (`:113-123`); `accepted` is false unless the policy evaluation passes (`:142-144`) (F2). |
| `CD/registry.rs:1-41`, `CD/policy.rs:19-36` | Policy body `signer: KeyId` (was `signer_public_key: PublicKey`, `CD/passport.rs:493-502`); `signature: Signature` text (`:505-508`); verify resolves `Subject` for `body.signer`; returns `VerifiedPassportVerifierPolicy` (private fields). |
| `CD/passport.rs:449-490`, `CD/policy.rs:10-17` | Thresholds as `u32` ppm, validated `<= 1_000_000` (F5). |
| `CD/discovery.rs:46-130` bodies | `signer_public_key` (`:50, 79, 122`) becomes `signer: KeyId`; `document_sha256` (`:111`) becomes `document_body_digest` (`documentBodyDigest`) under `chio.trust.public-*.body-digest.v1` (f2-control-plane-registry [R]). |
| `CD/discovery.rs:154-345` | Create takes `&RoleSigner` (TrustServiceAttestation) and no longer self-verifies (`:187`, `261-262`, `327-328`); verify resolves `TrustServiceAttestation` (F3). |
| `CD/discovery.rs:455, 491-498` | `validate_sha256_hex`: exactly 64 lowercase hex (F6). |
| `CD/portable_reputation.rs:162-289` | `subject_key: String` (`:165, 235`) becomes `subject: KeyId`; `effective_score` (`:174`) becomes `effective_score_ppm: u32`; `severity` (`:240`) becomes `severity_ppm: u32`; scorecard floats per f2-control-plane-registry [R]. |
| `CD/portable_reputation.rs:433-527` | Ids (`:452-463`, `:499-510`) stay over unsigned request fields; the preimage adds the issuer `KeyId` and uses ppm; domain `chio.portable-reputation-summary.id.v1\0` and `chio.portable-negative-event.id.v1\0` (B1). |
| `CD/portable_reputation.rs:330-378` | `PortableReputationWeightingProfile`: `allowed_issuers: BTreeSet<KeyId>`, `issuer_weights: BTreeMap<KeyId, u32>`, `negative_event_weight_ppm: u32` (local config, not signed). |
| `CD/portable_reputation.rs:529-790` | `evaluate_portable_reputation(&request, &dyn RoleKeyResolver, now)`: each envelope `verify` (TrustServiceAttestation) (`:551, 672`); allow list, weight and duplicate rule keyed by the verified signer `KeyId` (`:622-663`, `:743-763`) (F7); summary dedup by `SignedBodyRef`. Arithmetic in integer ppm with checked operations. |
| `CD/financial.rs:279-334` issue | `&RoleSigner` (B2 role); `for_public_key` (`:298`); `Signature` text. |
| `CD/financial.rs:336-369` inspect | Resolve the issuer DID under the B2 role; the completeness attestation `checkpoint_authority_key == signer_key` check (`:361-367`) becomes `KeyId` equality followed by role resolution. |
| `CD/financial/validation.rs:318, 387-466` | Attestations and bundled source artifacts verify through `RoleKeyResolver` (roles per 3.1 table; B2); `signerKey` in the raw artifact (`:399-420`) becomes `signer` `KeyId` compared with `proof.body.source_signer` before resolution. Test `financial_bundle_decision_signed_by_subject_role_refused` (f2-trust-service-capability [R]). |
| `CD/financial/validation.rs:360, 370-375` | `artifact_digest` becomes the artifact's `SignedBodyRef` (F8); sort and uniqueness on it. The domain constant `FINANCIAL_SOURCE_ARTIFACT_DIGEST_DOMAIN` lives in `chio-fincred` (w2e-1): this commit stops using it, and w2e-1's crate keeps or removes it under the shared-definitions rule. |
| `CD/financial/authority/trust/registry.rs:9-57` | Deleted in A2 (only users are the deleted evaluator). |

**PR-C, JOSE lane.**

CR-1 (23:27 ET lead ruling, design approved). T2-7 must first freeze and register `chio.holder-key-binding.v1` under `Subject`. Require the signed sidecar `{body, signature}` at both native portable issuance and presentation verification. Its closed body requires `schema, subject, holderKeyId, passportId, issuer, purpose, notBefore, expiresAt` per f2-credentials section 4. Enforce the expected issuer, verified passport and subject, purpose `portable-passport-holder` and `notBefore <= now < expiresAt` within passport validity. Independently resolve the active distinct holder key under ExemptJws for the holder purpose at both steps. Neither a JWK nor the sidecar establishes that authority. Resolve the expected native subject independently. Verify that subject's wrapper signature over the binding to a separate `ExemptJws` holder key before issuance and again before accepting a presentation. Check equality of the bound holder key id, the id derived from validated `cnf.jwk` and the key verifying the holder JWS. Preserve the presentation challenge and intended verifier checks. Reject the same key in both roles. Pin the issuer's JWS key separately from its native credential signing key. External wallet verification stays at the row 19 boundary.

| Site | Change |
|---|---|
| `CD/portable_sd_jwt.rs:18-97` | `PortableEd25519Jwk` and `PortableEd25519JwkSetEntry` become `PortableAkpJwk { kty: "AKP", alg: "ML-DSA-87", pub }` and its set entry; `pub` is base64url of the 2,592-byte key, exactly 3,456 characters; thumbprint over `alg`, `kty`, `pub` in that order (ws4 4.3, RFC 9964 [R]). `to_public_key` refuses any other `kty` or `alg`, and refuses a key whose length is wrong. |
| `CD/portable_sd_jwt.rs:99-115, 219` | JWKS `alg: "ML-DSA-87"`; keys from a pinned `ExemptJws` `KeySet`, Chio-issued JWKS and JOSE headers use the canonical `KeyId` as `kid` (master plan, DID rule). A JWK thumbprint cannot substitute for that id. |
| `CD/portable_sd_jwt.rs:269-396` issue | Require the Subject-signed holder binding as an explicit sidecar before issuance. `&RoleSigner` (`ExemptJws`); header `alg` `ML-DSA-87` (`:282`); `cnf.jwk` from the holder's JWS key (B3), not from the subject DID (`:279`); `issuer_jwk` (`:394`) from the signer. |
| `CD/portable_sd_jwt.rs:398-436` verify | Header check `ML-DSA-87` (`:419-425`); takes `&KeySet` of pinned issuer keys and the expected issuer; resolves by header `kid`; unknown `kid` refuses before `verify_exempt`. |
| `CD/portable_sd_jwt.rs:611-612` | Disclosure salt 32 bytes from `OsRng` (ws4 4.3 [R]). |
| `CD/portable_jwt_vc.rs:34-125` | Same as SD-JWT: AKP JWK (`:83, 102`), `ExemptJws` signer (`:96`), pinned `KeySet` verify (`:106-125`). |
| `CD/oid4vci.rs:541-556, 732-747` | `issuer_jwk` stays informational; `validate` takes the pinned issuer `KeySet` and never verifies under the carried JWK (F3). |
| `CD/oid4vci.rs:841, 903` `signature_suite: "Ed25519"` | `"ML-DSA-87"`; metadata advertises `credential_signing_alg_values_supported` and `proof_signing_alg_values_supported` with that one value (ws4 4.3 [R]). |
| `CD/oid4vp.rs:504-512` | Verifier metadata must advertise `ML-DSA-87` (was `EdDSA`). |
| `CD/oid4vp.rs:593-662` | `sign_oid4vp_request_object(&RoleSigner)` (`ExemptJws`); `verify_signed_oid4vp_request_object(compact, &KeySet, expected_verifier, now)`; `verify_signed_oid4vp_request_object_with_any_key` (`:645`) deleted. |
| `CD/oid4vp.rs:686-721` | `request_object_hash` becomes `SHA-256("chio.wallet-exchange.request-object-ref.v1\0" || canonical(request object))` (F4); name `request_object_ref` (B1). |
| `CD/oid4vp.rs:829-876` | `respond_to_oid4vp_request(&RoleSigner, ..)` with the holder's JWS key (B3); the `holder_did` check (`:838-843`) moves to the binding of B3. |
| `CD/oid4vp.rs:893-1040` | Verification requires the Subject-signed holder binding sidecar and pinned issuer `KeySet`; `verify_oid4vp_direct_post_response_with_any_issuer_key` (`:1028`) deleted; holder key from `cnf.jwk` (`:998`) checked against B3's binding. |
| `CD/oid4vp.rs:1079-1098` `sign_jwt_value` | Header `ML-DSA-87`; signer `&RoleSigner`; signature through `ExemptFormat::JwsSigningInput` only. |
| `CD/jwt_decode.rs:28, 58-79` | Signature segment bound 6,170 base64url characters and exactly `SIGNATURE_LEN` (4,627) decoded bytes (w1a `suite.rs` [W]); `Signature::from_bytes`. Header and payload bounds unchanged. |
| `CD/fuzz.rs:30-64` (feature `fuzz`) | Fixed seed `FUZZ_ISSUER_SEED` stays a test-only `RoleSigner` under the feature; targets retargeted at the AKP JWK decoder and the JWT decoder (ws4 [R]). This crate's card owns it (crate ownership rule); skel-w7-fuzz line 139 has no owner [R]. |
| `crates/trust/chio-credentials/tests/dudect/jwt_verify.rs` | Retargeted at ML-DSA-87 `verify_exempt`; still behind feature `dudect`. |

### 3.5 Deletions owned by this card (PR-A)

Step 1 (README rule): `deleted-id-reachability.md` lists no outside caller for any of the eleven ids [R]. The card author re-read the public API callers: no production file outside `chio-credentials` names `FinancialAgentPassport`, `PresentedFinancialAgentPassport`, any `financial_authority` item, `create_signed_cross_issuer_migration`, `verify_signed_cross_issuer_migration` or `verify_cross_issuer_portfolio`; the only outside hit is `crates/platform/chio-control-plane/tests/tagged_duplicate_keys.rs:49`, a test that decodes `FinancialPassportCredential`, which stays [V]. All eleven are D1 with no production signer and no production verifier outside the crate, so Step 1 passes for each. No public SDK surface is removed. The PR body records this per id.

| Id | Sign / verify on main | Step 1 |
|---|---|---|
| `chio.cross-issuer-migration.v1` (RT line 68) | `CD/lib.rs:46`; sign `CD/cross_issuer.rs:147`; verify `:151-185`, `:406` | no outside caller; delete |
| `chio.financial-agent-passport-presentation-challenge.v1` (RT 90) | `CD/financial.rs:7`; sign `financial/agent_passport.rs:325`; verify `:625` | no outside caller; delete |
| `chio.financial-agent-passport-presentation-response.v1` (RT 317, D1 knock-on) | `CD/financial.rs:9`; sign `agent_passport.rs:533`; verify `:589` | no outside caller; delete |
| `chio.financial-agent-passport.source-manifest.v1` (RT 91) | `CD/financial.rs:3`; sign `agent_passport.rs:95`; verify `:202`, `authority/evaluation.rs:87-95` | no outside caller; delete |
| `chio.financial.cross-issuer-entry-activation-decision.v1` (RT 92) | `CD/financial/authority.rs:4-5`; sign `authority/trust/artifacts.rs:47-76`; verify `:190-210`, `evaluation.rs:211` | no outside caller; delete |
| `chio.financial.cross-issuer-migration.v1` (RT 93) | `authority.rs:6`; sign `trust/artifacts.rs:135-158`; verify `:161-182`, `evaluation.rs:254` | no outside caller; delete |
| `chio.financial.cross-issuer-trust-pack.v1` (RT 94) | `authority.rs:3`; sign `trust/artifacts.rs:79-95`; verify `:98-120` | no outside caller; delete |
| `chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1` (RT 95) | `authority.rs:11-12`; sign `authority/lifecycle.rs:404-434`; verify `:617-640` | no outside caller; delete |
| `chio.financial.cross-issuer.lifecycle-checkpoint.v1` (RT 96) | `authority.rs:7`; sign `lifecycle.rs:309-371`; verify `:509-530` | no outside caller; delete |
| `chio.financial.cross-issuer.lifecycle-generation-pin.v1` (RT 97) | `authority.rs:9-10`; sign `lifecycle.rs:375-401`; verify `:538-558` | no outside caller; delete |
| `chio.financial.cross-issuer.lifecycle-result.v1` (RT 98) | `authority.rs:8`; sign `lifecycle.rs:351`; verify `:566-607` | no outside caller; delete |

Sign and verify lines in `agent_passport.rs`, `trust/artifacts.rs` and `lifecycle.rs` are from skel-w3d section 4 [R]; the constants and `evaluation.rs` lines are [V].

**Code deleted.** `CD/financial/agent_passport.rs` (808 lines) and `agent_passport/digest.rs` (161); `CD/financial.rs:1-18` passport ids and domains, `:435-456` (source manifest), `:483-592` (passport, presented passport, challenge, response, challenge-use store), `:594-604`, `:610-620` (`decode_financial_agent_passport`); `CD/financial/authority.rs` and everything under `authority/` (3,545 lines, including `evaluate_financial_credentials`, `FinancialVerifierPolicyRegistry`, `CrossIssuerTrustRegistry` and `signed_envelope_digest`; B4 for the evaluator and policy registry); `CD/cross_issuer.rs:39-185, 406` (migration). Held commit A4 (B4): `CD/cross_issuer.rs:1-37, 187-325` and `CD/lib.rs:45` (the unsigned portfolio and its verifier, no outside caller [V]). `CD/lib.rs` `include!`s and re-exports follow.

**Registry and pending list.** The nine ids with rows at `chio-core-types/src/signed_artifact/schema_specs/ecosystem_artifacts.rs:272, 322-350` [V] lose their rows; `chio.financial-agent-passport-presentation-challenge.v1` and `chio.financial-agent-passport.source-manifest.v1` have no row on main [V grep]. Each id leaves w1b's `IDS_DELETED_PENDING_REMOVAL` in the same commit (w1b-owned file; rows land with this card, as in w2e 3.5).

**Spec and docs.** Generated files are regenerated by this card's PR, never hand-edited (deleted-id-doc-references rule [R]): the 10 `spec/schemas/chio-wire/v1/**` and `chio-trust/v1/**` schema files, `spec/schemas/registry.json` (11 lines), `signed-artifact-schemas.json` (13), `spec/wire-schemas.lock` (11), the `signed-artifact-examples/` folders of the eleven ids, and `spec/schemas/chio-wire/v1/README.md` (11). `spec/PROTOCOL.md:5484-5485` is this card's. Other prose lines (skel-w3d section 5) are chio-docs' on `project/pq-spec`.

### 3.6 Consumers that stop compiling (expected; outside the frontier)

`chio-control-plane` (w5) and `chio-cli` (w6) call the changed signatures [V]: `CP/passport_verifier.rs:8-10, 112, 163, 171, 755, 983, 1007`; `CP/reputation.rs:339`; `CP/trust_control.rs:65-75`; `TC/config_and_public.rs:1004, 1018, 1065, 1111, 1177`; `TC/config_and_public/partner_revocation_door.rs:10, 156, 167` (F1 id); `CP/passport_revocation.rs:13, 133`; `TC/service_runtime/reputation.rs:41, 71, 84, 88`; `TC/passport_handlers.rs:558, 729, 1168, 1308, 1357, 1534`; `CLI/passport.rs:13-16, 724, 1236`; `CLI/passport/verifier.rs:66, 164, 374, 474, 687, 706`. Each owner card lists them. No dependency card of this one calls `chio-credentials`.

## 4. Plan corrections and rulings that apply

- **Master plan section 3:** exempt formats are JWS signing input and DSSE PAE only; a key enrolled for an exempt format is refused for every wrapper schema, and the reverse (F10, B3). `ExemptJws` is a closed role.
- **Master plan section 4:** `did:web`, `did:key`, `did:jwk` inputs are deleted (3.3).
- **Master plan section 12, review-consistency R10:** the native proof type has no year; ws4's `ChioSignature2026` is overridden (B1 names the string).
- **Master plan section 15 row 19:** a third-party wallet proves key binding with the classical algorithm it supports (lead ruling 2026-12-11; defined in CHIO-PQ-1 section 15). B3.
- **cutover-wave-items, "Rulings on the w3 and w4 skeleton findings":** w3d owns the 18 re-exports, the digest rule in `chio-credentials`, and role-pinning its embedded-key verifiers, with negative tests.
- **cutover-wave-items, hedged signing:** every id, digest, dedup key and replay anchor is over the body (F1, F4, F8). The PR text lists each site changed.
- **cutover-wave-items, DID resolution:** production DID resolution goes through w2a's status-aware resolver. The wiring is w5's; this card's API takes the resolver.
- **D8 (B7):** w1a+ supplies both receipt helpers before w3d-1. w3d-1 consumes them.
- **w2e steward B1:** the envelope is a w1a layer; this card uses it.
- **ws4 4.3:** AKP JWK, `ML-DSA-87`, 32-byte salts, metadata values. Its `KeyId(cnf.jwk) == subject DID` check conflicts with section 3 (B3).

## 5. Dependencies and overlaps

- **Must merge first:** section 2 table; w1a envelope layer; w1b roles (`ExemptJws`, `Capability`, `TrustServiceAttestation`, `Subject`, the registry rows); the w2e-1 codemod.
- **Dev back edges (map rule 4).** `chio-web3-bindings` (w2e) needs `chio-core` (w3d) and `chio-link` (w3e) in `tests/parity.rs`, its only test target (map line 267 [R]). w3d-1 cannot run it: `chio-link` is w3e's. w3e, the later owner, runs `cargo test -p chio-web3-bindings --test parity`. `chio-core` and `chio-credentials` have no back edge of their own: their dev-dependencies are `serde_json`, `proptest`, `criterion` (core) and `chio-spec-validate`, `chio-test-support`, `proptest` (credentials), all w1-sweep or external [V].
- **Shared files.** `chio-core-types/src/signed_artifact/roles.rs` and `schema_specs/ecosystem_artifacts.rs` (w1b's; rows land with A1 to A4); `chio-core-types/src/receipt/` (w1a's; D8, B7); `ci-gates/pq-cutover-frontier.toml` (one row per crate, `wave = "w3d-N"`); `scripts/check-self-key-verify.py` and `scripts/self-key-verify-baseline.tsv` (entries for these crates deleted as each site goes).
- **Lockfile and coverage.** `chio-credentials` may lose no dependency; `chio-core` loses `ed25519-dalek` (a1a). Whole-workspace generators are not run (cutover-wave-items rule); each PR says which it skipped.

## 6. Must not change

- Canonical JSON, Merkle roots in passports, `_sd_alg` `sha-256`, the 16 MiB compact credential limit (`CD/portable_sd_jwt.rs:403`), JWT header and payload segment bounds.
- Challenge TTL and nonce validation (`CD/challenge.rs:442-535`); `verify_passport_presentation_challenge` stays a field check.
- `credential_digest` stays over `credential.unsigned` only (it gains a domain, B1).
- `trust_tier.rs` and the reputation scoring in `chio-reputation`.
- Every existing refusal (expiry, not-before, size, sort order, subject mismatch, bundle coverage); a path that refuses today still refuses.

## 7. Tests

Each test is named, lives in the crate's `tests/` folder unless a path is given, and is a refusal or an invariant. "Counting verifier" means a resolver wrapper that records calls; the test asserts no `verify_*` ran.

**chio-core (w3d-1):**
- `no_flat_reexport_of_a_deleted_id` (compile-fail doc test per constant name, or a `trybuild` list)
- `identity_network_has_no_signed_alias` and `identity_did_method_is_did_chio_only` (decode of `"did:web"` refuses)
- Recheck w1a+ evidence for `receipt_body_ref_is_body_only` (two signings of one body: equal ref, different signatures), `receipt_body_ref_domain_differs_from_child_receipt_body_ref`, `receipt_body_ref_matches_the_w3a_private_copy` (D8)

**chio-credentials, identity over bodies (cutover-wave-items, lead-required names included):**
- `credential_identity_ignores_signature_bytes` (flip a proof bit: `credential_digest` unchanged)
- `passport_id_ignores_signature_bytes` (two hedged issuances of one passport body: one `PassportId`) (F1)
- `portable_summary_dedup_ignores_signature_bytes` (two signings of one summary count once)
- `financial_bundle_artifact_ref_ignores_signature_bytes` (F8)
- `wallet_exchange_request_ref_ignores_signature_bytes` (F4)
- `no_identifier_depends_on_signature_bytes` (whole crate: every id, ref and dedup key unchanged after a signature bit flip)

**One wrong-role refusal per verifier, plus unresolved-key refusal before verification:**
- `reputation_credential_signed_by_a_subject_key_is_refused`; `reputation_credential_from_an_unresolved_issuer_is_refused_before_verification` (counting verifier)
- `presentation_response_signed_by_a_key_other_than_the_subject_is_refused`; `presentation_side_key_that_hashes_to_another_id_is_refused`; `presentation_duplicate_side_key_is_refused`
- `verifier_policy_signed_by_a_capability_key_is_refused`; `verifier_policy_from_an_unresolved_signer_is_refused_before_verification`
- `issuer_discovery_signed_by_a_subject_key_is_refused`, `verifier_discovery_signed_by_a_subject_key_is_refused`, `discovery_transparency_signed_by_a_subject_key_is_refused` (F3)
- `portable_summary_signed_by_a_subject_key_is_refused`; `portable_negative_event_signed_by_a_subject_key_is_refused`
- `financial_credential_signed_outside_its_role_is_refused` (role from B2)
- `financial_bundle_decision_signed_by_subject_role_refused` (f2-trust-service-capability name [R]); `source_completeness_attestation_from_an_unresolved_key_is_refused`
- `sd_jwt_signed_by_a_wrapper_role_key_is_refused` and `capability_signer_refuses_jws_signing_input` (F10); `sd_jwt_with_an_unpinned_kid_is_refused_before_verification`; `jwt_vc_with_an_unpinned_kid_is_refused`; `oid4vp_request_object_from_an_unpinned_verifier_key_is_refused`
- `oid4vci_response_is_not_verified_under_its_own_issuer_jwk` (a response whose carried JWK signed the credential, with that key absent from the pinned set, is refused)
- CR-1: run `holder_binding_distinct_keys_round_trip`, `holder_binding_rejects_invalid_window`, `holder_binding_rejects_substitution`, `holder_binding_rejects_wrong_purpose` and `holder_binding_requires_sidecar` exactly as defined in f2-credentials section 5. Cover both time boundaries, substituted issuer or passport, wrong purpose and separate omission of sidecar and `cnf.jwk`. Accept a correctly bound distinct-key presentation. Refuse missing or altered bindings at both issuance and verification, another subject's valid binding, a substituted `cnf.jwk`, a different proof key, reuse of a native key for a JWS, and an issuer JWS key reused as a holder authority without an independent binding.
- Refuse a discovery statement, portable summary, scorecard or exposure ledger under `Capability`. Refuse a loss lifecycle or underwriting decision under `TrustServiceAttestation`.

**Fail closed and replay:**
- `presentation_without_an_expected_challenge_does_not_compile` (trybuild) and `presentation_with_a_holder_chosen_challenge_is_refused` (F2)
- `presentation_policy_embedded_by_the_holder_is_not_used` and `presentation_without_a_policy_is_not_accepted` (F2)
- `did_of_a_revoked_key_does_not_resolve` (a resolver that returns nothing for a revoked id: the credential refuses). The production-wiring test `did_of_a_revoked_key_does_not_resolve_in_production_wiring` is w5's.
- `portable_summary_claiming_another_issuer_id_is_keyed_by_its_signer` (F7); `two_summaries_from_one_signer_key_count_once`
- `discovery_digest_must_be_64_lowercase_hex` ("abc123", uppercase and 63 chars refused) (F6)
- `verifier_policy_threshold_above_one_million_ppm_is_refused`; `portable_severity_is_integer_ppm` (decode of a float refuses) (F5)
- `akp_jwk_with_wrong_kty_alg_or_length_is_refused`; `jwt_signature_segment_of_wrong_length_is_refused`; `sd_jwt_header_alg_other_than_ml_dsa_87_is_refused`; `disclosure_salt_is_32_bytes`

**Registry (w1b's test file):** `every_w3d_deleted_id_is_absent_from_the_registry_and_the_pending_list`.

**Delete** (PR body: `refs #2054 <path>` on the same line per file):
- `crates/trust/chio-credentials/tests/financial_agent_passport.rs` #2054
- `crates/trust/chio-credentials/src/financial/authority/tests.rs` #2054
- the migration and portfolio cases in `crates/trust/chio-credentials/src/tests.rs` #2054 (A3; portfolio cases with A4)
- the financial passport cases in `crates/trust/chio-credentials/src/financial/tests.rs` #2054 [U which cases]
- `crates/core/chio-core/tests/pq_kats.rs`, `hybrid_canonical_roundtrip.rs` and fixtures: a1a's, not this card's

Fixture-bound tests that read signed JSON examples are marked `#[ignore = "pq-cutover-wave-8: <fixture path>"]` or `#[ignore = "pq-cutover-freeze: <schema path>"]`.

## 8. Acceptance evidence

Run by the build lane (ws2) on each split branch.

```
cargo test --locked -p chio-core                                   # w3d-1
cargo test --locked -p chio-core-types receipt_body_ref            # w1a+ dependency check, D8
cargo bench --locked -p chio-core --no-run                         # w3d-1
cargo test --locked -p chio-credentials                            # w3d-2, PR-C tip
cargo test --locked -p chio-credentials --features fuzz            # w3d-2
cargo build --locked -p chio-credentials --features dudect --tests # w3d-2
cargo clippy --locked -p chio-core -p chio-credentials --all-targets -- -D warnings
python3 scripts/check-self-key-verify.py
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/check-pq-cutover-frontier.py markers
bash scripts/check-regression-tests.sh
```

`cargo test -p chio-web3-bindings --test parity` is not run here (w3e runs it; section 5). The ignored count of each `cargo test` equals `git grep -c 'pq-cutover-wave-8\|pq-cutover-freeze' HEAD -- <crate dir>` summed over files.

Must print nothing:

```
git grep -nE 'SigningAlgorithm|SigningBackend|Ed25519|ed25519|EdDSA|"OKP"|Ed25519Signature2020|Ed25519VerificationKey2020|to_hex\(\)|PublicKey::from_hex|Signature::from_hex|from_public_key|signer_public_key|signer_key\b' HEAD -- crates/core/chio-core crates/trust/chio-credentials
git grep -nE 'with_any_key|with_any_issuer_key|verify_signature\(|signed_envelope_digest|document_sha256|request_object_hash|is_none_or' HEAD -- crates/trust/chio-credentials/src
git grep -nE 'chio\.(cross-issuer-migration|financial-agent-passport|financial\.cross-issuer)' HEAD -- crates/trust/chio-credentials crates/core/chio-core-types/src spec/PROTOCOL.md spec/schemas
git grep -nE 'CHIO_(AUTONOMOUS_(COMPARISON_REPORT|DRIFT_REPORT|EXECUTION_DECISION|PRICING_AUTHORITY_ENVELOPE|PRICING_DECISION|PRICING_INPUT|ROLLBACK_PLAN)|CAPITAL_POOL_(OPTIMIZATION|SIMULATION_REPORT)|ANCHOR_INCLUSION_PROOF|ORACLE_CONVERSION_EVIDENCE|WEB3_SETTLEMENT_(DISPATCH|RECEIPT)|ANCHOR_BATCH_V1|FROST_[A-Z_]+)_SCHEMA' HEAD -- crates/core/chio-core/src/lib.rs   # CHIO_AUTONOMOUS_QUALIFICATION_MATRIX_SCHEMA (:108) is not one of the 18
git grep -nE 'DidWeb|DidKey|DidJwk|SignedPublicIdentityProfile|SignedPublicWallet|SignedIdentityInterop' HEAD -- crates/core/chio-core
git grep -nE 'f64' HEAD -- crates/trust/chio-credentials/src/passport.rs crates/trust/chio-credentials/src/portable_reputation.rs
git grep -nE 'Keypair::(generate|from_seed)' HEAD -- crates/trust/chio-credentials/src ':!*tests*' ':!*/fuzz.rs'
git grep -n $'\xe2\x80\x94' HEAD -- crates/core/chio-core crates/trust/chio-credentials
```

Must print at least one line each: `git grep -n 'RoleKeyResolver' HEAD -- crates/trust/chio-credentials/src`; `git grep -n 'SignedBodyRef' HEAD -- crates/trust/chio-credentials/src`; `git grep -n 'AuthorityRole::ExemptJws' HEAD -- crates/trust/chio-credentials/src`; `git grep -n 'ML-DSA-87' HEAD -- crates/trust/chio-credentials/src/portable_sd_jwt.rs`; `git grep -n 'fn receipt_body_ref' HEAD -- crates/core/chio-core-types/src`.

The frontier job is green with both crate rows. Each PR text lists every digest, id, dedup and replay-anchor site it changed, the Step 1 result per deleted id, and the whole-workspace generators it skipped.

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | Wrapper v2 per schema id; new domains `chio.agent-passport.body-id.v1\0`, `chio.reputation-credential.body-digest.v1\0`, `chio.wallet-exchange.request-object-ref.v1\0`, the portable id domains, `chio.trust.public-*.body-digest.v1`, D8's two receipt domains; `SignedBodyRef` reused. JWS keys are disjoint from wrapper keys (F10). |
| 2 | Identity over bodies | F1, F4, F8 closed; `credential_identity_ignores_signature_bytes`, `passport_id_ignores_signature_bytes`, `no_identifier_depends_on_signature_bytes`; grep gate 2. |
| 3 | Hedged signing | No test compares signatures; identity tests rely on two different signatures of one body. |
| 4 | Constant time, zeroize, `Debug` | The crates hold no seed after the change; signers are `&RoleSigner`. The fuzz seed is under feature `fuzz` only. Comparisons are of public ids and digests. |
| 5 | Fail closed | F2 fixed (required challenge and policy); 3.1 error list; no `is_none_or` accept path. |
| 6 | Negative test per property | Section 7: one wrong-role refusal per verifier, unresolved-key refusals with a counting verifier, F1 to F10. |
| 7 | Illegal states unrepresentable | `VerifiedReputationCredential`, `VerifiedAgentPassport`, `VerifiedPassportVerifierPolicy` with private fields and no `Deserialize`; `PassportId` and `SignedBodyRef` newtypes; `KeyId` members replace key strings; required challenge as a reference, not an `Option`; JWK `kty`/`alg` checked on decode. Runtime check, flagged: the role is looked up per schema id (w1b design). |
| 8 | No TOCTOU | Policy evaluation and passport evaluation take the verified value, not the wire value (F2 removes the second copy of the policy). |
| 9 | Replay, downgrade, confused deputy | Replay: required expected challenge; body-only request ref. Downgrade: one `alg`, no algorithm member in native bodies. Confused deputy: role-pinned resolution per artifact, JWS keys refused for wrapper schemas and the reverse. |

## 9. Unverified and blocked

**Blocked (a ruling or another card is needed; nothing is invented here):**

- **B1. T2-7.** The CR-1 fields and mandatory sidecar are approved in `f2-credentials.md`. The native proof literal remains pending. Registration, schema implementation and validation remain prerequisites for all of w3d-2, including PR-A. Include the CR-1 binding, native passport, reputation credential, presentation response side keys, verifier policy, proof type, body domains and AKP JWK shape.
- **B2. Production signer mapping.** The eight `chio.fincred.*` ids use `Subject` at `4a714068aa`. Confirm per-id production issuers before PR-B commit B5. The four bundled credit and underwriting inputs have fixed roles in section 3.1.
- **B3. Approved by chio-lead (CR-1).** Section 3.4 governs. The former ws4 equality of the holder JWS key and native DID key is superseded by the Subject-signed binding. T2-7 remains a prerequisite.
- **B4. Code with no remaining user after the deletions.** The unsigned cross-issuer portfolio (`chio.cross-issuer-portfolio.v1`, `verify_cross_issuer_portfolio`), `evaluate_financial_credentials`, `FinancialVerifierPolicyRegistry` and `create_financial_verifier_policy_v1` (`chio.fincred.verifier-policy.v1`, whose constant is in `chio-fincred`) only serve the deleted flows. Proposed delete, held as commits A2-tail and A4, like w2e B5.
- **B5. Stacked PRs that do not compile alone.** PR-A and PR-B cannot be compiled on the cutover branch by themselves (section 2). The steward rules whether three review units merged together at a green tip meet the "each commit compiles" rule, or whether w3d-2 is one PR.
- **B6. `chio.agent-passport-presentation-challenge.v1`, `chio.agent-passport.v1`, `chio.cross-issuer-portfolio.v1`** are shape tags with no registry row and no signature (section 3.0). The freeze confirms they stay unsigned tags.
- **B7.** D8 is assigned to w1a+. Confirm both helpers and their tests on the selected base.

**Not verified:**

- Nothing was compiled. The APIs in 3.1 are a design.
- Read in full on main: `CO/lib.rs`; `CO/identity_network/types.rs:36-66`; `CD/challenge.rs:119-525`; `CD/presentation.rs`; `CD/registry.rs`; `CD/policy.rs:1-36`; `CD/discovery.rs:1-215, 455-498`; `CD/portable_reputation.rs:95-135, 330-780`; `CD/portable_sd_jwt.rs:1-120, 240-460, 600-620`; `CD/oid4vci.rs:545-560, 700-760, 830-850`; `CD/oid4vp.rs:495-515, 580-640, 700-725, 829-876, 930-1010, 1070-1105`; `CD/financial.rs` by grep and `:279-369`; `CD/financial/validation.rs:255-470, 505-525, 595-612`; `CD/financial/authority.rs:1-120, 353-368`; `CD/financial/authority/evaluation.rs:1-140`; `CD/jwt_decode.rs:20-85`. Everything else by grep line.
- Sign and verify lines in `agent_passport.rs`, `trust/artifacts.rs` and `lifecycle.rs` are from skel-w3d.
- What w2e-4 leaves of `SignedWeb3Settlement*`, oracle evidence names and w2e-2 of `RuntimeAttestationVerifierDescriptor`.
- Which cases in `CD/financial/tests.rs` and `CD/tests.rs` test only deleted flows.
- Whether a1a is merged at the cutover base.
- That `CD/oid4vp.rs:998` is the only holder-key read in the verify path.
- No em dash in this file (checked with `grep -c`).

## Steward review (2026-12-12)
**Accepted:**
- the split (w3d-1 chio-core S; w3d-2 chio-credentials L as three stacked review units that merge together, the w3a-0 pattern, so B5 is accepted);
- every Step 1 result;
- the F1 to F10 fixes as specified (body-only `PassportId`, a required challenge and verifier-owned policy, role-pinned verifiers with one wrong-role refusal test each, ppm instead of floats, strict SHA-256 hex, a signer-bound issuer id, `SignedBodyRef` digests).

Blocks:
- **B1.** T2-7 (`f2-credentials.md`) has CR-1 design approval only. Complete the freeze and register the new id before starting w3d-2.
- **B2.** Each `chio.fincred.*` and financial-source id takes its role from the key that signs it in production: the trust-service key gives TrustServiceAttestation (an attested fact), and an external issuer's own enrolled key gives Subject. A fincred id that decides something (allocates, authorizes) stays on Capability. w1b confirms the signer per id in its next layer.
- **B3.** APPROVED: `chio.holder-key-binding.v1` under `Subject`, with a distinct `ExemptJws` holder key. Freeze and register in T2-7 before w3d-2.
- **B4.** APPROVED: the portfolio, `evaluate_financial_credentials` and the fincred verifier policy registry are deleted once their only inputs are. Step 1 confirms there are no other callers. The commits stay separate for review.
- **B6.** Any shape tag whose body survives becomes registry kind `unsigned-body` (lead rule), and one whose body is deleted goes to the deleted list. The presentation challenge is unsigned (the skeleton is corrected).
- **B7.** `receipt_body_ref` lives in chio-core-types (w1a), so it is a w1a+ layer commit like B1, not w3d. w3d consumes it.
- **Control-plane items** (challenge nonce from `Keypair::generate`, the caller-supplied expected challenge, any-of-JWKS) go to the w5 control-plane card. F2 is checked for a live bug on main (steward, next).
