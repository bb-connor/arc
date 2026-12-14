# chio-credentials architecture

## Responsibility and boundary

The crate owns native reputation credentials, unsigned passport bundles,
verifier policies, holder presentations, discovery, portable reputation,
bounded JWT credential profiles, and financial credential envelopes.

A signed claim establishes integrity under a key. Admission also depends on
trusted issuer selection, policy, fresh lifecycle evidence, and verified source
inputs. HTTP handlers, durable challenge storage, and runtime dispatch belong
to consuming crates.

## Structure

`src/lib.rs` uses `include!` for these files in one shared root namespace:

| Source | Responsibility |
| --- | --- |
| `artifact.rs`, `passport.rs` | Credentials, evidence, passport and lifecycle contracts. |
| `challenge.rs`, `presentation.rs` | Issuance, passport verification, policy evaluation, holder proofs. |
| `policy.rs`, `registry.rs` | Threshold checks and signed verifier policy helpers. |
| `portable_sd_jwt.rs`, `portable_jwt_vc.rs` | Native-derived portable credential projections. |
| `oid4vci.rs`, `oid4vp.rs` | Bounded issuance metadata, offers, and presentation transport profiles. |
| `holder_binding.rs` | CR-1 holder key binding: signing and verification of the portable holder sidecar. |
| `discovery.rs`, `portable_reputation.rs` | Signed discovery and locally weighted reputation evaluation. |
| `financial.rs`, `financial/validation.rs` | Financial envelopes, decoding, evidence and completeness contracts. |

`jwt_decode` centralizes compact-JWT parsing; `trust_tier` derives a tier from
compliance score and anomaly status. `fuzz` exposes optional parser harnesses.

## Data and control flow

Every signature is ML-DSA-87 over signing wrapper v2 of the canonical body.
Signers are `RoleSigner`s; every verifier resolves the signer's key id under
the role the schema table gives the artifact and never uses a key the artifact
carries. Reputation credentials are `Capability`; presentation responses,
verifier policies and financial credentials `Subject`; discovery documents and
portable reputation `TrustServiceAttestation`. DIDs are `did:chio:<KeyId>`.
Reputation issuance signs canonical unsigned credential bytes. Passport construction gathers credentials,
checkpoint roots, and enterprise provenance; it does not verify signatures.
Verification checks every credential, matching subject, validity cap, and
aggregated enterprise provenance.

Policy evaluation produces per-credential reasons and accepts if any credential
passes. Native holder responses sign the challenge and selected passport and carry the
holder key in an unsigned one-entry `keys` side table under the subject's key
id. Verification requires the challenge the verifier issued and the policy the
verifier owns; a policy embedded in the challenge is never used. It returns
replay state unset and does not consume a nonce. Passport ids and credential
digests are domain-separated body digests and never cover signature bytes.

Portable JWT and SD-JWT lanes derive claims from verified native passports.
JWS use `alg: ML-DSA-87` under `ExemptJws` keys disjoint from native keys, and
`kid` is the signer's key id. Verifiers take a pinned `KeySet` and use only the
key it holds for the header `kid`; JWKs are `AKP`. OID4VP additionally binds
signed request and holder response material; wallet exchange replay anchors
use a body-only `request_object_ref`. Service-side request consumption remains
a separate concern. The holder's JWS key is its own `ExemptJws` key, never
its native key. A `chio.holder-key-binding.v1` signed by the native subject
under `Subject` binds it to one passport, issuer and window. The binding is a
mandatory sidecar at portable issuance and at every portable verification:
the subject must match the verified passport or the issuer-authenticated
credential, and the bound key must be the key the verifier pins for
`ExemptJws` and the credential's `cnf.jwk`.

## Trust and invariants

`verify_agent_passport` checks credential time windows and caps passport validity
against their minimum expiry. It does not independently enforce the outer
passport's issued-at field or reject a shorter outer validity already in the past.
The bundle's Merkle-root list and optional trust tier are unsigned outer metadata;
credential evidence supplies the roots counted by verification.

Signed policy verification checks shape and the signature under the pinned
`Subject` key for the body's `signer` id.
`ensure_signed_passport_verifier_policy_active` only checks its time window.
Native `evaluate_agent_passport` does not enforce `require_active_lifecycle`;
current lifecycle admission requires consumer evaluation.

Financial decoding performs bounded, duplicate-aware signed JSON parsing,
schema/family dispatch and shape checks only. Inspection verifies the issuer
under `Subject`, authenticates the bundled sources with `chio-credit` under the
source keys the verifier pins, requires each completeness attestation to name
that source signer, and verifies each attestation under its checkpoint
authority. Source completeness covers a signed source index and bounded query
range, including adjacent or edge proofs; it cannot prove omitted off-index
events. Settlement-reliability credentials are rejected at financial schema
preflight.
Whole-credential selection and JWT disclosures can reveal identifiers and
correlatable evidence; these APIs make no general anonymity guarantee.

## Dependencies

`chio-core` supplies canonical signing, role-pinned key resolution, Merkle
proofs, and identity context;
`chio-did` restricts native identities to `did:chio`.
`chio-reputation` supplies scorecards, `chio-fincred` and `chio-credit` supply
financial types, and `chio-revocation-oracle` supplies the lifecycle event bridge.
`chrono`, Serde, base64, SHA-256, and randomness support time and JWT encoding.

## Verification

Run `cargo test -p chio-credentials` for native round trips, negative schemas,
passport properties, portable profiles, trust tiers and financial evidence.
Tests include credential tampering, invalid holder proofs, wrong-role and
unpinned signers, and JWS `kid` pinning.
Run `cargo test -p chio-credentials --features dudect --release --test dudect_jwt_verify`
for the opt-in JWT verifier timing harness. It is statistical timing evidence.
The crate has no benchmarks; timing instrumentation is a separate test target.
