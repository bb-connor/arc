# skel-w6-protocol: the hosted MCP edge, `chio-mcp-remote` and `chio-hosted-mcp`

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Owner card: `w6-protocol` in `crate-migration-order.md` (`:50`; crates at `:241` and `:244`). This file was first written as `skel-w6-mcp-remote.md` and was renamed to match the map.

Paths below are relative to `crates/protocol/chio-mcp-remote/` unless they start with `crates/`, `spec/` or `docs/`. `RM` = `src/remote_mcp`. Read with `git show` and `git grep` on `origin/main` in this one crate folder. Nothing was built or run.

## 1. Crates

| crate path | purpose | owning card |
|---|---|---|
| `crates/protocol/chio-mcp-remote` | "Remote hosted MCP runtime surface for Chio" (`Cargo.toml` description). The library behind `chio mcp serve-http`. | No wave card. Wave 6 by the role-table rule "A crate explicitly named in a wave wins over its directory: chio-mcp-remote is in wave 6" (`cards/role-table-ruled.md:415`). Phase A cards edit parts of it: a8b (local OAuth tokens), a8c (`Keypair::generate()` as RNG), a8f (federated agent id derivation), a8k (proxy thumbprint option), a7c (TLS listener tests), a1a (one test fixture). |

| `crates/protocol/chio-hosted-mcp` | "Hosted MCP runtime surface for Chio" (`Cargo.toml` description). A facade with one source file, `src/lib.rs`, plus `tests/facade.rs`. | `w6-protocol` (map `:244`, level 22, 0 hits). No other card names it. |

The map gives `chio-mcp-remote` 109 hits (`:241`).

Direct crypto dependencies of `chio-mcp-remote` in `Cargo.toml`: `rsa = 0.9` (feature `sha2`), `p256 = 0.13` and `p384 = 0.13` (feature `ecdsa`), `hmac`, `sha2`, `subtle`, `zeroize`, and `chio-core` (`chio-core-types`) for `Keypair`, `PublicKey`, `Signature`, `sign_wrapped`, `verify_wrapped`, `sign_exempt`, `verify_exempt`. Dev-dependency `rcgen` (owned by a7c).

## 2. Crypto sites on origin/main

Scope: `src/` without the test modules. Test code: 48 files under `src/` match `sign|verify|Keypair`; 25 test files hold 82 lines with `Keypair::generate()` or `Keypair::from_seed` (`RM/tests/**`, `RM/hosted_tests/**`, `*_tests.rs`, and the `#[cfg(test)] mod tests` in `RM/session_credentials.rs:929`). Not itemized.

### 2.1 Chio-signed storage records (kernel key of the hosted edge)

The signing key in every row is `runtime.kernel_keypair()` of the durable admission runtime (`RM/approvals.rs:144`, `RM/session_credentials.rs:166`). Each record is signed and verified by the same key in the same process.

| site | kind | API or type | schema id |
|---|---|---|---|
| `RM/approvals.rs:94-145` `storage` | key-load | `runtime.kernel_keypair()` returns `Keypair` | |
| `RM/approvals.rs:147-155` `serialize_record` | sign | `Keypair::sign_wrapped(RECORD_SCHEMA, CanonicalBytes)`; `SignedRecord.signature: Ed25519Signature` (`:63-68`) | `chio.mcp.operator-approval.v1` (`RM/approvals.rs:19`) |
| `RM/approvals/records.rs:31-55` `load_record` | verify | `chio_core::crypto::verify_wrapped(record_key, RECORD_SCHEMA, ..)`; callers pass `signer.public_key()` (`RM/approvals.rs:307, 325, 338`) or `self.record_key` (`RM/approvals/redemption.rs:60`) | `chio.mcp.operator-approval.v1` |
| `RM/approvals.rs:162-165` `record_id` | hash-for-id | `sha256_hex(canonical_json_bytes([session_id, request_id]))` | |
| `RM/approvals/validation.rs:91` | verify | `GovernedApprovalToken::verify_integrity_embedded_key()`, after `approvers.contains(&token.approver)` at `:84` | approval token (core type) |
| `RM/approvals/redemption.rs:97` | verify | same, after `self.approvers.contains(&token.approver)` at `:91` | approval token (core type) |
| `RM/session_credentials.rs:139-167` `operator_runtime` | key-load | `runtime.kernel_keypair()` | |
| `RM/session_credentials.rs:325-339` `persist_record` | sign | `Keypair::sign_wrapped(SCHEMA, ..)`, stored as `signature.to_hex()` | `chio.mcp.session-credential.v1` (`:11`) |
| `RM/session_credentials.rs:379-400` `load_record` | verify | `Ed25519Signature::from_hex`; `verify_wrapped(&keypair.public_key(), SCHEMA, ..)` | `chio.mcp.session-credential.v1` |
| `RM/session_credentials.rs:576-594` `decode_call` | verify | `Ed25519Signature::from_hex`; `verify_wrapped(&keypair.public_key(), CALL_SCHEMA, ..)` | `chio.mcp.session-credential-call.v1` (`:12`) |
| `RM/session_credentials.rs:617-630` `write_call` | sign | `keypair.sign_wrapped(CALL_SCHEMA, ..)` | `chio.mcp.session-credential-call.v1` |
| `RM/session_credentials.rs:437` | hash-for-id | `sha256_hex(token)` as the lookup key | |
| `RM/session_credentials/completed_result.rs:85-96` | verify | `verify_operation_execution_nonce_at(.., &receipt.kernel_key, ..)` (from `chio-kernel`) | `OPERATION_EXECUTION_NONCE_SCHEMA` (kernel constant) |
| `RM/session_credentials/completed_result.rs:98-113` | verify | `verify_wrapped(&receipt.kernel_key, EXECUTION_NONCE_SCHEMA, ..)` | `EXECUTION_NONCE_SCHEMA` (kernel constant) |
| `RM/session_credentials/completed_result.rs:131-132` `verified_receipt` | verify | `receipt.kernel_key != keypair.public_key()` then `ChioReceipt::verify_integrity_embedded_key()` | `chio.receipt.v1` (body type `ChioReceipt`) |
| `RM/session_credentials.rs:795-880` delivery acknowledgement | none | `DELIVERY_SCHEMA` body is built and compared; no signature found | `chio.mcp.delivery-ack.v1` (`:18`) |

### 2.2 Local OAuth authorization server (Ed25519 JWT issuer and verifier)

| site | kind | API or type | schema id |
|---|---|---|---|
| `RM/http_service_auth.rs:700-725` | key-load | `load_or_create_authority_keypair(--auth-server-seed-file)` into `LocalAuthorizationServer.signing_key: Keypair` (`RM/session_core.rs:913-915`). Creates the seed when the file is absent | |
| `RM/oauth/helpers.rs:17-38` `sign_jwt` | sign | `Keypair::sign_exempt(ExemptFormat::JwsSigningInput, ..)`, header `alg: EdDSA` | JWS (exempt format) |
| `RM/oauth/helpers.rs:40-43` `jwk_key_id` | hash-for-id | `kid = "chio-" + first 16 hex chars of PublicKey::to_hex()` | |
| `RM/oauth/local_server.rs:664` | sign | `sign_jwt(&self.signing_key, &claims)` (access token issuance) | JWS |
| `RM/oauth/local_server.rs:554-566` `validate_subject_token` | verify | `verify_ed25519_jwt_signature(&self.signing_key.public_key(), ..)`, `alg` must be `EdDsa` | JWS |
| `RM/oauth/local_server.rs:667-678` `jwks` | key-load | publishes `{"kty":"OKP","crv":"Ed25519","alg":"EdDSA"}` from `public_key_bytes()` | |
| `RM/http_service_auth.rs:504-512` | key-load | `JwtVerificationKeySource::Static(load_or_create_authority_keypair(seed).public_key())` for the bearer verifier of the local AS | |
| `RM/session_resume.rs:354-362` | key-load | `authority_public_key_from_seed_file(auth_server_seed_path)` as `verification_key_identity` hex | |
| `RM/root_exchange/kinds/local_as.rs:252-262` `local_key` | key-load | builds an OKP Ed25519 JWK from `server.key.ed25519_bytes()` | |
| `RM/root_exchange/kinds/local_as.rs:264-275` `verify_token` | verify | refuses `alg != JwsAlgorithm::EdDSA`; `CompactJws::verify_with(&local_key)` | JWS |
| `RM/oauth/helpers.rs:12-15`, `RM/oauth/local_server.rs:63-64` | key-gen (as RNG) | `Keypair::generate().public_key().to_hex()` hashed into an authorization code and a consent nonce (a8c scope) | |

### 2.3 Third-party JWT and JWS verification (classical boundary)

| site | kind | API or type | schema id |
|---|---|---|---|
| `RM/session_identity.rs:46-63` `verify_ed25519_jwt_signature` | verify | `chio_core::crypto::verify_exempt(PublicKey, ExemptFormat::JwsSigningInput, .., Ed25519Signature)` | JWS |
| `RM/session_identity.rs:11-41` | verify (alg parse) | `JwtSignatureAlgorithm` `EdDSA`, `RS256..512`, `PS256..512`, `ES256`, `ES384` | |
| `RM/session_identity.rs:250-320` `resolve_jwk_public_key` | key-load | JWKS key into `JwtResolvedPublicKey::{Ed25519(PublicKey), P256(p256 VerifyingKey), P384(p384 VerifyingKey), Rsa(rsa::RsaPublicKey)}` (`:262, 274, 293, 310`; enum at `RM/session_core.rs:1119-1124`) | |
| `RM/http_service_auth.rs:568-569` | key-load | `--auth-jwt-public-key` hex into `PublicKey::from_hex` (static Ed25519 key) | |
| `RM/oauth/jwt_support.rs:12-31` `JwtVerificationKeySource::verify` | verify | `Static` requires `EdDsa` and calls `verify_ed25519_jwt_signature`; `Jwks` resolves by `kid` and `alg` | JWS |
| `RM/oauth/jwt_support.rs:86-181` `JwtResolvedPublicKey::verify` | verify | Ed25519 (`:111-112`); `p256::ecdsa` (`:114-118`); `p384::ecdsa` (`:120-124`); `rsa::pkcs1v15::VerifyingKey<Sha256/384/512>` (`:126-154`); `rsa::pss::VerifyingKey<Sha256/384/512>` (`:156-181`) | JWS |
| `RM/oauth/bearer_auth.rs:405-425` `authenticate_token` | verify | `self.key_source.verify(alg, header, signed_input, signature)` | JWT bearer |
| `RM/root_exchange/jws.rs:5-16` | verify (imports) | `p256::ecdsa`, `p384::ecdsa`, `rsa::pkcs1v15`, `rsa::pss`, `rsa::RsaPublicKey`, `chio_core::crypto::{PublicKey, Signature}` | |
| `RM/root_exchange/jws.rs:115-125` | verify (alg parse) | `JwsAlgorithm` from header; `ES512` filtered out at `:122` | |
| `RM/root_exchange/jws.rs:161-172` `CompactJws::verify_with` | verify | `VerifyingKey::verify(alg, signing_input, signature)` | JWS |
| `RM/root_exchange/jws.rs:181-235` `VerifyingKey::from_jwk` | key-load | `KeyMaterial::{Rsa(RsaPublicKey::new(n,e)) :212, P256 from_sec1_bytes :220, P384 :224, Ed25519(PublicKey::from_bytes) :228}` | |
| `RM/root_exchange/jws.rs:240-258` `admits` | verify (alg policy) | key type to `JwsAlgorithm` table: RS*/PS* for RSA, ES256, ES384, EdDSA | |
| `RM/root_exchange/jws.rs:260-325` `verify` | verify | RSA PKCS1v15 and PSS (`:262-273`, helpers `:305-325`), `P256Signature::from_slice` (`:274-275`), `P384Signature` (`:276-277`), Ed25519 via `verify_exempt(.., ExemptFormat::JwsSigningInput, ..)` (`:278-285`) | JWS |
| `RM/idp_keys/document.rs:119, 133-145` `key_supports` | key-load (alg policy) | `JwsAlgorithm` RS/PS to `Rsa`, ES256 to P-256, ES384 to P-384, ES512 to P-521, EdDSA to OKP Ed25519 | |
| `RM/root_exchange/exchange.rs:597-598` | verify | ID-JAG: `VerifyingKey::from_jwk(&resolved.jwk)` then `jws.verify_with(&key)` | ID-JAG JWS |
| `RM/root_exchange/kinds/bearer_jws.rs:65` | verify | `VerifyingKey::from_jwk(&resolved.jwk)` for a bearer JWS root | JWS |
| `RM/root_exchange/client_auth.rs:50-60, 123-125` | key-load, verify | registered `private_key_jwt` client keys from JWK; `jws.verify_with(&client.key)` | client assertion JWS |
| `RM/root_exchange/kinds/operator_key.rs:1-9, 66-77` | verify (doc only) | module doc says the request verifies against the pinned `--operator-key` under `chio.operator-root-request.v1`; `from_verified` here is `#[cfg(test)]` and hashes the signed bytes with `chio_core::sha256` | `chio.operator-root-request.v1` (doc comment only) |

### 2.4 IdP key snapshot (deleted id)

| site | kind | API or type | schema id |
|---|---|---|---|
| `RM/idp_keys/source.rs:82-85` `ExchangeSigner` | key-load | `backend: Arc<dyn SigningBackend>`, `key: PublicKey` | |
| `RM/idp_keys/source.rs:87-112` `sign_snapshot` | sign | `sign_wrapped_for_identity(backend, &key, CHIO_IDP_KEY_SNAPSHOT_SCHEMA, ..)` | `chio.idp-key-snapshot.v1` |
| `RM/idp_keys/lookup.rs:43-49` `IdpKeySources::from_providers` | sign (builder) | takes `&ExchangeSigner`; role table says no caller | `chio.idp-key-snapshot.v1` |

### 2.5 Kernel, capability authority and session identity keys

| site | kind | API or type | schema id |
|---|---|---|---|
| `RM/session_core/factory.rs:201-212` `kernel_keypair` | key-load, key-gen | `runtime.kernel_keypair()`, or `Keypair::generate()` when durable admission mode is `Off` (`:208`) | |
| `RM/session_core/factory.rs:154-160, 187-191, 425, 632` | key-load | `chio_control_plane::build_kernel_with_clock(policy, &keypair, clock)` | |
| `RM/session_core/factory.rs:283-292` | key-load | `configure_capability_authority(kernel, kernel_keypair, authority_seed_path, authority_db_path, ..)` (control-plane function) | |
| `RM/session_core/factory.rs:474, 698` | sign (via kernel) | `issue_default_capabilities(&kernel, &agent_pk, ..)` | capability token |
| `RM/session_core/authority_mode.rs:94-105` | key-load | `--control-authority-public-key` plus `control_authority_trusted_public_keys`, sorted by `PublicKey::to_hex`, duplicates refused | |
| `RM/admin.rs:235-250` | key-gen | `rotate_authority_keypair(authority_seed_path)` (admin rotation route; function from `chio-control-plane`, imported at `RM/session_core.rs:82`) | |
| `RM/admin.rs:927-950` | key-load | `authority_public_key_from_seed_file(path)`; reports `"backend": "seed_file"` | |
| `RM/session_core/factory.rs:396` | key-gen (as RNG) | `Keypair::generate().public_key().to_hex()` as the session id | |
| `RM/session_core/factory.rs:679` | key-load | `PublicKey::from_hex(&record.agent_id)` on resume | |
| `RM/session_resume.rs:428-448` `derive_session_agent_public_key` | key-gen | `Keypair::generate().public_key()` as the agent key when no federation seed (`:439`) or no principal (`:446`) | |
| `RM/session_identity.rs:680-696` `derive_federated_agent_keypair` | key-load, key-gen | `load_or_create_authority_keypair(seed)`, then `SHA-256(label, 0, seed_bytes, 0, principal)` into `Keypair::from_seed` (a8f scope) | |
| `RM/root_exchange/exchange.rs:721-724` | key-gen | `Keypair::from_seed(&random::<32>(entropy)?).public_key()` as the delegation subject when no sender key | |
| `RM/session_credentials.rs:269, 763, 809` | key-gen (as RNG) | `URL_SAFE_NO_PAD.encode(Keypair::generate().seed_bytes())` for the credential token, reservation id and acknowledgement (a8c scope) | |

### 2.6 Symmetric integrity and custody files (not signatures)

| site | kind | API or type | schema id |
|---|---|---|---|
| `RM/session_core.rs:129-132` | hash-for-id (labels) | HMAC labels `chio.remote_mcp.resume_record_hmac.v1`, `terminal_tombstone_hmac.v1`, `terminal_fence_hmac.v1` | `chio.remote-mcp.resume-hmac-keyring.v1` (keyring file) |
| `RM/session_resume.rs:620-760` `load_resume_hmac_keyring_at`, `decode_resume_hmac_key` | key-load | `--resume-hmac-keyring` file, 32-byte keys with `key_id` and `version`, owner uid check `:472-530` | |
| `RM/session_resume.rs:871-885` `compute_remote_session_hmac` | sign (MAC) | `Hmac::<Sha256>` over `label, 0, canonical JSON` | |
| `RM/session_resume.rs:887-905` `verify_remote_session_hmac` | verify (MAC) | decode and compare 32-byte tags | |
| `RM/session_core/terminal_reason.rs:108, 131, 170, 206`; `RM/session_resume.rs:807, 837`; `RM/session_store.rs:713-1243` (11 functions take the keyring) | sign / verify (MAC) | the two functions above | |
| `src/transport_identity.rs:33-40` `TrustedProxyConfig::from_token_file` | key-load | `chio_control_plane::read_private_signing_custody(path, 513)` for the proxy token (a8k scope) | |

### 2.7 `chio-hosted-mcp`

No signer or verifier. `src/lib.rs:4-10` re-exports from `chio-control-plane`: `authority_public_key_from_seed_file`, `load_or_create_authority_keypair`, `rotate_authority_keypair`, `configure_capability_authority`, `issue_default_capabilities`, `build_kernel`. It also re-exports `chio_mcp_remote::{serve_http, RemoteServeHttpConfig}`. Card w8k deletes the first three in `chio-control-plane` (`w8k-operator-key-cli.md:72`), so these re-exports go too. Patterns used: `sign|verify|Keypair|PublicKey|seed`. The only other matches are prose: `ARCHITECTURE.md:34, 81` and `README.md:21` (publisher-signed manifests).

Count: 67 rows in the tables above, excluding tests: sign 10, verify 25, key-load 20, key-gen 6 (3 of them RNG use), mixed key-load and key-gen 2, hash-for-id 4, MAC 3, no signature 1. Some rows cover several lines.

## 3. cutover-wave-items.md entries naming this crate

None. `git grep`-equivalent `grep -n 'mcp-remote'` over `cards/cutover-wave-items.md` prints nothing. Two entries reach this crate without naming it:

- Line 250, heading "## Keys generated when a seed is missing (from w3a F9, 2026-12-12)" (lines 250-252): names `load_or_create_authority_keypair` in `chio-control-plane` and `chio mcp wrap`. This crate calls `load_or_create_authority_keypair` at `RM/http_service_auth.rs:509, 709` and `RM/session_identity.rs:684`.
- Line 254, heading "## Per-caller receipt binding (from a8ab, 2026-12-12)" (lines 254-256): kernel hosts bind to their Receipt-role `KeyId`. The hosted edge is a kernel host (section 2.5).

MASTER-PLAN lines that name the crate:
- `MASTER-PLAN.md:118`: `JwsAlgorithm` "moves to the boundary crate `chio-mcp-remote`, admitting classical algorithms and ML-DSA-87 only". On main it is `crates/core/chio-core-types/src/root_authority/jwk.rs:12` (and generated `chio_wire_v1.rs:10297`).
- `MASTER-PLAN.md:81`: `rsa` 0.9.10 is used by `chio-mcp-remote` to verify third-party JWTs.
- `MASTER-PLAN.md:253`: wave 6 row "Products, `chio-mcp-remote`, `chio-cli`".

## 4. Role-table ids

From `cards/role-table-ruled.md`:

| id | class | sign site | verify site |
|---|---|---|---|
| `chio.mcp.operator-approval.v1` | Receipt (`:134`) | `RM/approvals.rs:147-155` | role table says "signed, never verified"; main verifies it at `RM/approvals/records.rs:46-51` (see section 6) |
| `chio.mcp.session-credential.v1` | Receipt (`:136`) | `RM/session_credentials.rs:325-339` | `RM/session_credentials.rs:379-400` |
| `chio.mcp.session-credential-call.v1` | Receipt (`:135`) | `RM/session_credentials.rs:617-630` | `RM/session_credentials.rs:576-594` |

Deleted ids (CHIO-PQ-1 section 9.34 in the spec file read; the brief calls it 9.36):

- delete: `chio.idp-key-snapshot.v1` (`RM/idp_keys/source.rs:87-112` signer; `RM/idp_keys/lookup.rs:43` builder; verifier outside this crate at `crates/core/chio-core-types/src/root_authority/idp_key_snapshot.rs:142-160`). Role-table row `:110`, class DELETE (D1), "`from_providers` has no caller".

## 5. Doc references

Lines of `deleted-id-doc-references.md` for `chio.idp-key-snapshot.v1` (line numbers are those of `project/pq-spec` at `684c7d931b`):

```text
spec/CHIO-PQ-1.md:1367:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/README.md:263:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/delegation-context.schema.json:68:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/invalid/idp-key-snapshot.ec-with-ed25519-curve.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/invalid/idp-key-snapshot.ec-without-y.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/invalid/idp-key-snapshot.jwk-padding.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/invalid/idp-key-snapshot.modulus-oversized.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/invalid/idp-key-snapshot.okp-with-p256-curve.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/invalid/idp-key-snapshot.padding.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/invalid/idp-key-snapshot.private-jwk-member.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/invalid/idp-key-snapshot.rsa-without-modulus.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/invalid/idp-key-snapshot.source-http.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/invalid/idp-key-snapshot.source-unknown-scheme.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/valid/idp-key-snapshot.entra-registry-jwks.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/examples/valid/idp-key-snapshot.spec-5-6-4.json:2:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/idp-key-snapshot-body.schema.json:4:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/idp-key-snapshot-body.schema.json:64:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/idp-key-snapshot.schema.json:5:chio.idp-key-snapshot.v1
spec/schemas/chio-wire/v1/root_authority/idp-key-snapshot.schema.json:20:chio.idp-key-snapshot.v1
spec/schemas/registry.json:3565:chio.idp-key-snapshot.v1
spec/schemas/signed-artifact-examples/chio.idp-key-snapshot.v1/captured-1.json:22:chio.idp-key-snapshot.v1
spec/schemas/signed-artifact-schemas.json:2192:chio.idp-key-snapshot.v1
spec/schemas/signed-artifact-schemas.json:2196:chio.idp-key-snapshot.v1
spec/wire-schemas.lock:2883:chio.idp-key-snapshot.v1
```

The list holds no line for the three kept `chio.mcp.*` ids (they are not deleted).

## 6. Facts the skeleton could not settle

- The role table (`role-table-ruled.md:134`, from `role-table-part1.md:126`) says `chio.mcp.operator-approval.v1` is "signed, never verified". On main `RM/approvals/records.rs:46-51` verifies it with `verify_wrapped(record_key, RECORD_SCHEMA, ..)`, called at `RM/approvals.rs:307, 325, 338` and `RM/approvals/redemption.rs:60`. The role (Receipt) is unaffected; the evidence column is wrong.
- `chio.operator-root-request.v1` is named only in a doc comment (`RM/root_exchange/kinds/operator_key.rs:5-6`). It is not in `role-table-registry-dump.txt`, and no verifier was found in this crate, `chio-core-types/src` or `chio-control-plane/src`. Where the `chio_operator_key` request is verified (possibly `chio-cli`) was not read.
- `chio.mcp.delivery-ack.v1` (`RM/session_credentials.rs:18`) is not in the registry dump; no signature over it was found. Not checked whether it needs a row.
- `chio.mcp.execution-evidence.v1` (`RM/session_credentials/completed_result.rs:45`) appears as a JSON tag; no signature over it was found. Not checked against the registry.
- Which role signs the hosted edge's kernel receipts and records once the edge has a `KeyId`: the three kept ids are Receipt, and `completed_result.rs:131` pins `receipt.kernel_key` to the same key. Whether the edge's kernel key comes from `w3a` `KernelAuthorities` or from this crate was not read.
- `load_or_create_authority_keypair` creates a seed when the file is missing (`cutover-wave-items.md:250-252`). Card w8k deletes it, `rotate_authority_keypair` and `authority_public_key_from_seed_file` from `chio-control-plane/src/lib.rs` (`w8k-operator-key-cli.md:72`), and its acceptance grep over `crates` must print nothing (`:298`). w8k does not name `chio-mcp-remote`, which calls them at `RM/http_service_auth.rs:509, 709`, `RM/session_identity.rs:684`, `RM/admin.rs:242, 936` and `RM/session_resume.rs:355`. Which card rewrites these six calls is not settled. a8b (local AS seed becomes `auth_local_server: bool`) and a8f (HKDF secret) change three of them on main first.
- Whether any crate outside the workspace members depends on the `chio-hosted-mcp` re-exports was not checked.
- `JwsAlgorithm` moving into this crate (MASTER-PLAN `:118`): the other users of `chio_core::root_authority::JwsAlgorithm` outside this crate were not listed.
- The local OAuth server issues EdDSA JWTs with a Chio `Keypair` (section 2.2). After a8b the access token is an opaque handle; whether any JWT signing with a Chio key remains in the crate after a8b (the subject token check at `RM/oauth/local_server.rs:554-566`, the JWKS at `:667-678`, `local_as.rs:252-262`) was not traced through a8b's text.
- `rotate_authority_keypair` and `configure_capability_authority` live in `chio-control-plane`; their key type after wave 5 decides this crate's call sites. Not read.
- `GovernedApprovalToken::verify_integrity_embedded_key` (`RM/approvals/validation.rs:91`, `redemption.rs:97`) checks the approver against a configured set first; whether `approver` is the embedded verification key was not read in `chio-core-types`.
