# WS4: Transport (TLS/QUIC), encryption at rest, JWT/OAuth, DIDs and credentials

Plan against arc `origin/main` `2949907fc5`. Evidence labels: **[V]** = read at the cited path:line on that ref. **[I]** = inferred, not read. **[W]** = a research sub-agent opened the primary page on 2026-12-11 and quoted it; I did not re-open it. **[W?]** = the sub-agent could not confirm it on a primary page.

Paths are relative to the arc repo root. `remote_mcp/` abbreviates `crates/protocol/chio-mcp-remote/src/remote_mcp/`.

---

## 0. Decisions in one screen

| # | Decision | Rejected alternative |
|---|---|---|
| D1 | One new crate, `chio-tls`, is the only place a rustls `CryptoProvider`, `ClientConfig` or `ServerConfig` is built. Two profiles: `Chio` (both ends ours) and `External` (third-party peer). | Per-crate builders (today: 6 crates, 2 providers). |
| D2 | `Chio` profile: TLS 1.3 only, key exchange **pure `MLKEM1024` and nothing else**, certificates **ML-DSA only**, AES-256-GCM or ChaCha20-Poly1305. | `X25519MLKEM768` or `SECP384R1MLKEM1024` hybrid (see 1.2). |
| D3 | `External` profile: TLS 1.3 only, key exchange must be PQ or hybrid (no classical-only group offered), fail closed. A classical-only destination needs a named, expiring exception in config, and every use is recorded. WebPKI certificates are accepted as a third-party boundary. | Silent classical fallback; or refusing all classical-certificate peers (nothing public would connect). |
| D4 | Internal PKI: ML-DSA X.509 issued by a new `chio-pki` crate on `rcgen` >= 0.14.12 with the `aws_lc_rs` feature. Short-lived leaves, no CRL/OCSP, root pinned by SHA-256. | A general CA product; raw public keys (RFC 7250). |
| D5 | Chio-issued JWTs use RFC 9964: `alg: ML-DSA-87`, `kty: AKP`, RFC 7638 thumbprint over `alg`,`kty`,`pub`. Because they no longer fit a header, the local OAuth server hands out opaque handles and keeps the signed JWT server-side. | Composite JOSE algs (still a draft [W]). |
| D6 | Chio DPoP stays the native `chio.dpop_proof.v1` artifact and migrates through WS1's signature type. It is not RFC 9449 and is not converted to it. | Re-basing on RFC 9449 `dpop+jwt`. |
| D7 | `did:chio:<64 hex>` is WS1's `KeyId`; keys resolve through the key directory or an unsigned side table and are checked against the hash. | Embedding a ~2.6 KB multibase key in every identifier. |
| D8 | Native credential proofs are relabelled honestly (`ChioSignature2026`, Multikey key). Interop lane is SD-JWT VC / JWT VC with RFC 9964. No W3C Data Integrity ML-DSA suite yet. | `mldsa65-jcs-2024` (Editor's Draft only [W]). |
| D9 | **BBS is deleted and replaced** by salted-hash Merkle disclosure committed inside the ML-DSA-signed receipt. Unlinkability is lost and that is stated. | Keeping BBS as an experimental non-PQ feature. |
| D10 | `ring`, TLS 1.2, ureq 2.x and AES-128 suites are removed from every Chio-built connection; `deny.toml` and a source gate keep them out. | |

**Aligned to WS1's suite `chio-pq-1` (revision 2 of this plan):** ML-DSA-87 everywhere, empty FIPS 204 context, `KeyId`, `pk1.`/`sig1.` labels, wrapper v2, `chio-seal`. Section 10 lists the conflicts. Section 0.1 says which signing input applies where.

### 0.1 Which signed bytes apply where

| Artifact | Signed bytes | Encoding of key and signature |
|---|---|---|
| Chio-native: credential and presentation proofs, passports, `chio.dpop_proof.v1`, `chio.sd.presentation.v1`, receipts carrying the disclosure commitment | WS1 signing wrapper v2 (152 bytes) under the artifact's schema id | `pk1.` / `sig1.`; signer named by `KeyId` |
| JOSE: local OAuth tokens, SD-JWT VC, KB-JWT, JWT VC, OID4VP request objects, OID4VCI proofs | RFC 7515 JWS signing input, via WS1 `sign_exempt(ExemptFormat::JwsSigningInput)` | RFC 9964: `alg: ML-DSA-87`, `AKP` JWK, raw base64url signature |
| TLS certificates and CertificateVerify | RFC 9881 / TLS 1.3 transcript, inside aws-lc-rs and rustls | DER |

All three use the same primitive: pure, hedged ML-DSA-87 with an empty context. Disjointness between wrapper and JWS input is WS1's byte-23 rule.

---

## 1. Target design: TLS

### 1.1 Library facts this design relies on

- rustls latest is **0.23.49** (2026-12-11); no stable 0.24 [W]. Workspace pins `0.23.45`, lock `0.23.46` [V `Cargo.toml:442`, `Cargo.lock`].
- rustls aws-lc-rs provider exports `MLKEM768`, `MLKEM1024`, `X25519MLKEM768`, `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`, plus the classical groups; defaults are `X25519MLKEM768, SECP384R1, X25519, SECP256R1` [W]. Pure ML-KEM is not in the default list.
- 0.23.49 adds `ClientConfig::kx_selector`, makes servers pick the most secure mutual group, and deprecates constructors that use the process-default provider [W].
- ML-DSA-44/65/87 certificate verification is on by default with aws-lc-rs since 0.23.44; `webpki::aws_lc_rs::ML_DSA_44/65/87` exist in rustls-webpki 0.103.17, stable since 0.103.14 [W]. Lock has 0.103.15 [V].
- rustls loads ML-DSA private keys from PKCS#8 via `any_supported_type`; whether the seed-only PKCS#8 form loads is **[W?]**.
- `ConnectionCommon::negotiated_key_exchange_group()` exists. No API exposes the peer's handshake signature scheme [W].
- Standards: hybrid groups are RFC 10024 (`X25519MLKEM768` = 0x11EC, Recommended=Y; `SecP384r1MLKEM1024` = 0x11ED, N). Pure ML-KEM is `draft-ietf-tls-mlkem-11`, Informational, in the RFC Editor queue: `MLKEM768` = **0x0201**, `MLKEM1024` = 0x0202, Recommended=N. ML-DSA in TLS is `draft-ietf-tls-mldsa-06`, RFC Editor queue but on stream hold: 0x0904/0x0905/0x0906. ML-DSA in X.509 is RFC 9881 (OIDs `2.16.840.1.101.3.4.3.17/.18/.19`) [W].
- `rcgen` 0.14.12 has `PKCS_ML_DSA_44/65/87` under the plain `aws_lc_rs` feature (stable since 0.14.10) [W]. Every `rcgen` use in arc is test code at 0.13 [V: `rcgen::` appears only under `#[cfg(test)]` or in test files in the 14 files that reference it]. **Chio has no production certificate issuer today**: operators hand in PEM files. `chio cert generate` is the compliance certificate, not TLS [V `crates/products/chio-cli/src/cert.rs:22`].

### 1.2 Key exchange choice

**Chosen for the `Chio` profile: `MLKEM1024` only.**

- It is the only option with no classical component, which is the owner's rule. A single group also removes negotiation: the allow-list is one code point and a downgrade has nowhere to go.
- ML-KEM-1024 costs 1,568 bytes each way per handshake [W], which is irrelevant on these links. It matches the CNSA 2.0 TLS profile draft [W].
- **What is lost:** the hedge. A hybrid group is at least as strong as ML-KEM alone, so pure ML-KEM gives up protection against a break of ML-KEM or of its implementation. This is not hypothetical noise: the 2026-11-30 lattice papers are the reason to say it out loud. Pure ML-KEM is also Recommended=N at IANA and not yet an RFC.
- **What hybrid would cost:** an ECDH implementation stays in the trust path and in the audit. `X25519MLKEM768` pairs with a 256-bit curve, the family the December reports point at, so its hedge is the weakest available. If the owner ever accepts a hedge, the right one is `SECP384R1MLKEM1024`, and the change is one line in `chio-tls` (open question Q1).

**`External` profile groups, in order:** `X25519MLKEM768`, `SECP384R1MLKEM1024`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768`. No classical-only group. The client sends one key share (`X25519MLKEM768`, which is what public servers deploy [W]); others go through HelloRetryRequest. Here the classical half is the peer's requirement, not Chio's choice.

### 1.3 `chio-tls` crate

New crate `crates/security/chio-tls`. `#![forbid(unsafe_code)]`. Depends on `rustls`, `rustls-webpki`, `webpki-roots` (1.x only), `sha2`, `x509-parser` (no `verify` feature). Nothing else in the workspace may name `rustls::crypto::*`, `ClientConfig::builder*`, `ServerConfig::builder*`, `WebPkiClientVerifier::builder*` or `.dangerous()`.

```rust
pub enum Profile { Chio, External }

/// Exactly these, built once (OnceLock). No public mutation.
pub fn provider(profile: Profile) -> Arc<CryptoProvider>;

pub struct Identity { pub chain: Vec<CertificateDer<'static>>, pub key: PrivateKeyDer<'static> }

pub enum ChioTrust {
    /// ML-DSA roots from chio-pki. Optional pin on the root's DER SHA-256.
    Roots { roots: Vec<CertificateDer<'static>>, root_sha256: Option<[u8; 32]> },
    /// One self-signed ML-DSA leaf, pinned by DER SHA-256 (secret-broker adapters).
    PinnedLeaf { leaf: CertificateDer<'static> },
}
pub enum ClientAuth { None, Required(ChioTrust) }

pub fn chio_server(identity: Identity, client_auth: ClientAuth, alpn: &[&[u8]]) -> Result<ServerConfig, TlsError>;
pub fn chio_client(trust: &ChioTrust, identity: Option<Identity>, alpn: &[&[u8]]) -> Result<ClientConfig, TlsError>;

/// Public listener behind a public CA: PQ or hybrid key exchange, any WebPKI leaf
/// that passes `public_chain_policy`.
pub fn public_server(identity: Identity, client_auth: PublicClientAuth, alpn: &[&[u8]]) -> Result<ServerConfig, TlsError>;

pub struct ExternalTrust { pub extra_roots: Vec<CertificateDer<'static>>, pub leaf_pin: Option<[u8; 32]> }
/// `exception` is Some only when config names this exact host:port.
pub fn external_client(trust: &ExternalTrust, identity: Option<Identity>,
                       exception: Option<&ClassicalException>, alpn: &[&[u8]]) -> Result<ClientConfig, TlsError>;

pub struct ClassicalException { pub authority: String, pub reason: String, pub expires_at: u64, pub id: String }

/// Read after the handshake; goes into egress evidence.
pub struct HandshakeFacts {
    pub profile: Profile,
    pub group: NamedGroup,            // from negotiated_key_exchange_group()
    pub suite: CipherSuite,
    pub peer_leaf_key_alg: LeafKeyAlg, // parsed from the peer leaf SPKI OID
    pub exception_id: Option<String>,
}
pub fn handshake_facts(conn: &CommonState, profile: Profile, exception: Option<&ClassicalException>)
    -> Result<HandshakeFacts, TlsError>;

/// Called first in every binary's `main`. Installs `provider(External)` as the process
/// default so any library that reads the default (reqwest, AWS SDK) inherits the floor.
pub fn install_process_default() -> Result<(), TlsError>;
```

Provider contents:

| Field | `Chio` | `External` |
|---|---|---|
| `cipher_suites` | `TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256` | same |
| `kx_groups` | `[MLKEM1024]` | the five PQ/hybrid groups in 1.2; with an exception: those plus `SECP384R1` |
| `signature_verification_algorithms` | `all` = `[ML_DSA_87]`; `mapping` = only `SignatureScheme::ML_DSA_87` (0x0906) | aws-lc-rs WebPKI defaults (includes ML-DSA) |
| `key_provider` | wrapper around aws-lc-rs that rejects any non-ML-DSA key | aws-lc-rs default |

Every builder calls `with_protocol_versions(&[&rustls::version::TLS13])`. `TLS13_AES_128_GCM_SHA256` is dropped: 128-bit keys do not meet the brief's 256-bit rule. Early data stays off. An exception admits only `SECP384R1`, never X25519 or P-256.

Because rustls does not expose the peer's signature scheme, `chio-tls` wraps the WebPKI verifiers with `SchemeCheckingVerifier`, which rejects any `DigitallySignedStruct.scheme` outside the profile's list before delegating. This is defence in depth over the provider mapping and is the hook the tests record through.

`public_chain_policy` (used by `public_server` and by the hosted edge loader) rejects a chain containing a CA certificate with a P-256 key, and rejects a P-256 or Ed25519 leaf key. This is the Chrome rule applied at load time (1.6).

### 1.4 Call sites

| Site | Today | Target |
|---|---|---|
| `crates/protocol/chio-http-serve/src/transport.rs:79-90` | aws-lc-rs default provider, `with_safe_default_protocol_versions`, no client auth [V] | `chio_tls::chio_server`, or `public_server` when `ServerTransportConfig` says the listener is public. New field `peer: ListenerPeer { Chio, Public }`, no default. |
| `crates/platform/chio-control-plane/src/server_transport.rs:10-19` | delegates to http-serve [V] | unchanged call, passes `ListenerPeer`. |
| `crates/platform/chio-finding-hosted-edge/src/tls.rs:167-196` | TLS 1.3, aws-lc-rs defaults, `WebPkiClientVerifier::builder` (deprecated in 0.23.49 [W]) [V] | `public_server`; client-CA path takes `PublicClientAuth::Chio(ChioTrust)` or `::ThirdParty(roots)`. `validate_server_chain` (`:215`) calls `public_chain_policy`. |
| `crates/security/chio-secret-broker/src/generic_https/rustls_transport.rs:31-47` | **ring**, TLS 1.2 allowed, public web roots [V] | `external_client`. This is the brokered-secret path to third parties. |
| same file `:49-68` (`for_local_adapter`) | ring, pinned leaf [V] | `chio_client(&ChioTrust::PinnedLeaf{..})`. |
| `crates/security/chio-secret-broker/src/host_https.rs:106-115` | ring server, loopback [V] | `chio_server(.., ClientAuth::None, ..)`; bearer check stays. |
| `crates/protocol/chio-egress-contract/src/ureq_helper.rs:200-241` | `ureq::rustls::crypto::ring::default_provider()`, TLS 1.2 allowed, `webpki_roots` 0.26 [V] | `BlockingContractTls::{chio, external}` built from `chio-tls`; ureq 3.x. |
| `crates/protocol/chio-a2a-adapter/src/auth.rs:423-448` | wraps `BlockingContractTls::from_pem` [V] | picks profile from `A2aTransportConfig.peer`; mTLS identity must be ML-DSA under `Chio`. |
| `crates/trust/chio-signing-remote/src/lib.rs:505-514` | bare `ureq::AgentBuilder`, default TLS (ring, TLS 1.2, web roots [I]); carries a bearer token [V `:165`] | `BlockingContractAgent` with `Profile::Chio` for the Chio remote signer. The Vault Transit backend (`:263`) is third-party: `External`. |
| `crates/platform/chio-control-plane/src/trust_control/service_runtime/client/factory.rs:73`, `chio-cli/src/cli/dispatch/finding*.rs` | bare ureq agents [V] | same agent constructor, `Profile::Chio`. |
| `crates/protocol/chio-egress-contract/src/reqwest_helper.rs:325`, `operator_readiness.rs:91`, `chio-provider-adapter-core/src/http.rs:313`, three `chio-cli` sites | `reqwest::Client::builder()` with reqwest's own provider choice [V for sites] | a single `chio_egress_contract::reqwest_builder(profile, ..)` that passes a `chio-tls` `ClientConfig` through reqwest's preconfigured-TLS hook, on top of `install_process_default`. |
| `crates/platform/chio-finding-market-store-postgres/src/lib.rs:239-244` | sqlx 0.8.6 `runtime-tokio-rustls`, `VerifyFull` [V] | see 1.5. |
| `deploy/cognition-market/kubernetes.yaml.template:19-21` | nginx `ssl_protocols TLSv1.3`, no group list [V] | add `ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024;` and require an OpenSSL >= 3.5 nginx image. |

iroh (`tls-ring` at three manifests [V]) builds its own rustls config and belongs to WS3. It cannot use `chio-tls`; WS3 must state its handshake facts separately.

`crates/protocol/chio-envoy-ext-authz` uses tonic with no TLS code in the crate [V: no `tls` match outside the mTLS principal translation]. It needs no change, but the source gate covers it.

### 1.5 Library selection mechanics

- **reqwest** 0.13.5: features are `rustls` (bundles aws-lc-rs) and `rustls-no-provider`; it reads `CryptoProvider::get_default()`; `tls_backend_preconfigured` takes a prebuilt rustls `ClientConfig` (the source shows the accepted type as `Option<rustls::ClientConfig>`, with no semver promise) [W]. Use `rustls-no-provider` so a missing `install_process_default` panics instead of falling back, and pass the prebuilt config as well. The version is pinned exactly because of the unstable hook.
- **ureq**: 2.12.1 in the lock pulls `ring` into rustls and enables TLS 1.2 [V lock: `ring <- rustls`; `ureq_helper.rs:213` names `ureq::rustls::crypto::ring`]. Move to ureq 3.6 with `rustls-no-provider` and `TlsConfig::builder().unversioned_rustls_crypto_provider(chio_tls::provider(p))` [W]. ureq 3 takes a provider, not a full config, so roots and client identity go through ureq's own `RootCerts`/`ClientCert`; the provider alone already fixes version, groups and signature algorithms.
- **sqlx**: 0.9.1 builds its config with the compile-time provider's `default_provider()`, ignores the process default and has no hook for groups [W]. So sqlx cannot be restricted without a patch. Decision: vendor `third_party/sqlx-core-chio` (the repo already vendors 16 patched crates [V `third_party/`]) with a one-function change so `tls_rustls.rs` uses `CryptoProvider::get_default()`, select `tls-rustls-aws-lc-rs`, and send the patch upstream. Rejected: switching the store to `tokio-postgres` (rewrites the store and its migrations for a five-line need).
- **AWS SDK** (`default-https-client` [V `Cargo.toml:393-403`]): the smithy client picks its own provider [I]. Build the SDK HTTP client from a `chio-tls` `External` config through the smithy connector hook. Unverified; covered by the handshake test in 4.1.

### 1.6 Third-party policy and residual risk

Rule for `External`:

1. TLS 1.3 and a PQ or hybrid group are required. A peer without one is refused with `TlsError::PeerNotPostQuantum { authority }`.
2. An operator may add `tls.classical_exceptions[]: { authority, reason, expires_at }`. The exception admits `SECP384R1` for that authority only, is refused after `expires_at`, and is capped at 90 days. `handshake_facts` carries `exception_id` whenever the negotiated group is classical.
3. Every outbound call's egress evidence records `{profile, group, peer_leaf_key_alg, exception_id}` (WS2 owns the receipt field; see section 6).
4. Certificates: WebPKI as issued. ML-DSA chains verify today and need no code change when public CAs issue them.

Recommended over "fail closed with no exceptions" because a model provider or IdP without PQ key exchange would otherwise make Chio unusable with no operator recourse, and over "allow and log" because the default must not be silent.

Known state: Cloudflare-fronted endpoints offer `X25519MLKEM768`; RDS for PostgreSQL 18+ exposes `ssl_groups` [W]. Model-provider APIs were not checked [W?].

**Residual risk, stated plainly.** Server authentication to third parties rests on classical WebPKI signatures. An attacker who can forge such signatures in real time can impersonate a third party to Chio. PQ key exchange protects recorded traffic only. Mitigations: optional leaf pinning (already in the secret broker [V `rustls_transport.rs:27`]); no Chio authorization artifact is accepted on the strength of a TLS channel alone; brokered secrets sent to an impersonated provider are the exposure that remains.

**Chrome 2027-03-15.** Chrome stops trusting CA keys using ECDSA P-256 in chains to the Chrome Root Store; leaf keys are not covered; private PKI is exempt [W]. For Chio-hosted public endpoints: use a CA whose root and intermediates are P-384 or RSA (Let's Encrypt's ECDSA chain already is [W]), use a P-384 leaf key, and enforce both through `public_chain_policy` so a bad chain fails at load, not in a browser. Let's Encrypt aims for ML-DSA Merkle Tree Certificates in early February 2027 [W]; switching is then an operator action.

### 1.7 Internal PKI (`chio-pki`)

New crate `crates/security/chio-pki` (library) and `chio pki` subcommands in `chio-cli`. `rcgen = { version = "0.14.12", default-features = false, features = ["aws_lc_rs", "pem"] }`.

| Certificate | Key | Validity | Extensions |
|---|---|---|---|
| Deployment root | ML-DSA-87 | 5 years | CA, pathLen 1, keyCertSign |
| Issuing CA | ML-DSA-87 | 1 year | CA, pathLen 0, keyCertSign |
| Leaf | ML-DSA-87 | default 7 days, max 30 | digitalSignature; EKU serverAuth and/or clientAuth; SAN DNS/IP; one URI SAN `did:chio:<key-id>` naming the service's Chio identity |

- Commands: `chio pki root init`, `chio pki ca issue`, `chio pki leaf issue --san .. --did ..`, `chio pki leaf renew`. Private keys are written as PKCS#8 PEM, mode 0600, through the existing `private_pem` custody path [V `chio-http-serve/src/private_pem.rs`].
- **Rotation:** leaves renew at two thirds of lifetime. Short lifetimes replace revocation: there is no CRL or OCSP. The hosted edge already hot-reloads and checks `minimum_remaining_validity_secs` [V `tls.rs:29,52`]; `chio-http-serve` gains the same `ArcSwap` reload.
- **Pinning:** clients trust only the configured root file and, when `root_sha256` is set, refuse a root whose DER hash differs. Secret-broker adapters keep single-leaf pinning with a self-signed ML-DSA leaf (the 16,384-byte certificate cap at `local_adapter.rs:32` [V] fits an ML-DSA-87 self-signed certificate of about 7.5 KB [I]).
- **Key form:** WS1 stores only the 32-byte seed. `chio-pki` writes the seed-only PKCS#8 form of RFC 9881; whether rustls loads that form is [W?] and is the first test of item 3. If it does not, `chio-tls` expands the seed in memory at load and never writes the expanded key.
- **Anchor in the key directory:** the deployment root certificate's DER SHA-256 is enrolled as an entry in WS2's key directory, so it sits under WS1's SLH-DSA root seal. The certificate chain itself stays ML-DSA-87.
- **Key separation:** TLS keys are generated by `chio-pki` and never shared with artifact-signing keys. The URI SAN is an assertion by the CA, not a signature by the DID's key.
- The root is a per-deployment operator secret. A hash-based (SLH-DSA) root is not available: rustls has no SLH-DSA verification [I], so the "long-lived root hedge" from the brief does not apply to transport.

---

## 2. Target design: encryption at rest

Confirmed symmetric, 256-bit, no asymmetric wrap:

| Store | Finding |
|---|---|
| Tenant blobs | `TenantKey([u8; 32])`, ChaCha20-Poly1305, 12-byte random nonce, AAD-bound [V `chio-store-sqlite/src/encrypted_blob.rs:59,336-357`] |
| Secret-broker credential store | same blob store; HMAC-SHA256 index keyed with the same tenant key [V `encrypted_blob_backend.rs:189-239,381`] |
| Decoy registry | separate 32-byte encryption and index keys [V `chio-decoy/src/registry.rs:50-51,1580`] |
| Tenant index | HKDF-SHA256 then HMAC-SHA256, 32-byte subkeys [V `tenant_index/mod.rs:300-356`] |
| MCP session resume | HMAC key must be exactly 32 bytes [V `remote_mcp/session_resume.rs:744`] |

A grep for `x25519|hpke|crypto_box|sealed_box|EphemeralSecret|ecies|Oaep|ml_kem|aws_lc_rs::kem` over `crates`, `integrations` and `sdks` matches only the FROST sealing files in `chio-federation-authority` [V]. Those are WS3's.

Fixes:

1. **Zero-key fallback.** `chio-tee` returns `TenantKey::from_bytes([0u8; 32])` when no key is set and the store is in-memory [V `chio-tee/src/main.rs:179-196`]. Replace with 32 bytes from the OS RNG for the in-memory case. No default key exists anywhere after this.
2. **Nonce width.** A random 96-bit nonce under one long-lived tenant key is safe for about 2^32 blobs. Since nothing stored needs to keep decrypting, change the blob store and decoy registry to XChaCha20-Poly1305 (24-byte nonce) and the schema check to `length(nonce) = 24` [anchor V `encrypted_blob.rs:372`].
3. **Key separation.** The secret-broker backend uses one key for AEAD and for the HMAC index. Derive `enc` and `index` subkeys with HKDF-SHA-512 (WS1's rule for new derivations), 32 bytes each.

**Public-key encryption to a recipient.** No feature in WS4's scope needs it today, and none is added. Anything that later does (backup, tenant escrow) uses WS1's `chio-seal` (ML-KEM-1024, HPKE base mode, HKDF-SHA512, ChaCha20-Poly1305, key-committing). WS4 defines no sealing construction of its own.

---

## 3. Target design: tokens

### 3.1 Chio-issued JWTs (RFC 9964)

RFC 9964 is confirmed [W]: `alg` in {`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`}; key type `AKP` with REQUIRED `alg` and `pub` (base64url of the FIPS 204 public key); `priv` is the 32-byte seed only; thumbprint members are `alg`, `kty`, `pub` in that order; the ML-DSA context string MUST be empty; hedged versus deterministic signing is not mandated.

- **Local OAuth server.** `sign_jwt` hard-codes `"alg": "EdDSA"` and signs with `Keypair::sign_exempt(ExemptFormat::JwsSigningInput, ..)` [V `remote_mcp/oauth/helpers.rs:17-38`]; `jwks()` publishes an `OKP`/`Ed25519` key [V `oauth/local_server.rs:667-677`]. Target header: `{"alg":"ML-DSA-87","typ":"JWT","kid":<thumbprint>}`. Target JWKS entry: `{"kty":"AKP","alg":"ML-DSA-87","pub":..,"use":"sig","kid":<thumbprint>}`.
- **`kid`.** `jwk_key_id` is `chio-` plus the first 16 hex characters of the key, 64 bits [V `helpers.rs:40-43`]. Replace with the full RFC 7638 SHA-256 thumbprint.
- **Empty context.** JOSE signing must use an empty ML-DSA context. WS1 must keep a raw signing entry for registered external formats (today's `ExemptFormat`) and guarantee that Chio's own artifacts never sign with an empty context under the same key. The OAuth signing key is a dedicated key in any case.
- **Entropy misuse to delete.** `generate_authorization_code` uses a fresh `Keypair::generate().public_key()` as its random source [V `helpers.rs:12-15`], and `session_resume.rs:439,446` generates throwaway keypairs as placeholders [V]. With ML-DSA these are slow and wrong in kind; replace with 32 bytes from the OS RNG and an explicit `Option`.
- **PRM.** `resource_signing_alg_values_supported: vec!["Ed25519"]` [V `integrations/mcp-adapter/src/prm.rs:43`] is not a JWS algorithm name. Target: `["ML-DSA-87"]`.
- **Size, and the consequence: opaque access tokens.** An ML-DSA-87 JWS signature is 4,627 bytes, 6,170 base64url characters; with header and claims a signed access token is 7 to 9 KB and does not fit an 8 KB `Authorization` header. The local authorization server and the resource server are the same process [V `oauth/local_server.rs:530-547` validates what `:664` signs]. Target: the token endpoint returns an **opaque 32-byte random handle** (43 base64url characters) as `access_token`. The server stores `handle -> signed claim set`, where the claim set is still an ML-DSA-87 JWS so the grant is a signed, auditable record. Validation is a constant-time lookup of `SHA-256(handle)`; the JWS is verified once at issue and on load from the session store. Other parties obtain the signed JWT through RFC 7662 introspection with a JWT response body, never in a header. Rejected: raising header limits to 32 KB on every hop (proxies outside Chio's control cap at 8 to 16 KB) and a smaller parameter set for OAuth (breaks WS1's one-suite rule).
- **Header limit.** Set `chio-http-serve` and the nginx template to 16 KB of request headers so that a third-party IdP's future ML-DSA bearer JWT can still be presented at the edge. Chio's own tokens no longer need it.

### 3.2 DPoP

Chio's DPoP proof is `chio.dpop_proof.v1`: canonical JSON signed with `sign_wrapped`, carrying `agent_key: PublicKey` in the body [V `crates/kernel/chio-kernel/src/dpop.rs:86-150`]. The MCP edge refuses any RFC 9449 `DPoP` header and any `chioSenderKey` confirmation [V `remote_mcp/sender_constraint.rs:6-38`; `spec/PROTOCOL.md:4098-4101`]. So there is no JOSE DPoP in Chio, and the brief's "DPoP per RFC 9964" does not apply as written.

Target: the proof stays native and becomes ML-DSA through WS1's `Signature`. One change is WS4's request to WS2: replace the embedded `agent_key` with `agent_key_id: KeyId`, which is WS1's key-ids-in-bodies rule applied to this body. The key must equal `capability.subject` [V `dpop.rs:103`], itself a `KeyId` after WS1. The proof signs wrapper v2 under `chio.dpop_proof.v1`. Its `sig1.` signature is 6,175 characters, so **a proof is about 6.5 KB and must travel in the request body**, never in a header; where the transports carry it today was not read [I] and is WS2's to confirm. The edge keeps refusing RFC 9449. If it is ever enabled, the rules are fixed now: `alg` ML-DSA only, header `jwk` of type `AKP`, `jkt` = RFC 7638 thumbprint; RFC 9449 does not restrict `alg` beyond "asymmetric" [W].

mTLS sender binding (`mtls_thumbprint_sha256`) is a SHA-256 of the client certificate and needs no change; the certificate itself becomes ML-DSA under the `Chio` profile.

### 3.3 External IdP tokens (third-party boundary)

Today there are two verification stacks: `oauth/jwt_support.rs` + `session_identity.rs` (EdDSA, RS/PS 256-512, ES256, ES384; **no RSA modulus floor** [V `session_identity.rs:302-316`, no size check in either file]) and `root_exchange/jws.rs` + `idp_keys/` (floor 2048 [V `jws.rs:26,213`; `idp_keys/mod.rs:39`]). The algorithm enum is `chio_core_types::root_authority::jwk::JwsAlgorithm` [V `jwk.rs:12-23`].

Target:

1. **One verifier**: `root_exchange/jws.rs::KeyMaterial`. The `oauth/jwt_support.rs` verify table and the key parsing in `session_identity.rs` are deleted and call it.
2. `JwsAlgorithm` gains `ML-DSA-87` (ML-DSA-44 and ML-DSA-65 are admitted only for external IdP keys, by explicit per-provider listing); `JwkKeyType` gains `AKP`; `JwkFields` gains `pub`. `ES512` and `JwkCurve::P521` are removed unless a verifier exists for them (none found [V `jws.rs:248-256`]).
3. **Per-provider explicit allow-list.** Each provider record names its `algs`. There is no default set. `ML-DSA-87` is always admissible. Classical algorithms are admissible only when listed, and only: `RS256/384/512`, `PS256/384/512` with modulus >= 2048 bits (hard floor in code; 3072 is the configured default, and lowering it to 2048 is an explicit per-provider setting because major IdPs still sign with 2048-bit keys [I]); `ES384`. `ES256` and `EdDSA` (256-bit curves) need a `classical_exception` with an expiry, the same shape as the TLS one.
4. **What the kernel may conclude from an external token.** It is authentication evidence for one exchange, never authority. Root exchange already mints a Chio capability whose `expires_at = min(now + ttl, token_exp, policy.valid_until)` [V `root_exchange/exchange.rs:711-714`] and refuses DPoP-required grants on edge sessions [V `:704-709`]. Add:
   - `max_classical_root_ttl_secs` (default 900) applied when the evidence algorithm is classical;
   - the evidence record and the session's receipts carry `authn_alg` and `classical_boundary: true`;
   - nothing that outlives the session (credential, passport, delegation, key enrolment) may be issued from a classically authenticated session unless a holder ML-DSA key signs the request; the IdP signature alone never suffices;
   - JWKS and metadata fetches use `Profile::External`.

Residual risk: an attacker able to forge the IdP's classical signature can open sessions as any IdP user for up to the TTL. This is bounded, recorded, and not removable until IdPs sign with ML-DSA.

---

## 4. Target design: `did:chio` and credentials

### 4.1 `did:chio`

Today: `did:chio:{64 hex}` is the Ed25519 key itself; documents use `Ed25519VerificationKey2020` with multicodec `0xed01` [V `crates/trust/chio-did/src/lib.rs:22-25,48-118`; `spec/PROTOCOL.md:276-281`]. Callers parse a DID and read the key out of it [V e.g. `chio-credentials/src/challenge.rs:195-200`, `portable_sd_jwt.rs:278-279`, `chio-control-plane/.../passport_handlers.rs:1643-1652`].

**Target identifier:**

```
did:chio:<64 lowercase hex>      the hex is WS1's KeyId, unchanged
KeyId = SHA-256( "chio.key-id.v1\0" || kind byte || key bytes )     kind 0x01 = ML-DSA-87
```

The DID is exactly the `KeyId` that signed bodies already carry, so `did:chio:<id>` and a body's `issuer: <id>` are the same value with and without a prefix. It stays self-certifying: anyone holding the key proves the binding by hashing. It no longer contains the key. An SLH-DSA root key (kind `0x02`) gets a DID of the same shape.

**Resolution** is WS1's `KeyResolver`: the deployment key directory inside one trust domain, and for artifacts that cross domains an unsigned `keys: ["pk1...."]` side table on the envelope, loaded into a `KeySet` (each key re-hashed, mismatches rejected).

- **Why hash, not embedded key.** An embedded ML-DSA-87 key is 3,460 base64url characters per identifier, and DIDs appear in every issuer, subject, verifier and registry field. The hash keeps identifiers at today's length and makes the method algorithm-agile (an SLH-DSA root key gets the same shape).
- **What is lost.** A bare DID no longer yields a key. A verifier needs the key directory or the side table, and must check `KeyId(key) == did`. Second-preimage resistance of SHA-256 is what binds a DID to a key; that is 256-bit classical and 128-bit under Grover.

**API (`chio-did`):**

```rust
pub struct DidChio(KeyId);                           // FromStr, Display; no key inside
impl DidChio {
    pub fn from_key_id(id: KeyId) -> Self;
    pub fn key_id(&self) -> &KeyId;
    pub fn resolve(&self, keys: &dyn KeyResolver) -> Result<BoundDid, DidError>; // Unresolved if absent
    pub fn verification_method_id(&self) -> String;  // "did:chio:<id>#<id>"
}
pub struct BoundDid { did: DidChio, key: PublicKey } // only constructor is resolve()
impl BoundDid { pub fn public_key(&self) -> &PublicKey; pub fn document(&self, opts: &ResolveOptions) -> DidDocument; }
```

**DID document** (a derived W3C view for outside consumers; Chio itself never parses it to obtain a key):

```json
{ "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
  "id": "did:chio:<id>",
  "verificationMethod": [{ "id": "did:chio:<id>#<id>", "type": "Multikey",
      "controller": "did:chio:<id>", "publicKeyMultibase": "u<base64url(varint(codec) || key)>" }],
  "authentication": ["did:chio:<id>#<id>"], "assertionMethod": ["did:chio:<id>#<id>"] }
```

Multicodec codes exist, all with status **draft**: `mldsa-44-pub` 0x1210, `mldsa-65-pub` 0x1211, `mldsa-87-pub` 0x1212; SLH-DSA public keys 0x1220-0x122b [W]. `Multikey` is the CID 1.0 Recommendation type; its registered table has no PQ entry yet, and the `u` base64url form follows the W3C quantum-resistant draft [W].

`did:web`, `did:key`, `did:jwk` as "compatibility inputs" [V `spec/PROTOCOL.md:286-289`]: accepted only when the resolved key is ML-DSA; otherwise refused.

### 4.2 Native credential proofs

The proof is labelled `Ed25519Signature2020` [V `chio-credentials/src/lib.rs:48`] but is a Chio wrapped signature over RFC 8785 canonical JSON, not the W3C suite [V `challenge.rs:171-181`]. Target `CredentialProof` / `PresentationProof`:

```json
{ "type": "ChioSignature2026", "created": "...", "proofPurpose": "assertionMethod",
  "verificationMethod": "did:chio:<id>#<id>", "proofValue": "sig1.<base64url>" }
```

The signature is over wrapper v2 under the artifact's schema id. Verification: parse the issuer DID, `resolve` it through the caller's `KeyResolver` (directory, or the envelope's `keys` side table), verify. The proof carries no key and no algorithm name. Checks such as `subject.public_key().to_hex() == metrics.subject_key` [V `challenge.rs:200`] become `KeyId` equality.

Rejected: a W3C Data Integrity cryptosuite. "Quantum-Resistant Cryptosuites v1.0" is a First Public Working Draft (2026-06-16), marked experimental; `mldsa65-*` suites are in the Editor's Draft only and **no ML-DSA-87 suite exists** [W], so with WS1's choice there is nothing to adopt. Revisit if the working group adds one.

### 4.3 Portable credentials (SD-JWT VC, JWT VC, OID4VCI, OID4VP)

SD-JWT is RFC 9901; SD-JWT VC is in the RFC Editor queue with `dc+sd-jwt`; OID4VCI 1.0 and OID4VP 1.0 are final; none constrains the signature algorithm beyond "asymmetric" [W]. Changes:

- `PortableEd25519Jwk` -> `PortableAkpJwk { kty: "AKP", alg, pub }`, thumbprint over `alg`,`kty`,`pub` [anchors V `portable_sd_jwt.rs:20-80`]. Used by `portable_jwt_vc.rs`, `oid4vci.rs:555-653`, `oid4vp.rs:794-846`.
- Headers `"alg": "EdDSA"` -> ML-DSA [V `portable_sd_jwt.rs:111,282,419`; `oid4vp.rs:1085`]. Verifier metadata check "must advertise EdDSA" [V `oid4vp.rs:505-510`] -> ML-DSA. Issuer metadata advertises `credential_signing_alg_values_supported` and `proof_signing_alg_values_supported` with the same single value.
- `_sd_alg` stays `sha-256` [V `:15`]. Disclosure salts go from 16 to 32 bytes [V `:611`].
- The holder key comes from `cnf.jwk`, no longer from the subject DID; add the check `KeyId(cnf.jwk) == subject DID`.

Residual: no mainstream wallet verifies ML-DSA SD-JWT VCs today [I]. This lane interoperates with Chio's own verifier until wallets catch up; that is accepted.

### 4.4 Selective disclosure: BBS removed, replaced by salted-hash commitments

BBS over BLS12-381 (`affinidi-bbs` 0.1.0, `bls12_381_plus` [V lock]) signs a projection of a receipt into a message vector, and the receipt body carries `bbs_projection_version` and `bbs_signature` under the kernel signature [V `chio-core-types/src/receipt/body.rs:95-103,382-457`; `chio-selective-disclosure/src/lib.rs:5-10,59-71`]. BBS is still a CFRG draft and its W3C suite says it is not quantum-secure; no PQ unlinkable-credential scheme is at standards track or CFRG adoption [W].

**Decision: delete BBS and replace it.** Keeping it would leave a pairing signature inside every disclosable receipt.

Replacement (`chio.sd.v1`), reusing the existing `Projection`/`ProjectionMessage` vector unchanged:

```
salt_i   = HKDF-SHA-512(ikm = disclosure_seed, info = "chio.sd.salt.v1\0" || receipt_id || u16_be(i), L = 32)
leaf_i   = SHA-256(0x00 || "chio.sd.leaf.v1" || u16_be(i) || salt_i || message_bytes_i)
root     = RFC 6962 Merkle root over leaf_0..leaf_{n-1}   (existing chio-core-types merkle.rs)
receipt body field:  disclosure: { projection_version, message_count: u16, root }   // replaces both bbs_* fields
```

- `disclosure_seed` is 32 random bytes per receipt, stored beside the receipt and never signed or disclosed.
- The commitment is covered by the receipt's ML-DSA signature, so the separate BBS issuer key and its trust configuration disappear.
- A disclosure package is: the signed receipt envelope reduced to id, `disclosure`, signer `KeyId` and signature; and for each revealed index `(i, message_bytes, salt_i, audit_path)`.
- **Presentation binding.** The BBS proof nonce [V `chio-attest-buyer-core/src/disclosure.rs:207`] is replaced by a holder ML-DSA signature over `{root, revealed indexes, verifier_nonce, audience}`, wrapper v2 under schema `chio.sd.presentation.v1`.
- Merkle tree over a flat hash list: the receipt grows by a constant 32 bytes and proofs are logarithmic.

**What is lost.** Unlinkability: every presentation of the same receipt shows the same root and signature, so verifiers can correlate them and can correlate with the issuer. BBS also proved possession of a signature without revealing it. In practice the buyer flow already matches each proof to a specific receipt by subject hash [V `disclosure.rs:100-128`], so those presentations were already linkable to a receipt; the real loss is cross-verifier correlation of one receipt. Hidden-field confidentiality is unchanged (256-bit salts).

This changes the receipt body and its signing body (`ChioReceiptSigningBody { id, body, bbs_signature? }` [V spec `:317`]), which is WS2/WS5 territory. See section 8.

---

## 5. What gets deleted

- **Dependencies:** `ring` as a rustls provider anywhere; rustls features `ring` and `tls12` (`chio-secret-broker/Cargo.toml:50`); `ureq` 2.x (five manifests); `webpki-roots` 0.26; `rcgen` 0.13; `affinidi-bbs`, `bls12_381_plus`; `p256`, `p384`, `rsa` stay only in `chio-mcp-remote` for the external-IdP verifier (and in WS6's crates).
- **Features:** `chio-selective-disclosure/bbs` and its five dependents (`chio-cli`, `chio-proof-room`, `chio-attest-buyer-core`, `chio-attest-loopback`, conformance `chio-bbs`) [V]; `chio-egress-contract/ureq-egress`'s `webpki-roots` 0.26 tie.
- **Code:** every `rustls::crypto::{ring,aws_lc_rs}::default_provider()` and `with_safe_default_protocol_versions()` call outside `chio-tls` (list in 1.4); `BlockingContractTls::from_pem`; `oauth/jwt_support.rs` verify table and `session_identity.rs` key parsing; `jwk_key_id`; `PortableEd25519Jwk*`; `ED25519_VERIFICATION_KEY_2020`, `ED25519_PUB_MULTICODEC_PREFIX`, `DidChio::ed25519_bytes`, `DidError::UnsupportedKeyAlgorithm`; `PROOF_TYPE = "Ed25519Signature2020"`; `BbsReceiptSignature`, `sign_with_bbs*`, `validate_bbs_receipt_binding`, `BBS_CIPHERSUITE_SHA256`, `BbsProjection*`, `crypto_context` BBS paths; the zero tenant key in `chio-tee`.
- **Config:** `ServerTransportConfig` without a peer kind; `HostedTlsConfig` client-CA without a kind; provider records without `algs`.
- **Spec (`spec/PROTOCOL.md`):** 4.1 `did:chio:{64-hex-ed25519-public-key}` (`:276-289`); BBS rows and text (`:317`, `:1554-1556`, `:1614`, `:2319`, `:2446`); OID4VCI/OID4VP EdDSA statements in section 10.1; add a TLS profile section (none exists today).
- **deny.toml:** the `ring` licence exception (`:91-95`) once the wrappers list is empty.

---

## 6. Change list (ordered)

| # | Item | Files (anchors) | Size | Depends on |
|---|---|---|---|---|
| 1 | Bump rustls to 0.23.49, rustls-webpki to 0.103.17, tokio-rustls to match; confirm the vendored `aws-lc-rs` 1.18.1 exposes what rustls needs for `MLKEM1024` and ML-DSA, else rebase the vendored patch to 1.19.0 | `Cargo.toml:266,442-444`, `third_party/aws-lc-rs-chio` | S (M if rebase) | WS1 (shares the vendored crate) |
| 2 | Create `chio-tls` with providers, the six constructors, `SchemeCheckingVerifier`, `HandshakeFacts`, `public_chain_policy`, and the tests in 7.1 | new `crates/security/chio-tls` | M | 1 |
| 3 | Create `chio-pki` and `chio pki` commands; test fixtures helper `chio_pki::testing::{root, leaf}` replacing every `rcgen::generate_simple_self_signed` | new `crates/security/chio-pki`; `chio-cli`; 14 test files that use `rcgen` | M | 1, WS1 (parameter set) |
| 4 | Servers onto `chio-tls`: http-serve (+ `ListenerPeer`, cert hot reload), control plane, hosted edge | `chio-http-serve/src/transport.rs:23-96`; `chio-control-plane/src/server_transport.rs:10-19`; `chio-finding-hosted-edge/src/tls.rs:23-57,167-262` | M | 2, 3 |
| 5 | Secret broker: workspace rustls, three production sites and the test sites | `chio-secret-broker/Cargo.toml:50,59`; `generic_https/rustls_transport.rs:31-68,802,814`; `host_https.rs:106-115`; `generic_https.rs:1068`; `process_boundary_tests/roles.rs:42,311` | S | 2, 3 |
| 6 | ureq 2 -> 3 inside `chio-egress-contract`; `BlockingContractTls::{chio, external}`; route the direct ureq sites through `BlockingContractAgent` | `chio-egress-contract/src/ureq_helper.rs:193-241,432-443`; `chio-a2a-adapter/src/auth.rs:423-448`; `chio-signing-remote/src/lib.rs:505-514`; `chio-control-plane/.../client/factory.rs:73`; `chio-cli/src/cli/dispatch/finding*.rs` | M | 2 |
| 7 | reqwest: `rustls-no-provider`, one builder in egress-contract, `install_process_default` in every `main` | `Cargo.toml:441`; `reqwest_helper.rs:325`; `operator_readiness.rs:91`; `chio-provider-adapter-core/src/http.rs:313`; binaries under `crates/products` | M | 2 |
| 8 | sqlx patch and feature change; AWS SDK connector | `Cargo.toml:446`, new `third_party/sqlx-core-chio`; `chio-bedrock-converse-adapter`, `integrations/aws-bedrock`, `sdks/lambda` | M | 2, 7 |
| 9 | Classical exceptions config and egress evidence fields | `chio-egress-contract/src/lib.rs` (`HttpEgressContract`), config crates | S | 2, WS2 (receipt field) |
| 10 | deploy: nginx group list, header limits, image requirement | `deploy/cognition-market/kubernetes.yaml.template:14-22` | S | - |
| 11 | Gates: `deny.toml` bans and feature bans; `scripts/check-tls-constructors.sh`; extend `scripts/http_egress_client_scan.py` | `deny.toml:126-140`; `scripts/` | S | 5-8 |
| 12 | At rest: tee key, XChaCha20, broker subkeys | `chio-tee/src/main.rs:176-197`; `chio-store-sqlite/src/encrypted_blob.rs:19-20,75-81,336-372`; `chio-decoy/src/registry.rs:6-7,1580-1618`; `chio-secret-broker/src/encrypted_blob_backend.rs:381` | S | - |
| 13 | Core JOSE types: `JwsAlgorithm`, `JwkKeyType::Akp`, `JwkFields.pub`; shared `akp_thumbprint` | `chio-core-types/src/root_authority/jwk.rs:10-70` (generated twin at `_generated/chio_wire_v1.rs:10297` is WS5's) | S | WS1 |
| 14 | Local OAuth server (opaque handles, stored ML-DSA-87 JWS, introspection), PRM, authorization-code entropy, resume placeholders | `remote_mcp/oauth/helpers.rs:12-43`; `oauth/local_server.rs:664-677`; `session_resume.rs:439,446`; `integrations/mcp-adapter/src/prm.rs:43` | M | 13, WS1 raw-sign entry |
| 15 | Single external-IdP verifier, per-provider `algs`, floors, classical TTL cap and evidence flags | `remote_mcp/root_exchange/jws.rs:25-280`; `idp_keys/document.rs:120-150`; delete `oauth/jwt_support.rs:78-189`, `session_identity.rs:10-60,250-316`; `root_exchange/exchange.rs:704-717`; `root_exchange/provider.rs` | M | 13 |
| 16 | `did:chio` over `KeyId`, `resolve`/`BoundDid`, Multikey document, fuzz target | `chio-did/src/lib.rs` (whole file), `src/fuzz.rs` | M | WS1 `KeyId` |
| 17 | Credentials: proof type and embedded key; all `DidChio::from_str(..).public_key()` sites move to `resolve` with a `KeyResolver` parameter | `chio-credentials/src/{lib.rs:48, challenge.rs:44-53,160-215, presentation.rs:29-71, financial.rs:246-321, financial/agent_passport.rs:194,542-571, artifact.rs:359}`; 8 control-plane files; `chio-core`, `chio-credit`, `chio-cli` users | L | 16 |
| 18 | Portable lane: AKP JWK, ML-DSA `alg`, metadata, 32-byte salts | `portable_sd_jwt.rs:14-112,278-301,419,611`; `portable_jwt_vc.rs:34-102`; `oid4vci.rs:555-653`; `oid4vp.rs:458-510,776-853,1085` | M | 13, 16 |
| 19 | Selective disclosure replacement; delete BBS | `chio-selective-disclosure` (lib, `crypto_context/`, `projection_manifest.rs`, tests); `chio-attest-buyer-core/src/disclosure.rs`; five manifests; receipt body fields | L | WS2 (receipt body), WS1 |
| 20 | Spec: TLS profile section, 4.1 identity, 5.3.1 DPoP key id, 10.1 credentials, selective disclosure | `spec/PROTOCOL.md` (anchors in section 5) | M | all; WS5 owns the merge |

Items 1-3 can start now from this file. Items 5, 10 and 12 have no cross-workstream dependency.

---

## 7. Verification

### 7.1 Transport

All in `crates/security/chio-tls/tests/`, in-process rustls pairs over an in-memory pipe, no network.

- **Handshake capture, `Chio` profile.** Assert `negotiated_key_exchange_group() == NamedGroup::MLKEM1024`, protocol TLS 1.3, suite in the two-entry list, and that the recording verifier saw `SignatureScheme::ML_DSA_87` for the leaf. Separately parse the raw ClientHello bytes and assert `supported_versions == [0x0304]`, `supported_groups == [0x0202]`, `signature_algorithms == [0x0906]`, and one key share of group 0x0202.
- **Negative, classical-only peer** (the test the assignment asks for): a stock rustls server with `kx_groups = [SECP384R1, X25519]` and an ECDSA P-384 certificate. `chio_client` must fail with a handshake-failure alert and no application data. Mirror: a stock classical client against `chio_server` is refused.
- **Negative matrix:** PQ group but ECDSA certificate (fails on signature algorithm); ML-DSA-44 and ML-DSA-65 certificates (refused); ML-DSA certificate chained to an ECDSA root; TLS 1.2-only peer (protocol-version alert); hybrid-only peer against `Chio` (no common group); wrong pinned root hash; expired leaf.
- **`External` profile:** `X25519MLKEM768` + ECDSA server accepted with `group == X25519MLKEM768`; classical-only server refused; same server with a matching unexpired exception accepted, `exception_id` set, group `SECP384R1`; expired exception refused.
- **Interop:** one CI job runs OpenSSL >= 3.5 `s_server`/`s_client` with `-groups MLKEM1024` and an ML-DSA chain from `chio-pki` against `chio-tls` in both directions. Pure ML-KEM group names and `mldsa*` sigalgs in OpenSSL 3.5 are **[W?]**; this job is what settles it. A second job starts the nginx template and checks the negotiated group.
- **Per-client checks:** for reqwest, ureq, sqlx and the AWS SDK, a test server records the ClientHello and asserts no classical-only group and no TLS 1.2 is offered. This is the only way to know what each library actually sends.
- **PKI:** parse and verify the example certificates in RFC 9881's appendix as fixed vectors; round-trip `chio-pki` output through rustls and through OpenSSL; assert profile fields (validity caps, EKU, pathLen, SAN URI); confirm rustls loads the PKCS#8 form `chio-pki` writes.
- **Gates:** `deny.toml`: `[[bans.features]] crate = "rustls", deny = ["ring", "tls12"]`; `[[bans.deny]]` for `ring` with `wrappers` limited to the crates that still need it for non-TLS reasons (`aws-sigv4`, `hickory-proto`, `x509-parser`, `tokio-websockets`, and iroh's `quinn-proto`/`noq-proto` until WS3 lands [V lock dependents]); `[[bans.deny]]` for `native-tls`; `openssl` with wrappers `webauthn-rs-core`, `webauthn-attestation-ca` (WS6); `ureq` < 3; `affinidi-bbs`, `bls12_381_plus`. Source gate: `scripts/check-tls-constructors.sh` runs `git grep` for the forbidden constructor names in 1.3 outside `crates/security/chio-tls/` and fails on any hit; wired next to `scripts/check-http-egress-contract.sh` [V exists].

### 7.2 At rest

Round-trip and tamper tests already exist for the blob store; add nonce-length schema tests, a test that `chio-tee` with no key and an in-memory store yields two different keys across two starts, and a test that broker AEAD and index keys differ.

### 7.3 Tokens

- Known-answer: the JWK, thumbprint and JWS examples in RFC 9964's appendix, verified through `KeyMaterial` and through the local server's own verifier. ML-DSA primitive KATs (NIST ACVP) are WS1's.
- Local server: issued token header and JWKS match byte-for-byte expectations; a token with `alg: EdDSA` or `kty: OKP` is refused by Chio's own resource server.
- IdP policy table test: every (provider `algs`, token `alg`, key size) combination, including RSA 2047/2048/3071/3072 and `ES256` with and without an exception; `alg`/key-type mismatch; missing `kid` with two keys.
- Root exchange: classical evidence yields `expires_at <= now + max_classical_root_ttl_secs` and the evidence flag; a long-lived issuance from that session without a holder signature is refused.
- Opaque-token tests: the `access_token` is 43 characters; an unknown or truncated handle is refused in constant time; introspection returns a JWS that verifies against the JWKS. Header-limit test: a 12 KB `Authorization` header passes http-serve and the nginx template.
- Existing fuzz targets (`chio-did/src/fuzz.rs`, `chio-credentials/src/fuzz.rs`) are retargeted at the AKP JWK decoder and the new DID parser.

### 7.4 Identity and disclosure

- `did:chio`: `KeyId` vectors from WS1; `resolve` fails when the directory lacks the id and when a `KeySet` is built from a key that does not hash to it; uppercase hex is refused; document round-trip; multibase prefix bytes equal `varint(0x1212)`.
- Credentials: issue/verify round trip for each artifact; a side-table key that does not hash to the issuer DID is rejected when the `KeySet` is built; `Ed25519Signature2020` is refused.
- Selective disclosure: property test that any subset of indexes verifies and any single-bit change in message, salt, index or path fails; a disclosure for index *i* does not let a verifier test a guess for index *j* (salt independence); replayed presentation under a different nonce or audience fails; conformance vectors regenerated (WS5).
- Grep gate: `git grep -nE 'Ed25519Signature2020|Ed25519VerificationKey2020|"OKP"|"EdDSA"|affinidi|BBS_' -- crates/trust integrations` must match only the external-IdP verifier and WS6 crates.

No `formal/`, Kani or Loom artifact was found to cover TLS or credentials; I did not search for one [I]. WS7 should confirm.

---

## 8. Risks and open questions

**Decisions made (recorded so they can be challenged):** D1-D10 above.

**Open questions, each with a recommendation:**

- **Q1. Pure ML-KEM or a P-384 hybrid for Chio-internal TLS?** Recommended: pure `MLKEM1024`, per the owner's rule. If the owner will accept one classical component as a hedge against a lattice break, switch to `SECP384R1MLKEM1024` only; never `X25519MLKEM768` internally. This is the one place where the "no classical" rule costs security margin rather than adding it.
- **Q2. Can non-Rust SDK clients complete a `Chio`-profile handshake?** Unknown. TS, Python and Go clients that reach a Chio TLS listener need a TLS stack with pure ML-KEM-1024 and ML-DSA certificates. OpenSSL 3.5 has ML-KEM and ML-DSA [W]; Go's `crypto/tls` support for either was not checked. Recommended: WS5 tests each SDK against the item 2 test server before item 4 merges. If Go cannot, the choice is between a Rust-bound transport for that SDK and reopening Q1; do not add a second internal group quietly.
- **Q3. Does the vendored `aws-lc-rs` 1.18.1 satisfy rustls 0.23.49 for `MLKEM1024` and ML-DSA?** Unknown (no builds allowed). Recommended: item 1 answers it first; budget the rebase to 1.19.0.
- **Q4. FIPS.** CMVP certificate #5595 lists ML-DSA and ML-KEM [W]; whether `aws-lc-rs/fips` links that module version is [W?]. Recommended: treat FIPS mode as untested for the PQ suite until WS1/WS7 confirm.
- **Q5. reqwest's preconfigured-TLS hook has no semver guarantee** [W]. Recommended: exact pin plus the per-client ClientHello test; the process-default provider is the second line.
- **Q6. sqlx patch maintenance.** Recommended: vendor now, upstream the change, drop the vendor copy when released.
- **Q7. Token size.** Settled by WS1's ML-DSA-87: Chio access tokens become opaque handles (3.1). Open part: an external IdP that one day issues ML-DSA-87 bearer JWTs will exceed proxies Chio does not control; recommended answer is token exchange at the edge, which root exchange already is.
- **Q8. Should `ES256`/`EdDSA` IdP tokens be refused outright?** Recommended: exception-only as specified; refusing outright blocks IdPs Chio cannot change.
- **Q9. Draft-status dependencies.** Pure ML-KEM in TLS and ML-DSA in TLS are not RFCs (code points are assigned [W]); multicodec ML-DSA codes are draft [W]. Recommended: accept; both ends of the `Chio` profile are ours, and the multicodec value is confined to `chio-did` constants.

**Top risks:** (1) Q2, SDK reachability; (2) classical WebPKI and IdP signatures at the third-party boundary, bounded but not removable; (3) the BBS replacement and DPoP key-id change reach into the receipt and kernel formats owned by other workstreams.

---

## 9. Interfaces to other workstreams

**Uses from WS1 (all provided in its plan):** ML-DSA-87; `KeyId`, `KeyResolver`, `KeySet`; `sign_exempt(ExemptFormat::JwsSigningInput)` for RFC 9964; wrapper v2; `pk1.`/`sig1.`; `chio-seal`. **Still needed:** raw-bytes accessors on `PublicKey` for AKP `pub` and Multikey; the seed-to-PKCS#8 export for TLS keys; the vendored `aws-lc-rs` kept at a version rustls 0.23.49 accepts.

**Needs from WS2:** a receipt/egress-evidence field for `HandshakeFacts`; the `authn_alg` / `classical_boundary` session fields; replacing `agent_key` with `agent_key_id` in `chio.dpop_proof.v1`; **the receipt body change** from `bbs_projection_version` + `bbs_signature` to `disclosure { projection_version, message_count, root }`, and storage of the per-receipt `disclosure_seed`.

**Needs from WS3:** iroh off `tls-ring` and a statement of its handshake group; confirmation that federation HTTP clients use `Profile::Chio`. WS3 owns FROST share sealing and `FrostCustodyKey`.

**Needs from WS5:** SDK TLS capability test (Q2); regenerated wire types for `JwsAlgorithm`/JWK and the receipt body; conformance vectors for `did:chio`, AKP JWKs and `chio.sd.v1`; the spec merge.

**Needs from WS6:** `webauthn-rs` keeps OpenSSL in the graph (wrappers in the `openssl` ban); `jsonwebtoken` 9 pulls `ring` through `chio-custody-hw` and conformance [V lock]; `x509-parser` `verify` pulls `ring`; Sigstore clients should take `Profile::External`; the Vault Transit backend in `chio-signing-remote` is Ed25519 by the vendor's API [V `lib.rs:263`] and is a third-party signer boundary.

**Needs from WS7:** wire the `deny.toml` and source gates into CI; the OpenSSL and nginx interop jobs; sequencing so items 4-8 land together (a `Chio`-profile server and a classical client cannot talk, by design).

**Provides:** `chio-tls` (the only TLS constructor), `chio-pki`, `HandshakeFacts`, `akp_thumbprint`, `DidChio`/`BoundDid`, `ChioSignature2026` proof shape, `chio.sd.v1`.

## 10. Conflicts with WS1

None changes WS1's suite. Each is a place where the two plans must agree on an edge.

1. **Seed-only private keys versus TLS key files.** WS1 never stores expanded keys. rustls loads ML-DSA keys from PKCS#8, and seed-only loading is unconfirmed. Proposed: seed-only PKCS#8; fall back to in-memory expansion inside `chio-tls` (1.7).
2. **"No algorithm enum of any kind" versus `JwsAlgorithm`.** `chio_core_types::root_authority::jwk::JwsAlgorithm` describes third-party IdP keys (RS/PS/ES and, later, any ML-DSA set). It cannot be deleted and must keep classical members. Proposed: it stays, documented as an external-format type that no Chio-signed artifact uses; WS1 should exclude it from its deletion and its grep gate.
3. **`pk1.` labels versus external key encodings.** AKP JWK `pub` (RFC 9964) and Multikey `publicKeyMultibase` are fixed by their standards and carry an algorithm name or multicodec. Proposed: `pk1.` in every Chio-native artifact; the JWK and the DID document are derived views, produced only by `chio-credentials` and `chio-did`.
4. **Key directory versus cross-domain credentials.** A verifier outside the issuer's deployment has no directory. Proposed: WS1's "unsigned side table" is normative for credentials, passports and presentations (`keys` on the envelope), so `did:chio` stays self-certifying without a network resolver. WS1's text allows this; WS2/WS5 must put the field in the schemas.
5. **SLH-DSA root seal versus the TLS root.** A certificate chain cannot carry SLH-DSA (no rustls support [I]). Proposed: the PKI root's hash is a key-directory entry and inherits the seal there (1.7).
6. **Who adds the receipt `disclosure` field.** WS1 deletes the BBS fields from the receipt body; WS4's replacement adds `disclosure { projection_version, message_count, root }` to the same struct. Proposed: WS1 item 7 deletes, WS2 adds the field in its receipt-body item, WS4 supplies the type and verifier from `chio-selective-disclosure`.
7. **`deny.toml` wrappers.** WS1 bans `p256`, `p384`, `rsa` and `ring` with a wrappers list. `chio-mcp-remote` (external IdP verification) must be on the list for the first three; the `ring` wrappers in 7.1 must be merged into WS1's single entry rather than declared twice.
8. **HKDF hash.** Existing at-rest derivations use HKDF-SHA256 [V tenant index]. WS1 says HKDF-SHA-512 for new derivations. This plan uses SHA-512 for the two new ones (broker subkeys, disclosure salts) and leaves the tenant index alone; say so if WS1 wants it changed as well.

**Contradictions with the brief or assumed scope:**

1. "DPoP proofs: ML-DSA per RFC 9964" does not match the code. Chio DPoP is a native signed artifact and the edge refuses RFC 9449 (3.2).
2. BBS is not confined to the credentials crates: it is a field of the receipt body in `chio-core-types`, so removing it is a receipt-format change (4.4).
3. There is no production TLS certificate issuer to migrate; one has to be created (1.7).
4. The inventory says the JWT path has no RSA size floor. In arc that is true for `session_identity.rs` but `root_exchange/jws.rs` and `idp_keys` already enforce 2048 (3.3).
5. A complete `ring` ban is not achievable inside WS4: non-TLS dependents remain (7.1 gates).
6. The brief's key fact "rustls 0.23.48+ prefers X25519MLKEM768" is correct, but preference is not enough for the owner's rule: stock providers still offer classical groups, and sqlx cannot be restricted without a patch (1.5).
