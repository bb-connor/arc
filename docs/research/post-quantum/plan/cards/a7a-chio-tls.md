# A7a: the `chio-tls` crate, both profiles, and the startup checks

Master plan: section 5.4 (`chio-tls`), section 6 item A7 (TLS track), section 2a D3 (startup assertion), section 7 rows 12 and 13. Size M. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[A0]** shown by the A0 experiments (`a0-results.md` rows 5, 6, 7, 8); **[D]** read on the library's published docs or source on 2026-12-11 but not compiled here; **[U]** not verified (collected in section 9).

This is the first card of the TLS track. The track is split as follows; every later card names this one as a dependency.

| Card | Content | Merges |
|---|---|---|
| `a7a-chio-tls.md` | this card | first, alone, green |
| `a7b-chio-pki.md` | `chio-pki` crate, `chio pki` commands, test fixtures | second, alone, green |
| `a7c-servers.md` | every TLS listener built through `chio-tls` | with a7d, a7e, a7f, a7h in one merge |
| `a7d-secret-broker.md` | secret broker client and host listener, `ring` feature out | same merge |
| `a7e-reqwest-clients.md` | every production reqwest client | same merge |
| `a7f-ureq3-egress-contract.md` | ureq 3 in the egress contract's blocking agent; the A2A adapter | same merge |
| `a7h-ureq3-direct-users.md` | trust-control client, `chio finding`, remote signer on ureq 3; ureq 2 removed | same merge, on top of a7f |
| `a8i-1b-mtls-listener-wiring.md` | client CA option and verified peer certificate on `chio-http-serve` listeners | same merge, on top of a7c. Row added 2026-12-11 after this card was released; it changes no work in this card. |
| `a7g-sqlx-jwt-ring-removal.md` | sqlx feature, `rcgen` 0.13, `jsonwebtoken`, `x509-parser`, AWS SDK docs | after the joint merge |

Why one merge for five cards: once a listener is on the `Chio` profile, a client that still builds a stock rustls, reqwest or ureq configuration cannot connect to it, and the reverse. a7a and a7b add crates nobody uses yet, so they merge first and alone. a7g changes no Chio link, so it merges last and alone.

## 1. Goal

A new crate `chio-tls` exists and is the one place that builds a rustls configuration. It offers two profiles, `Chio` (TLS 1.3, `MLKEM1024`, ML-DSA-87 certificates, `TLS13_AES_256_GCM_SHA384`) and `External` (TLS 1.3, `X25519MLKEM768` or `SECP384R1MLKEM1024`, WebPKI), plus checks that a config, the process default provider, and a finished handshake match the profile. No existing crate is switched over on this branch; the crate has no dependents yet.

## 2. Branch

`pq/a7a`, from arc `main`. Independent of A1 to A6 and of ML-DSA signing work: it shares only the vendored `aws-lc-rs` with them. Merges as a green PR.

## 3. Files and crates

### Workspace root

| Path | Change |
|---|---|
| `Cargo.toml` | (1) Add `"crates/security/chio-tls",` to `members`, next to `crates/security/chio-secure-ipc` (line 30 [V]). (2) Line 442 [V]: `rustls = { version = "0.23.49", default-features = false, features = ["aws_lc_rs", "std"] }`. (3) In the internal-crate block, next to `chio-secure-ipc` (line 612 [V]): `chio-tls = { version = "=0.1.0", path = "crates/security/chio-tls" }`. (4) Add `webpki-root-certs = "1"` next to `webpki` (line 444 [V]). (5) Add `rcgen = { version = "0.14.12", default-features = false, features = ["aws_lc_rs", "aws_lc_rs_unstable", "pem"] }` to `[workspace.dependencies]`. Do not touch `tokio-rustls`, `webpki`, `reqwest` or `sqlx` lines. |
| `Cargo.lock` | Not hand-edited. The build lane runs the two commands in section 8 step 1. |
| `supply-chain/config.toml` | In the existing `[[exemptions.rustls]]` block (line 2464 [V]) change `version` from `0.23.46` to `0.23.49`. In the existing `[[exemptions.rcgen]]` block with `version = "0.14.8"` (line 2343 [V]) change it to `0.14.12`. Do not add a block: `scripts/check-cargo-vet-exemptions.py` fails on a net-new block [V]. |

### crates/security/chio-tls (new)

Layout follows `crates/security/chio-secure-ipc` [V]: `Cargo.toml`, `README.md`, `ARCHITECTURE.md`, `src/`.

**`Cargo.toml`**

```toml
[package]
name = "chio-tls"
description = "The only builder of TLS configurations in Chio: the Chio and External profiles"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
repository.workspace = true
publish = false

[dependencies]
rustls = { workspace = true }
sha2 = { workspace = true }
thiserror = { workspace = true }
webpki-root-certs = { workspace = true }

[dev-dependencies]
rcgen = { workspace = true }

[lints]
workspace = true
```

No `reqwest`, `ureq`, `tokio` or `tokio-rustls` dependency. HTTP client crates take what this crate returns (a `rustls::ClientConfig`, or a provider plus roots); that keeps `scripts/check-http-egress-contract.sh` and `scripts/http_egress_client_scan.py` out of this crate.

**`README.md`**: what the crate is, the two profiles in one table, and the rule "do not call a rustls, reqwest or ureq TLS constructor anywhere else".

**`ARCHITECTURE.md`**: at least 180 words and three `##` sections, and it must use the words boundary, trust and test (the three patterns in `scripts/check-architecture-docs.py` [V]). Sections: "Scope and boundary" (owns config construction; does not own certificate issuance, PEM file custody, sockets or HTTP), "Trust and invariants" (the list under "Invariants" below), "Verification" (the tests in section 7).

**`src/lib.rs`**: `#![forbid(unsafe_code)]`, module declarations, re-exports of every public item below, and `pub use rustls;` so dependents name the same rustls crate this one was built with.

**`src/error.rs`**

```rust
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate chain is empty")]
    EmptyChain,
    #[error("certificate chain has {found} certificates; the limit is {limit}")]
    ChainTooLong { found: usize, limit: usize },
    #[error("no trust root was given")]
    EmptyTrust,
    #[error("a trust root is not a usable certificate")]
    InvalidRoot(#[source] rustls::Error),
    #[error("the TLS library does not provide {0}")]
    ProviderMissing(&'static str),
    #[error("TLS configuration was refused")]
    Config(#[source] rustls::Error),
    #[error("certificate verifier could not be built")]
    Verifier(#[source] rustls::server::VerifierBuilderError),
    #[error("a leaf pin cannot be enforced by a client that takes only a provider")]
    PinUnsupported,
    #[error("a TLS provider that is not a Chio profile is already the process default")]
    ForeignProcessDefault,
    #[error("TLS configuration does not match the {expected:?} profile")]
    ProfileMismatch { expected: Profile },
    #[error("the handshake is not complete")]
    HandshakeIncomplete,
    #[error("the connection is not TLS 1.3")]
    NotTls13,
    #[error("the negotiated key exchange group is not in the {expected:?} profile")]
    WrongGroup { expected: Profile },
}
```

No variant carries key bytes, certificate bytes or a path.

**`src/profile.rs`**

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile { Chio, External }

impl Profile {
    /// Chio: [MLKEM1024]. External: [X25519MLKEM768, secp384r1MLKEM1024], in that order.
    pub fn key_exchange_groups(self) -> &'static [rustls::NamedGroup];
    /// The restricted provider for this profile. Built once and cached.
    pub fn provider(self) -> Result<std::sync::Arc<rustls::crypto::CryptoProvider>, TlsError>;
}
```

Provider contents. Start from `rustls::crypto::aws_lc_rs::default_provider()` and replace fields with struct update syntax; the provider's own struct and its signature list are private [D].

| Field | `Chio` | `External` |
|---|---|---|
| `cipher_suites` | `vec![cipher_suite::TLS13_AES_256_GCM_SHA384]` | `vec![cipher_suite::TLS13_AES_256_GCM_SHA384, cipher_suite::TLS13_CHACHA20_POLY1305_SHA256]` |
| `kx_groups` | `vec![kx_group::MLKEM1024]` | `vec![kx_group::X25519MLKEM768, kx_group::SECP384R1MLKEM1024]` |
| `signature_verification_algorithms` | ML-DSA-87 only (below) | unchanged |
| `key_provider` | `&MlDsa87Keys` (below) | unchanged |
| `secure_random` | unchanged | unchanged |

Paths are `rustls::crypto::aws_lc_rs::{cipher_suite, kx_group}` [D]. The `NamedGroup` variants are `MLKEM1024`, `X25519MLKEM768` and `secp384r1MLKEM1024` (lower-case `secp`) [D].

ML-DSA-87 only verification, without a direct `rustls-webpki` dependency: read `default_provider().signature_verification_algorithms.mapping`, find the entry whose scheme is `rustls::SignatureScheme::ML_DSA_87`, and build

```rust
rustls::crypto::WebPkiSupportedAlgorithms { all: algs, mapping: leaked }
```

where `algs` is that entry's `&'static [&'static dyn SignatureVerificationAlgorithm]` and `leaked` is a one-element `&'static [(SignatureScheme, &'static [..])]` made once with `Box::leak` inside the `OnceLock` initializer that caches the provider. If no entry has that scheme, return `TlsError::ProviderMissing("ML-DSA-87 verification")`. Cache with `std::sync::OnceLock<Result<Arc<CryptoProvider>, ..>>` or an equivalent that never leaks more than once.

```rust
#[derive(Debug)]
struct MlDsa87Keys;

impl rustls::crypto::KeyProvider for MlDsa87Keys {
    fn load_private_key(
        &self,
        key_der: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<std::sync::Arc<dyn rustls::sign::SigningKey>, rustls::Error>;
}
```

It delegates to `default_provider().key_provider.load_private_key(key_der)?` and returns `Err(rustls::Error::General(..))` with a fixed message unless `key.choose_scheme(&[SignatureScheme::ML_DSA_87]).is_some()`. Do not test `key.algorithm()`: it reports an unknown value for ML-DSA [A0].

**`src/trust.rs`**

```rust
/// Server or client certificate chain with its private key.
pub struct Identity { /* chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static> */ }

impl Identity {
    pub const MAX_CHAIN: usize = 16;
    /// Refuses an empty chain and a chain longer than MAX_CHAIN.
    pub fn new(
        chain: Vec<rustls::pki_types::CertificateDer<'static>>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<Self, TlsError>;
}
// Debug prints the chain length only.

/// Roots for a Chio-to-Chio link, and an optional SHA-256 pin of the peer's leaf certificate.
#[derive(Clone, Debug)]
pub struct ChioTrust { /* roots: Vec<CertificateDer<'static>>, leaf_sha256: Option<[u8; 32]> */ }

impl ChioTrust {
    /// Refuses an empty list (`EmptyTrust`) and a root rustls cannot use as a trust anchor (`InvalidRoot`).
    pub fn from_roots(roots: Vec<rustls::pki_types::CertificateDer<'static>>) -> Result<Self, TlsError>;
    #[must_use]
    pub fn with_leaf_pin(self, leaf_sha256: [u8; 32]) -> Self;
}

/// Trust for a third-party link: the Mozilla roots from `webpki-root-certs`, plus operator roots.
#[derive(Clone, Debug, Default)]
pub struct ExternalTrust { /* extra_roots: Vec<CertificateDer<'static>> */ }

impl ExternalTrust {
    pub fn web_pki() -> Self;
    /// Each extra root must be usable as a trust anchor (`InvalidRoot`).
    pub fn web_pki_with(extra_roots: Vec<rustls::pki_types::CertificateDer<'static>>) -> Result<Self, TlsError>;
}

/// Who may connect to a listener.
#[derive(Clone, Debug)]
pub enum ClientAuth {
    None,
    Optional(Vec<rustls::pki_types::CertificateDer<'static>>),
    Required(Vec<rustls::pki_types::CertificateDer<'static>>),
}

/// SHA-256 of the DER certificate. The only pin format.
pub fn leaf_sha256(certificate: &rustls::pki_types::CertificateDer<'_>) -> [u8; 32];
```

The Mozilla roots are `webpki_root_certs::TLS_SERVER_ROOT_CERTS` (a slice of `CertificateDer<'static>`) [U]. Load them with `RootCertStore::add_parsable_certificates`; add operator roots with `RootCertStore::add` so a bad one is an error.

**`src/client.rs`**

```rust
pub fn chio_client(
    trust: &ChioTrust,
    identity: Option<Identity>,
    alpn: &[&[u8]],
) -> Result<rustls::ClientConfig, TlsError>;

pub fn external_client(
    trust: &ExternalTrust,
    identity: Option<Identity>,
    alpn: &[&[u8]],
) -> Result<rustls::ClientConfig, TlsError>;

/// For an HTTP client that accepts a provider and root certificates but not a whole config (ureq 3).
pub struct ProviderParts {
    pub provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
    pub roots: Vec<rustls::pki_types::CertificateDer<'static>>,
}

/// Fails with `PinUnsupported` when `trust` carries a leaf pin.
pub fn chio_provider_parts(trust: &ChioTrust) -> Result<ProviderParts, TlsError>;
/// `roots` is the Mozilla set followed by the operator roots.
pub fn external_provider_parts(trust: &ExternalTrust) -> Result<ProviderParts, TlsError>;
```

Construction, both profiles:

1. `let provider = profile.provider()?;`
2. `rustls::ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13])` mapped to `TlsError::Config`. (`rustls::version::TLS13` is used the same way at `crates/platform/chio-finding-hosted-edge/src/tls.rs:169` [V].)
3. Verifier: `rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider.clone()).build()` mapped to `TlsError::Verifier`. Never call the deprecated `WebPkiServerVerifier::builder` or `ClientConfig::builder`: they read the process default provider [D].
4. No pin: `.with_webpki_verifier(verifier)`. With a pin (Chio only): `.dangerous().with_custom_certificate_verifier(Arc::new(PinnedLeaf { inner: verifier, sha256 }))`.
5. `.with_client_auth_cert(chain, key)` mapped to `TlsError::Config`, or `.with_no_client_auth()`.
6. `config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();`
7. Leave `enable_early_data` at its default (`false`). Do not set a key-share selector, a key log, or session storage.
8. `ensure_client_profile(&config, profile)?` before returning.

```rust
#[derive(Debug)]
struct PinnedLeaf { inner: Arc<rustls::client::WebPkiServerVerifier>, sha256: [u8; 32] }
```

`impl rustls::client::danger::ServerCertVerifier for PinnedLeaf`: `verify_server_cert` calls `self.inner.verify_server_cert(..)?` first, then returns `Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))` when `leaf_sha256(end_entity) != self.sha256`. `verify_tls12_signature`, `verify_tls13_signature` and `supported_verify_schemes` delegate to `inner`. This is the only use of `.dangerous()` in the tree after the track lands.

**`src/server.rs`**

```rust
/// A listener other Chio processes connect to.
pub fn chio_server(
    identity: Identity,
    clients: ClientAuth,
    alpn: &[&[u8]],
) -> Result<rustls::ServerConfig, TlsError>;

/// A listener third parties and browsers connect to. The certificate comes from a public or operator CA.
pub fn public_server(
    identity: Identity,
    clients: ClientAuth,
    alpn: &[&[u8]],
) -> Result<rustls::ServerConfig, TlsError>;
```

Construction: `rustls::ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13])`; then `.with_no_client_auth()` for `ClientAuth::None`, or `.with_client_cert_verifier(v)` where `v` comes from `rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())`, with `.allow_unauthenticated()` for `Optional`, then `.build()`; then `.with_single_cert(chain, key)`; set `alpn_protocols`; leave `max_early_data_size` at 0; `ensure_server_profile(&config, profile)?`. An empty root list in `Optional` or `Required` is `TlsError::EmptyTrust`.

**`src/check.rs`**

```rust
/// The provider inside `config` has exactly the profile's key exchange groups, in order,
/// and only TLS 1.3 cipher suites.
pub fn ensure_client_profile(config: &rustls::ClientConfig, profile: Profile) -> Result<(), TlsError>;
pub fn ensure_server_profile(config: &rustls::ServerConfig, profile: Profile) -> Result<(), TlsError>;

/// Install the External provider as the process default, so a library that builds its own
/// config from the default cannot offer a classical-only group or TLS 1.2 cipher suites.
/// Idempotent. Fails with `ForeignProcessDefault` when another provider is already installed
/// and it is not one of the two profile providers.
pub fn install_process_default() -> Result<(), TlsError>;

/// After a handshake: TLS 1.3 and a group from the profile.
pub fn ensure_negotiated(connection: &rustls::CommonState, profile: Profile) -> Result<(), TlsError>;
```

- `ensure_*_profile` read `config.crypto_provider()` [U], compare `kx_groups.iter().map(|g| g.name())` with `profile.key_exchange_groups()`, and require every suite to match `rustls::SupportedCipherSuite::Tls13(_)`.
- `install_process_default` calls `(*Profile::External.provider()?).clone().install_default()`. On `Err(_)` it reads `CryptoProvider::get_default()` and applies the same group and suite test against either profile; on mismatch it returns `ForeignProcessDefault`. After a successful install it reads `get_default()` back and applies the test again (master plan 2a D3).
- `ensure_negotiated` returns `HandshakeIncomplete` when `connection.is_handshaking()`, `NotTls13` unless `protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)`, and `WrongGroup` unless `negotiated_key_exchange_group().map(|g| g.name())` is in the profile's list. There is no struct of handshake facts; the function returns `()`.

### Invariants (write these into `ARCHITECTURE.md` and enforce them in code)

- Every config this crate returns is TLS 1.3 only, by protocol version and by provider contents.
- `Chio`: one group (`MLKEM1024`), one suite, ML-DSA-87 for every certificate signature in the chain and for CertificateVerify, and an ML-DSA-87 private key. There is no fallback group and no second key share.
- `External`: two hybrid groups and nothing else. A peer that offers only `X25519`, `secp256r1` or `secp384r1` fails the handshake.
- No function takes a flag, an environment variable or a list that widens a profile. There is no exception list.
- Certificate verification cannot be turned off. No function accepts a verifier from the caller.
- Changing the Chio group later is a change to the one `kx_groups` line and the one `key_exchange_groups` arm (owner decision 1).

## 4. Plan corrections that apply

- Section 12, `ws4-transport-identity.md` row: no `classical_exceptions`, no `HandshakeFacts`, `External` groups cut to two, pins are SHA-256, two-tier PKI. This card's API has none of the removed items.
- Section 5.4: "`chio-tls` is the only place a TLS config is built."
- Section 2, decision 1: Chio-to-Chio key exchange is pure `MLKEM1024`.
- Section 2a D3: "`chio-tls` asserts at startup that the provider and key-exchange groups are the expected ones." That is `install_process_default` plus the `ensure_*` functions.
- Section 2a D1: sqlx is a boundary and is not given a `chio-tls` config. Nothing here is for sqlx.
- Section 5.3 and 2a D2: the iroh provider is wave 4. Do not add QUIC cipher suites or an iroh function here.
- Section 8 ("Gates, WS7 only"): the constructor gate is `scripts/check-tls-constructors.py` in card A5. It already exempts any path with a `chio-tls` segment. This card adds no gate script and no allowlist row.

## 5. Dependencies and overlaps

**Must merge first:** nothing.

| File | Other card | Owner |
|---|---|---|
| `Cargo.toml` (root) | A1, A6, a7b to a7g all add or change lines | Each card owns only its own lines. a7a merges first in the TLS track; the rest rebase. |
| `supply-chain/config.toml` | A6, A8e and a7b to a7g change other blocks | Same rule. |
| `Cargo.lock` | every card that changes a dependency | Regenerated by the build lane at each merge. |
| `scripts/tls-constructors-allowlist.tsv` | A5 owns it | Not touched here. In report mode the new crate adds no rows (exempt). |

## 6. Must not change

- Any existing crate's source. No call site moves to `chio-tls` on this branch.
- `third_party/aws-lc-rs-chio` and the `[patch.crates-io]` line for it (`Cargo.toml:266` [V]).
- `deny.toml`, the workflows under `.github/workflows/`, and every script under `scripts/`.
- The workspace `reqwest`, `tokio-rustls`, `webpki` and `sqlx` lines.

## 7. Tests

No test is deleted. No `unwrap` or `expect` anywhere, tests included (workspace clippy denies both [V]); tests return `Result<(), Box<dyn std::error::Error>>`. No bare `assert!(x.is_err())`: `scripts/check-negative-assertions.py` forbids new ones under `crates/security/` [V]. Match the variant.

Helpers in `crates/security/chio-tls/src/tests/support.rs`:

- `ml_dsa_root_and_leaf(names: &[&str]) -> TestResult<TestChain>`: an `rcgen` root (`KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)`, `IsCa::Ca(BasicConstraints::Constrained(0))`, `params.self_signed(&key)`) and a leaf signed with `params.signed_by(&leaf_key, &Issuer::from_params(&root_params, &root_key))` [D]. `TestChain { root: CertificateDer<'static>, leaf: CertificateDer<'static>, key: PrivateKeyDer<'static> }`.
- `p384_root_and_leaf(names)`: the same with `rcgen::PKCS_ECDSA_P384_SHA384`.
- `handshake(client: rustls::ClientConfig, server: rustls::ServerConfig, name: &str) -> Result<(rustls::ClientConnection, rustls::ServerConnection), rustls::Error>`: in-memory, no sockets; loop `write_tls` into a `Vec<u8>`, `read_tls` from it on the other side, `process_new_packets()?`, until neither side `is_handshaking()` and neither `wants_write()`. Returns the first error from either side.

Unit tests, `crates/security/chio-tls/src/tests.rs` (declared `#[cfg(test)] mod tests;` in `lib.rs`):

| Test | Asserts |
|---|---|
| `chio_provider_is_mlkem1024_aes256_ml_dsa_87_only` | Group names equal `[MLKEM1024]`; one suite; `signature_verification_algorithms.mapping` has one entry with scheme `ML_DSA_87`. |
| `external_provider_is_two_hybrid_groups_and_tls13_suites` | Group names equal `[X25519MLKEM768, secp384r1MLKEM1024]`; every suite is `Tls13`. |
| `chio_handshake_negotiates_mlkem1024_and_passes_ensure_negotiated` | `handshake` succeeds; both sides pass `ensure_negotiated(.., Profile::Chio)`; client `negotiated_cipher_suite()` is `TLS13_AES_256_GCM_SHA384`. |
| `chio_server_refuses_stock_rustls_client` | Client built from `aws_lc_rs::default_provider()` trusting the same root: `handshake` returns `rustls::Error::PeerIncompatible(_)` or `rustls::Error::AlertReceived(_)`. |
| `chio_client_refuses_external_profile_server` | `public_server` with the P-384 chain against `chio_client`: same two variants. |
| `chio_server_refuses_p384_private_key` | `chio_server` with the P-384 identity returns `TlsError::Config(rustls::Error::General(_))`. |
| `chio_client_refuses_ml_dsa_65_chain` | A server built by hand on a provider with `kx_groups = [MLKEM1024]` and an `rcgen::PKCS_ML_DSA_65` chain: `handshake` returns `InvalidCertificate(_)` or `PeerIncompatible(_)` or `AlertReceived(_)`. |
| `chio_leaf_pin_accepts_the_pinned_leaf_and_refuses_a_sibling` | Two leaves under one root; the pin of the first accepts the first and returns `rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)` for the second. |
| `chio_required_client_auth_refuses_anonymous_and_accepts_ml_dsa_87` | `ClientAuth::Required`: no identity fails with `AlertReceived(_)` or `NoCertificatesPresented`; an ML-DSA-87 client identity succeeds and the server sees one peer certificate. |
| `external_handshake_negotiates_x25519mlkem768` | `public_server` (P-384 chain) and `external_client` (`web_pki_with(vec![root])`): success; `ensure_negotiated(.., Profile::External)` passes; group name is `X25519MLKEM768`. |
| `external_client_refuses_classical_only_server` | Server on a provider with `kx_groups = [X25519, SECP384R1]`: `PeerIncompatible(_)` or `AlertReceived(_)`. |
| `public_server_refuses_classical_only_client` | The mirror case. |
| `ensure_client_profile_refuses_a_stock_config` | A config built from `default_provider()` returns `TlsError::ProfileMismatch { expected: Profile::Chio }` and the same for `External`. |
| `ensure_negotiated_refuses_the_other_profile` | A finished External handshake checked against `Profile::Chio` returns `TlsError::WrongGroup { .. }`. |
| `empty_inputs_are_refused` | `Identity::new(vec![], key)` is `EmptyChain`; 17 certificates is `ChainTooLong { found: 17, limit: 16 }`; `ChioTrust::from_roots(vec![])` is `EmptyTrust`; `ClientAuth::Required(vec![])` is `EmptyTrust`; a root of four junk bytes is `InvalidRoot(_)`. |
| `provider_parts_refuse_a_leaf_pin` | `chio_provider_parts` on a pinned trust is `PinUnsupported`; without a pin it returns the Chio provider and the same roots. |
| `external_provider_parts_end_with_the_operator_roots` | The last element of `roots` is the extra root; the length is the Mozilla count plus one. |
| `identity_debug_does_not_print_key_bytes` | `format!("{identity:?}")` does not contain the hex of the first 8 key bytes. |

Integration tests, one process each because the default provider is process-wide:

| File | Test | Asserts |
|---|---|---|
| `crates/security/chio-tls/src/tests.rs` | `chio_server_moves_x25519_first_client_to_mlkem1024_by_hello_retry` | A client whose provider lists `kx_groups = [X25519, MLKEM1024]` (built in the test from `aws_lc_rs::default_provider()` with that group list, TLS 1.3 only, trusting the fixture root) connects to a `chio_server`. The handshake completes after a HelloRetryRequest, and on both sides `negotiated_key_exchange_group()` is `MLKEM1024`; `ensure_negotiated(server, Profile::Chio)` is `Ok`. |
| `crates/security/chio-tls/src/tests.rs` | `chio_server_refuses_x25519_only_client` | The same client with `kx_groups = [X25519]`: the handshake fails; the server error is `rustls::Error::PeerIncompatible(_)` or the client sees `AlertReceived(HandshakeFailure)`. Match the variant. |
| `crates/security/chio-tls/tests/process_default.rs` | `install_process_default_is_idempotent_and_installs_external` | Two calls return `Ok`; `CryptoProvider::get_default()` has the two hybrid groups. |
| `crates/security/chio-tls/tests/foreign_default.rs` | `install_process_default_refuses_a_stock_default` | After `aws_lc_rs::default_provider().install_default()`, the call returns `TlsError::ForeignProcessDefault`. |

## 8. Acceptance evidence

Run from the arc repo root on the build host, on `pq/a7a`.

1. Lock:
   ```
   cargo update -p rustls --precise 0.23.49
   cargo update -p rcgen@0.14.8 --precise 0.14.12
   cargo tree -i aws-lc-rs --depth 0
   ```
   The last command must print exactly one `aws-lc-rs v1.18.1` line that names `third_party/aws-lc-rs-chio`.
2. `cargo check -p chio-tls --all-targets` must end with `Finished`.
3. `cargo test -p chio-tls` must end with `test result: ok` for the unit binary and for each of the two integration binaries, `0 failed` in each, and 18 unit tests run.
4. `cargo clippy -p chio-tls --all-targets -- -D warnings` must end with `Finished`.
5. No `ring` in the crate's graph:
   ```
   cargo tree -p chio-tls -e normal,dev -i ring
   ```
   Must fail with a message that the package ID specification `ring` did not match any packages, or print nothing.
6. No widening knob and no stock constructor:
   ```
   git grep -nE 'classical_exceptions|HandshakeFacts|with_safe_default_protocol_versions|(Client|Server)Config::builder\(\)|WebPki(Server|Client)Verifier::builder\(|std::env|danger_accept' HEAD -- crates/security/chio-tls
   ```
   Must print nothing.
7. One `.dangerous()` call:
   ```
   git grep -c '\.dangerous()' HEAD -- crates/security/chio-tls/src
   ```
   Must print exactly `crates/security/chio-tls/src/client.rs:1`.
8. `python3 scripts/check-negative-assertions.py` and `python3 scripts/check-cargo-vet-exemptions.py` (with the arguments CI passes) must exit 0. `scripts/check-http-egress-contract.sh` must exit 0.
9. `python3 scripts/check-architecture-docs.py` (with the base ref CI passes) must exit 0.
10. No em dash: `git grep -n $'\xe2\x80\x94' HEAD -- crates/security/chio-tls` must print nothing.
11. `git diff --name-only main...HEAD` must list only `Cargo.toml`, `Cargo.lock`, `supply-chain/config.toml` and paths under `crates/security/chio-tls/`.

## 9. Unverified

- **[U]** A0 experiments 6, 7 and 8 ran on the build host and confirmed (master plan 2a). One behaviour was not run: the HelloRetryRequest path when a client offers `X25519` first and `MLKEM1024` second to a `Profile::Chio` server. The two tests `chio_server_moves_x25519_first_client_to_mlkem1024_by_hello_retry` and `chio_server_refuses_x25519_only_client` in section 7 cover it; if the first fails, stop and report to the plan steward.
- **[U]** `ClientConfig::crypto_provider()` and `ServerConfig::crypto_provider()` return `&Arc<CryptoProvider>` in rustls 0.23.49. If they do not exist, `ensure_*_profile` cannot read the provider back; in that case each constructor checks the provider it is about to use, and the two public `ensure_*_profile` functions are dropped, with their two tests.
- **[U]** `webpki_root_certs::TLS_SERVER_ROOT_CERTS` is the constant's name in `webpki-root-certs` 1.0.6 (the version in the lock [V]).
- **[U]** `rustls::server::VerifierBuilderError` is the public path of the verifier builder's error type.
- **[D]** The rustls, rcgen and pki-types signatures in this card were read on docs.rs and in the published sources, not compiled. Assumptions 5, 6 and 7 in `ASSUMPTIONS.md` (vendored aws-lc-rs 1.18.1 with rustls 0.23.49; seed-only PKCS#8 ML-DSA keys load; a pure `MLKEM1024` handshake with ML-DSA-87 CertificateVerify completes) were shown by A0 in a scratch crate, not in this crate.
- **[U]** `rcgen` needs the `aws_lc_rs_unstable` feature for `PKCS_ML_DSA_87` and `PKCS_ML_DSA_65`. A0 built with it; whether it is required was not checked.
- **[U]** The exact `rustls::Error` variant each refused handshake returns. The tests accept the small set named in section 7; A0 saw `PeerIncompatible(NoKxGroupsInCommon)` on the server and a `handshake_failure` alert on the client.
- **[U]** The in-memory `handshake` helper sees the server's error before the client's alert, or the reverse, depending on pump order. The tests accept either.
- **[U]** Whether `scripts/check-cargo-vet-exemptions.py` treats a changed `version` in an existing block as net-new. If it does, the build lane records the two bumps the way the last rustls bump was recorded.
- **[U]** `cargo update -p rustls --precise 0.23.49` also moved `itertools` in two lock entries in A0. Not re-checked.
- **[U]** `.github/workflows/security-nextest-advisory.yml:67` lists security crates by name [V]; whether the new crate should be added there is left to WS7.
- **[U]** Whether a browser-facing `public_server` should refuse a leaf key that is not P-384 (register row 12). This card does not check the key type of an External identity; the `chio-pki` card issues P-384 for that case.
- **[U]** The Mozilla root set replaces the operating-system trust store that reqwest's default verifier reads today. That is a behaviour change for operators who rely on a locally installed corporate root; they pass it as an extra root. Reported to the plan steward as a question.
