# A7f: ureq 3 in the egress contract's blocking agent, and the A2A adapter on it

Master plan: section 5.4 ("`ring` and `ureq` 2 leave the tree"), section 6 item A7, section 7 row 13. Size M to L. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[A0]** `a0-results.md` row 8; **[D]** read on docs.rs or in the published source of ureq 3.6.0 on 2026-12-11, not compiled; **[U]** not verified (section 9).

Sixth card of the TLS track. The split is in `a7a-chio-tls.md`. The ureq work is two cards: this one (the shared blocking agent and its one outside user that configures TLS) and `a7h-ureq3-direct-users.md` (crates that call ureq themselves, and the removal of ureq 2). **Both land in one merge with a7c, a7d and a7e.**

## 1. Goal

`chio-egress-contract`'s `BlockingContractAgent` runs on ureq 3.6 and always carries a TLS setting that comes from `chio-tls`: the `External` profile by default, with operator roots and an optional client identity, or the `Chio` profile when the caller asks for it. The agent no longer builds a rustls configuration, no longer uses the `ring` provider, and no longer depends on `webpki-roots`. `chio-a2a-adapter` compiles against the changed API and no longer names ureq 2.

## 2. Branch

`pq/a7f`, from arc `main` after `pq/a7a` and `pq/a7b` have merged. One of the branches of the joint merge; the build lane runs section 8 on `pq/a7-joint`.

## 3. Files and crates

**First task, before any call site is converted (ruled 2026-12-11).** A0 ran ureq 3 only with the Chio provider. Write one test and run it on the build lane first: `crates/protocol/chio-egress-contract/tests/external_profile_ureq.rs`, test `ureq_completes_an_external_profile_handshake`. It starts a local blocking rustls server built with `chio_tls::public_server` and a P-384 chain made with `rcgen` in the test, builds a `ureq::Agent` directly from `chio_tls::external_provider_parts(&ExternalTrust::web_pki_with(vec![root])?)` (`TlsConfig::builder().provider(TlsProvider::Rustls).unversioned_rustls_crypto_provider(parts.provider).root_certs(RootCerts::new_with_certs(..))`), and asserts a `200` and that the server negotiated one of `Profile::External.key_exchange_groups()`. A second case adds a client certificate against `ClientAuth::Required`. This needs only the workspace `ureq` 3 line and `chio-tls`, so do it right after the manifest edit. Run `cargo test -p chio-egress-contract --features ureq-egress --test external_profile_ureq`. If it fails or panics (see the `ALL_VERSIONS` note in section 9), stop and report to the plan steward with the output; convert nothing.

### Workspace root

| Path | Change |
|---|---|
| `Cargo.toml` | Add to `[workspace.dependencies]`: `ureq = { version = "3.6", default-features = false, features = ["rustls-no-provider", "json"] }`. The feature list has no `rustls` (that one bundles a provider and `webpki-roots`) and no `gzip` [D]. |
| `supply-chain/config.toml` | In the existing `[[exemptions.ureq]]` block with `version = "3.3.0"` (line 2997 [V]) set the version to the one the lock resolves and the criteria to `safe-to-deploy`. Do not add a block. The `2.12.1` block is deleted by a7h. |

### How ureq 3 is restricted

ureq 3 cannot take a whole `rustls::ClientConfig`. It takes a provider, root certificates and a client certificate, and it builds its own config with all protocol versions enabled [D]. The restriction therefore comes from the `chio-tls` provider, which holds only TLS 1.3 cipher suites and the profile's groups [A0]. Client certificate verification of the server uses the roots given; a SHA-256 leaf pin cannot be enforced, so `chio_tls::chio_provider_parts` refuses a pinned trust.

### crates/protocol/chio-egress-contract

| Path | Change |
|---|---|
| `Cargo.toml` | Line 23 [V]: `ureq = { workspace = true, optional = true }`. Delete `webpki-roots = { version = "0.26", optional = true }` (line 24 [V]). Add `chio-tls = { workspace = true, optional = true }` (one line shared with a7e). Feature line 35 [V] becomes `ureq-egress = ["dep:ureq", "dep:chio-tls"]`. Dev-dependencies: replace `rcgen = "0.13"` (line 42 [V]) with `chio-pki = { workspace = true, features = ["test-fixtures"] }`. |
| `src/ureq_helper.rs` | See below. |
| `src/transport_failure.rs` | `contract_refusal` takes a `&ureq::Error` (ureq 3 has no `Transport` type [D]) and still walks the `source()` chain for an `HttpEgressError`. Keep its other callers working (the reqwest path uses the same function [U]); if it is generic over `&(dyn std::error::Error + 'static)` already, only the ureq call site changes. |
| `src/lib.rs` | Re-export the new public names below next to `BlockingContractTls`. |
| `src/ureq_helper_tests.rs`, `src/ureq_tls_tests.rs`, `tests/ureq_proxy_env.rs` | Section 7. |
| `ARCHITECTURE.md` | One paragraph: the blocking agent is ureq 3 with a `chio-tls` provider; `External` by default; no caller can pass a rustls configuration. |

`src/ureq_helper.rs`, TLS types (lines 164 to 257 [V]):

```rust
/// Server trust and an optional client identity for a [`BlockingContractAgent`].
#[derive(Clone)]
pub struct BlockingContractTls { /* profile, provider, roots (DER), client chain and key (DER) */ }

impl BlockingContractTls {
    /// The External profile: Mozilla roots plus `root_ca_pems`, and `client_identity` when a
    /// server asks for a client certificate. Replaces `from_pem`.
    pub fn external(
        root_ca_pems: &[String],
        client_identity: Option<ClientIdentityPem<'_>>,
    ) -> Result<Self, InvalidTlsMaterial>;

    /// The Chio profile: only `root_ca_pems` are trusted (at least one), ML-DSA-87 only.
    pub fn chio(
        root_ca_pems: &[String],
        client_identity: Option<ClientIdentityPem<'_>>,
    ) -> Result<Self, InvalidTlsMaterial>;
}

/// The same setting as a ureq 3 TLS configuration, for crates that hold a ureq agent of their own.
pub fn ureq_tls_config(tls: &BlockingContractTls) -> ureq::tls::TlsConfig;
```

- `from_pem` is deleted, not kept as an alias.
- Both constructors parse PEM with the existing `pem_certificates` (lines 244 to 257 [V]) and `PrivateKeyDer::from_pem_slice`, taking the `pki_types` paths from `chio_tls::rustls::pki_types` (ureq 3 does not re-export rustls [U]).
- Both then call `chio_tls::external_provider_parts` or `chio_tls::chio_provider_parts` and keep the provider and roots. To keep "malformed material is refused at construction", each also builds the full client config once with `chio_tls::external_client(.., Some(identity), &[])` or `chio_tls::chio_client(..)` and discards it; any `TlsError` becomes `InvalidTlsMaterial` with the same message prefixes as today ("failed to add custom TLS root CA certificate", "failed to build mutual TLS client identity").
- `ureq_tls_config` builds:
  ```rust
  ureq::tls::TlsConfig::builder()
      .provider(ureq::tls::TlsProvider::Rustls)
      .root_certs(ureq::tls::RootCerts::new_with_certs(&roots))   // roots: Vec<ureq::tls::Certificate<'static>>, each from Certificate::from_der(der).to_owned()
      .client_cert(client)                                        // Option<ureq::tls::ClientCert>, from ClientCert::new_with_certs(&chain, PrivateKey::from_der(KeyKind::Pkcs8, der).to_owned())
      .unversioned_rustls_crypto_provider(provider.clone())
      .build()
  ```
  [D]. A client key that is not PKCS#8 is refused at construction with `InvalidTlsMaterial`.
- `BlockingContractAgent` (lines 259 to 322 [V]): the field `tls: Option<BlockingContractTls>` becomes `tls: BlockingContractTls`. `with_lookup` sets it to `BlockingContractTls::external(&[], None)`; that call's error maps to `HttpEgressError::InvalidContract(error.to_string())`. `with_tls` replaces it. There is no path with no TLS setting.

`src/ureq_helper.rs`, dispatch (lines 425 to 456 [V]):

```rust
let config = ureq::Agent::config_builder()
    .timeout_global(Some(remaining))
    .timeout_connect(Some(self.agent.timeout.min(remaining)))
    .timeout_send_request(Some(self.agent.timeout))
    .timeout_send_body(Some(self.agent.timeout))
    .timeout_recv_response(Some(self.agent.timeout))
    .timeout_recv_body(Some(self.agent.timeout))
    .max_redirects(0)
    .max_redirects_will_error(false)
    .proxy(None)
    .http_status_as_error(false)
    .tls_config(ureq_tls_config(&self.agent.tls))
    .build();
let agent = ureq::Agent::with_parts(
    config,
    ureq::unversioned::transport::DefaultConnector::new(),
    PinnedResolver { host, addresses },
);
```

- The request is an `http::Request` (use `ureq::http`): parse `self.url` with `url::Url`, append each query pair with `query_pairs_mut().append_pair`, then `ureq::http::Request::builder().method(self.method).uri(url.as_str())`, one `.header(name, value)` per header, `.body(body)` with `&[u8]` or `()`, and `agent.run(request)` [D]. A builder error maps to `HttpEgressError::InvalidUrl`.
- `open_capped_response` (lines 592 to 628 [V]) takes `Result<ureq::http::Response<ureq::Body>, ureq::Error>`. With `http_status_as_error(false)` every status arrives as `Ok`; the old `Err(ureq::Error::Status(_, response))` arm goes. Status is `response.status().as_u16()`; headers are `response.headers().iter()` with values that are valid UTF-8; the reader is `response.into_body().into_reader()` boxed into `CappedBody`. `Err(error)` goes to `transport_failure(error)`.
- `PinnedResolver` (lines 713 to 733 [V]) implements `ureq::unversioned::resolver::Resolver`:
  ```rust
  fn resolve(&self, uri: &ureq::http::Uri, _config: &ureq::config::Config, _timeout: ureq::unversioned::transport::NextTimeout)
      -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error>;
  ```
  Move the decision into an inherent method `fn answer(&self, host: &str) -> Result<Vec<SocketAddr>, HttpEgressError>` (same rule as today: only the request host, else `AuthorityDenied`). The trait method takes the host from `uri.host()`, strips brackets, calls `answer`, pushes at most 16 addresses into the array type (`self.empty()` then `push`) [D], and wraps a refusal as `ureq::Error::Io(io::Error::new(io::ErrorKind::PermissionDenied, refusal))` so `contract_refusal` still finds it.
- Everything above line 160 (lookups, flights) and `resolve_within`, `enforce_resolved_addresses`, `CappedBody`, the response types and the public request API are unchanged.

### crates/protocol/chio-a2a-adapter

| Path | Change |
|---|---|
| `Cargo.toml` | Delete `ureq = "2.10"` (line 41 [V]); the tests that call `ureq::get` move to the workspace ureq: add `ureq = { workspace = true }` under `[dev-dependencies]` only. Replace `rcgen = "0.13"` (line 40 [V]) with `rcgen = { workspace = true }`. Add dev-dependency `chio-tls = { workspace = true }`. |
| `src/auth.rs` | Lines 429 and 446 [V]: `BlockingContractTls::from_pem(..)` becomes `BlockingContractTls::external(..)`. A2A peers are third parties. Nothing else changes; `build_agent` (lines 458 to 470 [V]) keeps passing `Some`/`None` through `with_tls` only when a setting exists. |
| `src/tests/support.rs` | Lines 6 to 18 [V]: `ureq::rustls::pki_types` becomes `chio_tls::rustls::pki_types`. Line 25 [V]: delete the `install_default` call and its surrounding once-guard. Lines 616 to 650 [V]: port to rcgen 0.14 (`signed_by(&key, &rcgen::Issuer::from_params(&ca_params, &ca_key))` [D]) and generate every key with `KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)`. Lines 662 to 690 [V]: `build_test_server_tls_config` returns `Arc<chio_tls::rustls::ServerConfig>` built by `chio_tls::public_server(Identity::new(chain, key)?, ClientAuth::Required(roots), &[b"http/1.1"])`. Line 520 to 522 [V]: `ureq::rustls::{ServerConnection, StreamOwned}` become `chio_tls::rustls::..`. Any other test server in this file that builds a config with `ServerConfig::builder()` moves to `public_server` with `ClientAuth::None`. |
| `src/tests.rs` | Line 21 [V]: the `rcgen` import list follows the 0.14 names. |
| `src/tests/discovery_registry.rs`, `src/tests/kernel_receipts.rs` | Lines 734 and 692 [V]: `ureq::get(&url)...call()` in ureq 3 form (`.header` in place of `.set`; the result is ignored at both sites). |

## 4. Plan corrections that apply

- Operator roots (ruled 2026-12-11): `BlockingContractTls::external(..)` always adds `chio_tls::operator_extra_roots()?` (defined by a7e in `chio-tls`; `CHIO_TLS_EXTRA_ROOTS`) to the Mozilla roots and to the `root_ca_pems` it is given, so every ureq External client gets the operator's roots without a change at its call site; a load error is `InvalidTlsMaterial`. `BlockingContractTls::chio(..)` never adds them. Where a request fails, append `chio_tls::unknown_root_hint(..)` to the operator-facing message when it is `Some`. a7f owns the line inside `external`; a7e's functions must be on the joint branch first.
- Section 5.4: "`ring` and `ureq` 2 leave the tree." `Profile::External` groups are the two hybrids.
- Section 12, `ws4-transport-identity.md` row: no `classical_exceptions`; pins are SHA-256 (and are not available on this path at all).
- Section 2a D3: the provider is passed explicitly at every agent; the process default from a7e is the second line.

## 5. Dependencies and overlaps

**Must merge first:** `a7a-chio-tls.md`, `a7b-chio-pki.md`. **Same merge:** a7c, a7d, a7e, a7h. a7h compiles only on top of this card (it uses `ureq_tls_config` and the workspace `ureq` line).

| File | Other card | Owner |
|---|---|---|
| `Cargo.toml` (root) | all | a7f owns the `ureq` workspace line. |
| `crates/protocol/chio-egress-contract/Cargo.toml` | a7e (`chio-tls` line, `reqwest-egress` feature, two dev-dependencies) | a7f owns the `ureq`, `webpki-roots`, `rcgen` lines and the `ureq-egress` feature. One `chio-tls` line. |
| `crates/protocol/chio-egress-contract/ARCHITECTURE.md`, `src/lib.rs` | a7e adds a paragraph; a7f adds re-exports | Different lines. |
| `supply-chain/config.toml` | a7a, a7h | a7f owns the ureq 3 block; a7h deletes the ureq 2 block. |
| `scripts/http-egress-marker-allowlist.tsv` | a7h | Not touched here: `chio-egress-contract` is the contract owner and is exempt from the scan [V]. |

## 6. Must not change

- The egress contract's decisions: URL enforcement before any socket, DNS answers checked against the contract and pinned per host, redirects returned unfollowed, proxies ignored, the byte ceiling on every body, the deadline covering resolution through the last body byte.
- The public request API: `BlockingContractAgent::{new, with_lookup, with_tls, get, post, delete}`, `BlockingContractRequest`, `BlockingContractResponse`, `BlockingContractStream`, `CappedBody`, `ContractLookup`, `system_lookup`, `ClientIdentityPem`, `InvalidTlsMaterial`.
- `reqwest_helper.rs` and `operator_readiness.rs` (a7e).
- The A2A adapter's authentication negotiation, its transport configuration types and its wire behaviour.

## 7. Tests

No test is deleted. The two ureq test modules are compiled with `#[allow(clippy::expect_used, clippy::unwrap_used)]` [V]; keep their style.

`src/ureq_helper_tests.rs`: the two resolver tests at lines 54 and 62 [V] call `PinnedResolver::answer(..)` and assert `HttpEgressError::AuthorityDenied { .. }` and the pinned addresses. Any test that builds a ureq 2 response by hand uses `ureq::http::Response::builder().status(..).body(ureq::Body::builder().data(..))` [D].

`src/ureq_tls_tests.rs`: `issue_materials_naming` (lines 23 to 53 [V]) is replaced by `chio_pki::fixtures`: add a `Materials` builder that makes a P-384 root, a server leaf and a client leaf with rcgen 0.14 through a small local helper, or extend it from `external_fixture`; `server_config` (lines 61 to 91 [V]) uses `chio_tls::public_server` with `ClientAuth::Required(roots)` when `require_client`. The five existing tests keep their names, with `from_pem` replaced by `external`. Add:

| Test | Asserts |
|---|---|
| `an_external_agent_negotiates_a_hybrid_group` | The test server records `negotiated_key_exchange_group()`; it is `X25519MLKEM768`. |
| `an_external_agent_refuses_a_classical_only_server` | Server on a hand-built provider with `kx_groups = [X25519]`: the call fails, the error's source chain contains a `ureq::Error`, and the server thread saw no HTTP request. |
| `a_chio_agent_reaches_a_chio_profile_server` | `chio_pki::fixtures::chio_fixture(&["127.0.0.1"])`, server from `chio_tls::chio_server`, agent with `BlockingContractTls::chio(&[root_pem], None)`: status 204 and the server saw `MLKEM1024`. |
| `a_chio_agent_refuses_an_external_profile_server` | Same agent against the P-384 `public_server`: the call fails. |
| `an_external_agent_refuses_a_chio_profile_server` | The mirror case. |
| `chio_trust_needs_at_least_one_root` | `BlockingContractTls::chio(&[], None)` is `Err(InvalidTlsMaterial(_))`. |
| `an_agent_without_explicit_tls_is_external` | A new agent, no `with_tls`, reaches the P-384 server only when its root is a Mozilla root: against the test server it fails with a certificate error, not with a missing-provider panic. |
| `a_redirect_status_is_returned_unfollowed_over_tls` | A 302 from the server arrives as status 302 with its `location` header. |
| `an_error_status_is_returned_with_its_body` | A 500 with a body arrives as status 500 and that body (guards `http_status_as_error(false)`). |

`tests/ureq_proxy_env.rs`: `proxy_environment_variables_are_ignored` (line 12 [V]) keeps its name and must pass.

`crates/protocol/chio-a2a-adapter`: the existing mutual-TLS and discovery tests keep their names and must pass with P-384 material and `public_server`.

## 8. Acceptance evidence

Run from the arc repo root on the build host, on `pq/a7-joint`.

1. `cargo check -p chio-egress-contract --all-features --all-targets` and `cargo check -p chio-a2a-adapter --all-targets` must end with `Finished`.
2. `cargo test -p chio-egress-contract --all-features` and `cargo test -p chio-a2a-adapter` must end with `test result: ok`, `0 failed` in every binary. No test may end with a panic that names "all TLS versions" or "No CryptoProvider".
3. ```
   git grep -nE 'ureq::rustls|crypto::ring|webpki_roots|AgentBuilder|from_pem\(|with_safe_default_protocol_versions|ClientConfig::builder' HEAD -- crates/protocol/chio-egress-contract/src/ureq_helper.rs crates/protocol/chio-a2a-adapter/src
   ```
   Must print nothing. (`from_pem_slice` does not match `from_pem\(`.)
4. `git grep -nE '^ureq|webpki-roots|^rcgen = "0\.13' HEAD -- crates/protocol/chio-egress-contract/Cargo.toml crates/protocol/chio-a2a-adapter/Cargo.toml` must print only `ureq = { workspace = true, .. }` lines.
5. `cargo tree -p chio-egress-contract --all-features -e normal -i ring` must print nothing or fail with "did not match any packages".
6. `scripts/check-http-egress-contract.sh` must exit 0.
7. Every crate that uses the blocking agent still builds: `cargo check -p chio-control-plane -p chio-a2a-adapter --all-targets` must end with `Finished` (control-plane uses the agent in `src/anchor_egress.rs` [V]).

## 9. Unverified

- **[D]** Every ureq 3 name in this card (`Agent::config_builder`, the six timeout setters, `max_redirects_will_error`, `http_status_as_error`, `proxy(None)`, `Agent::with_parts`, `unversioned::transport::DefaultConnector`, `unversioned::resolver::{Resolver, ResolvedSocketAddrs}`, `tls::{TlsConfig, TlsProvider, RootCerts, Certificate, PrivateKey, KeyKind, ClientCert}`, `unversioned_rustls_crypto_provider`, `Agent::run`, `Body::into_reader`, `Body::builder().data`) was read on docs.rs or in the 3.6.0 source and not compiled. The `unversioned` module has no semver promise; pin the lock to the 3.6 line.
- **[U]** `max_redirects_will_error(false)` exists and makes a 3xx come back as a response when `max_redirects` is 0. If it does not exist, a 3xx surfaces as a ureq error and `a_redirect_status_is_returned_unfollowed_over_tls` fails; the build lane reports it.
- **[U]** ureq builds its rustls config with `with_protocol_versions(ALL_VERSIONS)` and `expect`s success [D]. With a provider that holds only TLS 1.3 suites, rustls is expected to accept this (A0 ran ureq 3.6 with the restricted provider and got `200 OK`, but A0 does not state which suites that provider held). If rustls refuses, the process panics on the first HTTPS request; step 2 would show it.
- **[U]** The reader from `Body::into_reader()` is `Send + Sync + 'static`, as `CappedBody` requires. If it is not, relax `CappedBody`'s box to the bounds the reader has and check the two users of `into_body()`.
- **[U]** ureq 3 has no `ureq::rustls` re-export.
- **[U]** `ureq::Error::Io` is the variant for a resolver refusal and keeps the inner error reachable through `source()` or `get_ref()`. `contract_refusal` must find it; the existing resolver-refusal tests check that.
- **[U]** Assumption 8 in `ASSUMPTIONS.md`: A0 showed ureq 3.6 with `unversioned_rustls_crypto_provider` against an `MLKEM1024` server. The `External` provider, client certificates and `RootCerts::new_with_certs` through this path were not run.
- **[U]** `transport_failure.rs` was not read; its signature is inferred from its one call at `ureq_helper.rs:631` [V].
- **[U]** The remaining lines of `crates/protocol/chio-a2a-adapter/src/tests/support.rs` between 26 and 615 were not read; other test servers there may build rustls configs.
- **[U]** Dropping ureq's `gzip` feature: no caller was found that depends on compressed responses, but callers were not read one by one.

## Steward read (2026-12-12)

Read by the plan steward: sections 1 to 3 in part, and section 9 in full. Accepted. Recorded for the joint set: under ureq 3 a SHA-256 leaf pin cannot be enforced, and `chio_provider_parts` refuses a pinned trust, so every ureq client on the Chio profile trusts a root CA set. I checked card a7h for a ureq client that relies on a leaf pin and found none; the control client takes `--control-tls-root`. The pinned self-signed leaf from `chio pki pinned-leaf` is served only on links whose clients use rustls directly (card a7d). A later card that points a ureq client at a pinned-leaf server would be refused at configuration, not accepted.
