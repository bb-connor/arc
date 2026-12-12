# A7c: every TLS listener is built through `chio-tls`

Master plan: section 5.4, section 6 item A7 ("every client and server switched in one merge"), section 7 rows 12 and 13. Size M. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[A0]** `a0-results.md` rows 6 to 8; **[D]** library docs, not compiled; **[U]** not verified (section 9).

Third card of the TLS track. The split is in `a7a-chio-tls.md`. **This card, a7d, a7e, a7f and a7h land on main in one merge**: after this card a Chio listener speaks only `MLKEM1024` with an ML-DSA-87 certificate, and no unconverted client can reach it.

## 1. Goal

The two server-side TLS builders outside the secret broker, `chio-http-serve` and `chio-finding-hosted-edge`, build their rustls configuration only through `chio-tls`. A listener served by `chio-http-serve` has an explicit profile: `chio` (the default) for links between Chio processes, or `public` for browsers and third parties. The hosted edge is always `public`. No listener can negotiate TLS 1.2 or a classical-only group.

## 2. Branch

`pq/a7c`, from arc `main` after `pq/a7a` and `pq/a7b` have merged. Not merged alone: it is one of the five branches of the joint merge (a7c, a7d, a7e, a7f, a7h). The build lane integrates the five on `pq/a7-joint` and runs each card's section 8 there.

## 3. Files and crates

### crates/protocol/chio-http-serve

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }` under `[dependencies]`. Under `[dev-dependencies]` delete `rcgen = "0.13.2"` (line 27 [V]) and add `chio-pki = { workspace = true, features = ["test-fixtures"] }`. Keep `rustls` and `tokio-rustls`. |
| `src/transport.rs` | See below. |
| `src/lib.rs` | Add `ListenerProfile` to the `transport` re-export list (lines 37 to 59 [V]). |
| `src/private_pem.rs` | Test `accepted_der_has_wiping_ownership_and_every_extra_block_is_refused` (line 96 [V]): take the key PEM from `chio_pki::fixtures::chio_fixture(&["localhost"])?.leaf_key_pem` in place of `rcgen::generate_simple_self_signed` (line 98 [V]). The parser itself does not change; it still accepts the three PEM labels, and the profile's key provider refuses a key of the wrong type. |
| `src/transport_tests.rs` | Rewritten fixtures and new tests; section 7. |

`src/transport.rs` changes:

```rust
/// Which peers a TLS listener serves. There is no mixed mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ListenerProfile {
    /// Other Chio processes: TLS 1.3, MLKEM1024, ML-DSA-87 certificate.
    #[default]
    Chio,
    /// Browsers and third parties: TLS 1.3, X25519MLKEM768 or SECP384R1MLKEM1024, WebPKI certificate.
    Public,
}

#[derive(Clone, Debug, Default)]
pub struct ServerTransportConfig {
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub allow_plaintext: bool,
    pub tls_profile: ListenerProfile,
}
```

- `TransportError` (lines 29 to 45 [V]): add `#[error("TLS configuration was refused by the transport profile")] Profile(#[from] chio_tls::TlsError)`. Keep `Tls(#[from] rustls::Error)` only if another use of it remains after the edit; otherwise delete the variant.
- `PreparedServerTransport::from_pem` (lines 67 to 96 [V]) becomes `pub fn from_pem(profile: ListenerProfile, certificate: &[u8], private_key: &[u8]) -> Result<Self, TransportError>`. The size checks, the PEM parsing, the 16-certificate limit and the `private_pem::private_key` call stay. Lines 79 to 92 (the `rustls::ServerConfig::builder_with_provider(..)` chain and the ALPN line) are replaced by:
  ```rust
  let identity = chio_tls::Identity::new(
      certificates,
      std::mem::replace(&mut *key, PrivateKeyDer::Pkcs8(Vec::new().into())),
  )?;
  let config = match profile {
      ListenerProfile::Chio => chio_tls::chio_server(identity, chio_tls::ClientAuth::None, &[b"http/1.1"])?,
      ListenerProfile::Public => chio_tls::public_server(identity, chio_tls::ClientAuth::None, &[b"http/1.1"])?,
  };
  ```
  Keep the comment about wiping custody above the `mem::replace`. Store the profile next to the acceptor: `acceptor: Option<(TlsAcceptor, chio_tls::Profile)>` in `PreparedServerTransport` and in `TransportListener`.
- `TransportIo::poll_stream` (lines 158 to 178 [V]): in the `Ok(Ok(stream))` arm, before storing `Connection::Tls`, call `chio_tls::ensure_negotiated(stream.get_ref().1, profile)`; on error return `Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)))` and leave the state `Closed`. `Connection::Handshake` therefore carries the profile: `Handshake(Pin<Box<..>>, chio_tls::Profile)`.
- `validate` (lines 48 to 57 [V]) is unchanged: the profile has no effect without a certificate.

### crates/platform/chio-control-plane

| Path | Change |
|---|---|
| `Cargo.toml` | Under `[dev-dependencies]` add `chio-tls = { workspace = true }` and `chio-pki = { workspace = true, features = ["test-fixtures"] }`. **Do not delete `rcgen = "0.13"` (line 134 [V]) here**: `src/attestation/tests.rs:11` still uses it [V]; a7g owns that line. |
| `src/server_transport.rs` | `prepare` (lines 7 to 21 [V]): pass `config.tls_profile` as the first argument of `PreparedServerTransport::from_pem`. Tests at lines 84 and 122 [V]: build the identity with `chio_pki::fixtures::chio_fixture(&["localhost"])`, write `leaf_pem` followed by `root_pem` as the certificate file and `leaf_key_pem` as the key; add `tls_profile: Default::default()` to the two struct literals (lines 90 and 129 [V]; line 143 uses `..config.clone()` and needs nothing). |
| `src/trust_control/service_runtime/init/tests.rs` | Test `trust_transport_serves_authenticated_requests_over_tls` (line 30 [V]): fixture as above; struct literal at line 50 gains `tls_profile: Default::default()`; the client at lines 58 to 63 becomes `reqwest::Client::builder().no_proxy().tls_backend_preconfigured(chio_tls::chio_client(&chio_tls::ChioTrust::from_roots(vec![fixture.root_der.clone()])?, None, &[b"http/1.1"])?).build()?`. |

Every other construction of `ServerTransportConfig` in this crate is `transport: Default::default()` [V, 16 sites] and compiles unchanged.

### crates/products/chio-api-protect

| Path | Change |
|---|---|
| `Cargo.toml` | Under `[dev-dependencies]` delete `rcgen = "0.13.2"` (line 47 [V]); add `chio-tls = { workspace = true }` and `chio-pki = { workspace = true, features = ["test-fixtures"] }`. |
| `src/proxy/state/tests/proxy_builder.rs` | Test `protect_transport_serves_over_tls` (line 29 [V]): same three edits as the control-plane test (fixture, `tls_profile` in the literal at line 44, preconfigured client at lines 54 to 59). |

### crates/protocol/chio-mcp-remote

| Path | Change |
|---|---|
| `Cargo.toml` | Under `[dev-dependencies]` delete `rcgen = "0.13.2"` (line 61 [V]); add `chio-tls` and `chio-pki` with `test-fixtures` as above. |
| `src/remote_mcp/tests/revocation_transport.rs` | Test `mcp_transport_serves_admin_over_tls` (line 201 [V]): same three edits (literal at line 220, client at lines 226 to 231). |

### crates/products/chio-cli

| Path | Change |
|---|---|
| `src/cli/types.rs` | `ServerTransportArgs` (lines 1220 to 1231 [V]) gains `/// Who connects: other Chio processes (chio) or browsers and third parties (public).` `#[arg(long, value_enum, default_value_t = TlsProfileArg::Chio, requires = "tls_cert")] tls_profile: TlsProfileArg`. Add `#[derive(Clone, Copy, Debug, clap::ValueEnum)] pub(crate) enum TlsProfileArg { Chio, Public }`. The `From` impl (lines 1233 to 1241 [V]) maps it to `chio_http_serve::ListenerProfile`. Change the doc comment on `tls_cert` from "for the public TLS listener" to "for the TLS listener". |
| `src/main_tests_parsing.rs` | Lines 70 to 72 [V] keep passing. Add the test in section 7. |

`src/cli/runtime.rs` passes `ServerTransportConfig` through by value (lines 469, 574, 593, 1242, 1476 [V]) and does not change.

### crates/platform/chio-finding-hosted-edge

The hosted edge is a public endpoint (`public_endpoint`, optional client CA) [V]. It is always the `External` profile.

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }`. Under `[dev-dependencies]` replace `rcgen = "0.13"` (line 43 [V]) with `rcgen = { workspace = true }`. Keep `x509-parser`, `rustls`, `webpki`. |
| `src/tls.rs` | Lines 167 to 197 [V] (provider, builder, client verifier, `with_single_cert`, ALPN) are replaced by one call: `chio_tls::public_server(chio_tls::Identity::new(certificates, private_key)?, client_auth, &[b"h2", b"http/1.1"])`, where `client_auth` is `ClientAuth::None` without a client CA, `ClientAuth::Required(client_certificates)` when `config.require_client_certificate`, and `ClientAuth::Optional(client_certificates)` otherwise. Map every `chio_tls::TlsError` to `HostedEdgeError::Configuration`. The 32-certificate limit at line 154 becomes 16 (`Identity::MAX_CHAIN`). The 64-certificate client CA limit stays. Remove the now unused imports (`WebPkiClientVerifier`, `RootCertStore`). |
| `src/tls.rs`, `validate_server_chain` | Line 249 [V]: delete `|| leaf.verify_signature(None).is_err()`; keep `leaf.subject() != leaf.issuer()`. The call needs x509-parser's `verify` feature, which is `ring` [D]; the certificate is the operator's own and becomes its own trust anchor four lines later. Line 271 [V]: replace `webpki::ALL_VERIFICATION_ALGS` with `chio_tls::Profile::External.provider().map_err(|_| HostedEdgeError::Configuration)?.signature_verification_algorithms.all`. |
| `src/tls.rs`, tests (from line 370 [V]) | Port the helpers to rcgen 0.14: `generate_simple_self_signed` stays; in `write_ca_chain_material` (lines 415 to 456 [V]) `signed_by(&key, &issuer_cert, &issuer_key)` becomes `signed_by(&key, &rcgen::Issuer::from_params(&issuer_params, &issuer_key))` [D], and each `KeyPair::generate()` becomes `KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)`. Replace each bare `assert!(x.is_err())` you touch with a match on `HostedEdgeError::Configuration`. |
| `ARCHITECTURE.md` | Line 75 [V] area: say the server configuration comes from `chio_tls::public_server` and state the two groups. |

### Deployment and docs

| Path | Change |
|---|---|
| `deploy/cognition-market/kubernetes.yaml.template` | After `ssl_protocols TLSv1.3;` (line 19 [V]) add `ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;`. Add a comment line above it: the proxy image must be built against OpenSSL 3.5 or later. |
| `deploy/docker/chio-trust-serve.sh` | Lines 45 to 48 [V]: when `CHIO_TLS_PROFILE` is set, append `--tls-profile "$CHIO_TLS_PROFILE"`; refuse any value other than `chio` or `public`. Update the header comment at lines 11 to 12. |
| `docs/security/http-transport.md` | Rewrite the flag list (line 6 [V]) and the profile paragraph (line 34 [V]): two profiles, their groups and certificate types, the default, `chio pki issue-leaf` for the `chio` profile, a public CA certificate with a P-384 key (`chio pki public-csr`) for `public`, no TLS 1.2, no classical-only group, and no flag that widens either. |

## 4. Plan corrections that apply

- Section 5.4: `Profile::Chio` and `Profile::External`; "A gate fails the build on any other constructor."
- Section 2, decision 1: pure `MLKEM1024` between Chio processes.
- Section 12, `ws4-transport-identity.md` row: no `classical_exceptions`, no `HandshakeFacts`, `External` groups cut to two.
- Section 7 row 12 (P-384 leaf keys on browser-facing listeners) and row 13 (hybrid groups offered to third parties) are the registered boundaries the `public` profile uses.
- Section 6: lands before the cutover. Do not add `KeyId`, `did:chio` or any ML-DSA signing type to these crates.

## 5. Dependencies and overlaps

**Must merge first:** `a7a-chio-tls.md`, `a7b-chio-pki.md`. **Same merge:** a7d, a7e, a7f, a7h.

| File | Other card | Owner |
|---|---|---|
| `crates/platform/chio-control-plane/Cargo.toml` | a7h (ureq line 92, `chio-tls` dependency), a7g (`rcgen` line 134), A1 (pq feature text) | a7c owns the two added dev-dependency lines only. |
| `crates/products/chio-api-protect/Cargo.toml`, `crates/protocol/chio-mcp-remote/Cargo.toml` | a8b touches no manifest; A1 may | a7c owns the dev-dependency edits. |
| `crates/protocol/chio-mcp-remote/src/remote_mcp/tests/revocation_transport.rs` | none | a7c. |
| `crates/products/chio-cli/src/cli/types.rs` | a7b (`PkiCommands`), a7h (`control_tls_root`) | a7c owns `ServerTransportArgs`, `TlsProfileArg` and the `From` impl. |
| `crates/products/chio-cli/src/main_tests_parsing.rs` | a7b, a7h add other tests | Different tests. |
| `crates/platform/chio-control-plane/src/trust_control/service_runtime/init/tests.rs` | a7e lists this file's reqwest constructor as test code it does not touch | a7c. |
| `scripts/tls-constructors-allowlist.tsv` | A5 | Not touched. In report mode the gate prints `stale` lines for the constructors this card removes; that is expected until wave 8. |

## 6. Must not change

- `ServerTransportConfig::validate` and the plaintext rules: loopback plaintext stays allowed, public plaintext needs `--allow-plaintext`.
- The private-file custody checks in `server_transport.rs` and `read_regular` in the hosted edge.
- The handshake timeout, the connection cap, graceful shutdown, and HTTP/1.1-only ALPN in `chio-http-serve`.
- Hot reload and last-known-good behaviour in `HostedTlsState`.
- Client certificate authentication is not added to `chio-http-serve`.
- Bearer tokens, DPoP and every HTTP route.
- `crates/security/chio-secret-broker` (a7d) and every client crate (a7e, a7f, a7h).

## 7. Tests

No test is deleted. `crates/platform/chio-control-plane` forbids new bare `assert!(x.is_err())` [V]; match variants there. Tests return `Result`; no `unwrap` or `expect`.

`crates/protocol/chio-http-serve/src/transport_tests.rs`: replace `identity()` (line 28 [V]) with `chio_pki::fixtures::chio_fixture(&["localhost"])`, and `connector(..)` (line 34 [V]) with a helper that wraps `chio_tls::chio_client(&ChioTrust::from_roots(vec![root])?, None, &[b"http/1.1"])` in `tokio_rustls::TlsConnector::from(Arc::new(..))`. The four existing tests keep their names and assertions, with `ListenerProfile::Chio` passed to `from_pem`; for the untrusted case in `tls_preserves_peer_and_refuses_plaintext_untrusted_and_wrong_name` trust the root of a second, unrelated fixture. Add:

| Test | Asserts |
|---|---|
| `chio_listener_negotiates_mlkem1024` | After a request, the client connection's `negotiated_key_exchange_group()` name is `NamedGroup::MLKEM1024`. |
| `chio_listener_refuses_stock_rustls_client` | A connector built from `rustls::crypto::aws_lc_rs::default_provider()` that trusts the fixture root fails to connect. Assert `request(..).await.is_err()` and that a following Chio-profile request still returns `200 OK`. |
| `chio_listener_refuses_a_p384_identity` | `PreparedServerTransport::from_pem(ListenerProfile::Chio, ..)` with `external_fixture` material returns `TransportError::Profile(chio_tls::TlsError::Config(_))`. |
| `public_listener_negotiates_a_hybrid_group_and_refuses_classical_only` | `ListenerProfile::Public` with `external_fixture`; a client from `chio_tls::external_client(&ExternalTrust::web_pki_with(vec![root])?, ..)` gets `200 OK` on `X25519MLKEM768`; a client restricted to `[X25519]` fails. |
| `public_listener_refuses_chio_profile_client` | A `chio_client` against the public listener fails. |

`crates/products/chio-cli/src/main_tests_parsing.rs`:

| Test | Asserts |
|---|---|
| `server_transport_profile_defaults_to_chio_and_parses_public` | With `--tls-cert c --tls-key k` the converted config has `ListenerProfile::Chio`; adding `--tls-profile public` gives `Public`; `--tls-profile public` without `--tls-cert` is a clap error. |

`crates/platform/chio-finding-hosted-edge/src/tls.rs` tests: existing tests keep their names. Add:

| Test | Asserts |
|---|---|
| `loaded_server_config_is_the_external_profile` | `chio_tls::ensure_server_profile(&state.server_config(), chio_tls::Profile::External)` is `Ok`. |
| `required_client_certificate_refuses_anonymous_client` | With a client CA and `require_client_certificate: true`, an in-memory handshake from `external_client` without an identity fails; with a client leaf under that CA it succeeds. |

The three TLS tests in control-plane, api-protect and mcp-remote keep their names and must pass with the Chio fixture and the preconfigured client.

## 8. Acceptance evidence

Run from the arc repo root on the build host, on `pq/a7-joint` (this card with a7d, a7e, a7f, a7h).

1. `cargo check -p chio-http-serve -p chio-finding-hosted-edge -p chio-control-plane -p chio-api-protect -p chio-mcp-remote -p chio-cli --all-targets` must end with `Finished`.
2. ```
   cargo test -p chio-http-serve
   cargo test -p chio-finding-hosted-edge --lib tls
   cargo test -p chio-control-plane --lib server_transport
   cargo test -p chio-control-plane --lib trust_transport_serves_authenticated_requests_over_tls
   cargo test -p chio-api-protect --lib protect_transport_serves_over_tls
   cargo test -p chio-mcp-remote --lib mcp_transport_serves_admin_over_tls
   cargo test -p chio-cli --lib server_transport_profile
   ```
   Each must end with `test result: ok` and `0 failed`.
3. No server-side constructor outside `chio-tls`:
   ```
   git grep -nE 'ServerConfig::builder|WebPkiClientVerifier::builder|default_provider\(\)|with_safe_default_protocol_versions' HEAD -- crates/protocol/chio-http-serve/src crates/platform/chio-finding-hosted-edge/src
   ```
   Must print only lines in `crates/protocol/chio-http-serve/src/transport_tests.rs` (the stock-client negative tests).
4. `git grep -n 'rcgen' HEAD -- crates/protocol/chio-http-serve crates/products/chio-api-protect crates/protocol/chio-mcp-remote` must print nothing.
5. `git grep -n 'verify_signature\|ALL_VERIFICATION_ALGS' HEAD -- crates/platform/chio-finding-hosted-edge/src` must print nothing.
6. `git grep -n 'ssl_ecdh_curve' HEAD -- deploy/cognition-market/kubernetes.yaml.template` must print one line that names both groups.
7. `python3 scripts/check-negative-assertions.py` and `scripts/check-http-egress-contract.sh` must exit 0.
8. `python3 -I scripts/check-tls-constructors.py --mode report` (from A5) must exit 0; any line it prints for the files above must be `stale`, never `new`.
9. No em dash in the touched docs: `git grep -n $'\xe2\x80\x94' HEAD -- docs/security/http-transport.md deploy/docker/chio-trust-serve.sh` must print nothing.

## 9. Unverified

- **Provisional.** Master plan section 2a rules that A0 experiments 6, 7 and 8 (ML-DSA-87 certificate issue and load, the `MLKEM1024` handshake, the reqwest and ureq 3 hooks) are provisional until the build lane runs them, although `a0-results.md` records a spike for each. Every step in this card tagged [A0] for those rows is provisional in the same sense: if the build lane's run differs, stop and report to the plan steward before changing the design.
- **[U]** `tokio_rustls::server::TlsStream::get_ref()` returns `(&IO, &ServerConnection)` and `&ServerConnection` coerces to `&rustls::CommonState` for `ensure_negotiated`. If the coercion needs help, write `&**connection` or take the group from the connection directly.
- **[U]** reqwest 0.13.2 has `ClientBuilder::tls_backend_preconfigured`; A0 states the API is the same as 0.13.5, where it was run. If the name is missing in 0.13.2, the build lane raises the workspace `reqwest` line to 0.13.5 (a7e owns that line).
- **[U]** reqwest sets no ALPN on a preconfigured config [A0]; the tests pass `http/1.1` explicitly.
- **[U]** `leaf.verify_signature` in the hosted edge compiles today only because another workspace crate enables x509-parser's `verify` feature (`crates/trust/chio-custody-hw/Cargo.toml:80` [V]). That is inferred from the manifests, not built.
- **[U]** OpenSSL 3.5 spells the groups `X25519MLKEM768` and `SecP384r1MLKEM1024`, and the image behind `@PROXY_IMAGE@` is built against OpenSSL 3.5 or later. An older nginx fails to start on the unknown group name, which is the fail-closed outcome.
- **[U]** Which `chio` subcommands flatten `ServerTransportArgs`; all of them gain `--tls-profile` through the shared struct. `chio api protect` and `chio mcp serve-http` usually face third-party clients, so operators there will set `--tls-profile public`. The default stays `chio` on every command; reported to the plan steward.
- **[U]** Assumption 11 in `ASSUMPTIONS.md` (Go, Node and Python TLS stacks completing a Chio-profile handshake) is not tested here. An SDK that connects to a `chio` profile listener needs it; an SDK that connects to a `public` listener does not.
- **[U]** `HostedEdgeError` has no variant other than `Configuration` that fits a profile error; the card maps to `Configuration`.
