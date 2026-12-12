# A7c: every TLS listener is built through `chio-tls`

Master plan: section 5.4, section 6 item A7 ("every client and server switched in one merge"), section 7 rows 12 and 13. Size M. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[A0]** `a0-results.md` rows 6 to 8; **[D]** library docs, not compiled; **[U]** not verified (section 9).

Third card of the TLS track. The split is in `a7a-chio-tls.md`. **This card, a7d, a7e, a7f, a7h and a7i land on main in one merge**: after this card a Chio listener speaks only `MLKEM1024` with an ML-DSA-87 certificate, and no unconverted client can reach it.

## 1. Goal

The two server-side TLS builders outside the secret broker, `chio-http-serve` and `chio-finding-hosted-edge`, build their rustls configuration only through `chio-tls`. A listener served by `chio-http-serve` has an explicit profile: `chio` (the default) for links between Chio processes, or `public` for browsers and third parties. The hosted edge is always `public`. No listener can negotiate TLS 1.2 or a classical-only group.

## 2. Branch

`pq/a7c`, from arc `main` after `pq/a7a` and `pq/a7b` have merged. Not merged alone: it is one of the five branches of the joint merge (a7c, a7d, a7e, a7f, a7h). A sixth set of commits rides on the joint branch after this card's: `a8i-1b-mtls-listener-wiring.md` (ruled 2026-12-11), which adds a client CA option and a peer slot to the `from_pem` and `poll_stream` code this card rewrites. This card is unchanged by it; a8i-1b rebases on this card, never the reverse. The build lane integrates the five on `pq/a7-joint` and runs each card's section 8 there.

### Isolated joint validation, 00:31 ET ruling

W4D owns the stack and lockfiles. Apply `38dac448b7` to an isolated child of `359941e1b0` (common base `38d9125f71`). W4C compared all six shared paths at `58aca6fcef` plus lock reconciliation `ab644b4f7a`.

- CLI `types.rs`, `dispatch/mod.rs`, `main.rs` and `docs/security/http-transport.md` match independent three-way merges. Preserve the global control root, explicit listener profiles and refusal of public-profile control HTTPS.
- Removing only `control_tls_root_is_a_global_argument` from the joint parser reproduces the complete server parser file, including all six profile tests and helpers. The control test matches the other parent byte-for-byte.
- The control-plane manifest matches `359941e1b0`. Retain one dev `chio-pki` fixtures entry, normal `chio-tls` and workspace `ureq`. A textual merge alone duplicates the fixtures key. Root and both Docker locks now each contain only `ureq` 3.6.0 and `rustls` 0.23.49 for those names.

Static reconciliation passed. Require A8I-1a prerequisites and A8I-1b wiring, joint parser and listener tests, separate `control_tls`, `control_tls_external` and `control_tls_second_value` test processes and all joint gates before landing. No separate A7C merge.

## 3. Files and crates

### crates/protocol/chio-http-serve

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }` under `[dependencies]`. Under `[dev-dependencies]` delete `rcgen = "0.13.2"` (line 27 [V]) and add `chio-pki = { workspace = true, features = ["fixtures"] }`. Keep `rustls` and `tokio-rustls`. |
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
| `Cargo.toml` | Under `[dev-dependencies]` add `chio-tls = { workspace = true }` and `chio-pki = { workspace = true, features = ["fixtures"] }`. **Do not delete `rcgen = "0.13"` (line 134 [V]) here**: `src/attestation/tests.rs:11` still uses it [V]; a7g owns that line. |
| `src/server_transport.rs` | `prepare` (lines 7 to 21 [V]): pass `config.tls_profile` as the first argument of `PreparedServerTransport::from_pem`. Tests at lines 84 and 122 [V]: build the identity with `chio_pki::fixtures::chio_fixture(&["localhost"])`, write `leaf_pem` followed by `root_pem` as the certificate file and `leaf_key_pem` as the key; add `tls_profile: Default::default()` to the two struct literals (lines 90 and 129 [V]; line 143 uses `..config.clone()` and needs nothing). |
| `src/trust_control/service_runtime/init/tests.rs` | Test `trust_transport_serves_authenticated_requests_over_tls` (line 30 [V]): fixture as above; struct literal at line 50 gains `tls_profile: Default::default()`; the client at lines 58 to 63 becomes `reqwest::Client::builder().no_proxy().tls_backend_preconfigured(chio_tls::chio_client(&chio_tls::ChioTrust::from_roots(vec![fixture.root_der.clone()])?, None, &[b"http/1.1"])?).build()?`. |

Every other construction of `ServerTransportConfig` in this crate is `transport: Default::default()` [V, 16 sites] and compiles unchanged.

### crates/products/chio-api-protect

| Path | Change |
|---|---|
| `Cargo.toml` | Under `[dev-dependencies]` delete `rcgen = "0.13.2"` (line 47 [V]); add `chio-tls = { workspace = true }` and `chio-pki = { workspace = true, features = ["fixtures"] }`. |
| `src/proxy/state/tests/proxy_builder.rs` | Test `protect_transport_serves_over_tls` (line 29 [V]): same three edits as the control-plane test (fixture, `tls_profile` in the literal at line 44, preconfigured client at lines 54 to 59). |

### crates/protocol/chio-mcp-remote

| Path | Change |
|---|---|
| `Cargo.toml` | Under `[dev-dependencies]` delete `rcgen = "0.13.2"` (line 61 [V]); add `chio-tls` and `chio-pki` with `fixtures` as above. |
| `src/remote_mcp/tests/revocation_transport.rs` | Test `mcp_transport_serves_admin_over_tls` (line 201 [V]): same three edits (literal at line 220, client at lines 226 to 231). |

### crates/products/chio-cli

| Path | Change |
|---|---|
| `src/cli/types.rs` | `ServerTransportArgs` (lines 1220 to 1231 [V]) gains `/// Who connects: other Chio processes (chio) or browsers and third parties (public).` `#[arg(long, value_enum, requires = "tls_cert")] tls_profile: Option<TlsProfileArg>` (no clap default; the default is decided per command, below). Add `#[derive(Clone, Copy, Debug, clap::ValueEnum)] pub(crate) enum TlsProfileArg { Chio, Public }`. The `From` impl (lines 1233 to 1241 [V]) is replaced by `pub(crate) fn into_config(self, when_absent: ProfileWhenAbsent) -> Result<ServerTransportConfig, CliError>` with `pub(crate) enum ProfileWhenAbsent { Chio, Refuse }`. With `--tls-profile` given, that value is used. Without it: `Chio` yields `ListenerProfile::Chio`; `Refuse` returns an error when `tls_cert` is set, with exactly this text: `"--tls-profile is required when TLS is configured on this command. chio: admits only Chio processes (TLS 1.3, ML-KEM-1024 key exchange, ML-DSA-87 certificates). public: admits browsers and third-party clients (TLS 1.3, hybrid key exchange, a certificate from a public or operator CA)."` Without TLS configured, `Refuse` is not an error. **Ruled 2026-12-11:** `chio api protect` and `chio mcp serve-http` pass `Refuse`, because they usually face third parties and neither silent default is safe (a silent `chio` breaks third-party clients; a silent `public` weakens a Chio-to-Chio listener). `chio start` is documented as an alias of `chio api protect` (`src/cli/types.rs:968-970` [V]) and passes `Refuse` too. `chio trust serve` passes `Chio`. Those four are all the commands that flatten `ServerTransportArgs` [V: `types.rs:985` (`start`), `types/runtime.rs:747` (`mcp serve-http`), `types/runtime.rs:938` (`api protect`), `types/trust.rs:8` (`trust serve`)]. The four `transport.into()` calls become `transport.into_config(..)?`: `src/cli/dispatch/api_mcp.rs:29` (`api protect`, `Refuse`), `api_mcp.rs:157` (`mcp serve-http`, `Refuse`), `src/cli/dispatch/mod.rs:421` (`start`, `Refuse`), `src/cli/dispatch/trust.rs:70` (`trust serve`, `Chio`) [V]. The refusal happens at conversion, after parsing, so `server_transport_cli_flags_are_paired_and_explicit` (`src/main_tests_parsing.rs:654-694` [V]), which only parses, keeps passing unchanged. Change the doc comment on `tls_cert` from "for the public TLS listener" to "for the TLS listener". |
| `src/main_tests_parsing.rs` | Lines 70 to 72 [V] keep passing. Add the test in section 7. |

`src/cli/runtime.rs` passes `ServerTransportConfig` through by value (lines 469, 574, 593, 1242, 1476 [V]) and does not change.

### crates/platform/chio-finding-hosted-edge

The hosted edge is a public endpoint (`public_endpoint`, optional client CA) [V]. It is always the `External` profile.

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }`. Under `[dev-dependencies]` replace `rcgen = "0.13"` (line 43 [V]) with `rcgen = { workspace = true }`. Keep `x509-parser`, `rustls`, `webpki`. |
| `src/tls.rs` | Lines 167 to 197 [V] (provider, builder, client verifier, `with_single_cert`, ALPN) are replaced by one call: `chio_tls::public_server(chio_tls::Identity::new(certificates, private_key)?, client_auth, &[b"h2", b"http/1.1"])`, where `client_auth` is `ClientAuth::None` without a client CA, `ClientAuth::Required(client_certificates)` when `config.require_client_certificate`, and `ClientAuth::Optional(client_certificates)` otherwise. Map every `chio_tls::TlsError` to `HostedEdgeError::Configuration`. The 32-certificate limit at line 154 becomes 16 (`Identity::MAX_CHAIN`). The 64-certificate client CA limit stays. Remove the now unused imports (`WebPkiClientVerifier`, `RootCertStore`). |
| `src/tls.rs`, `validate_server_chain` | Line 249 [V]: delete `|| leaf.verify_signature(None).is_err()`; keep `leaf.subject() != leaf.issuer()`. The call needs x509-parser's `verify` feature, which is `ring` [D]; the certificate is the operator's own and becomes its own trust anchor a few lines later (`webpki::anchor_from_trusted_cert(certificates.last())`, line 260 [V]), and `verify_for_usage` (line 269 [V]) then checks the end-entity certificate's signature against that anchor's key. With one certificate the end entity and the anchor are the same certificate, so that step checks the self-signature with the certificate's own key: the deleted call is a duplicate, not the only check. A trust anchor's own signature is never checked by webpki, but that matters only for a chain of two or more, where the deleted call did not run either (`parsed.len() == 1`). This reading is from the code and from how webpki builds a path [D]; the test `self_signed_certificate_with_a_corrupted_signature_is_refused` in section 7 is the proof. **If that test fails, stop: the deleted call was the only check.** Then do not drop it. Replace it with an explicit check of the certificate's signature under its own public key through `chio_tls::Profile::External.provider()?.signature_verification_algorithms` (no `ring`, no x509-parser `verify` feature), keep the test, and report to the plan steward. Line 271 [V]: replace `webpki::ALL_VERIFICATION_ALGS` with `chio_tls::Profile::External.provider().map_err(|_| HostedEdgeError::Configuration)?.signature_verification_algorithms.all`. |
| `src/tls.rs`, tests (from line 370 [V]) | Port the helpers to rcgen 0.14: `generate_simple_self_signed` stays; in `write_ca_chain_material` (lines 415 to 456 [V]) `signed_by(&key, &issuer_cert, &issuer_key)` becomes `signed_by(&key, &rcgen::Issuer::from_params(&issuer_params, &issuer_key))` [D], and each `KeyPair::generate()` becomes `KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)`. Replace each bare `assert!(x.is_err())` you touch with a match on `HostedEdgeError::Configuration`. |
| `ARCHITECTURE.md` | Line 75 [V] area: say the server configuration comes from `chio_tls::public_server` and state the two groups. |

### Deployment and docs

| Path | Change |
|---|---|
| `deploy/cognition-market/kubernetes.yaml.template` | After `ssl_protocols TLSv1.3;` (line 19 [V]) add `ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;`. Add a comment line above it: the proxy image must be built against OpenSSL 3.5 or later. |
| `deploy/docker/chio-trust-serve.sh` | Lines 45 to 48 [V]: when `CHIO_TLS_PROFILE` is set, append `--tls-profile "$CHIO_TLS_PROFILE"`; refuse any value other than `chio` or `public`. Update the header comment at lines 11 to 12. |
| `docs/security/http-transport.md` | Rewrite the flag list (line 6 [V]) and the profile paragraph (line 34 [V]): two profiles, their groups and certificate types, the default, `chio pki issue-leaf` for the `chio` profile, a public CA certificate with a P-384 key (`chio pki public-csr`) for `public`, no TLS 1.2, no classical-only group, and no flag that widens either. |

### Our own samples that start the two commands with TLS (searched 2026-12-11)

A refusal to start must not break a sample in the tree, so the list was built by searching `deploy`, `examples`, `sdks`, `docs`, `scripts`, `tests` and `.github` on `origin/main`, each as its own folder, for `--tls-cert`, `tls_cert`, `TLS_CERT` and `CHIO_TLS_`, and reading every hit.

| File | What it does | Change in this card |
|---|---|---|
| `docs/security/http-transport.md` | Describes the listener flags for `trust serve`, `mcp serve-http`, `api protect` and `start` (lines 3 to 13 [V]); its one runnable sample is `chio trust serve` with TLS (lines 18 to 22 [V]) | Already rewritten by this card (row above). Add: the `--tls-profile` rule per command, the refusal text, and one sample each for `chio api protect .. --tls-profile public` and `chio mcp serve-http .. --tls-profile public`. The `trust serve` sample stays valid without the flag. |
| `deploy/docker/chio-trust-serve.sh`, `scripts/tests/chio-trust-serve.test.sh` | Start `chio trust serve` from `CHIO_TLS_CERT` and `CHIO_TLS_KEY` | `trust serve` keeps the `chio` default, so nothing breaks. The script edit is the `CHIO_TLS_PROFILE` row above; add one case to the test script for the new variable (accepted values pass through, another value is refused). |
| `examples/docker/README.md` | Says the trust listener needs `CHIO_TLS_CERT` and `CHIO_TLS_KEY` outside the demo (lines 55 to 57 [V]); its `chio mcp serve-http` runs on plain loopback HTTP (line 6 [V]) | One sentence: `CHIO_TLS_PROFILE` selects `chio` (default) or `public` for the trust listener. No command in the example breaks. |

`.github` has no hit for any of the four names, and no workflow file names `api protect`, `serve-http` or `chio start` [V].

**No file in those seven folders starts `chio api protect`, `chio mcp serve-http` or `chio start` with TLS.** The other hits are unrelated: `sdks/k8s/webhooks/server.go` (its own `TLS_CERT_FILE`), SDK type comments that name `mtls_certificate`, and three dated design notes under `docs/reviews` and `docs/superpowers`, which are history and are not edited. So nothing else needs the flag. Acceptance step 12 repeats the search on the branch.

Rust tests that pass `--tls-cert` to the CLI: only `src/main_tests_parsing.rs:661, 686` [V], covered above.

### SDK READMEs: one sentence (lead ruling 2026-12-11)

This card creates `--tls-profile`, so it owns the sentence that tells SDK users about it. Every SDK README that documents the sidecar URL gains this sentence, word for word, directly after the first place the README states the URL or its default:

> An https:// sidecar URL works only against a sidecar listener started with the public TLS profile (--tls-profile public).

The 24 files, found by searching `sdks` on origin/main for README files that state the sidecar URL (`127.0.0.1:9090`, `localhost:9090`, `CHIO_SIDECAR_URL`, `sidecar_url`, `sidecarUrl`, `SidecarUrl`, `sidecar-url`) [V]:

- `sdks/cpp/chio-drogon/README.md`
- `sdks/dotnet/ChioMiddleware/README.md`
- `sdks/go/chio-go-http/README.md`
- `sdks/jvm/chio-sdk-jvm/README.md`
- `sdks/jvm/chio-spring-boot/README.md`
- `sdks/jvm/chio-streaming-flink/README.md`
- `sdks/k8s/controller/README.md`
- `sdks/lambda/chio-lambda-extension/README.md`
- `sdks/lambda/chio-lambda-python/README.md`
- `sdks/python/chio-asgi/README.md`
- `sdks/python/chio-autogen/README.md`
- `sdks/python/chio-code-agent/README.md`
- `sdks/python/chio-crewai/README.md`
- `sdks/python/chio-django/README.md`
- `sdks/python/chio-langchain/README.md`
- `sdks/python/chio-langgraph/README.md`
- `sdks/python/chio-llamaindex/README.md`
- `sdks/python/chio-observability/README.md`
- `sdks/python/chio-ray/README.md`
- `sdks/python/chio-sdk-python/README.md`
- `sdks/python/chio-streaming/README.md`
- `sdks/python/chio-temporal/README.md`
- `sdks/typescript/packages/ai-sdk/README.md`
- `sdks/typescript/packages/chio-ai-sdk-middleware/README.md`

No other text in these files changes. READMEs that name the sidecar but state no URL are not edited (`sdks/python/chio-airflow`, `chio-dagster`, `chio-iac`, `chio-prefect`, `chio-fastapi`, `chio-hermes`, `chio-adapter-base`, `sdks/cpp/chio-cpp`, `sdks/README.md` [V]); the TypeScript packages `node-http`, `express`, `fastify` and `elysia` have no README text on the sidecar [V]. If one of them gains a sidecar URL before this card merges, it gets the sentence. `sdks/python/chio-py/README.md` and `sdks/typescript/chio-ts/README.md` document other URLs (the hosted MCP edge on 8931 and the trust service on 8940, lines 19 to 26 and 36 to 44 [V]), not the sidecar; `a7i-trust-web-listener.md` owns their sentence.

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
| The 24 SDK READMEs in section 3 | `a8a-3a` to `a8a-3d` (pq-ws5-sdks) edit some of them for other text and merge before the joint merge | a7c owns only the one https sentence; apply it on top of their form. |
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
| `server_transport_profile_defaults_to_chio_and_parses_public` | With `--tls-cert c --tls-key k` and `ProfileWhenAbsent::Chio` the converted config has `ListenerProfile::Chio`; adding `--tls-profile public` gives `Public`; `--tls-profile public` without `--tls-cert` is a clap error. |
| `api_protect_with_tls_and_no_profile_is_refused` | `chio api protect .. --tls-cert c --tls-key k` with no `--tls-profile`: the command's config conversion returns the error; its text contains `--tls-profile is required`, `chio:` and `public:`. With `--tls-profile public` and with `--tls-profile chio` it converts. With no TLS flags it converts. |
| `mcp_serve_http_with_tls_and_no_profile_is_refused` | The same four cases for `chio mcp serve-http`. |
| `start_with_tls_and_no_profile_is_refused` | The alias must not be a way round the refusal: `chio start .. --tls-cert c --tls-key k` with no `--tls-profile` returns the error with the same text; with `--tls-profile public` and with `--tls-profile chio` it converts. |
| `start_without_tls_flags_is_unaffected` | `chio start` with its zero-config defaults and no TLS flag converts with no error, and the resulting config has no TLS identity. |
| `other_commands_keep_the_chio_default` | `chio trust serve .. --tls-cert c --tls-key k` (or the trust-serve subcommand name the file already uses) converts to `ListenerProfile::Chio`. |

`crates/platform/chio-finding-hosted-edge/src/tls.rs` tests: existing tests keep their names. Add:

| Test | Asserts |
|---|---|
| `self_signed_certificate_with_a_corrupted_signature_is_refused` | Write and run this one first for this crate. Take an otherwise valid single self-signed certificate from `chio_pki::external_fixture`, flip one byte inside the signature value (the last bytes of the DER), keep the key file unchanged, and load: the result is `HostedEdgeError::Configuration`. The unmodified certificate loads. Stop and report if the corrupted one loads (see the `validate_server_chain` row in section 3). |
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
10. Proxy image check, on the build lane or any host with a container runtime: render the template as `scripts/check-cognition-market-deployment.sh` does (`--proxy-image docker.io/library/nginx`, lines 16 and 97 to 130 [V]), take the rendered nginx configuration and a throwaway certificate, and run `nginx -t` in the image tag the deployment docs name; it must print `syntax is ok` and `test is successful`. Also record the output of `nginx -V` (the `built with OpenSSL` line must be 3.5 or later) in the pull request. If the lane has no container runtime, this step is **not checked by this card**: say so in the pull request, and the owner is the cognition-market deployment owner named by the plan steward, who must run it before the template is used. `deploy/cognition-market/README.md` gets one line: the proxy image must be built against OpenSSL 3.5 or later.
11. The README sentence is in every listed file exactly once: `git grep -c -F 'An https:// sidecar URL works only against a sidecar listener started with the public TLS profile (--tls-profile public).' HEAD -- sdks` must print 24 lines, each ending `:1`, and the 24 paths must be the list in section 3. Then repeat the search that built the list (`git grep -lI -e '127\.0\.0\.1:9090' -e 'localhost:9090' -e 'CHIO_SIDECAR_URL' -e 'sidecar_url' -e 'sidecarUrl' -e 'SidecarUrl' -e 'sidecar-url' HEAD -- sdks`, keeping paths that contain `README`): any README it prints that is not in the list is new since this card was written and gets the sentence.
12. No sample starts the two commands (or `chio start`) with TLS and no profile. Run `for d in deploy examples sdks docs scripts tests .github; do git grep -n -e '--tls-cert' -e 'CHIO_TLS_CERT' HEAD -- "$d"; done`. Every line printed must be in a file named in "Our own samples" in section 3 or in one of the three dated notes under `docs/reviews` and `docs/superpowers`; any other file is a new sample and gets `--tls-profile` in this branch. Also `cargo test -p chio-cli --lib with_tls_and_no_profile_is_refused` must end with `test result: ok` and run three tests; `cargo test -p chio-cli --lib start_without_tls_flags_is_unaffected` must end with `test result: ok`.

## 9. Unverified

- **[U]** `tokio_rustls::server::TlsStream::get_ref()` returns `(&IO, &ServerConnection)` and `&ServerConnection` coerces to `&rustls::CommonState` for `ensure_negotiated`. If the coercion needs help, write `&**connection` or take the group from the connection directly.
- **[U]** reqwest 0.13.2 has `ClientBuilder::tls_backend_preconfigured`; A0 states the API is the same as 0.13.5, where it was run. If the name is missing in 0.13.2, the build lane raises the workspace `reqwest` line to 0.13.5 (a7e owns that line).
- **[U]** reqwest sets no ALPN on a preconfigured config [A0]; the tests pass `http/1.1` explicitly.
- **[U]** `leaf.verify_signature` in the hosted edge compiles today only because another workspace crate enables x509-parser's `verify` feature (`crates/trust/chio-custody-hw/Cargo.toml:80` [V]). That is inferred from the manifests, not built.
- **[U]** OpenSSL 3.5 spells the groups `X25519MLKEM768` and `SecP384r1MLKEM1024`, and the image behind `@PROXY_IMAGE@` (`docker.io/library/nginx` in the README and the check script [V]; no tag is pinned there) is built against OpenSSL 3.5 or later. An older nginx fails to start on the unknown group name, which is the fail-closed outcome. Acceptance step 10 checks it or names it as unchecked.
- **[U]** The template's readiness and liveness probes are `scheme: HTTPS` against the nginx container (lines 233 to 250 [V]). The kubelet does not verify the certificate, but it must complete a handshake, and after this card nginx offers only the two hybrid groups. The kubelet is a Go program; Go's `crypto/tls` has `X25519MLKEM768` on by default from Go 1.24 [D]. A kubelet built with an older Go has no group in common, the probes fail and the pod never becomes ready. Which Kubernetes release first ships a Go 1.24 kubelet was not checked from a primary source here; the worker states the minimum Kubernetes version in `deploy/cognition-market/README.md` after checking it, or the pull request says it is unchecked.
- **`chio start` (decided here, reported to the plan steward).** The ruling names `chio api protect` and `chio mcp serve-http`. `chio start` is the documented alias of `api protect`, so this card gives it the same rule; a quickstart user without TLS flags is unaffected.
- **Non-Rust clients of listeners this card makes Chio profile (searched on origin/main, 2026-12-11; replaces the open note on assumption 11 for this card).** Searched `sdks`, `deploy`, `examples` and `crates/tooling/chio-conformance`, each as its own folder, for `https://` Chio URLs and for TLS client or server setup (`tls.Config`, `ssl.create_default_context`, `HTTPSConnection`, `rejectUnauthorized`, `caBundle`, `scheme: HTTPS`, `verify=`, `load_cert_chain`). Result:
  - **SDK clients: none connect over TLS.** Every SDK's sidecar URL defaults to plain `http://127.0.0.1:9090` (`sdks/python/chio-asgi/src/chio_asgi/config.py:28`, `sdks/typescript/packages/ai-sdk/src/client.ts:135`, `sdks/go/chio-go-http/config.go:44`, `sdks/jvm/chio-sdk-jvm/src/main/kotlin/world/chio/sdk/SidecarPaths.kt:8`, `sdks/dotnet/ChioMiddleware/src/ChioSidecarClient.cs:32` [V]), and no SDK file sets up a TLS client towards a Chio listener. A user who points an SDK at an `https://` sidecar URL uses that language's TLS stack against a listener that is Chio profile by default after this merge; that case is assumption 11, it has no test in the tree, and the answer for such a user is `--tls-profile public` on that listener. pq-ws5-sdks was asked the same question from the SDK side; if their answer differs, theirs wins for the SDK folders and this bullet is corrected.
  - **`crates/tooling/chio-conformance`: no TLS client to a Chio listener.** The only matches are SSRF tests that use `https://` strings as refused targets [V].
  - **`sdks/k8s/webhooks/server.go:190-198` [V]** is a Go TLS server (`MinVersion: tls.VersionTLS12`) that the Kubernetes API server calls. It is not served by `chio-http-serve`, does not connect to a Chio listener, and is not changed or broken by this card. It is a classical TLS listener left in the tree; reported to the plan steward as outside the TLS track's cards.
  - **`deploy/cognition-market`**: the only TLS client is the kubelet probe above, against nginx (public profile), not against a Chio-profile listener.
  - **Python model-provider clients** (`sdks/python/chio-hermes/src/chio_hermes/model_relay.py:239-240`, `sdks/python/chio-mini-swe/src/chio_mini_swe/provider.py:59` [V]) connect to third-party hosts, not to Chio listeners. Not affected.
  - **`examples/postgres-job-swarm` and `examples/mini-swe-recovery`** run Python TLS endpoints against the secret broker's adapter listener and pinned adapter client, with RSA certificates made by `openssl`. Those are the broker's links, changed by `a7d-secret-broker.md`, not by this card; that card converts both harnesses (its section 3, "Example harnesses").
  - **Caller-supplied URLs (from pq-ws5-sdks's read of the SDK side, agreed 2026-12-11).** The hosted-edge clients (`chio-ts` `ChioClient`, `chio-py`, `chio-go` `client.New`, `chio-cpp` `Client`) have no default URL and become TLS clients of `chio mcp serve-http` whenever it has a certificate. That case is covered by this card: `mcp serve-http`, `api protect` and `start` refuse TLS without an explicit `--tls-profile`, so an operator with such clients chooses `public`. The cognition market clients require https, but that TLS ends in nginx.
  - **The trust service (lead ruling 2026-12-11, option (a)).** `chio trust serve --listen` and the internal listener are Chio profile, as this card makes them; `--tls-profile public` is refused on `trust serve`. The dashboard, wallets, finding buyers and sellers and the SDK receipt query clients use a third listener, `--web-listen`, which is always the public profile. That listener, its route table, the Docker script rules and the two SDK README sentences are in `a7i-trust-web-listener.md`, which lands in the same merge. This card adds nothing for them.
  So, by default, nothing outside Rust in the tree connects over TLS to a sidecar listener, `mcp serve-http` cannot be started with TLS by accident in the wrong profile, and the trust service's non-Rust clients have their own listener in a7i.
- **[U]** `HostedEdgeError` has no variant other than `Configuration` that fits a profile error; the card maps to `Configuration`.
