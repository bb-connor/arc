# A8i-1b: verified caller identity, the mTLS listener wiring

Master plan: section 5.2, section 5.4 (`chio-tls` listeners), section 6 item A8. Second half of the first a8i card, cut at the crate boundary by ruling of 2026-12-11. Size S to M. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[D]** library docs, not compiled; **[U]** not verified (section 9).

`a8i-1a-verified-caller-type.md` defines `VerifiedCallerSource`, `CallerEvidence`, `HttpAuthority::authenticate_caller` and `chio_tls::PeerCertificate`, and makes the tower layer and the proxy call `authenticate_caller`. After it, nothing in the tree produces a `PeerCertificate`. This card is what produces one: a `chio-http-serve` listener that asks for client certificates and carries the verified certificate's SHA-256 from the TLS session to the request, never through a header.

## 1. Goal

After this card a listener started with `--tls-client-ca` requests a client certificate; a client that presents one signed by that CA set reaches the handler with `VerifiedCallerSource::MtlsPeer`; a client without one is served as unverified; a client with a certificate from another CA fails the handshake.

## 2. Branch

Part of the TLS joint merge: commits on `pq/a7-joint` after a7c's (it edits the `from_pem` and `poll_stream` code a7c rewrites). The joint branch must contain a8i-1a, which will already be on `main`; rebase the joint branch on `main` first. No separate PR. If the joint merge has already landed when this card is picked up, it is a solo branch `pq/a8i-1b` from `main`.

## 3. Files and crates

### crates/protocol/chio-http-serve

| Path | Change |
|---|---|
| `src/transport.rs` | `ServerTransportConfig` gains `pub tls_client_ca: Option<PathBuf>`. `PreparedServerTransport::from_pem` gains a fourth parameter `client_ca: Option<&[u8]>` (PEM, at most 2 MiB, 1 to 16 certificates, else `TransportError::IdentityShape`); it passes `chio_tls::ClientAuth::Optional(roots)` when given and `ClientAuth::None` otherwise to the `chio_server` or `public_server` call a7c wrote. `validate`: `tls_client_ca` without `tls_cert` is the existing "incomplete TLS configuration" error. |
| same | New `#[derive(Clone, Default)] pub struct TlsPeerSlot(Arc<std::sync::OnceLock<Option<chio_tls::PeerCertificate>>>)` with `pub fn get(&self) -> Option<&chio_tls::PeerCertificate>` (flattens: unset and `None` both give `None`). `TransportIo` gains a field `peer: TlsPeerSlot`, created in `TransportListener::accept` (line 128 [V]). In `poll_stream`, in the `Ok(Ok(stream))` arm after a7c's `ensure_negotiated` call, set the slot to `chio_tls::PeerCertificate::from_connection(stream.get_ref().1)`. A plain connection never sets it. Add `pub fn tls_peer_slot(&self) -> TlsPeerSlot` on `TransportIo`. |
| `src/listener.rs` | `PermittedIo` gains `pub fn get_ref(&self) -> &Io`. New connect-info type next to `CappedPeerAddr` (line 92 [V]): `#[derive(Clone, Debug)] pub struct PeerConnection { pub addr: CappedPeerAddr, tls_peer: TlsPeerSlot }` with `pub fn tls_peer(&self) -> Option<&chio_tls::PeerCertificate>`, and `impl Connected<IncomingStream<'_, MaxConnListener<TransportListener>>> for PeerConnection` reading `stream.remote_addr()` and `stream.io().get_ref().tls_peer_slot()` [U]. `CappedPeerAddr` and its impl stay for the services that use it. |
| same | `pub async fn expose_tls_peer(request: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response`: if the request has `ConnectInfo<PeerConnection>` and its `tls_peer()` is `Some`, insert a clone of the `chio_tls::PeerCertificate` into the request extensions; always remove any `chio_tls::PeerCertificate` extension that was there before it runs. |
| `src/lib.rs` | Re-export `PeerConnection`, `TlsPeerSlot`, `expose_tls_peer`. |
| `src/transport_tests.rs` | Tests, section 7. |

The handshake is lazy (it completes inside the first read, lines 158 to 178 [V]), and connect info is built at accept time. That is why the value travels in a slot: hyper reads no request before the handshake has finished, so every handler sees the final value.

### crates/platform/chio-control-plane, crates/products/chio-cli

| Path | Change |
|---|---|
| `crates/platform/chio-control-plane/src/server_transport.rs` | `prepare` (lines 7 to 21 [V]): read `config.tls_client_ca` with the same bounded read as the certificate and pass it to `from_pem`. Struct literals in its tests gain `tls_client_ca: None`. |
| `crates/products/chio-cli/src/cli/types.rs` | `ServerTransportArgs` (as a7c leaves it): add `/// PEM bundle of the CA certificates that sign client certificates. Clients that present a certificate signed by one of them are identified by its SHA-256 fingerprint; clients without one are served as unverified.` `#[arg(long, value_name = "PEM", requires = "tls_cert")] tls_client_ca: Option<PathBuf>`, mapped into `ServerTransportConfig`. |
| `crates/products/chio-cli/src/main_tests_parsing.rs` | One parse test. |

### crates/protocol/chio-tower

| Path | Change |
|---|---|
| `README.md` | A host that serves through `chio-http-serve` adds `axum::middleware::from_fn(chio_http_serve::expose_tls_peer)` outside the Chio layer; a host that terminates TLS elsewhere has no mTLS source. |
| `Cargo.toml` | `chio-http-serve` and `chio-pki` (feature `test-fixtures`) under `[dev-dependencies]` if absent, for the integration test. |
| `tests/axum_integration.rs` | One test, section 7. No source change: a8i-1a already reads the extension. |

### crates/products/chio-api-protect

| Path | Change |
|---|---|
| `src/proxy/state.rs` | Line 795 [V]: `into_make_service_with_connect_info::<chio_http_serve::PeerConnection>()`. |
| `src/proxy/router.rs` | `proxy_handler` (line 150 [V]): read `request.extensions().get::<ConnectInfo<PeerConnection>>()` before the request is consumed and pass `CallerEvidence::from_tls_peer(tls_peer())` where a8i-1a passes `CallerEvidence::none()`. If a8i-2 has merged, keep its proof arguments and fill only the `tls_peer` argument of `CallerEvidence::new`. |
| `src/proxy/tests/caller_identity.rs` | Tests, section 7. |

### Spec and docs

| Path | Change |
|---|---|
| `spec/HTTP-SUBSTRATE.md` | In the "Caller identity" subsection: what each deployment shape can know (proxy and tower over `chio-http-serve` with a client CA: mTLS; sidecar: never mTLS). |
| `docs/security/http-transport.md` | `--tls-client-ca`. |

## 4. Plan corrections that apply

- Plan steward requirement: the mTLS fingerprint is "taken from the chio-tls connection, never from a header a client can set".
- Section 5.4: client certificates on a `chio` profile listener are ML-DSA-87 leaves from `chio-pki` (`LeafUsage` for clients, a7b); on a `public` listener they come from an operator or public CA.
- Ruling 2026-12-11: this half rides with `pq/a7-joint`; nothing in the capability chain (a8i-1a, a8h, a8i-2, a8a) waits for it.
- The lockfile-pin rule in `README.md` of this folder applies.

## 5. Dependencies and overlaps

**Must be on the branch first:** a7a, a7b, a8i-1a (from `main`), a7c (in the joint branch).

| File | Other card | Owner |
|---|---|---|
| `crates/protocol/chio-http-serve/src/transport.rs`, `transport_tests.rs`, `listener.rs` | a7c rewrites `from_pem` and `poll_stream` | a7c's commits first; a8i-1b adds the fourth parameter and the slot. |
| `crates/platform/chio-control-plane/src/server_transport.rs` | a7c | Same. |
| `crates/products/chio-cli/src/cli/types.rs`, `main_tests_parsing.rs` | a7b, a7c, a7h | a8i-1b owns `tls_client_ca`. |
| `crates/products/chio-api-protect/src/proxy/router.rs`, `state.rs` | a8i-1a, a8i-2, a8h, a8a-2 (all on `main` before or after) | a8i-1b owns the `tls_peer` argument and the connect-info type. |
| `spec/HTTP-SUBSTRATE.md` | a8i-1a, a8i-2 | Same subsection. |

## 6. Must not change

- Listener behaviour without `--tls-client-ca`: no client certificate is requested.
- A client that presents a certificate the CA set does not sign fails the handshake (rustls default for an optional verifier [D]); it is not downgraded to unverified.
- `CappedPeerAddr` and its `Connected` impl, for the services that use it (the MCP edge reads it, `crates/protocol/chio-mcp-remote/src/transport_identity.rs:86` [V]).
- Anything in `chio-http-core`: the type and `authenticate_caller` are a8i-1a's and are not edited here.
- The sidecar never reports an mTLS source: its connection belongs to the middleware, not to the caller.

## 7. Tests

| File | Test | Asserts |
|---|---|---|
| `crates/protocol/chio-http-serve/src/transport_tests.rs` | `mtls_peer_reaches_the_handler_through_connect_info` | Listener with a client CA; a client with a certificate gets back (from a test handler that reads `ConnectInfo<PeerConnection>`) the hex of its own leaf SHA-256. |
| same | `anonymous_tls_client_has_no_peer` | Same listener, no client certificate: handler sees `None`. |
| same | `client_certificate_from_another_ca_fails_the_handshake` | The request errors; the handler is never called. |
| same | `expose_tls_peer_removes_a_forged_extension` | An inner layer that inserts a `PeerCertificate` extension before `expose_tls_peer` on a plain connection: the handler sees none. |
| same | `client_ca_without_a_certificate_is_refused` | `validate` returns the incomplete-configuration error. |
| `crates/protocol/chio-tower/tests/axum_integration.rs` | `mtls_client_is_verified_through_chio_http_serve` | Served through `chio-http-serve` with a client CA and `expose_tls_peer`: caller hash equals the hash of the identity with `MtlsPeer { fingerprint }`, where the fingerprint is the SHA-256 of the client fixture's leaf. This is the real-handshake form of a8i-1a's `tls_peer_evidence_yields_mtls_peer`. |
| `crates/products/chio-api-protect/src/proxy/tests/caller_identity.rs` | `proxy_mtls_caller_is_verified` | The same through the proxy listener. |
| same, only when a8i-2 is on the branch | `proxy_proof_and_mtls_yield_both`, `sidecar_never_reports_an_mtls_source` | As described in `a8i-2-subject-proof.md` section 7. They need this card's listener, so whichever of a8i-1b and a8i-2 lands second adds them. |
| `crates/products/chio-cli/src/main_tests_parsing.rs` | `tls_client_ca_requires_tls_cert` | Parse error without `--tls-cert`; parses with it. |

## 8. Acceptance evidence

Run from the arc repo root on the build host, on the joint branch.

1. `cargo check --workspace --all-targets` must end with `Finished`.
2. ```
   cargo test -p chio-http-serve
   cargo test -p chio-tower
   cargo test -p chio-api-protect --lib caller_identity
   cargo test -p chio-control-plane --lib server_transport
   cargo test -p chio-cli --lib tls_client_ca_requires_tls_cert
   ```
   Each must end with `test result: ok`, `0 failed`.
3. A header never reaches the fingerprint: `git grep -nE 'x-chio-mtls|x-forwarded-client-cert|x-ssl-client' HEAD -- crates/protocol/chio-http-serve/src crates/products/chio-api-protect/src` must print only test lines.
4. One producer: `git grep -n 'PeerCertificate::from_connection' HEAD -- crates` must print one line outside tests, in `crates/protocol/chio-http-serve/src/transport.rs`.
5. `git grep -n 'CallerEvidence::none()' HEAD -- crates/products/chio-api-protect/src/proxy/router.rs` must print nothing.
6. `python3 scripts/check-negative-assertions.py`, `python3 scripts/check-architecture-docs.py`, `python3 -I scripts/check-tls-constructors.py --mode report` (with the arguments CI passes) must exit 0.

## 9. Unverified

- **[U]** axum 0.8 `IncomingStream::io()` and `remote_addr()` names, and that `Connected` can be implemented for the concrete `MaxConnListener<TransportListener>`.
- **[U]** The shape of `from_pem`, `poll_stream` and `ServerTransportArgs` after a7c: named from a7c's card, not from merged code.
- **[U]** Whether a `server_transport` test filter exists in `chio-control-plane`; if not, run the crate's tests that a7c names for that file.
- **Trust in the client CA.** Any certificate the configured CA signs is a verified caller; its fingerprint, not its name, is the identity. Revoking one client means reissuing the CA bundle or waiting out the 7-day leaf (a7b); there is no revocation list.
