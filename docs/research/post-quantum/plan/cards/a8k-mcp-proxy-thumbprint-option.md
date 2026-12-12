# A8k: MCP edge, proxy-asserted mTLS thumbprints behind their own operator option

Master plan: section 5.2 (identity is never taken from a header a client can set), section 6 item A8. Lead ruling 2026-12-11: "a small separate card, an explicit operator option, off by default, with a startup warning"; out of a8i. Size S. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[U]** not verified (section 9).

## 1. Goal

The MCP edge (`chio mcp serve-http`, crate `chio-mcp-remote`) checks a token's mTLS sender constraint (`cnf` `x5t#S256`) against a thumbprint it reads from the request header `x-chio-mtls-thumbprint-sha256` (`crates/protocol/chio-mcp-remote/src/transport_identity.rs:96-102`, `src/remote_mcp/sender_constraint.rs:39-47` [V]). The header is accepted only from a proxy the operator configured: an exact socket peer address plus a dedicated secret in `x-chio-proxy-authorization` (`transport_identity.rs:83-95` [V]; flags `--trusted-proxy-peer` and `--trusted-proxy-token-file`, `crates/products/chio-cli/src/cli/types/runtime.rs:800-806` [V]). The same pair of flags also lets the proxy assert a runtime attestation digest.

So the certificate thumbprint that binds a token is a value in a header, vouched for by a shared secret. That is a weaker statement than a certificate the edge verified itself, and today an operator who configures a trusted proxy for any reason gets it without choosing it.

After this card the thumbprint header is honoured only when the operator also sets `--trusted-proxy-mtls-thumbprints`. The option is off by default. When it is on, the edge logs a warning at startup. When it is off, a request from the trusted proxy that carries the thumbprint header is refused, not accepted with the header ignored.

## 2. Branch

`pq/a8k`, from arc `main`. Solo merge, green PR. No dependency on the TLS track or on a8i.

## 3. Files and crates

### crates/protocol/chio-mcp-remote

| Path | Change |
|---|---|
| `src/transport_identity.rs` | `TrustedProxyConfig` (line 21 [V]) gains the private field `mtls_thumbprints: bool`. `from_token_file` (line 34 [V]) becomes `pub fn from_token_file(peers: Vec<IpAddr>, path: &Path, mtls_thumbprints: bool) -> Result<Self, CliError>`; the private `new` (line 41 [V]) takes the same third argument. The `Debug` impl (line 25 [V]) prints the new field. |
| `src/transport_identity.rs` | `authenticate` (lines 83 to 110 [V]): read the thumbprint header with the existing `single_header` call. If it is `Some` and `!self.mtls_thumbprints`, return `Err(ProxyRejection::Untrusted)`. The attestation header is unchanged. The peer and secret checks stay first, so a party that is not the proxy learns nothing new. |
| `src/transport_identity.rs` | `fingerprint` (line 80 [V]) adds `"mtls_thumbprints": self.mtls_thumbprints` to the JSON. It feeds the session resume contract (`src/remote_mcp/session_resume.rs:279` [V]), so a session started under one setting does not resume under the other. |
| `src/transport_identity.rs` | New `pub(crate) fn thumbprint_warning(&self) -> Option<&'static str>`: `None` when the option is off; otherwise `Some("--trusted-proxy-mtls-thumbprints is on: client certificate thumbprints are taken from a header the trusted proxy sets, not from a certificate this process verified")`. |
| `src/remote_mcp/http_service.rs` | In `serve_http_async`, inside the `if let Some(proxy) = &config.trusted_proxy` block at lines 38 to 40 [V], after `validate_separation`: `if let Some(text) = proxy.thumbprint_warning() { tracing::warn!("{text}"); }`. |
| `src/transport_identity_tests.rs` | The two `TrustedProxyConfig::new(..)` calls (lines 72 and 147 [V]) pass `true`, because both tests exercise the thumbprint header. Add the tests in section 7. |
| `ARCHITECTURE.md` or the module doc comment at `transport_identity.rs:1` | One paragraph: what the proxy may assert, and that thumbprints need the second option. |

### crates/products/chio-cli

| Path | Change |
|---|---|
| `src/cli/types/runtime.rs` | After line 806 [V]: `/// Accept client certificate thumbprints from the trusted proxy's header. Off by default; a warning is logged.` `#[arg(long, requires = "trusted_proxy_token_file")] trusted_proxy_mtls_thumbprints: bool`. |
| `src/cli/dispatch/api_mcp.rs` (lines 127 to 128, 171 to 172 [V]), `src/cli/runtime.rs` (lines 1256 to 1257, 1332 to 1334 [V]) | Thread the flag next to `trusted_proxy_token_file` and pass it as the third argument of `from_token_file`. |

### Docs

| Path | Change |
|---|---|
| `docs/security/mcp-edge-authorization-audit.md` | In the section on sender-constrained tokens: mTLS-bound tokens are checked against a proxy-asserted thumbprint only with `--trusted-proxy-mtls-thumbprints`; state what the operator must guarantee (the proxy overwrites the three identity headers on every request and is the only party that can reach the edge from its address) and the startup warning. |

## 4. Plan corrections that apply

- Lead ruling 2026-12-11 (quoted above).
- This is not a `chio_http_core::VerifiedCallerSource`. The MCP edge's `TransportIdentity` is a separate type (`transport_identity.rs:113-117` [V]) and a proxy-asserted thumbprint never becomes a verified source under a8i-1a, with or without the option.
- No backward compatibility: there is no migration switch. An operator who relies on proxy-asserted thumbprints adds the flag; without it their mTLS-bound tokens are refused.
- No new signed shape; nothing changes at the cutover.

## 5. Dependencies and overlaps

**Must merge first:** nothing.

| File | Other card | Owner |
|---|---|---|
| `crates/products/chio-cli/src/cli/types/runtime.rs`, `src/cli/dispatch/api_mcp.rs`, `src/cli/runtime.rs` | a8b (`--auth-local-server`, `--auth-allow-unbound-local-tokens`), a8f (doc comment at line 848), a8i-2 (`chio api protect --declared-replicas`) | Different lines of the same argument lists. Whichever merges second rebases. |
| `crates/protocol/chio-mcp-remote/src/remote_mcp/http_service.rs` | a8b (lines 76 and 150), a7c (listener) | a8k owns only the warning line in the proxy block. |
| `crates/protocol/chio-mcp-remote/src/remote_mcp/session_resume.rs` | a8b (line 354) | Not edited here; only `fingerprint`'s output changes. |

## 6. Must not change

- The proxy authentication itself: exact peer address, the dedicated secret, constant-time comparison, the separation check against other credentials (`transport_identity.rs:57-79` [V]).
- The three identity headers are still removed from every request before the handlers run (lines 229 to 235 [V]), whatever the option says.
- A request that carries any of the three headers without being the trusted proxy is still refused (lines 206 to 227 [V]).
- The runtime attestation header: still governed by the existing pair of flags alone.
- `validate_sender_constraint` (`sender_constraint.rs:23-58` [V]): a token with an mTLS constraint and no transport thumbprint is refused, as today. With the option off that is every mTLS-bound token.
- The finding hosted edge has its own trusted proxy loader (`crates/products/chio-cli/src/cli/dispatch/finding/hosted.rs:105` [V], not read). Not in this card.

## 7. Tests

`crates/protocol/chio-mcp-remote/src/transport_identity_tests.rs`:

| Test | Asserts |
|---|---|
| `proxy_thumbprint_is_refused_without_the_option` | Config built with `false`; a request from the right peer with the right secret and a thumbprint header is `401` with `urn:chio:error:transport:untrusted-proxy`; the inner handler is not called. |
| `proxy_without_a_thumbprint_passes_without_the_option` | Same config, right peer and secret, no thumbprint header: the request reaches the handler; `TransportIdentity::mtls()` is `None`. |
| `proxy_attestation_is_unaffected_by_the_option` | Config with `false`, attestation header only: the handler sees the attestation value. |
| `mtls_bound_token_is_refused_without_the_option` | A token whose `cnf` names a thumbprint, sent through the proxy without the header (the only form the proxy can send with the option off): `SenderConstraintError::MtlsBinding`. |
| `proxy_thumbprint_is_accepted_with_the_option` | Config with `true`: the existing table test `inbound_authority_proxy_authentication_controls_jwt_identity` (line 35 [V]) passes unchanged apart from the constructor argument. |
| `thumbprint_warning_text` | `thumbprint_warning()` is `None` for `false` and contains `--trusted-proxy-mtls-thumbprints` and `not from a certificate this process verified` for `true`. |
| `fingerprint_differs_by_the_option` | `fingerprint()` of two configs that differ only in the option are not equal. |

`crates/products/chio-cli` (where the `serve-http` argument tests live; `src/main_tests_surfaces.rs` if that is the file):

| Test | Asserts |
|---|---|
| `proxy_thumbprint_flag_requires_the_proxy_token_file` | `--trusted-proxy-mtls-thumbprints` alone is a clap error; with `--trusted-proxy-peer` and `--trusted-proxy-token-file` it parses to `true`; without it the value is `false`. |

Startup warning: with a `tracing` test subscriber, starting the service with the option records one `WARN` event that contains the text. If the crate has no capture helper, write a small collecting layer in the test (the same note as in `a8b-opaque-oauth-handles.md`; share the helper if a8b has merged).

## 8. Acceptance evidence

Run from the arc repo root on the build host.

1. `cargo check -p chio-mcp-remote -p chio-cli --all-targets` must end with `Finished`.
2. `cargo test -p chio-mcp-remote --lib transport_identity` and `cargo test -p chio-cli proxy_thumbprint_flag_requires_the_proxy_token_file` must each end with `test result: ok`, `0 failed`. `cargo test -p chio-mcp-remote` must end the same way.
3. One constructor, three arguments: `git grep -n 'from_token_file(' HEAD -- crates/protocol/chio-mcp-remote/src crates/products/chio-cli/src` must print two lines (the definition and the call in `runtime.rs`), and the call must pass three arguments.
4. The header is read in one place: `git grep -n 'CHIO_MTLS_THUMBPRINT_HEADER' HEAD -- crates/protocol/chio-mcp-remote/src` must print the same lines as on `main` (the constant, the import, the read in `authenticate`, the two lists in `authenticate_proxy`) and no new ones outside tests.
5. `python3 scripts/check-negative-assertions.py` and `python3 scripts/check-architecture-docs.py` (with the arguments CI passes) must exit 0.

## 9. Unverified

- **[U]** Whether a registry of error identifiers must list anything new. The card reuses `urn:chio:error:transport:untrusted-proxy` (registered, `src/transport_identity_tests/error_registry.rs:27` [V]) so that no new identifier is needed. An operator sees the same refusal for "not the proxy" and "thumbprints not enabled"; the audit doc says so.
- **[U]** Where the `serve-http` argument-parsing tests live in `chio-cli`.
- **[U]** Whether `chio-mcp-remote` has an `ARCHITECTURE.md`; if not, the module doc comment carries the paragraph.
- **Not built here, reported to the plan steward.** The stronger source is the edge's own TLS connection: once a8i-1b gives `chio-http-serve` listeners a client CA and a per-connection peer certificate, the edge could fill `TransportIdentity::mtls` from the certificate it verified (base64url without padding of the SHA-256 of the leaf DER, the `x5t#S256` form of RFC 8705) and need no proxy at all. That depends on a8i-1b (in the joint merge), and on confirming the text form deployed identity providers put in `cnf`; it is a separate card if wanted.
- **[U]** The finding hosted edge's trusted proxy loader was not read; it may have the same shape.
