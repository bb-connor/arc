# A7h: the three direct ureq users move to ureq 3 with a `chio-tls` provider; ureq 2 leaves the tree

Master plan: section 5.4 ("`ring` and `ureq` 2 leave the tree"), section 6 item A7, section 2 decision 1. Size L. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[A0]** `a0-results.md` row 8; **[D]** ureq 3.6.0 docs or source, not compiled; **[U]** not verified (section 9).

Seventh card of the TLS track; the second ureq card. The split is in `a7a-chio-tls.md`. **Lands in one merge with a7c, a7d, a7e and a7f**, on top of a7f.

## 1. Goal

The trust-control client in `chio-control-plane`, the `chio finding` commands in `chio-cli`, and `chio-signing-remote` run on ureq 3.6 with a TLS setting from `chio-tls`. The trust-control client and the finding commands, which both talk to the operator's own control service, use the `Chio` profile under the deployment's root certificate, which the operator gives once at startup. Until it is given they refuse every HTTPS connection; they never fall back to public roots (ruled 2026-12-11). Plain HTTP to a loopback service is unaffected. The remote signer client is `External`. After this card no manifest names ureq 2 and `ureq` 2.12.1 is gone from the lock.

## 2. Branch

`pq/a7h`, from `pq/a7f` (it needs the workspace `ureq` line and `chio_egress_contract::{BlockingContractTls, ureq_tls_config}`). One of the branches of the joint merge; the build lane runs section 8 on `pq/a7-joint`.

## 3. Files and crates

### ureq 2 to ureq 3, the mapping every site uses [D]

| ureq 2 | ureq 3 |
|---|---|
| `ureq::AgentBuilder::new().timeout(t).redirects(0).build()` | `ureq::Agent::new_with_config(ureq::Agent::config_builder().timeout_global(Some(t)).max_redirects(0).max_redirects_will_error(false).proxy(None).http_status_as_error(false).tls_config(tls).build())` |
| `.timeout_connect(t).timeout_read(t).timeout_write(t)` | `.timeout_connect(Some(t)).timeout_recv_response(Some(t)).timeout_recv_body(Some(t)).timeout_send_request(Some(t)).timeout_send_body(Some(t))` |
| `ureq::get(url)`, `ureq::post(url)` (no agent) | Production code: an agent from the helper named below, then `agent.get(url)`. Test code against plain HTTP may keep `ureq::get(url)`. |
| per-request `.timeout(t)` | Set on the agent config; there is no per-request timeout in the same form. |
| `.set(name, value)` | `.header(name, value)` |
| `.send_string(s)`, `.send_bytes(b)` | `.send(s)`, `.send(b)` |
| `.send_json(v)`, `.call()` | unchanged names |
| `ureq::Request` | `ureq::RequestBuilder<ureq::typestate::WithoutBody>` for GET and DELETE, `ureq::RequestBuilder<ureq::typestate::WithBody>` for POST and PUT; a function that accepts both is generic over the type parameter |
| `ureq::Response` | `ureq::http::Response<ureq::Body>` |
| `response.status()` (a `u16`) | `response.status().as_u16()` |
| `response.header(name)` | `response.headers().get(name).and_then(|v| v.to_str().ok())` |
| `response.into_reader()` | `response.into_body().into_reader()` |
| `response.into_string()` | `response.into_body().read_to_string()` |
| `Err(ureq::Error::Status(code, response))` | Does not exist. With `http_status_as_error(false)` every status is `Ok(response)`. ureq 2 raised `Status` for codes 400 and above; test `response.status().as_u16() >= 400` and take the old `Status` branch with the response in hand. |
| `Err(ureq::Error::Transport(e))` | `Err(e)` (any `ureq::Error`) |
| `ureq::Transport` (in tests, as an error source) | `ureq::Error` |
| `ureq::Response::new(200, "OK", body)` (tests) | `ureq::http::Response::builder().status(200).body(ureq::Body::builder().data(body))` |

Write one private function per crate that turns `Result<ureq::http::Response<ureq::Body>, ureq::Error>` into a three-way value and use it at every site, so the old three match arms keep their bodies:

```rust
enum Answer {
    Success(ureq::http::Response<ureq::Body>),
    Status(u16, ureq::http::Response<ureq::Body>),
    Transport(ureq::Error),
}
fn answer(result: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Answer;
```

### crates/platform/chio-control-plane

| Path | Change |
|---|---|
| `Cargo.toml` | Line 92 [V]: `ureq = { workspace = true }`. Add `chio-tls = { workspace = true }` under `[dependencies]` (a7c added it under dev-dependencies; keep one in each table only if both are needed). The crate already depends on `chio-egress-contract` with the blocking agent [V]. |
| `src/trust_control/service_runtime/client/tls.rs` (new) | See below. Declare it in the `client` module file and re-export `configure_control_tls` and `control_agent` wherever `build_client` is re-exported [U]. |
| `src/trust_control/service_runtime/client/factory.rs` | Lines 71 to 76 [V]: delete the `ureq::AgentBuilder` chain and its two-line marker comment; `let http = super::tls::control_agent(CONTROL_HTTP_TIMEOUT)?;`. |
| `src/trust_control.rs` | Line 252 [V]: `use ureq::Agent;` stays valid (the type exists in ureq 3). |
| `src/trust_control/service_runtime/client/auth.rs` | `build_internal_get_request` (line 9 [V]) returns `Result<ureq::RequestBuilder<ureq::typestate::WithoutBody>, CliError>`; the six `.set(..)` calls (lines 46 to 55 [V]) become `.header(..)`. |
| `src/trust_control/service_runtime/client/transport.rs` | 28 ureq sites [V]. Every closure bound `F: Fn(&Agent, &str, &str) -> Result<ureq::Response, ureq::Error>` and `F: Fn(&Agent, &str) -> Result<ureq::Response, ureq::Error>` (lines 278, 291, 341, 392, 444 [V]) takes the new response type. Every `match` on the result (lines 256 to 268, 306 to 323, 355 to 375, 410 to 430 [V], and the ones after line 444) goes through `answer(..)`. The 12 closures in this file that build requests [V] switch `.set` to `.header` and `send_string`/`send_bytes` to `send`. `read_capped_json(response.into_reader(), ..)` becomes `read_capped_json(response.into_body().into_reader(), ..)`; `response.into_string().unwrap_or_default()` becomes `response.into_body().read_to_string().unwrap_or_default()`. |
| `src/trust_control/report_rendering.rs` | `forwarded_control_response` (line 174 [V]) takes the new response type (status, `content-type` header, body string per the mapping). Lines 269 to 279 [V]: `.set` to `.header`; the three arms through `answer(..)`, where `Success` and `Status` both call `forwarded_control_response`. |
| `src/trust_control/service_runtime/remote_admission/recovery/transport.rs` | Lines 30 to 66 [V]: `.set` to `.header`; arms through `answer(..)`. The `Status` arm at line 59 passes the error value itself to `AdmissionRecoveryPortError::remote(kind, error)`; build a small error for it (`std::io::Error::other(format!("trust control service answered {status}"))`) since there is no ureq error value for a status any more. |
| `src/trust_control/frost.rs`, `src/trust_control/service_runtime/public_registry.rs`, `src/trust_control/config_and_public/portable_issuer_fetch.rs` | Each has one site that names `Agent` or `.http` [V]; apply the mapping. |
| `src/trust_control/service_runtime/tests/client.rs`, `src/trust_control/service_runtime/router_tests/recovery_rpc_tests.rs` | Test code. `tests/client.rs`: two request closures [V], mapping as above. `recovery_rpc_tests.rs`: `ureq::post(..)` at lines 250 and 815 [V] in ureq 3 form; `has_source::<ureq::Transport>` at lines 538 and 597 [V] becomes `has_source::<ureq::Error>`; `matches!(error, ureq::Error::Status(401, _))` at line 823 [V] becomes `matches!(error, ureq::Error::StatusCode(401))` (a bare `ureq::post` uses ureq's default config, where statuses are errors [D]). |

`client/tls.rs`:

```rust
/// Give the process the root certificates of this deployment's control service. With roots set,
/// every trust-control client uses the Chio TLS profile and trusts only these roots. Without,
/// a client trusts no root at all: every HTTPS handshake fails. Call exactly once at start; any
/// second call is an error.
pub fn configure_control_tls(root_ca_pems: Vec<String>) -> Result<(), CliError>;

/// A ureq 3 agent for the control service: redirects off, proxy off, statuses returned as responses.
// CHIO_EGRESS_LINT_ALLOW_DIRECT_UREQ: trust-control client for the operator-configured control
// endpoints, redirects off
pub fn control_agent(timeout: std::time::Duration) -> Result<ureq::Agent, CliError>;
```

- State: `static CONTROL_TLS: std::sync::OnceLock<chio_egress_contract::BlockingContractTls>`. `configure_control_tls` builds `BlockingContractTls::chio(&root_ca_pems, None)` (an empty list is an error from that constructor), sets the cell, and on an already-set cell returns `CliError::Other("control TLS roots are already configured".to_string())`.
- `control_agent`: when the cell is set, `chio_egress_contract::ureq_tls_config(&tls)`. When it is unset, fail closed: a `ureq::tls::TlsConfig` built from `chio_tls::Profile::Chio.provider()?` and an empty root list (`RootCerts::new_with_certs(&[])` [D]). No root is trusted, so no HTTPS peer verifies; the Mozilla roots and `CHIO_TLS_EXTRA_ROOTS` are never used for control connections in either state. The agent is still returned, because the same factory serves plain-HTTP loopback services and about 170 call sites and tests build a client before any request. Then the config chain from the first row of the mapping.
- An unset cell is read at each `control_agent` call, not cached: a client built before `configure_control_tls` stays closed for HTTPS for its whole life, and a client built after it uses the roots. State this in the doc comment.
- **Library users (not the `chio` binary).** Any process that links `chio-control-plane` and builds a control client over HTTPS must call `chio_control_plane::trust_control::configure_control_tls(vec![root_pem])` once, before the first `build_client`, `build_cluster_peer_client` or `control_agent` call, normally as the first statements of `main` after `chio_tls::install_process_default()`. Put that sentence in the crate `README.md` and in the doc comment of `build_client`. In the tree the callers are the `chio` binary (below) and tests.
- The marker comment sits within four lines above the first line that names `ureq::Agent::` in this file.

Cluster peers use the same factory (`build_cluster_peer_client`, line 23 [V]), so a trust-control node reaches its peers under the same setting.

### crates/products/chio-cli

| Path | Change |
|---|---|
| `Cargo.toml` | Delete `ureq = { version = "2.10", features = ["json"] }` (line 112 [V]); add `ureq = { workspace = true }`. |
| `src/cli/types.rs` | Next to `control_url` (line 148 [V]) add the global argument `/// PEM root certificate of the control service. With it, control connections use the Chio TLS profile (ML-KEM-1024, ML-DSA-87) and trust only this root.` `#[arg(long, global = true, env = "CHIO_CONTROL_TLS_ROOT", value_name = "PEM")] pub(crate) control_tls_root: Option<PathBuf>`. |
| `src/main.rs` | After the `install_process_default` block from a7e and after argument parsing, when `control_tls_root` is set: read the file (at most 1 MiB) with `std::fs::read_to_string` and call `chio_control_plane::..::configure_control_tls(vec![pem])`; on error print it and exit with status 2. |
| `src/cli/dispatch/finding.rs` | Sites at lines 276, 322, 437, 594, 1092 [V] and the helpers `http_status_error` (line 264), `purchase_http_status_error` (line 515) and the function at line 621 that take `ureq::Response` [V]. Each `ureq::get(&url).timeout(t)` or `ureq::post(..)` becomes `control_agent(t)?.get(&url)` or `.post(..)`; arms through `answer(..)`. Delete each `CHIO_EGRESS_LINT_ALLOW_DIRECT_UREQ` marker comment in this file (the file no longer constructs an agent or calls a top-level ureq function). |
| `src/cli/dispatch/finding/challenge.rs` (line 147 [V]), `src/cli/dispatch/finding/operator.rs` (line 599 [V]), `src/cli/dispatch/finding/verified_fix.rs` (line 1165 [V]) | Same edits, markers deleted. |
| `tests/start_control_authority_pin.rs` | Line 100 [V]: `ureq::post(..)` in ureq 3 form (test code, plain HTTP). |
| `src/main_tests_parsing.rs` | Test in section 7. |

`read_bounded_response` and every other helper in these files that reads a `ureq::Response` takes the new type.

### crates/trust/chio-signing-remote

| Path | Change |
|---|---|
| `Cargo.toml` | Line 17 [V]: `ureq = { workspace = true }`. Add `chio-egress-contract = { workspace = true, features = ["ureq-egress"] }`. |
| `src/lib.rs` | `build_agent` (lines 505 to 514 [V]) returns `Result<ureq::Agent>`: `BlockingContractTls::external(&[], None)` (map the error with `signing_error("remote signer TLS configuration failed")`), `ureq_tls_config`, and the config chain with the five timeouts of the second mapping row; keep the marker comment directly above the `ureq::Agent::` line. Its callers (the two backend constructors that fill `http: ureq::Agent`, fields at lines 110 and 271 [V]) propagate the error. `.set` to `.header` at lines 163, 203, 354, 356 [V]. `vault_headers` (line 353 [V]) becomes generic: `fn vault_headers<B>(&self, request: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B>`. `send_json` (line 516 [V]) takes `ureq::RequestBuilder<ureq::typestate::WithBody>`. `read_json` (lines 521 to 535 [V]) takes the new result type, treats `Ok` with status 400 or above as "remote signer request failed" (the same message the old `Status` error got), and reads `response.into_body().into_reader().take(MAX_RESPONSE_BYTES + 1)`. Test at line 897 [V]: the response builder from the mapping. |

### Gate files

| Path | Change |
|---|---|
| `scripts/http-egress-marker-allowlist.tsv` | In the `ureq` rows: replace `crates/platform/chio-control-plane/src/trust_control/service_runtime/client/factory.rs` with `crates/platform/chio-control-plane/src/trust_control/service_runtime/client/tls.rs` (keep the third column's text); delete the four rows for `crates/products/chio-cli/src/cli/dispatch/finding.rs`, `.../finding/challenge.rs`, `.../finding/operator.rs`, `.../finding/verified_fix.rs`; keep the `crates/trust/chio-signing-remote/src/lib.rs` row [V]. The scan reports a marker in an unlisted file and a listed file with no marker [V], so the rows and the marker comments change together. |
| `supply-chain/config.toml` | Delete the `[[exemptions.ureq]]` block with `version = "2.12.1"` (line 2993 [V]) and any exemption block for a crate that leaves the lock with ureq 2 (the build lane lists them from the lock diff). |
| `Cargo.lock` | Regenerated by the build lane. |
| `docs/security/http-transport.md` | Add a short section "Control connections": `--control-tls-root`, what each case negotiates, and that no HTTPS control service is reachable without it, and that a control service started with `--tls-profile public` is not reachable by the control client at all. (a7c rewrites the listener sections of the same file.) |

## 4. Plan corrections that apply

- Operator roots (ruled 2026-12-11): `BlockingContractTls::external(..)` always adds `chio_tls::operator_extra_roots()?` (defined by a7e in `chio-tls`; `CHIO_TLS_EXTRA_ROOTS`) to the Mozilla roots and to the `root_ca_pems` it is given, so every ureq External client gets the operator's roots without a change at its call site; a load error is `InvalidTlsMaterial`. `BlockingContractTls::chio(..)` never adds them. Where a request fails, append `chio_tls::unknown_root_hint(..)` to the operator-facing message when it is `Some`. a7f owns the line inside `external`; a7e's functions must be on the joint branch first.
- Section 5.4: "`ring` and `ureq` 2 leave the tree."
- Section 2, decision 1: links between Chio processes are pure `MLKEM1024` with ML-DSA-87 certificates. The control client and its service are both the operator's.
- Section 12, `ws4-transport-identity.md` row: no `classical_exceptions`; two-tier PKI (the root given here is the `chio pki init-root` root).
- Section 6: before the cutover. No `KeyId` and no `did:chio` in certificates or in this client.

## 5. Dependencies and overlaps

**Must merge first:** a7a, a7b. **Built on:** a7f. **Same merge:** a7c, a7d, a7e, a7f.

| File | Other card | Owner |
|---|---|---|
| `crates/platform/chio-control-plane/Cargo.toml` | a7c (two dev-dependencies), a7g (`rcgen`), A1 | a7h owns the `ureq` line and the `chio-tls` dependency line. |
| `crates/products/chio-cli/Cargo.toml` | a7b, a7e | a7h owns the `ureq` line. |
| `crates/products/chio-cli/src/cli/types.rs` | a7b (`PkiCommands`), a7c (`ServerTransportArgs`) | a7h owns `control_tls_root`. |
| `crates/products/chio-cli/src/main.rs` | a7e (install block) | a7h adds its lines after a7e's. |
| `crates/products/chio-cli/src/cli/dispatch/finding/operator.rs` | A8c changes `random_token` and `payload_key_hex` in the same file | Different functions; A8c merges first, a7h rebases. |
| `docs/security/http-transport.md` | a7c | a7c owns the listener sections; a7h adds one section. |
| `scripts/http-egress-marker-allowlist.tsv` | none | a7h. |
| `supply-chain/config.toml` | a7a, a7f | a7h owns the deleted ureq 2 block. |

## 6. Must not change

- Request paths, headers, bodies, retry and failover order, response byte limits and error messages of the trust-control client. The cluster peer request signature (`sign_peer_request`) is A2 and wave work, not this card.
- The remote signer protocol, its URL rule (HTTPS, or HTTP on loopback) and its response size limit.
- `finding` command behaviour and output.
- The public functions `build_client`, `build_public_client` and their about 170 call sites [V]: their signatures do not change, which is why the TLS root is a process-wide setting.

## 7. Tests

No test is deleted.

| File | Test | Asserts |
|---|---|---|
| `crates/platform/chio-control-plane/src/trust_control/service_runtime/tests/client.rs` | `control_agent_without_roots_reaches_plain_http` | An existing plain-HTTP test server answers through `control_agent` with no roots configured. |
| same | `control_agent_returns_error_statuses_as_responses` | A 409 with a body reaches the `Status` arm with that body. |
| `crates/platform/chio-control-plane/tests/control_tls.rs` (new integration test, its own process because the setting is process-wide) | `control_client_with_roots_reaches_a_chio_profile_service_only` | Start the trust service the way `init/tests.rs::trust_transport_serves_authenticated_requests_over_tls` does, with a `chio_pki` fixture and the default listener profile; after `configure_control_tls(vec![root_pem])`, `build_client(..)` completes an authenticated GET. |
| `crates/platform/chio-control-plane/tests/control_tls_second_value.rs` (new, its own process) | `second_different_control_root_is_refused` | `configure_control_tls(vec![root_a])` is `Ok`. `configure_control_tls(vec![root_b])` with a different fixture root returns `CliError::Other(text)` where `text` contains `already configured`. Afterwards a request to a service under root A still succeeds and a request to a service under root B fails with `Unreachable(_)`: the first value stays in force. A second call with the same `root_a` is refused the same way (one configuration per process, no comparison). |
| `crates/platform/chio-control-plane/tests/control_tls_external.rs` (new, its own process) | `control_client_built_before_roots_fails_closed` | No `configure_control_tls`. A client from `build_client` fails with `CliError::ControlPlane(ControlPlaneError::Unreachable(_))` against (a) the Chio-profile trust service and (b) a local `public_server` listener whose certificate comes from `chio_pki::fixtures::external_fixture`, with that fixture root named in `CHIO_TLS_EXTRA_ROOTS` for the test process: public and operator roots are never used. Then `configure_control_tls(vec![root_pem])` is called: the client built earlier still fails, and a client built now reaches (a). |
| `crates/trust/chio-signing-remote/src/lib.rs` | `error_status_is_a_request_failure` | `read_json` on a 500 response returns the "remote signer request failed" error and never the body text. |
| same | `agent_is_built_with_the_external_profile` | `build_agent(Duration::from_secs(1))` is `Ok`. |
| `crates/products/chio-cli/src/main_tests_parsing.rs` | `control_tls_root_is_a_global_argument` | `chio --control-tls-root r.pem trust status` (or any existing subcommand used in this file) parses with `control_tls_root == Some("r.pem")`. |

Existing tests of the trust-control client, the recovery RPC tests and the finding command tests must pass with only the mechanical edits above. `crates/platform/chio-control-plane` forbids new bare `assert!(x.is_err())` [V].

## 8. Acceptance evidence

Run from the arc repo root on the build host, on `pq/a7-joint`.

1. `cargo check -p chio-control-plane -p chio-cli -p chio-signing-remote --all-targets` must end with `Finished`.
2. ```
   cargo test -p chio-signing-remote
   cargo test -p chio-control-plane --lib trust_control
   cargo test -p chio-control-plane --test control_tls --test control_tls_external --test control_tls_second_value
   cargo test -p chio-cli --lib finding
   cargo test -p chio-cli --lib control_tls_root_is_a_global_argument
   cargo test -p chio-cli --test start_control_authority_pin
   ```
   Each must end with `test result: ok`, `0 failed`.
3. ureq 2 is gone:
   ```
   git grep -nE 'ureq *= *("2|\{ *version *= *"2)' HEAD -- Cargo.toml crates examples integrations sdks
   cargo tree -i ureq@2.12.1
   ```
   The first must print nothing; the second must fail with "did not match any packages".
4. No ureq 2 API name remains:
   ```
   git grep -nE 'AgentBuilder|ureq::Transport|Error::Status\(|Error::Transport\(|ureq::Request[^B]|ureq::Response[^B]|\.send_string\(|\.into_string\(\)' HEAD -- crates/platform/chio-control-plane/src/trust_control crates/products/chio-cli/src/cli/dispatch crates/trust/chio-signing-remote/src
   ```
   Must print nothing.
5. `scripts/check-http-egress-contract.sh` must exit 0, and `python3 scripts/http_egress_client_scan.py` (with the arguments that script passes) must print nothing.
6. `cargo tree -p chio-signing-remote -e normal -i ring` must print nothing or fail with "did not match any packages".
7. `python3 scripts/check-negative-assertions.py` and `python3 scripts/check-cargo-vet-exemptions.py` (with the arguments CI passes) must exit 0.
8. `webpki-roots` 0.26 has one fewer dependent: `cargo tree -i webpki-roots@0.26.11` must not list `ureq` or `chio-egress-contract`.

## 9. Unverified

- **[D]** The ureq 3 names in the mapping were read on docs.rs or in the 3.6.0 source, not compiled: `Agent::new_with_config`, `config_builder` and its setters, `max_redirects_will_error`, `RequestBuilder<typestate::WithBody | WithoutBody>`, `Body::read_to_string`, `Body::into_reader`, `Error::StatusCode`, and `Body::builder().data(..)`.
- **[U]** `Body::read_to_string` is callable on an owned body (`into_body()` then a `mut` binding). ureq 3 caps it at a default size; the control client's own caps are lower.
- **[U]** `bollard-buildkit-proto` is listed in the lock as a dependent of a `ureq` [V]; it is assumed to be the ureq 3 line (3.3.0 [V]). If it holds ureq 2, step 3 fails and the build lane reports which crate keeps it.
- **[U]** Where `build_client` is re-exported from, and so where the two new functions are re-exported. Named here by the factory file only.
- **[U]** The single ureq sites in `frost.rs`, `public_registry.rs` and `portable_issuer_fetch.rs` were found by a pattern search and not read.
- **[U]** `crates/trust/chio-signing-remote` may depend on `chio-egress-contract` without breaking `scripts/check-workspace-layering.sh`; the script's rules read so far restrict other crates [V]. If it is refused, copy the ten lines of `ureq_tls_config` into the signer over `chio_tls::external_provider_parts` and depend on `chio-tls` directly.
- **Remote signer roots (ruled 2026-12-11 with a7e).** The remote signer (an operator's Vault or signing service) trusts the Mozilla roots plus `CHIO_TLS_EXTRA_ROOTS`, through the operator-roots note at the top of section 4. It has no option of its own.
- **Process-wide control root (ruled 2026-12-11: accepted as a `OnceLock`).** Conditions, each with a test in section 7: set exactly once at startup; a second set is an error (`second_different_control_root_is_refused`); a client built before it is set fails closed (`control_client_built_before_roots_fails_closed`).
- **Control and finding endpoints speak the Chio profile only (lead ruling 2026-12-11).** A trust service or finding venue served with `--tls-profile public`, or behind a proxy with a public certificate, is not reachable by `chio` control commands or `chio finding` over HTTPS; `docs/security/http-transport.md` says so (section 3). Whether a hosted public finding venue is planned is on the owner's list; if it is, it becomes a post-cutover card with its own External client.
- **[U]** `RootCerts::new_with_certs(&[])` with an empty slice yields an empty root store and a handshake error, not a panic or a fall back to ureq's built-in roots [D]. `control_client_built_before_roots_fails_closed` (b) is the proof.
- **[U]** Kernel hosts and sidecars that reach the control service through `chio-api-protect` or `chio-mcp-remote` take the setting only if their binary is `chio` (it is: both run as `chio` subcommands [V, `crates/products/chio-cli/src/cli/runtime.rs`]). A separate binary embedding the client must call `configure_control_tls` itself.
- **[U]** Assumption 8 in `ASSUMPTIONS.md` as in a7f.

## Steward read, sections 5 to 9 (2026-12-12), against the review bar

Sections 1 to 4 were read earlier; this read completes the card. Accepted, with one requirement (points 5 and 9: fail closed and downgrade).

- **The control client refuses plain HTTP off loopback.** Today a `http://` control URL sends the operator's bearer in clear to any host; the server side needs `--allow-plaintext` for that (a7c), but the client does not check. The control client and the `chio finding` commands now apply the remote signer's rule (section 6): `https://`, or `http://` only to a loopback host (`127.0.0.0/8`, `::1`, `localhost`). Anything else is refused before any socket is opened, with `control URL must use https unless the host is loopback`. Tests: `control_client_refuses_plain_http_to_a_non_loopback_host` (no connection is attempted), and `control_client_allows_plain_http_to_loopback`, which the existing plain-HTTP tests already exercise. This changes no request a working Chio-profile deployment makes. It refuses only the cleartext-bearer case.

Points met as written: the client fails closed with no roots (an empty root store, not ureq's built-in roots); the process-wide root is set once, a second set is refused, and a client built earlier fails; the remote signer keeps its HTTPS-or-loopback rule and never returns the body text in errors; no test is deleted; ureq 2 and its API names are gated out by grep.
