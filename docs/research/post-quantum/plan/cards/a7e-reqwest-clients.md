# A7e: every production reqwest client takes its TLS configuration from `chio-tls`

Master plan: section 5.4, section 6 item A7, section 2a D3 (startup assertion), section 7 row 13. Size M. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[A0]** `a0-results.md` row 8 and note 10; **[D]** library docs or source, not compiled; **[U]** not verified (section 9).

Fifth card of the TLS track. The split is in `a7a-chio-tls.md`. **Lands in one merge with a7c, a7d, a7f and a7h.**

## 1. Goal

Every reqwest client built in production code is given a `rustls::ClientConfig` from `chio_tls::external_client` through reqwest's preconfigured-TLS hook, so it speaks TLS 1.3 with `X25519MLKEM768` or `SECP384R1MLKEM1024` and nothing else. Every binary that can build an HTTP client installs the `External` provider as the process default at start, so a library that builds its own config cannot fall back to a classical-only group. Test code that talks to plain-HTTP loopback servers is not rewritten.

All reqwest clients in the tree reach third-party services, operator back ends, or services of another operator; none was found that reaches a `chio` profile listener [V, sites listed below]. They are all the `External` profile.

## 2. Branch

`pq/a7e`, from arc `main` after `pq/a7a` has merged. One of the five branches of the joint merge; the build lane runs section 8 on `pq/a7-joint`.

## 3. Files and crates

**First task, before any call site is converted (ruled 2026-12-11).** A0 ran only the Chio provider through this hook; the External profile was never run. Write one test and run it on the build lane first: `crates/protocol/chio-egress-contract/tests/external_profile_reqwest.rs`, test `reqwest_completes_an_external_profile_handshake`. It starts a local `tokio-rustls` server built with `chio_tls::public_server` and a certificate from a P-384 chain made with `rcgen` in the test (the `chio-pki` external fixture if a7b is on the branch), builds a `reqwest::Client` with `tls_backend_preconfigured(chio_tls::external_client(&ExternalTrust::web_pki_with(vec![root])?, None, &[b"http/1.1"])?)`, and asserts a `200` and that the server side negotiated one of `Profile::External.key_exchange_groups()`. A second case builds the blocking client the same way. Run `cargo test -p chio-egress-contract --all-features --test external_profile_reqwest`. If it fails, or if the builder does not accept the config, stop and report to the plan steward with the output; convert nothing.

### The call to use

At each site below, the builder chain gains one call before `.build()`:

```rust
.tls_backend_preconfigured(
    chio_tls::external_client(&chio_tls::ExternalTrust::from_environment()?, None, &[b"http/1.1"])
        .map_err(/* the site's own error */)?,
)
```

- `tls_backend_preconfigured` exists on `reqwest::ClientBuilder` and `reqwest::blocking::ClientBuilder`; it takes the `rustls::ClientConfig` by value [D][A0].
- reqwest sets no ALPN on a preconfigured config [A0]. Every site passes `http/1.1` only. HTTP/2 is not negotiated by these clients after this card.
- The `rustls` crate reqwest links must be the one `chio-tls` links, or reqwest does not recognise the config [A0 note 10]. The lock holds one `rustls` 0.23 [V]; step 4 of section 8 checks it.
- Keep every `CHIO_EGRESS_LINT_ALLOW_DIRECT_REQWEST:` marker comment exactly where it is. Do not add a marker or an allowlist row.

### crates/security/chio-tls (operator roots; ruled 2026-12-11)

Every External client in the tree trusts the Mozilla roots plus the operator's extra roots. Two crates this card edits (`chio-provider-adapter-core`, `examples/reference-swarm`) do not depend on `chio-egress-contract` [V], so the one reader of the setting lives in `chio-tls`, the crate every site already calls. `chio-tls` is on `main` (a7a); this card adds to it and changes nothing a7a defined.

| Path | Change |
|---|---|
| `src/trust.rs` | `pub const EXTRA_ROOTS_ENV: &str = "CHIO_TLS_EXTRA_ROOTS";` `pub fn operator_extra_roots() -> Result<Vec<CertificateDer<'static>>, TlsError>`: variable unset gives an empty list; set, it reads the PEM bundle at that path (at most 2 MiB, 1 to 64 certificates, parsed with `rustls::pki_types::pem::PemObject` [D]); an unreadable, empty or malformed file is `TlsError::ExtraRoots`, never ignored. A private `fn extra_roots_from_path(path: &Path)` holds the work so tests do not touch the process environment. `impl ExternalTrust { pub fn from_environment() -> Result<Self, TlsError> }` is `web_pki_with(operator_extra_roots()?)`. |
| `src/trust.rs` | `pub fn operator_extra_root_fingerprints() -> Result<Vec<[u8; 32]>, TlsError>`: `leaf_sha256` of each extra root, in file order. `pub fn extra_roots_notice(fingerprints: &[[u8; 32]]) -> Option<String>`: `None` for an empty list, otherwise `"CHIO_TLS_EXTRA_ROOTS: <n> extra trust anchors loaded: <hex>, <hex>"` with each SHA-256 in lowercase hex. An added trust anchor is never silent (ruled 2026-12-11): `chio-tls` has no logging dependency [V `pq/a7a`], so each binary prints the notice (section 7, `init_process_tls`). |
| `src/error.rs` | `TlsError::ExtraRoots { reason: &'static str }` with the message `"CHIO_TLS_EXTRA_ROOTS could not be loaded: {reason}"`. `pub fn unknown_root_hint(error: &(dyn std::error::Error + 'static)) -> Option<&'static str>`: walks `source()` and, when it finds `rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)` (also inside a `std::io::Error`), returns exactly `"the server certificate is not signed by a trusted root; Chio trusts the Mozilla root set, not the operating system store; add the issuing CA with CHIO_TLS_EXTRA_ROOTS=<path to a PEM bundle>"`. |
| `src/lib.rs`, `README.md` | Re-export the four names; document the variable. |
| `src/tests.rs` | Section 7. |

### crates/protocol/chio-egress-contract

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true, optional = true }`; add `"dep:chio-tls"` to the `reqwest-egress` feature (line 31 [V]). Do not touch the `ureq`, `webpki-roots` or `rcgen` lines (a7f). |
| `src/reqwest_helper.rs` | `base_client_builder` (lines 325 to 331 [V]) adds the preconfigured config. `ContractClientBuilder::build` and `build_tuned` (lines 296 to 322 [V]) keep the return type `Result<ContractClient, reqwest::Error>`: about 48 call sites in 14 crates rely on it [V]. So `base_client_builder` cannot return a `TlsError`. Add a private `fn external_tls() -> Result<rustls::ClientConfig, chio_tls::TlsError>` and a private unit struct `TlsUnavailable`; when `external_tls()` fails, pass `TlsUnavailable` to `tls_backend_preconfigured`. reqwest then fails at `.build()` with a builder error [A0], which is the existing error path. Write that reason in a comment at the site. Name `rustls` through `chio_tls::rustls`. |
| `src/operator_readiness.rs` | `client_builder` (lines 91 to 96 [V]): same edit, same failure path (`OperatorReadinessError::Client` already wraps `reqwest::Error`, line 26 [V]). |
| `src/tests.rs` (or the file that holds the reqwest helper tests) | Add the tests in section 7. |
| `ARCHITECTURE.md` | One paragraph: the contract client is the `External` TLS profile; there is no caller-supplied TLS option. |
| `src/reqwest_helper.rs`, `src/operator_readiness.rs` | `external_tls()` builds its trust with `chio_tls::ExternalTrust::from_environment()`; an `ExtraRoots` error takes the `TlsUnavailable` path. Every place in this crate that turns a `reqwest::Error` into a message for an operator (find them with `git grep -n 'reqwest::Error' HEAD -- crates/protocol/chio-egress-contract/src`) appends `chio_tls::unknown_root_hint(..)` when it is `Some`. |
| `crates/products/chio-cli/src/main.rs` | Where the top-level error is printed, print the hint on its own line when `chio_tls::unknown_root_hint(&error)` is `Some`. |

### crates/protocol/chio-provider-adapter-core

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }`. |
| `src/http.rs` | `HttpTransportError` (line 182 [V]) gains `#[error("TLS configuration was refused")] Tls(#[source] chio_tls::TlsError)`. The builder at line 313 [V] gains the call, mapped with `HttpTransportError::Tls`. |

### crates/products/chio-cli

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }` under `[dependencies]`. |
| `src/cli/conformance.rs` | Builder at line 314 [V] (blocking): add the call; map with the same `cli_other_error(format!("failed to build http client: {error}"))` the site uses. |
| `src/doctor/kernel_runtime.rs` | Builder at line 80 [V] (blocking): build the config first; on `Err` return the same `fail(self.name(), ..)` result the `Err(err)` arm of the `match` returns. |
| `src/doctor/oci.rs` | Builder at line 106 [V] (blocking): same pattern; a config error takes the branch the existing build error takes. |
| `src/main.rs` | First statement of `fn main()` (line 156 [V]): `if let Err(error) = chio_tls::install_process_default() { eprintln!("chio: {error}"); std::process::exit(2); }`. |

### crates/tooling/chio-conformance

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }`. |
| `src/native_suite.rs` | Builder at line 745 [V] (`reqwest::blocking::Client`, import at line 36 [V]): add the call; map with the `Http(error.to_string())` variant the site already uses (line 231 [V]). |
| `src/runner/restart_probe.rs` | Line 322 [V]: `Client::new()` becomes `Client::builder().tls_backend_preconfigured(..).build()`, both errors mapped to `RunnerError::InvalidSecurityMaterial(error.to_string())` (`src/runner.rs:162` [V]); the enclosing `run` returns `Result<_, RunnerError>` [V]. |
| `src/bin/chio_conformance_report.rs`, `src/bin/chio_conformance_runner.rs`, `src/bin/chio_econsim_runner.rs`, `src/bin/chio_native_conformance_fixture.rs`, `src/bin/chio_native_conformance_runner.rs` | First statement of each `main`: the `install_process_default` block above, with the binary's own name in the message. |
| `verdict_matrix/drivers/lambda/Cargo.toml` | Add `chio-tls = { workspace = true }`. |
| `verdict_matrix/drivers/lambda/src/lib.rs` | Builder at line 261 [V] (blocking): add the call; map into the function's existing `String` error. |
| `verdict_matrix/drivers/lambda/src/main.rs` | `main` (line 16 [V]): install block, returning `ExitCode::from(2)` on error. |

### examples/reference-swarm

| Path | Change |
|---|---|
| `Cargo.toml` | Add `chio-tls = { workspace = true }`. |
| `src/edge.rs` | Builders at lines 106 and 290 [V] (blocking): add the call. Both sites use `?`; map the `TlsError` into the function's error type the way the neighbouring `?` on `.build()` converts (box it if the function returns a boxed error). |
| `src/trust.rs` | Builder at line 23 [V]: same. |
| `src/main.rs` | `main` (line 67 [V]): install block, returning `ExitCode::from(2)` on error. |

### Binaries that build clients only through the contract helper

| Path | Change |
|---|---|
| `crates/products/chio-finding-market-canary/Cargo.toml`, `crates/products/chio-proof-room/Cargo.toml` | Add `chio-tls = { workspace = true }`. |
| `crates/products/chio-finding-market-canary/src/main.rs` | `main` (line 279 [V], `async fn main() -> ExitCode`): install block as the first statement, returning `ExitCode::from(2)`. |
| `crates/products/chio-proof-room/src/main.rs` | `main` (line 8 [V]): same. |

### Reviewed and left alone

- Manifests: the reqwest feature stays `rustls` in all 20 manifests that set it [V]. `rustls-no-provider` would make every client built without a process default panic at `.build()` [D], and about 150 test call sites in 35 files build `reqwest::Client::new()` or `Client::builder()` against plain-HTTP loopback servers [V]. Those test sites are not touched. See the question in section 9.
- Test files with reqwest constructors (for example `crates/products/chio-cli/tests/mcp_serve_http.rs`, 47 sites [V]): not touched. The three tests that connect over TLS are rewritten by a7c.
- `sdks/lambda/chio-lambda-extension`: it is its own workspace (`Cargo.toml:15` [V]); a7g owns it.

## 4. Plan corrections that apply

- Section 5.4: `Profile::External` is TLS 1.3 with `X25519MLKEM768` or `SECP384R1MLKEM1024` required.
- Section 2a D3: "`chio-tls` asserts at startup that the provider and key-exchange groups are the expected ones, because reqwest silently falls back when rustls versions differ."
- Section 12, `ws4-transport-identity.md` row: no `classical_exceptions`. No site takes a list of hosts allowed to use a classical group. A destination that offers neither hybrid group is unreachable.
- Section 8: the constructor gate is A5's. After this card its `reqwest-client` rows for the files above are still present (the constructors remain) and get the profile `external` when wave 8 regenerates the allowlist.

## 5. Dependencies and overlaps

**Must merge first:** `a7a-chio-tls.md`. **Same merge:** a7c, a7d, a7f, a7h.

| File | Other card | Owner |
|---|---|---|
| `crates/protocol/chio-egress-contract/Cargo.toml` | a7f rewrites the `ureq`, `webpki-roots`, `rcgen` lines and the `ureq-egress` feature | a7e owns the `chio-tls` line and the `reqwest-egress` feature line. a7f also needs `chio-tls` under `ureq-egress`; whichever lands second in the joint branch keeps one `chio-tls` line listed in both features. |
| `crates/protocol/chio-egress-contract/ARCHITECTURE.md` | a7f adds its own paragraph | Different paragraphs. |
| `crates/products/chio-cli/Cargo.toml` | a7b, a7h, A1 | a7e owns the `chio-tls` line. |
| `crates/products/chio-cli/src/main.rs` | a7h adds the control TLS root call after the install block | a7e owns the install block. |
| `crates/tooling/chio-conformance/Cargo.toml` | a7g (`jsonwebtoken`), wave 4 (`iroh`) | a7e owns the `chio-tls` line. |
| `Cargo.toml` (root) | all | a7e changes nothing in it unless the build lane must raise `reqwest` to 0.13.5 (section 9). |

Cross-operator links (pheromone relay, federation) are built by this card as `External`. Master plan section 6 carries a named cutover item (added 2026-12-11) that moves them to the `chio` profile once the federation directory delivers peer roots; nothing in this card may make that move harder, so keep the profile choice in one function per client.

## 6. Must not change

- The egress contract: DNS pinning, redirect handling, proxy refusal, retry policy, byte ceilings, the public API of `ContractClientBuilder` and `ContractClient`.
- `scripts/http-egress-marker-allowlist.tsv`, `scripts/check-http-egress-contract.sh`, `scripts/http_egress_client_scan.py`, and every marker comment.
- Timeouts, redirect policy and proxy settings at each site.
- Test files other than the ones named in section 7.
- The reqwest feature lists in every manifest.

## 7. Tests

No test is deleted.

`crates/protocol/chio-egress-contract/src/tests.rs`:

| Test | Asserts |
|---|---|
| `contract_client_tls_is_the_external_profile` | `chio_tls::ensure_client_profile(&external_tls()?, chio_tls::Profile::External)` is `Ok`, and `alpn_protocols == [b"http/1.1"]`. |
| `contract_client_build_fails_when_tls_is_unavailable` | A builder given `TlsUnavailable` through the same private path returns `Err` from `.build()`, and the error's `is_builder()` is true. |
| `contract_client_refuses_a_classical_only_https_server` | A local tokio-rustls server (the dev-dependencies already include tokio; build the server config by hand on a provider with `kx_groups = [X25519]`, certificate from `chio_pki::fixtures::external_fixture`) is refused: `send_with_contract` returns an error and the server observes no HTTP request. Needs `chio-pki = { workspace = true, features = ["test-fixtures"] }` and `tokio-rustls = { workspace = true }` as dev-dependencies; add them. |

`crates/protocol/chio-provider-adapter-core/src/http.rs` (test module):

| Test | Asserts |
|---|---|
| `transport_builds_with_the_external_profile` | `HttpTransport::new(valid_config)` (the type whose `new` is at line 300 [V]) is `Ok`. |

`crates/tooling/chio-conformance/src/runner/restart_probe/tests.rs`: its five existing constructor sites [V] are test code and stay; the existing tests must pass unchanged.

`crates/products/chio-cli`: add to `src/main_tests_surfaces.rs`:

| Test | Asserts |
|---|---|
| `process_default_tls_provider_is_external_after_install` | `chio_tls::install_process_default()` is `Ok` twice in a row. (Other tests in the same binary that build stock clients are unaffected: reqwest reads the default at build time and both providers work over plain HTTP.) |

Operator roots and the hint. The first, third and fifth rows are in `crates/protocol/chio-egress-contract/src/tests.rs` (they need an HTTP client and `chio-pki` fixtures); the others are in `crates/security/chio-tls/src/tests.rs`:

| Test | Asserts |
|---|---|
| `unknown_root_hint_names_the_way_to_add_a_root` | A contract client request to a local HTTPS server whose certificate comes from `chio_pki::fixtures::external_fixture` (a root the client does not trust) fails; `unknown_root_hint(&error)` is `Some(text)` and `text` contains `CHIO_TLS_EXTRA_ROOTS` and `Mozilla root set`. |
| `unknown_root_hint_is_none_for_other_failures` | A connection-refused error and a hostname-mismatch error both give `None`. |
| `extra_roots_file_makes_the_server_trusted` | With the fixture root written to a file and `extra_roots_from_path` given that path, through a test-only seam in the helper (test the function that takes a path, not the process environment), the same request succeeds. |
| `extra_roots_notice_names_count_and_fingerprints` | For a two-certificate bundle read with `extra_roots_from_path`: the notice contains `2 extra trust anchors` and the lowercase hex SHA-256 of each certificate's DER computed in the test. For an empty list: `None`. |
| `malformed_extra_roots_are_an_error` | A missing path, an empty file, a file with no certificate and a 65-certificate bundle each return `TlsError::ExtraRoots { .. }`. |
| `unreadable_extra_roots_file_is_an_error` | A missing path returns `Err`, and the client builder fails at `.build()`. |

One test per binary (ruled 2026-12-11). In each binary this card edits, the `install_process_default` block moves into a private `fn init_process_tls()` that `main` calls first. After the install it calls `chio_tls::operator_extra_root_fingerprints()`: on `Err` it prints the error and exits with status 2, the same as a provider error; on a non-empty list it writes `chio_tls::extra_roots_notice(..)` to standard error on one line, with the same macro the install error uses. So every process start shows the count and fingerprint of each extra root. The file gains:

| Test (in each bin file, under `#[cfg(test)]`) | Asserts |
|---|---|
| `main_installs_the_external_tls_default` | After `init_process_tls()`, `rustls::crypto::CryptoProvider::get_default()` is `Some` and its key exchange group names equal `chio_tls::Profile::External.key_exchange_groups()`. |

The binaries: `chio` (`crates/products/chio-cli/src/main.rs`), `chio-finding-market-canary`, `chio-proof-room`, the five under `crates/tooling/chio-conformance/src/bin/`, the lambda driver, and `examples/reference-swarm`. Run with `cargo test -p <package> --bins`.

Test code and the A5 gate: the stock `reqwest::Client` constructors that stay are test code. Run `python3 -I scripts/check-tls-constructors.py --mode report` on the branch; every line it prints as `new` must be a test site. Send those lines to the gate owner (WS7) so the allowlist carries them with profile `test`; this card does not regenerate the allowlist. A `new` line in production code is a defect in this branch.

## 8. Acceptance evidence

Run from the arc repo root on the build host, on `pq/a7-joint`.

1. `cargo check -p chio-egress-contract --all-features --all-targets` and `cargo check -p chio-provider-adapter-core -p chio-cli -p chio-conformance -p chio-finding-market-canary -p chio-proof-room -p reference-swarm --all-targets` must end with `Finished`. (Use the package name in `examples/reference-swarm/Cargo.toml` if it differs.)
2. `cargo test -p chio-egress-contract --all-features` (this includes `external_profile_reqwest`, which ran first), `cargo test -p chio-provider-adapter-core`, `cargo test -p chio-conformance --lib restart_probe`, `cargo test -p chio-cli --lib process_default_tls_provider`, and `cargo test -p <package> --bins main_installs_the_external_tls_default` for each of the six packages with a binary, must each end with `test result: ok`, `0 failed`.
3. Every production constructor is preconfigured. For each of these eleven files the two counts must be equal:
   ```
   for f in crates/protocol/chio-egress-contract/src/reqwest_helper.rs \
            crates/protocol/chio-egress-contract/src/operator_readiness.rs \
            crates/protocol/chio-provider-adapter-core/src/http.rs \
            crates/products/chio-cli/src/cli/conformance.rs \
            crates/products/chio-cli/src/doctor/kernel_runtime.rs \
            crates/products/chio-cli/src/doctor/oci.rs \
            crates/tooling/chio-conformance/src/native_suite.rs \
            crates/tooling/chio-conformance/src/runner/restart_probe.rs \
            crates/tooling/chio-conformance/verdict_matrix/drivers/lambda/src/lib.rs \
            examples/reference-swarm/src/edge.rs examples/reference-swarm/src/trust.rs; do
     a=$(git grep -cE 'Client::builder\(\)|Client::new\(\)|ClientBuilder::new\(\)' HEAD -- "$f" | cut -d: -f3)
     b=$(git grep -c 'tls_backend_preconfigured' HEAD -- "$f" | cut -d: -f3)
     [ "${a:-0}" = "${b:-0}" ] || echo "MISMATCH $f $a $b"
   done
   ```
   Must print nothing. (`reqwest_helper.rs` has one constructor and one hook after the edit; `Client::new()` must not remain in any of the eleven.)
4. One rustls: `cargo tree -p chio-cli -i rustls --depth 0` must print exactly one `rustls v0.23.49` line.
5. Ten binaries install the default:
   ```
   git grep -l 'chio_tls::install_process_default' HEAD -- crates/products crates/tooling examples
   ```
   Must print exactly: `crates/products/chio-cli/src/main.rs`, `crates/products/chio-cli/src/main_tests_surfaces.rs`, `crates/products/chio-finding-market-canary/src/main.rs`, `crates/products/chio-proof-room/src/main.rs`, the five `crates/tooling/chio-conformance/src/bin/*.rs` files, `crates/tooling/chio-conformance/verdict_matrix/drivers/lambda/src/main.rs`, `examples/reference-swarm/src/main.rs`.
6. `scripts/check-http-egress-contract.sh` must exit 0 with no finding.
7. `python3 -I scripts/check-tls-constructors.py --mode report` (from A5) must exit 0.
8. `cargo test -p chio-cli --test mcp_serve_http` must end with `test result: ok` (the untouched stock test clients still work).

## 9. Unverified

- **[U]** reqwest 0.13.2 (the locked version [V]) has `tls_backend_preconfigured` on both builders. A0 ran 0.13.5 and states the API is the same. If 0.13.2 lacks the name, the build lane raises the workspace line `reqwest = { version = "0.13.2", .. }` (`Cargo.toml:441` [V]) to `0.13.5` in this branch.
- **[U]** Assumption 8 in `ASSUMPTIONS.md` was shown for the `Chio` provider in a scratch crate; the `External` config through the same hook was not run.
- **[U]** A value of a type other than `rustls::ClientConfig` makes `.build()` fail with a builder error. A0 observed this at 0.13.5 with `rustls-no-provider`; with the `rustls` feature the code path was read, not run. If it does not fail, change `ContractClientBuilder::build` to return a new error enum and update the callers; that is a larger card and needs a ruling.
- **[U]** `install_process_default` in a process that also uses iroh with `tls-ring` (`chio-cli` and `chio-conformance` optional features [V]): iroh is assumed to pass its own provider and not read the process default. Wave 4 replaces that provider.
- **[U]** The AWS SDK clients in the tree do not read the process default provider (a7g).
- **[U]** No reqwest client reaches a `chio` profile listener. The sites were classified from their comments and the contract helper's callers (`chio-anchor`, `chio-link`, `chio-settle`, `chio-external-guards`, `chio-guard-registry`, `chio-siem`, `chio-api-protect` upstream, `chio-mcp-remote` identity provider and introspection fetches, `chio-pheromone-relay` peer client, `chio-proof-room`, `chio-finding-market-canary`) [V by search, not by reading each caller]. The pheromone relay client talks to relays of other operators; it is `External` here, and its listener must run the `public` profile. Whether cross-operator Chio links should be the `Chio` profile is a question for the plan steward: it needs each operator's ML-DSA-87 root delivered through the federation directory, which does not exist before the cutover.
- **[U]** Question for a ruling: keep the reqwest feature `rustls` (this card), or switch all 20 manifests to `rustls-no-provider` and rewrite about 150 test call sites so a missing process default panics. The card keeps `rustls` and relies on the explicit config at every production site, the process default in every binary, and A5's gate.
- **Release notes line (ruled 2026-12-11).** The PR adds one entry to the release notes file the repo uses (`CHANGELOG.md` at the root if present; otherwise put the text in the PR description for the release owner): "Outbound HTTP clients no longer read the operating system trust store; name private roots in `CHIO_TLS_EXTRA_ROOTS`. Outbound HTTP clients now speak HTTP/1.1 only."
- **HTTP/1.1 only (ruled 2026-12-11: accepted for Phase A).** Third-party endpoints these clients call, so the cost can be judged later. The list is by crate purpose, from the crate names and the site comments; each caller was not read. Model provider APIs (`chio-provider-adapter-core`): the endpoints most likely to prefer HTTP/2, for many concurrent streamed responses. Chain and oracle RPC endpoints (`chio-anchor`, `chio-link`, `chio-settle`). Third-party guard services (`chio-external-guards`). OCI registries (`chio-guard-registry`, `chio doctor oci`). SIEM collectors (`chio-siem`). The protected upstream API (`chio-api-protect`). Identity providers: OIDC discovery, JWKS and token introspection (`chio-mcp-remote`). Other operators' relays (`chio-pheromone-relay`). The conformance and example drivers. With HTTP/1.1 each concurrent request takes its own connection from reqwest's pool; nothing breaks, but a busy provider adapter opens more connections.
- **Behaviour change to announce (ruled 2026-12-11).** The Mozilla root set from `chio-tls` replaces the operating-system trust store these clients read today through `rustls-platform-verifier`. A private root that an operator installed in the OS store is no longer trusted until it is also named in `CHIO_TLS_EXTRA_ROOTS`; the unknown-root hint says so, and the release notes must.
- **[U]** `HttpTransport` is the name of the type built at `http.rs:300`; the `impl` header was not read.

## Steward read (2026-12-12)

Read in full by the plan steward. Accepted, with one condition before the joint merge. The last but four bullet of section 9 ("No reqwest client reaches a `chio` profile listener") is the one assumption whose failure is silent until run time: a reqwest client pointed at a Chio-profile listener fails the handshake. Since the trust service now has a Chio-profile control listener and a public-profile web listener (card a7i), the worker's first task after the External handshake test is to read each caller of the contract helper named in that bullet far enough to state its target (third party, operator back end, or a Chio listener, and which one), as a table in the PR description. Any client whose target is a Chio control listener is moved to the a7h control client or, if it only reads web-listener routes, pointed at the web listener, and the PR says which. The `rustls` versus `rustls-no-provider` question in section 9 stays as the card has it: keep `rustls`.
