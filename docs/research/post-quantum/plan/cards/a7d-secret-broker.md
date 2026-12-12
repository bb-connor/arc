# A7d: the secret broker builds TLS through `chio-tls`; its `ring` provider goes

Master plan: section 5.4, section 6 item A7, section 7 row 13. Size L (raised from M on 2026-12-11: the card also converts two CI-run example harnesses, section 3 "Example harnesses"). Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[A0]** `a0-results.md` rows 6 to 8; **[U]** not verified (section 9).

Fourth card of the TLS track. The split is in `a7a-chio-tls.md`. **Lands in one merge with a7c, a7e, a7f and a7h.**

## 1. Goal

`chio-secret-broker` no longer builds a rustls configuration and no longer enables rustls's `ring` and `tls12` features. Its outbound client to third-party HTTPS destinations is the `External` profile; its client to a local adapter and the host adapter listener (`HostHttpsServer`) are the `Chio` profile with a SHA-256 pin on the adapter's one self-signed ML-DSA-87 certificate.

## 2. Branch

`pq/a7d`, from arc `main` after `pq/a7a` and `pq/a7b` have merged. One of the five branches of the joint merge; the build lane runs section 8 on `pq/a7-joint`.

## 3. Files and crates

### crates/security/chio-secret-broker

| Path | Change |
|---|---|
| `Cargo.toml` | Line 50 [V]: `rustls = { workspace = true }` (drops `ring` and `tls12`). Delete `webpki-roots = "1"` (line 59 [V]). Add `chio-tls = { workspace = true }`. Under `[dev-dependencies]` delete `rcgen = "0.13"` (line 77 [V]) and add `chio-pki = { workspace = true, features = ["test-fixtures"] }`. |
| `src/generic_https/rustls_transport.rs` | See "Client" below. |
| `src/host_https.rs` | See "Listener" below. |
| `src/generic_https/local_adapter.rs` | No logic change. The 16,384-byte bound on `certificate_der` (lines 31 to 32 [V]) stays: an ML-DSA-87 self-signed certificate is about 7.5 KB [A0]. Update the doc comment on `certificate_der` (line 16 [V]) to say "one self-signed ML-DSA-87 certificate, trusted by SHA-256 pin". |
| `src/docker_adapter/server.rs`, `src/repository_adapter.rs` | Doc comments on `certificate_der` (lines 10 and 34 [V]) get the same wording. No logic change. |
| `src/generic_https.rs` | Test module only (lines 1053 to 1083 [V]): see section 7. |
| `src/process_boundary_tests/mod.rs`, `src/process_boundary_tests/roles.rs` | Test code only: see section 7. |
| `ARCHITECTURE.md`, `README.md` | Where either names the `ring` provider, TLS 1.2, or "public web roots" for the local adapter, restate: third-party destinations use the `External` profile (two hybrid groups, Mozilla roots from `chio-tls`); local adapters use the `Chio` profile with a pinned ML-DSA-87 certificate. |

**Client** (`src/generic_https/rustls_transport.rs`):

```rust
pub(crate) struct RustlsPinnedHttpsTransport {
    tls_config: Arc<ClientConfig>,
    profile: chio_tls::Profile,
    leaf_certificate_sha256: Option<[u8; 32]>,
}
```

- `new()` (lines 31 to 47 [V]): `chio_tls::external_client(&chio_tls::ExternalTrust::from_environment()?, None, &[b"http/1.1"])` (Mozilla roots plus the operator's `CHIO_TLS_EXTRA_ROOTS`; `from_environment` is added to `chio-tls` by a7e and must be on the joint branch first), `profile: Profile::External`. Map the error to `BrokerError::Invariant("TLS protocol configuration failed".to_string())` as today.
- `for_local_adapter(certificate: &[u8])` (lines 49 to 68 [V]): `let der = CertificateDer::from(certificate.to_vec()); let pin = chio_tls::leaf_sha256(&der); let trust = chio_tls::ChioTrust::from_roots(vec![der])?.with_leaf_pin(pin);` then `chio_tls::chio_client(&trust, None, &[b"http/1.1"])`, `profile: Profile::Chio`, `leaf_certificate_sha256: Some(pin)`. `TlsError::InvalidRoot` and `EmptyTrust` map to `BrokerError::InvalidRequest("invalid local adapter certificate".into())`; any other error to `BrokerError::Invariant(..)`.
- `#[cfg(test)] with_tls_config` (lines 70 to 76 [V]) becomes `with_tls_config(tls_config: Arc<ClientConfig>, profile: chio_tls::Profile)`.
- `dispatch` (from line 80 [V]): after `complete_io` succeeds and before the existing peer-certificate test at lines 114 to 125 [V], add `chio_tls::ensure_negotiated(&connection, self.profile)` and map its error to `BrokerError::Upstream("TLS peer verification did not complete".to_string())`. Keep the existing post-handshake pin comparison at lines 126 to 136 [V] unchanged; it is now a second check behind the pin inside the verifier.
- Remove the `RootCertStore` import if it is unused outside tests.

**Listener** (`src/host_https.rs`, lines 105 to 116 [V]):

```rust
let mut key = private_bytes(&config.private_key_file, 16_384)?;
let identity = chio_tls::Identity::new(
    vec![CertificateDer::from(config.certificate_der)],
    PrivatePkcs8KeyDer::from(std::mem::take(&mut *key)).into(),
)
.map_err(|_| denied())?;
let tls = chio_tls::chio_server(identity, chio_tls::ClientAuth::None, &[b"http/1.1"])
    .map_err(|_| denied())?;
```

The key file stays raw PKCS#8 DER. With ML-DSA-87 that is the 54-byte seed-only form [A0]; the 16,384-byte read bound stays. After each accepted handshake in the serving loop (the place that builds `ServerConnection` and `StreamOwned`, imports at lines 16 to 19 [V]) call `chio_tls::ensure_negotiated(&connection, chio_tls::Profile::Chio)` once the handshake has completed and drop the connection on error. The bearer check, the loopback-only bind rule and the adapter timeout rule (lines 89 to 104 [V]) do not change.

### Adapter certificate: how an operator makes one, and how long it lives (lead ruling 2026-12-11)

Before this card nothing in the tree creates the adapter certificate: the embedding process supplies certificate bytes and a key file, the certificate lives as long as whoever made it chose, and nothing renews it [V: no production constructor of `HostHttpsConfig`, `DockerHttpsServer` or `RepositoryHttpsServer` configuration in `crates/security`, `crates/products/chio-cli/src` or `crates/products/chio-wall`]. After the joint merge the certificate must be ML-DSA-87, so operators need a generator:

```
chio pki pinned-leaf --ip 127.0.0.1 --validity-days 30 --out-cert adapter.der --out-key adapter.key
```

The command is defined and tested in `a7b-chio-pki.md` (the `chio pki` surface lands there). It writes the key with mode 0600 and never prints it, writes the certificate, refuses to overwrite either file, and prints the SHA-256 pin. Validity is 30 days by default and at most 90.

| Path | Change |
|---|---|
| `README.md` | New section "Adapter certificate": the command above; where each output goes (`adapter.der` bytes into `certificate_der`, `adapter.key` as `private_key_file`); rotation is a new run plus a configuration change before `not_after`; and the weakness in these words: "A stolen adapter key works until the pin is changed. The certificate is trusted by its SHA-256 pin, not by a root, so there is no expiry-based revocation shorter than its validity. To revoke, generate a new certificate and replace `certificate_der` in the broker configuration; the old one is refused at once." |
| `ARCHITECTURE.md` | One sentence with the two bounds: root-signed leaves 7 days, this pinned leaf up to 90. |
| tests | `local_adapter_accepts_a_thirty_day_pinned_certificate`: a certificate from `chio_pki::self_signed_leaf` with `PINNED_LEAF_VALIDITY_DEFAULT_SECS` completes the adapter handshake under its pin. `local_adapter_refuses_an_expired_pinned_certificate`: one generated with `now` set 91 days in the past is refused by the client with `BrokerError::Upstream(_)` even though its pin matches (the verifier checks dates before the pin). |

### Example harnesses that reach the broker over TLS (lead ruling 2026-12-11: converted in this card)

Two example harnesses that CI runs make classical certificates with `openssl` and put Python's `ssl` module on a link that this card makes Chio profile. Left alone they fail at the joint merge. They are converted here, with Rust on every Chio-profile end, so the merge depends neither on the runner's OpenSSL version nor on assumption 11 (a non-Rust TLS stack completing a Chio-profile handshake).

What is there today [V]:

| File | What it does | Why it breaks |
|---|---|---|
| `examples/postgres-job-swarm/resources.py:97-113` | `openssl req -x509 -newkey rsa:2048` makes the adapter certificate, then converts certificate and key to DER for `certificate_der` and `private_key_file` of the gateway's endpoints (`crates/platform/chio-finding-market-store-postgres/examples/agent_jobs/adapter.rs:50,162`, served by this crate's `HostHttpsServer`). | The listener refuses a key that is not ML-DSA-87. |
| `examples/postgres-job-swarm/qualify_resource.py:37-70` | Python `ssl.create_default_context(cafile=cert.pem)` and `HTTPSConnection` dial the adapter listener directly. | Python would need ML-KEM-1024 and ML-DSA-87. |
| `examples/postgres-job-swarm/test_mediation.py:44-56` | `test_resource_certificate_is_a_server_leaf` reads the certificate with `openssl x509 -text`. | Needs an OpenSSL that parses ML-DSA-87. |
| `examples/mini-swe-recovery/broker_campaign.py:59-112` | `certificate(root)`: the same `openssl` RSA certificate, used for both rows below. | As the first row. |
| `examples/mini-swe-recovery/broker_campaign.py:275-281` | A Python `ssl.PROTOCOL_TLS_SERVER` listener (`minimum_version = TLSv1_2`) is the stand-in model provider. The broker reaches it as a pinned local adapter (`"adapter": {.., "certificateDer": cert}`, line 394-398), so the link is the Chio profile, not the External one. | Python would need to serve ML-KEM-1024 with an ML-DSA-87 certificate. |
| `examples/mini-swe-recovery/broker_campaign.py:286-291` | The same certificate goes to the `chio-docker-adapter` or `chio-repository-adapter` binary (this crate) as `certificate_der`. | As the first row. |

Changes:

| Path | Change |
|---|---|
| `crates/security/chio-secret-broker/examples/loopback_tls_bridge.rs` (new) | The Rust stand-in. An example target of this existing crate, not a workspace member and not a `[[bin]]`, so it is in no release artifact. Declare it in `Cargo.toml` as `[[example]] name = "loopback_tls_bridge"`. It builds TLS only through `chio-tls` and has two subcommands. `terminate --listen 127.0.0.1:PORT --cert <DER file> --key <PKCS#8 DER file> --forward 127.0.0.1:PORT`: a `chio_tls::chio_server` listener (no client certificate, ALPN `http/1.1`) that copies bytes both ways to a plain loopback TCP connection. `originate --listen 127.0.0.1:PORT --connect 127.0.0.1:PORT --server-name <name> --pin-cert <DER file>`: a plain loopback listener that opens one `chio_tls::chio_client` connection per accepted connection, with `ChioTrust::from_roots(vec![cert])?.with_leaf_pin(leaf_sha256(&cert))`, and copies bytes both ways. Rules: both `--listen` and `--forward`/`--connect` addresses must be loopback, else exit non-zero before binding; port 0 is allowed and the bound address is printed as one JSON line `{"ready":true,"listen":"127.0.0.1:N"}` on standard output; a failed handshake closes the plain side with no bytes written; `chio_tls::ensure_negotiated(.., Profile::Chio)` runs after each handshake and a failure closes both sides; the key file is read with this crate's `private_bytes` rule (regular file, owner only); no key or certificate bytes are logged. Use the same I/O style as `src/host_https.rs` (no new dependency). The header comment and the `--help` text (top-level and both subcommands) both say, in these words or closer: "Test tool. Forwards plaintext on loopback. Must not be deployed." |
| `examples/postgres-job-swarm/resources.py` | `_prepare`: delete the three `openssl` commands. Run `<chio> pki pinned-leaf --dns postgres-jobs.chio.invalid --validity-days 1 --out-cert resources/cert.der --out-key resources/key.der` (the name is `SERVER_NAME` [V]); read `cert.der` for `certificate_der`. `ResourceGateway` takes the `chio` path as a new required constructor argument. No `cert.pem` or `key.pem` is written any more. |
| `examples/postgres-job-swarm/qualify_resource.py` | New required arguments `--chio` and `--tls-bridge`. Delete `import ssl`, the `ssl` context and `wrap_socket`. For each route start `loopback_tls_bridge originate --listen 127.0.0.1:0 --connect 127.0.0.1:<adapter port> --server-name postgres-jobs.chio.invalid --pin-cert resources/cert.der`, read the ready line, and send the same HTTP request over plain `http.client.HTTPConnection` to the bridge. `refused` keeps `RemoteDisconnected` and `ConnectionError` and drops `ssl.SSLError`. Add one new negative step: a bridge started with a second, different pinned-leaf certificate as `--pin-cert` must make `call` fail (the pin is still checked on this path). |
| `examples/postgres-job-swarm/test_mediation.py` | `test_resource_certificate_is_a_server_leaf` is deleted with a comment citing `#2054`: the properties it read (not a CA, server-auth usage, the DNS name) are asserted in Rust by `leaf_usage_sets_extended_key_usage` and `pki_pinned_leaf_writes_files_and_prints_only_the_pin` in `a7b-chio-pki.md`. Replace it with `test_resource_gateway_asks_chio_for_the_certificate`: with `host.command` patched, `_prepare` issues exactly one command, whose arguments are the `pki pinned-leaf` line above, and no command named `openssl`. The other tests that patch `_spawn` must patch the certificate command the same way, because `python3 -m unittest discover` runs before the `chio` binary is built (`.github/workflows/postgres-job-swarm.yml:65-68` [V]). |
| `examples/postgres-job-swarm/qualify.py`, `qualify_claim_loss.py`, `live.py` | Pass their existing `--chio` path into `ResourceGateway`. No other change. |
| `examples/postgres-job-swarm/README.md` | Line 65 [V] "Requires Docker, OpenSSL and Rust" stays true (OpenSSL still makes the Postgres server's certificates in `postgres.py`, a registered third-party link, see below); add that the adapter certificate comes from `chio pki pinned-leaf` and that `qualify_resource.py` reaches the adapter through the Rust bridge. |
| `examples/mini-swe-recovery/broker_campaign.py` | `certificate(root)`: replace the three `openssl` commands by one `chio pki pinned-leaf --dns <HOST> --validity-days 1 --out-cert cert.der --out-key key.der`. Line 115 [V] cleans up four names; it now lists the two that exist. The stand-in provider: delete `import ssl` and the `SSLContext` block; `ThreadingHTTPServer` binds a second, plain loopback port chosen with port 0; start `loopback_tls_bridge terminate --listen 127.0.0.1:<provider_port> --cert cert.der --key key.der --forward 127.0.0.1:<plain port>` through the existing `_spawn` so it is stopped with the other children. The `Provider` handler class is not changed. The adapter endpoint (`certificate_der`, `private_key_file`) and the route's `certificateDer` keep reading `cert.der` and `key.der`. The bridge path comes from a new environment variable `CHIO_LOOPBACK_TLS_BRIDGE`, read the way `CHIO_DOCKER_ADAPTER` is (line 337 [V]). |
| `examples/mini-swe-recovery/README.md` | Where it names OpenSSL or the certificate (one line [V]), restate as above. |
| `.github/actions/prepared-native-broker` | Also build `cargo build --locked -p chio-secret-broker --example loopback_tls_bridge` with the profile and target that action already uses for `chio-docker-adapter`, and export its path as `CHIO_LOOPBACK_TLS_BRIDGE`. Read the action first; it was not read for this card ([U] in section 9). |
| `.github/workflows/process-workers.yml` | In the bundle step (lines 242 to 250 [V]) add `install -m 755 "$CHIO_LOOPBACK_TLS_BRIDGE" "$bundle/chio-loopback-tls-bridge"`; where the consuming job prints `CHIO_DOCKER_ADAPTER=%s/chio-docker-adapter` (line 325 [V]) add the matching `CHIO_LOOPBACK_TLS_BRIDGE` line. If the bundle's contents are pinned by a checker (`scripts/tests/check-process-ci-inventory.test.py`, `scripts/tests/process-consumer-jobs.test.py` [V, names only]), update the expected list in the same commit. |
| `.github/workflows/postgres-job-swarm.yml` | After line 67 [V] add `cargo build --locked -p chio-secret-broker --example loopback_tls_bridge` and copy it into `$job_root` as line 77 does for `agent-jobs`; add `--chio "$CHIO_JOB_FIXTURE_ROOT/chio" --tls-bridge "$CHIO_JOB_FIXTURE_ROOT/loopback-tls-bridge"` to the `qualify_resource.py` line (89 [V]). Add `crates/security/chio-secret-broker/**` to both `paths` lists if it is not there. |

Not changed, with the reason:

- `examples/postgres-job-swarm/postgres.py:50-112` makes an RSA authority and server certificate for the Postgres container. That is the database link (sqlx's own TLS, register row in `a7g-sqlx-jwt-ring-removal.md`); a classical server certificate is valid there and this card does not touch it.
- `crates/platform/chio-finding-market-store-postgres/examples/agent_jobs/adapter.rs` passes `certificate_der` through to `HostHttpsServer`; it follows the listener change with no edit.
- `chio-docker-adapter` and `chio-repository-adapter` (this crate's binaries) take the new certificate through the unchanged configuration schema.

**Complete list (searched 2026-12-11).** Every folder and script that `.github/workflows/postgres-job-swarm.yml` and `.github/workflows/process-workers.yml` run was searched, each as its own folder, for certificate creation and TLS use (`openssl`, `import ssl`, `ssl.`, `https://`, `HTTPSConnection`, `node:tls`, `node:https`, `x509`, `certificate_der`, `certificateDer`, `cert.pem`, `.crt`, `rcgen`, `rustls`, `sslmode`): `examples/repository-review`, `examples/shared-resource-swarm`, `examples/process-starter`, `examples/mini-swe-recovery`, `examples/postgres-job-swarm`, `sdks/typescript/packages/ai-sdk-process`, `sdks/typescript/packages/process`, `sdks/python/chio-process`, `sdks/python/chio-mini-swe`, `sdks/python/chio-langgraph`, `crates/products/chio-cli/tests/process_host`, `crates/platform/chio-finding-market-store-postgres/examples`, and the scripts `qualify-process-packages.py`, `package-repository-review.py`, `prepare-enforced-native-fixture.py`, `prepare-native-python-runtime.py`, `check-process-dependencies.py`, `check-native-protocol-ci.py`. Beyond the files in the tables above, the only hits are: third-party model provider URLs called with the language's own TLS stack (`examples/shared-resource-swarm/provider.py:37,43`, `examples/shared-resource-swarm/ai_sdk_worker.mjs:59`, `sdks/python/chio-mini-swe/src/chio_mini_swe/provider.py:58-59` [V]), which are not Chio links and are not affected; URL strings in tests and documents; and dependency-name text in `scripts/check-process-dependencies.py`. `examples/repository-review`, `examples/process-starter`, the two TypeScript packages, `chio-process`, `chio-langgraph` and `process_host` make no certificate and open no TLS connection.

## 4. Plan corrections that apply

- Section 5.4: `chio-tls` is the only place a TLS config is built; "`ring` and `ureq` 2 leave the tree".
- Section 12, `ws4-transport-identity.md` row: "Pins are SHA-256." The broker's pin is already SHA-256 of the DER certificate [V]; it stays.
- Section 12, same row: no `classical_exceptions`. The `External` client has no per-destination list of allowed classical groups. A third-party destination that offers neither hybrid group is unreachable; that is the intended result (section 7 row 13).
- Section 4 (out of scope): XChaCha20 and the broker subkey split do not change. Nothing at rest is touched here.

## 5. Dependencies and overlaps

**Must merge first:** `a7a-chio-tls.md`, `a7b-chio-pki.md` (for `chio_self_signed_fixture` and `external_fixture`). **Same merge:** a7c, a7e, a7f, a7h.

| File | Other card | Owner |
|---|---|---|
| `crates/security/chio-secret-broker/Cargo.toml` | A1 if it edits pq feature text here | a7d owns the four dependency edits. |
| `scripts/check-dependency-budget.py` | none | Not edited by the author. The broker's package ceiling is 483 [V]; this card removes `ring`, `webpki-roots` and `rcgen` 0.13 from the broker's graph and adds `chio-tls` and `webpki-root-certs`. If the count rises, the build lane updates the ceiling with a comment line in the style of the existing ones, in this branch. |
| `scripts/tls-constructors-allowlist.tsv` | A5 | Not touched; `stale` lines in report mode are expected. |

| `.github/workflows/postgres-job-swarm.yml`, `.github/workflows/process-workers.yml` | `w0-cutover-frontier.md` edits 31 workflow files; `a7g-sqlx-jwt-ring-removal.md` requires the postgres job to stay green | a7d owns only the lines named in section 3. If W0 has merged first, apply them on top of its form. |
| `examples/postgres-job-swarm/**`, `examples/mini-swe-recovery/broker_campaign.py` | none found in the cards folder | a7d. |
| `crates/products/chio-cli` (`chio pki pinned-leaf`) | `a7b-chio-pki.md` | a7b; the harnesses only call the command. |

No other card edits a file under `crates/security/chio-secret-broker/src`.

## 6. Must not change

- The adapter configuration schemas (`chio.repository-https-adapter.v1` and the others): `certificate_der` stays one DER certificate, `private_key_file` stays one raw PKCS#8 DER file.
- Destination pinning by resolved address, the redirect refusal, the HTTP parser and its size limits, the deadline socket.
- The bearer file format and its constant-time comparison.
- Secret storage, the master key, XChaCha20, HMAC: nothing at rest.
- The `PinnedHttpsTransport` trait and `GenericHttpsExecutor` signatures.

## 7. Tests

No test is deleted or renamed. The crate is under `crates/security/`: no new bare `assert!(x.is_err())` [V]. The existing tests use `chio_test_support::prelude::*` helpers (`test_expect`) [V]; keep that style.

Fixture mapping for existing tests:

| File and site | Today | After |
|---|---|---|
| `src/generic_https/rustls_transport.rs` tests, `local_tls_server` (lines 796 to 818 [V]) | rcgen self-signed, `ring` server and client configs | `chio_pki::fixtures::external_fixture(&["localhost"])`; server from `chio_tls::public_server(Identity::new(vec![leaf, root], key)?, ClientAuth::None, &[b"http/1.1"])`; client from `chio_tls::external_client(&ExternalTrust::web_pki_with(vec![root])?, None, &[b"http/1.1"])`. `local_executor` (line 905 [V]) passes `Profile::External` to `with_tls_config`. These tests model a third-party upstream. |
| `src/generic_https.rs` tests (lines 1053 to 1083 [V]) | two rcgen self-signed certificates for `adapter.example`, `ring` server | `trusted` and `other` from two calls to `chio_pki::fixtures::chio_self_signed_fixture(&["adapter.example"])`; server from `chio_tls::chio_server`. `certificate_der: trusted.leaf_der.to_vec()`. These tests model a local adapter. |
| `src/process_boundary_tests/mod.rs` (rcgen at line 30 [V]) | rcgen self-signed written to the files named by the certificate and key environment variables | `external_fixture(&["localhost"])`; write `leaf_der` and the raw `leaf_key_der` bytes. If the fake upstream must present a chain, write `root_der` to a third file and pass both; otherwise make the leaf the only certificate and trust it directly. |
| `src/process_boundary_tests/roles.rs` lines 37 to 52 [V] (client) and 300 to 316 [V] (fake upstream) | `ring` client and server configs | `chio_tls::external_client(&ExternalTrust::web_pki_with(vec![certificate])?, ..)` with `Profile::External`; `chio_tls::public_server(..)`. |

New tests:

| File | Test | Asserts |
|---|---|---|
| `src/generic_https/rustls_transport.rs` | `third_party_transport_is_the_external_profile` | `chio_tls::ensure_client_profile(&RustlsPinnedHttpsTransport::new()?.tls_config, Profile::External)` is `Ok`. |
| same | `third_party_transport_refuses_a_classical_only_upstream` | A local server on a provider with `kx_groups = [X25519]` and TLS 1.3: dispatch returns `BrokerError::Upstream(message)` with `message == "TLS handshake failed"`. |
| same | `third_party_transport_refuses_a_chio_profile_upstream` | A `chio_server` upstream: same error. |
| `src/generic_https.rs` | `local_adapter_transport_negotiates_mlkem1024_and_enforces_the_pin` | Against the `trusted` fixture the request succeeds; against a server holding `other` it fails with `BrokerError::Upstream(_)` (refused inside the handshake by the pin). |
| same | `local_adapter_refuses_a_p384_certificate` | `RustlsPinnedHttpsTransport::for_local_adapter` with the `external_fixture` leaf succeeds in building (the certificate parses), and the handshake against a `public_server` holding it fails with `BrokerError::Upstream(_)`. |
| `src/host_https.rs` (test module, create if absent) | `host_listener_refuses_a_non_ml_dsa_87_key` | `HostHttpsServer::bind` with the P-384 fixture certificate and key returns the `denied()` error (compare the rendered message with `denied()`'s). |
| same | `host_listener_refuses_a_stock_rustls_client` | A client built from `rustls::crypto::aws_lc_rs::default_provider()` trusting the certificate fails its handshake with `rustls::Error::AlertReceived(_)` or `PeerIncompatible(_)`. |

`crates/security/chio-secret-broker/examples/loopback_tls_bridge.rs` (`#[cfg(test)] mod tests` in the example file; certificates from `chio_pki::fixtures`):

| Test | Asserts |
|---|---|
| `terminate_then_originate_carries_bytes_both_ways` | A plain echo listener behind `terminate`, an `originate` in front pinned to the same certificate: bytes written to the plain front come back unchanged. |
| `originate_refuses_a_certificate_other_than_the_pin` | `originate` pinned to a second self-signed certificate for the same name: the plain client's connection is closed with zero bytes received, and the echo listener saw no bytes. |
| `terminate_refuses_a_stock_classical_client` | A rustls client with the stock provider restricted to X25519 fails its handshake against `terminate`, and the forward side saw no connection. |
| `non_loopback_address_is_refused_before_binding` | `--listen 0.0.0.0:0`, and `--forward` or `--connect` to a non-loopback address, each return the argument error; no socket is bound. |
| `help_text_says_it_is_a_test_tool` | The rendered `--help` of the top level and of each subcommand contains "Must not be deployed". |
| `terminate_refuses_a_p384_key` | A P-384 certificate and key from `external_fixture` are refused at startup. |

Python: `test_resource_gateway_asks_chio_for_the_certificate` (section 3). The end-to-end proof for the two harnesses is the two workflows on the joint pull request (acceptance step 12).

## 8. Acceptance evidence

Run from the arc repo root on the build host, on `pq/a7-joint`.

1. `cargo check -p chio-secret-broker --all-targets --all-features` must end with `Finished`.
2. `cargo test -p chio-secret-broker` must end with `test result: ok` and `0 failed` for every test binary.
3. `scripts/check-secret-broker-boundary.sh` must exit 0.
4. No `ring` in the broker's graph:
   ```
   cargo tree -p chio-secret-broker -e normal -i ring
   ```
   Must print nothing or fail with "did not match any packages".
5. No constructor and no `ring` provider in the broker:
   ```
   git grep -nE 'crypto::ring|(Client|Server)Config::builder|with_safe_default_protocol_versions|webpki_roots|rcgen::' HEAD -- crates/security/chio-secret-broker
   ```
   Must print nothing.
6. `git grep -nE '"ring"|"tls12"|webpki-roots|rcgen' HEAD -- crates/security/chio-secret-broker/Cargo.toml` must print nothing.
7. `python3 scripts/check-dependency-budget.py` (with the arguments CI passes) must exit 0, after the ceiling edit described in section 5 if one is needed.
8. `python3 scripts/check-negative-assertions.py` must exit 0.
9. `cargo test -p chio-secret-broker --example loopback_tls_bridge` must end with `test result: ok` and `0 failed`, with the six tests of section 7 in the output.
10. No classical certificate and no Python TLS on a Chio-profile link in the two harnesses:
    ```
    git grep -nE 'openssl|import ssl|ssl\.|HTTPSConnection|rsa:' HEAD -- examples/mini-swe-recovery/broker_campaign.py examples/postgres-job-swarm/resources.py examples/postgres-job-swarm/qualify_resource.py examples/postgres-job-swarm/test_mediation.py
    ```
    Must print nothing except, in `test_mediation.py`, the one assertion that no command is named `openssl`.
11. `PYTHONPATH=sdks/python/chio-process/src python3 -m unittest discover -s examples/postgres-job-swarm -p 'test_*.py'` must end with `OK` (it needs no `chio` binary and no Docker).
12. On the joint pull request, the workflows `postgres-job-swarm` and `process-workers` must be green. They need Docker and are not run on the build lane; the pull request links both runs. If either cannot be run before merge, the pull request says so in its first paragraph and the plan steward decides.
13. The bridge is in no release artifact: `git grep -n -e 'loopback_tls_bridge' -e 'loopback-tls-bridge' -e '--examples' HEAD -- .github/workflows/release-binaries.yml deploy/docker` must print nothing (on origin/main that workflow has no `--example` and no `examples/` line [V]), and `git grep -n 'loopback_tls_bridge' HEAD -- crates/security/chio-secret-broker/Cargo.toml` must print only the `[[example]]` entry, never a `[[bin]]`. If another workflow publishes artifacts, run the same grep on it and name it in the pull request.
14. The musl release build of the broker still builds: run the broker build step from `.github/workflows/release-binaries.yml` lines 290 to 294 [V] for the musl target and confirm it ends with `Finished`.

## 9. Unverified

- **[U]** The serving loop of `HostHttpsServer` (below line 125) was not read. The card names the place by what it does. Likewise the body of `process_boundary_tests/mod.rs` beyond its imports.
- **[U]** The broker's MCP binary is built for musl [V, `scripts/check-dependency-budget.py:78`]. The broker used rustls's `ring` provider; whether that was to avoid building `aws-lc-sys` on musl was not established. `aws-lc-rs` is already in the broker's wider graph through other crates (the budget script lists it as denied only for the confinement helper [V]), but step 14 is the real check.
- **[U]** rustls accepts a self-signed ML-DSA-87 end-entity certificate as its own trust anchor. The same shape works today with classical certificates in this crate [V].
- **Adapter certificate lifetime (lead ruling 2026-12-11).** `chio_pki::self_signed_leaf` allows up to 90 days for this pinned certificate (default 30); the 7-day cap stays on every root-signed leaf. Section 3 "Adapter certificate" has the rule and the command.
- **[U]** `BrokerError` variant names used in the new tests (`Upstream`, `Invariant`, `InvalidRequest`, `AuthorizationDenied`) are the ones in the code read [V]; the exact error a handshake refused by the pin surfaces as was not run.
- **Example harnesses (lead ruling 2026-12-11).** Converted in this card with a Rust stand-in; section 3 "Example harnesses" has the list and the search that produced it.
- **[U]** `.github/actions/prepared-native-broker` was not read. The card assumes it builds this crate's adapter binaries and exports their paths (`CHIO_DOCKER_ADAPTER`, `CHIO_REPOSITORY_ADAPTER` are used at `process-workers.yml:247-248` [V]).
- **[U]** Whether `scripts/tests/check-process-ci-inventory.test.py` or `scripts/tests/process-consumer-jobs.test.py` pin the bundle's file list or the workflow text was not read; the worker reads both before editing the workflows.
- **[U]** The `Provider` handler in `broker_campaign.py` was not read in full. If it reads anything from the TLS socket itself (peer address aside), that part moves to the bridge or is dropped with a note in the pull request.
- **[U]** The stand-in provider's reply framing (`Connection: close`, line 272 [V]) works through a byte-copying bridge only if the bridge propagates half-close in both directions; the first test in the bridge's table covers the echo case, the workflow run covers the real one.
- **[U]** How `broker_campaign.py` learns the `chio` binary path was not read; `examples/mini-swe-recovery/qualify.py` is given `--chio` by the workflow (line 351 [V]) and the worker threads that path to `certificate(root)`.
- **[U]** `qualify.py`, `qualify_claim_loss.py` and `live.py` in `examples/postgres-job-swarm` were not opened; the card assumes they build `ResourceGateway` and already hold a `--chio` path (the workflow passes `--chio` to the first two, lines 90 and 93 [V]).
