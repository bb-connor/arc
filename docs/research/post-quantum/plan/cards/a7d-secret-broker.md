# A7d: the secret broker builds TLS through `chio-tls`; its `ring` provider goes

Master plan: section 5.4, section 6 item A7, section 7 row 13. Size M. Owner WS4.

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
9. The musl release build of the broker still builds: run the broker build step from `.github/workflows/release-binaries.yml` lines 290 to 294 [V] for the musl target and confirm it ends with `Finished`.

## 9. Unverified

- **[U]** The serving loop of `HostHttpsServer` (below line 125) was not read. The card names the place by what it does. Likewise the body of `process_boundary_tests/mod.rs` beyond its imports.
- **[U]** The broker's MCP binary is built for musl [V, `scripts/check-dependency-budget.py:78`]. The broker used rustls's `ring` provider; whether that was to avoid building `aws-lc-sys` on musl was not established. `aws-lc-rs` is already in the broker's wider graph through other crates (the budget script lists it as denied only for the confinement helper [V]), but step 9 is the real check.
- **[U]** rustls accepts a self-signed ML-DSA-87 end-entity certificate as its own trust anchor. The same shape works today with classical certificates in this crate [V].
- **Adapter certificate lifetime (lead ruling 2026-12-11).** `chio_pki::self_signed_leaf` allows up to 90 days for this pinned certificate (default 30); the 7-day cap stays on every root-signed leaf. Section 3 "Adapter certificate" has the rule and the command.
- **[U]** `BrokerError` variant names used in the new tests (`Upstream`, `Invariant`, `InvalidRequest`, `AuthorizationDenied`) are the ones in the code read [V]; the exact error a handshake refused by the pin surfaces as was not run.
- **Open, reported to the plan steward 2026-12-11: example harnesses that this card's merge breaks.** Found while answering a question on `a7c-servers.md`; not yet covered by section 3. (1) `examples/postgres-job-swarm/resources.py:97-113` [V] makes the adapter certificate with `openssl req -x509 -newkey rsa:2048` and hands it to the broker's adapter listener; `host_listener_refuses_a_non_ml_dsa_87_key` in this card means that listener now refuses to bind. (2) `examples/postgres-job-swarm/qualify_resource.py:37-49` [V] dials that listener with Python's `ssl` (`HTTPSConnection`), which must then complete a Chio-profile handshake (ML-KEM-1024, ML-DSA-87): assumption 11, unverified. (3) `examples/mini-swe-recovery/broker_campaign.py:62-102, 275-281` [V] makes RSA certificates with `openssl` and runs a Python TLS server (`minimum_version = TLSv1_2`) as a stand-in provider that the broker connects to; under this card that connection is the External profile, so the Python server's OpenSSL must offer `X25519MLKEM768` or `SecP384r1MLKEM1024` and its certificate must be reachable through `CHIO_TLS_EXTRA_ROOTS`. Both examples run in CI (`.github/workflows/postgres-job-swarm.yml:89-90`, `.github/workflows/process-workers.yml:351-355` [V]). Until the plan steward rules, the worker must not make these pass by loosening the broker: the choices are to convert the harnesses in this card (adapter certificates from `chio pki pinned-leaf`, Python ends replaced or run on OpenSSL 3.5 or later) or a card of their own that merges with the joint set.
