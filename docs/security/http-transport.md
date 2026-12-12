# HTTP listener transport

The cutover design uses `chio-tls` for HTTP client and server configuration.
The a7a candidate at `12128c4d79` implements the TLS profiles. The listener
wiring below is the target of cards a7c and a7i. Check the deployed binary
before relying on those flags. See
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 14.

| Profile | Used for | TLS | Key exchange | Certificates and keys |
| --- | --- | --- | --- | --- |
| `Profile::Chio` | Chio-to-Chio links, including the trust-control internal listener and cluster peers | 1.3 only | `MLKEM1024` only | ML-DSA-87 certificates from `chio-pki` (root and leaf, 7-day leaves) |
| `Profile::External` | Listeners reached by third parties and browsers | 1.3 only | `X25519MLKEM768` or `SECP384R1MLKEM1024` required | WebPKI certificate chains; browser-facing listeners use a P-384 leaf key |

The WebPKI chain and the P-384 leaf key of an external listener are
boundary-register row 12, and the hybrid groups offered to third parties are
row 13 ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 16). The P-384 leaf keys
are the only classical private keys Chio holds.

## Joint listener and client checks

Review both sides of the connection together. In
`crates/products/chio-cli/src/main_tests_parsing.rs`, the client candidate
`359941e1b0` tests `--control-tls-root` before and after a subcommand in
`control_tls_root_is_a_global_argument`. This outbound trust setting
cannot select a server profile. Set the deployment root with
`--control-tls-root` or `CHIO_CONTROL_TLS_ROOT`. The candidate reads
a PEM file of at most 1 MiB before command dispatch. External client
roots do not supply this control trust.

The listener candidate `38dac448b7`
requires the three refusal tests for TLS without a profile on
`api protect`, `mcp serve-http` and `start`. Preserve those cases and
`server_transport_profile_defaults_to_chio_and_parses_public` alongside
the client test.

The joint candidate `ab644b4f7a` retains both sets of parser checks.
Its control-plane manifest lists one `chio-tls` dependency and one
`chio-pki` fixture dependency. These source checks do not establish a
successful handshake.

The server profile test parses a public profile for `trust serve` with a TLS
pair. Parser acceptance alone cannot establish route isolation. Hold
acceptance until the combined listener wiring rejects a public control
profile and demonstrates that the separate web listener excludes writes,
admin operations, peer routes and metrics.

## Trust service listeners

The target for `chio trust serve` assigns a profile by listener and refuses
`--tls-profile public`. To serve a browser or SDK client, configure the
separate web listener and give the client its advertised URL.

| Listener | Address | Audience | TLS identity |
| --- | --- | --- | --- |
| Control | `--listen` | Kernel hosts, operator commands and follower forwarding | Chio, `--tls-cert` and `--tls-key`, leaf from `chio pki issue-leaf` |
| Internal | `internal_listen` in the [access configuration](../reference/TRUST_CONTROL_ACCESS.md) | Cluster peers and admission authority | Chio, leaf from `chio pki issue-leaf` |
| Web | `--web-listen` with `--web-advertise-url` | Dashboard, wallets, finding clients and SDK receipt queries | Public, `--web-tls-cert` and `--web-tls-key`, P-384 leaf signed by a public CA |

In the proposed split, `--web-listen` names the local socket and
`--web-advertise-url` names the HTTPS origin clients use. Never give
clients a wildcard bind address. Keep `--advertise-url` for control and
cluster communication. See the [deployment checks](../operations/pq-deployment.md#trust-web-deployment-checks-a7i-draft).

For the proposed [passport wallet](../reference/AGENT_PASSPORT_GUIDE.md#remote-wallet-routing-proposed-listener-split),
require an explicit HTTPS `--web-url` and a dedicated External client.
Reject mixed control and wallet configuration before I/O, including
an inherited `CHIO_CONTROL_TOKEN`. The wallet client has no operator
or peer authority. Keep authenticated status and offer creation on Chio
control. Do not switch listeners on authentication failure.

Without `--web-listen` the web surface is off. The web listener has no
operator writes, admin routes, peer routes or metrics. SCIM provisioning
from an external identity provider is not reachable on web. Both SCIM
routes stay on control.

On the web listener a bearer credential is protected in transit by hybrid
key exchange and a classical certificate. The six operator reads shared
with control require a bearer credential with the following scopes (card
a7i, route names in `trust_control/service_types/paths.rs`).

| Scope | GET paths |
| --- | --- |
| `ReceiptsRead`, tenant scoped | `/v1/receipts/query`, `/v1/agents/{subject_key}/receipts` |
| `LineageRead` | `/v1/lineage/{capability_id}`, `/v1/lineage/{capability_id}/chain` |
| `ReportsRead` | `/v1/receipts/analytics`, `/v1/reports/operator` |

Finding challenge submission, challenge lookup and purchase use a
separate credential rule. Require a scoped operator on control. On web,
reject operator credentials even with the matching scope and require
the handler to authenticate the buyer. At `dcafc502bb`,
`finding_buyer_routes_hold_caller_credentials_to_caller_rules` in
`trust_control/route_authorization_tests.rs` checks all three routes.
Its web fixture passes the buyer token through unchanged. That result
proves neither buyer authentication by the handler nor consent to debit.
Keep purchase on hold pending the [purchase checks](../operations/PQ-CUTOVER-OPERATOR-NOTES.md#finding-purchases-on-hold).

`TODO(pq-code)`: confirm the internal listener's certificate and root
configuration and renewal procedure when a7c and a7i land.

## MCP and sidecar listener flags

For `chio mcp serve-http`, `chio api protect` and its `chio start` alias,
set both `--tls-cert <chain.pem>` and `--tls-key <key.pem>` and select
`--tls-profile chio` for Chio Rust peers or `--tls-profile public` for
third parties. TLS without an explicit profile is refused (card a7c).
Use `chio pki public-csr` and a public CA for the public identity.
`--allow-plaintext` permits non-loopback plaintext on a protected proxy
network and conflicts with TLS files. Without either choice, only numeric
loopback binds are accepted.

## Key files and profile checks

Supply one unencrypted PEM block. The HTTP file reader
(`chio-http-serve/src/private_pem.rs`) recognizes `PRIVATE KEY` (PKCS#8),
`RSA PRIVATE KEY` (PKCS#1) and `EC PRIVATE KEY` (SEC1). It rejects extra
blocks or trailing material. Parsing a label alone cannot establish that
the profile accepts the key. Use a P-384 key in PKCS#8 for the public
listener. The Chio profile requires ML-DSA-87.

In a7a, `chio-tls/src/key_binding.rs` checks that the key's public half
matches the leaf certificate. The public profile refuses a key whose public
half the provider cannot report. See these cases in
`crates/security/chio-tls/src/tests.rs` at the candidate revision above:

- `external_handshake_negotiates_x25519mlkem768` uses a P-384 leaf.
- `external_identity_with_another_p384_key_is_refused` checks a mismatched pair.
- `chio_server_refuses_p384_private_key` checks the Chio profile boundary.

Normal service-specific policy, manifest, store and authority configuration still
applies. The private key must be an existing regular owner-only file, singly
linked and opened without following symlinks on Unix. It is bounded at 64 KiB;
the public chain is bounded at 2 MiB and 16 certificates. Invalid input fails
before store opening or upstream launch. Restart the service to load a renewed
identity. Clients verify certificate validity, name and trust.

Both profiles use HTTP/1.1 ALPN. Handshakes have a five-second deadline and
count against the same connection cap as established requests. A stalled
handshake does not hold up other accepts. Socket peer addresses remain available
to rate limiting and the
[authenticated proxy identity boundary](../superpowers/specs/2026-10-02-inbound-authority-design.md).
Server authentication alone establishes no client identity. Client
certificate verification requires a configured client trust store. A
caller-supplied certificate header alone establishes no identity.

Trust-control clients accept HTTPS or literal loopback HTTP only. Names such as
`localhost` do not qualify for the HTTP exception; use `127.0.0.1` or `[::1]`.
Clients canonicalize endpoints, refuse URL credentials/query/fragment, and never
follow HTTP redirects. A client reaching another Chio role uses `Profile::Chio`
and trusts the `chio-pki` root; a client reaching an external listener uses
`Profile::External` and its configured WebPKI roots. Remote MCP's implicit
resource base uses HTTPS when TLS is enabled; set `--public-base-url` when
advertising an external proxy address.

## Session revocation response

`POST /admin/sessions/{session_id}/trust` returns `200` and `revoked: true` only
when every capability's write succeeds and a readback confirms that exact
capability is revoked. An already-revoked capability is successful with no
increment to `newlyRevokedCount`.

A partial operation returns `503`, `revoked: false`, the successful new-write
count, and per-capability `revoked` state plus `failure` (`write_failed`,
`readback_failed` or `not_confirmed`). Unknown readback state is `null`. Retry the
same operation after repairing the backend; completed writes are idempotent.
Initialization failures also return non-2xx. Native local causes are retained for
trusted middleware; backend details are absent from the wire response. Success
confirms this backend's state and does not claim cluster convergence or cancel
work already executing.

See the [execution record](../reviews/2026-10-03-transport-revocation-execution.md)
for local qualification and the remaining hosted, platform and release gates.
