# HTTP listener transport

`chio trust serve`, `chio mcp serve-http`, `chio api protect` and the `chio start`
sidecar alias accept the same listener flags:

- `--tls-cert <chain.pem>` and `--tls-key <key.pem>` enable rustls server TLS.
  Both are required together. Provide a certificate trusted by the connecting
  clients and matching their hostname. The key is one unencrypted PKCS8, PKCS1
  or SEC1 PEM block; extra records and trailing text are refused. The key must
  also suit the listener's TLS profile (below).
- `--tls-profile chio|public` selects who may connect to the TLS listener. It
  requires `--tls-cert`. `chio trust serve` defaults to `chio`.
  `chio api protect`, `chio mcp serve-http` and `chio start` have no default:
  with TLS configured and no `--tls-profile`, they refuse to start with this
  error:

  ```text
  --tls-profile is required when TLS is configured on this command. chio: admits only Chio processes (TLS 1.3, ML-KEM-1024 key exchange, ML-DSA-87 certificates). public: admits browsers and third-party clients (TLS 1.3, hybrid key exchange, a certificate from a public or operator CA).
  ```

  Without TLS flags, these commands start as before.
- `--allow-plaintext` explicitly permits a non-loopback plaintext listener on
  a protected proxy network. It cannot be combined with TLS files.
- Without either choice, only numeric loopback binds are accepted. API-protect
  bind addresses now use numeric socket addresses, matching the other services.

For example, with existing operator-managed certificate and key files, a trust
service for other Chio processes (the `chio` profile is its default):

```sh
chmod 600 /run/chio/tls/key.pem
chio trust serve --listen 0.0.0.0:8940 \
  --access-config /etc/chio/trust-access.toml \
  --tls-cert /run/chio/tls/chain.pem --tls-key /run/chio/tls/key.pem
```

A sidecar and an MCP edge that third-party clients reach, with a certificate
from a public or operator CA:

```sh
chio api protect --listen 0.0.0.0:9090 --upstream http://127.0.0.1:8080 \
  --tls-cert /run/chio/tls/public-chain.pem \
  --tls-key /run/chio/tls/public-key.pem --tls-profile public

chio mcp serve-http --listen 0.0.0.0:8931 --policy /etc/chio/policy.yaml \
  --server-id tools --admin-token "$CHIO_ADMIN_TOKEN" \
  --cage-policy /etc/chio/cage.json \
  --cage-policy-signer "$CAGE_POLICY_SIGNER" \
  --tls-cert /run/chio/tls/public-chain.pem \
  --tls-key /run/chio/tls/public-key.pem --tls-profile public \
  -- /usr/local/bin/tool-server
```

The access configuration holds credential digests, never secrets; see
[Trust-Control Access Configuration](../reference/TRUST_CONTROL_ACCESS.md).
Trust control applies the same TLS identity to its internal listener.
Normal service-specific policy, manifest, store and authority configuration still
applies. The private key must be an existing regular owner-only file, singly
linked and opened without following symlinks on Unix. It is bounded at 64 KiB;
the public chain is bounded at 2 MiB and 16 certificates. Invalid input fails
before store opening or upstream launch. Restart the service to load a renewed
identity. Clients verify certificate validity, name and trust.

## TLS profiles

Every listener configuration is built by the `chio-tls` crate. There are two
profiles and no mixed mode:

| Profile | For | Protocol | Key exchange | Certificate |
|---|---|---|---|---|
| `chio` | other Chio processes | TLS 1.3 | `MLKEM1024` only | ML-DSA-87 chain and ML-DSA-87 key, from `chio pki init-root` and `chio pki issue-leaf` |
| `public` | browsers and third-party clients | TLS 1.3 | `X25519MLKEM768` or `secp384r1MLKEM1024` | from a public or operator CA, on a P-384 key from `chio pki public-csr` |

Neither profile negotiates TLS 1.2 or a classical-only key exchange group. A
client that offers only TLS 1.2, or only `X25519`, `secp256r1` or `secp384r1`,
fails the handshake. No flag widens either profile. The `chio` profile refuses
to start with a key that is not ML-DSA-87. Each finished handshake is checked
again against the profile before the connection carries a request.

The listener uses HTTP/1.1 ALPN. Handshakes have a five-second deadline and count against the same
connection cap as established requests. A stalled handshake does not hold up
other accepts. Socket peer addresses remain available to rate limiting and the
[authenticated proxy identity boundary](../superpowers/specs/2026-10-02-inbound-authority-design.md).
Server TLS authenticates the server; this profile does not authenticate client
certificates or promote caller-supplied certificate headers into identity.

## Control connections

Pass the deployment CA certificate with `--control-tls-root root.pem` or
`CHIO_CONTROL_TLS_ROOT` (a PEM file of at most 1 MiB). Trust-control, cluster
peer and `chio finding` HTTPS requests use the Chio TLS profile with ML-KEM-1024
and ML-DSA-87 certificates. They trust only the supplied deployment roots.
Without this file no HTTPS control service is reachable. Neither Mozilla roots
nor `CHIO_TLS_EXTRA_ROOTS` apply. A service started with `--tls-profile public`
or behind a public TLS terminator cannot serve these clients over HTTPS.

Plain HTTP is limited to `127.0.0.0/8`, `[::1]` and `localhost`. Control clients
reject credentials, queries and fragments in base URLs. They never follow
redirects or use ambient proxies.

Remote MCP's implicit resource base uses HTTPS when TLS is enabled;
set `--public-base-url` when advertising an external proxy address.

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

See the [execution record](../history/reviews/2026-10-03-transport-revocation-execution.md)
for local qualification and the remaining hosted, platform and release gates.
