# HTTP listener transport

Every listener and every client takes its TLS configuration from `chio-tls`.
No other crate builds a TLS configuration, and `chio-tls` asserts at startup
that the provider and key-exchange groups are the expected ones
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 14). There are two profiles:

| Profile | Used for | TLS | Key exchange | Certificates and keys |
| --- | --- | --- | --- | --- |
| `Profile::Chio` | Chio-to-Chio links, including the trust-control internal listener, cluster peers and iroh links | 1.3 only | `MLKEM1024` only | ML-DSA-87 certificates from `chio-pki` (root and leaf, 7-day leaves) |
| `Profile::External` | Listeners reached by third parties and browsers | 1.3 only | `X25519MLKEM768` or `SECP384R1MLKEM1024` required | WebPKI certificate chains; browser-facing listeners use a P-384 leaf key |

The WebPKI chain and the P-384 leaf key of an external listener are
boundary-register row 12, and the hybrid groups offered to third parties are
row 13 ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 16). The P-384 leaf keys
are the only classical private keys Chio holds.

## Listener flags

`chio trust serve`, `chio mcp serve-http`, `chio api protect` and the `chio start`
sidecar alias accept the same listener flags for their external listener:

- `--tls-cert <chain.pem>` and `--tls-key <key.pem>` enable `Profile::External`
  server TLS. Both are required together. Provide a certificate trusted by the
  connecting clients and matching their hostname. The key is one unencrypted
  PEM block; extra records and trailing text are refused.
  `TODO(pq-code)`: name the key types `chio-tls` accepts for an
  operator-supplied external key (at least P-384) and the PEM forms it parses.
- `--allow-plaintext` explicitly permits a non-loopback plaintext listener on
  a protected proxy network. It cannot be combined with TLS files.
- Without either choice, only numeric loopback binds are accepted. API-protect
  bind addresses use numeric socket addresses, matching the other services.

For example, with existing operator-managed certificate and key files:

```sh
chmod 600 /run/chio/tls/key.pem
chio trust serve --listen 0.0.0.0:8940 \
  --access-config /etc/chio/trust-access.toml \
  --tls-cert /run/chio/tls/chain.pem --tls-key /run/chio/tls/key.pem
```

The access configuration holds credential digests, never secrets; see
[Trust-Control Access Configuration](../reference/TRUST_CONTROL_ACCESS.md).

Trust control's internal listener is a Chio-to-Chio link. It does not reuse the
operator's external PEM chain. It uses `Profile::Chio` with an ML-DSA-87 leaf
certificate issued by `chio-pki`. Leaves last 7 days.
`TODO(pq-code)`: name the flags or configuration keys that point the internal
listener at its `chio-pki` root and leaf, and the renewal procedure.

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
Server TLS on an external listener authenticates the server; it does not
authenticate client certificates or promote caller-supplied certificate headers
into identity.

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
