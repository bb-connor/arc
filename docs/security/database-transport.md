# Database transport

## PostgreSQL link

The PostgreSQL server is the operator's. The link from a Chio process to it is
a boundary. It is not a Chio-to-Chio link, and `chio-tls` does not build it.
The boundary register records it as `database-link` (row 17).

What Chio does:

- It connects with sqlx on rustls's aws-lc provider.
- It forces `verify-full`: the server certificate chain and the host name are
  checked. An operator CA file can be given as the trust root.
- It prefers the `X25519MLKEM768` hybrid key exchange group.

What Chio cannot do:

- The TLS configuration is sqlx's own. If the server offers no hybrid group,
  the client can still negotiate a classical group such as X25519.
- sqlx gives no way to read the negotiated group. Chio cannot verify or
  enforce the key exchange group on this link.

What the operator should do:

- Run PostgreSQL on a private network or reach it through a local socket.
- Build PostgreSQL against OpenSSL 3.5 or later, so the server offers
  `X25519MLKEM768`.

sqlx-core is not patched or vendored, and there is no tunnel. The weakness is
documented here and in the register, not enforced in code.
