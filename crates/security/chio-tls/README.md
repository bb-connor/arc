# chio-tls

`chio-tls` is the only crate in Chio that builds a rustls configuration. Every
TLS listener and every TLS client takes its `rustls::ServerConfig`,
`rustls::ClientConfig` or `rustls::crypto::CryptoProvider` from here.

## Profiles

| | `Profile::Chio` | `Profile::External` |
|---|---|---|
| Used for | links between Chio processes | links to third parties and browsers |
| Protocol | TLS 1.3 only | TLS 1.3 only |
| Key exchange | `MLKEM1024` | `X25519MLKEM768`, then `secp384r1MLKEM1024` |
| Cipher suites | `TLS13_AES_256_GCM_SHA384` | `TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256` |
| Certificates | ML-DSA-87 only, chain and CertificateVerify | WebPKI (Mozilla roots plus operator roots) |
| Private key | ML-DSA-87 only | any key the aws-lc-rs provider loads |
| Leaf pin | optional SHA-256 of the leaf certificate | none |

## Entry points

- Clients: `chio_client`, `external_client`.
- Servers: `chio_server`, `public_server`.
- HTTP clients that take only a provider and roots: `chio_provider_parts`,
  `external_provider_parts`.
- Checks: `ensure_client_profile`, `ensure_server_profile`,
  `ensure_negotiated`, and `install_process_default` at process start.
- Operator roots: `ExternalTrust::from_environment`, `operator_extra_roots`,
  `operator_extra_root_fingerprints`, `extra_roots_notice`, and
  `unknown_root_hint` for error messages.

## Operator roots: `CHIO_TLS_EXTRA_ROOTS`

`External` clients trust the Mozilla root set from `webpki-root-certs`. They
do not read the operating system trust store. A private or corporate CA that
an outbound client must trust is named in a PEM bundle:

```
CHIO_TLS_EXTRA_ROOTS=/etc/chio/extra-roots.pem
```

- Unset: no extra roots.
- Set: the file must hold 1 to 64 `CERTIFICATE` sections, at most 2 MiB, each
  usable as a trust anchor, and no other PEM section. An empty value, a
  missing, unreadable, empty, oversized or malformed file is an error, and
  every client that reads the variable refuses to build. The file is never
  ignored.
- The variable and the file are read once per process. Every binary prints
  the count and the SHA-256 of each loaded root on standard error at start,
  so an added trust anchor is never silent, and the roots announced are the
  roots every client trusts. A change to the file takes effect at restart.
- The roots widen trust for `External` links only. They are never used for a
  `Chio` link, and they do not change the groups, suites or protocol version
  of either profile.

When a server certificate does not chain to a trusted root, `unknown_root_hint`
returns a hint that names this variable, for the operator-facing message.

The crate re-exports `rustls`, so a dependent names the same rustls types the
configs were built with.

## Rule

Do not call a rustls, reqwest or ureq TLS constructor anywhere else. A
listener or client that needs TLS asks this crate for its configuration. No
function here takes a flag, an environment variable or a list that widens a
profile, and no function accepts a certificate verifier from the caller.
`CHIO_TLS_EXTRA_ROOTS` adds trust anchors to `External` trust; it widens no
profile.
