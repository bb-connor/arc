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

The crate re-exports `rustls`, so a dependent names the same rustls types the
configs were built with.

## Rule

Do not call a rustls, reqwest or ureq TLS constructor anywhere else. A
listener or client that needs TLS asks this crate for its configuration. No
function here takes a flag, an environment variable or a list that widens a
profile, and no function accepts a certificate verifier from the caller.
