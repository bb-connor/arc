# chio-tls architecture

## Scope and boundary

The crate owns the construction of TLS configurations for Chio. It builds the
two restricted `CryptoProvider` values, one per profile, and from them every
`rustls::ClientConfig` and `rustls::ServerConfig` the workspace uses. It also
owns the checks that a config, the process default provider, and a finished
handshake match a profile.

The crate does not own certificate issuance (that is `chio-pki`), custody of
PEM files or private keys on disk, sockets, or HTTP. HTTP client crates take
what this crate returns: a whole `ClientConfig` for reqwest, or a provider
plus root certificates (`ProviderParts`) for ureq 3. The crate has no
dependency on reqwest, ureq, tokio or tokio-rustls. sqlx is outside this
boundary and gets no config from here. QUIC and iroh are not covered yet.

`src/profile.rs` holds the providers and the ML-DSA-87 key loader,
`src/trust.rs` the identity and trust inputs, `src/client.rs` and
`src/server.rs` the constructors, `src/key_binding.rs` the binding of a
private key to its leaf certificate, and `src/check.rs` the profile checks.

## Trust and invariants

- Every config this crate returns is TLS 1.3 only, by protocol version and by
  provider contents.
- `Chio`: one group (`MLKEM1024`), one suite (`TLS13_AES_256_GCM_SHA384`),
  ML-DSA-87 for every certificate signature in the chain and for
  CertificateVerify, and an ML-DSA-87 private key. There is no fallback group
  and no second key share.
- `External`: two hybrid groups (`X25519MLKEM768`, `secp384r1MLKEM1024`) and
  nothing else. A peer that offers only `X25519`, `secp256r1` or `secp384r1`
  fails the handshake.
- No function takes a flag, an environment variable or a list that widens a
  profile. There is no exception list.
- `External` trust is the Mozilla root set plus the operator roots named by
  `CHIO_TLS_EXTRA_ROOTS`. That variable is the only environment input the
  crate reads. It adds trust anchors for `External` links and changes nothing
  else: not a group, a suite, a protocol version, or `Chio` trust. A set
  variable whose file cannot be loaded is an error, never a silent fallback to
  the Mozilla roots alone. The file is read once per process, and each binary
  prints the count and SHA-256 of every loaded root at start, so the roots
  announced are the roots in use. The operating system trust store is never
  read.
- Certificate verification cannot be turned off. No function accepts a
  verifier from the caller. The only custom verifier is the internal leaf pin,
  which runs full WebPKI verification first and then compares the SHA-256 of
  the leaf certificate.
- Changing the Chio group later is a change to the one `kx_groups` line and
  the one `key_exchange_groups` arm.
- Every constructor fails closed: an empty chain, an empty or unusable trust
  root, a key of the wrong type, or a provider that is missing an algorithm is
  an error, never a fallback. Errors carry no key bytes, certificate bytes or
  paths.
- An identity's private key is bound to its leaf certificate before any
  config exists. For `Chio` the crate derives the ML-DSA-87 public key from
  the private key through aws-lc-rs; for both profiles it compares the public
  key with the leaf's `SubjectPublicKeyInfo` bytes. A mismatch, a key whose
  public half cannot be determined, and a malformed leaf are errors. The
  crate does not rely on rustls's own key consistency check, which accepts a
  pair it cannot judge.
- `install_process_default` installs the External provider as the process
  default at startup and refuses to run when a foreign provider is already
  installed.

## Verification

Unit tests in `src/tests.rs` run real handshakes in memory, with no sockets,
on certificates issued by `rcgen` in the test. They check the contents of both
providers; a `Chio` handshake on `MLKEM1024` with ML-DSA-87; a client that
offers `X25519` first and `MLKEM1024` second, which ends on `MLKEM1024`
through a HelloRetryRequest; an External client that offers only
`secp384r1MLKEM1024`, which ends on that group in one round; refusal of an
`X25519`-only client, a stock rustls client, an External server, a P-384 key, an ML-DSA-65 chain and a
classical-only peer; the leaf pin; required client authentication; an
External handshake on `X25519MLKEM768`; the profile checks; empty and invalid
inputs; a leaf paired with another key of the right type (refused for both
profiles, as server and client identity, with a matching-pair control); a
Chio leaf whose key AlgorithmIdentifier carries parameters, which RFC 9881
requires absent; a malformed leaf; the provider parts; and that `Identity` does not print key bytes.

Further unit tests load operator roots from files (one root, two roots,
and refusals of a missing, empty, oversized, key-bearing, malformed or
65-certificate file), check the start-up notice text and fingerprints, and
check that `unknown_root_hint` fires for an unknown issuer, also inside an
`io::Error`, and not for a refused connection or a name mismatch.

Two integration test binaries, `tests/process_default.rs` and
`tests/foreign_default.rs`, each own a process, because the default provider
is process-wide. They test that `install_process_default` is idempotent and
that it refuses a stock default provider.
