# Architecture

## Responsibility and boundary

The crate is the client side of a remote ML-DSA-87 signing key. It owns the
pinned key configuration, the key preflight, the request and reply binding,
bounded reply decoding and local signature verification. The operator's
signing service owns the private key, credential checks and its own role
check. Chio ships no such service.

A remote key is reachable only as a `RoleSigner`. `RemoteSigningKey` pins a
handle, a nonzero version, an ML-DSA-87 public key and one `AuthorityRole`.
`public_key()` and every `SigningOutcome` name that pin, never a key read
from the network.

## Structure

The implementation is in `src/lib.rs` and the unit tests in `src/tests.rs`.

| Item | Responsibility |
| --- | --- |
| `RemoteSigningKey` (public) | Validated handle, version, public key and role |
| `HttpRemoteSigner::connect` (public) | The only constructor; returns `RoleSigner` |
| `HttpBackend` (private) | Key preflight and the sign exchange; implements `Signer` |
| `RemotePayload` (private) | The message-kind check; the value sent and verified |
| `RemoteSecret` (private) | Zeroizing bearer credential, redacted `Debug` |
| `read_json` | Bounded read, error mapping, duplicate-aware JSON decoding |
| `validate_base_url`, `build_agent` | URL rules, timeouts, redirects off |

## Data and control flow

`connect` validates the URL, the credential and the timeout, builds the
backend, fetches the key document and compares the schema tag, handle,
version, role, key id and public key with the pin. The key id must also be
the id computed from the returned public key. Only then is the backend
wrapped in `RoleSigner::new(role, backend)`.

A sign call passes `RoleSigner` first, which refuses a wrapper whose schema
digest is outside the role and an exempt format the role does not sign. The
backend then builds a `RemotePayload`: a wrapper role accepts a message that
`SigningWrapper::from_bytes` accepts (152 bytes, v2 prefix); `exempt_jws`
accepts a JWS signing input and `exempt_dsse` a DSSE PAE, each at most
64 KiB. Anything else is refused before a request is built.

The backend draws a 32-byte nonce from the operating system, builds the
binding (handle, version, key id, role, kind, base64url message, SHA-256 of
the message, nonce) and sets `requestId` to SHA-256 over the canonical JSON
of `{ schema, binding }`. The reply must echo the request id, the nonce, the
handle, version and key id, and the message digest. Its signature must parse
as `sig1.` text and verify under the pinned key over the payload that was
sent; nothing in the reply is read back as the message.

## Trust and invariants

- Role enforcement happens in the process that holds the credential,
  before any request, by construction: the backend has no public type.
- A reply is bound to one request by the client nonce. A replayed reply,
  even one with a valid signature over the same bytes, carries another
  nonce and request id and is refused.
- A transport fault returns `Error::Transport`. The client checks for HTTP
  2xx before reading either response body. Other statuses, including
  redirects with a valid key document or signature, return
  `Error::ServiceRefused`. A failed local verification returns
  `Error::SigningFailed`.
- No request is retried, and there is no fallback backend or local key.
- Reads are bounded to 64 KiB plus a sentinel byte; duplicate members and
  lossy numbers are refused by the untrusted JSON decoder; every body denies
  unknown members.
- Base URLs must be HTTPS, or HTTP to a loopback host, without credentials,
  query or fragment. Redirects are off; connect, read and write timeouts are
  the configured value, nonzero and at most 60 s.
- The credential is a `Zeroizing<String>` behind an `Arc`, zeroized when the
  last clone drops. The header value is a `Zeroizing<String>` dropped after
  each call. `Debug` of the key, the signer and the secret never prints it.
- The client cannot observe the service's randomness. The README's service
  obligations require pure, hedged ML-DSA-87 with an empty context. No test
  compares two signatures.

## Dependencies

`chio-core-types` supplies `Signer`, `RoleSigner`, `AuthorityRole`, the
wrapper, verification and canonical JSON. `ureq` is the HTTP transport and
`url` checks addresses. `rand_core` draws the nonce, `zeroize` holds the
credential, and `base64`, `hex` and Serde encode the wire bodies.
`chio-test-support` supplies test helpers.

## Verification

Run `cargo test -p chio-signing-remote` and
`cargo test -p chio-signing-remote --doc`. The unit tests run a loopback
mock service that counts every request and signs with a hedged `Keypair`.
They cover the message-kind and role refusals (with zero requests sent), the
preflight pins, reply binding and replay, the old reply shape, signatures by
another key or over another wrapper, transport faults and timeouts without
retry, and credential redaction. The doc tests check that the backend type
cannot be named and that nothing but a `RoleSigner` can be asked to sign.

[README](README.md) | [Receipt contract](../../../spec/PROTOCOL.md#wysiwys-signing-invariant)
