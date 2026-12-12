# chio-signing-remote

A remote ML-DSA-87 signing key for Chio, reached over HTTP and bound to one
`AuthorityRole`. The only constructor, `HttpRemoteSigner::connect`, checks the
configuration, runs the key preflight and returns a `RoleSigner`. The private
key stays in the operator's signing service; this crate holds only the pinned
public key and a bearer credential.

## Usage

```rust,no_run
use std::time::Duration;

use chio_core_types::crypto::{sign_wrapped_bytes, AuthorityRole, Keypair};
use chio_core_types::CanonicalBytes;
use chio_signing_remote::{HttpRemoteSigner, RemoteSigningKey};
use zeroize::Zeroizing;

// The operator pins the service's public key; a fixture key stands in here.
let pinned = Keypair::from_seed(&[7; 32]).public_key();
let key = RemoteSigningKey::new("receipt-key", 1, pinned, AuthorityRole::Receipt)?;
let signer = HttpRemoteSigner::connect(
    "https://signer.example.com",
    key,
    Zeroizing::new(String::from("operator-credential")),
    Duration::from_secs(5),
)?;
let body = CanonicalBytes::from_serializable(&serde_json::json!({ "example": true }))?;
let outcome = sign_wrapped_bytes(&signer, "chio.receipt.v1", &body)?;
# let _ = outcome;
# Ok::<(), chio_core_types::Error>(())
```

## Guarantees

- `RemoteSigningKey::new` refuses version 0 and a handle that is empty,
  longer than 256 bytes, `.` or `..`, or has a byte outside ASCII letters,
  digits, `-`, `_`, `.` and `:`.
- `connect` refuses a URL that is not HTTPS (HTTP is allowed to loopback only)
  or that carries credentials, a query or a fragment; an empty credential,
  one over 16 KiB or one with a control character; and a timeout of zero or
  over 60 seconds. It then runs the key preflight. Any refusal returns no
  signer.
- The returned `RoleSigner` refuses, in this process and before any request,
  a wrapper whose schema id is outside the key's role and an exempt format
  the role does not sign. The backend beneath it checks again: a wrapper role
  sends only a 152-byte signing wrapper v2, and the roles `exempt_jws` and
  `exempt_dsse` send only their one format, at most 64 KiB.
- Every request carries 32 fresh random bytes as its nonce. The reply must
  echo the request id, the nonce, the key handle, version and id, and the
  message digest. The signature must be `sig1.` text of an ML-DSA-87
  signature and must verify under the pinned key over the exact bytes sent.
  The outcome names the pinned key.
- A network fault returns `Error::Transport`. Both the key preflight and
  the sign request require HTTP 2xx. Any other status, including a redirect,
  returns `Error::ServiceRefused` before the client reads the body.
  Invalid JSON replies return `Error::UntrustedInput`.
  No error text carries response bytes or the credential.
- There is no retry, no second backend and no local fallback key. Redirects
  are off. Reads stop at 64 KiB plus one byte; duplicate members, lossy
  numbers and unknown members are refused.
- The credential is held in a zeroizing buffer, the `Authorization` header
  value is built in one and dropped after the call, and `Debug` prints
  `[REDACTED]`.

## Wire contract

All three bodies are JSON. Unknown members are refused.

Key preflight, `GET {base}/v1/signing-keys/{handle}`:

```json
{
  "schema": "chio.signing.http-key.v1",
  "keyHandle": "receipt-key",
  "keyVersion": 1,
  "keyId": "<64 lowercase hex>",
  "role": "receipt",
  "publicKey": "pk1.<base64url>"
}
```

Sign request, `POST {base}/v1/signing-keys/{handle}/sign`:

```json
{
  "schema": "chio.signing.http-request.v1",
  "requestId": "<64 lowercase hex>",
  "binding": {
    "keyHandle": "receipt-key",
    "keyVersion": 1,
    "keyId": "<64 lowercase hex>",
    "role": "receipt",
    "kind": "wrapper",
    "message": "<base64url, no padding>",
    "messageSha256": "<64 lowercase hex>",
    "nonce": "<64 lowercase hex>"
  }
}
```

`kind` is `wrapper`, `jws_signing_input` or `dsse_pae`. `requestId` is
SHA-256 over the RFC 8785 canonical JSON of `{ "schema", "binding" }`. It is
a correlation value only.

Sign reply:

```json
{
  "schema": "chio.signing.http-response.v1",
  "requestId": "<as sent>",
  "nonce": "<as sent>",
  "keyHandle": "receipt-key",
  "keyVersion": 1,
  "keyId": "<as sent>",
  "messageSha256": "<as sent>",
  "signature": "sig1.<base64url>"
}
```

Both requests carry `Authorization: Bearer <credential>`.

## Service obligations

Chio ships no signing service. A conforming service:

- authenticates the caller's credential and authorizes it for the handle;
- signs only with the key named by the handle, version and key id, and
  refuses a request whose `role` or `keyId` is not that key's;
- refuses a `wrapper` message whose schema digest (bytes 24 to 88) is
  outside the key's role, and refuses every kind but the one exempt format
  of an `exempt_jws` or `exempt_dsse` key;
- checks that `messageSha256` is the SHA-256 of the decoded message;
- signs with pure ML-DSA-87 (FIPS 204), an empty context string and the
  hedged variant, and treats a failed entropy draw as an error;
- signs each request id at most once, and does not sign a request whose
  nonce it has already seen for that key.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol contract](../../../spec/PROTOCOL.md#wysiwys-signing-invariant)
- [chio-custody-hw](../chio-custody-hw/README.md)

[License](../../../LICENSE)
