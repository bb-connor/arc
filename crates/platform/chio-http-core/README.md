# chio-http-core

Provides shared HTTP request, identity, verdict, receipt, and authority APIs
for Chio adapters. `HttpAuthority` mediates HTTP authorization through a
kernel; transport hosts wire authentication, routes, persistence, and
forwarding.

## Usage

Evaluate a local session-allowed GET on an authority that opts into
ephemeral receipt and revocation state. This example signs a decision
receipt without forwarding an HTTP request. Durable deployments attach
receipt, revocation, and admission stores to the builder instead. The
Receipt, Dispatch, and Capability signers hold three distinct keys.

```rust
use std::collections::HashMap;
use std::sync::Arc;
use chio_core_types::{AuthorityRole, DisjointRoleKeys, RoleSigner};
use chio_http_core::{verify_http_receipt, CallerIdentity, HttpAuthority,
    HttpAuthorityInput, HttpAuthorityPolicy, HttpAuthoritySigners, HttpMethod, Keypair};

let key = |seed| Keypair::from_seed(&[seed; 32]);
let signer = |role, seed| RoleSigner::new(role, Arc::new(key(seed)));
let authority = HttpAuthority::builder()
    .allow_ephemeral_receipt_log(true)
    .allow_ephemeral_revocation_store(true)
    .build(HttpAuthoritySigners {
        receipt: signer(AuthorityRole::Receipt, 5),
        dispatch: signer(AuthorityRole::Dispatch, 6),
        capability: signer(AuthorityRole::Capability, 7),
    }, "example-policy".into())?;
let query = HashMap::new();
let result = authority.evaluate(HttpAuthorityInput {
    request_id: "request-demo".into(), method: HttpMethod::Get,
    route_pattern: "/catalog".into(), path: "/catalog", query: &query,
    caller: CallerIdentity::anonymous(), body_hash: None, body_length: 0,
    session_id: None, capability_id_hint: None, presented_capability: None,
    requested_tool_server: None, requested_tool_name: None,
    requested_arguments: None, model_metadata: None,
    unsupported_authorization_extension: None, execution_nonce: None,
    policy: HttpAuthorityPolicy::SessionAllow,
})?;
assert!(result.verdict.is_allowed());
// Verify under the pinned Receipt key, never the key the receipt carries.
let pinned = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, key(5).public_key())])?;
verify_http_receipt(&result.receipt, &pinned)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| `default` | Enabled | Empty feature set. |
| `reqwest-egress` | Disabled | Re-exports contract-aware client building and sending from `chio-egress-contract`. |

## Guarantees

`HttpAuthority::prepare` reads the kernel authority clock, validates
presented capability binding, and rejects unsupported authorization
extensions. `evaluate` prepares and signs a decision receipt. Invalid
presented capabilities deny even otherwise session-allowed requests.

`ChioHttpRequest::content_hash` canonically binds method, route pattern,
actual path, query, and supplied body hash. `verify_http_receipt` checks
authority semantics, the signature under the Receipt key the caller pins for
the signer's KeyId, and the recomputed receipt ID. The key the receipt
carries is never used to verify it.

## Status

Implemented framework-neutral HTTP substrate and handlers.
`CallerIdentity::verified` is carried authentication metadata supplied by
the host. Ordinary authority constructors require durable state for
mediation; ephemeral constructors explicitly select process-local state.
Policy evaluation and its receipt precede transport execution and final
response recording.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol](../../../spec/PROTOCOL.md#66-http-receipts)
- [chio-http-session](../chio-http-session/README.md)
- [License](../../../LICENSE)
