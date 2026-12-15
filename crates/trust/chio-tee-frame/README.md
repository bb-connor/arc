# chio-tee-frame

Typed capture records and validation for `chio-tee-frame.v1`. The wire crate
connects the `chio-tee` observation sidecar to replay consumers through
canonical JSON, redacted blob hashes, verdict metadata, and tenant signatures.

## Usage

Build a frame, sign it under the `CaptureFrame` role, then verify it against
a tenant key the host pinned for that role:

```rust
use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_tee_frame::{
    canonicalize, parse, sign_frame_body, verify_tenant_sig, FrameInputs, Otel,
    Provenance, UnsignedFrame, Upstream, UpstreamSystem, Verdict,
};

let tenant = Keypair::from_seed(&[7; 32]);
let tenant_id = tenant.public_key().id();
let signer = RoleSigner::new(AuthorityRole::CaptureFrame, Arc::new(tenant.clone()));
let unsigned = UnsignedFrame::build(FrameInputs {
    event_id: "01H7ZZZZZZZZZZZZZZZZZZZZZZ".into(),
    ts: "2026-04-25T18:02:11.418Z".into(), tee_id: "tee-local".into(),
    upstream: Upstream {
        system: UpstreamSystem::Mcp, operation: "tool.call".into(),
        api_version: "1".into(),
    },
    invocation: serde_json::json!({"tool": "read"}),
    provenance: Provenance {
        otel: Otel { trace_id: "0".repeat(32), span_id: "0".repeat(16) },
        supply_chain: None,
    },
    request_blob_sha256: "a".repeat(64), response_blob_sha256: "b".repeat(64),
    redaction_pass_id: "local@1".into(), verdict: Verdict::Allow,
    deny_reason: None, would_have_blocked: false,
})?;
let wire = canonicalize(&sign_frame_body(unsigned, &signer)?)?;
let pins = DisjointRoleKeys::from_pins([(AuthorityRole::CaptureFrame, tenant.public_key())])?;
let verified = verify_tenant_sig(parse(&wire)?, tenant_id, &pins)?;
assert_eq!(verified.tenant(), tenant_id);
# Ok::<(), Box<dyn std::error::Error>>(())
```

The sample hashes are fixture metadata. Consumers separately retrieve and
rehash referenced blobs, select trusted tenant keys, and enforce freshness.

## Guarantees

- `UnsignedFrame::build`, `parse`, and `canonicalize` validate structural invariants:
  schema, identifiers, time format, object invocation, hashes, and reason gate.
- `parse` bounds original JSON to 16 MiB and rejects duplicate members.
- `signing_body` excludes only `tenant_sig` from canonical frame bytes. The
  signature is ML-DSA-87 over the signing wrapper of those bytes under
  `chio.tee-capture-frame.v1`, which is registered to the `CaptureFrame` role.
- `sign_frame_body` refuses a signer whose role is not `CaptureFrame`.
- `parse` refuses a `tenant_sig` that is not `sig1.` text of the fixed length.
- Only `verify_tenant_sig` yields a `VerifiedFrame`. It resolves the
  caller-chosen tenant `KeyId` under the `CaptureFrame` role before it checks
  the signature, so the wire frame never selects its own trust anchor.
- Deny/rewrite require a namespaced reason; allow requires its absence.

## Status

Implemented capture schema, canonical encoding, and signed validation.
Structural parsing checks signature shape only. Signature verification does
not authenticate external blob contents, supply-chain metadata, or verdict
provenance; consumers provide those checks at their replay boundary.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol contract](../../../spec/PROTOCOL.md#41-canonical-json)
- [chio-tee](../chio-tee/README.md)

[License](../../../LICENSE)
