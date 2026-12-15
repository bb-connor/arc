# Architecture

## Responsibility and boundary

The crate owns the typed `Frame` capture format and its validation routines.
It exports construction, canonicalization, parsing, signing preimages, and
tenant-signature verification. It has no file writer, redactor, encrypted
store, tenant-key store, or kernel policy evaluator.

A frame commits metadata about redacted request and response blobs. The
consumer selects the tenant `KeyId`, supplies a role resolver for its pinned
`CaptureFrame` keys, and independently verifies the blobs
and their provenance before relying on them during replay.

## Structure

| Module | Responsibility |
| --- | --- |
| `frame` | `UnsignedFrame`, `UnverifiedFrame`, `VerifiedFrame`, `FrameInputs`, upstream/provenance/verdict types, codec |
| `schema` | Version/id constants, patterns, reason gate, signing and role-pinned verification |
| `lib` | Public re-exports and `FRAME_VERSION` label |
| `tests/property_roundtrip` | Property-based canonical codec invariants |

`UpstreamSystem` enumerates OpenAI, Anthropic, AWS Bedrock, MCP, A2A, and ACP.
`Provenance` carries trace/span identifiers plus optional opaque supply-chain
JSON. `Verdict` carries allow, deny, or rewrite.

## Data and control flow

`UnsignedFrame::build` supplies schema version `1`, validates, and freezes the
canonical signing body. `sign_frame_body` signs it with a `CaptureFrame`
`RoleSigner` and returns an `UnverifiedFrame`, the same type `parse` returns.
`canonicalize` validates before RFC 8785 encoding. `parse` runs signed
original-input decoding with a 16 MiB limit, then validates the typed frame.
It accepts structurally valid JSON without requiring the input to already
be canonical. Re-encoding produces the canonical representation.

`signing_body` canonicalizes every field except `tenant_sig`.
`verify_tenant_sig` runs structural validation, checks that the schema is
registered to the `CaptureFrame` role, resolves the caller-chosen tenant
`KeyId` under that role, rebuilds the signing body, and verifies the ML-DSA-87
signature over its signing wrapper. Only then does it return a
`VerifiedFrame` that names the tenant key.

## Trust and invariants

Structural validation requires exact schema version, uppercase Crockford
base32 event-id characters, UTC millisecond timestamp, deployment id pattern,
operation/api-version bounds, object invocation, lowercase trace/span ids,
and lowercase 64-character blob hashes. The event id is checked as a string
pattern; the validator does not compare its embedded time with `ts`.

Deny and rewrite must carry a bounded lowercase namespaced reason.
Allow must omit that reason. `would_have_blocked` is carried as a boolean;
the crate does not know the mode needed to derive its semantic value.
Supply-chain provenance remains opaque.

`parse` accepts only `sig1.` signature text of the fixed ML-DSA-87 length.
`validate` does not authenticate the signature. `verify_tenant_sig` requires a
key that the resolver returns for the `CaptureFrame` role and whose `KeyId`
matches the requested tenant, and a signature that verifies under it. An
unknown tenant, a key pinned only for another role, or a failed signature is
an error. Callers choose the tenant independently of untrusted frame material.

The signed frame commits claimed hashes. No function retrieves redacted
blobs or recomputes those hashes here. Timestamp format validation also adds
no age or replay-consumption policy.

## Dependencies

The aliased `chio-core-types` dependency supplies canonical encoding,
original-input JSON, and the ML-DSA-87 signing, role, and key-resolution types.
Serde carries wire types and opaque JSON values. Chrono validates real
RFC 3339 dates.
Proptest generates codec cases for development tests.

## Verification

Run `cargo test -p chio-tee-frame` and
`cargo test -p chio-tee-frame --doc`.
Schema unit tests cover field patterns, invalid dates, reason gates, valid
signatures, tampered signed fields, wrong keys, and keys pinned for another
role. Codec unit tests cover
bounded/ambiguous input. Property tests exercise frame round trips and verdict
combinations.

[README](README.md) | [Serialization](../../../spec/PROTOCOL.md#41-canonical-json)
