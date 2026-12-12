# Chio Bindings API Contract

## Purpose

The `chio-binding-helpers` facade gives SDKs a common implementation of
canonicalization, signing and verification. This page describes the
`chio-pq-1` cutover target. The [ABI 2 error assignments](#abi-2-error-assignments)
are approved for implementation. The reviewed source revision still
exports ABI 1. Do not treat this draft as a released library contract.

## Scope

`chio-binding-helpers` is the bindings-friendly Rust facade for deterministic invariant logic only.

It is allowed to own:

- canonical JSON helpers
- hashing helpers
- signing and verification helpers
- receipt parsing and verification helpers
- capability parsing and verification helpers
- signed `chio.manifest.v1` parsing and verification helpers
- stable bindings-oriented error codes

It is not allowed to own:

- session state machines
- remote HTTP or stream transports
- auth discovery, OAuth, token exchange, or token providers
- task orchestration
- nested callback routers
- trust-control service clients
- kernel execution runtime

## Proposed helper surface

Names below describe the Rust helper design. C exports need separate
review against the compiled library.

### Canonical JSON

- `canonicalize_json_str`

### Hashing

- `sha256_hex_bytes`
- `sha256_hex_utf8`

### Signing

Use canonical `pk1.` public keys, `sig1.` signatures and lowercase
64-digit key IDs. Reject malformed text without trimming or normalization.
See [wire decoding](../security/crypto-wire-decoding.md). A private seed
belongs in secret storage and must never enter JSON results, logs or
diagnostics.

- `public_key_from_seed` derives the public key from a 32-byte software
  seed. `key_id` derives its ID. `is_valid_public_key`,
  `is_valid_signature` and `is_valid_key_id` check representation only.
- `signing_input` builds the v2 wrapper from a registered schema ID and
  canonical body. `sign_json` uses an independently selected role signer.
  Caller input cannot select signing authority.
- `attach_signature` and `verify_json` reconstruct the same wrapper
  and check the expected role and signer under caller-supplied trust
  policy. Treat any enclosed key table as untrusted material.
- Refuse unregistered, retired and unsigned body IDs. External formats
  and statements requiring proof of the signer's own custody need their
  dedicated paths. No generic helper may sign arbitrary bytes.

`TODO(pq-code)` Confirm the actual Rust exports and argument types at
integration. Seed handling in a Rust helper does not imply a C export.

### Receipts

Parsing and canonicalizing the receipt body establish no authority.
Require checked key bytes and independent, nonempty Receipt role pins for
both typed and JSON verification. Recompute the parameter hash and receipt
ID. Return the signer ID, typed evidence and the decision. A valid denial
remains a denial. Signature verification alone cannot establish archive
verification. See [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 12.

### Capabilities

Require checked keys, independently trusted issuers under Capability,
caller time and a depth policy. Verify the issuer, delegation links,
subject continuity, attenuation, validity interval and required proofs.
Refuse missing evidence. This helper cannot grant execution authority
or establish the freshness of revocation data.

### Signed manifests (`chio.manifest.v1`)

Require a configured server identity and an independent Manifest role
pin. A valid signature from another server must fail. Evaluate permissions
on the verified manifest.

### Errors

- `Error`
- `ErrorCode`
- `Result<T>`

## ABI 2 error assignments

Check `chio_ffi_abi_version()` before using this table. A consumer built
for ABI 2 must refuse a different version. Read `ChioFfiResult.status`
first. The numbers below belong to `error_code`, a separate field. A
successful call can carry a denial as its data. Free each returned live
buffer exactly once with `chio_buffer_free`.

The table uses snake case for the helper codes. Zero and 255 are FFI
sentinels.
Assignments 1 through 30, 32, 33 and 255 keep their values. ABI 2 retires
31 and adds 34 through 41. Map each known error explicitly. Never collapse
an unmapped refusal into success or a generic internal error.

| Number | Error code |
| --- | --- |
| 0 | `none` |
| 1 | `invalid_public_key` |
| 2 | `invalid_hex` |
| 3 | `invalid_signature` |
| 4 | `json` |
| 5 | `canonical_json` |
| 6 | `capability_expired` |
| 7 | `capability_not_yet_valid` |
| 8 | `capability_revoked` |
| 9 | `delegation_chain_broken` |
| 10 | `attenuation_violation` |
| 11 | `scope_mismatch` |
| 12 | `signature_verification_failed` |
| 13 | `delegation_depth_exceeded` |
| 14 | `invalid_hash_length` |
| 15 | `merkle_proof_failed` |
| 16 | `empty_tree` |
| 17 | `invalid_proof_index` |
| 18 | `empty_manifest` |
| 19 | `duplicate_tool_name` |
| 20 | `unsupported_schema` |
| 21 | `manifest_verification_failed` |
| 22 | `duplicate_server_tool` |
| 23 | `invalid_tool_name` |
| 24 | `invalid_input_schema` |
| 25 | `invalid_output_schema` |
| 26 | `invalid_manifest_field` |
| 27 | `invalid_required_permission` |
| 28 | `duplicate_required_permission` |
| 29 | `untrusted_input` |
| 30 | `unregistered_schema_id` |
| 31 | Retired permanently. Never emit or reuse. |
| 32 | `signature_rejected` |
| 33 | `signer_key_mismatch` |
| 34 | `role_refused_schema` |
| 35 | `not_own_custody_schema` |
| 36 | `signing_failed` |
| 37 | `entropy_unavailable` |
| 38 | `invalid_key_id` |
| 39 | `exempt_format_rejected` |
| 40 | `threshold_approval_refused` |
| 41 | `unresolved_signer` |
| 255 | `internal` |

### Distinguishing refusals

- A malformed key ID fails with `InvalidKeyId` (38). For a well-formed
  ID, use only `resolve(expected_role, id)`. An absent key and a key
  pinned only for another role both yield `UnresolvedSigner` (41).
  Do not expose key details or search other roles.
- A role forbidden for the schema yields `RoleRefusedSchema` (34).
  Calling the dedicated own-custody check on an unrelated schema yields
  `NotOwnCustodySchema` (35).
- Keep a signature rejection under a resolved key (32) distinct from
  a mismatch with the pinned signer (33). Keep malformed signature
  encoding (3) and verification failure (12) distinct in the mapping.

### Implementation evidence

At `4a714068aa0859de676565a196dd99f38ed5a63c`,
`crates/sdk/chio-bindings-ffi/src/lib.rs` and
`crates/sdk/chio-bindings-ffi/include/chio/chio_ffi.h` still assign
31 to the retired algorithm mismatch. Tests
`invalid_utf8_argument_returns_error_status` and
`invalid_manifest_tool_name_maps_to_stable_ffi_error_code` in that Rust
file illustrate existing input and numeric checks. They do not certify ABI 2.

`TODO(pq-code)` At the integrated revision, compare the exhaustive helper
mapping, Rust constants, C header, C++ declarations and consumer, and
`tests/abi/chio-bindings-ffi.symbols` with the compiled exports. Assert the
numbers in each language, including the gap at 31. Reject both retired
algorithm-specific exports. For each unresolved-signer case, assert one
role-local lookup and zero verifier calls. Include a resolved valid signer
and a resolved signer with a bad signature as controls.

## Input And Output Rules

Prefer these boundary types.

- JSON-string input for structured payloads
- UTF-8 string input for signed text helpers
- byte-slice input only where byte identity is the point of the helper
- explicit verification result structs rather than raw booleans when policy or receipt detail matters

Keep these details out of the bindings.

- exposing deep internal Rust types directly
- opaque handles unless they are clearly reusable compiled objects
- async APIs
- ownership-sensitive runtime state

## Change Rules

Review changes against these rules before freezing the exported interface.

1. New public entrypoints require an owning vector, unit test, or both.
2. Keep transport and runtime behavior outside the facade.
3. Error code removals or renames are breaking changes.
4. SDKs should consume helpers through this facade rather than reaching into `chio-core` or `chio-manifest` directly.

## Deferred work

The ABI 2 change covers the C binding and its C++ consumer. WASM and
native packaging, Go CGO bridge work and policy compilation helpers
remain separate SDK work.
