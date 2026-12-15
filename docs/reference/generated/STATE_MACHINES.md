<!-- DO NOT EDIT - regenerate via 'cargo xtask codegen rust'. -->
<!-- Source: spec/statemachines/*.toml -->

# State Machine Reference

These tables are derived reference material. Their cited protocol documents remain authoritative. Each scope statement limits what its transition relation describes.

## Bilateral DSSE producer

**Machine:** `bilateral_dsse_producer`

**Scope:** The strict bilateral DSSE producer from canonical statement construction through local host signing, origin co-signing, and final envelope verification.

**Sources:** `spec/CHIO_BILATERAL_COSIGN_INVOCATION.md#7-verification-algorithm`

### States

| State | Initial | Terminal |
|---|---:|---:|
| `Drafted` | yes | no |
| `HostSigned` | no | no |
| `Cosigned` | no | no |
| `EnvelopeVerified` | no | yes |

### Transitions

| From | Message | To | Runtime guards |
|---|---|---|---|
| `Drafted` | `sign_host` | `HostSigned` | `host_signature_created` |
| `HostSigned` | `request_cosignature` | `Cosigned` | `cosigning_schema_matches`, `origin_signature_valid` |
| `Cosigned` | `verify_envelope` | `EnvelopeVerified` | `signer_keys_independent`, `strict_envelope_valid` |

The generated conformance relation records 9 non-edges across 4 states and 3 messages.
