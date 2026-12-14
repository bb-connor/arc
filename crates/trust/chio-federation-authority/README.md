# chio-federation-authority

`chio-federation-authority` issues signed capability leases, destructive-action
governance receipts, and revocation checkpoints from local authority profiles.
It also assembles trust bundles for the buyer verifier.

## Usage

Load a profile from trusted configuration, validate the issuance request, and
pass the local signing keys separately. Only the resulting public bundle goes
to the verifier.

```rust
use chio_federation_authority::{
    authority_profile_from_json, issuance_bundle_json, issuance_request_from_json,
    issue_authority_bundle, ChioAuthorityError, LocalAuthoritySigningKeysDocument,
};

fn issue(
    profile_json: &str,
    request_json: &str,
    keys: &LocalAuthoritySigningKeysDocument,
) -> Result<String, ChioAuthorityError> {
    let profile = authority_profile_from_json(profile_json)?;
    let request = issuance_request_from_json(request_json)?;
    let bundle = issue_authority_bundle(&profile, &request, keys)?;
    issuance_bundle_json(&bundle)
}
```

## Guarantees

- `issue_authority_bundle` checks the profile, request, and local keys. It
  requires active authorities, matching signing keys, permitted action classes,
  and validity intervals within the authority windows.
- `publish_revocation_checkpoint` requires the active pinned authority and
  validates the request. When the caller supplies a previous epoch height,
  the requested epoch must be higher.
- Local signing-key documents redact seeds in debug output. The explicit
  `signing_keys_json` export returns a `Zeroizing<String>` containing the
  private keys.

## Integration responsibilities

Callers authenticate the profile, protect signing keys, authorize issuance,
publish artifacts, and retain authenticated checkpoint history.
`assemble_verifier_trust_bundle` runs the buyer verifier's bundle loader.
Execution still requires current evidence and admission checks.

## Related

- [Architecture](ARCHITECTURE.md)
- [Federation contracts](../chio-federation/README.md)
- [Governance](../chio-governance/README.md)
- [Portable trust and federation](../../../spec/PROTOCOL.md#10-portable-trust-and-federation)

[License](../../../LICENSE)
