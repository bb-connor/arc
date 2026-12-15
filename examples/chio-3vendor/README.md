# chio-3vendor

Demonstrates the three-vendor buyer/auditor proof-package and bilateral cosign
flow using the `chio-attest-loopback` fixture library.

The example generates a deterministic set of attestation fixtures for a
three-vendor scenario: a buyer, two providers, and an auditor. It exercises:

- `fresh_proof_package` and `verify_package` from `chio-attest-loopback`
- A verifier trust bundle and verification context
- A runtime-spine bundle covering runtime trust, evidence, and
  proof-regeneration inputs
- Signed negative-case inputs for boundary testing

## Run

From the repository root. Every command requires `--role-seeds PATH`, a
`chio.attest-loopback.role-seeds.v1` document; the test-only seeds that
reproduce the committed fixtures are in
`crates/trust/chio-attest-loopback/fixtures/test-role-seeds.json`:

```bash
SEEDS=crates/trust/chio-attest-loopback/fixtures/test-role-seeds.json

# Print the buyer-auditor proof package JSON to stdout:
cargo run --bin generate-chio-proof-package --quiet -- --role-seeds "$SEEDS"

# Write all fixtures to a directory:
cargo run --bin generate-chio-proof-package --quiet -- --role-seeds "$SEEDS" --out-dir /tmp/chio-3vendor-out

# Print the verifier report instead:
cargo run --bin generate-chio-proof-package --quiet -- --role-seeds "$SEEDS" --report
```

## Regenerate committed fixtures

The committed fixtures under `fixtures/` are produced by
`generate-chio-three-vendor-fixtures`:

```bash
cargo run --bin generate-chio-three-vendor-fixtures --quiet -- \
  --role-seeds crates/trust/chio-attest-loopback/fixtures/test-role-seeds.json
```

Running this command with the test-only role seeds reproduces the keys of
the checked-in corpus. Run it after changing the
loopback library or the fixture schemas to keep the committed files in sync.

## Fixture layout

```text
fixtures/
  buyer-auditor-proof-package.json   - proof package for the buyer/auditor pair
  selective-disclosure-proof.json    - legacy BBS proof, removed at fixture regeneration
  verifier-trust-bundle.json         - verifier trust bundle document
  verification-context.json          - verification context
  verifier-report.json               - output of verify_package
  negative-cases.json                - signed negative-case boundary inputs
  treaty-runtime-negative-corpus.json - treaty runtime negative corpus
  runtime-spine/                     - runtime trust and evidence bundle
    bundle.json                      - full runtime bundle
    runtime-trust-body.json          - runtime trust body
    runtime-step-evidence.json       - step evidence
    scenario.json / request.json     - scenario and request inputs
    runtime-proof-*.json             - proof regeneration inputs and reports
```

## See also

- `crates/trust/chio-attest-loopback/` - the fixture library this example wraps
- `crates/trust/chio-attest-buyer-core/` - buyer-side attestation types
- `docs/guides/integrations/` - integration guides for the broader attestation flow
