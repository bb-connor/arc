# Chio Certify Guide

`Chio Certify` is the certification layer that turns a conformance evidence
corpus into a signed pass/fail artifact, then publishes or resolves that
artifact through a fail-closed registry when operators need a stable status
surface.

The current surface is intentionally narrow but now covers the operator loop:

- it evaluates an explicit conformance scenario/result corpus
- it applies one fail-closed criteria profile, `conformance-all-pass-v1`
- it signs the resulting artifact with an operator-controlled Ed25519 key
- it accepts a signed artifact only from a certifier key the operator pins
  with `--trusted-certification-key`
- it can publish, list, get, resolve, and revoke signed artifacts in a local
  or trust-control-backed registry

This is still not a public certification marketplace.
It is now a conservative multi-operator discovery contract: operators can
publish to more than one registry, and relying parties can discover
per-operator certification state without collapsing those operators into one
global mutable store.

Passport lifecycle and certification registry state are related but distinct
surfaces. A passport registry answers whether a portable identity artifact is
current for one subject. A certification registry answers whether a signed
tool-server certification artifact is current for one server. Neither registry
silently implies the other.

## Command

```bash
chio certify check \
  --scenarios-dir tests/conformance/scenarios/mcp_core \
  --results-dir target/release-qualification/conformance/mcp_core/results \
  --output target/release-qualification/conformance/mcp_core/certification.json \
  --report-output target/release-qualification/conformance/mcp_core/certification-report.md \
  --tool-server-id demo-server \
  --tool-server-name "Demo Server" \
  --signing-seed-file .chio/certify-ed25519.seed
```

Verify one artifact against the certifier keys you trust:

```bash
chio certify verify \
  --input target/release-qualification/conformance/mcp_core/certification.json \
  --trusted-certification-key "$CHIO_CERTIFIER_PUBLIC_KEY"
```

Publish into a local registry:

```bash
chio certify registry publish \
  --input target/release-qualification/conformance/mcp_core/certification.json \
  --certification-registry-file .chio/certifications.json \
  --trusted-certification-key "$CHIO_CERTIFIER_PUBLIC_KEY"
```

Resolve the current certification state for one tool server:

```bash
chio certify registry resolve \
  --tool-server-id demo-server \
  --certification-registry-file .chio/certifications.json \
  --trusted-certification-key "$CHIO_CERTIFIER_PUBLIC_KEY"
```

Use the trust-control service instead of a local file:

```bash
chio --control-url http://127.0.0.1:8940 \
  --control-token "$CHIO_CONTROL_TOKEN" \
  certify registry list
```

Publish across a configured discovery network:

```bash
chio certify registry publish-network \
  --input target/release-qualification/conformance/mcp_core/certification.json \
  --certification-discovery-file .chio/certification-network.json \
  --trusted-certification-key "$CHIO_CERTIFIER_PUBLIC_KEY"
```

Discover one tool server across multiple operators:

```bash
chio certify registry discover \
  --tool-server-id demo-server \
  --certification-discovery-file .chio/certification-network.json
```

## Criteria Profile

`conformance-all-pass-v1` passes only when all of the following are true:

- the scenario corpus is non-empty
- the result corpus is non-empty
- every result maps to a declared scenario
- every declared scenario has at least one result
- every declared scenario has `expected: "pass"`
- every observed result is `pass`

The command fails closed at the verdict layer:

- `fail`, `unsupported`, `skipped`, and `xfail` all block certification
- unknown-scenario results block certification
- partial coverage blocks certification

## Artifact Shape

The generated JSON artifact contains:

- the stable schema ID: `chio.certify.check.v1`
- the target tool-server identity
- the criteria profile used
- a pass/fail verdict
- summary counts across the evaluated corpus
- explicit findings for partial coverage, unknown scenarios, and non-pass results
- normalized SHA-256 digests of the loaded scenarios, results, and generated report
- the signer's public key and the Ed25519 signature over the canonical JSON body

The artifact is portable: a verifier only needs the body, signature, and public
key to validate integrity. Integrity alone trusts nothing, because the key is
the artifact's own claim. A verifier accepts the artifact only when that key is
one it pins (see [Trusted Certification Keys](#trusted-certification-keys)).

## Registry Model

The registry stores the signed certification artifact as the immutable payload
and derives a stable `artifactId` from the canonical SHA-256 digest of the full
signed JSON.

Each registry entry tracks:

- `artifactId`
- `artifactSha256`
- `toolServerId` and optional `toolServerName`
- `verdict`
- `checkedAt`
- `publishedAt`
- `status`: `active`, `superseded`, or `revoked`
- optional `supersededBy`
- optional `revokedAt` and `revokedReason`

Publishing a new artifact for the same `toolServerId` automatically supersedes
the previously active artifact. Revocation is explicit and does not silently
reactivate older entries.

`resolve` returns one operator-facing state for a tool server:

- `active`: a current published artifact exists
- `revoked`: no active artifact exists and the latest relevant entry is revoked
- `superseded`: no active artifact exists and only superseded history remains
- `not-found`: the registry has no artifact for that tool server

## Discovery Network

Chio now supports a file-backed certification discovery network that lists
explicit remote operators rather than pretending there is one global registry.

Each operator record names:

- `operatorId`
- optional `operatorName`
- `registryUrl`
- optional `controlToken` for authenticated publish fan-out
- `allowPublish` to opt an operator into multi-publish flows

`chio certify registry discover` queries the public read-only endpoint
`/v1/public/certifications/resolve/{tool_server_id}` on each configured
operator and returns:

- per-operator reachability
- per-operator `active` / `superseded` / `revoked` / `not-found` state
- the operator-scoped current artifact payload when one exists

`chio certify registry publish-network` fans one signed artifact out to all
selected operators that explicitly allow publication and have a configured
`controlToken`: the secret of a credential holding `certifications:write` on
that operator's trust-control, such as its `operator` credential.

Trust-control can host the same discovery behavior:

```bash
chio trust serve \
  --listen 127.0.0.1:8940 \
  --access-config .chio/trust-access.toml \
  --certification-registry-file .chio/certifications.json \
  --certification-discovery-file .chio/certification-network.json \
  --trusted-certification-key "$CHIO_CERTIFIER_PUBLIC_KEY"
```

The authenticated aggregator surface is:

- `POST /v1/certifications/discovery/publish`
- `GET /v1/certifications/discovery/resolve/{tool_server_id}`

The public read-only discovery surface is:

- `GET /v1/public/certifications/resolve/{tool_server_id}`

This mirrors the passport lifecycle contract intentionally:

- both registries preserve immutable signed artifacts and layer mutable
  operator status beside them
- both registries expose `active` / `superseded` / `revoked` / `not-found`
  resolution instead of deleting history
- both registries can be surfaced locally or through `chio trust serve`

What differs is the identity key:

- passport lifecycle resolves by `passportId` and subject/issuer set
- certification lifecycle resolves by `toolServerId`

Discovery is still conservative:

- operators remain distinct; Chio does not merge them into one global trust root
- discovery returns operator-scoped truth, not synthetic global verdicts
- publication fan-out is explicit and opt-in per operator

## Trusted Certification Keys

A signed certification check is trusted only when its signer is one of the
certifier keys the operator configures. Configure each key with the repeatable
flag `--trusted-certification-key <public key>`, in the hex text form the other
public-key flags take. There is no environment variable, no file form and no
default.

The flag is read by:

- `chio certify verify`
- `chio certify registry publish` without `--control-url`
- `chio certify registry publish-network` without `--control-url`
- `chio certify registry consume` without `--control-url`
- `chio certify registry list`, `get` and `resolve` without `--control-url`,
  which use it only to report `signerPinned`
- the local `chio trust` report commands that read certification evidence
  for underwriting, without `--control-url`: `underwriting-input export`,
  `underwriting-decision evaluate`, `simulate` and `issue`, `facility evaluate`
  and `issue`, `bond evaluate` and `issue`, `credit-backtest export`,
  `provider-risk-package export` and `capital-allocation issue`
- `chio trust serve`, which applies its keys to the publish, network publish
  and consume routes and to the public generic listings

With `--control-url`, the CLI sends the check to the service and the service's
own keys decide; the CLI flag is not used.

The check fails closed. With no key configured, every certification check is
refused. The pin is checked before the signature, so an untrusted signer costs
no verification work. A refusal message starts with one of two stable
identifiers:

- `certification_trusted_signers_unconfigured`: no `--trusted-certification-key`
  is configured; every certification check is refused
- `certification_signer_untrusted`: the check's signer is not a trusted
  certifier

The trust-control publish routes answer a refusal with HTTP 400.

Trust is decided again from the configured keys every time a check is used to
make a claim:

- publish and network publish refuse a check from an unpinned signer, and
  network publish contacts no operator
- consume never admits a listing whose check is not from a pinned signer
- the public generic listing report builds no listing for a registry entry
  whose signer is not pinned; it logs a warning and keeps the issuer,
  verifier and liability-provider listings

Registry files are not rewritten and carry no trust marker. An entry already in
a registry from a signer that is not (or is no longer) pinned stays readable
through list, get, resolve, search and transparency, and it can still be
revoked or disputed, but it is never listed.

### `signerPinned`

Every certification entry that list, get, resolve, public resolve and public
search return carries `signerPinned`, and so does every public transparency
event. It is `true` exactly when the entry's check passes the pinned check
above against the answering node's configured keys, computed when the response
is built. With no key configured it is `false` for every entry. No entry is
omitted, and the CLI's text output shows it as `signer_pinned: yes` or `no`.

`signerPinned` is the answering node's statement about its own configuration
only. It is never stored, and a registry file cannot set it. A node never
trusts another node's `signerPinned`: it drops the member when it reads a
peer's response, and consume runs its own pinned check.

`verdict`, `status` and `state` are the stored values. They are not a
statement of trust on their own; read them together with `signerPinned`.

Underwriting reads the current entry the same way. An active pass or a
superseded entry from a signer that is not pinned counts as no certification
evidence. A revoked entry, or an active fail, counts as stored whoever signed
it, so a stored failing check from a signer that is no longer pinned still
denies; publishing a new check from a pinned certifier supersedes it.

## Signing Model

Use a dedicated seed file for certification signing. The command will create it
on first use if it does not already exist.

Treat that file as an operator trust root:

- keep it out of source control
- restrict it to the certification operator
- rotate it deliberately, not per run

If you expose registry operations through `chio trust serve`, configure a
dedicated `--certification-registry-file` on that service and declare its bearer
credentials with `--access-config` (see
[Trust-Control Access Configuration](TRUST_CONTROL_ACCESS.md)). The same trust-control process can also
host `--passport-statuses-file` when operators want both portable identity
status and certification status on one service boundary.

## Relationship To Release Qualification

`Chio Certify` is built on top of the existing conformance and qualification
pipeline. A typical flow is:

1. run `./scripts/qualify-release.sh`
2. inspect the generated compatibility report and raw results
3. run `chio certify check` against the selected scenario corpus
4. optionally run `chio certify verify --trusted-certification-key <key>` as a
   local gate
5. publish the signed artifact into the local or remote certification registry
6. use `chio certify registry resolve` to surface the current operator-facing
   status for that tool server
