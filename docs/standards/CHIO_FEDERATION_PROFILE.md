# Chio Federation Profile

This profile defines Chio's bounded cross-operator federation admission lane
over the existing governance and bond-backed participation surfaces.

## Artifact Family

- `chio.federation-open-admission-policy.v1`

`chio.federation-open-admission-policy.v1` is signed under the
FederationIdentity role ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 8).
`TODO(pq-code)`: card a8q. Until a8q lands, an open-admission policy is
checked only against its own embedded key, so it does not prove who signed
it. a8q makes verifiers require keys pinned with
`--trusted-federation-admission-policy-key`. The flag is repeatable and has no
default. An empty set refuses. This is specified and not shipped.

## Bounded Claim

Chio may admit a remote operator only when open admission stays subordinate to
explicit review, governance, and bond-backed participation policy.

## Validation Rules

- open-admission policies fail closed if bond-backed participation lacks an
  explicit slashable bond requirement

## Non-Goals

This profile does not claim:

- permissionless or auto-trusting federation
- open admission that bypasses local review or governance
- ecosystem-wide identity or wallet routing beyond the documented federation
  boundary
