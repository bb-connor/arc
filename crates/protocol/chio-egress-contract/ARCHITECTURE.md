# chio-egress-contract architecture

## Responsibility and boundary

Defines tenant-scoped HTTP egress policy and reusable URL, DNS, redirect, and
response-size checks for Chio adapters.

Implemented contract validation with optional reqwest transport enforcement.
Callers own tenant policy selection and must use the enforcing APIs on their
actual dispatch path. `permissive_for_tests` is intended for test fixtures.

## Structure

`lib.rs` defines raw and prepared contracts, target results, and error types.

URL normalization and IP classification helpers live beside enforcement.

`reqwest_helper` is enabled by `reqwest-egress` and handles HTTP dispatch.

`operator_readiness` exports feature-gated readiness probes.

`tests.rs` and `operator_readiness_tests.rs` contain policy and transport tests.

## Data and control flow

Construct a raw contract from tenant policy. `prepare` validates nonempty
namespace and allowlists, supported schemes, canonical authorities, and
a positive response ceiling, then clones the validated policy.

URL enforcement parses the target, rejects userinfo, checks the redirect
count, and matches normalized authority and address classes. DNS enforcement
resolves domain names and checks every returned address.

With `reqwest-egress`, build a `ContractClient` using
`client_builder_with_contract` and dispatch through `send_with_contract`.
`ContractClient` keeps its reqwest client private and exposes request
construction but no dispatch, and `send_with_contract` accepts no other
client type. The client never retries and never follows redirects. The helper
drives redirects explicitly and collects response chunks under the declared
byte ceiling.

## Trust and invariants

Serialization yields policy data. It carries no signature or kernel
authorization. A prepared handle preserves policy after raw-contract mutation.

Loopback and link-local denial follow their configured flags. Private, IPv6
ULA and special-use classes covered by the classifier deny regardless of
explicit authority entries; only a pinned private network allowance reaches a
private or ULA address. IPv4-mapped IPv6 follows IPv4 classification.

DNS checks on a URL alone do not bind a later independent connection.
The contract client installs a checking resolver and disables proxies and
automatic redirects. Use that client with the dispatch helper to retain
those connection protections. Response checks require actual observations.

The contract client and the operator readiness probe are the `External` TLS
profile of `chio-tls`: TLS 1.3 with `X25519MLKEM768` or
`secp384r1MLKEM1024` only, the Mozilla roots plus the operator roots named by
`CHIO_TLS_EXTRA_ROOTS`, and HTTP/1.1 only. There is no caller-supplied TLS
option, and the operating system trust store is not read. When the TLS
configuration cannot be built (for example an unreadable extra-roots file),
client construction fails with a reqwest builder error; no client falls back
to reqwest's default TLS. A request refused because the server certificate
has an unknown issuer carries the `chio_tls::unknown_root_hint` text after
the error code, so the operator learns how to add a private root.

The blocking agent is ureq 3 with a `chio-tls` crypto provider, never ureq's
own provider or a process default. Every agent carries a
`BlockingContractTls`: the `External` profile by default (the Mozilla roots,
caller roots and the `CHIO_TLS_EXTRA_ROOTS` operator roots), or the `Chio`
profile (`MLKEM1024` and ML-DSA-87, the caller's roots alone, at least one).
Both are TLS 1.3 only, because the provider holds no TLS 1.2 cipher suite.
No caller can pass a rustls configuration. Roots, the client chain and the
client key are checked when the setting is built, by building the full
`chio-tls` client configuration once; an unreadable extra-roots file refuses
the setting and, for the default, the agent. ureq takes roots and a provider
but not a verifier, so a leaf pin cannot be enforced on this path.

## Dependencies

`url` parses and normalizes targets. Serde encodes policy data and thiserror
represents denials. Optional reqwest and Tokio implement asynchronous dispatch,
and optional ureq implements blocking dispatch; `chio-tls` builds the TLS
configuration of both;
optional core and JSON dependencies decode untrusted helper responses.

## Verification

Tests cover canonical authorities, default ports, immutable snapshots, address
classes, missing policy, redirects, credential filtering, and streaming size
limits. Feature-gated transport tests use local HTTP fixtures. TLS tests run
local HTTPS servers on `chio-pki` fixtures: the External handshake succeeds
under a trusted root, and a classical-only server, a TLS 1.2 server, an
untrusted root (with the hint) and a plaintext server are all refused before
any HTTP request is sent. The blocking agent has the same refusals, and
also refuses a server of the other profile in both directions; the operator
roots reach only `External` agents, which a separate test process checks.

Run the focused crate suite from the workspace root:

```bash
cargo test -p chio-egress-contract
```

See the [README](README.md) for a minimal public API example and requirements.
