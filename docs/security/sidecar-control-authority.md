# Sidecar control authority

`chio-api-protect` treats network location as transport metadata, not authority.
An untrusted agent may share the sidecar's IPv4 or IPv6 loopback interface,
container network namespace, or reverse proxy. None grants operator privileges.

## Credential classes

The sidecar has two credentials, and every route accepts exactly one class:

| Class | Configuration | Environment variable | Routes |
|---|---|---|---|
| Evaluate | `sidecar_evaluate_token` | `CHIO_SIDECAR_EVALUATE_TOKEN` | `POST /chio/evaluate`, `POST /chio/verify`, `POST /v1/evaluate/advisory`, `POST /v1/evaluate`, `POST /v1/receipts/verify`, `POST /approvals/submit` |
| Control | `sidecar_control_token` | `CHIO_SIDECAR_CONTROL_TOKEN` | every other `/approvals`, `/v1` and `/chio` route below, and `/metrics` |

`/chio/live` and `/chio/health` take no credential. SDK middleware may hold the
evaluate credential. Only the operator and the trusted tool server hold the
control token; it is never given to agent-side or middleware SDK code.

The two values must differ. The sidecar refuses to start when both are
configured with the same value after trimming, so a control token sent to an
evaluate route never matches, and the reverse. A class whose credential is not
configured refuses every request on its routes. Both credentials share the
syntax, size, header and comparison rules below, and neither is logged. Evaluate
denials return HTTP 403 with `chio_sidecar_evaluate_forbidden`.

## Required credentials

Every control request requires a nonempty configured
`ProtectConfig::sidecar_control_token` and exactly one matching
`Authorization: Bearer <token>` header. The CLI reads
`CHIO_SIDECAR_CONTROL_TOKEN`, falling back to `CHIO_API_PROTECT_CONTROL_TOKEN`
when the first variable is absent. Configuration retains its existing outer
whitespace normalization. Presented credentials are not trimmed. Bearer scheme
casing is insensitive; complete token bytes use the constant-time comparator.

Nonempty configured values must use the
[RFC 6750 section 2.1 token alphabet](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1):
letters, digits, the permitted punctuation, and optional trailing padding. The
sidecar adds a local maximum of 512 bytes after normalization. Embedded whitespace,
commas, quotes, non-ASCII text, misplaced padding, and oversized values reject
before spec discovery, durable-store creation or listener startup. The borrowed
validated credential view is shared by authentication and containment and has no
secret-revealing debug representation. Syntax and size checks do not establish
credential entropy.

Missing or blank configuration disables control access, even on loopback. Wrong,
missing, malformed, comma-combined, and duplicate credentials deny. Duplicate
headers deny in either order, including two identical valid values. Peer address
extensions and forwarded-address headers cannot satisfy the gate. An authenticated
operator does not need peer-address metadata.

The gate covers all `/approvals` routes except `/approvals/submit`, both capability mint paths, capability
release, validation and attenuation, operator receipt submission, reconciliation,
metrics, and the emergency stop, resume and status routes. It runs before body decoding or store mutation. Reconciliation and
the other control routes use the same gate. Denials retain HTTP 403 and
`chio_control_forbidden`, with no credential values in the response or gate log.

Public liveness and readiness routes remain separate. Signature verification
and evaluation routes require the evaluate credential.
Proxy and mediated evaluation still enforce their own capability and kernel
checks; this change does not turn a control credential into an agent capability.
The attenuation endpoint still refuses to act as the parent subject's signer.

## Caller-owned capability subjects

Both `POST /v1/capabilities/mint` and `POST /v1/capabilities` require a caller-owned
public `subject` key in the kernel crypto wire format. The default Ed25519
representation is 64 hexadecimal characters. The canonical `scopes` request and
the SDK's structured `scope` alias share one strict `PublicKey` parser. Missing,
blank, non-key labels, malformed encodings and weak Ed25519 keys reject with
HTTP 400 before signing or store mutation. Whitespace is not normalized into a key.
This minting boundary supports strong Ed25519 subject keys only. P-256, P-384
and hybrid key encodings reject rather than relying on their encoding parsers
as proof that their public-key material is valid.

The issuer signs the capability with the sidecar authority key and preserves the
caller's public subject. Its private key stays with the caller. Public request
metadata, including `job_uid`, may contribute to deterministic capability IDs;
it never becomes a subject signing seed. A control bearer authorizes issuance,
not possession of the subject signer. The Python operator client accepts
`ChioClient(control_token=...)` and attaches it only to capability minting,
without installing a default transport header or sending it on health/evaluation
requests. Agents must not receive the operator bearer.

Use a structured scope grant with `dpop_required: true` to require a proof signed
by that subject on `/v1/evaluate`. An honest caller proof can reserve the call;
the former SHA-256(subject, 0, job_uid) seed, an unrelated key and a stolen token
without a caller proof cannot. Canonical shorthand scope grants do not enable
DPoP and retain their existing bearer behavior.

Deployments using job or role labels as subjects must provision caller signing
keys and send their public keys. Existing tokens keep their signed subject;
revoke affected tokens and remint after provisioning a real caller identity.
The Kubernetes controller reads `chio.world/subject-public-key` and refuses
missing or malformed Ed25519 hex before Job authority mutation or minting.
This does not supply private-key custody for workloads.

## Control credential containment

The upstream proxy rejects a request when any original header value contains the
complete byte sequence of either configured credential, the control token or
the evaluate credential. It returns HTTP 403 with
`chio_control_credential_wrong_route` before projecting caller identity, reading
the body, entering kernel admission or contacting the upstream. Unknown operator
paths that fall through to the upstream proxy receive this same check.

Containment uses raw bytes from every value, including duplicate fields and
non-UTF-8 values. It does not rely on a single-value map, valid Bearer syntax,
header names, or UTF-8 conversion to recognize the credential. Padded, quoted,
comma-combined and prefix/suffix-wrapped copies also reject. It does not strip the
credential and continue under a different upstream identity.

The total header scan budget is 64 KiB, measured as the sum of each name and value
length, counting names again for duplicate values. Larger requests return HTTP
431 with `chio_proxy_headers_too_large` before secret comparison. Equal-length
candidate windows use the constant-time comparator and accumulate all matches
without prefix-dependent search or early return. No request-sized allocation is
needed; comparison work is bounded by the header and token limits.

Requests that pass this preflight retain their original headers and independently
run the existing kernel and egress checks. Ordinary upstream Bearer, Basic and
Digest credentials remain unchanged, as do unrelated duplicate and binary values.
Disabled control configuration has no reserved credential to scan for. These
transport-preflight denials do not enter kernel receipt or budget processing.

This is containment for the current unencoded token in request-supplied header
values, not general secret detection. It does not inspect bodies, URLs, derived
encodings, historical credentials or secrets introduced by downstream components.
A caller already holding the control token remains a privileged operator. This
check does not replace credential custody or prevent a privileged caller from
deliberately disclosing it. Short tokens can collide with ordinary header data;
syntax validation alone does not make them suitable operator credentials.

## Migration and limits

Previously, an absent control token admitted a loopback caller. Deployments and
clients relying on that behavior must configure the dedicated token and attach
the bearer header. Do not restore access with a locality exception. When no token
is configured, the proxy may still start with its independently authorized data
path and public health checks; privileged control requests remain unavailable.

Distribute the token only to trusted operator/controller and reconciliation
components. Do not give it to agents or untrusted tool subprocesses, reuse an
agent credential, or forward it upstream. Protect nonlocal transport with the
deployment's authenticated TLS boundary. The [shared listener profile](http-transport.md)
now refuses non-loopback plaintext without explicit operator opt-in and offers
paired certificate/key flags. The shared credential grants broad
sidecar control access. It is not per-user identity, tenant isolation, scoped
operator RBAC, DPoP, or the enterprise broker's request proof.

Threshold collection still requires a separately configured authenticated request
source that revalidates current policy, capability, route, intent and submitter.
Neither control authentication nor a signed proposal supplies that context. The
default sidecar's mediated threshold execution remains disabled.

## Regression boundary

`proxy::tests::control_auth` exercises the production Axum router across 23
control routes. It covers IPv4 and IPv6 loopback, unknown and remote peers,
configuration failure, malformed and duplicate headers, forwarded-localhost
spoofing, denial before decoding, unchanged pending/resolved approval state,
unchanged capability revocation state, authenticated access without peer metadata,
and public liveness. Existing authenticated approval, minting, receipt, revocation,
and reconciliation tests exercise the successful flows.

The 17-test `proxy::tests::control_containment` inventory adds actual upstream
header observations, configuration rejection before I/O, exact inclusive bounds,
duplicate-value accounting, every-offset and near-match controls, and a serving
proxy test that withholds the advertised request body. The proxy must answer the
header rejection without waiting for that body. TCP bind failures fail these
tests rather than selecting an implicit skip.

These are local router, network and store-boundary regressions, not native
confinement, cross-tenant authorization, throughput, or hosted qualification.

## Compliance and product-truth review (October 1, 2026)

The [compliance and product-truth review](../reviews/2026-10-01-compliance-product-truth-review.md) re-verified at `122414b48e` the product defects behind the repository's compliance, security and supply-chain claims: 69 findings, 3 High. Open findings against this authority boundary:

- **AP1, High, source repair.** Both mint paths now preserve the caller public
  key and reject labels through their shared parser. The production-router
  `proxy::mediated::tests::subject_identity` controls reproduce the former seed
  attack before the repair and cover caller proof success, derived/wrong key
  rejection, stolen-token rejection and invalid-subject denial without store
  mutation. The [execution record](../reviews/2026-10-02-identity-authority-release-closure-execution.md)
  records the accepted router, SDK and lint results. Deployed token replacement
  remains an operator action.
- **AP4, Medium.** Unmatched routes and `x-chio-side-effects: false` operations are session-allowed
  without a capability, and the spec deciding this is discovered from the protected upstream.
- **AP7, Medium.** The "Migration and limits" deferral of TLS leaves every listener plain HTTP; the
  review asks for a refusal to bind off loopback without TLS.
- **KG5, Medium.** The mediation route's `policy_hash` is a constant label, not the policy in force.
