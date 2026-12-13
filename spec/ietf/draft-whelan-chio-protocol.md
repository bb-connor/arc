---
title: "The Chio Protocol: A Post-Quantum Foundation for Agentic Computing"
abbrev: "Chio Protocol"
category: std
docname: draft-whelan-chio-protocol-00
submissiontype: IETF
ipr: trust200902
v: 3
date: 2026-12-12
keyword:
  - agent
  - capability
  - post-quantum
author:
  - fullname: Connor Whelan
    organization: Backbay Industries
    email: connor@backbay.io

normative:
  RFC4648:
  RFC8259:
  RFC8785:
  FIPS180-4:
    title: "Secure Hash Standard (SHS)"
    author:
      - org: National Institute of Standards and Technology
    date: 2015-08
    seriesinfo:
      FIPS PUB: 180-4
      DOI: 10.6028/NIST.FIPS.180-4
    target: https://doi.org/10.6028/NIST.FIPS.180-4
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    author:
      - org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS PUB: 204
      DOI: 10.6028/NIST.FIPS.204
    target: https://doi.org/10.6028/NIST.FIPS.204
  FIPS205:
    title: "Stateless Hash-Based Digital Signature Standard"
    author:
      - org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS PUB: 205
      DOI: 10.6028/NIST.FIPS.205
    target: https://doi.org/10.6028/NIST.FIPS.205
  RFC9162:
  MCP:
    title: "Model Context Protocol Specification, Version 2025-11-25"
    author:
      - org: Model Context Protocol
    date: 2025-11-25
    target: https://modelcontextprotocol.io/specification/2025-11-25
informative:
  RFC7942:
  RFC8792:

--- abstract

This document specifies Chio, a post-quantum protocol for agentic
computation across independently administered systems.

An agentic computation may acquire new participants,
dependencies, and economic commitments during execution. Chio
defines how authority originating with a principal is conveyed
through such a computation, how participating kernels
independently govern access to their resources, and how the
resulting decisions and observations are represented for
examination by other parties.

The protocol specifies a capability model, a post-quantum
signature profile, and a kernel execution model with durable
operation identity and recovery. It distinguishes restrictions
that a kernel can enforce on the strength of independently
verifiable statements from those that require coordination over
shared state. Extensions define mechanisms for cross-kernel task
execution, historical verification, collective authorization,
resource accounting, and economic exchange.

--- middle

# Introduction {#introduction}

The participants in an agentic computation need not be known when
the computation begins.

An agent commissioned to solve a problem may elect to divide it
among several workers, acquire a dataset, reserve computing
capacity, or engage a specialist operated by another
organization. The choice of a subsequent operation may depend on
the result of an earlier one. A participant admitted during
execution may itself have occasion to delegate work. In this
manner, a computation acquires structure as it proceeds.

The authority to conduct the computation originates elsewhere. A
person or institution supplies the resources, determines the
purposes for which they may be used, and bears some consequence
of their use. The principal can delegate considerable discretion
over the conduct of the work while placing narrow limits on the
commitments it is prepared to undertake.

An engineering firm, for example, can delegate the search for a
design to a hundred agents and authorize the fabrication of a
single prototype.

The difficulty becomes more apparent when the participants
operate under separate administrations. A design agent may run on
infrastructure belonging to the engineering firm, a simulation
agent on infrastructure belonging to a university, and a
fabrication service on infrastructure belonging to a
manufacturer. Each organization controls its own resources,
establishes its own trust relationships, and determines the
conditions under which it will accept work. The computation
encompasses all three.

Chio specifies a protocol for conducting such computations. Its
principal architectural component is a kernel that mediates the
exercise of delegated authority over the resources under its
control. A kernel authenticates a request, determines the
authority under which it was made, applies local policy, and
records its decision. Kernels participate in a common computation
through the exchange of signed statements whose interpretation is
specified by the protocol.

An important distinction concerns the extent to which these
decisions can be made independently. A kernel can establish that
a grant descends from an issuer it trusts and that each
delegation preserves the restrictions imposed by its
predecessors. Establishing that an invocation remains available
under a quota shared with another kernel requires additional
information. Two manufacturers could each receive an otherwise
valid order for the prototype. The signatures on either order
convey no information about the existence of the other.

The protocol identifies the state that participants must maintain
in common for each such restriction. It also specifies the
evidence required to continue a computation under another kernel,
to reconcile an operation interrupted by failure, and to
establish the commitments made by parties to an exchange. The
extent of coordination depends on the operations the participants
undertake.

The lifetime of this evidence merits separate consideration. An
agent may cease to exist upon completing its assignment. Its host
may be replaced, its credentials revoked, and the keys of its
operator rotated. An obligation incurred during the assignment
may remain outstanding. An institution examining the transaction
years later may have to establish which authority was in force
when the operation occurred.

Chio adopts a post-quantum signature profile for the statements
from which these determinations are made. The protocol binds each
signature to a specified interpretation of the signed data and
distinguishes the purposes for which a verifier trusts a key.
Extensions provide for the preservation and examination of
receipt histories across changes in signing authority.

The resulting architecture admits computations whose participants
share neither an execution environment nor an administrative
authority. Each participating kernel remains responsible for the
operations it admits. The protocol supplies the means by which
the exercise of that responsibility can be examined by others.

## Scope and Conformance {#scope}

The signature profile defines the representation, signing, and
verification of individual statements. An implementation of this
profile can examine protocol artifacts independently of the
system that produced them.

The kernel profile specifies the additional requirements for the
exercise of authority, including admission, dispatch, recovery,
and the production of evidence. Application profiles define the
signed bodies and request bindings required for interoperability.

The extensions specify additional requirements for coordinated
execution, historical verification, resource accounting, governed
transactions, and economic exchange. An implementation declares
the profiles, extensions, and transport bindings it supports in
accordance with {{conformance}}.

In {{three-domains}}, the firm issues grants to its design agents
and maintains the quota for fabrication. Each service applies its
own admission policy. Every kernel eligible to place a
fabrication order against that quota reserves through the same
authority before dispatch ({{budget-shares}}). The simulation
consumes no part of the fabrication quota.

~~~
          +------------------------------------------+
          |             Engineering firm             |
          | Principal -- grants --> Design agents    |
          | Local kernel          Fabrication quota  |
          +------------------------------------------+
              |      ^                |     ^     ^
              |      |                |     |     |
             (1)    (4)              (2)   (3)   (4)
              |      |                |     |     |
              v      |                v     |     |
     +-----------------------+   +-----------------------+
     |      University       |   |     Manufacturer      |
     | Local kernel          |   | Local kernel          |
     | Simulation agents     |   | Fabrication service   |
     +-----------------------+   +-----------------------+

     (1) Authenticated request for a simulation
     (2) Authenticated order for a prototype
     (3) Reservation against the firm's fabrication quota
     (4) Signed receipt from the respective kernel
~~~
{: #three-domains title="One computation across three administrative domains"}

# Conventions and Terminology {#terminology}

{::boilerplate bcp14-tagged}

Agent:
: A principal that asks a kernel to perform an operation.

Kernel:
: The mediator responsible for deciding whether to dispatch a call
  and recording what it authorized and observed.

Capability:
: A signed grant to a subject for a bounded set of operations.

Role:
: The purpose for which a verifier independently trusts a key in a
  particular authority domain.

Receipt:
: An assertion by the kernel about one operation. A receipt for
  admission alone cannot establish completion.

Body:
: The typed JSON value covered by a signature, excluding the
  signature itself. A schema determines its members and semantics.

# Protocol Overview {#overview}

~~~
  Issuer           Agent            Kernel              Tool
    |                |                 |                  |
    |--- grant ----->|                 |                  |
    |                |--- request ---->|                  |
    |                |                 | verify and bind  |
    |                |                 | reserve durably  |
    |                |                 |--- dispatch ---->|
    |                |                 |<-- observation --|
    |                |                 | record outcome   |
    |                |<--- receipt ----|                  |
~~~

An issuer need not be online for each call. The kernel needs a
current view of which grants and keys are acceptable. A tool can
observe the kernel as its caller even when the agent is the subject
of the grant. A deployment MUST restrict bypass paths or explicitly
exclude their effects from its mediation claims.

# Encoding and Cryptography {#encoding}

## Inputs and trust {#trust}

The profile label is `chio-pq-1`. A verifier MUST select the profile,
the expected schema identifier, the authority domain and the trust
policy independently of the supplied artifact. A sender MUST NOT
choose the verification algorithm through a field in the artifact.

The signature interface takes a schema identifier, a body, a signer
identifier and a signature. The identifier selects an enrolled key.
The wrapper covers the schema and body. The verifier binds the key
by checking its identifier and using that key to verify the signature.
A binding MUST specify where all four inputs come from. It MUST
reject conflicting copies. The interface does not require four
top-level fields in every application message.

The following table lists core schema identifiers and selected
extension roles. Each extension MUST pin its additional schemas,
projections and roles before use. Names and identifiers are case sensitive. An
artifact version and the version of its signature wrapper are
independent.

| Expected schema | Required role |
|-----------------|---------------|
| `chio.capability.v1` | Capability |
| `chio.delegation-link.v1` | Subject |
| `chio.dpop_proof.v1` | Subject |
| `chio.execution_nonce.v1` | Dispatch |
| `chio.receipt.v1` | Receipt |
| `chio.checkpoint_statement.v1` | Checkpoint |
| `chio.swarm.task-graph.v1` | Swarm |
| `chio.swarm.continuation-token.v1` | Swarm |
| `chio.quorum.authorization.v1` | QuorumMember |
| `chio.quorum.roster-acceptance.v1` | QuorumMember |
| `chio.quorum.epoch-checkpoint.v1` | EpochAnchor |
| `chio.quorum.authorization-slot-checkpoint.v1` | SlotAnchor |

For these schemas the verifier MUST use the listed role. An
unrecognized schema MUST fail closed. The verifier MUST reject a
key enrolled only for a different purpose, even when the signature
would verify mathematically. A self-asserted public key or a key
retrieved from an untrusted location is insufficient. A trust
policy MUST specify enrollment, revocation and the maximum age of
status evidence. Missing, stale or conflicting authority information
MUST prevent new authorization.

A key MUST have one role within a trust domain. Reject duplicate
pins even within one role. A missing key and a key known only under
a different role MUST produce the same unresolved-signer result.
Reject algorithm selectors and conflicting schema identifiers.
The seal keys in {{trust-control}} have separate encodings and
cannot serve as application keys.

## Canonical body {#canonical}

A receiver MUST accept only one UTF-8 JSON value as defined in
{{RFC8259}}. It MUST reject a byte order mark, invalid Unicode,
trailing non-whitespace and duplicate object member names at any
depth after escape decoding. Detect duplicates before converting an
object to a map. For example, a member named `a` and a member named
`\u0061` collide.

Reject the integer spelling `-0`. Integer tokens MUST be within the inclusive interval from
-9007199254740991 to 9007199254740991. A token with a fraction or
exponent MUST be rejected if its binary64 value is non-finite or
integral, or if its exact decimal value differs from the decimal
value of the canonical rendering of that binary64 value. Thus `1.0`
and `1e2` fail even though they denote integers. Applications SHOULD
use bounded integers for times and amounts.

The verifier MUST validate the body against the expected schema
before using it for authorization. It MUST reject unknown members
in closed objects and MUST NOT insert defaults, coerce types,
normalize Unicode or discard members before signature verification.
The validated body MUST serialize to the same canonical bytes as
the received value. Use the JSON Canonicalization Scheme (JCS)
{{RFC8785}}, including UTF-16 code unit ordering of object names.
Array order is significant. The canonical bytes contain no trailing
line break.

## Keys and signatures {#keys}

Use pure ML-DSA-87 from {{FIPS204}} with an empty context. Public
keys are 2592 octets and signatures are 4627 octets. Their text
forms use the URL-safe alphabet of {{RFC4648}}, Section 5, without
padding. A public key starts with `pk1.` and has 3460 characters
in total. A signature starts with `sig1.` and has 6175 characters
in total. A decoder MUST reject other lengths, prefixes, alphabet
characters, whitespace and nonzero unused bits. Re-encoding the
decoded value MUST yield the exact input string.

In the formulas below, quoted strings are ASCII without quotation
marks, `00` is a single zero octet, and `||` denotes concatenation.
Hash results are raw octets unless explicitly encoded. SHA-256 and
SHA-512 are defined by {{FIPS180-4}}.

~~~
KeyId = lowercase_hex(SHA-256(
    "chio.key-id.v1" || 00 || "pk1" || 00 || public_key))
~~~

Here `public_key` is the raw public key. A KeyId MUST be exactly
64 lowercase hexadecimal characters. It identifies the key. It
conveys no authority, time of enrollment or permission to sign.

## Signing and verification {#signatures}

~~~
S = SHA-512(UTF8(expected_schema_id))
B = SHA-512(JCS(body))
M = "chio.signing-wrapper.v2" || 00 || S || B
~~~

The message M is exactly 152 octets. A signer MUST check the
schema and its own assigned role, then sign M using pure ML-DSA-87.
A production signer MUST use fresh randomness for hedged signing
and MUST fail if that randomness is unavailable. A signer MUST NOT
switch to a deterministic mode on failure. The wrapper hashes do
not select HashML-DSA. Do not add another prehash or encode M as
text before signing.

Each production signature requires 32 fresh octets from the
operating system random source. Persist private key material only
as the 32-octet seed under protected custody. A signer MUST verify
its signature against its enrolled public key before release and
discard it on failure. These sizes apply to ML-DSA-87 only.

A verifier MUST perform all of the following checks before accepting
a statement.

1. Determine the expected schema and role from the operation.
   Validate the input encodings and body as in {{canonical}}.
2. Resolve the signer in the selected domain and role. Recompute its
   KeyId from the enrolled public key and compare it with the supplied
   signer identifier. Check any separately pinned principal.
3. Reconstruct M and verify the signature with that public key and
   empty context. A mismatch or verification error MUST cause
   rejection. A verifier MUST NOT retry with an older wrapper.
4. Check the statement's audience, authority, status and operation
   bindings before relying on it. Successful signature verification
   alone MUST NOT authorize a call.

A test of the primitive may supply a synthetic body directly to
the wrapper. Such a test bypasses application admission and MUST
NOT yield an accepted application statement.

# Capability Tokens {#capabilities}

A capability grants a subject authority over a set of operations for
a bounded interval. Possession of the encoded token is insufficient
to exercise that authority. The kernel MUST establish the authority
domain independently and resolve the issuer, subject and capability
identifier within that domain. An application profile MUST specify
the identity namespace, tool names, argument model, clock policy,
units and request binding. Peers without a common application
profile MUST refuse the operation.

## Capability Structure {#capability-structure}

The token is a closed JSON object. The following members are required.

| Member | Value |
|--------|-------|
| `schema` | The string `chio.capability.v1` |
| `id` | Capability identifier string |
| `issuer` | KeyId of the capability issuer |
| `subject` | KeyId of the authorized subject |
| `scope` | Object of grants |
| `issued_at` | Nonnegative integer Unix seconds |
| `expires_at` | Nonnegative integer Unix seconds |
| `signature` | Encoded issuer signature |

The optional members are `delegation_chain` (array of links),
`attenuation_proof` (object), `budget_share_bps` (integer),
`aggregate_invocation_budget` (object), `caveats` (array) and
`scope_attenuations` (array). Senders MUST omit empty optional
arrays and absent members. Receivers MUST reject explicit empty
optional arrays and null substitutes. The numeric limits in
{{canonical}} apply throughout.

A token MUST carry a top-level `keys` object exactly when it has a
delegation chain. It maps exactly the distinct delegator KeyIds to
their encoded public keys. Recompute every KeyId and reject duplicate
entries, mismatches or an issuer entry. These keys convey no trust.
Verify the corresponding Subject authority independently.

The issuer signs the flat object excluding the outer `signature`
and `keys`. This retains `schema` and every nested link
signature. The signer MUST have the Capability role and its KeyId
MUST equal `issuer`. The verifier MUST apply {{signatures}} with
`chio.capability.v1` and require `issued_at` less than or equal to
the current time and the current time strictly before `expires_at`.
There is no clock-skew extension to a capability. The verifier MUST
check revocation of the token and every ancestor before use.

## Scope and Grants {#scope-and-grants}

The scope has three optional arrays, omitted when empty. An empty
object grants nothing. Each grant requires an `operations` array of
case-sensitive strings. The following names select distinct rights.

* `grants` contains tool grants. Each requires `server_id` and
  `tool_name` strings. Each string matches exactly or is the single
  character `*` for any value. Invocation requires `invoke`.
  Reading a result uses `read_result`.
* `resource_grants` contains grants with a `uri_pattern` string.
  Reading requires `read` and subscribing requires `subscribe`.
* `prompt_grants` contains grants with a `prompt_name` string.
  Retrieval requires `get`.

Resource and prompt patterns match by exact string equality or, for
a final `*`, by the prefix preceding that character. The comparison
does not normalize URIs. Delegating a grant requires `delegate`.
A kernel MUST reject an operation for which it has no enforcement
point.

A tool grant can also carry `constraints` (a nonempty array),
`max_invocations` (an unsigned 32-bit integer),
`max_cost_per_invocation` and `max_total_cost` (each an object
with nonnegative integer `units` in minor units and a `currency`
string), and `dpop_required` (boolean). An application profile
MUST define each supported constraint's `type` string, any `value`
payload and its evaluation. For example, `max_length` with an
integer value of 64 limits every string leaf of the arguments to
64 UTF-8 octets.

For invocation, match server, tool and operation, then require all
argument constraints to hold. An evaluation error on a candidate
MUST abort resolution. Among matching grants the portable tool
profile selects the first after ordering by exact server match,
exact tool match and constraint count, all descending, with ties
in array order. Absence of a match denies the call. The kernel MUST
enforce the selected ceilings and MUST NOT bypass a required sender
proof by selecting another matching grant.

## Delegation {#delegation}

Each link names its parent token in `capability_id` and carries
`delegator` and `delegatee` (KeyIds), `timestamp` (Unix seconds),
`scope_hash` and `signature`. Optional members are `attenuations`
(a nonempty array), `aggregate_budget` and `cumulative_approval`
(objects). The delegator signs the link without `signature` under
`chio.delegation-link.v1` in the Subject role. The link has no
`schema` member. The scope hash is lowercase hexadecimal SHA-256
of the canonical parent scope, including array order.

The kernel MUST authenticate the referenced parent in the same
domain, check that its subject is the delegator, recompute the
scope hash and verify every link signature. Adjacent links MUST
join on delegatee and delegator, with nondecreasing timestamps.
The final delegatee MUST equal the token subject. The kernel MUST
reject missing ancestors, cycles, excessive depth, delegation
outside a parent's lifetime and any extension of that lifetime.

Require each grant identifier to name one authenticated statement
in the domain. Each parent's chain MUST equal the preceding prefix
of the child's chain. Verify every ancestor's effective constraints
independently. A child MUST NOT raise an inherited effective approval
threshold, even by adding another rule.

Every child grant MUST fit a single parent grant of the same kind
that permits delegation. The parent target must cover the entire
child target. The child MUST preserve all parent constraints, use
a subset of the operations, retain or reduce each ceiling in the
same units and currency, and retain a true `dpop_required` flag.
A verifier MUST check this relation against authenticated scopes.
A link signature alone cannot establish it.

## Attenuation and Chain Binding {#attenuation}

An `attenuation_proof` contains `parentScopeHash`, `childScopeHash`
and a `normalizedSubsetProof` object. That object contains
`normalizedParentScope` and `normalizedChildScope`, each a string
holding canonical scope JSON. The verifier MUST parse both strings,
check their canonical encodings, recompute both scope hashes and
match the child to the token's actual scope. It MUST recompute
grant containment even if the witness supplies `subsetRelations`
or `restrictedPredicates`. Each relation has `grantKind`,
`childIndex`, `parentIndex` and a boolean `subset`. A false
relation MUST fail. Indices and predicate descriptions cannot
authorize a grant.

For this proof the verifier MUST independently obtain the issuer's
trusted root scope hash. Without a link, the parent hash MUST equal
the root hash. With one link, its `scope_hash` MUST equal both the
root and parent hashes. A proof with more than one link MUST fail
because this witness cannot establish each intermediate scope.

A `budget_share_bps` requires a parent link and an attenuation
proof. Its value ranges from 0 to 10000 basis points. A kernel
MUST reject a share exceeding its parent's allocation and MUST
prevent concurrent siblings from exceeding that allocation. It
MUST refuse shared limits when it lacks the required accounting.
Aggregate budgets and cumulative approvals, including the witness
members `aggregateBudget` and `cumulativeApproval`, require a
profile that authenticates their root and enforces their limits.

The portable profile MUST reject nonempty `caveats` and nonempty
top-level `scope_attenuations` on direct and delegated tokens,
including cache hits and recovery. Any profile admitting the latter
MUST require a bound proof and enforce every change against the
authenticated parent and child. A scope comparison cannot prove
an expiry change. A verifier MUST also reject any link attenuation
it cannot enforce.

## Invocation Proof {#sender-constraint}

The kernel MUST authenticate the caller and bind proof of possession
to the subject, intended kernel, capability, operation identity,
exact tool and arguments, and a single-use challenge. An application
using the Chio invocation proof carries an object with `body` and
`signature`. The subject signs the body under `chio.dpop_proof.v1`
in the Subject role. All of the following body members are required.

| Member | Required binding |
|--------|------------------|
| `schema` | `chio.dpop_proof.v1` |
| `agent_key_id` | Capability subject KeyId |
| `capability_id` | Capability identifier |
| `tool_server`, `tool_name` | Exact target strings |
| `action_hash` | Lowercase hexadecimal SHA-256 of JCS arguments |
| `nonce` | Fresh random string |
| `issued_at` | Nonnegative integer Unix seconds |
| `replay_authority` | Independently selected replay domain |

The authority object contains `destination_store_uuid` (canonical
non-nil UUID string), `dpop_authority_id` (identifier string),
`expectation_id` (digest string), `proof_ttl_secs` (integer from
1 through 3600) and `max_clock_skew_secs` (integer from 0 through
300). The verifier MUST match the entire object against its active
configuration. Missing replay authority MUST cause rejection.

The verifier MUST verify the signature and every request binding.
The proof is fresh only when both inequalities hold, in seconds.

~~~
issued_at <= now + max_clock_skew_secs
now <= issued_at + proof_ttl_secs
~~~

The action hash covers the arguments alone. The application MUST
bind the operation identity and any separate challenge to this
proof through authenticated request state. Neither is an extra
member of the signed body. A surface unable to carry a required
proof MUST refuse the call.

Within the selected authority the kernel MUST claim the pair of
nonce and capability identifier atomically in durable storage
before dispatch and retain it through the inclusive proof expiry.
A preliminary check does not claim a nonce. A duplicate claim
MUST fail. Recovery requires fresh authentication and authorization
under the original operation binding ({{dispatch}}).

# Decision and Execution Lifecycle {#lifecycle}

## Operation binding {#operation}

A transport request identifier can change on reconnect. Before its
first attempt the caller MUST choose an operation identifier unique
within the authority domain and present it on every attempt. The
kernel owns the durable mapping from that pair to an operation.
A binding that cannot convey a stable identifier MUST NOT support
automatic retries of effectful calls.

To compare two attempts, a kernel MUST bind the following inputs
to the operation in a closed, typed record.

* The authenticated subject, authority domain, intended kernel,
  selected application version and originating grant.
* The verified delegation path, requested resource or tool, exact
  argument value, destination, and any requested effect limits.
* The governing intent, approvals, budget account, currency and
  maximum charge when applicable.

A binding MUST specify one representation for each input, including
absence. Compare canonical records byte for byte, or compare the
SHA-256 digests of those bytes. Use stable authenticated statement
identifiers for grants and approvals. Exclude transport correlation
identifiers, per-attempt challenges, proof signatures and local
arrival times. A changed amount or recipient is a different operation
even if the tool name, grant and request identifier are unchanged.

## Admission procedure {#admission}

The kernel MUST apply the following rules in order. An implementation
can reject unsafe input earlier. It MUST NOT produce an effect earlier.

1. Bound the frame, identify the application profile and validate
   the typed request. Resolve the tool and destination using trusted
   configuration. Reject ambiguous aliases and unsupported features.
2. Authenticate the principal and the fresh attempt. Verify the grant
   path, proof, status, audience and validity. Check the stop state.
   Atomically consume the attempt challenge before using the proof.
3. Look up the operation under the authenticated domain. A conflicting
   binding MUST fail without exposing the earlier result. A matching
   record enters recovery under {{dispatch}}. Reporting an earlier
   outcome requires current read authority. Continuing work requires
   current execution authority.
4. For a new operation intersect the grant with all ancestor limits,
   local policy and mandatory approvals. Require an explicit match
   for the requested action and arguments. Denial takes precedence
   over permission. Missing evidence, an indeterminate result and
   policy evaluation failure MUST prevent dispatch.
5. Bind the decision to the policy revision, trust state and stop
   generation used. Reserve capacity under {{dispatch}}. At the
   dispatch boundary check that the authority and reservations still
   hold. An intervening invalidation MUST fence the worker. A kernel
   unable to order that check against a competing stop or revocation
   MUST withhold the call.
6. Persist the dispatch decision before releasing an effect to the
   tool. Record observations and issue evidence under {{receipts}}.
   A tool error after release is not evidence of non-execution.

While an operation awaits a threshold decision, pin the proposal
and immutable request. Only additional independently validated
distinct votes for that proposal may accumulate. Freeze the approval
set atomically at admission. No change to that set is permitted on
retry. A pending operation cannot dispatch.

The kernel MUST NOT interpret a request for additional approval as
permission. Where a binding permits a pending decision, bind it to
the original operation and a deadline. On resumption repeat admission
with fresh proof and current policy. An expired or changed request
cannot inherit the earlier approval.

# Dispatch and Recovery {#dispatch}

The kernel MUST persist the operation identity from {{operation}}. It MUST bind that identity to the subject,
grant, destination, tool and canonical arguments. A change to any
of those values under an occupied identity MUST fail. A request
with a fresh challenge can match an existing operation without
changing the operation's identity.

Before dispatch the kernel MUST atomically reserve the identity and
any enforceable budget, then persist the transition that permits
dispatch. Concurrent copies MUST have at most one dispatch winner.
A worker that loses the reservation MUST NOT dispatch. A denial
before reservation MUST NOT consume a sibling's allocation.

| Recorded state | Permitted response to an authenticated retry |
|----------------|----------------------------------------------|
| Pending | Collect votes for the pinned proposal only. |
| Reserved | Resume the same reservation under exclusive ownership. |
| Dispatch possible | Reconcile with the tool or report uncertainty. |
| Terminal | Return the authorized stored outcome without dispatch. |

If a crash makes dispatch uncertain, the kernel MUST NOT infer
failure from a timeout. It MUST retain the reservation and prevent
another dispatch until authoritative evidence resolves the outcome.
A binding MUST specify a reconciliation procedure or retain the
uncertain state. A local transaction cannot guarantee exactly one
effect at an independent service.

A binding MUST provide a separately authenticated status query.
After grant expiry the kernel may reconcile its own records and
return a result to a currently authorized reader, subject to stop
and disclosure policy. This path MUST NOT dispatch the original
call. Retain a tombstone after deleting the result until reuse of
the operation identifier is impossible.

## A lost payment reply {#lost-reply}

An issuer permits one payment of at most 500 US cents. The agent
requests 320 cents for invoice 17 under operation `pay-17`. The
kernel reserves 500 cents and one invocation, captures the
invocation, durably marks dispatch possible and sends the payment
with the operation identifier. The provider commits the transfer.
The reply is lost before the kernel can record the outcome.

1. The agent authenticates again with a fresh proof for `pay-17`.
   The kernel finds the same request. It reports an unresolved
   outcome, retains the 500-cent exposure and sends no payment.
2. A retry naming a different payee conflicts with the binding.
   Neither the earlier result nor a new payment is returned.
3. A status query authenticated to the provider identifies the
   original payment, payee, amount and final transfer reference.
   The kernel records this evidence and reconciles 320 cents once.
   Exposure falls by 500, spend rises by 320 and the invocation
   remains consumed. The 180 cents released cannot buy another
   invocation under this grant.
4. If the receipt reply is lost, a permitted reader can retrieve
   the stored receipt. If the provider instead had no authoritative
   answer, the operation would remain unresolved at step 1.

# Receipts {#receipts}

A receipt records what the kernel decided or observed. For example,
a payment tool can return a result that fails a delivery check. The
kernel can deny release of that result even though the payment went
through. A verifier MUST distinguish authorization, execution and
delivery. No receipt grants permission to dispatch another call.

## Receipt fields {#receipt-structure}

An ordinary receipt is one closed JSON object. The verifier selects
`chio.receipt.v1` independently. There is no top-level `schema`
member. In this section HexHash denotes SHA-256 rendered as 64 lowercase
hexadecimal characters. JCS produces the UTF-8 bytes in {{canonical}}.

The following members are required. Object members described below
are also required unless marked optional.

| Member | Value |
|--------|-------|
| `id` | Receipt digest defined below |
| `timestamp` | Nonnegative integer Unix seconds at creation |
| `capability_id` | Identifier string of the grant presented |
| `tool_server`, `tool_name` | Destination and tool name strings |
| `action` | Evaluated parameters and their digest |
| `receipt_kind` | Statement kind |
| `boundary_class` | Mediation boundary |
| `trust_level` | Strength of mediation |
| `tool_origin` | Execution path string |
| `redaction_mode` | Representation string |
| `content_hash` | Content digest defined below |
| `policy_hash` | Policy identifier string, possibly symbolic |
| `signer` | Kernel KeyId |
| `signature` | Encoded signature from {{keys}} |

For a receipt eligible for subject presentation or financial
attribution, the additional required member `subject` is the KeyId
copied from the verified effective capability. Include it in both
the identifier input and signed projection. Otherwise omit it in
this profile. Never infer or backfill a missing subject from an
actor, grant identifier or metadata. Subjectless evidence MUST NOT
authorize presentation or attribution.

The `action` object contains `parameters` (a JSON value) and
`parameter_hash`. Producers MUST compute and verifiers MUST check
that `parameter_hash` equals HexHash(JCS(parameters)). A verifier MUST
reject a mismatch even when the signature verifies.

The `tool_origin` values are `caller_executed`, `chio_internal`,
`host_executed_provider_reported` and `host_executed_unmediated`.
The `redaction_mode` values are `none`, `summary` and `redacted`.
Neither field changes the authority of a decision. Redaction takes
place before signing.

Optional members are `tenant_id` (string), `metadata` (a non-null
JSON value), `actor_chain` (array of actors) and `evidence` (array
of guard records). Producers MUST omit empty arrays for the last
two members and verifiers MUST reject them if empty. Each actor
has a string `actor_id` and an optional string `actor_kind`. Each
evidence entry has a string `guard_name`, a boolean `verdict` and
optional string `details`.
A kernel serving multiple tenants MUST derive the tenant from the
authenticated session and bind it in `tenant_id`.

## Decisions and observations {#receipt-kinds}

The producer and verifier MUST require the three strings to match
exactly one row.

| receipt_kind | boundary_class | trust_level |
|--------------|----------------|-------------|
| `mediated_decision` | `prevent` | `mediated` |
| `trace_observation` | `detect_only` | `verified` |
| `advisory_evaluation` | `advisory_only` | `advisory` |

Only the first row carries `decision`. It MUST contain that object
and omit `observation_outcome`. The object has a `verdict` string
and exactly the additional members specified here.

* `allow` has no additional members.
* `deny` requires strings `reason` and `guard`.
* `cancelled` and `incomplete` each require a string `reason`.

Only `allow` records affirmative authorization. An `incomplete`
decision leaves the result unresolved. Both other rows in the table
MUST omit `decision` and carry `observation_outcome` with one of
`observed`, `evaluated` or `dropped`. Even a `verified` observation
cannot establish that the kernel could prevent the action.

## Content binding {#content-hash}

For a mediated JSON result the kernel MUST set `content_hash` to
HexHash(JCS(result)). With no output it hashes the four ASCII octets
`null`. A JSON null result has the same digest. The digest alone
cannot distinguish these cases.

For a stream compute HexHash(JCS(data)) for each recorded chunk. Hash the
concatenated ASCII digest strings in chunk order with HexHash, without
separators. An empty stream therefore commits to the empty string.
A commitment to a retained prefix does not prove stream completion.

For a delivery mismatch against a committed expected digest, the
kernel MUST omit public stream metadata and use this binding instead.

~~~
HexHash("chio.delivery-mismatch.redacted.v1" || 00 ||
  ASCII(expected_digest))
~~~

Here the expected digest is lowercase hexadecimal. This commits to
the expectation without revealing the actual output digest. A
verifier MUST obtain the applicable content rule independently and
recompute the binding before claiming a content match. Observation
and advisory bindings require an application-defined preimage.

## Identification and signing {#receipt-signing}

Before computing the identifier, a producer using a nonempty
trimmed provisional identifier places that string in
`metadata.chio_receipt_signing_nonce`, replacing any prior value.
Create an object if metadata is absent. Preserve a non-object value
under `original_metadata` in the new object. An empty provisional
identifier leaves metadata unchanged. This optional nonce provides
no replay protection.

Let I be the receipt object excluding only `id` and `signature`.
The following pseudocode constructs the signing input.

~~~
id = HexHash(JCS(I))
body = {"id": id, "body": I}
~~~

The kernel MUST use its own KeyId in `signer` and sign this body
under `chio.receipt.v1` as specified in {{signatures}}. The verifier
MUST reconstruct I from the received fields without repeating nonce
insertion, reject any different `id`, and verify the reconstructed
body under a key independently trusted for the Receipt role in the
expected authority domain. The signed time and `trust_level` cannot
establish key status or signer authority.

## Operation binding and lineage {#receipt-lineage}

An application claiming an operation outcome MUST specify how signed
fields, including any required metadata, bind the durable operation
identity and authenticated request in {{dispatch}}. Before relying
on that claim a verifier MUST match the operation, subject, grant,
destination, tool, arguments, tenant and policy to the expected
context. Neither the grant identifier nor the receipt digest alone
identifies an invocation. Deduplication MUST use the authenticated
operation binding. Fresh signatures can differ for the same body.

A verifier relying on a parent-child relationship MUST verify both
receipts independently and authenticate the link under a separate
agreed binding. It MUST match both receipt identifiers, request
identifiers and session anchors, check the asserted relation and
the linking signer's authority, and validate any required continuation
token. Without this evidence the relationship remains unverified.
The ordinary receipt defines no parent set or sequence number.
Verifying individual links cannot establish completeness or exclude
cycles across the history.

The kernel MUST persist a terminal outcome before returning it. On
signing or persistence failure it MUST report an error and preserve
the last safe recovery state. A missing receipt says nothing about
whether dispatch occurred.

# Receipt Checkpoints {#checkpoints}

A receipt log records what a kernel attested. A key log records
which keys could attest for one role. A verifier needs both histories
to establish that a particular receipt existed while its signer was
authorized.

A receipt-log binding MUST define the log identity, ordered leaf
encoding, tree construction, proof format and trusted Checkpoint
signer. The verifier MUST recompute the leaf from the authenticated
receipt, check its index and inclusion against the signed root and
tree size, and verify consistency with retained history. It MUST
reject a caller-selected root or an unexplained fork. Consistency
with one observer's history cannot exclude a split view elsewhere.

## Receipt tree and checkpoint chain {#merkle-tree}

In the claim-log profile, the envelope contains `body` and
`signature`. The body binds `schema` (`chio.checkpoint_statement.v1`),
`checkpoint_seq`, `batch_start_seq`, `batch_end_seq`, `tree_size`,
`merkle_root`, `issued_at` (Unix seconds), `signer` (Checkpoint
KeyId) and `receipt_key_log`. An issuer MUST sign the body under
{{signatures}}. A verifier MUST authenticate the mapping from each
Receipt signer to the responsible Checkpoint signer independently.

Number checkpoints and entries from one. Accept only gap-free,
nonempty batches with size equal to the inclusive entry count.
Hash each complete signed receipt, including its signature, as
SHA-256 of a zero octet followed by its canonical JSON. Hash a
parent as SHA-256 of octet 1 followed by the raw left and right
hashes. Split a range at the largest power of two smaller than
its length, recursively, as in {{RFC9162}}. A single leaf is its
own root. Match the result to `merkle_root`.

For a chained store require `chain_root`. Hash a leaf containing
exactly the canonical object with `checkpoint_seq`, `batch_start_seq`,
`batch_end_seq` and `merkle_root`. Apply the same tree algorithm to
these checkpoint leaves from the first through the current checkpoint.
Verify inclusion at the specified index and consistency with the
prior trusted chain root using the algorithms in {{RFC9162}}.
Reject surplus proof nodes. Check the sequence range before
subtraction. Require the batch proof's `tree_size` to equal the
signed batch size and use zero-based index
`receipt_seq - batch_start_seq`. For a chain proof, the size is
the head's checkpoint count and the index is `checkpoint_seq - 1`.
Verify inclusion of both endpoints in the claimed history. Require
consecutive ranges. Omit `previous_checkpoint_sha256` at genesis.
Thereafter require that member to equal the lowercase hexadecimal
SHA-256 of the canonical unsigned previous checkpoint body with
no prefix. The binding MUST agree on root encodings.

## Historical verification {#historical}

For archival use, the Checkpoint signer and the delegated sealer
MUST cover the same checkpoint body. Its `receipt_key_log` member
binds the Receipt role's `log_id`, `checkpoint_hash` and `tree_size`.
The size is an integer from 1 through 9007199254740991. At sealing,
use the latest independently trusted, witnessed local head of that
key log and check consistency with retained history. At verification,
prove that exact head in the sealed history. A later head can prove
consistency but MUST NOT replace the recorded head. Neither a receipt
count nor a batch number is a key-log position.

A verifier returning `signature-verified` MUST have checked the
signature, role, authority and applicable key status. To return
`archive-verified` for a receipt it MUST also establish both facts
below.

1. The receipt itself was included by its authenticated anchor
   position. Verify inclusion in a receipt checkpoint and consistency
   through a sealed receipt head. Check the seal delegation at the
   signed Receipt key-log position, which MUST be no later than the
   receipt's anchor position.
2. A sealed key-log head at or beyond the anchor covers the history
   used to determine the signer's status at that anchor. No provisional
   update determines the result.

A time anchor alone cannot establish prior inclusion. An adversary
able to forge a time signature could backdate a new receipt. When
archival evidence is required, missing proofs or a stripped seal MUST
cause failure. A verifier MUST NOT silently downgrade the request.

# Trust Control {#trust-control}

A deployment using pinned keys MUST authenticate changes to the pins
independently of the objects under review. A deployment using the
key-log extension below MUST additionally specify its event and proof
encodings, witness roster, recovery threshold, freshness limits and
durable history store. A verifier without these inputs MUST refuse
the extension. These control statements have separate authorization
rules from the application statements in {{trust}}.

## Establishing a log

Each key log serves one role. Check the expected role against
`operation.role` in the unsigned `Genesis` body G at sequence zero.
Reject `log_id` and `previous_event_hash` in G, even if null. Check
the initial public key against its KeyId. For a domain D and body X,
define the following digest using the conventions in {{keys}}.

~~~
LogHash(D, X) = "0x" || lowercase_hex(SHA-256(D || 00 || JCS(X)))
log_id = LogHash("chio.key-log.log-id.v1", G)
event_body_hash = LogHash("chio.key-log.event-body-digest.v1", G)
~~~

1. Verify `chio.seal.operator-enrolment.v1` under an independently
   pinned cold root. Require the derived log identifier and the
   configured bootstrap key. This enrollment creates no log entry
   and has no effective position. Reject absent, conflicting or
   revoked enrollment.
2. Verify the bootstrap key's `chio.key-log.key-authorization.v1`
   signature over the body containing `schema`, `log_id`,
   `event_body_hash`, `authorizer_key_id` and `slot`. Require the
   authorization schema, both derived values, the enrolled key's
   identifier and the literal slot `bootstrap`.
3. Verify the first `chio.key-log.checkpoint.v1` at tree size one
   under an independently trusted KeyLogOperator. The initial leaf,
   bootstrap and checkpoint operator keys MUST be distinct. Require
   witness and activation checks before using the leaf.

Every successor MUST bind the same log identifier and the preceding
event body's digest under the event domain above. Require consecutive
sequences, one checkpoint per event and tree size equal to sequence
plus one. Compute `checkpoint_hash` using LogHash with domain
`chio.key-log.checkpoint-body.v1` and the unsigned checkpoint body.
Reject cross-log proofs and reused key identifiers. Compute a
key-event leaf as SHA-256 of one zero octet, the ASCII text
`chio.key-log.leaf.key-event.v1`, another zero octet and the
canonical unsigned event body, in order. Never substitute a supplied
digest or a quorum leaf. Halt on a fork between two unsealed or
two sealed heads. Only a verified sealed branch can displace an
unsealed branch. Retain the conflicting evidence and replay from
the divergence. Persist verified progress before relying on an update.

## Rotation and revocation

Rotation requires old and new key authorizations. The new key remains
pending until a witnessed activation commit. Check witness signatures
over the checkpoint hash against the configured roster and require
the exact distinct witnesses named by the commit. A pending key MUST
NOT verify an artifact.

A rotation abort requires both the active and pending keys or a
recovery quorum. For recovery votes require independently pinned
distinct KeyLogRecovery authorizers meeting the configured threshold
and policy over `chio.key-log.event.v1`. Neither an active key nor
an operator signature can substitute for the quorum.

The active key can retire or revoke a nonactive key. Apply the change
immediately at its position and mark any dependent verdict provisional
until a covering seal confirms it. Only the configured recovery quorum
can suspend the active key. Suspension blocks signing and rotation,
retires a pending replacement and permits only recovery. Recovery
requires the quorum, proof of possession of a fresh key, witnessed
activation and a covering seal. Until then suspension holds. Recovery
revokes the replaced key. A retired, suspended or revoked key MUST
NOT return to active service.

For historical verification, authenticate the artifact's
`chio.key-log.artifact-time-anchor.v1` under KeyLogTimeAnchor and
check its binding to the artifact and key-log checkpoint. At the
anchored tree size p, replay only events with sequence less than p.
Require activation at or before p and any deactivation strictly after
p. Accept only an active key or a verification-only key whose
`verify_until` is strictly later than the anchor time. A subsequent
revocation leaves earlier sealed evidence intact.

## Checkpoint seals

Use pure SLH-DSA-SHA2-256s {{FIPS205}} with empty context and fresh
randomness for hedged signing. A seal covers M from {{signatures}}
for the subject's own schema and body. Apply the encoding checks in
{{keys}} with `rpk1.` for a 64-octet public key and `rsig1.` for a
29792-octet seal. Derive the seal KeyId using `rpk1` in place of
`pk1`. Cold-root statements carry only this seal over their own M.

A verifier MUST reject a checkpoint sealed directly by the cold root.
A checkpoint delegation is a closed object with `body` and `seal`.
Verify the cold root's seal over the wrapper for the following
closed body under `chio.seal.key-delegation.v1`.

* `schema` is `chio.seal.key-delegation.v1`. The only `action`
  strings are `delegate` and `revoke`. Require `key_class` equal to
  `checkpoint_seal` and `seal_key` equal to the encoded `rpk1.`
  public key. Derive its identifier independently.
* `scopes` is exactly the ordered array with first element
  `chio.checkpoint_statement.v1` and second element
  `chio.key-log.checkpoint.v1`.
* Both actions carry `log_id`, `effective_position` (a positive
  key-log tree size) and `issued_at`. For both delegation and
  revocation, `issued_at` MUST be a JSON integer from 0 through
  9007199254740991 inclusive, in whole Unix seconds UTC. This signed
  issuance metadata MUST NOT select a log position or determine
  seal validity. There is no expiration member.
* Require `delegation_body_digest` only for `revoke` and forbid
  it for `delegate`. It is `0x` followed by 64 lowercase hexadecimal
  digits of SHA-256 of the original grant wrapper, excluding the
  seal. Verify both cold-root seals and match key, class, scopes
  and log identifier exactly. Reject unknown targets.

Without a verified delegation deny archival status and recovery
dependent on that seal. Offline archival bundles require
`archive-verified`.

Require byte-identical `log_id` values in the trusted policy, the
witnessed key-log head, the grant and any applicable revocation.
For a receipt head also require the signed `receipt_key_log.log_id`
to match the pinned Receipt log ({{checkpoints}}). Deny unknown
or conflicting state. Let p be the authenticated tree size of
that exact witnessed key-log head. If using zero-based key-log
sequence i, require checked i + 1 to equal p. For each head require
`grant.effective_position <= p` and, when revoked,
`p < revoke.effective_position`. Deny at the revocation boundary.
A later grant cannot rehabilitate an earlier seal.

# Stop and Recovery {#stop}

A host MUST define the scope of a stop and identify every kernel and
release path sharing that scope. A local stop cannot recall an effect
already dispatched or guarantee that a remote kernel has stopped.
A host failure latch and an operator stop are independent. Either
blocks work. Clearing one MUST NOT clear the other.

Authenticate the operator and scope for an operator stop. All
participants in a durable scope MUST agree on its protected head.
A resume clears only its matching source and epoch.

Publish the stop before reading a clock or waiting for storage.
While stopped, prevent new admissions, capability issuance, nested
evaluation, dispatch and protected output release, including release
by replay or recovery. Preserve returned results in custody and retain
the reservations of uncertain operations. A stop denial before
reservation permits retry after resume. It grants no authority to
repeat an earlier dispatch.

A durable stop MUST append a hash-linked epoch for the affected scope
and anchor the update before reporting durable success. If persistence
fails, keep the local stop engaged and report its process-only scope.
On restart, verify the chain and its trusted head before admitting
work. An unreadable, rolled-back or inconsistent chain MUST leave the
host stopped and unable to resume.

Authenticate the resume authority, obtain trusted time and require
the exact current stopped epoch. Compare and advance the head
atomically so a replayed resume cannot clear a later stop. After
resume, recheck authorization and the stored operation binding before
releasing output. Apply {{dispatch}} to every unresolved operation.

# Coordination {#coordination}

## Task graphs and cross-kernel continuation {#call-chain-continuation}

A kernel can authorize a child task without giving its peers the
parent's credentials. In the task graph extension, the receiving
kernel MUST apply its own admission checks to the child. It MUST
also verify the following evidence before reserving resources.

1. Verify the signed task graph (`chio.swarm.task-graph.v1`) and
   the child's referenced `chio.swarm.continuation-token.v1` under
   independently trusted Swarm keys authorized for their respective
   purposes. Reject duplicate task or token identifiers, cycles,
   missing dependencies and duplicate continuation nonces.
2. Check that the token identifies this graph and its digest, the
   actual parent-to-child edge and this child. Require issuance at
   or before the current time and expiry strictly after it, in Unix
   milliseconds. Check the delegation witness chain by identifier
   and digest and verify every hop. Match the route, required joins,
   budget allocation and current revocation epoch and root against
   authenticated state.
3. Bind consumption of the continuation nonce to the child's
   durable operation record ({{dispatch}}). All kernels eligible to
   accept the same continuation MUST serialize consumption or
   restrict it to one designated kernel. A retry MUST NOT create
   another child or restore spent budget.

The binding MUST define the graph and witness digest inputs, trust
domains, join conditions and shared replay authority. Without that
agreement the receiver MUST refuse the handoff. A parent receipt
alone cannot authorize a child. The retired
`chio.call_chain_continuation.v1` and
`chio.governed-upstream-call-chain-proof.v1` MUST NOT be accepted.

## Quorum certificates {#quorum-certificates}

A federation certificate authorizes one action in one slot.
Its domain is `chio.quorum.` followed by the action below and
`.v1`. The domain determines the threshold t and roster size n.

| Action | t | n |
|--------|---|---|
| channel-close | 2 | 3 |
| clearing-round-finalize | 2 | 3 |
| credentials-passport-revoke | 2 | 3 |
| pouncer-revoke-credential | 2 | 3 |
| settle-commitment | 2 | 3 |
| governance-case-enforce-sanction | 3 | 5 |
| roster-rotate | 3 | 5 |

The verifier MUST reject unknown actions, mixed roster sizes,
reused member keys and duplicate identifiers before constructing a
map. Recompute each member KeyId from the key table and the roster
digest from the roster excluding only `rosterDigest`. Commit the
full validated unsigned roster as the leaf. Verify all n member
acceptances even on cache hits. Genesis MUST omit rotation. At
every successor verify the rotation certificate under the independent
3-of-5 rotation authority current at that log position, including
when the roster being rotated has only three members. The verifier
MUST match the action digest, resource, version, fence,
scope, epoch, roster digest and validity interval to the requested
action and trusted current state.

Require `quorumN` equal to t, `quorumM` equal to n and exactly t
independent QuorumMember signatures over the same body under
`chio.quorum.authorization.v1`. Each entry pairs a `memberId`
with its `signature`. Verify each against its roster key in strictly
ascending ASCII member identifier order. Never combine slots.

Each member MUST durably bind its signing decision to the slot
identified by domain, scope identifier, resource identifier,
resource version and fence. A changed session identifier MUST NOT
permit a second decision. Check `signingMessageDigest` against
SHA-256 of the authorization wrapper. Recompute `sessionId` by
hashing the ASCII label `chio.quorum.authorization.session.id.v1`,
one zero octet and the canonical object containing `authorizationId`,
`signingMessageDigest` and `rosterDigest` with SHA-256. Require
one transition from bound to completed or burned. An availability
receipt alone cannot authorize this transition. A binding MUST specify the action
preimage, roster chain and epoch and slot checkpoints. An
authorization cannot by itself establish settlement or delivery.

# Budgets and Metering {#budgets}

One invocation can consume a grant quota, a shared family quota and a
monetary allowance. The kernel MUST reserve all applicable resources
in one durable admission before dispatch. If any check fails, it MUST
leave all three unchanged. A verifier MUST distinguish the amount
reserved, the amount charged to the local ledger and the amount an
external provider reports.

## Admission and holds {#budget-holds}

A monetary amount has exactly two members, `units` and `currency`.
The former is a nonnegative integer in minor units within the canonical
integer range. The latter is the agreed nonempty currency code, for
example `USD` for cents. Participants MUST agree on the denomination
and minor unit before admission and MUST reject mismatched currencies,
overflow and values their ledgers cannot represent. No implicit
conversion is defined.

For the selected capability identifier and grant index, let R and C
be the counts of reserved and captured invocations, E the outstanding
exposure, S the realized spend and X the requested exposure. For
durable monetary enforcement X MUST equal the positive `units` of
`max_cost_per_invocation`. A total alone supplies no per-call
reservation. The kernel MUST refuse monetary dispatch without a
durable hold.

* If `max_invocations` is present, R + C MUST be strictly less than
  that unsigned 32-bit limit before reservation.
* If `max_total_cost` is present, E + S + X MUST NOT exceed its
  `units`. Counts and balances MUST be tested and changed atomically.
* Reservation increments R and adds X to E. Capture moves one
  invocation from R to C before dispatch. Capture leaves E unchanged.
  A quota-only reservation with zero exposure settles at capture.

Let L be this hold's remaining monetary exposure, initially X.
The store MUST serialize the following transitions against capture,
deduplicate each event by its identifier and reject conflicting
reuse. Counters not mentioned remain unchanged.

* Release before capture requires an authorized, exposed hold and
  an amount A with 0 < A <= L. Subtract A from L and E. Leave R
  unchanged. At L = 0 mark the monetary hold released. A full
  release does not cancel the invocation reservation.
* Reversal before capture removes the entire remaining exposure
  from E, sets L to zero, decrements R once and closes the
  reservation. A partial reversal is invalid.
* Before monetary capture and again before dispatch, require an
  open positive hold and an enforceable maximum charge no greater
  than L. If a release left too little, refuse dispatch. A fully
  released hold cannot authorize monetary work. Neither release
  nor ordinary reversal is available after capture.
* Only a captured cumulative approval reservation may be cancelled
  before dispatch. Require independent evidence of non-dispatch and
  fence all dispatchers atomically. Decrement C and each associated
  captured quota count once, subtract L from E, clear L and close
  the reservation. Do not restore R or debit S. Uncertain dispatch
  MUST retain the hold.

To reconcile, the store MUST find a captured invocation and an open
monetary hold, compare the supplied exposure to the entire remaining
exposure, and require realized units between zero and that exposure.
It MUST atomically subtract the exposure from E, add the realized
units to S and close the hold exactly once. For example, a hold of
500 followed by a charge of 320 makes 180 units available again.
A retry MUST NOT free another 180 units.

For an explicitly caller-reserved open hold with `reserved_until`
at or before the trusted reaper time, the store MUST capture if
necessary and realize the full remaining exposure. This forfeiture
rule does not apply to an ordinary inline reservation. Closing the
accounting record MUST NOT reopen dispatch.

## Delegated limits {#budget-shares}

A delegated `budget_share_bps` requires authenticated attenuation and
MUST be an integer from 0 through 10000. For sibling admission an
omitted share counts as 10000. The registry MUST identify the parent
by the last link's `capability_id` and the child by the token's `id`.
It MUST reject an unregistered parent, a changed share for the same
child or a sibling sum exceeding the registered parent share. An
identical registration is idempotent. A share neither multiplies a
grant ceiling nor creates a common monetary balance.

An `aggregate_invocation_budget` has `scope` and a 32-bit unsigned
`max_invocations`. Scope `capability` forbids delegation and
`root_binding`. Scope `delegation_family` requires a `root_binding`
with `body` and `signature` and permits at most one delegation hop.
An implementation unable to verify the binding or enforce the
shared quota durably MUST deny the request.

For the remainder of these sections, D(label, value) is lowercase
hexadecimal SHA-256 of the UTF-8 label, one zero octet and the
canonical JSON bytes of value. JsonHash(value) is lowercase hexadecimal
SHA-256 of those canonical bytes alone.

Authenticate the direct root independently. Construct an object with
`root_capability_id`, `root_issuer`, `root_subject`, `root_issued_at`
and `root_expires_at` copied from its id, issuer, subject and validity
interval, `root_scope_hash` equal to JsonHash(root scope), `aggregate_scope`
equal to `delegation_family` and `max_invocations` equal to the shared
maximum. Compute `root_capability_hash` as
D(`chio.aggregate-budget-root-commitment.v1`, object). To form the
binding body, remove `aggregate_scope` and `root_issued_at` and add
`root_capability_hash` and `schema` equal to
`chio.aggregate-budget-root.v1`. Verify that exact body under the
root issuer's Capability key and that schema.

The child MUST preserve the verified binding and maximum. Its link
MUST bind the root id, subject as delegator, scope hash and child
subject as delegatee. The link time MUST fall within root validity
and no later than child issuance. The child MUST narrow or preserve
scope and expire no later than the root. The link's `aggregate_budget`
and any witness's `aggregateBudget` MUST carry the maximum and
`root_binding_digest` equal to
D(`chio.aggregate-budget-root-binding-digest.v2`, binding body).
The family quota owner is
D(`chio.aggregate-budget-family-key.v1`, binding body).
Re-signing MUST NOT replenish the quota. A capability aggregate uses
the capability id as owner. Neither aggregate includes a grant index.
Use `chio.aggregate-capability-invocation.v1` for a capability
quota and `chio.aggregate-family-invocation.v1` for a family quota.
Reserve at most eight distinct quota keys in strictly sorted order,
rejecting changed maxima and exhausted quotas before any write.

## Metering evidence {#metering}

Metered receipts MUST carry a signed `metadata` object. Its
`financial` object contains the following required members.
All integers are nonnegative and subject to {{canonical}}.

| Member | Type |
|--------|------|
| `grant_index`, `delegation_depth` | 32-bit integers |
| `cost_charged`, `budget_total`, `budget_remaining` | Integer minor units |
| `currency`, `root_budget_holder` | Strings |
| `settlement_status` | Status string |

The status is one of `not_applicable`, `pending`, `settled` and
`failed`. The object may also contain a `payment_reference` string,
`attempted_cost` in minor units, a JSON `cost_breakdown` and an
`oracle_evidence` object. Amounts MUST fit the agreed denomination.
A producer without a representable ceiling cannot use this bounded
financial profile.

For authoritative spend the sibling `metadata.budget_authority`
object MUST carry nonempty strings `guarantee_level`, `hold_id`,
`execution_nonce_id`, `authority_profile` and `metering_profile`.
Require `authoritative_hold_event` for the authority profile and
`max_cost_preauthorize_then_reconcile_actual` for the metering
profile. The `authorize`, `terminal` and `mediated_spend` members
are objects. Event identifiers are nonempty strings. Exposures and
realized amounts are integer minor units. A denial with only labels
cannot establish authoritative spend.

On the measured-cost path, a missing report consumes the full exposure.
A reported overrun MUST close at the exposure and record `failed` as
`settlement_status`. The signed `metadata.financial.cost_charged` can preserve
the larger report. A provisional result from an adapter that cannot
measure cost MUST NOT establish authoritative spend.

For `chio.mediated_spend.v1`, verify the admitted Receipt signature
and require `receipt_kind` of `mediated_decision`, `boundary_class`
of `prevent`, `trust_level` of `mediated`, an allow decision and no
`observation_outcome`. In `metadata.budget_authority`, require a
nonempty `hold_id`, that profile in `mediated_spend.profile`, positive
`authorize.exposure_units`, `terminal.disposition` of `reconciled`
and a nonempty `terminal.event_id`. Both `authorize` and `terminal`
MUST record `committed_cost_units_after` in integer minor units.
Require the following bounds in the same denomination.

~~~
0 <= terminal.realized_spend_units
terminal.realized_spend_units <= terminal.exposure_units
terminal.exposure_units <= authorize.exposure_units
~~~

Use the realized amount for local spend even when a larger provider
report appears in the financial block. Verify the Dispatch signature
under
`chio.execution_nonce.v1` for the same kernel, match
`metadata.budget_authority.execution_nonce_id` to its `nonce_id`,
and compare its capability, server, tool and parameter
hash to the receipt. Any `reserved_hold_id` MUST match the hold.
This evidence cannot replace execution-time checks of subject,
request, expiry or replay, prove external payment, or verify an
operation-owned nonce under a different signing context.

# Governed Transactions {#governed-transactions}

A request can carry `governed_intent`, a singular `approval_token`,
or a `threshold_approval_proposal` paired with 1 to 32 entries in
`approval_tokens`. Omit absent members. A receiver MUST reject mixed
singular and threshold forms, an empty vote array or either half of
an incomplete pair. Any of these members or any applicable intent,
seller, approval, runtime assurance or autonomy constraint requires
an intent. The kernel MUST evaluate each candidate grant independently
and repeat the selected grant's checks immediately before dispatch.
It MUST NOT combine permissions from different grants.

## Intent and price {#governed-intent}

The intent contains string members `id`, `server_id`, `tool_name`
and `purpose`. Optional members are `max_amount`, `commerce`,
`metered_billing`, `runtime_attestation`, `call_chain`, `autonomy`
and `context`. A tool invocation omits `body`. Require the exact
requested server and tool. The intent hash is JsonHash(intent), including
all context. The kernel MUST deny unsupported constraints or evidence
and MUST NOT discard fields before hashing.

If supplied, `max_amount` MUST cover the grant's per-call reservation
in the same currency. Commerce requires this amount and nonblank
`seller` and `shared_payment_token_id`. Compare `seller_exact`
literally. For paid commerce require approval and a
`settlement_destination_ref` of 1 to 2048 characters, without control
characters or surrounding whitespace. A seller name does not
authenticate a payment destination.

A `metered_billing` object contains `settlementMode`, `quote` and
optional `maxBilledUnits`. The quote requires nonblank `quoteId`,
`provider` and `billingUnit`, positive `quotedUnits`, monetary
`quotedCost` and `issuedAt` no later than trusted time. If present,
`expiresAt` MUST exceed that time and `maxBilledUnits` MUST cover
`quotedUnits`. Reject `verifiedOutcome`, the `verified_outcome`
unit and currency mismatches. Record `hold_capture` or
`allow_then_settle` as requested. For `must_prepay`, additionally
require payment authorization capability, a quote within every
applicable ceiling and intent maximum, and a per-call ceiling when
a total applies. Returning an execution nonce for prepayment
requires singular approval.

For `require_approval_above`, start with the per-call ceiling, else
the intent maximum, else zero. Raise that value to the quoted cost
if prepayment requires more. Approval is REQUIRED at or above the
largest configured `threshold_units`, including equality. If the maximum
configured threshold is zero, every amount requires approval.
Verify even unsolicited approvals.

## Approval and replay {#approval-tokens}

A `chio.governed-approval-token.v1` body contains `id`, `approver`,
`subject`, `governed_intent_hash`, `request_id`, `issued_at`,
`expires_at` and `decision`. A threshold vote adds
`threshold_proposal_hash`. Verify the adjacent `signature` using an
independently eligible Subject key identified by `approver`. Require
`approved`, exact request id, intent hash and capability subject,
and `issued_at <= now < expires_at` in Unix seconds. A singular
approval lasts at most 3600 seconds. Reserve the subject, request id
and intent hash together through expiry before dispatch. A different
token id MUST NOT evade this check. Release only an owned reservation
after definite non-dispatch.

The kernel MUST reject threshold approvals unless supported for
the request origin. Select the active policy by policy hash, server
and tool. A threshold policy supplies 1 to 32 distinct eligible identifiers
and keys, a threshold between one and the roster size and a timeout
of 1 to 3600 seconds. Recompute `eligible_set_digest` as
D(`chio.approver-set.v1`, roster), sorting the configured array of
objects by `identifier` in UTF-8 byte order. Each object contains
`identifier` and `public_key`, the latter in canonical `pk1.` text.
Require nonempty identifiers without surrounding whitespace or
control characters. Match votes by the derived KeyId.

A singular approval MUST omit `threshold_proposal_hash`. The
`request_id` is the stable operation identifier. The `subject`,
`approver` and `policy_authority` values are KeyIds.

The proposal body contains `schema` equal to
`chio.threshold-approval-proposal.v1`, `proposal_id`, `request_id`,
`governed_intent_hash`, `subject`, `authorizing_capability_digest`,
`policy_hash`, `threshold`, `eligible_set_digest`,
`proposal_created_at`, `proposal_deadline` and `policy_authority`.
Verify the configured Capability authority's signature over this
body before accepting votes. Match the request, intent, subject,
effective capability and stored policy independently. The deadline
MUST be the earlier of capability expiry and creation plus timeout.
Require creation at or before now and now strictly before deadline.

### Authorizing capability identity {#approval-capability-identity}

For the threshold proposal field `authorizing_capability_digest`
only, the verifier MUST independently verify the token and all
required embedded signatures. It MUST then construct the following
typed unsigned identity projection.

1. Start with the complete flattened `chio.capability.v1` signing
   body in {{capability-structure}}. Keep the schema, identifier,
   issuer and subject KeyIds, scope and every constraint, issuance
   and expiry times, delegation order, budgets, caveats and
   attenuation, applying the same omission rules. An abbreviated
   grant view is insufficient. Exclude the outer token signature
   and unsigned transport `keys`.
2. At each schema-defined embedded signed protocol object, replace
   the object in place with its typed unsigned body. For instance,
   keep a delegation link without its signature and replace a
   signed root binding with its body. Apply this rule recursively,
   preserving every non-signature commitment and array order.
   Never remove arbitrary application members by name, even when
   a member is named `signature` or `keys`. This projection does
   not change what a signer signs.
3. Canonicalize the result under {{RFC8785}} as in {{canonical}}.
   Hash those bytes alone with SHA-256. Encode the digest as exactly
   64 lowercase hexadecimal digits without a prefix. Reject any
   mismatch. A verifier MUST NOT fall back to hashing a signed token.

Re-signing unchanged bodies MUST preserve the digest. A change in
authority or constraints MUST change it and invalidate the previous
proposal. Matching digests do not waive signature, status, expiry
or policy checks.

### Proposal and vote identities {#approval-vote-identities}

Set the proposal digest to D(`chio.threshold-approval-proposal.v1`,
proposal body) and each token digest to
D(`chio.governed-approval-token-digest.v2`, token body). Every vote
MUST bind the proposal digest, start within the proposal interval
and expire no later than its deadline. Reject any invalid or denied
vote, duplicate id, digest or approver KeyId, or insufficient distinct
votes. A repeated signature over one body contributes no new vote.

Construct the verified set from the proposal body without `schema`
or `policy_authority`, adding `threshold_proposal_hash` and the
ascending array `token_digests` of all verified votes. Its identity
is D(`chio.verified-approval-set.v1`, set). Persist both proposal
and set digests and each token digest with the durable admission.
After admission reject reuse for another operation and any
changed evidence on resumption. A cumulative hold awaiting votes MUST remain parked
without dispatch. Only the recorded proposal may resume it. A
singular approval cannot satisfy quorum.

Record the intent id, hash, purpose and target under
`metadata.governed_transaction` on signed governed decisions.
An asserted `call_chain` MUST NOT acquire verified status from
matching identifiers alone. This profile defines no accepted upstream proof.
Without a separate authenticated proof binding refuse that status. Local corroboration supports only observed status.
A continuation token by itself supplies neither corroboration nor
replay protection.

# Economic Exchange {#exchange}

Exchange participants MUST distinguish consent, reservation,
commitment, release and external finality. For each transition verify
the expected actor, namespace, operation, amount, currency and prior
state against independently held evidence. An authenticated retry
of an identical completed transition returns the recorded result
only under current disclosure authority and stop policy.
A conflicting transition against an occupied identity MUST fail.

## Channels and bilateral consent {#channels}

A channel verifier MUST resolve each signature in its designated
role. The following suffixes are appended to `chio.channel.`.
Each complete identifier defines a distinct signing domain.

| Suffix | Role |
|--------|------|
| `funding-evidence.v1`, `funding-acknowledgement.v1` | ChannelFunding |
| `reservation-authority.v1` | ChannelReservation |
| `reservation-payer.v1` | Subject |
| `release-authorization.v1` | ChannelReleasePublisher |
| `open-intent.v1`, `open.v1`, `state.v1`, `close.v1`, `dispute.v1` | Subject |
| `terminal-outcome-commitment.v1` | Receipt |

`chio.channel.reservation.v1` identifies an unsigned body. Both
reservation signatures MUST cover identical canonical bytes with
ordered signer bindings under their respective domains. Require
distinct parties and keys, the expected payer, and the same channel
and replay context in both checks. Reject missing, swapped or
substituted signers. A terminal commitment MUST use the same
Receipt authority as its corresponding receipt. Neither a funding
acknowledgement nor a reservation permits release by itself.

## Consistent economic state {#economic-state}

Independently configure the anchor identifier, namespace, signer
KeyId and positive key epoch. Resolve only EconomicAnchor for
`chio.economy.anchor-view.v1`, `chio.economy.state-batch.v1` and
`chio.economy.effect-dispatch-commit.v1`. Require the same configured
pins for all three. A transport credential or a supplied view cannot
establish these pins.

1. Verify the view signature, observation time, checkpoint sequence
   and digest, heads, request replay roots and coverage of the exact
   query. Require authenticated absence where absence matters.
2. Verify the batch against this predecessor and the next sequence.
   Recompute transition roots and batch id. The unsigned signing
   preimage is the flattened camelCase batch including `batchId`,
   excluding checkpoint digest and signature. Verify the batch
   signature separately. The next checkpoint identity is
   D(`chio.economy.state-batch.checkpoint.v2`, preimage).
3. Advance by atomic compare-and-swap from the verified predecessor.
   Verify the returned view against the requested checkpoint and
   heads. A stale predecessor MUST NOT overwrite a newer decision.
4. Before dispatching an effect, require a verified dispatch commit
   for the exact effect head, slot and nonce under the current
   fence and consume its slot once. A view or batch
   signature alone cannot authorize dispatch. On ambiguous completion,
   recover the committed state before considering another attempt.

## Fiscal and credential authority {#fiscal-authority}

A fiscal reader MUST start from independently approved genesis
policy, charter references, operator and admission registry. Verify
the chain in order, including indexed identifiers, sequence, issuer,
predecessor, distinct approving KeyIds and activation. A proposed
successor remains inactive until independently enrolled and verified.
Reject duplicate or inconsistent rows. Recheck under current policy
on retry. Historical timestamps alone cannot restore revoked authority.
An authoritative fee lookup requires signed operator evidence under
the pinned OperatorConfig authority and the exact verified schedule.

Financial credential subjects use canonical `did:chio:` text naming
a KeyId. Require every verified scorecard and exposure member to
match the projected subject and reconstruct the authenticated query.
For receipt attribution require direct Receipt evidence binding the
receipt id, effective capability, tenant and subject KeyId. A search
filter, lineage fallback or signer identity cannot supply this proof.

This profile does not establish production custody for fiscal
readiness or continuity checkpoints, or a production issuer for
report-bound financial source members. A relying party MUST refuse
those operations without independently established producer
authority and an applicable binding. It MUST NOT accept two roles
interchangeably or infer authority from a presented key. External
payment finality requires separate evidence from the settlement
system.

# Versioning and Negotiation {#versioning}

The transport version, application profile, signed schema and
signature profile are independent. Peers MUST agree on the
application profile and `chio-pq-1` before admitting a call. A
transport handshake cannot select a verification key or change the
required role. On a mismatch, a peer MUST refuse the call and MUST
NOT retry under a weaker signature policy.

The native binding uses `chio-wire-v1`, configured out of band.
It has no version frame. A peer unable to use the configured
version MUST close the stream. The hosted binding uses the Model
Context Protocol (MCP) version `2025-11-25` {{MCP}}. The client
MUST request that value in `initialize` and check the returned
`protocolVersion` before continuing.

# Transport Bindings {#bindings}

These optional mappings cover single tool calls. For either
mapping the application profile MUST specify how to convey the
signature inputs in {{trust}}, exchange the challenge and proof in
{{capabilities}}, and retrieve and verify receipts. If a carrier
omits required evidence, the receiver MUST obtain it through an
authenticated channel bound to the same operation or refuse the
call. Transport correlation alone cannot supply that binding.

## Native Transport {#native-transport}

A session binds one authenticated agent to a reliable, ordered,
bidirectional byte stream. Each frame carries a four-octet unsigned
length in network byte order followed by exactly that many octets
of UTF-8 JSON. The length excludes the prefix. Senders MUST encode
one canonical JSON object per frame. A receiver MUST reject lengths
above 16,777,216 before allocating the payload. On an oversized,
empty, truncated or malformed frame it MUST close the stream and
discard the frame without attempting to resynchronize.

The agent sets `type` to `tool_call_request`. The
`id` string identifies the operation, `capability_token` carries
the grant, `server_id` and `tool` name the destination and operation,
and `params` carries the arguments. The kernel MUST verify these
values against the authenticated request before dispatch.

A `tool_call_response` echoes `id` and carries `result` and
`receipt`. For a successful non-streaming call, `result.status` is
`ok` and `result.value` carries the output. The agent MUST check
the receipt against the operation and output before accepting a
completion claim. If the kernel cannot supply a required receipt,
it MUST close the stream without a `tool_call_response`.
Every such response MUST include a mediated decision. Require
`allow` for `ok` and `deny` for `err`. For `ok` hash the canonical
`result.value` alone as the receipt content. For denial without
output use the no-output rule in {{content-hash}}.

## Hosted MCP {#hosted-mcp}

A hosted edge mediates calls over MCP Streamable HTTP {{MCP}}.
The client sends `initialize` without a session identifier. After
successful initialization it returns the opaque `MCP-Session-Id`
issued by the edge and the selected `MCP-Protocol-Version` in
subsequent HTTP requests. The edge MUST authenticate each request,
bind the session to its principal and require
`notifications/initialized` before accepting `tools/call`.

The edge resolves `params.name` to a destination and tool under
the session policy. It maps `params.arguments` to the arguments,
using an empty object when omitted. For this mapping the client
MUST supply a stable, nonempty `params._meta.chioRequestId` for
the operation. The edge MUST preserve it across retries. The
JSON-RPC identifier correlates a single exchange and MUST NOT
substitute for the operation identifier.

The edge selects a grant for its session subject. When the edge
acts as the agent, it MUST authenticate to the kernel as that
subject and enforce the client's authority separately. A session
identifier or bearer credential cannot establish possession of the
subject key. If the grant requires a proof the edge cannot provide,
the call MUST fail before dispatch.

# Error Model {#errors}

A native error result uses `result.status` equal to `err`.
Its `result.error.code` is `capability_denied`, `capability_expired`,
`capability_revoked`, `policy_denied`, `tool_server_error` or
`internal_error`. Clients MUST NOT derive authorization decisions
from diagnostic text.

Hosted clients MUST distinguish HTTP failures, JSON-RPC errors and
tool results with `isError` set to `true`. For example, a call
before session activation yields JSON-RPC error `-32002`. An edge
that finds no matching grant can return a tool error before the
kernel sees the request.

An error, lost response or interrupted stream alone cannot
establish whether a tool acted. If dispatch was possible, the
kernel MUST preserve the reservation and follow {{dispatch}}.
The client MUST retain the operation identifier and obtain fresh
authorization for recovery. It MUST NOT assign a new identifier
merely to bypass an uncertain outcome.

# Conformance {#conformance}

A signature implementation MUST identify its supported schemas and
pass the applicable encoding, role and signature checks. A kernel
implementation MUST additionally name its application profile and
demonstrate authorization, durable replay protection and recovery.
The kernel profile requires {{capabilities}}, {{lifecycle}},
{{dispatch}}, {{receipts}}, {{stop}} and {{errors}} with an
independently configured trust policy. A deployment MUST identify
the extensions and bindings it supports, the jurisdiction of each
replay store and all externally configured quotas and trust anchors.
A kernel that omits an extension MUST refuse any request whose
safe execution depends on it. It MUST NOT silently discard a
restriction. Both profiles apply the relevant encoding, security
and privacy requirements.

| Test | Required observation |
|------|----------------------|
| Valid primitive probe | Signature verifies under the pinned role. |
| Same key enrolled only for another role | Reject before use. |
| Changed schema or body | Reject the original signature. |
| Duplicate member or unsafe number | Reject before admission. |
| Two concurrent copies | At most one dispatch. |
| Changed arguments on retry | No new effect or release of prior output. |
| Lost reply after dispatch | Preserve uncertainty until reconciled. |

## Extension observations {#extension-tests}

An implementation claiming an extension MUST demonstrate its
applicable observations below with a valid control followed by a
single change to that control. A refusal MUST leave unrelated
operations and prior evidence intact.

| Change | Required observation |
|--------|----------------------|
| Broaden a delegated target | Reject the child. |
| Swap the log at the same tree size | Reject the seal. |
| Use a head exactly at revocation | Refuse the revoked sealer. |
| Change a proof index only | Reject positional membership. |
| Resume using an older stop epoch | Keep the new stop active. |
| Replay a consumed graph edge | No second child or charge. |
| Repeat one quorum member | No additional vote. |
| Release part of a hold | Lower exposure, preserve count. |
| Re-sign unchanged bodies | Preserve the approval digest. |
| Change issuer or constraints | Reject the prior proposal. |
| Substitute a signed-token digest | Reject without fallback. |
| Swap payer and authority signatures | Refuse reservation. |
| Repeat an economic effect slot | No second dispatch. |
| Change the hosted JSON-RPC id only | Preserve operation identity. |

# Security Considerations {#security}

Post-quantum signatures protect the authenticity of the signed
statement under the assumptions of ML-DSA-87. They do not protect
a compromised issuer, a malicious kernel or a dishonest tool.
The use of SHA-256 for identifiers limits generic collision
resistance to approximately 128 classical bits. A signature
parameter set does not establish a security level for the system.

Implementations MUST bound message sizes, nesting, delegation depth
and outstanding reservations before allocating unbounded state.
They MUST fail closed on exhaustion. A deployment MUST authenticate
and protect its transport against disclosure and modification.
This profile makes no claim about the key exchange used by that
transport. An attacker able to restore an old database could undo
revocation and replay state. Deployments MUST protect that state
against rollback or refuse further dispatch until reconciled.

# Privacy Considerations {#privacy}

Stable key identifiers can correlate otherwise unrelated operations.
Receipts can disclose tool names, recipients, amounts and timing.
Even a digest can expose a low-entropy argument through guessing.
Kernels SHOULD minimize retained inputs and restrict receipt queries
to authorized principals. A deployment MUST define retention and
deletion policies that preserve the replay protection it promises.

# IANA Considerations {#iana}

This document requests no IANA actions.

# Implementation Status {#implementation-status}

This section follows {{RFC7942}} and is intended for removal before
publication as an RFC. Two reproducible checks cover the signature
primitive. OpenSSL 3.6.3 verified both detached signatures in
{{test-vectors}}. A separate Node.js 26.7.0 verifier recovered the
public key and signature from {{examples}}, reconstructed the
152-octet message and accepted the original signature. Keeping the
signature fixed, it rejected replacing the schema with
`chio.receipt.v1` and, separately, replacing the body with
`{"a":2}`.

Node.js used OpenSSL 3.5.7. These checks share a cryptographic
implementation family. They demonstrate agreement on the signing
input for the example. They do not test typed admission, kernel
interoperability or the extension observations in {{extension-tests}}.

--- back

# Worked Example {#examples}

{::include generated/appendix-a.md}

# Test Vectors {#test-vectors}

{::include generated/appendix-b.md}

# Document History {#history}

This is the initial individual draft.
