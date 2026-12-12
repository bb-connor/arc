---
title: "The Chio Protocol: Signed Capabilities and Receipts for Mediated Tool Execution"
abbrev: "Chio Protocol"
category: std
docname: draft-whelan-chio-protocol-01
submissiontype: IETF
ipr: trust200902
v: 3
# TODO(pq-code): set the date to the posting date of -01, and bump REV in
# Makefile and the output file names (build tooling) when -01 is regenerated.
date: 2026-12-11
keyword:
  - agent
  - tool
  - capability
  - delegation
  - attenuation
  - receipt
  - mediation
  - MCP
venue:
  type: discussion
  mail: agentproto@ietf.org
  arch: https://mailarchive.ietf.org/arch/browse/agentproto/
  github: backbay-labs/chio
author:
  - fullname: Connor Whelan
    organization: Backbay Industries
    email: connor@backbay.io

# TODO(pq-code): generated/appendix-a.md and appendix-b.md (tools/render_vectors.py)
# still describe Ed25519 and wrapper v1 and cite RFC8032; regenerate them for
# ML-DSA-87 and wrapper v2 before building -01.
normative:
  RFC7515:
  RFC7519:
  RFC7662:
  RFC9728:
  RFC4648:
  RFC8126:
  RFC8259:
  RFC8446:
  RFC8785:
  RFC9110:
  RFC9162:
  RFC9449:
  RFC9964:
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
  ISO4217:
    title: "Codes for the representation of currencies"
    author:
      - org: International Organization for Standardization
    date: 2015-08
    seriesinfo:
      ISO: "4217:2015"
    target: https://www.iso.org/iso-4217-currency-codes.html
  JSON-RPC:
    title: "JSON-RPC 2.0 Specification"
    author:
      - org: JSON-RPC Working Group
    date: 2013-01
    target: https://www.jsonrpc.org/specification
  MCP:
    title: "Model Context Protocol Specification, Version 2025-11-25"
    author:
      - org: Model Context Protocol
    date: 2025-11-25
    target: https://modelcontextprotocol.io/specification/2025-11-25
  SSE:
    title: "HTML Living Standard, Section 9.2: Server-sent events"
    author:
      - org: WHATWG
    date: false
    target: https://html.spec.whatwg.org/multipage/server-sent-events.html

informative:
  RFC7942:
  RFC8693:
  RFC8554:
  RFC8792:
  RFC9334:
  RFC9396:
  RFC9635:
  RFC9881:
  RFC9943:
  I-D.ietf-tls-mlkem-11:
  I-D.ietf-wimse-arch-08:
  VC-DATA-MODEL-2.0:
    title: "Verifiable Credentials Data Model v2.0"
    author:
      - org: World Wide Web Consortium
    date: 2025-05-15
    target: https://www.w3.org/TR/vc-data-model-2.0/
  OID4VCI:
    title: "OpenID for Verifiable Credential Issuance 1.0"
    author:
      - org: OpenID Foundation
    date: 2025-09-16
    target: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html
  OID4VP:
    title: "OpenID for Verifiable Presentations 1.0"
    author:
      - org: OpenID Foundation
    date: 2025-07-09
    target: https://openid.net/specs/openid-4-verifiable-presentations-1_0.html
  A2A:
    title: "Agent2Agent (A2A) Protocol Specification"
    author:
      - org: Linux Foundation A2A Project
    date: false
    target: https://a2a-protocol.org/latest/specification/
  MACAROONS:
    title: "Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud"
    author:
      - name: Arnar Birgisson
      - name: Joe Gibbs Politz
      - name: Ulfar Erlingsson
      - name: Ankur Taly
      - name: Michael Vrable
      - name: Mark Lentczner
    date: 2014-02
    seriesinfo:
      "Network and Distributed System Security Symposium": "NDSS 2014"
    target: https://www.ndss-symposium.org/ndss2014/programme/macaroons-cookies-contextual-caveats-decentralized-authorization-cloud/
  BISCUIT:
    title: "Biscuit, a bearer token with offline attenuation and decentralized verification"
    author:
      - org: Eclipse Biscuit
    date: false
    target: https://doc.biscuitsec.org/reference/specifications
  UCAN:
    title: "User Controlled Authorization Network (UCAN) Specification"
    author:
      - org: UCAN Working Group
    date: false
    target: https://github.com/ucan-wg/spec

--- abstract

This document specifies the Chio protocol, which mediates the tool calls
of software agents. Before a tool runs, a trusted mediator called the
kernel checks that the call is authorized by a signed capability token:
a time-bounded grant of named tools to a specific key. A token can be
delegated in narrowed form. The authenticated attenuation profile binds
delegation to the parent scope and checks the child against that scope.
The kernel evaluates local policy and dispatches permitted calls.
Receipt-bearing outcomes include denials, cancellations, and calls that
end before completion. Signing, storage, malformed-authorization, and
overload failures can produce an error without a receipt.

This document defines the capability token and receipt formats, their
canonical encoding and signatures, a framed transport between agent and
kernel, a binding to the Model Context Protocol, and HTTP interfaces for
issuance, delegation, receipt query, and revocation. It also defines
budgets and metering, governed transactions that require declared intent
and approval, and signed checkpoints over batches of receipts.

--- middle

# Introduction {#introduction}

Software agents call tools. They read and write files, query services,
send messages, and spend money on behalf of people and organizations.
When an agent directly holds broad tool credentials, delegating a task
can also delegate more authority than it needs. Unless the deployment
records an authenticated authorization decision and result binding, a
third party lacks that evidence of what was authorized and what happened.

Chio separates authority from execution by placing a kernel between an
agent and its tool servers. A native agent sends each mediated call to
that kernel, a mediator it does not control, with a capability token: a statement, signed by an issuer, that
a subject key may call named tools under stated constraints and limits
until a stated time. The kernel verifies the token, evaluates local
policy, dispatches the call to the tool server only if both permit it,
and signs a receipt for receipt-bearing protocol outcomes, including
denials, cancellations, and calls that end before completion. Signing,
storage, malformed-authorization, and overload failures can return an
error without a receipt; a deployment cannot claim universal receipt
availability for those paths.

Chio's authenticated delegation profiles enforce narrowing of authority.
A holder can request or arrange trusted-issuer signing of a
narrower token for another key. The resulting token signature is made
by a trusted issuer; a delegation-link signature alone does not make
an arbitrary holder a trusted token issuer. Each delegation link is
signed. In the authenticated attenuation profile, scope hashes and a
subset witness bind the child scope to the issuer-resolved parent scope.
A kernel enforcing that profile rejects a claimed parent scope that is
not bound to the chain. Plain delegated v1 tokens carry the per-link
scope hashes but no subset witness; deployments requiring authenticated
attenuation enforce the profile in {{chain-binding}}.

This document specifies the objects and exchanges that independent
implementations need in order to interoperate: capability tokens,
receipts, their canonical encoding and signatures, the native transport
between agent and kernel, a binding to the Model Context Protocol
{{MCP}}, and the HTTP interface of the trust-control service. It also
specifies three extensions that deployments use to reserve spend exposure and
to audit history: budgets and metering, governed transactions, and
receipt checkpoints.

## Design Goals {#goals}

Explicit authority:
: Every mediated call names the capability token that authorizes it.
  The kernel grants no authority that a presented token does not carry.

Narrowing delegation:
: An authenticated attenuation profile rejects authority beyond its
  trusted parent in the checked dimensions:
  tools, operations, constraints, invocation counts, costs, or time.

Fail-closed evaluation:
: A failure to verify a token, a delegation chain, a proof, or a policy
  result denies the call.

A record of receipt-bearing outcomes:
: The kernel signs receipts for receipt-bearing evaluation outcomes. The receipt
  distinguishes allowed, denied, canceled, and incomplete calls.

Portable verification:
: A party that holds a receipt and a trusted key for the receipt's
  signer can verify the receipt without contacting the kernel.

Transport independence:
: The native transport and the MCP binding use the same signed capability
  and receipt formats. Native replies carry receipts; the hosted MCP
  binding records receipt-bearing outcomes for query.

One cryptographic suite:
: Every Chio signature is ML-DSA-87 under the single suite `chio-pq-1`
  ({{signature-suites}}). No artifact names its signature algorithm,
  and no exchange negotiates one.

## Scope {#scope}

This document does not specify:

* a policy language or a set of guards. Each kernel evaluates its own
  local policy and records the results in receipts;

* how tool servers implement tools;

* a replacement for the Model Context Protocol, the Agent2Agent
  protocol {{A2A}}, or other agent communication protocols. Chio
  mediates calls that such protocols carry;

* an OAuth authorization server;

* payment settlement, standing relationships between operators, or
  portable identity credentials for agents. {{related-work}} lists these
  as candidate companion documents.

## Document Organization {#organization}

{{overview}} describes the roles and walks through one mediated call.
{{encoding}} through {{checkpoints}} define the signed objects: the
encoding and signature rules, capability tokens, receipts, budgets,
governed transactions, and checkpoints. {{native-transport}} through
{{trust-control}} define the exchanges: the native transport, the MCP
binding, and the trust-control interface. {{versioning}} and {{errors}}
define version negotiation and the error model. The remaining sections
cover security, privacy, IANA registrations, and implementation status.
{{examples}} and {{test-vectors}} give examples and test vectors
generated from the reference implementation.

# Conventions and Terminology {#terminology}

{::boilerplate bcp14-tagged}

This document uses the following terms.

Agent:
: A software actor that requests tool calls. The kernel does not trust
  an agent; an agent acts only through the capability tokens it presents.

Kernel:
: The trusted mediator that verifies capability tokens, evaluates
  policy, dispatches permitted calls to tool servers, and signs receipts.

Tool server:
: A service that implements tools, resources, or prompts, to which a
  kernel dispatches permitted calls.

Trust-control service:
: The service that issues and revokes capability tokens and answers
  queries over stored receipts.

Capability:
: The authority to call a set of tools, read a set of resources, or use
  a set of prompts, under stated constraints and limits.

Capability token:
: A signed, time-bounded JSON object that grants a capability to a
  subject key ({{capabilities}}).

Key identifier (KeyId):
: The SHA-256 digest that names a public key ({{key-id}}). Signed
  bodies name keys by KeyId.

Issuer:
: The key that signs a capability token.

Subject:
: The key to which a capability token is bound. Only the holder of the
  subject key can exercise the token when the token requires a sender
  proof.

Grant:
: One entry in a capability token's scope: a tool grant, a resource
  grant, or a prompt grant.

Delegation:
: Issuing a capability token from the authority of an existing token.

Delegation link:
: One signed step in a capability token's delegation chain.

Attenuation:
: A narrowing of authority along one or more dimensions: the grants
  themselves, their operations and constraints, invocation counts, cost
  ceilings, budget shares, or time.

Guard:
: A check that the kernel evaluates before dispatch or before releasing
  output, as part of its local policy.

Receipt:
: A signed record of a call or operation, carrying a mediated decision,
  trace observation, or advisory evaluation ({{receipts}}).

Decision:
: The outcome that a receipt records for a mediated call: `allow`,
  `deny`, `cancelled`, or `incomplete`.

Checkpoint:
: A signed statement by a kernel that commits to a batch of receipts in
  a Merkle tree ({{checkpoints}}).

Seal:
: A hash-based signature over a signed subject's signing wrapper, made
  for three classes of subject only ({{seals}}).

Code-formatted words such as `expires_at` are protocol element names
and values, which are case-sensitive. JSON is defined in {{RFC8259}}.

# Protocol Overview {#overview}

## Roles and Trust Boundaries {#roles}

{{fig-roles}} shows the roles and the four flows between them.

~~~ aasvg
+-----------------------+
| Trust-control service |
+-----------+-----------+
            |
            | (1) capability token
            v
      +-----------+  (2) call + token   +--------------+
      |   Agent   +-------------------->|    Kernel    |
      |           |<--------------------+              |
      +-----------+  result + receipt   +---+------+---+
                                            |      |
                               (3) dispatch |      | (4) receipt
                                            v      v
                             +-------------+  +-------------+
                             | Tool server |  | Receipt log |
                             +-------------+  +-------------+
~~~
{: #fig-roles title="Roles and Flows"}

The trust-control service issues a capability token to the agent (1).
The agent sends a call, with the token, to the kernel (2). The kernel
verifies the token, evaluates policy, and, if both permit the call,
dispatches it to the tool server (3). The kernel signs a receipt for the
receipt-bearing outcome and records it (4). The illustrated native
exchange returns that receipt with the result. Hosted MCP clients receive
the result without the receipt, which an operator can query when retained
by trust-control ({{hosted-tool-calls}}).

The kernel is trusted to mediate the call path. It holds the key that
signs receipts and the configuration of trusted issuer keys. The agent
is untrusted: it can present any token it holds, and the kernel verifies
each one. Preventing calls that bypass the kernel depends on deployment
isolation and credential controls ({{security-tool-servers}}). A tool
server role does not itself confer token-issuing authority. The trust-control service is
trusted to issue and revoke tokens under the operator's policy.

## A Mediated Call {#mediated-call}

{{fig-call}} shows one call over the native transport ({{native-transport}}).

~~~ aasvg
Agent                      Kernel                       Tool server
  |                          |                               |
  |  tool_call_request       |                               |
  |  (capability token)      |                               |
  +------------------------->|                               |
  |                          | verify token, chain,          |
  |                          | revocation, grant; run guards |
  |                          |                               |
  |                          |  dispatch                     |
  |                          +------------------------------>|
  |                          |  output                       |
  |                          |<------------------------------+
  |                          | sign receipt                  |
  |  tool_call_chunk (0..n)  |                               |
  |<-------------------------+                               |
  |  tool_call_response      |                               |
  |  (result, receipt)       |                               |
  |<-------------------------+                               |
~~~
{: #fig-call title="One Mediated Call"}

The figure shows a receipt-bearing native exchange. The reference driver
can buffer all output and sign the receipt before sending the first
chunk; chunk delivery does not establish when the tool produced it.

An ordinary receipt-bearing native call proceeds as follows:

1. The agent sends a `tool_call_request` that carries a capability
   token, the target tool server and tool, and the call's parameters.

2. The kernel verifies the token: its signature, its validity interval,
   its delegation chain and any applicable attenuation proof, the revocation state of
   the token and of each delegation ancestor, the grant that matches the
   target, and a sender proof when the grant requires one
   ({{capability-verification}}). The native request has no sender-proof
   field, so a grant requiring that proof is denied on this binding.

3. The kernel evaluates its guards for the call. When budgets apply, it
   reserves the call's authorized exposure before dispatch ({{budgets}}).

4. If every check passes, the kernel dispatches the call. Output may
   stream back to the agent as `tool_call_chunk` messages.

5. On a receipt-bearing path, the kernel signs the outcome and returns
   the receipt in the terminal `tool_call_response`. A failed check
   prevents dispatch and ordinarily produces a denial receipt. The
   signing, storage, malformed-authorization, and overload exceptions in
   {{introduction}} can instead return an error without a receipt;
   {{tool-call-results}} describes native diagnostic keys and response
   failures.

## Protocol Surfaces {#surfaces}

Capability tokens and receipts use the same object formats across the
three surfaces. Their delivery differs:

| Surface | Carries | Encoding | Defined in |
|---|---|---|---|
| Native transport | Calls from agent to kernel | Length-prefixed canonical JSON | {{native-transport}} |
| MCP binding | Calls from MCP clients to a hosted kernel | JSON-RPC over HTTP with server-sent events | {{hosted-mcp}} |
| Trust-control interface | Issuance, delegation, receipt query, revocation | JSON over HTTP | {{trust-control}} |
{: #tab-surfaces title="Protocol Surfaces"}

The native transport has no initialization exchange. A native agent
obtains its capability tokens out of band, for example from the
trust-control service, and then sends calls.

# Encoding and Cryptography {#encoding}

Chio signs typed JSON projections. A verifier reconstructs the
projection specified for that artifact, canonicalizes it, builds its
signing wrapper ({{signing-wrapper}}), and verifies its signature. It
does not sign the original transport bytes, whitespace, or unknown
members discarded during typed parsing. Consumers therefore distinguish
authenticated fields from other data in the incoming envelope.

## Canonical JSON {#canonical-json}

Canonical bytes are UTF-8. Object members are ordered lexicographically
by their UTF-16 code-unit sequences; a proper prefix sorts first. Arrays
retain order. The encoding emits no whitespace between tokens. It escapes
quotation marks, reverse solidus, and U+0000 through U+001F, using the
short escapes for backspace, form feed, line feed, carriage return, and tab.
Other control escapes use four lowercase hexadecimal digits. Other Unicode
characters are emitted without normalization.

Floating-point values use the shortest round-trip decimal representation.
Negative zero becomes `0`. Values with magnitude at least 0.000001 and
less than 1e21 use decimal notation; other nonzero values use exponent
notation, with `+` on a non-negative exponent. Non-finite values cannot
be encoded. These rules follow {{RFC8785}}.

The v1 typed encoding additionally preserves signed 64-bit and unsigned
64-bit integer values as exact decimal integers. It does not round those
values to binary64. For example, `9007199254740993` remains those decimal
digits. This compatibility rule differs from unrestricted application of
RFC 8785's I-JSON number model. An implementation using only binary64
numbers cannot verify such an artifact after rounding its integer fields.
For interoperable inputs within the shared I-JSON domain, the encodings
agree. Producers can keep integers within the safe binary64 range when
interacting with consumers that cannot preserve full-width integers.

Duplicate-member handling and unknown-member rejection belong to the
artifact parser. The typed compatibility path does not provide universal
duplicate-member rejection. An application requiring rejection at ingress
uses a strict JSON parser before constructing its typed object. This
document does not turn that stricter profile into a claim about every
v1 decoder.

## Hashing {#hashing}

Unless a structure specifies a domain prefix or Merkle construction,
Chio uses SHA-256 over the specified bytes {{FIPS180-4}}. Content-addressed receipt
identifiers and scope hashes are lowercase hexadecimal strings without
`0x`. Capability and other application-assigned identifiers are strings;
they are not required to be hashes. Merkle hashes are serialized as `0x` followed by 64 lowercase
hexadecimal digits. A hash of canonical JSON means the hash of its UTF-8
bytes, rather than a hash of an application language's object storage.

Every identifier and digest that this document defines, including key
identifiers ({{key-id}}), Merkle roots, content hashes, and scope
hashes, is a SHA-256 value. SHA-512 {{FIPS180-4}} appears only inside
the signing wrapper ({{signing-wrapper}}). Anything that Chio binds by
hash is therefore bound at 128-bit collision strength
({{security-suite}}).

## Cryptographic Suite {#signature-suites}

Chio has one cryptographic suite, `chio-pq-1`. The suite has no
algorithm negotiation. No artifact has a member that names a signature
scheme, and no configuration or build option selects one. A verifier
does not read an artifact made under another suite.

Every Chio signature is an ML-DSA-87 signature {{FIPS204}}, made and
checked as follows:

* Pure mode. The message is the 152-octet signing wrapper
  ({{signing-wrapper}}) or the bytes of an exempt format. HashML-DSA
  MUST NOT be used.

* Empty context. The FIPS 204 context string is always the empty
  string. Domain separation is in the signed bytes.

* Hedged signing. Each signature draws a fresh 32-octet `rnd` value
  from the operating system's random source. A failed entropy draw is a
  signing error. A signer MUST NOT fall back to deterministic signing.

* Private keys. A private key is held as its 32-octet FIPS 204 seed.
  An expanded private key MUST NOT be stored, logged, or transported.
  Transfer between custody systems uses the seed, or PKCS#8 with the
  seed-only private key form of {{RFC9881}}.

* Post-sign check. A signer MUST verify its own signature before it
  releases the signature. If that check fails, the signer discards the
  signature and the signing operation fails.

* Verification. A verifier applies the FIPS 204 verification checks in
  full, including the fixed signature length, the hint encoding, and
  the norm bounds. This document defines one verification procedure and
  no strict or lenient variant of it.

Two signatures over the same wrapper under the same key are both valid,
and their bytes differ. No identifier is derived from signature bytes,
except where an identifier is defined over a whole signed envelope,
such as a Merkle leaf over a signed receipt ({{merkle-tree}}).

The suite also defines a hash-based seal: an SLH-DSA-SHA2-256s
signature {{FIPS205}} on exactly three classes of subject ({{seals}}).
The internal Rust-to-Rust TLS profile uses ML-KEM-1024 key exchange
({{security-transport}}). Settlement profiles that are outside this
document authorize on-chain release with LM-OTS {{RFC8554}}; no
artifact in this document uses LM-OTS.

A later suite needs a change to this specification. That change
defines new encoding labels ({{key-encoding}}), and a deployment
enrolls the new suite with a suite-succession statement signed by its
cold root ({{trust-modes}}). A verifier that does not implement a suite
refuses every artifact of that suite.

## Key and Signature Encodings {#key-encoding}

In JSON, a public key, signature, or seal is a label, followed by the
base64url encoding of its raw octets without padding ({{RFC4648}},
Section 5).

| Label | Content | Raw octets | Characters, label included |
|---|---|---|---|
| `pk1.` | ML-DSA-87 public key | 2592 | 3460 |
| `sig1.` | ML-DSA-87 signature | 4627 | 6175 |
| `rpk1.` | SLH-DSA-SHA2-256s public key | 64 | 91 |
| `rsig1.` | SLH-DSA-SHA2-256s signature (seal) | 29792 | 39729 |
{: #tab-encodings title="Key, Signature, and Seal Encodings"}

A decoder applies these checks in order and refuses the value at the
first check that fails:

1. Check the total encoded byte length, including the label and dot,
   against the table. Do not trim or normalize the input.

2. Require the exact label expected at this position. For example,
   when expecting `pk1.`, reject `rpk1.`. If both length and label
   are wrong, the length check fails first.

3. The base64url text is canonical: it has no padding, no character
   outside the base64url alphabet, and zero trailing bits.

4. The decoded length equals the raw length in {{tab-encodings}}.

5. A public key passes the key decoding checks of FIPS 204 or FIPS 205.

No other text encoding of a Chio key, signature, or seal exists. A
hexadecimal key, a value with another prefix, and a value with a label
of another suite are refused. Binary forms carry the raw octets of
{{tab-encodings}} and no type octet.

## Key Identifiers {#key-id}

A key identifier (KeyId) names a public key. It is computed over the
raw key octets, so that a party can derive it without a JSON
canonicalizer:

~~~
KeyId = SHA-256("chio.key-id.v1" || 0x00 || kind || key_octets)
~~~

`kind` is one octet: 0x01 for an ML-DSA-87 public key and 0x02 for an
SLH-DSA-SHA2-256s public key. `TODO(pq-code)`: confirm both values
against the implementation's key identifier module. `kind` is an input
to the hash only. It appears in no encoding, and no artifact has a
member that carries it. In JSON, a KeyId is 64 lowercase hexadecimal
characters with no prefix.

A 32-octet identifier is sufficient. An honest key holder needs second
preimage resistance of the identifier, which SHA-256 provides. A key
holder who constructs two keys with the same identifier gains nothing,
because ML-DSA hashes the full public key into the message
representative ({{FIPS204}}, Section 3.1), so a signature verifies only
under the key that made it.

Signed bodies carry key identifiers, never full public keys. The
members that name a key in a signed body carry a KeyId. They include
`signer` in receipts and checkpoint statements; `issuer` and `subject`
in capability tokens; `delegator` and `delegatee` in delegation links;
and `agent_key_id` in a Chio sender proof ({{sender-constraint}}).
Other members that this document describes as the key of a signer,
approver, issuer, or subject also carry a KeyId. `TODO(pq-code)`: the
complete list of key members for each artifact, as fixed at the
implementation's body freeze.

A verifier obtains the full public key for a KeyId from one of three
sources and no other:

1. its pinned configuration (trust mode A, {{trust-modes}});

2. the key directory (trust mode B, {{trust-modes}}); or

3. an unsigned `keys` side table that a transport envelope carries
   beside a signed artifact.

The side table is untrusted. A verifier MUST build its key set from the
side table as follows, and MUST refuse the whole table if a step
fails:

1. Decode each entry as a `pk1.` value ({{key-encoding}}).

2. Compute the KeyId of each entry from its decoded octets.

3. If two different keys produce the same KeyId, refuse the table.

4. Index the set by the computed KeyId. An entry does not state its own
   KeyId.

A key found only in the side table proves which octets a KeyId names.
It grants no trust. Trust comes from the role binding of
{{signing-wrapper}}: the KeyId is also pinned for the expected role, or
is enrolled for that role in the key directory.

## Signing Wrapper {#signing-wrapper}

Every Chio signature over bytes Chio defines signs a 152-octet signing
wrapper instead of the body.

~~~
wrapper = "chio.signing-wrapper.v2" || 0x00          (24 octets)
       || SHA-512(utf8(schema_id))                     (64 octets)
       || SHA-512(canonical_body)                      (64 octets)
~~~

`schema_id` is the signed artifact's registered schema id, never the id
of a payload or body schema. Each signed artifact has exactly one id,
and a request and its response are two artifacts with two ids. Where an
artifact carries a `schema` member, it equals the wrapper id. A verifier
takes `schema_id` from its verification context, meaning the artifact
type it expects at that call site. It never reads `schema_id` from a
member of the artifact being verified. A signature over one artifact
type therefore never verifies as another.

`canonical_body` is the RFC 8785 canonical JSON of the artifact's
signing body ({{canonical-json}}). A body that is signed together with
its signer is the object `{"body": <body>, "signer": <KeyId>}`.

The schema id is the only signature domain separation. No signing input
carries a domain prefix of its own. A signature that would cover a
digest of a Chio object covers the wrapper over that object's canonical
body instead. Domain strings inside hash and commitment inputs (digests,
identifiers, commitments) are not signature prefixes and are unaffected.

A verifier MUST refuse a message whose length is not 152 octets, or
whose first 24 octets differ from the prefix above, before any
cryptographic check. A signer signs no canonical body directly and no
text that a caller supplies. Changing either wrapper hash or the layout
requires a new prefix string.

Each registered schema id belongs to exactly one authority role, such
as receipt signing, capability issuance, or checkpoint signing, and
each key is enrolled for exactly one role. A role signer MUST refuse a
wrapper whose schema digest (octets 24 through 87) is not the digest of
a schema id of its role. A verifier resolves keys for the role that it
expects at the call site, and MUST refuse a key enrolled for another
role even when the signature is valid. `TODO(pq-code)`: the closed list
of authority roles, as fixed in the implementation.

Exempt formats, a closed list: JWS signing inputs ({{RFC7515}},
including local authorization server access tokens, other JWTs,
OpenID4VP request and response objects and SD-JWT) and DSSE
pre-authentication encoding. An external standard fixes their signing
bytes, so they do not use the wrapper. Every other signature does. The
message spaces are disjoint: a JWS signing input never contains a zero
octet, octet 23 of every wrapper is zero, and a DSSE pre-authentication
encoding opens with `DSSEv1` and a space. A key enrolled for an exempt
format MUST be refused for every wrapper schema id, and a key enrolled
for wrapper schema ids MUST be refused for every exempt format. A JWT
that Chio issues uses the JOSE encoding of {{RFC9964}}: `kty` is `AKP`,
`alg` is `ML-DSA-87`, and `kid` is the hexadecimal KeyId of the signing
key.

## Artifact Signing Inputs {#signing-input}

The projection is part of the protocol. Each signed artifact defines its
signing body and its schema id, and its signature covers the signing
wrapper ({{signing-wrapper}}) of that body under that id. Capability
tokens include their schema and exclude their signature. A receipt's
signing body holds the computed identifier and identity projection.
Delegation links, approvals, child receipts, and
checkpoints use their own body projections. Copying a signing rule from
one artifact to another is not valid. The relevant sections define the
exact bodies and schema ids.

A signed artifact carries no member that names a signature algorithm.
A strict decoder refuses an artifact that carries an `algorithm` member,
or any other member that names a scheme, before any verification.

## Trust Modes and Key Directory {#trust-modes}

A verifier uses exactly one of two trust modes:

Mode A, pinned role keys:
: The verifier's configuration lists, for each role that it checks,
  the KeyIds that it trusts. There is no key directory and no seal.
  Tests and single-node development use this mode. Mode A yields at
  most the `signature-verified` result ({{verification-results}}).

Mode B, pinned cold root:
: The verifier pins one SLH-DSA-SHA2-256s cold-root public key
  (`rpk1.`) and resolves every other key through the key directory.
  The `archive-verified` result requires mode B.

{{tab-key-structure}} lists the keys of a deployment in mode B.

| Key | Scheme | Signs |
|---|---|---|
| Cold root | SLH-DSA-SHA2-256s, held offline | Seal-key delegations, operator-key enrolments, and suite succession, and nothing else |
| Checkpoint-seal key | SLH-DSA-SHA2-256s | Seals of checkpoint heads ({{seals}}) |
| Release-seal key | SLH-DSA-SHA2-256s | Seals of release manifests |
| Operator key | ML-DSA-87 | Enrolment and rotation of leaf keys |
| Leaf keys | ML-DSA-87 | Receipts, capability tokens, checkpoints, TLS certificates, transport authentication, and every other role |
{: #tab-key-structure title="Keys of a Deployment"}

The cold root delegates each seal key with a closed, exact set of
scopes (schema ids). The cold root enrolls each operator key. An
operator key enrolls leaf keys; a leaf enrolment carries no seal. A
leaf key rotates with key authorizations from the old key and the new
key, with no seal and no operator co-signature; a lost leaf key is
replaced by recovery under the recovery quorum. A seal on a leaf enrolment would add nothing, because an attacker
who can forge ML-DSA-87 signatures can already forge them under
enrolled keys. Each enrolment names exactly one role and, for an
exempt-format key, exactly one exempt format. The cold-root statements
sign under `chio.seal.operator-enrolment.v1`,
`chio.seal.key-delegation.v1`, and `chio.suite-succession.v1`.

The key directory is an append-only key log: a sequence of signed
events (`Genesis`, `Rotate`, `AbortRotation`, `Retire`,
`Revoke`, `Suspend`, and `Recover`) whose heads are checkpoints sealed
as in {{seals}}. Recovery quorum signatures use `chio.key-log.event.v1`.
Key authorizations use `chio.key-log.key-authorization.v1`.

The unsigned Genesis body omits the log identifier. The verifier derives
that identifier from the body and checks the bootstrap key's out-of-log
enrolment under an independently pinned cold root for that log. Only then
can it accept the bootstrap authorization binding the log identifier and
the Genesis event body hash. The checkpoint operator MUST use a distinct
key. Genesis is the first leaf at tree size 1. Enrolment adds no leaf.

A verifier in mode B resolves a KeyId for role R at log
position P by replaying the directory to P. It returns the key only if
the key is enrolled for R and its status at P permits verification
({{key-status}}). This document does not define the event bodies.
`TODO(pq-code)`: event bodies, as fixed at the
implementation's body freeze.

## Seals {#seals}

A seal is an SLH-DSA-SHA2-256s signature ({{FIPS205}}; pure, empty
context, with a fresh `opt_rand` for each seal) over the subject's own
152-octet signing wrapper. It covers the same octets as the subject's
ML-DSA-87 signature. A seal has no separate body and no schema id of
its own. A sealed subject carries the subject with its ML-DSA-87
signature, the KeyId of the seal key, and the seal as an `rsig1.`
value. `TODO(pq-code)`: member names and placement for each stored
record.

Exactly three classes of subject carry a seal, and no other artifact is
sealed:

| Class | Sealed by | When |
|---|---|---|
| Checkpoint heads of the receipt log ({{checkpoints}}) and of the key log ({{trust-modes}}) | Checkpoint-seal key | About hourly, at clean shutdown, and on demand before an evidence export |
| Release manifests | Release-seal key, beside the release builder's ML-DSA-87 signature | Each release |
| Cold-root statements: operator enrolment, seal-key delegation, and suite succession | Cold root, whose signature is itself the seal | Each statement |
{: #tab-sealed-classes title="Sealed Subject Classes"}

In mode B, a sealed checkpoint or release manifest requires both a valid
ML-DSA-87 signature and a valid seal. A cold-root statement carries only its SLH-DSA-SHA2-256s
signature. A verifier MUST refuse a seal whose key is not delegated for
the subject's schema id, is not yet delegated at the subject's log
position, or is revoked.

A checkpoint grant and its revocation MUST each bind the same key-log
identifier as the trusted log and the checkpoint. The digest naming
the original delegation covers its wrapper including the log binding.
The grant position is inclusive and revocation exclusive. A release
grant or revocation MUST omit both the log identifier and the position.

A sealer:

1. takes its subject from an independent source: the local log store
   for a checkpoint head, and a human operator for a release manifest
   or an operator key;

2. MUST NOT seal a signed message that it received over a network;

3. MUST verify every seal that it produces before it releases the
   seal, because a fault during hash-based signing can disclose key
   material;

4. MUST NOT request deterministic SLH-DSA-SHA2-256s signing; every
   seal is hedged; and

5. for checkpoint heads, runs as a process separate from the kernel.
   Checkpoint issuance does not wait for the sealer.

{{security-suite}} states what the seal delivers and what it does not.

## Key Status and Revocation {#key-status}

These rules govern the status of a key in the key directory. They are
separate from the revocation of capability tokens ({{revocation}}).

1. A key's status is evaluated at the artifact's anchored position in
   the log, not at the time of verification. A key revocation carries a
   log position and denies artifacts anchored after that position.

2. An artifact that is proven under a sealed checkpoint head that
   precedes a revocation stays valid.

3. An unsealed `Revoke` or `Retire` event is provisional. The next
   sealed head confirms it or drops it. A verifier reports a
   provisional revocation as provisional. Until the next sealed head
   rules on it, a provisional revocation denies new artifacts under the
   key. A forged revocation is undone this way without re-use of a
   KeyId, which the key log forbids.

4. A `Suspend` event is signed by the ML-DSA-87 keys of the recovery
   quorum and is unsealed. It stops new signatures under the active key
   from being honored until a sealed `Recover` event. It is the
   emergency path for an active key that cannot otherwise be revoked.

5. An `AbortRotation` event is unsealed. It needs the signatures of
   both the active and the pending key, or of the recovery quorum.

6. No unsealed event reinstates a revoked key. Reinstatement is a new
   enrolment.

## Quorum Certificates {#quorum-certificates}

Where a decision needs the agreement of several key holders, Chio
collects independent signatures and does not aggregate them. A quorum
certificate authorizes one federation action. It holds exactly `t`
entries, where `t` is the roster threshold. Each entry is an ML-DSA-87
signature by a distinct roster member over the same signing wrapper
under `chio.quorum.authorization.v1`, and names its signer by
a roster member identifier distinct from the key identifier. Entries
are in strictly ascending member identifier order. A verifier MUST refuse
a certificate that holds more or fewer
than `t` entries, has a duplicate or out-of-order member identifier, names a
member that is not in the roster, or has an entry whose signature
does not verify under the key that the roster names for that member.
The signed body binds the roster digest, the key epoch, the domain, the
action digest, and the resource, so a certificate cannot be replayed
under another roster, epoch, or action. The signatures are
independent, so rogue-key attacks on aggregated signatures do not
apply. `TODO(pq-code)`: the authorization body members, as fixed at
the implementation's body freeze.

Member keys MUST be distinct. The action registry fixes both the
threshold and the roster size. The verifier MUST check both values and
independently verify all acceptances and the rotation certificate at the
successor position, including when the roster is cached.

Rosters, their chain in the key log, and the actions that quorum
certificates authorize are federation mechanisms, which are companion
work ({{related-work}}). Threshold approval ({{threshold-approval}})
also counts independent signatures, under its own schema ids.

## Verification Results {#verification-results}

A verifier reports one of two results, and never a bare success:

| Result | Meaning | Trust mode |
|---|---|---|
| `signature-verified` | The signature verifies over the expected wrapper and schema under a key trusted for the expected role. Its status permits verification at the anchored position. The archive conditions are incomplete. | A or B |
| `archive-verified` | All signature checks pass, and both the artifact inclusion proof and the sealed key history described below verify. | B |
{: #tab-verification-results title="Verification Results"}

Archive verification requires inclusion of the artifact hash in a sealed
log at or before its anchored position. Independently, a sealed key-log
head at or after that position MUST cover the retained history used to
determine signer status. Each seal MUST verify under a key delegated for
that scope. A provisional event MUST NOT decide an archive verdict.
A signature verdict that depends on provisional status MUST identify
the position after which that status is provisional.

An offline verifier of an evidence bundle MUST require
`archive-verified`. A checkpoint head presented for archive
verification without its seal yields at most `signature-verified`, so a
verifier that requires `archive-verified` detects a stripped seal.
`TODO(pq-code)`: the evidence-bundle format and the error code for
each failed condition.

## Sizes and Presentation {#sizes}

An ML-DSA-87 public key is 2592 octets, a signature is 4627 octets, and
a seal is 29792 octets. A receipt is about 6 KB, a capability token
with three delegation links is about 25 KB, and a sealed checkpoint
head is about 46 KB.

A capability token does not fit in an HTTP header. An HTTP surface that
presents tokens by reference takes the token once in a request body and
returns a random 32-octet handle. The service stores only a SHA-256 hash
of the handle, and the handle is valid only for the verified source of
the caller that presented the token: the mutual-TLS peer certificate, or
a proof of possession under the capability's subject key, or both. A
bearer token, API key, cookie or plain session never binds a handle.
A handle lives at most 900 seconds. It expires at the smaller of the
token's expiry and the configured lifetime. Operators may lower the lifetime
to as little as 30 seconds, but may not raise it.
A content hash of a token can identify the token, but it never
authorizes a call. A Chio sender proof is carried in a request body,
never in an HTTP header. The HTTP presentation surface is outside this
document; the native transport and the MCP binding defined here do not
use handles.

## Chio DIDs {#did-chio}

`did:chio` is the only DID method that Chio accepts or emits. A
`did:chio` identifier is `did:chio:` followed by a KeyId
({{key-id}}) as 64 lowercase hexadecimal characters. The `did:web`,
`did:key`, and `did:jwk` methods are not accepted as inputs.

Resolution is local and self-certifying. It does not perform an online
trust lookup. The DID names a KeyId, and the key octets come from the
three sources of {{key-id}}. The key method identifier is the DID plus
`#key-1`. Its public key is a JSON Web Key with `kty` `AKP` and `alg`
`ML-DSA-87` ({{RFC9964}}). `TODO(pq-code)`: the verification method
type name. Authentication and assertion references identify that
method. A resolving environment can attach service endpoints, such as
a receipt-log URL. Knowing the DID does not establish permission to
issue capabilities or sign receipts for an operator.

# Capability Tokens {#capabilities}

A capability token is an issuer-signed grant to a subject key for a
bounded time. The issuer's trust relationship, the grant's scope, local
policy, and the runtime's enforcement profile jointly determine whether
the kernel can dispatch a request.

## Capability Structure {#capability-structure}

| Field | Type | Presence |
|---|---|---|
| `schema` | `chio.capability.v1` string | Always |
| `id` | String | Always |
| `issuer`, `subject` | KeyIds ({{key-id}}) | Always |
| `scope` | Scope object | Always |
| `issued_at`, `expires_at` | Unsigned 64-bit Unix seconds | Always |
| `delegation_chain` | Array of links | When nonempty |
| `aggregate_invocation_budget` | Budget object | When present |
| `caveats` | Array | When nonempty |
| `scope_attenuations` | Array | When nonempty |
| `attenuation_proof` | Proof object | When present |
| `budget_share_bps` | Unsigned 16-bit integer | When present |
| `signature` | `sig1.` signature ({{key-encoding}}) | Always |
{: #tab-capability-fields title="Capability Token Fields"}

The signing input is one flattened object containing every typed member
above except `signature`, with the same omission rules.
The `schema` member equals `chio.capability.v1`. A token that omits it
or carries another value fails validation. The signature covers the
signing wrapper ({{signing-wrapper}}) of the canonical JSON of that
object under `chio.capability.v1`. The issuer MUST reject a signing
operation whose actual key has a KeyId other than `issuer`.
{{example-capability}} gives exact generated bytes.

Verification uses only this signing body. A signature over the token
without the `schema` member does not verify.

## Scope and Grants {#scope-and-grants}

A scope has `grants` (tool grants), `resource_grants`, and `prompt_grants`.
Each array defaults to empty and is omitted when empty. An empty scope
is `{}`. Operations are `invoke`, `read_result`, `read`, `subscribe`,
`get`, and `delegate`. An operation name is not proof that a runtime
implements an enforcement point for it.

### Tool Grants {#tool-grants}

A tool grant requires `server_id`, `tool_name`, and `operations`.
`constraints` is omitted when empty. `max_invocations`,
`max_cost_per_invocation`, `max_total_cost`, and `dpop_required` are
included when present. {{budgets}} defines the ceilings.

A grant matches an invocation when the server and tool each equal the
request value or the literal `*`, the operations contain `invoke`, and
all argument constraints match. Tool names have no prefix-glob rule.
Matches are ordered by server exactness, tool exactness, then constraint
count, each descending; ties keep the original grant index. A constraint
evaluation error on a target-matching grant aborts resolution rather
than allowing a less specific grant to hide that error. The portable
tool profile selects the first match. The hosted kernel can try matched
grants in order through governance, policy, runtime, and budget admission.

### Resource Grants {#resource-grants}

A resource grant requires `uri_pattern` and `operations`. Resource
reading checks `read`; subscription checks `subscribe`. Patterns use
raw-string equality, `*` for all values, or a trailing `*` for a prefix.
No URI normalization is implied by that comparison.

### Prompt Grants {#prompt-grants}

A prompt grant requires `prompt_name` and `operations`. Prompt retrieval
checks `get` using the same exact, universal, or trailing-prefix pattern
rules. Resource and prompt matching are outside the portable tool-only
profile.

## Constraints {#constraints}

Constraints use `{"type":name,"value":payload}` with case-sensitive
snake_case names. A unit constraint omits `value`. Unknown variants or
unknown members of the constraint object fail parsing. The portable
argument profile evaluates these constraints:

* `path_prefix` (string): identify path-like string leaves, normalize
  slash and reverse-solidus separators, remove empty and `.` segments,
  resolve `..` without escaping the root, and require matching absolute
  or relative form and the stated segment prefix for every candidate.
* `domain_exact` and `domain_glob` (strings): extract host-like values
  from string leaves, remove scheme, user information, port, path,
  query, and fragment, trim dots, and lowercase. Exact compares hosts;
  the glob's `*` matches any run including dots. At least one candidate
  is needed, and every candidate has to match.
* `max_length` (non-negative integer): limit the UTF-8 byte count of
  each argument string leaf.
* `max_args_size` (non-negative integer): limit the bytes in compact
  JSON of the entire arguments value, rather than its canonical form.
* `custom` (two-string array): require a recursively found object
  member whose name and string value match. Reserved delivery and
  recovery spellings are errors, not custom predicates. They are
  `output_digest_sha256`, `require_finding_purchase`,
  `require_finding_recovery`, `recovery_of_receipt_id`, and
  `recovery_of_capability_id`.
* `audience_allowlist` (string array): check members named `recipient`,
  `recipients`, `audience`, `to`, `channel`, or `channels`, ignoring
  case in the names. If present, each value must contain at least one
  string and contain only strings or recursively nested arrays. Every
  string value is allowlisted, including an empty string only when
  explicitly allowlisted. Absent audience members pass.
* `memory_store_allowlist` (string array): the same rule for `store`,
  `memory_store`, `collection`, and `namespace`.

Path candidates have a case-insensitive key containing `path` or equal
to `file`, `filepath`, `dir`, `directory`, `root`, or `cwd`; path-like
values without `://` are also candidates when they begin with `/`, `./`,
`../`, or `~/`, or contain a path separator. A missing path candidate
does not match. Host candidates are `localhost` or strings containing a
dot with only ASCII alphanumerics, dots, and hyphens after extraction.

Governed constraints are defined in {{intent-constraints}}. Other
constraint families require an explicitly supported runtime profile.
When constraint evaluation encounters an unsupported constraint, the
portable kernel MUST fail grant resolution.
A marker that a hosted matcher defers to a guard is not evidence that
the guard enforced it. {{implementation-status}} identifies that
profile boundary.

## Sender Constraint {#sender-constraint}

The Chio invocation proof object below is distinct from the hosted HTTP
DPoP proof. The native `tool_call_request` has no field carrying it; the
ordinary session bridge supplies no invocation proof. The hosted HTTP
edge accepts no DPoP sender proof ({{hosted-admission}}). A grant requiring invocation-level DPoP therefore needs
a surface that carries the object; neither transport silently supplies it.


When any matching tool grant has `dpop_required: true`, the hosted
kernel requires a valid proof before invocation. The native proof is
`{body,signature}`. Its body has `schema` (`chio.dpop_proof.v1`),
`replay_authority`, `capability_id`, `tool_server`, `tool_name`,
`action_hash`, `nonce`, `issued_at` (Unix seconds), and `agent_key_id`,
the KeyId of the subject key ({{key-id}}).
`replay_authority` names the durable replay domain the verifier selects
independently of the proof: `destination_store_uuid`,
`dpop_authority_id`, `expectation_id`, `proof_ttl_secs`, and
`max_clock_skew_secs`. All members are required. The subject signs the
signing wrapper ({{signing-wrapper}}) of the canonical JSON of that body
under `chio.dpop_proof.v1`. `action_hash` hashes canonical
arguments only. This is capability/action proof of possession; it is
distinct from the HTTP-method and URI JWT binding in {{RFC9449}}. A
surface that carries this proof carries it in the request body, never
in an HTTP header ({{sizes}}).

The kernel checks schema, that `replay_authority` equals its activated
authority, that `agent_key_id` equals the token's `subject`,
capability/server/tool/action bindings, freshness, the signature under
the subject key, and durable nonce replay state. Freshness uses the
authority's `proof_ttl_secs` and `max_clock_skew_secs`; the expiration
comparison is inclusive. The nonce's replay identity is
`(nonce, capability_id)` within that authority and is retained through
its signed expiry. Preview and dispatch revalidation can be stateless;
dispatch credential acquisition claims the nonce in durable custody. A
kernel with no activated replay authority refuses every required proof.

## Delegation {#delegation}

A delegation link requires `capability_id`, `delegator` and `delegatee`
(both KeyIds), `timestamp`, `scope_hash` ({{chain-binding}}), and `signature`. It
includes `attenuations` when nonempty, and `aggregate_budget` and
`cumulative_approval` when present. The delegator signs the signing
wrapper ({{signing-wrapper}}) of the canonical JSON of those typed
fields except `signature` under `chio.delegation-link.v1`; the link has
no schema member. The signer's KeyId has to equal `delegator`.

A chain verifier checks each link's signature and `scope_hash` presence,
adjacent key connectivity, nondecreasing timestamps, and final delegatee
equal to the token subject.
A configured maximum depth is also enforced. A portable verifier has no
universal default depth limit. The hosted kernel additionally validates
stored parent snapshots, delegator authority, validity windows, expiry
narrowing, and delegation permissions. It checks revocation for the
token and every named ancestor.

## Attenuation {#attenuation}

Signed attenuation arrays use internally tagged objects. Members below
are beside `type`, rather than nested inside a `value` member:

| `type` | Additional required members |
|---|---|
| `remove_tool` | `server_id`, `tool_name` |
| `remove_operation` | `server_id`, `tool_name`, `operation` |
| `add_constraint` | `server_id`, `tool_name`, `constraint` |
| `reduce_budget` | `server_id`, `tool_name`, `max_invocations` (unsigned 32-bit integer) |
| `shorten_expiry` | `new_expires_at` (unsigned 64-bit integer) |
| `reduce_cost_per_invocation` | `server_id`, `tool_name`, `max_cost_per_invocation` (monetary amount) |
| `reduce_total_cost` | `server_id`, `tool_name`, `max_total_cost` (monetary amount) |
{: #tab-attenuation-variants title="Signed Attenuation Variants"}

Target names are strings; `operation`, `constraint`, and monetary
amounts use the types defined above. Unknown variants fail parsing.
The compatibility decoder can discard unknown variant members, which
therefore supply no authenticated authority.

A cumulative-approval constraint in a child scope MUST preserve the
parent's approval-budget identifier, epoch, currency, and canonically
equal root binding, or have both root bindings absent. Its threshold
MUST NOT exceed the parent's threshold. A child MUST NOT introduce a
cumulative-approval marker absent from its covering parent grant.


Every child grant fits a parent grant of the same kind. For tools, the
parent covers the child server and tool, child operations are contained,
parent constraints remain present, invocation and monetary caps remain
or narrow, and `dpop_required: true` remains true. Monetary caps preserve
currency. Constraint preservation uses equality except the supported
cumulative-approval narrowing rule in {{governed-transactions}}.
Resource and prompt narrowing use their pattern-coverage rules. Delegating
authority additionally requires a covering parent grant with `delegate`.

The attenuation proof uses camelCase members `parentScopeHash`,
`childScopeHash`, and `normalizedSubsetProof`. The witness contains
`normalizedParentScope` and `normalizedChildScope` (JSON strings),
`subsetRelations` and `restrictedPredicates` when nonempty, and
`aggregateBudget` and `cumulativeApproval` when present. A relation has
`grantKind`, `childIndex`, `parentIndex`, and boolean `subset`.
Scope hashes are SHA-256 of the canonical typed scope bytes. Array order
is preserved; normalization does not sort grants or operations.

The verifier hashes the supplied scope strings, parses both scopes, and
recomputes actual grant subset relationships. It rejects a false declared
subset relation, child-hash mismatch, or a widened actual scope. Relation
indices and textual restricted-predicate descriptions are not independent
authorization evidence. The token's `scope_attenuations` is signed but
does not substitute for recomputing the subset. Canonical serialization
omits an absent or empty list. A verifier MUST NOT discard a nonempty list.

Portable authorization MUST reject a nonempty top-level list. Full kernel
authorization MUST also reject it unless every operation is enforced
against the authenticated parent and child and that enforcement has
passed independent review. Reject before granting authority or performing
effects, including on cache hits and resumed operations. This applies to
direct and delegated tokens. Checking only a signed link or a scope
witness cannot establish a requested change to token expiry. Nonempty
caveats fail closed in this version. This document defines no caveat evaluator.

## Chain Binding {#chain-binding}

Every delegation link MUST carry `scope_hash`, the canonical hash of the
scope that the delegator authorized at that hop. The link signature
covers it, binding that scope to the delegator's key. A verifier MUST
reject a delegation chain in which any link omits `scope_hash`. This
applies to every delegated token, including a plain chain that carries
no attenuation proof, no `scope_attenuations`, and no budget share.

A proof, nonempty `scope_attenuations`, or a budget share additionally
binds the attenuation proof to that lineage. The verifier MUST require
an attenuation proof and an issuer-resolved trust-root scope hash for
such a token. For an empty chain, the proof's parent hash equals that
root hash. For a delegated token, the last link's hash equals the
proof's parent hash and the first link's hash equals the root hash. This
proof-bearing profile accepts at most one link. Aggregate and cumulative
profiles impose their own authenticated root-snapshot checks.

~~~ aasvg
Root scope hash             Parent scope hash       Child scope hash
      |                            |                      |
      +---- signed link ----------+---- subset proof ----+
      |                            |                      |
 trusted root                 delegating key          subject key
~~~
{: #fig-delegation title="One-Hop Scope-Bound Delegation"}

Open issue: multi-hop across independent keys. The one-link limit is a
restriction of this profile, flagged here rather than resolved. A
proof-bearing token with two or more delegation links fails the
chain-binding step of {{capability-verification}}, and the verifier
resolves a single trust-root scope hash from the token issuer. Authority
that passes through more than one delegating key, such as keys held by
independent operators, therefore cannot be carried as a scope-bound
chain. Lifting the limit needs per-hop child-scope witnesses, a set of
partner keys distinct from the issuing authority's keys, and a
chain-binding resolver at each receiving boundary. This document does
not specify them.

## Verification {#capability-verification}

Portable full verification checks, in order: peer profile validity;
issuer trust; optional-feature negotiation; schema and signature; time; supplied direct-root
capability, if present; aggregate and cumulative budget bindings; chain shape; chain
binding; and sibling-share admission. Time is valid exactly when
`issued_at <= now < expires_at`, with no capability clock-skew allowance.
The chain-binding step rejects a proof-bearing token with more than one
delegation link; see the open issue in {{chain-binding}}.

Issuer trust means that `issuer` resolves to a key trusted for the
capability-issuance role ({{signing-wrapper}}, {{trust-modes}}). A
successful signature check yields the `signature-verified` result
({{verification-results}}).

Failures deny admission. They distinguish untrusted issuer, invalid
signature, not-yet-valid, expired,
attenuation violation, and budget split rejection. Some schema or proof
errors occur inside signature reconstruction and surface as internal
verification failures. The wire mapping is specified in {{errors}}.

Hosted admission adds token/ancestor revocation, stored delegation
lineage, exact subject binding (`agent_id` equals the subject KeyId;
`TODO(pq-code)`: confirm the session agent identifier form), scope resolution, proof of possession, governance, guards,
runtime and budget admission, credential reservation, and immediate
dispatch revalidation. Checks can repeat across that boundary. A token
verified earlier is not exempt from later revocation or changed state.

## Feature Negotiation {#feature-negotiation}

A capability-feature profile is
`{"schema":"chio.capabilities.v1","features":{"name":true}}`.
`schema` defaults to this value on parsing and is always serialized; an
empty `features` map is omitted. Unknown envelope members are rejected.
Feature names contain 1 to 96 ASCII bytes from `[a-z0-9_.-]`; values are
booleans. The flags relevant here are `delegation_chain_binding`,
`aggregate_invocation_budget`, `cumulative_approval_budget`, and
`threshold_governed_approvals`. Other defined flags describe companion
profiles and do not establish support for this document's checks.

The intersection of two valid profiles contains true only when both
sides declare true, false when either explicitly declares false, and
omits a flag declared true by only one side. The chain-binding rule's
absent-flag compatibility default still applies to that intersection.


Optional-feature negotiation can gate chain binding, aggregate invocation
budgets, cumulative approval, and threshold approval. An absent chain-
binding flag defaults to enabled; explicitly disabling it rejects tokens
that require it. A feature flag describes supported validation behavior,
not permission to skip a constraint whose evaluation is unsupported. The
reference local kernel configures this profile locally; the separately
specified federation handshake carries signed capability negotiation and
a pinned intersection. MCP initialization advertises its own transport
features, not the complete `chio.capabilities.v1` negotiation object.

# Receipts {#receipts}

A receipt binds a kernel's signing key, named by its KeyId, to a
recorded outcome. Its signature permits
a verifier to detect changes to the signed record. The verifier separately
decides whether to trust that key and what authority the recorded boundary
supports. A trace of an observed call does not establish that the kernel
authorized that call.

## Receipt Structure {#receipt-structure}

The receipt is one JSON object. It has no top-level `schema` member.
`chio.receipt.v1` names the artifact and signing projection, rather than a
field to insert into the wire object. All names below are case-sensitive.

| Field | Type | Presence |
|---|---|---|
| `id` | Lowercase SHA-256 hex string | Always |
| `timestamp` | Unsigned 64-bit Unix seconds | Always |
| `capability_id` | String | Always |
| `tool_server`, `tool_name` | Strings | Always |
| `action` | Action object | Always |
| `receipt_kind` | Kind string | Always |
| `boundary_class` | Boundary string | Always |
| `tool_origin` | Origin string | Always |
| `redaction_mode` | Redaction string | Always |
| `decision` | Decision object | Mediated kind |
| `observation_outcome` | Outcome string | Other kinds |
| `content_hash` | SHA-256 hex string | Always |
| `policy_hash` | Policy identifier string | Always |
| `actor_chain` | Array of actor objects | When nonempty |
| `evidence` | Array of guard evidence | When nonempty |
| `trust_level` | Trust string | Always |
| `metadata` | JSON value | When present |
| `tenant_id` | String | When present |
| `signer` | KeyId ({{key-id}}) | Always |
| `signature` | `sig1.` signature ({{key-encoding}}) | Always |
{: #tab-receipt-fields title="Receipt Fields"}

The action has `parameters` (any JSON value) and `parameter_hash`.
The latter is lowercase hexadecimal SHA-256 of the canonical parameters.
An actor has `actor_id` and, when supplied, `actor_kind`. Guard evidence
has `guard_name`, `verdict` (boolean), and, when supplied, `details`.
`policy_hash` identifies the evaluated policy; a symbolic policy identifier
is also representable, so this field is not necessarily a SHA-256 digest.

`tool_origin` is `caller_executed`, `host_executed_provider_reported`, or
`host_executed_unmediated`. `redaction_mode` is `none`, `summary`, or
`redacted`. The origin describes the execution path; it does not change
the boundary's authority. Redaction describes the producer's representation
of the record, not permission to modify an already signed receipt.

## Receipt Kinds and Boundaries {#receipt-kinds}

The kernel or other producer MUST check the following coherence rules
before signing. A receipt verifier MUST reject a record that violates them.

| Kind | Boundary | Trust | Outcome member |
|---|---|---|---|
| `mediated_decision` | `prevent` | `mediated` | `decision` |
| `trace_observation` | `detect_only` | `verified` | `observation_outcome` |
| `advisory_evaluation` | `advisory_only` | `advisory` | `observation_outcome` |
{: #tab-receipt-kinds title="Receipt Coherence"}

A mediated receipt carries a decision and no observation outcome. A
non-mediated receipt carries an observation outcome and no decision.
Observation outcomes are `observed`, `evaluated`, and `dropped`.
`cannot_see` is not a signable receipt boundary in this version.
The word `verified` in a trust label describes the observation class; it
does not prove preventive enforcement.

## Decisions {#decisions}

Decisions are JSON objects tagged by `verdict`:

* `allow`: no additional members.
* `deny`: `reason` and `guard`, both strings.
* `cancelled`: `reason`, a string.
* `incomplete`: `reason`, a string.

An allow decision establishes authorization only inside a coherent
`mediated_decision` receipt, under a trusted kernel key. Denied, canceled,
and incomplete outcomes do not authorize the call. An incomplete outcome
preserves uncertainty about execution; it is not a statement that nothing
happened. An observation or advisory receipt never substitutes for an
allow decision at a preventive boundary.

## Content Binding {#content-hash}

For a mediated value result, the kernel hashes canonical JSON of the
evaluated output. For an ordinary, non-redacted call with no output, it
hashes the four UTF-8 bytes `null`. For a stream, it first hashes each chunk's canonical data;
then it hashes the concatenation of those lowercase hexadecimal digests,
in chunk order, without separators. The concatenated values are ASCII
hexadecimal strings, not raw 32-octet digests. Stream metadata records
chunk hashes, count, and canonical byte count. A delivery-mismatch denial
uses the distinct redacted commitment
`H(UTF8("chio.delivery-mismatch.redacted.v1") || 0x00 || ASCII(expected_digest))`
and omits public stream metadata. A verifier MUST select that producer
profile before comparing the content binding.

When the kernel holds the evaluated output, it MUST recompute its content
hash before signing. A pre-filled hash that does not match is rejected.
A trusted-body relay can sign a record supplied by a trusted producer
when it does not hold that output. That seam preserves producer trust;
it does not provide an independent check of the content.

Different observation producers can bind different content preimages.
A verifier therefore needs the producer's content profile and the actual
content to check `content_hash`; the signature alone does not perform
this check.

## Receipt Identifier {#receipt-identifier}

Let `J(x)` be the canonical JSON UTF-8 encoding in {{canonical-json}} and
let `H(x)` be lowercase hexadecimal SHA-256. Construct the identity
projection `I` from all typed receipt fields except `id` and
`signature`. Preserve the omission rules of {{receipt-structure}}.
The identifier is:

~~~
id = H(J(I))
~~~

Thus the signer, decision, content binding, action, evidence,
attribution, metadata, and tenant are bound into the identifier. Field
order in an incoming JSON object does not affect it. Unknown members
discarded by a typed parser are outside this projection; consumers cannot
infer that such members were authenticated. Extensions that change the
projection need a separately defined profile.

A receipt carries no selective-disclosure member. A holder may present
full signed receipts together with a statement that the holder signs,
bound to a verifier nonce and audience. Such a presentation reveals
every carried receipt whole. This document does not define the
presentation format ({{related-work}}). `TODO(pq-code)`: confirm the
signing body at the implementation's body freeze.

## Signing {#receipt-signing}

Preparation proceeds in order: validate semantic coherence; bind the
signing nonce if the pre-binding identifier is nonempty; compute the
content-addressed identifier; then sign the signing body below. The
nonce is the trimmed pre-binding identifier. It is placed in
`metadata.chio_receipt_signing_nonce`, replacing an existing value.
Absent metadata becomes an object. Non-object metadata is preserved
under `original_metadata` before the nonce is inserted. An empty
pre-binding identifier does not insert a nonce. A verifier cannot assume
every receipt carries one.

The signing body is exactly the canonical UTF-8 encoding of:

~~~
{"id": <computed identifier>, "body": <projection B>}
~~~

`B` is the identity projection `I`. The angle-bracket notation describes a
projection, not a JSON example. The kernel MUST reject a signing
operation whose actual key has a KeyId other than `signer`. The
signature is an ML-DSA-87 signature ({{signature-suites}}) over the
signing wrapper ({{signing-wrapper}}) of that body under
`chio.receipt.v1`, not over the wire envelope or the identity
projection by itself. {{examples}} contains a generated receipt, its
exact signing body, and its signing wrapper.

## Receipt Lineage {#receipt-lineage}

An ordinary receipt has no top-level DAG ordinal, parent set, or hybrid
logical clock. A governed call carries pairwise continuation information
inside signed metadata, as specified in {{call-chain-continuation}}.
A separate lineage statement can connect parent and child receipts.
Multiple verified statements can describe multiple parents; this does
not make generic receipt signature verification a DAG validator.

The lineage statement uses camelCase names. Its signed body contains
`schema` (`chio.receipt_lineage_statement.v1`), `id`, `parentReceiptId`,
`childReceiptId`, `parentRequestId`, `childRequestId`,
`parentSessionAnchor`, `childSessionAnchor`, `relationKind`,
`evidenceClass`, `issuedAt`, and `kernelKey`, the KeyId of the signing
kernel key; `continuationTokenId` is included when present.
`TODO(pq-code)`: confirm the member name of the signer KeyId. The session-anchor reference and governed
continuation are defined in {{call-chain-continuation}}. Relations in
this document are `local_child` and `continued`. The signature covers
the signing wrapper ({{signing-wrapper}}) of the canonical body,
including its identifier, under `chio.receipt_lineage_statement.v1`; it
does not use the ordinary receipt signing body or nonce rule. A lineage
statement verifier checks the schema and signature. The endpoints'
authenticity, authority, and relationship need separate verification.

A parent-set hash helper hashes canonical JSON of a sorted, deduplicated
array of receipt identifier strings. That helper does not bind a chain
identifier or enforce DAG topology. This document defines no common
top-level multi-parent receipt envelope and makes no acyclicity or
child-ordinal claim for ordinary receipt verification.

## Child Receipts {#child-receipts}

A child operation can end without being a mediated tool decision. Its
receipt carries `id`, `session_id`, `parent_request_id`, `request_id`,
`operation_kind`, `timestamp`, `terminal_state`, `outcome_hash`,
`policy_hash`, `signer` (a KeyId), and `signature`. `metadata` uses the
ordinary presence rules. `TODO(pq-code)`: confirm the child receipt
signer member name. Its identifier is a producer-assigned
string, not the content address of {{receipt-identifier}}.

Operation kinds are `tool_call`, `create_message`, `create_elicitation`,
`list_roots`, `list_resources`, `read_resource`,
`list_resource_templates`, `list_prompts`, `get_prompt`, `complete`,
`list_capabilities`, and `heartbeat`. The `terminal_state` is tagged by
`state`: `completed`, `cancelled` with a string `reason`, or `incomplete`
with a string `reason`.

The child signature covers the signing wrapper ({{signing-wrapper}}) of
the canonical JSON of its body, including `id` and excluding
`signature`, under `chio.child-request-receipt.v1`. It has no
ordinary receipt signing body or signing nonce. A successful child
outcome hashes canonical JSON of `{"outcome":"result","result":value}`;
an error hashes `{"outcome":"error","message":text}`. An ordinary
operation error can be a completed child operation. Child completion
therefore does not mean that its result succeeded or was authorized. A
child verifier MUST verify the canonical child body under the key that
`signer` names, and a consumer accepting it as evidence MUST resolve
that KeyId to a key trusted for the receipt-signing role. It
MUST NOT apply the ordinary receipt content-addressed identifier or
signing body to a child receipt. Signature verification does not
recompute `outcome_hash`.

## Verification {#receipt-verification}

An ordinary receipt verifier follows this procedure; child receipts use
the distinct preimage and checks in {{child-receipts}}:

1. Parse the typed fields and apply the kind, boundary, decision, and
   trust coherence rules in {{receipt-kinds}}.
2. Reconstruct `I`, recompute `H(J(I))`, and reject a different `id`.
3. Resolve `signer` to a key trusted for the receipt-signing role: a
   key pinned for that role (trust mode A) or a key enrolled for that
   role in the key directory at the receipt's anchored position (trust
   mode B) ({{trust-modes}}, {{key-status}}). A key found only in an
   unsigned `keys` side table names octets but grants no trust
   ({{key-id}}). A self-consistent record signed by an untrusted key
   is not accepted as evidence of that verifier's kernel.
4. Reconstruct the signing body and its signing wrapper under
   `chio.receipt.v1`, and verify the ML-DSA-87 signature under the
   resolved key. Success yields `signature-verified`
   ({{verification-results}}). A verifier in trust mode B that also
   meets the archive conditions of {{tab-verification-results}}, through
   a sealed checkpoint head ({{checkpoints}}), reports
   `archive-verified`.
5. If checking action integrity, recompute `parameter_hash` from
   `action.parameters`. If checking content integrity, obtain the output
   and its producer profile, then recompute its content binding.
6. Evaluate the policy identity, time, tenant, attribution, and any
   lineage evidence against the verifier's own application policy.

Signature verification supplies steps 1 through 4. The binding
verification profile additionally checks parameter integrity. Freshness, external content, and the operational meaning of
metadata remain separate checks. A field named `trust_level` or
`evidenceClass` never replaces those checks.

# Budgets and Metering {#budgets}

Budgets mediate admission and reserve accounting headroom before dispatch.
They do not, by themselves, establish the amount an external service billed
or stop a provider from reporting more than the reserved exposure. A
verifier distinguishes an authorization ceiling, a durable reservation,
realized accounting, and an external charge.

## Monetary Amounts {#monetary-amounts}

A monetary amount is exactly `{"units":integer,"currency":string}`.
`units` is an unsigned 64-bit integer in minor units; zero is representable.
`currency` denotes an ISO 4217 currency {{ISO4217}}, such as USD with cents
or JPY with yen. The wire type rejects unknown members. The typed grant
path does not independently validate ISO spelling or the equality of
per-call and total currencies. Delegation narrowing does compare currency
strings and rejects a changed currency.

A monetary-amount producer MUST include both members and encode units
as an integer from 0 through 18446744073709551615. A typed monetary-amount
decoder MUST reject missing members, unknown members, a non-integer
units value, or a units value outside that range. The JSON-schema
profile additionally requires a nonempty currency string. The typed
grant path does not enforce that string's ISO spelling or compare the
per-call denomination with the total denomination; deployments that
require those properties apply a separate currency policy.

Budget-store additions MUST fail on integer overflow rather than wrap.
A store whose integer range is narrower MUST reject values outside
that range. The reference SQLite store supports nonnegative values
through 9223372036854775807. These budget-store rules do not describe
the saturating totals in auxiliary metering records.

## Grant Ceilings {#grant-ceilings}

A tool grant can carry `max_invocations` (unsigned 32-bit integer),
`max_cost_per_invocation` (monetary amount), and `max_total_cost`
(monetary amount). Each is independently omitted when absent.

A store enforcing a grant's invocation and monetary ceilings MUST
authorize an admission only when every applicable check succeeds:

* The grant's reserved plus captured invocation count is less than
  max_invocations. A maximum of zero admits no invocation.
* Requested exposure is no greater than max_cost_per_invocation.
* Existing exposed units plus realized spend plus requested exposure
  is no greater than max_total_cost.

An absent ceiling contributes no check. Equality is permitted for the
monetary checks. The kernel requests max_cost_per_invocation.units as
exposure, or zero when that ceiling is absent. It does not compute
exposure from a realized cost. Therefore max_total_cost alone does not
advance monetary accounting and is not an enforced standalone spending
ceiling.

An admission in the durable monetary profile MUST have a positive
per-call exposure. A kernel enforcing that profile MUST deny financial
tool dispatch when no durable admission covers the selected grant.
An explicitly enabled development escape from that check does not
establish durable monetary enforcement.

Monetary rows are scoped to the capability identifier and grant index.
A delegated token does not automatically share its parent's monetary row.

## Budget Holds {#budget-holds}

The admission lifecycle is authorize exposure and reserve invocation
quotas, capture before dispatch, then reconcile measured spend.

~~~ aasvg
authorize              dispatch fence                  terminal
    |                        |                            |
    v                        v                            v
reserved ---------------- captured ---------------- reconciled
    |                                                     |
    +--- cancel/reverse                      unused exposure
    |                                            returns
    +--- reserved-hold expiry: exposure forfeited
~~~

For a positive monetary exposure, a hold store MUST reject reconciliation
unless the invocation is captured, the monetary state is exposed, the
supplied exposure equals the hold's remaining exposure, and realized
units do not exceed that exposure. Successful reconciliation removes
that exposure and adds realized units; the unused portion returns to
headroom. Realized units can be zero.

A hold store MUST reject a monetary release unless the release is
positive, does not exceed remaining exposure, the monetary state is
exposed, and the invocation remains authorized. It MUST reject reversal
unless the invocation remains authorized and the reversed amount is
the complete remaining exposure. Release and reversal therefore cannot
cross invocation capture. Cancellation of a captured admission before
dispatch is a separate operation.

For an explicitly caller-reserved hold that is still open and whose
reserved_until is at or before the reaper's time, the reaper MUST capture the invocation if
needed and realize the full remaining exposure. It does not refund an
abandoned reservation. This expiry rule applies to those reserved
holds, not every open inline hold. A zero-exposure invocation
reservation settles through capture alone.

On the measured-cost path, the kernel reconciles at no more than the
authorized exposure. A missing cost report on that path defaults to
the full exposure. If reported cost exceeds a positive exposure,
accounting closes at exposure and settlement_status is failed; the
financial reported amount can retain the larger cost and the call can
remain allowed. The receipt does not prove the external charge was
limited. In the reference path with no separate final cost authorization,
an adapter that explicitly declares that it does not measure realized
cost instead produces a provisional allow with cost_charged 0,
settlement_status pending, reversed hold lineage, and no minted nonce.
That path does not satisfy the authoritative-spend profile.

## Delegated Budget Shares {#budget-shares}

The signed token member budget_share_bps is an unsigned 16-bit value
from 0 through 10000, omitted when absent. A token verifier MUST reject
a value above 10000. A token carrying this member MUST also carry the
attenuation proof required by {{chain-binding}}.

For delegated-token sibling admission, the parent identifier is the
last delegation link's capability_id, the child identifier is the
token's id, and an absent share is treated as 10000. The registry MUST
reject an unknown parent, a changed share for an already admitted
child, or an existing sibling sum plus the proposed share greater than
the registered parent share. Re-admitting the same child and share is
idempotent. Each intermediate parent requires its own registration;
admitting a child does not automatically register it as a parent.

The registry compares parent and child shares on one basis-point
scale. It does not scale max_invocations, max_cost_per_invocation, or
max_total_cost, and the share alone does not establish a shared
monetary balance. The reference hosted implementation keeps this
registry in process-local memory. Hosted admissions use
reference-counted holder leases and release the child edge when its
last holder releases. A portable verify-only admission can remain in
that registry with no holder lease; this does not imply persistence
across restart.

## Aggregate Invocation Budgets {#aggregate-budgets}

The token's `aggregate_invocation_budget` is an object with `scope`
(`capability` or `delegation_family`), `max_invocations` (unsigned
32-bit integer), and `root_binding` when needed. Capability scope forbids
a root binding and delegation. Delegation-family scope requires one.
Neither this object nor its root body has an epoch member.

The signed root binding has `body` and `signature`. The body has:

* `schema`: `chio.aggregate-budget-root.v1`.
* `root_capability_id`, `root_capability_hash`, `root_scope_hash`:
  strings committing the root token and scope.
* `root_issuer`, `root_subject`: KeyIds ({{key-id}}).
* `max_invocations`: unsigned 32-bit integer.
* `root_expires_at`: unsigned 64-bit Unix seconds.



Let C(x) denote the typed canonical UTF-8 JSON bytes in
{{canonical-json}}, and H(x) denote SHA-256 rendered as 64 lowercase
hexadecimal characters without 0x. A domain string below is UTF-8
followed by one zero octet. Let R be the authenticated direct root
token, S = H(C(R.scope)), and N the family's max_invocations.

The root commitment projection is exactly:

    {
      "root_capability_id": R.id,
      "root_issuer": R.issuer,
      "root_subject": R.subject,
      "root_scope_hash": S,
      "root_issued_at": R.issued_at,
      "root_expires_at": R.expires_at,
      "aggregate_scope": "delegation_family",
      "max_invocations": N
    }

Here the expressions R.id and similar expressions denote copied
values, not JSON strings. root_capability_hash is:

    H("chio.aggregate-budget-root-commitment.v1" || 0x00 ||
      C(projection))

The binding body B is exactly the following projection:

    {
      "schema": "chio.aggregate-budget-root.v1",
      "root_capability_id": R.id,
      "root_capability_hash": the commitment hash above,
      "root_issuer": R.issuer,
      "root_subject": R.subject,
      "max_invocations": N,
      "root_expires_at": R.expires_at,
      "root_scope_hash": S
    }

The commitment's root_issued_at and aggregate_scope are not members of
B. A root-binding signer MUST use the key identified by B.root_issuer
and sign the signing wrapper ({{signing-wrapper}}) of C(B) under
`chio.aggregate-budget-root.v1`.

The signature is placed beside body. A verifier MUST reject an
unsupported body schema or a failed signature under the key that
B.root_issuer names. A verifier comparing the binding with
R MUST require equality of root_capability_id, root_capability_hash,
root_issuer, root_subject, max_invocations, root_expires_at, and
root_scope_hash with their recomputed root values.

For the complete binding E, including its signature, the descendant
marker digest is:

    H("chio.aggregate-budget-root-binding-digest.v1" || 0x00 || C(E))

The shared family-accounting owner is:

    H("chio.aggregate-budget-family-key.v1" || 0x00 || C(B))

The owner hashes the body, while the marker digest hashes the complete
binding. Neither the aggregate object nor B has an epoch member.

A capability-scoped aggregate object MUST omit root_binding and MUST
NOT authorize delegation. A delegation-family object MUST carry
root_binding, and its maximum MUST equal the binding body's maximum.
An implementation of this aggregate profile MUST reject family
delegation longer than one hop.

A family-descendant verifier MUST authenticate a direct root token
with an empty delegation chain and a trusted root issuer. It MUST
reject the descendant unless all of the following hold:

* The first link's capability_id equals the root id, its delegator
  equals the root subject, and its scope_hash equals the root scope
  hash.
* The first link timestamp is at least root.issued_at and less than
  root.expires_at; the child issued_at is at least the final link
  timestamp.
* The final delegatee equals the child's subject, the child's
  expiry is no later than the root expiry, and its scope passes
  delegable attenuation against the root scope.
* The child has delegation_family scope, the same maximum, and a
  root binding whose typed canonical JSON is identical to the
  root's binding.
* Every link carries aggregate_budget with the binding digest and
  maximum. When an attenuation witness is present, it carries the
  same marker as aggregateBudget.

An aggregate-feature verifier MUST reject aggregate evidence when
aggregate_invocation_budget was not negotiated. An enforcement path
without the required durable composite admission MUST reject the
aggregate request rather than infer enforcement from parsing.

Composite quota admission MUST check every participating quota before
writing any reservation. It MUST reject a changed stored maximum,
an exhausted reserved-plus-captured count, or a maximum of zero. Its
quota set MUST be strictly sorted by unique key and contain at most
eight entries. Capability aggregate quotas use the capability id as
owner under chio.aggregate-capability-invocation.v1; family quotas
use the derived family owner under chio.aggregate-family-invocation.v1.
Neither key has a grant index. Monetary rows remain per capability
and grant.

The reference portable evaluator rejects aggregate invocation
enforcement, and the ordinary capability issuance validator does not
issue this feature. The supplied v1 token JSON schema also lacks the
aggregate marker members in its closed delegation-link and witness
definitions. Passing that schema is therefore not acceptance evidence
for a family descendant described here. This schema limitation does
not remove the signed marker checks.

## Guarantee Levels {#guarantee-levels}

Guarantee identifiers and ranks are advisory_posthoc (0),
single_node_atomic (1), partition_escrowed (2), and ha_linearizable (3).
A guarantee-floor verifier MUST reject an unknown requested floor, a
missing budget-authority block, an unknown claimed level, or a claimed
level ranked below the requested floor.

A producer of budget execution metadata MUST obtain the guarantee
identifier from its accounting store. The reference local stores
return single_node_atomic; the remote trust-control accounting client
returns advisory_posthoc. The reference implementation does not
supply a store that returns partition_escrowed or ha_linearizable.
Recognizing those identifiers does not establish those backings.
Likewise, a single_node_atomic label by itself does not establish
durable storage or distributed accounting truth.

Hold authority can carry `authority_id`, `lease_id`, and `lease_epoch`.
A budget term is `authority_id:lease_epoch`. Local authority uses a
kernel-key identifier, lease `single-node`, and epoch 1. A durable serving
store checks its ownership fence within the transaction. An epoch on a
hold authority is distinct from an aggregate invocation budget.

## Authoritative Spend {#authoritative-spend}

An execution nonce has exactly the JSON-schema profile envelope
members nonce and signature. The body-only profile is
`chio.execution_nonce.v1`; the operation-owned profile is
`chio.operation_execution_nonce.v1` ({{operation-execution-nonces}}).
They share this nonce body and binding:

| Member | Type | Presence |
| --- | --- | --- |
| schema | chio.execution_nonce.v1 or chio.operation_execution_nonce.v1 | required |
| nonce_id | nonempty string | required |
| issued_at | integer from 0 through 9223372036854775807, Unix seconds | required |
| expires_at | integer in the same range, Unix seconds | required |
| bound_to | object in the following table | required |
| reserved_hold_id | nonempty string | omitted when absent |
| reserving_request_id | nonempty string | omitted when absent |

| bound_to member | Type | Presence |
| --- | --- | --- |
| subject_id | nonempty string | required |
| request_id | nonempty string | required |
| capability_id | nonempty string | required |
| tool_server | nonempty string | required |
| tool_name | nonempty string | required |
| parameter_hash | 64 lowercase hexadecimal SHA-256 characters | required |

For this JSON-schema profile, a receiver MUST reject missing required
members, unknown members at any of the three object levels, and
values outside the listed types and ranges. The reference typed
compatibility decoder represents the two timestamps as signed
64-bit integers, does not universally reject unknown members, and
defaults an omitted request_id to an empty string. Such decoding does
not establish schema-profile acceptance; normal execution verification
rejects an empty request_id.

A `chio.execution_nonce.v1` signer MUST sign the signing wrapper
({{signing-wrapper}}) of the typed canonical JSON of the complete nonce
body, including each optional body member that is present, under
`chio.execution_nonce.v1`. The signature is beside nonce,
not inside it. The kernel signs the nonce with an ML-DSA-87 key
enrolled for the role that owns `chio.execution_nonce.v1`
({{signing-wrapper}}), the Dispatch role. It is never the receipt key. Reference nonce identifiers are UUIDv7 strings and
the default lifetime is 30 seconds. Enforcement of this body-only
profile is an explicit runtime choice and is off by default.

A `chio.execution_nonce.v1` verifier for a presented tool-call request
MUST reject an unsupported schema, now greater than or equal to
expires_at, an empty request_id, a mismatch in any of the six binding
fields against the independently derived expected request, or an invalid
signature under the kernel key. Before accepting that execution, it
MUST reserve the nonce identifier exactly once in its replay store and
reject a replay or replay-store failure. The consumed marker remains
needed through the signed expiry.

Reconciliation by a caller-reserved `chio.execution_nonce.v1` nonce is
a distinct path. The reference implementation validates the nonce using
its own signed binding, then separately checks the presented arguments
hash, the named open hold, the hold's capability, and the reserved monetary
currency. It clamps realized units to remaining exposure and closes
the hold atomically. Consumption is attempted only after settlement;
a failure to write the consumed marker is nonfatal because the closed
hold rejects a second settlement. This path does not independently
derive a fresh caller subject, request, server, or tool binding.

A consumer recognizing chio.mediated_spend.v1 through the
authoritative-spend receipt predicate MUST reject the receipt unless
every following condition holds:

1. The receipt signature is valid under the key that its signer
   KeyId names, and that key belongs to the consumer's admitted kernel
   signer set.
2. receipt_kind is mediated_decision, boundary_class is prevent,
   trust_level is mediated, the decision is allow, and
   observation_outcome is absent.
3. metadata.budget_authority contains a nonempty hold_id and
   mediated_spend.profile equal to chio.mediated_spend.v1.
4. authorize.exposure_units is positive. terminal.disposition is
   reconciled and terminal.event_id is present.
5. execution_nonce_id equals the presented signed nonce's nonce_id.
   If that nonce has reserved_hold_id, it equals hold_id.
6. The nonce's capability_id, tool_server, tool_name, and
   parameter_hash equal the receipt's corresponding call fields.
7. The nonce signature over the signing wrapper of the complete nonce
   body under chio.execution_nonce.v1 verifies under a key that the
   same admitted kernel holds for the nonce-signing role.

This predicate does not independently check nonce subject_id,
request_id, schema, expiry, replay state, or the guarantee floor.
It also does not query a budget store or quorum and does not require
a budget_commit_index. Its terminal realized accounting amount is
terminal.realized_spend_units, which can differ from the reported
financial.cost_charged. Execution-time nonce verification and
guarantee-floor checking are separate checks; successful evaluation
of this predicate alone does not establish them.
This body-only signature predicate does not verify an operation-owned
nonce's signing context.

### Operation-Owned Execution Nonces {#operation-execution-nonces}

The `chio.operation_execution_nonce.v1` profile uses the same signed
nonce envelope. Its signer MUST sign the signing wrapper
({{signing-wrapper}}) under `chio.operation_execution_nonce.v1` of the
canonical JSON of an object with exactly these members:

| Member | Signed value |
| --- | --- |
| operation_id | Independently authenticated admission operation ID string. |
| nonce | Complete nonce body, including its chio.operation_execution_nonce.v1 schema and all present optional members. |

The operation ID is signing context; it is not an additional member of
the signed-nonce transport envelope. A verifier MUST reconstruct it from
the trusted admission binding, including the authenticated namespace,
capability artifact, request, policy, and effect class. The presented
nonce MUST NOT select or change that context. Changing the schema label
does not translate a signature between the two nonce profiles.

A verifier MUST require the operation profile's schema, a valid signature
under the independently trusted issuer, and all six request-binding
fields to match the independently derived expected request. It MUST
reject a negative issued_at, issuance after the trusted verification
time, expires_at less than or equal to issued_at, and a verification
time greater than or equal to expires_at. It MUST reject expires_at
above `floor(9007199254740991 / 1000)` Unix seconds. The reference
implementation bounds both the canonical signing context and serialized
reservation material to 16 KiB.

Fresh operation-owned issuance and capture MUST require this profile
and operation-owned durable nonce custody. Signature verification alone
does not reserve a nonce or authorize a dispatch. Historical verification
uses independently authenticated operation, request, issuer, and original
verification-time evidence; success does not renew execution authority.

The `chio.execution_nonce.v1` replay-store verifier MUST reject
`chio.operation_execution_nonce.v1` before consuming a replay marker.
Fresh operation-owned reservations and capture MUST reject
`chio.execution_nonce.v1`, even if its signature is valid and a separate
replay cache reports it unused.

## Metering Metadata {#metering}

The receipt's financial and budget_authority metadata are inside the
signed receipt projection. A producer of a financial block MUST include
the required fields below and omit an optional field that has no value.

| financial member | Type | Presence | Meaning |
| --- | --- | --- | --- |
| grant_index | unsigned 32-bit integer | required | Matching grant index. |
| cost_charged | unsigned 64-bit integer | required | Recorded financial amount; can exceed ledger-realized units on a reported overrun. |
| currency | string | required | Recorded denomination. A zero-exposure invocation reconciliation uses an empty string. |
| budget_remaining | unsigned 64-bit integer | required | Recorded remaining amount. Reconciled paths subtract committed units from the recorded total, saturating at zero; an exhaustion denial can record the total without reading current usage. |
| budget_total | unsigned 64-bit integer | required | Recorded grant ceiling or path-specific bounded envelope. The inline path uses the maximum u64 value when no total ceiling exists. |
| delegation_depth | unsigned 32-bit integer | required | Recorded delegation-chain depth. |
| root_budget_holder | string | required | Recorded holder identifier; inline receipts use the capability issuer KeyId. |
| settlement_status | string | required | not_applicable, pending, settled, or failed. |
| payment_reference | string | omitted when absent | Optional external reference; settlement rails are outside this document. |
| cost_breakdown | JSON value | omitted when absent | Optional itemized report. |
| oracle_evidence | object | omitted when absent | Optional conversion evidence; verification of that evidence is outside this section. |
| attempted_cost | unsigned 64-bit integer | omitted when absent | Attempted amount on a denial. |

A producer of a full hold-lineage budget_authority block MUST use the
member names and presence rules below. A label-only denial can carry
only guarantee_level, authority_profile, and metering_profile; that
reduced block does not satisfy the authoritative-spend profile.

In the full hold-lineage block, authority_profile is
`authoritative_hold_event`, metering_profile is
`max_cost_preauthorize_then_reconcile_actual`, and guarantee_level is
one of the identifiers in {{guarantee-levels}}.

| budget_authority member | Type | Presence in full block |
| --- | --- | --- |
| guarantee_level | string | required |
| authority_profile | string | required |
| metering_profile | string | required |
| hold_id | string | required |
| budget_term | string | omitted when absent |
| authority | object | omitted when absent |
| authorize | object | required |
| invocation_capture | object | omitted when absent |
| terminal | object | omitted when absent |
| execution_nonce_id | string | omitted when absent |
| mediated_spend | object containing profile | omitted when absent; profile is chio.mediated_spend.v1 when included |

| authority member | Type | Presence when authority is included |
| --- | --- | --- |
| authority_id | string | required |
| lease_id | string | required |
| lease_epoch | unsigned 64-bit integer | required |

| authorize member | Type | Presence |
| --- | --- | --- |
| exposure_units | unsigned 64-bit integer | required |
| committed_cost_units_after | unsigned 64-bit integer | required |
| event_id | string | omitted when absent |
| budget_commit_index | unsigned 64-bit integer | omitted when absent |

| terminal member | Type | Presence when terminal is included |
| --- | --- | --- |
| disposition | string | required; reference emitted values are reconciled, reversed, and cancelled_before_dispatch |
| exposure_units | unsigned 64-bit integer | required |
| realized_spend_units | unsigned 64-bit integer | required |
| committed_cost_units_after | unsigned 64-bit integer | required |
| event_id | string | omitted when absent |
| budget_commit_index | unsigned 64-bit integer | omitted when absent |

A successful invocation_capture object records invocation_count_after
and includes event_id and budget_commit_index when available. An
ambiguous-capture denial instead records event_id with
invocation_capture_ambiguous and admission_retained set to true.
These are distinct projections of capture state.

When a producer links a nonce to this block, it MUST include both
execution_nonce_id and mediated_spend.profile. Receipt consumers
distinguish reported financial amounts from the committed authorize,
capture, and terminal lineage. The typed financial and budget_authority
decoders do not universally reject unknown members; these metadata
blocks are not a strict unknown-member-rejection profile.

Auxiliary metering records can measure compute time, data volume, API
cost, warehouse queries, and custom dimensions. They are not automatically
attached to kernel receipts and do not substitute for the durable hold
contract in this section.

# Governed Transactions {#governed-transactions}

A governed transaction is a tool call that carries a declared intent: a
JSON object that names the call's target and purpose and can bound its
cost, name a seller, carry a price quote, and assert the call chain the
call belongs to. When a grant requires it, the call also carries an
approval, signed by one trusted approver or by a quorum of eligible
approvers. The kernel checks the intent against the call and the grant,
verifies the approval, classifies the asserted call chain, and records
the intent hash and its findings in the receipt.

A `tool_call_request` ({{native-messages}}) carries these objects in
four OPTIONAL members, each omitted when absent:

`governed_intent`:
: The intent ({{governed-intent}}).

`approval_token`:
: A single approval ({{approval-tokens}}).

`approval_tokens`:
: An array of 1 to 32 approval tokens that vote on a threshold
  proposal ({{threshold-approval}}). It is omitted when empty.

`threshold_approval_proposal`:
: The proposal that the tokens in `approval_tokens` vote on.

The MCP binding carries the same objects in `_meta`
({{hosted-tool-calls}}). An approval binds to the call's request
identifier: the `id` of a native `tool_call_request`, or
`_meta.chioRequestId` on the MCP binding.

An agent MUST NOT send both `approval_token` and a non-empty
`approval_tokens`. An agent that sends `threshold_approval_proposal`
MUST send a non-empty `approval_tokens`, and an agent that sends a
non-empty `approval_tokens` MUST send `threshold_approval_proposal`.
The kernel denies a call that breaks these rules.

## Applying the Checks {#governed-evaluation}

The kernel applies the checks in this section to a grant that matches
the call ({{capability-verification}}) when the grant carries any of the
constraints `governed_intent_required`, `require_approval_above`,
`seller_exact`, `minimum_runtime_assurance`, or `minimum_autonomy_tier`
({{constraints}}), or when the request carries any of the four members
above. When the checks apply, the kernel MUST deny a call that carries
no `governed_intent`.

The kernel runs the checks for each matching grant in turn, before it
runs the guards for that grant. It does not use a grant whose checks
fail, and it goes on to the next matching grant. If no matching grant
passes, the kernel denies the call. It runs the checks again for the
chosen grant immediately before dispatch.

Unless this section says otherwise, a governed validation failure MUST
prevent dispatch. For authorization artifacts representable by the typed
digest structures, the kernel returns a signed denial with decision
`deny` and guard `kernel`; the native result is `policy_denied`.
Structurally inconsistent approvals can fail receipt-metadata construction
and return `internal_error` instead. A fallback error receipt lacks the
governed context and is not authenticated under the configured kernel key
({{native-errors}}).

## Governed Intent {#governed-intent}

The intent is a JSON object. Its own members and those of `commerce`
have snake_case names. The members of `metered_billing`, `call_chain`,
and `autonomy` have camelCase names. OPTIONAL members are omitted when
absent.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `id` | string | REQUIRED | Identifier chosen by the agent. The kernel copies it to the receipt. |
| `server_id` | string | REQUIRED | Target tool server. |
| `tool_name` | string | REQUIRED | Target tool. |
| `purpose` | string | REQUIRED | Free text; can be empty. |
| `max_amount` | MonetaryAmount object ({{monetary-amounts}}) | OPTIONAL | Largest amount the intent authorizes. |
| `commerce` | object | OPTIONAL | Seller context ({{tab-governed-commerce}}). |
| `metered_billing` | object | OPTIONAL | Settlement mode and quote ({{governed-metered-billing}}). |
| `runtime_attestation` | object | OPTIONAL | Runtime attestation evidence, in the form defined in {{issuance}}. |
| `call_chain` | object | OPTIONAL | Asserted call chain ({{tab-governed-call-chain}}). |
| `autonomy` | object | OPTIONAL | Autonomy tier ({{governed-intent-checks}}). |
| `context` | JSON value | OPTIONAL | Free-form context. Two keys are reserved ({{call-chain-continuation}}). |
| `body` | object | OPTIONAL | Omitted for a tool call. Its `kind` is `tool_invocation` or `active_response_plan`. |
{: #tab-governed-intent title="Governed Intent Members"}

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `seller` | string | REQUIRED | Seller or payee that the call pays. |
| `shared_payment_token_id` | string | REQUIRED | Reference to the payment credential the seller will use. |
| `settlement_destination_ref` | string | OPTIONAL | Reference to the account that receives the payment. |
{: #tab-governed-commerce title="Commerce Members"}

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `chainId` | string | REQUIRED | Identifier of the call chain. |
| `parentRequestId` | string | REQUIRED | Request identifier of the parent call. |
| `parentReceiptId` | string | OPTIONAL | Receipt identifier of the parent call. |
| `originSubject` | string | REQUIRED | Subject that started the chain. |
| `delegatorSubject` | string | REQUIRED | Subject that delegated to the caller. |
{: #tab-governed-call-chain title="Call Chain Members"}

The `autonomy` object has a REQUIRED `tier`, one of `direct`,
`delegated`, and `autonomous` in increasing order, and an OPTIONAL
string `delegationBondId`.

The following intent is illustrative; its values come from the tests of
the reference implementation.

~~~ json
{
  "id": "intent-1",
  "server_id": "srv-pay",
  "tool_name": "charge",
  "purpose": "pay supplier",
  "max_amount": { "units": 500, "currency": "USD" },
  "commerce": {
    "seller": "merchant.example",
    "shared_payment_token_id": "spt_123",
    "settlement_destination_ref": "acct:merchant-primary"
  },
  "metered_billing": {
    "settlementMode": "allow_then_settle",
    "quote": {
      "quoteId": "quote-1",
      "provider": "meter.chio",
      "billingUnit": "1k_tokens",
      "quotedUnits": 12,
      "quotedCost": { "units": 300, "currency": "USD" },
      "issuedAt": 950,
      "expiresAt": 1300
    },
    "maxBilledUnits": 20
  },
  "call_chain": {
    "chainId": "chain-1",
    "parentRequestId": "req-parent-1",
    "parentReceiptId": "rc-parent-1",
    "originSubject": "origin-subject",
    "delegatorSubject": "delegator-subject"
  }
}
~~~

Its intent hash is
`6584f466fdfd57b71861d268d2ffe45a48b179a5999ab9502cb58e935bdb875d`.

### Intent Hash {#governed-intent-hash}

The intent hash is the SHA-256 digest ({{hashing}}), as 64 lowercase
hexadecimal characters, of the canonical JSON serialization
({{canonical-json}}) of the intent. It has no domain-separation prefix.
It covers `context`, including any proof or token carried there.

The kernel computes the hash over the intent as it parsed it. It ignores
members that this section does not define, so they are not hashed; an
undefined member inside `max_amount` or `verifiedOutcome` makes the
request malformed instead. It also omits a `body` whose `kind` is
`tool_invocation`. Approval tokens, threshold proposals, and receipts
carry this hash.

### Intent Checks {#governed-intent-checks}

When the checks apply, the kernel MUST verify the following and MUST
deny the call if any item fails:

1. `server_id` and `tool_name` equal the target of the call.

2. `body` is absent or has the `kind` `tool_invocation`.

3. If `runtime_attestation` is present, it passes the kernel's local
   verification of attestation evidence. This holds even when no grant
   requires attestation.

4. If `call_chain` is present:

   * `chainId`, `parentRequestId`, `originSubject`, and
     `delegatorSubject` each contain a character other than white
     space, and so does `parentReceiptId` when present;

   * `parentRequestId` differs from the call's request identifier;

   * if the capability token has a delegation chain ({{delegation}}),
     `delegatorSubject` equals the KeyId ({{key-id}}) in the
     `delegator` of the last link, and `originSubject` equals that of
     the first link;

   * if the kernel evaluates the call within a parent request of the
     same session, `parentRequestId` equals that parent's request
     identifier;

   * a proof or token in `context` passes {{call-chain-continuation}}.

5. If `commerce` is present, `seller` and `shared_payment_token_id`
   each contain a character other than white space, and `max_amount` is
   present. A `settlement_destination_ref` is not empty, has no leading
   or trailing white space, has at most 2048 characters, and has no
   control characters.

6. If `autonomy` is present, a `direct` tier carries no non-whitespace
   `delegationBondId`. The kernel trims a bond identifier for lookup and
   treats an empty result as absent. A `delegated` or `autonomous` tier requires
   `call_chain`, a `runtime_attestation` that the kernel accepts at
   tier `attested` or `verified` respectively, or higher, and a
   `delegationBondId` that the kernel resolves to a delegation bond it
   accepts for the call. Delegation bonds are outside the scope of this
   document.

7. If `metered_billing` is present, it passes
   {{governed-metered-billing}}.

8. If the grant declares `max_cost_per_invocation` and the intent
   carries `max_amount`, the two have the same currency, and
   `max_amount.units` is at least the ceiling's `units`, the amount
   that the kernel holds before dispatch ({{budget-holds}}).

### Metered Billing {#governed-metered-billing}

The `metered_billing` object carries a price quote for a tool that bills
by usage:

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `settlementMode` | string | REQUIRED | `must_prepay`, `hold_capture`, or `allow_then_settle`. |
| `quote` | object | REQUIRED | The quote ({{tab-governed-quote}}). |
| `maxBilledUnits` | integer | OPTIONAL | Largest number of units the call can be billed. |
| `verifiedOutcome` | object | OPTIONAL | Reserved. A kernel denies an intent that carries it. |
{: #tab-governed-metered title="Metered Billing Members"}

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `quoteId` | string | REQUIRED | Quote identifier. |
| `provider` | string | REQUIRED | Party that issued the quote. |
| `billingUnit` | string | REQUIRED | Unit of `quotedUnits`, for example `1k_tokens`. |
| `quotedUnits` | integer | REQUIRED | Quoted number of units. |
| `quotedCost` | MonetaryAmount object | REQUIRED | Quoted price. |
| `issuedAt` | integer | REQUIRED | Issue time, Unix seconds. |
| `expiresAt` | integer | OPTIONAL | Expiry time, Unix seconds. |
{: #tab-governed-quote title="Quote Members"}

The kernel MUST deny the call unless all of the following hold:

1. `quoteId`, `provider`, and `billingUnit` each contain a character
   other than white space, and `quotedUnits` is greater than 0.

2. `expiresAt`, when present, is greater than `issuedAt`, and the quote
   is valid at the current time `now`: `issuedAt <= now`, and
   `now < expiresAt` when `expiresAt` is present.

3. `maxBilledUnits`, when present, is at least `quotedUnits` and
   greater than 0.

4. Neither `verifiedOutcome` is present nor `billingUnit` is
   `verified_outcome`. This version of the protocol does not define
   outcome-based billing.

5. `quotedCost.currency` equals the currency of `max_amount` when
   present, and the currency of the grant's `max_cost_per_invocation`,
   or else of its `max_total_cost`, when the grant declares one.

The modes `hold_capture` and `allow_then_settle` add no checks; the
kernel records them in the receipt ({{governed-receipts}}). For
`must_prepay`, the kernel MUST also deny the call in each of these
cases:

* the kernel is not configured to authorize payments;

* the grant declares `max_total_cost` but not
  `max_cost_per_invocation`;

* `quotedCost.units` exceeds the `units` of either ceiling that the
  grant declares, or `max_amount.units` is below `quotedCost.units`.

The quoted cost of a `must_prepay` intent counts toward
`require_approval_above` ({{intent-constraints}}). When the kernel
answers such a call with an execution nonce instead of executing it
({{native-messages}}), the call MUST carry a singular `approval_token`.

## Intent Constraints {#intent-constraints}

Three grant constraints ({{constraints}}) govern intents and approvals.
They do not affect whether a grant matches a call; the kernel enforces
them in the checks of this section. A delegated grant keeps each of
them unchanged ({{attenuation}}).

~~~ json
[
  { "type": "governed_intent_required" },
  { "type": "require_approval_above",
    "value": { "threshold_units": 5000 } },
  { "type": "seller_exact", "value": "merchant.example" }
]
~~~

`governed_intent_required`:
: The call MUST carry `governed_intent`. The kernel then applies every
  check in {{governed-intent-checks}}.

`require_approval_above`:
: The call MUST carry an approval when its requested amount is greater
  than or equal to `threshold_units`. If a grant carries several of
  these constraints, the largest threshold applies. The requested
  amount, in minor units, is the largest of: the base; `quotedCost.units`
  when `settlementMode` is `must_prepay`; and 0. The base is the `units`
  of the grant's `max_cost_per_invocation` when the grant declares it,
  and otherwise the `units` of the intent's `max_amount` when present.
  A `threshold_units` of 0 therefore always requires approval. The
  constraint carries no currency, and a smaller `max_amount` does not
  lower the requested amount when the grant declares a ceiling.

`seller_exact`:
: The intent MUST carry `commerce`, and `commerce.seller` MUST equal the
  constraint's value exactly, with no case folding or normalization. If
  a grant carries several of these constraints, the last one applies.

A commerce intent under a grant that charges per call also needs an
approval. When the grant's `max_cost_per_invocation` has `units` greater
than 0 and the intent carries `commerce`, the intent MUST carry
`settlement_destination_ref`, and the call MUST carry an approval,
whatever `require_approval_above` requires.

An approval is a singular token that passes {{approval-tokens}} or a
threshold set that passes {{threshold-approval}}. The kernel MUST deny a
call that needs an approval and carries neither. The kernel verifies a
presented approval even when no approval is required, and an approval
that fails verification denies the call.

The constraints `minimum_runtime_assurance` and `minimum_autonomy_tier`
also trigger the checks. For each, the largest value in a grant
applies. The first requires a `runtime_attestation` that the kernel
accepts at that tier or higher, in the order `none`, `basic`,
`attested`, `verified`. The second requires an `autonomy` object whose
`tier` is at least the required tier.

## Approval Tokens {#approval-tokens}

An approval token is a signed JSON object that approves one intent for
one request by one subject. All member names are snake_case.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `id` | string | REQUIRED | Token identifier. |
| `approver` | string | REQUIRED | KeyId of the signer ({{key-id}}). |
| `subject` | string | REQUIRED | Subject KeyId of the capability token that authorizes the call. |
| `governed_intent_hash` | string | REQUIRED | Intent hash ({{governed-intent-hash}}). |
| `request_id` | string | REQUIRED | Request identifier of the call. |
| `threshold_proposal_hash` | string | OPTIONAL | Digest of the proposal that the token votes on ({{threshold-approval}}). |
| `issued_at` | integer | REQUIRED | Start of validity, Unix seconds. |
| `expires_at` | integer | REQUIRED | End of validity, exclusive, Unix seconds. |
| `decision` | string | REQUIRED | `approved` or `denied`. |
| `signature` | string | REQUIRED | ML-DSA-87 signature by `approver` ({{key-encoding}}). |
{: #tab-approval-token title="Approval Token Members"}

The approver signs the signing wrapper ({{signing-wrapper}}) of the
canonical JSON of the token without `signature` under
`chio.governed-approval-token.v1`.
The token digest is the lowercase hexadecimal SHA-256 digest of the
ASCII bytes `chio.governed-approval-token-digest.v2`, one zero byte,
and the canonical JSON of the unsigned token body.

The following token is taken from the schema fixtures of the reference
implementation. Its hashes, KeyIds, and signature are placeholders. The
signature is shortened; a `sig1.` value has 6175 characters
({{key-encoding}}). `TODO(pq-code)`: refresh this example from the
regenerated schema fixtures. It is a vote
on a threshold proposal; a singular token omits
`threshold_proposal_hash`.

~~~ json
=============== NOTE: '\' line wrapping per RFC 8792 ================

{
  "id": "approval-1",
  "approver": \
  "8888888888888888888888888888888888888888888888888888888888888888",
  "subject": \
  "2222222222222222222222222222222222222222222222222222222222222222",
  "governed_intent_hash": \
  "1111111111111111111111111111111111111111111111111111111111111111",
  "request_id": "request-1",
  "threshold_proposal_hash": \
  "9999999999999999999999999999999999999999999999999999999999999999",
  "issued_at": 110,
  "expires_at": 190,
  "decision": "approved",
  "signature": "sig1.AAAA...AAAA"
}
~~~

The kernel MUST verify a singular `approval_token` as follows, at the
current time `now`, and MUST deny the call if a step fails:

1. `issued_at <= now < expires_at`.

2. `request_id` equals the call's request identifier.

3. `governed_intent_hash` equals the intent hash.

4. `subject` equals the `subject` of the capability token.

5. `decision` is `approved`.

6. `approver` is the kernel's own key, a configured capability-authority
   key, or another issuer key trusted by the kernel
   ({{capability-verification}}), and the signature verifies.

7. `expires_at - issued_at` is at most 3600 seconds.

The kernel does not check `id` or `threshold_proposal_hash` of a
singular token.

A singular token authorizes one dispatch. When it reserves the call for
dispatch, the kernel records the tuple of the subject key, the request
identifier, and the intent hash until the token's `expires_at`. The
kernel MUST deny the call as a replay if the tuple is already recorded
and has not expired. Because the record is keyed by the tuple and not by
the token's `id`, a second token for the same subject, request, and
intent is also refused. The kernel releases an owned replay reservation only after definite
pre-effect rejection with successful rollback. After acknowledged or
ambiguous external payment authorization it retains the marker, even
when later checks prevent tool dispatch. Uncertain cleanup can also
retain it; a denial alone does not authorize replay. If the kernel cannot record the tuple, for example
because its record store is full, it MUST deny the call. A kernel SHOULD
keep these records across restarts; a kernel that loses them can accept
the same approval again until it expires.

## Threshold Approval {#threshold-approval}

A threshold approval authorizes a call with a quorum of votes. A
proposal, signed by a policy authority, fixes the request, the intent,
the subject, the authorizing capability token, the policy, the quorum,
the set of eligible approvers, and a deadline. Each vote is an approval
token ({{approval-tokens}}) whose `threshold_proposal_hash` is the
proposal's digest.

The kernel accepts a threshold set only when the feature
`threshold_governed_approvals` is supported for the request's origin
({{feature-negotiation}}). It MUST deny the call otherwise.

The kernel takes the threshold requirement for the call from its active
policy, by policy hash, tool server, and tool. The policy language is
out of scope ({{scope}}). A requirement has:

* a policy hash: 64 lowercase hexadecimal characters, equal to the
  kernel's active policy hash;

* an eligible set of 1 to 32 approvers, each a JSON object with the
  string members `identifier` and `public_key`, the approver's KeyId.
  Identifiers are unique, not empty, free of leading and trailing white
  space and of control characters; KeyIds are unique.
  `TODO(pq-code)`: confirm the member name of the approver KeyId;

* a threshold from 1 to the number of eligible approvers;

* a timeout from 1 to 3600 seconds.

The eligible set digest is the lowercase hexadecimal SHA-256 digest of
the ASCII bytes `chio.approver-set.v1`, one zero byte, and the canonical
JSON of the array of eligible approvers, sorted by `identifier` and then
by `public_key`.

### Proposal {#threshold-proposal}

A proposal is a JSON object with snake_case members. A receiver rejects
a proposal with members that {{tab-threshold-proposal}} does not list.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `schema` | string | REQUIRED | `chio.threshold-approval-proposal.v1`. |
| `proposal_id` | string | REQUIRED | Proposal identifier. |
| `request_id` | string | REQUIRED | Request identifier of the call. |
| `governed_intent_hash` | string | REQUIRED | Intent hash ({{governed-intent-hash}}). |
| `subject` | string | REQUIRED | Subject key of the capability token. |
| `authorizing_capability_digest` | string | REQUIRED | SHA-256 digest of the canonical JSON of the capability token, signature included, with no prefix. |
| `policy_hash` | string | REQUIRED | Policy hash of the requirement. |
| `threshold` | integer | REQUIRED | Quorum size. |
| `eligible_set_digest` | string | REQUIRED | Eligible set digest. |
| `proposal_created_at` | integer | REQUIRED | Start of the voting window, Unix seconds. |
| `proposal_deadline` | integer | REQUIRED | End of the voting window, exclusive, Unix seconds. |
| `policy_authority` | string | REQUIRED | KeyId of the signer. |
| `signature` | string | REQUIRED | ML-DSA-87 signature by `policy_authority`. |
{: #tab-threshold-proposal title="Threshold Proposal Members"}

The four digest members are 64 lowercase hexadecimal characters.
`proposal_id` and `request_id` are not empty and have no leading or
trailing white space. `threshold` is greater than 0, and
`proposal_created_at` is less than `proposal_deadline`. The policy
authority signs the signing wrapper ({{signing-wrapper}}) of the
canonical JSON of the proposal without `signature` under
`chio.threshold-approval-proposal.v1`. The proposal digest is the
SHA-256 digest, in lowercase hexadecimal, of the ASCII bytes
`chio.threshold-approval-proposal.v1`, one zero byte, and the canonical
JSON of the unsigned proposal body, including the policy authority
KeyId. Exclude signatures and envelope key material. Re-signing the
same proposal MUST preserve the digest and replay identity.

The following proposal is taken from the schema fixtures of the
reference implementation; its digests, KeyIds, and signature are
placeholders, and the signature is shortened as in the approval token
example.

~~~ json
=============== NOTE: '\' line wrapping per RFC 8792 ================

{
  "schema": "chio.threshold-approval-proposal.v1",
  "proposal_id": "proposal-1",
  "request_id": "request-1",
  "governed_intent_hash": \
  "1111111111111111111111111111111111111111111111111111111111111111",
  "subject": \
  "2222222222222222222222222222222222222222222222222222222222222222",
  "authorizing_capability_digest": \
  "3333333333333333333333333333333333333333333333333333333333333333",
  "policy_hash": \
  "4444444444444444444444444444444444444444444444444444444444444444",
  "threshold": 2,
  "eligible_set_digest": \
  "5555555555555555555555555555555555555555555555555555555555555555",
  "proposal_created_at": 100,
  "proposal_deadline": 200,
  "policy_authority": \
  "6666666666666666666666666666666666666666666666666666666666666666",
  "signature": "sig1.BBBB...BBBB"
}
~~~

### Verifying a Threshold Set {#threshold-verification}

The kernel MUST verify a threshold set as follows, at the current time
`now`, and MUST deny the call if a step fails:

1. `approval_tokens` holds 1 to 32 tokens, and the kernel has a
   threshold requirement for the call.

2. `threshold_approval_proposal` is present, its members are valid as
   stated above, and `proposal_created_at <= now < proposal_deadline`.

3. The stored policy authorizes this exact `policy_authority` signer
   under Capability ({{capability-verification}}), and its signature
   verifies before any vote is accepted.

4. `request_id`, `governed_intent_hash`, and `subject` match the call as
   for a singular token. `authorizing_capability_digest` matches the
   capability token. `policy_hash`, `threshold`, and
   `eligible_set_digest` equal those of the requirement.

5. `proposal_deadline` equals the smaller of `proposal_created_at` plus
   the requirement's timeout and the capability token's `expires_at`.

6. Each token is valid at `now`; its `id` is not empty and has no
   leading or trailing white space; its `request_id`,
   `governed_intent_hash`, and `subject` match the call; its `decision`
   is `approved`; and its `threshold_proposal_hash` equals the proposal
   digest.

7. Each token's `issued_at` is at least `proposal_created_at` and less
   than `proposal_deadline`, and its `expires_at` is at most
   `proposal_deadline`.

8. Each token's `approver` is the KeyId of an eligible approver, and
   its signature verifies under that key. The kernel's trusted issuer keys do not
   apply to votes.

9. No two tokens share an `id`, a token digest, or an `approver`. The
   kernel does not remove duplicates; a duplicate denies the call.

10. The number of approvers is at least `threshold`. Extra valid votes
    are allowed.

A vote whose `decision` is `denied` fails step 6, so it denies the call
rather than counting against the quorum.

The approval set hash identifies the verified set. Its input is a JSON
object with the members `token_digests`, an array of the digests of all
the tokens sorted in ascending order with no duplicates, and
`threshold_proposal_hash`, the proposal digest, together with these
members copied from the proposal: `policy_hash`, `threshold`,
`eligible_set_digest`, `request_id`, `governed_intent_hash`, `subject`,
`authorizing_capability_digest`, `proposal_id`, `proposal_created_at`,
and `proposal_deadline`. The hash is the SHA-256 digest, in lowercase
hexadecimal, of the ASCII bytes `chio.verified-approval-set.v1`, one
zero byte, and the canonical JSON of that object. The order of the
tokens in the request does not change it.

A proposal and its votes authorize one call. Before dispatch, the kernel
MUST record the proposal digest and the approval set hash with its
durable record of the call's admission, and MUST deny the call if it
keeps no durable admission records. It MUST NOT record the same
proposal, approval set hash, or token digest for a second call. When the
kernel resumes an admission it has already recorded, both hashes MUST
equal the recorded values.

### Kernel-Issued Proposals {#threshold-kernel-proposals}

A kernel also issues proposals itself, when a budget requires
cumulative approval ({{budget-holds}}). It signs the proposal with its
own key as `policy_authority`, takes `proposal_created_at` from the time
it recorded the budget hold, and records the proposal. If the call
carries no votes, the kernel does not dispatch it. It signs a receipt
whose decision is `deny`, with guard `kernel` and reason `cumulative
approval required`, and whose `metadata` has a `threshold_approval`
object with the members `proposal_id`, `proposal_hash`,
`proposal_deadline`, and `state`, the last with the value
`approval_required`. A native agent receives `policy_denied` with guard
`approval` ({{native-errors}}). A later call with votes MUST carry the
recorded proposal unchanged. This document does not specify how an
agent obtains that proposal.

## Provenance Classes {#provenance}

A `call_chain` is the agent's assertion. The intent has no member that
states its strength; the kernel assigns an evidence class when it writes
the receipt:

`asserted`:
: The kernel checked only the rules of {{governed-intent-checks}}.

`observed`:
: At least one local evidence source in {{tab-evidence-sources}}
  matched the call chain.

`verified`:
: An upstream proof in `context` passed its checks
  ({{call-chain-continuation}}).

| Source | Condition |
|---|---|
| `session_parent_request_lineage` | The kernel evaluates the call within a parent request of the same session whose request identifier equals `parentRequestId`. |
| `local_parent_receipt_linkage` | `parentReceiptId` names a receipt that the kernel holds. |
| `capability_delegator_subject` | `delegatorSubject` equals the key of the last delegator in the capability token's delegation chain. |
| `capability_origin_subject` | `originSubject` equals the key of the first delegator. |
| `upstream_delegator_proof` | A `callChainUpstreamProof` passed its checks. |
{: #tab-evidence-sources title="Call-Chain Evidence Sources"}

When a grant has been selected and its validated evidence is retained
for the receipt, the kernel MUST assign `verified` if and only if a
`callChainUpstreamProof` passed its checks. Otherwise it MUST assign
`observed` if at least one source matched, and `asserted` if none did.
No other evidence raises the class. In particular, a
`callChainContinuation` that passes every check adds no source of its
own: the kernel records its `tokenId`, and the class stays at `observed`
or `asserted` as the other sources decide.

The sources are narrow. `local_parent_receipt_linkage` means only that
the identifier resolves to a stored receipt. For a delegated capability
token, the rules of {{governed-intent-checks}} already force both
subject sources to match, so its call chain is at least `observed`. A
receipt for a call that the kernel denied because no grant passed its
checks carries the class `asserted`.

## Call-Chain Continuation {#call-chain-continuation}

Two keys of the intent's `context` carry evidence for a `call_chain`:
`callChainUpstreamProof` and `callChainContinuation`. The kernel reads
them only when `context` is a JSON object and `call_chain` is present.
A key whose value is `null` counts as absent, and a value that does not
parse as the object below denies the call. If `callChainContinuation`
is present, the kernel validates it and ignores
`callChainUpstreamProof`. Both objects have camelCase members, and each
is signed by its `signer` over the signing wrapper ({{signing-wrapper}})
of the canonical JSON of all its members except `signature`, under
`chio.call_chain_continuation.v1` for a continuation and
`chio.governed-upstream-call-chain-proof.v1` for an upstream proof.

An upstream proof is a statement by the delegator that handed the call
chain to the caller. It has the call-chain members of
{{tab-governed-call-chain}} together with `signer` and `subject`
(KeyIds), `issuedAt` and `expiresAt` (integers, Unix
seconds), and `signature`. The kernel MUST deny the call unless the
signature verifies; `issuedAt <= now < expiresAt`; `subject` equals the
capability token's `subject`; the capability token has a delegation
chain and `signer` equals the `delegator` of its last link; and the
five call-chain members equal those of the intent's `call_chain`, with
`parentReceiptId` absent from both or equal.

A continuation token carries call-chain context from a parent call to a
child call:

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `schema` | string | REQUIRED | Continuation schema. |
| `tokenId` | string | REQUIRED | Token identifier. |
| `signer` | string | REQUIRED | KeyId of the signer. |
| `subject` | string | REQUIRED | Subject KeyId of the child's capability token. |
| `chainId`, `parentRequestId`, `originSubject`, `delegatorSubject` | string | REQUIRED | As in {{tab-governed-call-chain}}. |
| `parentReceiptId` | string | OPTIONAL | As in {{tab-governed-call-chain}}. |
| `parentReceiptHash` | string | OPTIONAL | SHA-256 digest of the canonical JSON of the parent receipt, signature included, with no prefix. |
| `parentSessionAnchor` | object | OPTIONAL | Reference to the parent's session anchor: `sessionAnchorId` and `sessionAnchorHash`, both strings. |
| `currentSubject` | string | REQUIRED | KeyId of the child's subject. |
| `parentCapabilityId` | string | OPTIONAL | `capability_id` of the last delegation link. |
| `delegationLinkHash` | string | OPTIONAL | SHA-256 digest of the canonical JSON of the last delegation link without its `signature`. |
| `governedIntentHash` | string | OPTIONAL | Intent hash of the child call. |
| `audience` | object | OPTIONAL | `serverId` and `toolName` of the child call, both strings. |
| `nonce` | string | OPTIONAL | Not checked. |
| `issuedAt`, `expiresAt` | integer | REQUIRED | Validity interval, Unix seconds. |
| `signature` | string | REQUIRED | Signature by `signer`. |
{: #tab-continuation-token title="Continuation Token Members"}

The kernel MUST verify a continuation token as follows and MUST deny
the call if a step fails:

1. `schema` is `chio.call_chain_continuation.v1`, and the signature
   verifies.

2. `issuedAt <= now < expiresAt`.

3. `subject` equals the capability token's `subject`, and
   `currentSubject` equals that KeyId.

4. `signer` is the kernel's own key, one of its trusted issuer keys
   ({{capability-verification}}), or the `delegator` of the last link
   of the capability token's delegation chain.

5. The five call-chain members equal those of the intent's
   `call_chain`.

6. Each OPTIONAL binding that is present matches: `audience` names the
   call's server and tool; `governedIntentHash` equals the intent hash;
   `parentCapabilityId` and `delegationLinkHash` match the last
   delegation link, and a token that carries either one requires a
   delegated capability token.

7. If `parentReceiptId` names a receipt that the kernel holds, that
   receipt's signature verifies under a key trusted for the
   receipt-signing role ({{receipt-verification}}). If it names no such receipt, the token
   carries neither `parentReceiptHash` nor `parentSessionAnchor`. A
   token without `parentReceiptId` carries no `parentReceiptHash`.

8. `parentReceiptHash`, when present, equals the digest of the parent
   receipt.

9. `parentSessionAnchor`, when present, equals the kernel's reference
   for the parent session: that of the live parent session when the
   kernel evaluates the call within a parent request, and otherwise the
   `sessionAnchorId` and `sessionAnchorHash` that the parent receipt's
   `metadata` carries. The kernel denies the call when it has no such
   reference.

An embedded token's `governedIntentHash` would bind an intent containing
that same signed token. This document defines no construction for that
self-bound form; senders omit this member on a token embedded in `context`.
The kernel does not use `nonce` or `tokenId` to detect replay. It
records `tokenId` in the receipt, and the anchor's `sessionAnchorId`
when step 9 applied.

This document specifies how a kernel verifies these objects, not when a
kernel issues them. Carrying call chains between operators is outside
its scope ({{scope}}).

## Governed Context in Receipts {#governed-receipts}

For a normal signed result carrying `governed_intent`, the kernel adds
`governed_transaction` to receipt metadata, including on denial. The
malformed-authorization error path in {{governed-evaluation}} is an
exception. Its members are:

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `intent_id`, `purpose`, `server_id`, `tool_name` | string | REQUIRED | Copied from the intent. |
| `intent_hash` | string | REQUIRED | Intent hash ({{governed-intent-hash}}). |
| `max_amount`, `commerce` | object | OPTIONAL | Copied from the intent. |
| `metered_billing` | object | OPTIONAL | `settlementMode`, `quote`, and `maxBilledUnits`, copied from the intent. |
| `approval` | object | OPTIONAL | The approval the call carried. |
| `runtime_assurance` | object | OPTIONAL | Present when the kernel accepted `runtime_attestation`. |
| `call_chain` | object | OPTIONAL | The classified call chain. |
| `autonomy` | object | OPTIONAL | Copied from the intent. |
| `economic_authorization` | object | OPTIONAL | Payment and settlement terms; outside the scope of this document. |
{: #tab-governed-receipt title="Governed Transaction Receipt Members"}

The `approval` object has snake_case members. For a singular token,
`token_id` is its `id`, `approver_key` its `approver`,
`approval_artifact_digest` its token digest, and `approved` is true
when its `decision` is `approved`. For a threshold set, `token_id` is
the `proposal_id`, `approver_key` the `policy_authority`,
`approval_artifact_digest` the approval set hash, and `approved` is
true. The object describes what the call carried. On a receipt whose
decision is `allow`, the approval passed verification; on a denial, it
might not have.

The `runtime_assurance` object has the camelCase members `schema`,
`tier`, `verifier`, `evidenceSha256`, and the OPTIONAL `verifierFamily`
and `workloadIdentity`.

The `call_chain` object has camelCase members: `evidenceClass`
({{provenance}}); `evidenceSources`, an array of the matched sources,
omitted when empty; `upstreamProof`, the proof that passed its checks;
`continuationTokenId` and `sessionAnchorId` from a continuation token;
and the five call-chain members, copied from the intent unchanged.

When the class is `asserted`, the kernel also adds the member
`governed_transaction_diagnostics` beside `governed_transaction`. Its
member `assertedCallChain` holds a copy of the `call_chain` object. The
kernel also adds the diagnostics member when a continuation token
supplied a session anchor; its member `lineageReferences` then holds
`sessionAnchorId`.

When the grant charges per call and the intent carries `commerce`, the
kernel binds the seller, the settlement destination, the intent hash,
and the approval's digest together in `economic_authorization`.

# Receipt Checkpoints {#checkpoints}

A checkpoint signs a commitment to a local receipt batch and can commit
the sequence of checkpoint batch roots. It supports audit
evidence and checked continuity over supplied statements. It does not
prove that a publisher disclosed every view it signed.

## Checkpoint Statement {#checkpoint-statement}

The signed object has two required members, `body` and `signature`.
A verifier MUST reject any unknown member in either the envelope or the
body. Issuance and verification use only `chio.checkpoint_statement.v1`.

| Body field | Type | Presence |
|---|---|---|
| `schema` | String | REQUIRED |
| `checkpoint_seq` | Unsigned 64-bit integer | REQUIRED |
| `batch_start_seq` | Unsigned 64-bit integer | REQUIRED |
| `batch_end_seq` | Unsigned 64-bit integer | REQUIRED |
| `receipt_key_log` | Receipt-role key-log coordinate | REQUIRED |
| `tree_size` | Positive integer | REQUIRED |
| `merkle_root` | 32-octet hash | REQUIRED |
| `issued_at` | Unsigned 64-bit integer | REQUIRED |
| `signer` | KeyId ({{key-id}}) | REQUIRED |
| `previous_checkpoint_sha256` | String | OPTIONAL |
| `chain_root` | 32-octet hash | OPTIONAL |
{: #tab-checkpoint-fields title="Checkpoint Statement Body"}

| Body field | Meaning |
|---|---|
| `schema` | Exactly `chio.checkpoint_statement.v1`. |
| `checkpoint_seq` | Positive checkpoint number. |
| `batch_start_seq` | Positive first claim-log entry in the batch. |
| `batch_end_seq` | Last claim-log entry in the batch, not less than its first. |
| `receipt_key_log` | Receipt-role key-log coordinate bound by both signatures. |
| `tree_size` | Number of leaves in this batch, not a cumulative log size. |
| `merkle_root` | Root of the receipt batch tree. |
| `issued_at` | Positive Unix timestamp in seconds. |
| `signer` | KeyId of the key that signs the statement. |
| `previous_checkpoint_sha256` | SHA-256 of the preceding canonical body, exactly 64 lowercase hexadecimal characters without `0x`. |
| `chain_root` | Commitment to the checkpoint chain, subject to {{merkle-tree}}. |
{: #tab-checkpoint-fields-meaning title="Checkpoint Statement Body Meanings"}

The two OPTIONAL fields default to absence. A producer MUST omit an
absent field, and a verifier MUST reject explicit `null` for either.
The body has no top-level `log_id`. Producers MUST encode `merkle_root` and
`chain_root` as `0x` followed by 64 lowercase hexadecimal characters.
The compatibility decoder also accepts typed hashes without the `0x`
prefix and accepts hexadecimal digits in either case; typed
reserialization restores the producer form. The `signer` KeyId and the
`sig1.` signature follow {{key-id}} and {{key-encoding}} exactly.

A verifier MUST reject an unsupported schema, a zero checkpoint number,
zero batch start, inverted range, zero tree size, zero timestamp, or
`tree_size` unequal to `batch_end_seq - batch_start_seq + 1`. It MUST
reject a present predecessor digest that does not have the exact form
in the table. Count arithmetic that overflows is invalid.

The signer MUST sign the signing wrapper ({{signing-wrapper}}) of the
canonical typed encoding of `body` alone, without the envelope
signature, under `chio.checkpoint_statement.v1`. A verifier MUST
reconstruct that typed body, serialize it according to
{{canonical-json}}, build its signing wrapper, and verify the ML-DSA-87
signature over the wrapper under the key that `signer` names, resolved
for the checkpoint-signing role ({{signing-wrapper}}). It does not
require the received JSON bytes to equal the signed body bytes.

A checkpoint statement is a checkpoint head. A sealed checkpoint head
also carries a seal by a delegated checkpoint-seal key over the same
152-octet wrapper ({{seals}}). The checkpoint-seal key seals a head
about hourly, at clean shutdown, and on demand before an evidence
export; not every head is sealed. A receipt included under a
checkpoint that a consistency proof links to a sealed head still needs
independent key history ({{verification-results}}).

The receipt checkpoint binds `receipt_key_log` under both signatures.
It identifies the Receipt-role key log by `log_id`, `checkpoint_hash`
and `tree_size` (1 through 9007199254740991). At sealing this MUST be the
latest locally trusted witnessed head on a consistent history. Historical
verification MUST prove that exact head in sealed history and check the
delegation interval there. Neither the receipt batch size nor a later
head can substitute for this position. It MUST NOT exceed the artifact
anchor position. A later delegation cannot authorize an earlier receipt.

`tree_size` is represented as a machine-sized unsigned integer in the
reference implementation. Checkpoint sequence numbers used as chain-tree
sizes must also fit that implementation's addressable size. These are
implementation bounds; the typed integer compatibility rules in
{{canonical-json}} also apply to checkpoint bodies.

## Merkle Trees {#merkle-tree}

For the local claim-log checkpointing profile, a checkpoint issuer MUST
select a gap-free inclusive range ordered by claim-log entry sequence.
For each `tool_receipt` or `child_receipt`, leaf data MUST be the
canonical typed JSON of the full verified signed receipt, including its
signature and `signer`. Other entry kinds are invalid for this batch
projection. Receipt identifiers alone are not the leaf data.

For leaf data `b`, an implementation MUST compute its leaf hash as
`SHA-256(0x00 || b)`. It MUST compute a parent as
`SHA-256(0x01 || left || right)`, where each child is its raw 32-octet
hash. For a subtree of `n > 1` leaves, the recursive split is the largest
power of two strictly less than `n`, as in {{RFC9162}}. An unpaired
rightmost node advances unchanged. A single-leaf root is its leaf hash;
an empty receipt batch is invalid.

The checkpoint-chain leaf is canonical JSON of exactly
`checkpoint_seq`, `batch_start_seq`, `batch_end_seq`, and `merkle_root`.
Its canonical member order is `batch_end_seq`, `batch_start_seq`,
`checkpoint_seq`, `merkle_root`. It excludes every other checkpoint
field. Its hash is `SHA-256(0x00 || canonical_chain_leaf_bytes)`.
An issuer carrying `chain_root` MUST compute it by combining the already
hashed chain leaves for checkpoint 1 through `checkpoint_seq`, in
sequence order, with the parent hash above, without hashing them as
leaves again. The chain tree's size is the checkpoint count.

A checkpoint 1 producer MUST carry a `chain_root` equal to its own
chain-leaf hash. A detached later statement can pass standalone
validation without a chain root; a verifier MUST reject its use as
either endpoint in a predecessor pair.
For the local store profile, the first persisted checkpoint MUST have
checkpoint number 1, batch start 1, and no predecessor digest. Those
store-genesis rules are separate from standalone statement validation.

A local store accepting a checkpoint MUST verify the covered receipts,
require every receipt's `signer` to equal the checkpoint's `signer`,
and require the rebuilt batch's leaf count and root to
equal the signed `tree_size` and `merkle_root`. A mixed-signer receipt
batch is invalid for this store profile.

## Predecessor and Consistency Proofs {#consistency-proofs}

A predecessor-pair verifier MUST validate both statements and their
signatures. It MUST require the successor's checkpoint number to equal
the predecessor's plus 1, its batch start to equal the predecessor's
batch end plus 1, and its `previous_checkpoint_sha256` to equal the
SHA-256 digest of the predecessor's canonical typed body, excluding
signature. Overflow is invalid. Both statements MUST carry chain roots.
Predecessor linkage alone does not prove Merkle prefix extension or
require increasing timestamps.

The consistency record is unsigned. Its fields are:

| Field | Type | Parsing presence/default |
|---|---|---|
| `schema` | String | REQUIRED |
| `log_id` | String | REQUIRED |
| `from_checkpoint_seq` | Unsigned 64-bit integer | REQUIRED |
| `to_checkpoint_seq` | Unsigned 64-bit integer | REQUIRED |
| `from_checkpoint_sha256` | String | REQUIRED |
| `to_checkpoint_sha256` | String | REQUIRED |
| `from_log_tree_size` | Unsigned 64-bit integer | REQUIRED |
| `to_log_tree_size` | Unsigned 64-bit integer | REQUIRED |
| `appended_entry_start_seq` | Unsigned 64-bit integer | REQUIRED |
| `appended_entry_end_seq` | Unsigned 64-bit integer | REQUIRED |
| `from_chain_root` | Hash | REQUIRED |
| `to_chain_root` | Hash | REQUIRED |
| `chain_proof_hashes` | Array of hashes | REQUIRED |
| `from_leaf_inclusion` | Merkle inclusion object | REQUIRED |
| `to_leaf_inclusion` | Merkle inclusion object | REQUIRED |


| Field | Meaning |
|---|---|
| `schema` | Exactly `chio.checkpoint_consistency_proof.v1`. |
| `log_id` | Derived log identifier of both endpoints. |
| `from_checkpoint_seq` | Earlier checkpoint number. |
| `to_checkpoint_seq` | Immediately following checkpoint number. |
| `from_checkpoint_sha256` | Earlier canonical body digest, 64 lowercase hex characters without `0x`. |
| `to_checkpoint_sha256` | Later canonical body digest, in the same form. |
| `from_log_tree_size` | Earlier endpoint's `batch_end_seq`. |
| `to_log_tree_size` | Later endpoint's `batch_end_seq`. |
| `appended_entry_start_seq` | Later endpoint's `batch_start_seq`. |
| `appended_entry_end_seq` | Later endpoint's `batch_end_seq`. |
| `from_chain_root` | Earlier signed chain root. |
| `to_chain_root` | Later signed chain root. |
| `chain_proof_hashes` | RFC 9162 consistency path. |
| `from_leaf_inclusion` | Earlier endpoint's own chain leaf at its final position. |
| `to_leaf_inclusion` | Later endpoint's own chain leaf at its final position. |


All fifteen fields are required, non-null, and have no parsing defaults.
A verifier MUST reject missing or unknown members of the outer record.
Producers MUST include `chain_proof_hashes`, including an empty array
when the path is empty. The nested inclusion objects have the format in
{{inclusion-proofs}} and accept unknown members in the reference typed
parser. Parsing acceptance does not establish a valid proof.

The log identifier is `local-log-` followed by the checkpoint signer's
KeyId ({{key-id}}). `TODO(pq-code)`: confirm the log identifier form.
This proof profile supports adjacent checkpoints under one derived log
identifier. A consistency verifier MUST reject a pair with different
derived identifiers, and MUST compare every metadata field against the
values recomputed from the signed bodies.

For verification, both signed statements MUST carry chain roots.
The verifier MUST require the record's roots to equal them and both
endpoint inclusion objects to be present. For each endpoint, it MUST
require an inclusion tree size equal to that endpoint's checkpoint
number, an index equal to that number minus 1, and a path proving that
endpoint's own chain-leaf hash against its signed chain root.

The verifier MUST establish the earlier prefix by one of these methods:

* Genesis: the earlier endpoint is checkpoint 1.
* A chain root previously accepted for the earlier endpoint: it equals
  the earlier signed root.
* The ordered chain-leaf hashes from checkpoint 1 through the earlier
  endpoint, including it: their count equals its checkpoint number and
  their root equals its signed chain root.

An application using a previously accepted root or prefix supplies it
as verifier input; the unsigned proof record cannot establish that
trust. A mid-chain pair without such input is invalid. The verifier
MUST then verify the Merkle consistency path using the two checkpoint
numbers as tree sizes and the two signed chain roots, following
{{RFC9162}}, Section 2.1.4.2. Structural input failures are errors;
unsuccessful metadata, root, inclusion, anchor, or path comparisons
are failed proofs.

A verifier MUST reject any consistency-proof schema other than
`chio.checkpoint_consistency_proof.v1`.

## Inclusion Proofs {#inclusion-proofs}

The Merkle inclusion object has three required members:

| Field | Type | Meaning |
|---|---|---|
| `tree_size` | Positive integer | Number of leaves in the tree being proved. |
| `leaf_index` | Non-negative integer | Zero-based leaf position. |
| `audit_path` | Array of 32-octet hashes | Sibling hashes in order from leaf toward root. |

`audit_path` has no parsing default and remains present when empty.
The compatibility decoder accepts unknown members. Counts and indices
use machine-sized unsigned integers in the reference implementation.
Hash serialization and compatibility parsing follow
{{checkpoint-statement}}.

An inclusion verifier MUST reject a zero tree size or an index not less
than that size. It MUST compute the leaf hash from the specified bytes
and combine the supplied siblings using {{merkle-tree}}. A carried
rightmost node consumes no sibling at that level. It MUST reject a path
with missing or unused hashes and accept membership only when the
computed root equals the expected root.

The evidence-export wrapper is unsigned and has no schema identifier.
It has these five required members, none with a parsing default:

| Field | Type | Meaning |
|---|---|---|
| `checkpoint_seq` | Unsigned 64-bit integer | Referenced checkpoint number. |
| `receipt_seq` | Unsigned 64-bit integer | Receipt's claim-log entry sequence claimed by the wrapper. |
| `leaf_index` | Non-negative integer | Receipt's claimed position in this batch. |
| `merkle_root` | 32-octet hash | Advertised batch root. |
| `proof` | Merkle inclusion object | Nested path and tree parameters. |

Its compatibility decoder accepts unknown members. Basic wrapper
verification MUST require matching wrapper and nested indices and
verify the canonical receipt bytes against the expected root supplied
by the caller. It does not independently authenticate the wrapper's
sequence metadata or advertised root.

An evidence-package verifier MUST resolve the referenced checkpoint
and receipt, compare the wrapper root to the signed checkpoint root,
require the wrapper index to be below the checkpoint's batch size, and
require `receipt_seq` to fall within its inclusive batch range. It MUST
reject two proofs for the same receipt sequence, verify the canonical
receipt bytes against the signed root, and require the number of
exported tool receipts without successful proofs to equal the
manifest's uncheckpointed count.

That package profile does not independently compare the nested tree
size with the signed batch size, or the index with the claimed sequence
offset. A consumer claiming positional membership MUST additionally
require `proof.tree_size == checkpoint.body.tree_size` and
`leaf_index == receipt_seq - checkpoint.body.batch_start_seq`, after
checking the sequence range. These are additional positional-profile
checks; they are not implicit in basic wrapper or generic package
verification.

The current export emits tool-receipt proofs. Child receipts can be
batch leaves, while child-receipt inclusion-proof export remains
outside this export profile. Uncovered tool receipts are reported
explicitly; absence of a proof establishes no membership.

## Checkpoint Verification {#checkpoint-verification}

A consumer that treats a checkpoint as evidence from an expected kernel
MUST resolve its `signer` to a key trusted for the checkpoint-signing
role, pinned (trust mode A) or enrolled in the key directory (trust
mode B) ({{trust-modes}}). A signature under a key that only an
unsigned side table supplies does not establish that key's authority.
`TODO(pq-code)`: confirm that the standalone and checkpoint-set
verification interfaces take the expected role and trusted keys.

A checkpoint-set verifier for this profile MUST validate every
statement and signature, reject duplicate checkpoint numbers and
observed conflicting statements, and require each predecessor digest
to resolve within the supplied set and pass predecessor validation.
A checkpoint without a predecessor MUST be checkpoint 1 with batch
start 1. A cited predecessor absent from the set is invalid. The
reference set verifier requires the complete prefix through checkpoint
1 and has no separately pinned-boundary input; the pair-level anchor
interface in {{consistency-proofs}} is a distinct verification path.

Scoped evidence exports retain the prefix through the newest checkpoint
covering the selected receipts. Inclusion and consistency verification
uses the roots in the validated signed bodies, rather than relying on
an unsigned advertised root. Consumer signer policy determines which
of those signed bodies is accepted as evidence from the intended kernel.

## Claim Limits {#checkpoint-claims}

The checkpoint surface provides local signed audit evidence and verified
continuity for the supplied, anchored views. It does not establish public
append-only publication, complete receipt-family sequencing, or strong
non-repudiation. A verifier can detect conflicting statements that it
receives; it cannot detect a hidden competing view from these bytes alone.
A seal does not change this. Forging a sealed head needs a break of both
ML-DSA-87 and SLH-DSA-SHA2-256s, but the seal does not publish the head.
External witnessing and publication policies need separate protocols and
qualification and are outside this document.

# Native Transport {#native-transport}

The native transport carries messages between an agent and a kernel over
a reliable, ordered, bidirectional byte stream, such as a pair of pipes,
a TCP connection, or a Unix domain socket. The agent sends agent
messages, the kernel sends kernel messages, and each message travels in
one frame.

A native session lasts as long as the byte stream. The transport has no
initialization exchange and no in-band version negotiation: both
parties use version `chio-wire-v1`, agreed out of band ({{versioning}}).
The kernel binds each session to one agent key, which it establishes
when the session opens by means outside this document. It denies a call
whose capability token has a different subject
({{capability-verification}}).

The native transport provides no confidentiality, integrity protection,
or peer authentication of its own. It relies on the underlying byte
stream for them ({{security}}).

## Native Framing {#native-framing}

Each frame is a length followed by a payload ({{fig-native-frame}}).

~~~ aasvg
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Length (32 bits)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
:             Payload (Length octets, canonical JSON)           :
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
~~~
{: #fig-native-frame title="Native Frame"}

Length:
: An unsigned 32-bit integer in network byte order that gives the
  number of octets in Payload. It does not count its own four octets.

Payload:
: One agent message or kernel message ({{native-messages}}), encoded as
  canonical JSON ({{canonical-json}}).

The maximum payload length is 16,777,216 octets. A sender MUST NOT send
a frame with a longer payload, and a receiver MUST reject a frame whose
Length exceeds 16,777,216 ({{native-receiver}}). A payload of exactly
16,777,216 octets is permitted.

A sender MUST encode each message as canonical JSON and MUST put exactly
one message in each frame. A sender that fails to encode a message sends
no part of its frame. A receiver parses the payload as JSON and does not
check that it is canonical. A zero-length payload is valid framing but
never a valid message.

For example, the message `{"type":"heartbeat"}` is 20 octets long, so
its frame is the octets 0x00 0x00 0x00 0x14 followed by those 20 octets.

## Native Messages {#native-messages}

Every message is a JSON object whose `type` member names its kind
({{tab-native-types}}). A sender MUST NOT include members that this
document does not define for the message. The kernel ignores such
members when it receives them.

| Sender | `type` | Other members | Purpose |
|---|---|---|---|
| agent | `tool_call_request` | {{tab-tool-call-request}} | Request one tool call |
| agent | `list_capabilities` | none | Request the session's tokens |
| agent | `heartbeat` | none | Liveness probe |
| kernel | `tool_call_chunk` | {{tab-tool-call-chunk}} | One piece of streamed output |
| kernel | `tool_call_response` | {{tab-tool-call-response}} | Terminal outcome of a call |
| kernel | `capability_list` | `capabilities` | The session's tokens |
| kernel | `capability_revoked` | `id` | Notice of a revoked capability |
| kernel | `heartbeat` | none | Reply to `heartbeat` |
{: #tab-native-types title="Native Message Types"}

A `tool_call_request` has the members in {{tab-tool-call-request}}.
A sender omits an OPTIONAL member that has no value and omits
`approval_tokens` when it is empty.

| Field | Type | Presence |
|---|---|---|
| `type` | string | REQUIRED |
| `id` | string | REQUIRED |
| `capability_token` | object | REQUIRED |
| `server_id` | string | REQUIRED |
| `tool` | string | REQUIRED |
| `params` | JSON value | REQUIRED |
| `governed_intent` | object | OPTIONAL |
| `approval_token` | object | OPTIONAL |
| `approval_tokens` | array of object | CONDITIONAL |
| `threshold_approval_proposal` | object | CONDITIONAL |
| `supplemental_authorization` | object | OPTIONAL |
| `execution_nonce` | object | OPTIONAL |
{: #tab-tool-call-request title="tool_call_request Members"}

| Field | Meaning |
|---|---|
| `type` | `tool_call_request` |
| `id` | Request identifier chosen by the agent |
| `capability_token` | Capability token ({{capability-structure}}) that authorizes the call |
| `server_id` | Identifier of the target tool server |
| `tool` | Name of the tool on that server |
| `params` | Arguments for the tool |
| `governed_intent` | Governed transaction intent ({{governed-intent}}) |
| `approval_token` | One approval token ({{approval-tokens}}) |
| `approval_tokens` | 1 to 32 approval tokens; present exactly when `threshold_approval_proposal` is ({{threshold-approval}}) |
| `threshold_approval_proposal` | Present exactly when `approval_tokens` is ({{threshold-approval}}) |
| `supplemental_authorization` | Opaque authorization extension ({{budgets}}) |
| `execution_nonce` | Execution nonce that the kernel returned for this `id` ({{authoritative-spend}}) |
{: #tab-tool-call-request-meaning title="tool_call_request Members Meanings"}

The agent MUST NOT reuse an `id` within a session, except to retry a
call with the execution nonce that the kernel returned for that `id`.
The kernel answers a reused `id` with `internal_error`
({{native-errors}}).

The kernel denies a request that carries both `approval_token` and a
non-empty `approval_tokens`, a `threshold_approval_proposal` without
`approval_tokens`, or `approval_tokens` without a
`threshold_approval_proposal`. It reports `policy_denied` with `guard`
set to `session_authorization`.

No member of `tool_call_request` carries a sender proof. A kernel
therefore denies every native call for which a matching grant requires
one ({{sender-constraint}}). No member carries model metadata either,
so a model constraint that requires metadata ({{constraints}}) is never
satisfied on this transport.

The following request is shown with whitespace added and with its
capability token abbreviated to the `id` member. {{examples}} gives a
complete frame.

~~~ json
{
  "capability_token": {"id": "cap-1"},
  "id": "req-001",
  "params": {"text": "hello"},
  "server_id": "srv",
  "tool": "echo",
  "type": "tool_call_request"
}
~~~

The kernel answers each `list_capabilities` with one `capability_list`,
whose `capabilities` member is an array of the capability tokens that
the kernel issued for the session. The kernel does not remove expired or
revoked tokens from the list, and it sends an empty array if it cannot
produce the list. A kernel MAY also send `capability_list` unprompted,
for example as its first message, to deliver the tokens it issued when
the session opened.

The kernel answers each `heartbeat` with one `heartbeat`. It sends no
`heartbeat` unprompted, and this document defines no heartbeat interval
or timeout.

A kernel MAY send `capability_revoked`, whose `id` member is the
identifier of a revoked capability. A kernel does not otherwise notify
the agent of a revocation: the agent learns of it when a call that
depends on the revoked capability is denied ({{revocation}}).

## Tool Call Results {#tool-call-results}

For each `tool_call_request`, the kernel sends zero or more
`tool_call_chunk` messages and then one `tool_call_response`. Each
carries the request's `id`, and the agent correlates them by that value.
{{tab-tool-call-response}} lists the members of `tool_call_response`.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `type` | string | REQUIRED | `tool_call_response` |
| `id` | string | REQUIRED | The `id` of the request |
| `result` | object | REQUIRED | Outcome of the call ({{tab-tool-call-result}}) |
| `receipt` | object | REQUIRED | Receipt for the call ({{receipt-structure}}) |
| `execution_nonce` | object | OPTIONAL | Nonce to present when retrying this `id` ({{authoritative-spend}}); omitted when absent |
{: #tab-tool-call-response title="tool_call_response Members"}

The `result` member is an object whose `status` member selects its
other members ({{tab-tool-call-result}}). The "Decision" column gives
the decision that the receipt records ({{decisions}}).

| `status` | Other members | Decision | Meaning |
|---|---|---|---|
| `ok` | `value` (JSON value) | `allow` | The call completed. `value` is the output, or `null` if there is none. |
| `stream_complete` | `total_chunks` (integer) | `allow` | The call completed after streaming `total_chunks` chunks. |
| `cancelled` | `reason` (string), `chunks_received` (integer) | `cancelled` | The call was canceled. |
| `incomplete` | `reason` (string), `chunks_received` (integer) | `incomplete` | The call ended before completion. |
| `err` | `error` (object, {{native-errors}}) | `deny` | The kernel denied the call or failed to evaluate it. |
{: #tab-tool-call-result title="Tool Call Results"}

In `cancelled` and `incomplete` results, `chunks_received` is the number
of chunks that the kernel sent for the call.

A `tool_call_chunk` carries one piece of streamed output
({{tab-tool-call-chunk}}).

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `type` | string | REQUIRED | `tool_call_chunk` |
| `id` | string | REQUIRED | The `id` of the request |
| `chunk_index` | integer | REQUIRED | Position of the chunk, starting at 0 |
| `data` | JSON value | REQUIRED | Content of the chunk |
{: #tab-tool-call-chunk title="tool_call_chunk Members"}

The kernel sends the chunks of a call in order, with `chunk_index`
values 0, 1, 2, and so on without gaps, and it sends all of them before
the call's `tool_call_response`. A kernel can collect the whole stream
before it sends the first chunk, so an agent cannot assume that chunks
arrive while the tool runs. Each chunk travels in its own frame, and the
frame limit ({{native-framing}}) applies to each one. A kernel MAY bound
the duration, total size, or chunk count of a stream. When it stops a
stream at such a bound, it sends the chunks it kept and ends the call as
`incomplete`.

Every `tool_call_response` carries a receipt, including a response that
reports a denial, a cancellation, an incomplete call, or an evaluation
error. Normal evaluation signs with the kernel's configured receipt key
({{receipt-signing}}). The reference native error handler can instead
sign a diagnostic receipt with a fresh key after an evaluation error;
that key is not authenticated to the session kernel. If even that signing
fails, no response is sent. A consumer MUST NOT treat a diagnostic
receipt under an untrusted key as evidence of its expected kernel. An
agent SHOULD verify a receipt
({{receipt-verification}}) before it relies on it.

## Native Errors {#native-errors}

An `err` result carries an error object in its `error` member. The
object's `code` member names the error, and for some codes a `detail`
member adds information ({{tab-native-errors}}). A code without detail
is serialized with no `detail` member. The native transport carries no
numeric error code; {{error-mapping}} maps each `code` to the registry
code shown.

| `code` | `detail` | Meaning | Registry |
|---|---|---|---|
| `capability_denied` | string | The capability token is invalid for the call, for example because its signature does not verify | 2100 |
| `capability_expired` | none | The token is outside its validity interval | 2101 |
| `capability_revoked` | none | The token, or a capability in its delegation chain, is revoked | 2102 |
| `policy_denied` | object | A check of the kernel or a guard denied the call | 3100 |
| `tool_server_error` | string | The tool server failed | 5100 |
| `internal_error` | string | The kernel failed to evaluate the call | 6100 |
{: #tab-native-errors title="Native Error Codes"}

The `detail` of `policy_denied` has two string members: `guard`, which
names the check that denied the call, and `reason`, a description for
people. The kernel uses these `guard` values:

`kernel`:
: The kernel's own checks or policy denied the call.

`approval`:
: The call needs an approval that the request did not carry
  ({{approval-tokens}}).

`session_authorization`:
: The request's approval members conflict ({{native-messages}}).

The codes `capability_denied`, `capability_expired`,
`capability_revoked`, and `tool_server_error` identify specific
failures, and a kernel SHOULD use them for those failures. A kernel MAY
instead report any denial as `policy_denied` with `guard` set to
`kernel` and a `reason` that names the failure, such as "capability has
expired", and any evaluation failure as `internal_error`. An agent can
therefore receive either form for the same condition.

The following `err` result reports an expired token in the second form.

~~~ json
{
  "error": {
    "code": "policy_denied",
    "detail": {
      "guard": "kernel",
      "reason": "capability has expired"
    }
  },
  "status": "err"
}
~~~

## Receiver Behavior {#native-receiver}

A receiver reads a frame in two steps: it reads the four octets of
Length, then Length octets of payload. It handles failures as follows:

* If the stream ends before all four octets of Length arrive, the
  connection is closed and no message is delivered.

* If the stream ends after Length but before the full payload arrives,
  the connection is closed and the partial payload is discarded.

* If Length exceeds 16,777,216, the receiver MUST reject the frame
  without reading or allocating its payload.

* If the payload is not exactly one JSON object that forms a valid
  message of the kind the receiver expects (for example, it is empty,
  it is not JSON, a REQUIRED member is missing, a member has the wrong
  type, or `type` is unknown), the receiver MUST reject the frame.

The transport defines no marker from which a receiver could find the
next frame boundary, and a receiver MUST NOT attempt to resynchronize.
After any of these failures, and after a failure to send, the kernel
ends the session: it reads no further frames, sends no further messages,
and closes the session. It sends the peer no error message first.
Neither party resumes a session. A peer that wants to continue opens a
new transport, which begins a new session.

Signed objects travel inside messages, including capability tokens (in
`tool_call_request` and `capability_list`) and receipts (in
`tool_call_response`), approval artifacts, and execution nonces. Each
artifact defines its own authenticated projection and signing input
({{signing-input}}). A party that forwards an artifact MUST preserve that
projection and its signature. It MAY re-encode the same typed values
when this produces the same signing input. Unknown JSON members are not
thereby authenticated.

# Hosted MCP Binding {#hosted-mcp}

A hosted edge is an MCP server {{MCP}} whose tool calls a kernel
mediates. It uses the MCP Streamable HTTP transport: the client sends
each JSON-RPC 2.0 message {{JSON-RPC}} in an HTTP POST {{RFC9110}}, and
the edge answers requests with server-sent events {{SSE}}. The edge
supports MCP version 2025-11-25, which it selects as {{versioning}}
specifies.

A client never handles capability tokens. For each MCP session the edge
opens a kernel session, creates an agent key, and obtains capability
tokens for that key under its issuance policy. For each tool call it
selects one of those tokens ({{hosted-tool-calls}}).

## Endpoints and Headers {#hosted-endpoints}

The edge serves one endpoint path, `/mcp`, with the methods in
{{tab-hosted-methods}}.

| Method | Use | Success response |
|---|---|---|
| POST | Send one JSON-RPC request, notification, or response | 200 with an event stream for a request; 202, or 200 with an event stream, otherwise |
| GET | Open the notification stream ({{hosted-replay}}) | 200 with an event stream |
| DELETE | End the session | 204 |
{: #tab-hosted-methods title="Hosted Endpoint Methods"}

{{tab-hosted-headers}} lists the request headers that the edge
examines.

| Header | Sent with | Rule |
|---|---|---|
| `Authorization` | every request | A `Bearer` credential ({{hosted-admission}}) |
| `Origin` | any request | If present, its host is `localhost`, `127.0.0.1`, or `::1` |
| `Accept` | POST, GET | POST lists `application/json` and `text/event-stream`; GET lists `text/event-stream` |
| `Content-Type` | POST | Begins with `application/json` |
| `MCP-Session-Id` | every request after `initialize` | The session identifier |
| `MCP-Protocol-Version` | any request in a session | If present, equals the session's version |
| `Last-Event-ID` | GET | Replay cursor ({{hosted-replay}}) |
| `DPoP` | any request | Refused with 401 ({{hosted-admission}}) |
{: #tab-hosted-headers title="Hosted Request Headers"}

The edge limits the request rate of each client address and answers a
request over the limit with 429 and a `Retry-After` header. It then
processes a POST in this order, stopping at the first failure:

1. An `Origin` header whose host is not a loopback name or address: 403.

2. Admission fails ({{hosted-admission}}): 401.

3. `Accept` lacks either media type: 406. `Content-Type` does not begin
   with `application/json`: 415.

4. `Content-Length` is not an integer: 400, with JSON-RPC code -32600.
   The body exceeds 8,388,608 octets: 413, with JSON-RPC code -32600.
   The body is not JSON, or reading it fails: 400, with JSON-RPC code -32700.

5. If `method` is `initialize`, the edge continues as
   {{hosted-initialization}} describes.

6. `MCP-Session-Id` is missing, empty, or has leading or trailing
   whitespace: 400, with JSON-RPC code -32600. The session is unknown:
   404.

7. For a session in a terminal state ({{hosted-sessions}}), the edge
   checks credential continuity (403 on failure) and then answers 410.

8. Otherwise, a `MCP-Protocol-Version` header that differs from the
   session's version: 400. Credential continuity fails: 403. The
   session is not `ready`: 409.

Where a step gives a JSON-RPC code, the response body is a JSON object
with members `jsonrpc` and `error`, and no `id` member. Other error
responses carry a plain-text body.

A POST that carries a request, meaning a message with both `id` and
`method`, receives an event stream. The stream starts with a priming
event that has an event identifier, a `retry` field of 1000
milliseconds, and empty data. It ends after the event that carries the
response to the request. The edge handles the requests of a session one
at a time: a request POST waits until the stream of the previous request
has ended. A POST that carries a notification or a response receives any
resulting output of the session as an event stream, or 202 if there is
none. The edge answers 202 at once if a request stream of the session is
open.

A DELETE is checked for Origin and admission as a POST is. It then
needs an `MCP-Session-Id` of a known session (400 or 404 otherwise, with
plain-text bodies) and credential continuity (403). The edge answers 410
for a session already in a terminal state. Otherwise it moves the
session to `deleted` and answers 204.

## Session Admission {#hosted-admission}

Every request, `initialize` included, MUST carry an `Authorization`
header with the `Bearer` scheme and a non-empty token. The edge answers
a request without one, or with a token that it does not accept, with 401
and a `WWW-Authenticate` challenge. If the edge publishes OAuth
protected resource metadata {{RFC9728}}, the challenge is `Bearer` with
a `resource_metadata` parameter that gives the metadata URL, and a
`scope` parameter when scopes are configured. Otherwise the challenge is
`Bearer` alone.

The edge accepts tokens in one configured mode:

* a static token, which has to equal the configured value;

* a JWT {{RFC7519}}, signed under a configured key or key set. A JWT
  that Chio issues is signed with ML-DSA-87 ({{RFC9964}},
  {{signing-wrapper}}). A JWT from an external identity provider can be
  signed with EdDSA, RS256, RS384, RS512, PS256, PS384, PS512, ES256, or
  ES384; these algorithms belong to the identity provider, not to Chio
  ({{security-suite}}). The edge rejects the token before its `nbf` time or at or after its `exp`
  time when those claims are present. When the corresponding expected issuer, audience, or protected
  resource is configured, it checks `iss`, the audience or `resource`
  claim; it also checks configured scopes;

* a token that the edge validates by OAuth token introspection
  {{RFC7662}}.

The edge has no unauthenticated mode.

A JWT or introspected token can bind the request to a sender through
members of its `cnf` claim. For `x5t#S256` and
`chioAttestationSha256`, the request MUST carry the header
`x-chio-mtls-thumbprint-sha256` or `x-chio-runtime-attestation-sha256`,
respectively, with a value equal to the claim. A failed check is 401.
This edge refuses Chio DPoP sender binding: it MUST reject
with 401 a token whose `cnf` carries `chioSenderKey` and any request
that carries a `DPoP` header, and MUST NOT admit either as a bearer.

The edge binds the authentication context of `initialize` to the
session. Every later request of the session MUST present the same
context: the same `Origin` value or none, and either the same static
token or, for a JWT or introspected token, the same principal, issuer,
subject, audience, scopes, and identity claims. When the edge recorded
a fingerprint of the token, the request MUST carry the same token. The
edge answers a mismatch with 403.

## Initialization {#hosted-initialization}

A client opens a session as follows:

1. The client sends an `initialize` request in a POST without an
   `MCP-Session-Id` header. The edge answers 400, with JSON-RPC code
   -32600, if the message has no `id` or if the POST carries an
   `MCP-Session-Id` header with any value. It creates no session in
   either case.

2. The edge creates a session in state `initializing`, with a new
   session identifier, a new kernel session, an agent key, and
   capability tokens for that key. It generates the session identifier
   from fresh randomness; clients treat it as opaque.

3. The edge answers with an event stream that holds a priming event and
   then the `initialize` response. If the response is a result, the
   edge sets `MCP-Session-Id` on the HTTP response, records
   `result.protocolVersion` as the session's version, and moves the
   session to `ready`. If the response is an error, for example for an
   unsupported version ({{versioning}}), the HTTP response has no
   `MCP-Session-Id` and the edge discards the session.

4. The client sends `notifications/initialized` in a POST with the
   session identifier. The edge then activates the kernel session. Until
   it does, the edge answers `tools/list`, `tools/call`, and the other
   operations of a session with JSON-RPC error -32002. It answers
   `ping` at any time.

Every `initialize` creates a new session, and the edge never
re-initializes an existing one. A client that sets
`toolCallChunkNotifications` within
`capabilities.experimental.chioToolStreaming`
to `true` in `initialize` receives streamed tool output as notifications
({{hosted-tool-calls}}). The result's `capabilities.experimental`
member advertises that feature as `chioToolStreaming` and describes
version selection as `chioProtocol` ({{versioning}}).

## Session States {#hosted-sessions}

{{fig-hosted-states}} shows the states of a hosted session.

~~~ aasvg
               initialize succeeds
initializing ----------------------> ready
                                       |
   +---------------+-------------+-----+-----------+
   | idle timeout  | DELETE      | shutdown        | drain
   v               v             v                 v
expired         deleted        closed          draining
                   ^                               |
                   +-------------------------------+
                           grace period ends
~~~
{: #fig-hosted-states title="Hosted Session States"}

A `ready` session becomes `expired` when no request has been accepted
for the idle period, which is 15 minutes by default. Each POST or GET
that the edge accepts restarts the idle period; an open stream does not.
An operator can drain a `ready` session, which then becomes `deleted`
when a grace period ends, 5 seconds by default. A DELETE moves any
session that is not in a terminal state to `deleted`, and an operator
shutdown moves it to `closed`.

The states `deleted`, `expired`, and `closed` are terminal, and a
terminal session never changes state. The edge answers a request to an
`initializing` or `draining` session with 409 and a request to a
terminal session with 410. It keeps a record of a terminal session for a
retention period, 30 minutes by default, and then answers 404.

The edge does not resume a terminal session. A client continues after
410 or 404 only by opening a new session. While a session is `ready`, a
client that loses a connection can keep sending requests with the same
session identifier and credentials. A response lost with its stream
cannot be recovered; only notifications can be replayed
({{hosted-replay}}).

## Notification Stream and Replay {#hosted-replay}

A client opens the notification stream of a session with a GET. The GET
needs an `MCP-Session-Id` header (400, with JSON-RPC code -32600,
otherwise) and an `Accept` header that lists `text/event-stream` (406
otherwise). The edge applies the Origin, admission, version,
continuity, and state checks of a POST. A session has at most one
notification stream: the edge answers a second GET with 409 while the
first stream is open. The stream carries only notifications, meaning
messages with `method` and without `id`. It has no priming event and
ends when its output channel closes or the client disconnects. A logical
session-state transition does not guarantee immediate closure of an
already open stream.

While a notification stream is open, the edge sends notifications only
on it. While none is open, it sends them on the stream of the current
request POST. A request stream also carries the edge's requests to the
client, which have both `method` and `id`.

Each event has an identifier of the form `<session-id>-<n>`, where
`<n>` is a decimal counter. The counter starts at 1 and counts every
event of the session on every stream, priming events included. The
counter is allocated when the edge creates an event, so its value does
not establish delivery order across streams or buffered events. For a
non-priming event, `data` is one JSON-RPC message; a priming event has
empty data. The edge sets no `event` field. The edge retains the last 64 notifications for replay and
retains no other events. Delivery on an open stream is best effort: the
edge drops events, without notice, for a reader that falls too far
behind.

A GET with a `Last-Event-ID` header asks the edge to replay the
notifications that followed that event. The edge splits the value at
its last hyphen. The part before it has to equal the session identifier,
and the part after it, the cursor, has to be an unsigned decimal
integer. The edge answers 409 and opens no stream if the value is
malformed or names another session, if it retains no notifications, or
if the cursor is below one less than the counter of the oldest retained
notification or above that of the newest. Otherwise it sends each
retained notification with a larger counter and then continues with live
notifications, without duplicates. After a 409, a client can open a
stream without `Last-Event-ID` and accept that it missed notifications.

An edge can serve several sessions through one connection to an
upstream tool server. In that configuration it delivers every
notification from the upstream server into every live session's queue.
Session workers filter resource updates by subscription and elicitation
completion by session context, and ignore unsupported notifications.

## Tool Calls {#hosted-tool-calls}

A `tools/call` request names the tool in `params.name` and passes
`params.arguments`, which defaults to an empty object. The edge answers
JSON-RPC error -32602 if `name` is absent or names a tool it does not
expose. Its `tools/list` lists only the tools that the session's
capability tokens authorize.

The client sends no capability token. The edge selects the first of the
session's tokens whose grants match the tool's server and name, the
arguments, and the model metadata ({{model-metadata}}). If no token
matches, the edge returns a result with `isError` set to `true` and does
not submit the call to the kernel, so no receipt records the call.
Otherwise the edge submits the call to the kernel with the selected
token, and the kernel evaluates it as it evaluates a native call
({{capability-verification}}). The submission carries no sender proof:
the kernel denies a call for which a matching grant requires one
({{sender-constraint}}).

The members of `params._meta` in {{tab-hosted-meta}} carry the other
inputs of a native request ({{tab-tool-call-request}}). `_meta` has to
be an object, and each member has to have the structure of its native
equivalent; the edge answers -32602 otherwise. The edge also answers
-32602 to a member name without its `chio` prefix (for example
`approvalToken`) and to `route_selection`.

| Member | Native equivalent |
|---|---|
| `chioRequestId` | `id` |
| `chioModelMetadata` | none ({{model-metadata}}) |
| `chioExecutionNonce` | `execution_nonce` |
| `chioGovernedIntent` | `governed_intent` |
| `chioApprovalToken` | `approval_token` |
| `chioApprovalTokens` | `approval_tokens` |
| `chioThresholdApprovalProposal` | `threshold_approval_proposal` |
| `chioSupplementalAuthorization` | `supplemental_authorization` |
| `chioRouteSelection` | none |
{: #tab-hosted-meta title="Chio Members of _meta in tools/call"}

`chioRequestId` is a non-empty string of at most 2048 UTF-8 octets, with
no leading or trailing whitespace and no control characters. The kernel
uses it as the request identifier. Without it, the edge uses the request
identifier bound in a presented execution nonce, or assigns a new
identifier to each call. A request that carries approval members or
`chioSupplementalAuthorization` MUST carry `chioRequestId`, and the approval
members have to follow the combination rules of {{native-messages}};
the edge answers -32602 otherwise. The kernel records `chioRouteSelection`,
an object, in the receipt's metadata as `route_selection`.

The following request is illustrative.

~~~ json
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "tools/call",
  "params": {
    "name": "echo",
    "arguments": {"text": "hi"},
    "_meta": {
      "chioRequestId": "req-7",
      "chioModelMetadata": {
        "model_id": "m-1",
        "safety_tier": "standard",
        "provider": "p"
      }
    }
  }
}
~~~

The edge returns the kernel's outcome as an MCP tool result:

* For an allowed call, `isError` defaults to `false`. A tool output already
  shaped as an MCP result can retain an existing `isError: true`. An object value becomes
  `structuredContent` plus a text rendering in `content`. A string value
  becomes one text item. A value that already has the members of a tool
  result keeps its existing fields. Missing `isError` defaults to `false`;
  missing `content` is synthesized only when `structuredContent` is present.

* For a denied, canceled, or incomplete call, and for a failure of the
  kernel to evaluate the call, `isError` is `true`. An ordinary error
  has one text item that states the reason. A retained streamed error
  instead describes the stream delivery in `content` and records the
  reason in `structuredContent.chioToolStream.reason`.

* For a call that needs a URL elicitation, the edge returns JSON-RPC
  error -32042 with `data.elicitations`.

The result does not contain the receipt. Receipt-bearing evaluation
paths sign and retain receipts as in the native integration. Kernel
evaluation errors and duplicate or stale request rejection can produce
an MCP error without a receipt. An edge configured with a
trust-control service appends each receipt to it, where the operator can
query it ({{receipt-query}}). When the kernel issues an execution
nonce, the edge returns it in `result._meta.chioExecutionNonce`.

If the client enabled chunk notifications at initialization, the edge
sends one `notifications/chio/tool_call_chunk` notification per chunk
before the result. Its `params` members are `requestId` (the JSON-RPC
`id` of the call), `chunkIndex`, `totalChunks`, and `chunk`. The
result's `structuredContent.chioToolStream` then has `mode` set to
`notification_stream`. Otherwise a retained stream's `chioToolStream` has `mode` set to
`collapsed_result` and carries every chunk in `chunks`. In both cases
`chioToolStream` also carries `totalChunks` and `terminalState`, which
is `completed` or `incomplete` in retained streamed results. Cancellation
is an exception: the edge returns a reason-only error result and omits
the stream summary and collapsed chunks. Chunk notifications can already
have been queued before that cancellation result.

## Model Metadata {#model-metadata}

A client can describe the model on whose behalf it calls a tool, in the
`chioModelMetadata` member of `_meta` ({{tab-model-metadata}}).

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `model_id` | string | REQUIRED | Model identifier |
| `safety_tier` | string | OPTIONAL | `low`, `standard`, `high`, or `restricted` |
| `provider` | string | OPTIONAL | Provider name |
| `provenance_class` | string | OPTIONAL | Replaced by the edge |
{: #tab-model-metadata title="Model Metadata"}

The edge has not verified this metadata, so it MUST set
`provenance_class` to `asserted`, whatever value the client sent. The
other provenance classes, `observed` and `verified`, are not available
to a client. The kernel evaluates model constraints ({{constraints}})
against the metadata; those constraints do not consider the provenance
class. The kernel records the metadata in the receipt's
`metadata.model_metadata` member, where `provenance_class` is always
present. For the request above, the receipt records:

~~~ json
{
  "model_metadata": {
    "model_id": "m-1",
    "provenance_class": "asserted",
    "provider": "p",
    "safety_tier": "standard"
  }
}
~~~

# Trust-Control Interface {#trust-control}

The trust-control service offers an HTTP interface {{RFC9110}} whose
paths begin with `/v1` ({{versioning}}). Request and response bodies are
JSON objects with camelCase member names, except at the revocation
endpoint ({{revocation}}). Nested capability tokens, receipts, and
attestation statements keep their own member names. This section
specifies caller authentication ({{trust-control-credentials}}) and four
endpoints: issuance, delegated issuance, receipt query, and revocation.

An error response has the body `{"error": "<message>"}`, and its status
code gives the class of error. The service rejects a body or query
string that does not parse into the structure defined here with a 4xx
status, which can carry a different body. That rejection follows the
credential checks ({{trust-control-credentials}}). The service answers
503 when it sheds load, which can precede them.

## Caller Credentials {#trust-control-credentials}

A caller authenticates with a caller credential: a secret that the
service's operator configures. Each credential has:

* an identifier;

* a kind, `caller` or `deployment`;

* a nonempty set of scopes;

* a tenant authority: either the whole deployment that the service
  serves, or one named tenant of that deployment.

A request presents the secret in exactly one `Authorization` header
with the `Bearer` scheme and a nonempty value. The service holds only
the SHA-256 digest of each secret. It compares the digest of the
presented value with the digest of every configured credential in
constant time, and the credential whose digest matches authenticates the
request. No two credentials share a secret. How an operator configures
credentials is outside the scope of this document.

A scope is a name such as `receipts:read` from a closed set. The service
refuses at load time a credential that names a scope outside that set.
Each endpoint requires one scope, and some endpoints also require a
`deployment`-kind credential or deployment tenant authority.
{{tab-trust-control-routes}} gives the requirements of the endpoints
this section specifies; "Any" admits either kind and either tenant
authority. Other endpoints of the service, and the scopes
they require, are outside the scope of this document.

| Method | Path | Scope | Credential |
|---|---|---|---|
| POST | `/v1/capabilities/issue` | `capabilities:issue` | `deployment` kind, deployment authority |
| POST | `/v1/federation/capabilities/issue` | `federation:write` | Deployment authority |
| GET | `/v1/receipts/query` | `receipts:read` | Any |
| POST | `/v1/revocations` | `revocations:write` | Deployment authority |
| GET | `/v1/revocations` | `revocations:read` | Deployment authority |
{: #tab-trust-control-routes title="Trust-Control Endpoint Credentials"}

The service MUST perform these checks, in this order, before it reads
the request body or parses the query string, and refuse the request at
the first that fails:

1. The request carries none of the headers by which the nodes of a
   clustered service authenticate to each other (401).

2. The request presents a credential, as above (401).

3. The credential holds the endpoint's scope (403).

4. If the endpoint requires a `deployment`-kind credential, the
   credential is of that kind (403).

5. If the endpoint requires deployment tenant authority, the credential
   has it (403).

A 401 response carries `WWW-Authenticate: Bearer`. A refusal has the
error body above.

A node of a clustered service that is not the leader forwards an
issuance, delegated issuance, or revocation request to the leader with
the caller's own `Authorization` header, so the leader repeats these
checks for the same credential. The nodes authenticate to each other
for replication by a mechanism outside the scope of this document. A
clustered service also adds members that describe the node that handled
a request.

## Capability Issuance {#issuance}

`POST /v1/capabilities/issue` issues a direct capability token, one with
an empty delegation chain. {{tab-issue-request}} lists the request
members. A 200 response has one member, `capability`, which holds the
token ({{capability-structure}}). A caller authenticates with a
`deployment`-kind credential holding `capabilities:issue` and deployment
tenant authority ({{trust-control-credentials}}).

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `subjectPublicKey` | string | REQUIRED | Subject's ML-DSA-87 public key, a `pk1.` value ({{key-encoding}}) |
| `scope` | object | REQUIRED | Requested scope ({{scope-and-grants}}) |
| `ttlSeconds` | integer | REQUIRED | Requested lifetime in seconds |
| `runtimeAttestation` | object | OPTIONAL | Runtime attestation statement; omitted when absent |
{: #tab-issue-request title="Issuance Request Members"}

The service signs the token with its capability-issuance key. The
token's `subject` is the KeyId of `subjectPublicKey` ({{key-id}}), its `issued_at` is the current time,
and its `expires_at` is `issued_at` plus `ttlSeconds`, saturating at the
unsigned 64-bit maximum (2^64 - 1). Its scope is the
requested scope, to whose grants the service's issuance policy can add
constraints. The service answers:

* 400 if `subjectPublicKey` is not a valid key, or if
  `runtimeAttestation` has a malformed `workload_identity` or one that
  conflicts with a SPIFFE URI in `runtime_identity`;

* 403 if its issuance policy denies the request, including when it
  rejects the runtime attestation;

* 409 if the authority backend is not configured or its configuration
  conflicts with the issuance mode;

* 500 for any other failure.

A runtime attestation statement is a normalized result from an
attestation verifier, with members `schema`, `verifier`, `tier`
(`none`, `basic`, `attested`, or `verified`), `issued_at`, `expires_at`,
`evidence_sha256`, and the OPTIONAL `runtime_identity`,
`workload_identity`, and `claims`. The service rejects a statement
outside its validity interval (`issued_at` <= now < `expires_at`).
Configured trust and assurance policies determine acceptance and effective
tier; without trust rules, untrusted evidence can be downgraded to `none`.
That effective tier selects any configured scope and lifetime ceilings. Attestation evidence formats and their appraisal are outside
the scope of this document.

## Delegated Issuance {#delegated-issuance}

`POST /v1/federation/capabilities/issue` issues a capability token to
the subject of an Agent Passport presentation, optionally within a
signed delegation policy. Passports and presentations
are outside the scope of this document; this section specifies the
delegation policy and the checks that bound the issued token. A caller
authenticates with a credential holding `federation:write` and
deployment tenant authority ({{trust-control-credentials}}).

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `presentation` | object | REQUIRED | Passport presentation; its format is outside this document |
| `expectedChallenge` | object | REQUIRED | Challenge that the presentation answers; its format is outside this document, except its `verifier` member, a string that names the verifying service |
| `capability` | object | REQUIRED | Requested token: `scope` (object, {{scope-and-grants}}) and `ttl` (integer, seconds) |
| `admissionPolicy` | object | OPTIONAL | Admission policy for enterprise identities; outside this document |
| `enterpriseIdentity` | object | OPTIONAL | Enterprise identity of the subject; outside this document |
| `delegationPolicy` | object | OPTIONAL | Signed delegation policy ({{tab-delegation-policy}}) |
| `upstreamCapabilityId` | string | OPTIONAL | Parent capability that the delegation policy names |
{: #tab-delegated-request title="Delegated Issuance Request Members"}

A `delegationPolicy` has two members: `body` ({{tab-delegation-policy}})
and `signature`, the signature of `signerPublicKey` over the canonical
encoding of `body` ({{signing-input}}).

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `schema` | string | REQUIRED | `chio.federated-delegation-policy.v1` |
| `issuer` | string | REQUIRED | Party that grants the delegation |
| `partner` | string | REQUIRED | Party that receives it |
| `verifier` | string | REQUIRED | Service that may issue under the policy |
| `signerPublicKey` | string | REQUIRED | Key that signs the policy ({{key-encoding}}). `TODO(pq-code)`: confirm whether this member carries a `pk1.` key or a KeyId. |
| `createdAt` | integer | REQUIRED | Start of validity, in Unix seconds |
| `expiresAt` | integer | REQUIRED | End of validity, in Unix seconds |
| `ttlSeconds` | integer | REQUIRED | Largest lifetime of an issued token |
| `scope` | object | REQUIRED | Largest scope of an issued token |
| `purpose` | string | OPTIONAL | Stated purpose |
| `parentCapabilityId` | string | OPTIONAL | Parent capability to which the policy is bound |
{: #tab-delegation-policy title="Delegation Policy Body Members"}

The service MUST perform these checks, in this order, and reject the
request at the first that fails:

1. If the service has a configured public URL, `expectedChallenge`'s
   `verifier` equals it (400).

2. If `delegationPolicy` is present: its `schema` is the value above,
   `createdAt` <= `expiresAt`, `ttlSeconds` is greater than 0, the
   signature verifies, `createdAt` <= now <= `expiresAt`, and its
   `verifier` equals the challenge's `verifier` and the configured
   public URL, if any (400 for each).

3. If `delegationPolicy` is present, the requested token is within its
   ceiling: the requested scope is a subset of the policy's `scope`
   ({{attenuation}}), `ttl` <= `ttlSeconds`, and now plus `ttl`, saturating
   at the unsigned 64-bit maximum, is at most `expiresAt` (403).

4. `upstreamCapabilityId`, if present, equals the policy's
   `parentCapabilityId`, and a policy `parentCapabilityId` is present
   only with `upstreamCapabilityId` (400).

5. The presentation verifies against the challenge and the service's
   verifier policy, by rules outside this document (400, 403, or 409).

6. If `upstreamCapabilityId` is present, the service holds a record of
   that capability imported from the operator that issued it (404), the
   policy's `signerPublicKey` is the key that shared the record, and the
   requested scope and expiry fit within the parent's (403). Importing
   such records is outside the scope of this document.

7. If `delegationPolicy` is present, `signerPublicKey` is one of the
   keys that the service's capability authority trusts (403).

Steps 6 and 7 together make issuance through an imported upstream
capability same organization only. The policy signer must be both the
key that shared the imported record and a key of the local authority,
so two organizations with different keys cannot pass both checks.

The service then issues a direct token from its authority key to the
presentation's subject, with the requested `scope` and `ttl`, under its
issuance policy (403 if that policy denies it). With a delegation
policy, the service records the policy as the lineage parent of the new
token (409 if it has no receipt store) and returns the identifier of
that record. The delegation appears in the service's records, not in the
token's delegation chain ({{delegation}}).

A 200 response has the members in {{tab-delegated-response}}.

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `subject` | string | REQUIRED | The presentation's subject as a `did:chio` identifier ({{did-chio}}) |
| `subjectPublicKey` | string | REQUIRED | The subject key |
| `verification` | object | REQUIRED | Result of verifying the presentation; outside this document |
| `capability` | object | REQUIRED | The issued token |
| `enterpriseIdentityProvenance` | object | OPTIONAL | Outside this document |
| `enterpriseAudit` | object | OPTIONAL | Outside this document |
| `delegationAnchorCapabilityId` | string | CONDITIONAL | Present when `delegationPolicy` was: identifier of the recorded lineage parent |
{: #tab-delegated-response title="Delegated Issuance Response Members"}

## Receipt Query {#receipt-query}

`GET /v1/receipts/query` returns the stored receipts that match its
query parameters ({{tab-receipt-query}}). Every parameter is OPTIONAL,
and the filters that are present all apply.

| Parameter | Type | Selects receipts |
|---|---|---|
| `capabilityId` | string | whose `capability_id` equals the value |
| `toolServer` | string | whose `tool_server` equals the value |
| `toolName` | string | whose `tool_name` equals the value |
| `outcome` | string | whose decision is the value: `allow`, `deny`, `cancelled`, or `incomplete` |
| `since` | integer | whose `timestamp` is at or after the value (Unix seconds) |
| `until` | integer | whose `timestamp` is at or before the value |
| `minCost` | integer | whose charged cost, in minor units ({{monetary-amounts}}), is at least the value |
| `maxCost` | integer | whose charged cost is at most the value |
| `costCurrency` | string | whose charged cost is in this currency ({{ISO4217}}) |
| `agentSubject` | string | whose subject KeyId equals the value; the capability's subject is used only when the receipt subject is absent |
| `cursor` | integer | after this position ({{receipt-query-paging}}) |
| `limit` | integer | up to this many; default 50, clamped to the range 1 to 200 |
{: #tab-receipt-query title="Receipt Query Parameters"}

The service MUST reject the query with 400 if `minCost` exceeds
`maxCost`, if `minCost` or `maxCost` is present without
`costCurrency`, or if `costCurrency` is not exactly three uppercase
ASCII letters. It answers an `outcome` outside the four values with
500. A receipt without cost data matches no cost filter.

A caller authenticates with a credential holding `receipts:read`
({{trust-control-credentials}}). A query authenticated by a credential
with deployment tenant authority reads all receipts. A query
authenticated by a credential bound to one tenant returns only receipts
whose `tenant_id` is that tenant.

### Paging {#receipt-query-paging}

The service orders matching receipts by their position in its store,
ascending, and returns those whose position is greater than `cursor`.
The response has three members, and a fourth, `snapshot`, when the
service answered from an authenticated query snapshot:

`snapshot`:
: OPTIONAL. An object that states the as-of point of the answer: every
  entry of the service's receipt claim log at or below `throughEntrySeq`
  is included and none above it. Its members are `id`, a string that
  names the snapshot version for diagnostics; `throughEntrySeq`, an
  integer; `checkpointSeq`, an integer, or `null` when the snapshot has
  no verified checkpoint; `observedAt`, an integer in Unix milliseconds,
  the observation time of the newest log head the snapshot fully
  covers; and `recertifiedAt`, an integer in Unix milliseconds, the
  completion time of the last full authentication of the whole history.
  Entries above the range of the checkpoint at `checkpointSeq` are
  authenticated by receipt signature only. A client MUST NOT send `id`
  as `cursor`. The member is absent when the answer did not come from a
  snapshot.

`totalCount`:
: The number of receipts that match the filters, regardless of `cursor`
  and `limit`.

`nextCursor`:
: The position of the last receipt returned when the page is full, and
  `null` otherwise.

`receipts`:
: An array of receipt objects ({{receipt-structure}}).

A client pages by passing `nextCursor` as `cursor` until `nextCursor` is
`null`; the last page can be empty. Positions are not otherwise
exposed. The service verifies the signature of each receipt before it
returns it, and it fails the query with 500 if a stored receipt does not
verify. A query that matches nothing returns:

~~~ json
{"nextCursor": null, "receipts": [], "totalCount": 0}
~~~

## Revocation {#revocation}

The revocation endpoint departs from the camelCase convention of this
section: its request members, query parameters, and response members
are snake_case, and the service refuses an unknown request member or
query parameter with 400.

`POST /v1/revocations` revokes a capability. Its request body has two
REQUIRED members:

`capability_id`:
: A string that identifies the capability.

`reason`:
: One of `operator_request`, `credential_compromise`,
  `principal_offboarded`, `tenant_offboarded`, `policy_withdrawn`, or
  `incident_response`.

~~~ json
{"capability_id": "cap-1", "reason": "operator_request"}
~~~

A caller authenticates with a credential holding `revocations:write`
and deployment tenant authority ({{trust-control-credentials}}).
The service records the identifier as revoked without checking that it
names an issued capability, so a caller can revoke an identifier before
any token uses it. It answers 200 only after the revocation is visible in its store,
400 for a body that is not this structure, 409 if it has no revocation
store, and 503 if the store fails. A 200 response has these members:

`entry`:
: The stored revocation entry. If the identifier was already revoked,
  the entry keeps the `revoked_at` and `reason` of the first revocation.

`newly_revoked`:
: `true` if this request recorded the entry, and `false` if the
  identifier was already revoked.

`roots_matched`:
: The number of capabilities that the target names and that stand
  revoked after the request.

`roots_revoked`:
: How many of those this request marked revoked.

A revocation entry is a JSON object with these members:

`schema`:
: `chio.revocation-entry.v1`.

`entry_id`:
: `rev_` followed by the lowercase hexadecimal SHA-256 digest of the
  octets of `chio.revocation-entry-id.v1`, a zero octet, `target_kind`,
  a zero octet, and `target_value`.

`target_kind`:
: The kind of target: `capability_id` for an entry that this endpoint
  records. Other kinds are `root_policy_rule`, `anchor_subject`,
  `tenant_tag`, and `replay_key`; their entries are recorded by means
  outside this document.

`target_value`:
: The target identifier, here the `capability_id` of the request.

`revoked_at`:
: The time of the first revocation, in Unix seconds.

`reason`:
: The reason of the first revocation.

`GET /v1/revocations`, authenticated by a credential holding
`revocations:read` and deployment tenant authority, reports revocation
state. With the parameter
`capability_id`, it reports one capability and accepts no other
parameter. The response has the members
`capability_id`, the identifier; `revoked`, a boolean; and `entry_id`,
the `entry_id` of the entry that revokes the capability, or `null` when
`revoked` is `false`.

~~~ json
{"capability_id": "cap-1", "revoked": false, "entry_id": null}
~~~

Without `capability_id`, the endpoint returns a page of entries. Its
OPTIONAL parameters are `after`, an entry sequence number (default 0);
`limit`, the largest number of entries to return (default 100, and 400
outside the range 1 to 500); and `kind`, a `target_kind` value that
selects entries of that kind. The response has the members `entries`,
an array of objects with members `entry_seq` (integer) and `entry` (a
revocation entry), in ascending `entry_seq` order after `after`;
`next_after`, the last `entry_seq` returned, or `after` when `entries`
is empty; and `head`, the highest stored entry sequence number. Both
forms answer 409 if the service has no revocation store and 503 if the
store fails.

Capability revocation is separate from the status of keys in the key
directory ({{key-status}}). A revoked capability stays revoked. A key
revocation denies the artifacts under that key that are anchored after
the revocation's log position.

A kernel learns of a revocation only when it checks. Before it
dispatches a call, the kernel checks the revocation state of the
token's `id` and of each capability in the token's delegation chain
({{capability-verification}}). A kernel configured with a trust-control
service makes each check a `GET /v1/revocations` request with
`capability_id` set to the identifier, reads `revoked`, and keeps no
cache. A response whose `capability_id` differs from the identifier, or
whose `entry_id` is not the identifier's entry when `revoked` is `true`
or is not `null` when `revoked` is `false`, is a failed check. The
kernel MUST deny the call, with a signed receipt, if any identifier is
revoked or if a check fails. The trust-control service does not notify
kernels of revocations. The reference native driver does not notify
agents; the optional `capability_revoked` message remains a permitted
wire allocation ({{native-messages}}).

# Versioning and Negotiation {#versioning}

Each wire surface has its own version selector. A version match on one
surface does not establish a match on another surface.

For the native transport, this document defines `chio-wire-v1`. The
agent and kernel establish that value out of band. Native messages carry
no in-band version field. A kernel that cannot accept the agreed version
closes or resets the transport. Registry code 1000 classifies that
out-of-band incompatibility; there is no native numeric-error frame or
implemented in-band version exchange.
There is no native downgrade exchange.

The hosted edge selects by exact match from its supported set. This
document defines MCP version `2025-11-25`. The client sends
`params.protocolVersion` in `initialize`; the response carries
`result.protocolVersion`. The client carries the selected value in
`MCP-Protocol-Version` on subsequent requests. The hosted edge rejects an
initialization-time mismatch with JSON-RPC code -32600 and Chio code 1000.
An omitted initialize selector uses the compatibility default. A later
HTTP version-header mismatch produces HTTP 400 with a plain-text body,
not that JSON-RPC error; an omitted header is tolerated. Session admission
and state handling are specified in {{hosted-mcp}}.

The trust-control interface uses the path prefix `/v1`. A client selects
that prefix explicitly. There is no downgrade negotiation for that
interface. Future prefixes are separate interface versions.

# Error Model {#errors}

Errors describe a failed operation, not proof that a side effect did not
occur. In particular, an incomplete outcome records uncertainty about
the tool's terminal state. Before repeating an operation with side
effects, an agent determines whether it completed or uses the tool's own
idempotency contract.

## Error Registry {#error-registry}

The numeric registry has eight categories: `protocol`, `auth`,
`capability`, `guard`, `budget`, `tool`, `internal`, and `transaction`.
{{iana-error-codes}} gives every initial allocation. The transaction
entries reserve identifiers used by related evidence profiles;
this document does not define those profiles.

A transient flag describes whether a changed condition can permit a
later attempt. It is not permission to repeat the same request without
change. The retry strategy is part of each allocation. For example,
`auth_missing_or_invalid` requires fresh credentials, and
`budget_exhausted` requires a budget change or reconciliation. A revoked
token stays revoked even though a newly issued token can authorize a
later call. Tool and internal failures use bounded backoff.

## Surface Mappings {#error-mapping}

A native error is a `tool_call_response` whose result has `status: err`.
The nested error has `code` and, for variants carrying diagnostic text,
`detail`. The native names are `capability_denied`,
`capability_expired`, `capability_revoked`, `policy_denied`,
`tool_server_error`, and `internal_error`. They map to registry codes
2100, 2101, 2102, 3100, 5100, and 6100 respectively. A registry allocation
does not add a variant to the closed native error union.

Hosted errors use JSON-RPC and, where supplied, a Chio code in error
data. The registered mappings are -32600 for unsupported version and
invalid request shape, and -32002 for a session that is not initialized.
Authentication failures can occur at HTTP session admission before a
JSON-RPC response exists. A client keeps HTTP status, JSON-RPC code, and
Chio code distinct.

# Security Considerations {#security}

This section describes the threats that Chio addresses, the controls that
address them, and the risks that remain. It follows the order in which
authority moves: issuance, delivery to the kernel, admission, dispatch to
a tool server, and the receipt.

## Assets and Trust Boundaries {#security-boundaries}

The assets are capability tokens and delegation state, session
identifiers and sender bindings, the authenticity of the kernel, the
confinement of tool execution, the integrity of receipts and of the
decisions they record, and the availability of the kernel and its
services.

Authority crosses five boundaries: from the trust-control service to the
agent at issuance, from the agent to the kernel over the native transport
or the MCP binding, inside the kernel at admission, from the kernel to a
tool server at dispatch, and from the kernel to any verifier through the
receipt. The kernel is the component that must be trusted at every
boundary except the last, where the receipt lets a verifier check the
kernel's statements with a key that it trusts for the kernel.

## Transport Security {#security-transport}

{{tab-transport-security}} states the transport requirements for each
surface. TLS supplies channel protection; {{RFC8446}} defines TLS 1.3.

| Surface | TLS | Mutual TLS | Without transport security |
|---|---|---|---|
| Native transport | REQUIRED across hosts or untrusted networks | REQUIRED when the peer's identity is part of the authorization decision | Conformant only over a same-host socket or loopback, for development |
| MCP binding | REQUIRED for any non-loopback deployment | REQUIRED when the session's sender binding is an mTLS certificate thumbprint | Conformant only on loopback or in a test harness |
| Trust-control interface | REQUIRED for any non-loopback deployment | REQUIRED for service-to-service deployments that rely on transport identity | Conformant only on loopback |
| Kernel to tool server | Provided by mutual TLS when networked | REQUIRED over TCP across processes or hosts | Not conformant for production over a network |
{: #tab-transport-security title="Transport Security Requirements"}

A deployment that is missing a transport property that
{{tab-transport-security}} requires MUST deny the request or restrict
itself to a local development configuration. A deployment MUST NOT claim
confidentiality, peer authentication, or replay resistance for traffic it
carries in plaintext across a network.

On internal links between Chio Rust processes, the connection MUST
use TLS 1.3 with the key exchange group `MLKEM1024`
{{I-D.ietf-tls-mlkem-11}} and no other group, and ML-DSA-87
certificates. A public listener serving browsers, non-Rust SDKs or
other third parties uses TLS 1.3, MUST
require the group `X25519MLKEM768` or `SECP384R1MLKEM1024`, and uses
WebPKI certificates. A browser-facing listener uses a P-384 leaf key,
under the public profile. Chio performs no key exchange outside
TLS and encrypts no data to a recipient's public key.

A hosted edge can run behind a proxy that terminates TLS and passes the
client certificate's thumbprint to the edge in a request header. The
edge then trusts that header. An operator MUST ensure that only the proxy
can reach the edge, because a client that reaches the edge directly can
set the header itself.

## Token Theft and Replay {#security-token-theft}

A capability token that is not sender-constrained is a bearer token for
its validity interval: anyone who obtains it can present it. Signatures,
validity intervals, and revocation bound the damage, and a sender proof
({{sender-constraint}}) removes it for grants that require one.

The native transport carries no sender proof ({{native-messages}}), and
it has no anti-replay marker of its own: a captured frame that carries a
bearer token can be replayed until the token expires or is revoked. The
MCP binding can bind a session to a sender key or a certificate
thumbprint ({{hosted-mcp}}). Operators SHOULD issue tokens with the
shortest validity interval that the task allows, SHOULD require sender
constraint for sensitive or cross-host flows where the surface supports
it, and SHOULD revoke a token as soon as its holder is suspected of
compromise ({{revocation}}).

An HTTP surface that presents capability tokens by reference
({{sizes}}) returns a random handle bound to the verified source (the
mutual-TLS peer certificate or a proof of possession under the subject
key) that presented the token. A stolen handle is useless to any other
caller. A content hash of a token identifies the token but
never authorizes a call, so knowing a token's hash grants nothing.

A kernel records the nonces of sender proofs it has accepted, and a
kernel that restarts or fails over without that record accepts a replayed
proof again within the proof's lifetime. Deployments that run several
kernel instances, or restart them, SHOULD keep that record in shared,
durable storage.

## Kernel Impersonation and Receipt Trust {#security-kernel-trust}

A receipt names the key that signed it by KeyId (`signer`), so a valid
signature proves only that the holder of that key signed the receipt.
A verifier MUST resolve `signer` to a key that it trusts for the
receipt-signing role of the kernel that it expects to have made the
decision, pinned in its configuration or enrolled in a key directory
whose cold root it pins ({{trust-modes}}), before it treats a receipt
as evidence. A key that arrives only in an unsigned side table does not
qualify ({{key-id}}). Receipt
verification therefore depends on how a deployment distributes kernel
keys; this document does not define a public transparency system for
them ({{checkpoint-claims}}).

In the same way, a kernel accepts a capability token only from an issuer
in its configured set of trusted issuer keys ({{capability-verification}}).
Distributions SHOULD pin or securely provision kernel keys, issuer keys,
and certificates, rather than learning them from the traffic they
protect.

Capability tokens carry no audience. Any kernel that trusts a token's
issuer accepts the token for the grants it names. Operators that run
kernels in different trust domains SHOULD use a distinct issuer key for
each domain, so that a token issued for one domain is not accepted in
another.

## Delegation Abuse {#security-delegation}

An attacker who holds a delegated token can try to widen its scope,
truncate its lineage, or claim a parent it does not hold. The attenuation
proof and the chain-binding rule ({{attenuation}}, {{chain-binding}})
make a claimed parent scope verifiable against the trust root or the
previous delegation link, and delegated issuance at the trust-control
service cannot exceed its signed delegation policy
({{delegated-issuance}}).

The kernel checks the revocation state of a token and of each ancestor
that its delegation chain names ({{capability-verification}}), so
revoking a token denies every descendant whose chain names it. Operators
SHOULD revoke the parent token when they suspect a compromise anywhere
below it.

The kernel enforces delegated budget shares against the state it has
recorded about sibling tokens ({{budget-shares}}). Two kernels that do
not share that state each admit children up to the full share, so a
deployment that spreads one delegation family across kernel instances
needs a single authority for that state to keep the bound.

## Cryptographic Suite and Security Claim {#security-suite}

Chio makes exactly one claim about its security level:

> ML-DSA-87 signatures over a 128-bit-collision hash layer.

Every KeyId, Merkle root, content hash, and scope hash is a SHA-256
value, so anything that Chio binds by hash is bound at 128-bit
collision strength. A signature's binding to its body goes through
SHA-512 inside the signing wrapper ({{signing-wrapper}}). This document
makes no other claim about security level.

The SLH-DSA-SHA2-256s seal ({{seals}}) delivers exactly three things:

1. Releases cannot be forged.

2. Receipts under a sealed checkpoint head stay provable after a break
   of ML-DSA-87.

3. A cold root survives from which a replacement suite can be enrolled
   ({{signature-suites}}).

The seal does not protect live authorization. Capability tokens,
sender proofs, session traffic, approvals, and unsealed receipts rest
on ML-DSA-87 alone. An attacker who can forge ML-DSA-87 signatures can
forge them under keys that are already enrolled.

Chio has one suite and no member that names an algorithm, so there is
no weaker suite for an attacker to select. A verifier refuses an
artifact that carries an `algorithm` member ({{signing-input}}), a
signed message that is not a 152-octet version 2 wrapper
({{signing-wrapper}}), and any key or signature encoding outside
{{tab-encodings}}.

An attacker who removes the seal from a checkpoint head reduces at most
an `archive-verified` result to `signature-verified`
({{verification-results}}). A verifier that requires
`archive-verified`, as an offline evidence verifier does, detects the
stripped seal.

An attacker who forges an unsealed key revocation achieves at most a
provisional revocation, which the next sealed head drops
({{key-status}}). Until then, the forged revocation denies new
artifacts under the key; it does not invalidate artifacts proven under
an earlier sealed head. A `Suspend` event needs the signatures of the
recovery quorum.

A signer that cannot draw fresh randomness fails rather than signing
deterministically ({{signature-suites}}). A fault during hash-based
signing can disclose key material, so a sealer verifies each seal
before release and never seals a message that it received over a
network ({{seals}}).

A Chio deployment also depends on cryptography that third parties
control: the algorithms of external identity providers' JWTs
({{hosted-admission}}), WebPKI certificates and the hybrid key exchange
groups of listeners that serve third parties ({{security-transport}}),
attestation evidence chains ({{issuance}}), TLS links to an operator's
database, which can negotiate a classical group when the database
server offers nothing else, and the accounts and consensus of external
ledgers used by settlement profiles. Their
security is that of the third party. A Chio artifact that records such
a dependency carries the third-party artifact's digest, not an
algorithm member.

## Canonicalization {#security-canonicalization}

Signatures cover the signing wrapper of canonical bytes
({{signing-wrapper}}, {{canonical-json}}), so two parties
that parse the same bytes differently can disagree about what was
signed. JSON objects with duplicate member names are the usual source of
such disagreement. Verifiers SHOULD reject a signed object that contains
duplicate member names rather than resolving them. Intermediaries MUST
preserve every member and value in the artifact's typed signing
projection when forwarding it. They MAY change insignificant JSON
whitespace and member order, since verification reconstructs canonical
bytes ({{native-receiver}}). They MUST NOT add unauthenticated members
and represent them as part of the signed statement.

## Tool Server Confinement {#security-tool-servers}

The kernel decides whether a call reaches a tool server, and it checks
the server, the tool, and the arguments against the grant before
dispatch. It does not constrain what the tool server does once it runs.
A tool server MUST be treated as less trusted than the kernel unless it
runs in the same reviewed binary and privilege domain. Operators SHOULD
confine tool servers with operating-system or container isolation,
least-privilege file system access, and outbound network controls. A
compromised tool server keeps whatever host privileges it was given.

## Resource Exhaustion {#security-dos}

A kernel rejects native frames larger than the maximum payload length
before allocating a buffer for them ({{native-framing}}). The MCP binding
limits each session to one notification stream and never resumes a
session that has reached a terminal state ({{hosted-sessions}}).
Deployments SHOULD apply rate, concurrency, and time limits at the hosted
edge and the trust-control service, and SHOULD bound per-session buffers
and queues. An authenticated caller can still spend its own budget and
queue share; budgets bound the cost of that, not its occurrence.

## Budgets and Approvals {#security-budgets}

A budget hold is reserved before dispatch and captured once
({{budget-holds}}); a kernel denies a request that tries to capture a
hold a second time. Approval tokens and threshold approvals are single
use ({{approval-tokens}}, {{threshold-approval}}), and a kernel records
the ones it has accepted. As with sender proofs, loss of a singular
approval's replay record can allow replay within its validity interval,
so deployments relying on singular approvals SHOULD keep that record in
durable storage. Threshold approval MUST use the durable admission
replay reservation in {{threshold-verification}} and MUST deny admission
when that durable reservation is unavailable.

Threshold approval counts distinct keys. Distinct keys are not distinct
people or organizations: an operator who configures an eligible key set
decides how independent the approvers are.

## Checkpoint Equivocation {#security-checkpoints}

A kernel signs its own checkpoints, so a kernel whose key is compromised,
or a dishonest operator, can sign two checkpoints that disagree and show
each to a different verifier. The checkpoint sealer takes its heads from
the local log store ({{seals}}), so a sealed head does not prevent an
operator who controls that store from equivocation. Consistency proofs let a verifier detect
the disagreement when it holds both checkpoints
({{consistency-proofs}}); nothing in this document makes a verifier hold
both. {{checkpoint-claims}} states what a verified checkpoint establishes.

## Provenance Inflation {#security-provenance}

Callers can supply context that the kernel cannot check, such as model
metadata and call-chain information. The kernel records such context as
`asserted` ({{provenance}}, {{model-metadata}}). A report or export MUST
NOT present `asserted` context as `observed` or `verified`.

## Attestation {#security-attestation}

Attestation evidence can inform issuance ({{issuance}}), but it does not
authorize a call by itself. A profile that binds an attestation digest to
a token MUST also bind the request to the token's sender, by a sender
proof or by mutual TLS continuity, on the same request.

## Clock Skew {#security-clock-skew}

A kernel treats a token as expired when its clock reaches `expires_at`
and as not yet valid while its clock is before `issued_at`, with no
tolerance for skew ({{capability-verification}}). An issuer whose clock
runs ahead of the kernel's produces tokens that the kernel rejects at
first, and a kernel whose clock runs behind accepts tokens after they
expire. Issuers and kernels need synchronized clocks.

# Privacy Considerations {#privacy}

Blocking dispatch does not remove attempted arguments from a denial
receipt. A pre-invocation guard can deny an attempt while its raw arguments
remain in signed audit evidence; protect receipt storage and read access
independently of tool admission.

Receipts are designed to be kept and shown to other parties, and they
contain more than a verdict. A receipt records the tool server and tool,
the capability identifier, the call's parameters as the agent sent them
together with their hash, a hash of the output, the guards that were
evaluated and their evidence, the chain of actors that the kernel
attributes the call to, the time, and, in multi-tenant deployments, the
tenant ({{receipt-structure}}). A receipt has no dedicated output field. Free-form metadata can still
contain output or other sensitive data.

Parameters are the most sensitive part. Because a receipt signs the
parameters that the agent sent, anyone who can read the receipt can read
them, including secrets or personal data that the agent placed there.
Agents and tool designers SHOULD keep secrets and personal data out of
tool arguments where the tool allows it. Deployments that handle
regulated data SHOULD evaluate a guard that detects and redacts or blocks
sensitive values before the call, and SHOULD restrict who can query
receipts.

Leaving the output out of a receipt does not hide a predictable output.
The `content_hash` of a value result is an unsalted SHA-256 digest of
its canonical JSON ({{content-hash}}). The per-chunk digests in stream
metadata and a child receipt's `outcome_hash` ({{child-receipts}}) are
computed the same way. The signing nonce ({{receipt-signing}}) is
placed in metadata and does not enter these digests. A reader who can
enumerate the plausible outputs of a call can hash each candidate and
compare: a boolean, an approval verdict, a status code, or a short
identifier is recovered this way, even when the arguments carry nothing
sensitive. The same reader can also tell whether two receipts record
identical outputs. A receipt therefore discloses any low-entropy output
to everyone who can read it.

Deployments that share receipts beyond the parties entitled to the
output need to account for this. Mitigations include limiting such
receipts to that audience, designing tools whose outputs carry enough
entropy to resist enumeration, and a future profile that binds a salted
or keyed commitment to the output instead of the plain digest, with the
salt or key disclosed only to parties entitled to check the content.
Apart from the delivery-mismatch commitment ({{content-hash}}), which
does not bind the delivered output, this document defines no such
commitment.

Receipts are linkable. The capability identifier and the subject key
connect every call made under one token, and a delegation chain reveals
who delegated to whom. A party that sees many receipts can build a
profile of an agent's activity and of the organization behind it.

The `redaction_mode` field records how much of a receipt's detail was
redacted when it was signed or exported. It describes the receipt; it
does not by itself remove anything.

A trust-control service limits receipt queries by tenant
({{receipt-query}}). A credential bound to one tenant sees that tenant's
receipts; a credential with deployment tenant authority sees all of
them. Checkpoints commit to batches of receipts from every
tenant that a kernel serves, so the size and timing of a batch can reveal
aggregate activity across tenants to anyone who can see the checkpoint.

When MCP logging is enabled, a hosted edge can send the client log
messages that name denied tools and carry error text ({{hosted-mcp}}).
Operators SHOULD review what those messages reveal before enabling them
for untrusted clients.

# IANA Considerations {#iana}

This document requests four registries under a new "Chio Protocol"
registry group. Each uses Specification Required as defined in
{{RFC8126}}. Registration takes effect through IANA; the initial
allocations below are requests, not assertions that IANA has assigned
these values.

String values in the suite, message, and artifact registries are
case-sensitive ASCII names of 1 to 96 octets using lowercase letters,
digits, underscore, hyphen, and period. These are proposed registration
rules.

A registration identifies its value, name, description, and a stable
specification. The designated experts check uniqueness, complete
encoding and verification rules, and whether the specification states
its security and interoperability consequences. A registration does
not establish cryptographic suitability or implementation support.
An update retains the meaning of previously allocated values; a change
that breaks that meaning receives a new value.

## Chio Error Codes {#iana-error-codes}

The registration template is: numeric code; symbolic name; category;
transient flag; retry strategy and guidance; native error name, if any;
JSON-RPC code, if any; and reference. Codes are decimal integers from
0 through 2147483647. Negative JSON-RPC codes belong to their separate
namespace and are not values in this registry.
Experts check that the retry guidance distinguishes a changed condition
from repeating an unsafe side effect. The initial allocations follow.
Core allocations reference this document. Values 7100 through 7119 are
reserved for related transaction profiles, rather than allocated by this
document; their diagnostic names below describe current implementation
usage. A future Specification Required registration supplies a permanent
public specification before assigning any reserved value.

1000 (`protocol_version_unsupported`):
: Category `protocol`; transient `false`;
  retry `do_not_retry_until_version_change`.
  JSON-RPC code: -32600.
  Retry only after selecting a supported protocol version.

1001 (`session_not_initialized`):
: Category `protocol`; transient `false`;
  retry `reinitialize`.
  JSON-RPC code: -32002.
  Open a new session and rerun initialize before retrying the operation.

1002 (`invalid_request_shape`):
: Category `protocol`; transient `false`;
  retry `do_not_retry`.
  JSON-RPC code: -32600.
  Correct the request shape before retrying.

1100 (`auth_missing_or_invalid`):
: Category `auth`; transient `true`;
  retry `retry_after_refresh`.
  Acquire valid credentials or refresh the token before retrying.

2100 (`capability_denied`):
: Category `capability`; transient `false`;
  retry `do_not_retry`.
  Native name: `capability_denied`.
  Do not retry the same capability without correcting signature, scope, or subject binding.

2101 (`capability_expired`):
: Category `capability`; transient `false`;
  retry `retry_after_reissue`.
  Native name: `capability_expired`.
  Issue or obtain a fresh capability before retrying.

2102 (`capability_revoked`):
: Category `capability`; transient `false`;
  retry `retry_after_reissue`.
  Native name: `capability_revoked`.
  Obtain a newly issued capability; the revoked capability must not be retried.

3100 (`guard_denied`):
: Category `guard`; transient `false`;
  retry `do_not_retry`.
  Native name: `policy_denied`.
  Adjust the request or policy inputs before retrying.

4100 (`budget_exhausted`):
: Category `budget`; transient `true`;
  retry `retry_after_budget_change`.
  Retry only after budget replenishment, grant widening, or billing reconciliation.

5100 (`tool_server_error`):
: Category `tool`; transient `true`;
  retry `retry_with_backoff`.
  Native name: `tool_server_error`.
  Use bounded exponential backoff unless upstream tooling documents a permanent failure.

6100 (`internal_error`):
: Category `internal`; transient `true`;
  retry `retry_with_backoff`.
  Native name: `internal_error`.
  Retry with bounded backoff and escalate if the condition persists.

7100 (`transaction_passport_schema_unsupported`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_passport_schema_unsupported`.
  Regenerate the passport with a registered transaction passport schema.

7101 (`transaction_passport_hash_mismatch`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_passport_hash_mismatch`.
  Rebuild the passport root with matching evidence graph, claim set, and policy digests.

7102 (`transaction_graph_not_closed`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_graph_not_closed`.
  Include every required evidence, claim-set, policy, and receipt node in the transaction graph.

7103 (`transaction_graph_cycle`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_graph_cycle`.
  Emit an acyclic evidence graph whose dependency edges can be topologically verified.

7104 (`transaction_required_claim_missing`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_required_claim_missing`.
  Add verified evidence for the required claim or remove the unsupported requirement.

7105 (`transaction_artifact_hash_mismatch`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_artifact_hash_mismatch`.
  Regenerate the artifact set with matching transaction evidence digests.

7106 (`transaction_identity_not_bound`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_identity_not_bound`.
  Bind identity evidence to the transaction passport subject and evidence graph.

7107 (`transaction_authorization_not_bound`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_authorization_not_bound`.
  Bind capability, policy, approval, or guard evidence to the governed transaction.

7108 (`transaction_receipt_uncheckpointed`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_receipt_uncheckpointed`.
  Provide checkpointed receipt or inclusion evidence for the transaction receipt.

7109 (`transaction_runtime_proof_rejected`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_runtime_proof_rejected`.
  Regenerate runtime security, parity, lease, nonce, revocation, sandbox, ack, and terminal receipt evidence.

7110 (`transaction_buyer_review_rejected`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_buyer_review_rejected`.
  Regenerate buyer review evidence that matches the transaction passport and verifier policy.

7111 (`transaction_settlement_unverified`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_settlement_unverified`.
  Include settlement evidence bound to the transaction order, amount, currency, rail, and receipt lineage.

7112 (`transaction_dispute_unbound`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_dispute_unbound`.
  Bind dispute, refund, remediation, and settlement reversal evidence to the transaction passport and receipts.

7113 (`transaction_transparency_preview_not_allowed`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_transparency_preview_not_allowed`.
  Provide verified transparency inclusion evidence or remove the transparency claim.

7114 (`transaction_claim_rejected`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_claim_rejected`.
  Regenerate the family evidence so every required claim verifies.

7115 (`transaction_artifact_schema_invalid`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_artifact_schema_invalid`.
  Regenerate the artifact against its registered schema.

7116 (`transaction_signature_invalid`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_signature_invalid`.
  Re-sign the proof bundle with a key the verifier trusts.

7117 (`transaction_verifier_feature_unsupported`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_verifier_feature_unsupported`.
  Pin the required trust context for the verifier, or remove the unsupported feature from the proof bundle.

7118 (`transaction_negative_case_mismatch`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_negative_case_mismatch`.
  Regenerate the negative case so it fails with its declared failure code, or correct the declared code.

7119 (`transaction_verifier_context_invalid`):
: Category `transaction`; transient `false`;
  retry `do_not_retry`.
  Related-profile diagnostic name: `transaction_verifier_context_invalid`.
  Correct the pinned verifier trust context (keys, digests, authority documents, or settlement settings) and rerun the verifier.

## Chio Cryptographic Suites {#iana-signature-suites}

The registration template is: suite name; signature scheme and its
parameters; seal scheme, if any; text encoding labels for keys,
signatures, and seals, with their lengths; signing wrapper; key
identifier derivation; and reference. Experts check that every encoding
label is unique across all registered suites, that no label of one
suite can be decoded as a value of another, and that the suite defines
its key identifier derivation and its suite-succession statement.

No artifact carries a suite name. A suite is selected by a change to
this specification and enrolled by a suite-succession statement
({{signature-suites}}). Registering a value does not make an
implementation accept artifacts of that suite.

The initial value is:

`chio-pq-1`:
: Signatures: ML-DSA-87 {{FIPS204}}, pure, hedged, with an empty
  context string. Seal: SLH-DSA-SHA2-256s {{FIPS205}}, on the subject
  classes of {{seals}}. Labels: `pk1.`, `sig1.`, `rpk1.`, and `rsig1.`
  ({{key-encoding}}). Signing wrapper: `chio.signing-wrapper.v2`
  ({{signing-wrapper}}). Key identifier: {{key-id}}. Reference: this
  document.

## Chio Native Message Types {#iana-message-types}

The registration template is: `type` value; direction (agent to kernel
or kernel to agent); payload fields and types; terminal or streaming
behavior; and reference. Experts check that state transitions,
correlation, and failure behavior are defined. Initial values are:

| Value | Direction | Reference |
|---|---|---|
| `tool_call_request` | Agent to kernel | {{native-messages}} |
| `list_capabilities` | Agent to kernel | {{native-messages}} |
| `heartbeat` | Both directions | {{native-messages}} |
| `tool_call_chunk` | Kernel to agent | {{native-messages}} |
| `tool_call_response` | Kernel to agent | {{native-messages}} |
| `capability_list` | Kernel to agent | {{native-messages}} |
| `capability_revoked` | Kernel to agent | {{native-messages}} |
{: #tab-iana-messages title="Initial Native Message Types"}

The shared `heartbeat` allocation defines a payload in each direction.
Registering a new type does not make old decoders accept it. A future
wire version or explicit extension agreement defines its availability.

## Chio Signed Artifact Schemas {#iana-artifact-schemas}

The registration template is: schema identifier; artifact role; exact
signed projection; canonical encoding; verification procedure; and
reference. The schema identifier is the `schema_id` of the signing
wrapper ({{signing-wrapper}}), which is the only signature domain
separation. Experts check that a verifier
cannot confuse artifacts with different authority or trust roles.
A registry identifier can name a projection without appearing as a
member in its wire envelope. In particular, receipt records carry no
top-level `schema` member.

Initial values in the scope of this document are:

* `chio.capability.v1`: capability token ({{capabilities}}).
* `chio.receipt.v1`: receipt signing projection ({{receipts}}).
* `chio.aggregate-budget-root.v1`: aggregate budget root
  ({{aggregate-budgets}}).
* `chio.execution_nonce.v1`: authoritative execution nonce
  ({{authoritative-spend}}).
* `chio.operation_execution_nonce.v1`: operation-owned execution nonce
  with an operation-bound signing context ({{operation-execution-nonces}}).
* `chio.threshold-approval-proposal.v1`: threshold proposal
  ({{threshold-approval}}).
* `chio.checkpoint_statement.v1`: signed receipt checkpoint
  ({{checkpoint-statement}}).
* `chio.seal.operator-enrolment.v1`: cold-root enrolment of an operator
  key, a seal schema with no role ({{trust-modes}}).
* `chio.seal.key-delegation.v1`: cold-root delegation of a seal key, a
  seal schema with no role
  ({{trust-modes}}, {{seals}}).
* `chio.suite-succession.v1`: cold-root enrolment of a replacement
  suite ({{signature-suites}}).
* `chio.quorum.authorization.v1`: one member signature in a quorum
  certificate ({{quorum-certificates}}).

Approval tokens, delegation links, and child receipts do not gain a
new schema member from this registration. Unsigned proof records do
not become signed artifacts through inclusion in a registry.

# Implementation Status {#implementation-status}
{: removeInRFC="true"}

This section is included according to {{RFC7942}} and is removed before
publication as an RFC. Its purpose is to inform discussion. It is not
an IETF endorsement, an interoperability certification, or evidence of
independent implementations.

The Chio Rust implementation is available at
<https://github.com/backbay-labs/chio>, under the Apache-2.0 license.
The contact is Connor Whelan, <mailto:connor@backbay.io>. It implements
capability tokens, signed receipts, framed native messages, hosted MCP,
trust-control endpoints, governed transactions, budget accounting, and
receipt checkpoints. It implements one cryptographic suite,
`chio-pq-1`, and no build feature or configuration selects another.
Operational support depends on configuration. `TODO(pq-code)`: confirm
this paragraph, and the implementation revision that it describes,
against the cutover merge.

The inspected implementation profile is leader-local single-writer
trust-control with eventual repair; hosted admission on one node or a
dedicated session owner; atomic monetary accounting in one store with
bounded clustered overrun; and signed local checkpoint evidence.
Static bearer, tokens without sender bindings, and shared-owner hosted
authentication are compatibility modes, not the stronger operational
profile. Neither checkpoint signatures nor these configurations establish
public transparency or distributed spend linearizability.

TLS and proxy-only reachability requirements are deployment duties.
The hosted listeners themselves accept plain TCP; operators provide the
required transport protection. The local token issuer pairs attestation
confirmation with a sender key or certificate binding, but imported JWT
and introspection paths can accept attestation-only confirmation. Such
imports require an issuer or deployment policy enforcing
{{security-attestation}}; that property is not a universal edge check.

The portable core and the hosted kernel have different enforcement
surfaces. The portable core handles tool grants and refuses constraints
that require unavailable runtime evidence. The hosted kernel supplies
resource and prompt matching, revocation state, sender-constraint
verification, budget holds, and governed transaction validation. A
producer or consumer claiming conformance states its supported profile;
parsing an artifact does not establish enforcement of its constraints.

The implementation departs from one requirement of this document. It
is tracked for alignment and is recorded here, not as protocol
behavior. The implementation checks `scope_hash` on delegation links only when a
token carries an attenuation proof, nonempty `scope_attenuations`, or a
budget share ({{chain-binding}}). For a plain delegation chain its
compatibility path verifies link signatures, key connectivity,
timestamps, and depth, and accepts links that omit `scope_hash`, so it
admits tokens that a conforming verifier rejects (work item
DELEG-SCOPE-HASH). The binding vector `valid_delegated_capability`
({{test-vectors}}) has such a link; its corpus result does not cover
this requirement.

The native conformance suite is in `tests/conformance/native/`. Its
six scenario descriptors cover capability validation, delegation
attenuation, receipt integrity, revocation propagation, proof of
possession, and governed transaction enforcement. The runner supports
three driver modes: deterministic `artifact` validation, native framed
`stdio` exchange with an external executable, and a test-only `http`
bridge exposing `POST /chio-conformance/v1/invoke`. That bridge is a
conformance harness contract, not a fourth production wire surface.

Binding vectors are described in {{test-vectors}}. Passing these
vectors establishes the exercised encoding and validation cases; it
does not certify budget durability, deployment isolation, checkpoint
publication, or end-to-end behavior of a third-party tool.

--- back

# Examples {#examples}

{::include generated/appendix-a.md}

# Test Vectors {#test-vectors}

{::include generated/appendix-b.md}

# Relationship to Other Work {#related-work}

This appendix compares Chio with adjacent work. A comparison states
where the problems overlap; it does not claim wire compatibility unless
it says so.

## Agent Communication Protocols

The Model Context Protocol {{MCP}} defines how a client discovers and
calls the tools, resources, and prompts of a server. The Agent2Agent
protocol {{A2A}} defines how agents exchange tasks and messages. Chio
does not replace either. The MCP binding in {{hosted-mcp}} makes a Chio
kernel an MCP server whose tool calls it mediates, so an unmodified MCP
client can make basic tool calls through a kernel under a compatible
admission profile. Chio sender constraints and governed metadata require
a client that supplies those extensions.

## Delegated Authorization

OAuth 2.0 Token Exchange {{RFC8693}}, Rich Authorization Requests
{{RFC9396}}, and GNAP {{RFC9635}} address aspects of authorization. A Chio
capability token plays a related role. Token Exchange conveys delegated
authority, RAR describes
fine-grained requested authorization, and GNAP negotiates grants. Chio
uses signed delegation links and scope witnesses with verifier-owned
issuer and root inputs; its current authenticated attenuation profile
accepts one hop. Token signing still requires a trusted issuer. A kernel
checks that authority and records receipt-bearing outcomes. Chio defines its own capability and receipt
objects and does not claim GNAP compatibility.

DPoP {{RFC9449}} binds an OAuth access token to a key held by the
client. The sender proof in {{sender-constraint}} has the same goal for
capability tokens. It uses a Chio-specific proof format and is not
RFC 9449 on the native transport.

## Capability Tokens

Macaroons {{MACAROONS}}, Biscuit {{BISCUIT}}, and UCAN {{UCAN}} are
bearer or key-bound capability tokens that support offline attenuation.
Chio shares their model of narrowing authority by adding restrictions.
Its authenticated attenuation profile binds a one-hop delegation to
scope hashes, with a trusted token issuer and verifier-owned root inputs.
Its kernel also applies the qualified sibling-budget checks in
{{budgets}} and records receipt-bearing mediated outcomes. These features
do not establish a uniqueness claim against other capability systems.

## Workload Identity and Attestation

The WIMSE architecture {{I-D.ietf-wimse-arch-08}} addresses identity for
workloads that call one another across systems, and RATS {{RFC9334}}
defines how a verifier appraises attestation evidence. A Chio subject
is a public key, named by its KeyId. A deployment can bind that key to a workload identity
or accept attestation evidence at issuance ({{trust-control}}), but
attestation does not by itself authorize a call ({{security}}).

## Signed Evidence and Transparency

SCITT {{RFC9943}} defines signed statements and
transparency services that record them. Chio receipts and checkpoints
address a related problem: they let a party check what a kernel
authorized and executed. Chio is not a SCITT profile, and {{checkpoints}}
states the limits of the claims that checkpoints support.

## Verifiable Credentials

W3C Verifiable Credentials {{VC-DATA-MODEL-2.0}}, OpenID for Verifiable
Credential Issuance {{OID4VCI}}, and OpenID for Verifiable Presentations
{{OID4VP}} carry portable claims about a subject. Chio's portable
identity credentials for agents, which the reference implementation
issues through a bounded OID4VCI-compatible profile and presents through
an OID4VP-style profile, are outside the scope of this document.

## Candidate Companion Documents

The reference implementation carries mechanisms that this document does
not specify. Each could be specified in its own document:

* federation: standing relationships between operators, including peer
  handshakes and key pinning;

* portable identity and reputation credentials for agents;

* settlement of obligations recorded in receipts, and payment channels;

* public anchoring of checkpoints;

* mediation of arbitrary HTTP APIs through a local evaluation service;

* holder-signed receipt presentations bound to a verifier nonce and
  audience, which reveal each receipt whole.

# Document History {#history}
{:removeinrfc="true"}

draft-whelan-chio-protocol-01:
: Adopts the single cryptographic suite `chio-pq-1`: ML-DSA-87
  signatures over a 152-octet signing wrapper, `pk1.` and `sig1.`
  encodings, and KeyIds in signed bodies. Adds trust modes and the key
  directory, SLH-DSA-SHA2-256s seals on three subject classes, key
  status and provisional revocation, quorum certificates, the two
  verification results, and the
  Chio-to-Chio TLS profile. Rewrites the security claim and the suite
  registry.

draft-whelan-chio-protocol-00:
: Initial version.

# Acknowledgments {#acknowledgments}
{:numbered="false"}

Chio builds on earlier work on capability-based authorization, in
particular macaroons, Biscuit, and UCAN, and on the IETF's work on
proof-of-possession tokens, workload identity, and transparency
services.
