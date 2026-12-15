# Chio: Vision

Chio is a post-quantum kernel for agentic computing. This document explains
the idea behind it and where it leads. It is narrative, not a claim gate: the
claims Chio may make, and the evidence behind each, are in the
[claim registry](../reference/CLAIM_REGISTRY.md) and
[QUALIFICATION.md](../release/QUALIFICATION.md).

Chio is a research preview. Its protocol, schemas, SDKs and runtime surfaces
are v1-only.

---

## 1. A new paradigm of computation

> In agentic computing, the program is no longer an input to the computer.
> It is an output of it.

A conventional program is written, reviewed and installed before it runs. An
agentic computation is composed while it runs. Agents choose tools, spawn
sub-agents, spend money and reach into other organizations' systems, and the
plan that does this exists only as it unfolds. Nobody reviewed it in advance,
because it did not exist in advance.

The tooling layer agents depend on was not designed for this. MCP defines how
an agent calls a tool. It says nothing about who the agent is, what it may do,
whether a call was authorized, what it cost, or what proof exists afterwards.
Payment protocols move money between agents without proving that the agent
was allowed to spend it or that the work it paid for happened.

When the program is an output, the questions that a code review used to answer
have to be answered at run time, on every call, by something the agent cannot
bypass.

---

## 2. A kernel at each owner's boundary

A kernel is the component that mediates the exercise of delegated authority
over its resources, and records every decision it makes. Operating systems put
one between processes and hardware. Chio puts one between agents and the tools,
data and money an owner controls.

- **Admission before execution.** An agent reaches a tool only through a call
  the kernel admits, under the owner's capabilities and policy. Errors deny.
- **Authority that only narrows.** Authority travels as a signed capability.
  Each delegation can drop tools, shrink the budget or shorten the expiry, and
  can never add anything back. A swarm never holds more authority than the
  agent that spawned it.
- **Budgets before dispatch.** Spend is held before work starts and settled
  against evidence afterwards.
- **A signed record.** Every outcome (`allow`, `deny`, `cancelled`,
  `incomplete`) produces a receipt that another party can verify offline,
  without access to the runtime that produced it.

Each owner runs its own kernel, with its own keys and policy. There is no
central issuer that every party must trust.

---

## 3. Signed evidence that lasts

A receipt is not a log line. It binds the capability that was exercised, the
call, the policy, the guard evidence, the cost and the kernel's decision, and
the kernel signs it. Receipt identity is the hash of its own canonical content
(RFC 8785), so a receipt signed in Rust verifies byte-for-byte in TypeScript,
Python or Go. Receipt batches can be committed to Merkle checkpoints.

Evidence about delegated authority and money has to stay verifiable for as
long as anyone might dispute it. Chio signs with ML-DSA-87 throughout, and
seals release manifests, archived checkpoints and its cold root with
SLH-DSA-SHA2-256s. There is no classical signature scheme to downgrade to.

The admission path (verify, resolve, evaluate, sign) is modeled in Lean 4 and
tied to the production Rust, with every explicit axiom a named cryptographic
assumption. The [Overview](OVERVIEW.md#formal-verification) lists what is
proved and how the model is linked to the code. Chio does not claim
first-principles proofs of crypto libraries, OS clocks, TLS, storage,
subprocess isolation or settlement; those surfaces are defended by audited
assumptions, tests and release qualification.

---

## 4. Treaties between sovereign kernels

Agentic work crosses organizations. A swarm in one company calls a service in
another, which delegates part of the job to a third. None of them will hand
their authority to a shared operator.

Chio kernels cooperate through treaties: signed agreements on the work each
side accepts and the evidence each side requires. A treaty does not merge
trust domains. Each kernel still admits, refuses and signs its own decisions,
and each side can verify the other's receipts against the treaty it signed.
Cross-organization computation becomes a chain of admitted calls, each one
recorded by the kernel that owned the resource.

---

## 5. An economy of verifiable work

Once every call is admitted, priced, held against a budget and recorded in a
signed receipt, the same data structures carry economic meaning:

- **A capability is a spending authorization.** It is scoped, time-bounded,
  delegatable and revocable, and its budget travels with it.
- **A delegation chain is a cost-responsibility chain.** It records who
  authorized whom, under which constraints, so spend traces back to the
  original grant.
- **The receipt log is a ledger.** It is an audit trail, a billing record and
  a compliance record in one signed, append-only structure.
- **A receipt history is a track record.** Agent Passports carry an agent's
  identity and a signed reputation credential built from its receipts, so a
  counterparty can decide what authority to extend.

The white paper,
[A Peer-to-Peer Economy of Verifiable Work](https://www.chio.computer/whitepaper),
develops this into work commitments and settlement between independent
parties: work is committed under a capability, performed under a kernel,
proved by receipts and settled against that evidence. Credit, underwriting and
markets follow from the same record rather than from a separate system of
trust.

---

## The bet

Chio is a bet that agents become economic actors with real authority, real
budgets and real consequences, and that the infrastructure which matters is
the infrastructure that proves what they were allowed to do, what it cost and
what happened.

That infrastructure is a kernel at every owner's boundary, signed evidence
that outlives the algorithms of today, and treaties that let sovereign kernels
do work together.
