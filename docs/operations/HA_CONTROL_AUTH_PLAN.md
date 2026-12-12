# HA Control, Auth, and Budget Plan

## Goal

Plan a replicated trust-control cluster with write failover and shared
budget state. Multiple MCP edges may use that cluster. Their local OAuth
handles remain process-local. An edge failover therefore requires a new
local token even if the control cluster remains healthy.

The embedded operator-controlled server is distinct from a hosted,
multi-user authorization product. The latter still requires an ADR.

## Historical baseline

Before this rewrite:

- `chio trust serve` centralized authority, revocations, and receipts behind one HTTP service
- hosted MCP edges could use that service through `--control-url` and `--control-token`
- hosted MCP edges could advertise protected-resource and auth-server metadata
- hosted MCP edges could verify JWT bearer tokens
- invocation budgets still lived inside the kernel runtime, not the control plane
- control clients assumed a single base URL
- there was no replicated control-service topology
- there was no real `/authorize` or `/token` behavior

## Design Constraints

The code already has the right seams:

- kernel extension points for `CapabilityAuthority`, `ReceiptStore`, `RevocationStore`, and now `BudgetStore`
- CLI dispatch and runtime wiring in `crates/products/chio-cli/src/cli/`
- hosted HTTP auth and admin behavior concentrated in `crates/protocol/chio-mcp-remote/src/remote_mcp/`
- control-plane HTTP client and server behavior in `crates/platform/chio-control-plane/src/trust_control/`

The rewrite should preserve those seams instead of inventing a second trust model.

## Architecture Decisions

### 1. Control cluster model

Chio will use a pragmatic replicated control cluster:

- every trust-control node owns local durable SQLite state
- every node knows its own `advertise_url` and a list of `peer_urls`
- every node computes a write leader from the healthy cluster membership
- all mutating control-plane operations route to the current leader
- followers replicate from peers on a short interval and can also serve reads

This is not full consensus. It is a deterministic leader plus repair loop. The goal is strong-enough operational HA for normal deployments, not Byzantine fault tolerance.

### 2. Leader rule

At `2949907fc5`, `compute_cluster_consensus_locked` in
`trust_control/cluster/consensus.rs` requires a reachable majority.
It prefers nodes advertising signing custody, breaking ties by the
lexicographically smallest advertised URL. Without quorum there is no
leader. A valid authority lease requires both quorum and an unexpired
lease. Signing custody alone cannot authorize a write. See
`final_f11_clustered_signing_custodian_requires_quorum_and_leader_confirmation`
in `trust_control/cluster_and_reports_tests/authority_clock_contract.rs`.

A two-node cluster needs both nodes. For a one-node outage, plan at
least three nodes, with signing custody available on a surviving node.
Test actual failover and quorum loss separately.

### 3. Replication model

Replication is state-specific:

- authority: replicate signed public verification state (public key, generation, rotation time and trusted key history). Signing seeds stay with their custodians
- revocations: replicated as idempotent records
- tool receipts: replicated as idempotent append-only records
- child receipts: replicated as idempotent append-only records
- budgets: replicated as monotonic usage records keyed by capability/grant

At `2949907fc5`, `AuthoritySnapshot` in
`crates/kernel/chio-kernel/src/authority.rs` contains the public state.
`SignedAuthoritySnapshot` in `authority/replication.rs` adds a proof
rooted in an independently pinned anchor. A peer's service token alone
cannot authorize that chain. The test
`lifecycle_and_snapshot_refuse_unwrapped_and_foreign_id_signatures` in
`authority/replication/clock_policy_tests.rs` exercises signature-domain
refusals. Replicating this state does not provision a replacement signer.

The control plane keeps periodic repair syncs even after forwarding writes, so missed updates converge after transient peer failures.

### 4. Shared budget semantics

Invocation budgets move out of node-local kernel memory and into a pluggable `BudgetStore`.

Rules:

- local single-process mode can still use in-memory or local SQLite
- distributed mode uses the control-plane budget service
- budget increments are leader-routed so exhaustion semantics remain strong across nodes
- replicated followers merge budget usage by max observed invocation count per `(capability_id, grant_index)`

### 5. Embedded authorization server

In the a8b candidate at `bc38bb45f2`, `chio mcp serve-http` takes
`--auth-local-server`. This mode supports authorization code with S256
PKCE, token exchange, protected-resource metadata and authorization-server
metadata. Register exact client redirect URIs. The consent page confirms
approval of a request but does not authenticate the person approving it.
The configured `--auth-subject` supplies the subject. Restrict the
endpoint to a local or operator-controlled deployment.

### 6. Token format and node affinity

The embedded server issues 32 random bytes as an opaque handle. In
`remote_mcp/oauth/token_store.rs`, `LocalTokenStore` holds claims in
memory under the SHA-256 digest of the handle bytes. Send requests to the
issuing edge. A restart or a switch to another edge requires fresh
authorization. Trust-control replication does not replicate this map.

The store checks both the local deadline and wall-clock expiry, then the
sender constraint. Unbound grants are refused by default. The explicit
`--auth-allow-unbound-local-tokens` exception is loopback-only. The resource
server checks issuer, audience or resource, and required scopes against
stored claims. Token exchange resolves the subject handle through the
same store.

The local server publishes no access-token signing key. Its
`/oauth/jwks.json` route returns 404 and its authorization-server metadata
omits `jwks_uri` and `introspection_endpoint`. This does not change the
verification of external identity-provider JWTs.

Candidate test references under `crates/protocol/chio-mcp-remote/src/remote_mcp/`:

- `hosted_tests/auth_flows.rs` checks discovery in `local_jwks_route_is_gone`
  and the loopback restriction in
  `unbound_grant_is_refused_with_the_flag_on_a_non_loopback_listener`.
- `tests/local_token_store.rs` covers node isolation in
  `token_exchange_refuses_a_handle_from_another_server` and sender binding
  in `sender_bound_handle_is_checked_on_every_lookup`.

See the [authorization audit](../security/mcp-edge-authorization-audit.md)
for the historical run and the candidate's outstanding checks.

### 7. Client failover

`--control-url` will accept a comma-separated cluster endpoint list.

The trust-control client will:

- keep the last healthy endpoint as preferred
- retry requests across the configured endpoint set
- tolerate follower endpoints because followers forward writes to the current leader

## Concrete Work Breakdown

### A. Kernel and local stores

Deliverables:

- `BudgetStore` abstraction
- `SqliteBudgetStore`
- kernel budget enforcement through the store
- receipt-store idempotent append semantics
- authority snapshot export/apply helpers

Acceptance:

- local budget exhaustion persists across process restart
- receipts can be replayed safely during replication
- authority state can converge across independent store handles

### B. Control service cluster

Deliverables:

- `peer_urls` / `advertise_url` trust-service config
- health-aware leader selection
- follower write forwarding
- replication endpoints for authority, revocations, receipts, and budgets
- periodic peer repair sync
- health/status surface including current leader, peer state, and replication positions for debugging convergence

Acceptance:

- two trust services can converge without shared files
- writes survive leader loss when a majority and signing custody remain available
- a restarted follower catches up from the leader

### C. Control clients and runtime wiring

Deliverables:

- multi-endpoint trust client
- remote `BudgetStore`
- CLI/runtime selection logic for `--budget-db` and control-backed budgets
- hosted admin proxy for budget state

Acceptance:

- `chio check` and hosted MCP nodes enforce one shared budget across nodes
- the same CLI invocation can survive a dead first control URL

### D. Hosted authorization boundary

Validate the embedded flow independently of control-plane HA. Exercise
code exchange, sender binding, token expiry and refusal by another edge.
Verify that a valid handle still cannot satisfy an unrelated resource
or a missing scope. A hosted multi-user service or shared issuer would
need its own decision and validation plan.

### E. Distributed validation

Deliverables:

- two-node quorum-loss refusal tests and three-node failover tests
- replication/catch-up tests
- shared-budget cross-node tests
- embedded authorization-code flow tests
- embedded token-exchange tests across two isolated edges

Acceptance:

- full workspace tests pass
- the service continues with a surviving majority and refuses writes when quorum is lost

## Operational Model After This Rewrite

Recommended deployment shape:

- three or more `chio trust serve` nodes for single-node failover
- one local SQLite dataset per control node
- short peer replication interval
- hosted MCP nodes configured with a cluster `--control-url` list
- explicit routing to the issuing edge for local OAuth handles

Recommended security stance:

- separate service and admin bearer tokens
- separate custody of kernel receipt and capability authority seeds
- Chio-profile TLS for control peers and public-profile TLS for browser-facing MCP listeners (see [listener transport](../security/http-transport.md))
- shared budget state enabled for any multi-node deployment

## Explicit Non-Goals

This rewrite still does not attempt:

- multi-datacenter consensus
- byzantine quorum rotation
- HSM-backed signing
- dynamic user login / identity-provider federation

Those remain follow-on work. The current goal here is strong single-region HA
and shared-budget behavior; a hosted multi-user authorization service remains
subject to an ADR.
