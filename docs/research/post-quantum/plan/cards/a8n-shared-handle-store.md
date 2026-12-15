# A8n: one handle store trait, a durable SQLite store, and a strict single-replica sidecar

Master plan: Phase C release gate (lead ruling 2026-12-12): this card lands before `0.2.0-alpha.1` is tagged. Lead ruling on this card, 2026-12-12: strict single replica until `a8n-2-postgres-handle-store.md` lands; OAuth handles are out and get their own later card. Named as a follow-up in `a8i-2-subject-proof.md` section 6 and in `a8a-capability-by-reference.md`. Size L. Owner WS2.

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[C]** taken from another card in this folder as written there; that code is not on `origin/main` yet. **[U]** not read, or a choice the author confirms against the code.

## 1. Goal

Capability handles, proof handles and caller-proof nonces are kept through one trait, `HandleStore`, with two implementations: an in-process map and a SQLite file. The SQLite file gives one replica durability across restarts and nothing more: it is not a way to run two replicas. `chio api protect` refuses to start when `--declared-replicas` is above 1, whether or not a handle file is set, so no deployment this card permits has a second replica that could accept a replayed proof. A process configured with the SQLite store never falls back to its own memory: when the store fails, the request is refused. The trait's cross-store guarantees (atomic consume, one winner in a race) are tested here because `a8n-2` builds the multi-replica store on them.

## 2. Branch

`pq/a8n`, from `main` after `pq/a8a-joint` (which carries a8a-2) has merged. a8i-2 and a8a are already on `main` at that point (the ruled chain a7a, a8i-1a, a8h, a8i-2, a8a).

## 3. Files and crates

### 3.1 What the three cards build (the starting point)

| Kind | Built by | Store on `main` before this card [C] | Use |
|---|---|---|---|
| Capability handle `caph1.` | a8a | trait `CapabilityHandleStore` (`insert`, `get`, `subject_of`) and `InMemoryCapabilityHandleStore` in `chio-http-core/src/capability_handle.rs`; capacity 65,536, 64 per binding | reusable until `expires_at`; never single use |
| Proof handle `prfh1.` | a8i-2 | concrete `ProofHandleStore` in `chio-http-core/src/proof_handle.rs`; capacity 16,384, 64 per signer key | single use: removed by the first lookup, before any comparison |
| Caller-proof nonce | a8i-2 | `chio_kernel::dpop::DpopNonceStore` held in `HttpAuthority::caller_proof_nonces` (`dpop.rs:194`, `check_and_insert` `:368` [V]) | each `(nonce, signer key)` accepted once inside the window |

Only the proof handle and the nonce are single use. Capability handles stay reusable until they expire.

Local OAuth access-token handles (a8b, `chio-mcp-remote`) are not part of this card (lead ruling 2026-12-12). a8b's store stays in process memory and a8b's statement that it is never written to disk stays true. A later card may move it onto this trait; nothing here prepares for that beyond the trait being general.

### 3.2 The trait, and the crate that owns it

**Owner: `chio-kernel`, new file `crates/kernel/chio-kernel/src/handle_store.rs` (accepted by the steward 2026-12-12).** Reason: the trait must be visible to `chio-http-core` and `chio-store-sqlite`. Both already depend on `chio-kernel` (`chio-http-core/Cargo.toml:29`, `chio-store-sqlite/Cargo.toml:50` [V]). `chio-store-sqlite` does not depend on `chio-http-core`, and `chio-http-core` has `chio-store-sqlite` only as a dev-dependency (`:41` [V]), so the trait cannot live in `chio-http-core` without a new dependency edge. The kernel already owns the nonce store this card replaces.

Complete public surface:

```rust
//! One store for short-lived secrets that a caller later presents by value:
//! capability handles, proof handles, caller-proof nonces. The store never
//! sees a handle. It sees SHA-256 keys.
//!
//! Every method is blocking I/O for some implementation. From async code,
//! call it inside `tokio::task::spawn_blocking` (or on a thread that is not
//! a runtime worker). Never call it directly on a runtime worker thread: a
//! slow store would stall unrelated requests on that worker.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HandleKind { Capability, Proof, ProofNonce }

impl HandleKind {
    /// "capability", "proof", "proof_nonce". Stored text.
    pub fn as_str(self) -> &'static str;
}

pub const MAX_HANDLE_PAYLOAD_BYTES: usize = 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct HandleRecord {
    pub kind: HandleKind,
    /// SHA-256 under the kind's own domain string. Never the handle.
    pub key: [u8; 32],
    /// What the per-owner limit counts: binding or signer key hash.
    pub owner: [u8; 32],
    /// Optional second lookup key (capability id hash for `Capability`).
    pub lookup: Option<[u8; 32]>,
    /// Canonical JSON of the kind's private record type.
    pub payload: Vec<u8>,
    /// Unix seconds. The record is live while `expires_at > now`.
    pub expires_at: u64,
}
// Debug is hand-written: prints kind and expires_at only.

#[derive(Clone, Copy, Debug)]
pub struct HandleLimits { pub capacity: u64, pub per_owner: u64 }

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HandleStoreError {
    #[error("handle store is full")] Full,
    #[error("owner holds too many live records")] OwnerQuota,
    #[error("a record with this key already exists")] Duplicate,
    #[error("handle record is invalid")] InvalidRecord,
    #[error("handle store is unavailable: {0}")] Unavailable(String),
}

pub trait HandleStore: Send + Sync {
    /// In one atomic step: delete records of `record.kind` with
    /// `expires_at <= now`; refuse `Duplicate` if `(kind, key)` exists; refuse
    /// `Full` at `limits.capacity` records of the kind; refuse `OwnerQuota` at
    /// `limits.per_owner` records of the kind with this owner; insert.
    /// Never evicts a live record. The `Duplicate` check is exact in every
    /// implementation. The two limits are exact when `is_shared()` is false.
    /// A shared store may enforce them approximately for `Proof` and
    /// `ProofNonce` and must document its overshoot bound.
    fn insert(&self, record: HandleRecord, limits: HandleLimits, now: u64)
        -> Result<(), HandleStoreError>;
    /// The record, only while `expires_at > now`. Removes nothing.
    fn get(&self, kind: HandleKind, key: &[u8; 32], now: u64)
        -> Result<Option<HandleRecord>, HandleStoreError>;
    /// Atomic remove and return, whether or not the record has expired. Of any
    /// number of concurrent calls for one `(kind, key)`, from any number of
    /// processes, at most one returns `Some`.
    fn take(&self, kind: HandleKind, key: &[u8; 32])
        -> Result<Option<HandleRecord>, HandleStoreError>;
    /// The live record with this `lookup` value and the greatest `expires_at`.
    fn find(&self, kind: HandleKind, lookup: &[u8; 32], now: u64)
        -> Result<Option<HandleRecord>, HandleStoreError>;
    /// True only for a store that every replica of a deployment reaches as
    /// one store over the network. False for both stores of this card.
    fn is_shared(&self) -> bool;
}

/// One process. `is_shared()` is false.
pub struct InMemoryHandleStore { /* Mutex<HashMap<(HandleKind, [u8; 32]), HandleRecord>> */ }
impl InMemoryHandleStore { pub fn new() -> Self; }
impl Default for InMemoryHandleStore { /* new() */ }
impl HandleStore for InMemoryHandleStore { /* ... */ }
```

Rules for both implementations:

- `insert` refuses `InvalidRecord` when `payload.len() > MAX_HANDLE_PAYLOAD_BYTES` or `expires_at <= now`.
- `take` does not filter on expiry, because a8i-2 answers `ProofHandleExpired` for a spent expired handle and `ProofHandleUnknown` for a missing one [C]. The caller compares `expires_at` after the take.
- `now` is the caller's clock reading, as in a8a [C].
- A poisoned mutex is `Unavailable`. No `unwrap`, `expect` or `panic!` outside `#[cfg(test)]`.
- Nothing in this module logs. Error text carries no key, owner or payload.

`crates/kernel/chio-kernel/src/lib.rs`: `pub mod handle_store;` [U: whether the crate lists modules in `lib.rs` or re-exports; follow `pub mod dpop`].

### 3.3 The durable store: a SQLite file in `chio-store-sqlite`

**Choice.** New file `crates/platform/chio-store-sqlite/src/handle_store.rs`, type `SqliteHandleStore`, built the way `cluster_peer_replay_store.rs` is (`SchemaTransaction`, `STRICT` table, `busy_timeout`, WAL, `synchronous = FULL`, `TransactionBehavior::Immediate`; lines 16-86, 122 [V]). No new dependency: `chio-api-protect` already depends on `chio-store-sqlite` and `rusqlite` (`chio-api-protect/Cargo.toml:29, 43` [V]). `Cargo.lock` does not change.

**What it is for, stated plainly (lead ruling 2026-12-12).** One replica, durable across restarts: a capability handle presented before a restart still resolves after it, and a nonce consumed before a restart is still refused after it. It is not a shared store. `is_shared()` returns `false`, and the sidecar refuses more than one declared replica with or without it (section 3.6).

**Why it is not offered for two replicas.** Two processes can open one SQLite file only on one host with a local filesystem; the deploy guide already says so for the receipt store (`deploy/README.md:60-72` [V]). If two replicas were each given a handle file and the files were different (separate hosts, one path per pod), the process could not tell. Handles would fail safely: a handle issued at A is unknown at B. Nonces would not: B has never seen a nonce that A consumed, so a caller proof captured in transit and replayed to B inside its window would be accepted once by B. That fail-open path is why the ruling is strict single replica. The test `known_limit_unshared_files_accept_a_replayed_proof_once_per_replica` (section 7) records it as the reason.

**Why the cross-store behaviour is still specified and tested.** Every operation is atomic across connections and processes on one file, and the tests race two store values on one file. No supported deployment uses that in this card. It proves the trait contract that `a8n-2` implements over PostgreSQL.

**Why a network store is not in this card.**
- The trust-control cluster replicates over signed peer requests and elects a leader; `chio api protect` is not a member of it, and its `control_url` is refused together with a durable `receipt_db` (`chio-api-protect/src/proxy/config.rs:56-59` [V]). Using it means new trust-control routes that hold capability tokens. That is a larger card.
- The durable admission store next to the receipt database is owned by one process at a time (`store_lease_id`, `store_owner_epoch`, `admission_operation_dpop_replay.sql` [V]). It cannot be opened by two replicas, so the handle store is a separate file.
- PostgreSQL through `sqlx` exists only for the finding market (`Cargo.toml:446`, `chio-finding-market-store-postgres` [V]). Adding it to the sidecar is a new service dependency and a lock change. It is the ruled follow-up: `a8n-2-postgres-handle-store.md`, a condition of the release after the alpha.

Schema (one table, schema key `"handle_store"`):

```sql
CREATE TABLE handle_records (
    kind TEXT NOT NULL CHECK (kind IN ('capability', 'proof', 'proof_nonce')),
    key BLOB NOT NULL CHECK (length(key) = 32),
    owner BLOB NOT NULL CHECK (length(owner) = 32),
    lookup BLOB CHECK (lookup IS NULL OR length(lookup) = 32),
    payload BLOB NOT NULL CHECK (length(payload) <= 1048576),
    expires_at INTEGER NOT NULL CHECK (expires_at >= 0),
    PRIMARY KEY (kind, key)
) STRICT, WITHOUT ROWID;
CREATE INDEX handle_records_owner ON handle_records (kind, owner);
CREATE INDEX handle_records_lookup ON handle_records (kind, lookup) WHERE lookup IS NOT NULL;
CREATE INDEX handle_records_expiry ON handle_records (kind, expires_at);
```

```rust
pub const HANDLE_STORE_BUSY_TIMEOUT_MS: u64 = 1_000;

pub struct SqliteHandleStore { /* connection */ }
impl SqliteHandleStore {
    /// Open or create. Refuses an empty path, ":memory:", a "file:" URI, a
    /// foreign database and a database of another schema.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, HandleStoreError>;
}
impl chio_kernel::handle_store::HandleStore for SqliteHandleStore { /* is_shared() == false */ }
```

- **Every operation is one `Immediate` transaction.** `insert`: `DELETE ... WHERE kind = ?1 AND expires_at <= ?now`; `SELECT 1` on the primary key (`Duplicate`); `SELECT COUNT(*)` by kind (`Full`) and by kind and owner (`OwnerQuota`); `INSERT`; commit. `take`: `SELECT` the row by primary key, `DELETE` it by primary key, commit, return the row. `Immediate` takes the write lock before the `SELECT`, so two processes cannot both read the row; this is the atomic consume. Do not use `DELETE ... RETURNING`: the workspace builds a patched `rusqlite` (`Cargo.toml:269` [V]) and its SQLite version was not read.
- **Fail closed.** Every `rusqlite::Error`, including `SQLITE_BUSY` after the 1,000 ms timeout, a missing file, an I/O error and a row that violates the checks, is `HandleStoreError::Unavailable` with the error class as text (never a key or payload). There is no retry loop and no in-memory fallback anywhere in this type.
- The file is created with mode `0600` on Unix [U: use the helper the other stores or `chio-file-custody` use, if one exists; otherwise set the mode at creation]. It holds capability tokens in clear (accepted by the steward 2026-12-12); the handles themselves are not in it. The docs say so.
- `Debug` prints the type name only, as `SqliteClusterPeerReplayStore` does (`:56-62` [V]).
- [U] `StoreConnection::transaction_only` (`cluster_peer_replay_store.rs:84` [V the call]) returns a "fenced" error on lock. If `StoreConnection` enforces one owning process per file, do not use it here: hold a `std::sync::Mutex<rusqlite::Connection>`, because the tests open two store values on one file.
- [U] `deploy/README.md:62-65` says the sidecar fails closed at startup when the filesystem cannot support WAL. Use the same check for the handle file [U: the function that performs it].

`crates/platform/chio-store-sqlite/src/lib.rs`: `pub mod handle_store;` and `pub use handle_store::{SqliteHandleStore, HANDLE_STORE_BUSY_TIMEOUT_MS};` beside the `cluster_peer_replay_store` lines (`:70`, `:425` [V]).

### 3.4 `chio-http-core`: capability handles (a8a)

`src/capability_handle.rs`:

- Delete the trait `CapabilityHandleStore` and `InMemoryCapabilityHandleStore` [C]. `CapabilityHandleRegistry` holds `store: Arc<dyn chio_kernel::handle_store::HandleStore>`; `new(store, rng, ttl_secs)` keeps its shape with the new store type; `in_memory()` builds it over `InMemoryHandleStore::new()`.
- Record mapping. `key` = a8a's stored key, `SHA-256(b"chio.capability-handle.v1\0" || handle_bytes)` [C]. `owner` = the 32 bytes of `CapabilityHandleBinding`. `lookup` = `SHA-256(b"chio.capability-handle-lookup.v1\0" || capability_id bytes)`. `payload` = canonical JSON of a private `#[serde(deny_unknown_fields)]` struct `{ binding (hex), capability_id, subject, token_json, expires_at }`. `limits` = the registry's capacity and per-binding values.
- `present`: `insert`. Map `Full` to `StoreFull`, `OwnerQuota` to `BindingQuotaExceeded`, `Duplicate`, `InvalidRecord` and `Unavailable` to `CapabilityHandleError::Store`.
- `resolve`: `get`, decode the payload (a decode failure is `Store`), then the constant-time binding comparison a8a already does. A store error is `CapabilityHandleError::Store`; a8a's callers already deny on any `Handle(_)` error [C].
- `PresentedCapabilities::presented_subject`: `find` by the lookup hash, decode, return the subject.
- The capacity constants, TTL bounds, wire form, error enum and every public function signature other than the store parameter stay as a8a wrote them.

### 3.5 `chio-http-core`: proof handles and proof nonces (a8i-2)

`src/proof_handle.rs`: `ProofHandleStore` keeps its name, its insert and take rules and its limits [C], and holds `Arc<dyn HandleStore>` and the `Rng` in place of its map.

- Insert: `key` = SHA-256 of the 32 handle bytes as a8i-2 computes it; `owner` = `SHA-256(b"chio.proof-handle-owner.v1\0" || subject key bytes)`; `lookup` = `None`; `payload` = canonical JSON of `{ subject_key, capability_id, action_hash, expires_at }`. `Full`, `OwnerQuota`, `Duplicate`, `InvalidRecord` and `Unavailable` all map to `ProofStoreUnavailable`.
- Take: a value that is not `prfh1.` plus 64 lowercase hex is `ProofHandleUnknown` without a store call (unchanged). Otherwise `store.take(HandleKind::Proof, &key)`: `Ok(None)` is `ProofHandleUnknown`; `Err(_)` is `ProofStoreUnavailable`; `Ok(Some(record))` is decoded and returned, and the caller's expiry and `action_hash` checks follow as today.

`src/authority.rs`:

- `HttpAuthority::caller_proof_nonces: Option<DpopNonceStore>` [C] is deleted. The nonce check becomes `store.insert` of a `ProofNonce` record: `key` = `SHA-256(b"chio.caller-proof-nonce.v1\0" || u64 big-endian length of nonce || nonce bytes || signer key bytes)`; `owner` = the proof-handle owner hash of the signer key; `payload` = `b"{}"`; `expires_at` = `issued_at + proof_ttl_secs + max_clock_skew_secs` (the window a8i-2 gave the nonce store [C]); `limits` = `{ capacity: DEFAULT_DPOP_NONCE_STORE_CAPACITY, per_owner: CALLER_PROOF_NONCES_PER_KEY }`, with the new `pub const CALLER_PROOF_NONCES_PER_KEY: u64 = 16_384;` in `src/proof_handle.rs` (steward ruling 2026-12-12 on a8n-2: the shared store bounds nonces per signer key, not by a locked global count, so the per-key limit exists from this card on and both local stores enforce it exactly). `OwnerQuota` maps to `ProofStoreUnavailable`. `Duplicate` is the replay refusal a8i-2 returns today for a repeated nonce [U: its variant name]; every other error is `ProofStoreUnavailable`. The insert happens at the same point in the verification order as `check_and_insert` did.
- One store for the authority: `HttpAuthorityBuilder::handle_store(mut self, store: Arc<dyn HandleStore>) -> Self` and `HttpAuthority::with_handle_store(self, store: Arc<dyn HandleStore>) -> Self`. Default: one `InMemoryHandleStore` per authority. The proof handle store and the nonce check use it. Add `pub fn handle_store_is_shared(&self) -> bool`.
- `caller_proof_not_before` (refuse proofs issued before this process started) is unchanged.

`chio_kernel::dpop::DpopNonceStore` itself is not touched; the kernel's own DPoP path keeps using it.

### 3.6 `chio-tower` and `chio-api-protect`

`crates/protocol/chio-tower/src/evaluator.rs`: `ChioEvaluatorBuilder::handle_store(mut self, store: Arc<dyn HandleStore>) -> Self`. `build` passes the same `Arc` to `CapabilityHandleRegistry::new` and to the `HttpAuthorityBuilder`. `new` and `new_ephemeral` keep the in-memory store. Tower is a library and has no replica setting; its README says an embedder must run one process per protected service until a store whose `is_shared()` is true exists (`a8n-2`), and why (the replay sentence of section 3.8). No new dependency.

`crates/products/chio-api-protect`:

| File | Change |
|---|---|
| `src/proxy/config.rs` | `ProtectConfig` gains `pub handle_db: Option<String>`; add it to the `Debug` impl (`:89-117` [V]). Its doc comment: "SQLite file that keeps capability handles, proof handles and proof nonces across a restart of this one replica. It does not allow a second replica." `declared_replicas` [C] stays; its doc comment becomes "Number of processes behind one name. Any value other than 1 refuses to start." |
| `src/proxy/state.rs` | Where the evaluator is built [C: a8i-2 names line 535]: `handle_db` `Some(path)` opens `SqliteHandleStore::open(path)`; a failure is `ProtectError::Config` and the sidecar does not start. `None` builds `InMemoryHandleStore`. The one `Arc<dyn HandleStore>` goes to the capability registry and the authority. Then: `declared_replicas > 1 && !store.is_shared()` returns `ProtectError::Config("handle_store_single_replica_only: <n> replicas are declared; this release supports exactly one replica of a protected service, because handles and proof nonces are not shared between replicas")`. Both stores of this card return `false`, so in this card every value above 1 refuses, with or without `--handle-db`; writing the condition through `is_shared()` means `a8n-2` changes no line here except the message. Delete `replica_proof_warning` and its `tracing::warn!` call [C]. The refusal does not depend on client certificates: a handle from another replica fails with or without mTLS. |
| `src/evaluator.rs` | `RequestEvaluator` construction [C: a8a-2] takes the store instead of calling `CapabilityHandleRegistry::in_memory()`. |
| `src/error.rs` | No new variant. Confirm `ProofStoreUnavailable` and `CapabilityHandleError::Store` still answer `503` [C]. |
| `README.md` | Replace the replica note: run exactly one replica; `--handle-db` keeps handles and nonces across a restart and does not allow a second replica; the file holds capability tokens in clear and must be `0600`; a failed store refuses requests. It carries this warning, in these words: "Run exactly one replica of a protected service. `--declared-replicas` is your statement and Chio cannot check it. If more replicas are running than you declare, a captured caller proof can be replayed once to each extra replica, and handles work only on the replica that issued them." |

`crates/products/chio-cli`: `chio api protect` gains `/// SQLite file that keeps handles and proof nonces across a restart. Does not allow a second replica.` `#[arg(long)] handle_db: Option<String>`, threaded the way `--declared-replicas` is (`src/cli/types/runtime.rs`, `src/cli/dispatch/api_mcp.rs`, `src/cli/runtime.rs` [C]). The help text of `--declared-replicas` becomes "Number of replicas of this service behind one name. Must be 1 in this release."

### 3.6a The calling rule: store calls never run on a runtime worker (steward ruling 2026-12-12)

**What `main` does today [V].** The sidecar's async handlers call the synchronous evaluator directly on the runtime worker thread: `proxy_handler` calls `state.evaluator.evaluate_with_execution_nonce(..)` (`chio-api-protect/src/proxy/router.rs:150, 219`) and `sidecar_evaluate_handler` calls `.evaluate_chio_request(..)` (`src/proxy/sidecar.rs:3, 40`). The only `spawn_blocking` in `chio-api-protect/src` is the receipt flush at shutdown (`src/proxy/state.rs:813`). `chio-tower` calls `evaluator.prepare(..)` inside its service future (`src/service.rs:126-130`) and uses `spawn_blocking` only for post-effect evidence (`src/kernel_service.rs:450, 1008`). So there is no existing pattern for store calls on the request path to copy; this card introduces it.

**The rule.** Every call that can reach a `HandleStore` method from an async handler runs inside `tokio::task::spawn_blocking`. A `JoinError` (the closure panicked or the runtime is shutting down) is answered `503` with the body the route already uses for an unavailable store; it is never treated as "no handle".

In the terms of the three consuming cards, the calls that reach the store are:

| Call [C] | Reaches | Handlers that make it |
|---|---|---|
| `HttpAuthority::authenticate_caller` (a8i-2) | `take` of a proof handle; `insert` of a nonce for an inline proof | every protected route in tower and in the sidecar; `submit_approval_handler` |
| `HttpAuthority::present_caller_proof` (a8i-2) | nonce `insert`, proof handle `insert` | `POST /v1/proofs/present`, `POST /chio/proofs/present` |
| `HttpAuthority::present_capability` (a8a) | capability `insert` | `POST /v1/capabilities/present` (tower and sidecar), `POST /chio/capabilities/present` |
| `HttpAuthority::resolve_capability_handle`, `RequestEvaluator::resolve_presented_handle` (a8a, a8a-2) | capability `get` | every route that reads `x-chio-capability`, including the revocation pre-checks |
| `PresentedCapabilities::presented_subject` (a8a) | capability `find` | inside `authenticate_caller` |

How to apply it, per crate:

- `chio-api-protect`: add a private helper in `src/proxy/` [U: file], `async fn on_blocking_pool<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, StoreTaskFailed>`, a thin wrapper over `spawn_blocking`. In each handler, move the synchronous section that authenticates the caller, resolves the handle and evaluates (`router.rs:212-230` and `sidecar.rs:36-42` on `main` [V], plus the calls a8i-2, a8a-2 and a8g add around them [C]) into one closure. One hop to the blocking pool per request, not one per store call. The closure owns clones of the `Arc` state and owned copies of the request parts it needs [U: whether everything it captures is `Send + 'static`; the evaluator is behind an `Arc` in the handler state].
- `chio-tower`: the same inside the future built in `Service::call` (`src/service.rs:82` [V]) and in the presentation handlers a8a and a8i-2 add [C]. Tower already depends on a Tokio runtime for `spawn_blocking`.
- `chio-http-core` itself stays synchronous and gains no Tokio call. Its doc comments on the five functions above repeat the rule.

**Scope (steward, 2026-12-12).** What this card must move off the worker is the store-reaching calls in the table above. The synchronous kernel evaluation that follows them already runs on the worker on `main`; that is pre-existing and is not this card's to fix. If the calls cannot be separated from the evaluation without reordering a check, the author moves the whole synchronous section in one closure and says so in the PR; no check is reordered either way.

### 3.7 Deploy templates: exactly one sidecar replica

Searched `deploy` only [V]. The templates that launch `chio api protect`:

| File | On `main` | Change |
|---|---|---|
| `deploy/cloud-run/service.yaml` | `minScale` and `maxScale` are both `"1"` (`:37-38` [V]); the comment gives the audit stream as the reason (`:30-36`). Ephemeral receipts, no persistent disk. | Keep both at `"1"`. Add to the comment: "A second instance would also accept a replayed caller proof once, and would not know handles issued by the first. Do not raise maxScale." Add `- "--declared-replicas"`, `- "1"` to `args` (`:103-121` [V]). No `--handle-db`: there is no durable local disk. |
| `deploy/azure/container-app.bicep` | `minReplicas: 1`, `maxReplicas: 1` (`:234-235` [V]); comment at `:229-232`. | Same comment sentence; add `'--declared-replicas'`, `'1'` to the sidecar container's arguments [U: the argument list's lines]. No `--handle-db`. |
| `deploy/ecs/task-definition.json` | A task definition; the replica count lives in the ECS service, which this folder does not carry. `deploy/README.md:70` says it "expects `desiredCount: 1`" [V]. Durable receipt volume at `/var/lib/chio` (`:65-66` [V]). | Add `"--declared-replicas", "1", "--handle-db", "/var/lib/chio/handles.db"` to `command` (`:57-69` [V]). JSON has no comments; the statement goes in `deploy/README.md`. |
| `deploy/README.md` | "Durable receipt store" section (`:58-76` [V]). | New section "One replica": every reference runs exactly one sidecar; the ECS service must set `desiredCount: 1`, with minimum and maximum healthy percent chosen so a deployment never runs two tasks at once [U: the values; state the requirement, not numbers, if unsure]; the replay sentence of section 3.8; `--handle-db` is per instance on the same local volume as the receipt store and never on a network filesystem. Add `--declared-replicas` and `--handle-db` to the flag list at `:49-53`. |

There is no Kubernetes manifest that deploys the sidecar anywhere in the two folders searched [V]. Under `deploy` the only Kubernetes file is `deploy/cognition-market/kubernetes.yaml.template`, which runs the finding market server with `replicas: 3` and does not launch `chio api protect`; it is not touched. Under `sdks/k8s` the only workload is the controller's own `Deployment` (`sdks/k8s/controller/config/manager/manager.yaml:19-27`, `replicas: 1`, which is the controller, not the sidecar); it only points at a sidecar by URL (`:54`, `http://chio-sidecar.chio-system.svc.cluster.local:9090`; also `cmd/chio-controller/main.go:69` and `README.md:77`). The `chio-sidecar` Service and its workload in `chio-system` are the operator's to create. So there is nothing to pin. This card adds one paragraph to `sdks/k8s/controller/README.md` next to the `--chio-sidecar-url` row: the sidecar behind that URL must be a single-replica workload started with `--declared-replicas 1`, with a `Recreate` update strategy, and why (the replay sentence).

**Rollouts.** A rolling update that starts the new instance before stopping the old one runs two replicas for a short time, and during that time each accepts a captured proof once. `deploy/README.md` says so and recommends a recreate-style rollout (stop the old instance, then start the new one) for the sidecar wherever the platform offers one: the `Recreate` strategy for a Kubernetes Deployment, and for ECS a deployment configuration that never runs more than the desired count. For Cloud Run and Container Apps the README states that a revision change overlaps instances and names the window as an accepted residual [U: whether either platform offers a no-overlap rollout; the author does not invent a setting]. This card changes no rollout setting in a template it has not read.

### 3.8 Docs and spec

| File | Change |
|---|---|
| `spec/HTTP-SUBSTRATE.md` | The replica paragraph a8i-2 wrote in "Caller identity" [C] becomes: a protected service runs exactly one replica of the sidecar; handles and proof nonces are held by that replica, in memory or in its handle file. Then these two sentences, which also go in the two READMEs and `deploy/README.md`: "Declaring fewer replicas than are running allows proof replay: each undeclared replica accepts a captured caller proof once, because it has not seen the nonce the first replica consumed. A rolling update that runs the old and the new instance at the same time is such a moment; use a recreate-style rollout where the platform offers one." A store shared by several replicas is specified by `a8n-2`. |
| `crates/platform/chio-http-core/ARCHITECTURE.md`, `README.md` | The one store, the two implementations, the fail-closed rule. |
| SDK READMEs under `sdks` that carry the "Replicas" paragraph from a8a-3a to 3d [C] | Replace "must reach the same replica" with "run exactly one sidecar replica; more than one is refused at startup". Find them with `git grep -n 'same replica' -- sdks` on the branch. |

## 4. Plan corrections that apply

- Lead ruling 2026-12-12 (master plan, Phase C): a8n lands before `0.2.0-alpha.1`.
- Lead ruling 2026-12-12 on this card: strict single replica. `chio api protect` refuses `--declared-replicas` above 1 whether or not a handle file is set, until `a8n-2` lands. The SQLite store is durability for one replica. OAuth handles are out.
- The replica warning of a8i-2 is replaced by the refusal. a8i-2 section 6 says a8n deletes `declared_replicas` and the flag; the flag stays as the input to the refusal (accepted by the steward, who corrects a8i-2's sentence).
- Rulings of 2026-12-11 "Replicas: accepted and documented" in a8i-2 and a8a end here for the sidecar: a second replica is no longer accepted. a8b's ruling is untouched.
- The alpha gate text in master plan section 6 is updated by the steward to match.
- House rules: no fallback (a configured store that fails refuses), no migration (a handle file of another schema refuses to open).

## 5. Dependencies and overlaps

Must merge first: a8i-2, a8a, the a8a joint merge (a8a-2, a8a-3a to 3d). Must merge after: `a8n-2-postgres-handle-store.md`, which is stacked on this card.

| Other card | Shared files | Owner and order |
|---|---|---|
| a8a | `chio-http-core/src/capability_handle.rs`, `chio-tower/src/evaluator.rs` | a8a first; this card replaces its store trait. |
| a8i-2 | `chio-http-core/src/proof_handle.rs`, `src/authority.rs`, `chio-api-protect/src/proxy/config.rs`, `state.rs`, the three `chio-cli` files | a8i-2 first. |
| a8a-2 | `chio-api-protect/src/evaluator.rs`, `README.md` | a8a-2 first. |
| a8b | none | No order. a8b's store is not touched. |
| Any card that edits `deploy/cloud-run/service.yaml`, `deploy/azure/container-app.bicep`, `deploy/ecs/task-definition.json` or `deploy/README.md` | those files | [U: none found by name in this folder; rebase if one appears] |
| a8g, a8h | `chio-api-protect/src/proxy/config.rs`, `state.rs` [U: whether they touch the same lines] | Either order; rebase. |
| w1a, w1b (cutover) | The payload structs hold a `PublicKey`; its size and text form change at the cutover. | The cutover wave that holds `chio-http-core`. A handle file written before the cutover is deleted by the operator; nothing reads it across. |

New `.rs` files: `chio-kernel/src/handle_store.rs`, `chio-store-sqlite/src/handle_store.rs`, and the test files of section 7. The lockfile-pin rule in `cards/README.md` applies for the file list (`cargo xtask gen proof-coverage`); `Cargo.lock` itself does not change.

## 6. Must not change

- Wire forms, header names, lifetimes, capacity constants, routes, status codes and response bodies of a8a, a8a-2 and a8i-2.
- Everything in a8b and `chio-mcp-remote`.
- `deploy/cognition-market/` (the finding market runs three server replicas on PostgreSQL and has no sidecar).
- A capability handle stays reusable until it expires. Only proof handles and nonces are single use.
- The handle itself is never stored; only its SHA-256 is.
- `chio_kernel::dpop::DpopNonceStore` and the kernel's own DPoP replay path, the durable admission store and its lease.
- Binding and sender-constraint checks on every use.
- A process with no handle file configured behaves exactly as before this card, except that `--declared-replicas` above 1 now stops it.

## 7. Tests

`crates/kernel/chio-kernel/src/handle_store.rs` (`#[cfg(test)]`, against `InMemoryHandleStore`), and the same list in `crates/platform/chio-store-sqlite/tests/handle_store.rs` against `SqliteHandleStore` on a temp file:

| Name | Asserts |
|---|---|
| `insert_then_get_returns_the_record_until_expiry` | Live at `expires_at - 1`; `None` at `expires_at`. |
| `get_does_not_consume` | Two `get` calls both return the record. |
| `take_returns_once` | First `take` is `Some`, second is `None`, `get` is `None`. |
| `take_returns_an_expired_record` | An expired record is returned by `take` and is then gone. |
| `duplicate_key_is_refused` | Second insert of one `(kind, key)`: `Duplicate`; the first record is unchanged. |
| `same_key_under_two_kinds_is_two_records` | |
| `full_store_refuses_and_evicts_nothing` | At capacity: `Full`; every earlier record still resolves. |
| `owner_quota_refuses` | `OwnerQuota`; another owner still inserts. |
| `expired_records_free_capacity_on_insert` | |
| `find_returns_the_longest_lived_live_record` | |
| `oversized_payload_and_expired_insert_are_invalid` | `InvalidRecord`; nothing stored. |
| `debug_prints_no_key_owner_or_payload` | |

SQLite only. The two-store tests prove the trait contract for `a8n-2`; no supported deployment opens one file from two processes:

| Name | Asserts |
|---|---|
| `two_stores_on_one_file_share_records` | Insert through store A; `get` through store B returns it. `is_shared()` is false for both (the file store is not a deployment-wide store). |
| `handle_taken_on_one_store_is_unknown_on_the_other` | `take` on A is `Some`; `take` and `get` on B are `None`. |
| `racing_takes_across_two_stores_have_exactly_one_winner` | 200 records; for each, 16 threads split across two `SqliteHandleStore` values on the same file wait on a `Barrier` and call `take`. Exactly one `Some` per record; no `Err`. |
| `racing_nonce_inserts_across_two_stores_admit_exactly_one` | Same shape with `insert` of one `ProofNonce` key: exactly one `Ok`, the rest `Duplicate`. |
| `racing_inserts_never_exceed_capacity` | Capacity 8, 64 threads on two stores, distinct keys: exactly 8 `Ok`, the rest `Full`; the table holds 8 rows. |
| `missing_parent_directory_or_unreadable_file_is_unavailable` | Open a path under a file (not a directory): `Unavailable`. |
| `store_whose_file_is_replaced_by_garbage_is_unavailable_and_never_empty` | After a successful open, overwrite the file with random bytes through a second handle [U: or drop the table from a second connection, whichever the platform lets the test do]: `get`, `take` and `insert` return `Unavailable`, never `Ok(None)`. |
| `locked_store_is_unavailable_after_the_busy_timeout` | A second connection holds `BEGIN IMMEDIATE`; `take` on the store returns `Unavailable` within 3 seconds. |
| `memory_and_uri_paths_are_refused`, `foreign_database_is_refused` | |

`crates/platform/chio-http-core/tests/shared_handle_store.rs` (two `HttpAuthority` values and two registries over two `SqliteHandleStore` values on one file; `chio-store-sqlite` is already a dev-dependency). "Replica" in these names means a second authority over the same store, the shape `a8n-2` ships:

| Name | Asserts |
|---|---|
| `capability_presented_to_replica_a_resolves_on_replica_b` | Same caller source: resolves. Another source: `Unknown`. |
| `capability_handle_expires_on_both_replicas` | |
| `proof_handle_spent_on_replica_a_is_refused_on_replica_b` | `ProofHandleUnknown` on B. |
| `proof_handle_presented_to_a_is_accepted_once_on_b` | Accepted on B, then `ProofHandleUnknown` on A. |
| `racing_proof_redemptions_on_two_replicas_admit_exactly_one` | Two threads behind a `Barrier`, one per authority, same handle and same request: one verified caller, one `ProofHandleUnknown`. Repeated 100 times. |
| `proof_replayed_to_the_other_replica_is_refused` | The same encoded proof presented to A then B: B refuses as a replay; one handle exists. |
| `presented_subject_is_visible_on_the_other_replica` | `PresentedCapabilities::presented_subject` on B for a capability presented on A. |
| `failed_store_refuses_and_never_uses_memory` | A test `HandleStore` whose every call returns `Unavailable`: `present` is `CapabilityHandleError::Store`, resolve is an error, proof presentation and handle redemption are `ProofStoreUnavailable`, an inline proof is `ProofStoreUnavailable`. Then swap nothing: the authority has no second store to fall back to (assert by construction: the type holds one `Arc`). |
| `known_limit_unshared_files_accept_a_replayed_proof_once_per_replica` | Two authorities over two `SqliteHandleStore` values on two different files, the stand-in for two replicas that do not share a store. The same encoded proof is presented to A and then to B: both accept it, and a third presentation to either is refused as a replay. A proof handle issued by A is `ProofHandleUnknown` at B. The test's doc comment says: this is the known limit of a file store that is not really shared, it is why `handle_store_single_replica_only` refuses every second replica and why the docs carry the replay sentence. |
| `handles_and_nonces_survive_a_restart_on_a_file_store` | Present a capability and a proof through authority 1; drop it and its store; open the file again in authority 2 (with `caller_proof_not_before` as a8i-2 sets it): the capability handle resolves, the proof handle is redeemed once, and the earlier proof presented again is refused. |
| `store_that_fails_after_a_successful_present_denies_the_next_request` | A test store that works, then is switched to fail: the handle issued earlier does not resolve. |

`crates/products/chio-api-protect/src/proxy/tests/`:

| Name | Asserts |
|---|---|
| `two_declared_replicas_refuse_to_start_without_a_handle_db` | `ProtectError::Config` whose text starts `handle_store_single_replica_only`. Same with a client CA configured. |
| `two_declared_replicas_refuse_to_start_with_a_handle_db` | The same refusal with `handle_db` set to a valid path. |
| `one_declared_replica_starts_in_memory_and_with_a_handle_db` | Both start. |
| `unopenable_handle_db_refuses_to_start` | |
| `capability_handle_survives_a_sidecar_restart_with_a_handle_db` | Present to a sidecar, stop it, start a second on the same file: the handle is accepted. Without `handle_db` it is denied. |
| `sidecar_answers_503_when_the_handle_db_fails` | Store made unavailable after startup (lock held by a second connection): capability presentation `503`, proof presentation `503`, a request with a handle is denied; none succeeds. |
| `zero_declared_replicas_is_a_config_error` | Kept from a8i-2. |

The calling rule, in `crates/products/chio-api-protect/src/proxy/tests/` and `crates/protocol/chio-tower/tests/` (one copy each, against the real router or service):

| Name | Asserts |
|---|---|
| `present_and_redeem_on_a_current_thread_runtime` | `#[tokio::test(flavor = "current_thread")]`, file store: present a capability, present a proof, send the request with both handles. All three answer within 5 seconds; no panic, no deadlock. |
| `slow_store_does_not_stall_an_unrelated_request` | `current_thread` runtime, a test `HandleStore` whose `take` blocks on a `std::sync::mpsc` channel. Start a request that redeems a proof handle; while it is blocked, `GET` the health route and assert it answers; then release the store and assert the first request completes. If the store call ran on the worker, the health request could not be served and the test times out. |
| `store_task_panic_is_503_and_not_a_missing_handle` | A test store that panics in `get`: the request is answered `503`, not allowed and not treated as carrying no capability. |

Deploy templates (no Rust test; checked in section 8, steps 13 and 14).

`crates/products/chio-cli/tests` [U: the file that tests `api protect` flags]: `handle_db_flag_reaches_the_config`.

Deleted:

- `crates/products/chio-api-protect/src/proxy/tests/caller_identity.rs` `replica_warning_text` #2054 (the function it tests is deleted; replaced by the startup tests above).
- In `chio-http-core/src/capability_handle.rs`, a8a's tests that name `InMemoryCapabilityHandleStore` are rewritten in place over `InMemoryHandleStore`; none is removed.

## 8. Acceptance evidence

Run on the build lane, on the branch.

1. `cargo test -p chio-kernel --lib handle_store`
   Expected: the 12 tests of the first table pass.
2. `cargo test -p chio-store-sqlite --test handle_store`
   Expected: 12 plus 10 tests pass. Run it five times; the three `racing_*` tests pass every time.
3. `cargo test -p chio-http-core --test shared_handle_store` and `cargo test -p chio-http-core --lib capability_handle proof_handle`
   Expected: all pass.
4. `cargo test -p chio-tower`, `cargo test -p chio-api-protect`, `cargo test -p chio-cli api_protect`
   Expected: all pass.
5. One trait, no second store type:
   `git grep -nE 'trait CapabilityHandleStore|InMemoryCapabilityHandleStore|caller_proof_nonces|replica_proof_warning' HEAD -- crates`
   Expected: no output.
6. No fallback: `git grep -nE 'InMemoryHandleStore' HEAD -- crates/products/chio-api-protect/src | grep -v tests`
   Expected: one construction site, in the `None` arm of the configuration match and nowhere in an error path. The reviewer reads it.
7. Nothing logged: `git grep -nE '(trace|debug|info|warn|error)!\(' HEAD -- crates/kernel/chio-kernel/src/handle_store.rs crates/platform/chio-store-sqlite/src/handle_store.rs`
   Expected: no output. And a8i-2's step 6 and a8a's logging check still print nothing.
8. The handle is not stored: `git grep -nE 'handle_bytes|wire_handle' HEAD -- crates/platform/chio-store-sqlite/src/handle_store.rs crates/kernel/chio-kernel/src/handle_store.rs`
   Expected: no output.
9. `git diff --stat main -- Cargo.lock`
   Expected: no output. Then the re-pin of `docs/formal/COVERAGE.md` for the new files, and `python3 scripts/check-security-ci-contract.py` exits 0.
10. `python3 scripts/check-trust-boundaries.py`
    Expected: exit 0. No route is added. If it reports a new SQLite store that needs an inventory row, add the row and show it in the PR.
11. `cargo clippy -p chio-kernel -p chio-store-sqlite -p chio-http-core -p chio-tower -p chio-api-protect -p chio-cli --all-targets -- -D warnings`
    Expected: clean.
12. `git grep -n "$(printf '\342\200\224')" HEAD -- crates/kernel/chio-kernel/src/handle_store.rs crates/platform/chio-store-sqlite/src/handle_store.rs`
    Expected: no output.
13. One replica in every sidecar template:
    `git grep -nE 'minScale|maxScale' HEAD -- deploy/cloud-run/service.yaml` prints two lines, both `"1"`.
    `git grep -nE 'minReplicas|maxReplicas' HEAD -- deploy/azure/container-app.bicep` prints two setting lines, both `1`.
    `git grep -c 'declared-replicas' HEAD -- deploy/cloud-run/service.yaml deploy/azure/container-app.bicep deploy/ecs/task-definition.json deploy/README.md` prints a count of at least 1 for each of the four files.
    `python3 -c "import json;json.load(open('deploy/ecs/task-definition.json'))"` exits 0.
14. `git diff --stat main -- deploy/cognition-market crates/protocol/chio-mcp-remote`
    Expected: no output.
15. The calling rule: `git grep -nE 'authenticate_caller|present_caller_proof|present_capability|resolve_capability_handle|resolve_presented_handle' HEAD -- crates/products/chio-api-protect/src/proxy crates/protocol/chio-tower/src | grep -v tests`
    Expected: every match is inside a closure passed to `on_blocking_pool` or `spawn_blocking`, or is the definition of a synchronous function that is itself only called from one. The reviewer reads each match and lists them in the PR.
16. `git grep -n 'spawn_blocking\|block_on\|block_in_place' HEAD -- crates/platform/chio-http-core/src crates/kernel/chio-kernel/src/handle_store.rs crates/platform/chio-store-sqlite/src/handle_store.rs`
    Expected: no output (the rule is applied by the callers, not inside the stores).
17. The replay sentence is in all five places: `git grep -c 'Declaring fewer replicas than are running allows proof replay' HEAD -- spec/HTTP-SUBSTRATE.md deploy/README.md crates/products/chio-api-protect/README.md crates/protocol/chio-tower/README.md sdks/k8s/controller/README.md`
    Expected: 1 for each file. And `git grep -c 'recreate-style rollout' HEAD -- deploy/README.md` prints at least 1.

## 9. Unverified

**Ruled 2026-12-12 (no longer open).** Strict single replica; OAuth out; trait in `chio-kernel`; `--declared-replicas` kept as the input to the refusal; tokens at rest in clear at `0600`.

**Residuals the card cannot close.**
- `--declared-replicas` is the operator's statement. An operator who declares 1 and runs more gets no refusal, and each extra replica accepts a captured proof once. The docs say this in four places; nothing enforces it.
- A rolling update can run two instances for a short time (section 3.7).
- No manifest in the tree deploys the sidecar on Kubernetes: not under `deploy`, and not under `sdks/k8s`, whose controller manifest only names a `chio-sidecar` Service URL in `chio-system`. There is nothing to pin; the controller README carries the requirement instead.
- Pre-existing, not fixed here: on `main` the sidecar and tower run their synchronous evaluator on the runtime worker thread (section 3.6a). This card's `spawn_blocking` covers the handle store calls only. Any other blocking work in that evaluator (its own SQLite access was not read; `record_receipt` is a separate `async` call that was not opened) stays where it is and needs its own card if it matters.
- The calling rule is checked by two runtime tests and a reviewer's read of each call site. Nothing at compile time stops a later handler from calling the store on a worker thread.

**Not read on `origin/main` (the code of a8a, a8a-2 and a8i-2 is not there yet).** Every name tagged [C] is as those cards write it: `CapabilityHandleRegistry`, `CapabilityHandleStore`, `ProofHandleStore`, `caller_proof_nonces`, `replica_proof_warning`, `declared_replicas`, and the line numbers they cite. The cards were read by search for their store, replica and lifetime passages, not line by line.

**Not read at all.**
- `StoreConnection`, `SchemaTransaction` and `sqlite_parent_dir_to_create` in `chio-store-sqlite` beyond their use in `cluster_peer_replay_store.rs:1-140`; whether `StoreConnection` fences a second process.
- The SQLite version of `third_party/rusqlite-chio`; hence no `RETURNING`.
- Resolved by reading (section 3.6a): the sidecar calls its synchronous evaluator directly on the runtime worker today. Still not read: `record_receipt` and the receipt write path (they are `async` and were not opened), the full bodies of `proxy_handler` and `sidecar_evaluate_handler` beyond the lines cited, and whether every value the blocking closure must own is `Send + 'static`.
- `sdks/k8s`: read by file list and by search for `chio-sidecar`, `replicas:`, workload kinds and `protect`; `mutating-webhook.yaml` and `validating-webhook.yaml` had no match and were not opened.
- `chio-kernel/src/lib.rs` module list; `chio_kernel::dpop::DEFAULT_DPOP_NONCE_STORE_CAPACITY` (named by a8i-2).
- `chio-api-protect/src/proxy/state.rs`, `src/evaluator.rs`, `src/error.rs`; `chio-tower/src/evaluator.rs`; the three `chio-cli` files. Only `chio-api-protect/src/proxy/config.rs:1-117` and the four `Cargo.toml` dependency lists were read.
- `deploy/azure/container-app.bicep` outside lines 226-236 (the sidecar's argument list), `deploy/ecs/task-definition.json` outside lines 56-80, `deploy/cloud-run/service.yaml` outside lines 30-38 and 100-125; the rollout defaults of each platform; `deploy/compose`, `deploy/reference-runtime` and `deploy/healthcare-design-partner` were searched for `protect` and a workload kind and had no match.
- The function behind the WAL filesystem check the deploy README describes.
- Whether `check-trust-boundaries.py` or `docs/security/trust-boundary-inventory.json` needs a row for a new SQLite store, and whether `formal/proof-manifest.toml` hashes `chio-http-core/src/authority.rs`.
- File-mode helpers for creating a `0600` SQLite file.
- The SDK README paths that carry the replica paragraph.
- Worst-case file size: 65,536 capability records at the largest presented token size after the cutover; `MAX_PRESENTED_CAPABILITY_BYTES` was not read.


## Steward read, line by line (2026-12-12), against the review bar

Read in full: sections 1 to 3.8 and the test list. Accepted and released, with one requirement for point 4.

- **The handle file's mode is a check, not a hope.** The `[U]` on mode `0600` in 3.3 is resolved: `SqliteHandleStore::open` creates the file and its `-wal` and `-shm` companions with mode `0600` on Unix. It refuses to open an existing file whose mode grants any group or other access, with `Unavailable("handle store file must not be readable by group or others")`, so the sidecar does not start. The file holds capability tokens in clear. Tests: `handle_db_created_with_mode_0600` and `handle_db_readable_by_others_refuses_to_start`.

Points met as written:
- per-kind SHA-256 domains, with a length prefix on the nonce key;
- the store never sees a handle;
- `take` before any comparison, with a constant-time binding comparison;
- an atomic consume under an `Immediate` transaction, with racing tests across two stores;
- fail closed, with no memory fallback and `503` on a store or task failure;
- single replica refused at start, with the fail-open path of unshared files named and tested;
- store calls off the runtime worker;
- a `Debug` that prints no key, owner or payload;
- a negative test for each property.

## Split (steward, 2026-12-12)

The card's base (the a8a joint merge, a8i-2) is not on any branch yet. The card splits:
- **a8n-1: the store layer, now, `pq/a8n` from main.**
  - The handle-store trait and `InMemoryHandleStore` in `chio-kernel/src/handle_store.rs`, with their 12 tests.
  - `SqliteHandleStore` in `chio-store-sqlite`, with its 22 tests: the database plus its WAL and SHM files created 0600, and a refusal to start if others can read them.
  - It depends on no a8a or a8i code. It adds no caller.
- **a8n-2: the rest, later.** The http-core, tower, api-protect, CLI, deploy and docs parts, stacked on a8a and a8i-2 once they exist. The joint merge rule applies to it. a8n-1 may merge alone, since it adds an unused store.
- `cards/a8n-2-postgres-handle-store.md` is a different card and keeps its name. The two parts here are called a8n-1 and a8n-rest in commits.
- **Amendment to acceptance step 7 (steward, 2026-12-12).** Step 7 allows exactly the two content-free WAL-checkpoint `warn!` lines in `handle_store.rs`. They carry frame counts or an error code only, never a key, handle or SQLite message text. Every other log line stays forbidden, and section 3.2's "nothing logs" applies to everything else.
