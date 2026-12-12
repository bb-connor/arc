# A8n: one shared handle store for the replicas of a deployment

Master plan: Phase C release gate (lead ruling 2026-12-12): this card lands before `0.2.0-alpha.1` is tagged. Named as a follow-up in `a8i-2-subject-proof.md` section 6 and in `a8a-capability-by-reference.md`. Size L. Owner WS2.

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[C]** taken from another card in this folder as written there; that code is not on `origin/main` yet. **[U]** not read, or a choice the author confirms against the code.

## 1. Goal

Capability handles, proof handles, caller-proof nonces and local OAuth access-token handles are kept through one trait, `HandleStore`, with two implementations: an in-process map and a SQLite file that several processes open at once. With the SQLite store a handle presented to one replica resolves on another, a single-use handle spent on one replica is refused on every other, and a proof nonce is accepted once across all of them. A process configured with the shared store never falls back to its own memory: when the store fails, the request is refused. `chio api protect` refuses to start when the operator declares more than one replica and no shared store.

## 2. Branch

`pq/a8n`, from `main` after `pq/a8a-joint` (which carries a8a-2) and `pq/a8b` have merged. a8i-2 and a8a are already on `main` at that point (the ruled chain a7a, a8i-1a, a8h, a8i-2, a8a).

## 3. Files and crates

### 3.1 What the three cards build (the starting point)

| Kind | Built by | Store on `main` before this card [C] | Use |
|---|---|---|---|
| Capability handle `caph1.` | a8a | trait `CapabilityHandleStore` (`insert`, `get`, `subject_of`) and `InMemoryCapabilityHandleStore` in `chio-http-core/src/capability_handle.rs`; capacity 65,536, 64 per binding | reusable until `expires_at`; never single use |
| Proof handle `prfh1.` | a8i-2 | concrete `ProofHandleStore` in `chio-http-core/src/proof_handle.rs`; capacity 16,384, 64 per signer key | single use: removed by the first lookup, before any comparison |
| Caller-proof nonce | a8i-2 | `chio_kernel::dpop::DpopNonceStore` held in `HttpAuthority::caller_proof_nonces` (`dpop.rs:194`, `check_and_insert` `:368` [V]) | each `(nonce, signer key)` accepted once inside the window |
| OAuth access token | a8b | concrete `LocalTokenStore` in `chio-mcp-remote/src/remote_mcp/oauth/token_store.rs` | reusable until its deadline; sender constraint checked on every lookup |

Only the proof handle and the nonce are single use. Capability handles and OAuth handles stay reusable; for them "shared" means a second replica resolves them and expiry holds everywhere.

### 3.2 The trait, and the crate that owns it

**Owner: `chio-kernel`, new file `crates/kernel/chio-kernel/src/handle_store.rs`.** Reason: the trait must be visible to `chio-http-core`, `chio-mcp-remote` and `chio-store-sqlite`. All three already depend on `chio-kernel` (`chio-http-core/Cargo.toml:29`, `chio-mcp-remote/Cargo.toml:26`, `chio-store-sqlite/Cargo.toml:50` [V]). `chio-store-sqlite` does not depend on `chio-http-core`, and `chio-http-core` has `chio-store-sqlite` only as a dev-dependency (`:41` [V]), so the trait cannot live in `chio-http-core` without a new dependency edge. The kernel already owns the nonce store this card replaces.

Complete public surface:

```rust
//! One store for short-lived secrets that a caller later presents by value:
//! capability handles, proof handles, caller-proof nonces, local OAuth
//! access tokens. The store never sees a handle. It sees SHA-256 keys.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HandleKind { Capability, Proof, ProofNonce, OAuthAccess }

impl HandleKind {
    /// "capability", "proof", "proof_nonce", "oauth_access". Stored text.
    pub fn as_str(self) -> &'static str;
}

pub const MAX_HANDLE_PAYLOAD_BYTES: usize = 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct HandleRecord {
    pub kind: HandleKind,
    /// SHA-256 under the kind's own domain string. Never the handle.
    pub key: [u8; 32],
    /// What the per-owner limit counts: binding, signer key hash, client hash.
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
    /// Never evicts a live record.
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
    /// True when every process of the deployment sees the same records.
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
- `now` is the caller's clock reading, as in a8a [C]. Replicas judge expiry by their own clocks; the documented residual is the clock difference between replicas (section 3.8).
- A poisoned mutex is `Unavailable`. No `unwrap`, `expect` or `panic!` outside `#[cfg(test)]`.
- Nothing in this module logs. Error text carries no key, owner or payload.

`crates/kernel/chio-kernel/src/lib.rs`: `pub mod handle_store;` [U: whether the crate lists modules in `lib.rs` or re-exports; follow `pub mod dpop`].

### 3.3 The backing store: a SQLite file in `chio-store-sqlite`

**Choice.** New file `crates/platform/chio-store-sqlite/src/handle_store.rs`, type `SqliteHandleStore`, built the way `cluster_peer_replay_store.rs` is (`SchemaTransaction`, `STRICT` table, `busy_timeout`, WAL, `synchronous = FULL`, `TransactionBehavior::Immediate`; lines 16-86, 122 [V]). No new dependency: `chio-api-protect` and `chio-mcp-remote` already depend on `chio-store-sqlite` and `rusqlite` (`chio-api-protect/Cargo.toml:29, 43`; `chio-mcp-remote/Cargo.toml:33, 44` [V]). `Cargo.lock` does not change.

**What it covers, stated plainly.** Replicas share the store only if every replica opens the same file on a filesystem with working POSIX locks: several processes on one host, or containers that mount one local volume. It does not cover replicas on separate hosts; SQLite over a network filesystem is not safe and the docs say not to do it. See the first open choice in section 9.

**The known limit: unshared files fail open for proof nonces.** If two replicas are each given `--handle-db` but the files are different (separate hosts, or one path per pod), the process cannot tell. Handles then fail safely: a handle issued at A is unknown at B and the request is refused. Nonces do not: B has never seen a nonce that A consumed, so a caller proof captured in transit and replayed to B inside its window is accepted once by B. That is the same exposure a8i-2 documented for per-process stores, and `--handle-db` on unshared files does not close it. The startup refusal and the docs exist to keep operators out of this state; a test records it (section 7) so nobody reads this card as covering separate hosts.

**Why not the alternatives already in the tree.**
- The trust-control cluster replicates over signed peer requests and elects a leader; `chio api protect` is not a member of it, and its `control_url` is refused together with a durable `receipt_db` (`chio-api-protect/src/proxy/config.rs:56-59` [V]). Using it means new trust-control routes that hold capability tokens. That is a larger card and is offered as the follow-up, not hidden here.
- The durable admission store next to the receipt database is owned by one process at a time (`store_lease_id`, `store_owner_epoch`, `admission_operation_dpop_replay.sql` [V]). It cannot be opened by two replicas, so the handle store is a separate file.
- PostgreSQL through `sqlx` exists only for the finding market (`Cargo.toml:446`, `chio-finding-market-store-postgres` [V]). Adding it to the sidecar is a new service dependency and a lock change.

Schema (one table, schema key `"handle_store"`):

```sql
CREATE TABLE handle_records (
    kind TEXT NOT NULL CHECK (kind IN ('capability', 'proof', 'proof_nonce', 'oauth_access')),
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
impl chio_kernel::handle_store::HandleStore for SqliteHandleStore { /* is_shared() == true */ }
```

- **Every operation is one `Immediate` transaction.** `insert`: `DELETE ... WHERE kind = ?1 AND expires_at <= ?now`; `SELECT 1` on the primary key (`Duplicate`); `SELECT COUNT(*)` by kind (`Full`) and by kind and owner (`OwnerQuota`); `INSERT`; commit. `take`: `SELECT` the row by primary key, `DELETE` it by primary key, commit, return the row. `Immediate` takes the write lock before the `SELECT`, so two processes cannot both read the row; this is the atomic consume. Do not use `DELETE ... RETURNING`: the workspace builds a patched `rusqlite` (`Cargo.toml:269` [V]) and its SQLite version was not read.
- **Fail closed.** Every `rusqlite::Error`, including `SQLITE_BUSY` after the 1,000 ms timeout, a missing file, an I/O error and a row that violates the checks, is `HandleStoreError::Unavailable` with the error class as text (never a key or payload). There is no retry loop and no in-memory fallback anywhere in this type.
- The file is created with mode `0600` on Unix [U: use the helper the other stores or `chio-file-custody` use, if one exists; otherwise set the mode at creation]. It holds capability tokens and OAuth claims in clear; the handles themselves are not in it. The docs say so.
- `Debug` prints the type name only, as `SqliteClusterPeerReplayStore` does (`:56-62` [V]).
- [U] `StoreConnection::transaction_only` (`cluster_peer_replay_store.rs:84` [V the call]) returns a "fenced" error on lock. If `StoreConnection` enforces one owning process per file, do not use it here: hold a `std::sync::Mutex<rusqlite::Connection>`. Two processes on one file is the point of this type.

`crates/platform/chio-store-sqlite/src/lib.rs`: `pub mod handle_store;` and `pub use handle_store::{SqliteHandleStore, HANDLE_STORE_BUSY_TIMEOUT_MS};` beside the `cluster_peer_replay_store` lines (`:70`, `:425` [V]).

### 3.4 `chio-http-core`: capability handles (a8a)

`src/capability_handle.rs`:

- Delete the trait `CapabilityHandleStore` and `InMemoryCapabilityHandleStore` [C]. `CapabilityHandleRegistry` holds `store: Arc<dyn chio_kernel::handle_store::HandleStore>`; `new(store, rng, ttl_secs)` keeps its shape with the new store type; `in_memory()` builds it over `InMemoryHandleStore::new()`. Add `pub fn is_shared(&self) -> bool`.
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

- `HttpAuthority::caller_proof_nonces: Option<DpopNonceStore>` [C] is deleted. The nonce check becomes `store.insert` of a `ProofNonce` record: `key` = `SHA-256(b"chio.caller-proof-nonce.v1\0" || u64 big-endian length of nonce || nonce bytes || signer key bytes)`; `owner` = the proof-handle owner hash of the signer key; `payload` = `b"{}"`; `expires_at` = `issued_at + proof_ttl_secs + max_clock_skew_secs` (the window a8i-2 gave the nonce store [C]); `limits` = `{ capacity: DEFAULT_DPOP_NONCE_STORE_CAPACITY, per_owner: u64::MAX }`. `Duplicate` is the replay refusal a8i-2 returns today for a repeated nonce [U: its variant name]; every other error is `ProofStoreUnavailable`. The insert happens at the same point in the verification order as `check_and_insert` did.
- One store for the authority: `HttpAuthorityBuilder::handle_store(mut self, store: Arc<dyn HandleStore>) -> Self` and `HttpAuthority::with_handle_store(self, store: Arc<dyn HandleStore>) -> Self`. Default: one `InMemoryHandleStore` per authority. The proof handle store and the nonce check use it. Add `pub fn handle_store_is_shared(&self) -> bool`.
- `caller_proof_not_before` (refuse proofs issued before this process started) is unchanged.

`chio_kernel::dpop::DpopNonceStore` itself is not touched; the kernel's own DPoP path keeps using it.

### 3.6 `chio-tower` and `chio-api-protect`

`crates/protocol/chio-tower/src/evaluator.rs`: `ChioEvaluatorBuilder::handle_store(mut self, store: Arc<dyn HandleStore>) -> Self`. `build` passes the same `Arc` to `CapabilityHandleRegistry::new` and to the `HttpAuthorityBuilder`. `new` and `new_ephemeral` keep the in-memory store. Tower is a library and has no replica setting; its README says an embedder that runs more than one process must pass a shared store. No new dependency.

`crates/products/chio-api-protect`:

| File | Change |
|---|---|
| `src/proxy/config.rs` | `ProtectConfig` gains `/// SQLite file shared by every replica of this deployment for capability handles, proof handles and proof nonces.` `pub handle_db: Option<String>`; add it to the `Debug` impl (`:89-117` [V]). `declared_replicas` [C] stays; its doc comment becomes "Number of processes behind one name. More than one requires `handle_db`." |
| `src/proxy/state.rs` | Where the evaluator is built [C: a8i-2 names line 535]: `handle_db` `Some(path)` opens `SqliteHandleStore::open(path)`; a failure is `ProtectError::Config` and the sidecar does not start. `None` builds `InMemoryHandleStore`. The one `Arc<dyn HandleStore>` goes to the capability registry and the authority. Then: `declared_replicas > 1 && !store.is_shared()` returns `ProtectError::Config("handle_store_local_with_replicas: <n> replicas are declared and no shared handle store is configured; set --handle-db to a file every replica opens")`. Delete `replica_proof_warning` and its `tracing::warn!` call [C]. The refusal does not depend on client certificates: a handle from another replica fails with or without mTLS. |
| `src/evaluator.rs` | `RequestEvaluator` construction [C: a8a-2] takes the store instead of calling `CapabilityHandleRegistry::in_memory()`. |
| `src/error.rs` | No new variant. Confirm `ProofStoreUnavailable` and `CapabilityHandleError::Store` still answer `503` [C]. |
| `README.md` | Replace the replica note: what `--handle-db` shares, the deployments it covers and does not cover (section 3.3), the refusal, that the file holds tokens in clear and must be `0600`, and that a failed store refuses requests. It carries this warning, in these words: "Every replica must open the same file. If replicas open different files, a captured caller proof can be replayed once to each replica, and handles work only on the replica that issued them. Chio cannot detect this. Replicas on separate hosts cannot share the file: run one replica." |

`crates/products/chio-cli`: `chio api protect` gains `/// SQLite file shared by every replica for handles and proof nonces.` `#[arg(long)] handle_db: Option<String>`, threaded the way `--declared-replicas` is (`src/cli/types/runtime.rs`, `src/cli/dispatch/api_mcp.rs`, `src/cli/runtime.rs` [C]). The help text of `--declared-replicas` becomes "Number of replicas of this service behind one name. More than one requires --handle-db."

### 3.7 `chio-mcp-remote`: local OAuth access tokens (a8b)

`src/remote_mcp/oauth/token_store.rs`: `LocalTokenStore` keeps its name and its `issue`, `lookup` and `resolve` behaviour [C] and holds `Arc<dyn HandleStore>` in place of `Arc<StdMutex<HashMap<..>>>`.

- `key` = the SHA-256 a8b already uses. `owner` = `SHA-256(b"chio.oauth-handle-owner.v1\0" || client_id bytes)`. `lookup` = `None`. `payload` = canonical JSON of `StoredAccessToken`, which gains `Serialize` and `Deserialize` with `deny_unknown_fields`. `limits` = `{ capacity: MAX_LIVE_ACCESS_TOKENS, per_owner: u64::MAX }`.
- `lookup` uses `get`, never `take`: an access token is reusable. The sender-constraint check on every lookup is unchanged. An expired entry is refused as `Expired` [U: a8b removes the entry on that lookup; with a shared store, remove it with `take` after the refusal so the count matches a8b's test `expired_handle_is_refused_and_removed`].
- A store error on issue is the `503` a8b returns for a full store; on lookup it is `401` with nothing in the body that tells the two apart [U: a8b's exact mapping for a lookup that cannot be answered; it must not be success].
- New flag on the command that takes `--auth-local-server` [C: `crates/products/chio-cli/src/cli/types/runtime.rs`]: `/// SQLite file shared by every edge process of this local authorization server.` `#[arg(long, requires = "auth_local_server")] auth_token_db: Option<String>`. Absent: in-memory, one process, as a8b documents.
- This voids two statements of a8b: its acceptance step 4 ("nothing serializes or persists the store") and the sentence "the store is never written to disk". The rule that replaces them: `token_store.rs` names no SQLite type and no file path; persistence is behind the trait.
- `docs/security/mcp-edge-authorization-audit.md`: the local authorization server section says tokens survive a restart and are shared only when `--auth-token-db` is set, and that the file holds claims in clear.

This part is separable (second open choice, section 9).

### 3.8 Docs and spec

| File | Change |
|---|---|
| `spec/HTTP-SUBSTRATE.md` | State the known limit of section 3.3: replicas whose stores are not the same store accept a replayed proof once each. The replica paragraph a8i-2 wrote in "Caller identity" [C]: with a shared store a handle is valid on every replica, a proof handle is spent once across all of them, and a nonce is accepted once across all of them; without one, a deployment is one process. Residual: replicas judge expiry by their own clocks, so a handle can outlive its `expires_at` on a replica whose clock is behind, by the clock difference. |
| `crates/platform/chio-http-core/ARCHITECTURE.md`, `README.md` | The one store, the two implementations, the fail-closed rule. |
| SDK READMEs under `sdks` that carry the "Replicas" paragraph from a8a-3a to 3d [C] | Replace "must reach the same replica" with the `--handle-db` statement. Find them with `git grep -n 'same replica' -- sdks` on the branch. |

## 4. Plan corrections that apply

- Lead ruling 2026-12-12 (master plan, Phase C): a8n lands before `0.2.0-alpha.1`.
- Lead commission 2026-12-12: the replica warning is replaced by a refusal to start with more than one declared replica and a local store. This differs from a8i-2 section 6, which says a8n deletes `declared_replicas` and the flag; the flag stays as the input to the refusal.
- Rulings of 2026-12-11 that this card ends: "Replicas: accepted and documented" in a8i-2 and a8a for the sidecar. For a8b the same ruling ends only when `--auth-token-db` is set.
- House rules: no fallback (a configured shared store that fails refuses), no migration (a handle file of another schema refuses to open).

## 5. Dependencies and overlaps

Must merge first: a8i-2, a8a, the a8a joint merge (a8a-2, a8a-3a to 3d), a8b.

| Other card | Shared files | Owner and order |
|---|---|---|
| a8a | `chio-http-core/src/capability_handle.rs`, `chio-tower/src/evaluator.rs` | a8a first; this card replaces its store trait. |
| a8i-2 | `chio-http-core/src/proof_handle.rs`, `src/authority.rs`, `chio-api-protect/src/proxy/config.rs`, `state.rs`, the three `chio-cli` files | a8i-2 first. |
| a8a-2 | `chio-api-protect/src/evaluator.rs`, `README.md` | a8a-2 first. |
| a8b | `chio-mcp-remote/src/remote_mcp/oauth/token_store.rs`, `docs/security/mcp-edge-authorization-audit.md`, `chio-cli/src/cli/types/runtime.rs` | a8b first. |
| a8g, a8h | `chio-api-protect/src/proxy/config.rs`, `state.rs` [U: whether they touch the same lines] | Either order; rebase. |
| w1a, w1b (cutover) | The payload structs hold a `PublicKey`; its size and text form change at the cutover. | The cutover wave that holds `chio-http-core`. A handle file written before the cutover is deleted by the operator; nothing reads it across. |

New `.rs` files: `chio-kernel/src/handle_store.rs`, `chio-store-sqlite/src/handle_store.rs`, and the test files of section 7. The lockfile-pin rule in `cards/README.md` applies for the file list (`cargo xtask gen proof-coverage`); `Cargo.lock` itself does not change.

## 6. Must not change

- Wire forms, header names, lifetimes, capacity constants, routes, status codes and response bodies of a8a, a8a-2, a8i-2 and a8b.
- A capability handle and an OAuth handle stay reusable until they expire. Only proof handles and nonces are single use.
- The handle itself is never stored; only its SHA-256 is.
- `chio_kernel::dpop::DpopNonceStore` and the kernel's own DPoP replay path, the durable admission store and its lease.
- Binding and sender-constraint checks on every use.
- A process with no shared store configured behaves exactly as before this card, except that `--declared-replicas` above 1 now stops it.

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

SQLite only, same file:

| Name | Asserts |
|---|---|
| `two_stores_on_one_file_share_records` | Insert through store A; `get` through store B returns it. `is_shared()` is true. |
| `handle_taken_on_one_store_is_unknown_on_the_other` | `take` on A is `Some`; `take` and `get` on B are `None`. |
| `racing_takes_across_two_stores_have_exactly_one_winner` | 200 records; for each, 16 threads split across two `SqliteHandleStore` values on the same file wait on a `Barrier` and call `take`. Exactly one `Some` per record; no `Err`. |
| `racing_nonce_inserts_across_two_stores_admit_exactly_one` | Same shape with `insert` of one `ProofNonce` key: exactly one `Ok`, the rest `Duplicate`. |
| `racing_inserts_never_exceed_capacity` | Capacity 8, 64 threads on two stores, distinct keys: exactly 8 `Ok`, the rest `Full`; the table holds 8 rows. |
| `missing_parent_directory_or_unreadable_file_is_unavailable` | Open a path under a file (not a directory): `Unavailable`. |
| `store_whose_file_is_replaced_by_garbage_is_unavailable_and_never_empty` | After a successful open, overwrite the file with random bytes through a second handle [U: or drop the table from a second connection, whichever the platform lets the test do]: `get`, `take` and `insert` return `Unavailable`, never `Ok(None)`. |
| `locked_store_is_unavailable_after_the_busy_timeout` | A second connection holds `BEGIN IMMEDIATE`; `take` on the store returns `Unavailable` within 3 seconds. |
| `memory_and_uri_paths_are_refused`, `foreign_database_is_refused` | |

`crates/platform/chio-http-core/tests/shared_handle_store.rs` (two `HttpAuthority` values and two registries over two `SqliteHandleStore` values on one file; `chio-store-sqlite` is already a dev-dependency):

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
| `known_limit_unshared_files_accept_a_replayed_proof_once_per_replica` | Two authorities over two `SqliteHandleStore` values on two different files, both `is_shared()` true (the store cannot know). The same encoded proof is presented to A and then to B: both accept it, and a third presentation to either is refused as a replay. A proof handle issued by A is `ProofHandleUnknown` at B. The test's doc comment says: this is the known limit of a file store that is not really shared, it is why `handle_store_local_with_replicas` and the README warning exist, and a change that makes this test fail by refusing at B is an improvement that must update the docs. |
| `store_that_fails_after_a_successful_present_denies_the_next_request` | A test store that works, then is switched to fail: the handle issued earlier does not resolve. |

`crates/products/chio-api-protect/src/proxy/tests/`:

| Name | Asserts |
|---|---|
| `two_declared_replicas_with_no_handle_db_refuses_to_start` | `ProtectError::Config` whose text starts `handle_store_local_with_replicas`. Same with a client CA configured. |
| `two_declared_replicas_with_a_handle_db_starts` | |
| `one_declared_replica_with_no_handle_db_starts_in_memory` | |
| `unopenable_handle_db_refuses_to_start` | |
| `two_sidecars_on_one_handle_db_share_capability_and_proof_handles` | Present both to sidecar A; the request to sidecar B is allowed; the same proof handle sent again to A is `401`. |
| `sidecar_answers_503_when_the_handle_db_fails` | Store made unavailable after startup (lock held by a second connection): capability presentation `503`, proof presentation `503`, a request with a handle is denied; none succeeds. |
| `zero_declared_replicas_is_a_config_error` | Kept from a8i-2. |

`crates/protocol/chio-mcp-remote/src/remote_mcp/tests/local_token_store.rs` (a8b's file):

| Name | Asserts |
|---|---|
| `token_issued_by_one_edge_resolves_on_another_with_a_shared_db` | Sender constraint still checked on the second. |
| `token_does_not_resolve_on_another_edge_without_a_shared_db` | |
| `failed_token_store_refuses_issue_and_lookup` | `503` on issue; lookup is not success. |

`crates/products/chio-cli/tests` [U: the file that tests `api protect` flags]: `handle_db_flag_reaches_the_config`.

Deleted:

- `crates/products/chio-api-protect/src/proxy/tests/caller_identity.rs` `replica_warning_text` #2054 (the function it tests is deleted; replaced by the four startup tests above).
- In `chio-http-core/src/capability_handle.rs`, a8a's tests that name `InMemoryCapabilityHandleStore` are rewritten in place over `InMemoryHandleStore`; none is removed.

## 8. Acceptance evidence

Run on the build lane, on the branch.

1. `cargo test -p chio-kernel --lib handle_store`
   Expected: the 12 tests of the first table pass.
2. `cargo test -p chio-store-sqlite --test handle_store`
   Expected: 12 plus 10 tests pass. Run it five times; the three `racing_*` tests pass every time.
3. `cargo test -p chio-http-core --test shared_handle_store` and `cargo test -p chio-http-core --lib capability_handle proof_handle`
   Expected: all pass.
4. `cargo test -p chio-tower`, `cargo test -p chio-api-protect`, `cargo test -p chio-mcp-remote --lib local_token_store`, `cargo test -p chio-cli api_protect`
   Expected: all pass.
5. One trait, no second store type:
   `git grep -nE 'trait CapabilityHandleStore|InMemoryCapabilityHandleStore|caller_proof_nonces|replica_proof_warning' HEAD -- crates`
   Expected: no output.
6. No fallback: `git grep -nE 'InMemoryHandleStore' HEAD -- crates/products/chio-api-protect/src crates/protocol/chio-mcp-remote/src | grep -v tests`
   Expected: one construction site per crate, each in the `None` arm of the configuration match and nowhere in an error path. The reviewer reads both sites.
7. Nothing logged: `git grep -nE '(trace|debug|info|warn|error)!\(' HEAD -- crates/kernel/chio-kernel/src/handle_store.rs crates/platform/chio-store-sqlite/src/handle_store.rs`
   Expected: no output. And a8i-2's step 6 and a8a's logging check still print nothing.
8. The handle is not stored: `git grep -nE 'handle_bytes|wire_handle' HEAD -- crates/platform/chio-store-sqlite/src/handle_store.rs crates/kernel/chio-kernel/src/handle_store.rs`
   Expected: no output.
9. `git diff --stat main -- Cargo.lock`
   Expected: no output. Then the re-pin of `docs/formal/COVERAGE.md` for the new files, and `python3 scripts/check-security-ci-contract.py` exits 0.
10. `python3 scripts/check-trust-boundaries.py`
    Expected: exit 0. No route is added. If it reports a new SQLite store that needs an inventory row, add the row and show it in the PR.
11. `cargo clippy -p chio-kernel -p chio-store-sqlite -p chio-http-core -p chio-tower -p chio-api-protect -p chio-mcp-remote -p chio-cli --all-targets -- -D warnings`
    Expected: clean.
12. `git grep -n "$(printf '\342\200\224')" HEAD -- crates/kernel/chio-kernel/src/handle_store.rs crates/platform/chio-store-sqlite/src/handle_store.rs`
    Expected: no output.

## 9. Unverified

**Open choices for the lead.**

1. **Separate hosts.** A shared SQLite file serves replicas on one host or one local volume. It does not serve replicas on separate hosts, which is the usual replicated deployment. This card makes that an explicit, refused-by-default limit and leaves the network store to a follow-up that implements the same trait (proposed `a8n-2`: handle routes on trust-control, or PostgreSQL). If the alpha gate means separate hosts, a8n as written does not meet it and the follow-up is part of the gate. `--declared-replicas 2 --handle-db <a file only this host sees>` starts; handle requests that cross replicas are refused, but a replayed caller proof is accepted once per replica (section 3.3, "The known limit"), and the process cannot detect that the file is not shared. The plan steward has recommended single-replica sidecars for the alpha with a network store carded next; the lead's ruling is pending.
2. **OAuth handles in or out.** The master plan's gate names the capability handle registry and the proof handle store; the commission names three kinds. Section 3.7 includes OAuth and voids two statements of a8b. It lifts out as its own card without touching the rest.
3. **Trait owner.** `chio-kernel` is chosen because all three users already depend on it. If the kernel should not own an HTTP-facing store trait, the alternative is a dependency of `chio-store-sqlite` on `chio-http-core`, which is a new edge and may move crate depth in the cutover frontier.
4. **`--declared-replicas` stays.** a8i-2 says a8n deletes it; the commission makes it the input to the refusal. Kept.
5. **Tokens at rest.** The file holds capability tokens and OAuth claims in clear under mode `0600`. Encrypting the payload needs a key shared by the replicas, which is new key management; not proposed.
6. **Clock difference between replicas** is a documented residual, not a check.

**Not read on `origin/main` (the code of a8a, a8a-2, a8i-2 and a8b is not there yet).** Every name tagged [C] is as those cards write it: `CapabilityHandleRegistry`, `CapabilityHandleStore`, `ProofHandleStore`, `caller_proof_nonces`, `replica_proof_warning`, `declared_replicas`, `LocalTokenStore`, `StoredAccessToken`, `MAX_LIVE_ACCESS_TOKENS`, and the line numbers they cite. The cards were read by search for their store, replica and lifetime passages, not line by line.

**Not read at all.**
- `StoreConnection`, `SchemaTransaction` and `sqlite_parent_dir_to_create` in `chio-store-sqlite` beyond their use in `cluster_peer_replay_store.rs:1-140`; whether `StoreConnection` fences a second process.
- The SQLite version of `third_party/rusqlite-chio`; hence no `RETURNING`.
- How `chio-api-protect` calls its SQLite stores from async handlers (blocking call, `spawn_blocking`, or a pool). The handle store is called on every request that carries a handle; follow the receipt store's pattern and keep the 1,000 ms busy timeout.
- `chio-kernel/src/lib.rs` module list; `chio_kernel::dpop::DEFAULT_DPOP_NONCE_STORE_CAPACITY` (named by a8i-2).
- `chio-api-protect/src/proxy/state.rs`, `src/evaluator.rs`, `src/error.rs`; `chio-tower/src/evaluator.rs`; every file of `chio-mcp-remote`; the three `chio-cli` files. Only `chio-api-protect/src/proxy/config.rs:1-117` and the four `Cargo.toml` dependency lists were read.
- a8b's clock handling (`AuthorityDeadline`, the clock read under the lock) and how it maps onto `expires_at` in a shared store.
- Whether `check-trust-boundaries.py` or `docs/security/trust-boundary-inventory.json` needs a row for a new SQLite store, and whether `formal/proof-manifest.toml` hashes `chio-http-core/src/authority.rs`.
- File-mode helpers for creating a `0600` SQLite file.
- The SDK README paths that carry the replica paragraph.
- Worst-case file size: 65,536 capability records at the largest presented token size after the cutover; `MAX_PRESENTED_CAPABILITY_BYTES` was not read.

**Form.** The commission says ten sections; `cards/README.md` defines nine, and this card uses those nine.
