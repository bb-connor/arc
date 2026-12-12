# A8n-2: the handle store over PostgreSQL, and more than one sidecar replica

Lead ruling 2026-12-12: a condition of the release after `0.2.0-alpha.1`. On `main`, after `a8n-shared-handle-store.md`. Size L. Owner WS2.

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[C]** taken from `a8n-shared-handle-store.md` or the cards it builds on; that code is not on `origin/main` yet. **[U]** not read, or a choice the author confirms against the code.

## 1. Goal

A third implementation of `chio_kernel::handle_store::HandleStore`, `PostgresHandleStore`, keeps capability handles, proof handles and caller-proof nonces in one PostgreSQL table that every replica of a deployment reaches. With it, a handle presented to one replica resolves on another, a proof handle is spent once across all replicas, and a proof nonce is accepted once across all replicas. `chio api protect` starts with more than one declared replica only when this store is configured and answers at startup. Any connection, pool or timeout error refuses the request; there is no fallback to memory or to a file.

## 2. Branch

`pq/a8n-2`, from `main` after `pq/a8n` has merged.

## 3. Files and crates

### 3.1 How the tree already uses PostgreSQL (reused, not reinvented)

One crate talks to PostgreSQL today: `crates/platform/chio-finding-market-store-postgres` [V]. Its client library is `sqlx` (workspace dependency, `Cargo.toml:446` [V]; card a7g moves it to the aws-lc TLS provider). This card uses `sqlx` and no second client library. It copies these conventions from that crate's `src/lib.rs`:

| Convention | Where [V] |
|---|---|
| Connect with `PgConnectOptions::from_str(url)` and force `PgSslMode::VerifyFull`; optional absolute path to a CA file through `ssl_root_cert` | `connect_options`, lines 240-248 |
| `PgPoolOptions::new()` with a bounded `max_connections` and an `acquire_timeout`, then `connect_with` | `connect`, lines 340-345 |
| The database URL is held in a config value that zeroizes it on drop and prints no URL in `Debug` | lines 169-198, 250-254 |
| A linearizable capacity check through a transaction-scoped advisory lock, `pg_advisory_xact_lock(hashtextextended($1, 0))` | line 480, and the crate header lines 4-8 |
| Tests against a real server behind the cargo feature `postgres-integration`, reading `CHIO_TEST_POSTGRES_URL` | `Cargo.toml:11-12, 41-43`; `tests/postgres_store.rs:49`; `.github/workflows/cognition-market-hosted.yml:147` |
| `#![forbid(unsafe_code)]`, and the clippy lints `unwrap_used` and `expect_used` denied | `src/lib.rs:1`, `Cargo.toml:35-39` |

The finding market's tenant row-level security, migrator role and migrations crate (`chio-finding-market-migrations`) are specific to it and are not used here.

### 3.2 New crate `crates/platform/chio-handle-store-postgres`

A new crate, because `chio-store-sqlite` must not gain `sqlx` and the finding market crate must not gain sidecar code. `publish = false` [U: follow what `chio-api-protect` needs; `chio-cli` is `publish = false`, `crates/products/chio-cli/Cargo.toml:12` [V]]. Add it to the workspace `members` next to `chio-finding-market-store-postgres` (`Cargo.toml:148` [V]) and to `[workspace.dependencies]`.

`Cargo.toml` dependencies: `chio-kernel`, `sqlx` (workspace), `tokio` (workspace; features `rt`, `time`), `thiserror`, `tracing`, `zeroize`. Feature `postgres-integration = []`. Lints as in section 3.1. Dev-dependencies: `chio-test-support`, `tokio`.

Files: `src/lib.rs`, `src/config.rs`, `src/store.rs`, `src/schema.rs`, `migrations/0001_handle_store.sql`, `tests/postgres_handle_store.rs`, `README.md`, `ARCHITECTURE.md`.

**Schema, `migrations/0001_handle_store.sql`:**

```sql
CREATE TABLE chio_handle_records (
    kind TEXT NOT NULL CHECK (kind IN ('capability', 'proof', 'proof_nonce')),
    key BYTEA NOT NULL CHECK (octet_length(key) = 32),
    owner BYTEA NOT NULL CHECK (octet_length(owner) = 32),
    lookup BYTEA CHECK (lookup IS NULL OR octet_length(lookup) = 32),
    payload BYTEA NOT NULL CHECK (octet_length(payload) <= 1048576),
    expires_at BIGINT NOT NULL CHECK (expires_at >= 0),
    PRIMARY KEY (kind, key)
);
CREATE INDEX chio_handle_records_owner ON chio_handle_records (kind, owner);
CREATE INDEX chio_handle_records_lookup ON chio_handle_records (kind, lookup) WHERE lookup IS NOT NULL;
CREATE INDEX chio_handle_records_expiry ON chio_handle_records (kind, expires_at);
CREATE TABLE chio_handle_store_schema (version INTEGER NOT NULL PRIMARY KEY);
INSERT INTO chio_handle_store_schema (version) VALUES (1);
```

The store never runs DDL on the request path or at sidecar startup. The operator applies the file once with `chio api handle-store init` (section 3.4), under a role that may create tables; the sidecar's role needs only `SELECT`, `INSERT` and `DELETE` on `chio_handle_records` and `SELECT` on `chio_handle_store_schema`. The README gives the two `GRANT` statements.

**Public surface:**

```rust
pub const HANDLE_STORE_ACQUIRE_TIMEOUT_MS: u64 = 500;
pub const HANDLE_STORE_STATEMENT_TIMEOUT_MS: u64 = 1_000;
/// Longest any trait call blocks its caller.
pub const HANDLE_STORE_CALL_DEADLINE_MS: u64 = 2_000;
pub const HANDLE_STORE_DEFAULT_MAX_CONNECTIONS: u32 = 8;
pub const HANDLE_STORE_EXPIRY_BATCH: i64 = 1_000;

/// Zeroizes the URL on drop. Debug prints no URL.
pub struct PostgresHandleStoreConfig { /* database_url, ca_certificate_path, max_connections */ }
impl PostgresHandleStoreConfig {
    /// Reads the URL from a file. Refuses a relative path, an empty file, and
    /// on Unix a file readable by group or other.
    pub fn from_url_file(path: &std::path::Path) -> Result<Self, HandleStoreError>;
    /// Absolute path only.
    pub fn with_ca_certificate(self, path: impl Into<std::path::PathBuf>) -> Result<Self, HandleStoreError>;
    /// 1 to 64.
    pub fn with_max_connections(self, value: u32) -> Result<Self, HandleStoreError>;
}

pub struct PostgresHandleStore { /* runtime, pool */ }
impl PostgresHandleStore {
    /// Connects, checks the schema version row is exactly 1 and the table has
    /// the expected columns, and runs one insert, get and take of a probe
    /// record. Any failure is `Unavailable`; the caller refuses to start.
    pub fn connect(config: &PostgresHandleStoreConfig) -> Result<Self, HandleStoreError>;
    /// Applies `migrations/0001_handle_store.sql`. Refuses when the schema
    /// table already exists with any version.
    pub fn initialize(config: &PostgresHandleStoreConfig) -> Result<(), HandleStoreError>;
}
impl chio_kernel::handle_store::HandleStore for PostgresHandleStore { /* is_shared() == true */ }
```

`HandleStoreError` is the kernel's type [C]; this crate adds no error type to the trait surface.

**The trait is synchronous and `sqlx` is not.** `PostgresHandleStore` owns its own Tokio runtime (`tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_time().enable_io()` [U: or `enable_all`]). Each trait call spawns its future on that runtime and waits on a `std::sync::mpsc` channel with `recv_timeout(HANDLE_STORE_CALL_DEADLINE_MS)`. A timeout is `Unavailable`. The caller's thread blocks for at most the deadline, exactly as it does on the SQLite store. Do not call `Handle::block_on` or `block_in_place` on the caller's runtime: the first panics inside a runtime and the second needs a multi-thread caller.

**Calling rule (steward ruling 2026-12-12; written into a8n, section 3.6a).** A store call is blocking I/O. Every call from an async handler runs inside `tokio::task::spawn_blocking`, never directly on a runtime worker thread. a8n puts the three consuming crates' call sites behind that rule, so this card changes no call site. The store does not depend on the rule for safety: its work runs on its own runtime, so a caller that breaks the rule blocks a worker for up to 2 seconds but does not panic or deadlock, and a test holds that.

**Connection.** As section 3.1: `VerifyFull` always, optional CA file, `max_connections` from the config, `acquire_timeout` of 500 ms, and `statement_timeout` of 1,000 ms set on every connection [U: through `PgConnectOptions::options([("statement_timeout", "1000")])` or an `after_connect` hook that runs `SET statement_timeout`; whichever `sqlx` 0.8.6 offers]. Under the `postgres-integration` feature only, a test constructor accepts the TLS mode written in the URL, because the CI server runs with `sslmode=disable` (`cognition-market-hosted.yml:147` [V]); the finding market crate does the same (`README.md:38` [V]).

**Operations.**

- **`take`: one statement.**
  ```sql
  DELETE FROM chio_handle_records WHERE kind = $1 AND key = $2
  RETURNING owner, lookup, payload, expires_at
  ```
  No transaction, no prior `SELECT`. PostgreSQL locks the row for the first deleter; a concurrent deleter waits, then finds no row and returns nothing. So of any number of concurrent calls from any number of replicas, at most one returns `Some`. No expiry filter, as the trait says [C].
- **`get`:** `SELECT ... WHERE kind = $1 AND key = $2 AND expires_at > $3`.
- **`find`:** `SELECT ... WHERE kind = $1 AND lookup = $2 AND expires_at > $3 ORDER BY expires_at DESC LIMIT 1`.
- **`insert`.** The single-use and uniqueness guarantee is one statement for every kind, with no lock:
  ```sql
  INSERT INTO chio_handle_records (kind, key, owner, lookup, payload, expires_at)
  VALUES ($1, $2, $3, $4, $5, $6)
  ON CONFLICT (kind, key) DO UPDATE
    SET owner = EXCLUDED.owner, lookup = EXCLUDED.lookup,
        payload = EXCLUDED.payload, expires_at = EXCLUDED.expires_at
    WHERE chio_handle_records.expires_at <= $now
  ```
  Zero rows affected is `Duplicate`: a live row with this key exists. An expired row with the same key is overwritten in the same statement. Two replicas that insert one nonce key at once meet on the primary key; exactly one affects a row.

  Limits come before that statement and differ by kind (steward ruling 2026-12-12: no deployment-wide lock on the path every request takes):

  | Kind | Insert rate | Lock | Per-owner limit | Capacity |
  |---|---|---|---|---|
  | `ProofNonce` | one per proof, so one per protected request | none | checked without a lock: `SELECT COUNT(*) ... WHERE kind = $1 AND owner = $2 AND expires_at > $now` (index `(kind, owner)`, at most `per_owner` rows read); at or above `limits.per_owner` is `OwnerQuota` | not checked by this store. Bounded instead by expiry and by the per-owner limit: live nonces are at most `per_owner` times the number of signer keys that hold a live presented capability, and a8i-2 refuses a proof for a capability that is not presented [C]. `limits.capacity` is ignored for this kind and the doc comment says so. |
  | `Proof` | one per request that uses a proof handle | none | the same unlocked count, limit 64 [C] | checked without a lock: `SELECT COUNT(*) ... WHERE kind = $1 AND expires_at > $now` (at most 16,384 index entries [C]); at or above `limits.capacity` is `Full` |
  | `Capability` | one per token per caller per handle lifetime (up to 15 minutes [C]); low | `pg_advisory_xact_lock(hashtextextended('chio.handle-store.capability', 0))` in one transaction with both counts and the insert, as the finding market does per tenant | exact | exact |

  **Overshoot bound for the unlocked checks.** A count and its insert are two statements, so concurrent inserts can each pass the count. The number that can do so at once is at most the number of connections in the deployment: `replicas x max_connections` (8 per replica by default). So a signer key can hold at most `per_owner + replicas x max_connections - 1` live rows of a kind, and proof handles can exceed capacity by the same amount. Exact capacity is not a security property for these kinds; replay protection is the unique insert, which has no overshoot.

  a8n sets the nonce per-owner limit (`CALLER_PROOF_NONCES_PER_KEY`, section 3.5 of a8n) so that this store has a bound to enforce.
- The same `InvalidRecord` rules as the other implementations [C], checked before any statement.

**Expiry cleanup.** There is no background task and the crate reads no clock. Correctness never depends on cleanup: every read and every count filters on `expires_at > now`, and an expired row never blocks an insert. Cleanup is hygiene. After each successful insert the store runs one more statement on the same connection: `DELETE FROM chio_handle_records WHERE ctid IN (SELECT ctid FROM chio_handle_records WHERE kind = $1 AND expires_at <= $now LIMIT 100 FOR UPDATE SKIP LOCKED)`. `SKIP LOCKED` keeps concurrent cleaners from waiting on each other. A cleanup error is logged (operation, kind, class) and not returned, because the insert has already committed. A store under traffic converges; an idle store keeps at most the rows it had. The README gives the operator the one statement to run from a scheduler if they want an idle table emptied: `DELETE FROM chio_handle_records WHERE expires_at <= extract(epoch FROM now())::bigint - 3600`.

**Fail closed.** Every `sqlx::Error` (connection refused, TLS failure, pool acquire timeout, statement timeout, constraint violation other than the handled conflict, decode failure), a dropped channel and a deadline timeout map to `HandleStoreError::Unavailable` with a fixed class string: `"connect"`, `"pool"`, `"timeout"`, `"statement"`, `"row"`. The text never contains the URL, a key, an owner or a payload. No retry inside a call. A `take` or a nonce insert that committed on the server but whose answer was lost is reported as `Unavailable`; the handle or nonce is spent and the request is refused, which is the safe direction. Callers already turn `Unavailable` into `503` or a denial [C]. The one exception is the cleanup statement above.

**Logging.** One `tracing::warn!` per failed call or failed cleanup with the operation name, the kind and the class string. Nothing else.

### 3.3 `chio-api-protect`

| File | Change |
|---|---|
| `Cargo.toml` | `chio-handle-store-postgres = { workspace = true }`. |
| `src/proxy/config.rs` | `ProtectConfig` gains `pub handle_postgres_url_file: Option<std::path::PathBuf>` and `pub handle_postgres_ca_file: Option<std::path::PathBuf>`; both in the `Debug` impl as paths (the URL itself is never in the config value). Doc comment of `declared_replicas` becomes "Number of processes behind one name. More than one requires the PostgreSQL handle store." |
| `src/proxy/state.rs` | Store selection, where a8n builds the store [C]: both `handle_db` and `handle_postgres_url_file` set is `ProtectError::Config("handle_store_two_backends")`. `handle_postgres_ca_file` without the URL file is a config error. With the URL file: `PostgresHandleStore::connect`; a failure is `ProtectError::Config("handle_store_postgres_unavailable: <class>")` and the sidecar does not start. The replica check a8n wrote stays as the same expression, `declared_replicas > 1 && !store.is_shared()`; its message becomes `"handle_store_not_shared: <n> replicas are declared; more than one replica requires --handle-postgres-url-file, because handles and proof nonces must be shared between replicas"`. So: one replica starts with memory, a SQLite file or PostgreSQL; more than one starts only with PostgreSQL. |
| `README.md` | Replace a8n's "run exactly one replica" text: more than one replica requires the PostgreSQL store; how to initialise it; the two grants; that the table holds capability tokens in clear; the timeouts; that a failed store refuses requests; and the warning below. |

Warning text, word for word, in this README, `deploy/README.md` and `spec/HTTP-SUBSTRATE.md`: "Every replica must be configured with the same database. `--declared-replicas` is your statement and Chio cannot check it. Declaring fewer replicas than are running, or pointing replicas at different databases, allows proof replay: a replica that has not seen a consumed nonce accepts the captured proof once."

### 3.4 `chio-cli`

`src/cli/types/runtime.rs`, `src/cli/dispatch/api_mcp.rs`, `src/cli/runtime.rs` [C: the files a8n threads `--handle-db` through]:

- `chio api protect` gains `/// File holding the PostgreSQL URL of the handle store shared by every replica.` `#[arg(long, conflicts_with = "handle_db")] handle_postgres_url_file: Option<PathBuf>` and `/// CA certificate for the handle store connection (absolute path).` `#[arg(long, requires = "handle_postgres_url_file")] handle_postgres_ca_file: Option<PathBuf>`. No flag and no environment variable carries the URL itself.
- New subcommand `chio api handle-store init --handle-postgres-url-file <path> [--handle-postgres-ca-file <path>]`: calls `PostgresHandleStore::initialize` and prints `handle store schema 1 created`. [U: where `api` subcommands are declared and whether a nested subcommand fits; if not, name it `chio api handle-store-init`.]
- Help text of `--declared-replicas`: "Number of replicas of this service behind one name. More than one requires --handle-postgres-url-file."

### 3.5 Docs, spec, deploy

| File | Change |
|---|---|
| `spec/HTTP-SUBSTRATE.md` | The replica paragraph a8n wrote: one replica, or several over one shared handle store; the three guarantees of section 1; the warning text; the residual that replicas judge expiry by their own clocks, so a handle can outlive `expires_at` on a replica whose clock is behind, by the difference. |
| `deploy/README.md` | In a8n's "One replica" section: the references still run one replica; to run more, provide PostgreSQL, run `handle-store init`, mount the URL file as a secret, pass the two flags and the true replica count, and only then raise the platform's replica setting. The warning text. A rolling update may now overlap two instances safely. |
| `deploy/cloud-run/service.yaml`, `deploy/azure/container-app.bicep`, `deploy/ecs/task-definition.json` | Not changed. They keep one replica: none of them provides a database, and their receipt logs are per instance. Their comments from a8n gain one line pointing at the README section [U: only if the comment says "do not raise"; then reword to "do not raise without the PostgreSQL handle store"]. |
| `crates/platform/chio-http-core/ARCHITECTURE.md`, `crates/protocol/chio-tower/README.md` | Three implementations; an embedder with more than one process passes a store whose `is_shared()` is true. |
| `docs/security/database-transport.md` (a7g adds it [C]) | One paragraph: the handle store is a second user of the database link; same statement about the link; the table holds capability tokens in clear, so the database is inside the deployment's trust boundary. |
| SDK READMEs changed by a8n [C] | "Run exactly one sidecar replica" becomes "one replica, or several with the PostgreSQL handle store". |

## 4. Plan corrections that apply

- Lead ruling 2026-12-12: this card is a condition of the release after the alpha; it reuses the finding market's PostgreSQL client and adds no second one; consume is one statement; fail closed on any connection or timeout error; more than one declared replica is refused unless this store is configured.
- a8n's strict single-replica rule ends here, and only for a deployment configured with this store.
- Steward decisions carried from a8n: the trait lives in `chio-kernel`; `--declared-replicas` stays; payloads are stored in clear and the docs say so; the clock difference between replicas is documented, not checked.
- House rules: no fallback, no migration from a SQLite handle file (handles are short lived; an operator who changes store restarts and clients present again).

## 5. Dependencies and overlaps

Must merge first: a8n. a7g should merge first so `sqlx` is already on the aws-lc provider; if it has not, this card does not change the `sqlx` feature line and a7g rebases.

| Other card | Shared files | Owner and order |
|---|---|---|
| a8n | `chio-api-protect/src/proxy/config.rs`, `state.rs`, `README.md`; the three `chio-cli` files; `spec/HTTP-SUBSTRATE.md`; `deploy/README.md`; SDK READMEs | a8n first. |
| a7g | `Cargo.toml` line 446; `docs/security/database-transport.md` | a7g owns the `sqlx` line and creates the page; this card appends a paragraph. |
| w1a, w1b (cutover) | Payloads hold a `PublicKey`; sizes change at the cutover | The operator empties the table at the cutover (`TRUNCATE chio_handle_records`); nothing reads across. The cutover wave that holds `chio-http-core` says so in its runbook line. |

**`sqlx` is already linked (fact, read on `origin/main`).** `chio-cli` depends on `chio-control-plane` (`crates/products/chio-cli/Cargo.toml:34` [V]), and so does `chio-api-protect` (`Cargo.toml:21` [V]). `chio-control-plane` depends on `chio-finding-market-store-postgres` unconditionally (`crates/platform/chio-control-plane/Cargo.toml:29` [V], under `[dependencies]`, not optional, `default = []`), which depends on `sqlx`. So the `chio` binary and every library embedder of `chio-api-protect` already carry the PostgreSQL client. By the steward's ruling this card therefore adds no cargo feature for the store.

**Lock and pins.** This card adds a workspace crate, so `Cargo.lock` gains one package entry and new `.rs` files appear; no new third-party package is expected [U: confirmed only by reading the three `Cargo.toml` files, not the lock]. The lockfile-pin rule of `cards/README.md` applies in full: re-pin the three places on the build lane, run `cargo xtask gen proof-coverage` last, merge one lock-changing PR at a time. `cargo vet` and `cargo deny` must pass; no new third-party crate is expected.

## 6. Must not change

- The `HandleStore` trait, `InMemoryHandleStore` and `SqliteHandleStore`, and every test of a8n.
- Wire forms, lifetimes, capacities, routes and status codes of a8a, a8a-2 and a8i-2.
- `chio-finding-market-store-postgres`, `chio-finding-market-migrations` and `deploy/cognition-market/`.
- `chio-store-sqlite` gains no `sqlx` dependency.
- A deployment with one declared replica and no PostgreSQL flags behaves exactly as a8n left it.
- The handle itself is never stored; only its SHA-256 is.

## 7. Tests

`crates/platform/chio-handle-store-postgres/src/store.rs` and `config.rs` (`#[cfg(test)]`, no server needed):

| Name | Asserts |
|---|---|
| `unreachable_server_is_unavailable_at_connect` | A URL for `127.0.0.1` on a port bound and then closed by the test: `connect` returns `Unavailable("connect")` within 3 seconds. |
| `url_file_must_be_absolute_private_and_non_empty` | Relative path, empty file, and on Unix a `0644` file: refused. |
| `config_debug_prints_no_url` | |
| `ca_path_must_be_absolute`, `max_connections_bounds` | |
| `error_text_never_contains_the_url` | Force a connect error with a URL carrying a marker password; the marker is absent from the error and from captured log output. |

`crates/platform/chio-handle-store-postgres/tests/postgres_handle_store.rs` (`required-features = ["postgres-integration"]`; reads `CHIO_TEST_POSTGRES_URL`; each test creates the tables in a schema of its own and drops it):

| Name | Asserts |
|---|---|
| The 12 trait tests of a8n's first table, by the same names | Same assertions against `PostgresHandleStore`. |
| `two_stores_on_one_database_share_records` | Insert through A, `get` through B. `is_shared()` is true. |
| `handle_taken_on_one_store_is_unknown_on_the_other` | |
| `racing_takes_across_two_stores_have_exactly_one_winner` | 200 records; for each, 16 threads split across two `PostgresHandleStore` values (two pools) on one database wait on a `Barrier` and call `take`. Exactly one `Some` per record; no `Err`. |
| `racing_nonce_inserts_across_two_stores_admit_exactly_one` | One `ProofNonce` key, 16 threads on two stores: exactly one `Ok`, the rest `Duplicate`. |
| `racing_capability_inserts_never_exceed_capacity_or_owner_quota` | `Capability` kind, capacity 8, 64 threads on two stores, distinct keys: exactly 8 `Ok`, the rest `Full`; 8 live rows. Same shape for `per_owner`. |
| `racing_proof_and_nonce_inserts_stay_within_the_stated_overshoot` | `Proof` and `ProofNonce`, `per_owner` 8, two stores with `max_connections` 4 each, 64 threads, one owner, distinct keys: between 8 and 15 `Ok` (8 + 2 x 4 - 1), the rest `OwnerQuota`. For `Proof` the same with capacity. |
| `nonce_insert_takes_no_advisory_lock` | A second connection holds `pg_advisory_xact_lock` on the capability lock key and on `'chio.handle-store.proof_nonce'`: a `ProofNonce` insert and a `Proof` insert both return `Ok` within 1 second; a `Capability` insert returns `Unavailable("timeout")`. |
| `nonce_capacity_is_not_enforced_and_owner_limit_is` | `limits.capacity` 1 with two owners: both inserts `Ok`. |
| `cleanup_failure_does_not_fail_the_insert` | [U: only if a failure can be forced, for example by revoking `DELETE` from the test role after connect; otherwise drop this test and say so in the PR.] |
| `expired_rows_are_removed_in_batches_on_insert` | 2,500 expired rows of one kind inserted directly; three inserts later none remain; rows of another kind are untouched. |
| `expired_rows_do_not_count_toward_capacity` | With 1,500 expired rows of the kind present (more than one cleanup batch) and capacity 1, the first insert succeeds and the second is `Full`. |
| `expired_row_with_the_same_key_does_not_block_insert` | |
| `connect_refuses_a_database_without_the_schema` | `Unavailable`; and with schema version 2. |
| `initialize_creates_the_schema_once` | Second call refuses. |
| `server_gone_after_connect_is_unavailable_within_the_deadline` | Connect, then terminate the store's backends from a second connection and block new ones [U: `pg_terminate_backend` plus revoking `CONNECT`, or pointing the pool at a proxy port the test closes; the author picks what the CI server allows]: `get`, `take` and `insert` each return `Unavailable` within 3 seconds, never `Ok(None)`. |
| `statement_that_exceeds_the_timeout_is_unavailable` | A second connection holds the capability advisory lock; a `Capability` `insert` returns `Unavailable("timeout")`. A second connection holds a row lock on one record; `take` of it returns `Unavailable("timeout")`. |
| `call_from_inside_a_tokio_runtime_does_not_panic_or_deadlock` | `#[tokio::test(flavor = "current_thread")]` and multi-thread: `insert`, `get` and `take` called directly on the worker (breaking the calling rule on purpose) return; and the same through `spawn_blocking`. |

`crates/platform/chio-http-core/tests/shared_handle_store_postgres.rs` (feature-gated the same way; `chio-handle-store-postgres` as a dev-dependency of `chio-http-core` [U: confirm no dependency cycle; the new crate depends only on `chio-kernel`]):

| Name | Asserts |
|---|---|
| `capability_presented_to_replica_a_resolves_on_replica_b` | As a8n's test of the same name, over two authorities on two `PostgresHandleStore` values on one database. |
| `racing_proof_redemptions_on_two_replicas_admit_exactly_one` | Two threads behind a `Barrier`, one per authority, same proof handle and request: one verified caller, one `ProofHandleUnknown`. 100 rounds. |
| `present_and_redeem_on_a_current_thread_runtime` | a8n's test of the same name (section 7 of a8n), over `PostgresHandleStore`. |
| `proof_replayed_to_the_other_replica_is_refused` | |
| `known_limit_two_databases_accept_a_replayed_proof_once_per_replica` | Two authorities on two different schemas: the same proof is accepted at both. Doc comment: the reason the warning text exists. |

`crates/products/chio-api-protect/src/proxy/tests/`:

| Name | Asserts |
|---|---|
| `two_declared_replicas_refuse_to_start_without_postgres` | With no store flags, and with `handle_db`: `ProtectError::Config` starting `handle_store_not_shared`. Replaces a8n's two refusal tests, which are rewritten in place to this message. |
| `handle_db_and_postgres_together_refuse` | `handle_store_two_backends`. |
| `unreachable_postgres_refuses_to_start` | `handle_store_postgres_unavailable`. No server needed. |
| `two_declared_replicas_start_with_postgres` (feature-gated) | |
| `two_sidecars_on_one_database_share_capability_and_proof_handles` (feature-gated) | Present both to sidecar A; the request to sidecar B is allowed; the same proof handle sent again to A is `401`. |
| `sidecar_answers_503_when_postgres_goes_away` (feature-gated) | After startup the store is made unavailable: presentation `503`, a request with a handle denied; none succeeds. |

`crates/products/chio-cli/tests` [U: file]: `handle_postgres_flags_reach_the_config`, `handle_db_conflicts_with_handle_postgres_url_file`.

No test is deleted.

## 8. Acceptance evidence

On the build lane, on the branch. Steps marked (pg) need a PostgreSQL server and `CHIO_TEST_POSTGRES_URL`, as the finding market's CI job provides.

1. `cargo test -p chio-handle-store-postgres --lib`
   Expected: the six server-free tests pass.
2. (pg) `cargo test -p chio-handle-store-postgres --features postgres-integration --test postgres_handle_store`
   Expected: all pass. Run five times; the `racing_*` tests pass every time.
3. (pg) `cargo test -p chio-http-core --features postgres-integration --test shared_handle_store_postgres` [U: the feature name on `chio-http-core`; add one that enables the dev-dependency's feature]
   Expected: four tests pass.
4. `cargo test -p chio-api-protect` and (pg) the same with the feature; `cargo test -p chio-cli api_protect`
   Expected: all pass. a8n's tests still pass apart from the two rewritten refusal messages.
5. One client library: `git grep -nE '^(tokio-postgres|postgres|diesel|deadpool-postgres|sea-orm)' HEAD -- Cargo.toml crates/platform/chio-handle-store-postgres/Cargo.toml`
   Expected: no output.
6. Consume is one statement: `git grep -n 'RETURNING' HEAD -- crates/platform/chio-handle-store-postgres/src/store.rs`
   Expected: at least the `DELETE ... RETURNING` of `take`. The reviewer confirms `take` opens no transaction and issues no `SELECT`.
   One lock, on one kind: `git grep -n 'pg_advisory' HEAD -- crates/platform/chio-handle-store-postgres/src`
   Expected: one line, reached only for `HandleKind::Capability` (reviewer reads the branch).
7. No fallback: `git grep -nE 'InMemoryHandleStore|SqliteHandleStore' HEAD -- crates/platform/chio-handle-store-postgres/src`
   Expected: no output. And in `chio-api-protect/src/proxy/state.rs` the three stores are built in three arms of one match, none in an error path (reviewer reads it).
8. Nothing sensitive logged: `git grep -nE '(trace|debug|info|warn|error)!\(' HEAD -- crates/platform/chio-handle-store-postgres/src`
   Expected: only the one warning of section 3.2; its arguments are the operation, the kind and the class.
9. No DDL outside `initialize`: `git grep -nE 'CREATE TABLE|ALTER TABLE|DROP ' HEAD -- crates/platform/chio-handle-store-postgres/src`
   Expected: no output (the SQL is in `migrations/` and included by `initialize` only).
10. No clock read: `git grep -nE 'SystemTime|Instant::now|Utc::now' HEAD -- crates/platform/chio-handle-store-postgres/src`
    Expected: no output apart from `recv_timeout` durations. If `scripts/security-clock-inventory.json` flags the crate, stop and report.
11. Lock and pins re-pinned; `python3 scripts/check-security-ci-contract.py` exits 0; `cargo vet` and `cargo deny check` pass.
12. `python3 scripts/check-trust-boundaries.py` exits 0. No HTTP route is added. If it asks for an inventory row for the new store or the new outbound link, add it and show it in the PR.
13. `cargo clippy -p chio-handle-store-postgres -p chio-api-protect -p chio-cli --all-targets --features postgres-integration -- -D warnings`
    Expected: clean.
14. A CI job runs steps 2 and 3. [U: extend `.github/workflows/cognition-market-hosted.yml`, which already starts the server, or add a job to `ci.yml`; a contract script may pin workflow files. Stop and report which.]
15. `git grep -n "$(printf '\342\200\224')" HEAD -- crates/platform/chio-handle-store-postgres`
    Expected: no output.

## 9. Unverified

**Ruled by the steward 2026-12-12 (no longer open).**
1. The trait stays synchronous; the store owns its runtime; callers follow the `spawn_blocking` rule that a8n writes.
2. No cargo feature: `sqlx` is already linked into `chio` and into `chio-api-protect` through `chio-control-plane` (section 5).
3. No advisory lock for proof nonces or proof handles; per-owner limits with the stated overshoot; nonce capacity not enforced by this store; exact locked capacity for capability handles only.
4. Replicas on different databases, or more replicas than declared, allow one replay per replica: a documented limit, recorded by a test.
5. Deploy references stay at one replica.

**Residuals.**
- Worst-case live nonce rows are `CALLER_PROOF_NONCES_PER_KEY` times the number of signer keys with a live presented capability (at most 65,536 handles [C]). That product is large; in practice the window (`proof_ttl_secs + max_clock_skew_secs`) bounds it. The README tells the operator to size the table from request rate times window.
- The unlocked global count for proof handles reads up to 16,384 index entries per insert. If that shows up in measurements, drop it and rely on the per-owner limit, as for nonces.

**Not read on `origin/main`.** a8n's code is not there; its names (`HandleStore`, `HandleRecord`, `HandleLimits`, `HandleStoreError`, `InMemoryHandleStore`, `SqliteHandleStore`, `handle_db`, the replica check) are as that card writes them.

**Read only in part.** `chio-finding-market-store-postgres`: `Cargo.toml`, the file list, `src/lib.rs:1-60` and `:200-300`, and matches for connect, pool, advisory lock and test environment names. Not read: how its test-only pool constructor is written, `tests/support/mod.rs`, its `README.md` beyond line 38, and how `HostedPostgresConfig` loads the URL in production (file, environment or secret broker). If it already has a URL-file loader, reuse its rule for file permissions.

**Not read at all.**
- The `sqlx` 0.8.6 API for a per-connection `statement_timeout` and for running a multi-statement SQL file without the `migrate` feature.
- Whether `tokio` in the workspace enables the features the owned runtime needs for this crate.
- `chio-api-protect/src/proxy/state.rs`, the three `chio-cli` files, and where `api` subcommands are declared.
- `.github/workflows/cognition-market-hosted.yml` beyond lines 147-152, and which contract script pins workflow files.
- `cargo vet` and `cargo deny` configuration.
- `scripts/security-clock-inventory.json` and whether a new crate needs an entry even with no clock read.
- Whether the PostgreSQL server version in CI supports everything used (`hashtextextended` needs version 11 or later; the finding market already uses it).
- `docs/security/database-transport.md` does not exist on `origin/main`; a7g creates it.
