# W3s: the SLH-DSA sealer, a separate process that holds the seal keys

New card N2 from `security-properties-tests.md` (property rows 12, 13, 14 and the signer half of 15). Master plan section 6, ownership table: "scoped enrolment of seal keys; sealer process" is WS2's. Size L. Owner WS2, one worker.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5` on 2026-12-12; **[A0]** `a0-results.md`; **[U]** not verified (section 9).

## 1. Goal

On this branch a new binary, `chio-sealer`, is the only Chio process that can make an SLH-DSA-SHA2-256s seal. It drives OpenSSL 3.5's `pkeyutl` with a fixed argument list that never asks for deterministic signing, verifies every seal under its pinned seal key before the seal is stored or sent, and refuses any subject outside the closed scope set of its key class. The checkpoint-seal key seals receipt-log and key-log checkpoint heads that the sealer reads from each log's own local store, never from a message. The kernel and the receipt store do not depend on the sealer, so checkpoint issuance cannot wait on it. The cold-root and release-seal classes exist with their exact scope sets; every cold-root statement is refused until the freeze registers its id.

## 2. Branch

- **Part A:** `pq/w3s`, from `project/pq-cutover` after w1a, w1b and w2a have merged (w2a supplies `SqliteKeyLogStore::checkpoint_wrapper_for_sealing` and `SealedKeyLogHead`). Two new crates with their own frontier rows at wave 3. Merges into `project/pq-cutover`.
- **Part B:** `pq/w3s-b`, stacked on Part A, when the wave-5 frontier row for `chio-store-sqlite` opens: the receipt-log head source and the issuance test of row 13.

## 3. Files and crates

### 3.1 Two crates, split by what they may hold

| Crate | Holds | Who depends on it |
|---|---|---|
| `crates/security/chio-sealer-ipc` (new, library) | Scope and class enums, the request and reply types, the client. No signing code, no process spawning, no key path. | Whoever asks for a seal or fetches seals: the keyring service (held on B1), the kernel host's shutdown hook and the evidence exporter (hand-offs, section 5). |
| `crates/security/chio-sealer` (new, binary plus private library) | The OpenSSL driver, the sealing pipeline, the head sources, the seal store, the IPC listener. | No workspace crate. A test pins that (`kernel_process_holds_no_seal_key`). |

The name is not `chio-seal`: the master plan's definition of done requires `test ! -e crates/security/chio-seal` (MASTER-PLAN section 10).

### 3.2 Public API of `chio_sealer_ipc`

```rust
use chio_core_types::crypto::{KeyId, SealSignature, SigningWrapper};

/// Closed. Each scope is one registered schema id; there is no other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealScope { CheckpointStatement, KeyLogCheckpoint, ReleaseManifest }
impl SealScope {
    /// "chio.checkpoint_statement.v1", "chio.key-log.checkpoint.v1", "chio.release-manifest.v1".
    pub const fn schema_id(self) -> &'static str;
}

/// Closed. One sealer process holds one key of one class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealKeyClass { ColdRoot, CheckpointSeal, ReleaseSeal }
impl SealKeyClass {
    /// ColdRoot: &[]  (its statements are `ColdRootStatement`, below)
    /// CheckpointSeal: &[CheckpointStatement, KeyLogCheckpoint]   (lead ruling, MASTER-PLAN 5.1 item 2)
    /// ReleaseSeal: &[ReleaseManifest]
    pub const fn scopes(self) -> &'static [SealScope];
}

/// What only the cold root seals: seal-key delegations, operator-key enrolments, suite succession
/// (MASTER-PLAN 5.1 item 1). Uninhabited until the freeze registers the three ids (w2a B1, B2;
/// the succession id). No value exists, so no request to seal one can be built.
pub enum ColdRootStatement {}

/// One request per connection. No variant carries bytes to seal: the sealer reads every subject itself.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SealRequest {
    SealNow { scope: SealScope },
    FetchSeals { scope: SealScope, after_sequence: u64, limit: u8 },   // limit 1..=16
    Status,
}

/// A seal as it arrives at a client: untrusted until the client checks it against its own local head
/// (w2a `attach_seal`, w2c `verify_checkpoint_seal`; held on B1 and S-S4).
pub struct UntrustedSealedHead {
    pub scope: SealScope,
    pub checkpoint_sequence: u64,
    pub wrapper: SigningWrapper,          // the 152 bytes that were sealed
    pub seal_key_id: KeyId,               // SealPublicKey::id()
    pub seal: SealSignature,
}

pub enum SealOutcome { Sealed(UntrustedSealedHead), AlreadySealed(UntrustedSealedHead), NothingToSeal }
pub struct SealerStatus { pub key_class: SealKeyClass, pub seal_key_id: KeyId,
                          pub last_sealed: Vec<(SealScope, u64)>, pub refused_seals: u64 }

pub struct SealerClientConfig { pub socket_path: PathBuf, pub sealer_uid: u32, pub timeout: Duration }
pub struct SealerClient { /* config */ }
impl SealerClient {
    pub fn new(config: SealerClientConfig) -> Result<Self>;                  // path checks only
    pub fn request_seal(&self, scope: SealScope) -> Result<SealOutcome>;
    pub fn fetch_seals(&self, scope: SealScope, after_sequence: u64, limit: u8) -> Result<Vec<UntrustedSealedHead>>;
    pub fn status(&self) -> Result<SealerStatus>;
}
```

### 3.3 Inside `chio-sealer` (crate-private types; the shape is the contract)

```rust
/// A head read from a local store, after its ML-DSA-87 signature verified under the pinned role key
/// and it extended the last sealed head. pub(crate) constructor, called only by the two head sources.
pub(crate) struct LocalHead { scope: SealScope, checkpoint_sequence: u64, wrapper: SigningWrapper }

/// Raw OpenSSL output. Not Clone, no byte accessor, Debug prints the length only.
/// The only thing that can be done with it is `verify_before_release`.
struct UnverifiedSeal(Vec<u8>);

/// A seal that verified under the pinned key over this head's wrapper. Private fields; no Deserialize,
/// no Default, no From. Constructed only by `verify_before_release`.
pub(crate) struct ReleasedSeal { head: LocalHead, seal_key_id: KeyId, seal: SealSignature }

fn verify_before_release(pinned: &SealPublicKey, head: LocalHead, raw: UnverifiedSeal) -> Result<ReleasedSeal>;
// SealStore::insert, SealStore::load and every IPC reply take or return ReleasedSeal only.
```

Rules behind the design.

- **Sealer rule (5.1, normative).** The subject comes from an independent source. For `CheckpointStatement` it is the newest `KernelCheckpoint` in the receipt store (Part B); for `KeyLogCheckpoint` it is `SqliteKeyLogStore::checkpoint_wrapper_for_sealing(seq)` (w2a 3.1) for the newest key-log checkpoint; each from its own local store, per scope (lead ruling, MASTER-PLAN 5.1 item 2). For `ReleaseManifest` it is a manifest file a human names on the sealing host's command line. For the cold root it is a statement file on the offline host. No IPC message carries a subject: `SealRequest` has no such member, and the decoder refuses unknown members.
- **Before sealing a head.** The head source verifies the head's ML-DSA-87 signature under the pinned role key (`Checkpoint` for the receipt log, through w2c's `verify_checkpoint_signature`; `KeyLogOperator` for the key log, through the keyring policy's `operator_key`), and checks that the head extends the last head this sealer sealed for that scope: the receipt log by walking `previous_checkpoint_sha256` from the last sealed sequence; the key log by the store's consistency check (section 9, item B-N2-3). A head at or below the last sealed sequence, or at the same sequence with another wrapper, is refused and the scope stops sealing until an operator acts (`SealerError::HeadConflict`). The sealer never seals two conflicting heads.
- **S-S4 checkpoint admission (lead, 23:27 and 23:28 ET).** For both head sources enforce f1-seal section 10. Verify the original grant and any revocation under the pinned cold root, including the exact target body digest. Require `grant.log_id`, any `revoke.log_id`, the independent Genesis-derived policy id and the witnessed local key-log head's id to match. Check the delegation interval on this log alone, using checked zero-based sequence plus one equal to the verified tree size. Reject missing, unknown or conflicting state. Release grants and revokes forbid log id and position.
- **Receipt source.** Verify `body.receipt_key_log` inside the Checkpoint-role signature. Require a Receipt-role policy, and require the tuple's `log_id`, `checkpoint_hash` and `tree_size` to equal the latest trusted local witnessed key-log head. Recompute its f1-key-log body digest. Validate operator, witnesses, previous body hashes and consistency with retained pins. A same-height fork, stale local view, arbitrary IPC subject, foreign role, receipt count or detached ML-DSA anchor cannot substitute. Never patch the signed receipt head to a newer coordinate. A stale one stays unsealed.
- **Freshness during signing.** Read a coherent view of the local heads and delegation state. Check before signing and revalidate the latest trusted state under a coordinated publication fence before releasing the seal. If any head, trust state or generation changes during signing, discard the unpublished result and refuse. If the store cannot guarantee this check across writers, keep this path closed. Checkpoint issuance does not wait on OpenSSL. On historical loads prove the exact original head under sealed history instead of requiring it still be latest.
- **Pipeline order.** (1) the scope is in `key_class.scopes()`, else `ScopeOutsideKeyClass` and OpenSSL is not called; (2) the wrapper's schema digest equals SHA-512 of `scope.schema_id()`, else `WrapperOutsideScope`; (3) sign through OpenSSL; (4) `verify_before_release` with w1b's `verify_seal(pinned, &wrapper, &seal)`; (5) store in one transaction; (6) reply. A failure at any step stores nothing and replies `Refused`; the counter `refused_seals` rises. There is no retry with other options and no second signing path.
- **OpenSSL driver.** The `openssl` crate is banned (MASTER-PLAN section 8), so the sealer runs the OpenSSL 3.5 binary, as experiment 18 does [A0 row 18]. One function builds the argument list: `fn pkeyutl_sign_args(key_path: &Path) -> [&OsStr; 4]` returns `["pkeyutl", "-sign", "-inkey", key_path]`; the 152-byte wrapper goes to stdin and the 29,792-byte seal comes from stdout. There is no `-pkeyopt` argument anywhere in the crate, so `deterministic:1` cannot be passed. The child runs with `env_clear()` and `OPENSSL_CONF` set to an empty file the sealer owns, so no configuration file can add options. stdout over 29,792 bytes, a non-zero exit, or a timeout (10 s) is a refusal. stderr is read bounded (4 KiB) and logged with its length only.
- **Hedge probe at startup.** Before it serves, the sealer generates an ephemeral SLH-DSA-SHA2-256s key with `openssl genpkey` into its private runtime directory, signs one fixed 152-byte probe message twice with `pkeyutl_sign_args`, and refuses to start if the two outputs are equal or either fails `verify_seal` under the ephemeral public key (`SealerError::HedgeProbeFailed`). The probe never uses the real seal key, so the real key signs nothing outside its scope. The ephemeral key file is overwritten and removed after the probe. Cost about 1.5 s [A0 row 18: 0.72 s per sign].
- **The seal key.** A PEM file in a directory owned by the sealer's user, mode 0700; the file is owned by that user, mode 0400 or 0600, a regular file with one link, opened without following links. The sealer checks all of that at startup and before each sign, and passes the path to the OpenSSL child. The sealer process itself never reads the key bytes, so it holds no seal secret to zeroize. At startup it runs `openssl pkey -in <path> -pubout -outform DER`, checks the 18-byte SubjectPublicKeyInfo prefix for SLH-DSA-SHA2-256s and the total length (82 bytes) [U], and refuses to start unless the 64 bytes equal the configured `seal_public_key` (`rpk1.` text, w1b `SealPublicKey::from_text`).
- **Delegation (held on B1 and S-S4).** After these land, the configuration also carries the cold-root-sealed delegation for this key, and the sealer refuses to start unless it verifies under the pinned cold root, carries this exact seal public key with its id recomputed, and its scope set equals `key_class.scopes()` exactly. Before these gates clear, only isolated pipeline tests run with the pinned public key alone; every seal it makes is refused by every verifier (w2a and w2c refuse all seals with `SealDelegationUnavailable`), which is fail closed.
- **Modes per class.** `CheckpointSeal` runs only as the daemon (`chio-sealer run`). `ReleaseSeal` runs only as a one-shot command (`chio-sealer release-seal --manifest <path>`) and never binds a socket. `ColdRoot` runs only as a one-shot command (`chio-sealer cold-root-seal --statement <path>`) on the offline host and never binds a socket. A class started in another mode refuses to start.
- **Release manifests (held on the Phase C release card).** `chio.release-manifest.v1` is registered (w1b 3.4) and its body schema freezes before W8. Production builder verification stays in Phase C. Until that card lands, `release-seal` refuses every manifest with `ReleaseManifestBodyUnavailable`. The scope set and the refusal tests run now.
- **Cold root.** `ColdRootStatement` has no variants, so `cold-root-seal` refuses every input with `ColdRootStatementUnavailable` and the cold-root class has an empty scope set. It refuses a checkpoint head, a key-log head, a release manifest and anything else. When the freeze registers the delegation, enrolment and succession ids (w2a B1, B2), the enum gains exactly those three variants and the held tests in section 7 are un-ignored.
- **Seal store.** The sealer's own SQLite file, owned by its user, mode 0600, `synchronous = FULL`. Partition checkpoint rows by the independently verified log. Table `seals (log_id TEXT NOT NULL, scope INTEGER NOT NULL, checkpoint_sequence INTEGER NOT NULL, wrapper BLOB NOT NULL UNIQUE CHECK (length(wrapper) = 152), seal_key_id BLOB NOT NULL CHECK (length(seal_key_id) = 32), seal BLOB NOT NULL CHECK (length(seal) = 29792), sealed_at INTEGER NOT NULL, PRIMARY KEY (log_id, scope, checkpoint_sequence))`. A head's identity is its log id, scope, its sequence and its 152-byte wrapper; seal bytes are never a key. Insert is one transaction that refuses a sequence at or below the log and scope maximum unless the wrapper is equal, in which case the existing row is returned and the new seal is discarded. `load` re-verifies every row it returns through `verify_before_release`; a row that fails is reported (`StoredSealInvalid`) and never served.
- **Cadence.** The daemon polls each scope's store every `poll_interval_secs` (default 60). It seals the newest head when that head is unsealed and the last seal for the scope is older than `seal_interval_secs` (default 3,600), or when a `SealNow` arrives and the last on-demand seal is older than `min_on_demand_interval_secs` (default 60). A seal takes about 0.72 s [A0 row 18]; a crash loses at most one interval of seal coverage, never ML-DSA coverage.
- **Process hardening.** At startup the daemon calls `chio_secure_ipc::harden_process_custody()` (non-dumpable, no new privileges) [V `crates/security/chio-secure-ipc/src/lib.rs:479`].

### 3.4 The IPC: authentication and replay

- **Transport.** A Unix stream socket at `<socket_dir>/sealer.sock`. `socket_dir` is owned by the sealer's user and a dedicated group (`chio-seal-ipc`), mode 0710; the socket is mode 0660 with the same owner and group. Only the kernel's service user (and the operator's export user, if configured) is in that group.
- **The sealer authenticates the client.** On each accept the sealer reads the peer's credentials with `chio_secure_ipc::peer_identity` (SO_PEERCRED) [V `lib.rs:258`] and refuses the connection, before reading a frame, unless the peer's UID is in `client_uids` and its GID is `client_gid`. The PID is logged but not pinned, because the kernel restarts. `chio_secure_ipc::SecureUnixListener` is not reused: it pins one exact PID and requires a private parent and a socket with no group permission, which a client under another user cannot reach (finding F2).
- **The client authenticates the sealer.** Before sending, `SealerClient` checks that the socket's parent directory is owned by `sealer_uid` and that the connected peer's UID (SO_PEERCRED) is `sealer_uid`. A socket planted by another user is refused.
- **Why no MAC.** Any process running as the kernel's user could read a shared MAC key from the kernel's files, so a MAC adds nothing over the peer UID. The IPC is also low in privilege by design: no request carries a subject, `SealNow` can at most cause a seal of the head the sealer reads itself (rate-limited), and the other two requests are reads of public data.
- **Replay.** One request and one reply per connection. Each request frame carries a 32-byte nonce from the client's OS RNG; the reply frame echoes it, and the client refuses a reply with any other nonce. `SealNow` is idempotent per head (the store returns the existing seal), so a replayed request seals nothing new. A replayed or forged reply cannot plant a seal: every `UntrustedSealedHead` is checked by its consumer against the consumer's own local wrapper and the pinned seal key before it is stored (w2a `attach_seal`, held on B1).
- **Framing.** `chio_secure_ipc::{read_bounded_frame, write_bounded_frame}` [V `lib.rs:511, 535`], maximum 1 MiB (16 seals as text fit in about 700 KB). The body is JSON decoded with `deny_unknown_fields` through the duplicate-aware untrusted reader the crates already use. It is not a signed artifact and carries no schema id. Read deadline 5 s.

### 3.5 Files

| Path | Change |
|---|---|
| `Cargo.toml` (workspace) | Add the two members after `crates/security/chio-secure-ipc` [V line 30] and two `[workspace.dependencies]` entries next to `chio-secure-ipc` [V line 612]. |
| `crates/security/chio-sealer-ipc/Cargo.toml`, `src/lib.rs`, `src/client.rs`, `src/wire.rs`, `README.md`, `ARCHITECTURE.md` (new) | 3.2 and 3.4. Depends on `chio-core-types`, `chio-secure-ipc`, `serde`, `serde_json`, `rand_core`. |
| `crates/security/chio-sealer/Cargo.toml`, `README.md`, `ARCHITECTURE.md` (new) | Binary `chio-sealer`. Depends on `chio-sealer-ipc`, `chio-core-types`, `chio-kernel-core` (checkpoint verification), `chio-keyring` (key-log store), `chio-secure-ipc`, `rusqlite`, `rustix`, `serde`, `toml`, `zeroize`. Part B adds `chio-store-sqlite`. |
| `crates/security/chio-sealer/src/main.rs` | The three modes of 3.3; argument parsing; exit codes. |
| `src/config.rs` | `SealerConfig` (TOML, `deny_unknown_fields`): `key_class`, `seal_key_file`, `seal_public_key`, `openssl_path` (absolute; owned by root, not writable by group or others), `runtime_dir`, `socket_dir`, `client_uids`, `client_gid`, `state_db`, `key_log_store`, `key_log_policy`, `receipt_store` (Part B), `checkpoint_signer_keys` (`pk1.`), the three intervals with bounds (`poll` 10..=3,600 s, `seal` 60..=86,400 s, `min_on_demand` 10..=3,600 s). Paths only; no secret value. |
| `src/openssl.rs` | `pkeyutl_sign_args`, `sign`, `public_key`, `hedge_probe`. |
| `src/pipeline.rs` | `LocalHead`, `UnverifiedSeal`, `ReleasedSeal`, `verify_before_release`, the pipeline order. |
| `src/heads.rs` | The sealed `HeadSource` trait; `KeyLogHeadSource` (Part A); `ReceiptLogHeadSource` (Part B). |
| `src/store.rs` | The seal store of 3.3. |
| `src/ipc.rs` | Listener, peer check, one request per connection, handlers. |
| `src/schedule.rs` | Cadence. |
| `src/cold_root.rs`, `src/release.rs` | The two one-shot modes; both refuse every input now. |
| `tests/pipeline.rs`, `tests/process.rs`, `tests/ipc.rs`, `tests/boundary.rs` (new) | Section 7. |
| `tests/fixtures/fake-openssl.sh` (new) | Test double for `openssl_path`: records its arguments and environment to a file, then runs the real OpenSSL 3.5 binary named by `CHIO_TEST_OPENSSL` and optionally corrupts its output (flip a byte, truncate, extend, sign another message, sign under another key, add `-pkeyopt deterministic:1` to its own call, or block until killed). |
| `docs/security/sealer.md` (new) | Operator text: users, groups, modes, the key file, cadence, what a stopped sealer means. Wave 9 links it from the threat model. |

## 4. Plan corrections that apply

- MASTER-PLAN 5.1, key structure: the cold root signs only delegations, operator enrolments and suite succession; the checkpoint-seal key's scope set is exactly `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}` and each head comes from its own local store (lead ruling 2026-12-12, w2a B3); it runs in a separate sealer process, not in the kernel.
- MASTER-PLAN 5.1, sealer rule: independent source; never a signed message from the network; every seal verified before release.
- MASTER-PLAN 5.6: the release seal comes from a delegated release-seal key. Its scope set is exactly `{chio.release-manifest.v1}`.
- Lead decision D3: seals use OpenSSL's hedged default and never pass `deterministic:1`.
- MASTER-PLAN section 3: SLH-DSA-SHA2-256s over the subject's own 152-byte wrapper; no `RootSealBody`, no `chio.root-seal.v1`; OpenSSL 3.5 signs on the sealing host; RustCrypto `slh-dsa` verifies and handles no secret.
- MASTER-PLAN section 4: sealed key files and `CustodyKeySource` are out of scope. The seal key is a mode-0400 file on the sealing host, guarded by user separation.
- Section 12, row `ws2-kernel-authorities.md`: `RootSeal` is not a role. That file's text that sealing runs "on a dedicated task" in the kernel and that a `RootKeypair` signs seals (lines 170-171) is superseded by 5.1 and this card.
- MASTER-PLAN section 10: `test ! -e crates/security/chio-seal`.

## 5. Dependencies and overlaps

- **Must be in first:** w1a; w1b (`SealPublicKey`, `SealSignature`, `verify_seal`, `SigningWrapper`); w2a (`SqliteKeyLogStore::checkpoint_wrapper_for_sealing`, `SealedKeyLogHead`, the keyring policy's `operator_key`); w2c (`verify_checkpoint_signature` by role) for Part B's receipt-log source; the wave-5 `chio-store-sqlite` row for Part B.
- **Held on B1 (seal-delegation id) and B2 (enrolment id), both freeze seal-schema registrations (lead, 2026-12-12):** the delegation check at startup; the cold-root statement variants; the keyring service's fetch-and-`attach_seal` loop (w2a's file, `chio-keyring` `service.rs` or `runtime.rs`, written with B1 by whoever lands B1 in w2a; this card supplies the client it calls).
- **Held on the succession id:** the third `ColdRootStatement` variant. MASTER-PLAN section 3 names `chio.suite-succession.v1`, but it is not registered and the security-properties page says no succession id exists yet; this card treats it as unassigned.
- **Held on the Phase C release card:** production manifest validation and builder check inside `release-seal`.
- **Hand-offs (tests named here, owned by the receiving card):** the kernel host's shutdown hook calls `SealerClient::request_seal` for both checkpoint scopes with a 2 s deadline and never blocks shutdown longer (the card that moves the kernel host, wave 6: `kernel_shutdown_requests_a_seal_and_returns_within_its_deadline_when_the_sealer_is_stopped`); the evidence exporter requests a seal before export and fetches it (N4: `evidence_export_requests_and_attaches_a_seal_before_it_writes_the_bundle`).
- **Shared files:** none. w2a's store hooks are called, not edited (if B-N2-3 needs a helper, it is added in `chio-keyring` by agreement with the w2a worker).
- **Frontier:** two new rows at wave 3 (w0); Part B adds `chio-store-sqlite` as a dependency when that row is green.
- **Lockfile pins:** new crates and new `.rs` files, so the lockfile-pin rule of `cards/README.md` applies.

## 6. Must not change

- No signed body, no schema id, no registry row. The sealer seals existing ids only.
- `chio-kernel`, `chio-kernel-core` and `chio-store-sqlite` gain no dependency on either new crate.
- `chio-secure-ipc` is not edited.
- w2a's and w2c's refusal of every seal until B1 and S-S4 stays.

## 7. Tests

The process tests need OpenSSL 3.5. They are `#[ignore = "needs OpenSSL 3.5: sealer job"]` and run in the sealer CI job with `CHIO_TEST_OPENSSL` set; under `--ignored` a missing variable fails the test, it does not skip it. Pipeline tests use a crate-private test signer built on RustCrypto `slh-dsa`'s hedged entry point (test code, as in w1b's `tests/seal.rs`) and run everywhere, on a big stack (`chio_test_support::stack::on_big_stack`).

**Property row 12: verify before release** (`tests/process.rs` unless noted)
- `sealer_verifies_each_seal_before_it_leaves_the_sealing_process`: with the fake OpenSSL flipping one byte, truncating, extending, signing another wrapper, and signing under another key, each `SealNow` replies `Refused`, the seal store is empty, `FetchSeals` returns nothing, `refused_seals` counts each attempt, and the fake records exactly one sign call per attempt with the same arguments (no retry, no other path).
- `released_seal_is_constructible_only_from_a_verified_seal` (`src/pipeline.rs`, compile-fail doctests): building `ReleasedSeal` by struct literal, calling `SealStore::insert` with an `UnverifiedSeal`, and reading bytes out of an `UnverifiedSeal` do not compile.
- `stored_seal_rows_are_reverified_on_load` (`tests/pipeline.rs`): a row whose seal byte is changed in the SQLite file is reported `StoredSealInvalid` and is not served.

**Property row 13: separate process, issuance does not wait** (`tests/boundary.rs`)
- `kernel_process_holds_no_seal_key`: (1) `cargo metadata` for the workspace shows no package that depends on `chio-sealer`, and none of `chio-kernel`, `chio-kernel-core`, `chio-store-sqlite` depends on `chio-sealer-ipc`; (2) `chio-sealer-ipc` contains no `std::process::Command` and no file path for a key (a source scan inside that crate's `src`); (3) the kernel configuration types refuse a member named like a seal key (`sealKeyFile`, `seal_key_file`) through `deny_unknown_fields`. Part (3) is written against the configuration type the wave-3 kernel card defines.
- `checkpoint_issuance_completes_while_the_sealer_is_stopped` (Part B): with the sealer (a) not started, (b) stopped with SIGSTOP while it holds its socket, and (c) killed with SIGKILL mid-seal, the receipt store issues 50 checkpoints and each call returns within its normal bound; after SIGCONT or a restart, the sealer seals the newest head once.
- `sealer_daemon_refuses_to_start_as_root_or_as_a_client_uid`: the sealer's own UID may not be 0 or appear in `client_uids`.

**Property row 14: never deterministic** (`tests/process.rs`)
- `sealer_never_requests_deterministic_slh_dsa_signing`: (1) `pkeyutl_sign_args` returns exactly `["pkeyutl", "-sign", "-inkey", <path>]`; (2) over a run with the hedge probe and three seals, every recorded call of the fake OpenSSL has no argument containing `deterministic` or `-pkeyopt`, and its environment is exactly `OPENSSL_CONF=<sealer's empty file>`; (3) no source file in `crates/security/chio-sealer/src` contains `-pkeyopt` or `deterministic` (source scan).
- `sealer_refuses_to_start_when_openssl_signs_deterministically`: the fake adds `-pkeyopt deterministic:1` to its own call; the two probe outputs are equal; the sealer exits with `HedgeProbeFailed` and never opens its socket.
- `hedge_probe_never_uses_the_seal_key`: the fake records the key path of every probe call; none is `seal_key_file`.

**Property row 15, signer half: the cold root and the scope sets** (runs now; `tests/pipeline.rs` unless noted)
- `cold_root_sealer_refuses_any_other_statement_kind`: with class `ColdRoot`, the pipeline refuses a checkpoint head, a key-log head and a release manifest with `ScopeOutsideKeyClass` and OpenSSL is never called; `chio-sealer cold-root-seal` refuses every input file with `ColdRootStatementUnavailable` (`tests/process.rs`); `chio-sealer run` with class `ColdRoot` refuses to start.
- `seal_key_class_scope_sets_are_exact`: pins `ColdRoot -> []`, `CheckpointSeal -> [CheckpointStatement, KeyLogCheckpoint]`, `ReleaseSeal -> [ReleaseManifest]`, and `SealScope::schema_id` for the three scopes.
- `checkpoint_sealer_refuses_a_release_manifest` and `release_sealer_refuses_both_checkpoint_scopes`.
- `sealer_refuses_a_wrapper_whose_schema_digest_is_not_its_scopes`: a `LocalHead` built in the test module with another schema's wrapper is refused with `WrapperOutsideScope` before signing.
- `release_seal_and_cold_root_classes_never_bind_the_socket` (`tests/process.rs`).
- `release_seal_refuses_every_manifest_until_the_release_card_fixes_the_body` (`tests/process.rs`).
- Held, `#[ignore = "pq-cutover-freeze: seal delegation id"]`: `cold_root_sealer_seals_a_seal_key_delegation_read_from_a_local_file`, `cold_root_sealer_seals_an_operator_enrolment_read_from_a_local_file` (B2), `cold_root_sealer_seals_a_suite_succession_read_from_a_local_file` (succession id), `sealer_refuses_to_start_when_its_delegation_scope_set_differs_from_its_class`, `sealer_refuses_to_start_when_its_delegation_is_not_sealed_by_the_pinned_cold_root`, `sealer_refuses_to_start_when_its_delegation_names_another_key`.

**Sealer rule: local heads only** (`tests/pipeline.rs`)
- `sealer_seals_only_heads_read_from_its_local_store`: the key-log source returns the wrapper from `checkpoint_wrapper_for_sealing`; the sealed wrapper equals it byte for byte. (Sealer side of w2a's `key_log_sealer_refuses_a_head_not_in_the_local_store`.)
- `seal_request_carrying_head_bytes_is_refused_at_decode` (`tests/ipc.rs`): a `SealNow` frame with an extra `wrapper` or `checkpoint` member is refused by `deny_unknown_fields`.
- `sealer_refuses_a_local_head_whose_ml_dsa_signature_does_not_verify` (each scope).
- `sealer_refuses_a_head_older_than_its_last_sealed_head`.
- `receipt_head_must_bind_latest_trusted_receipt_key_log`: pass the exact current witnessed tuple with a different batch count. Refuse stale, forked, wrong-role, same-key same-size foreign log, bad witness and missing binding. No signature request on preflight failure.
- `head_change_during_signing_prevents_publication`: advance the trusted key-log head or revoke the delegation between signing and publication. No new row, successful reply or reusable seal.
- `seal_delegation_never_crosses_log_boundaries`: run f1-seal sections 8 and 10 for both scopes, including two logs at one size sharing a seal key. Pin the store and re-open it with an alternate policy to exercise history separation.
- `sealer_refuses_a_head_that_conflicts_with_its_last_sealed_head`: same sequence, another wrapper (a restored or rolled-back store); the scope stops sealing and `Status` reports it.
- `sealer_reads_heads_from_a_wal_store_it_cannot_write` (`tests/process.rs`, Linux, second user): the key-log store in Part A, the receipt store in Part B, each in WAL mode and owned by another user.

**Durability and ordering: crash and kill** (`tests/process.rs`)
- `sealer_killed_while_signing_leaves_no_seal_and_seals_the_head_once_after_restart`: the fake blocks inside the sign call; SIGKILL; the store is empty; after restart one row exists for the head and it verifies.
- `seal_is_durable_before_it_is_returned`: SIGKILL the sealer as soon as the client has the `Sealed` reply; after restart `FetchSeals` returns a seal over the same wrapper.
- `repeated_kill_and_restart_never_stores_an_unverified_seal_or_two_rows_for_one_head`: 50 kills at random points over a run that seals new heads; after each restart every row verifies, sequences rise strictly per scope, and no wrapper appears twice.
- `two_seal_requests_for_one_head_keep_one_row`: two `SealNow` calls race for one head; one row remains; both replies carry a seal over the same wrapper and each verifies. The test compares wrappers and sequences, never seal bytes.

**IPC** (`tests/ipc.rs`)
- `ipc_peer_with_another_uid_or_gid_is_refused_before_any_frame_is_read` (Linux; uses a second user in the CI image [U]).
- `client_refuses_a_socket_served_by_another_uid`.
- `reply_with_another_nonce_is_refused`.
- `oversize_frame_is_refused`, `unknown_request_member_is_refused`, `fetch_limit_outside_1_to_16_is_refused`.
- `seal_now_within_the_on_demand_interval_returns_the_existing_seal`.

**Secrets and Debug** (`tests/pipeline.rs`)
- `seal_key_file_custody_is_checked_before_each_sign`: group-readable, other-readable, a symlink, a second hard link, another owner, and a directory not 0700 each refuse.
- `seal_key_file_whose_public_key_differs_from_the_pin_refuses_start`.
- `debug_of_config_and_unverified_seal_shows_no_key_or_seal_bytes`.
- `sealer_process_is_not_dumpable` (Linux; `prctl(PR_GET_DUMPABLE)` reads 0 after start).
- `probe_key_file_is_removed_after_the_probe`.

**Delete.** None.

## 8. Acceptance evidence

Run by the build lane on `pq/w3s` (and `pq/w3s-b` for the Part B tests).

```
cargo test --locked -p chio-sealer-ipc
cargo test --locked -p chio-sealer
CHIO_TEST_OPENSSL=<path to OpenSSL 3.5 openssl> cargo test --locked -p chio-sealer -- --ignored
cargo clippy --locked -p chio-sealer-ipc -p chio-sealer --all-targets -- -D warnings
cargo test --locked -p chio-sealer --doc
```

Must print nothing:

```
test -e crates/security/chio-seal && echo present
git grep -nE 'deterministic|pkeyopt' HEAD -- crates/security/chio-sealer/src
git grep -nE 'pkeyutl|genpkey' HEAD -- crates ':!crates/security/chio-sealer'
git grep -nE 'process::Command|Command::new' HEAD -- crates/security/chio-sealer-ipc
git grep -nE '^openssl[[:space:]]*=' HEAD -- crates/security/chio-sealer/Cargo.toml crates/security/chio-sealer-ipc/Cargo.toml
cargo tree --locked -p chio-kernel -p chio-kernel-core -p chio-store-sqlite -e normal | grep -E 'chio-sealer'
```

`cargo tree --locked -e normal -i chio-sealer` must print one line (the crate itself, no dependents). `cargo deny check bans` passes.

The frontier workflow is green for both new rows.

## 9. Unverified and blocked

**Blocked (no id is invented here):**

- **S-S4.** Hold receipt-head sealing on the frozen `receipt_key_log`, exact log-scoped grant and revoke checks, and a coherent local freshness check spanning publication. Refuse access if any input is unavailable.
- **B1 (w2a).** Seal-delegation statement id. Held: the startup delegation check, the cold-root delegation variant, and the keyring fetch-and-attach loop.
- **B2 (w2a).** Operator-key enrolment id. Held: the cold-root enrolment variant.
- **Succession id.** Not registered; held: the third cold-root variant.
- **Phase C release card.** Production manifest and builder checks, held: `release-seal` beyond its refusal.
- **B-N2-3 (this card).** The key-log consistency check from the last sealed checkpoint to a newer one, read from `SqliteKeyLogStore`. w2a's API lists `checkpoint_wrapper_for_sealing` and `attach_seal` but no consistency call. If w2a's store has none, the sealer loads both checkpoints and checks the Merkle consistency with `chio-core-types`' proof code; if that needs a store helper, it is added in `chio-keyring` with the w2a worker's agreement.

**Not verified:**

- Nothing was compiled or run. The API in 3.2 and 3.3 is a design.
- The exact `openssl pkeyutl -sign` arguments for SLH-DSA with the message on stdin and the seal on stdout. A0 row 18 ran `pkeyutl -sign` with `-in` and `-sigfile` style flags; it did not record whether `-rawin` is needed for SLH-DSA signing. The lane runs the command once before the worker fixes `pkeyutl_sign_args`, and the pinned test is written to what works without any `-pkeyopt`.
- `OPENSSL_CONF` pointing at an empty file is accepted by OpenSSL 3.5 and disables every default from a system configuration.
- The SubjectPublicKeyInfo prefix for SLH-DSA-SHA2-256s: `30 50 30 0b 06 09 60 86 48 01 65 03 04 03 18 03 41 00` (OID 2.16.840.1.101.3.4.3.24) followed by the 64-byte key, 82 bytes in all. Computed by hand.
- Whether the sealer's user can read the kernel's receipt store and the keyring's SQLite files when they are in WAL mode and owned by another user. SQLite needs the `-shm` file to be writable or present for a read-only WAL reader. The lane test `sealer_reads_heads_from_a_wal_store_it_cannot_write` is added in Part A for the key log and in Part B for the receipt store; if it fails, the deployment gives the sealer's user group write on the `-shm` file only, and `docs/security/sealer.md` says so.
- That the CI image can create a second user for the cross-UID IPC test.
- Whether `slh-dsa` verification needs more than the default thread stack outside tests; the daemon runs verification on a thread with an 8 MiB stack either way.
- w2c's `verify_checkpoint_signature` signature and the wave-3 kernel configuration type (used by `kernel_process_holds_no_seal_key` part 3) were read from cards, not code.
- No em dash in this file (checked by grep before handing in).

## 10. Findings on main ("works but is not correct by construction")

- **F1. No sealer and no seal type exist on main.** `git grep -i -e slh -e sphincs` inside `crates/security` and `crates/core/chio-core-types` finds no SLH-DSA code [V]; the seal types arrive with w1b. Nothing on main can be reused for signing.
- **F2. `chio-secure-ipc`'s listener cannot serve a client under another user.** `SecureUnixListenerConfig` pins one exact peer PID (`crates/security/chio-secure-ipc/src/lib.rs:65-69, 89-107`), `authenticate` compares the whole identity (`:185-189`), and the crate's `ARCHITECTURE.md` requires a private parent directory and a socket with no group or other permission. That is right for its current users (same user, fixed peer), but a kernel under its own user that restarts cannot connect. The sealer reuses only `peer_identity`, the frame helpers and `harden_process_custody`.
- **F3. Checkpoint signing sits on the receipt store's writer.** `ReceiptStore::create_next_receipt_checkpoint(&self, u64, &Keypair)` and `enable_background_checkpoints(&self, Keypair, u64)` (`crates/kernel/chio-kernel/src/receipt_store.rs:806-813, 856-862`) move the key into the store. That is acceptable for the ML-DSA checkpoint key, but it is exactly where `ws2-kernel-authorities.md:171` would have put the seal ("a dedicated task"), which would put the SLH-DSA key in the kernel process. This card keeps it out by the crate graph.
- **F4. The checkpoint body names the full key.** `KernelCheckpointBody.kernel_key: PublicKey` (`crates/core/chio-core-types/src/receipt/checkpoint.rs:174`). The freeze changes it to `signer: KeyId` (MASTER-PLAN 5.2). The sealer never builds a body: it seals the wrapper of whatever the store holds, so it follows the freeze without change.
- **F5. The trait's default `load_latest_checkpoint` walks from sequence 1** (`receipt_store.rs:823-847`). The SQLite store overrides it (`crates/platform/chio-store-sqlite/src/receipt_store/support/store_impl.rs:858`). The Part B head source calls the SQLite store directly, never the trait default.
- **F6. Plan text disagrees on what the cold root seals.** w1b section 3.4, "Not roles", says the cold root seals "the roster-chain and suite-succession statements"; MASTER-PLAN 5.1 item 1 lists delegations, enrolments and succession only. This card follows 5.1, so the cold-root sealer refuses a roster-chain statement. The steward should correct the w1b line.
- **F7. The succession id is named but not registered.** MASTER-PLAN section 3 names `chio.suite-succession.v1`; it is not in the registry and the security-properties page says no succession id exists yet. Treated as held.

## 11. Author decisions

1. **Two crates.** The client and wire types are in `chio-sealer-ipc`, which has no signing code; the signing code is in `chio-sealer`, which nothing depends on. "The kernel holds no seal key" is then a property of the crate graph, checked by `cargo tree` and by `kernel_process_holds_no_seal_key`.
2. **The kernel never calls the sealer on the issuance path.** The sealer polls the stores. The kernel host calls it only at shutdown, with a deadline, and the exporter calls it before an export. Row 13 holds by construction, and the issuance test checks it with the sealer stopped, frozen and killed.
3. **OpenSSL as a child process with a fixed argument array.** The `openssl` crate is banned, A0 row 18 proved the command line, and a fixed array with no `-pkeyopt` makes `deterministic:1` impossible to pass rather than merely absent.
4. **The sealer process never reads the seal key.** It checks the file's custody and passes the path to OpenSSL. Nothing in the sealer's memory needs zeroizing; the residual (a process under the sealer's own user can read the file) is the same residual any file key has, and section 4 of the master plan keeps sealed key files out.
5. **Hedging is checked at startup with an ephemeral key**, so the real seal key never signs a probe message outside its scope.
6. **Before B1 and S-S4 only isolated tests exercise the pinned-key pipeline.** Its seals are refused by every verifier until B1 and S-S4, which is fail closed, and it lets the pipeline, the store, the IPC and the crash tests run now. The delegation check is added with B1.
7. **The cold-root statement type is uninhabited** until its ids exist, so "seal a cold-root statement" cannot be written before the freeze, and the refusal tests run now.
8. **The sealer refuses to seal a head that conflicts with one it already sealed**, so a rolled-back or forked store can never produce two sealed heads at one sequence (w2a treats that as `EquivocationDetected`).
9. **The IPC uses peer credentials, not a MAC** (3.4), and carries no subject, so a compromised client can at most ask for a seal of the head the sealer reads itself.
10. **No schema id for the IPC or the configuration.** Both are local, unsigned and versioned with the binary.

## 12. Review bar (chio-lead, 2026-12-12)

| # | Point | Where it is met |
|---|---|---|
| 1 | Domain separation | Every seal is over the subject's own wrapper v2, whose schema digest is the scope's schema id; the pipeline checks the digest against the scope (`sealer_refuses_a_wrapper_whose_schema_digest_is_not_its_scopes`). The class scope sets are exact (`seal_key_class_scope_sets_are_exact`). The card adds no hashed value of its own: a head's identity is its 152-byte wrapper. |
| 2 | Identity over bodies, never signatures | Seal rows are keyed by `(log_id, scope, checkpoint_sequence)` with a unique wrapper; seal bytes are never a key or compared (`two_seal_requests_for_one_head_keep_one_row`). |
| 3 | Hedged signing | No `-pkeyopt` exists (`sealer_never_requests_deterministic_slh_dsa_signing`); the startup probe refuses a deterministic OpenSSL (`sealer_refuses_to_start_when_openssl_signs_deterministically`); after a crash the head is re-sealed with a new seal and the store keeps one row by head, never comparing seals. |
| 4 | Constant time, zeroize, Debug | The sealer holds no seal secret (decision 4); the IPC has no shared secret and compares no MAC; `Debug` shows paths and lengths only (`debug_of_config_and_unverified_seal_shows_no_key_or_seal_bytes`); the process is non-dumpable (`sealer_process_is_not_dumpable`); the key file's custody is checked before each sign. |
| 5 | Fail closed | Every step of the pipeline refuses and stores nothing; startup refuses on key mismatch, probe failure, class and mode mismatch, a root UID, or a client UID equal to its own; cold-root and release modes refuse every input now; a head conflict stops the scope. |
| 6 | Negative test per property | Rows 12, 13, 14 and 15 tests, the local-head tests, the crash and kill tests, the IPC tests and the custody tests in section 7. |
| 7 | Illegal states unrepresentable | `ReleasedSeal` only from `verify_before_release`; `UnverifiedSeal` has no byte accessor (compile-fail doctests); `LocalHead` only from a head source; `ColdRootStatement` has no variants; `SealScope` and `SealKeyClass` are closed; `SealRequest` has no subject member; the client returns `UntrustedSealedHead`. |
| 8 | No TOCTOU between verify and use | The `SigningWrapper` written to OpenSSL's stdin is the one `verify_before_release` checks and the one stored; the store re-verifies on load; the key file's custody and public key are rechecked before each sign. |
| 9 | Replay, downgrade, confused deputy | Replay: per-request nonce, one request per connection, idempotent `SealNow` (`reply_with_another_nonce_is_refused`, `seal_now_within_the_on_demand_interval_returns_the_existing_seal`). Downgrade: exact seal length, a fixed algorithm in the key and the pin, no option argument. Confused deputy: the sealer never seals bytes it was sent, checks the head's ML-DSA signature and its extension of the last sealed head, and refuses scopes outside its class; the client checks the sealer's UID. |

## Steward read (2026-12-12)

Accepted. The design is correct by construction where it matters:
- no subject travels over IPC;
- `UnverifiedSeal` has no byte accessor;
- the fixed OpenSSL argument list cannot express `deterministic:1`, and the hedge probe at startup checks it;
- the kernel holds no seal key, enforced by the dependency graph;
- conflicting heads stop the scope.

The card is released to a worker after w2a and w2c are on the cutover branch. The parts held on B1, S-S4 and B2 and on Phase C manifest verification stay held, as written.

**Rulings:**
1. **B-N2-3 goes to w2a.** w2a adds `SqliteKeyLogStore::verify_extends(older: &KeyLogCheckpoint, newer: &KeyLogCheckpoint) -> Result<()>`, an RFC 6962 consistency proof between the two tree sizes. Test: `newer_key_log_head_that_rewrites_history_fails_verify_extends`. The sealer calls it and has no fallback. The fallback in section 9 is deleted.
2. **The w1b plan conflict is fixed.** w1b 3.4 now follows MASTER-PLAN 5.1 item 1: the cold root seals no roster-chain statement.
3. **`chio.suite-succession.v1`** is registered at the freeze with the other two seal schemas, as a seal schema with no role. The succession variant stays held until then.
4. **The 82-byte prefix check.** It is marked [U] here, and the worker must confirm it against a key OpenSSL generates on the lane before relying on it. Add the test `seal_public_key_with_a_foreign_algorithm_prefix_is_refused`.
5. **Cross-user tests.** If the CI image cannot create a second user, the cross-user tests run on ws2 only and are listed in the PR. They are never skipped silently.
