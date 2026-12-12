# W8k: operator key-management CLI, `chio key`

Master plan section 6, wave 6 (the wave that holds `chio-cli`, with `chio-control-plane` already on the frontier from wave 5). Section 5.1 (key structure items 3 and 4, revocation rules 1 to 5). Holding file `cutover-wave-items.md`, entry "Keys generated when a seed is missing (from w3a F9, 2026-12-12)", which names this card. Size **L** (a split line is in section 5). Owner WS2 with the `chio-cli` wave worker.

Evidence tags: **[V]** read by the card author on arc `origin/main` at `2949907fc5` with `git show` or `git grep` in a named folder; **[C]** taken from a ruled card in this folder (named); **[U]** not verified (section 9). Line numbers are `origin/main` numbers. The file name carries `w8k` as the steward named it; the work is wave 6 (section 2).

## 1. Goal

On this branch an operator can run a Chio deployment without writing code. The `chio` binary has a `key` command group that makes a role-bound ML-DSA-87 seed file, shows a seed file's or a public key's `KeyId` and role binding, and builds, authorizes and appends each key-log event (enrol, rotate, abort a rotation, retire, revoke, suspend, recover) to the key log of one role. Every command fails closed, never prints a seed, and prints exactly what it signed: schema id, body digest and `KeyId`. No process creates a signing key at startup any more: `load_or_create_authority_keypair`, `rotate_authority_keypair` and the per-run kernel key of `chio mcp wrap` are deleted, and a missing seed is a `MissingSeed` refusal that names the `chio key generate` command.

## 2. Branch

`pq/w8k`, from `project/pq-cutover` after these rows are on the frontier: `chio-keyring` (w2a), `chio-kernel` (w3a), `chio-control-plane` (wave 5). Adds the frontier row for `chio-cli` if the wave-6 product card has not, else extends it. Merges back into `project/pq-cutover`.

## 3. Files and crates

### 3.1 Findings on `origin/main` that shape the card

1. **No `key` command group exists.** `Commands` (`crates/products/chio-cli/src/cli/types.rs:664`) has `Did`, `Cert`, `Trust`, `Security` and others, no `Key` or `Keyring` group [V]. `git grep 'chio key '` finds only an unexecuted plan, `docs/superpowers/plans/2026-10-08-m1-cooperate-0.md:87, 638`, which proposed `chio key init|show` over key references [V]. This card uses `generate` and `show` and does not adopt key references (no OS keychain custody in scope).
2. **No production code appends a `Genesis` event.** `KeyLogOperation::Genesis` is matched in `chio-keyring/src/event.rs:559` and `state.rs:600`; `BootstrapAuthorization::sign` and `KeyLogAuthorizations::bootstrap` have no caller outside tests in `chio-keyring/src`, `chio-control-plane/src` and `chio-cli/src` [V]. Yet the keyring runtime refuses to start on an empty log: "keyring operator log must be initialized before runtime startup" and "keyring cannot boot from a pending genesis checkpoint" (`chio-control-plane/src/keyring_runtime.rs:930-955`) [V]. Today an operator cannot initialise a key log at all. `chio key enrol` fills that gap.
3. **The only production event producer is the admin rotation route.** `rotate_or_resume_authority` builds a `Rotate` body and signs `OldKeyAuthorization` and `NewKeyProofOfPossession` (`keyring_runtime.rs:400-461`), then `begin_rotation` and `collect_witnesses_and_activate` (`chio-keyring/src/runtime.rs:129, 210`) [V]. Its new key comes from a staged backend, not from an operator file.
4. **Append is one SQLite transaction.** `SqliteKeyLogStore::append_event` (`chio-keyring/src/sqlite_parts/part_01.rs:226-356`) opens an `Immediate` transaction, replays the whole log with the new event (`KeyLogState::replay`, which runs every authorization check), signs the checkpoint and the pending enterprise receipt with the operator key, inserts event, checkpoint and receipt, persists state, and commits [V]. Nothing is written before replay accepts the event, and nothing is visible before commit. An identical re-append returns the stored checkpoint (`:239-271`) [V].
5. **One writer.** `open_with_clock` with `SigningTopology::LocalSingleWriter` takes an exclusive selector lock and refuses with "another local key selector writer already owns the durable log" (`part_01.rs:150-160`; `sqlite/opening.rs:64-80`) [V]. `open_observer` is read only and takes no lock (`opening.rs:32-55`) [V]. So `chio key append` cannot run while a service owns the log, and `chio key status` can.
6. **Store creation needs explicit authorization.** `open_or_provision_once` (`chio-keyring/src/provisioning.rs:29-60`) creates a store only with `provision_allowed` and writes a `<db>.provisioned` record [V].
7. **The bootstrap key is not the key-log operator key.** `KeyLogPolicy` pins `bootstrap_key` and `operator_key` separately and refuses the same key in both (`state.rs:13-20, 68-80`, `DuplicateIdentifier`) [V]. `verify_genesis` checks the bootstrap slot against `bootstrap_key` (`event.rs:558-575`) [V]; the checkpoint is signed by `operator_key` (`part_01.rs:231-236, 297-309`) [V]. Master plan 5.1 item 3 calls the enrolling key "the operator key"; on main that key is `bootstrap_key`, and `operator_key` is the `KeyLogOperator` role key. See decision D2 and block K1.
8. **Two seed file forms on main.** The control plane writes 64 lowercase hex and a newline (`chio-control-plane/src/lib.rs:525-527`, `write_authority_seed_file`) and reads it with `load_existing_authority_keypair` (`signing_custody.rs:12-17`), which refuses a symlink, a file with more than one link, a file not owned by the effective user, and any mode bit in `0o177`, checks the identity again after open and after read, and holds the bytes in `Zeroizing` (`signing_custody.rs:28-117`) [V]. The keyring's witness loader reads exactly 32 raw bytes, or a systemd credential on Linux (`chio-keyring/src/service.rs:96-150`) [V]. Neither form names a role.
9. **Generate-on-missing and generate-on-request paths (w3a F9 and more).** In `chio-control-plane/src/lib.rs`: `load_or_create_authority_keypair` (487-499) generates and writes a seed when the file is absent; `rotate_authority_keypair` (481-485) generates and overwrites by atomic rename; `authority_public_key_from_seed_file` (471-479) reads with `fs::read_to_string`, with no custody checks, and maps a missing file to `None` [V]. `load_or_create_authority_keypair` callers outside tests: `lib.rs:386` (`--authority-seed-file` capability authority), `durable_admission.rs:89, 215` (kernel seed `<db>.kernel.seed`, `:1161`), `trust_control/service_runtime/init.rs:652` (trust service start), `trust_control/config_and_public.rs:1322` (OID4VP verifier key), `certify/commands.rs:91`, `evidence_export.rs:417` (`chio evidence federation-policy create`), `reputation.rs:40` [V]. `rotate_authority_keypair` is called by the trust service admin rotation route (`trust_control/report_validation.rs:708`) [V]. `chio mcp wrap --strict-execution-nonce` builds a kernel with `Keypair::generate()` on every run (`chio-cli/src/cli/mcp/wrap.rs:374`, reached from `:192`) [V].
10. **Out of this card, reported.** `chio security provision-reference-runtime` generates five production signers per run (manifest, policy, migration, receipt, control authority; `chio-cli/src/cli/mcp/provision.rs:498-503`, outside `#[cfg(test)]` which starts at `:1617`) [V]. `chio mcp wrap` also generates an in-process agent key (`wrap.rs:439`) that never leaves the process [V]. Neither is named by F9; section 9 lists them for the steward.

### 3.2 The seed file (one format for every Chio signing seed)

One line of ASCII, nothing else:

```
chio-seed.v1 <binding> <64 lowercase hex>\n
```

- `<binding>` is either one of the 40 role names of `role-table-ruled.md` section 3 in `AuthorityRole`'s serde form (`snake_case`, w1b 3.1 [C]: `receipt`, `dispatch`, `capability`, `checkpoint`, ..., `key_log_operator`, `key_log_recovery`, `semantic_root_recovery`, `flow_recovery`, `authority_recovery`, `secret_broker`, `attestation_authority`, `proof_bundle_issuer`, `audit_runner`, `channel_funding`, `channel_reservation`, `channel_release_publisher`, `economic_anchor`, `exempt_jws`, `exempt_dsse`), or the single non-role binding `key_log_bootstrap` for the bootstrap (enrolment) key (decision D2; block K1).
- The 64 hex characters are the w1a 32-byte seed (`SEED_LEN`, w1a 3.1 [C]).
- The parser is exact: the prefix, one space, a binding from the closed list, one space, exactly 64 of `[0-9a-f]`, exactly one `\n`, end of file. Anything else, including a trailing space, CRLF, upper-case hex, a second line or a missing newline, is `SeedFileError::Malformed` and the message never echoes file bytes.
- The binding is a label, not key material: it is not hashed into the seed. It stops a seed being loaded into another role's slot and lets `show` print the role. The verifier-side role rule is unchanged (w1b `ensure_schema_role`).

Module: `crates/security/chio-keyring/src/seed_file.rs` (new, pure, no file I/O), re-exported as `chio_keyring::seed_file`. It sits in `chio-keyring` because both the keyring's own loaders and `chio-control-plane` need it and the kernel needs only w3a's `AuthoritySeedSource` trait (decision D3).

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedBinding { Role(AuthorityRole), KeyLogBootstrap }   // closed

/// The parsed seed. Debug prints the binding and the KeyId only.
pub struct RoleSeed { binding: SeedBinding, seed: Zeroizing<[u8; 32]>, key_id: KeyId }
impl RoleSeed {
    pub fn parse(bytes: &[u8]) -> Result<Self, SeedFileError>;          // exact format above
    pub fn binding(&self) -> SeedBinding;
    pub fn key_id(&self) -> KeyId;                                       // Keypair::from_seed(..).public_key().id(), computed once
    pub fn public_key(&self) -> PublicKey;
    pub fn require(&self, expected: SeedBinding) -> Result<(), SeedFileError>;   // SeedFileError::BindingMismatch { expected, found }
    pub fn role_signer(self, expected: AuthorityRole) -> Result<RoleSigner, SeedFileError>;  // require(Role(expected)) then RoleSigner::new
    pub fn bootstrap_signer(self) -> Result<Keypair, SeedFileError>;     // require(KeyLogBootstrap)
    pub(crate) fn encode(binding: SeedBinding, seed: &[u8; 32]) -> Zeroizing<Vec<u8>>;  // the only writer of the text form
}
pub const SEED_FILE_MAX_BYTES: usize = 128;   // longest binding plus prefix, hex and newline is under 100
```

No `Clone`, `Serialize` or `Display` on `RoleSeed`. The hex text is decoded from and encoded into `Zeroizing<Vec<u8>>` buffers only (no `String`, no `format!`).

### 3.3 crates/platform/chio-control-plane

| Path | Change |
|---|---|
| `src/signing_custody.rs` | Keep `read_private_signing_custody` (28-96) and `validate_authority_seed_metadata` (98-117) as they are [V]. `load_existing_authority_keypair` (12-17) becomes `load_role_seed(path, expected: SeedBinding) -> Result<RoleSeed, CliError>`: custody read with `SEED_FILE_MAX_BYTES`, `RoleSeed::parse`, `require(expected)`. A missing file is `CliError::MissingSeed { binding, path }` whose message is `no seed file at <path>; create it with: chio key generate --role <binding> --out <path>`. New `write_new_seed_file(path, binding) -> Result<RoleSeed, CliError>` (3.5, generate). |
| `src/role_seed_source.rs` (new) | `RoleSeedDirectory { dir: PathBuf }` implements w3a's `AuthoritySeedSource` (w3a 3.1 [C]). `seed(role)` reads `<dir>/<role>.seed` through `load_role_seed(.., SeedBinding::Role(role))`; an absent file is `Ok(None)`, so the kernel's `from_seeds` returns `MissingSeed { role }` (w3a 3.1 [C]); every other error (mode, link, owner, malformed, wrong binding) is `Err`. It never creates a file or a directory. |
| `src/lib.rs` | Delete `authority_public_key_from_seed_file` (471-479), `rotate_authority_keypair` (481-485), `load_or_create_authority_keypair` (487-499), `write_authority_seed_file` (525-527) and their re-exports [V]. `lib.rs:386` (`--authority-seed-file`) loads with `load_role_seed(path, Role(Capability))`. |
| `src/durable_admission.rs` | `:89` and `:215`: the kernel seed at `<db>.kernel.seed` (`:1161`) is loaded with `load_role_seed(.., Role(Receipt))`; a missing file is `MissingSeed` and nothing is written. `:192` keeps its existing load. The remaining kernel slots come from the `RoleSeedDirectory` that the control-plane wave card wires into `KernelAuthorities` [U: that wiring is not on main and not in w3a]. |
| `src/trust_control/service_runtime/init.rs:652` | `provision_service_authority`: `load_role_seed(path, Role(Capability))`. A missing seed refuses startup (`control_plane_without_seed_refuses_to_start`). |
| `src/trust_control/config_and_public.rs:890, 1322` | `:890` reads the public key through `load_role_seed(.., Role(Capability))`; a missing file is an error, not "unconfigured". `:1322` (OID4VP verifier key) loads with the role w1b's table gives the OID4VP request schema it signs [U: role not looked up; the worker reads `registered_wrapper_schema_role` for the schema id and stops if it has none]. |
| `src/trust_control/report_validation.rs:662, 708` | `:708`: the seed-file backend's admin rotation returns 409 `seed-file authority rotates through the key log: chio key rotate`. No key is generated on a request. `:662` as `:890`. |
| `src/certify/commands.rs:91`, `src/evidence_export.rs:417`, `src/reputation.rs:40` | `load_role_seed` with the role of the schema each signs (`registered_wrapper_schema_role(schema_id)`; for reputation, which only reads the public key, `Capability`). A missing file is refused. |
| `src/key_admin/` (new: `mod.rs`, `generate.rs`, `show.rs`, `event.rs`, `authorize.rs`, `append.rs`, `witness.rs`, `status.rs`, `report.rs`) | The command bodies of 3.5. `report.rs` holds the one output writer (3.5, "What every command prints"). |
| `src/keyring_runtime.rs` | `KeyringRuntimeConfig` (`:655-679`) keeps `operator_seed_file_path` and `artifact_time_seed_file_path`; both load through `load_role_seed` with `Role(KeyLogOperator)` and `Role(KeyLogTimeAnchor)`. Gains `role` (w2a's `KeyLogPolicyConfig.role` [C]). Expose `pub fn open_key_log_for_admin(config_path) -> Result<(SqliteKeyLogStore, KeyLogPolicy, KeyringAdminPaths), CliError>` reusing the parsing at `:812-930`. |

### 3.4 crates/security/chio-keyring

| Path | Change |
|---|---|
| `src/seed_file.rs` (new), `src/lib.rs` | 3.2. |
| `src/service.rs:96-150` | `load_witness_seed_backend` reads the 3.2 format with binding `key_log_witness` (ordinary file `OwnerOnly`, or the systemd credential path as today, same content) and returns a `RoleSigner` of `KeyLogWitness`. The 32-raw-byte form is deleted. |
| `src/sqlite_parts/part_01.rs:226-356` | No behaviour change. One `#[cfg(test)]` hook call `test_hooks::before_commit()` immediately before `transaction.commit()` at `:353`, for the crash test (7.3). |

### 3.5 crates/products/chio-cli: the `chio key` group (spec text for chio-docs)

`crates/products/chio-cli/src/cli/types.rs:664` gains `Key { #[command(subcommand)] command: KeyCommands }` with doc line "Generate role seeds, inspect keys and append key-log events.". New `src/cli/types/key.rs` (clap types) and `src/cli/dispatch/key.rs`; `src/cli/dispatch/mod.rs` gains the arm beside `Commands::Did` (`:315`) [V]. Option names follow the CLI's `--<thing>-file` style (`--signing-seed-file`, `--subject-seed-file`, a8a-6 [C]).

**Rules for every `chio key` command.**

- A seed comes only from a file named by an option ending `-seed-file`. No seed in an argument value, an environment variable or standard input. No option has an `env` form.
- Every file read goes through the custody reader: a seed file with any group or other bit, a symlink, more than one link, or another owner is refused before a byte is read.
- Unix only. On another target every `chio key` command exits 2 with `chio key requires a Unix host (file modes cannot be enforced)`.
- Exit codes: 0 done; 1 refused (validation, custody, authorization, lock); 2 usage; 3 appended but not yet witnessed (section "witness").
- Nothing prints or logs a seed, a seed's hex, or a signature over anything but the statements named here. No `tracing` field takes a seed holder.

**What every command prints (the signature report).** Each signature the command makes produces exactly one line on stdout, in the order made:

```
signed schema=<schema id> body_sha512=<128 hex> key_id=<64 hex> role=<role name | any-role>
```

`body_sha512` is the SHA-512 of the canonical body, which is the body digest inside the 152-byte v2 wrapper the key signed (w1a 3.1: wrapper = prefix || SHA-512(schema id) || SHA-512(canonical body) [C]). So the line names every input of the signed message. A command that signs nothing prints `signed nothing`. With the global `--json`, the same facts are one JSON object per command with a `signatures` array of `{schema, body_sha512, key_id, role}`; no other member carries key material.

#### `chio key generate --role <ROLE> --out <PATH>`

- `--role` takes the 40 role names of 3.2, or `key_log_bootstrap` (D2). Anything else is a parse error listing the closed set.
- Seed: 32 bytes from the OS RNG straight into a `Zeroizing<[u8; 32]>` [U: the RNG crate `Keypair::generate` uses on the branch]; `Keypair::seed_bytes`, which returns a bare array (w1a 3.1 [C]), is not called.
- File: the parent directory must exist (never created). Open `--out` with `create_new` (O_CREAT|O_EXCL), `O_NOFOLLOW`, `O_CLOEXEC`, mode `0o600`. An existing path, including a dangling symlink, refuses with `refusing to overwrite <path>` and the path is untouched. Write the 3.2 line from a `Zeroizing` buffer, `sync_all` the file, check by `fstat` that the mode has no bit in `0o177` and the owner is the effective user, then `sync_all` the parent directory. On any error after creation the file is removed and the command exits 1; a crash mid-write leaves a file the parser refuses (fail closed; the operator deletes it).
- Prints: `key_id <hex>`, `binding <name>`, `public_key pk1.<...>`, `seed_file <path>`, then `signed nothing`. Never the seed.

#### `chio key show --seed-file <PATH>` and `chio key show --public-key <pk1.> [--keyring-config <PATH>]`

- `--seed-file`: custody read, parse, print `key_id`, `binding`, `public_key`. `--public-key`: parse the `pk1.` text (w1a), print `key_id`. A public key carries no role, so its binding is printed only with `--keyring-config`: the log's role and the key's status at the head from `open_observer` (`active`, `pending`, `verification_only`, `retired (provisional | sealed)`, `revoked (provisional | sealed)`, `suspended`), or `not in this log`. Exactly one of the two options. Prints `signed nothing`.

#### Events: prepare, authorize, append

Authorizers often sit on different hosts (a recovery quorum always does), so each event is three steps. Every step re-checks what the previous one did.

1. `chio key <event> --keyring-config <PATH> [event options] --out <EVENT.json>` builds the unsigned event body at the next position of the local log (sequence = current tree size, `previous_event_hash` = latest authenticated key event body hash across any intervening quorum leaves, `log_id` derived from Genesis, `authority_id` from policy, `issued_at` from the clock), reads an existing store with `open_observer`, and writes a prepared-event file with `create_new` (mode 0644; it is public). Container (unsigned, local only): `{ "schema": "chio.key-log.prepared-event.v1", "role": <log role>, "configuration_binding": <hex>, "body": <KeyLogEventBody>, "event_body_hash": <hex> }`, with `event_body_hash` = SHA-256(`"chio.key-log.event-body-digest.v1\0"` || canonical unsigned body), as ruled in w2a ("Ruling on the prerequisite stop") [C]. Prints the operation, `log_id`, sequence, the key ids the body names, `event_body_hash`, and `signed nothing`.
2. `chio key authorize --event <EVENT.json> --policy <POLICY.json> --slot <SLOT> --seed-file <PATH> [--authorizer-id <ID>] --out <AUTH.json>` checks, signs one authorization, writes it with `create_new`. `--policy` is the public `chio.key-log.policy.v1` document (`service.rs:14, 86`) [V]. Before signing it refuses: a prepared-event file that does not parse exactly (deny unknown members, 1 MiB cap, `MAX_CANONICAL_RECORD_BYTES`, `lib.rs:57` [V]); a `configuration_binding` that differs from the policy's; a recomputed `event_body_hash` that differs from the file's; a slot the operation does not take (table below); a seed whose binding is not the slot's binding; a seed whose key is not the key the slot names (table below). Then it signs and prints one signature report line. Container (unsigned): `{ "schema": "chio.key-log.detached-authorization.v1", "event_body_hash", "slot", "authorizer_key_id", "authorizer_id"?, "signature": "sig1." }`.
3. `chio key append --keyring-config <PATH> --event <EVENT.json> --authorization <AUTH.json>... [--provision]` opens the store as the single writer (refuses if a service holds the lock, finding 5), re-checks the configuration binding and the sequence against the current tree size and the predecessor against the authenticated key-event tip (both Genesis exceptions as below) (a stale prepared event is refused, no rebasing), assembles `KeyLogAuthorizations` from the files (refusing a file for another `event_body_hash`, two files for one slot, or a recovery authorizer id twice), loads the `KeyLogOperator` seed from the config's `operator_seed_file_path`, and calls `append_event`, whose replay runs every authorization rule of w2a before anything is written (finding 4). `--provision` is required, and only accepted, when the store does not exist and the event is a `Genesis` (`open_or_provision_once`, finding 6). Prints one signature report line for each signature it makes (the checkpoint and the pending enterprise receipt, both `KeyLogOperator`), then `appended sequence=<n> checkpoint=<hash> stage=pending`, and exits 3: the event is durable but not witnessed.
4. `chio key witness --keyring-config <PATH>` asks the configured witness services for signatures on the head checkpoint (`IndependentKeyLogServices::witnesses`, `ipc.rs:1077`; `store_witness_signature`, `part_01.rs:358-422` [V]). At the threshold the stage becomes `witnessed`. For a head that is a `Rotate`, or a `Recover` whose seal is present, it then writes the activation commit with the `KeyLogOperator` key (`activate_rotation`, `part_01.rs:424`) [V]. Prints a signature report line for each commit it signs, the witness ids that answered, and the resulting stage; exit 0 at `witnessed` or `activated`, 3 below threshold.
5. `chio key status --keyring-config <PATH>` (`open_observer`) prints each key's id, status and positions, marks each `Revoke` and `Retire` `provisional` or `sealed` (w2a `VerifiedKey::provisional_after` [C]), and the head stage. Prints `signed nothing`.

**Genesis exception (K7).** Prepare the unsigned body at sequence zero with the intended role and leaf key. Omit `previous_event_hash` and `log_id`. For an absent store, preparation is read-only. Compute the f1-key-log derived id and event body hash separately. The cold-root holder seals the out-of-log enrolment for this derived id and the policy bootstrap key after preparation. Supply that evidence to both authorize and append via the public policy. Keep the prepared configuration binding stable by binding the pinned root and policy keys independently of the detached evidence. Recompute both digests, verify enrolment against the independently pinned cold root and enforce distinct bootstrap, leaf and checkpoint keys before signing and again before provisioning. Refuse absent, revoked, duplicate or inconsistent trust. No enrolment leaf or effective position. The bootstrap statement and size-1 checkpoint each carry the derived id.

**Event table.** `--slot` takes `bootstrap`, `old-key`, `new-key`, `active-key` or `recovery`. The first four map to the w2a statement slots `bootstrap`, `old_key`, `new_key`, `active_key`. The `recovery` slot requires the role binding `key_log_recovery`. Slot name and seed binding are distinct.

| Command | Operation | Event options | Authorizations (slot: binding, slot key) | Signature schema per authorization | Log effect after `append` (and `witness`) |
|---|---|---|---|---|---|
| `chio key enrol` | `Genesis` | `--public-key <pk1.>` of the new leaf key; `--verify-until` optional | `bootstrap`: `key_log_bootstrap`, the policy's `bootstrap_public_key` | `chio.key-log.key-authorization.v1` (any role, own custody, w1b 3.4 [C]) | First event of this role's log; the key is `Active` once the genesis checkpoint is witnessed (the runtime refuses a pending genesis, finding 2) |
| `chio key rotate` | `Rotate` | `--public-key <pk1.>` of the new key | `old_key`: the log's role, the active key (`previous_key_id`); `new_key`: the log's role, the body's `public_key` | `chio.key-log.key-authorization.v1` (both) | New key `Pending`; `witness` writes the activation commit and it becomes `Active`. No operator co-signature (master plan 5.1 item 4, steward ruling 2026-12-12) |
| `chio key abort-rotation` | `AbortRotation` | none (names the pending key) | either `active_key` (active) and `new_key` (pending), both the log's role; or the recovery quorum, `recovery` x threshold | key-authorization, or `chio.key-log.event.v1` (`KeyLogRecovery`) for the quorum | Pending rotation ends (5.1 rule 5) |
| `chio key retire` | `Retire` | `--key-id <hex>` of a non-active key | `active_key`: the log's role, the active key | key-authorization | Key `Retired` at this position, provisional until a sealed head covers it |
| `chio key revoke` | `Revoke` | `--key-id <hex>` of a non-active key; `--reason` | `active_key`: as retire | key-authorization | Key `Revoked`, provisional likewise. The active key cannot be named (refused at prepare and at replay, `state.rs:728-733` [V]) |
| `chio key suspend` | `Suspend` | none (names the active key); `--reason` | `recovery` x threshold: binding `key_log_recovery`, the policy's recovery key for `--authorizer-id`. Nothing else | `chio.key-log.event.v1`, `KeyLogRecovery` role only (w1b 3.4 [C]) | Active key `Suspended`; a pending rotation key `Retired`; only `Recover` is accepted next (w2a [C]) |
| `chio key recover` | `Recover` | `--public-key <pk1.>` of the replacement | `recovery` x threshold as suspend; `new_key`: the log's role, the body's `public_key` | `chio.key-log.event.v1` (`KeyLogRecovery`) and key-authorization (`new_key`) | Retained with no effect until a sealed head covers it; while w2a B1 holds, `witness` prints `recover waits for a seal: SealDelegationUnavailable` and exits 3 |

`authorize` for a key-authorization slot signs the w2a body `{ schema, log_id, event_body_hash, authorizer_key_id, slot }` with `authorizer_key_id` = the seed's own `KeyId` [C], through a `&dyn Signer` (the bootstrap `Keypair`) or the slot's `RoleSigner`. For `recovery` it signs the canonical event body under `chio.key-log.event.v1` through a `RoleSigner` of `KeyLogRecovery`, as `RecoveryAuthorization::sign` (`event.rs:319-331`) will after w2a [V, C].

**Operator procedure text (for chio-docs, PQ deployment guide 1.2).**

```
# New role key (on the host that will hold it)
chio key generate --role receipt --out /etc/chio/seeds/receipt.seed
# Enrol it (bootstrap key holder; the log is created on the first enrol)
chio key enrol --keyring-config receipt-log.json --public-key pk1.... --out enrol.json
# Obtain the cold-root enrolment for the printed log id and bootstrap key.
# Supply that detached evidence in the policy used by both commands.
chio key authorize --event enrol.json --policy receipt-policy.json --slot bootstrap --seed-file bootstrap.seed --out enrol.bootstrap.json
chio key append --keyring-config receipt-log.json --event enrol.json --authorization enrol.bootstrap.json --provision
chio key witness --keyring-config receipt-log.json
# Rotate: old and new key holders each authorize; no operator co-signature
chio key generate --role receipt --out /etc/chio/seeds/receipt.next.seed
chio key rotate --keyring-config receipt-log.json --public-key pk1.... --out rotate.json
chio key authorize --event rotate.json --policy receipt-policy.json --slot old-key --seed-file /etc/chio/seeds/receipt.seed --out rotate.old.json
chio key authorize --event rotate.json --policy receipt-policy.json --slot new-key --seed-file /etc/chio/seeds/receipt.next.seed --out rotate.new.json
chio key append --keyring-config receipt-log.json --event rotate.json --authorization rotate.old.json --authorization rotate.new.json
chio key witness --keyring-config receipt-log.json
# then point the kernel's receipt seed at receipt.next.seed and reload (w3a atomic reload)
# Emergency: each recovery member, on its own host
chio key authorize --event suspend.json --policy receipt-policy.json --slot recovery --authorizer-id r1 --seed-file r1.seed --out suspend.r1.json
```

`chio key append` runs while the owning service is stopped (single writer). The live admin rotation route of the trust service stays for the keyring-backed authority (finding 3); the seed-file backend has no rotation route (3.3).

**Startup refusals (spec text, guide section 7).**

- A process whose role seed file is missing refuses to start with `MissingSeed` and names `chio key generate --role <role> --out <path>`. No process creates a signing key.
- A seed file whose binding is not the role it is loaded for is refused.
- A seed file in any other form (the old 64-hex line, 32 raw bytes) is refused as malformed.
- `chio mcp wrap --strict-execution-nonce` without `--kernel-seed-dir` refuses (below).

### 3.6 crates/products/chio-cli: other files

| Path | Change |
|---|---|
| `src/cli/mcp/wrap.rs:75-137, 192, 374` | `McpWrapArgs` gains `--kernel-seed-dir <DIR>`, `requires = "strict_execution_nonce"`, and the strict path refuses without it. `KernelMediatedMcpTransport::new` takes `&dyn AuthoritySeedSource` and builds `KernelAuthorities::from_seeds(&RoleSeedDirectory, AuthorityProfile::Local)` (w3a [C]); `:374`'s `Keypair::generate()` is deleted. Missing seeds: `MissingSeed { role }` with the generate hint. `wrap/product_guard_tests.rs:33` and `wrap.rs:937` (tests) pass a directory written by the test helper. |
| `src/main.rs:48, 53` | Drop the imports of the deleted helpers [V]. |
| `src/cli/session/tests.rs:284-340` | Tests of `rotate_authority_keypair` and `authority_public_key_from_seed_file` [V]: deleted with the functions (section 7.4). |
| `README.md` of the crate, `docs/` command reference | The `chio key` text of 3.5 (chio-docs places it). |

## 4. Plan corrections that apply

- Master plan 5.1, key structure items 3 and 4: leaf keys enrolled by the bootstrap-slot key, rotated with old-key and new-key authorizations and no seal or operator co-signature (steward ruling 2026-12-12); a lost old key goes through `Recover`, never `Rotate`. Revocation rules 1 to 5, the two verification results, `Suspend` by the recovery quorum only.
- w1b 3.4 and master plan 3: `chio.key-log.event.v1` is `KeyLogRecovery` only; the leaf authorizations are `chio.key-log.key-authorization.v1`, any role, own custody.
- w2a "Ruling on the prerequisite stop": the key-authorization body, `event_body_hash`, slots `bootstrap`, `old_key`, `new_key`, `active_key`. The seal half held on B1 and B2.
- `role-table-ruled.md` section 3: the enum is closed at 40 after B2.
- w3a 3.1 and F9: `AuthoritySeedSource`, `MissingSeed`, no generator; file loading is the caller's job (w3a D5).
- `cutover-wave-items.md`, "Keys generated when a seed is missing": this card closes it; the steward removes the entry.
- a8a-6 section 4 and its steward additions: seed files from a file option only, 0600 checked before reading, zeroized holder with redacting `Debug`. At the cutover the seed form changes "with the rest of the CLI's signing commands"; 3.2 is that form.

**Author decisions the plan does not state** (for the steward to confirm or overturn):

- **D1.** One seed file format for every Chio signing seed, carrying a role binding (3.2). The old hex and raw forms are refused, not read.
- **D2.** The bootstrap (enrolment) key gets the non-role binding `key_log_bootstrap`. It is not `KeyLogOperator`, because main requires the two keys to differ (finding 7). It is not added to `AuthorityRole`: its only signature is the any-role key-authorization id. See K1.
- **D3.** The pure parser lives in `chio-keyring`; the file reader and `RoleSeedDirectory` live in `chio-control-plane`. Alternative: `chio-core-types` (wave 1), which would re-open a frozen crate.
- **D4.** Events are prepare, authorize, append, three commands with two unsigned local containers (`chio.key-log.prepared-event.v1`, `chio.key-log.detached-authorization.v1`). They are never signed, so they need no role row; chio-docs lists them as file formats, not signed artifacts.
- **D5.** `append` is offline (single writer, service stopped). A stale prepared event is refused, never rebased.
- **D6.** The signature report line names schema id, SHA-512 body digest, `KeyId` and role, which together fix the signed 152-byte wrapper.
- **D7.** The kernel directory layout `<dir>/<role>.seed`, absent file = `Ok(None)` = `MissingSeed`.
- **D8.** The trust service seed-file backend loses its admin rotation route (409 with the `chio key rotate` hint).
- **D9.** `generate` never creates the parent directory; non-Unix hosts are refused.

## 5. Dependencies and overlaps

- **Must be on `project/pq-cutover` first:** w1a, w1b (types, `RoleSigner`, own-custody helper), w2a (event bodies with `Suspend`, key-authorization statement, positions, `role` in the policy), w3a (`AuthoritySeedSource`, `from_seeds`, `MissingSeed`), the `chio-control-plane` wave-5 row.
- **Files shared:** `chio-keyring/src/service.rs` and `part_01.rs` (w2a owns the crate; this card adds 3.4 only, after w2a merges). `chio-control-plane` `durable_admission.rs`, `lib.rs`, `keyring_runtime.rs`, `trust_control/*` (the wave-5 control-plane card owns them; this card edits only the lines in 3.3 and lands after it). `chio-cli/src/cli/mcp/wrap.rs` (the wave-6 product card; this card owns the kernel construction lines). `chio-cli/src/cli/types.rs` (one enum arm).
- **Not here:** operator-key enrolment under the cold root (w2a B2; a seal, made by a human ceremony, not by this CLI); seal-key delegation (B1); the sealer (card N2); `chio security provision-reference-runtime`'s generated signers and the HKDF single-node derivation command (section 9).
- **Split line if the steward wants two PRs:** w8k-1 = 3.2, 3.3 F9 rows, 3.4 `service.rs`, `generate`, `show`, `mcp wrap` (M). w8k-2 = prepare, authorize, append, witness, status, the crash hook (M). w8k-2 starts after w8k-1.

## 6. Must not change

- `read_private_signing_custody` and `validate_authority_seed_metadata` (custody checks, identity re-check, zeroizing buffer).
- `append_event`'s single `Immediate` transaction, replay-before-write order and identical re-append behaviour; the selector-writer lock; `open_or_provision_once`'s explicit authorization.
- Every w2a authorization rule (the CLI pre-checks are in addition; replay stays the authority).
- The active key cannot be retired or revoked; key ids are never re-used; nothing unsealed lifts a `Suspend`.
- The keyring-backed trust service admin rotation (finding 3).
- No feature flag, compatibility reader or migration for old seed files.

## 7. Tests

### 7.1 `crates/security/chio-keyring/tests/seed_file.rs` (new)

- `seed_file_round_trips_for_every_binding` (40 roles and `key_log_bootstrap`).
- `seed_file_parser_is_exact`: CRLF, trailing space, upper-case hex, 63 and 65 hex, second line, missing newline, unknown binding, old 64-hex-only form, 32 raw bytes: each `Malformed`; the error text contains none of the input bytes.
- `role_seed_debug_redacts`: `format!("{:?}")` of `RoleSeed` contains the `KeyId` and binding and neither the seed hex (either case) nor any 8-byte window of the seed bytes.
- `seed_for_another_role_is_refused_by_require`: a `receipt` seed for `Role(Capability)` and for `KeyLogBootstrap` gives `BindingMismatch`.
- `witness_loader_refuses_raw_32_byte_seed` and `witness_loader_refuses_a_non_witness_binding`.

### 7.2 `crates/platform/chio-control-plane` (in-crate tests)

- `seed_file_readable_by_others_is_refused_unread`: modes 0640, 0604, 0644 on a file with a valid seed, and 0644 on a file of garbage: each refused with the mode error (the garbage case proves the check precedes the parse); also a symlink and a second hard link.
- `missing_seed_is_refused_and_not_created`: `load_role_seed` on an absent path returns `MissingSeed` naming `chio key generate --role <binding>`; the path still does not exist.
- `role_seed_directory_returns_none_for_an_absent_role_and_err_for_a_wrong_binding`; `kernel_from_seeds_reports_missing_seed_from_the_directory` (`MissingSeed { role: Dispatch }` with only receipt and capability files).
- `generated_seed_loads_in_the_kernel_seed_source_for_its_role`.
- `control_plane_without_seed_refuses_to_start` (holding-file name): trust service start with `--authority-seed-file` at an absent path, and durable admission open with no `<db>.kernel.seed`, both refuse with `MissingSeed`; neither path exists afterwards.
- `seed_file_authority_rotation_route_is_refused` (409, no file written, file bytes unchanged).

### 7.3 `crates/security/chio-keyring/src/sqlite/append_crash_tests.rs` (new, `#[cfg(test)]`)

- `interrupted_append_leaves_the_log_unchanged`: the test re-executes its own binary as a child with `CHIO_KEYRING_CRASH_BEFORE_COMMIT=1`; the `#[cfg(test)]` hook calls `std::process::abort()` immediately before `transaction.commit()`. The parent reopens the store and asserts `load_events`, `load_checkpoints`, `load_enterprise_receipts`, `head_pin` and the persisted state equal the values read before the child ran, and that a second append of the same event then succeeds at the same sequence.

### 7.4 `crates/products/chio-cli/tests/key_cli.rs` (new; runs `env!("CARGO_BIN_EXE_chio")` in a `tempfile` directory)

Generate and show:
- `generate_writes_mode_0600_and_prints_key_id_and_public_key`: mode exactly 0600, owner the effective user, one line in 3.2 form; stdout has `key_id`, `binding`, `public_key` and `signed nothing`.
- `generate_refuses_an_existing_file_and_leaves_it_unchanged` (bytes and mtime unchanged), `generate_refuses_a_symlink_at_the_output_path` (dangling and live; the target is untouched), `generate_refuses_a_missing_parent_directory`.
- `generate_refuses_a_role_outside_the_closed_set` (`root_seal`, `operator`, `Receipt`).
- `two_generates_give_distinct_keys`.
- `show_prints_key_id_and_binding_for_a_seed_file`; `show_public_key_prints_the_log_role_and_status_with_a_keyring_config`; `show_refuses_a_seed_file_readable_by_others_unread`.
- `key_commands_take_no_seed_value_or_environment` (`--seed <hex>`, a positional seed, `CHIO_SEED_FILE` set with no option: parse errors).

Events:
- `enrol_authorize_append_witness_activates_the_first_key` (witness services from the keyring tests' Unix-socket helpers [U: helper reuse]).
- `enrol_without_provision_on_a_missing_store_is_refused` and `provision_with_a_non_genesis_event_is_refused`.
- `authorize_refuses_a_seed_of_the_wrong_role_for_the_slot`: a `receipt` seed in the `bootstrap` slot, a `capability` seed as `old_key` in the receipt log, each of `key_log_operator`, `flow_recovery`, `semantic_root_recovery` and `authority_recovery` in the `recovery` slot. Exit 1, no output file. A valid `key_log_recovery` quorum passes. Reject `recovery` as a seed binding.
- `genesis_authorize_and_append_require_cold_root_enrolment`: verify both paths independently, including revoked or changed evidence between steps, changed role, wrong id, swapped keys, and a Genesis containing a log id. On refusal create no signature or store.
- `authorize_refuses_a_seed_whose_key_is_not_the_slot_key` (right role, other key).
- `append_refuses_a_rotate_without_the_old_key_authorization` and `append_refuses_a_rotate_without_the_new_key_authorization`: exit 1, and the store's events, checkpoints and head pin are unchanged.
- `authorize_refuses_suspend_by_a_key_outside_the_recovery_quorum`; `append_refuses_suspend_below_the_recovery_threshold`; `append_refuses_suspend_signed_by_the_active_key` (an `active_key` authorization file on a suspend). Store unchanged in each.
- `prepared_event_for_a_stale_head_is_refused_at_append` (replay: prepare, append another event, append the first).
- `authorization_for_another_event_is_refused_at_append` and `prepared_event_for_another_log_is_refused` (configuration binding).
- `revoke_naming_the_active_key_is_refused_at_prepare`.
- `append_while_a_service_holds_the_writer_lock_is_refused`.
- `recover_is_appended_but_has_no_effect_without_a_seal` (runs now; B1).
- `authorizing_twice_gives_two_signatures_and_one_body_hash` (hedged signing; either file is accepted by append; no test compares signature bytes).
- `every_signing_command_reports_schema_body_digest_and_key_id`: for `authorize` (each slot), `append` and `witness`, the report lines' `body_sha512` equals SHA-512 of the canonical body recomputed in the test, `key_id` equals the signer's id, and the signature verifies under that wrapper.

Output:
- `no_command_output_contains_the_seed`: runs every `chio key` command of this section with known seeds, collects stdout and stderr bytes of each run, success and refusal alike, and asserts that none contains the seed as lower-case hex, upper-case hex, the 32 raw bytes, standard base64 or base64url (padded and unpadded).

`crates/products/chio-cli` (in-crate):
- `mcp_wrap_without_seed_refuses` (holding-file name): `--strict-execution-nonce` with no `--kernel-seed-dir`, and with an empty directory: exit non-zero naming `MissingSeed` and the generate command; no file is created in the directory.

**Delete** (PR body `refs #2054 <path>` per file; none matches the `regression_*.rs` guard [U: names re-checked by the worker]):
- #2054 `crates/products/chio-cli/src/cli/session/tests.rs`: the tests at 284-340 that call `rotate_authority_keypair` and `authority_public_key_from_seed_file` [V lines; test names not read].
- #2054 any test in `chio-control-plane` whose subject is creating a seed when missing; fixtures that called `load_or_create_authority_keypair` for setup (`trust_control/reports.rs:990`, `reports/attestation_authentication_tests.rs:103, 124, 154`, `service_runtime/attestation_authentication_tests.rs:17`, `config_and_public.rs:1807`, `cluster_and_reports_tests/authority_evidence_contract.rs:257` [V]) switch to a test helper that calls `write_new_seed_file` and are not deleted.

## 8. Acceptance evidence

Run by the build lane on `pq/w8k`.

```
cargo test --locked -p chio-keyring
cargo test --locked -p chio-control-plane
cargo test --locked -p chio-cli
cargo clippy --locked -p chio-keyring -p chio-control-plane -p chio-cli --all-targets -- -D warnings
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/check-pq-cutover-frontier.py markers
```

Each test of section 7 is listed as passed by name.

Must print nothing:

```
git grep -nE 'load_or_create_authority_keypair|rotate_authority_keypair|authority_public_key_from_seed_file|write_authority_seed_file' HEAD -- crates
git grep -nE 'Keypair::generate\(\)' HEAD -- crates/products/chio-cli/src/cli/mcp/wrap.rs | grep -v 'agent_keypair'
git grep -nE 'env *= *"CHIO_[A-Z_]*SEED' HEAD -- crates/products/chio-cli/src/cli/types/key.rs
git grep -nE 'println!|eprintln!' HEAD -- crates/platform/chio-control-plane/src/key_admin | grep -v 'report.rs'
git grep -n $'\xe2\x80\x94' HEAD -- crates/platform/chio-control-plane/src/key_admin crates/products/chio-cli/src/cli/types/key.rs crates/security/chio-keyring/src/seed_file.rs
```

Must print at least one line: `git grep -n 'MissingSeed' HEAD -- crates/platform/chio-control-plane/src`.

## 9. Unverified and blocked

**Blocked or for a ruling:**

- **K1 resolved.** The bootstrap seed binding is `key_log_bootstrap`. K7 requires the cold-root enrolment and distinct keys as specified in the event flow.
- **K2. Witnessing a genesis checkpoint.** The witness path on main is driven by the rotation runtime; the card's `witness` command calls the witness clients and `store_witness_signature` directly. Whether a genesis checkpoint needs an activation commit was not read [U].
- **K3. `Recover`** has no effect until w2a B1 lands (seal delegation id); the command and its test run now and say so.

**Not verified:**

- Nothing was compiled. The API in 3.2 and the commands in 3.5 are a design.
- The RNG source `Keypair::generate` uses on the branch, and whether `getrandom` is a direct dependency of `chio-control-plane`.
- How the control-plane wave card wires `KernelAuthorities` (the Dispatch and Capability slots beside the durable-admission Receipt seed).
- The role of the OID4VP verifier request schema signed at `config_and_public.rs:1322`, and of the schemas signed at `certify/commands.rs:91` and `evidence_export.rs:417` (the worker looks them up in w1b's `SCHEMA_ROLES`; `chio.certify.check.v1` is `Subject` per CR-2's assignment and the federation policy ids are `FederationIdentity` per CR-3 [C]).
- Whether `activate_rotation` on the store alone, without the router's staged backend (`router.rs:586-680`), is enough for an offline rotation; the router's selector state was not read.
- Test names at `chio-cli/src/cli/session/tests.rs:284-340`.
- **Reported, not in scope:** `chio security provision-reference-runtime` generates five production signers per run (`provision.rs:498-503`) and should take seed files from `chio key generate` like every other process; the HKDF single-node derivation (guide 1.1, "the command that performs the derivation") has no command here, because w3a's `derive_local` takes a root seed directly and the kernel-host wiring that would load it is not specified; witness custody (guide 1.10) is a deployment decision, not a command.
- No em dash in this file (checked with the grep pattern of section 8).

## 10. Operator guide markers this card resolves

Source: `docs/operations/pq-deployment.md` on `origin/project/pq-spec` (`33fcd542fb`) [V]. 19 markers, by heading:

- **1.1 Rules that apply to every key:** "Pending: the command that generates an ML-DSA-87 role-key seed file" (line 52): `chio key generate`.
- **1.2 Rotation and revocation of role keys:** "Pending: the command or API an operator uses to append each event" (line 99): the event commands of 3.5.
- **1.3 Kernel:** the "Generated by" cell of five rows: Receipt epoch key, Checkpoint key, Finding-pool receipt key, Dispatch key, Bilateral DSSE key (lines 113-117).
- **1.4 Trust service:** "Generated by" of Capability authority key, Revocation key, Cluster peer key (lines 135-137).
- **1.5 Sidecar:** "Generated by" of Authority signing seed (line 147). Its role cell stays for the role table.
- **1.7 Secret broker and host broker:** "Generated by" of Host broker authority key (line 171; the role is Dispatch by `role-table-ruled.md` section 6).
- **1.8 Federation node:** "Generated by" of Federation identity key, Roster member key, Epoch anchor key, Slot anchor key, Transport auth key, Directory issuer key (lines 182-187).
- **1.10 Other key holders:** "Pending: the command that creates a subject seed" (line 237): `chio key generate --role subject`.

Not resolved here: 1.1 HKDF derivation command (line 50); 1.10 witness custody (line 215); every TLS, sealer, cold-root, release, handle-store and role-table marker. Section 7 of the guide gains the four startup refusals of 3.5.

## Review bar

1. **Domain separation.** Every signature is under a registered schema id with a fixed role: key-authorization (any role, own custody), `chio.key-log.event.v1` (`KeyLogRecovery`), checkpoint and enterprise receipt and activation commit (`KeyLogOperator`). `event_body_hash` has its own domain string (w2a). The two new container schemas are unsigned and are never hashed into a signature. The seed binding is a label, not a domain, and is stated as such (3.2).
2. **Identity over bodies.** Authorizations are matched to an event by `event_body_hash`, never by signature bytes; dedup in `append` is by slot and authorizer id; `authorizing_twice_gives_two_signatures_and_one_body_hash`.
3. **Hedged signing.** No test compares signature bytes; the report prints body digests, not signatures, and the re-sign test expects different signatures.
4. **Constant time, zeroize, no secret in Debug.** Seeds live in `Zeroizing` from the RNG to the file and from the file to `Keypair::from_seed`; no `String` holds seed hex; `RoleSeed` has no `Clone`, `Display` or `Serialize` and a redacting `Debug` (`role_seed_debug_redacts`); output scan (`no_command_output_contains_the_seed`). No secret comparison is added (`KeyId` equality is over public data).
5. **Fail closed.** Missing seed refuses (`MissingSeed`, never generated); existing output refuses; wrong mode refuses unread; malformed and old forms refuse; stale, foreign or mismatched event and authorization files refuse; lock held refuses; non-Unix refuses; `Recover` without a seal does nothing.
6. **Negative test per property.** Section 7: existing file, others-readable seed, wrong role, rotate missing either authorization, non-quorum suspend, output scan, Debug redaction, interrupted append, plus stale head, foreign log, lock, provision, active-key revoke, F9 startup refusals.
7. **Illegal states unrepresentable.** `SeedBinding` is a closed enum over `AuthorityRole` plus one variant; `RoleSeed::role_signer` is the only way from a file to a `RoleSigner` and checks the binding; slots are a closed clap enum; the role is never a free string after parsing.
8. **No TOCTOU.** The custody reader re-checks file identity after open and after read (kept). `append` re-validates under the writer lock what `prepare` and `authorize` checked, and replay inside the write transaction is the deciding check; `generate` creates with `O_EXCL|O_NOFOLLOW` and checks mode on the open descriptor.
9. **Replay, downgrade, confused deputy.** A successor binds `log_id`, sequence and previous key event body hash, and its authorizations bind `event_body_hash`, so a prepared event or authorization cannot be applied to another log or position (`prepared_event_for_a_stale_head_is_refused_at_append`, `authorization_for_another_event_is_refused_at_append`). Downgrade: old seed forms are refused. Confused deputy: a seed bound to one role cannot sign another slot (`authorize_refuses_a_seed_of_the_wrong_role_for_the_slot`), and own-custody statements must name the signer's own key.

Genesis authorization and provisioning wait for w2a B2 verification. A policy pin alone must never enable either operation.

## Steward read (2026-12-12)

Accepted. The card is released at wave 6, as the split w8k-1 then w8k-2. D1 to D9 are confirmed.
- **K1, ruled:** the bootstrap slot is signed by the policy's `bootstrap_key`, and that key is the operator key that B2's operator-enrolment seal enrols. "Operator key" in MASTER-PLAN 5.1 item 3 means this key. The policy's distinct-key check against `operator_key` (the KeyLogOperator head signer) stays.
- **K2:** the worker reads whether a genesis checkpoint needs an activation commit and follows main. The PR states which.
- **K3:** as written. Recover runs and says it has no effect until w2a B1.
- **Added to scope (finding 8):** `chio security provision-reference-runtime` (`chio-cli/src/cli/mcp/provision.rs:498-503`) generates five production signing keys on every run. It is in this card's wave and crate, and it falls under the same rule as F9: it reads seeds through `RoleSeedDirectory` and refuses a missing one. Test: `provision_reference_runtime_without_seeds_refuses`.
- **The admin rotation route** answers 409 and points to `chio key rotate`. It never creates a key. Test: `admin_rotate_route_never_creates_a_key`.
- **w8k-1 PR body (lead):** it states that on main no production code appends a Genesis event, while the keyring runtime refuses to start on an empty log (`keyring_runtime.rs:930-955`). So an operator cannot initialise a key log on main today, and `chio key enrol` closes that gap.
- **Additional F9 call sites (from chio-docs `skel-w6-protocol.md`, 2026-12-12):** the six `chio-mcp-remote` callers of `load_or_create_authority_keypair` and its two sibling functions, plus the `chio-hosted-mcp` re-exports, move to `RoleSeedDirectory` in this card. The PR lists all of them. Test: `remote_mcp_without_seed_refuses_to_start`.
