# A8a-7: verdict-matrix drivers present by reference, with a local conformance issuer

Tags: **[V]** read on arc `origin/main` at `2949907fc5`, with file and line. **[U]** not read, or a choice the worker confirms against the merged code.

Part of master plan item A8 "capability-by-reference transport". Written under the lead ruling of 2026-12-12 (`ASSUMPTIONS.md`, last bullet, "Conformance issuer"), which chose option 3 of this card's earlier stop version: the conformance harness issues capabilities locally from an operator-supplied issuer seed file, and the operator trusts that issuer's public key on the sidecar under test. The harness holds no sidecar control credential and calls no mint route.

## 1. Goal

The five sidecar-backed verdict-matrix drivers (`typescript-node-http` with its two framework wrappers, `jvm-sdk`, `dotnet-sdk`, `lambda-deployment-shape`, `k8s-admission-webhook`) run capability scenarios honestly against an operator-supplied sidecar. Each driver acts like any agent: it holds its own subject seed, gets a capability issued to that key by the harness, presents it with a subject proof, proves each request, and sends only handles.

Three parts:

1. **Harness issuer.** A new binary in `chio-conformance`, `chio-verdict-matrix-issue`, reads the conformance issuer seed file (mode exactly 0600, any other mode refused) and signs one capability token per scenario, locally, to a driver's subject public key. It opens no network connection.
2. **Sidecar target for a8a-6.** `chio capability present` and `chio capability prove` gain a sidecar target: the `/chio/capabilities/present` and `/chio/proofs/present` routes, the `{caller, presentation}` wrapper, and the sidecar evaluate credential from a file. The sidecar target refuses the transport bearer.
3. **Drivers.** The five driver files present through those commands, send the capability handle in `x-chio-capability` and the proof handle as `caller_proof_handle`, and print the issuer key id in their report.

The four mandatory conditions of the ruling, and where each is met:

| Condition | Met by |
|---|---|
| (a) Docs say the conformance issuer is configured only on a sidecar under test, never on a production deployment; the report prints the issuer key id. | Section 3, "Docs"; every driver prints `conformance issuer key id: sha256:<hex>` once per run (section 3, "Drivers", step 3). |
| (b) Tokens short-lived, the minimum that covers a run, scoped to the scenario's labels only. | One token per scenario, valid 120 seconds in all (section 3, "Token lifetime"); grants are exactly the scenario's `capability_scopes` through the reference mapping, nothing else (section 3, "Token body"). |
| (c) No seed file means capability scenarios report `unsupported` with the reason named. | `issuer-key` and `issue` exit 3 with `{"unsupported": "<reason>"}`; the driver reports that reason (section 3). |
| (d) CI generates a fixture seed at job start and commits none. | New CI job `sidecar-capability` (section 3, "CI"); acceptance grep for committed seeds (section 8). |

### Issuer facts (confirmed)

- The sidecar-backed drivers' only configuration on `main` is the sidecar URL: `requires_sidecar_env = ["CHIO_VERDICT_MATRIX_SIDECAR_URL", "CHIO_SIDECAR_URL"]` [V `verdict_matrix/manifest.toml:43, 58, 66, 101, 111, 123, 133`]. The harness starts no sidecar and holds no control token, control URL, issuer seed or trusted-issuer list for it.
- The rust-kernel driver issues in process with a throwaway kernel: `kernel.issue_capability(&subject.public_key(), scope, 300)` [V `verdict_matrix/src/driver.rs:467-470`]. No sidecar trusts that key. This driver is the reference and is not changed.
- The cross-language test signs with a generated issuer, `Keypair::generate()` and `CapabilityToken::sign(body, issuer)` [V `verdict_matrix/tests/verdict_matrix_cross_language.rs:153-155, 231-255`]. In process only.
- The sidecar's own issuer is `POST /v1/capabilities/mint` [V `crates/products/chio-api-protect/src/proxy/router.rs:70`], behind the control token [V `src/proxy/sidecar.rs:205-213`]. This card does not use it.
- No CI job starts a sidecar today: `.github/workflows/verdict-matrix.yml` runs the rust-kernel driver, the oracle self test, the cross-language test, the Python and Go drivers, and `deployment_shape_smoke` only [V `verdict-matrix.yml:52-83` and the step names after line 140].

### Previous [U] items, resolved by reading

- **How the sidecar and `chio api protect` trust issuers.** Both `cmd_api_protect` and `cmd_start` (`chio start`, the zero-config sidecar [V `src/cli/types.rs:968`]) build `trusted_capability_issuers` from `parse_trusted_capability_issuers_from_env()` [V `crates/products/chio-cli/src/cli/runtime.rs:511-514, 616-619`], which reads `CHIO_TRUSTED_ISSUER_KEY` (one hex public key) and `CHIO_TRUSTED_ISSUER_KEYS` (comma separated) [V `runtime.rs:707-742`], plus the pinned control authority key when a control URL is set [V `runtime.rs:685-696`]. The proxy state then adds the sidecar's own signer key [V `crates/products/chio-api-protect/src/proxy/state.rs:502-506`]. So the sidecar does trust its own signer key, and an operator trusts the conformance issuer with `CHIO_TRUSTED_ISSUER_KEYS=<issuer public key hex>`. The HTTP authority refuses any other issuer first: `if !trusted_issuers.contains(&token.issuer)` [V `crates/platform/chio-http-core/src/authority.rs:1369`].
- **Whether scenario labels map to issuable scopes.** Yes. Every label in the corpus is one of the eight that `grant_from_label` maps to a `ToolGrant` on server `verdict-matrix` with operation `Invoke` and no constraints [V `driver.rs:680-713`; `MATRIX_SERVER_ID` at `driver.rs:30`]. The corpus uses nine label sets, all inside those eight labels (one is empty) [V, `git grep -h -o '"capability_scopes":\[[^]]*\]'` in `verdict_matrix/scenarios`]. The sidecar checks the grant against the envelope's `tool_server` and `tool_name` with `capability_matches_request_with_model_metadata` [V `authority.rs:1404-1420`], and the TypeScript driver already sends `toolServer: "verdict-matrix"` and `toolName: scenario.script.tool` [V `drivers/typescript/run_scenarios.ts:14, 202`]. The mint route's `build_sidecar_scope` is not used, so whether it accepts the labels no longer matters.
- **Whether the sidecar presentation routes exist on `main`.** No. `git grep -E 'capabilities/present|proofs/present'` in `crates/products/chio-api-protect`, `crates/platform/chio-http-core` and `crates/products/chio-cli` finds nothing [V]. `POST /chio/capabilities/present` is added by `a8a-2-capability-by-reference-sidecar.md` (section 3, `src/proxy/router.rs`, in a8h's evaluate route group); `POST /chio/proofs/present` by `a8i-2-subject-proof.md` (route table and `src/proxy/router.rs` row).
- **The TypeScript framework wrappers.** `ai_sdk_middleware.ts` and `chio_next.ts` both import `runVerdictMatrixScenarios` from the node-http driver and delegate to it [V `drivers/typescript/ai_sdk_middleware.ts:15-16`, `chio_next.ts:15-16`]. They need no change.

### What stays unsupported, and why

- The 8 scenarios with `"revoked":true` [V, `git grep -l '"revoked":true'` in `verdict_matrix/scenarios`]: revoking on the sidecar is `POST /v1/capabilities/release`, a control-class route (a8h route map). The harness holds no control credential. Reason text: `revocation needs the sidecar control credential, which the conformance harness does not hold`.
- Every capability-using scenario when the issuer seed file is absent (condition c).

## 2. Branch

`pq/a8a-7`, from `main` after `pq/a8a-joint` has merged. It merges alone.

Reason: the joint merge (a8a-2, a8a-6, a8a-3a to 3d) is green without this card, because after a8a-3a, 3c and 3d every driver reports capability scenarios `unsupported`. This card then extends a8a-6's two files and the five driver files those cards left. Adding it to the joint set would only enlarge a merge that must land in one piece.

## 3. Files and crates

`VM` = `crates/tooling/chio-conformance/verdict_matrix`. `CLI` = `crates/products/chio-cli`.

### Part 1: the harness issuer (`chio-conformance`)

**`VM/src/issuance.rs` (new).** The one place that turns scenario labels into grants. It depends only on `chio-core`, `serde` and `serde_json`, so the binary can compile it with `#[path]`.

```rust
pub const MATRIX_SERVER_ID: &str = "verdict-matrix";

/// Lifetime of a conformance token: 30 s back for clock difference, 90 s forward.
pub const CONFORMANCE_TOKEN_BACKDATE_SECS: u64 = 30;
pub const CONFORMANCE_TOKEN_FORWARD_SECS: u64 = 90;

pub fn grant_from_label(label: &str) -> Result<ToolGrant, String>;   // moved from driver.rs:691-713, body unchanged
pub fn scope_from_labels(labels: &[String]) -> Result<ChioScope, String>; // moved from driver.rs:680-689

/// The fields of a scenario file the issuer reads. Unknown fields are ignored.
#[derive(serde::Deserialize)]
pub struct IssuableScenario { pub schema: String, pub id: String, pub script: IssuableScript }
#[derive(serde::Deserialize)]
pub struct IssuableScript {
    #[serde(default)] pub capability_scopes: Vec<String>,
    #[serde(default)] pub revoked: bool,
}

/// Unsigned body for one scenario. `now` is the harness clock in unix seconds.
pub fn conformance_token_body(
    scenario: &IssuableScenario,
    issuer: &PublicKey,
    subject: &PublicKey,
    nonce_hex: &str,
    now: u64,
) -> Result<CapabilityTokenBody, String>;

/// "sha256:" followed by chio_core::sha256_hex of the issuer key's to_hex() bytes.
pub fn issuer_key_id(issuer: &PublicKey) -> String;
```

`VM/src/lib.rs` gains `pub mod issuance;`. `VM/src/driver.rs` deletes its private `MATRIX_SERVER_ID`, `scope_from_labels` and `grant_from_label` and imports them from `super::issuance`; the rust-kernel driver's behaviour does not change. The cross-language test keeps its own copy (it is in Must not change).

**Token body.** `conformance_token_body` builds, with nothing else set:

- `id`: `vmc-<scenario id>-<nonce_hex>`, where `nonce_hex` is 16 lowercase hex characters from a fresh `Keypair::generate().seed_hex()` prefix [U: or any CSPRNG the crate already uses]. A fresh id per issuance keeps runs from colliding on a long-lived sidecar.
- `issuer`, `subject`: the two keys. `subject == issuer` is refused.
- `scope`: `ChioScope { grants: scope_from_labels(&scenario.script.capability_scopes)?, resource_grants: vec![], prompt_grants: vec![] }`. An unknown label is an error, never a skipped grant.
- `issued_at: now - 30`, `expires_at: now + 90`.
- `delegation_chain: vec![]`, `aggregate_invocation_budget: None`.

These are the fields the cross-language test sets [V `verdict_matrix_cross_language.rs:238-251`]. If `CapabilityTokenBody` has other fields on the merged code, they take their empty or `None` value.

**Token lifetime: 120 seconds in all, 90 of them after issuance.** Why this number:

- A token is issued directly before its own scenario, so it must cover one scenario, not the whole run.
- One scenario is three sequential requests after issuance: `present`, `prove`, then the driver's `/chio/evaluate`. a8a-6 gives each CLI request a 30 second client timeout (a8a-6 section 3, `load_presenter` step 5), and this card caps each driver's evaluate timeout at 30 seconds. 3 x 30 = 90 seconds forward.
- `CapabilityToken::validate_time` has no clock allowance: `now < issued_at` is refused [V `crates/core/chio-core-types/src/capability/token.rs:1058-1069`]. Backdating `issued_at` by 30 seconds lets a sidecar whose clock is up to 30 seconds behind the harness accept the token. The docs require the two clocks to agree within 30 seconds.
- The capability handle lives `min(token expiry, configured handle lifetime)` (a8a section 3, "Lifetime"), so no handle outlives its token.
- A token that leaks is bound to the driver's subject key (presentation needs a subject proof, a8a-2), grants only the scenario's labels on server `verdict-matrix`, and is dead 90 seconds after issuance.

A shorter forward window would turn a slow but legal run into `CapabilityExpired` denials that look like conformance failures. A longer one buys nothing.

**`crates/tooling/chio-conformance/src/bin/chio_verdict_matrix_issue.rs` (new)**, registered in `crates/tooling/chio-conformance/Cargo.toml` as `[[bin]] name = "chio-verdict-matrix-issue"`. It includes `#[path = "../../verdict_matrix/src/issuance.rs"] mod issuance;`. Keep `chio-control-plane` dev-only. At `2949907fc5`, control-plane already depends on conformance (`Cargo.toml:23,66`), so promoting the reverse edge at conformance `Cargo.toml:123,155` would create a normal dependency cycle. Extract the existing bounded reader from `crates/platform/chio-control-plane/src/signing_custody.rs:29-128` into `crates/core/chio-file-custody` first. Share it between both callers, with typed low-level errors translated at the boundary. Add zeroize and the necessary target-specific rustix features to the leaf crate. Keep key parsing and CLI errors outside it. Check the graph and the package's publish policy before integration. Argument parsing follows the crate's other binaries [U: whether they use `clap`; no `clap` is in the crate's `[dependencies]` V `Cargo.toml:74-89`].

Three subcommands. None takes a seed value or a credential as an argument, and none opens a network connection.

| Subcommand | Does | Stdout on success |
|---|---|---|
| `new-seed --out <path>` | Writes a fresh seed (`Keypair::generate().seed_hex()`, 64 lowercase hex characters and no newline) to a new file, `O_CREAT \| O_EXCL`, mode 0600. An existing path is refused. Used by CI for the issuer seed and by each driver for its subject seed. | Nothing. |
| `issuer-key [--issuer-seed-file <path>]` | Loads the issuer seed; prints its public key and key id. The operator uses it to configure the sidecar; each driver uses it once per run. | `{"issuer_public_key":"<hex>","issuer_key_id":"sha256:<hex>"}` |
| `issue [--issuer-seed-file <path>] --subject-public-key <hex> --scenario-file <path> --out <path>` | Signs one token for one scenario and writes it to a new file (`O_EXCL`, 0600). | `{"capability_id":"...","issuer_key_id":"sha256:<hex>","issued_at":N,"expires_at":N}` |

`--issuer-seed-file` falls back to the environment variable `CHIO_VERDICT_MATRIX_ISSUER_SEED_FILE` (a path, never a key).

Loading the issuer seed, in order, before anything else:

1. No option and no variable: exit 3, stdout `{"unsupported":"no conformance issuer seed file is configured (CHIO_VERDICT_MATRIX_ISSUER_SEED_FILE is unset)"}`.
2. The path does not exist: exit 3, stdout `{"unsupported":"conformance issuer seed file does not exist"}`. The path itself is not printed.
3. On Unix, `symlink_metadata(path).mode() & 0o7777 != 0o600`: exit 1, stderr `conformance issuer seed file must have mode 0600`. 0400, 0640, 0644 and 0700 are all refused. On other platforms: exit 1, `conformance issuer seed file mode cannot be checked on this platform`.
4. `chio_file_custody::read_private_signing_custody(path, 256)`: regular file, not a symlink, one link, owned by the effective user, opened `O_NOFOLLOW`, identity checked again after open [V `signing_custody.rs:29-60, 98-118`]. Then UTF-8, trim, `Keypair::from_seed_hex` [V `crates/core/chio-core-types/src/crypto.rs:162`]. Any failure: exit 1; the message never contains the file's bytes.

`issue` then:

1. `PublicKey::from_hex(--subject-public-key)`; refuse a key equal to the issuer's.
2. Read the scenario file (at most 1 MiB), decode `IssuableScenario`; refuse a `schema` other than `chio.verdict-matrix.scenario.v1` [V `VM/src/lib.rs` `SCENARIO_SCHEMA`].
3. `script.revoked`: exit 3, `{"unsupported":"revocation needs the sidecar control credential, which the conformance harness does not hold"}`. No file is written.
4. `conformance_token_body`, `CapabilityToken::sign(body, &issuer)`, write `serde_json::to_string(&token)` to `--out` with `O_EXCL`, mode 0600.
5. Print the one stdout line. The token is not printed.

Exit codes: 0 done, 3 unsupported (stdout is the one JSON line), 1 any error (stdout empty, one line on stderr). The binary contains no `reqwest`, `ureq`, `TcpStream` or `tiny_http` use, and no string naming a control token or the mint route (section 8).

### Part 2: the sidecar target in the a8a-6 commands (`chio-cli`)

Files: `CLI/src/cli/types/capability.rs` and `CLI/src/cli/dispatch/capability.rs`, both created by a8a-6. The direct target and every a8a-6 rule stay as they are. `cards/a8a-6-cli-present.md` carries a dated amendment pointing here.

**Options.** In `Present`:

```rust
/// Base URL of the protected application or proxy listener (direct target).
#[arg(long, required_unless_present = "sidecar_url", conflicts_with = "sidecar_url")]
url: Option<String>,
/// Base URL of a Chio sidecar (sidecar target). Posts to /chio/capabilities/present.
#[arg(long, requires = "sidecar_evaluate_token_file")]
sidecar_url: Option<String>,
/// File holding the sidecar evaluate credential, sent as `Authorization: Bearer`.
/// Sidecar target only. Cannot be combined with --transport-bearer-file.
#[arg(long, requires = "sidecar_url", conflicts_with = "transport_bearer_file")]
sidecar_evaluate_token_file: Option<PathBuf>,
```

and `transport_bearer_file` gains `conflicts_with = "sidecar_url"`. `Prove` gets the same three options, `url` becomes `Option<String>` with the same `required_unless_present` and `conflicts_with`, and one more:

```rust
/// Path and query of the request the proof is for, as the sidecar envelope carries
/// them, for example /chio/tools/verdict-matrix/files.read. Sidecar target only.
#[arg(long, requires = "sidecar_url")]
request_path: Option<String>,
```

`sidecar_url` in `Prove` uses `requires_all = ["sidecar_evaluate_token_file", "request_path"]`. No option has an `env`. There is no option that takes the credential's value, and `CHIO_SIDECAR_EVALUATE_TOKEN` (the variable the sidecar itself reads, a8h) is never read by the CLI.

**Target, loaded before any request.**

```rust
enum Target {
    Direct { origin: url::Url, transport_bearer: Option<String> },
    Sidecar { base: url::Url, evaluate_token: String },
}

/// Refuses both credentials before reading either file.
fn load_target(
    url: Option<&str>,
    sidecar_url: Option<&str>,
    transport_bearer_file: Option<&Path>,
    sidecar_evaluate_token_file: Option<&Path>,
) -> Result<Target, CliError>;

/// Same rules as a8h's ControlCredential::from_config, applied locally.
fn read_sidecar_evaluate_token(path: &Path) -> Result<String, CliError>;
```

- `load_target` checks first, independent of clap: both `transport_bearer_file` and `sidecar_evaluate_token_file` given, or `sidecar_url` with `transport_bearer_file`, is an error, `--transport-bearer-file cannot be used with the sidecar target: both would be sent as Authorization: Bearer`. Neither file is opened.
- `sidecar_url`: scheme `http` or `https`; no query, no fragment; path empty or `/`.
- `read_sidecar_evaluate_token`: on Unix the file's mode must have no group or other bits (`mode & 0o077 == 0`); `crate::input::read_regular(path, 4096)`; UTF-8; strip one trailing `\n` or `\r\n` and surrounding spaces and tabs; refuse empty, any `\r` or `\n`, more than 512 bytes, or any character outside the RFC 6750 `b64token` set (`A-Z a-z 0-9 - . _ ~ + /` then `=` only at the end). Errors name the option, never the value.
- The value is sent as `Authorization: Bearer <value>` with `HeaderValue::set_sensitive(true)` on each sidecar request, and on nothing else. It is never written to stdout, stderr or a log; an answer quoted in an error has it replaced by `<redacted>`, as a8a-6 does for the transport bearer.
- `Presenter` keeps `target: Target` in place of `transport_bearer`; its hand-written `Debug` prints `<redacted>` for both credentials.

**Sidecar `present`.**

1. `load_presenter` (token, key, subject check, replay authority, client) as a8a-6.
2. `sign_proof` for `ProofRequest { method: Post, path: chio_http_core::CAPABILITY_PRESENT_PATH, query: &empty, body_sha256: Some(SHA-256 of token_text) }`. The binding path is `/v1/capabilities/present` on both targets (a8i-2, "Sidecar-native routes" row).
3. Agent body bytes: `serde_json::to_vec(&json!({"capability": token_text, "caller_proof": proof}))`, exactly as the direct target.
4. Sidecar body: `serde_json::to_vec(&json!({"caller": CallerIdentity::anonymous(), "presentation": String::from_utf8(agent_body)?}))` (`SidecarCapabilityPresentRequest`, a8a-2; `CallerIdentity::anonymous()` [V `crates/platform/chio-http-core/src/identity.rs:67-78`]).
5. One `POST` to `base.join("/chio/capabilities/present")`. Status `200` and answer handling as a8a-6 `present` steps 6 and 7. A `403` gives `the sidecar refused the evaluate credential`.

**Sidecar `prove`.**

1. `load_presenter`; `parse_method`.
2. `--request-path`: must start with `/` and not `//`; no `#`; no `..` path segment; no ASCII control or space. Split at the first `?`: the left part is the bound path, byte for byte; the right part goes through `url::form_urlencoded::parse` into the query map, with a8a-6's duplicate-key refusal.
3. Body digest from `--body-file` as a8a-6.
4. `sign_proof`, then one `POST` of `{"caller_proof": "<proof>"}` to `base.join("/chio/proofs/present")`. Status `201` and answer handling as a8a-6 `present_proof`.

The two sidecar paths are constants in `dispatch/capability.rs` unless a8a-2 or a8i-2 export them from `chio_http_core`, in which case those are used [U]. The three `println!` calls stay the only stdout writes.

**Documentation names.**

`chio capability present --sidecar-url <base> --sidecar-evaluate-token-file <path> --token-file <path> --subject-seed-file <path> --replay-authority-file <path>`

`chio capability prove --sidecar-url <base> --sidecar-evaluate-token-file <path> --request-path <path?query> --method <METHOD> [--body-file <path>] --token-file <path> --subject-seed-file <path> --replay-authority-file <path>`

### Part 3: the drivers

Files (each already edited by its a8a-3 card, which deletes the unsigned stand-in and the `verified: true` claim; that deletion is owned there and not repeated here: `a8a-3a` section "Added by the plan steward (2026-12-12)", `a8a-3c` section 3 "Conformance drivers" steps 1 and 3, `a8a-3d` section 3 "Conformance drivers" correction):

- `VM/drivers/typescript/run_scenarios.ts`
- `VM/drivers/k8s/main.go`, `VM/drivers/k8s/driver_test.go`
- `VM/drivers/lambda/src/lib.rs`
- `VM/drivers/dotnet/Program.cs`
- `VM/drivers/jvm/src/main/kotlin/Driver.kt`, `VM/drivers/jvm/src/test/kotlin/DriverTest.kt`
- Each driver's `README.md` in the same folder: one paragraph naming the variables below.

**Operator inputs** (all paths or public values; no secret value is put in an argument):

| Variable | Holds | When absent |
|---|---|---|
| `CHIO_VERDICT_MATRIX_SIDECAR_URL` (or `CHIO_SIDECAR_URL`) | Sidecar base URL | Unchanged: every scenario `unsupported`. |
| `CHIO_SIDECAR_EVALUATE_TOKEN` | The evaluate credential the driver already reads (a8h, "Card gaps" item 3) | a8h's behaviour. |
| `CHIO_VERDICT_MATRIX_ISSUER_SEED_FILE` | Path of the conformance issuer seed | Capability scenarios `unsupported`, reason named (condition c). |
| `CHIO_VERDICT_MATRIX_ISSUE_BIN` | Path of `chio-verdict-matrix-issue` | With the seed variable set: capability scenarios `fail`, diagnostic names the variable. |
| `CHIO_BIN` | Path of `chio` (the name the example helper uses, a8a-3c "Sample subject keys") | Same as above. |
| `CHIO_DPOP_REPLAY_AUTHORITY_FILE` | The sidecar's replay authority descriptor (a8a-6 option's variable) | Same as above. |

A set but unusable input fails, it is not skipped: the same rule the manifest states for a set but unreachable sidecar [V `manifest.toml` comment above `[drivers.jvm-sdk]`].

**Per run**, once, before the first scenario:

1. Seed variable unset: skip steps 2 to 5; every capability-using scenario is `unsupported` with diagnostic `no conformance issuer seed file is configured (CHIO_VERDICT_MATRIX_ISSUER_SEED_FILE is unset)`. No process is started.
2. Create a run directory, mode 0700, in the platform temp folder. It is removed at the end of the run, on success and on failure.
3. Run `issuer-key`. Exit 3: every capability-using scenario is `unsupported` with the printed reason. Exit 0: print `conformance issuer key id: sha256:<hex>` once, on the stream that carries the driver's summary [U per driver], and keep the id.
4. Write `CHIO_SIDECAR_EVALUATE_TOKEN`'s value to `<run dir>/sidecar-evaluate.token` with `O_CREAT | O_EXCL`, mode 0600 (the CLI takes the credential from a file only).
5. Run `new-seed --out <run dir>/subject.seed`, then `chio capability subject-key --subject-seed-file <run dir>/subject.seed`; keep the printed public key. One subject seed per run per driver. The driver never reads the seed file.

**Per scenario** that uses a capability:

1. Run `issue --subject-public-key <key> --scenario-file <path> --out <run dir>/<n>.token`. Exit 3: `unsupported` with the printed reason. A different `issuer_key_id` from the one in step 3: `fail`.
2. `chio capability present --sidecar-url ... --sidecar-evaluate-token-file <run dir>/sidecar-evaluate.token --token-file <run dir>/<n>.token --subject-seed-file <run dir>/subject.seed --replay-authority-file "$CHIO_DPOP_REPLAY_AUTHORITY_FILE"`; stdout is the capability handle.
3. Write `script.input_json` to `<run dir>/<n>.body` when the method is not `GET` or `HEAD` and the input is not empty. `chio capability prove` with the same options plus `--request-path /chio/tools/verdict-matrix/<tool, percent-encoded as the envelope path>`, `--method <method>` and `--body-file` when written; stdout is the proof handle.
4. Send `/chio/evaluate` once with `x-chio-capability: <capability handle>`, envelope `caller_proof_handle: <proof handle>`, `capability_id` set to the issued id, `caller` exactly `{"subject":"anonymous","auth_method":{"method":"anonymous"}}` (the value the CLI sent at presentation), and `body_hash` the real lowercase hex SHA-256 of the body bytes (the TypeScript driver's `"0".repeat(64)` [V `run_scenarios.ts` `scenarioToHttpRequest`] is deleted; a proof binds the real digest, a8i-2). Evaluate timeout at most 30 seconds.
5. Delete `<n>.token` and `<n>.body`.

Every child process is started with an argument vector, never through a shell. A non-zero CLI exit gives `fail` with the CLI's stderr cut to 200 characters; neither handle is written to any diagnostic, log or report. Nothing is retried (a8a-6 rule; a proof handle is single use).

The TypeScript driver's `unsupportedSignedCapability` gate (kept by a8a-3a) is replaced by the flow above; its revoked case is now reported by the issuer's exit 3. The equivalent gates in the k8s, lambda, dotnet and jvm drivers (kept by a8a-3c and a8a-3d) are replaced the same way.

### Docs

- `VM/README.md` and `docs/conformance/verdict-matrix.md` (near line 128 [V], where the sidecar requirement is described): a section "Capability scenarios against a sidecar" that says, in these words or plainer: **Configure the conformance issuer only on a sidecar under test. Never add its public key to `CHIO_TRUSTED_ISSUER_KEY` or `CHIO_TRUSTED_ISSUER_KEYS` of a production deployment: anyone with the seed file can issue capabilities that sidecar accepts.** Then the operator steps: `chio-verdict-matrix-issue new-seed --out <path>`; `issuer-key` to get the hex key; start the sidecar with `CHIO_TRUSTED_ISSUER_KEYS=<hex>`, an evaluate credential and a replay authority file; set the driver variables; clocks within 30 seconds; the report's key id line identifies the issuer. Also: revocation scenarios stay `unsupported` because the harness holds no control credential.
- The `--help` text of `issuer-key` and `issue` carries the same first sentence.
- The workflow's docs check (`verdict-matrix.yml`, the Python step that reads `docs/conformance/verdict-matrix.md`) must still pass; its required string is unchanged.

### CI

`.github/workflows/verdict-matrix.yml` gains one job, `sidecar-capability`, `needs: rust-kernel`, not required at first (the plan steward promotes it after two green runs):

1. Build `chio` and `chio-verdict-matrix-issue` (`cargo build -p chio-cli -p chio-conformance --bins`).
2. `RUN_DIR="$(mktemp -d "$RUNNER_TEMP/vm-sidecar.XXXXXX")"`, `chmod 700`.
3. `chio-verdict-matrix-issue new-seed --out "$RUN_DIR/issuer.seed"`: the fixture seed is generated here, at job start, and nowhere else.
4. Issuer key from `issuer-key`; evaluate credential from `openssl rand -hex 32` into `$RUN_DIR`, mode 0600; replay authority descriptor written the way `CLI/tests/api_protect_dpop_authority_file.rs:50-75` does [U: whether a CLI command writes one].
5. Start `chio start` with `CHIO_TRUSTED_ISSUER_KEYS`, `CHIO_SIDECAR_EVALUATE_TOKEN`, `CHIO_DPOP_REPLAY_AUTHORITY_FILE` and ephemeral receipts [U: exact flags of `chio start`]; wait for `/chio/health`.
6. Run the lambda driver (`cargo test -p chio-verdict-matrix-driver-lambda --quiet`, manifest command [V]) and the TypeScript node-http driver (manifest command [V]) with the driver variables set.
7. Assert from each driver's outcomes: no `fail`; every non-revoked scenario that uses a capability is `pass`; the 8 revoked scenarios are `unsupported` with the revocation reason; the key id line appears once.
8. `if: always()`: stop the sidecar, `rm -rf "$RUN_DIR"`.

No seed file, token or credential is uploaded as an artifact. The k8s, jvm and dotnet drivers run against a sidecar only by operators; their unit tests cover the unsupported paths.

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": a capability is used only as a handle after a presentation with a subject proof; every use needs a fresh proof in sidecar mode (a8i-2: `SubjectProof` is the only verified source there).
- Lead ruling 2026-12-11: no SDK and no driver signs. The CLI (a8a-6 and this card's sidecar target) is the only client-side signer of proofs; the harness binary is the only signer of conformance tokens.
- Lead ruling 2026-12-12, "Conformance issuer": conditions (a) to (d) in section 1; the harness holds no control credential.
- `a8h-sidecar-evaluate-auth.md`: a driver acting as an agent holds at most the evaluate credential. a8h's plan-steward note: a platform token never shares `Authorization` with a Chio credential; the sidecar target therefore refuses the transport bearer.
- House rules: fail closed (an absent issuer is `unsupported`, a misconfigured one is `fail`, never a pass); no fallback to the mint route; no shim.

## 5. Dependencies and overlaps

- Must merge first: the whole of `pq/a8a-joint` (a8a-2 adds `/chio/capabilities/present`; a8a-6 adds the commands; a8a-3a, 3c, 3d delete the stand-ins), and before it `a8h` (evaluate credential, `CHIO_SIDECAR_EVALUATE_TOKEN`) and `a8i-2` (`/chio/proofs/present`, `caller_proof_handle`).
- Shared files:

| File | Also edited by | Note |
|---|---|---|
| `CLI/src/cli/types/capability.rs`, `CLI/src/cli/dispatch/capability.rs`, `CLI/tests/capability_present.rs` | a8a-6 (creates them) | This card adds the sidecar target after a8a-6 has merged. Amendment recorded in `a8a-6-cli-present.md`. |
| `CLI/src/main_tests_parsing.rs` | a8a-6 | New parsing tests only. |
| The five driver files and `driver_test.go`, `DriverTest.kt` | a8a-3a (TypeScript), a8a-3c (k8s, lambda), a8a-3d (dotnet, jvm); a8h (evaluate credential) | This card edits them after those merge. |
| `crates/tooling/chio-conformance/Cargo.toml` | a7e, a7h (`reqwest` features) [U] | One `[[bin]]`, one dependency moved. |
| `VM/src/driver.rs` | none found in `cards/` | Three items moved out, imports added. |
| `.github/workflows/verdict-matrix.yml` | none found in `cards/` | One new job. |

- At the PQ cutover the seed form and `Keypair` change with the rest of the workspace. `new-seed`, `issuer-key` and the key id are defined through `Keypair` and `PublicKey::to_hex`, so they follow without a format decision here. The 64-character figures above are today's Ed25519 sizes and are not checked by the drivers.

## 6. Must not change

- The rust-kernel driver's in-process issuance (`driver.rs:467-470`) and its tuples; the grant mapping's body (moved, not edited).
- `VM/manifest.toml`, the scenario corpus and its hashes, `VM/tests/deployment_shape_smoke.rs`, `VM/tests/verdict_matrix_cross_language.rs`.
- The sidecar and the HTTP authority: no server file. Operators trust the issuer through the existing `CHIO_TRUSTED_ISSUER_KEY(S)` variables.
- a8a-6's direct target: options, routes, output, tests.
- No driver, harness file or CI step holds or names the sidecar control token, and none calls `/v1/capabilities/mint`, `/v1/capabilities/release` or any other control-class route.
- No driver signs a token or a proof.

## 7. Tests

**`crates/tooling/chio-conformance/verdict_matrix/tests/conformance_issuer.rs` (new)**, registered as a `[[test]]` in `crates/tooling/chio-conformance/Cargo.toml`, runs `env!("CARGO_BIN_EXE_chio-verdict-matrix-issue")` in a `tempfile` directory:

| Test | Asserts |
|---|---|
| `issue_reports_unsupported_without_a_seed_file` | Option and variable unset: exit 3, stdout names `CHIO_VERDICT_MATRIX_ISSUER_SEED_FILE`; no out file. |
| `issue_reports_unsupported_for_a_missing_seed_file` | Path that does not exist: exit 3; stdout does not contain the path. |
| `issue_refuses_seed_modes_other_than_0600` | 0400, 0640, 0644, 0700: exit 1, no out file, stdout empty. |
| `issue_refuses_a_symlinked_seed_file` | Exit 1. |
| `issue_refuses_a_malformed_seed_without_echoing_it` | 63 hex characters and non-UTF-8: exit 1; stderr does not contain the bytes. |
| `issued_token_holds_only_the_scenario_labels` | For each of the nine corpus label sets: `scope.grants == scope_from_labels(labels)`, `resource_grants` and `prompt_grants` empty, `delegation_chain` empty, no budget; every grant on `verdict-matrix`, `[Invoke]`, no constraints, every `max_*` and `dpop_required` `None`. |
| `issued_token_lives_120_seconds` | `expires_at - issued_at == 120`; `issued_at` within one second of `now - 30`. |
| `issued_token_verifies_under_the_issuer_and_names_the_subject` | Signature verifies; `issuer` is the seed's key; `subject` is the argument. |
| `issue_refuses_a_subject_equal_to_the_issuer` | Exit 1. |
| `issue_reports_unsupported_for_a_revoked_scenario` | Exit 3 with the revocation reason; no out file. |
| `issue_refuses_an_unknown_label` | Exit 1. |
| `issue_refuses_an_existing_out_file` | Exit 1; file unchanged. |
| `issue_output_names_the_key_id_and_never_the_seed_or_token` | Stdout parses as the one object; neither stream contains the seed or the token signature. |
| `two_issues_give_different_capability_ids` | Same scenario twice: ids differ. |
| `every_corpus_scenario_is_issuable_or_revoked` | All 72 scenario files: exit 0, or exit 3 only for the 8 revoked ones. |
| `new_seed_writes_mode_0600_and_refuses_an_existing_path` | Mode is exactly 0600; second run exit 1. |
| `issuer_key_prints_the_key_and_its_id` | `issuer_key_id == issuance::issuer_key_id(key)`. |

**`CLI/src/main_tests_parsing.rs`** (add):

- `capability_present_needs_exactly_one_target`: neither `--url` nor `--sidecar-url`, and both, are parse errors.
- `capability_sidecar_target_needs_the_evaluate_token_file`
- `capability_evaluate_token_file_needs_the_sidecar_target`
- `capability_sidecar_target_refuses_the_transport_bearer`: `--sidecar-url` with `--transport-bearer-file` is a parse error.
- `capability_evaluate_token_has_no_value_or_environment_form`: `--sidecar-evaluate-token <v>` is a parse error; with `CHIO_SIDECAR_EVALUATE_TOKEN` set and no file option, a sidecar target fails to parse.
- `capability_prove_sidecar_target_needs_a_request_path`

**`CLI/tests/capability_present.rs`** (add, wiremock):

| Test | Asserts |
|---|---|
| `sidecar_present_posts_the_wrapped_presentation_once` | One `POST /chio/capabilities/present`; body `caller` equals `CallerIdentity::anonymous()`; `presentation` decodes to `{"capability","caller_proof"}` with `capability` equal to the token text; `Authorization: Bearer <file value>`; no request to `/v1/`. |
| `sidecar_present_proof_binds_the_application_presentation_path` | `action_hash` equals `http_proof_action_hash` for `POST /v1/capabilities/present` and the token digest. |
| `sidecar_prove_binds_the_request_path_query_and_body` | `--request-path '/chio/tools/verdict-matrix/files.write?a=1'` with a body file: one `POST /chio/proofs/present`; binding matches. |
| `sidecar_prove_refuses_bad_request_paths` | `files.read`, `//host/x`, `/a/../b`, `/a#f`, `/a b`: no request. |
| `sidecar_target_refuses_both_credentials_before_reading_files` | `load_target` unit test with both paths pointing at missing files: the error is the both-credentials error, not a missing-file error. |
| `sidecar_evaluate_token_file_is_checked_locally` | Empty, two lines, 513 bytes, a space inside, mode 0644: exit non-zero, no request. |
| `sidecar_evaluate_token_never_appears_in_output` | Success, a `403` whose body echoes the value, a transport error: value in neither stream. |
| `sidecar_refusal_is_not_retried` | `401`, `403`, `503`: one request each, stdout empty. |
| `sidecar_url_with_a_path_or_query_is_refused` | No request. |
| `sidecar_target_sends_no_other_authorization` | Exactly one `Authorization` header per request. |

**`CLI/tests/capability_present_sidecar_e2e.rs` (new).** Starts the listener as a8a-6's e2e test does, with `CHIO_SIDECAR_EVALUATE_TOKEN` and `CHIO_TRUSTED_ISSUER_KEYS` set to a test issuer that is not the listener's own seed:

- `sidecar_handles_authorize_one_evaluation`: `present`, `prove`, then `POST /chio/evaluate` with the evaluate credential, `x-chio-capability` and `caller_proof_handle`: verdict allow.
- `token_from_an_issuer_not_in_trusted_issuer_keys_is_refused`: `present` exits non-zero, stdout empty.
- `sidecar_refuses_presentation_with_the_wrong_evaluate_credential`: exit non-zero.

**Drivers.** `driver_test.go` and `DriverTest.kt` (and the TypeScript and lambda test files [U: which]) add:

- `capability_scenarios_are_unsupported_without_an_issuer_seed`: diagnostic names `CHIO_VERDICT_MATRIX_ISSUER_SEED_FILE`; no child process started.
- `revoked_scenarios_report_the_issuer_reason`: a fake issue binary exiting 3 gives `unsupported` with its reason.
- `missing_cli_with_an_issuer_seed_is_a_failure`: seed variable set, `CHIO_BIN` unset: `fail`, diagnostic names `CHIO_BIN`.
- `run_directory_is_removed`: after a run, the directory does not exist.

## 8. Acceptance evidence

```
cargo test -p chio-conformance --test conformance_issuer
cargo test -p chio-conformance --test verdict_matrix_rust_driver --quiet
cargo test -p chio-conformance --test deployment_shape_smoke --quiet
cargo test -p chio-cli --bins capability_
cargo test -p chio-cli --test capability_present
cargo test -p chio-cli --test capability_present_e2e
cargo test -p chio-cli --test capability_present_sidecar_e2e
(cd crates/tooling/chio-conformance/verdict_matrix/drivers/k8s && go test ./... -count=1)
(cd crates/tooling/chio-conformance/verdict_matrix/drivers/jvm && ./gradlew --quiet test)
(cd crates/tooling/chio-conformance/verdict_matrix/drivers/dotnet && dotnet test --nologo --verbosity quiet)
cargo test -p chio-verdict-matrix-driver-lambda --quiet
```

Each exits 0. The `sidecar-capability` CI job is green on the branch, and its log shows the key id line once per driver and 8 `unsupported` revoked scenarios per driver.

Must print nothing (no control credential, no mint, no network in the issuer):

```
git grep -n -i -E 'control.?token|CONTROL_TOKEN|capabilities/(mint|release)' -- crates/tooling/chio-conformance/src/bin/chio_verdict_matrix_issue.rs crates/tooling/chio-conformance/verdict_matrix/src/issuance.rs crates/tooling/chio-conformance/verdict_matrix/drivers .github/workflows/verdict-matrix.yml
git grep -n -E 'reqwest|ureq|TcpStream|tiny_http' -- crates/tooling/chio-conformance/src/bin/chio_verdict_matrix_issue.rs crates/tooling/chio-conformance/verdict_matrix/src/issuance.rs
```

Must print nothing (no committed seed):

```
git ls-files -- crates/tooling/chio-conformance .github | grep -E '\.seed$'
```

Must print nothing (no shell in the drivers' child processes, no CLI credential value option, no em dash):

```
git grep -n -E 'shell: *true|exec\.Command\("(sh|bash)"|/bin/sh' -- crates/tooling/chio-conformance/verdict_matrix/drivers
git grep -n -E 'long = "sidecar-evaluate-token"|env *= *"CHIO_SIDECAR_EVALUATE' -- crates/products/chio-cli/src/cli/types/capability.rs
git grep -n "$(printf '\342\200\224')" -- crates/tooling/chio-conformance/src/bin/chio_verdict_matrix_issue.rs crates/tooling/chio-conformance/verdict_matrix/src/issuance.rs crates/tooling/chio-conformance/verdict_matrix/tests/conformance_issuer.rs crates/products/chio-cli/src/cli/dispatch/capability.rs crates/products/chio-cli/src/cli/types/capability.rs
```

Must print exactly three lines (unchanged from a8a-6):

```
git grep -n 'println!' -- crates/products/chio-cli/src/cli/dispatch/capability.rs
```

## 9. Unverified

Items that could block implementation:

- **Sidecar present answer.** That `POST /chio/capabilities/present` answers `200` with the same `{"handle","capability_id","expires_at"}` body as the direct route is read from a8a-2 ("answer with the status table of card 1"), not from code; neither route is on `main`.
- **Handle binding and the envelope caller.** a8a-2 lists `sidecar_present_binds_handle_to_envelope_caller` and `sidecar_evaluate_denies_handle_for_a_different_caller`. This card makes the CLI and the drivers send the identical anonymous caller, which satisfies either reading. If the merged a8a-2 needs a caller label the CLI cannot know, the sidecar target needs a `--caller-subject` option; stop and ask the plan steward.
- **Replay authority for CI.** The CI job and the sidecar e2e test need a replay authority descriptor the sidecar accepts. a8a-6's e2e test takes it from `tests/api_protect_dpop_authority_file.rs:50-75` [cited by a8a-6, not read here]. The config comment says the domain must be "already activated in the durable admission authority" [V `crates/products/chio-api-protect/src/proxy/config.rs:51-53`]; whether that works with ephemeral receipts was not read.
- **`chio start` flags** for ephemeral receipts and the listen address, and whether it reads `CHIO_SIDECAR_EVALUATE_TOKEN` after a8h (a8h names `runtime.rs` lines 506-510 and 611-615, which are inside `cmd_api_protect` and `cmd_start` [V function starts at `runtime.rs:468, 573`]).
- **Evaluate timeout caps.** The 90-second forward window assumes each driver can cap its evaluate call at 30 seconds. Where each driver sets its HTTP timeout was not read; the TypeScript driver uses 5000 ms by default [V `run_scenarios.ts` `scenarioTimeout`], and no scenario sets `timeout_ms` [V, `git grep -c timeout_ms` in `verdict_matrix/scenarios` prints nothing].
- **Body hash in the four non-TypeScript drivers.** Whether they send a placeholder `body_hash` like the TypeScript driver was not read; each must send the real digest or the proof does not match.

Other unverified points:

- Whether `CapabilityTokenBody` has fields beyond the nine the cross-language test sets.
- Whether `chio-conformance` binaries use `clap`; the binary follows the crate's existing style.
- Where each driver writes its summary, for the key id line.
- Which test file the TypeScript driver and the lambda driver use for unit tests.
- Whether a8a-2 or a8i-2 export path constants for the two `/chio/` routes.
- Require `cargo tree --locked -p chio-conformance -e normal,build` to succeed without a control-plane dependency. Run custody and issuer refusal tests for over-limit input, nonregular files, symlink, extra hard link, wrong ownership or mode and identity drift during read. Verify zeroizing buffers and fixed redacted errors. The lower-layer reader must retain the existing platform-specific checks.
- Whether `Keypair::generate()` is the right nonce source for capability ids, or the crate has a plainer CSPRNG helper.

## Steward read (2026-12-12)

Read by the plan steward: section 1 (with the conditions table), section 2, the issuer binary's commands and exit codes, the driver flow, the docs paragraph and the CI job. Accepted. All four lead conditions are met in the card. The 120-second token, backdated 30 seconds because `validate_time` allows no skew, is the right minimum. The 8 revoked scenarios staying `unsupported` is accepted: revocation needs the control credential, which the ruling keeps out of the harness. Item 6 in section 9 (a placeholder `body_hash` in a driver) fails closed: a proof over the wrong digest makes the scenario `fail` in the CI job, so it cannot pass silently. The worker fixes each driver to send the real digest. Released after the joint merge, alone.
