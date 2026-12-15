# A8h-2: deploy templates and samples supply the sidecar credentials from files

## 1. Goal

After `a8h-sidecar-evaluate-auth.md`, a sidecar with no evaluate credential refuses every evaluate-class route, so a template or sample that starts a sidecar next to an application must give both of them the credential. On this branch the sidecar can read each of its two credentials from a file, every deployment template under `deploy` mounts them as secret files, and one sample is brought up end to end with an allowed call and two refused calls. No credential value is in an image layer, a command-line argument or a committed file, and no SDK reads a credential from the environment or from a file by itself.

## 2. Branch

`pq/a8h-2`, from `main`, started after `pq/a8h` (PR #2069) has merged. Phase A; it does not depend on ML-DSA.

## 3. Files and crates

Paths were checked on arc `origin/main` at `2949907fc5` and on `origin/pq/a8h` at `67edcfdd41`. Line numbers are from `origin/pq/a8h`. Re-check each one on `main` after a8h merges.

### The rules every file in this card follows

1. **Generation.** Each credential is 32 random bytes written as 64 hex characters, made by the operator at provisioning time (`openssl rand -hex 32`) or by a run script at start (`python3 -c 'import secrets; print(secrets.token_hex(32))'`, the form the a8h smoke scripts use). The two values are made separately and differ; a sidecar given equal values refuses to start (a8h).
2. **Storage.** A deployment template keeps each credential in the platform's secret store as its own secret and mounts it read-only as a one-line file. A value is never in an image layer, never the value of a command-line argument, never committed. A path to the file may be an argument.
3. **Delivery to the sidecar.** `--sidecar-evaluate-token-file <path>` and `--sidecar-control-token-file <path>` (added below).
4. **Delivery to the application.** The same evaluate secret is mounted read-only in the application container. The application's own start-up code reads the file and passes the value to the SDK option a8h added (`sidecarEvaluateToken`, `sidecar_evaluate_token`, `WithSidecarEvaluateToken`, `SidecarEvaluateToken`, `sidecar_evaluate_token`). The control secret is mounted in the sidecar container only.
5. **No library reads it.** No SDK package reads `CHIO_SIDECAR_EVALUATE_TOKEN`, `CHIO_SIDECAR_EVALUATE_TOKEN_FILE` or the file. `CHIO_SIDECAR_EVALUATE_TOKEN_FILE` is a path that a template sets for the application's own code; it is a convention of the samples and no library knows it.
6. **Local run scripts** generate both values at each run, write each to a file with mode `0600` under the run's state folder (already ignored: `.artifacts/`), and pass paths. Nothing is echoed or logged.

### `chio-cli` (`crates/products/chio-cli`)

The sidecar reads its credentials only from `CHIO_SIDECAR_CONTROL_TOKEN` (fallback `CHIO_API_PROTECT_CONTROL_TOKEN`) and `CHIO_SIDECAR_EVALUATE_TOKEN` today (`src/cli/runtime.rs:506-514` and `616-624`). Add a file source.

**`src/cli/types/runtime.rs`**, `ApiCommands::Protect` (enum at line 934), and **`src/cli/types.rs`**, `Commands::Start` (variant near line 984). Add to both, after `allow_ephemeral_receipts`:

```rust
/// File holding the sidecar evaluate credential on one line. The value is
/// never accepted as an argument. Refused together with
/// CHIO_SIDECAR_EVALUATE_TOKEN.
#[arg(long = "sidecar-evaluate-token-file", value_name = "PATH")]
sidecar_evaluate_token_file: Option<PathBuf>,

/// File holding the sidecar control token on one line. The value is never
/// accepted as an argument. Refused together with CHIO_SIDECAR_CONTROL_TOKEN
/// or CHIO_API_PROTECT_CONTROL_TOKEN.
#[arg(long = "sidecar-control-token-file", value_name = "PATH")]
sidecar_control_token_file: Option<PathBuf>,
```

**`src/cli/dispatch/api_mcp.rs`** (`ApiCommands::Protect` arm, lines 17-45) and **`src/cli/dispatch/mod.rs`** (`Commands::Start` arm, lines 417-431): destructure the two fields and pass them on.

**`src/cli/runtime.rs`.** `cmd_api_protect` (line 468) and `cmd_start` (line 578) each gain two trailing parameters, `sidecar_evaluate_token_file: Option<&Path>` and `sidecar_control_token_file: Option<&Path>`. Add:

```rust
/// Resolves one sidecar credential from at most one source.
/// `class` is "control" or "evaluate" and appears in error text.
fn resolve_sidecar_credential(
    class: &'static str,
    env_value: Option<String>,
    file: Option<&Path>,
) -> Result<Option<String>, CliError>;
```

- `env_value` is what the existing code computes (trimmed, empty treated as absent). Neither source: `Ok(None)`. Environment only: `Ok(Some(value))`, as today.
- Both sources: an error, "sidecar {class} credential is configured both in the environment and with a file; use one". The sidecar does not start.
- File only: read with `crate::cli::input::read_regular(path, 1024)` (`src/cli/input.rs:82`; a regular file within the size bound). The content must be UTF-8. Remove one trailing `\n` or `\r\n`. Refuse the result if it is empty or contains any whitespace or control character. There is no other trimming.
- Every error names the class and the path and never contains any part of the value. Build the error the way `require_durable_or_ephemeral_optin` (`runtime.rs:318`) builds its refusal.
- Call it for both credentials in both functions, in place of using the environment values directly, before `ProtectConfig` is built. The checks a8h added (alphabet, 512 bytes, the two values differ) run afterwards unchanged, in `chio-api-protect`.
- `cmd_start` with `--print-config` prints `export CHIO_SIDECAR_URL=...` (line 678). Add one comment line after it saying that the agent runtime must also be given the evaluate credential and where the operator put it (the file path when the option was used). Never print a credential value.

**`src/main_tests_parsing.rs`**: the `ApiCommands::Protect { .. }` pattern at line 57 names the fields; add the two new ones.

**`README.md`** of the crate, where `api protect` and `start` are described: the two options, the one-source rule, the one-line file form.

No new `.rs` file and no dependency change, so `Cargo.lock` and the proof-coverage file list do not change.

### Deployment templates (`deploy`)

**`deploy/cloud-run/service.yaml`.** After a8h, both containers get `CHIO_SIDECAR_EVALUATE_TOKEN` from `secretKeyRef` and the sidecar gets `CHIO_SIDECAR_CONTROL_TOKEN` the same way.

- Remove those three `env` entries.
- Add two secret volumes built like `chio-authority-seed`: `chio-sidecar-evaluate-token` and `chio-sidecar-control-token`, each with `items: [{key: latest, path: token}]`.
- `chio-sidecar` container: mount them at `/etc/chio/evaluate` and `/etc/chio/control`; append to `args` `--sidecar-evaluate-token-file`, `/etc/chio/evaluate/token`, `--sidecar-control-token-file`, `/etc/chio/control/token`.
- `app` container: mount `chio-sidecar-evaluate-token` at `/etc/chio/evaluate`; add `env` `CHIO_SIDECAR_EVALUATE_TOKEN_FILE=/etc/chio/evaluate/token` with a comment that the application's own code reads the file and passes the value to the SDK option, and that no SDK reads this variable.
- Header comment (placeholders, lines 9 onward): both secrets are created in Secret Manager first, with different values; the service account needs access to both.
- Platform identity (ruled 2026-12-12). In this manifest the sidecar is the only container with a `containerPort`, so it is the ingress container: every route on its listener is reachable through the platform front end. The application reaches it over `localhost`, which does not pass the front end. Add a comment block, and the same text in `deploy/README.md`, that says:
  - When the service requires IAM invocation, a caller outside the instance that must also send a Chio credential (the metrics scraper with the control token is the one this file names) sends the platform identity token in `X-Serverless-Authorization: Bearer <ID token>` and the Chio credential in `Authorization`.
  - The rule, quoted from the Cloud Run service-to-service authentication page: "If you provide both headers, only the `X-Serverless-Authorization` header is checked."
  - The equivalents on Azure and AWS were not checked.
  - A platform identity token sent in `Authorization` to a route that requires a Chio credential is refused like any other wrong bearer.
- The existing `/metrics` comment (lines 41-52) keeps its meaning; change "the control token wired below" to name the file.

**`deploy/azure/container-app.bicep`.** It wires neither credential today (a8h worker gap 5).

- Add parameters `chioSidecarEvaluateTokenSecretUri` and `chioSidecarControlTokenSecretUri` (`string`, with `@description`), like `chioAuthoritySeedSecretUri` (line 43).
- Add two entries to `configuration.secrets` (line 76 onward), `chio-sidecar-evaluate-token` and `chio-sidecar-control-token`, each with `keyVaultUrl` and `identity: userAssignedIdentityId`.
- Add two volumes with `storageType: 'Secret'`, built like `chio-authority-seed` (lines 211-219), each with one secret at `path: 'token'`.
- `chio-sidecar` container: mount both (`/etc/chio/evaluate`, `/etc/chio/control`) and append the four `args` elements as for Cloud Run.
- `app` container: mount the evaluate volume at `/etc/chio/evaluate`; add `env` `CHIO_SIDECAR_EVALUATE_TOKEN_FILE`.
- Header comment: the two Key Vault secrets and that the values must differ. The ingress block (`external: true`, `targetPort: 9090`, lines 69-74) gets the same "the sidecar is the ingress container" comment as Cloud Run, without any claim about Azure platform authentication.

**`deploy/ecs/task-definition.json`.** After a8h both containers receive the credentials through the task-definition `secrets` list, which injects them as environment variables from Secrets Manager (app: line 26 onward; sidecar: after `environment`). This file stays in that form (ruled 2026-12-12): it is the one documented exception to the mounted-file rule, because the task definition's `secrets` list injects into the environment. That ECS has no way to mount a Secrets Manager secret as a file is unverified against AWS documentation, and `deploy/README.md` says so in those words. No EFS access point is added for the credentials. JSON carries no comments, so the explanation goes in `deploy/README.md`.

**`deploy/README.md`.** "Required secrets" (line 36 onward) lists only the signing seed. Add the two sidecar credentials: how to generate them, that they are separate secrets with different values, which container mounts which, the two sidecar options, `CHIO_SIDECAR_EVALUATE_TOKEN_FILE` as a path for application code, the sentence "no Chio SDK reads the credential from the environment or from a file; the application passes it in", the ECS form, and the ingress note (the sidecar's `/chio` and `/v1` routes are reachable wherever its port is published; do not publish them more widely than the protected API needs). Add the two secrets to the placeholder table (line 26).

**`docs/protocols/CLOUD-SIDECAR-INTEGRATION.md`.** Section 6.2 (line 372 onward) says the binary "is configured with CLI flags, not environment variables" and lists five flags. Add the two file options to the table and one sentence on the two environment variables as the other source. The manifest excerpts above it (they set `CHIO_SIDECAR_URL` at lines 87, 161, 186, 243 and 302) mirror the templates: give each the same credential lines as its template.

### Samples and run scripts (`examples`)

**`examples/internet-of-agents-incident-network/scenario/lib.sh`.** Not in this card. It starts two sidecars and the coordinator with no credential on `origin/pq/a8h` at `67edcfdd41`; the fix lands in a8h itself (PR #2069), so `main` never has the six scenario scripts denying every call. a8h owns the file.

**`examples/hello-express`** (the end-to-end sample).

- `smoke.sh`: keep the two generated values (lines 24-25) but write each to a `0600` file under `${STATE_DIR}`; start the sidecar with the two file options and without the two `export` lines (61-62); give the app `CHIO_SIDECAR_EVALUATE_TOKEN_FILE` (path) in place of line 55. After the existing assertions add three checks and print one line for each:
  - the governed call the script already makes through the app returns its expected success: `evaluate-credential: allowed`
  - `POST ${SIDECAR_URL}/chio/evaluate` with body `{}` and no `Authorization` returns `403` and a body containing `chio_sidecar_evaluate_forbidden`: `evaluate-credential: refused without credential`
  - the same request with `Authorization: Bearer <control token>` returns `403` and the same code: `evaluate-credential: refused with control token`
  
  The `curl` calls read the token with `-H @file` style input or a here-string; the value is not on a command line that the script echoes, and `set -x` is not used.
- `server.mjs`: where a8h reads `process.env["CHIO_SIDECAR_EVALUATE_TOKEN"]`, read the file named by `process.env["CHIO_SIDECAR_EVALUATE_TOKEN_FILE"]` instead (`readFileSync`, remove one trailing newline) and pass it as `sidecarEvaluateToken`. An unset variable passes `undefined`, so the middleware fails closed as a8h specifies.
- `ARCHITECTURE.md`: the a8h paragraph on the two credentials names the file form.

**`examples/README.md`.** One short "Sidecar credentials" paragraph with the six rules and a pointer to `hello-express` as the file-form sample.

**Checked, no change.** These start `chio api protect` only as a reverse proxy; a search of each folder for `/chio/evaluate`, `/chio/verify`, `/v1/evaluate`, `receipts/verify`, `approvals/submit`, `ChioClient(` and the SDK option names found no evaluate-class caller:

- `examples/hello-openapi-sidecar` (`smoke.sh:60-63`)
- `examples/agent-commerce-network` (`buyer/run-sidecar.sh:23-35`, `smoke.sh:78-81`)
- `examples/internet-of-agents-web3-network` (`scenario/lib.sh:144-160`)

The other nine `hello-*` samples were wired by a8h with per-run values exported to the two processes. They are not changed here (section 10, ruling 3).

### SDK folders (`sdks`)

**`sdks/python/chio-sdk-python/README.md`.** The quick start (lines 29-40) builds `ChioClient()` with no credential and then calls `evaluate_tool_call_advisory`, which fails before any request after a8h. Show the application reading the evaluate credential from a file and passing `evaluate_token=`. Lines 96-101 show the operator-side client with `control_token=os.environ[...]`: add one sentence that this runs in the trusted operator process, never in the agent.

**Checked, no change.**

- `sdks/k8s/controller/config/manager/manager.yaml` (lines 52-59) gives the controller the control token from a Kubernetes secret. The controller calls only `/v1/capabilities/mint`, `/v1/capabilities/release` and `/v1/receipts` (`internal/chio/client.go:55-76`), all control class. It needs no evaluate credential.
- `sdks/lambda`: the Lambda extension is its own evaluator, not the `chio-api-protect` sidecar.
- The SDK READMEs a8h already edited.

### Docs (`docs`)

- `docs/security/sidecar-control-authority.md` (a8h added the credential table at line 13): add a column or a sentence for the file options and the one-source rule.
- `docs/start-here/OVERVIEW.md` lines 305-308: the Hermes quick start exports `CHIO_SIDECAR_URL` and `CHIO_CAPABILITY_ID` only. After a8h the plugin's runtime needs the evaluate credential (`sdks/python/chio-hermes/src/chio_hermes/runtime.py:119`). Add `export CHIO_SIDECAR_EVALUATE_TOKEN="$(cat <path to the evaluate credential file>)"` with one sentence that the value is the sidecar's evaluate credential and never the control token.

**The one place a Chio package reads the credential from the environment (ruled 2026-12-12).** `chio-hermes` is a Hermes plugin. Its entry point `build_runtime_handle()` (`sdks/python/chio-hermes/src/chio_hermes/runtime.py`, from line 86) takes no parameters and builds its whole configuration from the process environment: `CHIO_SIDECAR_URL`, `CHIO_CAPABILITY_ID`, `CHIO_WORKSPACE_ROOT`, `CHIO_POLICY_FILE` and, after a8h, `CHIO_SIDECAR_EVALUATE_TOKEN` (line 119). There is no host application code that could pass an option, so the environment is the application boundary here and the read stays. `sdks/python/chio-hermes/README.md` gains one sentence saying this is the only Chio package that reads the credential itself, and why. That README edit is the only file this card touches under `sdks/python/chio-hermes`.

## 4. Plan corrections that apply

- Ruling of 2026-12-11 (a8h): two credentials; one class per route; an unconfigured class refuses; the values differ or the sidecar does not start; neither is logged; the control token is never given to agent-side SDKs; an SDK option has no default and no environment fallback.
- Lead instruction for this card: a credential is stored in a mounted secret file, never an image layer, a command-line argument or a committed value; no library reads it from the environment on its own; one sample is brought up end to end with an allowed and a refused call.
- House rules: fail closed (two sources for one credential is an error, not a precedence order); no em dashes.

## 5. Dependencies and overlaps

- `a8h-sidecar-evaluate-auth.md` must merge first. This card edits files a8h edited: `runtime.rs`, the Cloud Run manifest, `examples/hello-express/*`, `docs/security/sidecar-control-authority.md`.
- `a8a-2-capability-by-reference-sidecar.md` and `a8a-6-cli-present.md` also edit `chio-cli` (`types.rs`, `dispatch/mod.rs`, `main_tests_parsing.rs`). This card merges before the `pq/a8a-joint` branch; that branch rebases.
- `a8g-execution-nonce-by-reference.md` edits `chio-api-protect` only. No shared file.
- `examples/internet-of-agents-incident-network/scenario/lib.sh` is a8h's (the fix was folded into PR #2069). This card does not edit it.
- a8n (`a8n-shared-handle-store`, not yet written) edits `deploy/cloud-run/service.yaml` and `deploy/azure/container-app.bicep` to pin exactly one sidecar replica and declare it to the sidecar, which refuses more than one declared replica until the shared handle store exists. Both templates already pin one replica (`maxScale: "1"`, `maxReplicas: 1`); this card does not touch the scaling lines. Whichever of the two cards merges second rebases.
- No other card owns `deploy/azure/container-app.bicep` or `deploy/README.md`.

## 6. Must not change

- `chio-api-protect`: no edit. The route map, the gate, the validation and the error bodies are a8h's.
- The environment variables `CHIO_SIDECAR_CONTROL_TOKEN`, `CHIO_API_PROTECT_CONTROL_TOKEN` and `CHIO_SIDECAR_EVALUATE_TOKEN` keep working as the other source.
- No SDK source file under `sdks`. In particular no SDK gains a file or environment reader. `chio-hermes` keeps its environment read (section 3).
- `deploy/docker/Dockerfile.sidecar` and `deploy/sidecar/Dockerfile`: no credential, no `ENV` or `ARG` naming one. They name none today.
- The seed delivery, the probes, the receipt-store arguments and the scaling settings in each template.
- `/chio/live` and `/chio/health` stay uncredentialed, so the probes in every template keep working.
- The application container never receives the control token, in any template or sample.
- Credentials of other services that appear in the same scripts (`--auth-token`, `--admin-token`, `--control-token`, `CHIO_SERVICE_TOKEN`).

## 7. Tests

In `crates/products/chio-cli/src/cli/runtime.rs`, a new inline `#[cfg(test)] mod sidecar_credential_source_tests` (no new file):

- `no_source_resolves_to_none`
- `environment_only_resolves_to_the_environment_value`
- `file_only_resolves_to_the_file_value`
- `file_with_one_trailing_newline_is_accepted`
- `file_with_crlf_ending_is_accepted`
- `empty_file_is_refused`
- `file_with_two_lines_is_refused`
- `file_with_inner_or_leading_whitespace_is_refused`
- `file_over_the_size_bound_is_refused`
- `non_regular_file_is_refused` (a directory path)
- `missing_file_is_refused`
- `environment_and_file_together_are_refused`
- `error_text_names_the_class_and_path_and_never_the_value`

In `crates/products/chio-cli/src/main_tests_parsing.rs`:

- `api_protect_parses_sidecar_token_file_options`
- `start_parses_sidecar_token_file_options`
- `api_protect_has_no_option_that_takes_a_token_value` (parsing `--sidecar-evaluate-token <value>` and `--sidecar-control-token <value>` fails)

No test is deleted.

## 8. Acceptance evidence

```
cargo check -p chio-cli --all-targets
cargo test -p chio-cli sidecar_credential_source_tests
cargo test -p chio-cli sidecar_token_file
cargo clippy -p chio-cli --all-targets -- -D warnings
```
Exit 0; tests print `test result: ok` with 0 failed.

```
python3 -c "import json,sys; json.load(open('deploy/ecs/task-definition.json'))"
python3 -c "import yaml,sys; yaml.safe_load(open('deploy/cloud-run/service.yaml'))"
bash -n examples/hello-express/smoke.sh
```
Each exits 0.

```
git grep -n -E 'name: *.?CHIO_SIDECAR_(EVALUATE|CONTROL)_TOKEN.?$' -- deploy/cloud-run deploy/azure
git grep -n -i -E '(EVALUATE|CONTROL)_TOKEN' -- deploy/docker/Dockerfile.sidecar deploy/sidecar/Dockerfile
git grep -n -E 'CHIO_SIDECAR_EVALUATE_TOKEN(_FILE)?' -- sdks/typescript/packages/node-http/src sdks/go/chio-go-http sdks/python/chio-sdk-python/src sdks/python/chio-asgi/src sdks/python/chio-django/src sdks/dotnet/ChioMiddleware/src sdks/jvm/chio-sdk-jvm/src/main sdks/jvm/chio-spring-boot/src/main sdks/cpp
```
Each prints nothing. The last one shows that no middleware SDK reads the variable; if it prints a line that a8h added, stop and report it.

```
git grep -c 'sidecar-evaluate-token-file' -- deploy/cloud-run/service.yaml deploy/azure/container-app.bicep examples/hello-express/smoke.sh
git grep -c 'sidecar-control-token-file' -- deploy/cloud-run/service.yaml deploy/azure/container-app.bicep examples/hello-express/smoke.sh
```
Each prints a count of at least 1 for every file named.

End to end, on the lane:

```
examples/hello-express/smoke.sh
```
Exits 0 and its output contains these three lines:

```
evaluate-credential: allowed
evaluate-credential: refused without credential
evaluate-credential: refused with control token
```

```
grep -r -l -E '[0-9a-f]{64}' examples/hello-express/.artifacts/*/logs
```
Prints nothing: neither credential is in the sidecar or application log of the run. (If a log holds another 64-hex value such as a key id or a digest, the worker replaces this check with one that searches for the two generated values read from the state folder.)

## 9. Unverified

Not read:

- The bodies of `examples/hello-express/server.mjs`, `run.sh` and the rest of `smoke.sh` past line 80. The allowed-call check is described against "the governed call the script already makes"; which call that is was not read.
- `deploy/SIDECAR_BUILD_GUIDE.md` beyond a search (it passes `--auth-token` and `--admin-token` values as arguments to `mcp serve-http` at lines 77-78; those are other credentials and out of scope here, but they are argument values).
- `deploy/cognition-market`, `deploy/compose`, `deploy/reference-runtime`, `deploy/docker/chio-trust-serve.sh`: the search for `CHIO_SIDECAR`, `api protect` and the SDK option names found nothing in them, so they were not opened.
- The manifest excerpts in `docs/protocols/CLOUD-SIDECAR-INTEGRATION.md` (only the lines naming `CHIO_SIDECAR_URL` and section 6.2 were read).
- `docs/protocols/K8S-JOBS-INTEGRATION.md` lines 246-266 show a mutated pod with a worker that has `CHIO_SIDECAR_URL` and an injected sidecar container. Whether the webhook in `sdks/k8s` injects such a sidecar, and how its worker would get an evaluate credential, was not read. Not in this card.
- The other files under `docs` that mention the sidecar (about 45, mostly research notes, plans and reviews under `docs/research`, `docs/superpowers`, `docs/reviews`, `docs/architecture`) and the seven `docs/protocols/*-INTEGRATION.md` pages for Python adapters. They describe designs and were not opened.
- `sdks/python/chio-autogen` and `sdks/python/chio-langgraph` take an injected `chio_client` and a `sidecar_url` and have no evaluate-credential option; neither is in a8h's list of adapters with a documented and tested way to supply the credential. Ruled fine as they are (the caller injects a client that already holds the credential); not in this card.
- The SDK READMEs a8h edited were not re-read for the "no environment read" sentence.
- `examples/EXAMPLE_SURFACE_MATRIX.md`, `examples/_shared/hello-http-common.sh`.

Not checked:

- Whether the build lane has Node, `npm` dependencies and `python3` with `yaml` for the commands in section 8, and whether `az bicep build` is available. The Bicep file has no acceptance command for that reason; the worker states in the PR that it was not compiled.
- Cloud Run and Azure Container Apps mount a secret volume into more than one container of the same revision: assumed from the existing seed volume, not from the platforms' documentation.
- The default file mode of a mounted secret on each platform, and whether the application user can read it.
- That ECS cannot mount a Secrets Manager secret as a file. This is the reason the ECS template keeps the environment form; it was not checked against AWS documentation.
- Cloud Run's alternate header was checked against its documentation (the service-to-service authentication page): `X-Serverless-Authorization: Bearer ID_TOKEN` is accepted, and when both headers are present only that one is checked. The page does not state that `Authorization` then reaches the container unchanged.
- The `CliError` constructor to use, and the exact shape of the `Commands::Start` and `ApiCommands::Protect` field lists beyond the lines quoted.

## 10. Rulings (2026-12-12)

Every question this card raised is ruled; none is open.

1. **Hermes** keeps its environment read: its entry point takes its whole configuration from the environment, so it is an application boundary. Named in section 3 as the one place.
2. **ECS** keeps Secrets Manager injection into the environment as a documented exception, marked unverified against AWS documentation. No EFS access point.
3. **The other nine `hello-*` samples** keep a8h's form.
4. **The sidecar's environment variables stay** beside the file options. Both sources for one credential refuses to start.
5. **Cloud Run with IAM invocation required:** the platform token goes in `X-Serverless-Authorization`, the Chio credential in `Authorization`. Azure and AWS equivalents are a docs TODO, stated as not checked.
6. **`scenario/lib.sh`** is fixed in a8h, not here.
