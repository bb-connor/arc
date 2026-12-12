# A8a-6: `chio capability present`, `chio capability prove` and `chio capability subject-key`

Part of master plan item A8 "capability-by-reference transport". The SDK cards (a8a-3a to 3d) give no SDK a signing function in Phase A; their samples, example scripts and drivers get a capability handle and a proof handle by running the commands this card adds, and the public key for a subject seed file they generated from a third.

## 1. Goal

The `chio` binary gets a command group `capability` with three commands. `present` and `prove` each sign a subject proof with a key read from a file, present it, and print one handle. `subject-key` reads a subject seed file and prints its public key; it sends nothing.

| Command | Does | Prints on stdout |
|---|---|---|
| `chio capability present` | Presents a capability token, with a subject proof in the same body. | The capability handle, `caph1.` plus 64 lowercase hex characters, and a newline. |
| `chio capability prove` | Presents a subject proof for one request (method, URL, body) that uses an already presented capability. | The proof handle, `prfh1.` plus 64 lowercase hex characters, and a newline. |
| `chio capability subject-key` | Derives the public key of a subject seed file. No network use. | The public key as `chio_core::PublicKey::to_hex` writes it, and a newline. That is the form `subjectPublicKey` takes in `POST /v1/capabilities/issue` (the example helper sends that member, `examples/_shared/hello-http-common.sh:142` [V]). |

Rules (lead ruling 2026-12-11), all of them tested in section 7:

- The key is read from a file path. No option takes a key value.
- Stdout carries the handle (for `subject-key`, the public key) and nothing else. Every diagnostic goes to stderr.
- The replay authority is a required option (or its environment variable). It has no default and is never fetched from the server.
- A refused presentation is not retried. Each command sends each request once.
- Nothing printed or logged contains the proof, the token, the seed, or the transport bearer.
- The only request header a user can cause the commands to send is `Authorization: Bearer`, from a file (`--transport-bearer-file`). There is no general header option: the commands are not a way to set a Chio header by hand.

## 2. Branch

`pq/a8a-6`, stacked on `pq/a8a-joint` directly after `a8a-2-capability-by-reference-sidecar.md` and before a8a-3a to 3d.

It shares no file with the joint set. It sits in the joint branch by dependency: its end to end test needs the proxy routes a8a-2 and a8i-2 mount, and the scripts in a8a-3a to 3d call its commands. Must merge first: `a8i-2-subject-proof.md`, `a8a-capability-by-reference.md`.

## 3. Files and crates

Paths checked on arc `origin/main` at `2949907fc5`. Crate: `chio-cli` (`crates/products/chio-cli`), binary `chio`.

### Command line

**`crates/products/chio-cli/src/cli/types/capability.rs` (new).**

```rust
use std::path::PathBuf;
use clap::Subcommand;

#[derive(Subcommand)]
pub(crate) enum CapabilityCommands {
    /// Present a capability token and print the capability handle.
    Present {
        /// Base URL of the protected application or proxy listener, for example https://api.example.
        #[arg(long)]
        url: String,
        /// File holding the capability token JSON.
        #[arg(long)]
        token_file: PathBuf,
        /// File holding the subject signing seed. The key is never taken from an argument value.
        #[arg(long)]
        subject_seed_file: PathBuf,
        /// File holding the deployment's replay authority descriptor. Required; no default.
        #[arg(long, env = "CHIO_DPOP_REPLAY_AUTHORITY_FILE")]
        replay_authority_file: PathBuf,
        /// File holding a bearer token for the platform in front of the listener (for
        /// example a Cloud Run IAM invoker token). Sent as `Authorization: Bearer`.
        /// It authenticates the hop to the platform and proves nothing to Chio.
        #[arg(long)]
        transport_bearer_file: Option<PathBuf>,
    },
    /// Present a subject proof for one request and print the proof handle.
    Prove {
        /// Full URL of the request the handle will be sent with, including its query.
        #[arg(long)]
        url: String,
        /// HTTP method of that request: GET, POST, PUT, PATCH, DELETE, HEAD or OPTIONS.
        #[arg(long)]
        method: String,
        /// File holding the exact request body. Omit for a request with no body.
        #[arg(long)]
        body_file: Option<PathBuf>,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        subject_seed_file: PathBuf,
        #[arg(long, env = "CHIO_DPOP_REPLAY_AUTHORITY_FILE")]
        replay_authority_file: PathBuf,
        /// File holding a bearer token for the platform in front of the listener (for
        /// example a Cloud Run IAM invoker token). Sent as `Authorization: Bearer`.
        /// It authenticates the hop to the platform and proves nothing to Chio.
        #[arg(long)]
        transport_bearer_file: Option<PathBuf>,
    },
    /// Print the public key of a subject seed file, in hex, and nothing else.
    /// Use it to issue a capability to a key you generated. Sends no request.
    SubjectKey {
        /// File holding the subject signing seed. The key is never taken from an
        /// argument value or an environment variable.
        #[arg(long)]
        subject_seed_file: PathBuf,
    },
}
```

`SubjectKey` has exactly one option and no `env`. Clap derives the command name `subject-key` from the variant name.

`CHIO_DPOP_REPLAY_AUTHORITY_FILE` is the variable `chio api protect` already reads (`chio_control_plane::DPOP_REPLAY_AUTHORITY_FILE_ENV`, used at `src/cli/runtime/dpop_authority.rs:5`), and the file is the same canonical JSON descriptor. The operator gives the agent a copy of that file. The descriptor is public: every agent signs it into every proof.

**`crates/products/chio-cli/src/cli/types.rs`.** Wire the new file the way `types/proof.rs` is wired (lines 15-16): `#[path = "types/capability.rs"] mod capability;` and re-export `CapabilityCommands` beside the other command enums. In `enum Commands` (line 664), after the `Api` variant:

```rust
    /// Present a capability or a subject proof and print the handle to send with requests.
    Capability {
        #[command(subcommand)]
        command: CapabilityCommands,
    },
```

**`crates/products/chio-cli/src/cli/dispatch/mod.rs`.** Add `mod capability;` to the module list (lines 3-25), `use capability::dispatch_capability;` beside line 35, and the match arm after `Commands::Api` (line 270):

```rust
        Commands::Capability { command } => dispatch_capability(command),
```

**`crates/products/chio-cli/src/main.rs`.** Add `CapabilityCommands` to the import list at line 99 if the compiler asks for it there.

**`crates/products/chio-cli/Cargo.toml`.** Add `chio-http-core = { workspace = true }` to `[dependencies]` (the workspace entry exists at root `Cargo.toml:555`).

### The commands

**`crates/products/chio-cli/src/cli/dispatch/capability.rs` (new).**

```rust
pub(crate) fn dispatch_capability(command: CapabilityCommands) -> Result<(), CliError>;

/// `chio capability subject-key`.
fn print_subject_key(subject_seed_file: &Path) -> Result<(), CliError>;

/// Everything both commands load before any request is sent.
struct Presenter {
    keypair: chio_core::crypto::Keypair,
    /// The token file's text, sent and hashed as it is.
    token_text: String,
    token: chio_core_types::capability::token::CapabilityToken,
    replay_authority: chio_kernel::dpop::authority::DpopReplayAuthority,
    client: reqwest::blocking::Client,
    /// From `--transport-bearer-file`. Hand-written `Debug` prints `<redacted>`.
    transport_bearer: Option<String>,
}

fn load_presenter(
    token_file: &Path,
    subject_seed_file: &Path,
    replay_authority_file: &Path,
    transport_bearer_file: Option<&Path>,
) -> Result<Presenter, CliError>;

/// Reads the transport bearer. Refuses an empty value and a value with more than one line.
fn read_transport_bearer(path: &Path) -> Result<String, CliError>;

/// Sign one proof for `request`. New nonce, current time.
fn sign_proof(
    presenter: &Presenter,
    request: &chio_http_core::caller_proof::ProofRequest<'_>,
) -> Result<String, CliError>;

/// POST `{"caller_proof": ...}` to `<origin>/v1/proofs/present` once and return the proof handle.
fn present_proof(
    presenter: &Presenter,
    origin: &url::Url,
    request: &chio_http_core::caller_proof::ProofRequest<'_>,
) -> Result<String, CliError>;

fn parse_method(text: &str) -> Result<chio_http_core::HttpMethod, CliError>;
fn query_map(url: &url::Url) -> Result<std::collections::HashMap<String, String>, CliError>;
fn checked_handle(value: &str, label: &str) -> Result<String, CliError>;
```

`load_presenter`, in order, all before any network use:

1. Token: `crate::input::read_regular(token_file, chio_http_core::MAX_CAPABILITY_BYTES)`; the bytes must be UTF-8 and are kept as `token_text` with leading and trailing ASCII whitespace removed; `crate::input::decode` of the same bytes gives `token`.
2. Key: `crate::load_existing_authority_keypair(subject_seed_file)` (the loader the other signing commands use, for example `src/cli/chio/dispatch/runtime/signing.rs:14`). It reads an existing file and never creates one.
3. `keypair.public_key() != token.subject`: stop with `subject seed does not match the capability subject`.
4. Replay authority: `crate::input::read_regular(replay_authority_file, 4096)` then `crate::input::decode(&bytes, 4096)`, as `configured_dpop_replay_authority_from_path` does (`src/cli/runtime/dpop_authority.rs:20-28`).
5. Client: `reqwest::blocking::Client::builder().timeout(Duration::from_secs(30)).redirect(reqwest::redirect::Policy::none()).build()`. Redirects are off so a proof or a token is never sent to a host the operator did not name. TLS is the process default that `a7e-reqwest-clients.md` installs in `main.rs`.

`sign_proof`:

1. `nonce`: `uuid::Uuid::new_v4().simple().to_string()` (32 characters, inside a8i-2's 16 to 128).
2. `issued_at`: the current unix time in seconds.
3. `chio_http_core::caller_proof::sign_http_proof(&keypair, &replay_authority, &token.id, request, &nonce, issued_at)`.

**Transport bearer (lead ruling 2026-12-11).** A platform in front of the listener (Cloud Run IAM, or any proxy that wants a bearer) authenticates the network hop with `Authorization: Bearer`. `--transport-bearer-file <path>` supplies it.

- `read_transport_bearer`: `crate::input::read_regular(path, 16 * 1024)`, UTF-8, strip one trailing `\n` or `\r\n` and surrounding ASCII spaces and tabs. Refuse locally, before any request, when the result is empty, contains `\n` or `\r`, or contains a byte outside visible ASCII (0x21 to 0x7E). The error names the option and never the value.
- `load_presenter` reads it as step 6 when the option is given.
- Every request either command sends (`POST /v1/proofs/present`, `POST /v1/capabilities/present`) carries `Authorization: Bearer <value>` when it is set, built with `reqwest::header::HeaderValue::from_str` and `set_sensitive(true)`. When it is not set, no `Authorization` header is sent.
- The value comes from a file only. There is no argument form and no environment variable for the value or for the path.
- It is not part of what a proof binds: `HttpProofBinding` covers method, path, query and body digest, and no header (a8i-2). The help text says so (the doc comment in the option above).
- It is never written to stdout, stderr or a log, on success or on failure. Error messages that quote a server answer cut it to 200 characters as before; if the cut text contains the bearer value, replace the value with `<redacted>` before printing.
- No other header can be set by the user. The two routes these commands call take no Chio credential on a direct listener (a8i-2), so the header cannot collide with one.

`present_proof`:

1. `sign_proof`.
2. One `POST` to `origin.join(chio_http_core::PROOF_PRESENT_PATH)` with `content-type: application/json` and body `{"caller_proof": "<proof>"}`.
3. Status `201`: read at most 64 KiB, decode `{"proof_handle": String, "expires_at": u64}`, return `checked_handle(proof_handle, chio_http_core::PROOF_HANDLE_LABEL)`.
4. Any other status, a transport error, or an answer that does not decode: return an error. The message names the route, the status and the answer's `error` member cut to 200 characters. It never contains the proof. A `401` here most often means the capability was not presented to this process first; the message says `present the capability first (chio capability present)`.

`checked_handle`: the value must be the label followed by exactly 64 characters of `0-9a-f`. Anything else is an error and is not printed.

`parse_method`: exact upper case match on the seven names of `chio_http_core::HttpMethod` (`crates/platform/chio-http-core/src/method.rs:9-17`). Anything else is an error.

`query_map`: collect `url.query_pairs()`. A key that appears twice is an error (`a query key appears twice; the proof binding holds one value per key`).

**`present`.** One request. The proof travels in the same body as the token; no proof handle is involved (a8i-2, "A capability comes first").

1. `load_presenter`.
2. Parse `url`; scheme must be `http` or `https`; it must have no query and no fragment. The origin is its scheme, host and port.
3. `sign_proof` for `ProofRequest { method: HttpMethod::Post, path: chio_http_core::CAPABILITY_PRESENT_PATH, query: &empty, body_sha256: Some(&lowercase hex SHA-256 of the UTF-8 bytes of token_text) }`.
4. Body: `serde_json::to_vec(&serde_json::json!({"capability": token_text, "caller_proof": proof}))`. `capability` is a JSON string whose value is `token_text`, byte for byte.
5. One `POST` to `origin.join(CAPABILITY_PRESENT_PATH)` with `content-type: application/json` and that body.
6. Status `200`: decode `{"handle": String, "capability_id": String, "expires_at": u64}`, require `capability_id == token.id`, then `println!("{}", checked_handle(handle, chio_http_core::CAPABILITY_HANDLE_LABEL)?)`.
7. Anything else: error as in `present_proof` step 4. The proof's nonce is spent; the command does not sign another.

**`subject-key`** (`print_subject_key`).

1. `crate::load_existing_authority_keypair(subject_seed_file)`, the same loader as `load_presenter` step 2. It reads an existing file and never creates one. It reads at most 256 bytes, refuses a file that is not valid UTF-8, and parses the trimmed text with `Keypair::from_seed_hex` ([V] `crates/platform/chio-control-plane/src/signing_custody.rs:12-17`; the metadata checks it applies through `validate_authority_seed_metadata`, line 34, were not read [U]).
2. `println!("{}", keypair.public_key().to_hex())`.
3. Nothing else: no URL, no request, no replay authority, no token. An error names the option, never the file's content.

**`prove`.**

1. `load_presenter`; `parse_method`; parse `url` (scheme `http` or `https`, no fragment); `query_map`.
2. Body digest: with `--body-file`, read it with `crate::input::read_regular(path, crate::input::MAX_DOCUMENT_BYTES)`; an empty file or no option gives `body_sha256: None`, otherwise `Some` of the lowercase hex SHA-256. This is a8i-2's rule ("the same value as `ChioHttpRequest::body_hash`; None for no body").
3. `present_proof` for `ProofRequest { method, path: url.path(), query: &map, body_sha256 }` against the URL's origin. The server accepts it only if the same capability was presented to the same process before and still has a live handle (a8i-2).
4. `println!("{handle}")`.

The caller then sends its request with `x-chio-proof-handle: <printed value>` and, where the route needs a capability, `x-chio-capability: <capability handle>`. A proof handle is single use and lives 60 seconds (a8i-2), so a script runs `present` once, then `prove` once per request, directly before it. Behind several replicas all of these must reach the same replica (a8i-2).

Output discipline: the three `println!` calls above (present, prove, subject-key) are the only writes to stdout in this file. Errors return `CliError::cli_other_error(..)` and reach stderr through the existing top-level printer. No `tracing` call in this file takes the proof, the token, the seed, a handle, or a request body as a field. The seed's public key is printed only by `subject-key`'s `println!`.

### Names for documentation

`chio capability present --url <base> --token-file <path> --subject-seed-file <path> --replay-authority-file <path> [--transport-bearer-file <path>]`

`chio capability prove --url <request url> --method <METHOD> [--body-file <path>] --token-file <path> --subject-seed-file <path> --replay-authority-file <path> [--transport-bearer-file <path>]`

`chio capability subject-key --subject-seed-file <path>`

## 4. Plan corrections that apply

- Section 5.2: a capability travels by reference and a proof travels in a body. Both commands post the proof in a body and print only a reference.
- Lead ruling 2026-12-11: no SDK gains signing in Phase A; the CLI is the one client-side signer for samples and drivers.
- Lead ruling 2026-12-11: the replay authority is deployment configuration the client holds before its first request, required, with no default. `GET /v1/proofs/authority` exists (a8i-2) and these commands do not call it: a client that asks the server it is about to trust which authority to sign for has checked nothing.
- At the cutover the seed file and `Keypair` change form with the rest of the CLI's signing commands, and `sign_http_proof`'s key parameter changes (a8i-2 section 4). The options, the routes and the output of these commands do not change.

## 5. Dependencies and overlaps

- Needs `sign_http_proof`, `ProofRequest`, `PROOF_PRESENT_PATH`, `PROOF_HANDLE_LABEL` from `a8i-2-subject-proof.md`, and `CAPABILITY_PRESENT_PATH`, `CAPABILITY_HANDLE_LABEL`, `MAX_CAPABILITY_BYTES` from `a8a-capability-by-reference.md`.
- The end to end test needs `chio api protect` to serve `POST /v1/proofs/present` (a8i-2) and `POST /v1/capabilities/present` (a8a-2).
- Consumers: the example scripts and drivers in a8a-3a to 3d.
- Shared files:

| File | Also edited by | Note |
|---|---|---|
| `crates/products/chio-cli/Cargo.toml` | a7b, a7e, a7h, A1 | One new dependency line. |
| `crates/products/chio-cli/src/main.rs` | a7e, a7h | Import list only. |
| `crates/products/chio-cli/src/cli/types.rs` | A1 cards that delete options | One `mod` line, one variant. |
| `crates/products/chio-cli/src/cli/dispatch/mod.rs` | none found in `cards/` | One `mod` line, one arm. |

a8a-2 edits `crates/products/chio-cli/src/cli/runtime.rs`; this card does not.

## 6. Must not change

- No existing command, option or exit code.
- `chio proof ..` (verification of proof bundles) is a different command group and is not touched. The new commands are under `capability` so the two meanings of "proof" do not share a name.
- No SDK file. No server file.
- No option, environment variable or file format that carries a key value on the command line.
- No retry, no backoff loop, no fallback to another route or to a header that carries the proof.

## 7. Tests

**`crates/products/chio-cli/src/main_tests_parsing.rs`** (add):

- `capability_present_requires_a_replay_authority_file`: parsing without the option, with the environment variable unset, fails.
- `capability_present_reads_the_replay_authority_file_from_the_environment`
- `capability_commands_have_no_key_value_option`: `--subject-seed <hex>` and `--subject-key <hex>` are parse errors.
- `capability_commands_have_no_header_or_bearer_value_option`: `--header x: y`, `-H x: y`, `--transport-bearer <value>` and `--bearer <value>` are parse errors; `CHIO_TRANSPORT_BEARER` and `CHIO_TRANSPORT_BEARER_FILE` in the environment set nothing.
- `capability_prove_parses_method_url_and_body_file`
- `capability_subject_key_reads_the_seed_from_a_file_only`: `--subject-seed-file <path>` parses; `--subject-seed <hex>`, a positional seed value and `--url` are parse errors; with `CHIO_SUBJECT_SEED_FILE` and `CHIO_SUBJECT_SEED` set in the environment and no option, parsing fails.
- `capability_subject_key_help_names_the_file_option`: the rendered help of `chio capability subject-key --help` contains `--subject-seed-file` and the words `public key`.

**`crates/products/chio-cli/tests/capability_present.rs`** (new). Runs `env!("CARGO_BIN_EXE_chio")` against a `wiremock` server (dev-dependency already present). Helpers write a seed file (mode 0600), a token signed for that subject, and a replay authority descriptor into a `tempfile` directory.

| Test | Asserts |
|---|---|
| `present_prints_only_the_capability_handle` | Exit 0; stdout is exactly the handle and a newline; stderr has neither the seed, the token signature, nor the proof. |
| `present_sends_one_request_with_the_proof_in_the_body` | Exactly one request: `POST /v1/capabilities/present` with body `{"capability": "<the token file text>", "caller_proof": ..}`, `capability` a JSON string; no request to `/v1/proofs/present`; no `x-chio-proof` and no `x-chio-proof-handle` header. |
| `present_proof_is_bound_to_the_presentation_request` | The posted proof decodes; `capability_id` is the token id; `replay_authority` equals the file; `action_hash` equals `http_proof_action_hash` for `POST`, `/v1/capabilities/present`, no query and the SHA-256 of the UTF-8 bytes of the `capability` string in the posted body; the signature verifies under the subject key. |
| `present_refused_presentation_is_not_retried` | Mock answers 401, then 429, then 503: exit non-zero, stdout empty, exactly one request each time. |
| `present_keeps_the_token_text_byte_for_byte` | A token file with unusual key order and inner spacing: the posted `capability` string equals the file text without its trailing newline. |
| `present_refuses_a_seed_that_is_not_the_token_subject` | Exit non-zero; no request at all. |
| `present_refuses_a_malformed_handle_in_the_answer` | Answers `{"handle":"x",..}`, upper case hex, and a `prfh1.` value: exit non-zero, stdout empty. |
| `present_refuses_an_answer_for_another_capability_id` | Exit non-zero, stdout empty. |
| `present_does_not_follow_a_redirect` | 307 to a second mock: exit non-zero; the second mock got no request. |
| `present_refuses_a_url_with_a_query` | No request. |
| `prove_prints_only_the_proof_handle` | Exit 0; stdout is exactly the handle and a newline. |
| `prove_binds_method_path_query_and_body` | `--method POST --url <mock>/items?a=1 --body-file f`: `action_hash` equals `http_proof_action_hash` for those values. |
| `prove_without_a_body_file_signs_no_body_digest` | Binding has `body_sha256` absent. |
| `prove_refuses_a_duplicate_query_key` | No request. |
| `prove_refuses_an_unknown_method` | `--method get` and `--method TRACE`: no request. |
| `prove_refused_proof_is_not_retried` | 401: exactly one request, stdout empty, stderr names `chio capability present`. |
| `prove_accepts_only_201` | Mock answers 200 with a well formed handle: exit non-zero, stdout empty. |
| `transport_bearer_is_sent_on_every_request_when_set` | `present` and `prove` with the option: each request the mock receives has `Authorization: Bearer <file value>`; a trailing newline in the file is not sent. |
| `no_authorization_header_without_the_option` | Neither command sends `Authorization`. |
| `transport_bearer_never_appears_in_output` | Success, a `401` whose body echoes the header value, and a transport error: the value is in neither stdout nor stderr. |
| `empty_transport_bearer_file_is_refused_locally` | Empty file and whitespace-only file: exit non-zero, no request. |
| `multi_line_transport_bearer_file_is_refused_locally` | Two lines: exit non-zero, no request. |
| `transport_bearer_does_not_change_the_proof_binding` | The `action_hash` with and without the option is the same for the same request. |
| `missing_seed_file_is_refused_and_not_created` | Exit non-zero; the path still does not exist. |
| `two_runs_use_different_nonces` | The two posted proofs differ in `nonce`. |
| `subject_key_prints_only_the_public_key` | Seed file written by the helper (mode 0600): exit 0; stdout is exactly `Keypair::from_seed_hex(seed).public_key().to_hex()` and a newline; stderr is empty; neither stream contains the seed text. |
| `subject_key_matches_the_key_present_signs_with` | A token issued to the printed key is accepted by `present` against the mock with the same seed file (no `subject seed does not match` error). |
| `subject_key_refuses_a_missing_seed_file_and_does_not_create_it` | Exit non-zero; stdout empty; the path still does not exist. |
| `subject_key_refuses_a_malformed_seed_file` | A file of 63 hex characters, and a non-UTF-8 file: exit non-zero, stdout empty, stderr does not contain the file's bytes. |

**`crates/products/chio-cli/tests/capability_present_e2e.rs`** (new). Starts `chio api protect` the way `tests/api_protect_dpop_authority_file.rs:50-75` does (authority seed file, `CHIO_DPOP_REPLAY_AUTHORITY_FILE`, a spec with `GET /items`, upstream `http://127.0.0.1:9`), with a token the listener trusts.

| Test | Asserts |
|---|---|
| `prove_before_present_is_refused` | `prove` against a fresh listener: exit non-zero, stdout empty. |
| `printed_handles_authorize_one_request` | `present`, then `prove --method GET --url <listen>/items`; a `GET /items` with both headers is not answered `401`. |
| `printed_proof_handle_is_refused_on_second_use` | The same request sent again with the same two headers is `401` with `{"error":"chio_caller_proof_refused"}`. |
| `printed_proof_handle_is_refused_for_another_path` | A handle from `prove` for `/items` sent with `GET /other`: `401`. |
| `capability_handle_needs_a_fresh_proof_each_time` | A second `prove`, then the request with the old capability handle and the new proof handle: not `401`. |

## 8. Acceptance evidence

```
cargo check -p chio-cli --all-targets
cargo test -p chio-cli --bins capability_
cargo test -p chio-cli --test capability_present
cargo test -p chio-cli --test capability_present_e2e
```

Must print nothing:

```
git grep -n '"x-chio-proof"' HEAD -- crates/products/chio-cli/src/cli/dispatch/capability.rs
git grep -n -E 'retry|backoff|for attempt' HEAD -- crates/products/chio-cli/src/cli/dispatch/capability.rs
git grep -n -E 'long = "subject-(seed|key)"' HEAD -- crates/products/chio-cli/src/cli/types/capability.rs
git grep -n -i -E 'header: |long = "header"|transport_bearer[^_]*env' HEAD -- crates/products/chio-cli/src/cli/types/capability.rs
git grep -n "$(printf '\342\200\224')" HEAD -- crates/products/chio-cli/src/cli/dispatch/capability.rs crates/products/chio-cli/src/cli/types/capability.rs crates/products/chio-cli/tests/capability_present.rs crates/products/chio-cli/tests/capability_present_e2e.rs
```

Must print exactly three lines:

```
git grep -n 'println!' HEAD -- crates/products/chio-cli/src/cli/dispatch/capability.rs
```

Must print nothing (the seed file option of `subject-key` has no environment form):

```
git grep -n -E 'env *= *"CHIO_SUBJECT' HEAD -- crates/products/chio-cli/src/cli/types/capability.rs
```

## 9. Unverified

- The a8i-2 and a8a cards were not on `origin/main` when this card was written. Names (`sign_http_proof`, `ProofRequest`, `PROOF_PRESENT_PATH`, `PROOF_HANDLE_LABEL`, `CAPABILITY_PRESENT_PATH`, `CAPABILITY_HANDLE_LABEL`, the answer members) are as written in those cards. Whether `chio_http_core` re-exports each at the path used here is for the worker to check against the merged code.
- `crate::load_existing_authority_keypair` is imported at `src/main.rs:51` and called with a `&Path`; its definition and what it checks about the file (mode, owner) were not read.
- That `reqwest::blocking` may be used from `dispatch` without a running async runtime was inferred from `src/doctor/kernel_runtime.rs:80`; `dispatch_cli::run` was not read.
- How the CLI reads the wall clock elsewhere (`crate::input::time` exists at `src/cli/input.rs:15`; not read). Use that helper if it gives unix seconds; a lint may refuse `SystemTime::now()`.
- Whether `crate::input::decode` (`decode_signed`) accepts a capability token file and the replay authority descriptor is taken from its use on the descriptor at `dpop_authority.rs:27`; its use on a token was not checked.
- For the end to end test: which issuers `chio api protect` trusts for a presented token was not read. If a token signed with the listener's authority seed is not trusted, mint one through the listener's `POST /v1/capabilities/mint` with the control token instead.
- Whether the proxy keeps one value or refuses on a repeated query key was not read; the command refuses locally.
- Whether startup of the `chio` binary writes anything to stdout before dispatch (a banner or a log line) was not checked; `present_prints_only_the_capability_handle` will show it.
- The `--bins capability_` filter assumes the parsing tests compile into the binary's unit tests, as the other `main_tests_*` files do.
- Whether a platform proxy such as Cloud Run forwards the `Authorization` header to the listener after checking it was not verified. If it does, the listener's caller extractor sees a bearer it does not know; that gives an unverified caller label and no source (a8i-1a), which is harmless for these two routes.
- The request the caller sends afterwards with the printed handles also needs the platform bearer; that request is the caller's own and is outside these commands.

## Applied by the plan steward's author (2026-12-12)

- Title, goal, rules, section 3 and the documentation names: a third command, `chio capability subject-key --subject-seed-file <path>`, prints the hex public key of a seed file on one line and nothing else. The seed comes from a file only (no argument value, no environment variable). It reuses `load_existing_authority_keypair` and sends no request. Reason: the sample helper and drivers in `a8a-3c` generate a subject seed and must issue the capability to its public key. No command in `chio-cli` printed one (searched `src/cli/types.rs` and `src/cli`).
- Section 7: two parsing tests and four integration tests for `subject-key`.
- Section 8: `println!` count is three; the seed option has no `CHIO_SUBJECT*` environment form.

## Amendment from a8a-7 (2026-12-12)

Card `a8a-7-verdict-matrix-drivers-by-reference.md` (lead ruling 2026-12-12, "Conformance issuer") adds a **sidecar target** to `present` and `prove`. It is built on `pq/a8a-7`, after `pq/a8a-joint` has merged, in this card's files `src/cli/types/capability.rs`, `src/cli/dispatch/capability.rs`, `tests/capability_present.rs` and `src/main_tests_parsing.rs`, plus a new `tests/capability_present_sidecar_e2e.rs`. Nothing in this card's own branch changes: build it as written above.

What the later change does to this card's commands, so this card's worker does not build anything that blocks it:

- `--url` becomes optional on `present` and `prove`, required unless `--sidecar-url` is given, and conflicting with it. Keep `url` parsing in one helper so the change is local.
- New options: `--sidecar-url <base>`, `--sidecar-evaluate-token-file <path>` (sidecar target only) and, on `prove`, `--request-path <path?query>`. No `env` on any of them. The CLI never reads `CHIO_SIDECAR_EVALUATE_TOKEN`.
- The sidecar target posts to `/chio/capabilities/present` with body `{"caller": CallerIdentity::anonymous(), "presentation": "<the direct target's body bytes as a string>"}` and to `/chio/proofs/present`, with `Authorization: Bearer <evaluate credential>`. The proof for `present` still binds `POST /v1/capabilities/present` (a8i-2).
- **Credential rule.** The transport bearer and the evaluate credential both use `Authorization: Bearer`. The sidecar target takes only the evaluate credential, from a file, and refuses `--transport-bearer-file`: clap `conflicts_with`, and a check in `load_target` that runs before either file is opened. The rule in section 1 ("the only request header a user can cause the commands to send is `Authorization: Bearer`, from a file") still holds: on any one request there is exactly one such header, from one file.
- The evaluate credential file is checked locally: no group or other mode bits, at most 512 bytes after trimming, RFC 6750 alphabet, one line. Its value is redacted exactly as the transport bearer is.
- `Presenter.transport_bearer` becomes `Presenter.target: Target` (`Direct { origin, transport_bearer }` or `Sidecar { base, evaluate_token }`). Keep the transport bearer behind one field so the change is local.
- Stdout rules, the three `println!` calls, the no-retry rule and every test in section 7 stay. a8a-7 adds tests; it deletes none.

Fact for section 9 found while writing a8a-7: `load_existing_authority_keypair` calls `read_private_signing_custody(path, 256)`, which refuses a symlink, a file with more than one link, a file not owned by the effective user, and any group or other mode bit (0600 or stricter) [V `crates/platform/chio-control-plane/src/signing_custody.rs:12-17, 98-118`].

## Steward read (2026-12-12), against the review bar

Read: sections 1 to 3 (the command line), 7 in full, and both amendments. Accepted and released, with two additions for point 4 (secrets):

- **Seed file permissions.** Every command that reads `--subject-seed-file` refuses a file whose mode grants any group or other access (Unix), before reading it, with `subject seed file must not be readable by group or others`. That matches the 0600 rule of card a8a-7. Test: `seed_file_readable_by_others_is_refused_unread` (mode 0644: exit non-zero, no request, nothing printed).
- **Zeroized seed.** The seed bytes and the derived signing key are held in `zeroize::Zeroizing` (or the w1a key type's own zeroizing drop) for their whole life in the command, and no `Debug` of a type holding them prints the bytes. Test: the existing `stderr` checks cover output; add `seed_holder_debug_redacts` for the holder type.

Points met as written: the proof is bound to method, path, query and body; one request with no retry; no redirect follow; the replay authority is required and never fetched; the handle shape is validated, so a malformed one is refused; bearer values never appear in output; and a negative test exists for each property. The `PublicKey::to_hex` output of `subject-key` is main's form; the cutover moves it to `pk1.` text with w1a.

## Tests added for the security-properties page (steward, 2026-12-12)

Row numbers are those of `security-properties-tests.md` in this folder.

- `capability_present_never_requests_the_served_authority_and_signs_the_configured_one` (`crates/products/chio-cli/tests/capability_present.rs`): the `wiremock` server serves a `GET /v1/proofs/authority` value that differs from the file. The command makes no request to that path, and the posted proof's `replay_authority` equals the file. The CLI is the only signing client (no SDK signs), so the property "a client refuses a served authority that differs from its configured value" holds by never using a served value; the server-side refusal of a proof for another authority is a8i-2's `proof_for_another_authority_is_refused` (property row 27).
