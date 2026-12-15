# A8a-4: capability transport in the Lambda extension

Card 4 of 4 for master plan item A8 "capability-by-reference transport". This card is independent of the other three and is released first.

## 1. Goal

`chio-lambda-extension` no longer reads a capability token from the `x-chio-capability` header. A caller supplies the token in the request body member `capability`, or names a configured token with `capability_id`; both paths exist today and are unchanged. The extension gets no handle store and no presentation endpoint, because it already takes the token in the body, which is where master plan section 5.2 puts it. The request body read is capped: a body over the cap is refused with 413.

## 2. Branch

`pq/a8a-4`, from `main`. No card must merge first (ruled 2026-12-11).

## 3. Files and crates

All paths and line numbers checked on arc `origin/main` at `2949907fc5`. The crate is its own Cargo workspace (`sdks/lambda/chio-lambda-extension/Cargo.toml` declares `[workspace]`) and is not a member of the root workspace.

### `chio-lambda-extension` (`sdks/lambda/chio-lambda-extension`)

**`src/main.rs`.**

- `hydrate_request_from_headers` (lines 342-368): delete the first block (lines 346-357), which reads `x-chio-capability` and decodes it as token JSON. The second block (lines 359-365), which fills `capability_id` from an inline `capability`, stays. The function no longer uses its `headers` parameter: remove the parameter and rename the function `hydrate_capability_id`:

  ```rust
  fn hydrate_capability_id(request: &mut EvaluateRequest) -> Result<(), String>
  ```

- `handle` (line 295): in the `("POST", "/v1/evaluate")` arm, `req.into_parts()` keeps only the body; call `hydrate_capability_id(&mut request)`. Add a fail-closed check before decoding the body: if the request carries an `x-chio-capability` header, answer `400` with `error_json(StatusCode::BAD_REQUEST, "capability_header_not_supported", "send the capability token in the request body member `capability`".to_string())`. A silent ignore would turn a caller's old request into "no capability" without telling it.
- **Body cap.** `read_body` (line 337) collects the whole body with no limit. Add `const MAX_EVALUATE_BODY_BYTES: usize = 10 * 1024 * 1024;` beside the other constants, with a comment that it equals the sidecar's request body cap `MAX_BODY_BYTES` in `crates/products/chio-api-protect/src/proxy/input.rs:6` (the extension is outside the workspace and cannot import it). Replace `read_body` with:

  ```rust
  enum ReadBodyError {
      TooLarge,
      Transport(String),
  }

  async fn read_body(body: Incoming, max: usize) -> Result<Vec<u8>, ReadBodyError>
  ```

  It first rejects when `http_body::Body::size_hint(&body).upper()` is known and greater than `max`, then wraps the body in `http_body_util::Limited::new(body, max)` and collects; a `http_body_util::LengthLimitError` (found by downcasting the boxed error) maps to `TooLarge`, any other error to `Transport`. `http-body-util` is already a dependency; `http_body::Body` is reachable as `hyper::body::Body`. In `handle`, `TooLarge` answers `error_json(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large", format!("request body exceeds {MAX_EVALUATE_BODY_BYTES} bytes"))`; `Transport` keeps today's `400 body_read_error`. Tests call `read_body` with a small `max`, so the body type parameter is made generic: `async fn read_body<B>(body: B, max: usize) -> Result<Vec<u8>, ReadBodyError> where B: hyper::body::Body, B::Error: Into<Box<dyn std::error::Error + Send + Sync>>`.
- `resolve_capability` (line 495) and `EvaluateRequest` (line 233) do not change.
- Tests inside this file: see section 7.

**`src/tests/numeric.rs`.** `header_refuses_non_writer_numeric_tokens` (line 89) is deleted; `body_refuses_non_writer_numeric_tokens` (line 68) already covers the same decoder on the body path.

**`README.md`.** Lines 114-115: replace "supplied inline as `capability`, in the `x-chio-capability` header, or by ID through `CHIO_CAPABILITY_TOKENS_JSON`" with "supplied inline as `capability` or by ID through `CHIO_CAPABILITY_TOKENS_JSON`. A request that carries an `x-chio-capability` header is refused with HTTP 400." Add one sentence: request bodies over 10 MiB are refused with HTTP 413.

**`Cargo.toml`, `Cargo.lock`.** Not edited. No dependency changes.

## 4. Plan corrections that apply

- Section 5.2, "Capability over HTTP": tokens no longer fit in a header; the token travels in a request body. The handle mechanism of section 5.2 exists so that a later request can refer to a presented token. The extension evaluates one self-contained request, so it needs the body rule and not the handle.
- Section 12, row `ws5-sdks-spec-vectors.md`: "`X-Chio-Capability` carries a bound random handle, not a content hash." After this card the extension does not read that header at all, so it cannot be given a token or a content hash through it.
- House rule: no backward compatibility. The header path is removed, not deprecated.

## 5. Dependencies and overlaps

- No dependency. Shares no file with cards 1, 2 or 3.
- `crates/tooling/chio-conformance/verdict_matrix/drivers/lambda/src/lib.rs` is **not** in this card. That driver posts to the `chio-api-protect` sidecar at `/chio/evaluate` (line 49), not to this extension, and stays with card 3.
- The wave 3 SDK cards edit this crate again for the suite cutover (key and signature types reached through `chio-core-types` and `chio-kernel-core`). This card owns only the lines named above.

## 6. Must not change

- The extension stays detect-only: `authorized` and `authoritative` remain `false`, no receipt is signed.
- `/v1/evaluate` request body shape (`deny_unknown_fields`), response shape, `/health` and `/chio/health`.
- `CHIO_CAPABILITY_TOKENS_JSON` and `CHIO_TRUSTED_ISSUERS` handling.
- The DynamoDB observation record.
- The listen address and `scripts/package-layer.sh`.

## 7. Tests

Add in `sdks/lambda/chio-lambda-extension/src/main.rs` tests:

- `evaluate_refuses_capability_header_with_400`
- `evaluate_refuses_capability_header_even_when_body_carries_a_valid_capability`
- `capability_id_is_hydrated_from_inline_body_capability`
- `request_without_inline_capability_or_configured_token_is_denied`
- `read_body_accepts_body_exactly_at_cap`
- `read_body_refuses_body_one_byte_over_cap`
- `read_body_refuses_oversized_declared_length_before_reading`
- `evaluate_answers_413_for_body_over_cap`

Rewrite in place:

- `request_body_header_and_configured_tokens_refuse_a_repeated_key` (line 919): drop the two header sections (lines 945-959), keep the body and configured-token sections, rename to `request_body_and_configured_tokens_refuse_a_repeated_key` #2054.

Delete. Neither is a guarded `regression_*.rs` file; the issue is cited for the record:

- `sdks/lambda/chio-lambda-extension/src/main.rs` `request_hydration_accepts_header_capability_and_arguments` (line 874) #2054. Its arguments assertions move into `capability_id_is_hydrated_from_inline_body_capability`.
- `sdks/lambda/chio-lambda-extension/src/tests/numeric.rs` `header_refuses_non_writer_numeric_tokens` (line 89) #2054

## 8. Acceptance evidence

Run from `sdks/lambda/chio-lambda-extension` (the crate has its own lock file):

```
cargo check --locked --all-targets
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```
Exit 0; tests print `test result: ok` with 0 failed.

From the repository root:

```
git grep -n 'hydrate_request_from_headers' -- sdks/lambda/chio-lambda-extension
git grep -n 'invalid x-chio-capability' -- sdks/lambda/chio-lambda-extension
```
Each prints nothing.

```
git grep -n 'x-chio-capability' -- sdks/lambda/chio-lambda-extension/src/main.rs
```
Prints only the lines of the refusal check in `handle` and of the two `evaluate_refuses_capability_header*` tests.

```
git grep -n 'capability_header_not_supported' -- sdks/lambda/chio-lambda-extension/src/main.rs sdks/lambda/chio-lambda-extension/README.md
git grep -n 'MAX_EVALUATE_BODY_BYTES' -- sdks/lambda/chio-lambda-extension/src/main.rs
```
Each prints at least one line in `main.rs`.

```
git grep -n 'body.collect().await' -- sdks/lambda/chio-lambda-extension/src/main.rs
```
Prints nothing.

## 9. Unverified

- That `http_body_util::Limited` surfaces `LengthLimitError` as a downcastable boxed error in the `http-body-util` version pinned in this crate's `Cargo.lock` was not checked against the lock file.
- Whether any caller in the repository sends `x-chio-capability` to the extension. A search of `sdks`, `examples` and `crates/tooling/chio-conformance/verdict_matrix` found none: the only senders of the header target the sidecar.
- Whether the crate's `clippy` configuration matches the root workspace's was not read; the crate has no `[lints] workspace = true` because it is outside the workspace.
- Lines 359-365 parse the inline `capability` with `serde_json::from_value` to read its id; that this stays correct after the cutover is for the wave 3 card.
- The README example near lines 222-232 was not read; if it shows the header, it is corrected with the same sentence.
