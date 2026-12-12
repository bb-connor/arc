# A8g: delete the execution nonce header transport from the direct proxy

(File name kept from the first draft. By ruling of 2026-12-11 this card deletes the header transport; it adds no handle and no store.)

## 1. Goal

The direct proxy no longer reads a signed execution nonce from the `x-chio-execution-nonce` request header. A request that carries that header is refused with HTTP 400. The request body is the only nonce transport (`ChioHttpRequest.execution_nonce` on `/chio/evaluate`, and the mediated routes). After the cutover a signed nonce does not fit in a header (the `sig1.` signature alone is 6,175 characters), and on `origin/main` the header path is reachable only through a test-only switch.

## 2. Branch

`pq/a8g`, from `main`. No card must merge first.

## 3. Files and crates

All paths and line numbers checked on arc `origin/main` at `2949907fc5`. Everything is in `crates/products/chio-api-protect`.

Facts:

- The only code that installs a nonce store on the direct proxy's authority is `RequestEvaluator::enable_strict_execution_nonce_for_tests` (`src/evaluator.rs:304-316`, `#[cfg(test)]`), called once, at `src/proxy/nonce_tests.rs:27`. In a release build the direct proxy mints no nonce.
- With no store installed, the kernel refuses a presented nonce: `validate_execution_nonce_non_consuming` returns `KernelError::Internal("execution nonce store is not installed")` (`crates/kernel/chio-kernel/src/kernel/nonce_admission.rs:241-256`). So no kernel change is needed for the fail-closed rule; this card adds tests that pin it.

### `src/proxy/http.rs`

- Delete `extract_execution_nonce_from_maps` (lines 147-156).
- Delete `CHIO_EXECUTION_NONCE_HEADER` from `LOCAL_HEADERS` in `should_forward_request_header` (line 140). A request with the header never reaches the upstream call, so there is nothing to strip.
- Keep the constant `CHIO_EXECUTION_NONCE_HEADER` (line 8). It is now used only to recognise and refuse the header.
- Add:

  ```rust
  /// True when the request carries the removed nonce header, under any letter case.
  pub(crate) fn carries_execution_nonce_header(headers: &axum::http::HeaderMap) -> bool {
      headers.contains_key(CHIO_EXECUTION_NONCE_HEADER)
  }
  ```

### `src/proxy/router.rs`

- In `proxy_handler` (line 150), directly after the `check_proxy_control_credential` block (lines 154-159) and before the body is read:

  ```rust
  if carries_execution_nonce_header(request.headers()) {
      return execution_nonce_header_refusal();
  }
  ```

  `fn execution_nonce_header_refusal() -> Response` answers `400` with `content-type: application/json` and body `{"error":"chio_execution_nonce_header_not_supported","message":"the execution nonce is not accepted in a request header"}`. No evaluation runs, no receipt is signed, and no upstream call is made. The header value is not parsed and not logged.
- Delete lines 208-211 (the header decode).
- Lines 219-227: call `state.evaluator.evaluate(method, &path, &query, &headers, body_hash, body_length)` in place of `evaluate_with_execution_nonce(.., execution_nonce.as_ref())`.
- Line 288 (`execution_nonce: result.execution_nonce`) stays: the field is `None` on this path once nothing installs a store.

### `src/evaluator.rs`

- Delete `enable_strict_execution_nonce_for_tests` (lines 304-316).
- `evaluate` (line 318) and `evaluate_with_execution_nonce` (line 340) become one function. `evaluate` keeps its signature and takes over the body of `evaluate_with_execution_nonce` with `execution_nonce` fixed to `None`: the `request_id` is always `uuid::Uuid::now_v7().to_string()` (the `map_or_else` at lines 351-354 goes), and `HttpAuthorityInput.execution_nonce` is `None`. Delete `evaluate_with_execution_nonce`.
- The sidecar path that takes a `ChioHttpRequest` (lines 372-425, with `execution_nonce` passed through at 372, 403 and 425) does not change.

### `README.md`, `ARCHITECTURE.md`

If either describes the `x-chio-execution-nonce` header, replace the text with: the direct proxy refuses a request that carries it. (No hit for the header name was found in either file.)

### `docs/protocols/STRUCTURAL-SECURITY-FIXES.md`

Line 451 reads the nonce from the header in a code sketch. Add one sentence after the code block: the direct proxy does not accept the nonce in a header; the nonce travels in the request body.

## 4. Plan corrections that apply

- Ruling of 2026-12-11 (option b): delete the header read and the test-only enabler; a request that still sends the header is refused with 400; no handle, no record store, no new state.
- Master plan section 5.2: large signed objects do not travel in headers.
- House rules: no backward compatibility, fail closed.

## 5. Dependencies and overlaps

- No dependency.
- `src/proxy/router.rs` and `src/proxy/http.rs` are also edited by `a8a-2-capability-by-reference-sidecar.md` (capability lines) and `src/proxy/nonce_tests.rs` by `a8h-sidecar-evaluate-auth.md`. Different functions; the later card rebases.

## 6. Must not change

- `crates/kernel/chio-kernel` and `crates/platform/chio-http-core`: nothing. `HttpAuthority::set_execution_nonce_store` stays public and stays covered by `crates/platform/chio-http-core/tests/execution_nonce.rs` and `src/authority/tests.rs`.
- `ChioHttpRequest.execution_nonce`, the `/chio/evaluate` handler and its answer (`src/proxy/sidecar.rs:3-70`).
- `/v1/evaluate`, `/v1/reconcile`, `/v1/caller/start`, `/v1/caller/report` (`src/proxy/mediated.rs`, `src/proxy/mediated/authenticated.rs`).
- `EvaluateResponse`.

## 7. Tests

In `src/proxy/nonce_tests.rs`:

Delete:

- `proxy_handler_returns_strict_execution_nonce_before_upstream_dispatch` (line 241) #2054. It tests the header transport, which is removed.
- `sidecar_evaluate_returns_strict_execution_nonce_for_retry` (line 184) #2054. It runs the body path, but only with the deleted enabler; the nonce preflight and retry it covers belong to `HttpAuthority` and the kernel and stay covered by `crates/platform/chio-http-core/tests/execution_nonce.rs` (`kernel_issued_nonce_verifies_and_replay_fails_end_to_end`, line 256) and `crates/platform/chio-http-core/src/authority/tests.rs` (store installed at lines 134-139). It is not moved, because no release configuration of this crate installs a store for it to exercise.
- `strict_nonce_state` and `strict_nonce_state_with_upstream` (lines 10-65): replace with one helper `nonce_test_state_with_upstream(routes, upstream)` that is the same code without the enabler call.

Neither deleted test is a guarded `regression_*.rs` file; the issue is cited for the record.

Add (the `DeferredUpstream` helper at line 67 stays and is used to prove no upstream call):

- `proxy_refuses_request_carrying_execution_nonce_header_with_400`
- `proxy_refuses_execution_nonce_header_in_any_letter_case`
- `proxy_refuses_execution_nonce_header_with_empty_value`
- `proxy_refusal_for_execution_nonce_header_makes_no_upstream_call_and_signs_no_receipt`
- `proxy_request_without_the_header_is_evaluated_as_before`
- `sidecar_evaluate_refuses_body_nonce_when_no_nonce_store_is_installed`: post a `ChioHttpRequest` with a well-formed `execution_nonce` (signed by the test keypair, correct binding) to `/chio/evaluate` on a state with no store; assert the answer is not an allow verdict and carries no `execution_nonce`.
- `sidecar_evaluate_mints_no_nonce_when_no_nonce_store_is_installed`

No other test is deleted.

## 8. Acceptance evidence

```
cargo check -p chio-api-protect --all-targets
cargo test -p chio-api-protect
cargo clippy -p chio-api-protect --all-targets -- -D warnings
```
Exit 0; tests print `test result: ok` with 0 failed.

```
git grep -nE 'extract_execution_nonce_from_maps|enable_strict_execution_nonce_for_tests|evaluate_with_execution_nonce' -- crates/products/chio-api-protect
```
Prints nothing.

```
git grep -n 'CHIO_EXECUTION_NONCE_HEADER' -- crates/products/chio-api-protect/src/proxy/http.rs
```
Prints two lines: the constant and its use in `carries_execution_nonce_header`.

```
git grep -n 'chio_execution_nonce_header_not_supported' -- crates/products/chio-api-protect/src/proxy/router.rs
```
Prints one line.

## 9. Unverified

- The kernel functions that refuse a presented nonce with no store were read (`nonce_admission.rs:118-130, 207-225, 241-256`). That every evaluation path reaches one of them was not traced, and the HTTP status `/chio/evaluate` gives for that error was not traced. `sidecar_evaluate_refuses_body_nonce_when_no_nonce_store_is_installed` decides it. If that test shows an allow verdict, stop and tell the plan steward: that is a kernel defect and its fix is outside this crate.
- Before the kernel refuses, `HttpAuthority` signs an internal kernel capability whose id is copied from the presented nonce (`crates/platform/chio-http-core/src/authority.rs:1013-1014, 1077-1097`). This card removes that for the proxy header; it remains for the sidecar body field and is reported to the plan steward, not changed here.
- Whether any test outside `src/proxy/nonce_tests.rs` calls `evaluate_with_execution_nonce`: `git grep` in the crate found only `router.rs:219` and the definition.
- The crate's `README.md` and `ARCHITECTURE.md` were searched for the header name only.
