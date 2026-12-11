# A8g: execution nonce by reference in the direct proxy

## 1. Goal

The direct proxy stops taking a signed execution nonce in a request header. The preflight answer gives the client a random handle, the retry presents the handle in `x-chio-execution-nonce`, and the proxy looks up the signed nonce it issued. The record store is bounded in count and lifetime. An unknown, expired or evicted handle is refused. After the cutover a signed nonce is larger than a header should carry (the `sig1.` signature alone is 6,175 characters); this card removes it from the header before that. Sidecar and mediated routes keep the nonce in the request body and do not change.

## 2. Branch

`pq/a8g`, from `main`, after `pq/a8h` has merged.

## 3. Files and crates

All paths and line numbers checked on arc `origin/main` at `2949907fc5`. Everything is in `crates/products/chio-api-protect`. No new Cargo dependency (`chio-kernel`, `sha2`, `hex` are already dependencies).

Facts the design rests on:

- The proxy keeps no signed nonce today. The kernel's `ExecutionNonceStore` (`crates/kernel/chio-kernel/src/execution_nonce/store.rs`) keeps replay markers only: nonce id, retain-until time, reservation owner. This card adds the record store.
- In the direct proxy the party that verifies the nonce is the party that minted it: the retry goes through `RequestEvaluator::evaluate_with_execution_nonce` (`src/evaluator.rs:340`) to the same `HttpAuthority` kernel. The header is stripped before the upstream call (`src/proxy/http.rs:140`), so no other party receives it on this path. A stored record therefore works here.
- The header is read at one place, `extract_execution_nonce_from_maps` (`src/proxy/http.rs:147-156`), called at `src/proxy/router.rs:208`. The nonce reaches the client in the preflight body (`router.rs:288`).

### New file `src/proxy/nonce_handle.rs`

```rust
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use chio_core_types::rng::Rng;
use chio_kernel::SignedExecutionNonce;

/// Wire form: this prefix then 64 lowercase hex characters (72 characters).
pub(crate) const EXECUTION_NONCE_HANDLE_PREFIX: &str = "nonceh1.";
pub(crate) const EXECUTION_NONCE_HANDLE_BYTES: usize = 32;
pub(crate) const EXECUTION_NONCE_HANDLE_WIRE_LEN: usize = 72;
/// Records kept at once. At about 8 KiB a record after the cutover this is about 32 MiB.
pub(crate) const MAX_LIVE_EXECUTION_NONCE_HANDLES: usize = 4_096;
/// Response header that carries the handle on a preflight answer.
pub(crate) const CHIO_EXECUTION_NONCE_HANDLE_HEADER: &str = "x-chio-execution-nonce-handle";
const HANDLE_KEY_DOMAIN: &[u8] = b"chio.execution-nonce-handle.v1\0";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum ExecutionNonceHandleError {
    #[error("chio_execution_nonce_handle_malformed")]
    Malformed,
    #[error("chio_execution_nonce_handle_unknown")]
    Unknown,
    #[error("chio_execution_nonce_handle_entropy")]
    Entropy,
    #[error("chio_execution_nonce_handle_time")]
    Time,
}

pub(crate) struct ExecutionNonceHandleStore {
    capacity: usize,
    rng: Arc<dyn Rng + Send + Sync>,
    live: HashMap<[u8; 32], SignedExecutionNonce>,
    expiries: BTreeSet<(i64, [u8; 32])>,
}

impl ExecutionNonceHandleStore {
    pub(crate) fn new(capacity: usize, rng: Arc<dyn Rng + Send + Sync>) -> Self;
    /// Stores `nonce` and returns the wire handle.
    pub(crate) fn insert(
        &mut self,
        nonce: SignedExecutionNonce,
        now: i64,
    ) -> Result<String, ExecutionNonceHandleError>;
    /// Returns a clone of the stored nonce. Does not remove the record.
    pub(crate) fn resolve(
        &mut self,
        presented: &str,
        now: i64,
    ) -> Result<SignedExecutionNonce, ExecutionNonceHandleError>;
    pub(crate) fn len(&self) -> usize;
}
```

Rules:

- **Handle.** 32 bytes from `Rng::fill_bytes`; an entropy error is `Entropy`, with no fallback source. It is a fresh random value and not the `nonce_id`: the `nonce_id` is a UUIDv7 (`mint_execution_nonce_with_reservation`, `crates/kernel/chio-kernel/src/execution_nonce.rs:147`), which is time-ordered, and it is also the replay key inside the signed object. A lookup key must not be predictable from a time, and must not be a value that appears elsewhere.
- **Stored key.** SHA-256 of `HANDLE_KEY_DOMAIN` followed by the 32 bytes. The store never holds the handle itself.
- **Lifetime.** A record lives until `nonce.nonce.expires_at`, the signed expiry. There is no separate TTL. `insert` returns `Time` when `now < 0` or `expires_at <= now`.
- **Pruning.** `insert` and `resolve` first remove every record with `expires_at <= now`.
- **Capacity and eviction.** When `live.len() == capacity` after pruning, `insert` removes the record with the earliest expiry (the first element of `expiries`), then inserts. An evicted handle resolves as `Unknown`. A store built with `capacity == 0` keeps nothing: `insert` returns `ExecutionNonceHandleError::Unknown`.
- **Resolve.** `presented` must be exactly `EXECUTION_NONCE_HANDLE_WIRE_LEN` characters, start with the prefix, and continue with 64 characters from `0-9a-f`; otherwise `Malformed`. A key that is absent is `Unknown`, whether it never existed, expired or was evicted: the three cases give the same answer. The record stays after `resolve`; single use is enforced by the kernel's replay store as today.

### `src/proxy.rs`

Declare the module the way `request_ids` is declared.

### `src/proxy/state.rs`

Add to `ProxyState` (line 149):

```rust
/// Signed execution nonces the direct proxy handed out by handle.
pub(crate) execution_nonce_handles: Mutex<nonce_handle::ExecutionNonceHandleStore>,
```

Initialise it at every `ProxyState { .. }` literal with `Mutex::new(ExecutionNonceHandleStore::new(MAX_LIVE_EXECUTION_NONCE_HANDLES, Arc::new(chio_kernel::rng::OsEntropyRng)))`. The literals are the five that set `minted_request_ids`: `src/proxy/state.rs:735`, `src/proxy/tests.rs:251`, `src/proxy/nonce_tests.rs:58`, `src/proxy/mediated/tests.rs:340`, `src/proxy/state/admission_maintenance_tests.rs:341`.

### `src/proxy/http.rs`

Delete `extract_execution_nonce_from_maps` (lines 147-156). Add:

```rust
/// The presented handle, if the request carries the header.
pub(crate) fn execution_nonce_handle_from_maps(headers: &HashMap<String, String>) -> Option<&str>
```

It returns `crate::evaluator::header_value(headers, CHIO_EXECUTION_NONCE_HEADER)` with no parsing. The request header name `x-chio-execution-nonce` (line 8) and its place in the local-header list (line 140) stay. Add `CHIO_EXECUTION_NONCE_HANDLE_HEADER` to that list so a client-sent copy is never forwarded upstream.

### `src/proxy/router.rs`

- Lines 208-211: replace the JSON decode with a lookup.

  ```rust
  let now = match state.clock.signed_seconds() { Ok(now) => now, Err(error) => return clock::rejection(error) };
  let execution_nonce = match execution_nonce_handle_from_maps(&headers) {
      None => None,
      Some(presented) => match lock(&state.execution_nonce_handles).resolve(presented, now) {
          Ok(nonce) => Some(nonce),
          Err(error) => return execution_nonce_handle_refusal(&error),
      },
  };
  ```

  Use the poisoned-lock handling the file already uses for `minted_request_ids`; a poisoned lock is a 500 refusal, never a pass. The call to `evaluate_with_execution_nonce` (lines 219-226) does not change.

- `fn execution_nonce_handle_refusal(error: &ExecutionNonceHandleError) -> Response`: `Malformed` is 400, `Unknown` is 403, `Entropy` and `Time` are 500. Body `{"error": "<the error string>"}`. No upstream call is made and no nonce is minted on a refusal.

- Lines 270-291 (the answer for a verdict that is neither allow nor deny): when `result.execution_nonce` is `Some`, insert it and answer with the handle.

  ```rust
  let handle = match result.execution_nonce.take() {
      None => None,
      Some(nonce) => match lock(&state.execution_nonce_handles).insert(nonce, now) {
          Ok(handle) => Some(handle),
          Err(error) => return execution_nonce_handle_refusal(&error),
      },
  };
  ```

  The response carries `x-chio-execution-nonce-handle: <handle>` when `handle` is `Some`, and `EvaluateResponse.execution_nonce` is `None` in the body. The signed nonce does not leave the proxy on this path.

- Line 258: the denial suggestion text is owned by `a8a-2`; do not edit it here.

### `README.md`

Where the direct proxy flow is described, add: a preflight answer (HTTP 428) carries `x-chio-execution-nonce-handle`; the retry sends that value in `x-chio-execution-nonce`; the handle is valid until the nonce expires (30 seconds by default) and at most 4,096 are live.

### `docs/protocols/STRUCTURAL-SECURITY-FIXES.md`

At line 451 the sketch reads the signed nonce from the `x-chio-execution-nonce` header. Add one sentence after the code block: the direct proxy carries a handle in that header and resolves it to the nonce it issued.

## 4. Plan corrections that apply

- Ruling of 2026-12-11: the execution nonce goes by reference; the proxy keeps each minted nonce record in a bounded store until it expires; the header carries a random id and not the `nonce_id`; an evicted or unknown id is refused.
- Master plan section 5.2 sets the same rule for capabilities: large signed objects do not travel in headers.
- House rules: no backward compatibility (a JSON nonce in the header is `Malformed`, with no dual parsing), fail closed.

## 5. Dependencies and overlaps

- `a8h-sidecar-evaluate-auth.md` merges first. It edits `src/proxy/nonce_tests.rs` and `src/proxy/tests.rs`.
- `a8a-2-capability-by-reference-sidecar.md` edits `src/proxy/http.rs`, `src/proxy/router.rs` and `src/proxy/state.rs` (capability lines). The two cards touch different functions; the second to merge rebases.
- The store here and the capability handle store in `a8a-capability-by-reference.md` are separate on purpose: different lifetime source, different owner crate, no caller binding here.

## 6. Must not change

- `SignedExecutionNonce`, `ExecutionNonce`, `NonceBinding` and everything in `crates/kernel/chio-kernel/src/execution_nonce.rs`.
- The binding check. The kernel still compares every `bound_to` field with the request on the retry and still refuses a replay. This card adds no second check and removes none.
- `ChioHttpRequest.execution_nonce` and the `/chio/evaluate` body and answer (`src/proxy/sidecar.rs:67`).
- `/v1/evaluate` and `/v1/reconcile` in `src/proxy/mediated.rs` and `src/proxy/mediated/authenticated.rs`.
- `chio_http_core::EvaluateResponse`.

## 7. Tests

Unit tests in `src/proxy/nonce_handle.rs` (`#[cfg(test)] mod tests`, with a deterministic test `Rng` and a nonce built by a helper):

- `insert_returns_prefixed_72_character_lowercase_handle`
- `store_key_is_not_the_handle_bytes`
- `resolve_returns_the_inserted_nonce`
- `resolve_twice_returns_the_nonce_twice`
- `resolve_refuses_unknown_handle`
- `resolve_refuses_handle_at_expiry_second`
- `resolve_refuses_uppercase_hex_wrong_prefix_wrong_length_and_json`
- `insert_refuses_already_expired_nonce`
- `insert_at_capacity_evicts_earliest_expiry`
- `evicted_handle_resolves_as_unknown`
- `expired_records_are_pruned_before_capacity_is_checked`
- `zero_capacity_store_keeps_nothing`
- `entropy_failure_is_an_error_and_stores_nothing`

In `src/proxy/nonce_tests.rs`:

- Change `proxy_handler_returns_strict_execution_nonce_before_upstream_dispatch` (line 241): read the handle from the `x-chio-execution-nonce-handle` response header, assert `preflight.execution_nonce.is_none()`, and present the handle on the retry.
- `proxy_retry_with_unknown_handle_is_refused_403_and_upstream_is_not_called`
- `proxy_retry_with_signed_nonce_json_in_header_is_refused_400`
- `proxy_retry_with_handle_for_different_body_is_refused`
- `proxy_retry_with_handle_for_different_path_is_refused`
- `proxy_handle_cannot_be_used_twice`
- `proxy_retry_after_nonce_expiry_is_refused` (test clock moved past `expires_at`)
- `proxy_retry_with_evicted_handle_is_refused` (state built with capacity 1; two preflights; the first handle is refused)
- `client_sent_handle_response_header_is_not_forwarded_upstream`

No test is deleted.

## 8. Acceptance evidence

```
cargo check -p chio-api-protect --all-targets
cargo test -p chio-api-protect
cargo clippy -p chio-api-protect --all-targets -- -D warnings
```
Exit 0; tests print `test result: ok` with 0 failed.

```
git grep -n 'extract_execution_nonce_from_maps' -- crates/products/chio-api-protect
```
Prints nothing.

```
git grep -n 'execution_nonce_handles' -- crates/products/chio-api-protect/src/proxy/router.rs
```
Prints two lines (resolve and insert).

```
git grep -n "$(printf '\342\200\224')" -- crates/products/chio-api-protect/src/proxy/nonce_handle.rs
```
Prints nothing.

## 9. Unverified

- **Whether this path runs outside tests.** On `origin/main` the only code that installs a nonce store on the direct proxy's authority is `RequestEvaluator::enable_strict_execution_nonce_for_tests` (`src/evaluator.rs:304-316`, under `#[cfg(test)]`). No non-test caller of `HttpAuthority::set_execution_nonce_store` was found in `chio-api-protect` outside the mediation kernel (`src/proxy/mediated.rs:181`), which is a different kernel and takes the nonce in the body. If that is right, the direct proxy never mints a nonce in a release build and the header path is exercised by tests only. Reported to the plan steward; the card is written as ruled.
- What the kernel does with a presented nonce when no nonce store is configured was not read.
- That the request body, path and caller identity are inside the binding the kernel checks on the HTTP path (through `parameter_hash` over the projected request, `crates/platform/chio-http-core/src/authority.rs:1027-1039`) was inferred and not traced into the kernel. The two "different body" and "different path" tests decide it. If either passes where it must refuse, stop and ask the plan steward; do not add a binding check in the proxy on your own.
- Whether a preflight on this path holds a budget reservation that an evicted handle would strand until expiry was not checked (`reserved_hold_id` is set on the mediated path; the direct path was not traced).
- How `header_value` treats a request with two `x-chio-execution-nonce` headers was not read. If the map keeps one of them, add a refusal for a duplicated header in `router.rs` from the raw `HeaderMap` and a test for it.
- The helper used to take the `minted_request_ids` lock, and its poisoned-lock response, were not read; `lock(..)` above stands for it.
- `state.clock.signed_seconds()` and `clock::rejection` were read by signature only (`src/proxy/clock.rs:27, 55`).
- Whether `EvaluateResponse.execution_nonce` is skipped or written as `null` when `None`.
- The 8 KiB record size is an estimate from the `sig1.` length plus the nonce fields.
