# a8aa: an enabled trust family with an empty key set refuses to start

Size S. Steward card, 2026-12-12, from the chio-docs operator guide via chio-lead. Follow-up on main after a8o and a8q merge.

## 1. Goal

Today an empty `--trusted-*-key` set (and its configuration-file equivalents) loads, then refuses every artifact at use (a8q, a8o and others). That fails closed, but the operator finds out late. This card makes it stricter: if the feature that uses a trust family is enabled and its key set is empty, the process refuses to start with a named error. The use-time refusal stays as a second check.

## 2. Branch

`pq/a8aa`, from arc `main` after a8o and a8q merge.

## 3. Scope

- List every `--trusted-*-key` (and `trusted_*_keys` config) family in `crates/products/chio-cli` and `crates/platform/*`. Grep one directory at a time, never from the repo root. For each family, give the flag, the feature that uses it, and where the set is loaded.
- For each family, at startup: when the feature is enabled and the set is empty, return `StartupError::EmptyTrustSet { family: &'static str, flag: &'static str }`. The message names the flag to set. Nothing is generated or defaulted.
- When the feature is disabled, an empty set is allowed. A non-empty set for a disabled feature is refused as a configuration error (`TrustSetForDisabledFeature`), so a typo cannot silently leave a feature off.
- The use-time refusal in each verifier is unchanged.

## 4. Tests

For each family:
- `<family>_enabled_with_empty_trust_set_refuses_to_start`
- `<family>_disabled_with_trust_set_is_refused`
- `<family>_enabled_with_keys_starts`
- `<family>_use_time_refusal_still_holds`, which builds the verifier with an empty set directly and checks the artifact is refused.

## 5. Acceptance

- The family list in the PR body, with file:line for each.
- All tests pass.
- The operator guide's startup section (chio-docs) names each error.

## Review bar

- Fail-closed startup and fail-closed use (bar point 5).
- One negative test per family per property (point 6).
- No state with "feature on, trust empty" can run (point 7).
