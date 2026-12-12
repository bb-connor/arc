# a8ah: replace or upgrade unmaintained crates (four small PRs)

Phase A, low priority, on main (chio-lead, 2026-12-12; MAIN-GREEN). Each PR removes its `deny.toml` ignore. Ignores that stay until a PR lands must carry the advisory id, why Chio is not exposed, and an expiry (a8ag rule). Source: the chio-workers cargo-deny triage of main, plus the steward's manifest read of `origin/main` `2949907fc5`.

## a8ah-1: jwt, via oci-distribution (FIRST; auth-adjacent). Size S. Owner WS4.

- **Path:** `jwt 0.16.0` (unmaintained) <- `oci-distribution 0.11.0` <- `chio-guard-registry`, the only direct user.
- **Change:** move `chio-guard-registry` to the maintained successor client (`oci-client`). If that client still pulls an unmaintained JWT crate, the PR reports it. Registry token handling must keep its current checks: audience, expiry, and refusal of `alg: none`. The PR lists each.
- **Timing:** the cutover bans Sigstore in the guard registry (owner `w2-sweep`). This PR touches only the OCI client and lands on main first.
- **Tests:** the existing guard-registry tests pass, plus `registry_token_with_alg_none_is_refused` and `expired_registry_token_is_refused`. If the client exposes a seam for those, use it; otherwise the PR says why not.

## a8ah-2: chrono and chrono-tz. Size M (28 direct users). Owner WS4.

- **Path:** `chrono 0.4.44` and `chrono-tz 0.10.4` are unmaintained. There are 28 direct users of chrono, including chio-kernel, chio-guards, chio-policy, chio-credentials, chio-custody-hw and chio-tee. `chio-policy` is the only direct user of chrono-tz. There is also a transitive path through `cbor-diag` <- `aws-smithy-protocol-test` (AWS SDK).
- **Change:** replace the direct uses with one maintained time crate, named in the PR with its reason (`jiff`, which covers time zones, or `time` plus a tz database). Every timestamp's wire form and parsing stays byte-identical, and the PR adds round-trip tests over the current vectors. The AWS path is upstream: keep an ignore with an expiry until the SDK drops it.
- **Split:** the PR may split by crate group if a single PR is too big to review.

## a8ah-3: humantime, via opentimestamps. Size S. Owner WS6.

- **Path:** `humantime 2.3.0` <- `env_logger 0.10.2` <- `opentimestamps 0.2.0` <- `chio-anchor`.
- **First, check survival.** Does chio-anchor's OpenTimestamps code survive the cutover? OTS commitments are hash-based, so the anchoring survives unless the role table deletes its flow. Check the anchor rows in `role-table-ruled.md` and `deleted-id-reachability.md`.
  - If it survives: upgrade `opentimestamps`, or patch it to drop `env_logger` from its normal dependencies. A library should not force a logger.
  - If not: the code goes with its owner card, and this PR only removes the ignore after that.

## a8ah-4: pin-utils. Size XS. Owner WS4.

- **Path:** `pin-utils 0.1.0` <- `aws-smithy-http` <- the AWS SDK (`aws-sdk-bedrockruntime`) <- `chio-bedrock-converse-adapter` <- `chio-provider-conformance`. The advisory gives no safe upgrade.
- **Change:** upgrade the AWS SDK crates to a release that no longer depends on pin-utils, if one exists. Otherwise keep the ignore with an expiry and re-check monthly. Separately, replace any direct `pin_mut!` use in Chio code with `core::pin::pin!`. The PR greps for these.

## Review bar

Each item of the cards/README review bar applies. Each PR removes exactly its ignore, and the wire formats do not change.
