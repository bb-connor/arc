# a8ad: no forgeable receipt verifier in chio-bedrock, and no seed in an example request

Phase A fast-track (steward, 2026-12-12; this applies the lead's pre-ruling that trust must not come from what the caller controls). Size **S**. Owner WS5. Branch `pq/a8ad` from `origin/main`. Source: chio-docs skeleton `skel-w7-sdks.md` (lines 232, 309) and `skel-w7-examples.md` (line 191), confirmed by the steward on `origin/main` `2949907fc5`.

## 1. Findings

1. **chio-bedrock: the default receipt verifier accepts a MAC under a public constant.** `receipt.py:21` sets `DEFAULT_SIGNING_KEY = "chio-bedrock-local-verifier"`. `_sign_body` (`:136-142`) writes HMAC-SHA256 under that key into the receipt's `signature` member. `verify_receipt(receipt, signing_key=DEFAULT_SIGNING_KEY)` (`:472-490`) returns `True` for such a receipt. `client.py:10, 47-48` makes `issue_receipt` and `verify_receipt` the client's defaults, and `__init__.py:7-21` exports both. Anyone can produce a receipt this verifier accepts, and the `signature` name invites a reader to treat it as a kernel signature. The real Ed25519 path (`:16-17, 125-133`) is next to it.
2. **Example: a private seed travels in a request body.** `examples/internet-of-agents-incident-network/orchestrate.py:294` sends `provider_coordinator_seed_hex` to the coordinator service (`services/coordinator.py:31, 74`). An example teaches deployment patterns, and this one teaches moving a private key over HTTP.

## 2. Change

1. **chio-bedrock:** delete `DEFAULT_SIGNING_KEY`, `_sign_body`, the HMAC branch of `issue_receipt`, and the MAC `verify_receipt`. The client's defaults become:
   - for issuing, none: a caller must pass an issuer backed by a kernel;
   - for verifying, the existing asymmetric verifier, with a required trusted kernel key set.

   An empty set raises before any check. `DEFAULT_KERNEL_KEY = "chio-bedrock-sdk-local-kernel"` (`:19`), a placeholder string in a key position, is deleted too. A receipt without a kernel signature is refused. There is no local-only mode. Tests that used the MAC path move to the asymmetric path with fixture keys.
2. **Example:** the coordinator generates or loads its own identity at its own start (`coordinator.py`). The orchestrator receives only its public key, through the existing public-key exchange the example already uses for `provider_executor_public_key`. `provider_coordinator_seed_hex` is deleted from the request model, and the model refuses unknown members.

## 3. Tests

- `bedrock_receipt_with_a_mac_signature_is_refused`
- `bedrock_client_without_trusted_kernel_keys_raises`
- `bedrock_receipt_signed_by_an_untrusted_key_is_refused`
- `bedrock_has_no_default_signing_key` (a module attribute check)
- `coordinator_request_carrying_a_seed_member_is_refused` (example test)
- A grep gate: no `seed_hex` member in any request model under `examples/`, and no `hmac.new` in `sdks/python/packages/*/receipt*.py`.

## 4. Must not change

Other SDK packages. The wave 7 SDK cards move every SDK to ML-DSA-87, and this card does not do that work.

## 5. Notes for the wave 7 SDK card (not this card)

- The k8s webhook (`sdks/k8s/webhooks/capability.go:28, 225-250`) admits a token signed by a trusted kernel key and enforces scope and parameter binding. It accepts `caveats`, `scope_attenuations`, `aggregate_invocation_budget`, `attenuation_proof` and `root_anchor` as known members but does not enforce them. A signed restriction still fails open if ignored. Phase A card a8ae-3 owns enforce-or-refuse. Wave 7 reruns its vectors after migration.
- There are at least six hand-written copies of the signing wrapper in SDKs. Each moves to the generated vectors and the shared wrapper, and none survives as a copy.

## Review bar

Each item of the cards/README review bar applies. In particular:
- No verifier accepts a value anyone can compute.
- No private key leaves the process that owns it.
- The PR body uses hardening language only.

## Added (steward, 2026-12-12, from the worker's read)
Second commit, the same class and the same example:
- `services/approval.py:18` `DEFAULT_APPROVER_SEED_HEX = "11"*32` signs approval tokens under a public constant when the env var is unset. The constant is deleted, the approval service generates or loads its own identity at start (the coordinator pattern), and it refuses to start with an explicit public seed. Test: `approval_service_has_no_default_seed`.
- `approval.py:38` reads `public_key_hex`, which `Identity` does not have; it becomes `.pk`.
- The unused `uuid` import is removed.
- **Third commit (steward, 2026-12-12):** in `incident_network`, `capabilities.py` `verify_approval` verifies under the token's own `approver` key, and `executor.py:119` and `verify.py:159` pin nothing. Both consumers require a configured `trusted_approver_pk` from an independent configuration source. Neither a request nor the evidence bundle supplies the pin. Exercise both paths with a valid pinned token, a missing pin and a different signer (`approval_from_an_untrusted_approver_is_refused`).
- **Gate widened** to all of `examples/**`. The `hello-django` `SECRET_KEY` and `internet_web3` `chio_cli.py:24` `PASSPORT_ISSUER_SEED_HEX` (a seed derived from a public string) are fixed: both come from the environment, with no default, and the code refuses to start without them. Extend `scripts/check-sdk-example-key-hygiene.py` (a507e4e539) to check `SECRET_KEY` and `*_SEED_HEX`. Regression fixtures must reject both a literal and the public-string derivation and accept a required environment lookup. Update the example launchers and docs to provision fresh values. Test missing and empty values without logging the secrets.

## Bedrock development dependency review, 05:49 ET

The Bedrock step on A8AD `3d9fe70715` exited 1 during dependency resolution. [Draft #2142](https://github.com/bb-connor/arc/pull/2142) at `322fb3a195` replaces only the development stub requirement with `mypy-boto3-meteringmarketplace>=1.40,<2`. The runtime dependencies are unchanged.

W4C matched all eight tracked package files in each Mac archive to the corresponding Git tree. The saved CPython 3.13.5 runs passed 19 tests on #2142 and 22 on combined tree `242c37b62b`. Both resolved metering stubs 1.44.1. The combined suite adds five test names and removes two relative to standalone.

W4D owns the isolated workstation follow-up after the original run finishes. Preserve the original failure. Require all 22 names from the combined test source in the XML result with no failures, errors or skips. The Mac results cover local package tests only.
