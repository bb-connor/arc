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

- The k8s webhook (`sdks/k8s/webhooks/capability.go:28, 225-250`) admits a token signed by a trusted kernel key and enforces scope and parameter binding. It accepts `caveats`, `scope_attenuations`, `aggregate_invocation_budget`, `attenuation_proof` and `root_anchor` as known members but does not enforce them. The signature covers them, so it is not a bypass, but a restriction the enforcer ignores fails open. The wave 7 card must either enforce each restriction member or refuse a token that carries one.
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
