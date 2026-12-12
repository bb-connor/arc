# A8t: remove `chio_approval_node` from `chio-langgraph`

A security fix in the style of `a8l-fastapi-approval-decorator-removal.md`, found while checking the other SDKs for the same pattern. It does not depend on the post-quantum work. Phase A, normal order (lead ruling 2026-12-11): the defect is latent with the shipped client (section 3, "Reachability").

## 1. Goal

`chio-langgraph` no longer exports `chio_approval_node` or its helper types. The node is documented as a Chio-governed human approval gate, but it takes the decision from the graph's resume value and never asks the sidecar whether an approval exists. Nothing on `main` can back it without a larger feature (section 4), so it is deleted, with its tests and documentation. Nothing replaces it in this card.

## 2. Branch

`pq/a8t`, from `main`. Alone. No card must merge first, and no card waits on it.

## 3. Files and crates

Paths and line numbers checked on arc `origin/main` at `2949907fc5`. Package: `sdks/python/chio-langgraph`.

### Evidence: the trace

`src/chio_langgraph/approval.py`, function `_dispatch` inside `chio_approval_node` (lines 143 to 275):

1. Line 166: `receipt = await config.chio_client.evaluate_tool_call(capability_id=..., tool_server=..., tool_name=..., parameters=...)`.
2. Lines 206 to 207: if the decision is `pending_approval`, an approval id is read from the receipt's evidence (`_approval_id_from_receipt`, lines 309 to 316). Lines 221 to 231: if the decision is allow, the local `approval_policy` decides whether to pause (default: always).
3. Lines 236 to 255: a payload is built (the sidecar's approval id, or a locally generated `approval-<12 hex>`), handed to the optional `dispatcher` hook, and passed to `langgraph.types.interrupt`.
4. Lines 257 to 258: the value the interrupt returns is normalised by `_normalise_resolution` (lines 339 to 385). `True`, `"approved"`, `{"approved": true}`, `{"outcome": "approved"}` and `ApprovalResolution(outcome="approved")` all count as approved.
5. Line 275: the node body runs.

Between step 3 and step 5 there is no call to the sidecar. The resume value is not compared with a stored resolution; no approval id is redeemed or consumed; no approver signature is read; `approver` is a free string. This holds on the `pending_approval` branch too, where the kernel itself asked for an approval. The file calls none of the client's approval methods.

Who supplies the resume value: whoever resumes the graph thread with `Command(resume=...)`. That is the host's own code, and, where the host exposes graph runs over an API, any client allowed to post to that thread. The node does not tell the requester from the approver.

Reachability on `main`: `ChioClient.evaluate_tool_call` is declared `-> NoReturn` and always raises `ChioDeniedError` (`sdks/python/chio-sdk-python/src/chio_sdk/client.py:508-580`), so with that client step 1 raises and the body is never reached. The approved path runs with any client object whose `evaluate_tool_call` returns a receipt: the package's own tests do this with `chio_sdk.testing.MockChioClient` (`tests/test_redaction.py:15`, `tests/test_approval_node.py:43`) and a fake interrupt that returns `True` or `{"outcome": "approved"}` (`tests/test_approval_node.py:99`, `128`). So the defect is latent with the production client and present with any other.

What the documentation says: `README.md:212-262` ("wraps a node that must wait for a human decision", sample comment `# Only reached after a human approves.`), `README.md:3-7`, the module docstring of `approval.py` (lines 1 to 9, "Bridges ... to Chio's `Verdict::PendingApproval` path") and the `ApprovalRequestPayload` docstring ("the sidecar is the system of record for approval state").

### Edits

**`sdks/python/chio-langgraph/src/chio_langgraph/approval.py`.** Delete the file.

**`sdks/python/chio-langgraph/src/chio_langgraph/__init__.py`.**

- Module docstring: lines 3 to 6 become "Wraps LangGraph (:mod:`langgraph`) so every node transition in a state graph flows through the Chio sidecar for capability-scoped authorization." Delete the `chio_approval_node` bullet (lines 17 to 20) and the `ApprovalRequestPayload` / `ApprovalResolution` bullet (lines 23 to 24).
- Delete the import block `from chio_langgraph.approval import (...)` (lines 29 to 36).
- Delete from `__all__`: `"ApprovalDispatcher"`, `"ApprovalPolicy"`, `"ApprovalPolicyDecision"`, `"ApprovalRequestPayload"`, `"ApprovalResolution"` (lines 48 to 52) and `"chio_approval_node"` (line 60).

**`sdks/python/chio-langgraph/src/chio_langgraph/errors.py`.**

- `ChioLangGraphError` docstring (lines 12 to 15): the first sentence becomes "Raised when the Chio kernel denies a node's sidecar evaluation." Delete "or when an :func:`chio_approval_node` receives a denial from the human approver".
- `ChioLangGraphConfigError` docstring (lines 66 to 69): delete ", or an ``chio_approval_node`` missing an approval policy" and put "or" before "a subgraph scope broader than its parent ceiling".
- The `approval_id` parameter and attribute of `ChioLangGraphError` (lines 30, 41, 54) stay; they are part of the error type and read nothing.

**`sdks/python/chio-langgraph/src/chio_langgraph/nodes.py`.** No change. `_state_to_parameters` (line 189) stays; `chio_node` uses it (line 79).

**`sdks/python/chio-langgraph/tests/test_approval_node.py`.** Delete the file. Every test in it asserts the removed behaviour (#2054).

**`sdks/python/chio-langgraph/tests/test_redaction.py`.**

- Imports (lines 8 to 13): remove `ApprovalResolution` and `chio_approval_node`.
- Delete the class `TestChioApprovalNodeRedacts` whole (line 240 to the end of the file, line 316): `test_approval_payload_carries_redacted_parameter_hash` and `test_approval_node_custom_policy_replaces_default` (#2054).
- Delete the helper class `_FakeInterrupt` (line 57) if nothing else in the file uses it after the deletion (its only uses found are lines 253 and 294).

**`sdks/python/chio-langgraph/tests/test_public_surface.py` (new).** See section 7.

**`sdks/python/chio-langgraph/README.md`.**

- Lines 3 to 7 become: "LangGraph integration for the [Chio protocol](../../../spec/PROTOCOL.md). Plugs into LangGraph's state-graph model so every node transition is capability-checked via the Chio sidecar kernel."
- Line 101: "The existing `chio_node` and approval wrappers remain available" becomes "The existing `chio_node` wrapper remains available"; the next sentence becomes singular ("Its local effects do not acquire ...").
- Delete the section "## HITL approval node" whole: from the heading at line 212 to the line before "## Subgraph scope ceiling" (line 275).
- Errors list (lines 317 to 324): delete "or when an approval node receives a denial from the human reviewer", ", and (for approval nodes) `approval_id`", and ", or an `chio_approval_node` wired without the required graph config"; fix the commas.

**`sdks/python/chio-langgraph/pyproject.toml`.** Line 8 description becomes `"LangGraph integration for the Chio protocol -- per-node capability scoping, delegation attenuation"`. Version unchanged.

**`sdks/python/chio-langgraph/CHANGELOG.md`.** Under `## Unreleased` (line 8) add:

```
- Security: removed `chio_approval_node`, `ApprovalRequestPayload`,
  `ApprovalResolution`, `ApprovalDispatcher`, `ApprovalPolicy` and
  `ApprovalPolicyDecision`. The node was documented as a human approval gate
  but ran its body on any resume value of `True` or `"approved"`, without
  asking the sidecar whether an approval existed. Use the sidecar approval
  flow (`POST /approvals/submit`, then redeem the returned `approval_id` in
  the `POST /v1/evaluate` body).
```

Earlier entries that name `chio_approval_node` (lines 23, 29, 51) are history and stay.

**`CHANGELOG.md`** (repo root). Under `## [Unreleased]`, `### Security` (line 66), add:

```
- `chio-langgraph`: removed `chio_approval_node` and its helper types. The
  node proceeded on the graph's resume value without checking the sidecar's
  stored approval.
```

**`docs/protocols/HUMAN-IN-THE-LOOP-PROTOCOL.md`** (arc docs; edited in this card's PR).

- Delete the sentence at line 898 ("The `chio_langgraph` SDK handles this automatically in `chio_approval_node`:") and the code block that follows it (the fence opening at line 900 through its closing fence at line 912), and one of the blank lines left behind. The text before it, which shows the approval token passed by hand, stays.
- "Phase 4: Framework Integration" (line 1307): delete item 1 ("Update `chio-langgraph` with `chio_approval_node` wrapper.") and renumber the items after it.

**`docs/protocols/LANGGRAPH-INTEGRATION.md`** (arc docs; edited in this card's PR).

- Section "3.3 Human-in-the-Loop as Approval Guard" (heading at line 162 to the line before "### 3.4 Multi-Agent Delegation"): keep the heading and replace the body with: "`chio-langgraph` ships no approval node. An earlier `chio_approval_node` wrapper was removed because it took the decision from the graph's resume value and did not check it against the sidecar. A graph that needs human approval submits the invocation at `POST /approvals/submit` and redeems the returned `approval_id` in the body of `POST /v1/evaluate`; see `HUMAN-IN-THE-LOOP-PROTOCOL.md`."
- Line 311 (`approval.py             # chio_approval_node, guard-to-interrupt bridge` in the package layout listing): delete the line.

**Who edits which docs, so two changes do not collide.** This card's PR edits the arc files above and nothing outside arc. The chio-docs owner edits the published site sources in chio-world (`integrations/langgraph` and `figures/stream-check-model.ts`). The worker does not open or change chio-world.

### Search record

Searched on `origin/main` for `chio_approval_node`, `ApprovalRequestPayload` and `ApprovalDispatcher`, each folder on its own:

| Folder | Result |
|---|---|
| `sdks/python/chio-langgraph` | The sites in this card. No hit under its `examples` or `qualification` folders. |
| `sdks/python/chio-hermes`, `sdks/typescript`, `sdks/go` | No hit. |
| `examples`, `integrations` | No hit. |
| `docs/sdk`, `docs/guides`, `docs/integrations`, `docs/reference`, `docs/start-here`, `docs/architecture`, `docs/adr`, `docs/cli`, `docs/guards`, `docs/security`, `docs/standards`, `docs/strategy` | No hit. |
| `docs/protocols` | `HUMAN-IN-THE-LOOP-PROTOCOL.md:898, 901, 1307`; `LANGGRAPH-INTEGRATION.md:168, 170, 187, 311`. In this card. |
| `crates`, `spec` | No hit. |

The same-pattern search across every other SDK folder is in `a8l-fastapi-approval-decorator-removal.md` section 3; `chio-langgraph` was the one further site it named.

## 4. Plan corrections that apply

- Lead standard, 2026-12-11: an approval gate whose decision is not checked against the sidecar's stored resolution is a bypass; fix it fail closed, or delete it if nothing real backs it.
- Why deletion and not binding. The real flow on `main` is `POST /approvals/submit` with the full signed capability and the exact arguments, an approver-signed response at `/approvals/{id}/respond`, and redemption by `approval_id` in the body of `POST /v1/evaluate` (`crates/products/chio-api-protect/src/proxy/approval.rs:353-402`). Redemption there opens a reservation that is not execution permission: the caller must then go through `/v1/caller/start` and `/v1/caller/report` with the control credential (`chio_sdk/client.py:636-760`). A node bound to the sidecar would have to carry the full token, run that whole flow and hold the control credential. That is a feature, not a fix, and it is not carded. The node's own evaluation call cannot authorize anything on `main` either (`evaluate_tool_call` always raises).
- House rule: no shims. No alias, no deprecation warning, no stub that raises.
- Version and changelog: the package has its own `CHANGELOG.md` with an `Unreleased` section, so the entry goes there and in the root file; no version change.

### Text for the pull request

> `chio-langgraph` exported `chio_approval_node`, documented as a Chio-governed human approval gate. The node paused the graph and then ran its body whenever the graph was resumed with `True`, `"approved"` or `{"outcome": "approved"}`. It never asked the sidecar whether an approval had been granted for that request, did not redeem an approval id and did not check an approver, so anything able to resume the graph could approve its own request. With the shipped `ChioClient` the node could not be reached, because its evaluation call always raises; with any other client it ran as described. This change removes the node, its helper types, its tests and its documentation. Applications that need human approval use the sidecar flow: `POST /approvals/submit`, an approver's signed response at `/approvals/{id}/respond`, and redemption of the returned `approval_id` in the body of `POST /v1/evaluate`. Tests that asserted the removed behaviour are deleted (#2054).

## 5. Dependencies and overlaps

- None must merge first.
- No other card in `cards/` lists a file under `sdks/python/chio-langgraph` (checked by file name in the a8a-3b and a8h file lists; a8a-3b notes that `chio-langgraph` is not in its scope).
- Root `CHANGELOG.md` is also edited by `a8l-fastapi-approval-decorator-removal.md` (one entry under the same heading). Whichever merges second keeps both entries.

## 6. Must not change

- `chio_node`, `ChioGraphConfig`, `enforce_subgraph_ceiling`, `ChioProcessToolNode`, `ProcessTool`, `ChioProcessToolError`, `process_operation_key`.
- `process.py`'s handling of a `pending_approval` verdict (lines 232 to 236): it stops the graph and is not an approval gate.
- The sidecar approval routes and the Python client's approval methods.
- `chio_sdk.testing.MockChioClient`.
- No new node, hook or option.

## 7. Tests

New file `sdks/python/chio-langgraph/tests/test_public_surface.py`:

```python
"""The approval node and its helper types are not part of the package."""

import importlib

import pytest

import chio_langgraph

REMOVED = (
    "chio_approval_node",
    "ApprovalRequestPayload",
    "ApprovalResolution",
    "ApprovalDispatcher",
    "ApprovalPolicy",
    "ApprovalPolicyDecision",
)


@pytest.mark.parametrize("name", REMOVED)
def test_removed_name_is_not_exported(name: str) -> None:
    assert not hasattr(chio_langgraph, name)
    assert name not in chio_langgraph.__all__


def test_approval_module_is_gone() -> None:
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("chio_langgraph.approval")


def test_chio_approval_node_is_not_importable() -> None:
    with pytest.raises(ImportError):
        from chio_langgraph import chio_approval_node  # noqa: F401
```

Deleted (#2054): every test in `tests/test_approval_node.py`; `test_approval_payload_carries_redacted_parameter_hash` and `test_approval_node_custom_policy_replaces_default` in `tests/test_redaction.py`.

The remaining tests in `tests/test_redaction.py`, `tests/test_chio_node.py`, `tests/test_process_node.py` and `tests/test_subgraph_scoping.py` must pass unchanged.

## 8. Acceptance evidence

```
cd sdks/python/chio-langgraph && uv run pytest
```

Must print nothing:

```
git grep -n 'chio_approval_node' HEAD -- sdks/python/chio-langgraph/src sdks/python/chio-langgraph/README.md sdks/python/chio-langgraph/pyproject.toml sdks/python/chio-langgraph/examples sdks/python/chio-langgraph/qualification
git grep -n -E 'ApprovalRequestPayload|ApprovalDispatcher|ApprovalPolicy|ApprovalResolution' HEAD -- sdks/python/chio-langgraph/src sdks/python/chio-langgraph/README.md
git grep -n 'chio_approval_node' HEAD -- examples
git grep -n 'chio_approval_node' HEAD -- docs ':!docs/protocols/LANGGRAPH-INTEGRATION.md'
git grep -c 'chio_approval_node' HEAD -- docs/protocols/LANGGRAPH-INTEGRATION.md   # must print exactly 1: the sentence that says it was removed
git grep -n 'chio_approval_node' HEAD -- integrations
git grep -n 'chio_approval_node' HEAD -- crates
git grep -n 'chio_approval_node' HEAD -- spec
git ls-files sdks/python/chio-langgraph/src/chio_langgraph/approval.py sdks/python/chio-langgraph/tests/test_approval_node.py
git grep -n "$(printf '\342\200\224')" HEAD -- sdks/python/chio-langgraph/src sdks/python/chio-langgraph/tests/test_public_surface.py
```

`chio_approval_node` remains only in `sdks/python/chio-langgraph/tests/test_public_surface.py`, the two changelogs and the one sentence in `docs/protocols/LANGGRAPH-INTEGRATION.md`.

## 9. Unverified

- No test was run. `uv run pytest` is taken from the package layout (`pyproject.toml`, `uv.lock`, `tests`).
- `chio_node` and every other adapter that holds only a capability id also get a denial on every call on `main`: `ChioClient.evaluate_tool_call` always raises by design (`sdks/python/chio-sdk-python/src/chio_sdk/client.py:508-580`, "A capability id alone must never authorize execution"). That was true before this card and is not changed by it; the deletion does not break them.
- `docs` folders not named in the search record (for example `docs/research`, `docs/superpowers`, `docs/reviews`, `docs/papers`) were not searched when this card was written; the acceptance search covers all of `docs`. If it finds a dated plan, review or research note, leave that file and exclude it by path, saying so in the PR text.
- The line numbers in the two `docs/protocols` files are from reading them on `origin/main` (the closing fence at 912 and the end of section 3.3 were read, not counted by a tool); confirm in the file.
- The chio-world files are named as the chio-docs owner gave them; they were not opened.
- `tests/test_redaction.py` was read at its imports, lines 225 to 242 and the lines that name the approval node; that `_FakeInterrupt` and any other helper are used only by the deleted class is for the worker to confirm.
- README line numbers for the errors list (317 to 324) and the end of the HITL section (274) are from reading the file on `origin/main`; confirm in the file.
- Whether the package's `examples` and `qualification` folders import `chio_langgraph.approval` under another spelling: a search for `approval` across the package found no hit in either folder.
- Who can resume a graph thread in a given deployment follows from how LangGraph's `Command(resume=...)` works; no deployment was inspected.
- Whether any CI job pins the package's public names (an API snapshot) was not checked.
