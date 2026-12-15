# A8l: remove the `chio_approval` decorator from `chio-fastapi`

A security fix found while tracing header carriers for master plan item A8. It does not depend on the post-quantum work and merges ahead of order as soon as it is green (lead ruling 2026-12-11).

## 1. Goal

`chio-fastapi` no longer exports `chio_approval`. The decorator is documented as requiring human approval, but it only checks that the request has a non-empty `X-Chio-Approval` header. It is deleted, with its export, tests and documentation. Nothing replaces it in this card.

## 2. Branch

`pq/a8l`, from `main`. Alone. No card must merge first, and no card waits on it.

## 3. Files and crates

Paths and line numbers checked on arc `origin/main` at `2949907fc5`. Package: `sdks/python/chio-fastapi` (Python, version `0.1.0` in `pyproject.toml`).

**`sdks/python/chio-fastapi/src/chio_fastapi/decorators.py`.**

- Delete the function `chio_approval` whole (lines 185 to 247: the `def` at 185 through its `return decorator`, including the header read at 221, the `request.state.chio_approval` assignment at 234 and the `_chio_approval` attribute at 241).
- Module docstring (lines 1 to 27): in line 3 to 5, change "evaluate Chio capabilities, approval requirements, and budget limits" to "evaluate Chio capabilities and budget limits"; in the usage block, change the import at line 9 to `from chio_fastapi import chio_requires, chio_budget` and delete the `/tools/transfer` sample (the five lines at 16 to 20 that start with `@app.post("/tools/transfer")`, and the blank line after them).
- Nothing else in the file changes. `chio_requires` and `chio_budget` are not touched.

**`sdks/python/chio-fastapi/src/chio_fastapi/__init__.py`.**

- Line 3 becomes `from chio_fastapi.decorators import chio_requires, chio_budget`.
- Delete `"chio_approval",` from `__all__` (line 14).

**`sdks/python/chio-fastapi/tests/test_decorators.py`.**

- Line 11 becomes `from chio_fastapi.decorators import chio_requires, chio_budget`.
- Delete the section comment (lines 218 to 220) and the class `TestChioApproval` whole (lines 223 to 263): `test_missing_approval_returns_403`, `test_with_approval_passes` (it asserts that the header value `approval-tok-abc` is accepted) and `test_metadata_attached`. These tests assert the removed behaviour; they are deleted, not moved. Cite #2054 in the PR text for the deletion.
- Add the class in section 7.

**`sdks/python/chio-fastapi/README.md`.** Lines 41 to 43 become:

```
- Decorators -- `chio_requires` (capability enforcement on a route) and
  `chio_budget` (monetary or quota budget enforcement).
```

**`docs/sdk/PYTHON.md`.** Delete the `@chio_approval` entry: the bold heading at line 460, the sentence at 462, the code block that follows it (the fence opening at 464 through its closing fence), and one of the two blank lines left behind. If the file's table of contents or decorator list names `chio_approval` elsewhere, delete that mention too (none was found by `git grep -n chio_approval origin/main -- docs/sdk`: lines 460 and 466 only).

**`CHANGELOG.md`** (repo root). Under `## [Unreleased]`, `### Security` (line 66), add one entry:

```
- `chio-fastapi`: removed the `chio_approval` decorator. It was documented as
  requiring human approval but accepted any non-empty `X-Chio-Approval` header
  value. Use the sidecar approval flow (`POST /approvals/submit`, then redeem
  the returned `approval_id` in the `POST /v1/evaluate` body).
```

**Not changed, on purpose.**

- `ChioErrorCode.APPROVAL_REQUIRED` (`src/chio_fastapi/errors.py:18`, also in `sdks/python/chio-django/src/chio_django/errors.py:19`) stays. It is an error code name, listed in `tests/test_errors.py:39`, and reads no header.
- `pyproject.toml` version stays `0.1.0`. See section 4.
- No other package. See the search record below.

### Search record: no other reader of the header, no other presence-only approval check

Each folder was searched on its own on `origin/main` for `x-chio-approval`, `x_chio_approval`, `chio_approval`, and for an approval value read from a request header. `x-chio-approval-required` is an unrelated OpenAPI extension name and is not a hit.

| Folder | Result |
|---|---|
| `sdks/python/chio-fastapi` | The sites in this card. |
| `sdks/python/chio-asgi`, `sdks/python/chio-django`, `sdks/python/chio-sdk-python` | No hit. |
| `sdks/python/chio-adapter-base`, `chio-airflow`, `chio-autogen`, `chio-code-agent`, `chio-crewai`, `chio-dagster`, `chio-hermes`, `chio-iac`, `chio-langchain`, `chio-llamaindex`, `chio-mini-swe`, `chio-observability`, `chio-prefect`, `chio-process`, `chio-py`, `chio-ray`, `chio-streaming`, `chio-temporal` | No hit. |
| `sdks/python/chio-langgraph` | `chio_approval_node` only. It is a different function: it evaluates through the sidecar and pauses the graph; it reads no HTTP header. Not in scope. |
| `sdks/python/packages`, `sdks/python/scripts` | No hit. |
| `sdks/typescript/packages` | No hit (`approval_token` appears only as a generated type and in schema tests). |
| `sdks/go` | No hit (generated type names and schema tests only). |
| `sdks/jvm`, `sdks/dotnet`, `sdks/cpp`, `sdks/lambda`, `sdks/k8s`, `sdks/swift`, `sdks/guard` | No hit. |
| `crates` | No hit. |
| `examples` | No hit. No example uses the decorator. |
| `spec` | No hit. |
| `docs/sdk` | `PYTHON.md:460-466`, in this card. |
| `crates/products/chio-cli/templates` | No hit. No scaffold template uses the decorator. |

## 4. Plan corrections that apply

- House rule: fail closed, no shims. The name is removed outright. No alias, no deprecation warning, no stub that raises.
- Version and changelog, by the repo's rules as read: the root `CHANGELOG.md` keeps one `[Unreleased]` section for the next preview and says the published `0.1.0` packages are superseded and are not an upgrade source. So the change gets a `### Security` entry there and no package version change. `chio-fastapi` has no changelog of its own. `CONTRIBUTING.md` has no rule on changelog entries (no mention found).
- Route-level approvals (a sidecar route that checks and consumes an approval for one HTTP request) are a possible later feature. They are not carded.

### Text for the pull request

> `chio-fastapi` exported a decorator, `chio_approval`, documented as requiring human approval above a monetary threshold. It accepted any request that carried a non-empty `X-Chio-Approval` header: the value was never parsed, never sent to the sidecar and never checked against the request, the threshold or the currency. A route that relied on it had no approval control. This change removes the decorator, its tests and its documentation. Nothing else read that header. Applications that need human approval use the sidecar flow: `POST /approvals/submit` with the capability and the exact invocation, an approver's signed response at `/approvals/{id}/respond`, and redemption by sending the returned `approval_id` in the body of `POST /v1/evaluate`, where the kernel checks the approval against the request. Tests that asserted the removed behaviour are deleted (#2054).

## 5. Dependencies and overlaps

- None must merge first.
- `a8a-3b-capability-by-reference-python.md` also edits `sdks/python/chio-fastapi/src/chio_fastapi/decorators.py` (`chio_requires`, lines 86 to 125), `tests/test_decorators.py`, `README.md` and `docs/sdk/PYTHON.md`. This card merges first; a8a-3b rebases. The regions do not overlap.
- `a8h-sidecar-evaluate-auth.md` edits `docs/sdk/PYTHON.md` and the Python client; no overlap with the lines here.

## 6. Must not change

- `chio_requires`, `chio_budget`, the dependencies module, `ChioErrorCode` and `chio_error_response`.
- The sidecar approval routes and the Python client's approval methods (`chio_sdk/client.py:847-949`).
- `chio_langgraph.chio_approval_node`.
- No new decorator, header or option.

## 7. Tests

`sdks/python/chio-fastapi/tests/test_decorators.py`, add in place of `TestChioApproval`:

```python
class TestChioApprovalRemoved:
    def test_chio_approval_is_not_importable_from_the_package(self) -> None:
        import chio_fastapi

        assert not hasattr(chio_fastapi, "chio_approval")
        assert "chio_approval" not in chio_fastapi.__all__
        with pytest.raises(ImportError):
            from chio_fastapi import chio_approval  # noqa: F401

    def test_chio_approval_is_not_in_the_decorators_module(self) -> None:
        import chio_fastapi.decorators as decorators

        assert not hasattr(decorators, "chio_approval")

    def test_approval_header_grants_nothing(self) -> None:
        # A route with only chio_requires and no capability is refused
        # whether or not the old header is sent.
        app = FastAPI()

        @app.post("/transfer")
        @chio_requires("payments", "transfer")
        async def transfer(request: Request) -> dict:
            return {"transferred": True}

        client = TestClient(app)
        resp = client.post("/transfer", headers={"X-Chio-Approval": "approval-tok-abc"})
        assert resp.status_code == 401
        assert resp.json()["error"]["code"] == "CHIO_CAPABILITY_REQUIRED"
```

Add `import pytest` to the file's imports if it is not there.

Deleted: `test_missing_approval_returns_403`, `test_with_approval_passes`, `test_metadata_attached` (#2054).

## 8. Acceptance evidence

```
cd sdks/python/chio-fastapi && uv run pytest
```

Must print nothing:

```
git grep -n -i 'chio_approval' HEAD -- sdks/python/chio-fastapi docs/sdk examples spec crates/products/chio-cli/templates
git grep -n -i -E "x-chio-approval([^-]|$)" HEAD -- sdks ':!sdks/python/chio-fastapi/tests/test_decorators.py'
git grep -n -i -E "x-chio-approval([^-]|$)" HEAD -- docs
git grep -n -i -E "x-chio-approval([^-]|$)" HEAD -- examples
git grep -n -i -E "x-chio-approval([^-]|$)" HEAD -- crates
git grep -n -i -E "x-chio-approval([^-]|$)" HEAD -- spec
git grep -n "$(printf '\342\200\224')" HEAD -- sdks/python/chio-fastapi/src sdks/python/chio-fastapi/tests/test_decorators.py
```

The first of the five header searches excludes the new test file, whose `test_approval_header_grants_nothing` sends the old header on purpose.

Must print one line:

```
git grep -n 'chio_approval' HEAD -- CHANGELOG.md
```

## 9. Unverified

- No test was run. `uv run pytest` as the package's test command is taken from the package layout (`pyproject.toml`, `uv.lock`, `tests`), not from a CI file.
- The exact end line of the `docs/sdk/PYTHON.md` code block and the last line of `chio_approval` (247) are from reading the file on `origin/main`; confirm in the file.
- Whether `tests/test_decorators.py` already imports `pytest` was not checked.
- `docs` outside `docs/sdk`, and `integrations`, were not searched for the decorator name in this pass. An earlier search of the header name over `sdks`, `crates/products`, `crates/platform`, `crates/protocol`, `docs/sdk`, `spec` and `examples` found only the sites above.
- Whether any CI job checks that every code change has a `CHANGELOG.md` entry was not checked.
- `chio_langgraph.chio_approval_node` was read at its docstring and the lines that normalise the resume value. It takes the decision from the graph's resume value, supplied by the host application, not from a request header. Whether that resume value is checked against the sidecar's stored resolution was not traced; raised with the plan steward as a separate question.
