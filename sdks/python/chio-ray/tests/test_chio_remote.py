"""Unit tests for :func:`chio_ray.chio_remote`.

These tests drive the decorator against a :class:`chio_sdk.testing.MockChioClient`
so every allow/deny path exercises the real sidecar-evaluation plumbing
without needing a live Chio kernel. Ray's scheduler is replaced by a
lightweight fake (see ``conftest.py``) that calls the wrapped function
in-process on ``.remote(...)``; the Chio behaviour we are asserting is
identical in the real cluster, but the fake keeps the suite fast and
deterministic.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import ray
from chio_sdk.client import ChioClient
from chio_sdk.errors import ChioValidationError
from chio_sdk.models import ChioScope, Operation, ToolGrant
from chio_sdk.testing import MockChioClient, MockVerdict, allow_all, deny_all

from chio_ray import ChioRayConfigError, ChioRayError, chio_remote

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _scope_for_tools(*tool_names: str, server_id: str = "srv") -> ChioScope:
    grants = [
        ToolGrant(
            server_id=server_id,
            tool_name=name,
            operations=[Operation.INVOKE],
        )
        for name in tool_names
    ]
    return ChioScope(grants=grants)


# ---------------------------------------------------------------------------
# (a) Allow path -- wrapped task runs and returns its value through ray.get.
# ---------------------------------------------------------------------------


class TestAllowPath:
    def test_sync_remote_runs_under_allow_verdict(self) -> None:
        chio = allow_all()

        @chio_remote(
            scope="tools:search",
            capability_id="cap-1",
            tool_server="srv",
            chio_client=chio,
        )
        def search(query: str) -> list[str]:
            return [f"hit:{query}"]

        ref = search.remote("hello")
        assert ray.get(ref) == ["hit:hello"]

        # One evaluation recorded on the mock client.
        eval_calls = [c for c in chio.calls if c.method == "evaluate_tool_call"]
        assert len(eval_calls) == 1
        assert eval_calls[0].tool_name == "search"
        assert eval_calls[0].capability_id == "cap-1"
        assert eval_calls[0].tool_server == "srv"
        # Positional and keyword arguments flow through to the sidecar
        # payload so deterministic parameter hashing works.
        assert eval_calls[0].parameters == {
            "args": ["hello"],
            "kwargs": {},
        }

    def test_async_remote_runs_under_allow_verdict(self) -> None:
        chio = allow_all()

        @chio_remote(
            scope="tools:search",
            capability_id="cap-1",
            tool_server="srv",
            chio_client=chio,
        )
        async def search(query: str) -> list[str]:
            return [f"async:{query}"]

        ref = search.remote("hi")
        assert ray.get(ref) == ["async:hi"]

    def test_decorator_metadata_preserved(self) -> None:
        chio = allow_all()

        @chio_remote(
            scope="tools:search",
            capability_id="cap-1",
            tool_server="srv",
            chio_client=chio,
            tool_name="custom_search",
        )
        def search(query: str) -> str:
            return query

        # Short-spec is preserved alongside the fully-formed scope so
        # tooling can render the human-friendly string.
        assert search._chio_scope_spec == "tools:search"
        assert isinstance(search._chio_scope, ChioScope)
        assert search._chio_capability_id == "cap-1"
        assert search._chio_tool_name == "custom_search"


# ---------------------------------------------------------------------------
# (b) Deny path -- wrapped task raises PermissionError through ray.get.
# ---------------------------------------------------------------------------


class TestDenyPath:
    def test_deny_raises_permission_error_via_ray_get(self) -> None:
        chio = deny_all(reason="out of scope", guard="ScopeGuard")

        def _body(q: str) -> str:
            pytest.fail("body must not run on deny")
            return ""

        decorated = chio_remote(
            scope="tools:search",
            capability_id="cap-x",
            tool_server="srv",
            chio_client=chio,
        )(_body)

        ref = decorated.remote("hello")
        with pytest.raises(PermissionError) as exc_info:
            ray.get(ref)

        assert "Chio capability denied" in str(exc_info.value)
        inner: ChioRayError = exc_info.value.chio_error  # type: ignore[attr-defined]
        assert inner.tool_server == "srv"
        assert inner.guard == "ScopeGuard"
        assert "out of scope" in (inner.reason or "")

    def test_deny_from_receipt_path_raises_permission_error(self) -> None:
        """``raise_on_deny=False`` -- the sidecar returns a deny receipt."""
        chio = deny_all(
            reason="not allowed",
            guard="ScopeGuard",
            raise_on_deny=False,
        )

        @chio_remote(
            scope="tools:search",
            capability_id="cap-x",
            tool_server="srv",
            chio_client=chio,
        )
        def search(q: str) -> str:
            pytest.fail("body must not run on deny")
            return ""

        ref = search.remote("hi")
        with pytest.raises(PermissionError) as exc_info:
            ray.get(ref)

        inner: ChioRayError = exc_info.value.chio_error  # type: ignore[attr-defined]
        assert inner.receipt_id is not None
        assert inner.guard == "ScopeGuard"
        assert inner.reason == "not allowed"

    def test_missing_capability_id_is_config_error(self) -> None:
        chio = allow_all()

        with pytest.raises(ChioRayConfigError):

            @chio_remote(
                scope="tools:search",
                capability_id="",
                tool_server="srv",
                chio_client=chio,
            )
            def search(q: str) -> str:
                return q


# ---------------------------------------------------------------------------
# (c) Scope-aware policy -- allow some tools, deny others via capability id.
# ---------------------------------------------------------------------------


class TestScopeAwarePolicy:
    def test_policy_allows_in_scope_denies_out_of_scope(self) -> None:
        chio = MockChioClient()
        # Policy: allow anything whose ``tool_name`` matches the
        # capability ``cap-search``'s authorised tools, deny otherwise.
        allowed_tools = {"cap-search": {"search", "browse"}}

        def policy(
            tool_name: str,
            _scope: dict[str, Any],
            context: dict[str, Any],
        ) -> MockVerdict:
            cap_id = context.get("capability_id")
            allowed = allowed_tools.get(cap_id or "", set())
            if tool_name in allowed:
                return MockVerdict.allow_verdict()
            return MockVerdict.deny_verdict(
                f"tool {tool_name!r} not in capability {cap_id!r}",
                guard="ScopeGuard",
            )

        chio.set_policy(policy)

        @chio_remote(
            scope="tools:search",
            capability_id="cap-search",
            tool_server="srv",
            chio_client=chio,
        )
        def search(q: str) -> str:
            return f"result:{q}"

        @chio_remote(
            scope="tools:write",
            capability_id="cap-search",
            tool_server="srv",
            chio_client=chio,
        )
        def write(path: str) -> str:
            pytest.fail("write must not run for cap-search")
            return ""

        # In-scope call allowed.
        assert ray.get(search.remote("alpha")) == "result:alpha"

        # Out-of-scope call denied.
        with pytest.raises(PermissionError):
            ray.get(write.remote("/tmp/x"))


# ---------------------------------------------------------------------------
# Sidecar evaluate credential on the self-built client
# ---------------------------------------------------------------------------

EVALUATE_TOKEN = "sidecar-evaluate-test-token"


class TestSidecarEvaluateToken:
    def test_minted_client_receives_sidecar_evaluate_token(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        built: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

        def _factory(*args: Any, **kwargs: Any) -> MockChioClient:
            built.append((args, kwargs))
            return allow_all()

        monkeypatch.setattr("chio_ray.remote.ChioClient", _factory)

        @chio_remote(
            scope="tools:search",
            capability_id="cap-1",
            tool_server="srv",
            sidecar_url="http://sidecar.test",
            sidecar_evaluate_token=EVALUATE_TOKEN,
        )
        def search(query: str) -> list[str]:
            return [f"hit:{query}"]

        assert ray.get(search.remote("hello")) == ["hit:hello"]
        assert built == [
            (("http://sidecar.test",), {"evaluate_token": EVALUATE_TOKEN})
        ]

    def test_minted_client_without_token_fails_before_any_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        requests: list[httpx.Request] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(500)

        def _factory(*args: Any, **kwargs: Any) -> ChioClient:
            client = ChioClient(*args, **kwargs)
            client._http = httpx.AsyncClient(
                base_url="http://sidecar.test",
                transport=httpx.MockTransport(_handler),
            )
            return client

        monkeypatch.setattr("chio_ray.remote.ChioClient", _factory)
        ran: list[str] = []

        @chio_remote(
            scope="tools:search",
            capability_id="cap-1",
            tool_server="srv",
            sidecar_url="http://sidecar.test",
        )
        def search(query: str) -> list[str]:
            ran.append(query)
            return [f"hit:{query}"]

        with pytest.raises(ChioValidationError, match="evaluate_token"):
            ray.get(search.remote("hello"))
        assert requests == []
        assert ran == []
