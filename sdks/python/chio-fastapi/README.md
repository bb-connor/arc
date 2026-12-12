# chio-fastapi

FastAPI integration for the [Chio protocol](../../../spec/PROTOCOL.md).
Route decorators and dependency-injection helpers that enforce Chio
capability requirements on your endpoints and evaluate each request
through the Chio sidecar kernel.

## Install

```bash
uv pip install chio-fastapi
# or
pip install chio-fastapi
```

The package depends on `chio-sdk-python`, `chio-asgi`, and `fastapi`.

## Quickstart

```python
from fastapi import FastAPI, Request
from chio_fastapi import chio_requires

app = FastAPI()


@app.post("/search")
@chio_requires(server_id="search-srv", tool_name="search_documents")
async def search(request: Request, query: str) -> dict:
    return {"results": run_search(query)}
```

The request must carry a capability handle in the `X-Chio-Capability`
header. The handle comes from presenting a Chio capability token that grants
the required `server_id` / `tool_name` / operations: the caller posts the
token in the body of `POST /v1/capabilities/present`, in a two-member
envelope, `{"capability": <token object>, "caller_proof": "<proof>"}`, and
receives a random
32-byte handle, written `caph1.` followed by 64 lowercase hex characters. The
handle is bound to the caller's verified source: the mTLS peer certificate, or
a proof of possession under the capability's subject key, which is then needed
on every request. A caller with neither is refused. There is no loopback or
development exemption. A handle lives at most 900 seconds. It expires at the
smaller of the token's expiry and the configured lifetime. Operators may lower
the lifetime to as little as 30 seconds, but may not raise it. A per-request
subject proof never travels in a header. In sidecar mode it is in the envelope
body. A capability is never read from
a query parameter. Requests
without a capability receive a `401`; denied requests receive a typed
error response.

## What is in the box

- Decorators -- `chio_requires` (capability enforcement on a route),
  `chio_approval` (human-in-the-loop approval gating), and `chio_budget`
  (monetary or quota budget enforcement).
- Dependencies -- `get_chio_client`, `get_chio_passthrough`,
  `get_chio_receipt`, and `get_caller_identity` for use with FastAPI's
  `Depends(...)`.
- Errors -- `ChioErrorCode` and `chio_error_response` for consistent,
  typed denial responses.

## Behaviour

Enforcement fails closed: a missing capability, a deny verdict, or an
unreachable sidecar results in a denial response rather than letting the
request through.

## License

Apache-2.0
