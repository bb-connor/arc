# hello-express Architecture

## Owning Boundary

`hello-express` owns the Express middleware-style HTTP example for Chio. It
uses `@chio-protocol/express` as the in-process request interceptor while
keeping the route handlers focused on payload handling and receipt display.

This package owns:

- `server.mjs`: Express app construction, middleware ordering, route
  registration, payload validation, and production startup.
- `openapi.yaml`: the sidecar contract for the same HTTP surface.
- `run.sh`: the app-only launcher.
- `smoke.sh`: the end-to-end trust authority, sidecar, Express app,
  capability, and receipt-persistence flow.
- `package.json`: the package-local runtime and test commands.

## Runtime Shape

The app has three routes:

- `GET /healthz` bypasses Chio and exists only for readiness checks.
- `GET /hello` is evaluated by the Express middleware and returns the receipt
  id attached to the request.
- `POST /echo` is evaluated by the middleware, requires a capability token, and
  proves the parsed Express body remains available after Chio interception.

The Express middleware calls the sidecar over `/chio/evaluate`, verifies
accepted receipts, stores the result on `req.chioResult`, captures the raw body
on `req.rawBody`, and attaches `X-Chio-Receipt-Id` to accepted responses.

The sidecar holds two credentials. The evaluate credential authorizes
`/chio/evaluate` and `/chio/verify`; the app reads it from
`CHIO_SIDECAR_EVALUATE_TOKEN` and passes it to the middleware as
`sidecarEvaluateToken`. The control token (`CHIO_SIDECAR_CONTROL_TOKEN`) guards
the sidecar's control routes and is never given to the app. `smoke.sh` starts
the sidecar with two different values and gives the app the evaluate credential
only.

## Architectural Constraints

- Health checks must remain skipped by Chio evaluation.
- The app must keep fail-closed middleware behavior for governed routes.
- Routes must not issue or validate Chio capability tokens directly.
- `express.json()` must remain downstream of Chio when Chio is enabled so the
  middleware can buffer and replay the raw request body.
- The `/echo` request schema in `server.mjs` and `openapi.yaml` must stay
  aligned.
- Smoke evidence must prove all three HTTP decisions and persisted sidecar
  receipts.
- Route tests must be able to run with Chio disabled so app payload behavior is
  verified without a live sidecar.
