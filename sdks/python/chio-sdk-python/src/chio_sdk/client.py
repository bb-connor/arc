"""Async HTTP client for the Chio sidecar kernel.

The Chio sidecar runs as a local process exposing a localhost HTTP API. This
client provides a typed Python interface over that API, handling serialization,
error mapping, and receipt verification.

Authoritative enforcement uses the kernel-mediated ``/v1/evaluate`` route,
which requires a full signed capability token and an execution nonce. The
id-only ``evaluate_tool_call`` default holds only a capability id, not a signed
token, so it cannot obtain an authoritative allow. It therefore fails closed:
it runs advisory evaluation for its audit receipt and integrity check, then
raises :class:`ChioDeniedError` because advisory evaluation is not execution
authorization. This keeps the SDK adapters that gate on "not denied" from
executing a tool after a non-authoritative observation.

Callers that deliberately want a non-authoritative observation (and will check
``trust_level`` themselves) use ``evaluate_tool_call_advisory`` directly.
Callers holding a full signed token drive the authoritative mediated route via
``evaluate_tool_call_mediated``.
"""

from __future__ import annotations

import hashlib
import json
import time
from enum import Enum
from typing import Any, NoReturn

import httpx
from pydantic import BaseModel

from chio_sdk._generated.kernel.caller_delivery_report_schema import (
    ChioSignedCallerDeliveryReport,
    Report as CallerDeliveryReportBody,
)
from chio_sdk._generated.kernel.caller_dispatch_authorization_schema import (
    ChioSignedCallerDispatchAuthorization,
    Authorization as CallerDispatchAuthorizationBody,
)
from chio_sdk.errors import (
    ChioConnectionError,
    ChioDeniedError,
    ChioError,
    ChioTimeoutError,
    ChioValidationError,
)
from chio_sdk.models import (
    CallerIdentity,
    CapabilityToken,
    ChioHttpRequest,
    ChioReceipt,
    ChioScope,
    EvaluateResponse,
    GuardEvidence,
    HttpReceipt,
    VerifyReceiptResponse,
)
from chio_sdk.models_approvals import (
    Approval,
    ApprovalResponse,
    ApprovalVerdict,
    PendingApproval,
    PendingApprovalList,
    SubmitApprovalResult,
)


def _jsonable(obj: Any) -> Any:
    """Convert Pydantic and enum values into HTTP JSON payload values."""
    if isinstance(obj, BaseModel):
        return _jsonable(
            obj.model_dump(
                mode="json",
                # Signed caller artifacts retain their required nullable fields.
                exclude_none=not isinstance(
                    obj,
                    (
                        ChioSignedCallerDeliveryReport,
                        CallerDeliveryReportBody,
                        ChioSignedCallerDispatchAuthorization,
                        CallerDispatchAuthorizationBody,
                    ),
                ),
                by_alias=True,
            )
        )
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, dict):
        return {key: _jsonable(value) for key, value in obj.items()}
    if isinstance(obj, list):
        return [_jsonable(value) for value in obj]
    if isinstance(obj, tuple):
        return [_jsonable(value) for value in obj]
    return obj


def _canonical_json(obj: Any) -> bytes:
    """Produce canonical JSON (sorted keys, no extra whitespace, ensure_ascii).

    This matches the Rust kernel's canonical JSON (RFC 8785 subset) for
    deterministic hashing. Full RFC 8785 compliance (e.g. number serialization)
    is handled by the sidecar; this is a best-effort local approximation
    sufficient for content hashing.
    """
    return json.dumps(
        _jsonable(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    """Compute SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def _default_tool_server(tool_name: str) -> str:
    """Best-effort tool-server guess from a chio_* tool name.

    Mirrors the routing chio-hermes uses so adapters that omit
    ``tool_server`` still produce sensible approval entries.
    """
    if tool_name.startswith("chio_file_") or tool_name.startswith("file_"):
        return "fs"
    if tool_name.startswith("chio_shell_") or tool_name.startswith("shell_"):
        return "shell"
    if tool_name.startswith("chio_git_") or tool_name.startswith("git_"):
        return "git"
    if tool_name in {"run_command", "run"}:
        return "shell"
    return "unknown"


def _capability_id_from_token(raw_token: str | None) -> str | None:
    """Best-effort extraction of a capability token ID from its JSON payload."""
    if raw_token is None:
        return None
    try:
        return CapabilityToken.model_validate_json(raw_token).id
    except Exception:
        return None


def _unique_key_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Successful sidecar responses carry signed receipts and verifier reports,
    so a repeated object key at any depth rejects before projection."""
    decoded: dict[str, Any] = {}
    for key, value in pairs:
        if key in decoded:
            raise ValueError("duplicate object key in sidecar response")
        decoded[key] = value
    return decoded


def _is_advisory_evaluation_wrapper(data: Any) -> bool:
    return (
        isinstance(data, dict)
        and data.get("schema") == "chio.sidecar.advisory-evaluation.v1"
    )


def _wrapped_advisory_receipt_payload(data: dict[str, Any]) -> Any:
    if data.get("authorization") is not False:
        raise ChioError(
            "Chio sidecar advisory evaluation did not explicitly mark "
            "authorization as false",
            code="INVALID_RECEIPT",
        )
    if data.get("authorizationBasis") != "advisory_only":
        raise ChioError(
            "Chio sidecar advisory evaluation did not identify its "
            "authorization basis",
            code="INVALID_RECEIPT",
        )
    return data.get("receipt")


def _receipt_field_value(value: Any) -> Any:
    return getattr(value, "value", value)


def _receipt_is_advisory_evaluation(receipt: ChioReceipt) -> bool:
    return (
        _receipt_field_value(receipt.receipt_kind) == "advisory_evaluation"
        and _receipt_field_value(receipt.boundary_class) == "advisory_only"
        and _receipt_field_value(receipt.trust_level) == "advisory"
    )


def _operations_subset(child: list[Any], parent: list[Any]) -> bool:
    return set(_jsonable(child)) <= set(_jsonable(parent))


def _money_within_child_limit(child: Any | None, parent: Any | None) -> bool:
    if parent is None:
        return True
    if child is None:
        return False
    child_json = _jsonable(child)
    parent_json = _jsonable(parent)
    return (
        child_json.get("currency") == parent_json.get("currency")
        and child_json.get("units", 0) <= parent_json.get("units", 0)
    )


def _constraints_preserve_parent(child: Any | None, parent: Any | None) -> bool:
    parent_constraints = parent or []
    if not parent_constraints:
        return True
    child_constraints = child or []
    child_set = {
        _canonical_json(constraint).decode("utf-8")
        for constraint in child_constraints
    }
    return all(
        _canonical_json(constraint).decode("utf-8") in child_set
        for constraint in parent_constraints
    )


def _tool_grant_subset(child: Any, parent: Any) -> bool:
    child_json = _jsonable(child)
    parent_json = _jsonable(parent)
    if child_json.get("server_id") != parent_json.get("server_id"):
        return False
    if child_json.get("tool_name") != parent_json.get("tool_name"):
        return False
    if not _operations_subset(
        child_json.get("operations", []), parent_json.get("operations", [])
    ):
        return False
    if not _constraints_preserve_parent(
        child_json.get("constraints"), parent_json.get("constraints")
    ):
        return False
    for field in ("max_invocations",):
        parent_value = parent_json.get(field)
        child_value = child_json.get(field)
        if parent_value is not None and (
            child_value is None or child_value > parent_value
        ):
            return False
    for field in ("max_cost_per_invocation", "max_total_cost"):
        if not _money_within_child_limit(
            child_json.get(field), parent_json.get(field)
        ):
            return False
    if (
        parent_json.get("dpop_required") is True
        and child_json.get("dpop_required") is not True
    ):
        return False
    return True


def _resource_grant_subset(child: Any, parent: Any) -> bool:
    child_json = _jsonable(child)
    parent_json = _jsonable(parent)
    return (
        child_json.get("uri_pattern") == parent_json.get("uri_pattern")
        and _operations_subset(
            child_json.get("operations", []), parent_json.get("operations", [])
        )
    )


def _prompt_grant_subset(child: Any, parent: Any) -> bool:
    child_json = _jsonable(child)
    parent_json = _jsonable(parent)
    return (
        child_json.get("prompt_name") == parent_json.get("prompt_name")
        and _operations_subset(
            child_json.get("operations", []), parent_json.get("operations", [])
        )
    )


def _all_grants_subset(
    child_grants: list[Any] | None,
    parent_grants: list[Any] | None,
    predicate: Any,
) -> bool:
    parents = parent_grants or []
    return all(
        any(predicate(child, parent) for parent in parents)
        for child in child_grants or []
    )


def _scope_subset(child: ChioScope, parent: ChioScope) -> bool:
    return (
        _all_grants_subset(child.grants, parent.grants, _tool_grant_subset)
        and _all_grants_subset(
            child.resource_grants,
            parent.resource_grants,
            _resource_grant_subset,
        )
        and _all_grants_subset(
            child.prompt_grants,
            parent.prompt_grants,
            _prompt_grant_subset,
        )
    )


class ChioClient:
    """Async HTTP client for the Chio sidecar.

    Parameters
    ----------
    base_url:
        Base URL of the Chio sidecar (default ``http://127.0.0.1:9090``).
    timeout:
        Request timeout in seconds (default 5).
    evaluate_token:
        Evaluate credential for the sidecar's evaluate-class routes
        (``/chio/evaluate``, ``/chio/verify``, ``/v1/evaluate/advisory``,
        ``/v1/evaluate``, ``/v1/receipts/verify`` and ``/approvals/submit``).
        Sent as ``Authorization: Bearer <token>`` on those routes only. It has
        no default: when it is unset or blank, those methods raise
        :class:`ChioValidationError` before any request is sent.
    control_token:
        Optional operator bearer for capability minting and the approval
        listing and responding routes. It is never a shared header or sent on
        evaluate-class requests. Agent-side code should not hold it.
    """

    DEFAULT_BASE_URL = "http://127.0.0.1:9090"

    def __init__(
        self,
        base_url: str | None = None,
        *,
        timeout: float = 5.0,
        evaluate_token: str | None = None,
        control_token: str | None = None,
    ) -> None:
        self._evaluate_token = evaluate_token
        self._control_token = control_token
        self._base_url = (base_url or self.DEFAULT_BASE_URL).rstrip("/")
        self._http = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=httpx.Timeout(timeout),
        )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._http.aclose()

    async def __aenter__(self) -> ChioClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------

    async def health(self) -> dict[str, Any]:
        """Check sidecar health."""
        return await self._get("/chio/health")

    # ------------------------------------------------------------------
    # Capability tokens
    # ------------------------------------------------------------------

    async def create_capability(
        self,
        *,
        subject: str,
        scope: ChioScope,
        ttl_seconds: int = 3600,
    ) -> CapabilityToken:
        """Request a new capability token from the sidecar.

        Configure the operator bearer through ``ChioClient(control_token=...)``
        for an authenticated sidecar. The bearer is attached only to this mint
        request; the caller public key and private signer are separate authority.

        Parameters
        ----------
        subject:
            Caller-owned public key in the kernel crypto wire format (normally
            64 hex characters for an Ed25519 public key). The sidecar validates
            it and binds the token to that exact key. Keep its private signing
            key with the agent; subject/job labels cannot be used as keys.
        scope:
            The scope (tool/resource/prompt grants) to authorize.
        ttl_seconds:
            Token lifetime in seconds.
        """
        body = {
            "subject": subject,
            "scope": scope,
            "ttl_seconds": ttl_seconds,
        }
        headers = (
            {"Authorization": f"Bearer {self._control_token}"}
            if self._control_token
            else None
        )
        data = await self._post("/v1/capabilities", body, headers=headers)
        return CapabilityToken.model_validate(data)

    async def validate_capability(
        self,
        token: CapabilityToken,
    ) -> bool:
        """Ask the sidecar to validate a capability token.

        Returns True if the token is valid, False otherwise.
        """
        data = await self._post(
            "/v1/capabilities/validate",
            token,
        )
        return bool(data.get("valid", False))

    async def attenuate_capability(
        self,
        token: CapabilityToken,
        *,
        new_scope: ChioScope,
    ) -> CapabilityToken:
        """Request capability attenuation from the sidecar fail-closed.

        The sidecar route is a control boundary, not a signer. It rejects
        attenuation because minting a child token requires the parent subject
        signer, which the sidecar must not hold.
        """
        if not _scope_subset(new_scope, token.scope):
            raise ChioValidationError(
                "new_scope must be a subset of the parent token scope"
            )
        body = {
            "parent_token": token,
            "new_scope": new_scope,
        }
        await self._post("/v1/capabilities/attenuate", body)
        raise ChioDeniedError(
            "capability attenuation requires the parent subject signer; sidecar returned unsupported success",
            reason="sidecar attenuation must fail closed until subject-signer delegation is implemented",
            reason_code="chio_attenuation_requires_subject_signer",
        )

    # ------------------------------------------------------------------
    # Receipt verification
    # ------------------------------------------------------------------

    async def _verify_receipt_integrity(self, receipt: ChioReceipt) -> bool:
        """Verify signature and structural fields without requiring mediation."""
        data = await self._post(
            "/v1/receipts/verify", receipt, headers=self._evaluate_headers()
        )
        try:
            report = VerifyReceiptResponse.model_validate(data)
        except ValueError:
            return False
        return (
            report.signature_valid
            and report.signer_trusted
            and report.receipt_id_valid
            and report.parameter_hash_valid
        )

    async def verify_receipt(self, receipt: ChioReceipt) -> bool:
        """Ask the sidecar to verify a receipt's authority.

        Returns True only when the structured verification report authorizes
        the presented receipt. Bare ``{"valid": true}`` responses are not
        authoritative.
        """
        data = await self._post(
            "/v1/receipts/verify",
            receipt,
            headers=self._evaluate_headers(),
        )
        try:
            report = VerifyReceiptResponse.model_validate(data)
        except ValueError:
            return False
        return report.authorizes(receipt)

    async def verify_http_receipt(self, receipt: HttpReceipt) -> VerifyReceiptResponse:
        """Ask the sidecar to verify an HTTP receipt's authority."""
        data = await self._post(
            "/chio/verify",
            receipt,
            headers=self._evaluate_headers(),
        )
        return VerifyReceiptResponse.model_validate(data)

    async def verify_receipt_chain(
        self, receipts: list[ChioReceipt]
    ) -> bool:
        """Verify that a chain of receipts has contiguous content hashes.

        Each receipt's content_hash should match the SHA-256 of the canonical
        JSON of the previous receipt, forming an append-only chain.
        """
        if len(receipts) < 2:
            return True
        for i in range(1, len(receipts)):
            prev_canonical = _canonical_json(
                receipts[i - 1]
            )
            expected_hash = _sha256_hex(prev_canonical)
            if receipts[i].content_hash != expected_hash:
                return False
        return True

    # ------------------------------------------------------------------
    # Tool evaluation (sidecar proxy)
    # ------------------------------------------------------------------

    async def evaluate_tool_call(
        self,
        *,
        capability_id: str,
        tool_server: str,
        tool_name: str,
        parameters: dict[str, Any],
    ) -> NoReturn:
        """Evaluate an id-only tool call and fail closed.

        This is the default the id-only SDK wrappers call. They hold a
        capability id, not a signed capability token, so they cannot drive the
        kernel-mediated ``/v1/evaluate`` route (which requires a full signed
        token and an execution nonce) and cannot obtain an authoritative allow.

        A capability id alone must never authorize execution, so this runs
        advisory evaluation for its audit receipt and integrity check, then
        always raises :class:`ChioDeniedError`. It never returns a receipt: the
        SDK adapters gate execution on "not denied", and returning a permissive
        advisory receipt (which carries no decision) would let them run the tool
        after a non-authoritative observation. Raising blocks that path.

        Use ``evaluate_tool_call_advisory`` when a non-authoritative observation
        is explicitly wanted, or ``evaluate_tool_call_mediated`` when a full
        signed token is available and authoritative enforcement is required.

        Raises
        ------
        ChioDeniedError
            The default outcome. Raised for a hard deny from the advisory route
            (surfacing its guard and reason), for a dropped observation, when
            advisory evaluation is disabled on the sidecar (HTTP 409), and
            otherwise to report that advisory evaluation is not execution
            authorization. A capability id alone never authorizes execution.
        ChioError
            Only for a genuine infrastructure or transport failure reaching the
            sidecar (connection error, timeout, 5xx). These stay retryable and
            are never masked as a policy deny.
        """
        try:
            receipt = await self.evaluate_tool_call_advisory(
                capability_id=capability_id,
                tool_server=tool_server,
                tool_name=tool_name,
                parameters=parameters,
            )
        except ChioError as exc:
            # HTTP 409 on the advisory route is the sidecar's advisory-disabled
            # signal (the hardened default), not a transport failure. A
            # capability id can never authorize execution, so this is a policy
            # deny: fail closed with a non-authoritative reason instead of
            # leaking a retryable infrastructure error. Any other ChioError
            # (connection, timeout, 5xx, or a 403 ChioDeniedError) propagates
            # unchanged so callers keep its retryability and deny context.
            if exc.code == "HTTP_409":
                raise ChioDeniedError(
                    "advisory tool-call evaluation is disabled on the sidecar; "
                    "a signed capability token and the kernel-mediated route "
                    "are required to authorize execution",
                    reason="advisory evaluation is unavailable and is not "
                    "execution authorization",
                    reason_code="chio_advisory_evaluation_unavailable",
                    tool_name=tool_name,
                    tool_server=tool_server,
                ) from exc
            raise
        outcome = _receipt_field_value(receipt.observation_outcome)
        if outcome == "dropped":
            raise ChioDeniedError(
                "Chio sidecar advisory evaluation refused the tool call",
                reason="advisory evaluation dropped the tool call",
                reason_code="chio_advisory_evaluation_dropped",
                tool_name=tool_name,
                tool_server=tool_server,
                receipt_id=receipt.id,
            )
        raise ChioDeniedError(
            "id-only tool-call evaluation is not authoritative; a signed "
            "capability token is required to authorize execution",
            reason="advisory evaluation is not execution authorization",
            reason_code="chio_advisory_evaluation_not_authoritative",
            tool_name=tool_name,
            tool_server=tool_server,
            receipt_id=receipt.id,
        )

    async def evaluate_tool_call_advisory(
        self,
        *,
        capability_id: str,
        tool_server: str,
        tool_name: str,
        parameters: dict[str, Any],
    ) -> ChioReceipt:
        """Run advisory tool-call evaluation for observability only."""
        evaluate_headers = self._evaluate_headers()
        param_canonical = _canonical_json(parameters)
        param_hash = _sha256_hex(param_canonical)

        body = {
            "capability_id": capability_id,
            "tool_server": tool_server,
            "tool_name": tool_name,
            "parameters": parameters,
            "parameter_hash": param_hash,
        }
        data = await self._post(
            "/v1/evaluate/advisory", body, headers=evaluate_headers
        )
        if not _is_advisory_evaluation_wrapper(data):
            raise ChioError(
                "Chio sidecar advisory evaluation response did not use the "
                "advisory non-authorization wrapper",
                code="INVALID_RECEIPT",
            )
        receipt_payload = _wrapped_advisory_receipt_payload(data)
        receipt = ChioReceipt.model_validate(receipt_payload)
        if not _receipt_is_advisory_evaluation(receipt):
            raise ChioError(
                "Chio sidecar advisory evaluation response did not include "
                "an advisory receipt",
                code="INVALID_RECEIPT",
            )
        if not await self._verify_receipt_integrity(receipt):
            raise ChioError(
                "Chio sidecar returned an advisory evaluation receipt "
                "that failed integrity checks",
                code="INVALID_RECEIPT",
            )
        return receipt

    async def evaluate_tool_call_mediated(
        self,
        *,
        capability: dict,
        tool_server: str,
        tool_name: str,
        parameters: dict,
        request_id: str | None = None,
        governed_intent: dict[str, Any] | None = None,
        approval_id: str | None = None,
        dpop_proof: dict[str, Any] | None = None,
    ) -> dict:
        """Reserve a caller invocation, without authorizing external execution.

        Optional helper for callers that hold a full signed capability token.
        ``capability`` must be the complete signed ``CapabilityToken`` (not an
        id-only ``{"id": ...}`` object); the id-only SDK wrappers cannot drive
        this route and use ``evaluate_tool_call`` instead. Posts to the
        kernel-mediated ``/v1/evaluate`` route and returns
        ``{"status", "receipt", "execution_nonce"}``, where ``status`` is one of
        ``"reserved"``, ``"deny"``, or ``"pending_approval"``.

        A reservation requires ``start_mediated_execution`` followed by an
        authenticated durable executor claim before any effect. A nonce or
        incomplete receipt is not execution permission. ``authorized``
        responses are rejected. Unsupported credential profiles fail closed.

        Parameters
        ----------
        request_id:
            Optional caller-chosen request identifier. With ``approval_id``, omit
            this field or use that same ID; the server owns the approval request.
        approval_id:
            Redeem a retained server-built approval against the original signed
            capability, route and arguments. The server loads its signed token.
        governed_intent:
            Governed context for calls without ``approval_id``. Approved calls
            use the retained intent and reject an additional caller envelope.
        dpop_proof:
            Forward this for a ``dpop_required`` grant; without it the grant is
            denied.
        """
        evaluate_headers = self._evaluate_headers()
        body: dict[str, Any] = {
            "capability": capability,
            "tool_server": tool_server,
            "tool_name": tool_name,
            "parameters": parameters,
        }
        if request_id is not None:
            body["request_id"] = request_id
        if governed_intent is not None:
            body["governed_intent"] = governed_intent
        if approval_id is not None:
            body["approval_id"] = approval_id
        if dpop_proof is not None:
            body["dpop_proof"] = dpop_proof
        data = await self._post("/v1/evaluate", body, headers=evaluate_headers)
        if data.get("status") == "reserved":
            if (
                data.get("protocol") != "chio.caller-delivery.v1"
                or data.get("execution_authorized") is not False
                or data.get("start_required") is not True
                or not isinstance(data.get("execution_nonce"), dict)
            ):
                raise ChioValidationError("Invalid caller reservation contract")
        elif data.get("status") not in {"deny", "pending_approval"}:
            raise ChioValidationError(
                "Reservation-only authorization is unsupported; upgrade the sidecar "
                "to authenticated caller start and delivery"
            )
        return data

    async def start_mediated_execution(
        self,
        *,
        control_token: str,
        execution_nonce: dict[str, Any],
        arguments: dict[str, Any],
        credentials: dict[str, Any] | None = None,
    ) -> dict:
        """Commit a reservation before handing it to the trusted executor.

        This method neither executes a tool nor verifies an executor claim.
        The executor must authenticate the returned signed statement against
        independent pins and claim it in its durable ledger before any effect.
        A lost HTTP reply must not trigger blind execution or automatic retries.
        Explicit recovery returns the original statement, never a new interval.
        """
        data = await self._post(
            "/v1/caller/start",
            {
                "protocol": "chio.caller-delivery.v1",
                "execution_nonce": execution_nonce,
                "arguments": arguments,
                **({"credentials": credentials} if credentials is not None else {}),
            },
            headers={"Authorization": f"Bearer {control_token}"},
        )
        if (
            data.get("protocol") != "chio.caller-delivery.v1"
            or data.get("status") != "dispatch_committed"
            or not isinstance(data.get("authorization"), dict)
        ):
            raise ChioValidationError("Invalid authenticated caller start response")
        return data

    async def report_mediated_execution(
        self,
        *,
        control_token: str,
        authorization: dict[str, Any] | ChioSignedCallerDispatchAuthorization,
        report: dict[str, Any] | ChioSignedCallerDeliveryReport,
    ) -> dict:
        """Deliver the executor's durably retained signed report for finalization.

        Late evidence is accounting only. Retrying this method cannot authorize
        a second execution; conflicting reports are rejected by the kernel.
        Output is released only after the kernel's post-return guard pipeline.
        """
        data = await self._post(
            "/v1/caller/report",
            {"protocol": "chio.caller-delivery.v1", "authorization": authorization, "report": report},
            headers={"Authorization": f"Bearer {control_token}"},
        )
        if (
            data.get("protocol") != "chio.caller-delivery.v1"
            or data.get("status") not in {"reconciled", "deny"}
            or data.get("execution_authorized") is not False
            or not isinstance(data.get("receipt"), dict)
        ):
            raise ChioValidationError("Invalid authenticated caller report response")
        return data

    async def reconcile_mediated_authorization(
        self,
        *,
        control_token: str,
        execution_nonce: dict[str, Any],
        arguments: dict[str, Any],
        realized_cost: dict[str, Any],
    ) -> dict:
        """Reject the obsolete unsigned-report contract before sending a request."""
        raise ChioValidationError(
            "Unsigned caller reconciliation is unsupported; use start_mediated_execution, "
            "a durable authenticated executor, then report_mediated_execution"
        )

    async def evaluate_http_request(
        self,
        *,
        request_id: str,
        method: str,
        route_pattern: str,
        path: str,
        caller: CallerIdentity,
        query: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        body_hash: str | None = None,
        body_length: int = 0,
        session_id: str | None = None,
        capability_id: str | None = None,
        capability_token: str | None = None,
        model_metadata: dict[str, Any] | None = None,
        timestamp: int | None = None,
    ) -> EvaluateResponse:
        """Evaluate an HTTP request through the sidecar kernel."""
        request_headers = self._evaluate_headers()
        resolved_capability_id = capability_id or _capability_id_from_token(
            capability_token
        )
        request_model = ChioHttpRequest(
            request_id=request_id,
            method=method,
            route_pattern=route_pattern,
            path=path,
            query=query or {},
            headers=headers or {},
            caller=caller,
            body_hash=body_hash,
            body_length=body_length,
            session_id=session_id,
            capability_id=resolved_capability_id,
            model_metadata=model_metadata,
            timestamp=timestamp or int(time.time()),
        )
        if capability_token is not None:
            request_headers["X-Chio-Capability"] = capability_token
        data = await self._post(
            "/chio/evaluate",
            request_model,
            headers=request_headers,
        )
        result = EvaluateResponse.model_validate(data)
        if result.verdict.is_allowed:
            if not result.receipt.is_allowed:
                raise ChioError(
                    "Chio sidecar returned an allow verdict without an authorizing receipt",
                    code="INVALID_RECEIPT",
                )
            verification = await self.verify_http_receipt(result.receipt)
            if not verification.authorizes(result.receipt):
                raise ChioError(
                    "Chio sidecar returned an unverified receipt",
                    code="INVALID_RECEIPT",
                )
        return result

    # ------------------------------------------------------------------
    # HITL approval channel
    # ------------------------------------------------------------------

    async def list_pending_approvals(self) -> list[PendingApproval]:
        """List pending HITL approvals (``GET /approvals/pending``).

        Returns the ``approvals`` array from the sidecar response,
        already coerced into :class:`PendingApproval`. The companion
        ``count`` field is dropped to match the documented signature
        from the chio-hermes integration plan.
        """
        data = await self._get("/approvals/pending", headers=self._approval_headers())
        listing = PendingApprovalList.model_validate(data)
        return list(listing.approvals)

    async def get_approval(self, approval_id: str) -> Approval:
        """Fetch a single approval by id (``GET /approvals/{id}``).

        Either ``Approval.pending`` or ``Approval.resolution`` is
        populated. Raises :class:`ChioError` (HTTP_404) when the id is
        unknown.
        """
        if not approval_id:
            raise ChioValidationError("approval_id must be a non-empty string")
        data = await self._get(f"/approvals/{approval_id}", headers=self._approval_headers())
        return Approval.model_validate(data)

    async def respond_approval(
        self,
        approval_id: str,
        verdict: ApprovalVerdict | str,
        reason: str | None = None,
        *,
        signed_token: dict[str, Any] | None = None,
    ) -> ApprovalResponse:
        """Submit an approver-signed token for the server-built pending intent.

        Sign the pending request's ``parameter_hash`` (the complete intent
        binding hash) and ``approval_id`` with a configured approver key.
        A control bearer credential alone cannot approve an invocation.
        """
        if not approval_id:
            raise ChioValidationError("approval_id must be a non-empty string")
        normalised = (
            ApprovalVerdict.from_action(verdict)
            if isinstance(verdict, str)
            else verdict
        )
        from chio_sdk.approval_contract import require_decision

        signed_token = require_decision(signed_token, approval_id, normalised.value)
        body: dict[str, Any] = {
            "outcome": normalised.value,
            "approver": signed_token["approver"],
            "token": signed_token,
        }
        if reason is not None:
            body["reason"] = reason
        data = await self._post(f"/approvals/{approval_id}/respond", body, headers=self._approval_headers())
        return ApprovalResponse.model_validate(data)

    async def submit_for_approval(
        self,
        *,
        tool_name: str,
        tool_args: dict[str, Any],
        capability: CapabilityToken | dict[str, Any] | None = None,
        capability_id: str | None = None,
        tool_server: str | None = None,
        requested_by: str | None = None,
        ttl_seconds: int = 3600,
        summary: str | None = None,
        triggered_by: list[str] | None = None,
    ) -> str:
        """Submit an exact invocation for approval using its signed capability.

        The server validates the capability and requester, assigns the request
        ID, and binds canonical arguments, route, tenant and current policy.
        Read the pending request before signing its complete intent hash; a
        SHA-256 of arguments alone is not an approval artifact. Redeem the
        returned ID with ``evaluate_tool_call_mediated(approval_id=...)``.

        ``capability_id`` is retained only for migration diagnostics and must
        agree with the full token when supplied. ID-only submissions fail.
        ``requested_by`` must match the signed capability's subject.
        """
        from chio_sdk.approval_contract import require_capability

        evaluate_headers = self._evaluate_headers()
        token = require_capability(_jsonable(capability), capability_id, requested_by)
        if not tool_name:
            raise ChioValidationError("tool_name is required to submit an approval")
        body: dict[str, Any] = {
            "capability": token,
            "tool_server": tool_server or _default_tool_server(tool_name),
            "tool_name": tool_name,
            "parameters": tool_args,
            "requested_by": requested_by,
            "ttl_seconds": ttl_seconds,
        }
        if summary is not None:
            body["summary"] = summary
        if triggered_by:
            body["triggered_by"] = list(triggered_by)
        data = await self._post("/approvals/submit", body, headers=evaluate_headers)
        result = SubmitApprovalResult.model_validate(data)
        return result.approval_id

    # ------------------------------------------------------------------
    # Guard evidence helpers
    # ------------------------------------------------------------------

    @staticmethod
    def collect_evidence(
        receipts: list[ChioReceipt],
    ) -> list[GuardEvidence]:
        """Collect all guard evidence from a list of receipts."""
        evidence: list[GuardEvidence] = []
        for receipt in receipts:
            evidence.extend(receipt.evidence or [])
        return evidence

    # ------------------------------------------------------------------
    # Internal HTTP helpers
    # ------------------------------------------------------------------

    def _evaluate_headers(self) -> dict[str, str]:
        token = self._evaluate_token
        if token is None or not token.strip():
            raise ChioValidationError(
                "evaluate_token is required for evaluate-class sidecar routes; "
                "configure ChioClient(evaluate_token=...)"
            )
        return {"Authorization": f"Bearer {token}"}

    def _approval_headers(self) -> dict[str, str] | None:
        return {"Authorization": f"Bearer {self._control_token}"} if self._control_token else None

    async def _get(
        self, path: str, *, headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        try:
            resp = await self._http.get(path, headers=headers)
        except httpx.ConnectError as exc:
            raise ChioConnectionError(
                f"Failed to connect to Chio sidecar at {self._base_url}"
            ) from exc
        except httpx.TimeoutException as exc:
            raise ChioTimeoutError(
                f"Request to {path} timed out"
            ) from exc
        return self._handle_response(resp)

    async def _post(
        self,
        path: str,
        body: Any,
        *,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        try:
            resp = await self._http.post(path, json=_jsonable(body), headers=headers)
        except httpx.ConnectError as exc:
            raise ChioConnectionError(
                f"Failed to connect to Chio sidecar at {self._base_url}"
            ) from exc
        except httpx.TimeoutException as exc:
            raise ChioTimeoutError(
                f"Request to {path} timed out"
            ) from exc
        return self._handle_response(resp)

    @staticmethod
    def _handle_response(resp: httpx.Response) -> dict[str, Any]:
        if resp.status_code == 403:
            try:
                data = resp.json()
            except Exception:
                body = resp.text.strip()
                data = {
                    "message": "denied",
                    "reason": body[:200] if body else "Chio sidecar returned 403",
                    "reason_code": "HTTP_403",
                }
            if not isinstance(data, dict):
                data = {"message": "denied", "reason": str(data), "reason_code": "HTTP_403"}
            raise ChioDeniedError(
                data.get("message", "denied"),
                guard=data.get("guard"),
                reason=data.get("reason") or data.get("error"),
                reason_code=data.get("reason_code") or data.get("error"),
            )
        if resp.status_code >= 400:
            try:
                detail = resp.json()
            except Exception:
                detail = resp.text
            raise ChioError(
                f"Chio sidecar returned {resp.status_code}: {detail}",
                code=f"HTTP_{resp.status_code}",
            )
        try:
            data = resp.json(object_pairs_hook=_unique_key_object)
        except Exception as exc:
            raise ChioError(
                "Chio sidecar returned malformed JSON response",
                code="INVALID_RESPONSE",
            ) from exc
        if not isinstance(data, dict):
            raise ChioError(
                f"Chio sidecar returned invalid JSON response: {data!r}",
                code="INVALID_RESPONSE",
            )
        return data
