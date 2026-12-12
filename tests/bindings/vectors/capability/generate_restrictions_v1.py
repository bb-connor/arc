#!/usr/bin/env python3
"""Generate tests/bindings/vectors/capability/restrictions-v1.json.

Every case is a capability token carrying one restriction member (or one
constraint kind), signed with fixed Ed25519 seeds, plus the verdict each
enforcement point must reach. Ed25519 signing is deterministic, so the file
is reproducible without a build (`cargo xtask gen signed-fixtures` runs this):

    uv run --with-requirements scripts/gen-signing-wrapper-vectors.requirements.txt \
        python3 -I tests/bindings/vectors/capability/generate_restrictions_v1.py
    ... generate_restrictions_v1.py --check

Tokens are written in the exact shape the Rust token serializes (empty and
absent members omitted), because verifiers re-serialize the decoded token to
check its signature.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OUTPUT = Path(__file__).resolve().parent / "restrictions-v1.json"

CAPABILITY_SCHEMA = "chio.capability.v1"
DELEGATION_LINK_SCHEMA = "chio.delegation-link.v1"

ISSUER_SEED = "a8" * 32
SUBJECT_SEED = "5b" * 32
DELEGATOR_SEED = "d1" * 32
FORGER_SEED = "f0" * 32
OUTSIDER_SEED = "0c" * 32

ISSUED_AT = 1_700_000_000
EXPIRES_AT = 4_102_444_800
LINK_TIMESTAMP = 1_700_000_100

RESTRICTION_NOT_ENFORCED = "restriction_not_enforced_on_this_route"
DELEGATED_NOT_SUPPORTED = "delegated_capability_not_supported_on_this_route"

# Wire names of every capability restriction member, in the Rust
# `CapabilityRestriction::ALL` order.
TOKEN_MEMBERS = [
    "caveats",
    "scope_attenuations",
    "attenuation_proof",
    "aggregate_invocation_budget",
    "budget_share_bps",
    "delegation_chain",
]
GRANT_MEMBERS = [
    "constraints",
    "dpop_required",
    "max_invocations",
    "max_cost_per_invocation",
    "max_total_cost",
]
RESTRICTION_MEMBERS = TOKEN_MEMBERS + GRANT_MEMBERS

# The bound-workload predicate from capability/security-binding-v1.json.
SECURITY_BINDING_PREDICATE = (
    '{"contextGeneration":7,"isolationEpochId":"epoch-1","lineageId":"lineage-1",'
    '"principalId":"agent-1","schema":"chio.capability-security-binding.v1",'
    '"serverId":"server-1","sessionId":"session-1","tenantId":"tenant-1",'
    '"workloadId":"workload-1","workloadSignerPublicKey":'
    '"66be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a"}'
)

DIGEST = "ab" * 32

# One instance of every constraint kind the HTTP authority projection cannot
# enforce, keyed by its wire kind.
UNENFORCED_CONSTRAINTS: dict[str, dict[str, Any]] = {
    "governed_intent_required": {"type": "governed_intent_required"},
    "require_approval_above": {
        "type": "require_approval_above",
        "value": {"threshold_units": 100},
    },
    "require_cumulative_approval_above": {
        "type": "require_cumulative_approval_above",
        "value": {
            "threshold": {"units": 500, "currency": "USD"},
            "approval_budget_id": "approval-budget-1",
            "approval_budget_epoch": 0,
        },
    },
    "seller_exact": {"type": "seller_exact", "value": "seller-1"},
    "minimum_runtime_assurance": {"type": "minimum_runtime_assurance", "value": "attested"},
    "minimum_autonomy_tier": {"type": "minimum_autonomy_tier", "value": "delegated"},
    "output_digest_sha256": {"type": "output_digest_sha256", "value": DIGEST},
    "require_finding_purchase": {
        "type": "require_finding_purchase",
        "value": {
            "finding_id": "finding-1",
            "listing_id": "listing-1",
            "settlement": {"mode": "local_reversible_hold"},
        },
    },
    "require_finding_recovery": {
        "type": "require_finding_recovery",
        "value": {
            "recovery_id": DIGEST,
            "finding_id": "finding-1",
            "listing_id": "listing-1",
            "original_capability_id": "cap-original",
            "original_delivery_receipt_id": "receipt-original",
            "purchase_key": "purchase-1",
            "max_recoveries": 1,
        },
    },
    "table_allowlist": {"type": "table_allowlist", "value": ["accounts"]},
    "column_denylist": {"type": "column_denylist", "value": ["accounts.ssn"]},
    "max_rows_returned": {"type": "max_rows_returned", "value": 10},
    "operation_class": {"type": "operation_class", "value": "read_only"},
    "content_review_tier": {"type": "content_review_tier", "value": "strict"},
    "max_transaction_amount_usd": {"type": "max_transaction_amount_usd", "value": "100.00"},
    "require_dual_approval": {"type": "require_dual_approval", "value": True},
}

# An argument-level constraint the projection's scope match enforces, and a
# bound that the projected HTTP authorization arguments always satisfy.
ENFORCED_CONSTRAINT = {"type": "max_args_size", "value": 65536}


SIGNING_WRAPPER_PREFIX = b"chio.signing-wrapper.v1\x00"


def canonicalize_json(value: Any) -> str:
    """RFC 8785 canonical JSON for the value shapes used here (no floats)."""
    if isinstance(value, float):
        raise TypeError("restriction vectors carry no floats")
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda item: item[0].encode("utf-16-be"))
        return "{" + ",".join(
            f"{canonicalize_json(key)}:{canonicalize_json(entry)}" for key, entry in items
        ) + "}"
    if isinstance(value, list):
        return "[" + ",".join(canonicalize_json(item) for item in value) + "]"
    return json.dumps(value, ensure_ascii=False)


def signing_key(seed: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))


def public_key(seed: str) -> str:
    return signing_key(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def sign(schema_id: str, body: dict[str, Any], seed: str) -> str:
    """Ed25519 over the Chio signing wrapper of the body's canonical JSON."""
    wrapper = (
        SIGNING_WRAPPER_PREFIX
        + hashlib.sha256(schema_id.encode("utf-8")).digest()
        + hashlib.sha256(canonicalize_json(body).encode("utf-8")).digest()
    )
    return signing_key(seed).sign(wrapper).hex()


def base_grant() -> dict[str, Any]:
    # The HTTP authority projects a deny-by-default route onto this tool.
    return {
        "server_id": "chio_http_authority",
        "tool_name": "authorize_http_request",
        "operations": ["invoke"],
    }


def unsigned_token(case_id: str) -> dict[str, Any]:
    return {
        "schema": CAPABILITY_SCHEMA,
        "id": f"cap-restriction-{case_id}",
        "issuer": public_key(ISSUER_SEED),
        "subject": public_key(SUBJECT_SEED),
        "scope": {"grants": [base_grant()]},
        "issued_at": ISSUED_AT,
        "expires_at": EXPIRES_AT,
    }


def sign_token(token: dict[str, Any]) -> dict[str, Any]:
    signing_body = {key: value for key, value in token.items() if key != "signature"}
    signed = dict(token)
    signed["signature"] = sign(CAPABILITY_SCHEMA, signing_body, ISSUER_SEED)
    return signed


def link(capability_id: str, delegatee_seed: str, signer_seed: str) -> dict[str, Any]:
    body = {
        "capability_id": capability_id,
        "delegator": public_key(DELEGATOR_SEED),
        "delegatee": public_key(delegatee_seed),
        "timestamp": LINK_TIMESTAMP,
    }
    signed = dict(body)
    signed["signature"] = sign(DELEGATION_LINK_SCHEMA, body, signer_seed)
    return signed


def identity_attenuation_proof(scope: dict[str, Any]) -> dict[str, Any]:
    normalized = canonicalize_json(scope)
    scope_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return {
        "parentScopeHash": scope_hash,
        "childScopeHash": scope_hash,
        "normalizedSubsetProof": {
            "normalizedParentScope": normalized,
            "normalizedChildScope": normalized,
            "subsetRelations": [
                {"grantKind": "tool", "childIndex": 0, "parentIndex": 0, "subset": True}
            ],
        },
    }


def present_restrictions(token: dict[str, Any]) -> list[str]:
    """Mirror of `CapabilityRestriction::present_in_token`."""
    present = []
    for member in TOKEN_MEMBERS:
        value = token.get(member)
        if value is not None and value != []:
            present.append(member)
    grants = token["scope"].get("grants", [])
    for member in GRANT_MEMBERS:
        if member == "dpop_required":
            carried = any(grant.get(member) is True for grant in grants)
        else:
            carried = any(grant.get(member) not in (None, []) for grant in grants)
        if carried:
            present.append(member)
    return present


def refused(code: str) -> dict[str, Any]:
    return {"verdict": "refuse", "reason_code": code}


def case(
    case_id: str,
    description: str,
    token: dict[str, Any],
    http_authority: dict[str, Any],
    validate_route: dict[str, Any],
    constraint_kind: str | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": case_id,
        "description": description,
        "restrictions": present_restrictions(token),
    }
    if constraint_kind is not None:
        entry["constraint_kind"] = constraint_kind
    entry["capability"] = token
    entry["expect"] = {"http_authority": http_authority, "validate_route": validate_route}
    return entry


def checks_passed(token: dict[str, Any]) -> dict[str, Any]:
    return {"outcome": "checks_passed", "not_evaluated": present_restrictions(token)}


def build_cases() -> list[dict[str, Any]]:
    cases = []

    token = sign_token(unsigned_token("baseline"))
    cases.append(
        case(
            "baseline",
            "No restriction member: the projection admits it.",
            token,
            {"verdict": "allow"},
            checks_passed(token),
        )
    )

    token = unsigned_token("caveats")
    token["caveats"] = [{"kind": "bind_security_context", "predicate": SECURITY_BINDING_PREDICATE}]
    token = sign_token(token)
    cases.append(
        case(
            "caveats",
            "A security-context caveat needs authenticated invocation context.",
            token,
            refused(RESTRICTION_NOT_ENFORCED),
            checks_passed(token),
        )
    )

    token = unsigned_token("attenuation-proof")
    token["attenuation_proof"] = identity_attenuation_proof(token["scope"])
    token = sign_token(token)
    cases.append(
        case(
            "attenuation-proof",
            "An attenuation proof needs the issuer trust-root scope for chain binding.",
            token,
            refused(RESTRICTION_NOT_ENFORCED),
            checks_passed(token),
        )
    )

    token = unsigned_token("scope-attenuations")
    token["scope_attenuations"] = [{"type": "shorten_expiry", "new_expires_at": EXPIRES_AT}]
    token["attenuation_proof"] = identity_attenuation_proof(token["scope"])
    token = sign_token(token)
    cases.append(
        case(
            "scope-attenuations",
            "Scope attenuations ride with an attenuation proof.",
            token,
            refused(RESTRICTION_NOT_ENFORCED),
            checks_passed(token),
        )
    )

    token = unsigned_token("budget-share-bps")
    token["attenuation_proof"] = identity_attenuation_proof(token["scope"])
    token["budget_share_bps"] = 5000
    token = sign_token(token)
    cases.append(
        case(
            "budget-share-bps",
            "A budget share needs sibling-sum admission and chain binding.",
            token,
            refused(RESTRICTION_NOT_ENFORCED),
            checks_passed(token),
        )
    )

    token = unsigned_token("aggregate-invocation-budget")
    token["aggregate_invocation_budget"] = {"scope": "capability", "max_invocations": 3}
    token = sign_token(token)
    cases.append(
        case(
            "aggregate-invocation-budget",
            "An aggregate invocation budget must be counted.",
            token,
            refused(RESTRICTION_NOT_ENFORCED),
            checks_passed(token),
        )
    )

    token = unsigned_token("delegation-chain")
    token["delegation_chain"] = [link("cap-parent", SUBJECT_SEED, DELEGATOR_SEED)]
    token = sign_token(token)
    cases.append(
        case(
            "delegation-chain",
            "A genuine one-link chain: its links verify, but lineage and sibling share need state.",
            token,
            refused(DELEGATED_NOT_SUPPORTED),
            checks_passed(token),
        )
    )

    token = unsigned_token("delegation-chain-forged-link")
    token["delegation_chain"] = [link("cap-parent", SUBJECT_SEED, FORGER_SEED)]
    token = sign_token(token)
    cases.append(
        case(
            "delegation-chain-forged-link",
            "A link signed by a key that is not its delegator, on a token the issuer signed.",
            token,
            refused(DELEGATED_NOT_SUPPORTED),
            {
                "outcome": "rejected",
                "reason_contains": "delegation chain rejected",
                "not_evaluated": present_restrictions(token),
            },
        )
    )

    token = unsigned_token("delegation-chain-wrong-final-delegatee")
    token["delegation_chain"] = [link("cap-parent", OUTSIDER_SEED, DELEGATOR_SEED)]
    token = sign_token(token)
    cases.append(
        case(
            "delegation-chain-wrong-final-delegatee",
            "A genuine link whose delegatee is not the token subject.",
            token,
            refused(DELEGATED_NOT_SUPPORTED),
            {
                "outcome": "rejected",
                "reason_contains": "final delegatee does not match capability subject",
                "not_evaluated": present_restrictions(token),
            },
        )
    )

    grant_members: list[tuple[str, str, Any]] = [
        ("dpop-required", "dpop_required", True),
        ("max-invocations", "max_invocations", 5),
        ("max-cost-per-invocation", "max_cost_per_invocation", {"units": 100, "currency": "USD"}),
        ("max-total-cost", "max_total_cost", {"units": 1000, "currency": "USD"}),
    ]
    for case_id, member, value in grant_members:
        token = unsigned_token(case_id)
        token["scope"]["grants"][0][member] = value
        token = sign_token(token)
        cases.append(
            case(
                case_id,
                f"Grant {member} needs proof or accounting the projection does not hold.",
                token,
                refused(RESTRICTION_NOT_ENFORCED),
                checks_passed(token),
            )
        )

    token = unsigned_token("constraint-max-args-size")
    token["scope"]["grants"][0]["constraints"] = [copy.deepcopy(ENFORCED_CONSTRAINT)]
    token = sign_token(token)
    cases.append(
        case(
            "constraint-max-args-size",
            "An argument-level constraint the projection's scope match enforces.",
            token,
            {"verdict": "allow"},
            checks_passed(token),
            constraint_kind="max_args_size",
        )
    )

    for kind, constraint in UNENFORCED_CONSTRAINTS.items():
        case_id = "constraint-" + kind.replace("_", "-")
        token = unsigned_token(case_id)
        token["scope"]["grants"][0]["constraints"] = [copy.deepcopy(constraint)]
        token = sign_token(token)
        cases.append(
            case(
                case_id,
                f"A {kind} constraint is enforced only by a kernel stage the projection never reaches.",
                token,
                refused(RESTRICTION_NOT_ENFORCED),
                checks_passed(token),
                constraint_kind=kind,
            )
        )

    return cases


def build_document() -> dict[str, Any]:
    return {
        "version": 1,
        "description": (
            "Capability restriction vectors. Each case carries one restriction member or "
            "constraint kind on a token signed by issuer_seed_hex. expect.http_authority is "
            "the verdict of the HTTP authority projection (api-protect proxy, /chio/evaluate, "
            "chio-tower) for a deny-by-default route; a refusal's reason starts with "
            "reason_code. expect.validate_route is the /v1/capabilities/validate report: "
            "authorizes is always not-evaluated. restriction_members lists every member an "
            "implementation must classify; a member without a case fails the gate. "
            "Regenerate with generate_restrictions_v1.py."
        ),
        "issuer_seed_hex": ISSUER_SEED,
        "issuer_public_key_hex": public_key(ISSUER_SEED),
        "subject_public_key_hex": public_key(SUBJECT_SEED),
        "restriction_members": RESTRICTION_MEMBERS,
        "cases": build_cases(),
    }


def render() -> str:
    return json.dumps(build_document(), indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the file is stale")
    args = parser.parse_args()
    rendered = render()
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != rendered:
            print(f"{OUTPUT} is stale; regenerate it", file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
