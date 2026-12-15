# DO NOT EDIT - regenerate via 'cargo xtask codegen --lang python'.
#
# Source: spec/schemas/chio-wire/v1/**/*.schema.json
# Tool:   datamodel-code-generator==0.34.0 (see xtask/codegen-tools.lock.toml)
# Schema sha256: 5876feceb7fe70926a36c32819eafca5ce52ffec0bcb1807ebd2f4034fd1ad84
#
# Manual edits will be overwritten by the next regeneration; the
# spec-drift CI lane enforces this header on every file
# under sdks/python/chio-sdk-python/src/chio_sdk/_generated/.


from __future__ import annotations

from typing import Literal

from chio_sdk._manifest_wire import SecurityWireModel as BaseModel

from pydantic import ConfigDict, Field, RootModel, conint, constr


class ThresholdProposalPublicKey(
    RootModel[
        constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)
    ]
):
    root: constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)


class ThresholdProposalSignature(
    RootModel[
        constr(
            pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
        )
    ]
):
    root: constr(
        pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
    )


class ChioThresholdApprovalProposal(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    schema_: Literal["chio.threshold-approval-proposal.v1"] = Field(..., alias="schema")
    proposal_id: constr(min_length=1)
    request_id: constr(min_length=1)
    governed_intent_hash: constr(pattern=r"^[0-9a-f]{64}$")
    subject: ThresholdProposalPublicKey
    authorizing_capability_digest: constr(pattern=r"^[0-9a-f]{64}$")
    policy_hash: constr(pattern=r"^[0-9a-f]{64}$")
    threshold: conint(strict=True, ge=1, le=32)
    eligible_set_digest: constr(pattern=r"^[0-9a-f]{64}$")
    proposal_created_at: conint(strict=True, ge=0)
    proposal_deadline: conint(strict=True, ge=1)
    policy_authority: ThresholdProposalPublicKey
    signature: ThresholdProposalSignature
