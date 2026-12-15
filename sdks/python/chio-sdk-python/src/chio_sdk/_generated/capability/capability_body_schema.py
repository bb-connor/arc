# DO NOT EDIT - regenerate via 'cargo xtask codegen --lang python'.
#
# Source: spec/schemas/chio-wire/v1/**/*.schema.json
# Tool:   datamodel-code-generator==0.34.0 (see xtask/codegen-tools.lock.toml)
# Schema sha256: a37c616ad09316caf35377097cdd9705220756297115c39756a145679101d7d5
#
# Manual edits will be overwritten by the next regeneration; the
# spec-drift CI lane enforces this header on every file
# under sdks/python/chio-sdk-python/src/chio_sdk/_generated/.


from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..root_authority import root_anchor_schema
from . import token_schema


class Body(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    max_invocations: int
    root_capability_hash: str
    root_capability_id: str
    root_expires_at: int
    root_issuer: str
    root_scope_hash: str
    root_subject: str
    schema_: str = Field(..., alias="schema")


class RootBinding(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    body: Body
    signature: str


class AggregateInvocationBudget(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    max_invocations: int
    root_binding: RootBinding | None = None
    scope: str


class AggregateBudget(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    max_invocations: int
    root_binding_digest: str


class Binding(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    approval_budget_epoch: int
    approval_budget_id: str
    currency: str
    root_binding_digest: str


class CumulativeApproval(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    bindings: list[Binding]


class SubsetRelation(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    childIndex: int
    grantKind: str
    parentIndex: int
    subset: bool


class NormalizedSubsetProof(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    aggregateBudget: AggregateBudget | None = None
    cumulativeApproval: CumulativeApproval | None = None
    normalizedChildScope: str
    normalizedParentScope: str
    restrictedPredicates: list[str] | None = None
    subsetRelations: list[SubsetRelation] | None = None


class AttenuationProof(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    childScopeHash: str
    normalizedSubsetProof: NormalizedSubsetProof
    parentScopeHash: str


class Caveat(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    kind: str
    predicate: str


class Constraint(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    type: str
    value: str


class Attenuation(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    constraint: Constraint | None = None
    max_invocations: int | None = None
    new_expires_at: int | None = None
    operation: str | None = None
    server_id: str | None = None
    tool_name: str | None = None
    type: str


class CumulativeApproval1(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    bindings: list[Binding]


class DelegationChainItem(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    aggregate_budget: AggregateBudget | None = None
    attenuations: list[Attenuation] | None = None
    capability_id: str
    cumulative_approval: CumulativeApproval1 | None = None
    delegatee: str
    delegator: str
    scope_hash: str
    signature: str
    timestamp: int


class MaxCostPerInvocation(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class MaxTotalCost(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class PromptGrant(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    operations: list[str]
    prompt_name: str


class ResourceGrant(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    operations: list[str]
    uri_pattern: str


class ScopeAttenuation(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    constraint: Constraint | None = None
    max_invocations: int | None = None
    new_expires_at: int | None = None
    operation: str | None = None
    server_id: str | None = None
    tool_name: str | None = None
    type: str


class Grant(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    constraints: list[token_schema.Constraint] | None = None
    dpop_required: bool | None = None
    max_cost_per_invocation: MaxCostPerInvocation | None = None
    max_invocations: int | None = None
    max_total_cost: MaxTotalCost | None = None
    operations: list[str]
    server_id: str
    tool_name: str


class Scope(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    grants: list[Grant] | None = None
    prompt_grants: list[PromptGrant] | None = None
    resource_grants: list[ResourceGrant] | None = None


class ChioCapabilityV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    aggregate_invocation_budget: AggregateInvocationBudget | None = None
    attenuation_proof: AttenuationProof | None = None
    budget_share_bps: int | None = None
    caveats: list[Caveat] | None = None
    delegation_chain: list[DelegationChainItem] | None = None
    expires_at: int
    id: str
    issued_at: int
    issuer: str
    root_anchor: root_anchor_schema.ChioRootAnchor | None = None
    schema_: Literal["chio.capability.v1"] = Field(..., alias="schema")
    scope: Scope
    scope_attenuations: list[ScopeAttenuation] | None = None
    subject: str
