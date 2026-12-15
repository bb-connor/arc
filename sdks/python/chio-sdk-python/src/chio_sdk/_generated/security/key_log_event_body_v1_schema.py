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

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, RootModel, conint, constr


class KeyLogIdentifier(
    RootModel[constr(pattern=r"^[A-Za-z0-9._:/-]+$", min_length=1, max_length=128)]
):
    root: constr(pattern=r"^[A-Za-z0-9._:/-]+$", min_length=1, max_length=128)


class Hash(RootModel[constr(pattern=r"^0x[0-9a-f]{64}$")]):
    root: constr(pattern=r"^0x[0-9a-f]{64}$")


class PublicKey(
    RootModel[
        constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)
    ]
):
    root: constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)


class Operation15(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    type: Literal["retire"]


class Operation16(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    type: Literal["revoke"]


class Operation17(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    type: Literal["suspend"]
    recovery_policy_id: KeyLogIdentifier
    recovery_policy_binding: Hash


class KeyId(RootModel[constr(pattern=r"^[0-9a-f]{64}$")]):
    root: constr(pattern=r"^[0-9a-f]{64}$")


class AuthorityRole(Enum):
    receipt = "receipt"
    dispatch = "dispatch"
    capability = "capability"
    checkpoint = "checkpoint"
    active_response = "active_response"
    finding_pool = "finding_pool"
    revocation = "revocation"
    key_log_operator = "key_log_operator"
    key_log_auditor = "key_log_auditor"
    key_log_witness = "key_log_witness"
    key_log_time_anchor = "key_log_time_anchor"
    flow_recovery = "flow_recovery"
    key_log_recovery = "key_log_recovery"
    semantic_root_recovery = "semantic_root_recovery"
    authority_recovery = "authority_recovery"
    manifest = "manifest"
    guard_module = "guard_module"
    capture_frame = "capture_frame"
    swarm = "swarm"
    stop_root = "stop_root"
    cluster_peer = "cluster_peer"
    channel_funding = "channel_funding"
    channel_reservation = "channel_reservation"
    channel_release_publisher = "channel_release_publisher"
    subject = "subject"
    quorum_member = "quorum_member"
    epoch_anchor = "epoch_anchor"
    slot_anchor = "slot_anchor"
    federation_identity = "federation_identity"
    release_builder = "release_builder"
    governance_authority = "governance_authority"
    operator_config = "operator_config"
    secret_broker = "secret_broker"
    attestation_authority = "attestation_authority"
    proof_bundle_issuer = "proof_bundle_issuer"
    audit_runner = "audit_runner"
    trust_service_attestation = "trust_service_attestation"
    exempt_jws = "exempt_jws"
    exempt_dsse = "exempt_dsse"
    economic_anchor = "economic_anchor"


class GenesisOperation(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    type: Literal["genesis"]
    role: AuthorityRole


class GenesisBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    schema_: Literal["chio.key-log.event.v1"] = Field(..., alias="schema")
    sequence: conint(ge=0)
    event_id: KeyLogIdentifier
    authority_id: KeyLogIdentifier
    key_id: KeyId
    public_key: PublicKey
    effective_at: conint(ge=0)
    verify_until: conint(ge=0) | None = None
    reason: (
        constr(pattern=r"^[^\u0000-\u001f\u007f]+$", min_length=1, max_length=512)
        | None
    ) = None
    issued_at: conint(ge=0)
    operation: GenesisOperation


class Operation13(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    type: Literal["rotate"]
    previous_key_id: KeyId
    witness_roster_id: KeyLogIdentifier
    witness_roster_binding: Hash


class Operation14(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    type: Literal["abort_rotation"]
    previous_key_id: KeyId
    recovery_policy_id: KeyLogIdentifier | None = None
    recovery_policy_binding: Hash | None = None


class Operation18(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    type: Literal["recover"]
    previous_key_id: KeyId
    witness_roster_id: KeyLogIdentifier
    witness_roster_binding: Hash
    recovery_policy_id: KeyLogIdentifier
    recovery_policy_binding: Hash


class Operation(
    RootModel[
        Operation13
        | Operation14
        | Operation15
        | Operation16
        | Operation17
        | Operation18
    ]
):
    root: (
        Operation13
        | Operation14
        | Operation15
        | Operation16
        | Operation17
        | Operation18
    )


class SuccessorBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    schema_: Literal["chio.key-log.event.v1"] = Field(..., alias="schema")
    sequence: conint(ge=0)
    event_id: KeyLogIdentifier
    authority_id: KeyLogIdentifier
    key_id: KeyId
    public_key: PublicKey
    effective_at: conint(ge=0)
    verify_until: conint(ge=0) | None = None
    reason: (
        constr(pattern=r"^[^\u0000-\u001f\u007f]+$", min_length=1, max_length=512)
        | None
    ) = None
    issued_at: conint(ge=0)
    log_id: KeyLogIdentifier
    previous_event_hash: Hash
    operation: Operation


class ChioKeyLogEventBodyV1(RootModel[GenesisBody | SuccessorBody]):
    root: GenesisBody | SuccessorBody = Field(
        ...,
        description="A key-log event body. A genesis body omits log_id and previous_event_hash: its log id is derived from the rest of the body. Every other body carries both.",
        title="Chio key-log event body v1",
    )
