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


class AuditPool(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    authority_epoch: int
    currency: str
    principal_id: str
    rail_destination: str


class ChallengeAdministrationPool(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    authority_epoch: int
    currency: str
    principal_id: str
    rail_destination: str


class FailedDeliveryAuthority(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    authority_id: str
    key: str
    key_epoch: int
    revocation_status_ref: str
    rotation_policy_ref: str
    valid_from: int
    valid_until: int


class Amount(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    currency: str
    units: int


class ParticipationEpoch(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    epoch_index: int


class Event(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    participation_epoch: ParticipationEpoch


class FeeTerminal(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    amount: Amount
    event: str | Event
    fee_schedule_ref: str
    instruction_sha256: str
    observation_sha256: str
    payer: str
    pool_principal_id: str
    rail_destination: str


class PurchaseAuthority(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    authority_id: str
    key: str
    key_epoch: int
    revocation_status_ref: str
    rotation_policy_ref: str
    valid_from: int
    valid_until: int


class ReservationAuthority(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    authority_id: str
    key: str
    key_epoch: int
    revocation_status_ref: str
    rotation_policy_ref: str
    valid_from: int
    valid_until: int


class ChioFindingAdmissionV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    admission_id: str
    audit_pool: AuditPool
    backing_allocation_id: str
    backing_ref: str
    capability_scope: str
    challenge_administration_pool: ChallengeAdministrationPool
    community_fund_destination: str
    expires_at: int
    failed_delivery_authority: FailedDeliveryAuthority
    fee_schedule_ref: str
    fee_terminals: list[FeeTerminal]
    finding_artifact_ref: str
    finding_id: str
    issued_at: int
    listing_id: str
    listing_ref: str
    metadata_url: str
    payee_destination: str
    pricing_hint_ref: str
    profile_ref: str
    publisher_operator_id: str
    purchase_authority: PurchaseAuthority
    reservation_authority: ReservationAuthority
    schema_: Literal["chio.finding.admission.v1"] = Field(..., alias="schema")
    seller_authorization_ref: str
    server_id: str
    status_feed_operator_ref: str
    terms_ref: str
    venue: str
    venue_id: str
    verifier_report_id: str
    verifier_report_ref: str
