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

from pydantic import BaseModel, ConfigDict, Field


class ChioWeb3BondReleaseKeyOfferV1SignedBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    bond_id: str
    chain_id: str
    collateral_amount: str
    derivation_nonce: str
    expires_at: int
    facility_id: str
    issued_at: int
    operator_key_id: str
    principal: str
    release_key: str
    release_key_identifier: str
    reserve_requirement_amount: str
    reserve_requirement_ratio_bps: int
    schema_: Literal["chio.web3-bond-release-key-offer.v1"] = Field(..., alias="schema")
    token: str
    vault_contract: str
