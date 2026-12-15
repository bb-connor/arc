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

from pydantic import BaseModel, ConfigDict, Field, RootModel, conint, constr


class KeyLogIdentifier(
    RootModel[constr(pattern=r"^[A-Za-z0-9._:/-]+$", min_length=1, max_length=128)]
):
    root: constr(pattern=r"^[A-Za-z0-9._:/-]+$", min_length=1, max_length=128)


class Hash(RootModel[constr(pattern=r"^0x[0-9a-f]{64}$")]):
    root: constr(pattern=r"^0x[0-9a-f]{64}$")


class ChioKeyLogActivationCommitBodyV1(BaseModel):
    """
    KeyActivationCommitBody. Ordered witness identities; their signatures travel on the signed envelope, not in the body.
    """

    model_config = ConfigDict(
        extra="forbid",
    )
    schema_: Literal["chio.key-log.activation-commit.v1"] = Field(..., alias="schema")
    log_id: KeyLogIdentifier
    event_id: KeyLogIdentifier
    checkpoint_hash: Hash
    checkpoint_sequence: conint(ge=0)
    tree_size: conint(ge=1)
    root_hash: Hash
    event_leaf_hash: Hash
    witness_ids: list[KeyLogIdentifier] = Field(..., max_length=64, min_length=1)
    committed_at: conint(ge=0)
    signing_epoch: conint(ge=1)
