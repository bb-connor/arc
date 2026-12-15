# DO NOT EDIT - regenerate via 'cargo xtask codegen --lang python'.
#
# Source: spec/schemas/chio-wire/v1/**/*.schema.json
# Tool:   datamodel-code-generator==0.34.0 (see xtask/codegen-tools.lock.toml)
# Schema sha256: 28dafc82905b67c0796a4f638524e9db4fc4433633719df474c8815bf1748061
#
# Manual edits will be overwritten by the next regeneration; the
# spec-drift CI lane enforces this header on every file
# under sdks/python/chio-sdk-python/src/chio_sdk/_generated/.


from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, RootModel, conint, constr


class SecurityBindingText(
    RootModel[
        constr(
            pattern=r"^[^\u0000-\u0020\u007F-\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000](?:[^\u0000-\u001F\u007F-\u009F]*[^\u0000-\u0020\u007F-\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000])?$",
            min_length=1,
        )
    ]
):
    root: constr(
        pattern=r"^[^\u0000-\u0020\u007F-\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000](?:[^\u0000-\u001F\u007F-\u009F]*[^\u0000-\u0020\u007F-\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000])?$",
        min_length=1,
    )


class ChioCapabilitySecurityBinding(BaseModel):
    """
    Decoded predicate of a bind_security_context caveat. The caveat predicate is the RFC 8785 canonical JSON text of this object, and the caveat carries no sig.
    """

    model_config = ConfigDict(
        extra="forbid",
    )
    schema_: Literal["chio.capability-security-binding.v1"] = Field(..., alias="schema")
    tenantId: SecurityBindingText
    lineageId: SecurityBindingText
    sessionId: SecurityBindingText
    principalId: SecurityBindingText
    isolationEpochId: SecurityBindingText
    contextGeneration: conint(ge=1, le=18446744073709551615)
    workloadId: SecurityBindingText
    serverId: SecurityBindingText
    workloadSignerPublicKey: constr(
        pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460
    ) = Field(
        ..., description="Canonical lowercase PublicKey hex form, without a 0x prefix."
    )
