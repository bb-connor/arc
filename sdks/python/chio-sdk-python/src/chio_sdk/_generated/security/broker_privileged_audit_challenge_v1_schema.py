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

from . import broker_audit_runner_authorization_body_v1_schema


class Digest(RootModel[constr(pattern=r"^[0-9a-f]{64}$")]):
    root: constr(pattern=r"^[0-9a-f]{64}$")


class PositiveU64(RootModel[conint(ge=1, le=18446744073709551615)]):
    root: conint(ge=1, le=18446744073709551615)


class PublicKey(
    RootModel[
        constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)
    ]
):
    root: constr(pattern=r"^pk1\.[A-Za-z0-9_-]*$", min_length=3460, max_length=3460)


class Signature(
    RootModel[
        constr(
            pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
        )
    ]
):
    root: constr(
        pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
    )


class ChallengeBody(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    schema_: Literal["chio.broker-privileged-audit-challenge.v1"] = Field(
        ..., alias="schema"
    )
    sessionNonce: Digest
    sessionCommitmentSha256: Digest
    runnerAuthorizationBody: (
        broker_audit_runner_authorization_body_v1_schema.ChioBrokerAuditRunnerAuthorizationBodyV1
    )
    issuedAtUnixSeconds: PositiveU64
    expiresAtUnixSeconds: PositiveU64


class ChioSignedBrokerPrivilegedAuditChallengeV1(BaseModel):
    """
    Broker-signed challenge binding one privileged audit session to an exact runner authorization body.
    """

    model_config = ConfigDict(
        extra="forbid",
    )
    body: ChallengeBody
    signer: PublicKey
    signature: Signature
