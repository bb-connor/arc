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

from pydantic import BaseModel, ConfigDict, constr

from . import bedrock_iam_principals_body_v1_schema


class ChioSignedBedrockIamPrincipalsV1(BaseModel):
    """
    config/iam_principals.json: a SignedExportEnvelope over IamPrincipalsConfig under chio.bedrock.iam-principals.v1, signed by an OperatorConfig key the host pins.
    """

    model_config = ConfigDict(
        extra="forbid",
    )
    body: bedrock_iam_principals_body_v1_schema.ChioBedrockIamPrincipalsBodyV1
    signer: constr(pattern=r"^[0-9a-f]{64}$")
    signature: constr(
        pattern=r"^sig1\.[A-Za-z0-9_-]*[AQgw]$", min_length=6175, max_length=6175
    )
