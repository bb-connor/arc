use chio_core::crypto::PublicKey;
use chio_core::receipt::{body::ChioReceipt, receipt_body_ref};
use serde::Deserialize;

use crate::{
    verify_signed_cage_receipt_with_trusted_key, CageEnforcementState, ConfinementBackendKind,
    ConfinementDisclosure,
};

/// Receipt metadata key the kernel binds from the prepared launch at dispatch.
pub const NATIVE_LAUNCH_METADATA_KEY: &str = "native_launch";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeLaunchReference {
    receipt_id: String,
    receipt_sha256: String,
}

/// Render a tool-call receipt's tool-server confinement.
///
/// Supply distinct, independently pinned Receipt keys for the kernel and
/// launcher. Confinement requires both signatures, an exact launch id and
/// body reference, the same tool server and a fully enforced launch. On any
/// failure, report unconfined using the receipt's `tool_origin` classification.
#[must_use]
pub fn render_tool_confinement(
    receipt: &ChioReceipt,
    launch: Option<&ChioReceipt>,
    trusted_kernel_key: &PublicKey,
    trusted_launch_signer: &PublicKey,
) -> ConfinementDisclosure {
    let unconfined = ConfinementDisclosure::Unconfined(receipt.tool_origin.into());
    match launch {
        Some(launch)
            if bound_launch_is_fully_enforced(
                receipt,
                launch,
                trusted_kernel_key,
                trusted_launch_signer,
            ) =>
        {
            ConfinementDisclosure::Confined(ConfinementBackendKind::LinuxCage)
        }
        _ => unconfined,
    }
}

fn bound_launch_is_fully_enforced(
    receipt: &ChioReceipt,
    launch: &ChioReceipt,
    trusted_kernel_key: &PublicKey,
    trusted_launch_signer: &PublicKey,
) -> bool {
    let kernel_id = trusted_kernel_key.id();
    let launcher_id = trusted_launch_signer.id();
    if kernel_id == launcher_id
        || receipt.signer != kernel_id
        || launch.signer != launcher_id
        || !matches!(receipt.verify_signature(trusted_kernel_key), Ok(true))
        || !matches!(receipt.action.verify_hash(), Ok(true))
    {
        return false;
    }
    let Ok(body) = verify_signed_cage_receipt_with_trusted_key(launch, trusted_launch_signer)
    else {
        return false;
    };
    if body.enforcement_record.state != CageEnforcementState::FullyEnforced
        || launch.tool_server != receipt.tool_server
    {
        return false;
    }
    let Some(reference) = receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get(NATIVE_LAUNCH_METADATA_KEY))
        .and_then(|value| NativeLaunchReference::deserialize(value).ok())
    else {
        return false;
    };
    reference.receipt_id == launch.id
        && receipt_body_ref(launch).is_ok_and(|digest| reference.receipt_sha256 == digest.to_hex())
}
