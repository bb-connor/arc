//! The partner qualification bundle over the C4 contract set. Each scenario
//! runs on one devnet and writes its evidence under the output root:
//! release under a one-time authorization, timeout refund, reorg detection,
//! bond settlement with a distribution, and bond expiry.

// This bundle uses only part of the shared devnet support.
#[allow(dead_code)]
#[path = "support/devnet.rs"]
mod devnet;

use std::fs;
use std::path::{Path, PathBuf};

use alloy_primitives::{Address, U256};
use chio_settle::{
    confirm_transaction, inspect_finality_for_receipt, observe_bond, prepare_bond_settlement,
    prepare_bond_withdraw, prepare_escrow_claim, prepare_escrow_refund, prepare_escrow_release,
    read_escrow_snapshot, submit_call, BondLifecycleStatus, SettlementFinalityStatus,
    SettlementRecoveryAction,
};
use chio_test_support::prelude::*;
use chio_web3_release::{authorize_bond_settlement, authorize_escrow_release};
use devnet::{
    advance_time, receipt_hash, rpc_call, runtime_devnet_prereqs_available, send_from_account,
    Devnet, TestResult,
};
use serde::Serialize;
use serde_json::{json, Value};

const PARTNER_QUALIFICATION_SCHEMA: &str = "chio.web3-e2e-qualification.v1";
const PARTNER_SCENARIO_SCHEMA: &str = "chio.web3-e2e-scenario.v1";
const SCENARIOS: [&str; 5] = [
    "release-authorization-settlement",
    "timeout-refund-recovery",
    "reorg-recovery",
    "bond-settlement-recovery",
    "bond-expiry-recovery",
];

fn output_root() -> PathBuf {
    match std::env::var("CHIO_WEB3_E2E_OUTPUT_DIR") {
        Ok(path) => PathBuf::from(path),
        Err(_) => std::env::temp_dir().join("chio-web3-e2e-qualification"),
    }
}

fn write_json(path: &Path, value: &impl Serialize) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

fn write_scenario(root: &Path, id: &str, evidence: Value) -> TestResult {
    let mut scenario = json!({
        "schema": PARTNER_SCENARIO_SCHEMA,
        "id": id,
        "status": "pass",
    });
    if let (Some(target), Value::Object(fields)) = (scenario.as_object_mut(), evidence) {
        target.extend(fields);
    }
    write_json(&root.join(format!("scenarios/{id}.json")), &scenario)
}

#[tokio::test]
async fn web3_partner_qualification_emits_integrated_recovery_bundle() -> TestResult {
    if !runtime_devnet_prereqs_available() {
        eprintln!("skipping web3 partner qualification: node, ethers or ganache is unavailable");
        return Ok(());
    }
    let root = output_root();
    if root.exists() {
        fs::remove_dir_all(&root)?;
    }
    fs::create_dir_all(root.join("scenarios"))?;

    let devnet = Devnet::start("e2e", 8553).await?;
    let config = &devnet.config;
    let accounts = &devnet.accounts;
    let generated_at = devnet.now().await?;

    // Release once under the one-time authorization, sent by an account that
    // is not a party to the escrow; claim, then refund the remainder.
    let (escrow, offer, _) = devnet.fund_escrow("e2e-release", 150, 3_600).await?;
    let authorization = authorize_escrow_release(
        &devnet.release_keys.signer(),
        &offer,
        receipt_hash("e2e-release"),
        U256::from(1_000_000_u64),
    )?;
    let release =
        prepare_escrow_release(config, &escrow.dispatch, &offer, &authorization).await?;
    let release_receipt = send_from_account(config, release.call()).await?;
    let claim = prepare_escrow_claim(config, &escrow.dispatch, &accounts.beneficiary)?;
    let claim_tx = submit_call(config, &claim).await?;
    let claim_receipt = confirm_transaction(config, &claim_tx).await?;
    let remainder = prepare_escrow_refund(config, &escrow.dispatch, &accounts.depositor)?;
    let remainder_receipt = send_from_account(config, remainder.call()).await?;
    let release_finality =
        inspect_finality_for_receipt(config, &release_receipt, 100, None).await?;
    let released = read_escrow_snapshot(config, &escrow.dispatch.escrow_id).await?;
    assert!(released.settled && released.claimed && released.refunded);
    assert_eq!(released.released_minor_units, 1_000_000);
    write_scenario(
        &root,
        SCENARIOS[0],
        json!({
            "escrowId": escrow.dispatch.escrow_id,
            "releaseTxHash": release_receipt.tx_hash,
            "releaseSender": release_receipt.from_address,
            "claimTxHash": claim_receipt.tx_hash,
            "remainderRefundTxHash": remainder_receipt.tx_hash,
            "releasedMinorUnits": released.released_minor_units.to_string(),
            "remainingMinorUnits": released.remaining_minor_units.to_string(),
            "finalityStatus": release_finality.status,
        }),
    )?;

    // An escrow that is never released refunds after its deadline with no
    // authorization.
    let (timeout, _, _) = devnet.fund_escrow("e2e-timeout", 90, 600).await?;
    advance_time(&config.rpc_url, 900).await?;
    let refund = prepare_escrow_refund(config, &timeout.dispatch, &accounts.depositor)?;
    let refund_receipt = send_from_account(config, refund.call()).await?;
    let refunded = read_escrow_snapshot(config, &timeout.dispatch.escrow_id).await?;
    assert!(refunded.refunded && !refunded.settled);
    write_scenario(
        &root,
        SCENARIOS[1],
        json!({
            "escrowId": timeout.dispatch.escrow_id,
            "refundTxHash": refund_receipt.tx_hash,
            "refundedMinorUnits": refunded.deposited_minor_units.to_string(),
            "recoveryAction": SettlementRecoveryAction::ExecuteRefund,
        }),
    )?;

    // A create that falls off the canonical chain is reported as reorged.
    let snapshot_id = rpc_call(&config.rpc_url, "evm_snapshot", json!([])).await?;
    let (reorged, _, create_receipt) = devnet.fund_escrow("e2e-reorg", 90, 3_600).await?;
    let reverted = rpc_call(&config.rpc_url, "evm_revert", json!([snapshot_id])).await?;
    assert_eq!(reverted, Value::Bool(true));
    while rpc_call(&config.rpc_url, "eth_blockNumber", json!([]))
        .await?
        .as_str()
        .and_then(|number| u64::from_str_radix(number.trim_start_matches("0x"), 16).ok())
        .ok_or("block number is not a string")?
        < create_receipt.block_number
    {
        rpc_call(&config.rpc_url, "evm_mine", json!([])).await?;
    }
    let reorg_finality =
        inspect_finality_for_receipt(config, &create_receipt, 90, Some(create_receipt.observed_at))
            .await?;
    assert_eq!(reorg_finality.status, SettlementFinalityStatus::Reorged);
    write_scenario(
        &root,
        SCENARIOS[2],
        json!({
            "escrowId": reorged.dispatch.escrow_id,
            "txHash": create_receipt.tx_hash,
            "originalBlockNumber": create_receipt.block_number,
            "originalBlockHash": create_receipt.block_hash,
            "finalityStatus": reorg_finality.status,
            "recoveryAction": SettlementRecoveryAction::ResubmitAfterReorg,
        }),
    )?;

    // A bond settles once with a distribution; the principal withdraws the
    // rest.
    let (bond, bond_offer) = devnet.lock_bond("e2e-settle", 400, 3_600).await?;
    let settlement_authorization = authorize_bond_settlement(
        &devnet.release_keys.signer(),
        &bond_offer,
        receipt_hash("e2e-bond-evidence"),
        U256::from(1_500_000_u64),
        &[accounts.beneficiary.parse::<Address>()?],
        &[U256::from(1_500_000_u64)],
    )?;
    let settlement =
        prepare_bond_settlement(config, &bond_offer, &settlement_authorization).await?;
    let settlement_receipt = send_from_account(config, settlement.call()).await?;
    let settled = observe_bond(config, &bond.vault_id).await?;
    assert_eq!(settled.status, BondLifecycleStatus::Impaired);
    assert_eq!(
        settled.recovery_action,
        Some(SettlementRecoveryAction::WithdrawBond)
    );
    let withdraw = prepare_bond_withdraw(config, &bond.vault_id, &accounts.principal)?;
    let withdraw_receipt = send_from_account(config, withdraw.call()).await?;
    write_scenario(
        &root,
        SCENARIOS[3],
        json!({
            "vaultId": bond.vault_id,
            "settlementTxHash": settlement_receipt.tx_hash,
            "withdrawTxHash": withdraw_receipt.tx_hash,
            "slashedMinorUnits": settled.snapshot.slashed_minor_units.to_string(),
            "lifecycleStatus": settled.status,
            "recoveryAction": settled.recovery_action,
        }),
    )?;

    // An unsettled bond is withdrawn after expiry with no authorization.
    let (expiring, _) = devnet.lock_bond("e2e-expiry", 200, 600).await?;
    advance_time(&config.rpc_url, 900).await?;
    let expired = observe_bond(config, &expiring.vault_id).await?;
    assert_eq!(expired.status, BondLifecycleStatus::Expired);
    let expiry_withdraw = prepare_bond_withdraw(config, &expiring.vault_id, &accounts.principal)?;
    let expiry_receipt = send_from_account(config, expiry_withdraw.call()).await?;
    write_scenario(
        &root,
        SCENARIOS[4],
        json!({
            "vaultId": expiring.vault_id,
            "withdrawTxHash": expiry_receipt.tx_hash,
            "lifecycleStatus": expired.status,
            "recoveryAction": expired.recovery_action,
        }),
    )?;

    let local: Vec<String> = SCENARIOS
        .iter()
        .map(|id| format!("target/web3-e2e-qualification/scenarios/{id}.json"))
        .collect();
    let hosted: Vec<String> = SCENARIOS
        .iter()
        .map(|id| format!("target/release-qualification/web3-runtime/e2e/scenarios/{id}.json"))
        .collect();
    write_json(
        &root.join("partner-qualification.json"),
        &json!({
            "schema": PARTNER_QUALIFICATION_SCHEMA,
            "generatedAt": generated_at,
            "chainId": config.chain_id,
            "network": config.network_name,
            "status": "pass",
            "claims": [
                "an escrow releases once under a one-time authorization from any sender and refunds its remainder",
                "timeout refund, canonical drift, bond settlement and bond expiry remain explicit recovery surfaces",
                "the same evidence family stages cleanly into the hosted web3 release bundle"
            ],
            "localArtifacts": std::iter::once("target/web3-e2e-qualification/partner-qualification.json".to_owned())
                .chain(local)
                .collect::<Vec<_>>(),
            "hostedArtifacts": std::iter::once("target/release-qualification/web3-runtime/e2e/partner-qualification.json".to_owned())
                .chain(hosted)
                .collect::<Vec<_>>(),
        }),
    )?;
    Ok(())
}
