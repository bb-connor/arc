//! The release paths of the C4 contract set on a live devnet: an escrow
//! releases once under a one-time authorization from `chio-web3-release`
//! and refunds its remainder; a bond settles once with a distribution and
//! the principal withdraws the rest; expired escrows and bonds return funds
//! with no authorization. The one-time store refusals run without a devnet.

#[path = "support/devnet.rs"]
mod devnet;

use alloy_primitives::{Address, U256};
use chio_lms::LmsError;
use chio_settle::{
    prepare_bond_claim, prepare_bond_settlement, prepare_bond_withdraw, prepare_escrow_claim,
    prepare_escrow_refund, prepare_escrow_release, read_bond_snapshot, read_escrow_snapshot,
    submit_call, SettlementError,
};
use chio_test_support::prelude::*;
use chio_web3_release::{authorize_bond_settlement, authorize_escrow_release, ReleaseError};
use devnet::{
    advance_time, devnet_unavailable_cause, receipt_hash, send_from_account, token_balance, Devnet,
    TestResult,
};

/// Prints a named skip when the devnet cannot run here. The devnet flows are
/// a known gap left to CI.
fn skip(test: &str) -> bool {
    let Some(cause) = devnet_unavailable_cause() else {
        return false;
    };
    eprintln!("SKIP devnet_unavailable: {test}: {cause}");
    true
}

#[tokio::test]
async fn escrow_releases_once_by_authorization_and_refunds_the_remainder() -> TestResult {
    if skip("escrow release devnet test") {
        return Ok(());
    }
    let devnet = Devnet::start("escrow-release", 8548).await?;
    let config = &devnet.config;
    let accounts = &devnet.accounts;
    let (escrow, offer, _) = devnet.fund_escrow("release", 150, 3_600).await?;
    assert_eq!(escrow.expected_escrow_id, escrow.dispatch.escrow_id);
    let depositor_before = token_balance(config, &accounts.depositor).await?;
    let beneficiary_before = token_balance(config, &accounts.beneficiary).await?;

    // The operator settlement address is the outsider account: a release
    // needs only the authorization, not a party to the escrow.
    let released = U256::from(1_000_000_u64);
    let authorization = authorize_escrow_release(
        &devnet.release_keys.signer(),
        &offer,
        receipt_hash("release"),
        released,
    )?;
    let release = prepare_escrow_release(config, &escrow.dispatch, &offer, &authorization).await?;
    assert_eq!(release.call().from_address, accounts.outsider);
    assert_ne!(release.call().from_address, accounts.depositor);
    assert_ne!(release.call().from_address, accounts.beneficiary);
    let release_receipt = send_from_account(config, release.call()).await?;
    assert!(release_receipt.status);

    let settled = read_escrow_snapshot(config, &escrow.dispatch.escrow_id).await?;
    assert!(settled.settled);
    assert_eq!(settled.released_minor_units, 1_000_000);
    assert_eq!(settled.remaining_minor_units, 500_000);

    // A settled escrow refuses a second release before any calldata.
    let second = prepare_escrow_release(config, &escrow.dispatch, &offer, &authorization)
        .await
        .test_expect_err("a settled escrow cannot release again");
    assert!(
        matches!(second, SettlementError::InvalidInput(_)),
        "{second}"
    );

    let claim = prepare_escrow_claim(config, &escrow.dispatch, &accounts.outsider)?;
    let claim_tx = submit_call(config, &claim).await?;
    assert!(
        chio_settle::confirm_transaction(config, &claim_tx)
            .await?
            .status
    );
    let refund = prepare_escrow_refund(config, &escrow.dispatch, &accounts.depositor)?;
    send_from_account(config, refund.call()).await?;

    assert_eq!(
        token_balance(config, &accounts.beneficiary).await? - beneficiary_before,
        released
    );
    assert_eq!(
        token_balance(config, &accounts.depositor).await? - depositor_before,
        U256::from(500_000_u64)
    );
    let closed = read_escrow_snapshot(config, &escrow.dispatch.escrow_id).await?;
    assert!(closed.claimed && closed.refunded);
    Ok(())
}

#[tokio::test]
async fn bond_settles_once_with_a_distribution_and_the_principal_withdraws() -> TestResult {
    if skip("bond settlement devnet test") {
        return Ok(());
    }
    let devnet = Devnet::start("bond-settle", 8549).await?;
    let config = &devnet.config;
    let accounts = &devnet.accounts;
    let principal_before = token_balance(config, &accounts.principal).await?;
    let (lock, offer) = devnet.lock_bond("settle", 400, 3_600).await?;
    assert_eq!(lock.collateral_minor_units, 4_000_000);

    let beneficiary: Address = accounts.beneficiary.parse()?;
    let outsider: Address = accounts.outsider.parse()?;
    let slash = U256::from(1_500_000_u64);
    let shares = [U256::from(1_000_000_u64), U256::from(500_000_u64)];
    let authorization = authorize_bond_settlement(
        &devnet.release_keys.signer(),
        &offer,
        receipt_hash("bond-evidence"),
        slash,
        &[beneficiary, outsider],
        &shares,
    )?;
    let settlement = prepare_bond_settlement(config, &offer, &authorization).await?;
    send_from_account(config, settlement.call()).await?;
    let settled = read_bond_snapshot(config, &lock.vault_id).await?;
    assert!(settled.settled);
    assert_eq!(settled.slashed_minor_units, 1_500_000);

    let beneficiary_before = token_balance(config, &accounts.beneficiary).await?;
    let outsider_before = token_balance(config, &accounts.outsider).await?;
    for payee in [&accounts.beneficiary, &accounts.outsider] {
        let claim = prepare_bond_claim(config, &lock.vault_id, payee, &accounts.outsider)?;
        let claim_tx = submit_call(config, &claim).await?;
        assert!(
            chio_settle::confirm_transaction(config, &claim_tx)
                .await?
                .status
        );
    }
    let withdraw = prepare_bond_withdraw(config, &lock.vault_id, &accounts.principal)?;
    send_from_account(config, withdraw.call()).await?;

    assert_eq!(
        token_balance(config, &accounts.beneficiary).await? - beneficiary_before,
        shares[0]
    );
    assert_eq!(
        token_balance(config, &accounts.outsider).await? - outsider_before,
        shares[1]
    );
    assert_eq!(
        principal_before - token_balance(config, &accounts.principal).await?,
        slash
    );
    assert!(read_bond_snapshot(config, &lock.vault_id).await?.withdrawn);
    Ok(())
}

#[tokio::test]
async fn expired_escrow_refunds_and_expired_bond_withdraws_without_authorization() -> TestResult {
    if skip("expiry devnet test") {
        return Ok(());
    }
    let devnet = Devnet::start("expiry", 8550).await?;
    let config = &devnet.config;
    let accounts = &devnet.accounts;
    let depositor_before = token_balance(config, &accounts.depositor).await?;
    let principal_before = token_balance(config, &accounts.principal).await?;
    let (escrow, offer, _) = devnet.fund_escrow("expiry", 90, 600).await?;
    let (lock, bond_offer) = devnet.lock_bond("expiry", 200, 600).await?;

    // Before the deadline neither exit is open without an authorization.
    let early_refund = prepare_escrow_refund(config, &escrow.dispatch, &accounts.depositor)?;
    assert!(send_from_account(config, early_refund.call())
        .await
        .is_err());
    let early_withdraw = prepare_bond_withdraw(config, &lock.vault_id, &accounts.principal)?;
    assert!(send_from_account(config, early_withdraw.call())
        .await
        .is_err());

    advance_time(&config.rpc_url, 900).await?;

    // After the deadline the chain refuses a release, a bond settlement no
    // longer prepares, and the depositor and principal recover their funds
    // alone.
    let late_release = authorize_escrow_release(
        &devnet.release_keys.signer(),
        &offer,
        receipt_hash("late"),
        U256::from(100_000_u64),
    )?;
    let late_call = prepare_escrow_release(config, &escrow.dispatch, &offer, &late_release).await?;
    assert!(send_from_account(config, late_call.call()).await.is_err());
    let late_settlement = authorize_bond_settlement(
        &devnet.release_keys.signer(),
        &bond_offer,
        receipt_hash("late-bond"),
        U256::from(100_000_u64),
        &[accounts.beneficiary.parse::<Address>()?],
        &[U256::from(100_000_u64)],
    )?;
    assert!(
        prepare_bond_settlement(config, &bond_offer, &late_settlement)
            .await
            .is_err()
    );

    let refund = prepare_escrow_refund(config, &escrow.dispatch, &accounts.depositor)?;
    send_from_account(config, refund.call()).await?;
    let withdraw = prepare_bond_withdraw(config, &lock.vault_id, &accounts.principal)?;
    send_from_account(config, withdraw.call()).await?;

    assert_eq!(
        token_balance(config, &accounts.depositor).await?,
        depositor_before
    );
    assert_eq!(
        token_balance(config, &accounts.principal).await?,
        principal_before
    );
    let escrow_state = read_escrow_snapshot(config, &escrow.dispatch.escrow_id).await?;
    assert!(escrow_state.refunded && !escrow_state.settled);
    let bond_state = read_bond_snapshot(config, &lock.vault_id).await?;
    assert!(bond_state.withdrawn && !bond_state.settled);
    Ok(())
}

#[tokio::test]
async fn escrow_identity_is_stable_under_interleaving_and_a_duplicate_create_fails() -> TestResult {
    if skip("escrow identity devnet test") {
        return Ok(());
    }
    let devnet = Devnet::start("identity", 8551).await?;
    let config = &devnet.config;
    let (first, _, _) = devnet.fund_escrow("identity-a", 150, 3_600).await?;
    let (second, _, _) = devnet.fund_escrow("identity-b", 300, 3_600).await?;
    assert_ne!(first.dispatch.escrow_id, second.dispatch.escrow_id);
    assert_eq!(
        read_escrow_snapshot(config, &first.dispatch.escrow_id)
            .await?
            .deposited_minor_units,
        1_500_000
    );
    assert_eq!(
        read_escrow_snapshot(config, &second.dispatch.escrow_id)
            .await?
            .deposited_minor_units,
        3_000_000
    );
    assert!(
        submit_call(config, &first).await.is_err(),
        "a duplicate create must fail closed"
    );
    Ok(())
}

#[test]
fn a_second_amount_for_the_same_escrow_is_refused_by_the_store() -> TestResult {
    let parties = Devnet::offline()?;
    let request = parties.escrow_request("one-time", 150, 1_767_225_600, 3_600)?;
    let offer = parties.escrow_offer(&request, 1_767_225_600)?;
    let signer = parties.release_keys.signer();
    let first = authorize_escrow_release(
        &signer,
        &offer,
        receipt_hash("one-time"),
        U256::from(1_000_000_u64),
    )?;
    let repeated = authorize_escrow_release(
        &signer,
        &offer,
        receipt_hash("one-time"),
        U256::from(1_000_000_u64),
    )?;
    assert_eq!(first.calldata, repeated.calldata);
    let other_amount = authorize_escrow_release(
        &signer,
        &offer,
        receipt_hash("one-time"),
        U256::from(1_200_000_u64),
    )
    .test_expect_err("a second amount must not be signed");
    assert!(
        matches!(other_amount, ReleaseError::Lms(LmsError::KeyAlreadyUsed)),
        "{other_amount}"
    );
    Ok(())
}

#[test]
fn another_store_instance_cannot_sign_for_an_issued_escrow_key() -> TestResult {
    let parties = Devnet::offline()?;
    let request = parties.escrow_request("foreign-store", 150, 1_767_225_600, 3_600)?;
    let offer = parties.escrow_offer(&request, 1_767_225_600)?;
    // A second store under the same master holds no state for this key.
    let other_store = parties.release_keys.restarted_without_state();
    let foreign = authorize_escrow_release(
        &parties.release_keys.signer_over(&other_store),
        &offer,
        receipt_hash("foreign-store"),
        U256::from(1_000_000_u64),
    )
    .test_expect_err("another store instance must not sign");
    assert!(
        matches!(foreign, ReleaseError::Lms(LmsError::KeyNotIssuedHere)),
        "{foreign}"
    );
    // The issuing store still signs it.
    authorize_escrow_release(
        &parties.release_keys.signer(),
        &offer,
        receipt_hash("foreign-store"),
        U256::from(1_000_000_u64),
    )?;
    Ok(())
}
