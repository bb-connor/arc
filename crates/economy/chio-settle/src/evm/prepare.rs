//! EVM settlement call preparation and on-chain read/submit helpers.

use chio_core::credit::{
    TrustedCapitalAuthority, CREDIT_BOND_ARTIFACT_SCHEMA, CREDIT_BOND_REPORT_SCHEMA,
};
use chio_core::crypto::{ensure_schema_role, AuthorityRole, KeyId, RoleKeyResolver};
use chio_web3_release::{
    verify_bond_settlement_authorization, verify_escrow_release_authorization,
    BondSettlementAuthorization, EscrowReleaseAuthorization, VerifiedBondOffer,
    VerifiedEscrowOffer,
};

use super::*;

pub fn scale_chio_amount_to_token_minor_units(
    amount: &MonetaryAmount,
    config: &SettlementChainConfig,
) -> Result<u128, SettlementError> {
    config.validate()?;
    let chio_decimals = u32::from(config.policy.chio_minor_unit_decimals);
    let token_decimals = u32::from(config.policy.token_minor_unit_decimals);
    let amount_units = u128::from(amount.units);
    if token_decimals >= chio_decimals {
        let scale = 10_u128
            .checked_pow(token_decimals - chio_decimals)
            .ok_or_else(|| {
                SettlementError::InvalidInput("amount scaling overflowed".to_string())
            })?;
        amount_units
            .checked_mul(scale)
            .ok_or_else(|| SettlementError::InvalidInput("scaled amount overflowed".to_string()))
    } else {
        let divisor = 10_u128
            .checked_pow(chio_decimals - token_decimals)
            .ok_or_else(|| {
                SettlementError::InvalidInput("amount scaling overflowed".to_string())
            })?;
        if amount_units % divisor != 0 {
            return Err(SettlementError::InvalidInput(
                "Chio amount cannot be represented exactly in settlement token units".to_string(),
            ));
        }
        Ok(amount_units / divisor)
    }
}

/// Calls that move or return escrowed funds. They leave only through a durable
/// publisher that records the one-time authorization before broadcast.
pub(super) const GUARDED_MONEY_EXIT_SELECTORS: [[u8; 4]; 4] = [
    IChioEscrow::releaseCall::SELECTOR,
    IChioEscrow::refundCall::SELECTOR,
    IChioBondVault::settleBondCall::SELECTOR,
    IChioBondVault::withdrawCall::SELECTOR,
];

pub fn scale_token_minor_units_to_chio_amount(
    units: u128,
    currency: &str,
    config: &SettlementChainConfig,
) -> Result<MonetaryAmount, SettlementError> {
    config.validate()?;
    if currency.len() != 3 || !currency.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return Err(SettlementError::InvalidInput(
            "currency must be an uppercase ISO 4217 code".to_string(),
        ));
    }
    let chio_decimals = u32::from(config.policy.chio_minor_unit_decimals);
    let token_decimals = u32::from(config.policy.token_minor_unit_decimals);
    let chio_units = if token_decimals >= chio_decimals {
        let divisor = 10_u128
            .checked_pow(token_decimals - chio_decimals)
            .ok_or_else(|| {
                SettlementError::InvalidInput("amount scaling overflowed".to_string())
            })?;
        if !units.is_multiple_of(divisor) {
            return Err(SettlementError::InvalidInput(
                "token amount cannot be represented exactly in Chio units".to_string(),
            ));
        }
        units / divisor
    } else {
        let scale = 10_u128
            .checked_pow(chio_decimals - token_decimals)
            .ok_or_else(|| {
                SettlementError::InvalidInput("amount scaling overflowed".to_string())
            })?;
        units
            .checked_mul(scale)
            .ok_or_else(|| SettlementError::InvalidInput("scaled amount overflowed".to_string()))?
    };
    let amount = u64::try_from(chio_units)
        .map_err(|_| SettlementError::InvalidInput("Chio amount does not fit u64".to_string()))?;
    if amount > (1_u64 << 53) - 1 {
        return Err(SettlementError::InvalidInput(
            "Chio amount exceeds the I-JSON safe integer range".to_string(),
        ));
    }
    Ok(MonetaryAmount {
        units: amount,
        currency: currency.to_string(),
    })
}

pub fn prepare_erc20_approval(
    token_address: &str,
    owner_address: &str,
    spender_address: &str,
    amount_minor_units: u128,
) -> Result<PreparedErc20Approval, SettlementError> {
    let spender = parse_address(spender_address, "spender_address")?;
    let amount = U256::from(amount_minor_units);
    let call = IERC20ApproveOnly::approveCall { spender, amount };
    Ok(PreparedErc20Approval {
        owner_address: owner_address.to_string(),
        token_address: token_address.to_string(),
        spender_address: spender_address.to_string(),
        amount_minor_units,
        call: PreparedEvmCall {
            from_address: owner_address.to_string(),
            to_address: token_address.to_string(),
            data: encode_call(call),
            gas_limit: None,
        },
    })
}

/// Build the escrow from an operator offer verified under the configured
/// operator `KeyId`. The terms come from the offer, so an unverified offer
/// cannot reach the chain.
pub async fn prepare_web3_escrow_dispatch(
    config: &SettlementChainConfig,
    request: &EscrowDispatchRequest,
    binding: &SignedWeb3IdentityBinding,
    keys: &(dyn RoleKeyResolver + Sync),
    authority: &TrustedCapitalAuthority,
    offer: &VerifiedEscrowOffer,
) -> Result<PreparedEscrowCreate, SettlementError> {
    config.validate()?;
    let pinned = pin_settlement_binding(config, binding, keys)?;
    let instruction = ensure_instruction_ready(
        config,
        &request.capital_instruction,
        &request.beneficiary_address,
        keys,
        authority,
    )?;
    let operator_id = ensure_settlement_binding(pinned, Web3KeyBindingPurpose::Settle)?;

    if request.dispatch_id.trim().is_empty() {
        return Err(SettlementError::InvalidInput(
            "dispatch_id is required".to_string(),
        ));
    }
    if request.capability_id.trim().is_empty() {
        return Err(SettlementError::InvalidInput(
            "capability_id is required".to_string(),
        ));
    }

    let settlement_amount = instruction.body().amount.as_ref().ok_or_else(|| {
        SettlementError::InvalidDispatch("capital instruction amount is required".to_string())
    })?;
    let amount_minor_units = scale_chio_amount_to_token_minor_units(settlement_amount, config)?;
    let operator_key_id = key_id_to_b256(&operator_id);
    let terms = offer.terms();
    if terms.capabilityId != hash_string_id(&request.capability_id)
        || terms.depositor != parse_address(&request.depositor_address, "depositor_address")?
        || terms.beneficiary
            != parse_address(&request.beneficiary_address, "beneficiary_address")?
        || terms.token
            != parse_address(&config.settlement_token_address, "settlement_token_address")?
        || terms.maxAmount != U256::from(amount_minor_units)
        || terms.deadline != U256::from(instruction.body().execution_window.not_after)
        || terms.operatorKeyId != operator_key_id
    {
        return Err(SettlementError::InvalidDispatch(
            "escrow offer does not match the dispatch request and configured operator".to_string(),
        ));
    }

    let derive_call = IChioEscrow::deriveEscrowIdCall {
        terms: terms.clone(),
    };
    let static_result = eth_call_raw(
        config,
        &PreparedEvmCall {
            from_address: request.depositor_address.clone(),
            to_address: config.escrow_contract.clone(),
            data: encode_call(derive_call),
            gas_limit: None,
        },
    )
    .await?;
    let result_bytes = decode_hex_bytes(&static_result)?;
    let derived_escrow_id = IChioEscrow::deriveEscrowIdCall::abi_decode_returns(&result_bytes)
        .map_err(|error| {
            SettlementError::Serialization(format!("deriveEscrowId decode failed: {error}"))
        })?;
    // The offer's escrow id commits to its chain and contract.
    if derived_escrow_id != offer.escrow_id() {
        return Err(SettlementError::InvalidDispatch(
            "escrow offer is not for the configured chain and escrow contract".to_string(),
        ));
    }
    let expected_escrow_id = format_b256(derived_escrow_id);
    let create_call_data = encode_call(IChioEscrow::createEscrowCall { terms });

    let dispatch = Web3SettlementDispatchArtifact {
        schema: CHIO_WEB3_SETTLEMENT_DISPATCH_SCHEMA.to_string(),
        dispatch_id: request.dispatch_id.clone(),
        issued_at: request.issued_at,
        trust_profile_id: request.trust_profile_id.clone(),
        contract_package_id: request.contract_package_id.clone(),
        chain_id: config.chain_id.clone(),
        capital_instruction: request.capital_instruction.clone(),
        bond: None,
        settlement_path: request.settlement_path,
        settlement_amount: settlement_amount.clone(),
        escrow_id: expected_escrow_id.clone(),
        escrow_contract: config.escrow_contract.clone(),
        bond_vault_contract: config.bond_vault_contract.clone(),
        settlement_token_address: config.settlement_token_address.clone(),
        beneficiary_address: request.beneficiary_address.clone(),
        // The retained Web3 field carries the raw operator Subject KeyId.
        operator_key_hash: format_b256(operator_key_id),
        support_boundary: Web3SettlementSupportBoundary {
            real_dispatch_supported: true,
            anchor_proof_required: request.settlement_path == Web3SettlementPath::MerkleProof,
            oracle_evidence_required_for_fx: request.oracle_evidence_required_for_fx,
            custody_boundary_explicit: true,
            reversal_supported: true,
        },
        note: request.note.clone(),
    };
    validate_web3_settlement_dispatch(&dispatch, keys, authority)
        .map_err(|error| SettlementError::InvalidDispatch(error.to_string()))?;

    Ok(PreparedEscrowCreate {
        expected_escrow_id,
        capability_commitment: format_b256(hash_string_id(&request.capability_id)),
        settlement_amount_minor_units: amount_minor_units,
        dispatch,
        call: PreparedEvmCall {
            from_address: request.depositor_address.clone(),
            to_address: config.escrow_contract.clone(),
            data: create_call_data,
            gas_limit: None,
        },
    })
}

fn key_id_to_b256(id: &KeyId) -> B256 {
    B256::from(*id.as_bytes())
}

fn ensure_configured_operator(
    config: &SettlementChainConfig,
    operator_key_id: B256,
) -> Result<(), SettlementError> {
    if operator_key_id != key_id_to_b256(&config.operator_key_id) {
        return Err(SettlementError::Verification(
            "release offer was not issued by the configured operator".to_string(),
        ));
    }
    Ok(())
}

fn ensure_dispatch_matches_config(
    config: &SettlementChainConfig,
    dispatch: &Web3SettlementDispatchArtifact,
) -> Result<(), SettlementError> {
    if dispatch.chain_id != config.chain_id
        || parse_address(&dispatch.escrow_contract, "dispatch.escrow_contract")?
            != parse_address(&config.escrow_contract, "config.escrow_contract")?
        || parse_address(
            &dispatch.settlement_token_address,
            "dispatch.settlement_token_address",
        )? != parse_address(
            &config.settlement_token_address,
            "config.settlement_token_address",
        )?
    {
        return Err(SettlementError::InvalidDispatch(
            "dispatch does not match the configured chain, escrow and token".to_string(),
        ));
    }
    Ok(())
}

/// Read the live escrow and compare its complete terms and exact funding with
/// the verified offer. Fails closed for an unfunded, settled or refunded escrow.
pub async fn confirm_escrow_funding(
    config: &SettlementChainConfig,
    offer: &VerifiedEscrowOffer,
) -> Result<EscrowSnapshot, SettlementError> {
    config.validate()?;
    ensure_configured_operator(config, offer.terms().operatorKeyId)?;
    let escrow_id = format_b256(offer.escrow_id());
    let state = read_escrow_state(config, &escrow_id).await?;
    offer
        .ensure_matches_chain(&state.terms, state.deposited)
        .map_err(|error| SettlementError::Verification(error.to_string()))?;
    let snapshot = escrow_snapshot(escrow_id, &state)?;
    if snapshot.settled || snapshot.refunded {
        return Err(SettlementError::InvalidInput(
            "escrow is already settled or refunded".to_string(),
        ));
    }
    Ok(snapshot)
}

/// Wrap a release authorization from `chio-web3-release`. It takes no signer
/// or secret. The escrow is read after verification and before calldata.
pub async fn prepare_escrow_release(
    config: &SettlementChainConfig,
    dispatch: &Web3SettlementDispatchArtifact,
    offer: &VerifiedEscrowOffer,
    authorization: &EscrowReleaseAuthorization,
) -> Result<PreparedEscrowRelease, SettlementError> {
    config.validate()?;
    ensure_dispatch_matches_config(config, dispatch)?;
    ensure_configured_operator(config, offer.terms().operatorKeyId)?;
    verify_escrow_release_authorization(offer, authorization)
        .map_err(|error| SettlementError::Verification(error.to_string()))?;
    if parse_b256_hex(&dispatch.escrow_id, "dispatch.escrow_id")? != offer.escrow_id() {
        return Err(SettlementError::InvalidDispatch(
            "release offer does not match the dispatch escrow".to_string(),
        ));
    }
    confirm_escrow_funding(config, offer).await?;
    Ok(PreparedEscrowRelease {
        escrow_id: dispatch.escrow_id.clone(),
        chain_id: dispatch.chain_id.clone(),
        receipt_hash: format_b256(authorization.receipt_hash),
        settlement_amount_minor_units: u256_to_u128(authorization.amount, "release amount")?,
        call: PreparedEvmCall {
            from_address: config.operator_address.clone(),
            to_address: config.escrow_contract.clone(),
            data: format!("0x{}", hex::encode(&authorization.calldata)),
            gas_limit: None,
        },
    })
}

/// A channel releases once, for the final amount, at close. A zero release
/// needs no transaction: the depositor refunds the whole escrow.
pub async fn prepare_authorized_channel_escrow_release(
    config: &SettlementChainConfig,
    dispatch: &Web3SettlementDispatchArtifact,
    authorization: &VerifiedChannelReleaseAuthorizationV1,
    offer: &VerifiedEscrowOffer,
    release: &EscrowReleaseAuthorization,
) -> Result<Option<PreparedAuthorizedChannelEscrowReleaseV1>, SettlementError> {
    config.validate()?;
    ensure_dispatch_matches_config(config, dispatch)?;
    let dispatch_digest = sha256_hex(
        &canonical_json_bytes(dispatch)
            .map_err(|error| SettlementError::Serialization(error.to_string()))?,
    );
    let release_amount = authorization
        .close()
        .effective_state()
        .body()
        .cumulative_owed
        .clone();
    let release_token_base_units = authorization
        .binding()
        .expected_release_token_base_units()
        .to_owned();
    let facts = ChannelReleasePreparationFacts {
        dispatch_digest,
        chain_id: config.chain_id.clone(),
        escrow_contract: config.escrow_contract.clone(),
        escrow_id: dispatch.escrow_id.clone(),
        token_address: config.settlement_token_address.clone(),
        token_symbol: config.settlement_token_symbol.clone(),
        beneficiary_address: dispatch.beneficiary_address.clone(),
        operator: config.operator_address.clone(),
        operator_key_hash: dispatch.operator_key_hash.clone(),
        protocol_minor_unit_decimals: config.policy.chio_minor_unit_decimals,
        token_decimals: config.policy.token_minor_unit_decimals,
        escrow_bound: dispatch.settlement_amount.clone(),
        release_amount: release_amount.clone(),
        release_token_base_units: release_token_base_units.clone(),
    };
    verify_channel_release_preparation_parts(authorization, &facts).map_err(|_| {
        SettlementError::Verification("channel release authority mismatch".to_owned())
    })?;
    if release_amount.units == 0 {
        return Ok(None);
    }
    if release.amount.to_string() != release_token_base_units
        || U256::from(scale_chio_amount_to_token_minor_units(&release_amount, config)?)
            != release.amount
    {
        return Err(SettlementError::Verification(
            "release authorization does not match channel release authority".to_owned(),
        ));
    }
    let release = prepare_escrow_release(config, dispatch, offer, release).await?;
    Ok(Some(PreparedAuthorizedChannelEscrowReleaseV1 {
        release,
        authorization: authorization.binding().clone(),
        authorization_digest: authorization.authorization_digest().to_owned(),
    }))
}

/// Pay a settled escrow to its beneficiary. Anyone may send it.
pub fn prepare_escrow_claim(
    config: &SettlementChainConfig,
    dispatch: &Web3SettlementDispatchArtifact,
    caller_address: &str,
) -> Result<PreparedEscrowClaim, SettlementError> {
    config.validate()?;
    ensure_dispatch_matches_config(config, dispatch)?;
    let call = IChioEscrow::claimCall {
        escrowId: parse_b256_hex(&dispatch.escrow_id, "dispatch.escrow_id")?,
    };
    Ok(PreparedEscrowClaim {
        escrow_id: dispatch.escrow_id.clone(),
        chain_id: config.chain_id.clone(),
        call: PreparedEvmCall {
            from_address: caller_address.to_string(),
            to_address: config.escrow_contract.clone(),
            data: encode_call(call),
            gas_limit: None,
        },
    })
}

pub fn prepare_escrow_refund(
    config: &SettlementChainConfig,
    dispatch: &Web3SettlementDispatchArtifact,
    caller_address: &str,
) -> Result<PreparedEscrowRefund, SettlementError> {
    config.validate()?;
    let call = IChioEscrow::refundCall {
        escrowId: parse_b256_hex(&dispatch.escrow_id, "dispatch.escrow_id")?,
    };
    Ok(PreparedEscrowRefund {
        escrow_id: dispatch.escrow_id.clone(),
        chain_id: config.chain_id.clone(),
        call: PreparedEvmCall {
            from_address: caller_address.to_string(),
            to_address: config.escrow_contract.clone(),
            data: encode_call(call),
            gas_limit: None,
        },
    })
}

/// Lock a bond on the terms of an operator offer verified under the
/// configured operator `KeyId`, after the bond issuer is verified.
pub async fn prepare_bond_lock(
    config: &SettlementChainConfig,
    request: &BondLockRequest,
    binding: &SignedWeb3IdentityBinding,
    keys: &(dyn RoleKeyResolver + Sync),
    offer: &VerifiedBondOffer,
) -> Result<PreparedBondLock, SettlementError> {
    config.validate()?;
    let pinned = pin_settlement_binding(config, binding, keys)?;
    if !config.trusted_bond_issuers.contains(&request.bond.signer) {
        return Err(SettlementError::Verification(
            "credit bond issuer is not trusted for this chain".to_string(),
        ));
    }
    let verified = ensure_schema_role(
        CREDIT_BOND_ARTIFACT_SCHEMA,
        AuthorityRole::TrustServiceAttestation,
    )
    .and_then(|()| request.bond.clone().verify(keys))
    .map_err(|error| SettlementError::Verification(error.to_string()))?;
    let bond = verified.body();
    if bond.schema != CREDIT_BOND_ARTIFACT_SCHEMA || bond.report.schema != CREDIT_BOND_REPORT_SCHEMA
    {
        return Err(SettlementError::InvalidDispatch(
            "unexpected credit bond or bond report schema".to_string(),
        ));
    }
    let operator_id = ensure_settlement_binding(pinned, Web3KeyBindingPurpose::Settle)?;
    if bond.lifecycle_state != CreditBondLifecycleState::Active {
        return Err(SettlementError::InvalidDispatch(
            "bond lifecycle must be active before on-chain lock".to_string(),
        ));
    }
    let terms = bond.report.terms.as_ref().ok_or_else(|| {
        SettlementError::InvalidDispatch("credit bond terms are required".to_string())
    })?;
    let collateral_minor_units =
        scale_chio_amount_to_token_minor_units(&terms.collateral_amount, config)?;
    let reserve_requirement_minor_units =
        scale_chio_amount_to_token_minor_units(&terms.reserve_requirement_amount, config)?;
    let bond_terms = offer.terms();
    if bond_terms.bondId != hash_string_id(&bond.bond_id)
        || bond_terms.facilityId != hash_string_id(&terms.facility_id)
        || bond_terms.principal != parse_address(&request.principal_address, "principal_address")?
        || bond_terms.token
            != parse_address(&config.settlement_token_address, "settlement_token_address")?
        || bond_terms.collateralAmount != U256::from(collateral_minor_units)
        || bond_terms.reserveRequirementAmount != U256::from(reserve_requirement_minor_units)
        || bond_terms.expiresAt != U256::from(bond.expires_at)
        || bond_terms.reserveRequirementRatioBps != terms.reserve_ratio_bps
        || bond_terms.operatorKeyId != key_id_to_b256(&operator_id)
    {
        return Err(SettlementError::InvalidDispatch(
            "bond offer does not match the verified credit bond and configured operator"
                .to_string(),
        ));
    }
    let derive_call = IChioBondVault::deriveVaultIdCall {
        terms: bond_terms.clone(),
    };
    let static_result = eth_call_raw(
        config,
        &PreparedEvmCall {
            from_address: request.principal_address.clone(),
            to_address: config.bond_vault_contract.clone(),
            data: encode_call(derive_call),
            gas_limit: None,
        },
    )
    .await?;
    let result_bytes = decode_hex_bytes(&static_result)?;
    let vault_id =
        IChioBondVault::deriveVaultIdCall::abi_decode_returns(&result_bytes).map_err(|error| {
            SettlementError::Serialization(format!("deriveVaultId decode failed: {error}"))
        })?;
    // The offer's vault id commits to its chain and vault contract.
    if vault_id != offer.vault_id() {
        return Err(SettlementError::InvalidDispatch(
            "bond offer is not for the configured chain and vault contract".to_string(),
        ));
    }
    let call_data = encode_call(IChioBondVault::lockBondCall { terms: bond_terms });

    Ok(PreparedBondLock {
        vault_id: format_b256(vault_id),
        bond_id_hash: format_b256(hash_string_id(&bond.bond_id)),
        facility_id_hash: format_b256(hash_string_id(&terms.facility_id)),
        operator_key_id: operator_id,
        collateral_minor_units,
        reserve_requirement_minor_units,
        call: PreparedEvmCall {
            from_address: request.principal_address.clone(),
            to_address: config.bond_vault_contract.clone(),
            data: call_data,
            gas_limit: None,
        },
    })
}


/// Read the live bond and compare its complete terms and locked collateral
/// with the verified offer. Fails closed for a settled or withdrawn bond.
pub async fn confirm_bond_lock(
    config: &SettlementChainConfig,
    offer: &VerifiedBondOffer,
) -> Result<EvmBondSnapshot, SettlementError> {
    config.validate()?;
    ensure_configured_operator(config, offer.terms().operatorKeyId)?;
    let vault_id = format_b256(offer.vault_id());
    let snapshot = read_bond_state(config, &vault_id).await?;
    offer
        .ensure_matches_chain(&snapshot.state.terms, snapshot.state.lockedAmount)
        .map_err(|error| SettlementError::Verification(error.to_string()))?;
    let snapshot = bond_snapshot(vault_id, snapshot.observed_at, &snapshot.state)?;
    if snapshot.settled || snapshot.withdrawn {
        return Err(SettlementError::InvalidInput(
            "bond is already settled or withdrawn".to_string(),
        ));
    }
    Ok(snapshot)
}

/// Wrap the single settlement authorization of a bond. The whole slash
/// distribution is fixed before the one authorization is requested.
pub async fn prepare_bond_settlement(
    config: &SettlementChainConfig,
    offer: &VerifiedBondOffer,
    authorization: &BondSettlementAuthorization,
) -> Result<PreparedBondSettlement, SettlementError> {
    config.validate()?;
    ensure_configured_operator(config, offer.terms().operatorKeyId)?;
    verify_bond_settlement_authorization(offer, authorization)
        .map_err(|error| SettlementError::Verification(error.to_string()))?;
    let snapshot = confirm_bond_lock(config, offer).await?;
    if snapshot.observed_at > snapshot.expires_at {
        return Err(SettlementError::InvalidInput(
            "bond is past expires_at for settlement".to_string(),
        ));
    }
    Ok(PreparedBondSettlement {
        vault_id: format_b256(authorization.vault_id),
        chain_id: config.chain_id.clone(),
        evidence_hash: format_b256(authorization.evidence_hash),
        slash_amount_minor_units: u256_to_u128(authorization.slash_amount, "slash amount")?,
        call: PreparedEvmCall {
            from_address: config.operator_address.clone(),
            to_address: config.bond_vault_contract.clone(),
            data: format!("0x{}", hex::encode(&authorization.calldata)),
            gas_limit: None,
        },
    })
}

/// Return the unslashed collateral to the principal after settlement or expiry.
pub fn prepare_bond_withdraw(
    config: &SettlementChainConfig,
    vault_id: &str,
    caller_address: &str,
) -> Result<PreparedBondWithdraw, SettlementError> {
    config.validate()?;
    let call = IChioBondVault::withdrawCall {
        vaultId: parse_b256_hex(vault_id, "vault_id")?,
    };
    Ok(PreparedBondWithdraw {
        vault_id: vault_id.to_string(),
        chain_id: config.chain_id.clone(),
        call: PreparedEvmCall {
            from_address: caller_address.to_string(),
            to_address: config.bond_vault_contract.clone(),
            data: encode_call(call),
            gas_limit: None,
        },
    })
}

/// Pay one beneficiary's credited share of a settled bond. Anyone may send it.
pub fn prepare_bond_claim(
    config: &SettlementChainConfig,
    vault_id: &str,
    beneficiary_address: &str,
    caller_address: &str,
) -> Result<PreparedBondClaim, SettlementError> {
    config.validate()?;
    let call = IChioBondVault::claimCall {
        vaultId: parse_b256_hex(vault_id, "vault_id")?,
        beneficiary: parse_address(beneficiary_address, "beneficiary_address")?,
    };
    Ok(PreparedBondClaim {
        vault_id: vault_id.to_string(),
        chain_id: config.chain_id.clone(),
        beneficiary_address: beneficiary_address.to_string(),
        call: PreparedEvmCall {
            from_address: caller_address.to_string(),
            to_address: config.bond_vault_contract.clone(),
            data: encode_call(call),
            gas_limit: None,
        },
    })
}

pub async fn static_validate_call(
    config: &SettlementChainConfig,
    call: &PreparedEvmCall,
) -> Result<String, SettlementError> {
    eth_call_raw(config, call).await
}

pub async fn estimate_call_gas(
    config: &SettlementChainConfig,
    call: &PreparedEvmCall,
) -> Result<u64, SettlementError> {
    let result = rpc_call(config, "eth_estimateGas", json!([request_value(call)])).await?;
    parse_hex_u64(
        result.as_str().ok_or_else(|| {
            SettlementError::Rpc("eth_estimateGas returned non-string".to_string())
        })?,
    )
}

pub async fn submit_call<T: PreparedEvmSubmission + ?Sized>(
    config: &SettlementChainConfig,
    prepared: &T,
) -> Result<String, SettlementError> {
    let call = prepared_submission_call(prepared);
    reject_guarded_money_exit_selector(call)?;
    submit_raw_call(config, call).await
}

fn reject_guarded_money_exit_selector(call: &PreparedEvmCall) -> Result<(), SettlementError> {
    let data = decode_hex_bytes(&call.data)?;
    if data.get(..4).is_some_and(|selector| {
        GUARDED_MONEY_EXIT_SELECTORS
            .iter()
            .any(|guarded| selector == guarded)
    }) {
        return Err(SettlementError::Unsupported(
            "escrow release, escrow refund, bond settlement and bond withdraw require a durable publisher"
                .to_owned(),
        ));
    }
    Ok(())
}

async fn submit_raw_call(
    config: &SettlementChainConfig,
    call: &PreparedEvmCall,
) -> Result<String, SettlementError> {
    let mut request = request_value(call);
    let gas_limit = match call.gas_limit {
        Some(gas_limit) => gas_limit,
        None => estimate_call_gas(config, call)
            .await?
            .saturating_mul(12)
            .saturating_div(10)
            .saturating_add(50_000),
    };
    request["gas"] = Value::String(format!("0x{gas_limit:x}"));
    let result = rpc_call(config, "eth_sendTransaction", json!([request])).await?;
    result
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| SettlementError::Rpc("eth_sendTransaction returned non-string".to_string()))
}

pub async fn confirm_transaction(
    config: &SettlementChainConfig,
    tx_hash: &str,
) -> Result<EvmTransactionReceipt, SettlementError> {
    for _ in 0..100 {
        let result = rpc_call(config, "eth_getTransactionReceipt", json!([tx_hash])).await?;
        if result.is_null() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        let block_hash = result
            .get("blockHash")
            .and_then(Value::as_str)
            .ok_or_else(|| SettlementError::Rpc("receipt missing blockHash".to_string()))?
            .to_string();
        let block_number = parse_hex_u64(
            result
                .get("blockNumber")
                .and_then(Value::as_str)
                .ok_or_else(|| SettlementError::Rpc("receipt missing blockNumber".to_string()))?,
        )?;
        let status = result
            .get("status")
            .and_then(Value::as_str)
            .map(|value| value == "0x1")
            .unwrap_or(false);
        let gas_used = parse_hex_u64(
            result
                .get("gasUsed")
                .and_then(Value::as_str)
                .ok_or_else(|| SettlementError::Rpc("receipt missing gasUsed".to_string()))?,
        )?;
        let from_address = result
            .get("from")
            .and_then(Value::as_str)
            .ok_or_else(|| SettlementError::Rpc("receipt missing from".to_string()))?
            .to_string();
        let to_address = result
            .get("to")
            .and_then(Value::as_str)
            .ok_or_else(|| SettlementError::Rpc("receipt missing to".to_string()))?
            .to_string();
        let logs = result
            .get("logs")
            .and_then(Value::as_array)
            .ok_or_else(|| SettlementError::Rpc("receipt missing logs".to_string()))?
            .iter()
            .map(parse_log_entry)
            .collect::<Result<Vec<_>, _>>()?;
        let block = rpc_call(config, "eth_getBlockByHash", json!([block_hash, false])).await?;
        let observed_at = parse_hex_u64(
            block
                .get("timestamp")
                .and_then(Value::as_str)
                .ok_or_else(|| SettlementError::Rpc("block missing timestamp".to_string()))?,
        )?;
        return Ok(EvmTransactionReceipt {
            tx_hash: tx_hash.to_string(),
            block_number,
            block_hash,
            status,
            from_address,
            to_address,
            gas_used,
            observed_at,
            logs,
        });
    }
    Err(SettlementError::Rpc(format!(
        "timed out waiting for transaction receipt {tx_hash}"
    )))
}

struct EvmBlockHeader {
    number: u64,
    hash: String,
    timestamp: u64,
}

async fn latest_block_header(
    config: &SettlementChainConfig,
) -> Result<EvmBlockHeader, SettlementError> {
    block_header_by_tag(config, "latest").await
}

async fn block_header_by_tag(
    config: &SettlementChainConfig,
    block_tag: &str,
) -> Result<EvmBlockHeader, SettlementError> {
    let block = rpc_call(config, "eth_getBlockByNumber", json!([block_tag, false])).await?;
    let number = parse_hex_u64(
        block
            .get("number")
            .and_then(Value::as_str)
            .ok_or_else(|| SettlementError::Rpc(format!("{block_tag} block missing number")))?,
    )?;
    let hash = block
        .get("hash")
        .and_then(Value::as_str)
        .ok_or_else(|| SettlementError::Rpc(format!("{block_tag} block missing hash")))?
        .to_string();
    parse_b256_hex(&hash, "block.hash")?;
    let timestamp = parse_hex_u64(
        block
            .get("timestamp")
            .and_then(Value::as_str)
            .ok_or_else(|| SettlementError::Rpc(format!("{block_tag} block missing timestamp")))?,
    )?;
    Ok(EvmBlockHeader {
        number,
        hash,
        timestamp,
    })
}


async fn read_escrow_state(
    config: &SettlementChainConfig,
    escrow_id: &str,
) -> Result<IChioEscrow::getEscrowReturn, SettlementError> {
    let call = IChioEscrow::getEscrowCall {
        escrowId: parse_b256_hex(escrow_id, "escrow_id")?,
    };
    let raw = eth_call_raw(
        config,
        &PreparedEvmCall {
            from_address: config.operator_address.clone(),
            to_address: config.escrow_contract.clone(),
            data: encode_call(call),
            gas_limit: None,
        },
    )
    .await?;
    let bytes = decode_hex_bytes(&raw)?;
    IChioEscrow::getEscrowCall::abi_decode_returns(&bytes).map_err(|error| {
        SettlementError::Serialization(format!("getEscrow decode failed: {error}"))
    })
}

fn escrow_snapshot(
    escrow_id: String,
    state: &IChioEscrow::getEscrowReturn,
) -> Result<EscrowSnapshot, SettlementError> {
    let deposited_minor_units = u256_to_u128(state.deposited, "escrow.deposited")?;
    let released_minor_units = u256_to_u128(state.released, "escrow.released")?;
    let remaining_minor_units = deposited_minor_units
        .checked_sub(released_minor_units)
        .ok_or_else(|| SettlementError::Rpc("escrow released exceeds deposited".to_string()))?;
    Ok(EscrowSnapshot {
        escrow_id,
        depositor_address: format!("{:?}", state.terms.depositor),
        beneficiary_address: format!("{:?}", state.terms.beneficiary),
        deadline: u256_to_u64(state.terms.deadline, "escrow.terms.deadline")?,
        deposited_minor_units,
        released_minor_units,
        settled: state.settled,
        claimed: state.claimed,
        refunded: state.refunded,
        remaining_minor_units,
    })
}

pub async fn read_escrow_snapshot(
    config: &SettlementChainConfig,
    escrow_id: &str,
) -> Result<EscrowSnapshot, SettlementError> {
    let state = read_escrow_state(config, escrow_id).await?;
    escrow_snapshot(escrow_id.to_string(), &state)
}

struct BondState {
    observed_at: u64,
    state: IChioBondVault::getBondReturn,
}

async fn read_bond_state(
    config: &SettlementChainConfig,
    vault_id: &str,
) -> Result<BondState, SettlementError> {
    let block = latest_block_header(config).await?;
    let block_tag = format!("0x{:x}", block.number);
    let call = IChioBondVault::getBondCall {
        vaultId: parse_b256_hex(vault_id, "vault_id")?,
    };
    let raw = eth_call_raw_at_block(
        config,
        &PreparedEvmCall {
            from_address: config.operator_address.clone(),
            to_address: config.bond_vault_contract.clone(),
            data: encode_call(call),
            gas_limit: None,
        },
        &block_tag,
    )
    .await?;
    let bytes = decode_hex_bytes(&raw)?;
    let state = IChioBondVault::getBondCall::abi_decode_returns(&bytes).map_err(|error| {
        SettlementError::Serialization(format!("getBond decode failed: {error}"))
    })?;
    Ok(BondState {
        observed_at: block.timestamp,
        state,
    })
}

fn bond_snapshot(
    vault_id: String,
    observed_at: u64,
    state: &IChioBondVault::getBondReturn,
) -> Result<EvmBondSnapshot, SettlementError> {
    Ok(EvmBondSnapshot {
        vault_id,
        principal_address: format!("{:?}", state.terms.principal),
        operator_key_id: KeyId::from_bytes(state.terms.operatorKeyId.0),
        expires_at: u256_to_u64(state.terms.expiresAt, "bond.terms.expiresAt")?,
        observed_at,
        locked_minor_units: u256_to_u128(state.lockedAmount, "bond.lockedAmount")?,
        reserve_requirement_minor_units: u256_to_u128(
            state.terms.reserveRequirementAmount,
            "bond.terms.reserveRequirementAmount",
        )?,
        reserve_requirement_ratio_bps: state.terms.reserveRequirementRatioBps,
        slashed_minor_units: u256_to_u128(state.slashedAmount, "bond.slashedAmount")?,
        settled: state.settled,
        withdrawn: state.withdrawn,
    })
}

pub async fn read_bond_snapshot(
    config: &SettlementChainConfig,
    vault_id: &str,
) -> Result<EvmBondSnapshot, SettlementError> {
    let bond = read_bond_state(config, vault_id).await?;
    bond_snapshot(vault_id.to_string(), bond.observed_at, &bond.state)
}
