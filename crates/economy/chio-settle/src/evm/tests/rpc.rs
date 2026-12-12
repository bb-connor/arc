use super::*;

#[tokio::test]
async fn rpc_helpers_cover_static_validation_gas_estimation_and_submission() {
    let server = MockJsonRpcServer::spawn(vec![
        rpc_result(json!("0xdeadbeef")),
        rpc_result(json!("0x5208")),
        rpc_result(json!("0x5208")),
        rpc_result(json!(
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        )),
    ]);
    let config = sample_config_with_rpc_url(server.base_url());
    let call = PreparedEvmCall {
        from_address: "0x1000000000000000000000000000000000000001".to_string(),
        to_address: "0x1000000000000000000000000000000000000002".to_string(),
        data: "0xdeadbeef".to_string(),
        gas_limit: None,
    };
    let prepared = test_submission(call);

    let validation = static_validate_call(&config, prepared.call())
        .await
        .test_expect("eth_call should succeed");
    let estimated = estimate_call_gas(&config, prepared.call())
        .await
        .test_expect("gas estimate should succeed");
    let tx_hash = submit_call(&config, &prepared)
        .await
        .test_expect("submission should succeed");

    let requests = server.requests();
    server.join();

    assert_eq!(validation, "0xdeadbeef");
    assert_eq!(estimated, 21_000);
    assert_eq!(
        tx_hash,
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(requests[0]["method"], "eth_call");
    assert_eq!(requests[1]["method"], "eth_estimateGas");
    assert_eq!(requests[2]["method"], "eth_estimateGas");
    assert_eq!(requests[3]["method"], "eth_sendTransaction");
    assert_eq!(requests[3]["params"][0]["gas"], json!("0x125c0"));
}

#[test]
fn rpc_config_accepts_hostname_rpc_url_with_pinned_resolver() {
    let mut config = sample_config();
    config.rpc_url = "https://mainnet-rpc.example.com".to_string();
    config.egress_contract = hostname_rpc_contract("mainnet-rpc.example.com");

    config
        .validate_rpc_egress_contract()
        .test_expect("hostname RPC dispatch is resolver-enforced");
}

#[tokio::test]
async fn submit_call_respects_explicit_gas_limit() {
    let server = MockJsonRpcServer::spawn(vec![rpc_result(json!(
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    ))]);
    let config = sample_config_with_rpc_url(server.base_url());
    let call = PreparedEvmCall {
        from_address: "0x1000000000000000000000000000000000000001".to_string(),
        to_address: "0x1000000000000000000000000000000000000002".to_string(),
        data: "0xdeadbeef".to_string(),
        gas_limit: Some(50_000),
    };
    let prepared = test_submission(call);

    let tx_hash = submit_call(&config, &prepared)
        .await
        .test_expect("submission should succeed");

    let requests = server.requests();
    server.join();

    assert_eq!(
        tx_hash,
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["method"], "eth_sendTransaction");
    assert_eq!(requests[0]["params"][0]["gas"], json!("0xc350"));
}

#[tokio::test]
async fn submit_call_rejects_money_exit_selectors_before_rpc() {
    let config = sample_config();
    for selector in prepare::GUARDED_MONEY_EXIT_SELECTORS {
        let prepared = PreparedErc20Approval {
            owner_address: config.operator_address.clone(),
            token_address: config.settlement_token_address.clone(),
            spender_address: config.escrow_contract.clone(),
            amount_minor_units: 1,
            call: PreparedEvmCall {
                from_address: config.operator_address.clone(),
                to_address: config.escrow_contract.clone(),
                data: format!("0x{}", hex::encode(selector)),
                gas_limit: Some(50_000),
            },
        };

        let error = submit_call(&config, &prepared)
            .await
            .test_expect_err("money-exit selector must be rejected before RPC");
        assert!(matches!(error, SettlementError::Unsupported(_)));
    }
}

#[tokio::test]
async fn submit_call_rejects_rpc_redirects() {
    let server = MockRawHttpServer::spawn(
            "HTTP/1.1 302 Found\r\nLocation: /redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        );
    let config = sample_config_with_rpc_url(server.base_url());
    let call = PreparedEvmCall {
        from_address: "0x1000000000000000000000000000000000000001".to_string(),
        to_address: "0x1000000000000000000000000000000000000002".to_string(),
        data: "0xdeadbeef".to_string(),
        gas_limit: Some(50_000),
    };
    let prepared = test_submission(call);

    let error = submit_call(&config, &prepared)
        .await
        .test_expect_err("submission RPC redirect should fail");
    let message = error.to_string();

    server.join();
    assert!(
        message.contains("HttpEgressContract") && message.contains("redirect chain length"),
        "unexpected settlement RPC redirect denial: {message}"
    );
}

#[tokio::test]
async fn submit_call_rejects_oversized_rpc_responses() {
    let server = MockRawHttpServer::spawn(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 67108865\r\nConnection: close\r\n\r\n"
                .to_string(),
        );
    let config = sample_config_with_rpc_url(server.base_url());
    let call = PreparedEvmCall {
        from_address: "0x1000000000000000000000000000000000000001".to_string(),
        to_address: "0x1000000000000000000000000000000000000002".to_string(),
        data: "0xdeadbeef".to_string(),
        gas_limit: Some(50_000),
    };
    let prepared = test_submission(call);

    let error = submit_call(&config, &prepared)
        .await
        .test_expect_err("oversized submission RPC response should fail");
    let message = error.to_string();

    server.join();
    assert!(
        message.contains("HttpEgressContract") && message.contains("response size"),
        "unexpected settlement RPC response-size denial: {message}"
    );
}

#[tokio::test]
async fn confirm_transaction_decodes_receipt_and_block() {
    let server = MockJsonRpcServer::spawn(vec![
        rpc_result(json!({
            "blockHash": "0xabc",
            "blockNumber": "0x64",
            "status": "0x1",
            "gasUsed": "0x5208",
            "from": "0x1000000000000000000000000000000000000001",
            "to": "0x1000000000000000000000000000000000000002",
            "logs": [{
                "address": "0x1000000000000000000000000000000000000002",
                "topics": [
                    "0x1111111111111111111111111111111111111111111111111111111111111111"
                ],
                "data": "0x",
                "logIndex": "0x0"
            }]
        })),
        rpc_result(json!({ "timestamp": "0x6553f100" })),
    ]);
    let config = sample_config_with_rpc_url(server.base_url());

    let receipt = confirm_transaction(
        &config,
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await
    .test_expect("receipt should decode");

    let requests = server.requests();
    server.join();

    assert_eq!(receipt.block_number, 100);
    assert_eq!(receipt.block_hash, "0xabc");
    assert!(receipt.status);
    assert_eq!(receipt.gas_used, 21_000);
    assert_eq!(receipt.observed_at, 1_700_000_000);
    assert_eq!(receipt.logs.len(), 1);
    assert_eq!(requests[0]["method"], "eth_getTransactionReceipt");
    assert_eq!(requests[1]["method"], "eth_getBlockByHash");
}

#[tokio::test]
async fn confirm_transaction_surfaces_rpc_and_shape_failures() {
    let error_server = MockJsonRpcServer::spawn(vec![rpc_error(-32000, "boom")]);
    let error_config = sample_config_with_rpc_url(error_server.base_url());
    let error = confirm_transaction(
        &error_config,
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await
    .test_expect_err("RPC error should fail");
    error_server.join();
    assert!(matches!(error, SettlementError::Rpc(_)));

    let missing_server = MockJsonRpcServer::spawn(vec![rpc_result(json!({
        "blockNumber": "0x64",
        "status": "0x1",
        "gasUsed": "0x5208",
        "from": "0x1000000000000000000000000000000000000001",
        "to": "0x1000000000000000000000000000000000000002",
        "logs": []
    }))]);
    let missing_config = sample_config_with_rpc_url(missing_server.base_url());
    let error = confirm_transaction(
        &missing_config,
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    .await
    .test_expect_err("missing block hash should fail");
    missing_server.join();
    assert!(error.to_string().contains("receipt missing blockHash"));
}

#[tokio::test]
async fn snapshot_readers_decode_contract_state() {
    let server = MockJsonRpcServer::spawn(vec![
        rpc_result(json!(encode_hex(
            IChioEscrow::getEscrowCall::abi_encode_returns(&IChioEscrow::getEscrowReturn {
                terms: IChioEscrow::EscrowTerms {
                    capabilityId: B256::from([0x11; 32]),
                    depositor: Address::from_str("0x1000000000000000000000000000000000000001")
                        .test_unwrap(),
                    beneficiary: Address::from_str("0x1000000000000000000000000000000000000002",)
                        .test_unwrap(),
                    token: Address::from_str("0x1000000000000000000000000000000000000003")
                        .test_unwrap(),
                    maxAmount: U256::from(1_500_000_u64),
                    deadline: U256::from(1_700_003_000_u64),
                    operator: Address::from_str("0x1000000000000000000000000000000000000004")
                        .test_unwrap(),
                    operatorKeyHash: B256::from([0x22; 32]),
                },
                deposited: U256::from(1_500_000_u64),
                released: U256::from(250_000_u64),
                refunded: true,
            })
        ))),
        rpc_result(json!({
            "number": "0x65",
            "hash": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "timestamp": "0x6553f100"
        })),
        rpc_result(json!(encode_hex(
            IChioBondVault::getBondCall::abi_encode_returns(&IChioBondVault::getBondReturn {
                terms: IChioBondVault::BondTerms {
                    bondId: B256::from([0x31; 32]),
                    facilityId: B256::from([0x32; 32]),
                    principal: Address::from_str("0x1000000000000000000000000000000000000005",)
                        .test_unwrap(),
                    token: Address::from_str("0x1000000000000000000000000000000000000006")
                        .test_unwrap(),
                    collateralAmount: U256::from(2_000_000_u64),
                    reserveRequirementAmount: U256::from(250_000_u64),
                    expiresAt: U256::from(1_800_000_000_u64),
                    reserveRequirementRatioBps: 2500,
                    operator: Address::from_str("0x1000000000000000000000000000000000000007",)
                        .test_unwrap(),
                    operatorKeyHash: B256::from([0x33; 32]),
                },
                lockedAmount: U256::from(2_000_000_u64),
                slashedAmount: U256::from(125_000_u64),
                released: false,
                expired: true,
            })
        ))),
    ]);
    let config = sample_config_with_rpc_url(server.base_url());

    let escrow = read_escrow_snapshot(
        &config,
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await
    .test_expect("escrow snapshot should decode");
    let bond = read_bond_snapshot(
        &config,
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    .await
    .test_expect("bond snapshot should decode");

    let requests = server.requests();
    server.join();

    assert_eq!(escrow.deadline, 1_700_003_000);
    assert_eq!(escrow.deposited_minor_units, 1_500_000);
    assert_eq!(escrow.released_minor_units, 250_000);
    assert_eq!(escrow.remaining_minor_units, 1_250_000);
    assert!(escrow.refunded);
    assert_eq!(bond.expires_at, 1_800_000_000);
    assert_eq!(bond.locked_minor_units, 2_000_000);
    assert_eq!(bond.reserve_requirement_minor_units, 250_000);
    assert_eq!(bond.reserve_requirement_ratio_bps, 2500);
    assert_eq!(bond.observed_at, 1_700_000_000);
    assert_eq!(bond.slashed_minor_units, 125_000);
    assert!(!bond.released);
    assert!(bond.expired);
    assert_eq!(requests[0]["method"], "eth_call");
    assert_eq!(requests[1]["method"], "eth_getBlockByNumber");
    assert_eq!(requests[2]["method"], "eth_call");
    assert_eq!(requests[2]["params"][1], "0x65");
}
