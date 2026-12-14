mod egress;
mod hashing;
mod preparation;
mod publication;
mod records;
mod rpc;
mod types;
mod validation;
mod verification;

pub use egress::evm_anchor_devnet_rpc_egress_contract;
#[cfg(test)]
use egress::validate_rpc_egress_contract;
pub use hashing::{anchor_id, operator_key_id, operator_key_id_hex};
pub use preparation::prepare_root_publication;
pub use publication::{
    confirm_root_publication, ensure_publication_ready, inspect_publication_guard,
};
pub use records::build_chain_anchor_record;
pub use rpc::publish_root;
pub use types::{
    EvmAnchorTarget, EvmPublicationGuard, EvmPublicationReceipt, PreparedEvmRootPublication,
};
pub use verification::verify_inclusion_onchain;

#[cfg(test)]
use chio_egress_contract::HttpEgressContract;

pub(crate) use validation::parse_validated_evm_anchor_target;

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use alloy_primitives::keccak256;
    use alloy_sol_types::SolCall;
    use chio_core::crypto::Keypair;
    use chio_core::receipt::checkpoint::KernelCheckpoint;
    use chio_core::web3::identity::{SignedWeb3IdentityBinding, Web3KeyBindingPurpose};
    use chio_web3_bindings::IChioAnchorRegistry;
    use serde_json::{json, Value};

    use super::hashing::{hash_to_b256, key_id_to_b256};
    use super::{
        anchor_id, build_chain_anchor_record, confirm_root_publication, ensure_publication_ready,
        evm_anchor_devnet_rpc_egress_contract, inspect_publication_guard, operator_key_id,
        prepare_root_publication, publish_root, validate_rpc_egress_contract,
        verify_inclusion_onchain, EvmAnchorTarget, EvmPublicationReceipt, HttpEgressContract,
        PreparedEvmRootPublication,
    };
    use crate::test_fixture::{
        checkpoint_for, fixture_keys, operator_pins, sample_binding, sample_checkpoint,
        sample_primary_proof, sample_receipt, CONTRACT_ADDRESS, OPERATOR_ADDRESS,
    };

    use chio_test_support::prelude::*;

    fn bind_mock_json_rpc_listener() -> Option<TcpListener> {
        match TcpListener::bind("127.0.0.1:0") {
            Ok(listener) => Some(listener),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::PermissionDenied
                        | std::io::ErrorKind::AddrNotAvailable
                        | std::io::ErrorKind::Unsupported
                ) =>
            {
                eprintln!("skipping EVM JSON-RPC test: loopback TCP bind unavailable: {err}");
                None
            }
            Err(err) => panic!("bind mock JSON-RPC listener: {err}"),
        }
    }

    struct MockJsonRpcServer {
        base_url: String,
        requests: Arc<Mutex<Vec<Value>>>,
        handle: thread::JoinHandle<()>,
    }

    struct MockRawHttpServer {
        base_url: String,
        handle: thread::JoinHandle<()>,
    }

    impl MockJsonRpcServer {
        fn spawn(envelopes: Vec<Value>) -> Option<Self> {
            let listener = bind_mock_json_rpc_listener()?;
            let address = listener.local_addr().test_expect("listener address");
            let base_url = format!("http://127.0.0.1:{}", address.port());
            let requests = Arc::new(Mutex::new(Vec::new()));
            let requests_for_thread = Arc::clone(&requests);

            let handle = thread::spawn(move || {
                for envelope in envelopes {
                    let (mut stream, _) = listener.accept().test_expect("accept mock request");
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .test_expect("set read timeout");
                    let request = read_http_request(&mut stream);
                    requests_for_thread
                        .lock()
                        .test_expect("lock request log")
                        .push(parse_json_request(&request));
                    write_http_json_response(&mut stream, 200, &envelope);
                    stream.flush().test_expect("flush mock response");
                }
            });

            Some(Self {
                base_url,
                requests,
                handle,
            })
        }

        fn base_url(&self) -> &str {
            &self.base_url
        }

        fn requests(&self) -> Vec<Value> {
            self.requests.lock().test_expect("lock request log").clone()
        }

        fn join(self) {
            self.handle.join().test_expect("join mock JSON-RPC server");
        }
    }

    impl MockRawHttpServer {
        fn spawn(response: String) -> Option<Self> {
            let listener = bind_mock_json_rpc_listener()?;
            let address = listener.local_addr().test_expect("listener address");
            let base_url = format!("http://127.0.0.1:{}", address.port());

            let handle = thread::spawn(move || {
                let (mut stream, _) = listener.accept().test_expect("accept mock request");
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .test_expect("set read timeout");
                let _request = read_http_request(&mut stream);
                stream
                    .write_all(response.as_bytes())
                    .test_expect("write mock response");
                stream.flush().test_expect("flush mock response");
            });

            Some(Self { base_url, handle })
        }

        fn base_url(&self) -> &str {
            &self.base_url
        }

        fn join(self) {
            self.handle.join().test_expect("join mock raw server");
        }
    }

    fn sample_target(rpc_url: &str) -> EvmAnchorTarget {
        EvmAnchorTarget {
            chain_id: "eip155:8453".to_string(),
            rpc_url: rpc_url.to_string(),
            contract_address: CONTRACT_ADDRESS.to_string(),
            operator_key_id: operator_pins().subject,
            publisher_address: OPERATOR_ADDRESS.to_string(),
        }
    }

    fn prepare(
        target: &EvmAnchorTarget,
        checkpoint: &KernelCheckpoint,
        binding: &SignedWeb3IdentityBinding,
    ) -> Result<PreparedEvmRootPublication, crate::AnchorError> {
        prepare_root_publication(
            target,
            checkpoint,
            binding,
            &operator_pins(),
            &fixture_keys(),
        )
    }

    async fn confirm(
        target: &EvmAnchorTarget,
        checkpoint: &KernelCheckpoint,
        egress_contract: &HttpEgressContract,
    ) -> Result<EvmPublicationReceipt, crate::AnchorError> {
        confirm_root_publication(
            target,
            checkpoint,
            &sample_binding(),
            &operator_pins(),
            &fixture_keys(),
            CONFIRM_TX_HASH,
            egress_contract,
        )
        .await
    }

    fn sample_rpc_contract(rpc_url: &str) -> HttpEgressContract {
        evm_anchor_devnet_rpc_egress_contract(rpc_url).test_expect("devnet anchor egress contract")
    }

    fn rpc_result(result: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": result,
        })
    }

    fn rpc_error(code: i64, message: &str) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {
                "code": code,
                "message": message,
            }
        })
    }

    const CONFIRM_TX_HASH: &str =
        "0xdeaddeaddeaddeaddeaddeaddeaddeaddeaddeaddeaddeaddeaddeaddeaddead";
    const CONFIRM_BLOCK_HASH: &str =
        "0xabababababababababababababababababababababababababababababababab";
    const FINALIZED_BLOCK_HASH: &str =
        "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    const ANCHORED_AT: u64 = 1_744_000_123;
    /// Base mainnet, the sample target's chain.
    const CHAIN_ID_HEX: &str = "0x2105";

    fn tuple_id(checkpoint: &KernelCheckpoint) -> alloy_primitives::B256 {
        anchor_id(
            &operator_pins().subject,
            checkpoint.body.checkpoint_seq,
            &checkpoint.body.merkle_root,
            checkpoint.body.tree_size as u64,
        )
    }

    fn anchored_log(target: &EvmAnchorTarget, checkpoint: &KernelCheckpoint) -> Value {
        let mut data = Vec::with_capacity(32 * 3);
        data.extend_from_slice(hash_to_b256(&checkpoint.body.merkle_root).as_slice());
        push_abi_u64(&mut data, checkpoint.body.tree_size as u64);
        push_abi_u64(&mut data, ANCHORED_AT);
        json!({
            "address": target.contract_address,
            "topics": [
                anchored_topic0(),
                format!("0x{}", hex::encode(tuple_id(checkpoint))),
                format!("0x{}", hex::encode(key_id_to_b256(&operator_pins().subject))),
                u64_topic(checkpoint.body.checkpoint_seq),
            ],
            "data": format!("0x{}", hex::encode(data)),
            "transactionHash": CONFIRM_TX_HASH,
            "blockHash": CONFIRM_BLOCK_HASH,
            "blockNumber": "0x2a",
        })
    }

    fn publication_receipt(logs: Vec<Value>) -> Value {
        json!({
            "blockNumber": "0x2a",
            "blockHash": CONFIRM_BLOCK_HASH,
            "transactionHash": CONFIRM_TX_HASH,
            "to": CONTRACT_ADDRESS,
            "status": "0x1",
            "logs": logs,
        })
    }

    fn finalized_block(number: &str) -> Value {
        rpc_result(json!({ "number": number, "hash": FINALIZED_BLOCK_HASH }))
    }

    fn anchored_at_result(anchored_at: u64) -> Value {
        rpc_result(json!(format!(
            "0x{}",
            hex::encode(IChioAnchorRegistry::anchoredAtCall::abi_encode_returns(
                &anchored_at
            ))
        )))
    }

    fn tx_block(hash: &str) -> Value {
        rpc_result(json!({ "number": "0x2a", "hash": hash }))
    }

    /// The full confirmation exchange for a fresh anchor of `checkpoint`.
    fn fresh_anchor_responses(
        target: &EvmAnchorTarget,
        checkpoint: &KernelCheckpoint,
    ) -> Vec<Value> {
        vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            rpc_result(publication_receipt(vec![anchored_log(target, checkpoint)])),
            finalized_block("0x30"),
            anchored_at_result(ANCHORED_AT),
            tx_block(CONFIRM_BLOCK_HASH),
        ]
    }

    fn push_abi_u64(data: &mut Vec<u8>, value: u64) {
        data.extend_from_slice(&[0_u8; 24]);
        data.extend_from_slice(&value.to_be_bytes());
    }

    fn anchored_topic0() -> String {
        format!(
            "0x{}",
            hex::encode(
                keccak256("Anchored(bytes32,bytes32,uint64,bytes32,uint64,uint64)".as_bytes())
                    .as_slice()
            )
        )
    }

    fn u64_topic(value: u64) -> String {
        format!("0x{value:064x}")
    }

    fn read_http_request<R: Read>(stream: &mut R) -> String {
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1024];
        let mut header_end = None;
        let mut content_length = 0_usize;

        loop {
            let read = stream.read(&mut chunk).test_expect("read request");
            if read == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..read]);
            if header_end.is_none() {
                header_end = find_header_end(&request);
                if let Some(end) = header_end {
                    content_length = parse_content_length(&request[..end]);
                }
            }
            if let Some(end) = header_end {
                if request.len() >= end + content_length {
                    break;
                }
            }
        }

        String::from_utf8(request).test_expect("request should be valid UTF-8")
    }

    fn find_header_end(request: &[u8]) -> Option<usize> {
        request
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|position| position + 4)
    }

    fn parse_content_length(headers: &[u8]) -> usize {
        String::from_utf8_lossy(headers)
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0)
    }

    fn parse_json_request(request: &str) -> Value {
        let body = request
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or_default();
        serde_json::from_str(body).test_expect("request body should be JSON")
    }

    fn write_http_json_response<W: Write>(stream: &mut W, status: u16, body: &Value) {
        let body_text = body.to_string();
        let response = format!(
            "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            http_status_text(status),
            body_text.len(),
            body_text
        );
        stream
            .write_all(response.as_bytes())
            .test_expect("write mock response");
    }

    fn http_status_text(status: u16) -> &'static str {
        match status {
            200 => "OK",
            500 => "Internal Server Error",
            _ => "Unknown",
        }
    }

    #[test]
    fn prepare_root_publication_encodes_the_anchor_tuple() {
        let checkpoint = sample_checkpoint();
        let target = sample_target("http://127.0.0.1:8545");

        let prepared = prepare(&target, &checkpoint, &sample_binding()).test_unwrap();

        let call_data = hex::decode(prepared.call_data.trim_start_matches("0x")).test_unwrap();
        let call = IChioAnchorRegistry::anchorCall::abi_decode(&call_data).test_unwrap();
        assert_eq!(call.operatorKeyId, key_id_to_b256(&operator_pins().subject));
        assert_eq!(call.operatorKeyId, operator_key_id(&sample_binding()));
        assert_eq!(call.checkpointSeq, checkpoint.body.checkpoint_seq);
        assert_eq!(call.merkleRoot, hash_to_b256(&checkpoint.body.merkle_root));
        assert_eq!(call.treeSize, checkpoint.body.tree_size as u64);
        assert_eq!(
            prepared.anchor_id,
            format!("0x{}", hex::encode(tuple_id(&checkpoint)))
        );
        assert_eq!(prepared.operator_key_id, operator_pins().subject);
    }

    #[test]
    fn prepare_root_publication_rejects_missing_anchor_purpose() {
        let checkpoint = sample_checkpoint();
        let target = sample_target("http://127.0.0.1:8545");
        let mut binding = sample_binding();
        binding.certificate.purpose = vec![Web3KeyBindingPurpose::Settle];

        let error = prepare(&target, &checkpoint, &binding)
            .test_expect_err("binding without anchor purpose should fail");

        assert!(matches!(error, crate::AnchorError::InvalidBinding(_)));
        assert!(error.to_string().contains("anchor purpose"));
    }

    #[test]
    fn prepare_root_publication_rejects_out_of_scope_chain() {
        let checkpoint = sample_checkpoint();
        let target = sample_target("http://127.0.0.1:8545");
        let mut binding = sample_binding();
        binding.certificate.chain_scope = vec!["eip155:1".to_string()];

        let error = prepare(&target, &checkpoint, &binding)
            .test_expect_err("binding should reject uncovered chain");

        assert!(matches!(error, crate::AnchorError::InvalidBinding(_)));
        assert!(error.to_string().contains("does not cover"));
    }

    #[test]
    fn prepare_root_publication_refuses_keys_that_are_not_pinned() {
        let checkpoint = sample_checkpoint();
        let binding = sample_binding();

        let mut foreign_target = sample_target("http://127.0.0.1:8545");
        foreign_target.operator_key_id = operator_pins().receipt;
        let error = prepare(&foreign_target, &checkpoint, &binding).test_unwrap_err();
        assert!(
            matches!(error, crate::AnchorError::SignerUntrusted(_)),
            "{error}"
        );

        let foreign = Keypair::from_seed(&[67; 32]);
        let foreign_checkpoint = checkpoint_for(&sample_receipt(), foreign.clone());
        let target = sample_target("http://127.0.0.1:8545");
        let error = prepare(&target, &foreign_checkpoint, &binding).test_unwrap_err();
        assert!(
            matches!(error, crate::AnchorError::SignerUntrusted(_)),
            "{error}"
        );

        let foreign_binding = crate::test_fixture::sign_binding(
            crate::test_fixture::binding_certificate(&foreign),
            foreign,
        );
        let error = prepare(&target, &checkpoint, &foreign_binding).test_unwrap_err();
        assert!(
            matches!(error, crate::AnchorError::SignerUntrusted(_)),
            "{error}"
        );
    }

    #[test]
    fn prepare_root_publication_refuses_a_forged_checkpoint_signature() {
        let mut checkpoint = sample_checkpoint();
        // Same signer id, body changed after signing.
        checkpoint.body.checkpoint_seq += 1;
        let target = sample_target("http://127.0.0.1:8545");

        let error = prepare(&target, &checkpoint, &sample_binding()).test_unwrap_err();

        assert!(
            matches!(error, crate::AnchorError::Verification(_)),
            "{error}"
        );
    }

    #[test]
    fn evm_anchor_target_validation_rejects_malformed_boundary_fields() {
        let target = sample_target("http://127.0.0.1:8545");
        target.validate().test_expect("sample target is valid");

        let mut bad_chain = target.clone();
        bad_chain.chain_id = "8453".to_string();
        let chain_error = bad_chain
            .validate()
            .test_expect_err("non-CAIP EVM chain id should fail");
        assert!(chain_error.to_string().contains("eip155"));

        let mut bad_rpc = target.clone();
        bad_rpc.rpc_url = "ws://127.0.0.1:8545".to_string();
        let rpc_error = bad_rpc
            .validate()
            .test_expect_err("non-HTTP RPC URL should fail");
        assert!(rpc_error.to_string().contains("http or https"));

        let mut bad_contract = target.clone();
        bad_contract.contract_address = "0xabc".to_string();
        let contract_error = bad_contract
            .validate()
            .test_expect_err("short contract address should fail");
        assert!(contract_error.to_string().contains("contract address"));

        let mut zero_key = target.clone();
        zero_key.operator_key_id = chio_core::crypto::KeyId::from_bytes([0; 32]);
        assert!(zero_key.validate().is_err());

        let mut zero_publisher = target;
        zero_publisher.publisher_address = "0x0000000000000000000000000000000000000000".to_string();
        let publisher_error = zero_publisher
            .validate()
            .test_expect_err("zero publisher address should fail");
        assert!(publisher_error.to_string().contains("publisher address"));
        assert!(publisher_error.to_string().contains("zero address"));
    }

    #[test]
    fn prepare_root_publication_rejects_invalid_contract_and_publisher_addresses() {
        let checkpoint = sample_checkpoint();
        let binding = sample_binding();
        let mut invalid_contract = sample_target("http://127.0.0.1:8545");
        invalid_contract.contract_address = "0xabc".to_string();

        let contract_error = prepare(&invalid_contract, &checkpoint, &binding)
            .test_expect_err("invalid contract address should fail");

        assert!(matches!(
            contract_error,
            crate::AnchorError::InvalidInput(_)
        ));
        assert!(contract_error.to_string().contains("contract address"));

        let mut invalid_publisher = sample_target("http://127.0.0.1:8545");
        invalid_publisher.publisher_address = "invalid-publisher".to_string();

        let publisher_error = prepare(&invalid_publisher, &checkpoint, &binding)
            .test_expect_err("invalid publisher address should fail");

        assert!(matches!(
            publisher_error,
            crate::AnchorError::InvalidInput(_)
        ));
        assert!(publisher_error.to_string().contains("publisher address"));
    }

    #[tokio::test]
    async fn publish_root_estimates_gas_and_submits_transaction() {
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!("0x5208")),
            rpc_result(json!("0xabc123")),
        ]) else {
            return;
        };
        let publication = prepare(
            &sample_target(server.base_url()),
            &sample_checkpoint(),
            &sample_binding(),
        )
        .test_expect("prepare publication");
        let egress_contract = sample_rpc_contract(server.base_url());

        let tx_hash = publish_root(&publication, &egress_contract)
            .await
            .test_expect("publish root");

        assert_eq!(tx_hash, "0xabc123");
        let requests = server.requests();
        server.join();

        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["method"], "eth_estimateGas");
        assert_eq!(requests[1]["method"], "eth_sendTransaction");
        assert_eq!(
            requests[1]["params"][0]["gas"],
            json!(format!("0x{:x}", 21_000_u64 * 12 / 10 + 50_000))
        );
    }

    #[tokio::test]
    async fn publish_root_rejects_non_string_transaction_hash() {
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!("0x5208")),
            rpc_result(json!({ "txHash": "0xabc123" })),
        ]) else {
            return;
        };
        let publication = prepare(
            &sample_target(server.base_url()),
            &sample_checkpoint(),
            &sample_binding(),
        )
        .test_expect("prepare publication");
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = publish_root(&publication, &egress_contract)
            .await
            .test_expect_err("non-string tx hash should fail");

        server.join();
        assert!(error.to_string().contains("did not return a tx hash"));
    }

    #[tokio::test]
    async fn publish_root_surfaces_rpc_error_envelope() {
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!("0x5208")),
            rpc_error(-32000, "denied"),
        ]) else {
            return;
        };
        let publication = prepare(
            &sample_target(server.base_url()),
            &sample_checkpoint(),
            &sample_binding(),
        )
        .test_expect("prepare publication");
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = publish_root(&publication, &egress_contract)
            .await
            .test_expect_err("RPC error should fail");

        server.join();
        assert!(error.to_string().contains("denied"));
        assert!(error.to_string().contains("-32000"));
    }

    #[test]
    fn validate_rpc_egress_contract_accepts_hostname_rpc() {
        let egress_contract = HttpEgressContract {
            tenant_egress_namespace: "chio-anchor-unit-rpc".to_string(),
            allowed_schemes: std::collections::BTreeSet::from(["https".to_string()]),
            allowed_authority_set: std::collections::BTreeSet::from(["rpc.example".to_string()]),
            deny_loopback: true,
            deny_link_local: true,
            max_redirect_chain: 0,
            max_response_bytes: 64 * 1024 * 1024,
            private_network_allowances: Default::default(),
        };

        validate_rpc_egress_contract("https://rpc.example", &egress_contract)
            .test_expect("hostname RPC dispatch is resolver-enforced");
    }

    #[test]
    fn devnet_rpc_egress_contract_only_authorizes_loopback() {
        assert!(evm_anchor_devnet_rpc_egress_contract("http://127.0.0.1:8545").is_ok());
        assert!(evm_anchor_devnet_rpc_egress_contract("http://localhost:8545").is_ok());
        for rpc_url in [
            "http://10.0.0.5:8545",
            "http://192.168.1.20:8545",
            "http://172.16.0.2:8545",
            "http://203.0.113.10:8545",
        ] {
            let error = evm_anchor_devnet_rpc_egress_contract(rpc_url)
                .test_expect_err("non-loopback devnet RPC URL should fail");
            assert!(
                error.to_string().contains("requires a loopback RPC URL"),
                "unexpected devnet egress error for {rpc_url}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn publish_root_does_not_self_authorize_rpc_url_authority() {
        let publication = prepare(
            &sample_target("http://127.0.0.1:8545"),
            &sample_checkpoint(),
            &sample_binding(),
        )
        .test_expect("prepare publication");
        let egress_contract = sample_rpc_contract("http://127.0.0.1:9545");

        let error = publish_root(&publication, &egress_contract)
            .await
            .test_expect_err("RPC URL must not authorize itself");
        let message = error.to_string();

        assert!(
            message.contains("HttpEgressContract") && message.contains("is not allowed"),
            "unexpected anchor RPC self-authorization denial: {message}"
        );
    }

    #[tokio::test]
    async fn publish_root_rejects_rpc_redirects() {
        let Some(server) = MockRawHttpServer::spawn(
            "HTTP/1.1 302 Found\r\nLocation: /redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        ) else {
            return;
        };
        let publication = prepare(
            &sample_target(server.base_url()),
            &sample_checkpoint(),
            &sample_binding(),
        )
        .test_expect("prepare publication");
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = publish_root(&publication, &egress_contract)
            .await
            .test_expect_err("RPC redirect should fail");
        let message = error.to_string();

        server.join();
        assert!(
            message.contains("HttpEgressContract") && message.contains("redirect chain length"),
            "unexpected anchor RPC redirect denial: {message}"
        );
    }

    #[tokio::test]
    async fn publish_root_rejects_oversized_rpc_response() {
        let Some(server) = MockRawHttpServer::spawn(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 67108865\r\nConnection: close\r\n\r\n"
                .to_string(),
        ) else {
            return;
        };
        let publication = prepare(
            &sample_target(server.base_url()),
            &sample_checkpoint(),
            &sample_binding(),
        )
        .test_expect("prepare publication");
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = publish_root(&publication, &egress_contract)
            .await
            .test_expect_err("oversized RPC response should fail");
        let message = error.to_string();

        server.join();
        assert!(
            message.contains("HttpEgressContract") && message.contains("response size"),
            "unexpected anchor RPC response-size denial: {message}"
        );
    }

    #[tokio::test]
    async fn finalized_anchor_matches_signed_checkpoint() {
        let checkpoint = sample_checkpoint();
        let responses = fresh_anchor_responses(&sample_target("http://127.0.0.1:0"), &checkpoint);
        let Some(server) = MockJsonRpcServer::spawn(responses) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let confirmed = confirm(&target, &checkpoint, &egress_contract)
            .await
            .test_expect("confirm anchor");

        let requests = server.requests();
        server.join();
        let methods: Vec<&str> = requests
            .iter()
            .map(|request| request["method"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(
            methods,
            [
                "eth_chainId",
                "eth_getTransactionReceipt",
                "eth_getBlockByNumber",
                "eth_call",
                "eth_getBlockByNumber",
            ]
        );
        assert_eq!(requests[2]["params"][0], json!("finalized"));
        assert_eq!(
            requests[3]["params"][1]["blockHash"],
            json!(FINALIZED_BLOCK_HASH)
        );
        assert_eq!(requests[3]["params"][1]["requireCanonical"], json!(true));
        let call = IChioAnchorRegistry::anchoredAtCall {
            id: tuple_id(&checkpoint),
        };
        assert_eq!(
            requests[3]["params"][0]["data"],
            json!(format!("0x{}", hex::encode(call.abi_encode())))
        );
        assert!(confirmed.newly_anchored);
        assert_eq!(confirmed.anchored_at, ANCHORED_AT);
        assert_eq!(confirmed.finalized_block_number, 0x30);
        assert_eq!(confirmed.block_number, 0x2a);
        assert_eq!(confirmed.operator_key_id, operator_pins().subject);
        assert_eq!(
            confirmed.anchor_id,
            format!("0x{}", hex::encode(tuple_id(&checkpoint)))
        );
    }

    #[tokio::test]
    async fn repeat_anchor_without_event_keeps_the_registry_time() {
        let checkpoint = sample_checkpoint();
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            rpc_result(publication_receipt(Vec::new())),
            finalized_block("0x30"),
            anchored_at_result(ANCHORED_AT - 600),
            tx_block(CONFIRM_BLOCK_HASH),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let confirmed = confirm(&target, &checkpoint, &egress_contract)
            .await
            .test_expect("repeat anchor confirms the stored time");

        server.join();
        assert!(!confirmed.newly_anchored);
        assert_eq!(confirmed.anchored_at, ANCHORED_AT - 600);
    }

    #[tokio::test]
    async fn confirm_root_publication_retries_with_block_number_for_ganache_block_object_error() {
        let checkpoint = sample_checkpoint();
        let target = sample_target("http://127.0.0.1:0");
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            rpc_result(publication_receipt(vec![anchored_log(
                &target,
                &checkpoint,
            )])),
            finalized_block("0x30"),
            rpc_error(-32700, r#"Cannot wrap a "object" as a json-rpc type"#),
            anchored_at_result(ANCHORED_AT),
            tx_block(CONFIRM_BLOCK_HASH),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let confirmed = confirm(&target, &checkpoint, &egress_contract)
            .await
            .test_expect("ganache fallback confirms");

        let requests = server.requests();
        server.join();
        assert_eq!(requests[4]["method"], "eth_call");
        assert_eq!(requests[4]["params"][1], json!("0x30"));
        assert_eq!(confirmed.anchored_at, ANCHORED_AT);
    }

    #[tokio::test]
    async fn confirm_root_publication_rejects_failed_transaction_status() {
        let checkpoint = sample_checkpoint();
        let mut receipt = publication_receipt(Vec::new());
        receipt["status"] = json!("0x0");
        let Some(server) =
            MockJsonRpcServer::spawn(vec![rpc_result(json!(CHAIN_ID_HEX)), rpc_result(receipt)])
        else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = confirm(&target, &checkpoint, &egress_contract)
            .await
            .test_expect_err("failed transaction should fail");

        server.join();
        assert!(error.to_string().contains("failed with status 0x0"));
    }

    #[tokio::test]
    async fn event_without_finalized_anchor_is_refused() {
        let checkpoint = sample_checkpoint();
        let target = sample_target("http://127.0.0.1:0");
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            rpc_result(publication_receipt(vec![anchored_log(
                &target,
                &checkpoint,
            )])),
            finalized_block("0x30"),
            anchored_at_result(0),
            tx_block(CONFIRM_BLOCK_HASH),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = confirm(&target, &checkpoint, &egress_contract)
            .await
            .test_expect_err("event alone must not confirm");

        server.join();
        assert!(error.to_string().contains("no finalized anchor"), "{error}");
    }

    #[tokio::test]
    async fn unfinalized_anchor_transaction_is_refused() {
        let checkpoint = sample_checkpoint();
        let target = sample_target("http://127.0.0.1:0");
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            rpc_result(publication_receipt(vec![anchored_log(
                &target,
                &checkpoint,
            )])),
            finalized_block("0x29"),
            anchored_at_result(ANCHORED_AT),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = confirm(&target, &checkpoint, &egress_contract)
            .await
            .test_expect_err("unfinalized transaction should fail");

        server.join();
        assert!(error.to_string().contains("is not finalized"), "{error}");
    }

    #[tokio::test]
    async fn reorg_during_anchor_read_is_refused() {
        let checkpoint = sample_checkpoint();
        let target = sample_target("http://127.0.0.1:0");
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            rpc_result(publication_receipt(vec![anchored_log(
                &target,
                &checkpoint,
            )])),
            finalized_block("0x30"),
            anchored_at_result(ANCHORED_AT),
            tx_block("0xefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = confirm(&target, &checkpoint, &egress_contract)
            .await
            .test_expect_err("reorged transaction block should fail");

        server.join();
        assert!(
            error.to_string().contains("not on the canonical chain"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn event_time_that_disagrees_with_the_registry_is_refused() {
        let checkpoint = sample_checkpoint();
        let target = sample_target("http://127.0.0.1:0");
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            rpc_result(publication_receipt(vec![anchored_log(
                &target,
                &checkpoint,
            )])),
            finalized_block("0x30"),
            anchored_at_result(ANCHORED_AT + 1),
            tx_block(CONFIRM_BLOCK_HASH),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = confirm(&target, &checkpoint, &egress_contract)
            .await
            .test_expect_err("event and registry times must agree");

        server.join();
        assert!(error
            .to_string()
            .contains("does not match the finalized registry time"));
    }

    #[tokio::test]
    async fn same_sequence_different_root_cannot_replace_checkpoint() {
        let checkpoint = sample_checkpoint();
        let mut other = checkpoint.clone();
        other.body.merkle_root = chio_core::hashing::sha256(b"another receipt log");
        assert_ne!(tuple_id(&checkpoint), tuple_id(&other));

        // The chain recorded the other root at this sequence; the signed
        // checkpoint's own id was never anchored.
        let target = sample_target("http://127.0.0.1:0");
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            rpc_result(publication_receipt(vec![anchored_log(&target, &other)])),
            finalized_block("0x30"),
            anchored_at_result(0),
            tx_block(CONFIRM_BLOCK_HASH),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = confirm(&target, &checkpoint, &egress_contract)
            .await
            .test_expect_err("another root at the same sequence must not confirm");

        let requests = server.requests();
        server.join();
        let call = IChioAnchorRegistry::anchoredAtCall {
            id: tuple_id(&checkpoint),
        };
        assert_eq!(
            requests[3]["params"][0]["data"],
            json!(format!("0x{}", hex::encode(call.abi_encode())))
        );
        assert!(error.to_string().contains("no finalized anchor"), "{error}");
    }

    #[tokio::test]
    async fn wrong_network_contract_or_tree_size_is_refused() {
        let checkpoint = sample_checkpoint();

        // Wrong network.
        let Some(server) = MockJsonRpcServer::spawn(vec![rpc_result(json!("0x1"))]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let error = confirm(
            &target,
            &checkpoint,
            &sample_rpc_contract(server.base_url()),
        )
        .await
        .test_unwrap_err();
        server.join();
        assert!(error.to_string().contains("serves chain 1"), "{error}");

        // Transaction sent to another contract.
        let mut receipt = publication_receipt(Vec::new());
        receipt["to"] = json!("0x1000000000000000000000000000000000000009");
        let Some(server) =
            MockJsonRpcServer::spawn(vec![rpc_result(json!(CHAIN_ID_HEX)), rpc_result(receipt)])
        else {
            return;
        };
        let target = sample_target(server.base_url());
        let error = confirm(
            &target,
            &checkpoint,
            &sample_rpc_contract(server.base_url()),
        )
        .await
        .test_unwrap_err();
        server.join();
        assert!(
            error.to_string().contains("target contract mismatch"),
            "{error}"
        );

        // Event for this id whose tree size disagrees.
        let mut log = anchored_log(&sample_target("http://127.0.0.1:0"), &checkpoint);
        let mut data = Vec::with_capacity(32 * 3);
        data.extend_from_slice(hash_to_b256(&checkpoint.body.merkle_root).as_slice());
        push_abi_u64(&mut data, checkpoint.body.tree_size as u64 + 1);
        push_abi_u64(&mut data, ANCHORED_AT);
        log["data"] = json!(format!("0x{}", hex::encode(data)));
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            rpc_result(publication_receipt(vec![log])),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let error = confirm(
            &target,
            &checkpoint,
            &sample_rpc_contract(server.base_url()),
        )
        .await
        .test_unwrap_err();
        server.join();
        assert!(
            error
                .to_string()
                .contains("does not match the checkpoint being confirmed"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn confirm_root_publication_rejects_short_receipt_block_hash() {
        let checkpoint = sample_checkpoint();
        let mut receipt = publication_receipt(Vec::new());
        receipt["blockHash"] = json!("0xabc");
        let Some(server) =
            MockJsonRpcServer::spawn(vec![rpc_result(json!(CHAIN_ID_HEX)), rpc_result(receipt)])
        else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = confirm(&target, &checkpoint, &egress_contract)
            .await
            .test_expect_err("short block hash should fail");

        let requests = server.requests();
        server.join();
        assert_eq!(requests.len(), 2);
        assert!(error.to_string().contains("receipt blockHash"));
    }

    #[tokio::test]
    async fn confirm_root_publication_rejects_log_block_hash_mismatch() {
        let checkpoint = sample_checkpoint();
        let mut log = anchored_log(&sample_target("http://127.0.0.1:0"), &checkpoint);
        log["blockHash"] =
            json!("0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd");
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            rpc_result(publication_receipt(vec![log])),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = confirm(&target, &checkpoint, &egress_contract)
            .await
            .test_expect_err("log block hash mismatch should fail");

        let requests = server.requests();
        server.join();
        assert_eq!(requests.len(), 2);
        assert!(error
            .to_string()
            .contains("does not belong to the confirmed transaction block"));
    }

    #[tokio::test]
    async fn inspect_publication_guard_reads_the_finalized_anchor() {
        let checkpoint = sample_checkpoint();
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            finalized_block("0x30"),
            anchored_at_result(0),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let guard = inspect_publication_guard(
            &target,
            &checkpoint,
            &sample_binding(),
            &operator_pins(),
            &fixture_keys(),
            &egress_contract,
        )
        .await
        .test_expect("inspect guard");

        server.join();
        assert_eq!(guard.anchored_at, 0);
        assert_eq!(guard.finalized_block_number, 0x30);
        assert_eq!(guard.checkpoint_seq, checkpoint.body.checkpoint_seq);
        assert_eq!(guard.operator_key_id, operator_pins().subject);
    }

    #[tokio::test]
    async fn ensure_publication_ready_refuses_an_anchored_checkpoint() {
        let checkpoint = sample_checkpoint();
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            finalized_block("0x30"),
            anchored_at_result(ANCHORED_AT),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = ensure_publication_ready(
            &target,
            &checkpoint,
            &sample_binding(),
            &operator_pins(),
            &fixture_keys(),
            &egress_contract,
        )
        .await
        .test_expect_err("anchored checkpoint needs confirmation, not publication");

        server.join();
        assert!(error.to_string().contains("already anchored"));
    }

    #[tokio::test]
    async fn ensure_publication_ready_accepts_an_unanchored_checkpoint() {
        let checkpoint = sample_checkpoint();
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            finalized_block("0x30"),
            anchored_at_result(0),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        ensure_publication_ready(
            &target,
            &checkpoint,
            &sample_binding(),
            &operator_pins(),
            &fixture_keys(),
            &egress_contract,
        )
        .await
        .test_expect("unanchored checkpoint may be published");

        server.join();
    }

    #[tokio::test]
    async fn verify_inclusion_onchain_returns_the_finalized_anchor_time() {
        let proof = sample_primary_proof();
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            finalized_block("0x30"),
            anchored_at_result(ANCHORED_AT),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let anchored_at = verify_inclusion_onchain(
            &target,
            &proof,
            &operator_pins(),
            &fixture_keys(),
            &egress_contract,
        )
        .await
        .test_expect("anchored proof verifies");

        let requests = server.requests();
        server.join();
        assert_eq!(anchored_at, ANCHORED_AT);
        let expected = anchor_id(
            &operator_pins().subject,
            proof.checkpoint_statement.checkpoint_seq,
            &proof.checkpoint_statement.merkle_root,
            proof.checkpoint_statement.tree_size,
        );
        let call = IChioAnchorRegistry::anchoredAtCall { id: expected };
        assert_eq!(
            requests[2]["params"][0]["data"],
            json!(format!("0x{}", hex::encode(call.abi_encode())))
        );
    }

    #[tokio::test]
    async fn verify_inclusion_onchain_refuses_an_unanchored_checkpoint() {
        let proof = sample_primary_proof();
        let Some(server) = MockJsonRpcServer::spawn(vec![
            rpc_result(json!(CHAIN_ID_HEX)),
            finalized_block("0x30"),
            anchored_at_result(0),
        ]) else {
            return;
        };
        let target = sample_target(server.base_url());
        let egress_contract = sample_rpc_contract(server.base_url());

        let error = verify_inclusion_onchain(
            &target,
            &proof,
            &operator_pins(),
            &fixture_keys(),
            &egress_contract,
        )
        .await
        .test_expect_err("unanchored checkpoint should fail");

        server.join();
        assert!(error.to_string().contains("is not anchored"));
    }

    #[tokio::test]
    async fn verify_inclusion_onchain_refuses_untrusted_inputs_before_any_rpc() {
        let proof = sample_primary_proof();
        // Any request would fail: nothing listens on this port.
        let rpc_url = "http://127.0.0.1:9";
        let egress_contract = sample_rpc_contract(rpc_url);

        let mut foreign_target = sample_target(rpc_url);
        foreign_target.operator_key_id = operator_pins().checkpoint;
        let error = verify_inclusion_onchain(
            &foreign_target,
            &proof,
            &operator_pins(),
            &fixture_keys(),
            &egress_contract,
        )
        .await
        .test_unwrap_err();
        assert!(
            matches!(error, crate::AnchorError::SignerUntrusted(_)),
            "{error}"
        );

        let mut redirected = sample_target(rpc_url);
        redirected.contract_address = "0x1000000000000000000000000000000000000009".to_string();
        let error = verify_inclusion_onchain(
            &redirected,
            &proof,
            &operator_pins(),
            &fixture_keys(),
            &egress_contract,
        )
        .await
        .test_unwrap_err();
        assert!(
            error.to_string().contains("different chain or contract"),
            "{error}"
        );

        let empty = chio_core::crypto::DisjointRoleKeys::from_pins([]).test_unwrap();
        let error = verify_inclusion_onchain(
            &sample_target(rpc_url),
            &proof,
            &operator_pins(),
            &empty,
            &egress_contract,
        )
        .await
        .test_unwrap_err();
        assert!(error.to_string().contains("signer not enrolled"), "{error}");
    }

    #[test]
    fn build_chain_anchor_record_copies_confirmation_metadata() {
        let checkpoint = sample_checkpoint();
        let binding = sample_binding();
        let target = sample_target("http://127.0.0.1:8545");
        let confirmed = EvmPublicationReceipt {
            tx_hash: "0xdeadbeef".to_string(),
            block_number: 42,
            block_hash: "0xabc".to_string(),
            finalized_block_number: 48,
            operator_key_id: operator_pins().subject,
            anchor_id: format!("0x{}", hex::encode(tuple_id(&checkpoint))),
            anchored_at: ANCHORED_AT,
            newly_anchored: true,
        };

        let record = build_chain_anchor_record(&target, &checkpoint, &binding, &confirmed, 1);

        assert_eq!(record.chain_id, target.chain_id);
        assert_eq!(record.contract_address, target.contract_address);
        assert_eq!(
            record.operator_address,
            binding.certificate.settlement_address
        );
        assert_eq!(record.tx_hash, confirmed.tx_hash);
        assert_eq!(record.block_number, confirmed.block_number);
        assert_eq!(record.block_hash, confirmed.block_hash);
        assert_eq!(record.operator_key_id, operator_pins().subject);
        assert_eq!(record.operator_epoch, 1);
        assert_eq!(record.anchored_merkle_root, checkpoint.body.merkle_root);
    }
}
