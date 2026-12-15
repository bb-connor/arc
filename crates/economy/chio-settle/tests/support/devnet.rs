//! A Ganache devnet running the C4 contract set, plus the enrolled ML-DSA
//! issuers and the one-time release key store that authorise its escrows
//! and bonds. Tests skip when Node or the contract dependencies are absent.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use alloy_primitives::{keccak256, Address, B256, U256};
use chio_core::capability::scope::MonetaryAmount;
use chio_core::credit::{
    CapitalBookQuery, CapitalBookSourceKind, CapitalExecutionAuthorityStep,
    CapitalExecutionInstructionAction, CapitalExecutionInstructionArtifact,
    CapitalExecutionInstructionSupportBoundary, CapitalExecutionIntendedState,
    CapitalExecutionRail, CapitalExecutionRailKind, CapitalExecutionReconciledState,
    CapitalExecutionRole, CapitalExecutionWindow, CreditBondArtifact, CreditBondDisposition,
    CreditBondFinding, CreditBondLifecycleState, CreditBondPrerequisites, CreditBondReasonCode,
    CreditBondReport, CreditBondSupportBoundary, CreditBondTerms, CreditFacilityCapitalSource,
    CreditScorecardBand, CreditScorecardConfidence, CreditScorecardSummary, ExposureLedgerQuery,
    ExposureLedgerSummary, SignedCapitalExecutionInstruction, SignedCreditBond,
    TrustedCapitalAuthority, CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA,
    CREDIT_BOND_ARTIFACT_SCHEMA, CREDIT_BOND_REPORT_SCHEMA,
};
use chio_core::crypto::{
    sign_wrapped_for_identity, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner,
};
use chio_core::receipt::lineage::SignedExportEnvelope;
use chio_core::web3::identity::{
    SignedWeb3IdentityBinding, Web3IdentityBindingCertificate, Web3KeyBindingPurpose,
    CHIO_KEY_BINDING_CERTIFICATE_SCHEMA,
};
use chio_lms::{MasterSecret, MemoryStateStore, OneTimeSigner};
use chio_settle::{
    confirm_transaction, estimate_call_gas, finalize_escrow_dispatch, prepare_bond_lock,
    prepare_erc20_approval, prepare_web3_escrow_dispatch, submit_call, BondLockRequest,
    DevnetAccounts, EscrowDispatchRequest, EvmTransactionReceipt, LocalDevnetDeployment,
    PreparedBondLock, PreparedEscrowCreate, PreparedEvmCall, SettlementChainConfig,
    SettlementKernelAuthority, SettlementReleaseKeyStoreConfig,
};
use chio_test_support::prelude::*;
use chio_web3_release::{
    issue_bond_offer, issue_escrow_offer, verify_bond_offer, verify_escrow_offer, BondOfferRequest,
    EscrowOfferRequest, VerifiedBondOffer, VerifiedEscrowOffer,
};
use reqwest::Client;
use serde_json::{json, Value};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CHAIN_ID: u64 = 31_337;

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .test_expect("repo root")
}

/// Why the local devnet cannot run here, or `None` when Node can load the
/// devnet's ethers and ganache packages. Callers print the cause as a named
/// skip; the devnet flows are a known gap left to CI.
pub fn devnet_unavailable_cause() -> Option<String> {
    let contracts_dir = repo_root().join("contracts");
    for package in ["ethers", "ganache"] {
        if !contracts_dir.join("node_modules").join(package).exists() {
            return Some(format!("contracts/node_modules/{package} is not installed"));
        }
    }
    match Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg("await import('ethers'); await import('ganache');")
        .current_dir(&contracts_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) if status.success() => None,
        Ok(status) => Some(format!("node cannot load ethers and ganache ({status})")),
        Err(error) => Some(format!("node is not runnable ({error})")),
    }
}

pub struct DevnetGuard {
    child: Child,
    deployment_path: PathBuf,
}

impl Drop for DevnetGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.deployment_path);
        if let Some(parent) = self.deployment_path.parent() {
            let _ = std::fs::remove_dir(parent);
        }
    }
}

fn unique_deployment_path(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir()
        .join(format!(
            "chio-runtime-devnet-{}-{nanos}",
            std::process::id()
        ))
        .join(name)
}

async fn spawn_runtime_devnet(deployment_path: &Path, port: u16) -> TestResult<DevnetGuard> {
    let deployment_name = deployment_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("runtime devnet deployment filename missing")?;
    let deployment_dir = deployment_path
        .parent()
        .ok_or("runtime devnet deployment parent directory missing")?;
    std::fs::create_dir_all(deployment_dir)?;
    if deployment_path.exists() {
        std::fs::remove_file(deployment_path)?;
    }
    let mut child = Command::new("node")
        .arg("contracts/scripts/start-runtime-devnet.mjs")
        .current_dir(repo_root())
        .env("CHIO_DEVNET_PORT", port.to_string())
        .env("CHIO_RUNTIME_DEPLOYMENT_NAME", deployment_name)
        .env("CHIO_RUNTIME_DEPLOYMENT_DIR", deployment_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let guard_path = deployment_path.to_path_buf();
    let start = Instant::now();
    let rpc_url = format!("http://127.0.0.1:{port}");
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(format!("runtime devnet exited early with status {status}").into());
        }
        if deployment_path.exists()
            && rpc_call(&rpc_url, "eth_blockNumber", json!([]))
                .await
                .is_ok()
        {
            break;
        }
        if start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            return Err("timed out waiting for the runtime devnet".into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(DevnetGuard {
        child,
        deployment_path: guard_path,
    })
}

pub async fn rpc_call(rpc_url: &str, method: &str, params: Value) -> TestResult<Value> {
    let body: Value = Client::new()
        .post(rpc_url)
        .json(&json!({ "jsonrpc": "2.0", "id": 1u64, "method": method, "params": params }))
        .send()
        .await?
        .json()
        .await?;
    if let Some(error) = body.get("error") {
        return Err(format!("rpc error: {error}").into());
    }
    body.get("result")
        .cloned()
        .ok_or_else(|| "rpc result missing".into())
}

/// Send a call from an unlocked devnet account. Release, refund, bond
/// settlement and withdraw reach the chain this way in tests; in service
/// they leave only through the durable publisher.
pub async fn send_from_account(
    config: &SettlementChainConfig,
    call: &PreparedEvmCall,
) -> TestResult<EvmTransactionReceipt> {
    let gas_limit = match call.gas_limit {
        Some(gas_limit) => gas_limit,
        None => estimate_call_gas(config, call)
            .await?
            .saturating_mul(12)
            .saturating_div(10)
            .saturating_add(50_000),
    };
    let tx_hash = rpc_call(
        &config.rpc_url,
        "eth_sendTransaction",
        json!([{
            "from": call.from_address,
            "to": call.to_address,
            "data": call.data,
            "gas": format!("0x{gas_limit:x}"),
        }]),
    )
    .await?
    .as_str()
    .map(ToOwned::to_owned)
    .ok_or("eth_sendTransaction result is not a string")?;
    let receipt = confirm_transaction(config, &tx_hash).await?;
    if !receipt.status {
        return Err(format!("transaction {tx_hash} reverted").into());
    }
    Ok(receipt)
}

pub async fn latest_block_timestamp(rpc_url: &str) -> TestResult<u64> {
    let block = rpc_call(rpc_url, "eth_getBlockByNumber", json!(["latest", false])).await?;
    let timestamp = block
        .get("timestamp")
        .and_then(Value::as_str)
        .ok_or("latest block missing timestamp")?;
    Ok(u64::from_str_radix(timestamp.trim_start_matches("0x"), 16)?)
}

pub async fn advance_time(rpc_url: &str, seconds: u64) -> TestResult {
    rpc_call(rpc_url, "evm_increaseTime", json!([seconds])).await?;
    rpc_call(rpc_url, "evm_mine", json!([])).await?;
    Ok(())
}

pub async fn token_balance(config: &SettlementChainConfig, owner: &str) -> TestResult<U256> {
    let owner: Address = owner.parse()?;
    let data = format!(
        "0x70a08231{}",
        hex::encode(B256::left_padding_from(owner.as_slice()))
    );
    let result = rpc_call(
        &config.rpc_url,
        "eth_call",
        json!([{ "to": config.settlement_token_address, "data": data }, "latest"]),
    )
    .await?;
    let text = result.as_str().ok_or("balanceOf result is not a string")?;
    Ok(U256::from_str_radix(text.trim_start_matches("0x"), 16)?)
}

fn keypair(seed: u8) -> Keypair {
    Keypair::from_seed(&[seed; 32])
}

fn role_signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(keypair(seed)))
}

const OPERATOR: u8 = 0x41;
const CAPITAL_ISSUER: u8 = 0x42;
const BOND_ISSUER: u8 = 0x43;
const RECEIPT_SIGNER: u8 = 0x44;
const TREASURY: u8 = 0x45;
const CUSTODIAN: u8 = 0x46;

/// One process's one-time release key store under one master secret.
pub struct ReleaseKeys {
    master: MasterSecret,
    store: MemoryStateStore,
}

impl ReleaseKeys {
    pub fn new(case: u8) -> Self {
        let master = MasterSecret::from_bytes([case; 32]).test_expect("release master");
        let store = MemoryStateStore::new(&master);
        Self { master, store }
    }

    /// A second store instance under the same master secret.
    pub fn restarted_without_state(&self) -> MemoryStateStore {
        MemoryStateStore::new(&self.master)
    }

    pub fn signer(&self) -> OneTimeSigner<'_> {
        OneTimeSigner::new(&self.master, &self.store).test_expect("one-time signer")
    }

    pub fn signer_over<'a>(&'a self, store: &'a MemoryStateStore) -> OneTimeSigner<'a> {
        OneTimeSigner::new(&self.master, store).test_expect("one-time signer")
    }
}

/// The running devnet, its accounts and the settlement configuration that
/// pins the operator, issuers and kernel receipt signer.
pub struct Devnet {
    _guard: Option<DevnetGuard>,
    pub config: SettlementChainConfig,
    pub accounts: DevnetAccounts,
    pub keys: DisjointRoleKeys,
    pub capital_authority: TrustedCapitalAuthority,
    pub binding: SignedWeb3IdentityBinding,
    pub release_keys: ReleaseKeys,
    offer_nonce: std::sync::atomic::AtomicU8,
}

impl Devnet {
    /// Start a devnet on `port`. The operator settlement address is the
    /// `outsider` account: neither depositor, beneficiary nor principal.
    pub async fn start(name: &str, port: u16) -> TestResult<Self> {
        let deployment_path = unique_deployment_path(&format!("runtime-devnet-{name}.json"));
        let guard = spawn_runtime_devnet(&deployment_path, port).await?;
        let deployment = LocalDevnetDeployment::from_path(&deployment_path)?;
        let store_dir = deployment_path
            .parent()
            .ok_or("runtime devnet deployment parent directory missing")?
            .to_path_buf();
        let now = latest_block_timestamp(&deployment.rpc_url).await?;
        Self::from_deployment(deployment, Some(guard), &store_dir, now)
    }

    /// The same parties and configuration with no chain behind them, for
    /// checks that refuse before any RPC call.
    pub fn offline() -> TestResult<Self> {
        let deployment: LocalDevnetDeployment = serde_json::from_value(json!({
            "manifest_id": "chio.web3-deployment.runtime-devnet.v1",
            "network_name": "Ganache Runtime Devnet",
            "chain_id": "eip155:31337",
            "rpc_url": "http://127.0.0.1:9",
            "deployed_at": "2026-01-01T00:00:00Z",
            "settlement_token_symbol": "mUSDC",
            "settlement_token_address": "0x735F1Ba389D9D350501dB8FBbB5b52477DcaddA8",
            "contracts": {
                "anchor_registry": "0x3a167ACFC3348a8f8df11BF383aF3cA86a8A2B42",
                "escrow": "0x69011eD3D9792Ea93595EeBd919EE621764B19e0",
                "bond_vault": "0x621c302d6EC93b7186bEF18dF5D6436C6ea30125",
                "price_resolver": "0x1000000000000000000000000000000000000009"
            },
            "accounts": {
                "admin": "0x1000000000000000000000000000000000000001",
                "beneficiary": "0x1000000000000000000000000000000000000004",
                "depositor": "0x1000000000000000000000000000000000000005",
                "principal": "0x1000000000000000000000000000000000000006",
                "outsider": "0x1000000000000000000000000000000000000007"
            }
        }))?;
        Self::from_deployment(
            deployment,
            None,
            &std::env::temp_dir().join("chio-runtime-devnet-offline"),
            1_767_225_600,
        )
    }

    fn from_deployment(
        deployment: LocalDevnetDeployment,
        guard: Option<DevnetGuard>,
        store_dir: &Path,
        now: u64,
    ) -> TestResult<Self> {
        let accounts = deployment
            .accounts
            .clone()
            .ok_or("runtime devnet accounts missing")?;
        let config = deployment.into_chain_config(
            accounts.outsider.clone(),
            keypair(OPERATOR).public_key().id(),
            SettlementReleaseKeyStoreConfig {
                database_path: store_dir.join("release-keys.sqlite"),
                marker_path: store_dir.join("release-keys.marker"),
            },
            SettlementKernelAuthority {
                trusted_receipt_signers: [keypair(RECEIPT_SIGNER).public_key().id()].into(),
            },
            BTreeSet::from([keypair(CAPITAL_ISSUER).public_key().id()]),
            BTreeSet::from([keypair(BOND_ISSUER).public_key().id()]),
        )?;
        let keys = DisjointRoleKeys::from_pins([
            (
                AuthorityRole::Capability,
                keypair(CAPITAL_ISSUER).public_key(),
            ),
            (
                AuthorityRole::TrustServiceAttestation,
                keypair(BOND_ISSUER).public_key(),
            ),
            (AuthorityRole::Subject, keypair(OPERATOR).public_key()),
            (AuthorityRole::Receipt, keypair(RECEIPT_SIGNER).public_key()),
        ])?;
        let capital_authority = TrustedCapitalAuthority::new(vec![
            keypair(TREASURY).public_key(),
            keypair(CUSTODIAN).public_key(),
        ])?;
        let binding = operator_binding(&config, now)?;
        Ok(Self {
            _guard: guard,
            config,
            accounts,
            keys,
            capital_authority,
            binding,
            release_keys: ReleaseKeys::new(0x5a),
            offer_nonce: std::sync::atomic::AtomicU8::new(1),
        })
    }

    pub async fn now(&self) -> TestResult<u64> {
        latest_block_timestamp(&self.config.rpc_url).await
    }

    fn next_nonce(&self) -> [u8; 32] {
        let nonce = self
            .offer_nonce
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        [nonce; 32]
    }

    /// Approve, create and finalize an escrow of `amount_units` cents that
    /// expires `lifetime_secs` from now, under a fresh operator offer.
    /// Returns the finalized dispatch, the offer and the create receipt.
    pub async fn fund_escrow(
        &self,
        label: &str,
        amount_units: u64,
        lifetime_secs: u64,
    ) -> TestResult<(
        PreparedEscrowCreate,
        VerifiedEscrowOffer,
        EvmTransactionReceipt,
    )> {
        let now = self.now().await?;
        let request = self.escrow_request(label, amount_units, now, lifetime_secs)?;
        let offer = self.escrow_offer(&request, now)?;
        let prepared = prepare_web3_escrow_dispatch(
            &self.config,
            &request,
            &self.binding,
            &self.keys,
            &self.capital_authority,
            &offer,
        )
        .await?;
        let approval = prepare_erc20_approval(
            &self.config.settlement_token_address,
            &self.accounts.depositor,
            &self.config.escrow_contract,
            prepared.settlement_amount_minor_units,
        )?;
        let approval_tx = submit_call(&self.config, &approval).await?;
        confirm_transaction(&self.config, &approval_tx).await?;
        let create_tx = submit_call(&self.config, &prepared).await?;
        let create_receipt = confirm_transaction(&self.config, &create_tx).await?;
        let finalized = finalize_escrow_dispatch(&prepared, &create_receipt)?;
        Ok((finalized, offer, create_receipt))
    }

    pub fn escrow_request(
        &self,
        label: &str,
        amount_units: u64,
        now: u64,
        lifetime_secs: u64,
    ) -> TestResult<EscrowDispatchRequest> {
        Ok(EscrowDispatchRequest {
            dispatch_id: format!("dispatch-{label}"),
            issued_at: now,
            trust_profile_id: "chio.runtime-devnet".to_string(),
            contract_package_id: "chio.runtime-devnet-contracts".to_string(),
            capability_id: format!("cap-{label}"),
            depositor_address: self.accounts.depositor.clone(),
            beneficiary_address: self.accounts.beneficiary.clone(),
            capital_instruction: self.capital_instruction(
                &format!("cei-{label}"),
                now,
                now + lifetime_secs,
                amount_units,
            )?,
            anchor_proof_required: false,
            oracle_evidence_required_for_fx: false,
            note: Some(format!("runtime devnet {label}")),
        })
    }

    pub fn escrow_offer(
        &self,
        request: &EscrowDispatchRequest,
        issued_at: u64,
    ) -> TestResult<VerifiedEscrowOffer> {
        let body = &request.capital_instruction.body;
        let amount = body.amount.as_ref().ok_or("instruction amount")?;
        let offer_request = EscrowOfferRequest {
            chain_id: CHAIN_ID,
            escrow_contract: self.config.escrow_contract.parse()?,
            capability_id: keccak256(request.capability_id.as_bytes()),
            depositor: request.depositor_address.parse()?,
            beneficiary: request.beneficiary_address.parse()?,
            token: self.config.settlement_token_address.parse()?,
            max_amount: U256::from(chio_settle::scale_chio_amount_to_token_minor_units(
                amount,
                &self.config,
            )?),
            deadline: body.execution_window.not_after,
        };
        let signed = issue_escrow_offer(
            &role_signer(AuthorityRole::Subject, OPERATOR),
            &self.release_keys.signer(),
            &offer_request,
            self.next_nonce(),
            issued_at,
        )?;
        Ok(verify_escrow_offer(
            &self.keys,
            &self.config.operator_key_id,
            &signed,
        )?)
    }

    /// Approve and lock a bond of `collateral_units` cents that expires
    /// `lifetime_secs` from now, under a fresh operator offer.
    pub async fn lock_bond(
        &self,
        label: &str,
        collateral_units: u64,
        lifetime_secs: u64,
    ) -> TestResult<(PreparedBondLock, VerifiedBondOffer)> {
        let now = self.now().await?;
        let request = BondLockRequest {
            principal_address: self.accounts.principal.clone(),
            bond: credit_bond(
                &format!("bond-{label}"),
                &format!("facility-{label}"),
                now,
                now + lifetime_secs,
                collateral_units,
            )?,
        };
        let bond = &request.bond.body;
        let terms = bond.report.terms.as_ref().ok_or("bond terms")?;
        let scale = |amount: &MonetaryAmount| -> TestResult<U256> {
            Ok(U256::from(
                chio_settle::scale_chio_amount_to_token_minor_units(amount, &self.config)?,
            ))
        };
        let offer_request = BondOfferRequest {
            chain_id: CHAIN_ID,
            vault_contract: self.config.bond_vault_contract.parse()?,
            bond_id: keccak256(bond.bond_id.as_bytes()),
            facility_id: keccak256(terms.facility_id.as_bytes()),
            principal: request.principal_address.parse()?,
            token: self.config.settlement_token_address.parse()?,
            collateral_amount: scale(&terms.collateral_amount)?,
            reserve_requirement_amount: scale(&terms.reserve_requirement_amount)?,
            expires_at: bond.expires_at,
            reserve_requirement_ratio_bps: terms.reserve_ratio_bps,
        };
        let signed = issue_bond_offer(
            &role_signer(AuthorityRole::Subject, OPERATOR),
            &self.release_keys.signer(),
            &offer_request,
            self.next_nonce(),
            now,
        )?;
        let offer = verify_bond_offer(&self.keys, &self.config.operator_key_id, &signed)?;
        let prepared =
            prepare_bond_lock(&self.config, &request, &self.binding, &self.keys, &offer).await?;
        let approval = prepare_erc20_approval(
            &self.config.settlement_token_address,
            &self.accounts.principal,
            &self.config.bond_vault_contract,
            prepared.collateral_minor_units,
        )?;
        let approval_tx = submit_call(&self.config, &approval).await?;
        confirm_transaction(&self.config, &approval_tx).await?;
        let lock_tx = submit_call(&self.config, &prepared).await?;
        let lock_receipt = confirm_transaction(&self.config, &lock_tx).await?;
        if !lock_receipt.status {
            return Err(format!("bond lock {lock_tx} reverted").into());
        }
        Ok((prepared, offer))
    }

    fn capital_instruction(
        &self,
        instruction_id: &str,
        not_before: u64,
        not_after: u64,
        amount_units: u64,
    ) -> TestResult<SignedCapitalExecutionInstruction> {
        let custodian_id = keypair(CUSTODIAN).public_key().id();
        Ok(SignedExportEnvelope::sign(
            CapitalExecutionInstructionArtifact {
                schema: CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA.to_string(),
                instruction_id: instruction_id.to_string(),
                issued_at: not_before,
                query: CapitalBookQuery {
                    agent_subject: Some("subject-1".to_string()),
                    ..CapitalBookQuery::default()
                },
                subject_key: "subject-1".to_string(),
                source_id: "capital-source:facility:facility-1".to_string(),
                source_kind: CapitalBookSourceKind::FacilityCommitment,
                governed_receipt_id: Some(format!("governed-{instruction_id}")),
                completion_flow_row_id: Some(format!(
                    "economic-completion-flow:governed-{instruction_id}"
                )),
                action: CapitalExecutionInstructionAction::TransferFunds,
                owner_role: CapitalExecutionRole::OperatorTreasury,
                counterparty_role: CapitalExecutionRole::AgentCounterparty,
                counterparty_id: "subject-1".to_string(),
                amount: Some(MonetaryAmount {
                    units: amount_units,
                    currency: "USD".to_string(),
                }),
                authority_chain: vec![
                    CapitalExecutionAuthorityStep::signed(
                        CapitalExecutionRole::OperatorTreasury,
                        &keypair(TREASURY).public_key().id(),
                        &role_signer(AuthorityRole::Subject, TREASURY),
                        not_before,
                        not_after,
                        Some("governed release".to_string()),
                    )?,
                    CapitalExecutionAuthorityStep::signed(
                        CapitalExecutionRole::Custodian,
                        &custodian_id,
                        &role_signer(AuthorityRole::Subject, CUSTODIAN),
                        not_before,
                        not_after,
                        Some("runtime devnet custody".to_string()),
                    )?,
                ],
                execution_window: CapitalExecutionWindow {
                    not_before,
                    not_after,
                },
                rail: CapitalExecutionRail {
                    kind: CapitalExecutionRailKind::Web3,
                    rail_id: "ganache-devnet-usdc".to_string(),
                    custody_provider_id: custodian_id.to_hex(),
                    source_account_ref: Some("vault:facility-main".to_string()),
                    destination_account_ref: Some(self.accounts.beneficiary.clone()),
                    jurisdiction: Some(self.config.chain_id.clone()),
                },
                intended_state: CapitalExecutionIntendedState::PendingExecution,
                reconciled_state: CapitalExecutionReconciledState::NotObserved,
                related_instruction_id: None,
                observed_execution: None,
                support_boundary: CapitalExecutionInstructionSupportBoundary {
                    capital_book_authoritative: true,
                    external_execution_authoritative: false,
                    automatic_dispatch_supported: true,
                    custody_neutral_instruction_supported: false,
                },
                evidence_refs: Vec::new(),
                description: "release escrow over the runtime devnet".to_string(),
            },
            &role_signer(AuthorityRole::Capability, CAPITAL_ISSUER),
        )?)
    }
}

fn operator_binding(
    config: &SettlementChainConfig,
    issued_at: u64,
) -> TestResult<SignedWeb3IdentityBinding> {
    let operator = keypair(OPERATOR).public_key();
    let certificate = Web3IdentityBindingCertificate {
        schema: CHIO_KEY_BINDING_CERTIFICATE_SCHEMA.to_string(),
        chio_identity: format!("did:chio:{}", operator.id()),
        chio_key: operator.id(),
        chain_scope: vec![config.chain_id.clone()],
        purpose: vec![Web3KeyBindingPurpose::Anchor, Web3KeyBindingPurpose::Settle],
        settlement_address: config.operator_address.clone(),
        issued_at,
        expires_at: issued_at + 30 * 86_400,
        nonce: "runtime-devnet-binding".to_string(),
    };
    let (outcome, _) = sign_wrapped_for_identity(
        &role_signer(AuthorityRole::Subject, OPERATOR),
        &operator,
        CHIO_KEY_BINDING_CERTIFICATE_SCHEMA,
        &certificate,
    )?;
    Ok(SignedWeb3IdentityBinding {
        certificate,
        signature: outcome.signature,
    })
}

fn credit_bond(
    bond_id: &str,
    facility_id: &str,
    issued_at: u64,
    expires_at: u64,
    collateral_units: u64,
) -> TestResult<SignedCreditBond> {
    let usd = |units: u64| MonetaryAmount {
        units,
        currency: "USD".to_string(),
    };
    Ok(SignedCreditBond::sign(
        CreditBondArtifact {
            schema: CREDIT_BOND_ARTIFACT_SCHEMA.to_string(),
            bond_id: bond_id.to_string(),
            issued_at,
            expires_at,
            lifecycle_state: CreditBondLifecycleState::Active,
            supersedes_bond_id: None,
            report: CreditBondReport {
                schema: CREDIT_BOND_REPORT_SCHEMA.to_string(),
                generated_at: issued_at,
                filters: ExposureLedgerQuery {
                    agent_subject: Some("subject-1".to_string()),
                    ..ExposureLedgerQuery::default()
                },
                exposure: ExposureLedgerSummary {
                    matching_receipts: 1,
                    returned_receipts: 1,
                    matching_decisions: 0,
                    returned_decisions: 0,
                    active_decisions: 0,
                    superseded_decisions: 0,
                    actionable_receipts: 0,
                    pending_settlement_receipts: 0,
                    failed_settlement_receipts: 0,
                    currencies: vec!["USD".to_string()],
                    mixed_currency_book: false,
                    truncated_receipts: false,
                    truncated_decisions: false,
                },
                scorecard: CreditScorecardSummary {
                    matching_receipts: 1,
                    returned_receipts: 1,
                    matching_decisions: 0,
                    returned_decisions: 0,
                    currencies: vec!["USD".to_string()],
                    mixed_currency_book: false,
                    confidence: CreditScorecardConfidence::High,
                    band: CreditScorecardBand::Prime,
                    overall_score_ppm: chio_core_types::Ppm::from_const(970_000),
                    anomaly_count: 0,
                    probationary: false,
                },
                disposition: CreditBondDisposition::Hold,
                prerequisites: CreditBondPrerequisites {
                    active_facility_required: false,
                    active_facility_met: true,
                    runtime_assurance_met: true,
                    certification_required: false,
                    certification_met: true,
                    currency_coherent: true,
                },
                support_boundary: CreditBondSupportBoundary::default(),
                latest_facility_id: Some(facility_id.to_string()),
                terms: Some(CreditBondTerms {
                    facility_id: facility_id.to_string(),
                    credit_limit: usd(collateral_units.saturating_mul(10)),
                    collateral_amount: usd(collateral_units),
                    reserve_requirement_amount: usd(collateral_units / 2),
                    outstanding_exposure_amount: usd(0),
                    reserve_ratio_bps: 10_000,
                    coverage_ratio_bps: 10_000,
                    capital_source: CreditFacilityCapitalSource::OperatorInternal,
                }),
                findings: vec![CreditBondFinding {
                    code: CreditBondReasonCode::ReserveHeld,
                    description: "reserve state is held".to_string(),
                    evidence_refs: Vec::new(),
                }],
            },
        },
        &role_signer(AuthorityRole::TrustServiceAttestation, BOND_ISSUER),
    )?)
}

/// A receipt hash for a release; any non-zero value the escrow has not
/// consumed is accepted on chain.
pub fn receipt_hash(label: &str) -> B256 {
    keccak256(format!("chio.runtime-devnet.receipt:{label}").as_bytes())
}
