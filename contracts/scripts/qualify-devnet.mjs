import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ethers } from "ethers";
import ganache from "ganache";

import {
  budgetEstimates, checkBudgets, limitStep, measuredVerificationGas, trialCeilings,
} from "./check-package-parity.mjs";
import { candidate } from "../test/support/lmots-reference.mjs";
import { anchorId } from "../test/support/registries.mjs";
import {
  bondSettlementDigest, escrowId, escrowReleaseDigest, releaseKey, signDigest, vaultId,
} from "../test/support/release.mjs";

const rootDir = fileURLToPath(new URL("../", import.meta.url));
const repoRoot = path.resolve(rootDir, "..");
const configuredOutputRoot = process.env.CHIO_WEB3_DEVNET_OUTPUT_DIR?.trim();
const outputRoot = path.resolve(repoRoot, configuredOutputRoot || "contracts");
if (configuredOutputRoot && (outputRoot === repoRoot || outputRoot === path.resolve(rootDir))) {
  throw new Error("CHIO_WEB3_DEVNET_OUTPUT_DIR must name a dedicated output directory");
}
const standards = path.join(repoRoot, "docs/standards");
const contractPackagePath = path.join(standards, "CHIO_WEB3_CONTRACT_PACKAGE.json");
const deploymentPolicyPath = path.join(standards, "CHIO_WEB3_DEPLOYMENT_POLICY.json");

const PORT = 8545;
const HOST = "127.0.0.1";
const RPC_URL = "http://" + HOST + ":" + PORT;
const CHAIN_ID = 31337;
const GENESIS = Date.parse("2026-12-12T00:00:00.000Z") / 1000;
const gasLimit = 5_000_000n;
const tokenUnit = 10n ** 6n;
const deposit = 5n * tokenUnit;
const collateral = 12n * tokenUnit;
const operatorKeyId = "0x" + "34".repeat(32);

// These public local fixture accounts retain all eight original devnet slots.
// No account is an authority for the opaque offer or checkpoint commitments.
const accounts = Array.from({ length: 8 }, (_, i) => ({
  secretKey: ethers.toBeHex((1n << 252n) + BigInt(i + 1), 32),
  balance: ethers.toBeHex(ethers.parseEther("1000")),
}));

const production = {
  anchor_registry: ["ChioAnchorRegistry", "chio.anchor-registry"],
  escrow: ["ChioEscrow", "chio.escrow"],
  bond_vault: ["ChioBondVault", "chio.bond-vault"],
  price_resolver: ["ChioPriceResolver", "chio.price-resolver"],
};
function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function hashArtifactBytecode(name, field, bytecode) {
  assert.match(bytecode, /^(?:[0-9a-fA-F]{2})+$/, name + " has invalid " + field);
  return ethers.keccak256("0x" + bytecode);
}

function validateArtifactShape(name, artifact) {
  assert.equal(artifact.contractName, path.basename(name));
  assert.equal(artifact.sourceName, "src/" + name + ".sol");
  assert.ok(Array.isArray(artifact.abi));
  assert.equal(artifact.creationBytecodeHash, hashArtifactBytecode(name, "bytecode", artifact.bytecode));
  assert.equal(
    artifact.deployedRuntimeCodehash,
    hashArtifactBytecode(name, "deployedBytecode", artifact.deployedBytecode),
  );
  const iface = new ethers.Interface(artifact.abi);
  switch (name) {
    case "ChioAnchorRegistry":
      assert.equal(iface.deploy.inputs.length, 0);
      assert.ok(iface.getFunction("anchor(bytes32,uint64,bytes32,uint64)"));
      assert.ok(iface.getError("InvalidAnchor()"));
      break;
    case "ChioEscrow":
    case "ChioBondVault": {
      assert.deepEqual(iface.deploy.inputs.map((arg) => arg.type), ["address"]);
      const escrow = name === "ChioEscrow";
      const terms = iface.getFunction(escrow ? "createEscrow" : "lockBond").inputs[0];
      assert.deepEqual(terms.components.slice(-4).map((arg) => [arg.type, arg.name]), [
        ["bytes32", "operatorKeyId"], ["bytes16", "releaseKeyIdentifier"],
        ["bytes32", "releaseKey"], ["bytes32", "releaseKeyOfferDigest"],
      ]);
      assert.ok(iface.getFunction(escrow ? "release(bytes32,bytes32,uint256,bytes)"
        : "settleBond(bytes32,bytes32,uint256,address[],uint256[],bytes)"));
      assert.ok(iface.getError("InvalidSignature()"));
      break;
    }
    case "ChioPriceResolver":
      assert.deepEqual(iface.deploy.inputs.map((arg) => arg.type), ["address", "address"]);
      assert.ok(iface.getError("InvalidRound()"));
      break;
    case "lib/ChioLmots":
      assert.equal(artifact.abi.length, 0);
      break;
  }
}

function readArtifact(name) {
  const artifact = readJson(path.join(rootDir, "artifacts", name + ".json"));
  validateArtifactShape(name, artifact);
  return artifact;
}

function inputs() {
  const artifacts = {};
  for (const [kind, [name]] of Object.entries(production)) artifacts[kind] = readArtifact(name);
  readArtifact("lib/ChioLmots");
  const pkg = readJson(contractPackagePath);
  assert.equal(pkg.schema, "chio.web3-contract-package.v1");
  assert.equal(pkg.package_id, "chio.official-web3-contracts");
  assert.equal(pkg.version, "0.2.0");
  assert.equal(pkg.chio_contract_version, "3.0");
  assert.deepEqual(pkg.contracts.map((entry) => entry.kind).sort(), Object.keys(production).sort());
  assert.ok(Array.isArray(pkg.bindings));
  assert.deepEqual([...pkg.bindings[0].contract_ids].sort(), pkg.contracts.map((entry) => entry.contract_id).sort());
  const hashes = {};
  for (const entry of pkg.contracts) {
    const [name, contractId] = production[entry.kind];
    assert.equal(entry.contract_id, contractId);
    assert.equal(entry.interface_name, "I" + name);
    assert.equal(entry.abi_reference, "contracts/artifacts/interfaces/I" + name + ".json");
    assert.equal(entry.implementation_reference, "contracts/src/" + name + ".sol");
    assert.equal(entry.immutable, true);
    assert.equal(entry.creation_bytecode_hash, artifacts[entry.kind].creationBytecodeHash);
    assert.equal(entry.deployed_runtime_codehash, artifacts[entry.kind].deployedRuntimeCodehash);
    hashes[entry.kind] = entry.deployed_runtime_codehash;
  }
  const report = readJson(path.join(rootDir, "reports/lmots-gas.json"));
  const max = measuredVerificationGas(report);
  return {
    artifacts, hashes, lmots: { typecode: 3, signature_bytes: 2180, verify_gas: max },
    token: readArtifact("mocks/MockERC20"), feed: readArtifact("mocks/MockAggregatorV3"),
  };
}

// The only production immutable is the resolver's sequencer feed. Prove every
// patched word equals that constructor argument before normalizing any bytes.
function normalizeDeployedCodeForImmutableReferences(artifact, code, sequencer) {
  const template = ethers.getBytes("0x" + artifact.deployedBytecode);
  const deployed = ethers.getBytes(code);
  assert.equal(deployed.length, template.length);
  const references = artifact.immutableReferences;
  assert.ok(references && typeof references === "object" && !Array.isArray(references));
  const slots = Object.values(references);
  if (artifact.contractName !== "ChioPriceResolver") {
    assert.equal(slots.length, 0);
    return code;
  }
  assert.equal(slots.length, 1);
  assert.ok(Array.isArray(slots[0]) && slots[0].length > 0);
  const expected = ethers.zeroPadValue(sequencer, 32).toLowerCase();
  let previousEnd = 0;
  for (const { start, length } of [...slots[0]].sort((a, b) => a.start - b.start)) {
    assert.equal(length, 32);
    assert.ok(Number.isSafeInteger(start) && start >= previousEnd && start + length <= deployed.length);
    previousEnd = start + length;
    assert.equal(ethers.hexlify(deployed.subarray(start, previousEnd)), expected);
    assert.equal(ethers.hexlify(template.subarray(start, previousEnd)), ethers.ZeroHash);
    deployed.set(template.subarray(start, previousEnd), start);
  }
  return ethers.hexlify(deployed);
}

async function assertDeployedRuntimeCodehash(provider, block, contract, artifact, packageHash, sequencer) {
  const code = await provider.getCode(contract.target, block.number);
  assert.notEqual(code, "0x");
  const normalized = normalizeDeployedCodeForImmutableReferences(artifact, code, sequencer);
  const hash = ethers.keccak256(normalized);
  assert.equal(hash, artifact.deployedRuntimeCodehash, artifact.contractName);
  assert.equal(hash, packageHash, artifact.contractName);
  return {
    actual_runtime_codehash: ethers.keccak256(code),
    immutable_normalized_runtime_codehash: hash,
    package_runtime_codehash: packageHash,
    observed_block_number: block.number,
    observed_block_hash: block.hash,
    observation_source: "eth_getCode",
  };
}

function passed(ctx, id, note) {
  ctx.checks.push({ id, outcome: "pass", note });
}

async function mine(pending) {
  const tx = await pending;
  const receipt = await tx.wait();
  assert.equal(receipt.status, 1);
  return receipt;
}

async function deploy(artifact, signer, ...args) {
  const factory = new ethers.ContractFactory(artifact.abi, "0x" + artifact.bytecode, signer);
  const contract = await factory.deploy(...args, { gasLimit });
  await mine(contract.deploymentTransaction());
  return contract;
}

// Use uncached requests to the same private Ganache instance. Capture the
// input actually estimated so it can be compared with the mined call.
class ObservedProvider extends ethers.BrowserProvider {
  estimates = [];

  constructor(backend) {
    super(backend, undefined, { cacheTimeout: -1 });
    this.localCall = (call, block) => backend.request({ method: "eth_call", params: [call, block] });
  }

  async send(method, params) {
    const result = await super.send(method, params);
    if (method === "eth_estimateGas") {
      const [{ from, to, data, value }] = params;
      this.estimates.push({ from, to, data, value: BigInt(value ?? 0), estimate: BigInt(result) });
    }
    return result;
  }
}

// Try every point in order. Only an explicit VM out-of-gas result permits
// another step. Propagate transport errors and contract reverts immediately.
async function firstSuccessfulLimit(provider, parent, name, captured) {
  const { from, to, data, value } = captured;
  const input = { from, to, data, value: ethers.toQuantity(value) };
  const block = ethers.toQuantity(parent.number);
  let failures = 0;
  for (let gas = limitStep; gas <= trialCeilings[name]; gas += limitStep) {
    let result;
    try {
      result = await provider.localCall({ ...input, gas: ethers.toQuantity(gas) }, block);
    } catch (err) {
      if (err?.code !== -32000 || typeof err.message !== "string" ||
          !/^(?:VM Exception while processing transaction: )?out of gas$/.test(err.message) ||
          (err.data ?? "0x") !== "0x") throw err;
      failures++;
      continue;
    }
    assert.equal(result, "0x", "unexpected return from signed call");
    assert.equal((await provider.getBlock("latest")).hash, parent.hash);
    return { limit: gas, failures };
  }
  throw new Error("No successful local gas limit within the ceiling for " + name);
}

// Record the maximum RPC estimate on every path, including both measured
// operations. One budget covers all callers and all exercised states.
async function measure(ctx, name, method, ...args) {
  const estimate = await method.estimateGas(...args);
  assert.ok(estimate > 0n && estimate <= BigInt(Number.MAX_SAFE_INTEGER), name);
  if (!Object.hasOwn(ctx.gas, name) || estimate > BigInt(ctx.gas[name])) {
    ctx.gas[name] = estimate.toString();
  }
  return estimate;
}

async function transact(ctx, name, method, ...args) {
  const trial = Object.hasOwn(trialCeilings, name);
  const parent = trial ? await ctx.provider.getBlock("latest") : null;
  const index = ctx.provider.estimates.length;
  const estimate = await measure(ctx, name, method, ...args);
  if (!trial) return mine(method(...args, { gasLimit }));

  assert.equal(ctx.provider.estimates.length, index + 1);
  const captured = ctx.provider.estimates[index];
  assert.equal(estimate, captured.estimate);
  assert.equal((await ctx.provider.getBlock("latest")).hash, parent.hash);
  const grid = await firstSuccessfulLimit(ctx.provider, parent, name, captured);
  const receipt = await mine(method(...args, { gasLimit: grid.limit }));
  const tx = await receipt.getTransaction();
  const block = await receipt.getBlock();
  assert.equal(block.parentHash, parent.hash);
  assert.equal(block.number, parent.number + 1);
  assert.equal(receipt.index, 0);
  assert.equal(tx.hash, receipt.hash);
  assert.equal(tx.blockHash, block.hash);
  assert.equal(tx.chainId, BigInt(CHAIN_ID));
  assert.equal(tx.gasLimit, grid.limit);
  assert.equal(tx.data, captured.data);
  assert.equal(tx.value, captured.value);
  assert.equal(tx.from, ethers.getAddress(captured.from));
  assert.equal(tx.to, ethers.getAddress(captured.to));
  assert.ok(receipt.gasUsed > 0n && receipt.gasUsed <= grid.limit);
  const row = {
    name, block: block.number, parent_block: parent.number, parent_hash: parent.hash,
    block_hash: block.hash, tx: tx.hash, status: receipt.status, calldata_hash: ethers.keccak256(tx.data),
    rpc_estimate: estimate.toString(), step: limitStep.toString(), lower_out_of_gas: grid.failures,
    first_success: grid.limit.toString(), gas_limit: tx.gasLimit.toString(), gas_used: receipt.gasUsed.toString(),
  };
  ctx.trials.push(row);
  console.log("local-devnet gas-limit " + JSON.stringify(row));
  return receipt;
}

function event(receipt, contract, name) {
  const logs = receipt.logs.filter((log) => log.address === contract.target && log.fragment?.name === name);
  assert.equal(logs.length, 1, name);
  return logs[0].args;
}

async function refuses(name, pending) {
  await assert.rejects(pending, (error) => {
    assert.equal(error.code, "CALL_EXCEPTION", name);
    const data = error.data ?? error.info?.error?.data;
    assert.equal(data?.result ?? data, ethers.id(name + "()").slice(0, 10), name);
    return true;
  });
}

async function afterDeadline(ctx, deadline) {
  const block = await ctx.provider.getBlock("latest");
  assert.ok(BigInt(block.timestamp) < deadline);
  await ctx.provider.send("evm_mine", [Number(deadline + 1n)]);
  assert.equal(BigInt((await ctx.provider.getBlock("latest")).timestamp), deadline + 1n);
}

async function deployLocal(provider, input) {
  const signers = await provider.listAccounts();
  assert.deepEqual(signers.map((signer) => signer.address),
    accounts.map((account) => ethers.computeAddress(account.secretKey)));
  const [admin, publisher, payee, beneficiary, depositor, principal, relay, repeater] = signers;
  const token = await deploy(input.token, admin, "Mock USD Coin", "mUSDC", 6);
  const feed = await deploy(input.feed, admin, 8, "ETH / USD", 3000n * 10n ** 8n);
  const sequencer = await deploy(input.feed, admin, 0, "Base Sequencer Uptime", 0);
  const a = input.artifacts;
  const registry = await deploy(a.anchor_registry, admin);
  const resolver = await deploy(a.price_resolver, admin, admin.address, sequencer.target);
  const escrow = await deploy(a.escrow, admin, admin.address);
  const vault = await deploy(a.bond_vault, admin, admin.address);
  const contracts = { anchor_registry: registry, escrow, bond_vault: vault, price_resolver: resolver };
  const block = await provider.getBlock("latest");
  assert.equal(block.number, 7);
  assert.equal(block.timestamp, GENESIS + block.number);
  assert.match(block.hash, /^0x[0-9a-f]{64}$/);
  const codehashes = {};
  const addresses = {};
  for (const [kind, contract] of Object.entries(contracts)) {
    addresses[kind] = await contract.getAddress();
    codehashes[kind] = await assertDeployedRuntimeCodehash(
      provider, block, contract, a[kind], input.hashes[kind], sequencer.target,
    );
    if (kind !== "anchor_registry") assert.equal(await contract.admin(), admin.address);
  }
  assert.equal(new Set(Object.values(addresses)).size, 4);
  assert.equal(await resolver.sequencerFeed(), sequencer.target);
  assert.equal(await token.symbol(), "mUSDC");
  assert.equal(await token.decimals(), 6n);
  return {
    provider, admin, publisher, payee, beneficiary, depositor, principal, relay, repeater,
    token, feed, sequencer, registry, resolver, escrow, vault, addresses, codehashes,
    deployedAt: new Date(block.timestamp * 1000).toISOString(),
    gas: {}, trials: [], checks: [], keys: {},
  };
}

async function qualifyAnchor(ctx) {
  const { registry, provider, publisher, repeater } = ctx;
  const args = [operatorKeyId, 7n, ethers.id("local/checkpoint/root"), 107n];
  const key = anchorId(...args);
  assert.equal(await registry.anchorId(...args), key);
  assert.equal(await registry.anchoredAt(key), 0n);
  const first = await transact(ctx, "anchor_first", registry.connect(publisher).anchor, ...args);
  const at = BigInt((await provider.getBlock(first.blockNumber)).timestamp);
  assert.ok(at > 0n);
  assert.equal(first.logs.length, 1);
  assert.deepEqual([...event(first, registry, "Anchored")], [key, ...args, at]);
  assert.equal(await registry.anchoredAt(key), at);
  const again = registry.connect(repeater).anchor;
  const repeat = await transact(ctx, "anchor_repeat", again, ...args);
  assert.ok(BigInt((await provider.getBlock(repeat.blockNumber)).timestamp) > at);
  assert.equal(repeat.logs.length, 0);
  assert.deepEqual([...await again.staticCall(...args)], [key, at]);
  assert.equal(await registry.anchoredAt(key), at);
  passed(ctx, "anchor.first_seen", "A second sender preserved the first block time without another event.");
}

async function qualifyFeed(ctx) {
  const { resolver, feed, sequencer, provider } = ctx;
  const base = ethers.id("ETH");
  const quote = ethers.id("USD");
  const now = BigInt((await provider.getBlock("latest")).timestamp);
  const started = now - 7200n;
  await mine(sequencer.setRoundData(2, 0, started, now, 2, { gasLimit }));
  assert.deepEqual([...await resolver.sequencerStatus()], [true, started]);
  const args = [base, quote, feed.target, 3600n];
  const receipt = await transact(ctx, "register_feed", resolver.registerFeed, ...args);
  assert.deepEqual([...event(receipt, resolver, "FeedRegistered")], args);
  await measure(ctx, "price_read", resolver.getPrice, base, quote);
  const price = await resolver.getPrice(base, quote);
  const updated = (await feed.latestRoundData())[3];
  assert.deepEqual([...price], [3000n * 10n ** 8n, 8n, updated]);
  assert.ok(updated > 0n && updated <= now);
  passed(ctx, "oracle.price_read", "The live mock feed returned its exact value, decimals and timestamp.");
}

// Public test values only. Each position has its own q=0 key. The offer digest
// and operator ID are opaque fixtures. This script does not verify an offer.
function fixtureKey(ctx, label, identifier = ethers.dataSlice(ethers.id(label + "/I"), 0, 16)) {
  assert.ok(!Object.hasOwn(ctx.keys, label));
  const seed = ethers.id("chio/qualification/local-only/" + label);
  const key = releaseKey(seed, identifier);
  assert.ok(Object.values(ctx.keys).every((entry) => entry.public_key !== key));
  ctx.keys[label] = { seed, identifier, public_key: key };
  let used = false;
  function signOnce(digest) {
    assert.equal(used, false, label);
    used = true;
    const signature = signDigest(seed, identifier, digest);
    assert.equal(ethers.dataLength(signature), 2180);
    const recovered = candidate(ethers.getBytes(identifier), 0, ethers.getBytes(digest), signature);
    assert.equal(ethers.hexlify(recovered), key);
    return signature;
  }
  return {
    signOnce,
    terms: {
      operatorKeyId,
      releaseKeyIdentifier: identifier,
      releaseKey: key,
      releaseKeyOfferDigest: ethers.id(label + "/test-offer"),
    },
  };
}

async function fund(ctx, contract, owner, value) {
  const { token } = ctx;
  await mine(contract.setTokenAllowed(token.target, true, { gasLimit }));
  assert.equal(await contract.tokenAllowed(token.target), true);
  await mine(token.mint(owner.address, value, { gasLimit }));
  await mine(token.connect(owner).approve(contract.target, value, { gasLimit }));
  assert.equal(await token.balanceOf(owner.address), value);
  assert.equal(await token.allowance(owner.address, contract.target), value);
}

async function checkPayment(ctx, contract, payee, amount, name, method, ...args) {
  const { token } = ctx;
  const balance = await token.balanceOf(payee.address);
  const held = await token.balanceOf(contract.target);
  const receipt = await transact(ctx, name, method, ...args);
  assert.equal(await token.balanceOf(payee.address), balance + amount, name);
  assert.equal(await token.balanceOf(contract.target), held - amount, name);
  return receipt;
}

async function escrowFixture(ctx, label) {
  const { depositor, beneficiary, escrow, token } = ctx;
  const key = fixtureKey(ctx, label);
  const terms = {
    capabilityId: ethers.id(label + "/capability"),
    depositor: depositor.address,
    beneficiary: beneficiary.address,
    token: token.target,
    maxAmount: deposit,
    deadline: BigInt((await ctx.provider.getBlock("latest")).timestamp) + 120n,
    ...key.terms,
  };
  const id = escrowId(CHAIN_ID, escrow.target, terms);
  assert.equal(await escrow.deriveEscrowId(terms), id);
  const args = [id, ethers.id(label + "/receipt"), 3n * tokenUnit];
  const digest = escrowReleaseDigest(CHAIN_ID, escrow.target, ...args);
  assert.equal(await escrow.releaseDigest(...args), digest);
  return { id, terms, args, digest, signOnce: key.signOnce };
}

async function escrowState(ctx, row, released, claimed, refunded) {
  const [terms, ...state] = await ctx.escrow.getEscrow(row.id);
  assert.deepEqual(terms.toObject(), row.terms);
  assert.deepEqual(state, [deposit, released, released > 0n, claimed, refunded]);
}

async function createEscrow(ctx, row) {
  const { token, escrow, depositor } = ctx;
  const before = await token.balanceOf(depositor.address);
  const receipt = await transact(ctx, "create_escrow", escrow.connect(depositor).createEscrow, row.terms);
  assert.equal(event(receipt, escrow, "EscrowCreated").escrowId, row.id);
  assert.equal(await token.balanceOf(depositor.address), before - deposit);
  assert.equal(await token.balanceOf(escrow.target), deposit);
  await escrowState(ctx, row, 0n, false, false);
}

async function refund(ctx, row, released) {
  const { escrow, depositor } = ctx;
  const remainder = deposit - released;
  const receipt = await checkPayment(
    ctx, escrow, depositor, remainder, "escrow_refund", escrow.connect(depositor).refund, row.id,
  );
  assert.deepEqual([...event(receipt, escrow, "EscrowRefunded")], [row.id, remainder]);
  assert.equal(await ctx.token.balanceOf(escrow.target), 0n);
  await escrowState(ctx, row, released, released > 0n, true);
}

async function releaseAndCollect(ctx, row) {
  const { token, escrow, relay, beneficiary } = ctx;
  const amount = row.args[2];
  const args = [...row.args, row.signOnce(row.digest)];
  const receipt = await transact(ctx, "escrow_release", escrow.connect(relay).release, ...args);
  assert.deepEqual([...event(receipt, escrow, "EscrowSettled")], [...row.args, deposit - amount]);
  assert.equal(receipt.logs.length, 1);
  assert.equal(await token.balanceOf(escrow.target), deposit);
  await escrowState(ctx, row, amount, false, false);
  const claim = await checkPayment(
    ctx, escrow, beneficiary, amount, "escrow_claim", escrow.connect(beneficiary).claim, row.id,
  );
  assert.deepEqual([...event(claim, escrow, "EscrowClaimed")], [row.id, beneficiary.address, amount]);
  await escrowState(ctx, row, amount, true, false);
  await refund(ctx, row, amount);
  return args;
}

async function bondFixture(ctx, label) {
  const { principal, token, vault, beneficiary, payee } = ctx;
  const key = fixtureKey(ctx, label);
  const terms = {
    bondId: ethers.id(label + "/bond"),
    facilityId: ethers.id(label + "/facility"),
    principal: principal.address,
    token: token.target,
    collateralAmount: collateral,
    reserveRequirementAmount: 3n * tokenUnit,
    expiresAt: BigInt((await ctx.provider.getBlock("latest")).timestamp) + 120n,
    reserveRequirementRatioBps: 2500n,
    ...key.terms,
  };
  const id = vaultId(CHAIN_ID, vault.target, terms);
  assert.equal(await vault.deriveVaultId(terms), id);
  const shares = [5n * tokenUnit, 2n * tokenUnit];
  const payees = [beneficiary, payee];
  const args = [
    id, ethers.id(label + "/evidence"), shares[0] + shares[1],
    payees.map((signer) => signer.address), shares,
  ];
  const digest = bondSettlementDigest(CHAIN_ID, vault.target, ...args);
  assert.equal(await vault.settlementDigest(...args), digest);
  return { id, terms, args, payees, shares, digest, signOnce: key.signOnce };
}

async function bondState(ctx, row, slashed, withdrawn) {
  const [terms, ...state] = await ctx.vault.getBond(row.id);
  assert.deepEqual(terms.toObject(), row.terms);
  assert.deepEqual(state, [collateral, slashed, slashed > 0n, withdrawn]);
}

async function lockBond(ctx, row) {
  const { token, vault, principal } = ctx;
  const before = await token.balanceOf(principal.address);
  const receipt = await transact(ctx, "lock_bond", vault.connect(principal).lockBond, row.terms);
  assert.equal(event(receipt, vault, "BondLocked").vaultId, row.id);
  assert.equal(await token.balanceOf(principal.address), before - collateral);
  assert.equal(await token.balanceOf(vault.target), collateral);
  await bondState(ctx, row, 0n, false);
}

async function withdraw(ctx, row, slashed) {
  const { vault, principal } = ctx;
  const remainder = collateral - slashed;
  const receipt = await checkPayment(
    ctx, vault, principal, remainder, "bond_withdraw", vault.connect(principal).withdraw, row.id,
  );
  assert.deepEqual([...event(receipt, vault, "BondWithdrawn")], [row.id, row.terms.bondId, remainder]);
  assert.equal(await ctx.token.balanceOf(vault.target), 0n);
  await bondState(ctx, row, slashed, true);
}

async function settleAndCollect(ctx, row) {
  const { vault, token, relay } = ctx;
  const [, evidence, slashed] = row.args;
  const receipt = await transact(
    ctx, "bond_settle_2", vault.connect(relay).settleBond, ...row.args, row.signOnce(row.digest),
  );
  assert.equal(receipt.logs.length, 3);
  assert.deepEqual([...event(receipt, vault, "BondSettled")],
    [row.id, row.terms.bondId, evidence, slashed, collateral - slashed]);
  assert.equal(await token.balanceOf(vault.target), collateral);
  await bondState(ctx, row, slashed, false);
  for (const [i, payee] of row.payees.entries()) {
    const share = row.shares[i];
    assert.equal(receipt.logs[i].fragment.name, "BondShareCredited");
    assert.deepEqual([...receipt.logs[i].args], [row.id, payee.address, share]);
    assert.equal(await vault.claimable(row.id, payee.address), share);
    const claim = await checkPayment(
      ctx, vault, payee, share, "bond_claim", vault.connect(payee).claim, row.id, payee.address,
    );
    assert.deepEqual([...event(claim, vault, "BondShareClaimed")], [row.id, payee.address, share]);
    assert.equal(await vault.claimable(row.id, payee.address), 0n);
  }
  await withdraw(ctx, row, slashed);
}

async function pause(contract, value) {
  await mine(contract.setPaused(value, { gasLimit }));
  assert.equal(await contract.paused(), value);
}

async function qualifyPositions(ctx) {
  const { escrow, vault, depositor, principal } = ctx;
  await fund(ctx, escrow, depositor, 4n * deposit);
  const funded = await escrowFixture(ctx, "escrow");
  await createEscrow(ctx, funded);
  await releaseAndCollect(ctx, funded);
  passed(ctx, "escrow.release", "Settlement credited the beneficiary and left the remainder for a separate refund.");

  const expired = await escrowFixture(ctx, "escrow_expiry");
  await createEscrow(ctx, expired);
  await pause(escrow, true);
  await refuses("EscrowNotExpired", escrow.connect(depositor).refund.staticCall(expired.id));
  await afterDeadline(ctx, expired.terms.deadline);
  await refund(ctx, expired, 0n);
  await pause(escrow, false);
  passed(ctx, "escrow.paused_timeout_refund_exit", "The full deposit was refundable after expiry during pause.");

  await fund(ctx, vault, principal, 4n * collateral);
  const bond = await bondFixture(ctx, "bond");
  await lockBond(ctx, bond);
  await settleAndCollect(ctx, bond);
  passed(ctx, "bond.settlement", "Two beneficiaries claimed separate shares and the principal withdrew the rest.");

  const expiredBond = await bondFixture(ctx, "bond_expiry");
  await lockBond(ctx, expiredBond);
  await pause(vault, true);
  await refuses("BondNotExpired", vault.connect(principal).withdraw.staticCall(expiredBond.id));
  await afterDeadline(ctx, expiredBond.terms.expiresAt);
  await withdraw(ctx, expiredBond, 0n);
  await pause(vault, false);
  passed(ctx, "bond.paused_expiry_principal_exit", "The entire expired bond remained withdrawable while paused.");

  const existingEscrow = await escrowFixture(ctx, "paused_escrow");
  const existingBond = await bondFixture(ctx, "paused_bond");
  await createEscrow(ctx, existingEscrow);
  await lockBond(ctx, existingBond);
  const nextEscrow = await escrowFixture(ctx, "new_escrow");
  const nextBond = await bondFixture(ctx, "new_bond");
  const create = escrow.connect(depositor).createEscrow;
  const lock = vault.connect(principal).lockBond;
  // The callers, balances, allowances and terms alone must allow both operations.
  assert.equal(await create.staticCall(nextEscrow.terms), nextEscrow.id);
  assert.equal(await lock.staticCall(nextBond.terms), nextBond.id);
  await pause(escrow, true);
  await pause(vault, true);
  await refuses("Paused", create.staticCall(nextEscrow.terms));
  await refuses("Paused", lock.staticCall(nextBond.terms));
  await releaseAndCollect(ctx, existingEscrow);
  await settleAndCollect(ctx, existingBond);
  assert.equal(await escrow.paused(), true);
  assert.equal(await vault.paused(), true);
  await pause(escrow, false);
  await pause(vault, false);
  passed(ctx, "deployment.pause_scope", "Pause blocked new funding while both existing positions settled and paid.");
  return nextEscrow;
}

async function checkRefusals(ctx, input, row) {
  const { provider, admin, sequencer, escrow, relay, registry } = ctx;
  for (const kind of ["price_resolver", "escrow", "bond_vault"]) {
    const artifact = input.artifacts[kind];
    const factory = new ethers.ContractFactory(artifact.abi, "0x" + artifact.bytecode, admin);
    const args = kind === "price_resolver" ? [ethers.ZeroAddress, sequencer.target] : [ethers.ZeroAddress];
    const tx = await factory.getDeployTransaction(...args);
    await refuses(kind === "price_resolver" ? "ZeroAddress" : "InvalidTerms",
      provider.call({ ...tx, from: admin.address }));
  }
  passed(ctx, "deployment.constructor_wiring", "All three administrative constructors refused the zero address.");

  // Reuse the previously paused creation request. Only the signing key differs
  // between the negative and positive release calls for this position.
  await createEscrow(ctx, row);
  const other = fixtureKey(ctx, "wrong_escrow", row.terms.releaseKeyIdentifier);
  assert.notEqual(other.terms.releaseKey, row.terms.releaseKey);
  const release = escrow.connect(relay).release;
  await refuses("InvalidSignature", release.staticCall(...row.args, other.signOnce(row.digest)));
  await escrowState(ctx, row, 0n, false, false);
  const valid = await releaseAndCollect(ctx, row);
  passed(ctx, "escrow.wrong_key", "A valid signature under another release key was refused.");
  await refuses("EscrowAlreadySettled", release.staticCall(...valid));
  passed(ctx, "escrow.duplicate", "The settled position refused the original authorization on replay.");

  const empty = [operatorKeyId, 7n, ethers.ZeroHash, 107n];
  await refuses("InvalidAnchor", registry.anchor.staticCall(...empty));
  assert.equal(await registry.anchoredAt(anchorId(...empty)), 0n);
  passed(ctx, "anchor.zero_root", "A zero checkpoint root was refused.");
}

async function qualify(provider, input) {
  assert.equal((await provider.getNetwork()).chainId, BigInt(CHAIN_ID));
  assert.equal((await provider.getBlock(0)).timestamp, GENESIS);
  const ctx = await deployLocal(provider, input);
  passed(ctx, "deployment.runtime_codehashes", "Four deployed runtimes matched their artifacts and package hashes.");
  await qualifyAnchor(ctx);
  await qualifyFeed(ctx);
  const probe = await qualifyPositions(ctx);
  await checkRefusals(ctx, input, probe);

  // Let the build lane observe candidate measurements even when the policy
  // has no approved budget yet. Only a passing policy may produce evidence.
  console.log("local-devnet measurements " + JSON.stringify({ gas_estimates: ctx.gas, lmots: input.lmots }));
  const estimates = budgetEstimates(ctx.gas, ctx.trials);
  checkBudgets(readJson(deploymentPolicyPath), estimates);
  passed(ctx, "deployment.gas_budget", "All measured budgeted operations satisfied the deployment policy.");

  const chain_id = "eip155:" + CHAIN_ID;
  const block = await provider.getBlock("latest");
  const manifest = {
    manifest_id: "chio.web3-deployment.local-devnet.v1",
    network_name: "Ganache Local Devnet",
    chain_id,
    rpc_url: RPC_URL,
    deployed_at: ctx.deployedAt,
    settlement_token_symbol: "mUSDC",
    settlement_token_address: ctx.token.target,
    contracts: ctx.addresses,
    deployed_runtime_codehashes: ctx.codehashes,
    mocks: { eth_usd_feed: ctx.feed.target, sequencer_uptime_feed: ctx.sequencer.target },
  };
  const report = {
    report_id: "chio.web3-contract-qualification.local-devnet.v1",
    status: "pass",
    scope: "local-devnet",
    environment: "local-devnet",
    network_tier: "development",
    note: "Ephemeral local test only. All fixture seeds are public. Times use the simulated chain clock.",
    generated_at: new Date(block.timestamp * 1000).toISOString(),
    chain_id,
    gas_estimates: estimates,
    rpc_gas_estimates: ctx.gas,
    gas_limit_trials: ctx.trials,
    deployed_runtime_codehashes: ctx.codehashes,
    lmots: input.lmots,
    test_release_keys: ctx.keys,
    checks: ctx.checks,
  };
  return { manifest, report };
}

// Stage both files on their destination filesystems before replacing either.
// Restore an earlier replacement if the other rename fails.
function writeEvidence({ manifest, report }) {
  const files = [];
  try {
    for (const [subdir, name, value] of [
      ["deployments", "local-devnet.json", manifest],
      ["reports", "local-devnet-qualification.json", report],
    ]) {
      const dir = path.join(outputRoot, subdir);
      fs.mkdirSync(dir, { recursive: true });
      const target = path.join(dir, name);
      const existing = fs.lstatSync(target, { throwIfNoEntry: false });
      assert.ok(!existing || existing.isFile(), target);
      const stage = fs.mkdtempSync(path.join(dir, ".qualify-"));
      const file = { stage, target, next: path.join(stage, name) };
      files.push(file);
      fs.writeFileSync(file.next, JSON.stringify(value, null, 2) + "\n", { flag: "wx" });
      if (existing) {
        file.previous = path.join(stage, "previous");
        fs.copyFileSync(target, file.previous, fs.constants.COPYFILE_EXCL);
      }
    }
    for (const file of files) {
      fs.renameSync(file.next, file.target);
      file.replaced = true;
    }
  } catch (failure) {
    const errors = [failure];
    for (const file of files.reverse()) {
      if (!file.replaced) continue;
      try {
        if (file.previous) fs.renameSync(file.previous, file.target);
        else fs.unlinkSync(file.target);
      } catch (restoreError) {
        file.keep = true;
        errors.push(restoreError);
      }
    }
    throw new AggregateError(errors, "Could not write local qualification evidence");
  } finally {
    for (const file of files) {
      if (file.keep) continue;
      try {
        fs.rmSync(file.stage, { recursive: true, force: true });
      } catch (cleanupError) {
        console.warn("Could not clean local qualification staging directory", file.stage, cleanupError);
      }
    }
  }
}

async function main() {
  const input = inputs();
  const server = ganache.server({
    logging: { quiet: true },
    chain: {
      chainId: CHAIN_ID, networkId: CHAIN_ID, hardfork: "shanghai", time: new Date(GENESIS * 1000),
    },
    miner: { timestampIncrement: 1 },
    wallet: { accounts },
  });
  await server.listen(PORT, HOST);
  let evidence;
  try {
    // Always run against this Ganache instance. No external RPC or account input.
    const provider = new ObservedProvider(server.provider);
    try {
      evidence = await qualify(provider, input);
    } finally {
      provider.destroy();
    }
  } finally {
    await server.close();
  }
  writeEvidence(evidence);
  console.log("Local-devnet qualification evidence written under", outputRoot);
}

await main();
