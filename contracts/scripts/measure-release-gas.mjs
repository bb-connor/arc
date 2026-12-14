import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";

import { dataSlice, getAddress, id } from "ethers";

import { artifact, deploy, startDevnet } from "../test/support/devnet.mjs";
import { anchorId } from "../test/support/registries.mjs";
import {
  bondSettlementDigest, escrowId, escrowReleaseDigest, releaseKey, signDigest, vaultId,
} from "../test/support/release.mjs";

const runs = 64;
const chainId = 31337n;
const expiry = 4_102_444_800n;
const deposit = 100n;
const released = 37n;
const options = { gasLimit: 5_000_000n }; // Skip estimation. Measure the full mined transaction.

function compilerSettings(name) {
  const { compiler, settings } = JSON.parse(artifact(name).metadata);
  assert.equal(settings.optimizer.enabled, true);
  return {
    compiler: compiler.version.split("+")[0],
    optimizer_runs: settings.optimizer.runs,
    evm_version: settings.evmVersion,
  };
}

// Public devnet fixtures only. Each position has its own q=0 key and signs one digest.
// Operator and offer fields are opaque inputs here. Offer verification belongs off chain.
function position(label) {
  const seed = id(label + "/seed");
  const identifier = dataSlice(id(label + "/identifier"), 0, 16);
  const fields = {
    operatorKeyId: id(label + "/operator"),
    releaseKeyIdentifier: identifier,
    releaseKey: releaseKey(seed, identifier),
    releaseKeyOfferDigest: id(label + "/offer"),
  };
  return { fields, sign: (digest) => signDigest(seed, identifier, digest) };
}

function payee(label) {
  return getAddress(dataSlice(id(label), 12));
}

async function mined(pending) {
  const receipt = await (await pending).wait();
  assert.equal(receipt.status, 1);
  return receipt;
}

async function measure(samples, pending, event, positionId, beneficiaries) {
  const receipt = await mined(pending);
  const logs = receipt.logs.filter((log) => log.address === receipt.to);
  const last = logs.at(-1);
  assert.equal(last.fragment.name, event);
  assert.equal(last.args[0], positionId);
  if (beneficiaries) {
    // Settlement emits only credits followed by the settlement event, with no token transfers.
    assert.equal(receipt.logs.length, beneficiaries.length + 1);
    assert.equal(logs.length, receipt.logs.length);
    beneficiaries.forEach((beneficiary, i) => {
      assert.equal(logs[i].fragment.name, "BondShareCredited");
      assert.deepEqual([...logs[i].args], [positionId, beneficiary, 1n]);
    });
  }
  recordGas(samples, receipt);
}

function recordGas(samples, receipt) {
  const gas = Number(receipt.gasUsed);
  assert.ok(Number.isSafeInteger(gas) && gas > 0);
  samples.push(gas);
}

async function measureEscrow(gas, escrow, token, owner, i) {
  const label = "chio/release-gas/escrow/" + i;
  const { fields, sign } = position(label);
  const beneficiary = payee(label + "/payee");
  const terms = {
    capabilityId: id(label), depositor: owner, beneficiary, token: token.target,
    maxAmount: deposit, deadline: expiry, ...fields,
  };
  const key = escrowId(chainId, escrow.target, terms);
  assert.equal(await escrow.deriveEscrowId(terms), key);
  await measure(gas.createEscrow, escrow.createEscrow(terms, options), "EscrowCreated", key);

  const args = [key, id(label + "/receipt"), released];
  const digest = escrowReleaseDigest(chainId, escrow.target, ...args);
  assert.equal(await escrow.releaseDigest(...args), digest);
  await measure(gas.release, escrow.release(...args, sign(digest), options), "EscrowSettled", key, []);
  await measure(gas.escrowClaim, escrow.claim(key, options), "EscrowClaimed", key);
  assert.equal(await token.balanceOf(beneficiary), released);
  await measure(gas.refund, escrow.refund(key, options), "EscrowRefunded", key);
  assert.equal(await token.balanceOf(escrow.target), 0n);
}

async function measureBond(gas, vault, token, owner, i, count) {
  const label = "chio/release-gas/bond/" + count + "/" + i;
  const { fields, sign } = position(label);
  const terms = {
    bondId: id(label), facilityId: id(label + "/facility"), principal: owner, token: token.target,
    collateralAmount: deposit, reserveRequirementAmount: 10n, expiresAt: expiry,
    reserveRequirementRatioBps: 1_000, ...fields,
  };
  const key = vaultId(chainId, vault.target, terms);
  assert.equal(await vault.deriveVaultId(terms), key);
  const lock = vault.lockBond(terms, options);
  if (count === 1) await measure(gas.lockBond, lock, "BondLocked", key);
  else await mined(lock);

  const beneficiaries = Array.from({ length: count }, (_, j) => payee(label + "/payee/" + j));
  assert.equal(new Set(beneficiaries).size, count);
  const args = [key, id(label + "/evidence"), BigInt(count), beneficiaries, Array(count).fill(1n)];
  const digest = bondSettlementDigest(chainId, vault.target, ...args);
  assert.equal(await vault.settlementDigest(...args), digest);
  await measure(
    gas["settleBond" + count], vault.settleBond(...args, sign(digest), options),
    "BondSettled", key, beneficiaries,
  );
  for (const beneficiary of beneficiaries) {
    assert.equal(await vault.claimable(key, beneficiary), 1n);
  }
  if (count === 1) {
    const [beneficiary] = beneficiaries;
    await measure(gas.bondClaim, vault.claim(key, beneficiary, options), "BondShareClaimed", key);
    assert.equal(await token.balanceOf(beneficiary), 1n);
    await measure(gas.withdraw, vault.withdraw(key, options), "BondWithdrawn", key);
    assert.equal(await token.balanceOf(vault.target), 0n);
  }
}

async function measureAnchor(gas, registry, provider, i) {
  const label = "chio/release-gas/anchor/" + i;
  const args = [id(label + "/operator"), BigInt(i), id(label + "/root"), BigInt(i + 1)];
  const key = anchorId(...args);
  assert.equal(await registry.anchorId(...args), key);
  assert.equal(await registry.anchoredAt(key), 0n);
  const first = await mined(registry.anchor(...args, options));
  const time = BigInt((await provider.getBlock(first.blockNumber)).timestamp);
  assert.ok(time > 0n);
  assert.equal(first.logs.length, 1);
  const [log] = first.logs;
  assert.equal(log.address, registry.target);
  assert.equal(log.fragment.name, "Anchored");
  assert.deepEqual([...log.args], [key, ...args, time]);
  assert.equal(await registry.anchoredAt(key), time);
  recordGas(gas.anchorFirst, first);

  const repeat = await mined(registry.anchor(...args, options));
  assert.equal(repeat.logs.length, 0);
  assert.equal(await registry.anchoredAt(key), time);
  recordGas(gas.anchorRepeat, repeat);
}

function stats(samples) {
  assert.equal(samples.length, runs);
  const mean = samples.reduce((sum, value) => sum + value, 0) / runs;
  return { min: Math.min(...samples), mean, max: Math.max(...samples) };
}

async function run() {
  const settings = compilerSettings("ChioEscrow");
  assert.deepEqual(settings, { compiler: "0.8.30", optimizer_runs: 200, evm_version: "paris" });
  assert.deepEqual(compilerSettings("ChioBondVault"), settings);
  assert.deepEqual(compilerSettings("ChioAnchorRegistry"), settings);
  const gas = {
    createEscrow: [], release: [], escrowClaim: [], refund: [], lockBond: [],
    settleBond0: [], settleBond1: [], settleBond16: [], bondClaim: [], withdraw: [],
    anchorFirst: [], anchorRepeat: [],
  };
  const { provider, wallets, stop } = await startDevnet();
  try {
    assert.equal((await provider.getNetwork()).chainId, chainId);
    const [wallet] = wallets;
    const owner = await wallet.getAddress();
    const token = await deploy("mocks/MockERC20", wallet, ["Gas fixture", "GAS", 6]);
    const escrow = await deploy("ChioEscrow", wallet, [owner]);
    const vault = await deploy("ChioBondVault", wallet, [owner]);
    const funding = 4n * BigInt(runs) * deposit;
    await mined(token.mint(owner, funding));
    for (const contract of [escrow, vault]) {
      await mined(contract.setTokenAllowed(token.target, true));
      await mined(token.approve(contract.target, funding));
    }

    // Measure locks and both pulls with one payee, draining the vault before each measured lock.
    for (let i = 0; i < runs; i++) {
      await measureEscrow(gas, escrow, token, owner, i);
      await measureBond(gas, vault, token, owner, i, 1);
    }
    for (const count of [0, 16]) {
      for (let i = 0; i < runs; i++) await measureBond(gas, vault, token, owner, i, count);
    }
    // Both full pull cycles must return their remainders. The two extra locks stay funded.
    assert.equal(await token.balanceOf(owner), (2n * deposit - released - 1n) * BigInt(runs));

    const registry = await deploy("ChioAnchorRegistry", wallet);
    for (let i = 0; i < runs; i++) await measureAnchor(gas, registry, provider, i);
    const report = { schema: "chio.release-gas.v1", ...settings, runs };
    for (const [name, samples] of Object.entries(gas)) report[name] = stats(samples);
    return report;
  } finally {
    await stop();
  }
}

const report = await run();
const directory = new URL("../reports/", import.meta.url);
mkdirSync(directory, { recursive: true });
writeFileSync(new URL("release-gas.json", directory), JSON.stringify(report, null, 2) + "\n");
console.log("release-gas: " + JSON.stringify(report));
if (report.release.max > 500_000 || report.settleBond16.max > 1_200_000) process.exitCode = 1;
