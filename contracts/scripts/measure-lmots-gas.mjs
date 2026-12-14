import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";

import { getBytes } from "ethers";

import { artifact, deploy, startDevnet } from "../test/support/devnet.mjs";
import { candidate, chainHashes, sample, worstCase } from "../test/support/lmots-reference.mjs";
import { checkChio, checkRfc, loadVectors } from "../test/support/vectors.mjs";

const harness = "mocks/ChioLmotsHarness";
const baseGas = 21_000;
const cases = 256;
const caseLimit = 400_000;
const boundLimit = 600_000;

function compilerSettings() {
  const { compiler, settings } = JSON.parse(artifact(harness).metadata);
  assert.equal(settings.optimizer.enabled, true);
  const actual = {
    compiler: compiler.version.split("+")[0],
    optimizer_runs: settings.optimizer.runs,
    evm_version: settings.evmVersion,
  };
  assert.deepEqual(actual, { compiler: "0.8.30", optimizer_runs: 200, evm_version: "paris" });
  return actual;
}

async function record(contract, method, args) {
  // Use a fixed ceiling to avoid estimating. Cost always comes from a mined receipt.
  const transaction = await contract[method](...args, { gasLimit: 5_000_000n });
  const receipt = await transaction.wait();
  assert.equal(receipt.status, 1);
  assert.equal(receipt.logs.length, 1);
  const [log] = receipt.logs;
  assert.equal(log.address, await contract.getAddress());
  assert.equal(log.fragment?.name, "Verified");
  assert.equal(log.args[0], true);
  assert.equal(await contract.lastResult(), true);

  const gas_used = Number(receipt.gasUsed);
  const calldata_gas = getBytes(transaction.data).reduce(
    (cost, byte) => cost + (byte === 0 ? 4 : 16), 0,
  );
  const execution_gas = gas_used - baseGas - calldata_gas;
  assert.ok(Number.isSafeInteger(execution_gas) && execution_gas > 0);
  return { gas_used, calldata_gas, execution_gas };
}

async function measure(library, reference, row) {
  const { identifier, q, k, message, signature } = row;
  assert.deepEqual(candidate(identifier, q, message, signature), k);
  const args = [identifier, q, k, message, signature];
  const optimized = await record(library, "verifyAndRecord", args);
  const baseline = await record(reference, "verifyReferenceAndRecord", args);
  return {
    chain_hashes: chainHashes(row),
    ...optimized,
    reference_contract_gas_used: baseline.gas_used,
  };
}

function mean(values) {
  return values.reduce((sum, value) => sum + value, 0) / values.length;
}

function stats(rows, field) {
  const values = rows.map((row) => row[field]);
  return { min: Math.min(...values), mean: mean(values), max: Math.max(...values) };
}

// Ordinary least squares, with the intercept accounting for fixed execution work.
function fit(rows) {
  const x = stats(rows, "chain_hashes").mean;
  const y = stats(rows, "execution_gas").mean;
  let covariance = 0;
  let variance = 0;
  for (const row of rows) {
    const dx = row.chain_hashes - x;
    covariance += dx * (row.execution_gas - y);
    variance += dx * dx;
  }
  assert.ok(variance > 0);
  const slope = covariance / variance;
  assert.ok(Number.isFinite(slope) && slope > 0);
  return { slope, intercept: y - slope * x };
}

async function run() {
  const settings = compilerSettings();
  const vectors = loadVectors();
  checkRfc(vectors[0]);
  vectors.slice(1).forEach(checkChio);
  const selected = worstCase();
  const { wallets, stop } = await startDevnet();
  try {
    // Two fresh deployments give the methods identical storage transitions.
    const library = await deploy(harness, wallets[0]);
    const reference = await deploy(harness, wallets[0]);
    const primary = [];
    for (let i = 0; i < cases; i++) {
      primary.push(await measure(library, reference, sample("gas", i)));
    }
    const committed = [];
    for (const vector of vectors) {
      committed.push(await measure(library, reference, vector));
    }
    const search = await measure(library, reference, selected);

    // Keep the fixed population for the fit and report. The calldata maximum
    // and the individual transaction ceiling also cover all extra receipts.
    console.error("lmots-gas-vectors: " + JSON.stringify(committed));
    console.error("lmots-gas-search: " + JSON.stringify({
      candidates: 100_000,
      message: selected.message.toString("hex"),
      ...search,
    }));
    const all = [...primary, ...committed, search];
    if (all.some((row) => row.gas_used > caseLimit)) process.exitCode = 1;
    const { slope, intercept } = fit(primary);
    const maxCalldata = stats(all, "calldata_gas").max;
    const bound = Math.ceil(intercept + slope * 1005 + baseGas + maxCalldata);
    return {
      schema: "chio.lms.lmots-gas.v1",
      ...settings,
      cases: primary.length,
      gas_used: stats(primary, "gas_used"),
      execution_gas: stats(primary, "execution_gas"),
      calldata_gas: stats(primary, "calldata_gas"),
      per_chain_hash_gas: slope,
      worst_case_bound_gas_used: bound,
      reference_contract_gas_used_mean: stats(primary, "reference_contract_gas_used").mean,
    };
  } finally {
    await stop();
  }
}

const report = await run();
const directory = new URL("../reports/", import.meta.url);
mkdirSync(directory, { recursive: true });
writeFileSync(new URL("lmots-gas.json", directory), JSON.stringify(report, null, 2) + "\n");
const { gas_used, worst_case_bound_gas_used: bound, per_chain_hash_gas: slope } = report;
console.log(
  "lmots-gas: mean=" + gas_used.mean + " max=" + gas_used.max + " bound=" + bound + " per_hash=" + slope,
);
if (bound > boundLimit) process.exitCode = 1;
