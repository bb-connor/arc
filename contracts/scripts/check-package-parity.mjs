import { readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const artifactByKind = {
  anchor_registry: "contracts/artifacts/ChioAnchorRegistry.json",
  escrow: "contracts/artifacts/ChioEscrow.json",
  bond_vault: "contracts/artifacts/ChioBondVault.json",
  price_resolver: "contracts/artifacts/ChioPriceResolver.json",
};

const gasChecks = {
  anchor_first: "anchor",
  register_feed: "registerFeed",
  price_read: "getPrice",
  create_escrow: "createEscrow",
  escrow_release: "escrowRelease",
  escrow_claim: "escrowClaim",
  escrow_refund: "escrowRefund",
  lock_bond: "lockBond",
  bond_settle_2: "bondSettle",
  bond_claim: "bondClaim",
  bond_withdraw: "bondWithdraw",
};

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function readJson(path) {
  const value = JSON.parse(readFileSync(path, "utf8"));
  if (!isRecord(value)) {
    throw new Error(`expected a JSON object in ${path}`);
  }
  return value;
}

function sameHash(left, right) {
  return typeof left === "string" && /^0x[0-9a-fA-F]{64}$/.test(left) &&
    typeof right === "string" && left.toLowerCase() === right.toLowerCase();
}

function checkContracts(pkg, qualification, artifactRoot) {
  if (pkg.schema !== "chio.web3-contract-package.v1" ||
      pkg.package_id !== "chio.official-web3-contracts" ||
      pkg.version !== "0.2.0" || pkg.chio_contract_version !== "3.0" ||
      !Array.isArray(pkg.contracts)) {
    throw new Error("invalid contract package identity, version or contracts");
  }

  const ids = new Set();
  const runtime = qualification.deployed_runtime_codehashes;
  for (const contract of pkg.contracts) {
    const kind = contract?.kind;
    if (typeof kind !== "string" || !Object.hasOwn(artifactByKind, kind)) {
      throw new Error(`unknown contract package kind ${kind}`);
    }
    const artifactPath = artifactByKind[kind];
    const name = basename(artifactPath, ".json");
    const id = `chio.${kind.replaceAll("_", "-")}`;
    if (ids.has(id)) {
      throw new Error(`duplicate contract package kind ${kind}`);
    }
    ids.add(id);
    if (contract.contract_id !== id || contract.interface_name !== `I${name}` ||
        contract.abi_reference !== `contracts/artifacts/interfaces/I${name}.json` ||
        contract.implementation_reference !== `contracts/src/${name}.sol` ||
        contract.immutable !== true) {
      throw new Error(`invalid contract package entry for ${kind}`);
    }

    const artifact = readJson(join(artifactRoot, basename(artifactPath)));
    if (!sameHash(contract.creation_bytecode_hash, artifact.creationBytecodeHash)) {
      throw new Error(`${id} creation_bytecode_hash does not match ${artifactPath}`);
    }
    if (!sameHash(contract.deployed_runtime_codehash, artifact.deployedRuntimeCodehash)) {
      throw new Error(`${id} deployed_runtime_codehash does not match ${artifactPath}`);
    }

    const record = runtime?.[kind];
    if (!isRecord(record)) {
      throw new Error(`local-devnet qualification is missing runtime codehash record for ${id}`);
    }
    if (!sameHash(record.immutable_normalized_runtime_codehash, contract.deployed_runtime_codehash)) {
      throw new Error(`local-devnet qualification runtime codehash for ${id} is stale`);
    }
    if (!sameHash(record.package_runtime_codehash, contract.deployed_runtime_codehash)) {
      throw new Error(`local-devnet qualification package codehash for ${id} is stale`);
    }
  }

  if (ids.size !== Object.keys(artifactByKind).length) {
    throw new Error("contract package is missing a required contract");
  }
  if (!isRecord(runtime) || Object.keys(runtime).length !== ids.size) {
    throw new Error("unexpected contract in local-devnet qualification runtime codehashes");
  }
  const bindings = pkg.bindings?.[0]?.contract_ids;
  if (!Array.isArray(pkg.bindings) || !Array.isArray(bindings) || bindings.length !== ids.size ||
      new Set(bindings).size !== ids.size || bindings.some((id) => !ids.has(id))) {
    throw new Error("contract package bindings do not match the contract ids");
  }
}

function readEstimate(estimates, key, field = "gas_estimates") {
  const raw = estimates?.[key];
  if (typeof raw !== "string" || !/^[1-9][0-9]*$/.test(raw) || !Number.isSafeInteger(Number(raw))) {
    throw new Error(`local-devnet ${field}.${key} is missing or invalid`);
  }
  return BigInt(raw);
}

// These five calls belong to the fixed local qualification scenario. The
// sixteen-share benchmark has an independent ceiling in measure-release-gas.
const measuredCalls = [
  "escrow_release", "bond_settle_2", "escrow_release", "bond_settle_2", "escrow_release",
];
export const limitStep = 4_000n;
export const trialCeilings = Object.freeze({ escrow_release: 400_000n, bond_settle_2: 960_000n });

function trialError(why) {
  throw new Error("invalid local-devnet gas limit evidence: " + why);
}

// Keep all RPC estimates. For each signed operation take the highest limit
// demonstrated by a mined transaction in the local two-beneficiary scenario.
export function budgetEstimates(raw, trials) {
  const keys = [...Object.keys(gasChecks), "anchor_repeat"];
  if (!isRecord(raw) || Object.keys(raw).length !== keys.length ||
      keys.some((key) => !Object.hasOwn(raw, key))) trialError("RPC estimate inventory");
  for (const key of keys) readEstimate(raw, key, "rpc_gas_estimates");
  if (!Array.isArray(trials) || trials.length !== measuredCalls.length) trialError("call count");
  const topEstimate = { escrow_release: 0n, bond_settle_2: 0n };
  const topLimit = { ...topEstimate };
  const seen = new Set();
  let lastBlock = 0;
  for (const [index, name] of measuredCalls.entries()) {
    const row = trials[index];
    if (!isRecord(row) || row.name !== name) trialError("call order");
    if (!Number.isSafeInteger(row.block) || row.block <= lastBlock ||
        row.parent_block !== row.block - 1 || row.status !== 1) trialError("mined transaction");
    lastBlock = row.block;
    for (const field of ["tx", "parent_hash", "block_hash", "calldata_hash"]) {
      const hash = row[field];
      if (typeof hash !== "string" || !/^0x[0-9a-f]{64}$/.test(hash) || /^0x0+$/.test(hash) ||
          seen.has(hash)) trialError(field);
      seen.add(hash);
    }
    const field = `gas_limit_trials[${index}]`;
    const limit = readEstimate(row, "gas_limit", field);
    const used = readEstimate(row, "gas_used", field);
    const estimate = readEstimate(row, "rpc_estimate", field);
    if (row.step !== limitStep.toString() || !Number.isSafeInteger(row.lower_out_of_gas) ||
        row.lower_out_of_gas < 0 || limit > trialCeilings[name] || used > limit ||
        row.first_success !== row.gas_limit ||
        (BigInt(row.lower_out_of_gas) + 1n) * limitStep !== limit) trialError("grid");
    if (limit > topLimit[name]) topLimit[name] = limit;
    if (estimate > topEstimate[name]) topEstimate[name] = estimate;
  }
  const basis = { ...raw };
  for (const [name, limit] of Object.entries(topLimit)) {
    if (topEstimate[name].toString() !== raw[name]) trialError("RPC maximum for " + name);
    basis[name] = limit.toString();
  }
  return basis;
}

// The measurement run and the parity check share one budget calculation.
export function checkBudgets(policy, estimates) {
  if (policy?.policyId !== "chio.web3-deployment-promotion.v1") {
    throw new Error("invalid deployment policy identity");
  }
  const budgets = policy.gasBudgets;
  if (!isRecord(budgets) || !isRecord(estimates)) {
    throw new Error("missing deployment policy gasBudgets or qualification gas_estimates");
  }
  const used = new Set();
  for (const [estimateKey, budgetKey] of Object.entries(gasChecks)) {
    if (used.has(budgetKey)) {
      throw new Error(`deployment policy gasBudgets.${budgetKey} is used more than once`);
    }
    used.add(budgetKey);
    const estimate = readEstimate(estimates, estimateKey);
    const budget = budgets?.[budgetKey];
    if (!Number.isSafeInteger(budget) || budget <= 0) {
      throw new Error(`deployment policy gasBudgets.${budgetKey} is missing or invalid`);
    }
    if (estimate > BigInt(budget)) {
      throw new Error(`gas budget exceeded for ${estimateKey}: ${estimate} > ${budgetKey} ${budget}`);
    }
    // Round 125% of the estimate up to a multiple of 5,000 in integer arithmetic.
    const expected = ((estimate + 3_999n) / 4_000n) * 5_000n;
    if (BigInt(budget) !== expected) {
      throw new Error(`deployment policy gasBudgets.${budgetKey} must be ${expected} for ${estimateKey}`);
    }
  }
  for (const [key, limit] of [["escrowRelease", 500_000], ["bondSettle", 1_200_000]]) {
    if (budgets[key] > limit) {
      throw new Error(`deployment policy gasBudgets.${key} exceeds release gas limit ${limit}`);
    }
  }
  for (const key of Object.keys(budgets)) {
    if (!used.has(key)) {
      throw new Error(`unused deployment policy gasBudgets.${key}`);
    }
  }

  // Only the first write sets the anchor budget. Both estimates are required.
  readEstimate(estimates, "anchor_repeat");
  for (const key of Object.keys(estimates)) {
    if (key !== "anchor_repeat" && !Object.hasOwn(gasChecks, key)) {
      throw new Error(`unexpected local-devnet gas_estimates.${key}`);
    }
  }
}

export function measuredVerificationGas(gasReport) {
  const max = gasReport.gas_used?.max;
  if (gasReport.schema !== "chio.lms.lmots-gas.v1" || !Number.isSafeInteger(max) || max <= 0) {
    throw new Error("invalid lmots-gas report or gas_used.max");
  }
  if (gasReport.compiler !== "0.8.30" || gasReport.optimizer_runs !== 200 ||
      gasReport.evm_version !== "paris" || gasReport.cases !== 256) {
    throw new Error("unexpected lmots-gas compiler settings or population");
  }
  const bound = gasReport.worst_case_bound_gas_used;
  if (max > 400_000 || !Number.isSafeInteger(bound) || bound <= 0 || bound > 600_000) {
    throw new Error("lmots-gas measured maximum or fitted bound outside the limits");
  }
  return max;
}

function checkLmots(lmots, gasReport) {
  if (lmots?.typecode !== 3 || lmots.signature_bytes !== 2180) {
    throw new Error("local-devnet lmots parameters are missing or invalid");
  }
  if (lmots.verify_gas !== measuredVerificationGas(gasReport)) {
    throw new Error("local-devnet lmots.verify_gas does not match lmots-gas.json gas_used.max");
  }
}

// artifactRoot is the directory containing the compiled production artifacts.
export function checkParity({ packagePath, policyPath, qualificationPath, lmotsGasPath, artifactRoot }) {
  const pkg = readJson(packagePath);
  const policy = readJson(policyPath);
  const qualification = readJson(qualificationPath);
  if (qualification.report_id !== "chio.web3-contract-qualification.local-devnet.v1" ||
      qualification.status !== "pass" || qualification.environment !== "local-devnet" ||
      qualification.chain_id !== "eip155:31337") {
    throw new Error("expected a passing local-devnet qualification report");
  }
  checkContracts(pkg, qualification, artifactRoot);
  checkBudgets(policy, qualification.gas_estimates);
  const basis = budgetEstimates(qualification.rpc_gas_estimates, qualification.gas_limit_trials);
  for (const [key, amount] of Object.entries(basis)) {
    if (qualification.gas_estimates[key] !== amount) trialError("budget basis for " + key);
  }
  checkLmots(qualification.lmots, readJson(lmotsGasPath));
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const root = fileURLToPath(new URL("../../", import.meta.url));
  try {
    if (process.argv.length !== 2) throw new Error("check-package-parity.mjs takes no arguments");
    checkParity({
      packagePath: join(root, "docs/standards/CHIO_WEB3_CONTRACT_PACKAGE.json"),
      policyPath: join(root, "docs/standards/CHIO_WEB3_DEPLOYMENT_POLICY.json"),
      qualificationPath: join(root, "contracts/reports/local-devnet-qualification.json"),
      lmotsGasPath: join(root, "contracts/reports/lmots-gas.json"),
      artifactRoot: join(root, "contracts/artifacts"),
    });
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
