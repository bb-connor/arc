import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ethers } from "ethers";

import { candidate } from "../test/support/lmots-reference.mjs";
import { anchorId } from "../test/support/registries.mjs";
import {
  bondSettlementDigest, escrowId, escrowReleaseDigest, vaultId,
} from "../test/support/release.mjs";

const contractsDir = fileURLToPath(new URL("../", import.meta.url));
const repoRoot = path.resolve(contractsDir, "..");
const rollout = path.join(repoRoot, "target", "web3-live-rollout", "base-sepolia");
const BASE_SEPOLIA_CHAIN_ID = 84532n;
const CHAIN = "eip155:84532";
const BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const CONTRACTS = {
  "chio.anchor-registry": "ChioAnchorRegistry",
  "chio.price-resolver": "ChioPriceResolver",
  "chio.escrow": "ChioEscrow",
  "chio.bond-vault": "ChioBondVault",
};
const ERC20_ABI = [
  "function decimals() view returns (uint8)",
  "function balanceOf(address account) view returns (uint256)",
  "function allowance(address owner, address spender) view returns (uint256)",
  "function approve(address spender, uint256 amount) returns (bool)",
];
const PRICES = { ETH: 3000n, BTC: 65000n, USDC: 1n, LINK: 15n };
const DEPOSIT = 200_000n;
const TIMEOUT_DEPOSIT = 100_000n;
const RELEASE = 75_000n;
const SHARES = [50_000n, 25_000n];

function parseArgs(argv) {
  const args = Object.create(null);
  const flags = new Set([
    "rpc-url", "deployer-key", "deployment", "dependencies", "output",
    "smoke-input", "smoke-input-sha256", "confirm-dedicated-pause",
  ]);
  for (let i = 2; i < argv.length; i += 1) {
    const key = argv[i].slice(2);
    assert.ok(argv[i].startsWith("--") && flags.delete(key), "unknown or duplicate smoke option");
    if (key === "confirm-dedicated-pause") {
      args[key] = true;
    } else {
      const value = argv[++i];
      assert.ok(value && !value.startsWith("--"), "missing value for --" + key);
      args[key] = value;
    }
  }
  assert.ok(args["confirm-dedicated-pause"], "requires explicit --confirm-dedicated-pause");
  assert.ok(args["smoke-input"] && args["smoke-input-sha256"], "missing pinned test fixture");
  return args;
}

function relative(file) {
  return path.relative(repoRoot, file).replaceAll(path.sep, "/");
}

function json(value) {
  return JSON.stringify(value, (_, item) => typeof item === "bigint" ? item.toString() : item, 2);
}

function readPinned(file, expected) {
  assert.match(expected, /^[0-9a-f]{64}$/);
  const bytes = fs.readFileSync(file);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), expected, "unrecognized smoke input");
  return JSON.parse(ethers.toUtf8String(bytes));
}

function fields(value, names) {
  assert.ok(value && typeof value === "object" && !Array.isArray(value), "expected object");
  assert.deepEqual(Object.keys(value).sort(), names.split(" ").sort());
}

function nonzero(hex, width = 32) {
  assert.ok(ethers.isHexString(hex, width) && BigInt(hex) !== 0n, "missing commitment");
  return hex.toLowerCase();
}

function address(value) {
  nonzero(value, 20);
  return ethers.getAddress(value);
}

function integer(value, bits = 256) {
  assert.match(value, /^(0|[1-9][0-9]{0,77})$/);
  const n = BigInt(value);
  assert.ok(n < (1n << BigInt(bits)), "integer exceeds field width");
  return n;
}

function checkSignature(terms, digest, signature) {
  assert.ok(ethers.isHexString(signature, 2180), "missing LM-OTS authorization");
  const key = candidate(
    ethers.getBytes(terms.releaseKeyIdentifier), 0, ethers.getBytes(digest), ethers.getBytes(signature),
  );
  assert.ok(key && ethers.hexlify(key) === terms.releaseKey, "wrong one-time signature or inputs");
}

// The separate digest comes from the dedicated test custodian after verifying
// the original consent, checkpoint, four signed offers and two authorized
// outcomes. It must never be derived from the file by this smoke driver.
// Only public commitments and pre-signed actions belong in this input.
function readRun(args) {
  const fixturePath = path.resolve(repoRoot, args["smoke-input"]);
  const deploymentPath = path.resolve(repoRoot, args.deployment ?? path.join(rollout, "promotion/deployment.json"));
  const dependenciesPath = path.resolve(repoRoot, args.dependencies ?? path.join(rollout, "dependencies/dependencies.json"));
  const output = path.resolve(repoRoot, args.output ?? path.join(rollout, "base-sepolia-smoke.json"));
  assert.ok(![fixturePath, deploymentPath, dependenciesPath].includes(output), "output overlaps an input");
  const pin = args["smoke-input-sha256"];
  const f = readPinned(fixturePath, pin);
  fields(f, "fixture_id chain_id deployment_id deployment_sha256 dependencies_sha256 contracts token " +
    "consent checkpoint escrow refund bond expiry");
  assert.equal(f.fixture_id, "chio.web3-base-sepolia-smoke-input.v1");
  assert.equal(f.chain_id, CHAIN);
  assert.equal(f.deployment_id, "chio.web3-reviewed-rollout.base-sepolia.v1");
  assert.equal(address(f.token), BASE_SEPOLIA_USDC);
  fields(f.consent, "dedicated_pause_and_restore actor second_beneficiary valid_until");
  assert.equal(f.consent.dedicated_pause_and_restore, true);
  const actor = address(f.consent.actor);
  const second = address(f.consent.second_beneficiary);
  const validUntil = integer(f.consent.valid_until, 64);
  const deployment = readPinned(deploymentPath, f.deployment_sha256);
  const dependencies = readPinned(dependenciesPath, f.dependencies_sha256);
  assert.equal(deployment.environment, "base-sepolia");
  assert.equal(deployment.chain_id, CHAIN);
  assert.equal(deployment.deployment_id, f.deployment_id);
  assert.equal(deployment.settlement_token.symbol, "USDC");
  assert.equal(address(deployment.settlement_token.address), BASE_SEPOLIA_USDC);
  assert.equal(dependencies.report_id, "chio.web3-base-sepolia-dependencies.v1");
  assert.equal(dependencies.chain_id, CHAIN);
  assert.equal(address(dependencies.role_address), actor);
  const ids = Object.keys(CONTRACTS).join(" ");
  fields(f.contracts, ids);
  fields(deployment.deployed_contract_addresses, ids);
  fields(deployment.planned_contract_addresses, ids);
  fields(deployment.deployed_runtime_codehashes, ids);
  const addresses = {};
  for (const id of Object.keys(CONTRACTS)) {
    addresses[id] = address(f.contracts[id]);
    assert.equal(address(deployment.deployed_contract_addresses[id]), addresses[id]);
    assert.equal(address(deployment.planned_contract_addresses[id]), addresses[id]);
  }
  const parties = [actor, second, BASE_SEPOLIA_USDC, ...Object.values(addresses)];
  assert.equal(new Set(parties).size, parties.length, "duplicate participant or contract");
  fields(f.checkpoint, "operatorKeyId checkpointSeq merkleRoot treeSize");
  const checkpoint = [
    nonzero(f.checkpoint.operatorKeyId), integer(f.checkpoint.checkpointSeq, 64),
    nonzero(f.checkpoint.merkleRoot), integer(f.checkpoint.treeSize, 64),
  ];
  assert.ok(checkpoint[3] > 0n);
  const cases = outcomes(f, addresses, actor, second);
  return {
    actor, second, validUntil, checkpoint, cases, addresses, deployment, dependencies,
    deploymentPath, output, pin,
  };
}

function outcomes(f, addresses, actor, second) {
  const oneTime = "operatorKeyId releaseKeyIdentifier releaseKey releaseKeyOfferDigest";
  const escrowFields = "capabilityId depositor beneficiary token maxAmount deadline " + oneTime;
  const bondFields = "bondId facilityId principal token collateralAmount reserveRequirementAmount " +
    "expiresAt reserveRequirementRatioBps " + oneTime;
  const escrow = addresses["chio.escrow"];
  const vault = addresses["chio.bond-vault"];

  function funding(input, bond, amount) {
    fields(input, bond ? bondFields : escrowFields);
    const terms = {
      ...input,
      token: address(input.token),
      operatorKeyId: nonzero(input.operatorKeyId),
      releaseKeyIdentifier: nonzero(input.releaseKeyIdentifier, 16),
      releaseKey: nonzero(input.releaseKey),
      releaseKeyOfferDigest: nonzero(input.releaseKeyOfferDigest),
    };
    assert.equal(terms.token, BASE_SEPOLIA_USDC);
    if (bond) {
      terms.bondId = nonzero(input.bondId);
      terms.facilityId = nonzero(input.facilityId);
      terms.principal = address(input.principal);
      assert.equal(terms.principal, actor);
      terms.collateralAmount = integer(input.collateralAmount);
      assert.equal(terms.collateralAmount, amount);
      terms.reserveRequirementAmount = integer(input.reserveRequirementAmount);
      terms.reserveRequirementRatioBps = integer(input.reserveRequirementRatioBps, 16);
      terms.expiresAt = integer(input.expiresAt, 64);
      return { terms, id: vaultId(BASE_SEPOLIA_CHAIN_ID, vault, terms), deadline: terms.expiresAt };
    }
    terms.capabilityId = nonzero(input.capabilityId);
    terms.depositor = address(input.depositor);
    terms.beneficiary = address(input.beneficiary);
    assert.equal(terms.depositor, actor);
    assert.equal(terms.beneficiary, actor);
    terms.maxAmount = integer(input.maxAmount);
    assert.equal(terms.maxAmount, amount);
    terms.deadline = integer(input.deadline, 64);
    return { terms, id: escrowId(BASE_SEPOLIA_CHAIN_ID, escrow, terms), deadline: terms.deadline };
  }

  fields(f.escrow, "terms receiptHash amount signature");
  fields(f.bond, "terms evidenceHash slashAmount beneficiaries shares signature");
  const primary = funding(f.escrow.terms, false, DEPOSIT);
  const refund = funding(f.refund, false, TIMEOUT_DEPOSIT);
  const bond = funding(f.bond.terms, true, DEPOSIT);
  const expiry = funding(f.expiry, true, TIMEOUT_DEPOSIT);
  for (const field of ["releaseKeyIdentifier", "releaseKey", "releaseKeyOfferDigest"]) {
    const values = [primary, refund, bond, expiry].map(({ terms }) => terms[field]);
    assert.equal(new Set(values).size, values.length, "reused one-time " + field);
  }
  const receipt = nonzero(f.escrow.receiptHash);
  const evidence = nonzero(f.bond.evidenceHash);
  assert.notEqual(receipt, evidence);
  assert.equal(integer(f.escrow.amount), RELEASE);
  assert.equal(integer(f.bond.slashAmount), RELEASE);
  assert.deepEqual(f.bond.beneficiaries.map(address), [actor, second]);
  assert.deepEqual(f.bond.shares.map((share) => integer(share)), SHARES);
  primary.action = [primary.id, receipt, RELEASE];
  bond.action = [bond.id, evidence, RELEASE, [actor, second], SHARES];
  primary.digest = escrowReleaseDigest(BASE_SEPOLIA_CHAIN_ID, escrow, ...primary.action);
  bond.digest = bondSettlementDigest(BASE_SEPOLIA_CHAIN_ID, vault, ...bond.action);
  checkSignature(primary.terms, primary.digest, f.escrow.signature);
  checkSignature(bond.terms, bond.digest, f.bond.signature);
  primary.signature = f.escrow.signature;
  bond.signature = f.bond.signature;
  return { primary, refund, bond, expiry };
}

function artifact(name) {
  return JSON.parse(fs.readFileSync(path.join(contractsDir, "artifacts", name + ".json"), "utf8"));
}

// Match the deployed bytes against the compiled template, permitting only
// the compiler's immutable slots. Those values are also read back below.
async function checkedContract(name, target, signer, record) {
  const spec = artifact(name);
  const runtime = await signer.provider.getCode(target);
  const bytes = ethers.getBytes(runtime);
  const expected = ethers.getBytes("0x" + spec.deployedBytecode);
  assert.ok(bytes.length && bytes.length === expected.length, "unexpected runtime size for " + name);
  for (const { start, length } of Object.values(spec.immutableReferences).flat()) {
    assert.ok(Number.isSafeInteger(start) && start >= 0 && length === 32 && start + length <= bytes.length);
    bytes.set(expected.subarray(start, start + length), start);
  }
  const normalized = ethers.keccak256(bytes);
  assert.equal(normalized, spec.deployedRuntimeCodehash);
  assert.equal(normalized, ethers.keccak256(expected));
  if (record) {
    assert.equal(ethers.keccak256(runtime), record.actual_runtime_codehash);
    assert.equal(normalized, record.immutable_normalized_runtime_codehash);
    assert.equal(normalized, record.package_runtime_codehash);
  }
  return new ethers.Contract(target, spec.abi, signer);
}

async function checkFeeds(run, signer, resolver) {
  const { dependencies, deployment } = run;
  const inputs = dependencies.mock_chainlink_feeds;
  const pairs = Object.keys(PRICES);
  const sequencer = "sequencer_uptime_feed";
  const names = [sequencer, ...pairs.map((base) => base.toLowerCase() + "_usd_feed")];
  fields(inputs, names.join(" "));
  const addresses = names.map((name) => address(inputs[name].address));
  assert.equal(new Set(addresses).size, names.length);
  const registrations = deployment.configuration_transactions.feed_registrations;
  assert.equal(registrations.length, pairs.length);
  const feeds = [];
  for (const [index, name] of names.entries()) {
    const base = pairs[index - 1];
    const target = addresses[index];
    const feed = await checkedContract("mocks/MockAggregatorV3", target, signer);
    const answer = base ? PRICES[base] * 10n ** 8n : 0n;
    const description = base ? base + " / USD" : "Base Sepolia Sequencer Uptime";
    assert.equal(integer(inputs[name].answer), answer);
    assert.equal(inputs[name].decimals, base ? 8 : 0);
    assert.equal(await feed.decimals(), BigInt(inputs[name].decimals));
    assert.equal(inputs[name].description, description);
    assert.equal(await feed.description(), description);
    if (!base) {
      assert.equal(await resolver.sequencerFeed(), target);
      feeds.push({ name, feed, answer });
      continue;
    }

    // Only repeat the exact configuration used in the promoted transaction.
    const pair = base + "/USD";
    const prior = registrations.find((entry) => entry.pair === pair);
    assert.ok(prior, "missing original registration for " + pair);
    assert.equal(address(prior.feed_address), target);
    const tx = await signer.provider.getTransaction(nonzero(prior.tx_hash));
    const receipt = await signer.provider.getTransactionReceipt(prior.tx_hash);
    assert.equal(receipt.status, 1);
    assert.equal(receipt.hash, tx.hash);
    assert.equal(tx.chainId, BASE_SEPOLIA_CHAIN_ID);
    assert.equal(tx.from, run.actor);
    assert.equal(tx.to, resolver.target);
    const abi = resolver.interface;
    const age = abi.decodeFunctionData("registerFeed", tx.data)[3];
    const args = [ethers.id(base), ethers.id("USD"), target, age];
    assert.equal(tx.data, abi.encodeFunctionData("registerFeed", args));
    await resolver.registerFeed.staticCall(...args);
    feeds.push({ name, feed, pair, answer, args });
  }
  return feeds;
}

async function latest(provider) {
  return BigInt((await provider.getBlock("latest")).timestamp);
}

async function preflight(run, signer) {
  const { provider } = signer;
  const { actor, deployment, addresses, cases, checkpoint } = run;
  assert.equal((await provider.getNetwork()).chainId, BASE_SEPOLIA_CHAIN_ID);
  assert.equal(signer.address, actor);
  const contracts = {};
  for (const [id, name] of Object.entries(CONTRACTS)) {
    const record = deployment.deployed_runtime_codehashes[id];
    assert.ok(record, "missing promoted runtime hash for " + id);
    contracts[id] = await checkedContract(name, addresses[id], signer, record);
  }
  const registry = contracts["chio.anchor-registry"];
  const resolver = contracts["chio.price-resolver"];
  const escrow = contracts["chio.escrow"];
  const vault = contracts["chio.bond-vault"];
  const token = new ethers.Contract(BASE_SEPOLIA_USDC, ERC20_ABI, signer);
  assert.equal(await token.decimals(), 6n);
  const initialEth = await provider.getBalance(actor);
  const initialUsdc = await token.balanceOf(actor);
  assert.ok(initialEth > 0n, "missing test gas");
  assert.ok(initialUsdc >= DEPOSIT + TIMEOUT_DEPOSIT, "insufficient test USDC");
  for (const contract of [escrow, vault, resolver]) {
    assert.equal(await contract.admin(), actor);
    assert.equal(await contract.pendingAdmin(), ethers.ZeroAddress);
  }
  for (const target of [escrow, vault]) {
    assert.equal(await target.paused(), false);
    assert.equal(await token.allowance(actor, target.target), 0n, "existing unrelated test allowance");
  }
  const feeds = await checkFeeds(run, signer, resolver);
  const key = anchorId(...checkpoint);
  assert.equal(await registry.anchorId(...checkpoint), key);
  assert.equal(await registry.anchoredAt(key), 0n, "checkpoint already used");
  for (const item of [cases.primary, cases.refund]) {
    assert.equal(await escrow.deriveEscrowId(item.terms), item.id);
    assert.equal((await escrow.getEscrow(item.id)).terms.depositor, ethers.ZeroAddress);
  }
  for (const item of [cases.bond, cases.expiry]) {
    assert.equal(await vault.deriveVaultId(item.terms), item.id);
    assert.equal((await vault.getBond(item.id)).terms.principal, ethers.ZeroAddress);
  }
  assert.equal(await escrow.releaseDigest(...cases.primary.action), cases.primary.digest);
  assert.equal(await vault.settlementDigest(...cases.bond.action), cases.bond.digest);
  const now = await latest(provider);
  for (const { deadline } of Object.values(cases)) {
    assert.ok(deadline > now && deadline <= now + 3600n, "need live one-hour test terms");
  }
  assert.ok(run.validUntil > cases.refund.deadline + 1n && run.validUntil > cases.expiry.deadline + 1n,
    "dedicated test consent must cover both expiry exits");
  return { provider, registry, key, resolver, escrow, vault, token, initialEth, initialUsdc, feeds };
}

function recorder(run, live) {
  const report = {
    report_id: "chio.web3-base-sepolia-smoke.v1",
    generated_at: new Date().toISOString(),
    status: "running",
    chain_id: CHAIN,
    deployment_path: relative(run.deploymentPath),
    deployment_id: run.deployment.deployment_id,
    fixture_sha256: run.pin,
    actor: run.actor,
    contracts: run.addresses,
    balances: {
      initial_eth: ethers.formatEther(live.initialEth),
      initial_usdc: ethers.formatUnits(live.initialUsdc, 6),
    },
    prices: {},
    checks: [],
    transactions: [],
    gas_estimates: {},
    escrows: {},
    bonds: {},
  };

  function save() {
    fs.writeFileSync(run.output, json(report) + "\n");
  }

  function pass(id, note) {
    report.checks.push({ id, outcome: "pass", note });
  }

  async function send(id, method, args, extra = {}, estimate = id) {
    const gas = await method.estimateGas(...args);
    report.gas_estimates[estimate] = gas;
    assert.equal((await live.provider.getNetwork()).chainId, BASE_SEPOLIA_CHAIN_ID);
    assert.ok((await latest(live.provider)) < run.validUntil, "dedicated test consent expired");
    const tx = await method(...args);
    const record = { id, tx_hash: tx.hash, status: "submitted", ...extra };
    report.transactions.push(record);
    const receipt = await tx.wait().catch((error) => {
      if (error.receipt) return error.receipt;
      throw error;
    });
    assert.equal(receipt.hash, tx.hash);
    assert.equal(receipt.from, run.actor);
    Object.assign(record, {
      block_number: receipt.blockNumber,
      block_hash: receipt.blockHash,
      gas_used: receipt.gasUsed,
      status: receipt.status,
    });
    save();
    assert.equal(receipt.status, 1, "failed transaction " + tx.hash);
    return receipt;
  }
  return { report, pass, send, save };
}

async function publish(run, { provider, registry, key }, { send, pass, report }) {
  const args = run.checkpoint;
  const first = await send("anchor.first", registry.anchor, args, { anchor_id: key }, "anchor_first");
  const time = BigInt((await provider.getBlock(first.blockNumber)).timestamp);
  assert.ok(time > 0n);
  assert.equal(await registry.anchoredAt(key), time);
  assert.equal(first.logs.length, 1);
  const [log] = first.logs;
  assert.equal(log.address, registry.target);
  const event = registry.interface.parseLog(log);
  assert.equal(event.name, "Anchored");
  assert.deepEqual([...event.args], [key, ...args, time]);
  assert.deepEqual([...(await registry.anchor.staticCall(...args))], [key, time]);
  const repeat = await send("anchor.repeat", registry.anchor, args, { anchor_id: key }, "anchor_repeat");
  assert.equal(repeat.logs.length, 0);
  assert.equal(await registry.anchoredAt(key), time);
  report.anchor = { anchor_id: key, anchored_at: time };
  pass("anchor.first_and_repeat", "The repeat preserved the first block timestamp.");
}

async function refreshPrices({ feeds, resolver, provider }, { send, pass, report }) {
  const updates = new Map();
  for (const { feed, name, answer, pair, args } of feeds) {
    const id = "feed." + name;
    const info = { address: feed.target, answer };
    if (!pair) {
      const now = await latest(provider);
      const start = now - 7200n;
      const round = (await feed.latestRoundData())[0] + 1n;
      await send(id + ".refresh", feed.setRoundData, [round, answer, start, now, round], {
        ...info, started_at: start, updated_at: now,
      });
      assert.deepEqual([...(await resolver.sequencerStatus())], [true, start]);
      continue;
    }
    const refresh = await send(id + ".refresh", feed.setAnswer, [answer], info);
    const block = await provider.getBlock(refresh.blockNumber);
    updates.set(pair, BigInt(block.timestamp));
    await send(id + ".register", resolver.registerFeed, args, { pair, address: feed.target },
      pair === "ETH/USD" ? "register_feed" : id + ".register");
  }
  pass("oracle.mock_feeds_refreshed", "Refreshed the five deployment-bound test feeds.");
  for (const { feed, pair, answer, args } of feeds) {
    if (!pair) continue;
    const query = args.slice(0, 2);
    const estimate = await resolver.getPrice.estimateGas(...query);
    report.gas_estimates[pair === "ETH/USD" ? "price_read" : "price_read." + pair] = estimate;
    const updated = (await feed.latestRoundData())[3];
    assert.ok(updated > 0n && updated === updates.get(pair));
    assert.deepEqual([...(await resolver.getPrice(...query))], [answer, 8n, updated]);
    report.prices[pair] = { price: answer, decimals: 8, updated_at: updated };
  }
  pass("oracle.price_readback", "Verified fresh ETH, BTC, USDC and LINK prices with exact timestamps.");
}

async function prepareFunds(run, live, log, prefix, target) {
  const { token } = live;
  const amount = DEPOSIT + TIMEOUT_DEPOSIT;
  if (!(await target.tokenAllowed(BASE_SEPOLIA_USDC))) {
    await log.send(prefix + ".usdc_allowlist", target.setTokenAllowed, [BASE_SEPOLIA_USDC, true], {
      token: BASE_SEPOLIA_USDC,
    });
    assert.equal(await target.tokenAllowed(BASE_SEPOLIA_USDC), true);
  }
  assert.equal(await token.allowance(run.actor, target.target), 0n);
  assert.ok(await token.balanceOf(run.actor) >= amount);
  await log.send(prefix + ".usdc_approval", token.approve, [target.target, amount], {
    spender: target.target, amount,
  });
  assert.equal(await token.allowance(run.actor, target.target), amount);
}

async function whilePaused(log, prefix, target, create, second, settle) {
  assert.equal(await target.paused(), false);
  const id = prefix + ".pause";
  try {
    await log.send(id, target.setPaused, [true]);
    assert.equal(await target.paused(), true);
    await assert.rejects(create.staticCall(second.terms), (error) => {
      assert.equal(error.code, "CALL_EXCEPTION");
      const data = error.data ?? error.info?.error?.data;
      assert.equal(data?.result ?? data, ethers.id("Paused()").slice(0, 10));
      return true;
    });
    await settle();
    assert.equal(await target.paused(), true);
  } finally {
    if (log.report.transactions.some((tx) => tx.id === id && tx.status === 1)) {
      await log.send(prefix + ".restore", target.setPaused, [false]);
      assert.equal(await target.paused(), false);
    }
  }
  log.pass(prefix + ".pause", "New funding was refused while the earlier obligation settled.");
}

async function payment(token, recipient, amount, send) {
  const before = await token.balanceOf(recipient);
  await send();
  assert.equal(await token.balanceOf(recipient), before + amount);
}

async function escrowState(contract, item, deposited, released, claimed, refunded) {
  const state = await contract.getEscrow(item.id);
  assert.deepEqual(state.terms.toObject(), item.terms);
  assert.deepEqual([...state].slice(1), [deposited, released, released !== 0n, claimed, refunded]);
  return { escrow_id: item.id, deposited, released, settled: state.settled, claimed, refunded };
}

async function bondState(contract, item, locked, slashed, withdrawn) {
  const state = await contract.getBond(item.id);
  assert.deepEqual(state.terms.toObject(), item.terms);
  assert.deepEqual([...state].slice(1), [locked, slashed, slashed !== 0n, withdrawn]);
  return { vault_id: item.id, locked, slashed, settled: state.settled, withdrawn };
}

async function settleEscrow(run, live, log) {
  const { primary, refund } = run.cases;
  const { escrow, token } = live;
  const { send, pass, report } = log;
  const info = { escrow_id: primary.id };
  await prepareFunds(run, live, log, "settlement", escrow);
  await send("settlement.primary_escrow_create", escrow.createEscrow, [primary.terms],
    { ...info, amount: DEPOSIT, deadline: primary.deadline }, "create_escrow");
  await escrowState(escrow, primary, DEPOSIT, 0n, false, false);
  await whilePaused(log, "settlement", escrow, escrow.createEscrow, refund, async () => {
    await send("settlement.release", escrow.release, [...primary.action, primary.signature],
      { ...info, receipt_hash: primary.action[1], amount: RELEASE }, "escrow_release");
    await escrowState(escrow, primary, DEPOSIT, RELEASE, false, false);
  });
  await payment(token, run.actor, RELEASE, () =>
    send("settlement.claim", escrow.claim, [primary.id], { ...info, amount: RELEASE }, "escrow_claim"));
  await escrowState(escrow, primary, DEPOSIT, RELEASE, true, false);
  const remainder = DEPOSIT - RELEASE;
  await payment(token, run.actor, remainder, () =>
    send("settlement.refund", escrow.refund, [primary.id], { ...info, amount: remainder }, "escrow_refund"));
  report.escrows.primary = await escrowState(escrow, primary, DEPOSIT, RELEASE, true, true);
  pass("settlement.release_claim_refund", "Verified the beneficiary payment and depositor remainder.");
}

async function settleBond(run, live, log) {
  const { bond, expiry } = run.cases;
  const { vault, token } = live;
  const { send, pass, report } = log;
  const info = { vault_id: bond.id };
  await prepareFunds(run, live, log, "bond", vault);
  await send("bond.lock", vault.lockBond, [bond.terms],
    { ...info, amount: DEPOSIT, expires_at: bond.deadline }, "lock_bond");
  await bondState(vault, bond, DEPOSIT, 0n, false);
  await whilePaused(log, "bond", vault, vault.lockBond, expiry, async () => {
    await send("bond.settle", vault.settleBond, [...bond.action, bond.signature],
      { ...info, evidence_hash: bond.action[1], amount: RELEASE }, "bond_settle_2");
    await bondState(vault, bond, DEPOSIT, RELEASE, false);
    for (const [index, beneficiary] of bond.action[3].entries()) {
      assert.equal(await vault.claimable(bond.id, beneficiary), SHARES[index]);
    }
  });
  for (const [index, beneficiary] of bond.action[3].entries()) {
    const amount = SHARES[index];
    await payment(token, beneficiary, amount, () =>
      send("bond.claim." + index, vault.claim, [bond.id, beneficiary],
        { ...info, beneficiary, amount }, index === 0 ? "bond_claim" : "bond_claim_2"));
    assert.equal(await vault.claimable(bond.id, beneficiary), 0n);
  }
  const remainder = DEPOSIT - RELEASE;
  await payment(token, run.actor, remainder, () =>
    send("bond.withdraw", vault.withdraw, [bond.id], { ...info, amount: remainder }, "bond_withdraw"));
  report.bonds.primary = await bondState(vault, bond, DEPOSIT, RELEASE, true);
  pass("bond.settle_claim_withdraw", "Both distinct beneficiaries claimed and the principal recovered the remainder.");
}

async function waitForBlockAfter(provider, deadline) {
  const start = await latest(provider);
  const timeoutMs = 120_000 + Number(deadline > start ? deadline - start : 0n) * 1000;
  const startedAt = Date.now();
  while (Date.now() - startedAt < timeoutMs) {
    if ((await latest(provider)) > deadline) return;
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  throw new Error("timed out waiting for testnet expiry");
}

async function exits(run, live, log) {
  const { refund, expiry } = run.cases;
  const { provider, escrow, vault, token } = live;
  const { send, pass, report } = log;
  const amount = TIMEOUT_DEPOSIT;
  const escrow_id = refund.id;
  const vault_id = expiry.id;
  await send("settlement.refund_escrow_create", escrow.createEscrow, [refund.terms],
    { escrow_id, amount, deadline: refund.deadline });
  await escrowState(escrow, refund, amount, 0n, false, false);
  await send("bond.expiry_lock", vault.lockBond, [expiry.terms],
    { vault_id, amount, expires_at: expiry.deadline });
  await bondState(vault, expiry, amount, 0n, false);
  for (const contract of [escrow, vault]) {
    assert.equal(await token.allowance(run.actor, contract.target), 0n);
  }
  await waitForBlockAfter(provider, refund.deadline);
  await payment(token, run.actor, amount, () =>
    send("settlement.timeout_refund", escrow.refund, [escrow_id], { escrow_id, amount }));
  report.escrows.refund = await escrowState(escrow, refund, amount, 0n, false, true);
  pass("settlement.timeout_refund", "The second escrow returned its entire deposit after expiry.");
  await waitForBlockAfter(provider, expiry.deadline);
  await payment(token, run.actor, amount, () =>
    send("bond.timeout_withdraw", vault.withdraw, [vault_id], { vault_id, amount }));
  report.bonds.expiry = await bondState(vault, expiry, amount, 0n, true);
  pass("bond.timeout_withdraw", "The second bond returned its entire collateral after expiry.");
}

async function main() {
  const args = parseArgs(process.argv);
  const run = readRun(args);
  const rpcUrl = args["rpc-url"] ?? process.env.CHIO_BASE_SEPOLIA_RPC_URL;
  const deployerKey = args["deployer-key"] ?? process.env.CHIO_BASE_SEPOLIA_DEPLOYER_KEY;
  assert.ok(rpcUrl && deployerKey, "missing Base Sepolia RPC or dedicated test signer");
  const provider = new ethers.JsonRpcProvider(rpcUrl, Number(BASE_SEPOLIA_CHAIN_ID), { cacheTimeout: -1 });
  try {
    const signer = new ethers.Wallet(deployerKey, provider);
    const live = await preflight(run, signer);
    const log = recorder(run, live);
    const { report, save } = log;
    fs.mkdirSync(path.dirname(run.output), { recursive: true });
    save();
    try {
      await publish(run, live, log);
      await refreshPrices(live, log);
      await settleEscrow(run, live, log);
      await settleBond(run, live, log);
      await exits(run, live, log);
      const finalUsdc = await live.token.balanceOf(run.actor);
      assert.equal(finalUsdc, live.initialUsdc - SHARES[1]);
      report.balances.final_eth = ethers.formatEther(await provider.getBalance(run.actor));
      report.balances.final_usdc = ethers.formatUnits(finalUsdc, 6);
      report.status = "pass";
    } catch (error) {
      report.status = "fail";
      throw error;
    } finally {
      save();
    }
    process.stdout.write(json({
      status: report.status, output: relative(run.output), transactions: report.transactions.length,
    }) + "\n");
  } finally {
    await provider.destroy();
  }
}

await main();
