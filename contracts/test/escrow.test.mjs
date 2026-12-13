import assert from "node:assert/strict";
import { test } from "node:test";

import { BrowserProvider, ZeroAddress, ZeroHash, getBytes, hexlify, id } from "ethers";
import ganache from "ganache";

import { artifact, deploy, startDevnet } from "./support/devnet.mjs";
import { candidate, sha256 } from "./support/lmots-reference.mjs";
import { escrowId, escrowReleaseDigest, releaseKey, signDigest } from "./support/release.mjs";

const DEPOSIT = 10_000n;
const PART = 3_401n;
const FUNDS = 8n * DEPOSIT;
const GAS = 2_000_000n;
const zeroIdentifier = "0x" + "00".repeat(16);
const selector = (name) => id(name + "()").slice(0, 10);

async function mined(transaction) {
  const receipt = await (await transaction).wait();
  assert.equal(receipt.status, 1);
  return receipt;
}

async function refuses(name, method, ...args) {
  await assert.rejects(method.staticCall(...args), (error) => {
    assert.equal(error.code, "CALL_EXCEPTION");
    const data = error.data ?? error.info?.error?.data;
    assert.equal(data?.result ?? data, selector(name), name);
    return true;
  });
}

// Also mine failed transactions when checking rollback after token calls.
async function rolledBack(name, method, ...args) {
  await refuses(name, method, ...args);
  const tx = await method(...args, { gasLimit: GAS });
  await assert.rejects(tx.wait(), (error) => {
    assert.equal(error.code, "CALL_EXCEPTION");
    assert.equal(error.receipt.status, 0);
    assert.equal(error.receipt.logs.length, 0);
    return true;
  });
}

function event(f, tx, name, args) {
  const logs = tx.logs.filter((log) => log.address.toLowerCase() === f.address.toLowerCase());
  assert.equal(logs.length, 1);
  const decoded = f.escrow.interface.parseLog(logs[0]);
  assert.equal(decoded.name, name);
  assert.deepEqual(Array.from(decoded.args), args);
}

// Keep the same deterministic accounts and deployment nonces as the shared
// in-process harness, changing only the chain ID.
async function otherChain() {
  const engine = ganache.provider({
    chain: { chainId: 31338 },
    wallet: { deterministic: true },
    logging: { quiet: true },
  });
  const provider = new BrowserProvider(engine, undefined, { cacheTimeout: -1 });
  const stop = async () => {
    provider.destroy();
    await engine.disconnect();
  };
  try {
    return { provider, wallets: await provider.listAccounts(), stop };
  } catch (error) {
    await stop();
    throw error;
  }
}

async function enroll(env, contract) {
  const { token, depositor, sender } = env;
  const address = await contract.getAddress();
  await mined(contract.setTokenAllowed(await token.getAddress(), true));
  await mined(token.connect(depositor).approve(address, FUNDS));
  return {
    ...env, address, adminContract: contract,
    creator: contract.connect(depositor), escrow: contract.connect(sender),
  };
}

async function environment(t, kind = "MockERC20", start = startDevnet) {
  const { wallets, provider, stop } = await start();
  t.after(stop);
  const [admin, depositor, beneficiary, sender] = wallets;
  const contract = await deploy("ChioEscrow", admin, [admin.address]);
  const args = {
    MockERC20: ["Mock", "M", 6],
    NoReturnERC20: ["No return", "N", 6],
    FeeOnTransferERC20: ["Fee", "F", 6, 100],
    ReentrantToken: [],
    BlockingToken: [],
  };
  const token = await deploy("mocks/" + kind, admin, args[kind]);
  await mined(token.mint(depositor.address, FUNDS));
  const { chainId } = await provider.getNetwork();
  const deadline = BigInt((await provider.getBlock("latest")).timestamp) + 86_400n;
  return enroll({
    admin, depositor, beneficiary, sender, token, provider, chainId, deadline, name: t.name,
  }, contract);
}

function bind(env, { terms, seed, receipt }) {
  return { ...env, terms, seed, receipt, key: escrowId(env.chainId, env.address, terms) };
}

function offer(env, label = "first") {
  const tag = "chio.escrow.test/" + env.name + "/" + label;
  const seed = sha256(tag, "/seed");
  const identifier = hexlify(sha256(tag, "/I").subarray(0, 16));
  const terms = {
    capabilityId: id(tag + "/capability"),
    depositor: env.depositor.address,
    beneficiary: env.beneficiary.address,
    token: env.token.target,
    maxAmount: DEPOSIT,
    deadline: env.deadline,
    operatorKeyId: id(tag + "/operator"),
    releaseKeyIdentifier: identifier,
    releaseKey: releaseKey(seed, identifier),
    releaseKeyOfferDigest: hexlify(sha256(tag, "/offer")),
  };
  return bind(env, { terms, seed, receipt: id(tag + "/receipt") });
}

async function create(f) {
  assert.equal(await f.escrow.deriveEscrowId(f.terms), f.key);
  assert.equal(await f.creator.createEscrow.staticCall(f.terms), f.key);
  const tx = await mined(f.creator.createEscrow(f.terms));
  event(f, tx, "EscrowCreated", [f.key, ...Object.values(f.terms)]);
  return f;
}

async function funded(t, kind) {
  return create(offer(await environment(t, kind)));
}

function digest(f, key = f.key, receipt = f.receipt, amount = PART) {
  return escrowReleaseDigest(f.chainId, f.address, key, receipt, amount);
}

function sign(f, message, seed = f.seed) {
  const identifier = f.terms.releaseKeyIdentifier;
  const signature = signDigest(seed, identifier, message);
  assert.equal(signature.length, 2180);
  const recovered = candidate(getBytes(identifier), 0, getBytes(message), signature);
  assert.equal(hexlify(recovered), releaseKey(seed, identifier));
  return signature;
}

function authorization(f, amount = PART, receipt = f.receipt) {
  return [f.key, receipt, amount, sign(f, digest(f, f.key, receipt, amount))];
}

async function balances(f) {
  return Promise.all([
    f.address, f.depositor.address, f.beneficiary.address, f.sender.address,
  ].map((address) => f.token.balanceOf(address)));
}

async function state(f, released = 0n, claimed = false, refunded = false) {
  const [terms, ...status] = await f.escrow.getEscrow(f.key);
  assert.deepEqual(Array.from(terms), Object.values(f.terms));
  assert.deepEqual(status, [DEPOSIT, released, released > 0n, claimed, refunded]);
}

// Mine the transaction itself at the specified second. Setting a clock
// offset before an automatically mined transaction can drift by one.
async function submit(f, method, args, at) {
  if (at === undefined) return mined(f.escrow[method](...args, { gasLimit: GAS }));
  const { provider } = f;
  await provider.send("miner_stop", []);
  try {
    const hash = await provider.send("eth_sendTransaction", [{
      from: f.sender.address, to: f.address, gas: "0x" + GAS.toString(16),
      data: f.escrow.interface.encodeFunctionData(method, args),
    }]);
    await provider.send("evm_mine", [Number(at)]);
    const receipt = await provider.getTransactionReceipt(hash);
    assert.equal(receipt.status, 1);
    assert.equal(BigInt((await provider.getBlock(receipt.blockNumber)).timestamp), at);
    return receipt;
  } finally {
    await provider.send("miner_start", [1]);
  }
}

async function settle(f, args = authorization(f), at) {
  const [key, receipt, amount] = args;
  assert.equal(await f.escrow.releaseDigest(key, receipt, amount), digest(f, key, receipt, amount));
  const before = await balances(f);
  const tx = await submit(f, "release", args, at);
  assert.equal(tx.logs.length, 1);
  event(f, tx, "EscrowSettled", [key, receipt, amount, DEPOSIT - amount]);
  await state(f, amount);
  assert.deepEqual(await balances(f), before);
  return tx.blockNumber;
}

async function claim(f, amount = PART) {
  const [locked, depositor, beneficiary, sender] = await balances(f);
  const tx = await submit(f, "claim", [f.key]);
  event(f, tx, "EscrowClaimed", [f.key, f.terms.beneficiary, amount]);
  assert.deepEqual(await balances(f), [locked - amount, depositor, beneficiary + amount, sender]);
  assert.equal((await f.escrow.getEscrow(f.key)).claimed, true);
}

async function refund(f, amount, at) {
  const [locked, depositor, beneficiary, sender] = await balances(f);
  const tx = await submit(f, "refund", [f.key], at);
  event(f, tx, "EscrowRefunded", [f.key, amount]);
  assert.deepEqual(await balances(f), [locked - amount, depositor + amount, beneficiary, sender]);
  assert.equal((await f.escrow.getEscrow(f.key)).refunded, true);
  return tx.blockNumber;
}

async function pause(f) {
  await mined(f.adminContract.setPaused(true));
  assert.equal(await f.escrow.paused(), true);
}

async function advance(f, timestamp) {
  await f.provider.send("evm_mine", [Number(timestamp)]);
  assert.equal(BigInt((await f.provider.getBlock("latest")).timestamp), timestamp);
}

async function domains(t, f) {
  const otherAddress = await deploy("ChioEscrow", f.admin, [f.admin.address]);
  const sameChain = bind(await enroll(f, otherAddress), f);
  const sameAddress = bind(await environment(t, "MockERC20", otherChain), f);
  assert.equal(sameChain.chainId, f.chainId);
  assert.notEqual(sameChain.address, f.address);
  assert.notEqual(sameAddress.chainId, f.chainId);
  assert.equal(sameAddress.address, f.address);
  assert.equal(sameAddress.token.target, f.terms.token);
  return [sameChain, sameAddress];
}

test("escrow id matches the independent computation and changes with every terms field", async (t) => {
  const f = offer(await environment(t));
  assert.equal(await f.escrow.deriveEscrowId(f.terms), f.key);
  const changes = {
    capabilityId: id("other capability"),
    depositor: f.sender.address,
    beneficiary: f.sender.address,
    token: f.admin.address,
    maxAmount: DEPOSIT + 1n,
    deadline: f.deadline + 1n,
    operatorKeyId: id("other operator"),
    releaseKeyIdentifier: "0x" + "ab".repeat(16),
    releaseKey: id("other release key"),
    releaseKeyOfferDigest: id("other offer"),
  };
  assert.deepEqual(Object.keys(changes), Object.keys(f.terms));
  for (const [field, value] of Object.entries(changes)) {
    await t.test(field, async () => {
      const terms = { ...f.terms, [field]: value };
      const changed = escrowId(f.chainId, f.address, terms);
      assert.notEqual(changed, f.key);
      assert.equal(await f.escrow.deriveEscrowId(terms), changed);
    });
  }
});

test("escrow id differs across chain id and contract address", async (t) => {
  const f = offer(await environment(t));
  assert.equal(await f.escrow.deriveEscrowId(f.terms), f.key);
  for (const other of await domains(t, f)) {
    assert.notEqual(other.key, f.key);
    assert.equal(await other.escrow.deriveEscrowId(f.terms), other.key);
    // Keep even the id constant here to isolate the digest's own domain.
    assert.notEqual(digest(other, f.key), digest(f));
    assert.equal(await other.escrow.releaseDigest(f.key, f.receipt, PART), digest(other, f.key));
  }
});

test("release digest matches the independent computation", async (t) => {
  const f = offer(await environment(t));
  for (const amount of [1n, PART, DEPOSIT, 1n << 200n]) {
    const receipt = id("receipt/" + amount);
    assert.equal(
      await f.escrow.releaseDigest(f.key, receipt, amount),
      digest(f, f.key, receipt, amount),
    );
  }
});

test("create pulls the exact amount and stores the terms", async (t) => {
  const f = offer(await environment(t));
  assert.deepEqual(await balances(f), [0n, FUNDS, 0n, 0n]);
  await create(f);
  await state(f);
  assert.deepEqual(await balances(f), [DEPOSIT, FUNDS - DEPOSIT, 0n, 0n]);
  assert.equal(await f.token.allowance(f.depositor.address, f.address), FUNDS - DEPOSIT);
});

test("create rejects each zero field, a past deadline, a disallowed token and a caller that is not the depositor", async (t) => {
  const f = offer(await environment(t));
  const zero = {
    capabilityId: ZeroHash, depositor: ZeroAddress, beneficiary: ZeroAddress,
    token: ZeroAddress, maxAmount: 0n, deadline: 0n, operatorKeyId: ZeroHash,
    releaseKeyIdentifier: zeroIdentifier, releaseKey: ZeroHash, releaseKeyOfferDigest: ZeroHash,
  };
  assert.deepEqual(Object.keys(zero), Object.keys(f.terms));
  for (const [field, value] of Object.entries(zero)) {
    const error = field === "depositor" ? "UnauthorizedCaller" : "InvalidTerms";
    await refuses(error, f.creator.createEscrow, { ...f.terms, [field]: value });
  }
  const now = BigInt((await f.provider.getBlock("latest")).timestamp);
  for (const deadline of [now - 1n, now]) {
    await refuses("InvalidTerms", f.creator.createEscrow, { ...f.terms, deadline });
  }
  await refuses("UnauthorizedCaller", f.escrow.createEscrow, f.terms);
  await mined(f.adminContract.setTokenAllowed(f.terms.token, false));
  await refuses("TokenNotAllowed", f.creator.createEscrow, f.terms);
  assert.deepEqual(await balances(f), [0n, FUNDS, 0n, 0n]);
});

test("create is blocked while paused", async (t) => {
  const f = offer(await environment(t));
  await pause(f);
  await refuses("Paused", f.creator.createEscrow, f.terms);
  assert.deepEqual(await balances(f), [0n, FUNDS, 0n, 0n]);
  await mined(f.adminContract.setPaused(false));
  await create(f);
});

test("create with terms that hash to an existing escrow id is rejected with EscrowAlreadyExists and pulls no tokens", async (t) => {
  const f = await funded(t);
  const before = await balances(f);
  await rolledBack("EscrowAlreadyExists", f.creator.createEscrow, f.terms);
  assert.deepEqual(await balances(f), before);
  assert.equal(await f.token.allowance(f.depositor.address, f.address), FUNDS - DEPOSIT);
  // Even a failing transfer must not take precedence over the duplicate id.
  await mined(f.token.connect(f.depositor).approve(f.address, 0n));
  await refuses("EscrowAlreadyExists", f.creator.createEscrow, f.terms);
  await state(f);
});

test("release with a valid signature from any caller settles and moves no tokens", async (t) => {
  const f = await funded(t);
  assert.ok(![f.admin.address, f.depositor.address, f.beneficiary.address].includes(f.sender.address));
  await settle(f, authorization(f, DEPOSIT));
  await claim(f, DEPOSIT);
  await refund(f, 0n);
  await state(f, DEPOSIT, true, true);
});

test("release of less than the deposit leaves the remainder for the depositor", async (t) => {
  const f = await funded(t);
  await settle(f);
  await claim(f);
  assert.deepEqual(await balances(f), [DEPOSIT - PART, FUNDS - DEPOSIT, PART, 0n]);
  await refund(f, DEPOSIT - PART);
  assert.deepEqual(await balances(f), [0n, FUNDS - PART, PART, 0n]);
});

test("claim before settlement is rejected", async (t) => {
  const f = offer(await environment(t));
  await refuses("EscrowNotFound", f.escrow.claim, f.key);
  await refuses("EscrowNotFound", f.escrow.refund, f.key);
  await refuses("EscrowNotFound", f.escrow.release, f.key, f.receipt, PART, "0x");
  await create(f);
  await refuses("EscrowNotSettled", f.escrow.claim, f.key);
  await state(f);
});

test("claim after the deadline still pays a settled escrow", async (t) => {
  const f = await funded(t);
  await settle(f);
  await advance(f, f.deadline + 86_400n);
  await claim(f);
  await state(f, PART, true);
});

test("release at exactly the deadline is accepted and refund at exactly the deadline is refused", async (t) => {
  const f = await funded(t);
  const pending = await create(offer(f, "pending"));
  const blockTag = await settle(f, authorization(f), f.deadline);
  await refuses("EscrowNotExpired", f.escrow.refund, pending.key, { blockTag });
  await state(pending);
});

test("release at the deadline plus one is refused and refund at the deadline plus one is paid", async (t) => {
  const f = await funded(t);
  const pending = await create(offer(f, "pending"));
  const blockTag = await refund(f, DEPOSIT, f.deadline + 1n);
  await refuses("EscrowExpired", f.escrow.release, ...authorization(pending), { blockTag });
  await state(pending);
});

test("release is not blocked by pause", async (t) => {
  const f = await funded(t);
  await pause(f);
  await settle(f);
  await claim(f);
  await state(f, PART, true);
  assert.equal(await f.escrow.paused(), true);
});

async function invalidSignature(f, signature) {
  await refuses("InvalidSignature", f.escrow.release, f.key, f.receipt, PART, signature);
  await state(f);
}

test("release rejects a signature over another amount", async (t) => {
  const f = await funded(t);
  await invalidSignature(f, sign(f, digest(f, f.key, f.receipt, PART + 1n)));
});

test("release rejects a signature over another receipt hash", async (t) => {
  const f = await funded(t);
  await invalidSignature(f, sign(f, digest(f, f.key, id("other receipt"))));
});

test("release rejects a signature over another escrow id", async (t) => {
  const f = await funded(t);
  const other = await create(offer(f, "other"));
  await invalidSignature(f, sign(f, digest(f, other.key)));
});

test("release rejects a signature made for the same terms on another chain id or contract address", async (t) => {
  const f = await funded(t);
  const args = authorization(f);
  for (const other of await domains(t, f)) {
    await create(other);
    assert.notEqual(digest(other), digest(f));
    assert.equal(await other.escrow.releaseDigest(other.key, other.receipt, PART), digest(other));
    await invalidSignature(other, args[3]);

    // Also change only the digest domain with the local escrow id fixed.
    const local = await create(offer(f, "domain/" + other.address));
    const foreign = digest(other, local.key, local.receipt);
    assert.notEqual(foreign, digest(local));
    await invalidSignature(local, sign(local, foreign));
  }
  await settle(f, args);
});

test("release rejects a signature under another key", async (t) => {
  const f = await funded(t);
  const other = sha256("unrelated signer");
  assert.notEqual(releaseKey(other, f.terms.releaseKeyIdentifier), f.terms.releaseKey);
  await invalidSignature(f, sign(f, digest(f), other));
});

test("release rejects one flipped bit in the typecode, the randomizer and a chain element", async (t) => {
  const f = await funded(t);
  const args = authorization(f);
  for (const offset of [3, 4, 36]) {
    const changed = Buffer.from(args[3]);
    changed[offset] ^= 1;
    await invalidSignature(f, changed);
  }
  await settle(f, args);
});

test("release rejects wrong signature lengths", async (t) => {
  const f = await funded(t);
  const args = authorization(f);
  const twice = Buffer.concat([args[3], args[3]]);
  for (const length of [0, 4, 36, 2179, 2181, 4360]) {
    await invalidSignature(f, twice.subarray(0, length));
  }
  await settle(f, args);
});

test("release rejects amount zero and amount above the deposit", async (t) => {
  const f = await funded(t);
  for (const amount of [0n, DEPOSIT + 1n]) {
    const item = amount === 0n ? f : await create(offer(f, "excess"));
    await refuses("InvalidReleaseAmount", item.escrow.release, ...authorization(item, amount));
    await state(item);
  }
});

test("release rejects a zero receipt hash and a receipt hash already used by another escrow", async (t) => {
  const f = await funded(t);
  const zero = await create(offer(f, "zero"));
  await refuses("InvalidReleaseAmount", f.escrow.release, ...authorization(zero, PART, ZeroHash));
  await state(zero);
  const duplicate = await create(offer(f, "duplicate"));
  const args = authorization(duplicate, PART, f.receipt);
  await f.escrow.release.staticCall(...args);
  await settle(f);
  await refuses("ReceiptAlreadyUsed", f.escrow.release, ...args);
  await state(duplicate);
});

test("second release with the same signature is rejected", async (t) => {
  const f = await funded(t);
  const args = authorization(f);
  await settle(f, args);
  await refuses("EscrowAlreadySettled", f.escrow.release, ...args);
  await state(f, PART);
});

test("second release with a second valid signature is rejected", async (t) => {
  const f = await funded(t);
  // Sole deliberate key reuse. Prove both signatures would settle before
  // committing the first, with different receipts and different amounts.
  const first = authorization(f);
  const second = authorization(f, PART + 1n, id("second receipt"));
  await f.escrow.release.staticCall(...second);
  await settle(f, first);
  await refuses("EscrowAlreadySettled", f.escrow.release, ...second);
  await state(f, PART);
});

test("release after the deadline is rejected", async (t) => {
  const f = await funded(t);
  const args = authorization(f);
  await f.escrow.release.staticCall(...args);
  await advance(f, f.deadline + 60n);
  await refuses("EscrowExpired", f.escrow.release, ...args);
  await state(f);
});

test("refund before the deadline is rejected while unsettled", async (t) => {
  const f = await funded(t);
  await refuses("EscrowNotExpired", f.escrow.refund, f.key);
  await state(f);
});

test("refund after the deadline returns the full deposit and blocks release", async (t) => {
  const f = await funded(t);
  const args = authorization(f);
  await advance(f, f.deadline + 1n);
  await refund(f, DEPOSIT);
  assert.deepEqual(await balances(f), [0n, FUNDS, 0n, 0n]);
  await refuses("EscrowAlreadyRefunded", f.escrow.release, ...args);
  await refuses("EscrowNotSettled", f.escrow.claim, f.key);
  await state(f, 0n, false, true);
});

test("refund after settlement pays the remainder once, before the deadline", async (t) => {
  const f = await funded(t);
  await settle(f);
  const block = await refund(f, DEPOSIT - PART);
  assert.ok(BigInt((await f.provider.getBlock(block)).timestamp) < f.deadline);
  await refuses("EscrowAlreadyRefunded", f.escrow.refund, f.key);
  await state(f, PART, false, true);
  await claim(f);
});

test("refund is not blocked by pause", async (t) => {
  const f = await funded(t);
  await pause(f);
  await settle(f);
  await refund(f, DEPOSIT - PART);
  assert.equal(await f.escrow.paused(), true);
});

test("second refund is rejected", async (t) => {
  const f = await funded(t);
  await advance(f, f.deadline + 1n);
  await refund(f, DEPOSIT);
  await refuses("EscrowAlreadyRefunded", f.escrow.refund, f.key);
  assert.deepEqual(await balances(f), [0n, FUNDS, 0n, 0n]);
});

test("a blocked escrow beneficiary does not block settlement or the depositor's remainder, and collects once unblocked", async (t) => {
  const f = await funded(t, "BlockingToken");
  await mined(f.token.blockAccount(f.terms.beneficiary));
  assert.equal(await f.token.blocked(f.terms.beneficiary), true);
  await settle(f);
  await refund(f, DEPOSIT - PART);
  await rolledBack("TransferFailed", f.escrow.claim, f.key);
  await state(f, PART, false, true);
  assert.deepEqual(await balances(f), [PART, FUNDS - PART, 0n, 0n]);
  await mined(f.token.unblockAccount(f.terms.beneficiary));
  await claim(f);
  await state(f, PART, true, true);
  await refuses("EscrowAlreadyClaimed", f.escrow.claim, f.key);
});

test("a blocked depositor does not block release or the beneficiary's claim", async (t) => {
  const f = await funded(t, "BlockingToken");
  await mined(f.token.blockAccount(f.terms.depositor));
  assert.equal(await f.token.blocked(f.terms.depositor), true);
  await settle(f);
  await rolledBack("TransferFailed", f.escrow.refund, f.key);
  await state(f, PART);
  await claim(f);
  await state(f, PART, true, false);
  await mined(f.token.unblockAccount(f.terms.depositor));
  await refund(f, DEPOSIT - PART);
  assert.deepEqual(await balances(f), [0n, FUNDS - PART, PART, 0n]);
});

test("claim pays only the recorded payee when a third party sends the call", async (t) => {
  const f = await funded(t);
  await settle(f);
  assert.notEqual(f.sender.address, f.terms.beneficiary);
  assert.notEqual(f.sender.address, f.terms.depositor);
  await claim(f);
  assert.deepEqual(await balances(f), [DEPOSIT - PART, FUNDS - DEPOSIT, PART, 0n]);
});

test("a claim cannot be paid twice", async (t) => {
  const f = await funded(t);
  await settle(f);
  await claim(f);
  const before = await balances(f);
  await rolledBack("EscrowAlreadyClaimed", f.creator.claim, f.key);
  await state(f, PART, true);
  assert.deepEqual(await balances(f), before);
});

async function duringTransfer(f, method, args, outer) {
  const data = f.escrow.interface.encodeFunctionData(method, args);
  await mined(f.token.arm(f.address, data));
  assert.equal(await f.token.attempted(), false);
  await outer();
  assert.equal(await f.token.attempted(), true);
  assert.equal(await f.token.reverted(), true);
  assert.equal(await f.token.revertData(), selector("ReentrantCall"));
}

test("reentrant token cannot claim twice", async (t) => {
  const f = await funded(t, "ReentrantToken");
  await settle(f);
  await duringTransfer(f, "claim", [f.key], () => claim(f));
  await refuses("EscrowAlreadyClaimed", f.escrow.claim, f.key);
  await state(f, PART, true);
});

test("reentrant token cannot release, claim or refund twice", async (t) => {
  const f = await funded(t, "ReentrantToken");
  const next = await create(offer(f, "next"));
  const args = authorization(f);
  const pending = authorization(next);
  await settle(f, args);
  // The next escrow is live and its signature valid. Even this release
  // is refused during a token transfer and remains usable afterwards.
  await f.escrow.release.staticCall(...pending);
  await duringTransfer(f, "release", pending, () => claim(f));
  await state(next);
  await duringTransfer(f, "refund", [f.key], () => refund(f, DEPOSIT - PART));
  await settle(next, pending);
  await duringTransfer(next, "claim", [next.key], () => claim(next));
  await duringTransfer(next, "release", args, () => refund(next, DEPOSIT - PART));
  await state(f, PART, true, true);
  await state(next, PART, true, true);
  assert.deepEqual(await balances(f), [0n, FUNDS - 2n * PART, 2n * PART, 0n]);
});

test("fee-on-transfer token is refused at create", async (t) => {
  const f = offer(await environment(t, "FeeOnTransferERC20"));
  assert.equal(await f.token.feeBps(), 100n);
  await rolledBack("TransferFailed", f.creator.createEscrow, f.terms);
  assert.deepEqual(await balances(f), [0n, FUNDS, 0n, 0n]);
  assert.equal(await f.token.allowance(f.depositor.address, f.address), FUNDS);
  assert.equal(await f.token.totalSupply(), FUNDS);
  assert.equal((await f.escrow.getEscrow(f.key)).deposited, 0n);
});

test("no-return token works", async (t) => {
  const f = await funded(t, "NoReturnERC20");
  await settle(f);
  await claim(f);
  await refund(f, DEPOSIT - PART);
  await state(f, PART, true, true);
  assert.deepEqual(await balances(f), [0n, FUNDS - PART, PART, 0n]);
});

test("only the admin can pause, allow tokens and start an admin transfer", async (t) => {
  const f = await environment(t);
  const { admin, adminContract, escrow, sender, token } = f;
  assert.equal(await escrow.admin(), admin.address);
  assert.equal(await escrow.pendingAdmin(), ZeroAddress);
  await refuses("NotAdmin", escrow.setPaused, true);
  await refuses("NotAdmin", escrow.setTokenAllowed, token.target, false);
  await refuses("NotAdmin", escrow.transferAdmin, sender.address);
  await refuses("InvalidTerms", adminContract.transferAdmin, ZeroAddress);
  await refuses("InvalidTerms", adminContract.setTokenAllowed, ZeroAddress, true);
  const denied = await mined(adminContract.setTokenAllowed(token.target, false));
  event(f, denied, "TokenAllowedSet", [token.target, false]);
  assert.equal(await escrow.tokenAllowed(token.target), false);
  await refuses("NotAdmin", escrow.setTokenAllowed, token.target, true);
  const started = await mined(adminContract.transferAdmin(sender.address));
  event(f, started, "AdminTransferStarted", [admin.address, sender.address]);
  assert.equal(await escrow.pendingAdmin(), sender.address);
  assert.equal(await escrow.admin(), admin.address);
  await refuses("NotPendingAdmin", f.creator.acceptAdmin);
  await refuses("NotAdmin", escrow.setPaused, true);
  event(f, await mined(escrow.acceptAdmin()), "AdminTransferred", [admin.address, sender.address]);
  assert.equal(await escrow.pendingAdmin(), ZeroAddress);
  assert.equal(await escrow.admin(), sender.address);
  await refuses("NotAdmin", adminContract.setPaused, true);
  await refuses("NotAdmin", adminContract.setTokenAllowed, token.target, true);
  await refuses("NotAdmin", adminContract.transferAdmin, admin.address);
  event(f, await mined(escrow.setPaused(true)), "PausedSet", [sender.address, true]);
  assert.equal(await escrow.paused(), true);
  await mined(escrow.setTokenAllowed(token.target, true));
  assert.equal(await escrow.tokenAllowed(token.target), true);
});

test("the abi has no permit, proof, partial-release or signature-recovery function", () => {
  const { abi } = artifact("ChioEscrow");
  const functions = abi.filter((entry) => entry.type === "function");
  assert.deepEqual(functions.map((entry) => entry.name).sort(), [
    "acceptAdmin", "admin", "claim", "createEscrow", "deriveEscrowId", "getEscrow",
    "paused", "pendingAdmin", "refund", "release", "releaseDigest", "setPaused",
    "setTokenAllowed", "tokenAllowed", "transferAdmin",
  ]);
  const { inputs } = functions.find((entry) => entry.name === "createEscrow");
  assert.equal(inputs.length, 1);
  const [terms] = inputs;
  assert.deepEqual(terms.components.map(({ name, type }) => [name, type]), [
    ["capabilityId", "bytes32"], ["depositor", "address"], ["beneficiary", "address"],
    ["token", "address"], ["maxAmount", "uint256"], ["deadline", "uint256"],
    ["operatorKeyId", "bytes32"], ["releaseKeyIdentifier", "bytes16"],
    ["releaseKey", "bytes32"], ["releaseKeyOfferDigest", "bytes32"],
  ]);
});

test("an outside caller can refund an expired unsettled escrow during pause", async (t) => {
  const f = await funded(t);
  assert.notEqual(f.sender.address, f.depositor.address);
  assert.notEqual(f.sender.address, f.beneficiary.address);
  assert.notEqual(f.sender.address, f.admin.address);
  assert.equal(await f.escrow.runner.getAddress(), f.sender.address);
  await pause(f);
  await advance(f, f.deadline + 1n);
  const block = await refund(f, DEPOSIT);
  assert.ok(BigInt((await f.provider.getBlock(block)).timestamp) > f.deadline);
  assert.equal(await f.escrow.paused(), true);
  assert.deepEqual(await balances(f), [0n, FUNDS, 0n, 0n]);
  await state(f, 0n, false, true);
  await refuses("EscrowAlreadyRefunded", f.escrow.refund, f.key);
});
