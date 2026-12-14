import assert from "node:assert/strict";
import { test } from "node:test";

import {
  MaxUint256, ZeroAddress, ZeroHash, dataSlice, getAddress, getBytes, hexlify, id, toQuantity,
} from "ethers";

import { artifact, deploy, startDevnet } from "./support/devnet.mjs";
import { candidate } from "./support/lmots-reference.mjs";
import { bondSettlementDigest, releaseKey, signDigest, vaultId } from "./support/release.mjs";

const collateral = 1_000n;
const gas = { gasLimit: 4_000_000n };
const recipients = Array.from({ length: 17 }, (_, i) =>
  getAddress(dataSlice(id("chio.bond.test/recipient/" + i), 12)),
);
const [alice, bob] = recipients;
const shares16 = Array.from({ length: 16 }, (_, i) => BigInt(i + 1));

async function mined(pending) {
  const receipt = await (await pending).wait();
  assert.equal(receipt.status, 1);
  return receipt;
}

async function rejects(vault, error, call) {
  await assert.rejects(call, (reason) => {
    assert.equal(reason.code, "CALL_EXCEPTION", error);
    const data = reason.data ?? reason.info?.error?.data;
    const payload = typeof data === "string" ? data : data?.result;
    assert.equal(payload, vault.interface.encodeErrorResult(error, []), error);
    return true;
  });
}

// Check the precise error first, then submit without gas estimation to
// exercise rollback of the actual transaction, including any credit clearing.
async function revertedTransaction(f, error, method, ...args) {
  await rejects(f.vault, error, method.staticCall(...args));
  const tx = await method(...args, gas);
  await assert.rejects(tx.wait(), (reason) => {
    assert.equal(reason.code, "CALL_EXCEPTION");
    assert.equal(reason.receipt.hash, tx.hash);
    assert.equal(reason.receipt.status, 0);
    return true;
  });
}

function events(vault, receipt) {
  return receipt.logs
    .filter((log) => log.address === vault.target)
    .map((log) => {
      const decoded = vault.interface.parseLog(log);
      return [decoded.name, ...decoded.args];
    });
}

async function fixture(t, kind = "MockERC20") {
  const { wallets, provider, stop } = await startDevnet();
  t.after(stop);
  const [admin, principal, relay] = wallets;
  const tokenArgs = {
    MockERC20: ["Bond collateral", "BND", 6],
    NoReturnERC20: ["No return", "NO", 6],
    FeeOnTransferERC20: ["Transfer fee", "FEE", 6, 100],
    BlockingToken: [],
    ReentrantToken: [],
  };
  const vault = await deploy("ChioBondVault", admin, [admin.address]);
  const token = await deploy("mocks/" + kind, admin, tokenArgs[kind]);
  await mined(vault.setTokenAllowed(token.target, true));
  await mined(token.mint(principal.address, 20n * collateral));
  await mined(token.connect(principal).approve(vault.target, 20n * collateral));
  const chainId = (await provider.getNetwork()).chainId;
  const expiresAt = BigInt((await provider.getBlock("latest")).timestamp) + 3_600n;
  let sequence = 0;
  function bond(overrides = {}) {
    // Use distinct deterministic LM-OTS keys even when testing several
    // malformed digests on one chain. Only the explicit reuse case signs twice.
    const tag = ["chio.bond.test", t.name, kind, expiresAt, sequence++].join("/");
    const seed = id(tag + "/seed");
    const identifier = dataSlice(id(tag + "/I"), 0, 16);
    const terms = {
      bondId: id(tag + "/bond"),
      facilityId: id(tag + "/facility"),
      principal: principal.address,
      token: token.target,
      collateralAmount: collateral,
      reserveRequirementAmount: 250n,
      expiresAt,
      reserveRequirementRatioBps: 2_500n,
      operatorKeyId: id(tag + "/operator"),
      releaseKeyIdentifier: identifier,
      releaseKey: releaseKey(seed, identifier),
      releaseKeyOfferDigest: id(tag + "/offer"),
      ...overrides,
    };
    return { seed, terms, key: vaultId(chainId, vault.target, terms) };
  }
  return {
    provider, chainId, admin, principal, relay, token, vault, bond,
    owner: vault.connect(principal),
    caller: vault.connect(relay),
  };
}

function distribution(bond, shares = [91n], beneficiaries = recipients.slice(0, shares.length)) {
  return {
    key: bond.key,
    evidence: id("evidence/" + bond.key),
    amount: shares.reduce((a, b) => a + b, 0n),
    beneficiaries,
    shares,
  };
}

function fields(payment) {
  return [payment.key, payment.evidence, payment.amount, payment.beneficiaries, payment.shares];
}

function digest(f, payment) {
  return bondSettlementDigest(f.chainId, f.vault.target, ...fields(payment));
}

function signed(f, bond, payment = distribution(bond)) {
  const signature = signDigest(bond.seed, bond.terms.releaseKeyIdentifier, digest(f, payment));
  return { ...payment, signature };
}

function args(payment) {
  return [...fields(payment), payment.signature];
}

async function state(f, bond, slashed, settled, withdrawn) {
  const result = await f.vault.getBond(bond.key);
  for (const [key, expected] of Object.entries(bond.terms)) {
    assert.equal(result.terms[key], expected, key);
  }
  assert.equal(result.lockedAmount, bond.terms.collateralAmount);
  assert.equal(result.slashedAmount, slashed);
  assert.equal(result.settled, settled);
  assert.equal(result.withdrawn, withdrawn);
}

async function lock(f, bond = f.bond()) {
  const { terms, key } = bond;
  const { token, vault } = f;
  const principalBefore = await token.balanceOf(terms.principal);
  const vaultBefore = await token.balanceOf(vault.target);
  assert.equal(await vault.deriveVaultId(terms), key);
  const result = await mined(f.owner.lockBond(terms));
  assert.deepEqual(events(vault, result), [[
    "BondLocked", key, terms.bondId, terms.facilityId, terms.principal, terms.token,
    terms.collateralAmount, terms.expiresAt, terms.operatorKeyId,
    terms.releaseKeyIdentifier, terms.releaseKey, terms.releaseKeyOfferDigest,
  ]]);
  assert.equal(await token.balanceOf(terms.principal), principalBefore - terms.collateralAmount);
  assert.equal(await token.balanceOf(vault.target), vaultBefore + terms.collateralAmount);
  await state(f, bond, 0n, false, false);
  return bond;
}

async function settle(f, bond, payment) {
  const { vault, token, caller } = f;
  assert.equal(await vault.settlementDigest(...fields(payment)), digest(f, payment));
  const vaultBefore = await token.balanceOf(vault.target);
  const receipt = await mined(caller.settleBond(...args(payment), gas));
  assert.equal(receipt.from, f.relay.address);
  assert.equal(await token.balanceOf(vault.target), vaultBefore);
  assert.ok(receipt.logs.every((log) => log.address !== token.target));
  const credits = new Map();
  const expected = payment.beneficiaries.map((account, i) => {
    const share = payment.shares[i];
    credits.set(account, (credits.get(account) ?? 0n) + share);
    return ["BondShareCredited", bond.key, account, share];
  });
  expected.push([
    "BondSettled", bond.key, bond.terms.bondId, payment.evidence,
    payment.amount, bond.terms.collateralAmount - payment.amount,
  ]);
  assert.deepEqual(events(vault, receipt), expected);
  for (const [account, amount] of credits) {
    assert.equal(await vault.claimable(bond.key, account), amount);
  }
  await state(f, bond, payment.amount, true, false);
}

async function claim(f, bond, account, share) {
  const { vault, token, caller, relay } = f;
  const balance = await token.balanceOf(account);
  const senderBalance = await token.balanceOf(relay.address);
  const held = await token.balanceOf(vault.target);
  assert.equal(await vault.claimable(bond.key, account), share);
  const result = await mined(caller.claim(bond.key, account, gas));
  assert.equal(result.from, relay.address);
  assert.deepEqual(events(vault, result), [["BondShareClaimed", bond.key, account, share]]);
  assert.equal(await vault.claimable(bond.key, account), 0n);
  assert.equal(await token.balanceOf(account), balance + share);
  assert.equal(await token.balanceOf(relay.address), senderBalance);
  assert.equal(await token.balanceOf(vault.target), held - share);
  return result;
}

async function withdraw(f, bond, amount) {
  const { vault, token, caller, principal, relay } = f;
  const balance = await token.balanceOf(principal.address);
  const held = await token.balanceOf(vault.target);
  const senderBalance = await token.balanceOf(relay.address);
  const result = await mined(caller.withdraw(bond.key, gas));
  assert.equal(result.from, relay.address);
  assert.deepEqual(events(vault, result), [["BondWithdrawn", bond.key, bond.terms.bondId, amount]]);
  assert.equal(await token.balanceOf(principal.address), balance + amount);
  assert.equal(await token.balanceOf(relay.address), senderBalance);
  assert.equal(await token.balanceOf(vault.target), held - amount);
  assert.equal((await vault.getBond(bond.key)).withdrawn, true);
  return result;
}

// Keep both boundary calls in one Ganache block. Nonces force the refusal
// first, before the successful transaction changes the bond's state.
async function boundary(f, timestamp, calls) {
  const { provider, relay, vault } = f;
  await provider.send("miner_stop", []);
  const nonce = await provider.getTransactionCount(relay.address);
  const hashes = [];
  for (const [name, parameters] of calls) {
    hashes.push(await provider.send("eth_sendTransaction", [{
      from: relay.address,
      to: vault.target,
      nonce: toQuantity(nonce + hashes.length),
      data: vault.interface.encodeFunctionData(name, parameters),
      gas: toQuantity(gas.gasLimit),
    }]));
  }
  await provider.send("evm_mine", [Number(timestamp)]);
  const [first, second] = await Promise.all(hashes.map((hash) => provider.getTransactionReceipt(hash)));
  assert.equal(first.blockHash, second.blockHash);
  assert.ok(first.index < second.index);
  assert.equal(BigInt((await provider.getBlock(first.blockHash)).timestamp), timestamp);
  assert.equal(first.status, 0);
  assert.equal(first.logs.length, 0);
  assert.equal(second.status, 1);
  return second;
}

async function expire(f, bond) {
  const now = (await f.provider.getBlock("latest")).timestamp;
  await f.provider.send("evm_increaseTime", [Number(bond.terms.expiresAt) + 10 - now]);
  await f.provider.send("evm_mine", []);
  assert.ok(BigInt((await f.provider.getBlock("latest")).timestamp) > bond.terms.expiresAt);
}

test("vault id and settlement digest match the independent computation", async (t) => {
  const f = await fixture(t);
  const bond = f.bond();
  const payment = distribution(bond, [3n, 51n, 7n], [alice, bob, alice]);
  const terms = bond.terms;
  assert.equal(await f.vault.deriveVaultId(terms), bond.key);
  assert.equal(await f.vault.settlementDigest(...fields(payment)), digest(f, payment));
  const mutations = {
    bondId: id("new bond"),
    facilityId: id("new facility"),
    principal: f.relay.address,
    token: f.admin.address,
    collateralAmount: collateral + 1n,
    reserveRequirementAmount: 251n,
    expiresAt: terms.expiresAt + 1n,
    reserveRequirementRatioBps: 2_501n,
    operatorKeyId: id("new operator"),
    releaseKeyIdentifier: dataSlice(id("new identifier"), 0, 16),
    releaseKey: id("new public key"),
    releaseKeyOfferDigest: id("new offer"),
  };
  for (const [field, value] of Object.entries(mutations)) {
    const changed = { ...terms, [field]: value };
    const expected = vaultId(f.chainId, f.vault.target, changed);
    assert.notEqual(expected, bond.key, field);
    assert.equal(await f.vault.deriveVaultId(changed), expected, field);
  }
  const other = await deploy("ChioBondVault", f.admin, [f.admin.address]);
  assert.equal(await other.deriveVaultId(terms), vaultId(f.chainId, other.target, terms));
  assert.notEqual(await other.deriveVaultId(terms), bond.key);
  assert.notEqual(vaultId(f.chainId + 1n, f.vault.target, terms), bond.key);
  assert.equal(await other.settlementDigest(...fields(payment)),
    bondSettlementDigest(f.chainId, other.target, ...fields(payment)));
  assert.notEqual(await other.settlementDigest(...fields(payment)), digest(f, payment));
});

test("lock pulls collateral and rejects bad terms, a disallowed token and a caller that is not the principal", async (t) => {
  const f = await fixture(t);
  const bond = f.bond();
  const now = BigInt((await f.provider.getBlock("latest")).timestamp);
  for (const invalid of [
    { bondId: ZeroHash }, { facilityId: ZeroHash }, { principal: ZeroAddress },
    { token: ZeroAddress }, { collateralAmount: 0n }, { expiresAt: now - 1n },
    { expiresAt: now }, { operatorKeyId: ZeroHash },
    { releaseKeyIdentifier: dataSlice(ZeroHash, 0, 16) },
    { releaseKey: ZeroHash }, { releaseKeyOfferDigest: ZeroHash },
  ]) {
    await rejects(f.vault, "InvalidTerms", f.owner.lockBond.staticCall({ ...bond.terms, ...invalid }));
  }
  await rejects(f.vault, "InvalidTerms", f.caller.lockBond.staticCall(bond.terms));
  await rejects(f.vault, "BondNotFound", f.caller.withdraw.staticCall(bond.key));
  await rejects(f.vault, "BondNotFound", f.caller.settleBond.staticCall(...fields(distribution(bond)), "0x"));
  await mined(f.vault.setTokenAllowed(f.token.target, false));
  await rejects(f.vault, "TokenNotAllowed", f.owner.lockBond.staticCall(bond.terms));
  assert.equal(await f.token.balanceOf(f.vault.target), 0n);
  await mined(f.vault.setTokenAllowed(f.token.target, true));
  await lock(f, bond);
  await lock(f, f.bond({ reserveRequirementAmount: 0n, reserveRequirementRatioBps: 0n }));
});

test("lock with terms that hash to an existing vault id is rejected with BondAlreadyExists and pulls no tokens", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const before = await f.token.balanceOf(f.principal.address);
  // Zero allowance distinguishes the duplicate check from a failed second pull.
  await mined(f.token.connect(f.principal).approve(f.vault.target, 0n));
  await revertedTransaction(f, "BondAlreadyExists", f.owner.lockBond, bond.terms);
  assert.equal(await f.token.balanceOf(f.principal.address), before);
  assert.equal(await f.token.balanceOf(f.vault.target), collateral);
  await state(f, bond, 0n, false, false);
});

test("settle with slash zero and empty arrays returns everything through withdraw", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  await settle(f, bond, signed(f, bond, distribution(bond, [])));
  assert.equal(await f.vault.claimable(bond.key, alice), 0n);
  await withdraw(f, bond, collateral);
  await state(f, bond, 0n, true, true);
});

test("settle with one and with sixteen beneficiaries credits the shares, moves no tokens and leaves the remainder", async (t) => {
  const f = await fixture(t);
  for (const shares of [[37n], shares16]) {
    const bond = await lock(f);
    const payment = signed(f, bond, distribution(bond, shares));
    await settle(f, bond, payment);
    await withdraw(f, bond, collateral - payment.amount);
    assert.equal(await f.token.balanceOf(f.vault.target), payment.amount);
    for (const [i, payee] of payment.beneficiaries.entries()) {
      await claim(f, bond, payee, shares[i]);
    }
    assert.equal(await f.token.balanceOf(f.vault.target), 0n);
  }
});

test("settle rejects a zero share", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond, distribution(bond, [8n, 0n]));
  await rejects(f.vault, "InvalidSlashDistribution", f.caller.settleBond.staticCall(...args(payment)));
  await state(f, bond, 0n, false, false);
});

test("the same beneficiary listed twice is credited the sum and is paid it in one claim", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond, distribution(bond, [10n, 3n, 15n], [alice, bob, alice]));
  await settle(f, bond, payment);
  await claim(f, bond, alice, 25n);
  assert.equal(await f.vault.claimable(bond.key, bob), 3n);
  await rejects(f.vault, "NothingToClaim", f.caller.claim.staticCall(bond.key, alice));
});

test("claim of an address with no credit is rejected", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  await rejects(f.vault, "NothingToClaim", f.caller.claim.staticCall(bond.key, alice));
  await settle(f, bond, signed(f, bond));
  await rejects(f.vault, "NothingToClaim", f.caller.claim.staticCall(bond.key, bob));
  assert.equal(await f.vault.claimable(bond.key, alice), 91n);
});

test("settle at exactly expiresAt is accepted and withdraw at exactly expiresAt is refused", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  const receipt = await boundary(f, bond.terms.expiresAt, [
    ["withdraw", [bond.key]], ["settleBond", args(payment)],
  ]);
  assert.deepEqual(events(f.vault, receipt), [
    ["BondShareCredited", bond.key, alice, payment.amount],
    ["BondSettled", bond.key, bond.terms.bondId, payment.evidence, payment.amount, collateral - payment.amount],
  ]);
  await state(f, bond, payment.amount, true, false);
  assert.equal(await f.vault.claimable(bond.key, alice), payment.amount);
  assert.equal(await f.token.balanceOf(f.vault.target), collateral);
});

test("settle at expiresAt plus one is refused and withdraw at expiresAt plus one is paid", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  const before = await f.token.balanceOf(f.principal.address);
  // The exact same call succeeds before expiry, with the same evidence and signature.
  await f.caller.settleBond.staticCall(...args(payment));
  const receipt = await boundary(f, bond.terms.expiresAt + 1n, [
    ["settleBond", args(payment)], ["withdraw", [bond.key]],
  ]);
  assert.deepEqual(events(f.vault, receipt), [["BondWithdrawn", bond.key, bond.terms.bondId, collateral]]);
  await state(f, bond, 0n, false, true);
  assert.equal(await f.token.balanceOf(f.principal.address), before + collateral);
  assert.equal(await f.vault.claimable(bond.key, alice), 0n);
  assert.equal(await f.token.balanceOf(f.vault.target), 0n);
});

test("claim after expiry still pays a settled bond", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  await settle(f, bond, payment);
  await expire(f, bond);
  await withdraw(f, bond, collateral - payment.amount);
  const receipt = await claim(f, bond, alice, payment.amount);
  assert.ok(BigInt((await f.provider.getBlock(receipt.blockHash)).timestamp) > bond.terms.expiresAt);
});

test("settle rejects seventeen beneficiaries, a zero beneficiary, mismatched lengths, shares that do not sum, slash above the locked amount, and slash zero with non-empty arrays", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const base = distribution(bond, [3n, 4n]);
  const invalid = [
    distribution(bond, Array(17).fill(1n)),
    { ...base, beneficiaries: [alice, ZeroAddress] },
    { ...base, beneficiaries: [alice] },
    { ...base, shares: [7n] },
    { ...base, amount: 6n },
    { ...base, amount: 8n },
    { ...base, amount: 1n, shares: [MaxUint256, 2n] },
    distribution(bond, [collateral + 1n]),
    { ...base, amount: 0n },
    distribution(bond, [0n]),
    { ...base, beneficiaries: [], shares: [] },
  ];
  for (const payment of invalid) {
    // The distribution must fail before the intentionally empty signature.
    await rejects(f.vault, "InvalidSlashDistribution", f.caller.settleBond.staticCall(...fields(payment), "0x"));
  }
  await state(f, bond, 0n, false, false);
  await settle(f, bond, signed(f, bond, base));
});

test("settle rejects a signature over another distribution, slash amount, evidence hash, vault id, chain id or contract address", async (t) => {
  const f = await fixture(t);
  const other = await deploy("ChioBondVault", f.admin, [f.admin.address]);
  // Keep the submitted distribution internally consistent in every case.
  // Vary only the signed input, using a fresh key for each negative.
  for (const makeDigest of [
    (p) => digest(f, { ...p, beneficiaries: [bob, alice] }),
    (p) => digest(f, { ...p, shares: [17n, 13n] }),
    (p) => digest(f, { ...p, amount: p.amount + 1n }),
    (p) => digest(f, { ...p, evidence: id("foreign evidence") }),
    (p) => digest(f, { ...p, key: id("foreign vault") }),
    (p) => bondSettlementDigest(f.chainId + 1n, f.vault.target, ...fields(p)),
    (p) => bondSettlementDigest(f.chainId, other.target, ...fields(p)),
  ]) {
    const bond = await lock(f);
    const payment = distribution(bond, [13n, 17n]);
    const changed = makeDigest(payment);
    assert.notEqual(changed, digest(f, payment));
    const signature = signDigest(bond.seed, bond.terms.releaseKeyIdentifier, changed);
    await rejects(f.vault, "InvalidSignature", f.caller.settleBond.staticCall(...fields(payment), signature));
    await state(f, bond, 0n, false, false);
  }
});

test("settle rejects flipped bits and wrong lengths", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  const signature = payment.signature;
  assert.equal(signature.length, 2180);
  const bad = [
    Buffer.alloc(0), signature.subarray(0, 4), signature.subarray(0, -1),
    Buffer.concat([signature, Buffer.of(0)]), Buffer.concat([signature, signature]),
  ];
  // Typecode, randomizer, first and last LM-OTS chain elements.
  for (const index of [3, 4, 36, signature.length - 1]) {
    const corrupted = Buffer.from(signature);
    corrupted[index] ^= 1;
    bad.push(corrupted);
  }
  bad.push(signDigest(id("foreign seed"), bond.terms.releaseKeyIdentifier, digest(f, payment)));
  for (const invalid of bad) {
    await rejects(f.vault, "InvalidSignature", f.caller.settleBond.staticCall(...fields(payment), invalid));
  }
  await settle(f, bond, payment);
});

test("settle is not blocked by pause and can be sent by any caller", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  assert.notEqual(f.relay.address, f.admin.address);
  assert.notEqual(f.relay.address, f.principal.address);
  assert.ok(!payment.beneficiaries.includes(f.relay.address));
  await mined(f.vault.setPaused(true));
  assert.equal(await f.vault.paused(), true);
  await rejects(f.vault, "Paused", f.owner.lockBond.staticCall(f.bond().terms));
  await settle(f, bond, payment);
  await claim(f, bond, alice, payment.amount);
  await withdraw(f, bond, collateral - payment.amount);
  assert.equal(await f.vault.paused(), true);
});

test("second settle with the same or with a second valid signature is rejected", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const first = signed(f, bond);
  // Deliberately model a signer that reused a one-time key. Verify the second
  // signature independently and simulate its success while the bond is live.
  const second = signed(f, bond, { ...distribution(bond, [201n], [bob]), evidence: id("second") });
  assert.notEqual(digest(f, first), digest(f, second));
  assert.equal(hexlify(candidate(
    getBytes(bond.terms.releaseKeyIdentifier), 0, getBytes(digest(f, second)), second.signature,
  )), bond.terms.releaseKey);
  await f.caller.settleBond.staticCall(...args(second));
  await settle(f, bond, first);
  for (const attempt of [first, second]) {
    await rejects(f.vault, "BondAlreadySettled", f.caller.settleBond.staticCall(...args(attempt)));
  }
  await state(f, bond, first.amount, true, false);
  assert.equal(await f.vault.claimable(bond.key, alice), first.amount);
  assert.equal(await f.vault.claimable(bond.key, bob), 0n);
});

test("settle after expiry is rejected", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  await f.caller.settleBond.staticCall(...args(payment));
  await expire(f, bond);
  await rejects(f.vault, "BondNoLongerLive", f.caller.settleBond.staticCall(...args(payment)));
  await state(f, bond, 0n, false, false);
});

test("withdraw before expiry is rejected while unsettled; after expiry it returns everything and blocks settle", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  await rejects(f.vault, "BondNotExpired", f.caller.withdraw.staticCall(bond.key));
  await expire(f, bond);
  await withdraw(f, bond, collateral);
  await state(f, bond, 0n, false, true);
  await rejects(f.vault, "BondAlreadyWithdrawn", f.caller.settleBond.staticCall(...args(payment)));
  await rejects(f.vault, "BondAlreadyWithdrawn", f.caller.withdraw.staticCall(bond.key));
});

test("withdraw after settlement pays the remainder once", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  await settle(f, bond, payment);
  await withdraw(f, bond, collateral - payment.amount);
  await rejects(f.vault, "BondAlreadyWithdrawn", f.caller.withdraw.staticCall(bond.key));
  await state(f, bond, payment.amount, true, true);
  assert.equal(await f.vault.claimable(bond.key, alice), payment.amount);
  await claim(f, bond, alice, payment.amount);
});

test("one blocked bond beneficiary does not block settlement, the other fifteen, or the principal's remainder", async (t) => {
  const f = await fixture(t, "BlockingToken");
  const bond = await lock(f);
  const payment = signed(f, bond, distribution(bond, shares16));
  const blocked = payment.beneficiaries[7];
  await mined(f.token.blockAccount(blocked));
  assert.equal(await f.token.blocked(blocked), true);
  await settle(f, bond, payment);
  for (const [i, account] of payment.beneficiaries.entries()) {
    if (account !== blocked) await claim(f, bond, account, payment.shares[i]);
  }
  await withdraw(f, bond, collateral - payment.amount);
  await revertedTransaction(f, "TransferFailed", f.caller.claim, bond.key, blocked);
  assert.equal(await f.vault.claimable(bond.key, blocked), shares16[7]);
  assert.equal(await f.token.balanceOf(blocked), 0n);
  assert.equal(await f.token.balanceOf(f.vault.target), shares16[7]);
  await mined(f.token.unblockAccount(blocked));
  await claim(f, bond, blocked, shares16[7]);
  assert.equal(await f.token.balanceOf(f.vault.target), 0n);
});

test("a blocked principal does not block settlement or any beneficiary's claim", async (t) => {
  const f = await fixture(t, "BlockingToken");
  const bond = await lock(f);
  const payment = signed(f, bond, distribution(bond, [20n, 31n]));
  await mined(f.token.blockAccount(f.principal.address));
  assert.equal(await f.token.blocked(f.principal.address), true);
  await settle(f, bond, payment);
  await revertedTransaction(f, "TransferFailed", f.caller.withdraw, bond.key);
  await state(f, bond, payment.amount, true, false);
  for (const [i, account] of payment.beneficiaries.entries()) {
    await claim(f, bond, account, payment.shares[i]);
  }
  assert.equal(await f.token.balanceOf(f.vault.target), collateral - payment.amount);
  await mined(f.token.unblockAccount(f.principal.address));
  await withdraw(f, bond, collateral - payment.amount);
});

test("claim pays only the recorded payee when a third party sends the call", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  await settle(f, bond, payment);
  assert.notEqual(alice, f.relay.address);
  await claim(f, bond, alice, payment.amount);
});

test("a claim cannot be paid twice", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  await settle(f, bond, payment);
  await claim(f, bond, alice, payment.amount);
  await rejects(f.vault, "NothingToClaim", f.owner.claim.staticCall(bond.key, alice));
  assert.equal(await f.token.balanceOf(alice), payment.amount);
});

async function arm(f, method, parameters) {
  const data = f.vault.interface.encodeFunctionData(method, parameters);
  await mined(f.token.arm(f.vault.target, data));
  assert.equal(await f.token.attempted(), false);
}

async function guarded(f) {
  assert.equal(await f.token.attempted(), true);
  assert.equal(await f.token.reverted(), true);
  assert.equal(await f.token.revertData(), f.vault.interface.encodeErrorResult("ReentrantCall", []));
}

test("reentrant token cannot claim twice", async (t) => {
  const f = await fixture(t, "ReentrantToken");
  const bond = await lock(f);
  const payment = signed(f, bond);
  await settle(f, bond, payment);
  await arm(f, "claim", [bond.key, alice]);
  await claim(f, bond, alice, payment.amount);
  await guarded(f);
  await rejects(f.vault, "NothingToClaim", f.caller.claim.staticCall(bond.key, alice));
});

test("reentrant token cannot settle, claim or withdraw twice", async (t) => {
  const f = await fixture(t, "ReentrantToken");
  const first = await lock(f);
  const other = await lock(f);
  const payment = signed(f, first, distribution(first, [45n, 13n]));
  const pending = signed(f, other);
  // A settlement performs no transfer. The callback stays armed until the
  // first claim, where it tries a valid settlement of another open bond.
  await arm(f, "settleBond", args(pending));
  await settle(f, first, payment);
  assert.equal(await f.token.attempted(), false);
  await claim(f, first, alice, 45n);
  await guarded(f);
  await state(f, other, 0n, false, false);
  await settle(f, other, pending);
  await arm(f, "claim", [first.key, bob]);
  await claim(f, first, bob, 13n);
  await guarded(f);
  await arm(f, "withdraw", [first.key]);
  await withdraw(f, first, collateral - payment.amount);
  await guarded(f);
  await rejects(f.vault, "BondAlreadyWithdrawn", f.caller.withdraw.staticCall(first.key));
  assert.equal(await f.token.balanceOf(f.vault.target), collateral);
});

test("zero evidence and evidence already consumed by another bond are rejected", async (t) => {
  const f = await fixture(t);
  const first = await lock(f);
  const next = await lock(f);
  const payment = signed(f, first);
  const replay = signed(f, next, { ...distribution(next), evidence: payment.evidence });
  await rejects(f.vault, "InvalidEvidence", f.caller.settleBond.staticCall(
    ...fields({ ...payment, evidence: ZeroHash }), payment.signature,
  ));
  await f.caller.settleBond.staticCall(...args(replay));
  await settle(f, first, payment);
  await rejects(f.vault, "EvidenceAlreadyUsed", f.caller.settleBond.staticCall(...args(replay)));
  await state(f, next, 0n, false, false);
  assert.equal(await f.vault.claimable(next.key, alice), 0n);
});

test("full slash closes a zero remainder without transferring to the principal", async (t) => {
  const f = await fixture(t, "BlockingToken");
  const bond = await lock(f);
  await mined(f.token.blockAccount(f.principal.address));
  await settle(f, bond, signed(f, bond, distribution(bond, [collateral])));
  const receipt = await withdraw(f, bond, 0n);
  assert.ok(receipt.logs.every((log) => log.address !== f.token.target));
  await rejects(f.vault, "BondAlreadyWithdrawn", f.caller.withdraw.staticCall(bond.key));
  await claim(f, bond, alice, collateral);
});

test("bond lock refuses fee-on-transfer tokens and no-return tokens support both payouts", async (t) => {
  const fee = await fixture(t, "FeeOnTransferERC20");
  const denied = fee.bond();
  await revertedTransaction(fee, "TransferFailed", fee.owner.lockBond, denied.terms);
  assert.equal(await fee.token.balanceOf(fee.vault.target), 0n);
  assert.equal(await fee.token.balanceOf(fee.principal.address), 20n * collateral);
  const f = await fixture(t, "NoReturnERC20");
  const bond = await lock(f);
  const payment = signed(f, bond);
  await settle(f, bond, payment);
  await claim(f, bond, alice, payment.amount);
  await withdraw(f, bond, collateral - payment.amount);
});

test("delisting a token stops new locks without freezing an existing bond", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  await rejects(f.vault, "NotAdmin", f.caller.setTokenAllowed.staticCall(f.token.target, false));
  await mined(f.vault.setTokenAllowed(f.token.target, false));
  assert.equal(await f.vault.tokenAllowed(f.token.target), false);
  await rejects(f.vault, "TokenNotAllowed", f.owner.lockBond.staticCall(f.bond().terms));
  await settle(f, bond, payment);
  await withdraw(f, bond, collateral - payment.amount);
  await claim(f, bond, alice, payment.amount);
});

test("the abi has no release, impair, expire or proof function from before", () => {
  const expected = [
    "acceptAdmin", "admin", "claim", "claimable", "deriveVaultId", "getBond", "lockBond",
    "paused", "pendingAdmin", "setPaused", "setTokenAllowed", "settleBond", "settlementDigest",
    "tokenAllowed", "transferAdmin", "withdraw",
  ].sort();
  for (const name of ["ChioBondVault", "interfaces/IChioBondVault"]) {
    const functions = artifact(name).abi.filter((item) => item.type === "function");
    assert.deepEqual(functions.map((item) => item.name).sort(), expected, name);
    const terms = functions.find((item) => item.name === "lockBond").inputs[0].components;
    assert.deepEqual(terms.map(({ name, type }) => [name, type]), [
      ["bondId", "bytes32"], ["facilityId", "bytes32"], ["principal", "address"],
      ["token", "address"], ["collateralAmount", "uint256"], ["reserveRequirementAmount", "uint256"],
      ["expiresAt", "uint256"], ["reserveRequirementRatioBps", "uint16"], ["operatorKeyId", "bytes32"],
      ["releaseKeyIdentifier", "bytes16"], ["releaseKey", "bytes32"], ["releaseKeyOfferDigest", "bytes32"],
    ]);
  }
});

test("a relay can recover the principal remainder of an expired slashed bond during pause", async (t) => {
  const f = await fixture(t);
  const bond = await lock(f);
  const payment = signed(f, bond);
  assert.ok(payment.amount > 0n && payment.amount < collateral);
  assert.notEqual(f.relay.address, f.admin.address);
  assert.notEqual(f.relay.address, f.principal.address);
  assert.ok(!payment.beneficiaries.includes(f.relay.address));
  await settle(f, bond, payment);
  await mined(f.vault.setPaused(true));
  await expire(f, bond);
  const receipt = await withdraw(f, bond, collateral - payment.amount);
  assert.ok(BigInt((await f.provider.getBlock(receipt.blockHash)).timestamp) > bond.terms.expiresAt);
  assert.equal(await f.vault.paused(), true);
  await state(f, bond, payment.amount, true, true);
  await rejects(f.vault, "BondAlreadyWithdrawn", f.caller.withdraw.staticCall(bond.key));
  await claim(f, bond, alice, payment.amount);
  assert.equal(await f.token.balanceOf(f.vault.target), 0n);
});
