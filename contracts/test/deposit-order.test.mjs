import assert from "node:assert/strict";
import { test } from "node:test";

import { dataSlice, id } from "ethers";

import { deploy, startDevnet } from "./support/devnet.mjs";
import { escrowId, releaseKey, vaultId } from "./support/release.mjs";

async function mined(pending) {
  const receipt = await (await pending).wait();
  assert.equal(receipt.status, 1);
  return receipt;
}

async function fixture(t, name) {
  const { provider, wallets, stop } = await startDevnet();
  t.after(stop);
  const [admin, owner, beneficiary] = wallets;
  const contract = await deploy(name, admin, [admin.address]);
  const token = await deploy("mocks/MockERC20", admin, ["Deposit", "DEP", 6]);
  await mined(contract.setTokenAllowed(token.target, true));
  const { chainId } = await provider.getNetwork();
  const deadline = BigInt((await provider.getBlock("latest")).timestamp) + 10_800n;
  return { contract, token, owner, beneficiary, chainId, deadline };
}

function offerFields(label) {
  const identifier = dataSlice(id(label + "/identifier"), 0, 16);
  return {
    operatorKeyId: id("chio.deposit-order/operator"),
    releaseKeyIdentifier: identifier,
    releaseKey: releaseKey(id(label + "/seed"), identifier),
    releaseKeyOfferDigest: id(label + "/offer"),
  };
}

function escrow(f, label, maxAmount) {
  const terms = {
    capabilityId: id(label + "/capability"),
    depositor: f.owner.address,
    beneficiary: f.beneficiary.address,
    token: f.token.target,
    maxAmount,
    deadline: f.deadline,
    ...offerFields(label),
  };
  const key = escrowId(f.chainId, f.contract.target, terms);
  return {
    terms, key, amount: maxAmount,
    event: ["EscrowCreated", key, ...Object.values(terms)],
    state: [maxAmount, 0n, false, false, false],
  };
}

function bond(f, label, collateralAmount, reserveRequirementAmount) {
  const terms = {
    bondId: id(label + "/bond"),
    facilityId: id(label + "/facility"),
    principal: f.owner.address,
    token: f.token.target,
    collateralAmount,
    reserveRequirementAmount,
    expiresAt: f.deadline,
    reserveRequirementRatioBps: 2_500n,
    ...offerFields(label),
  };
  const key = vaultId(f.chainId, f.contract.target, terms);
  return {
    terms, key, amount: collateralAmount,
    // The event omits the reserve fields. Verify those in the stored tuple.
    event: [
      "BondLocked", key, terms.bondId, terms.facilityId, terms.principal, terms.token,
      collateralAmount, terms.expiresAt, terms.operatorKeyId, terms.releaseKeyIdentifier,
      terms.releaseKey, terms.releaseKeyOfferDigest,
    ],
    state: [collateralAmount, 0n, false, false],
  };
}

async function checkDeposit(f, deposit, entry) {
  assert.equal(await deposit.staticCall(entry.terms), entry.key);
  const receipt = await mined(deposit(entry.terms));
  assert.equal(receipt.from, f.owner.address);
  const events = receipt.logs
    .filter((log) => log.address === f.contract.target)
    .map((log) => {
      const decoded = f.contract.interface.parseLog(log);
      return [decoded.name, ...decoded.args];
    });
  assert.deepEqual(events, [entry.event]);
  return receipt;
}

async function checkDuplicate(f, deposit, entry, errorName) {
  await assert.rejects(deposit.staticCall(entry.terms), (error) => {
    assert.equal(error.code, "CALL_EXCEPTION");
    const data = error.data ?? error.info?.error?.data;
    assert.equal(data?.result ?? data, f.contract.interface.encodeErrorResult(errorName, []));
    return true;
  });
  const tx = await deposit(entry.terms, { gasLimit: 1_000_000n });
  await assert.rejects(tx.wait(), (error) => {
    assert.equal(error.code, "CALL_EXCEPTION");
    assert.equal(error.receipt.hash, tx.hash);
    assert.equal(error.receipt.status, 0);
    assert.equal(error.receipt.logs.length, 0);
    return true;
  });
}

async function checkOrder(f, a, b, { derive, deposit, read, duplicate }) {
  const { token, contract, owner } = f;
  const total = a.amount + b.amount;
  const funds = 2n * total;

  async function balances(held, allowance) {
    assert.equal(await token.balanceOf(owner.address), funds - held);
    assert.equal(await token.balanceOf(contract.target), held);
    assert.equal(await token.allowance(owner.address, contract.target), allowance);
  }

  async function stored(entry) {
    const [terms, ...state] = await read(entry.key);
    assert.deepEqual(Array.from(terms), Object.values(entry.terms));
    assert.deepEqual(state, entry.state);
    assert.equal(await derive(entry.terms), entry.key);
  }

  // Both off-chain predictions precede the first token approval and deposit.
  assert.notEqual(a.key, b.key);
  assert.equal(await derive(a.terms), a.key);
  assert.equal(await derive(b.terms), b.key);
  await mined(token.mint(owner.address, funds));
  await mined(token.connect(owner).approve(contract.target, total));
  await balances(0n, total);

  const first = await checkDeposit(f, deposit, b);
  await balances(b.amount, a.amount);
  await stored(b);
  const [, pending] = await read(a.key);
  assert.equal(pending, 0n);
  assert.equal(await derive(a.terms), a.key);

  const second = await checkDeposit(f, deposit, a);
  assert.ok(first.blockNumber < second.blockNumber);
  await balances(total, 0n);
  await stored(a);
  await stored(b);

  // Leave enough funds and allowance to repeat both deposits. Each failure
  // must preserve both records, even the one that was not replayed.
  await mined(token.connect(owner).approve(contract.target, total));
  await balances(total, total);
  for (const entry of [a, b]) {
    await checkDuplicate(f, deposit, entry, duplicate);
    await balances(total, total);
    await stored(a);
    await stored(b);
  }
}

test("escrow IDs survive funding B before A and replaying each deposit", async (t) => {
  const f = await fixture(t, "ChioEscrow");
  const a = escrow(f, "chio.deposit-order/escrow/a", 210_000n);
  const b = escrow(f, "chio.deposit-order/escrow/b", 220_000n);
  await checkOrder(f, a, b, {
    derive: f.contract.deriveEscrowId,
    deposit: f.contract.connect(f.owner).createEscrow,
    read: f.contract.getEscrow,
    duplicate: "EscrowAlreadyExists",
  });
});

test("vault IDs survive locking B before A and replaying each deposit", async (t) => {
  const f = await fixture(t, "ChioBondVault");
  const a = bond(f, "chio.deposit-order/bond/a", 1_100_000n, 275_000n);
  const b = bond(f, "chio.deposit-order/bond/b", 1_200_000n, 300_000n);
  await checkOrder(f, a, b, {
    derive: f.contract.deriveVaultId,
    deposit: f.contract.connect(f.owner).lockBond,
    read: f.contract.getBond,
    duplicate: "BondAlreadyExists",
  });
});
