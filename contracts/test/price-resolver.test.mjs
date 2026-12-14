import assert from "node:assert/strict";
import { test } from "node:test";

import { ZeroAddress, id } from "ethers";

import { deploy, startDevnet } from "./support/devnet.mjs";

const PAIR = [id("ETH"), id("USD")];
const PRICE = 3000n * 10n ** 8n;
const NOW = 2_000_000_000n;
const HOUR = 3600n;
const HEALTHY_SINCE = NOW - 7200n;

async function fixture(t) {
  const { provider, wallets, stop } = await startDevnet();
  t.after(stop);
  const [admin, nominee, other] = wallets;
  const sequencer = await deploy("mocks/MockAggregatorV3", admin, [0, "Base Sequencer Uptime", 0]);
  const price = await deploy("mocks/MockAggregatorV3", admin, [8, "ETH / USD", PRICE]);
  const resolver = await deploy("ChioPriceResolver", admin, [admin.address, sequencer.target]);
  return { provider, admin, nominee, other, sequencer, price, resolver };
}

async function mined(transaction) {
  const receipt = await (await transaction).wait();
  assert.equal(receipt.status, 1);
  return receipt;
}

async function emitted(resolver, transaction, name, args) {
  const receipt = await mined(transaction);
  assert.equal(receipt.logs.length, 1);
  const [log] = receipt.logs;
  assert.equal(log.address, resolver.target);
  const event = resolver.interface.parseLog(log);
  assert.equal(event.name, name);
  assert.deepEqual(event.args.toObject(), args);
}

async function refuses(name, method, ...args) {
  await assert.rejects(method.staticCall(...args), (error) => {
    assert.equal(error.code, "CALL_EXCEPTION");
    const data = error.data ?? error.info?.error?.data;
    assert.equal(data?.result ?? data, id(name + "()").slice(0, 10), name);
    return true;
  });
}

// Mine the exact read block after writing mock rounds. No transaction or
// host clock tick may move a boundary between this check and the view calls.
async function at(provider, timestamp) {
  await provider.send("evm_mine", [Number(timestamp)]);
  assert.equal(BigInt((await provider.getBlock("latest")).timestamp), timestamp);
}

async function priceEquals(resolver, updatedAt) {
  assert.deepEqual([...(await resolver.getPrice(...PAIR))], [PRICE, 8n, updatedAt]);
}

async function healthy(t) {
  const f = await fixture(t);
  const { provider, resolver, price, sequencer } = f;
  await mined(resolver.registerFeed(...PAIR, price.target, HOUR));
  await mined(sequencer.setRoundData(1, 0n, HEALTHY_SINCE, HEALTHY_SINCE, 1));
  await mined(price.setRoundData(1, PRICE, NOW, NOW, 1));
  await at(provider, NOW);
  assert.deepEqual([...(await resolver.sequencerStatus())], [true, HEALTHY_SINCE]);
  await priceEquals(resolver, NOW);
  return f;
}

test("resolver admin handoff requires acceptance and removes the former admin's authority", async (t) => {
  const { resolver, admin, nominee, other, price } = await fixture(t);
  const incoming = resolver.connect(nominee);
  assert.equal(typeof resolver.transferAdmin, "function");
  assert.equal(typeof resolver.acceptAdmin, "function");
  await refuses("ZeroAddress", resolver.transferAdmin, ZeroAddress);
  assert.equal(await resolver.pendingAdmin(), ZeroAddress);

  await emitted(resolver, resolver.transferAdmin(nominee.address), "AdminTransferStarted", {
    currentAdmin: admin.address,
    pendingAdmin: nominee.address,
  });
  assert.equal(await resolver.admin(), admin.address);
  assert.equal(await resolver.pendingAdmin(), nominee.address);
  await refuses("NotPendingAdmin", resolver.acceptAdmin);
  await emitted(resolver, incoming.acceptAdmin(), "AdminTransferred", {
    previousAdmin: admin.address,
    newAdmin: nominee.address,
  });
  assert.equal(await resolver.admin(), nominee.address);
  assert.equal(await resolver.pendingAdmin(), ZeroAddress);

  await refuses("NotAdmin", resolver.transferAdmin, other.address);
  await refuses("NotAdmin", resolver.registerFeed, ...PAIR, price.target, HOUR);
  await emitted(resolver, incoming.transferAdmin(admin.address), "AdminTransferStarted", {
    currentAdmin: nominee.address,
    pendingAdmin: admin.address,
  });
  await emitted(resolver, resolver.acceptAdmin(), "AdminTransferred", {
    previousAdmin: nominee.address,
    newAdmin: admin.address,
  });
  assert.equal(await resolver.admin(), admin.address);
  assert.equal(await resolver.pendingAdmin(), ZeroAddress);
});

test("feed registration accepts one second through seven days inclusive", async (t) => {
  const { resolver, price } = await fixture(t);
  const limit = await resolver.MAX_FEED_STALENESS_SECONDS();
  assert.equal(limit, 7n * 24n * HOUR);
  await refuses("InvalidStaleness", resolver.registerFeed, ...PAIR, price.target, 0n);
  await refuses("InvalidStaleness", resolver.registerFeed, ...PAIR, price.target, limit + 1n);
  for (const age of [1n, limit]) {
    await emitted(resolver, resolver.registerFeed(...PAIR, price.target, age), "FeedRegistered", {
      base: PAIR[0],
      quote: PAIR[1],
      aggregator: price.target,
      maxStalenessSeconds: age,
    });
  }
});

test("price reads reject non-positive answers, incomplete rounds and invalid times", async (t) => {
  const { provider, resolver, price } = await healthy(t);
  for (const [error, round] of [
    ["InvalidPrice", [2, 0n, NOW, NOW, 2]],
    ["InvalidPrice", [2, -1n, NOW, NOW, 2]],
    ["InvalidTimestamp", [3, PRICE, NOW, 0n, 3]],
    ["InvalidTimestamp", [3, PRICE, 0n, NOW, 3]],
    ["InvalidTimestamp", [4, PRICE, NOW + 60n, NOW + 60n, 4]],
    ["InvalidTimestamp", [4, PRICE, NOW, NOW + 1n, 4]],
    ["InvalidRound", [10, PRICE, NOW, NOW, 9]],
    ["InvalidRound", [0, PRICE, NOW, NOW, 0]],
    ["InvalidTimestamp", [11, PRICE, NOW + 30n, NOW, 11]],
    ["InvalidTimestamp", [11, PRICE, NOW - 1n, NOW - 2n, 11]],
  ]) {
    await mined(price.setRoundData(...round));
    await at(provider, NOW);
    await refuses(error, resolver.getPrice, ...PAIR);
  }
  await mined(price.setRoundData(12, PRICE, NOW - 5n, NOW, 12));
  await at(provider, NOW);
  await priceEquals(resolver, NOW);
});

test("price remains fresh through the configured age measured from the last update", async (t) => {
  const { provider, resolver, price } = await healthy(t);
  await mined(price.setRoundData(5, PRICE, HEALTHY_SINCE, HEALTHY_SINCE, 5));
  await at(provider, NOW);
  await refuses("StalePrice", resolver.getPrice, ...PAIR);
  await mined(price.setRoundData(6, PRICE, NOW - 5n, NOW, 6));
  await at(provider, NOW + HOUR);
  await priceEquals(resolver, NOW);
  await at(provider, NOW + HOUR + 1n);
  await refuses("StalePrice", resolver.getPrice, ...PAIR);
});

test("sequencer downtime and invalid sequencer rounds prevent healthy price reads", async (t) => {
  const { provider, resolver, sequencer } = await healthy(t);
  await mined(sequencer.setRoundData(2, 1n, NOW, NOW, 2));
  await at(provider, NOW);
  assert.deepEqual([...(await resolver.sequencerStatus())], [false, NOW]);
  await refuses("SequencerDown", resolver.getPrice, ...PAIR);

  for (const [error, round] of [
    ["InvalidTimestamp", [3, 0n, 0n, NOW, 3]],
    ["InvalidTimestamp", [3, 0n, HEALTHY_SINCE, 0n, 3]],
    ["InvalidTimestamp", [4, 0n, NOW + 60n, NOW + 60n, 4]],
    ["InvalidTimestamp", [4, 0n, HEALTHY_SINCE, NOW + 1n, 4]],
    ["InvalidRound", [10, 0n, HEALTHY_SINCE, HEALTHY_SINCE, 9]],
    ["InvalidRound", [0, 0n, HEALTHY_SINCE, HEALTHY_SINCE, 0]],
    ["InvalidTimestamp", [11, 0n, NOW - 7000n, HEALTHY_SINCE, 11]],
  ]) {
    await mined(sequencer.setRoundData(...round));
    await at(provider, NOW);
    await refuses(error, resolver.sequencerStatus);
    await refuses(error, resolver.getPrice, ...PAIR);
  }
});

test("sequencer recovery blocks reads through the full grace hour measured from start", async (t) => {
  const { provider, resolver, sequencer } = await healthy(t);
  await mined(sequencer.setRoundData(5, 0n, NOW, NOW, 5));
  await at(provider, NOW);
  await refuses("SequencerGracePeriodActive", resolver.getPrice, ...PAIR);

  await mined(sequencer.setRoundData(6, 0n, HEALTHY_SINCE, HEALTHY_SINCE, 6));
  await at(provider, NOW);
  await priceEquals(resolver, NOW);

  // A later feed update does not restart the recovery clock.
  const recoveredAt = NOW - HOUR;
  await mined(sequencer.setRoundData(7, 0n, recoveredAt, NOW, 7));
  await at(provider, NOW);
  assert.deepEqual([...(await resolver.sequencerStatus())], [true, recoveredAt]);
  await refuses("SequencerGracePeriodActive", resolver.getPrice, ...PAIR);
  await at(provider, NOW + 1n);
  await priceEquals(resolver, NOW);
});
