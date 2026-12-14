import assert from "node:assert/strict";
import { test } from "node:test";

import { AbiCoder, Interface, ZeroHash, id, toBeHex } from "ethers";

import { artifact, deploy, startDevnet } from "./support/devnet.mjs";
import { anchorId } from "./support/registries.mjs";

const coder = AbiCoder.defaultAbiCoder();
const max64 = (1n << 64n) - 1n;
const tuple = ["0x" + "01".repeat(32), 7n, id("anchor/root"), 101n];
const anchorTypes = ["bytes32", "uint64", "bytes32", "uint64"];
const anchored = "Anchored(bytes32,bytes32,uint64,bytes32,uint64,uint64)";
const selector = (signature) => id(signature).slice(0, 10);

async function fixture(t) {
  const devnet = await startDevnet();
  t.after(devnet.stop);
  const registry = await deploy("ChioAnchorRegistry", devnet.wallets[0]);
  return { ...devnet, registry };
}

async function publish({ registry, provider }, sender, args) {
  const tx = await registry.connect(sender).anchor(...args, { gasLimit: 200_000n });
  const receipt = await tx.wait();
  assert.equal(receipt.status, 1);
  assert.equal(receipt.from, await sender.getAddress());
  const block = await provider.getBlock(receipt.blockNumber);
  return { receipt, timestamp: BigInt(block.timestamp) };
}

async function firstWrite(f, sender, args) {
  const key = anchorId(...args);
  assert.equal(await f.registry.anchoredAt(key), 0n);
  const [returnedId, time] = await f.registry.connect(sender).anchor.staticCall(...args);
  assert.equal(returnedId, key);
  assert.equal(time, BigInt((await f.provider.getBlock("latest")).timestamp));
  assert.ok(time > 0n && time <= max64);
  const { receipt, timestamp } = await publish(f, sender, args);
  assert.ok(timestamp > 0n);
  assert.equal(await f.registry.anchoredAt(key), timestamp);
  assert.equal(receipt.logs.length, 1);
  const [log] = receipt.logs;
  const [operator, sequence, root, size] = args;
  assert.equal(log.address, f.registry.target);
  assert.deepEqual([...log.topics], [id(anchored), key, operator, toBeHex(sequence, 32)]);
  assert.equal(log.data, coder.encode(["bytes32", "uint64", "uint64"], [root, size, timestamp]));
  return timestamp;
}

async function repeat(f, first, second) {
  const key = anchorId(...tuple);
  const original = await firstWrite(f, first, tuple);
  await f.provider.send("evm_increaseTime", [60]);
  await f.provider.send("evm_mine", []);
  const returned = await f.registry.connect(second).anchor.staticCall(...tuple);
  assert.deepEqual([...returned], [key, original]);
  const { receipt, timestamp } = await publish(f, second, tuple);
  assert.ok(timestamp > original);
  assert.equal(receipt.logs.length, 0);
  assert.equal(await f.registry.anchoredAt(key), original);
}

test("anchor id matches the independent computation and changes with every argument", async (t) => {
  const { registry } = await fixture(t);
  const original = anchorId(...tuple);
  assert.equal(await registry.anchorId(...tuple), original);
  const seen = new Set([original]);
  const replacements = ["0x" + "02".repeat(32), 8n, id("anchor/other-root"), 102n];
  for (const [index, replacement] of replacements.entries()) {
    const changed = [...tuple];
    changed[index] = replacement;
    const key = anchorId(...changed);
    assert.equal(await registry.anchorId(...changed), key);
    assert.ok(!seen.has(key), "collision changing argument " + index);
    seen.add(key);
  }
});

test("first anchor stores the block time and emits", async (t) => {
  const f = await fixture(t);
  await firstWrite(f, f.wallets[0], tuple);
});

test("anchor can be sent by any account", async (t) => {
  const f = await fixture(t);
  for (const [i, sender] of f.wallets.entries()) {
    await firstWrite(f, sender, [tuple[0], BigInt(i), tuple[2], tuple[3]]);
  }
});

test("repeat anchor keeps the first time, emits nothing and does not revert", async (t) => {
  const f = await fixture(t);
  await repeat(f, f.wallets[0], f.wallets[0]);
});

test("repeat anchor from a different account keeps the first time", async (t) => {
  const f = await fixture(t);
  assert.notEqual(f.wallets[1].address, f.wallets[0].address);
  await repeat(f, f.wallets[1], f.wallets[0]);
});

async function refusesInvalidAnchor(registry, args) {
  await assert.rejects(registry.anchor.staticCall(...args), (error) => {
    assert.equal(error.code, "CALL_EXCEPTION");
    const data = error.data ?? error.info?.error?.data;
    assert.equal(data?.result ?? data, selector("InvalidAnchor()"));
    return true;
  });
}

test("anchor rejects a zero key id, a zero root and a zero tree size", async (t) => {
  const { registry } = await fixture(t);
  for (const [index, value] of [[0, ZeroHash], [2, ZeroHash], [3, 0n]]) {
    const args = [...tuple];
    args[index] = value;
    await refusesInvalidAnchor(registry, args);
    const tx = await registry.anchor(...args, { gasLimit: 200_000n });
    await assert.rejects(tx.wait(), (error) => {
      assert.equal(error.code, "CALL_EXCEPTION");
      assert.equal(error.receipt.status, 0);
      assert.equal(error.receipt.logs.length, 0);
      return true;
    });
    assert.equal(await registry.anchoredAt(anchorId(...args)), 0n);
  }
});

test("zero block time cannot mark a first write or invalidate an existing anchor", async (t) => {
  const f = await fixture(t);
  const original = await firstWrite(f, f.wallets[1], tuple);
  // Mine an explicit timestamp, then simulate both calls at this same block.
  await f.provider.send("evm_mine", [{ timestamp: 0 }]);
  assert.equal((await f.provider.getBlock("latest")).timestamp, 0);
  const fresh = [tuple[0], 0n, tuple[2], tuple[3]];
  await refusesInvalidAnchor(f.registry, fresh);
  assert.equal(await f.registry.anchoredAt(anchorId(...fresh)), 0n);
  const repeated = await f.registry.anchor.staticCall(...tuple);
  assert.deepEqual([...repeated], [anchorId(...tuple), original]);
});

test("two roots for the same key id and sequence are both recorded under different ids", async (t) => {
  const f = await fixture(t);
  const other = [tuple[0], tuple[1], id("anchor/conflicting-root"), tuple[3]];
  assert.notEqual(anchorId(...tuple), anchorId(...other));
  const first = await firstWrite(f, f.wallets[1], tuple);
  await f.provider.send("evm_increaseTime", [60]);
  const second = await firstWrite(f, f.wallets[1], other);
  assert.ok(second > first);
  assert.equal(await f.registry.anchoredAt(anchorId(...tuple)), first);
  assert.equal(await f.registry.anchoredAt(anchorId(...other)), second);
});

test("anchoredAt of an unknown id is zero", async (t) => {
  const f = await fixture(t);
  await firstWrite(f, f.wallets[0], tuple);
  assert.equal(await f.registry.anchoredAt(id("unknown")), 0n);
  assert.equal(await f.registry.anchoredAt(ZeroHash), 0n);
});

test("the abi has exactly anchorId, anchor and anchoredAt", () => {
  const expected = {
    anchorId: [anchorTypes, "pure", ["bytes32"]],
    anchor: [anchorTypes, "nonpayable", ["bytes32", "uint64"]],
    anchoredAt: [["bytes32"], "view", ["uint64"]],
  };
  for (const name of ["ChioAnchorRegistry", "interfaces/IChioAnchorRegistry"]) {
    const { abi } = artifact(name);
    const iface = new Interface(abi);
    const functions = abi.filter((entry) => entry.type === "function");
    assert.deepEqual(functions.map((entry) => entry.name).sort(), Object.keys(expected).sort());
    assert.equal(iface.deploy.inputs.length, 0);
    assert.ok(!abi.some((entry) => entry.type === "fallback" || entry.type === "receive"));
    for (const fn of functions) {
      const [inputs, mutability, outputs] = expected[fn.name];
      assert.deepEqual(fn.inputs.map((input) => input.type), inputs);
      assert.deepEqual(fn.outputs.map((output) => output.type), outputs);
      assert.equal(fn.stateMutability, mutability);
      const signature = fn.name + "(" + inputs.join(",") + ")";
      assert.equal(iface.getFunction(fn.name).selector, selector(signature));
    }
    const events = abi.filter((entry) => entry.type === "event");
    assert.equal(events.length, 1);
    assert.equal(events[0].anonymous, false);
    assert.deepEqual(events[0].inputs.map((input) => input.indexed), [true, true, true, false, false, false]);
    assert.equal(iface.getEvent("Anchored").topicHash, id(anchored));
  }
});

test("sequence zero and uint64 maxima work without a sequence or tree size ordering rule", async (t) => {
  const f = await fixture(t);
  for (const [sequence, size] of [[max64, max64], [0n, 1n], [0n, max64]]) {
    const args = [tuple[0], sequence, tuple[2], size];
    assert.equal(await f.registry.anchorId(...args), anchorId(...args));
    await firstWrite(f, f.wallets[1], args);
  }
});

test("both uint64 arguments reject noncanonical high bits in raw calldata", async (t) => {
  const { registry, provider } = await fixture(t);
  // Encode wider words to reach the contract decoder, bypassing local uint64 checks.
  function rawCall(method, args) {
    const words = coder.encode(["bytes32", "uint256", "bytes32", "uint256"], args);
    const data = selector(method + "(" + anchorTypes.join(",") + ")") + words.slice(2);
    return provider.call({ to: registry.target, data });
  }
  const key = anchorId(...tuple);
  const time = BigInt((await provider.getBlock("latest")).timestamp);
  assert.equal(await rawCall("anchorId", tuple), key);
  assert.equal(await rawCall("anchor", tuple), coder.encode(["bytes32", "uint64"], [key, time]));
  for (const index of [1, 3]) {
    const args = [...tuple];
    args[index] += 1n << 64n;
    assert.throws(() => anchorId(...args), { code: "INVALID_ARGUMENT" });
    for (const method of ["anchorId", "anchor"]) {
      await assert.rejects(rawCall(method, args), { code: "CALL_EXCEPTION" });
    }
  }
  assert.equal(await registry.anchoredAt(anchorId(...tuple)), 0n);
});
