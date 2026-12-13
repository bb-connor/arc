import assert from "node:assert/strict";
import { test } from "node:test";

import { ZeroAddress, id } from "ethers";

import { deploy, startDevnet } from "./support/devnet.mjs";

async function fixture(t, name) {
  const { wallets, stop } = await startDevnet();
  t.after(stop);
  const [admin, successor] = wallets;
  const original = await deploy(name, admin, [admin.address]);
  return { admin, successor, original, interim: original.connect(successor) };
}

async function mined(pending) {
  const receipt = await (await pending).wait();
  assert.equal(receipt.status, 1);
}

async function refuses(name, method, ...args) {
  await assert.rejects(method.staticCall(...args), (error) => {
    assert.equal(error.code, "CALL_EXCEPTION");
    const data = error.data ?? error.info?.error?.data;
    assert.equal(data?.result ?? data, id(name + "()").slice(0, 10), name);
    return true;
  });
}

async function returnControl({ admin, successor, original, interim }) {
  await mined(interim.transferAdmin(admin.address));
  assert.equal(await original.admin(), successor.address);
  assert.equal(await original.pendingAdmin(), admin.address);
  await refuses("NotAdmin", original.setPaused, true);

  await mined(original.acceptAdmin());
  assert.equal(await original.admin(), admin.address);
  assert.equal(await original.pendingAdmin(), ZeroAddress);
  await refuses("NotAdmin", interim.setPaused, true);
  assert.equal(await original.paused(), false);
  await mined(original.setPaused(true));
  assert.equal(await original.paused(), true);
}

test("escrow returns pause authority only when the original admin accepts", async (t) => {
  const f = await fixture(t, "ChioEscrow");
  await mined(f.original.transferAdmin(f.successor.address));
  await refuses("NotPendingAdmin", f.original.acceptAdmin);
  await mined(f.interim.acceptAdmin());
  await returnControl(f);
});

test("bond vault transfers allowlist authority and returns control in two steps", async (t) => {
  const f = await fixture(t, "ChioBondVault");
  const { admin, successor, original, interim } = f;
  const token = await deploy("mocks/FeeOnTransferERC20", admin, ["Fee Token", "FEE", 6, 100]);

  await refuses("InvalidTerms", original.transferAdmin, ZeroAddress);
  await mined(original.transferAdmin(successor.address));
  assert.equal(await original.admin(), admin.address);
  assert.equal(await original.pendingAdmin(), successor.address);
  await refuses("NotPendingAdmin", original.acceptAdmin);

  await mined(interim.acceptAdmin());
  assert.equal(await original.admin(), successor.address);
  assert.equal(await original.pendingAdmin(), ZeroAddress);
  await refuses("NotAdmin", original.setTokenAllowed, token.target, true);
  assert.equal(await original.tokenAllowed(token.target), false);
  await mined(interim.setTokenAllowed(token.target, true));
  assert.equal(await original.tokenAllowed(token.target), true);

  await returnControl(f);
});

test("pause and resume events identify the acting administrator on both contracts", async (t) => {
  for (const name of ["ChioEscrow", "ChioBondVault"]) {
    const { successor, original, interim } = await fixture(t, name);
    await mined(original.transferAdmin(successor.address));
    await mined(interim.acceptAdmin());
    assert.equal(await original.admin(), successor.address);
    await refuses("NotAdmin", original.setPaused, true);

    for (const paused of [true, false]) {
      const receipt = await (await interim.setPaused(paused)).wait();
      assert.equal(receipt.status, 1);
      assert.equal(receipt.from, successor.address);
      const logs = receipt.logs.filter((log) => log.address === original.target);
      assert.equal(logs.length, 1);
      const event = original.interface.parseLog(logs[0]);
      assert.equal(event.name, "PausedSet");
      assert.deepEqual(Array.from(event.args), [successor.address, paused]);
      assert.equal(await original.paused(), paused);
    }
  }
});
