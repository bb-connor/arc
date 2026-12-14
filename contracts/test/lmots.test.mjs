import assert from "node:assert/strict";
import { randomBytes, randomInt } from "node:crypto";
import { after, test } from "node:test";

import { candidate, digits, publicKey, sample, sha256, sign, u32 } from "./support/lmots-reference.mjs";
import { checkChio, checkRfc, loadVectors } from "./support/vectors.mjs";

const [rfc, ...chio] = loadVectors();
const valid = chio[0];
let devnet;
let deployment;

// Keep the two JavaScript known-answer tests runnable without an EVM or artifacts.
async function startHarness() {
  const { deploy, startDevnet } = await import("./support/devnet.mjs");
  devnet = await startDevnet();
  return deploy("mocks/ChioLmotsHarness", devnet.wallets[0]);
}

function harness() {
  deployment ??= startHarness();
  return deployment;
}

after(async () => {
  if (devnet) await devnet.stop();
});

async function check({ identifier, q, k, message, signature }, expected, label = "") {
  const recovered = candidate(identifier, q, message, signature);
  assert.equal(recovered?.equals(k) ?? false, expected, "JavaScript " + label);
  const contract = await harness();
  const args = [identifier, q, k, message, signature];
  const [library, reference] = await Promise.all([
    contract.verify(...args),
    contract.verifyReference(...args),
  ]);
  assert.equal(library, expected, "verify " + label);
  assert.equal(reference, expected, "verifyReference " + label);
}

function flip(input, bit) {
  assert.ok(bit >= 0 && bit < input.length * 8);
  const copy = Buffer.from(input);
  copy[bit >>> 3] ^= 1 << (bit & 7);
  return copy;
}

async function rejectSignature(signature, label) {
  await check({ ...valid, signature }, false, label);
}

test("the javascript reference recovers the same candidate key as the rfc case folded to the published root", () => {
  checkRfc(rfc);
});

test("the javascript reference reproduces every chio-lms vector byte for byte", () => {
  chio.forEach(checkChio);
});

test("rfc 8554 test case 2 sig[0] verifies", async () => {
  await check(rfc, true);
});

test("every chio-lms vector verifies", async () => {
  for (const [i, row] of chio.entries()) await check(row, true, "vector " + i);
});

test("256 signatures from the javascript reference verify", async () => {
  for (let i = 0; i < 256; i++) await check(sample("valid", i), true, "sample " + i);
});

test("library and reference contract agree on 256 valid and 256 corrupted signatures", async () => {
  for (let i = 0; i < 256; i++) {
    const row = sample("agreement", i, 0xffffffff - i);
    await check(row, true, "valid " + i);
    // Cover every chain and all bit positions, keeping the type and C intact.
    const signature = flip(row.signature, 36 * 8 + (i % 67) * 256 + i);
    await check({ ...row, signature }, false, "corrupted " + i);
  }
});

test("arbitrary message bytes verify across SHA-256 padding and ABI word boundaries", async () => {
  for (const length of [0, 1, 2, 9, 10, 31, 33, 63, 64, 65, 257]) {
    const identifier = sha256("chio.lmots.test.v1/boundary/I", u32(length)).subarray(0, 16);
    const seed = sha256("chio.lmots.test.v1/boundary/seed", u32(length));
    const message = Buffer.alloc(length, 0xa5);
    const q = 0x01020304;
    const k = publicKey(identifier, q, seed);
    const signature = sign(identifier, q, seed, message);
    const row = { identifier, q, k, message, signature };
    await check(row, true, "length " + length);
    const padded = Buffer.concat([message, Buffer.of(0)]);
    await check({ ...row, message: padded }, false, "padded " + length);
  }
});

test("wrong message is rejected", async () => {
  await check({ ...valid, message: flip(valid.message, 0) }, false);
  await check({ ...valid, message: Buffer.from("a different message") }, false);
});

test("one flipped bit in the typecode is rejected", async () => {
  await rejectSignature(flip(valid.signature, 0));
});

test("one flipped bit in the randomizer C is rejected", async () => {
  await rejectSignature(flip(valid.signature, 4 * 8));
});

test("one flipped bit in each of the 67 chain elements is rejected", async () => {
  for (let i = 0; i < 67; i++) {
    await rejectSignature(flip(valid.signature, 36 * 8 + 256 * i + i), "chain " + i);
  }
});

test("wrong typecodes are rejected", async () => {
  for (const type of [0, 1, 2, 4, 0xffffffff]) {
    const signature = Buffer.concat([u32(type), valid.signature.subarray(4)]);
    await rejectSignature(signature, "type " + type);
  }
});

test("wrong lengths are rejected without reverting", async () => {
  const twice = Buffer.concat([valid.signature, valid.signature]);
  for (const length of [0, 4, 2179, 2181, 4360]) {
    await rejectSignature(twice.subarray(0, length), "length " + length);
  }
});

test("wrong identifier is rejected", async () => {
  await check({ ...valid, identifier: flip(valid.identifier, 127) }, false);
});

test("wrong q is rejected", async () => {
  await check({ ...valid, q: 1 }, false);
  await check({ ...rfc, q: 0 }, false);
});

test("wrong public key is rejected", async () => {
  await check({ ...valid, k: flip(valid.k, 255) }, false);
});

test("a signature under another key is rejected", async () => {
  const { identifier, q, message } = valid;
  const seed = sha256("chio.lmots.test.v1/other-key");
  const signature = sign(identifier, q, seed, message);
  const k = publicKey(identifier, q, seed);
  assert.notDeepEqual(k, valid.k);
  await check({ ...valid, signature, k }, true);
  await rejectSignature(signature);
});

test("a valid signature for one message is rejected for a second message under the same key", async () => {
  await check(valid, true);
  await check({ ...valid, message: chio[1].message }, false);
});

test("swapping two chain elements is rejected", async () => {
  const signature = Buffer.from(valid.signature);
  valid.signature.copy(signature, 36, 68, 100);
  valid.signature.copy(signature, 68, 36, 68);
  await rejectSignature(signature);
});

test("all-zero and all-0xff signatures are rejected", async () => {
  for (const fill of [0, 0xff]) {
    const signature = Buffer.alloc(2180, fill);
    await rejectSignature(signature);
    // A well-formed header must also reject the same body.
    signature.writeUInt32BE(3);
    await rejectSignature(signature);
  }
});

test("verify never reverts on 512 random byte strings of random length", async () => {
  for (let i = 0; i < 512; i++) {
    const signature = randomBytes(randomInt(0, 4361));
    await rejectSignature(signature, "random " + i + " length " + signature.length);
  }
});

test("digit extraction matches hand-computed cases", async () => {
  const contract = await harness();
  for (const [byte, expected] of [
    [0x00, [...Array(64).fill(0), 3, 12, 0]],
    [0xff, [...Array(64).fill(15), 0, 0, 0]],
    [0x1e, [...Array(32).fill([1, 14]).flat(), 1, 14, 0]],
  ]) {
    const Q = Buffer.alloc(32, byte);
    assert.deepEqual(digits(Q), expected);
    assert.deepEqual(Array.from(await contract.digitsOf(Q), Number), expected);
  }
});
