import assert from "node:assert/strict";
import { hkdfSync } from "node:crypto";
import { readFileSync } from "node:fs";

import { candidate, publicKey, sha256, sign, u32 } from "./lmots-reference.mjs";

const directory = new URL("../../../crates/economy/chio-lms/vectors/", import.meta.url);

function read(name) {
  return JSON.parse(readFileSync(new URL(name, directory), "utf8"));
}

function hex(value, length) {
  assert.equal(typeof value, "string");
  assert.equal(value.length, length * 2);
  assert.match(value, /^[0-9a-f]+$/);
  return Buffer.from(value, "hex");
}

export function loadVectors() {
  const vectors = read("lmots_sha256_n32_w4.json");
  assert.equal(vectors.schema, "chio.lms.lmots-vectors.v1");
  assert.equal(vectors.cases.length, 9);
  return vectors.cases.map((row, i) => {
    const rfc = i === 0;
    assert.equal(row.source, rfc ? "rfc8554" : "chio-lms");
    assert.equal(row.q, rfc ? 3 : 0);
    const signature = hex(row.signature, 2180);
    assert.equal(signature.readUInt32BE(0), 3);
    return {
      source: row.source,
      identifier: hex(row.identifier, 16),
      q: row.q,
      k: hex(row.k, 32),
      message: hex(row.message, rfc ? 56 : 32),
      signature,
      contextInfo: rfc ? undefined : hex(row.context_info, 137),
    };
  });
}

// RFC 8554 Appendix F, Test Case 2, first LMS signature. The root is a
// published constant, independent of the candidate K and both vector files.
export function checkRfc({ identifier, q, k, message, signature }) {
  const rfc = read("rfc8554_test_case_2_sig0.json");
  assert.equal(rfc.source, "RFC 8554 Appendix F, Test Case 2");
  const root = "32a58885cd9ba0431235466bff9651c6c92124404d45fa53cf161c28f1ad5a8e";
  assert.equal(rfc.root, root);
  assert.equal(rfc.q, q);
  assert.deepEqual(hex(rfc.identifier, 16), identifier);
  assert.deepEqual(hex(rfc.message, 56), message);
  assert.deepEqual(hex(rfc.signature, 2180), signature);
  assert.deepEqual(publicKey(identifier, q, hex(rfc.seed, 32)), k);
  const recovered = candidate(identifier, q, message, signature);
  assert.deepEqual(recovered, k);

  assert.equal(rfc.auth_path.length, 10);
  let index = (1 << 10) + q;
  let node = sha256(identifier, u32(index), Buffer.of(0x82, 0x82), recovered);
  for (const encoded of rfc.auth_path) {
    const sibling = hex(encoded, 32);
    const children = index % 2 === 0 ? [node, sibling] : [sibling, node];
    index >>>= 1;
    node = sha256(identifier, u32(index), Buffer.of(0x83, 0x83), ...children);
  }
  assert.equal(index, 1);
  assert.equal(node.toString("hex"), root);
}

// Reconstruct all context fields from the C1 fixture recipe. Do not trust a
// vector's own context, identifier, randomizer or chain ends as an oracle.
export function checkChio({ identifier, q, k, message, signature, contextInfo }, index) {
  const field = (name) => sha256("chio-lms vector " + name + " " + index);
  const info = Buffer.concat([
    Buffer.of(index % 2 === 0 ? 1 : 2),
    field("chain_id"),
    field("contract").subarray(0, 20),
    field("subject"),
    field("party").subarray(0, 20),
    field("nonce"),
  ]);
  assert.deepEqual(contextInfo, info);
  const master = sha256("chio-lms vector master");
  const okm = Buffer.from(hkdfSync("sha512", master, "chio.lms.release-key.v1", info, 48));
  const seed = okm.subarray(0, 32);
  assert.deepEqual(identifier, okm.subarray(32));
  assert.deepEqual(message, sha256("chio-lms message " + index));
  assert.deepEqual(publicKey(identifier, q, seed), k);
  assert.deepEqual(sign(identifier, q, seed, message), signature);
  assert.deepEqual(candidate(identifier, q, message, signature), k);
}
