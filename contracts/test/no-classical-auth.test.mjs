import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const src = fileURLToPath(new URL("../src/", import.meta.url));
const artifacts = fileURLToPath(new URL("../artifacts/", import.meta.url));
const production = [
  "ChioAnchorRegistry", "ChioEscrow", "ChioBondVault", "ChioPriceResolver", "lib/ChioLmots",
  "interfaces/IChioAnchorRegistry", "interfaces/IChioEscrow", "interfaces/IChioBondVault",
  "interfaces/IChioPriceResolver", "interfaces/IAggregatorV3", "interfaces/IERC20",
];

function files(root, prefix = "") {
  const result = [];
  for (const entry of readdirSync(join(root, prefix), { withFileTypes: true })) {
    const name = prefix + entry.name;
    if (entry.isDirectory()) result.push(...files(root, name + "/"));
    else {
      assert.ok(entry.isFile(), "unexpected filesystem entry " + name);
      result.push(name);
    }
  }
  return result.sort();
}

function productionArtifacts() {
  return files(artifacts).filter((path) => !path.startsWith("mocks/"));
}

test("no source file contains signature-recovery or typed-data code", () => {
  const paths = files(src).filter((path) => path.endsWith(".sol"));
  const forbidden = [
    /ecrecover|isValidSignature|ERC[-_]?1271|EIP[-_]?712|SECP256K1/i,
    /\\x19\\x01|\x19\x01|hex\s*["']1901/i,
    /permit\s*\(/i,
    /ChioMerkle|delegate|edKeyHash|settlementKey/i,
  ];
  for (const path of paths) {
    const source = readFileSync(join(src, path), "utf8");
    for (const pattern of forbidden) assert.doesNotMatch(source, pattern, path);
    assert.doesNotMatch(path, /identity|directory/i);
    if (path === "ChioAnchorRegistry.sol") assert.doesNotMatch(source, /msg\s*\.\s*sender/);
    if (path === "ChioEscrow.sol" || path === "ChioBondVault.sol") {
      assert.doesNotMatch(source, /IChioAnchorRegistry|IdentityRegistry/);
    }
  }
  assert.deepEqual(paths.filter((path) => !path.startsWith("mocks/")),
    production.map((stem) => stem + ".sol").sort());
});

// Only the final bytes argument of these exact LM-OTS methods may be called
// signature. The interface artifacts must describe the same two methods.
const release = "release(bytes32,bytes32,uint256,bytes)";
const settleBond = "settleBond(bytes32,bytes32,uint256,address[],uint256[],bytes)";
const signingMethods = new Map([
  ["ChioEscrow.json", release],
  ["interfaces/IChioEscrow.json", release],
  ["ChioBondVault.json", settleBond],
  ["interfaces/IChioBondVault.json", settleBond],
]);

function checkInput(input, path, permitted) {
  if (/^(signature|bindingProof|proof)$/i.test(input.name)) {
    assert.ok(permitted && input.name === "signature" && input.type === "bytes", path);
  }
  if (input.type.startsWith("tuple")) {
    for (const child of input.components) checkInput(child, path + "." + child.name, false);
  }
}

test("no production abi takes a signature or proof outside release and settleBond", () => {
  const seen = [];
  for (const file of productionArtifacts()) {
    const { abi } = JSON.parse(readFileSync(join(artifacts, file), "utf8"));
    for (const fn of abi) {
      if (fn.type !== "function" && fn.type !== "constructor") continue;
      const method = fn.name + "(" + fn.inputs.map((input) => input.type).join(",") + ")";
      const allowed = fn.type === "function" && signingMethods.get(file) === method;
      if (allowed) {
        assert.equal(fn.inputs.at(-1).name, "signature", file);
        seen.push(file);
      }
      fn.inputs.forEach((input, i) => {
        checkInput(input, file + ":" + method + "." + input.name, allowed && i === fn.inputs.length - 1);
      });
    }
  }
  assert.deepEqual(seen.sort(), [...signingMethods.keys()].sort());
});

test("the production artifact set is exactly the four contracts and the verifier library", () => {
  assert.ok(!files(artifacts).includes("mocks/Mock1271Admin.json"));
  assert.deepEqual(productionArtifacts(), production.map((stem) => stem + ".json").sort());
  for (const stem of production) {
    const artifact = JSON.parse(readFileSync(join(artifacts, stem + ".json"), "utf8"));
    assert.equal(artifact.contractName, stem.split("/").at(-1));
    assert.equal(artifact.sourceName, "src/" + stem + ".sol");
    assert.ok(Array.isArray(artifact.abi));
    const code = stem.startsWith("interfaces/") ? /^$/ : /^(?:[0-9a-f]{2})+$/i;
    assert.match(artifact.bytecode, code, stem);
    assert.match(artifact.deployedBytecode, code, stem);
  }
});
