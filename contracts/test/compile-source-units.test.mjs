import assert from "node:assert/strict";
import { test } from "node:test";
import solc from "solc";
import { compileSourceUnits } from "../scripts/compile.mjs";

function source(body) {
  return { content: "// SPDX-License-Identifier: Apache-2.0\npragma solidity ^0.8.30;\n" + body };
}

const main = "src/Main.sol";
const base = "src/lib/Base.sol";
const value = "src/lib/Value.sol";
const fixture = {
  [main]: source([
    'import {Base} from "./lib/Base.sol";',
    "contract Main is Base {",
    "  uint256 public immutable extra = 23;",
    "  function total() external view returns (uint256) { return start + extra; }",
    "}",
    "interface AlsoHere { function total() external view returns (uint256); }",
  ].join("\n")),
  [base]: source([
    'import {Value} from "./Value.sol";',
    "contract Base { uint256 public immutable start = Value.number(); }",
  ].join("\n")),
  [value]: source("library Value { function number() internal pure returns (uint256) { return 7; } }"),
};

test("unrelated sources leave raw compiler output and immutable reference IDs unchanged", () => {
  const first = compileSourceUnits(solc, fixture);
  const added = compileSourceUnits(solc, {
    "src/Before.sol": source("contract Before { uint256 public immutable unused = 31; }"),
    ...fixture,
  });
  const deployed = first[main].Main.evm.deployedBytecode;
  assert.equal(Object.keys(deployed.immutableReferences).length, 2);
  assert.deepEqual(Object.keys(first[main]).sort(), ["AlsoHere", "Main"]);
  assert.deepEqual(Object.keys(first).sort(), Object.keys(fixture).sort());
  assert.ok(added["src/Before.sol"].Before);
  for (const name of Object.keys(fixture)) {
    assert.equal(JSON.stringify(added[name]), JSON.stringify(first[name]), name);
  }
});

test("changes to transitive imports reach the root contract", () => {
  const original = compileSourceUnits(solc, fixture);
  const updated = compileSourceUnits(solc, {
    ...fixture,
    [value]: source("library Value { function number() internal pure returns (uint256) { return 11; } }"),
  });
  assert.notEqual(original[main].Main.evm.bytecode.object, updated[main].Main.evm.bytecode.object);
  assert.notEqual(original[main].Main.metadata, updated[main].Main.metadata);
});

test("missing imports stop compilation without falling back to files on disk", () => {
  assert.throws(
    () => compileSourceUnits(solc, { [main]: fixture[main] }),
    /Unknown Solidity source src\/lib\/Base\.sol/,
  );
});
