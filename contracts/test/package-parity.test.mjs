import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { checkBudgets, checkParity, measuredVerificationGas } from "../scripts/check-package-parity.mjs";

const root = fileURLToPath(new URL("../../", import.meta.url));

// Exercise the arithmetic boundaries without changing a qualification file.
test("release and bond limits apply to the rounded budget", () => {
  const estimates = {
    anchor_first: "4000", anchor_repeat: "1000", register_feed: "4001", price_read: "1",
    create_escrow: "1", escrow_release: "400000", escrow_claim: "1", escrow_refund: "1",
    lock_bond: "1", bond_settle_2: "960000", bond_claim: "1", bond_withdraw: "1",
  };
  const policy = {
    policyId: "chio.web3-deployment-promotion.v1",
    gasBudgets: {
      anchor: 5000, registerFeed: 10000, getPrice: 5000, createEscrow: 5000,
      escrowRelease: 500000, escrowClaim: 5000, escrowRefund: 5000,
      lockBond: 5000, bondSettle: 1200000, bondClaim: 5000, bondWithdraw: 5000,
    },
  };
  checkBudgets(policy, estimates);
  for (const [key, label] of [["escrow_release", "escrowRelease"], ["bond_settle_2", "bondSettle"]]) {
    const changed = { ...estimates, [key]: String(Number(estimates[key]) + 1) };
    const gasBudgets = { ...policy.gasBudgets, [label]: policy.gasBudgets[label] + 5000 };
    assert.throws(() => checkBudgets({ ...policy, gasBudgets }, changed),
      { message: `deployment policy gasBudgets.${label} exceeds release gas limit ${policy.gasBudgets[label]}` });
  }
});

test("verification gas ceilings and compiler settings are mandatory", () => {
  const boundary = {
    schema: "chio.lms.lmots-gas.v1", compiler: "0.8.30", optimizer_runs: 200,
    evm_version: "paris", cases: 256, gas_used: { max: 400000 }, worst_case_bound_gas_used: 600000,
  };
  assert.equal(measuredVerificationGas(boundary), 400000);
  for (const delta of [
    { gas_used: { max: 400001 } }, { worst_case_bound_gas_used: 600001 },
    { worst_case_bound_gas_used: null }, { worst_case_bound_gas_used: 0 },
  ]) {
    assert.throws(() => measuredVerificationGas({ ...boundary, ...delta }), /outside the limits/);
  }
  for (const delta of [{ compiler: "unknown" }, { optimizer_runs: 0 }, { evm_version: "" }, { cases: 255 }]) {
    assert.throws(() => measuredVerificationGas({ ...boundary, ...delta }), /compiler settings or population/);
  }
});

// Start every mutation with the same accepted inputs as the CLI. An unrelated
// missing report or stale artifact must fail the test before the mutation.
function inputs(t) {
  const dir = mkdtempSync(join(tmpdir(), "chio-package-parity-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  function copy(relative) {
    const target = join(dir, basename(relative));
    copyFileSync(join(root, relative), target);
    return target;
  }
  const paths = {
    packagePath: copy("docs/standards/CHIO_WEB3_CONTRACT_PACKAGE.json"),
    policyPath: copy("docs/standards/CHIO_WEB3_DEPLOYMENT_POLICY.json"),
    qualificationPath: copy("contracts/reports/local-devnet-qualification.json"),
    lmotsGasPath: copy("contracts/reports/lmots-gas.json"),
    artifactRoot: join(root, "contracts/artifacts"),
  };
  checkParity(paths);
  return paths;
}

function mutate(paths, file, edit, reason) {
  const original = readFileSync(paths[file], "utf8");
  const data = JSON.parse(original);
  edit(data);
  assert.notDeepEqual(data, JSON.parse(original));
  writeFileSync(paths[file], JSON.stringify(data));
  assert.throws(() => checkParity(paths), reason);
  writeFileSync(paths[file], original);
}

function flipHash(hash) {
  return "0x" + (hash[2] === "0" ? "1" : "0") + hash.slice(3);
}

test("a wrong creation_bytecode_hash fails package parity", (t) => {
  const paths = inputs(t);
  mutate(paths, "packagePath", ({ contracts }) => {
    const entry = contracts.find((row) => row.kind === "escrow");
    entry.creation_bytecode_hash = flipHash(entry.creation_bytecode_hash);
  }, /chio\.escrow creation_bytecode_hash does not match contracts\/artifacts\/ChioEscrow\.json/);
});

test("a wrong deployed_runtime_codehash fails package parity", (t) => {
  const paths = inputs(t);
  mutate(paths, "packagePath", ({ contracts }) => {
    const entry = contracts.find((row) => row.kind === "bond_vault");
    entry.deployed_runtime_codehash = flipHash(entry.deployed_runtime_codehash);
  }, /chio\.bond-vault deployed_runtime_codehash does not match contracts\/artifacts\/ChioBondVault\.json/);
});

test("unknown contract kinds are refused even when they name inherited properties", (t) => {
  const paths = inputs(t);
  for (const kind of ["unknown", "constructor", "__proto__"]) {
    mutate(paths, "packagePath", ({ contracts }) => {
      contracts[0].kind = kind;
    }, new RegExp(`unknown contract package kind ${kind}$`));
  }
});

test("every production kind and binding id must occur exactly once", (t) => {
  const paths = inputs(t);
  mutate(paths, "packagePath", ({ contracts }) => {
    contracts.pop();
  }, /contract package is missing a required contract/);
  mutate(paths, "packagePath", ({ contracts }) => {
    contracts[1] = contracts[0];
  }, /duplicate contract package kind/);
  mutate(paths, "packagePath", ({ bindings }) => {
    const ids = bindings[0].contract_ids;
    ids[1] = ids[0];
  }, /bindings do not match the contract ids/);
});

test("qualification must independently match both runtime hashes for each kind", (t) => {
  const paths = inputs(t);
  const { contracts } = JSON.parse(readFileSync(paths.packagePath, "utf8"));
  for (const { kind, contract_id: id } of contracts) {
    mutate(paths, "qualificationPath", ({ deployed_runtime_codehashes: records }) => {
      delete records[kind];
    }, { message: `local-devnet qualification is missing runtime codehash record for ${id}` });
    mutate(paths, "qualificationPath", ({ deployed_runtime_codehashes: records }) => {
      const record = records[kind];
      record.immutable_normalized_runtime_codehash = flipHash(record.immutable_normalized_runtime_codehash);
    }, { message: `local-devnet qualification runtime codehash for ${id} is stale` });
    mutate(paths, "qualificationPath", ({ deployed_runtime_codehashes: records }) => {
      const record = records[kind];
      record.package_runtime_codehash = flipHash(record.package_runtime_codehash);
    }, { message: `local-devnet qualification package codehash for ${id} is stale` });
  }
});

test("a report without a passing local-devnet result cannot qualify", (t) => {
  const paths = inputs(t);
  mutate(paths, "qualificationPath", (report) => {
    report.status = "fail";
  }, /expected a passing local-devnet qualification report/);
});

test("a missing gas estimate fails parity including the repeat anchor observation", (t) => {
  const paths = inputs(t);
  const { gas_estimates: estimates } = JSON.parse(readFileSync(paths.qualificationPath, "utf8"));
  assert.equal(Object.keys(estimates).length, 12);
  assert.ok(Object.hasOwn(estimates, "anchor_repeat"));
  for (const key of Object.keys(estimates)) {
    mutate(paths, "qualificationPath", ({ gas_estimates }) => {
      delete gas_estimates[key];
    }, { message: `local-devnet gas_estimates.${key} is missing or invalid` });
  }
});

test("estimates must be positive canonical decimal strings within safe integer range", (t) => {
  const paths = inputs(t);
  for (const invalid of ["0", "01", "+1", "1.5", "1e2", " 1", "9007199254740992", null, true]) {
    mutate(paths, "qualificationPath", ({ gas_estimates }) => {
      gas_estimates.anchor_first = invalid;
    }, /gas_estimates\.anchor_first is missing or invalid/);
  }
  mutate(paths, "qualificationPath", ({ gas_estimates }) => {
    gas_estimates.anchor_first = Number(gas_estimates.anchor_first);
  }, /gas_estimates\.anchor_first is missing or invalid/);
});

test("a gas estimate above its budget reports the exceeded ceiling", (t) => {
  const paths = inputs(t);
  const { gasBudgets: budgets } = JSON.parse(readFileSync(paths.policyPath, "utf8"));
  const { gas_estimates: estimates } = JSON.parse(readFileSync(paths.qualificationPath, "utf8"));
  for (const [observation, key] of [
    ["anchor_first", "anchor"],
    ["register_feed", "registerFeed"],
    ["price_read", "getPrice"],
    ["create_escrow", "createEscrow"],
    ["escrow_release", "escrowRelease"],
    ["escrow_claim", "escrowClaim"],
    ["escrow_refund", "escrowRefund"],
    ["lock_bond", "lockBond"],
    ["bond_settle_2", "bondSettle"],
    ["bond_claim", "bondClaim"],
    ["bond_withdraw", "bondWithdraw"],
  ]) {
    const estimate = BigInt(estimates[observation]);
    const budget = BigInt(budgets[key]);
    assert.equal(budget % 5_000n, 0n);
    assert.ok((budget - 5_000n) * 4n < estimate * 5n && estimate * 5n <= budget * 4n);
    const over = String(budget + 1n);
    mutate(paths, "qualificationPath", ({ gas_estimates }) => {
      gas_estimates[observation] = over;
    }, { message: `gas budget exceeded for ${observation}: ${over} > ${key} ${budget}` });
  }
});

test("only signed local operations use measured limits and retain their raw estimates", (t) => {
  const paths = inputs(t);
  const report = JSON.parse(readFileSync(paths.qualificationPath, "utf8"));
  const raw = report.rpc_gas_estimates;
  const basis = report.gas_estimates;
  assert.deepEqual(Object.keys(raw).sort(), Object.keys(basis).sort());
  for (const name of Object.keys(raw)) {
    const rows = report.gas_limit_trials.filter((row) => row.name === name);
    const expected = name === "escrow_release" ? 3 : name === "bond_settle_2" ? 2 : 0;
    assert.equal(rows.length, expected);
    if (expected) {
      assert.equal(Number(raw[name]), Math.max(...rows.map((row) => Number(row.rpc_estimate))));
      assert.equal(Number(basis[name]), Math.max(...rows.map((row) => Number(row.gas_limit))));
    } else {
      assert.equal(basis[name], raw[name]);
    }
    mutate(paths, "qualificationPath", (data) => {
      data.rpc_gas_estimates[name] = String(BigInt(raw[name]) + 1n);
    }, /invalid local-devnet gas limit evidence/);
  }
  for (const key of ["rpc_gas_estimates", "gas_limit_trials"]) {
    mutate(paths, "qualificationPath", (data) => { delete data[key]; }, /invalid local-devnet gas limit evidence/);
  }
});

test("gas limit evidence requires each ordered grid and a matching mined transaction", (t) => {
  const paths = inputs(t);
  const invalid = /invalid local-devnet gas limit evidence/;
  for (const edit of [
    (rows) => rows.pop(),
    (rows) => rows.reverse(),
    (rows) => { rows[0].name = "anchor_first"; },
    (rows) => { rows[0].parent_block += 1; },
    (rows) => { rows[0].status = 0; },
    (rows) => { rows[0].step = "2000"; },
    (rows) => { rows[0].lower_out_of_gas -= 1; },
    (rows) => { rows[0].first_success = "1"; },
    (rows) => { rows[0].gas_used = String(BigInt(rows[0].gas_limit) + 1n); },
    (rows) => { rows[0].gas_limit = rows[0].first_success = "400001"; },
    (rows) => { rows[0].tx = rows[1].tx; },
    (rows) => { rows[0].block_hash = rows[1].block_hash; },
    (rows) => { rows[0].calldata_hash = "0x"; },
    (rows) => { delete rows[0].parent_hash; },
  ]) {
    mutate(paths, "qualificationPath", (data) => edit(data.gas_limit_trials), invalid);
  }
});

test("an unused gas budget key is refused", (t) => {
  const paths = inputs(t);
  mutate(paths, "policyPath", ({ gasBudgets }) => {
    gasBudgets.unused = gasBudgets.anchor;
  }, /unused deployment policy gasBudgets\.unused/);
});

test("each required ceiling must equal the rounded policy budget", (t) => {
  const paths = inputs(t);
  const { gasBudgets: budgets } = JSON.parse(readFileSync(paths.policyPath, "utf8"));
  assert.equal(Object.keys(budgets).length, 11);
  for (const key of Object.keys(budgets)) {
    mutate(paths, "policyPath", ({ gasBudgets }) => {
      delete gasBudgets[key];
    }, { message: `deployment policy gasBudgets.${key} is missing or invalid` });
    for (const delta of [1, 5_000]) {
      mutate(paths, "policyPath", ({ gasBudgets }) => {
        gasBudgets[key] += delta;
      }, new RegExp(`gasBudgets\\.${key} must be ${budgets[key]} for `));
    }
  }
});

test("lmots.verify_gas must equal the measured maximum in the gas report", (t) => {
  const paths = inputs(t);
  const mismatch = /lmots\.verify_gas does not match lmots-gas\.json gas_used\.max/;
  mutate(paths, "qualificationPath", ({ lmots }) => {
    lmots.verify_gas += 1;
  }, mismatch);
  mutate(paths, "lmotsGasPath", ({ gas_used }) => {
    gas_used.max += 1;
  }, mismatch);
  mutate(paths, "lmotsGasPath", ({ gas_used }) => {
    delete gas_used.max;
  }, /invalid lmots-gas report or gas_used\.max/);
});

test("LM-OTS parameters are checked independently of the measured gas", (t) => {
  const paths = inputs(t);
  for (const key of ["typecode", "signature_bytes"]) {
    mutate(paths, "qualificationPath", ({ lmots }) => {
      lmots[key] += 1;
    }, /lmots parameters are missing or invalid/);
  }
});
