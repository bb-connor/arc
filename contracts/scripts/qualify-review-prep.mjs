import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const contractsDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(contractsDir, "..");

function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function writeJson(filePath, value) {
  ensureDir(path.dirname(filePath));
  fs.writeFileSync(filePath, `${JSON.stringify(value, null, 2)}\n`);
}

function repoRelative(filePath) {
  return path.relative(repoRoot, filePath).replaceAll(path.sep, "/");
}

function sha256File(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function runNode(args, expectedError) {
  const result = spawnSync("node", args, {
    cwd: repoRoot,
    encoding: "utf8"
  });
  if (expectedError) {
    assert.equal(result.status, 1, result.stderr || result.stdout);
    assert.match(result.stderr, expectedError);
  } else {
    assert.equal(result.status, 0, result.stderr || result.stdout);
  }
  return result;
}

function collectUnresolvedPlaceholders(value, findings = []) {
  if (typeof value === "string") {
    const match = /^<([^>]+)>$/.exec(value);
    if (match) {
      findings.push(match[1]);
    }
    return findings;
  }
  if (Array.isArray(value)) {
    value.forEach((item) => collectUnresolvedPlaceholders(item, findings));
    return findings;
  }
  if (value && typeof value === "object") {
    Object.values(value).forEach((nested) => collectUnresolvedPlaceholders(nested, findings));
  }
  return findings;
}

const DUMMY_VALUES = {
  registry_admin_address: "0x1111111111111111111111111111111111111111",
  price_admin_address: "0x2222222222222222222222222222222222222222",
  create2_factory_address: "0x5555555555555555555555555555555555555555"
};

const TEMPLATE_SPECS = [
  {
    template: "contracts/deployments/base-mainnet.template.json",
    environment: "base-mainnet",
    placeholders: {}
  },
  {
    template: "contracts/deployments/base-sepolia.template.json",
    environment: "base-sepolia",
    placeholders: {
      base_sepolia_sequencer_uptime_feed: "0x6000000000000000000000000000000000000001",
      base_sepolia_eth_usd_feed: "0x6000000000000000000000000000000000000002",
      base_sepolia_btc_usd_feed: "0x6000000000000000000000000000000000000003",
      base_sepolia_usdc_usd_feed: "0x6000000000000000000000000000000000000004",
      base_sepolia_link_usd_feed: "0x6000000000000000000000000000000000000005"
    },
    singleRoleAddress: true
  },
  {
    template: "contracts/deployments/arbitrum-one.template.json",
    environment: "arbitrum-one",
    placeholders: {
      arbitrum_sequencer_uptime_feed: "0x7000000000000000000000000000000000000001"
    }
  }
];

function checkRejectedInputs(outputRoot, spec, template, valuesPath) {
  // Use the split-admin template so a substituted authority is observable.
  const dir = fs.mkdtempSync(path.join(outputRoot, "review-negatives-"));
  const input = path.join(dir, "template.json");
  const output = path.join(dir, "reviewed.json");
  const scaffold = path.join(dir, "pending.json");
  function refuse(candidate, options, expectedError) {
    writeJson(input, candidate);
    runNode([
      path.join("contracts", "scripts", "prepare-reviewed-manifest.mjs"),
      "--template", repoRelative(input),
      "--values-file", repoRelative(valuesPath),
      "--environment", spec.environment,
      "--output", repoRelative(output),
      "--approval-output", repoRelative(scaffold),
      ...options
    ], expectedError);
    assert.equal(fs.existsSync(output), false);
    assert.equal(fs.existsSync(scaffold), false);
  }
  try {
    refuse(template, ["--operator-address", "unused"], /unsupported review input/);
    refuse(template, ["--price-admin-address", "invalid"], /price_admin_address must be a valid EVM address/);
    const substituted = structuredClone(template);
    substituted.contracts.find((row) => row.contract_id === "chio.escrow").constructor_args = ["<price_admin_address>"];
    refuse(substituted, [], /chio\.escrow constructor arguments do not match the reviewed configuration/);
    const unbound = structuredClone(template);
    unbound.oracle_configuration.sequencer_uptime_feed = "<missing_feed>";
    refuse(unbound, [], /unresolved placeholder missing_feed/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function checkLocalPreparation(outputRoot) {
  const args = [
    path.join("contracts", "scripts", "prepare-reviewed-manifest.mjs"),
    "--template", "contracts/deployments/local-devnet.template.json",
    "--environment", "local-devnet",
    "--role-address", "0x9C7BC14e8a4B054e98C6DB99B9f1Ea2797BAee7B"
  ];
  const dir = fs.mkdtempSync(path.join(outputRoot, "local-review-"));
  try {
    const output = path.join(dir, "local-devnet.reviewed.json");
    const result = runNode([...args, "--output", repoRelative(output)]);
    const summary = JSON.parse(result.stdout);
    assert.equal(summary.approval_scaffold_path, null);
    assert.deepEqual(fs.readdirSync(dir), ["local-devnet.reviewed.json"]);
    assert.equal(summary.prepared_manifest_sha256, sha256File(output));
    const committed = path.join(contractsDir, "deployments", "local-devnet.reviewed.json");
    assert.equal(fs.readFileSync(output, "utf8"), fs.readFileSync(committed, "utf8"));

    const invalid = path.join(dir, "substitution.json");
    runNode([
      ...args, "--output", repoRelative(invalid),
      "--set", `local_sequencer_uptime_feed=${DUMMY_VALUES.price_admin_address}`
    ], /local manifest must use the runner's mock token, sequencer and feed/);
    assert.equal(fs.existsSync(invalid), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function main() {
  const outputDirIndex = process.argv.indexOf("--output-dir");
  const outputRoot =
    outputDirIndex >= 0 && process.argv[outputDirIndex + 1]
      ? path.resolve(repoRoot, process.argv[outputDirIndex + 1])
      : path.join(repoRoot, "target", "web3-promotion-qualification", "review-prep");
  ensureDir(outputRoot);

  checkLocalPreparation(outputRoot);
  const results = [];
  for (const spec of TEMPLATE_SPECS) {
    const baseName = path.basename(spec.template, ".template.json");
    const valuesPath = path.join(outputRoot, `${baseName}.review-inputs.json`);
    const manifestPath = path.join(outputRoot, `${baseName}.reviewed.json`);
    const approvalPath = path.join(outputRoot, `${baseName}.approval.template.json`);

    const roleValues = spec.singleRoleAddress
      ? {
          role_address: DUMMY_VALUES.registry_admin_address,
          create2_factory_address: DUMMY_VALUES.create2_factory_address
        }
      : DUMMY_VALUES;

    writeJson(valuesPath, {
      ...roleValues,
      placeholders: spec.placeholders
    });

    runNode([
      path.join("contracts", "scripts", "prepare-reviewed-manifest.mjs"),
      "--template",
      spec.template,
      "--values-file",
      repoRelative(valuesPath),
      "--environment",
      spec.environment,
      "--output",
      repoRelative(manifestPath),
      "--approval-output",
      repoRelative(approvalPath)
    ]);

    const manifest = readJson(manifestPath);
    const approval = readJson(approvalPath);

    assert.equal(manifest.deployment_mode, "reviewed-manifest");
    assert.equal(manifest.review_context.candidate_release_id, "chio.web3-contract-package.release.v0.2.0");
    assert.equal(manifest.review_context.deployment_policy_id, "chio.web3-deployment-promotion.v1");
    assert.equal(approval.status, "pending-review");
    assert.equal(approval.deployment_scope, "review-required");
    assert.ok(approval.non_testnet_guard);
    assert.deepEqual(approval.approvals, []);
    assert.equal(approval.reviewed_manifest_path, repoRelative(manifestPath));
    assert.equal(approval.reviewed_manifest_sha256, sha256File(manifestPath));
    assert.equal(approval.environment, spec.environment);
    assert.equal(approval.create2.factory_mode, "predeployed");
    assert.equal(approval.create2.factory_address, DUMMY_VALUES.create2_factory_address);
    assert.equal(approval.candidate_release_id, manifest.review_context.candidate_release_id);
    assert.equal(approval.deployment_policy_id, manifest.review_context.deployment_policy_id);
    assert.equal(approval.failure_policy.rollback_mode, "manual-replacement-deployment");
    assert.equal(approval.failure_policy.stop_on_error, true);
    assert.equal(approval.failure_policy.require_manual_retry_after_failure, true);
    const requiresAssurance = spec.environment !== "base-sepolia";
    assert.equal(approval.non_testnet_guard.requires_external_assurance, requiresAssurance);
    assert.equal(
      approval.non_testnet_guard.status,
      requiresAssurance ? "external_assurance_required" : "local_or_testnet_only"
    );

    const registry = DUMMY_VALUES.registry_admin_address;
    const price = spec.singleRoleAddress ? registry : DUMMY_VALUES.price_admin_address;
    const template = readJson(path.join(repoRoot, spec.template));
    const sequencer = spec.placeholders.base_sepolia_sequencer_uptime_feed ??
      spec.placeholders.arbitrum_sequencer_uptime_feed ?? template.oracle_configuration.sequencer_uptime_feed;
    assert.equal(manifest.salt_namespace, template.salt_namespace);
    assert.equal(approval.create2.salt_namespace, template.salt_namespace);
    assert.deepEqual(
      manifest.contracts.map((row) => row.create2_salt),
      template.contracts.map((row) => row.create2_salt)
    );
    assert.deepEqual(manifest.operator_configuration, {
      registry_admin_address: registry,
      price_admin_address: price
    });
    assert.equal(manifest.oracle_configuration.sequencer_uptime_feed, sequencer);
    assert.deepEqual(
      manifest.contracts.map((row) => [row.contract_id, row.constructor_args]),
      [
        ["chio.anchor-registry", []],
        ["chio.escrow", [registry]],
        ["chio.bond-vault", [registry]],
        ["chio.price-resolver", [price, sequencer]]
      ]
    );
    assert.deepEqual(collectUnresolvedPlaceholders(manifest), [], `${spec.template} left unresolved placeholders`);

    if (spec.environment === "base-mainnet") {
      checkRejectedInputs(outputRoot, spec, template, valuesPath);
    }

    results.push({
      template: spec.template,
      environment: spec.environment,
      reviewed_manifest_path: repoRelative(manifestPath),
      approval_scaffold_path: repoRelative(approvalPath),
      review_inputs_path: repoRelative(valuesPath)
    });
  }

  writeJson(path.join(outputRoot, "qualification.json"), {
    report_id: "chio.web3-review-prep-qualification.v1",
    generated_at: new Date().toISOString(),
    deployment_status: "review-required",
    checks: [
      {
        id: "review_prep.local_manifest_without_approval",
        outcome: "pass",
        note: "The local template reproduced the reviewed manifest without approvals and refused a replacement for the runner's mock sequencer."
      },
      {
        id: "review_prep.invalid_inputs_refused",
        outcome: "pass",
        note: "Unsupported roles, invalid admin addresses, substituted constructors and unresolved feeds failed before any reviewed output."
      },
      {
        id: "review_prep.templates_prepare_cleanly",
        outcome: "pass",
        note: "Every shipped public-chain template produced a reviewed manifest and pending-review approval scaffold with four resolved constructors and no remaining placeholders. Non-testnet scaffolds require external assurance."
      }
    ],
    outputs: results
  });
}

await main();
