import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  AbiCoder, Contract, Interface, concat, dataLength, hexlify, id, sha256, sha512, toUtf8Bytes,
} from "ethers";

import { artifact, startDevnet } from "./support/devnet.mjs";
import { bondSettlementDigest, escrowId, escrowReleaseDigest, vaultId } from "./support/release.mjs";

const directory = new URL("../../crates/economy/chio-web3-release/vectors/", import.meta.url);
const chainId = 31337n;
const abi = AbiCoder.defaultAbiCoder();

const escrow = {
  file: "escrow_release_v1.json",
  schema: "chio.web3-escrow-release-vectors.v1",
  offer: "chio.web3-escrow-release-key-offer.v1",
  contract: "ChioEscrow",
  derive: "deriveEscrowId",
  method: "release",
  idType: "ChioEscrowTerms(uint256 chainId,address escrow,bytes32 capabilityId,address depositor," +
    "address beneficiary,address token,uint256 maxAmount,uint256 deadline,bytes32 operatorKeyId," +
    "bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)",
  actionType: "ChioEscrowRelease(uint256 chainId,address escrow,bytes32 escrowId,bytes32 receiptHash,uint256 amount)",
  bodyFields: ["escrow_contract", "capability_id", "depositor", "beneficiary", "max_amount", "deadline"],
  actionFields: ["receipt_hash", "amount", "digest"],
};

const bond = {
  file: "bond_settlement_v1.json",
  schema: "chio.web3-bond-settlement-vectors.v1",
  offer: "chio.web3-bond-release-key-offer.v1",
  contract: "ChioBondVault",
  derive: "deriveVaultId",
  method: "settleBond",
  idType: "ChioBondTerms(uint256 chainId,address vault,bytes32 bondId,bytes32 facilityId,address principal," +
    "address token,uint256 collateralAmount,uint256 reserveRequirementAmount,uint256 expiresAt," +
    "uint16 reserveRequirementRatioBps,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier," +
    "bytes32 releaseKey,bytes32 releaseKeyOfferDigest)",
  actionType: "ChioBondSettlement(uint256 chainId,address vault,bytes32 vaultId,bytes32 evidenceHash," +
    "uint256 slashAmount,bytes32 distributionHash)",
  bodyFields: [
    "vault_contract", "bond_id", "facility_id", "principal", "collateral_amount",
    "reserve_requirement_amount", "expires_at", "reserve_requirement_ratio_bps",
  ],
  actionFields: ["evidence_hash", "slash_amount", "beneficiaries", "shares", "digest"],
};

function fields(value, expected) {
  assert.ok(value && typeof value === "object" && !Array.isArray(value));
  assert.deepEqual(Object.keys(value).sort(), [...expected].sort());
}

function hex(value, length) {
  assert.match(value, /^0x[0-9a-f]+$/);
  assert.equal(value.length, 2 + 2 * length);
  return value;
}

function nonzero(value, length) {
  assert.notEqual(hex(value, length), "0x" + "00".repeat(length));
  return value;
}

function amount(text) {
  assert.match(text, /^(0|[1-9][0-9]{0,77})$/);
  const value = BigInt(text);
  assert.ok(value < (1n << 256n));
  return value;
}

// The vector body is flat and contains only ASCII strings and safe integers.
// Compare its JCS bytes and wrapper independently of the Rust-supplied digest.
// The vectors omit the operator's ML-DSA signature. Subject trust is checked in Rust.
function termsFor(spec, row) {
  const { body } = row;
  fields(body, [
    "schema", "chain_id", "token", "operator_key_id", "release_key_identifier",
    "release_key", "derivation_nonce", "issued_at", ...spec.bodyFields,
  ]);
  assert.equal(body.schema, spec.offer);
  assert.equal(body.chain_id, "eip155:31337");
  assert.match(body.operator_key_id, /^[0-9a-f]{64}$/);
  assert.match(body.release_key_identifier, /^[0-9a-f]{32}$/);
  hex(body.derivation_nonce, 32);
  assert.ok(Number.isSafeInteger(body.issued_at) && body.issued_at >= 0);
  const expiry = spec === escrow ? body.deadline : body.expires_at;
  assert.ok(Number.isSafeInteger(expiry) && expiry > body.issued_at);

  const canonical = toUtf8Bytes(JSON.stringify(body, Object.keys(body).sort()));
  assert.equal(row.canonical_body, hexlify(canonical));
  const wrapper = concat([
    toUtf8Bytes("chio.signing-wrapper.v2\0"), sha512(toUtf8Bytes(spec.offer)), sha512(canonical),
  ]);
  assert.equal(dataLength(wrapper), 152);
  assert.equal(row.wrapper, wrapper);
  assert.equal(row.offer_digest, sha256(wrapper));
  const common = {
    token: nonzero(body.token, 20),
    operatorKeyId: nonzero("0x" + body.operator_key_id, 32),
    releaseKeyIdentifier: nonzero("0x" + body.release_key_identifier, 16),
    releaseKey: nonzero(body.release_key, 32),
    releaseKeyOfferDigest: nonzero(row.offer_digest, 32),
  };
  if (spec === escrow) {
    return {
      capabilityId: nonzero(body.capability_id, 32),
      depositor: nonzero(body.depositor, 20),
      beneficiary: nonzero(body.beneficiary, 20),
      maxAmount: amount(body.max_amount),
      deadline: BigInt(expiry),
      ...common,
    };
  }
  const ratio = body.reserve_requirement_ratio_bps;
  assert.ok(Number.isInteger(ratio) && ratio >= 0 && ratio <= 65535);
  return {
    bondId: nonzero(body.bond_id, 32),
    facilityId: nonzero(body.facility_id, 32),
    principal: nonzero(body.principal, 20),
    collateralAmount: amount(body.collateral_amount),
    reserveRequirementAmount: amount(body.reserve_requirement_amount),
    expiresAt: BigInt(expiry),
    reserveRequirementRatioBps: ratio,
    ...common,
  };
}

function bondArgs(action, collateral) {
  const { beneficiaries, shares } = action;
  assert.ok(Array.isArray(beneficiaries) && Array.isArray(shares));
  assert.equal(beneficiaries.length, shares.length);
  assert.ok(shares.length <= 16);
  const slash = amount(action.slash_amount);
  assert.ok(slash <= collateral);
  beneficiaries.forEach((address) => nonzero(address, 20));
  const values = shares.map(amount);
  assert.ok(values.every((value) => value > 0n));
  assert.equal(values.reduce((sum, value) => sum + value, 0n), slash);
  return [nonzero(action.evidence_hash, 32), slash, beneficiaries, values];
}

function checkDistributions([signed, reordered, empty]) {
  assert.ok(signed.beneficiaries.length > 0);
  assert.ok(new Set(signed.beneficiaries).size < signed.beneficiaries.length);
  assert.equal(reordered.evidence_hash, signed.evidence_hash);
  assert.equal(reordered.slash_amount, signed.slash_amount);
  const pairs = (a) => a.beneficiaries.map((address, i) => address + "/" + a.shares[i]);
  assert.notDeepEqual(pairs(reordered), pairs(signed));
  assert.deepEqual(pairs(reordered).sort(), pairs(signed).sort());
  assert.equal(empty.slash_amount, "0");
  assert.deepEqual(empty.beneficiaries, []);
  assert.deepEqual(empty.shares, []);
}

function checkedCase(spec, iface, row) {
  fields(row, ["body", "canonical_body", "wrapper", "offer_digest", "terms_abi", "id", "actions"]);
  const terms = termsFor(spec, row);
  const address = nonzero(spec === escrow ? row.body.escrow_contract : row.body.vault_contract, 20);
  const inputs = iface.getFunction(spec.derive).inputs;
  assert.equal(inputs.length, 1);
  assert.equal(row.terms_abi, abi.encode(inputs, [terms]));
  const positionId = spec === escrow ? escrowId : vaultId;
  assert.equal(row.id, positionId(chainId, address, terms));

  assert.ok(Array.isArray(row.actions));
  assert.equal(row.actions.length, 3);
  const actions = row.actions.map((action, index) => {
    fields(action, index === 0 ? [...spec.actionFields, "signature", "calldata"] : spec.actionFields);
    let args;
    if (spec === escrow) {
      const value = amount(action.amount);
      assert.ok(value > 0n && value <= terms.maxAmount);
      args = [row.id, nonzero(action.receipt_hash, 32), value];
      assert.equal(action.digest, escrowReleaseDigest(chainId, address, ...args));
    } else {
      args = [row.id, ...bondArgs(action, terms.collateralAmount)];
      assert.equal(action.digest, bondSettlementDigest(chainId, address, ...args));
    }
    if (index === 0) {
      const signature = hex(action.signature, 2180);
      assert.equal(signature.slice(0, 10), "0x00000003");
      assert.equal(action.calldata, iface.encodeFunctionData(spec.method, [...args, signature]));
    }
    return { digest: action.digest, args };
  });
  assert.equal(new Set(actions.map((action) => action.digest)).size, 3);
  if (spec === bond) checkDistributions(row.actions);
  return { address, terms, id: row.id, actions, signature: row.actions[0].signature };
}

function vectors(spec) {
  const source = readFileSync(new URL(spec.file, directory), "utf8");
  const file = JSON.parse(source);
  // No field in this format admits whitespace or escapes. A duplicate JSON
  // member would otherwise disappear in JSON.parse before the field checks.
  assert.equal(source.replace(/[ \t\r\n]/g, ""), JSON.stringify(file), spec.file);
  fields(file, ["schema", "id_type_hash", "action_type_hash", "cases"]);
  assert.equal(file.schema, spec.schema);
  assert.equal(file.id_type_hash, id(spec.idType));
  assert.equal(file.action_type_hash, id(spec.actionType));
  assert.ok(Array.isArray(file.cases) && file.cases.length > 0, spec.file);
  const iface = new Interface(artifact(spec.contract).abi);
  return file.cases.map((row) => checkedCase(spec, iface, row));
}

async function devnet(t) {
  const { provider, stop } = await startDevnet();
  t.after(stop);
  assert.equal((await provider.getNetwork()).chainId, chainId);
  return provider;
}

// Exercise the compiled views at the exact address the Rust offer commits to.
// No stateful settlement, deployment transaction or signing key is needed.
async function runtimeAt(provider, name, address) {
  const { abi, deployedBytecode, immutableReferences } = artifact(name);
  assert.match(deployedBytecode, /^(?:[0-9a-f]{2})+$/);
  assert.deepEqual(immutableReferences, {});
  const runtime = "0x" + deployedBytecode;
  await provider.send("evm_setAccountCode", [address, runtime]);
  assert.equal(await provider.getCode(address), runtime);
  return new Contract(address, abi, provider);
}

test("rust escrow ids and release digests equal the contract's", async (t) => {
  const cases = vectors(escrow);
  const provider = await devnet(t);
  for (const row of cases) {
    const contract = await runtimeAt(provider, escrow.contract, row.address);
    assert.equal(await contract.deriveEscrowId(row.terms), row.id);
    for (const { args, digest } of row.actions) {
      assert.equal(await contract.releaseDigest(...args), digest);
    }
  }
});

test("rust vault ids and settlement digests equal the contract's", async (t) => {
  const cases = vectors(bond);
  const provider = await devnet(t);
  for (const row of cases) {
    const contract = await runtimeAt(provider, bond.contract, row.address);
    assert.equal(await contract.deriveVaultId(row.terms), row.id);
    for (const { args, digest } of row.actions) {
      assert.equal(await contract.settlementDigest(...args), digest);
    }
  }
});

test("rust-made release signatures verify on chain and fail for other digests", async (t) => {
  const cases = [...vectors(escrow), ...vectors(bond)];
  const provider = await devnet(t);
  const harness = await runtimeAt(provider, "mocks/ChioLmotsHarness", "0x" + "aa".repeat(20));
  const keys = new Set();
  for (const { terms, actions, signature } of cases) {
    const { releaseKeyIdentifier, releaseKey } = terms;
    const pair = releaseKeyIdentifier + "/" + releaseKey;
    assert.ok(!keys.has(pair), "reused one-time key across vector cases");
    keys.add(pair);
    for (const [index, action] of actions.entries()) {
      const verified = await harness.verify(releaseKeyIdentifier, 0, releaseKey, action.digest, signature);
      assert.equal(verified, index === 0, action.digest);
    }
  }
});
