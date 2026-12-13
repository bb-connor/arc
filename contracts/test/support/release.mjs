// Independent C3 test computations. Never query a contract for the message to sign.
import { AbiCoder, getBytes, hexlify, id, keccak256 } from "ethers";
import { publicKey, sign } from "./lmots-reference.mjs";

const abi = AbiCoder.defaultAbiCoder();

const ESCROW_ID_TYPEHASH = id(
  "ChioEscrowTerms(uint256 chainId,address escrow,bytes32 capabilityId,address depositor," +
    "address beneficiary,address token,uint256 maxAmount,uint256 deadline,bytes32 operatorKeyId," +
    "bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)",
);
const ESCROW_RELEASE_TYPEHASH = id(
  "ChioEscrowRelease(uint256 chainId,address escrow,bytes32 escrowId,bytes32 receiptHash,uint256 amount)",
);
const BOND_ID_TYPEHASH = id(
  "ChioBondTerms(uint256 chainId,address vault,bytes32 bondId,bytes32 facilityId,address principal," +
    "address token,uint256 collateralAmount,uint256 reserveRequirementAmount,uint256 expiresAt," +
    "uint16 reserveRequirementRatioBps,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier," +
    "bytes32 releaseKey,bytes32 releaseKeyOfferDigest)",
);
const BOND_SETTLEMENT_TYPEHASH = id(
  "ChioBondSettlement(uint256 chainId,address vault,bytes32 vaultId,bytes32 evidenceHash," +
    "uint256 slashAmount,bytes32 distributionHash)",
);

function commitment(typeHash, chainId, address, types, fields) {
  return keccak256(
    abi.encode(["bytes32", "uint256", "address", ...types], [typeHash, chainId, address, ...fields]),
  );
}

export function escrowId(chainId, address, terms) {
  return commitment(
    ESCROW_ID_TYPEHASH,
    chainId,
    address,
    [
      "bytes32", "address", "address", "address", "uint256", "uint256",
      "bytes32", "bytes16", "bytes32", "bytes32",
    ],
    [
      terms.capabilityId, terms.depositor, terms.beneficiary, terms.token,
      terms.maxAmount, terms.deadline, terms.operatorKeyId, terms.releaseKeyIdentifier,
      terms.releaseKey, terms.releaseKeyOfferDigest,
    ],
  );
}

export function escrowReleaseDigest(chainId, address, escrowId, receiptHash, amount) {
  return commitment(
    ESCROW_RELEASE_TYPEHASH,
    chainId,
    address,
    ["bytes32", "bytes32", "uint256"],
    [escrowId, receiptHash, amount],
  );
}

export function vaultId(chainId, address, terms) {
  return commitment(
    BOND_ID_TYPEHASH,
    chainId,
    address,
    [
      "bytes32", "bytes32", "address", "address", "uint256", "uint256",
      "uint256", "uint16", "bytes32", "bytes16", "bytes32", "bytes32",
    ],
    [
      terms.bondId, terms.facilityId, terms.principal, terms.token, terms.collateralAmount,
      terms.reserveRequirementAmount, terms.expiresAt, terms.reserveRequirementRatioBps,
      terms.operatorKeyId, terms.releaseKeyIdentifier, terms.releaseKey, terms.releaseKeyOfferDigest,
    ],
  );
}

export function bondSettlementDigest(
  chainId, address, vaultId, evidenceHash, slashAmount, beneficiaries, shares,
) {
  // Preserve order and repeated beneficiaries. The two dynamic arrays share
  // one ABI encoding, including both offsets and both length words.
  const distributionHash = keccak256(abi.encode(["address[]", "uint256[]"], [beneficiaries, shares]));
  return commitment(
    BOND_SETTLEMENT_TYPEHASH,
    chainId,
    address,
    ["bytes32", "bytes32", "uint256", "bytes32"],
    [vaultId, evidenceHash, slashAmount, distributionHash],
  );
}

// Each test release key is a single LM-OTS key at q = 0. Use fresh fixtures
// for distinct messages except in explicit key-reuse refusal tests.
export function releaseKey(seed, identifier) {
  return hexlify(publicKey(getBytes(identifier), 0, getBytes(seed)));
}

export function signDigest(seed, identifier, digest) {
  const message = getBytes(digest);
  if (message.length !== 32) throw new TypeError("expected a 32-byte settlement digest");
  return sign(getBytes(identifier), 0, getBytes(seed), message);
}
