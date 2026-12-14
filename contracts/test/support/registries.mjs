import { AbiCoder, id, keccak256 } from "ethers";

const typeHash = id("ChioAnchor(bytes32 operatorKeyId,uint64 checkpointSeq,bytes32 merkleRoot,uint64 treeSize)");
const coder = AbiCoder.defaultAbiCoder();

// The caller supplies the exact 32 KeyId bytes from the signed checkpoint.
// Publication time alone says nothing about who authorized that checkpoint.
export function anchorId(operatorKeyId, checkpointSeq, merkleRoot, treeSize) {
  return keccak256(coder.encode(
    ["bytes32", "bytes32", "uint64", "bytes32", "uint64"],
    [typeHash, operatorKeyId, checkpointSeq, merkleRoot, treeSize],
  ));
}
