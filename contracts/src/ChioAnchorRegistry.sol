// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IChioAnchorRegistry} from "./interfaces/IChioAnchorRegistry.sol";

contract ChioAnchorRegistry is IChioAnchorRegistry {
    bytes32 private constant ANCHOR_TYPEHASH =
        keccak256("ChioAnchor(bytes32 operatorKeyId,uint64 checkpointSeq,bytes32 merkleRoot,uint64 treeSize)");

    error InvalidAnchor();

    mapping(bytes32 => uint64) private anchorTimes;

    function anchorId(
        bytes32 operatorKeyId,
        uint64 checkpointSeq,
        bytes32 merkleRoot,
        uint64 treeSize
    ) public pure override returns (bytes32) {
        return keccak256(abi.encode(ANCHOR_TYPEHASH, operatorKeyId, checkpointSeq, merkleRoot, treeSize));
    }

    function anchor(
        bytes32 operatorKeyId,
        uint64 checkpointSeq,
        bytes32 merkleRoot,
        uint64 treeSize
    ) external override returns (bytes32 id, uint64 anchoredAt) {
        if (operatorKeyId == bytes32(0) || merkleRoot == bytes32(0) || treeSize == 0) {
            revert InvalidAnchor();
        }

        id = anchorId(operatorKeyId, checkpointSeq, merkleRoot, treeSize);
        anchoredAt = anchorTimes[id];
        if (anchoredAt != 0) return (id, anchoredAt);

        // Zero denotes absence. A first write must preserve the full block time.
        if (block.timestamp == 0 || block.timestamp > type(uint64).max) revert InvalidAnchor();
        anchoredAt = uint64(block.timestamp);
        anchorTimes[id] = anchoredAt;
        emit Anchored(id, operatorKeyId, checkpointSeq, merkleRoot, treeSize, anchoredAt);
    }

    function anchoredAt(bytes32 id) external view override returns (uint64) {
        return anchorTimes[id];
    }
}
