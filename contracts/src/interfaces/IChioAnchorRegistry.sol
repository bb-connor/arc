// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// @notice Records the first block timestamp for each checkpoint tuple.
/// @dev Anyone can submit a tuple. Verify the signed checkpoint independently.
interface IChioAnchorRegistry {
    event Anchored(
        bytes32 indexed anchorId,
        bytes32 indexed operatorKeyId,
        uint64 indexed checkpointSeq,
        bytes32 merkleRoot,
        uint64 treeSize,
        uint64 anchoredAt
    );

    function anchorId(
        bytes32 operatorKeyId,
        uint64 checkpointSeq,
        bytes32 merkleRoot,
        uint64 treeSize
    ) external pure returns (bytes32);

    /// @notice A repeat returns the original timestamp without emitting another event.
    function anchor(
        bytes32 operatorKeyId,
        uint64 checkpointSeq,
        bytes32 merkleRoot,
        uint64 treeSize
    ) external returns (bytes32 id, uint64 anchoredAt);

    /// @notice Returns zero if the tuple has never been anchored.
    function anchoredAt(bytes32 id) external view returns (uint64);
}
