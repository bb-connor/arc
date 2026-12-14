// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

interface IChioEscrow {
    /// @dev The depositor verifies the signed offer before funding. The ID
    /// commits to the offer digest and the exact one-time verification key.
    struct EscrowTerms {
        bytes32 capabilityId;
        address depositor;
        address beneficiary;
        address token;
        uint256 maxAmount;
        uint256 deadline;
        bytes32 operatorKeyId;
        bytes16 releaseKeyIdentifier;
        bytes32 releaseKey;
        bytes32 releaseKeyOfferDigest;
    }

    event EscrowCreated(
        bytes32 indexed escrowId,
        bytes32 indexed capabilityId,
        address indexed depositor,
        address beneficiary,
        address token,
        uint256 maxAmount,
        uint256 deadline,
        bytes32 operatorKeyId,
        bytes16 releaseKeyIdentifier,
        bytes32 releaseKey,
        bytes32 releaseKeyOfferDigest
    );

    event EscrowSettled(bytes32 indexed escrowId, bytes32 indexed receiptHash, uint256 amount, uint256 remainder);

    event EscrowClaimed(bytes32 indexed escrowId, address indexed beneficiary, uint256 amount);

    event EscrowRefunded(bytes32 indexed escrowId, uint256 amount);

    event TokenAllowedSet(address indexed token, bool allowed);

    event PausedSet(address indexed admin, bool paused);

    event AdminTransferStarted(address indexed currentAdmin, address indexed pendingAdmin);

    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);

    function admin() external view returns (address);

    function pendingAdmin() external view returns (address);

    function paused() external view returns (bool);

    function transferAdmin(address newAdmin) external;

    function acceptAdmin() external;

    function setPaused(bool paused_) external;

    function setTokenAllowed(address token, bool allowed) external;

    function tokenAllowed(address token) external view returns (bool);

    function deriveEscrowId(EscrowTerms calldata terms) external view returns (bytes32 escrowId);

    /// @notice The one-time key signs the 32 bytes of this digest with q = 0.
    function releaseDigest(bytes32 escrowId, bytes32 receiptHash, uint256 amount) external view returns (bytes32);

    function createEscrow(EscrowTerms calldata terms) external returns (bytes32 escrowId);

    /// @notice Fix both payees' entitlements in a single settlement. No tokens move here.
    function release(bytes32 escrowId, bytes32 receiptHash, uint256 amount, bytes calldata signature) external;

    /// @notice Pay the beneficiary its settled amount, even after the deadline.
    function claim(bytes32 escrowId) external;

    /// @notice Pay the depositor the remainder, or the full deposit after an unsettled escrow expires.
    function refund(bytes32 escrowId) external;

    function getEscrow(bytes32 escrowId)
        external
        view
        returns (EscrowTerms memory terms, uint256 deposited, uint256 released, bool settled, bool claimed, bool refunded);
}
