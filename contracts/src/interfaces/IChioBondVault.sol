// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

interface IChioBondVault {
    struct BondTerms {
        bytes32 bondId;
        bytes32 facilityId;
        address principal;
        address token;
        uint256 collateralAmount;
        uint256 reserveRequirementAmount;
        uint256 expiresAt;
        uint16 reserveRequirementRatioBps;
        bytes32 operatorKeyId;
        bytes16 releaseKeyIdentifier;
        bytes32 releaseKey;
        bytes32 releaseKeyOfferDigest;
    }

    event BondLocked(
        bytes32 indexed vaultId,
        bytes32 indexed bondId,
        bytes32 indexed facilityId,
        address principal,
        address token,
        uint256 collateralAmount,
        uint256 expiresAt,
        bytes32 operatorKeyId,
        bytes16 releaseKeyIdentifier,
        bytes32 releaseKey,
        bytes32 releaseKeyOfferDigest
    );

    event BondSettled(
        bytes32 indexed vaultId,
        bytes32 indexed bondId,
        bytes32 indexed evidenceHash,
        uint256 slashedAmount,
        uint256 remainder
    );

    event BondShareCredited(bytes32 indexed vaultId, address indexed beneficiary, uint256 share);

    event BondShareClaimed(bytes32 indexed vaultId, address indexed beneficiary, uint256 amount);

    event BondWithdrawn(bytes32 indexed vaultId, bytes32 indexed bondId, uint256 returnedAmount);

    event TokenAllowedSet(address indexed token, bool allowed);

    event PausedSet(address indexed admin, bool paused);

    event AdminTransferStarted(address indexed currentAdmin, address indexed pendingAdmin);

    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);

    error BondNoLongerLive();

    function admin() external view returns (address);

    function pendingAdmin() external view returns (address);

    function paused() external view returns (bool);

    function transferAdmin(address newAdmin) external;

    function acceptAdmin() external;

    function setPaused(bool paused_) external;

    function setTokenAllowed(address token, bool allowed) external;

    function tokenAllowed(address token) external view returns (bool);

    function deriveVaultId(BondTerms calldata terms) external view returns (bytes32 vaultId);

    function settlementDigest(
        bytes32 vaultId,
        bytes32 evidenceHash,
        uint256 slashAmount,
        address[] calldata beneficiaries,
        uint256[] calldata shares
    ) external view returns (bytes32);

    function lockBond(BondTerms calldata terms) external returns (bytes32 vaultId);

    function settleBond(
        bytes32 vaultId,
        bytes32 evidenceHash,
        uint256 slashAmount,
        address[] calldata beneficiaries,
        uint256[] calldata shares,
        bytes calldata signature
    ) external;

    function claim(bytes32 vaultId, address beneficiary) external;

    function claimable(bytes32 vaultId, address beneficiary) external view returns (uint256);

    function withdraw(bytes32 vaultId) external;

    function getBond(bytes32 vaultId)
        external
        view
        returns (BondTerms memory terms, uint256 lockedAmount, uint256 slashedAmount, bool settled, bool withdrawn);
}
