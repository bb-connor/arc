// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IChioBondVault} from "./interfaces/IChioBondVault.sol";
import {IERC20} from "./interfaces/IERC20.sol";
import {ChioLmots} from "./lib/ChioLmots.sol";

contract ChioBondVault is IChioBondVault {
    bytes32 private constant BOND_ID_TYPEHASH =
        keccak256("ChioBondTerms(uint256 chainId,address vault,bytes32 bondId,bytes32 facilityId,address principal,address token,uint256 collateralAmount,uint256 reserveRequirementAmount,uint256 expiresAt,uint16 reserveRequirementRatioBps,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)");
    bytes32 private constant BOND_SETTLEMENT_TYPEHASH =
        keccak256("ChioBondSettlement(uint256 chainId,address vault,bytes32 vaultId,bytes32 evidenceHash,uint256 slashAmount,bytes32 distributionHash)");
    uint256 private constant MAX_BENEFICIARIES = 16;

    error InvalidTerms();
    error BondNotFound();
    error BondAlreadyExists();
    error BondAlreadySettled();
    error BondAlreadyWithdrawn();
    error BondNotExpired();
    error InvalidSlashDistribution();
    error InvalidEvidence();
    error EvidenceAlreadyUsed();
    error InvalidSignature();
    error NothingToClaim();
    error TransferFailed();
    error ReentrantCall();
    error NotAdmin();
    error TokenNotAllowed();
    error Paused();
    error NotPendingAdmin();

    struct BondState {
        BondTerms terms;
        uint256 lockedAmount;
        uint256 slashedAmount;
        bool settled;
        bool withdrawn;
    }

    address public admin;
    address public pendingAdmin;
    bool public paused;

    mapping(bytes32 => BondState) private bonds;
    mapping(bytes32 => mapping(address => uint256)) private credit;
    mapping(bytes32 => bool) private consumedEvidenceHashes;
    mapping(address => bool) public tokenAllowed;
    uint256 private reentrancyStatus;

    constructor(address admin_) {
        if (admin_ == address(0)) revert InvalidTerms();
        admin = admin_;
    }

    function deriveVaultId(BondTerms calldata terms) public view returns (bytes32 vaultId) {
        // All twelve terms are static, so the tuple encodes inline in declaration order.
        vaultId = keccak256(abi.encode(BOND_ID_TYPEHASH, block.chainid, address(this), terms));
    }

    function settlementDigest(
        bytes32 vaultId,
        bytes32 evidenceHash,
        uint256 slashAmount,
        address[] calldata beneficiaries,
        uint256[] calldata shares
    ) public view returns (bytes32) {
        bytes32 distributionHash = keccak256(abi.encode(beneficiaries, shares));
        return keccak256(
            abi.encode(
                BOND_SETTLEMENT_TYPEHASH,
                block.chainid,
                address(this),
                vaultId,
                evidenceHash,
                slashAmount,
                distributionHash
            )
        );
    }

    modifier nonReentrant() {
        if (reentrancyStatus == 1) revert ReentrantCall();
        reentrancyStatus = 1;
        _;
        reentrancyStatus = 0;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert Paused();
        _;
    }

    function setPaused(bool paused_) external onlyAdmin {
        paused = paused_;
        emit PausedSet(msg.sender, paused_);
    }

    function transferAdmin(address newAdmin) external onlyAdmin {
        if (newAdmin == address(0)) revert InvalidTerms();
        pendingAdmin = newAdmin;
        emit AdminTransferStarted(msg.sender, newAdmin);
    }

    function acceptAdmin() external {
        if (msg.sender != pendingAdmin) revert NotPendingAdmin();
        address previous = admin;
        admin = msg.sender;
        pendingAdmin = address(0);
        emit AdminTransferred(previous, msg.sender);
    }

    function setTokenAllowed(address token, bool allowed) external onlyAdmin {
        if (token == address(0)) revert InvalidTerms();
        tokenAllowed[token] = allowed;
        emit TokenAllowedSet(token, allowed);
    }

    function lockBond(BondTerms calldata terms) external nonReentrant whenNotPaused returns (bytes32 vaultId) {
        if (
            terms.principal != msg.sender ||
            terms.principal == address(0) ||
            terms.bondId == bytes32(0) ||
            terms.facilityId == bytes32(0) ||
            terms.token == address(0) ||
            terms.collateralAmount == 0 ||
            terms.expiresAt <= block.timestamp ||
            terms.operatorKeyId == bytes32(0) ||
            terms.releaseKeyIdentifier == bytes16(0) ||
            terms.releaseKey == bytes32(0) ||
            terms.releaseKeyOfferDigest == bytes32(0)
        ) {
            revert InvalidTerms();
        }
        if (!tokenAllowed[terms.token]) revert TokenNotAllowed();

        vaultId = deriveVaultId(terms);
        if (bonds[vaultId].terms.principal != address(0)) revert BondAlreadyExists();
        uint256 received =
            _transferFromToken(terms.token, msg.sender, address(this), terms.collateralAmount);
        bonds[vaultId] = BondState({
            terms: terms,
            lockedAmount: received,
            slashedAmount: 0,
            settled: false,
            withdrawn: false
        });
        _emitBondLocked(vaultId, terms);
    }

    function _emitBondLocked(bytes32 vaultId, BondTerms calldata terms) internal {
        emit BondLocked(
            vaultId,
            terms.bondId,
            terms.facilityId,
            terms.principal,
            terms.token,
            terms.collateralAmount,
            terms.expiresAt,
            terms.operatorKeyId,
            terms.releaseKeyIdentifier,
            terms.releaseKey,
            terms.releaseKeyOfferDigest
        );
    }

    function settleBond(
        bytes32 vaultId,
        bytes32 evidenceHash,
        uint256 slashAmount,
        address[] calldata beneficiaries,
        uint256[] calldata shares,
        bytes calldata signature
    ) external nonReentrant {
        BondState storage bond = _requireBond(vaultId);
        if (bond.settled) revert BondAlreadySettled();
        if (bond.withdrawn) revert BondAlreadyWithdrawn();
        if (block.timestamp > bond.terms.expiresAt) revert BondNoLongerLive();
        if (evidenceHash == bytes32(0)) revert InvalidEvidence();
        if (consumedEvidenceHashes[evidenceHash]) revert EvidenceAlreadyUsed();
        if (slashAmount > bond.lockedAmount) revert InvalidSlashDistribution();
        _validateDistribution(slashAmount, beneficiaries, shares);

        bytes32 digest = settlementDigest(vaultId, evidenceHash, slashAmount, beneficiaries, shares);
        _verifySettlement(bond.terms, digest, signature);

        bond.settled = true;
        bond.slashedAmount = slashAmount;
        consumedEvidenceHashes[evidenceHash] = true;
        _creditShares(vaultId, beneficiaries, shares);
        emit BondSettled(vaultId, bond.terms.bondId, evidenceHash, slashAmount, bond.lockedAmount - slashAmount);
    }

    function claim(bytes32 vaultId, address beneficiary) external nonReentrant {
        uint256 amount = credit[vaultId][beneficiary];
        if (amount == 0) revert NothingToClaim();
        credit[vaultId][beneficiary] = 0;
        _transferToken(bonds[vaultId].terms.token, beneficiary, amount);
        emit BondShareClaimed(vaultId, beneficiary, amount);
    }

    function claimable(bytes32 vaultId, address beneficiary) external view returns (uint256) {
        return credit[vaultId][beneficiary];
    }

    function withdraw(bytes32 vaultId) external nonReentrant {
        BondState storage bond = _requireBond(vaultId);
        if (bond.withdrawn) revert BondAlreadyWithdrawn();
        if (!bond.settled && block.timestamp <= bond.terms.expiresAt) revert BondNotExpired();

        bond.withdrawn = true;
        uint256 returned = bond.lockedAmount - bond.slashedAmount;
        if (returned > 0) {
            _transferToken(bond.terms.token, bond.terms.principal, returned);
        }
        emit BondWithdrawn(vaultId, bond.terms.bondId, returned);
    }

    function getBond(bytes32 vaultId)
        external
        view
        returns (
            BondTerms memory terms,
            uint256 lockedAmount,
            uint256 slashedAmount,
            bool settled,
            bool withdrawn
        )
    {
        BondState storage bond = bonds[vaultId];
        return (bond.terms, bond.lockedAmount, bond.slashedAmount, bond.settled, bond.withdrawn);
    }

    function _validateDistribution(
        uint256 slashAmount,
        address[] calldata beneficiaries,
        uint256[] calldata shares
    ) internal pure {
        if (beneficiaries.length != shares.length || shares.length > MAX_BENEFICIARIES) {
            revert InvalidSlashDistribution();
        }

        // Subtract from the signed amount so an oversized sum cannot overflow.
        // Positive shares also force an empty distribution for a zero slash.
        uint256 remaining = slashAmount;
        for (uint256 i = 0; i < shares.length; ++i) {
            uint256 share = shares[i];
            if (beneficiaries[i] == address(0) || share == 0 || share > remaining) {
                revert InvalidSlashDistribution();
            }
            remaining -= share;
        }
        if (remaining != 0) revert InvalidSlashDistribution();
    }

    function _verifySettlement(BondTerms storage terms, bytes32 digest, bytes calldata signature) internal view {
        if (
            !ChioLmots.verify(
                terms.releaseKeyIdentifier, 0, terms.releaseKey, abi.encodePacked(digest), signature
            )
        ) {
            revert InvalidSignature();
        }
    }

    function _creditShares(
        bytes32 vaultId,
        address[] calldata beneficiaries,
        uint256[] calldata shares
    ) internal {
        for (uint256 i = 0; i < beneficiaries.length; ++i) {
            credit[vaultId][beneficiaries[i]] += shares[i];
            emit BondShareCredited(vaultId, beneficiaries[i], shares[i]);
        }
    }

    function _transferFromToken(address token, address from, address to, uint256 amount)
        internal
        returns (uint256 received)
    {
        uint256 beforeBalance = IERC20(token).balanceOf(to);
        bytes memory data = abi.encodeCall(IERC20.transferFrom, (from, to, amount));
        _callOptionalReturn(token, data);
        uint256 afterBalance = IERC20(token).balanceOf(to);
        received = afterBalance - beforeBalance;
        if (received != amount) revert TransferFailed();
    }

    function _transferToken(address token, address to, uint256 amount) internal {
        uint256 beforeBalance = IERC20(token).balanceOf(to);
        bytes memory data = abi.encodeCall(IERC20.transfer, (to, amount));
        _callOptionalReturn(token, data);
        uint256 afterBalance = IERC20(token).balanceOf(to);
        if (afterBalance - beforeBalance != amount) revert TransferFailed();
    }

    function _callOptionalReturn(address token, bytes memory data) internal {
        (bool ok, bytes memory returnData) = token.call(data);
        if (!ok) revert TransferFailed();
        if (returnData.length == 0) return;
        if (returnData.length < 32 || !abi.decode(returnData, (bool))) {
            revert TransferFailed();
        }
    }

    function _requireBond(bytes32 vaultId) internal view returns (BondState storage bond) {
        bond = bonds[vaultId];
        if (bond.terms.principal == address(0)) revert BondNotFound();
    }
}
