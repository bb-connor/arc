// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IChioEscrow} from "./interfaces/IChioEscrow.sol";
import {IERC20} from "./interfaces/IERC20.sol";
import {ChioLmots} from "./lib/ChioLmots.sol";

contract ChioEscrow is IChioEscrow {
    bytes32 private constant ESCROW_ID_TYPEHASH =
        keccak256("ChioEscrowTerms(uint256 chainId,address escrow,bytes32 capabilityId,address depositor,address beneficiary,address token,uint256 maxAmount,uint256 deadline,bytes32 operatorKeyId,bytes16 releaseKeyIdentifier,bytes32 releaseKey,bytes32 releaseKeyOfferDigest)");
    bytes32 private constant ESCROW_RELEASE_TYPEHASH =
        keccak256("ChioEscrowRelease(uint256 chainId,address escrow,bytes32 escrowId,bytes32 receiptHash,uint256 amount)");

    error InvalidTerms();
    error EscrowNotFound();
    error EscrowAlreadyExists();
    error EscrowAlreadySettled();
    error EscrowNotSettled();
    error EscrowAlreadyClaimed();
    error EscrowAlreadyRefunded();
    error EscrowExpired();
    error EscrowNotExpired();
    error UnauthorizedCaller();
    error InvalidReleaseAmount();
    error TransferFailed();
    error InvalidSignature();
    error ReceiptAlreadyUsed();
    error ReentrantCall();
    error NotAdmin();
    error TokenNotAllowed();
    error Paused();
    error NotPendingAdmin();

    struct EscrowState {
        EscrowTerms terms;
        uint256 deposited;
        uint256 released;
        bool settled;
        bool claimed;
        bool refunded;
    }

    address public admin;
    address public pendingAdmin;
    bool public paused;

    mapping(bytes32 => EscrowState) private escrows;
    mapping(bytes32 => bool) private consumedReceiptHashes;
    mapping(address => bool) public tokenAllowed;
    uint256 private reentrancyStatus;

    constructor(address admin_) {
        if (admin_ == address(0)) revert InvalidTerms();
        admin = admin_;
    }

    function deriveEscrowId(EscrowTerms calldata terms) public view returns (bytes32 escrowId) {
        // Every term is static, so the tuple encodes its ten fields inline in declaration order.
        return keccak256(abi.encode(ESCROW_ID_TYPEHASH, block.chainid, address(this), terms));
    }

    function releaseDigest(bytes32 escrowId, bytes32 receiptHash, uint256 amount) public view returns (bytes32) {
        return keccak256(abi.encode(ESCROW_RELEASE_TYPEHASH, block.chainid, address(this), escrowId, receiptHash, amount));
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

    function createEscrow(EscrowTerms calldata terms) external nonReentrant whenNotPaused returns (bytes32 escrowId) {
        if (terms.depositor != msg.sender || terms.depositor == address(0)) revert UnauthorizedCaller();
        if (
            terms.capabilityId == bytes32(0) ||
            terms.beneficiary == address(0) ||
            terms.token == address(0) ||
            terms.maxAmount == 0 ||
            terms.deadline <= block.timestamp ||
            terms.operatorKeyId == bytes32(0) ||
            terms.releaseKeyIdentifier == bytes16(0) ||
            terms.releaseKey == bytes32(0) ||
            terms.releaseKeyOfferDigest == bytes32(0)
        ) {
            revert InvalidTerms();
        }
        if (!tokenAllowed[terms.token]) revert TokenNotAllowed();

        escrowId = deriveEscrowId(terms);
        EscrowState storage escrow = escrows[escrowId];
        if (escrow.terms.depositor != address(0)) revert EscrowAlreadyExists();

        uint256 received = _transferFromToken(terms.token, msg.sender, address(this), terms.maxAmount);
        escrow.terms = terms;
        escrow.deposited = received;
        _emitEscrowCreated(escrowId, terms);
    }

    function _emitEscrowCreated(bytes32 escrowId, EscrowTerms calldata terms) private {
        emit EscrowCreated(
            escrowId,
            terms.capabilityId,
            terms.depositor,
            terms.beneficiary,
            terms.token,
            terms.maxAmount,
            terms.deadline,
            terms.operatorKeyId,
            terms.releaseKeyIdentifier,
            terms.releaseKey,
            terms.releaseKeyOfferDigest
        );
    }

    function release(bytes32 escrowId, bytes32 receiptHash, uint256 amount, bytes calldata signature)
        external
        nonReentrant
    {
        EscrowState storage escrow = _requireEscrow(escrowId);
        if (escrow.settled) revert EscrowAlreadySettled();
        if (escrow.refunded) revert EscrowAlreadyRefunded();
        if (block.timestamp > escrow.terms.deadline) revert EscrowExpired();
        if (receiptHash == bytes32(0) || amount == 0 || amount > escrow.deposited) revert InvalidReleaseAmount();
        if (consumedReceiptHashes[receiptHash]) revert ReceiptAlreadyUsed();

        bytes memory message = abi.encodePacked(releaseDigest(escrowId, receiptHash, amount));
        if (!ChioLmots.verify(escrow.terms.releaseKeyIdentifier, 0, escrow.terms.releaseKey, message, signature)) {
            revert InvalidSignature();
        }

        // A blocked payee can retry its transfer independently of settlement and the other payee.
        escrow.settled = true;
        escrow.released = amount;
        consumedReceiptHashes[receiptHash] = true;
        emit EscrowSettled(escrowId, receiptHash, amount, escrow.deposited - amount);
    }

    function claim(bytes32 escrowId) external nonReentrant {
        EscrowState storage escrow = _requireEscrow(escrowId);
        if (!escrow.settled) revert EscrowNotSettled();
        if (escrow.claimed) revert EscrowAlreadyClaimed();

        escrow.claimed = true;
        _transferToken(escrow.terms.token, escrow.terms.beneficiary, escrow.released);
        emit EscrowClaimed(escrowId, escrow.terms.beneficiary, escrow.released);
    }

    function refund(bytes32 escrowId) external nonReentrant {
        EscrowState storage escrow = _requireEscrow(escrowId);
        if (escrow.refunded) revert EscrowAlreadyRefunded();
        if (!escrow.settled && block.timestamp <= escrow.terms.deadline) revert EscrowNotExpired();

        escrow.refunded = true;
        uint256 remaining = escrow.deposited - escrow.released;
        if (remaining > 0) {
            _transferToken(escrow.terms.token, escrow.terms.depositor, remaining);
        }
        emit EscrowRefunded(escrowId, remaining);
    }

    function getEscrow(bytes32 escrowId)
        external
        view
        returns (EscrowTerms memory terms, uint256 deposited, uint256 released, bool settled, bool claimed, bool refunded)
    {
        EscrowState storage escrow = escrows[escrowId];
        return (escrow.terms, escrow.deposited, escrow.released, escrow.settled, escrow.claimed, escrow.refunded);
    }

    function _requireEscrow(bytes32 escrowId) internal view returns (EscrowState storage escrow) {
        escrow = escrows[escrowId];
        if (escrow.terms.depositor == address(0)) revert EscrowNotFound();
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
}
