// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ChioLmots} from "../lib/ChioLmots.sol";
import {ChioLmotsReference} from "./ChioLmotsReference.sol";

/// @notice Test-only entry points for verification and matched gas measurements.
contract ChioLmotsHarness is ChioLmotsReference {
    bool public lastResult;
    event Verified(bool ok);

    function verify(
        bytes16 identifier,
        uint32 q,
        bytes32 k,
        bytes calldata message,
        bytes calldata signature
    ) public view returns (bool) {
        return ChioLmots.verify(identifier, q, k, message, signature);
    }

    function verifyAndRecord(
        bytes16 identifier,
        uint32 q,
        bytes32 k,
        bytes calldata message,
        bytes calldata signature
    ) external returns (bool) {
        return _record(verify(identifier, q, k, message, signature));
    }

    function verifyReferenceAndRecord(
        bytes16 identifier,
        uint32 q,
        bytes32 k,
        bytes calldata message,
        bytes calldata signature
    ) external returns (bool) {
        return _record(verifyReference(identifier, q, k, message, signature));
    }

    function _record(bool ok) private returns (bool) {
        lastResult = ok;
        emit Verified(ok);
        return ok;
    }
}
