// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// @notice Test-only, direct implementation of RFC 8554 Algorithms 2 and 4b.
contract ChioLmotsReference {
    /// @dev The 64 high-nibble-first coefficients of Q, then three checksum coefficients.
    function digitsOf(bytes32 Q) public pure returns (uint8[67] memory digits) {
        uint16 sum;
        for (uint256 i = 0; i < 32; ++i) {
            uint8 octet = uint8(Q[i]);
            uint8 high = octet >> 4;
            uint8 low = octet & 0x0f;
            digits[2 * i] = high;
            digits[2 * i + 1] = low;
            sum += (15 - high) + (15 - low);
        }
        uint16 checksum = sum << 4;
        digits[64] = uint8(checksum >> 12);
        digits[65] = uint8((checksum >> 8) & 0x0f);
        digits[66] = uint8((checksum >> 4) & 0x0f);
    }

    function verifyReference(
        bytes16 identifier,
        uint32 q,
        bytes32 k,
        bytes calldata message,
        bytes calldata signature
    ) public pure returns (bool) {
        if (signature.length != 2180) return false;
        if (bytes4(signature[0:4]) != hex"00000003") return false;

        bytes32 c = bytes32(signature[4:36]);
        bytes32 digest = sha256(abi.encodePacked(identifier, q, uint16(0x8181), c, message));
        return _candidate(identifier, q, signature, digitsOf(digest)) == k;
    }

    function _candidate(
        bytes16 identifier,
        uint32 q,
        bytes calldata signature,
        uint8[67] memory digits
    ) private pure returns (bytes32) {
        bytes32[67] memory z;
        for (uint16 i = 0; i < 67; ++i) {
            uint256 offset = 36 + 32 * uint256(i);
            bytes32 tmp = bytes32(signature[offset:offset + 32]);
            for (uint8 j = digits[i]; j < 15; ++j) {
                tmp = sha256(abi.encodePacked(identifier, q, i, j, tmp));
            }
            z[i] = tmp;
        }
        return sha256(abi.encodePacked(identifier, q, uint16(0x8080), z));
    }
}
