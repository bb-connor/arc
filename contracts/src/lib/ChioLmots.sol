// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// @notice RFC 8554 Algorithm 4b for LMOTS_SHA256_N32_W4 only.
/// @dev The caller supplies the trusted key and enforces one-time use.
library ChioLmots {
    uint32 internal constant LMOTS_SHA256_N32_W4 = 3;
    uint256 internal constant SIGNATURE_LENGTH = 2180; // type, C and 67 chain elements

    /// @return valid False for malformed signatures, a failed hash or a key mismatch.
    function verify(
        bytes16 identifier,
        uint32 q,
        bytes32 k,
        bytes memory message,
        bytes calldata signature
    ) internal view returns (bool valid) {
        if (signature.length != SIGNATURE_LENGTH) return false;
        if (uint32(bytes4(signature[:4])) != LMOTS_SHA256_N32_W4) return false;

        bytes memory messageInput = abi.encodePacked(
            identifier, q, uint16(0x8181), bytes32(signature[4:36]), message
        );
        bytes memory scratch = new bytes(55); // I || q || i || j || tmp
        bytes memory keyInput = new bytes(22 + 67 * 32); // I || q || D_PBLC || z[0..66]

        assembly ("memory-safe") {
            function hashInto(data, size, dest) -> ok {
                ok := staticcall(gas(), 0x02, data, size, dest, 32)
                ok := and(ok, eq(returndatasize(), 32))
            }

            // All three inputs start with the same 20-byte I || q prefix.
            // work and out point at the data of the two allocated byte arrays.
            function recover(source, elements, work, out) -> ok {
                let prefix := mload(add(source, 32))
                mstore(work, prefix)
                mstore8(add(work, 20), 0) // i is at most 66, so its high byte is zero
                mstore(out, prefix)
                mstore8(add(out, 20), 0x80)
                mstore8(add(out, 21), 0x80)

                let tmp := add(work, 23)
                if iszero(hashInto(add(source, 32), mload(source), tmp)) { leave }
                let digits := mload(tmp)
                let checksum := 960 // 64 * 15, less each successive digit of Q
                for { let i := 0 } lt(i, 67) { i := add(i, 1) } {
                    // Cksm = checksum << 4. Align its three high nibbles
                    // with the high end of the word consumed below.
                    if eq(i, 64) { digits := shl(244, checksum) }
                    let j := shr(252, digits)
                    digits := shl(4, digits)
                    if lt(i, 64) { checksum := sub(checksum, j) }

                    mstore8(add(work, 21), i)
                    mstore(tmp, calldataload(add(elements, shl(5, i))))
                    for { } lt(j, 15) { j := add(j, 1) } {
                        mstore8(add(work, 22), j)
                        if iszero(hashInto(work, 55, tmp)) { leave }
                    }
                    mstore(add(add(out, 22), shl(5, i)), mload(tmp))
                }
                ok := hashInto(out, 2166, tmp)
            }

            let workPtr := add(scratch, 32)
            let success := recover(messageInput, add(signature.offset, 36), workPtr, add(keyInput, 32))
            valid := and(success, eq(mload(add(workPtr, 23)), k))
        }
    }
}
