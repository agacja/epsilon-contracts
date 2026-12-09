// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

library Lamport {
    uint256 internal constant DEPTH = 8;
    uint256 internal constant CHUNKS = 32;

    function lamport8BitRecover(bytes32 digest, bytes32[DEPTH + 1][CHUNKS] calldata sig)
        internal
        pure
        returns (bytes32)
    {
        bytes32[CHUNKS] memory roots;
        for (uint256 i = 0; i < CHUNKS; ++i) {
            uint256 value = uint8(digest[i]);
            bytes32 node = keccak256(abi.encode(sig[i][0]));
            for (uint256 j = 0; j < DEPTH; ++j) {
                bytes32 sibling = sig[i][j + 1];
                node = keccak256(value % 2 == 0 ? abi.encode(node, sibling) : abi.encode(sibling, node));
                value = value / 2;
            }
            roots[i] = node;
        }
        return keccak256(abi.encode(roots));
    }
}
