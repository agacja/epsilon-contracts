// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Philippe Dumonet. Adapted for Epsilon; see LICENSE.
pragma solidity ^0.8.28;

import {Lamport} from "./Lamport.sol";

interface ILamportSafe {
    function approveHash(bytes32 hashToApprove) external;
    function isOwner(address owner) external view returns (bool);
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function getModulesPaginated(address start, uint256 pageSize)
        external
        view
        returns (address[] memory modules, address next);
}

/// @notice One-time hash-based approvals for a governance Safe that requires every owner.
contract SafeLamportSigner {
    ILamportSafe public immutable safe;
    bytes32 public pkHash;
    uint256 public nonce;
    mapping(bytes32 => bool) public registeredPubKeys;

    error InvalidSafe();
    error InvalidPubKey();
    error InvalidSignature();
    error UnsafeSafeConfiguration();

    event ApprovalRecorded(
        bytes32 indexed safeTxHash, uint256 indexed approvalNonce, bytes32 previousPkHash, bytes32 nextPkHash
    );

    constructor(address safe_, bytes32 initialPkHash) {
        if (safe_.code.length == 0) revert InvalidSafe();
        if (initialPkHash == bytes32(0)) revert InvalidPubKey();
        safe = ILamportSafe(safe_);
        pkHash = initialPkHash;
        registeredPubKeys[initialPkHash] = true;
    }

    function digest(bytes32 safeTxHash, bytes32 nextPkHash) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), nonce, safeTxHash, nextPkHash));
    }

    function checkSafeConfiguration() public view {
        address[] memory owners = safe.getOwners();
        if (owners.length < 2 || !safe.isOwner(address(this)) || safe.getThreshold() != owners.length) {
            revert UnsafeSafeConfiguration();
        }
        // Modules can execute Safe transactions without the owner signatures.
        (address[] memory modules, address next) = safe.getModulesPaginated(address(1), 1);
        if (modules.length != 0 || next != address(1)) revert UnsafeSafeConfiguration();
    }

    function approve(bytes32 safeTxHash, bytes32 nextPkHash, bytes32[9][32] calldata sig) external {
        checkSafeConfiguration();
        if (nextPkHash == bytes32(0) || registeredPubKeys[nextPkHash]) revert InvalidPubKey();
        if (Lamport.lamport8BitRecover(digest(safeTxHash, nextPkHash), sig) != pkHash) revert InvalidSignature();

        bytes32 previousPkHash = pkHash;
        uint256 approvalNonce = nonce;
        pkHash = nextPkHash;
        registeredPubKeys[nextPkHash] = true;
        nonce = approvalNonce + 1;
        safe.approveHash(safeTxHash);
        emit ApprovalRecorded(safeTxHash, approvalNonce, previousPkHash, nextPkHash);
    }
}
