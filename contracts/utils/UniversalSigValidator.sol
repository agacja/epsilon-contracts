// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// @notice Deployless ERC-6492 validator: never deployed — creation bytecode rides an
/// eth_call (to: null) and the constructor force-returns 0x01/0x00 as "runtime code".
/// Consumed by platform-go/cmd/platform/identity_sig.go; regenerate via forge build.
contract UniversalSigValidator {
    bytes32 private constant ERC6492_SUFFIX =
        0x6492649264926492649264926492649264926492649264926492649264926492;
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;

    constructor(address signer, bytes32 hash, bytes memory signature) {
        bool ok = _isValidSig(signer, hash, signature);
        assembly {
            mstore(0, ok)
            return(31, 1)
        }
    }

    function _isValidSig(address signer, bytes32 hash, bytes memory signature) internal returns (bool) {
        if (signature.length >= 32) {
            bytes32 suffix;
            assembly {
                // last 32 bytes of the payload
                suffix := mload(add(signature, mload(signature)))
            }
            if (suffix == ERC6492_SUFFIX) {
                (address factory, bytes memory factoryCalldata, bytes memory inner) =
                    abi.decode(_prefix(signature, signature.length - 32), (address, bytes, bytes));
                if (signer.code.length == 0) {
                    // counterfactual wallet: deploy inside the simulation; the 1271 call decides
                    (bool deployOk,) = factory.call(factoryCalldata);
                    deployOk;
                }
                signature = inner;
            }
        }

        if (signer.code.length > 0) {
            try IERC1271(signer).isValidSignature(hash, signature) returns (bytes4 magic) {
                return magic == ERC1271_MAGIC;
            } catch {
                return false;
            }
        }

        // EOA fallback.
        if (signature.length != 65) return false;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(signature, 0x20))
            s := mload(add(signature, 0x40))
            v := byte(0, mload(add(signature, 0x60)))
        }
        if (v < 27) v += 27;
        address recovered = ecrecover(hash, v, r, s);
        return recovered != address(0) && recovered == signer;
    }

    function _prefix(bytes memory data, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = data[i];
        }
    }
}
