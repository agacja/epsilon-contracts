// SPDX-License-Identifier: MIT
pragma solidity =0.8.24;

import {IOracleAdapter} from "../interfaces/IOracleAdapter.sol";

interface IEpsilonPriceVerifier {
    function setPriceContext(address tokenIn, address tokenOut) external;
    function setSwapValidationContext(
        address tokenIn, address tokenOut,
        uint256 amountIn, uint256 amountOut,
        uint256 maxSlippageOverride, bool isStopLoss
    ) external;
    function setSkipValidationContext() external;
}

// All entrypoints MUST be `internal` so they inline into the caller's bytecode.
// Redstone's signed payload lives on msg.data — assembly reads it via
// calldatasize()/calldatacopy(). An external/public library function would run
// in a DELEGATECALL frame that sees its own dispatch calldata, not the original
// Redstone suffix.
library OracleLib {
    error PriceTooHigh();
    error PriceVerifierNotSet();
    error NoOracleAvailable();

    bytes4 private constant GET_REDSTONE_PRICE_SELECTOR   = 0x36d2aa99;
    bytes4 private constant VALIDATE_SWAP_OUTPUT_SELECTOR = 0xc5ecfbd7;

    function getPriceWithFallback(
        address primaryVerifier,
        address[] storage fallbackAdapters,
        address tokenIn,
        address tokenOut
    ) internal returns (uint256 price) {
        if (primaryVerifier == address(0)) revert PriceVerifierNotSet();

        price = _tryRedstonePrice(primaryVerifier, tokenIn, tokenOut);
        if (price != 0) {
            if (price > type(uint128).max) revert PriceTooHigh();
            return price;
        }

        price = _tryFallbackAdapters(fallbackAdapters, tokenIn, tokenOut);
        if (price != 0) return price;

        revert NoOracleAvailable();
    }

    function validateSwapOutput(
        address primaryVerifier,
        address tokenIn, address tokenOut,
        uint256 amountIn, uint256 amountOut,
        uint256 maxSlippageOverride, bool isStopLoss, bool skipValidation
    ) internal {
        if (primaryVerifier == address(0)) revert PriceVerifierNotSet();

        if (skipValidation) {
            IEpsilonPriceVerifier(primaryVerifier).setSkipValidationContext();
        } else {
            IEpsilonPriceVerifier(primaryVerifier).setSwapValidationContext(
                tokenIn, tokenOut, amountIn, amountOut, maxSlippageOverride, isStopLoss
            );
        }
        _forwardRedstoneCallStrict(VALIDATE_SWAP_OUTPUT_SELECTOR, primaryVerifier);
    }

    function _tryRedstonePrice(address verifier, address tokenIn, address tokenOut) private returns (uint256 price) {
        IEpsilonPriceVerifier(verifier).setPriceContext(tokenIn, tokenOut);
        price = _forwardRedstoneCallSoft(GET_REDSTONE_PRICE_SELECTOR, verifier);
    }

    function _tryFallbackAdapters(
        address[] storage fallbackAdapters, address tokenIn, address tokenOut
    ) private view returns (uint256 price) {
        uint256 n = fallbackAdapters.length;
        for (uint256 i; i < n;) {
            address adapter = fallbackAdapters[i];
            if (adapter != address(0)) {
                try IOracleAdapter(adapter).getPrice(tokenIn, tokenOut) returns (uint256 p) {
                    if (p != 0) {
                        if (p > type(uint128).max) revert PriceTooHigh();
                        return p;
                    }
                } catch {}
            }
            unchecked { ++i; }
        }
        return 0;
    }

    function _forwardRedstoneCallStrict(bytes4 selector, address verifier) private returns (uint256 result) {
        assembly {
            let originalMemPtr := mload(0x40)
            let ptr := originalMemPtr
            mstore(ptr, selector)
            let calldataLen := calldatasize()
            calldatacopy(add(ptr, 0x04), 0x04, sub(calldataLen, 0x04))
            let success := staticcall(gas(), verifier, ptr, calldataLen, ptr, 0x20)
            if iszero(success) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
            result := mload(ptr)
            mstore(0x40, originalMemPtr)
        }
    }

    function _forwardRedstoneCallSoft(bytes4 selector, address verifier) private returns (uint256 result) {
        assembly {
            let originalMemPtr := mload(0x40)
            let ptr := originalMemPtr
            mstore(ptr, selector)
            let calldataLen := calldatasize()
            calldatacopy(add(ptr, 0x04), 0x04, sub(calldataLen, 0x04))
            let success := staticcall(gas(), verifier, ptr, calldataLen, ptr, 0x20)
            switch success
            case 0 { result := 0 }
            default { result := mload(ptr) }
            mstore(0x40, originalMemPtr)
        }
    }
}
