// SPDX-License-Identifier: MIT
pragma solidity =0.8.24;

import {IOracleAdapter} from "../interfaces/IOracleAdapter.sol";

interface IEpsilonPriceVerifier {
    function setPriceContext(address tokenIn, address tokenOut) external;
    function setSwapValidationContext(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 maxSlippageOverride,
        bool isStopLoss
    ) external;
    function setSkipValidationContext() external;
}

/// @title OracleLib
/// @notice Shared Redstone forwarding + multi-source fallback logic for every
///         Epsilon settlement contract. Replaces the router's inline
///         `_getRedstonePrice` / `_validateSwapOutput` / `_forwardRedstoneCall`
///         triplet with modular library functions.
///
/// @dev CRITICAL: every callable entrypoint here is `internal`. This is not a
///      stylistic choice — it's a correctness requirement. Redstone's signed
///      payload lives on the outermost transaction's msg.data suffix, and the
///      assembly forwarding reads it via `calldatasize()` / `calldatacopy()`.
///      That assembly MUST execute in the caller's call frame (the router).
///      Library `internal` functions are inlined at compile time into the
///      caller's bytecode, preserving the frame. External/public library
///      functions would be deployed separately and reached via DELEGATECALL,
///      which sees the library's function-dispatch calldata, not the original
///      transaction's Redstone payload — it would silently read garbage.
///      Private helpers below are likewise inlined through the internal
///      entrypoints, so they run in the same frame.
///
/// @dev Oracle strategy for price reads (`getPriceWithFallback`):
///      1. Try the Redstone-backed primary verifier. If it returns a non-zero
///         price, use it.
///      2. Otherwise, walk a caller-supplied list of IOracleAdapter
///         fallbacks in order and return the first non-zero price.
///      3. If every source fails, revert with NoOracleAvailable.
///      Callers that want strict "Redstone or bust" behavior pass an empty
///      fallback array.
///
/// @dev Swap-output validation (`validateSwapOutput`) deliberately uses only
///      the primary Redstone verifier, never the fallbacks. Slippage
///      enforcement is a security gate, and letting the keeper pick the
///      loosest oracle per fill would break it. If the primary verifier is
///      unreachable, validation halts trading rather than degrading silently.
library OracleLib {
    // ============ ERRORS ============
    error PriceTooHigh();
    error PriceVerifierNotSet();
    error NoOracleAvailable();

    // ============ REDSTONE VERIFIER SELECTORS ============
    // These four-byte selectors match the existing EpsilonPriceVerifier
    // externals exactly, so moving the forwarding code here does not require
    // any verifier changes or redeployment.
    bytes4 private constant GET_REDSTONE_PRICE_SELECTOR   = 0x36d2aa99;
    bytes4 private constant VALIDATE_SWAP_OUTPUT_SELECTOR = 0xc5ecfbd7;

    // ---------------------------------------------------------------------
    //                    INTERNAL ENTRYPOINTS (call sites)
    // ---------------------------------------------------------------------

    /// @notice Reads a price with multi-source fallback.
    /// @param primaryVerifier  Redstone-backed EpsilonPriceVerifier (required).
    /// @param fallbackAdapters Ordered list of IOracleAdapter fallbacks.
    ///                          Empty = strict primary-only behavior.
    /// @param tokenIn          Input token.
    /// @param tokenOut         Output token.
    /// @return price           Non-zero price from the first source that works.
    function getPriceWithFallback(
        address primaryVerifier,
        address[] storage fallbackAdapters,
        address tokenIn,
        address tokenOut
    ) internal returns (uint256 price) {
        if (primaryVerifier == address(0)) revert PriceVerifierNotSet();

        // Step 1: Try Redstone primary (soft — returns 0 on failure)
        price = _tryRedstonePrice(primaryVerifier, tokenIn, tokenOut);
        if (price != 0) {
            if (price > type(uint128).max) revert PriceTooHigh();
            return price;
        }

        // Step 2: Walk fallback adapters in order
        price = _tryFallbackAdapters(fallbackAdapters, tokenIn, tokenOut);
        if (price != 0) return price;

        // Step 3: All sources failed — fail closed, never open
        revert NoOracleAvailable();
    }

    /// @notice Forwards a swap-output validation call to the Redstone verifier.
    ///         No fallback: primary-only so the slippage floor stays
    ///         consistent regardless of keeper choice.
    function validateSwapOutput(
        address primaryVerifier,
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 maxSlippageOverride,
        bool isStopLoss,
        bool skipValidation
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

    // ---------------------------------------------------------------------
    //          PRIVATE HELPERS — each does one clear thing, inlined
    // ---------------------------------------------------------------------

    /// @dev Asks the Redstone verifier for the current price. Sets context via
    ///      a normal external call, then forwards via assembly splicing.
    ///      Returns 0 on staticcall failure (stale payload, signer threshold
    ///      not met, etc.) so the caller can advance to fallback adapters.
    function _tryRedstonePrice(
        address verifier,
        address tokenIn,
        address tokenOut
    ) private returns (uint256 price) {
        IEpsilonPriceVerifier(verifier).setPriceContext(tokenIn, tokenOut);
        price = _forwardRedstoneCallSoft(GET_REDSTONE_PRICE_SELECTOR, verifier);
    }

    /// @dev Walks the fallback adapter list and returns the first non-zero
    ///      price. Adapters that revert are silently skipped — a bad adapter
    ///      should not block healthy ones further down the list.
    function _tryFallbackAdapters(
        address[] storage fallbackAdapters,
        address tokenIn,
        address tokenOut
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
                } catch {
                    // adapter reverted — continue to next
                }
            }
            unchecked { ++i; }
        }
        return 0;
    }

    /// @dev Splice the Redstone payload off the caller's msg.data suffix and
    ///      staticcall `verifier` with `selector` + the spliced payload.
    ///      REVERTS on staticcall failure. Used by the validation path, which
    ///      requires hard enforcement.
    function _forwardRedstoneCallStrict(bytes4 selector, address verifier)
        private
        returns (uint256 result)
    {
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

    /// @dev Same splice as the strict version, but returns 0 on staticcall
    ///      failure instead of reverting. Used by the price-read path so the
    ///      outer loop can advance to the next oracle source.
    function _forwardRedstoneCallSoft(bytes4 selector, address verifier)
        private
        returns (uint256 result)
    {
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
