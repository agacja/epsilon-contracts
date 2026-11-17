// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IOracleAdapter} from "../interfaces/IOracleAdapter.sol";

interface IComposedQuoteVerifier {
    function getComposedQuote(address tokenIn, address tokenOut, uint256 amountIn, uint8 decIn, bool roundUp)
        external view returns (uint256 amountOut, address intermediate);
}

interface IEpsilonPriceVerifier {
    /// @return price tokenOut-per-tokenIn (tokenOut smallest units); 0 = no oracle path.
    /// @dev decIn/decOut are router-committed, pinned at registration — never live decimals().
    function getPrice(address tokenIn, address tokenOut, uint8 decIn, uint8 decOut) external view returns (uint256);
    function validateSwap(
        address tokenIn, address tokenOut,
        uint256 amountIn, uint256 amountOut,
        uint256 maxSlippageOverride, bool isStopLoss,
        uint8 decIn, uint8 decOut
    ) external view;
}

/// @notice Direct-args oracle plumbing; entry points internal so they inline into the Router.
library OracleLib {
    error PriceTooHigh();
    error PriceVerifierNotSet();
    error NoOracleAvailable();

    /// @dev Optional precise quote for coarse composed prices. An unavailable reference must
    /// never create fictitious surplus; callers skip optional capture when this returns false.
    function composedQuote(address verifier, address tokenIn, address tokenOut, uint256 amountIn, uint8 decIn, bool roundUp)
        internal view returns (uint256 amountOut, bool available)
    {
        try IComposedQuoteVerifier(verifier).getComposedQuote(tokenIn, tokenOut, amountIn, decIn, roundUp)
            returns (uint256 quote, address intermediate)
        {
            return (quote, intermediate != address(0));
        } catch {
            return (0, false);
        }
    }

    /// @return price 0 when no oracle path exists at all (see `degraded`).
    /// @return degraded Primary reverted and no fallback answered — callers must fail closed.
    function getPriceWithFallback(
        address primaryVerifier,
        address[] storage fallbackAdapters,
        address tokenIn,
        address tokenOut,
        uint8 decIn,
        uint8 decOut
    ) internal view returns (uint256 price, bool degraded) {
        if (primaryVerifier == address(0)) revert PriceVerifierNotSet();

        // soft read: every verifier revert (stale feed, sequencer gate, required pair unpriced) advances to fallbacks as degraded
        try IEpsilonPriceVerifier(primaryVerifier).getPrice(tokenIn, tokenOut, decIn, decOut) returns (uint256 p) {
            price = p;
        } catch {
            price = 0;
            degraded = true;
        }
        if (price != 0) {
            if (price > type(uint128).max) revert PriceTooHigh();
            return (price, false);
        }

        price = _tryFallbackAdapters(fallbackAdapters, tokenIn, tokenOut);
        if (price != 0) return (price, false);
        // (0,false) = no oracle anywhere → quote-bounded fills; (0,true) = broken → fail closed
        return (0, degraded);
    }

    function validateSwapOutput(
        address primaryVerifier,
        address tokenIn, address tokenOut,
        uint256 amountIn, uint256 amountOut,
        uint256 maxSlippageOverride, bool isStopLoss, bool skipValidation,
        uint8 decIn, uint8 decOut
    ) internal view {
        if (primaryVerifier == address(0)) revert PriceVerifierNotSet();
        if (skipValidation) return;
        IEpsilonPriceVerifier(primaryVerifier).validateSwap(
            tokenIn, tokenOut, amountIn, amountOut, maxSlippageOverride, isStopLoss, decIn, decOut
        );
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
}
