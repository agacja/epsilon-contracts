// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {FullMath} from "v3-core/libraries/FullMath.sol";

/// @title PriceLib
/// @notice The one price unit of the protocol and the only arithmetic that turns it into amounts.
/// @dev A price is the value of one whole tokenIn in tokenOut, in human units, as an 18-decimal fixed-point
///      integer: price = human price * 1e18. It does not depend on either token's decimals. It is the unit of an
///      order's signed triggerPrice, of a trailing stop's high-water mark and of every price the verifier, the
///      TWAP oracle and the composer return. Token decimals enter only here, where a price meets raw amounts.
///      (The unit it replaces scaled the price by tokenOut's decimals, which left a cheap token priced in an
///      8-decimal token with one significant digit, or with none: a price of zero.)
library PriceLib {
    uint256 internal constant PRICE_UNIT = 1e18;

    /// @notice What `amountIn` of tokenIn is worth in tokenOut base units at `price`:
    ///         amountIn * price * 10^decOut / (10^decIn * 1e18), rounded down, or up when `roundUp`.
    function toAmount(uint256 amountIn, uint256 price, uint256 decIn, uint256 decOut, bool roundUp)
        internal
        pure
        returns (uint256)
    {
        // multiply before dividing: dividing by 1e18 first would cut the amount to whole tokenIn units
        if (decOut >= decIn) {
            uint256 scaled = amountIn * 10 ** (decOut - decIn);
            return roundUp ? FullMath.mulDivRoundingUp(scaled, price, PRICE_UNIT) : FullMath.mulDiv(scaled, price, PRICE_UNIT);
        }
        uint256 denominator = PRICE_UNIT * 10 ** (decIn - decOut);
        return roundUp ? FullMath.mulDivRoundingUp(amountIn, price, denominator) : FullMath.mulDiv(amountIn, price, denominator);
    }

    /// @notice The price of tokenIn in tokenOut at a pool's sqrtPriceX96 (token1 per token0, Q64.96, base units).
    /// @param tokenInIsToken0 whether tokenIn is the pool's token0
    function fromSqrtPriceX96(uint160 sqrtPriceX96, bool tokenInIsToken0, uint256 decIn, uint256 decOut)
        internal
        pure
        returns (uint256 price)
    {
        // price = (tokenOut base units per tokenIn base unit) * 10^decIn * 1e18 / 10^decOut
        uint256 up = 1;
        uint256 down = 1;
        if (decIn + 18 >= decOut) up = 10 ** (decIn + 18 - decOut);
        else down = 10 ** (decOut - decIn - 18);

        if (uint256(sqrtPriceX96) >= (1 << 128)) {
            uint256 ratioX128 = FullMath.mulDiv(uint256(sqrtPriceX96), uint256(sqrtPriceX96), 1 << 64);
            price = tokenInIsToken0 ? FullMath.mulDiv(ratioX128, up, 1 << 128) : FullMath.mulDiv(1 << 128, up, ratioX128);
        } else {
            uint256 ratioX192 = uint256(sqrtPriceX96) * uint256(sqrtPriceX96);
            price = tokenInIsToken0
                ? FullMath.mulDiv(ratioX192, up, uint256(1) << 192)
                : FullMath.mulDiv(uint256(1) << 192, up, ratioX192);
        }
        if (down != 1) price /= down;
    }
}
