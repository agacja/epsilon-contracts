// SPDX-License-Identifier: MIT
pragma solidity =0.8.24;

/// @title IOracleAdapter
/// @notice Normalized adapter interface for non-Redstone oracle sources used
///         as fallbacks by OracleLib. Implementations wrap a concrete oracle
///         (Chainlink, Uniswap V3 TWAP, Pyth, a test harness fixed-price
///         source, etc.) and expose a single `view` entrypoint.
///
/// @dev Adapters MUST be plain `view` — no Redstone-style calldata splicing.
///      The library's assembly forwarding is reserved for the primary
///      Redstone path only; fallbacks are called through the standard ABI.
interface IOracleAdapter {
    /// @notice Returns the price of `tokenOut` per `tokenIn`, quoted with the
    ///         same convention as EpsilonPriceVerifier.getRedstonePrice:
    ///         `amountOut = amountIn * price / 10**decimals(tokenIn)`.
    /// @param tokenIn  Input token address.
    /// @param tokenOut Output token address.
    /// @return price   Scaled price, or 0 if this adapter cannot price the pair.
    function getPrice(address tokenIn, address tokenOut) external view returns (uint256 price);
}
