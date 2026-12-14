// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IOracleAdapter {
    /// @return price value of one whole tokenIn in tokenOut, 18 decimals (PriceLib); 0 = no price.
    function getPrice(address tokenIn, address tokenOut) external view returns (uint256 price);
}
