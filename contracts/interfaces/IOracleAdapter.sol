// SPDX-License-Identifier: MIT
pragma solidity =0.8.24;

interface IOracleAdapter {
    function getPrice(address tokenIn, address tokenOut) external view returns (uint256 price);
}
