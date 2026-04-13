// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MakerTraits} from "./libraries/MakerTraitsLib.sol";

struct Order {
    uint256 salt;
    address maker;
    address receiver;
    address tokenIn;
    address tokenOut;
    uint256 amountIn;
    uint256 triggerPrice;
    MakerTraits makerTraits;
    address referrer;
    uint16 referralFeeBps;
}
