// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {MakerTraits} from "./libraries/TraitsLib.sol";

struct Order {
    uint256 salt;
    address maker;
    address receiver;
    address tokenIn;
    address tokenOut;
    uint256 amountIn;
    /// @notice Trigger in oracle price units (tokenOut units per whole tokenIn); oracle-only.
    uint256 triggerPrice;
    /// @notice Raw tokenOut floor for full amountIn (0 = none); no decimals read at fill.
    uint256 triggerAmountOut;
    MakerTraits makerTraits;
    address referrer;
    // ppm (1 bps = 100 ppm) so sub-bps referral fees stay representable
    uint32 referralFeePpm;
}
