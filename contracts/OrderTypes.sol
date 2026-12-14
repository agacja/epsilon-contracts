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
    /// @notice Trigger in oracle price units: tokenOut per tokenIn in whole tokens, 18 decimals whatever the
    ///         tokens' own (PriceLib). 1 WETH = 3000 USDC is 3000e18. Oracle-only.
    uint256 triggerPrice;
    /// @notice Raw tokenOut floor for full amountIn (0 = none); no decimals read at fill.
    uint256 triggerAmountOut;
    MakerTraits makerTraits;
    /// @notice Who originated the order and is paid integratorFeePpm of every fill, less the protocol's share
    ///         (zero address: nobody, and no integrator fee is charged).
    address integrator;
    // ppm (1 bps = 100 ppm) so sub-bps integrator fees stay representable
    uint32 integratorFeePpm;
    /// @notice The integrator's own tag for the order: signed with it and repeated in OrderFeesPaid on every
    ///         fill. The router does not read it.
    bytes32 integratorData;
}
