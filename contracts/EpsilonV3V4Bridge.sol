// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ReentrancyGuardTransient} from "solady/utils/ReentrancyGuardTransient.sol";

/// @dev Uniswap SwapRouter02 (the "02" variant has no deadline field).
interface ISwapRouter02 {
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        uint24 fee;
        address recipient;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

    function exactInputSingle(ExactInputSingleParams calldata params) external payable returns (uint256 amountOut);
}

/// @dev Pulls currencyIn from the caller (WETH when native), enforces minAmountOut.
interface IEpsilonV4Executor {
    struct PoolKey {
        address currency0;
        address currency1;
        uint24 fee;
        int24 tickSpacing;
        address hooks;
    }

    function swapExactIn(PoolKey calldata key, address currencyIn, uint256 amountIn, uint256 minAmountOut)
        external
        returns (uint256 amountOut);
}

/// @title  EpsilonV3V4Bridge
/// @notice Atomically routes a v3 leg (tokenIn -> WETH) into a v4 leg (WETH -> tokenOut).
/// @dev Allowlisted as an ordinary swap target; holds no funds at rest.
contract EpsilonV3V4Bridge is ReentrancyGuardTransient {
    using SafeTransferLib for address;

    error ZeroAmountIn();
    error NoIntermediate();

    address public immutable V3_ROUTER;
    address public immutable V4_EXECUTOR;
    address public immutable WETH;

    constructor(address v3Router, address v4Executor, address weth) {
        V3_ROUTER = v3Router;
        V4_EXECUTOR = v4Executor;
        WETH = weth;
    }

    /// @notice v4CurrencyIn address(0) = native v4 pool; minAmountOut binds the v4 leg.
    function bridgeV3ToV4(
        address tokenIn,
        uint256 amountIn,
        uint24 v3Fee,
        IEpsilonV4Executor.PoolKey calldata v4Key,
        address v4CurrencyIn,
        address tokenOut,
        uint256 minAmountOut,
        address recipient
    ) external nonReentrant returns (uint256 amountOut) {
        if (amountIn == 0) revert ZeroAmountIn();

        tokenIn.safeTransferFrom(msg.sender, address(this), amountIn);

        // slippage is enforced once on the final v4 output, so this leg's floor is 0
        tokenIn.safeApprove(V3_ROUTER, amountIn);
        ISwapRouter02(V3_ROUTER).exactInputSingle(
            ISwapRouter02.ExactInputSingleParams({
                tokenIn: tokenIn,
                tokenOut: WETH,
                fee: v3Fee,
                recipient: address(this),
                amountIn: amountIn,
                amountOutMinimum: 0,
                sqrtPriceLimitX96: 0
            })
        );
        tokenIn.safeApprove(V3_ROUTER, 0);

        // realized balance is this swap's v3 output (nothing held at rest)
        uint256 wethIn = SafeTransferLib.balanceOf(WETH, address(this));
        if (wethIn == 0) revert NoIntermediate();

        WETH.safeApprove(V4_EXECUTOR, wethIn);
        amountOut = IEpsilonV4Executor(V4_EXECUTOR).swapExactIn(v4Key, v4CurrencyIn, wethIn, minAmountOut);
        WETH.safeApprove(V4_EXECUTOR, 0);

        tokenOut.safeTransfer(recipient, amountOut);
    }

    /// @dev Base supports transient storage; Solady's default keeps the lock in a persistent slot off mainnet.
    function _useTransientReentrancyGuardOnlyOnMainnet() internal pure override returns (bool) {
        return false;
    }
}
