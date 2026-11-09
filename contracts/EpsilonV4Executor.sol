// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";

/// @dev Minimal v4 PoolManager surface; PoolKey tuple layout must match v4-core ABI.
interface IV4PoolManager {
    struct PoolKey {
        address currency0;
        address currency1;
        uint24 fee;
        int24 tickSpacing;
        address hooks;
    }

    struct SwapParams {
        bool zeroForOne;
        int256 amountSpecified; // NEGATIVE = exact input (v4 convention)
        uint160 sqrtPriceLimitX96;
    }

    function unlock(bytes calldata data) external returns (bytes memory);
    function swap(PoolKey memory key, SwapParams memory params, bytes calldata hookData) external returns (int256 delta);
    function sync(address currency) external;
    function settle() external payable returns (uint256);
    function take(address currency, address to, uint256 amount) external;
}

interface IWETH9 {
    function deposit() external payable;
    function withdraw(uint256) external;
}


contract EpsilonV4Executor {
    using SafeTransferLib for address;

    error NotPoolManager();
    error InsufficientOutput();
    error ZeroAmount();
    error EmptyPath();
    error BadSwapDelta();
    error CurrencyNotInPool();
    error ETHTransferFailed();

    IV4PoolManager public immutable MANAGER;
    address public immutable WETH;

    /// @dev TickMath bounds ±1 = "no price limit"; slippage is enforced on minAmountOut.
    uint160 private constant MIN_SQRT_PRICE_LIMIT = 4295128740;
    uint160 private constant MAX_SQRT_PRICE_LIMIT = 1461446703485210103287273052203988822378723970341;

    /// @notice One multihop step; mirrors v4-periphery's PathKey shape.
    struct Hop {
        address intermediateCurrency;
        uint24 fee;
        int24 tickSpacing;
        address hooks;
    }

    constructor(address manager, address weth) {
        MANAGER = IV4PoolManager(manager);
        WETH = weth;
    }

    /// @dev ETH arrives from WETH.withdraw and MANAGER.take(native).
    receive() external payable {}

    /// @notice Exact-in single hop; currencyIn address(0) = native side (caller pays WETH).
    function swapExactIn(
        IV4PoolManager.PoolKey calldata key,
        address currencyIn,
        uint256 amountIn,
        uint256 minAmountOut
    ) external returns (uint256 amountOut) {
        if (currencyIn != key.currency0 && currencyIn != key.currency1) revert CurrencyNotInPool();
        Hop[] memory path = new Hop[](1);
        path[0] = Hop({
            intermediateCurrency: currencyIn == key.currency0 ? key.currency1 : key.currency0,
            fee: key.fee,
            tickSpacing: key.tickSpacing,
            hooks: key.hooks
        });
        return _run(currencyIn, path, amountIn, minAmountOut);
    }

    /// @notice Exact-in multihop; the last hop's intermediateCurrency is the output.
    function swapExactInPath(
        address currencyIn,
        Hop[] calldata path,
        uint256 amountIn,
        uint256 minAmountOut
    ) external returns (uint256 amountOut) {
        if (path.length == 0) revert EmptyPath();
        Hop[] memory p = new Hop[](path.length);
        for (uint256 i; i < path.length; ++i) p[i] = path[i];
        return _run(currencyIn, p, amountIn, minAmountOut);
    }

    function _run(address currencyIn, Hop[] memory path, uint256 amountIn, uint256 minAmountOut)
        internal
        returns (uint256 amountOut)
    {
        if (amountIn == 0) revert ZeroAmount();

        // caller always pays ERC20: WETH is pulled and unwrapped for a native pool side
        if (currencyIn == address(0)) {
            WETH.safeTransferFrom(msg.sender, address(this), amountIn);
            IWETH9(WETH).withdraw(amountIn);
        } else {
            currencyIn.safeTransferFrom(msg.sender, address(this), amountIn);
        }

        bytes memory result = MANAGER.unlock(abi.encode(currencyIn, path, amountIn));
        amountOut = abi.decode(result, (uint256));
        if (amountOut < minAmountOut) revert InsufficientOutput();

        // wrap native output so the router's ERC20 balance-delta accounting sees it
        address currencyOut = path[path.length - 1].intermediateCurrency;
        if (currencyOut == address(0)) {
            IWETH9(WETH).deposit{value: amountOut}();
            WETH.safeTransfer(msg.sender, amountOut);
        } else {
            currencyOut.safeTransfer(msg.sender, amountOut);
        }
    }

    /// @notice Unlock callback: run every hop, settle the input once, take the output once.
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        if (msg.sender != address(MANAGER)) revert NotPoolManager();
        (address currencyIn, Hop[] memory path, uint256 amountIn) = abi.decode(data, (address, Hop[], uint256));

        address current = currencyIn;
        uint256 amount = amountIn;

        for (uint256 i; i < path.length; ++i) {
            address next = path[i].intermediateCurrency;
            (address c0, address c1) = current < next ? (current, next) : (next, current);
            bool zeroForOne = current == c0;

            int256 delta = MANAGER.swap(
                IV4PoolManager.PoolKey({currency0: c0, currency1: c1, fee: path[i].fee, tickSpacing: path[i].tickSpacing, hooks: path[i].hooks}),
                IV4PoolManager.SwapParams({
                    zeroForOne: zeroForOne,
                    amountSpecified: -int256(amount), // negative = exact input
                    sqrtPriceLimitX96: zeroForOne ? MIN_SQRT_PRICE_LIMIT : MAX_SQRT_PRICE_LIMIT
                }),
                ""
            );

            // BalanceDelta: amount0 in high 128 bits (arithmetic shift keeps sign), amount1 low
            int128 outSigned = zeroForOne ? int128(delta) : int128(delta >> 128);
            if (outSigned <= 0) revert BadSwapDelta();
            amount = uint256(uint128(outSigned));
            current = next;
        }

        // pay the input leg (v4 payment protocol)
        if (currencyIn == address(0)) {
            MANAGER.settle{value: amountIn}();
        } else {
            MANAGER.sync(currencyIn);
            currencyIn.safeTransfer(address(MANAGER), amountIn);
            MANAGER.settle();
        }

        // native take sends ETH to receive()
        MANAGER.take(current, address(this), amount);

        return abi.encode(amount);
    }
}
