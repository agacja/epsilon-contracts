// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

contract CallEncoder {

    /* ========== ERRORS ========== */
    error InvalidPath();
    error InvalidFees();

    /* ========== UNIVERSAL ROUTER V3 COMMANDS ========== */
    bytes1 constant V3_SWAP_EXACT_IN = 0x00;
    bytes1 constant V3_SWAP_EXACT_OUT = 0x01;
    
    /* ========== UNISWAP V3 (UNIVERSAL ROUTER) ==========
     * Works for any UniversalRouter-compatible target. Because Uniswap V3 has been
     * forked by SushiSwap/PancakeSwap/etc., you can pass those routers as `router`
     * — the calldata layout is identical.
     */
    function encodeUniversalRouterV3Swap(
        address router,
        address tokenIn,
        address tokenOut,
        uint24 fee,
        address recipient,
        uint256 deadline,
        uint256 amountIn,
        uint256 amountOutMinimum
    ) external pure returns (address target, bytes memory callData) {
        target = router;

        bytes memory path = abi.encodePacked(tokenIn, fee, tokenOut);

        bytes memory swapParams = abi.encode(
            recipient,
            amountIn,
            amountOutMinimum,
            path,
            false
        );

        bytes memory commands = abi.encodePacked(V3_SWAP_EXACT_IN);

        bytes[] memory inputs = new bytes[](1);
        inputs[0] = swapParams;

        callData = abi.encodeWithSignature(
            "execute(bytes,bytes[],uint256)",
            commands,
            inputs,
            deadline
        );
    }

    /* ========== UNISWAP V3 (SWAPROUTER02 / SushiSwap V3 SwapRouter) ==========
     * exactInputSingle entry used by SwapRouter02 and any V3 fork that ships the
     * ISwapRouter interface (SushiSwap V3, PancakeSwap V3, etc.). For aggregator
     * splits across fee tiers, call this twice with the same `router` but different `fee`.
     */
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        uint24 fee;
        address recipient;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

    function encodeExactInputSingle(
        address router,
        ExactInputSingleParams calldata p
    ) external pure returns (address target, bytes memory callData) {
        target = router;
        callData = abi.encodeWithSignature(
            "exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))",
            p
        );
    }

    /* ========== UNISWAP V3 MULTI-HOP (SwapRouter02 exactInput) ==========
     * Multi-hop swap through an intermediate token (e.g. USDC → WETH → BRETT).
     * The `path` is bytes-packed: [tokenIn][fee0][intermediate][fee1][tokenOut]
     * (20+3+20+3+20 = 66 bytes for a 2-hop path). Use encodeUniV3Path to build.
     *
     * Used by the quoter when no direct (single-pool) quote exists — e.g.
     * memecoin/stablecoin pairs where liquidity only lives via WETH.
     */
    struct ExactInputParams {
        bytes path;
        address recipient;
        uint256 amountIn;
        uint256 amountOutMinimum;
    }

    function encodeUniV3MultiHopSwap(
        address router,
        bytes calldata path,
        address recipient,
        uint256 amountIn,
        uint256 amountOutMinimum
    ) external pure returns (address target, bytes memory callData) {
        target = router;
        callData = abi.encodeWithSignature(
            "exactInput((bytes,address,uint256,uint256))",
            ExactInputParams(path, recipient, amountIn, amountOutMinimum)
        );
    }

    /* ========== UNISWAP V2 ========== */
    function encodeUniswapV2Swap(
        address router,
        uint256 amountIn,
        uint256 amountOutMin,
        address[] memory path,
        address to,
        uint256 deadline
    ) external pure returns (address target, bytes memory callData) {
        target = router;
        
        callData = abi.encodeWithSelector(
            0x38ed1739,
            amountIn,
            amountOutMin,
            path,
            to,
            deadline
        );
    }
    
    /* ========== CURVE ========== */
    function encodeCurveSwap(
        address pool,
        int128 i,
        int128 j,
        uint256 dx,
        uint256 minDy
    ) external pure returns (address target, bytes memory callData) {
        target = pool;
        
        callData = abi.encodeWithSelector(
            0x3df02124,
            i,
            j,
            dx,
            minDy
        );
    }
    
    /* ========== AERODROME (VELODROME V2 FORKS) ==========
     * swapExactTokensForTokens on the Aerodrome/Velodrome Router. The `routes`
     * array uses the (from, to, stable, factory) tuple that V2 forks expect.
     */
    struct AerodromeRoute {
        address from;
        address to;
        bool stable;
        address factory;
    }

    function encodeAerodromeSwap(
        address router,
        uint256 amountIn,
        uint256 amountOutMin,
        AerodromeRoute[] calldata routes,
        address to,
        uint256 deadline
    ) external pure returns (address target, bytes memory callData) {
        target = router;
        callData = abi.encodeWithSignature(
            "swapExactTokensForTokens(uint256,uint256,(address,address,bool,address)[],address,uint256)",
            amountIn,
            amountOutMin,
            routes,
            to,
            deadline
        );
    }

    /* ========== HELPERS ========== */
    function encodeUniswapV3Path(
        address[] memory tokens,
        uint24[] memory fees
    ) external pure returns (bytes memory path) {
        if (tokens.length < 2) revert InvalidPath();
        if (fees.length != tokens.length - 1) revert InvalidFees();

        path = abi.encodePacked(tokens[0]);

        for (uint256 i = 0; i < fees.length; i++) {
            path = abi.encodePacked(path, fees[i], tokens[i + 1]);
        }
    }
    
    function validateUniswapV3Path(bytes memory path) external pure returns (bool valid, uint256 tokenCount) {
        if (path.length < 43) return (false, 0);
        if ((path.length - 20) % 23 != 0) return (false, 0);
        
        tokenCount = 1 + (path.length - 20) / 23;
        valid = true;
    }
}