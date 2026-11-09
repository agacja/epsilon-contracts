// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {TickMath} from "v3-core/libraries/TickMath.sol";
import {FullMath} from "v3-core/libraries/FullMath.sol";
import {IERC20Metadata} from "openzeppelin-contracts/contracts/token/ERC20/extensions/IERC20Metadata.sol";

interface IUniswapV3Pool {
    function slot0() external view returns (
        uint160 sqrtPriceX96,
        int24 tick,
        uint16 observationIndex,
        uint16 observationCardinality,
        uint16 observationCardinalityNext,
        uint8 feeProtocol,
        bool unlocked
    );

    function observe(uint32[] calldata secondsAgos)
        external
        view
        returns (int56[] memory tickCumulatives, uint160[] memory secondsPerLiquidityCumulativeX128s);

    function liquidity() external view returns (uint128);

    function token0() external view returns (address);

    function token1() external view returns (address);
}

interface IUniswapV3Factory {
    function getPool(address tokenA, address tokenB, uint24 fee) external view returns (address pool);
}

/// @title EpsilonTWAPOracle
/// @notice Standalone Uniswap V3 TWAP oracle.
contract EpsilonTWAPOracle is Ownable {

    // PPM (1e6) denominator — matches EpsilonRouter (1 bps = 100 ppm).
    uint256 private constant PPM_DENOMINATOR = 1_000_000;

    IUniswapV3Factory public immutable factory;

    /// @notice TWAP observation period in seconds
    uint32 public twapPeriod = 300; // 5 minutes default

    /// @notice Maximum allowed deviation between spot and TWAP (in PPM, 1e6 denominator)
    uint32 public maxDeviationPpm = 20_000; // 2% default

    /// @notice Minimum observation cardinality required for TWAP
    uint16 public minObservationCardinality = 10; // Increased from 2 for security

    /// @notice Minimum liquidity required (in token terms, scaled by 1e18)
    uint128 public minLiquidity = 1e18; // Configurable minimum liquidity
    
    /// @notice Fee tiers to check (ordered by preference)
    uint24[] public feeTierPreference;
    
    /// @notice Override pool for specific token pairs
    mapping(bytes32 => address) public pairPoolOverride;
    
    // ============ EVENTS ============
    event TWAPPeriodSet(uint32 period);
    event MaxDeviationSet(uint32 ppm);
    event FeeTierPreferenceSet(uint24[] feeTiers);
    event PairPoolOverrideSet(address indexed token0, address indexed token1, address pool);
    event MinObservationCardinalitySet(uint16 cardinality);
    event MinLiquiditySet(uint128 liquidity);

    // ============ ERRORS ============
    error InvalidTWAPPeriod();
    error InvalidDeviation();
    error PoolNotFound();
    error TWAPNotAvailable();
    error TWAPDeviationTooHigh();
    error InvalidPrice();
    error InsufficientLiquidity();
    error InsufficientObservations();
    
    constructor(address _factory) {
        _initializeOwner(msg.sender);
        factory = IUniswapV3Factory(_factory);

        feeTierPreference.push(500);
        feeTierPreference.push(3000);
        feeTierPreference.push(10000);
    }
    
    // ============ ADMIN ============
    
    function setTWAPPeriod(uint32 _period) external onlyOwner {
        if (_period < 60 || _period > 86400) revert InvalidTWAPPeriod();
        twapPeriod = _period;
        emit TWAPPeriodSet(_period);
    }
    
    function setMaxDeviation(uint32 _ppm) external onlyOwner {
        if (_ppm == 0 || _ppm > 100_000) revert InvalidDeviation();
        maxDeviationPpm = _ppm;
        emit MaxDeviationSet(_ppm);
    }
    
    function setFeeTierPreference(uint24[] calldata _feeTiers) external onlyOwner {
        delete feeTierPreference;
        for (uint256 i = 0; i < _feeTiers.length; i++) {
            feeTierPreference.push(_feeTiers[i]);
        }
        emit FeeTierPreferenceSet(_feeTiers);
    }

    function setMinObservationCardinality(uint16 _cardinality) external onlyOwner {
        if (_cardinality < 2) revert InvalidTWAPPeriod();
        minObservationCardinality = _cardinality;
        emit MinObservationCardinalitySet(_cardinality);
    }

    function setMinLiquidity(uint128 _liquidity) external onlyOwner {
        minLiquidity = _liquidity;
        emit MinLiquiditySet(_liquidity);
    }

    /// @notice Set a specific pool for a token pair (bypasses auto-discovery)
    function setPairPoolOverride(address tokenA, address tokenB, address pool) external onlyOwner {
        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        bytes32 pairKey = keccak256(abi.encodePacked(token0, token1));
        pairPoolOverride[pairKey] = pool;
        emit PairPoolOverrideSet(token0, token1, pool);
    }
    
    // ============ CORE FUNCTIONS ============
    
    /// @notice Get the best available pool for a token pair
    function getBestPool(address tokenIn, address tokenOut) public view returns (address pool) {
        (address token0, address token1) = tokenIn < tokenOut ? (tokenIn, tokenOut) : (tokenOut, tokenIn);

        bytes32 pairKey = keccak256(abi.encodePacked(token0, token1));
        pool = pairPoolOverride[pairKey];
        if (pool != address(0)) {
            return pool;
        }

        for (uint256 i = 0; i < feeTierPreference.length; i++) {
            pool = factory.getPool(token0, token1, feeTierPreference[i]);
            if (pool != address(0)) {
                IUniswapV3Pool poolContract = IUniswapV3Pool(pool);
                (, , , uint16 observationCardinality, , , ) = poolContract.slot0();
                uint128 liquidity = poolContract.liquidity();

                if (observationCardinality >= minObservationCardinality && liquidity >= minLiquidity) {
                    return pool;
                }
            }
        }

        return address(0);
    }
    
    /// @notice Check if TWAP is available for a pair
    function isTWAPAvailable(address tokenIn, address tokenOut) external view returns (bool) {
        return getBestPool(tokenIn, tokenOut) != address(0);
    }
    
    /// @notice Get TWAP price - amount of tokenOut for 1 tokenIn (in tokenOut's smallest unit)
    function getTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256 price) {
        address pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) revert PoolNotFound();

        uint160 sqrtPriceX96TWAP = _getSqrtPriceX96TWAP(IUniswapV3Pool(pool));

        (address token0, ) = tokenIn < tokenOut ? (tokenIn, tokenOut) : (tokenOut, tokenIn);

        uint8 decimalsIn = IERC20Metadata(tokenIn).decimals();

        if (uint256(sqrtPriceX96TWAP) >= (1 << 128)) {
            uint256 priceX128 = FullMath.mulDiv(uint256(sqrtPriceX96TWAP), uint256(sqrtPriceX96TWAP), 1 << 64);
            if (tokenIn == token0) {
                price = FullMath.mulDiv(priceX128, 10 ** decimalsIn, 1 << 128);
            } else {
                price = FullMath.mulDiv(1 << 128, 10 ** decimalsIn, priceX128);
            }
        } else {
            uint256 priceX192 = uint256(sqrtPriceX96TWAP) * uint256(sqrtPriceX96TWAP);
            if (tokenIn == token0) {
                price = FullMath.mulDiv(priceX192, 10 ** decimalsIn, uint256(1) << 192);
            } else {
                price = FullMath.mulDiv(uint256(1) << 192, 10 ** decimalsIn, priceX192);
            }
        }

        if (price == 0) revert InvalidPrice();
    }
    
    /// @notice Get current spot price - amount of tokenOut for 1 tokenIn (in tokenOut's smallest unit)
    function getSpotPrice(address tokenIn, address tokenOut) external view returns (uint256 price) {
        address pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) revert PoolNotFound();

        (uint160 sqrtPriceX96Spot, , , , , , ) = IUniswapV3Pool(pool).slot0();

        uint256 priceX192 = uint256(sqrtPriceX96Spot) * uint256(sqrtPriceX96Spot);

        (address token0, ) = tokenIn < tokenOut ? (tokenIn, tokenOut) : (tokenOut, tokenIn);

        uint8 decimalsIn = IERC20Metadata(tokenIn).decimals();

        if (tokenIn == token0) {
            price = FullMath.mulDiv(priceX192, 10 ** decimalsIn, uint256(1) << 192);
        } else {
            price = FullMath.mulDiv(uint256(1) << 192, 10 ** decimalsIn, priceX192);
        }

        if (price == 0) revert InvalidPrice();
    }

    function validateSpotVsTWAP(address tokenIn, address tokenOut) external view {
        address pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) revert PoolNotFound();
        
        IUniswapV3Pool poolContract = IUniswapV3Pool(pool);
        
        (uint160 sqrtPriceX96Spot, , , uint16 observationCardinality, , , ) = poolContract.slot0();
        
        if (observationCardinality < 2) revert TWAPNotAvailable();
        
        uint160 sqrtPriceX96TWAP = _getSqrtPriceX96TWAP(poolContract);
        
        uint256 deviation = _calculateDeviationPpm(sqrtPriceX96Spot, sqrtPriceX96TWAP);
        
        if (deviation > maxDeviationPpm) revert TWAPDeviationTooHigh();
    }
    
    /// @notice Validate swap output against TWAP price
    function validateSwapOutput(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 maxSlippagePpm
    ) external view {
        address pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) revert PoolNotFound();

        IUniswapV3Pool poolContract = IUniswapV3Pool(pool);
        (uint160 sqrtPriceX96Spot, , , uint16 observationCardinality, , , ) = poolContract.slot0();

        if (observationCardinality >= 2) {
            uint160 sqrtPriceX96TWAP = _getSqrtPriceX96TWAP(poolContract);
            uint256 deviation = _calculateDeviationPpm(sqrtPriceX96Spot, sqrtPriceX96TWAP);
            if (deviation > maxDeviationPpm) revert TWAPDeviationTooHigh();
        }

        uint256 twapPrice = this.getTWAPPrice(tokenIn, tokenOut);

        uint8 decimalsIn = IERC20Metadata(tokenIn).decimals();

        uint256 expectedOut = FullMath.mulDiv(amountIn, twapPrice, 10 ** decimalsIn);
        
        uint256 minAcceptable = FullMath.mulDiv(expectedOut, PPM_DENOMINATOR - maxSlippagePpm, PPM_DENOMINATOR);
        
        if (amountOut < minAcceptable) revert TWAPDeviationTooHigh();
    }
    
    // ============ INTERNAL ============
    
    function _getSqrtPriceX96TWAP(IUniswapV3Pool pool) internal view returns (uint160) {
        uint32[] memory secondsAgos = new uint32[](2);
        secondsAgos[0] = twapPeriod;
        secondsAgos[1] = 0;
        
        (int56[] memory tickCumulatives, ) = pool.observe(secondsAgos);
        
        int56 tickCumulativeDelta = tickCumulatives[1] - tickCumulatives[0];
        int24 arithmeticMeanTick = int24(tickCumulativeDelta / int56(uint56(twapPeriod)));
        
        // Handle rounding for negative ticks
        if (tickCumulativeDelta < 0 && (tickCumulativeDelta % int56(uint56(twapPeriod)) != 0)) {
            arithmeticMeanTick--;
        }
        
        return TickMath.getSqrtRatioAtTick(arithmeticMeanTick);
    }
    
    function _calculateDeviationPpm(uint160 sqrtPrice1, uint160 sqrtPrice2) internal pure returns (uint256) {
        uint256 price1 = FullMath.mulDiv(uint256(sqrtPrice1), uint256(sqrtPrice1), 1 << 96);
        uint256 price2 = FullMath.mulDiv(uint256(sqrtPrice2), uint256(sqrtPrice2), 1 << 96);

        uint256 larger;
        uint256 smaller;

        if (price1 > price2) {
            larger = price1;
            smaller = price2;
        } else {
            larger = price2;
            smaller = price1;
        }

        return FullMath.mulDiv(larger - smaller, PPM_DENOMINATOR, larger);
    }
    
    // ============ VIEW HELPERS ============
    
    /// @notice Check deviation without reverting
    function checkDeviation(address tokenIn, address tokenOut) external view returns (
        uint160 spotSqrtPrice,
        uint160 twapSqrtPrice,
        uint256 deviationPpm,
        bool isWithinLimit
    ) {
        address pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) {
            return (0, 0, 0, false);
        }
        
        IUniswapV3Pool poolContract = IUniswapV3Pool(pool);
        
        uint16 observationCardinality;
        (spotSqrtPrice, , , observationCardinality, , , ) = poolContract.slot0();
        
        if (observationCardinality < 2) {
            return (spotSqrtPrice, 0, 0, false);
        }
        
        twapSqrtPrice = _getSqrtPriceX96TWAP(poolContract);
        deviationPpm = _calculateDeviationPpm(spotSqrtPrice, twapSqrtPrice);
        isWithinLimit = deviationPpm <= maxDeviationPpm;
    }
    
    /// @notice Convert sqrtPriceX96 to human-readable price
    function sqrtPriceX96ToPrice(uint160 sqrtPriceX96) external pure returns (uint256 price) {
        uint256 priceX192 = uint256(sqrtPriceX96) * uint256(sqrtPriceX96);
        price = FullMath.mulDiv(priceX192, 1e18, uint256(1) << 192);
    }
}