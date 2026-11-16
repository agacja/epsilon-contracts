// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {EnumerableSetLib} from "solady/utils/EnumerableSetLib.sol";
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
        external view
        returns (int56[] memory tickCumulatives, uint160[] memory secondsPerLiquidityCumulativeX128s);
    function observations(uint256 index)
        external view
        returns (uint32 blockTimestamp, int56 tickCumulative, uint160 secondsPerLiquidityCumulativeX128, bool initialized);
    function liquidity() external view returns (uint128);
    function token0() external view returns (address);
    function token1() external view returns (address);
    function fee() external view returns (uint24);
}

interface IUniswapV3Factory {
    function getPool(address tokenA, address tokenB, uint24 fee) external view returns (address pool);
}

/// @title EpsilonTWAPOracleV2
/// @notice Multi-factory TWAP oracle; drop-in for EpsilonTWAPOracle (ABI preserved).
contract EpsilonTWAPOracleV2 is Ownable {
    using EnumerableSetLib for EnumerableSetLib.AddressSet;

    // PPM (1e6) denominator — matches EpsilonRouter (1 bps = 100 ppm).
    uint256 private constant PPM_DENOMINATOR = 1_000_000;

    /// @notice V3-compatible factories searched during auto-discovery.
    EnumerableSetLib.AddressSet private _factories;

    uint32 public twapPeriod = 300;
    uint32 public maxDeviationPpm = 20_000; // 2% default
    uint16 public minObservationCardinality = 10;
    uint128 public minLiquidity = 1e18;

    uint24[] public feeTierPreference;

    mapping(bytes32 => address) public pairPoolOverride;
    mapping(bytes32 => uint128) public pairMinLiquidityOverride;

    /// @notice When true only owner-pinned pools (pairPoolOverride) price a pair; discovery is bypassed.
    bool public pinnedOnly = true;

    // ============ EVENTS ============
    event FactoryAdded(address indexed factory, uint256 indexed index);
    event FactoryRemoved(address indexed factory);
    event TWAPPeriodSet(uint32 period);
    event MaxDeviationSet(uint32 ppm);
    event FeeTierPreferenceSet(uint24[] feeTiers);
    event PairPoolOverrideSet(address indexed token0, address indexed token1, address pool);
    event PairMinLiquiditySet(address indexed token0, address indexed token1, uint128 minLiq);
    event MinObservationCardinalitySet(uint16 cardinality);
    event MinLiquiditySet(uint128 liquidity);
    event PinnedOnlySet(bool pinnedOnly);

    // ============ ERRORS ============
    // selectors match V1 so the keeper's revert decoder keeps recognizing them
    error InvalidTWAPPeriod();
    error InvalidDeviation();
    error PoolNotFound();
    error TWAPNotAvailable();
    error TWAPDeviationTooHigh();
    error InvalidPrice();
    error InsufficientLiquidity();
    error InsufficientObservations();
    error FactoryAlreadyRegistered();
    error FactoryNotRegistered();
    error ZeroAddress();
    error PoolTokensMismatch();
    error PoolNotCanonical();
    error InvalidFeeTier();

    constructor(address[] memory initialFactories) {
        _initializeOwner(msg.sender);
        for (uint256 i = 0; i < initialFactories.length; i++) {
            _addFactory(initialFactories[i]);
        }
        feeTierPreference = [uint24(500), 3000, 10000];
    }

    // ============ FACTORY MANAGEMENT ============

    function addFactory(address factory) external onlyOwner {
        _addFactory(factory);
    }

    function _addFactory(address factory) internal {
        if (factory == address(0)) revert ZeroAddress();
        if (!_factories.add(factory)) revert FactoryAlreadyRegistered();
        emit FactoryAdded(factory, _factories.length() - 1);
    }

    function removeFactory(address factory) external onlyOwner {
        if (!_factories.remove(factory)) revert FactoryNotRegistered();
        emit FactoryRemoved(factory);
    }

    function factoriesLength() external view returns (uint256) {
        return _factories.length();
    }

    function factories(uint256 i) external view returns (address) {
        return _factories.at(i);
    }

    function allFactories() external view returns (address[] memory) {
        return _factories.values();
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
        if (_feeTiers.length == 0 || _feeTiers.length > 16) revert InvalidFeeTier();
        delete feeTierPreference;
        for (uint256 i; i < _feeTiers.length;) {
            if (_feeTiers[i] == 0 || _feeTiers[i] >= 1_000_000) revert InvalidFeeTier();
            feeTierPreference.push(_feeTiers[i]);
            unchecked { ++i; }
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

    function setPinnedOnly(bool enabled) external onlyOwner {
        pinnedOnly = enabled;
        emit PinnedOnlySet(enabled);
    }

    /// @dev address(0) unpins. A pin must be a pool of exactly this pair created by a registered factory.
    function setPairPoolOverride(address tokenA, address tokenB, address pool) external onlyOwner {
        if (tokenA == tokenB) revert PoolTokensMismatch();
        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        if (pool != address(0)) _requireCanonicalPool(pool, token0, token1);
        bytes32 pairKey = keccak256(abi.encodePacked(token0, token1));
        pairPoolOverride[pairKey] = pool;
        emit PairPoolOverrideSet(token0, token1, pool);
    }

    function _requireCanonicalPool(address pool, address token0, address token1) internal view {
        if (pool.code.length == 0) revert PoolNotCanonical();
        IUniswapV3Pool p = IUniswapV3Pool(pool);
        if (p.token0() != token0 || p.token1() != token1) revert PoolTokensMismatch();
        uint24 fee = p.fee();
        address[] memory factoriesArr = _factories.values();
        for (uint256 i; i < factoriesArr.length;) {
            if (IUniswapV3Factory(factoriesArr[i]).getPool(token0, token1, fee) == pool) return;
            unchecked { ++i; }
        }
        revert PoolNotCanonical();
    }

    function pinnedPool(address tokenA, address tokenB) external view returns (address) {
        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        return pairPoolOverride[keccak256(abi.encodePacked(token0, token1))];
    }

    function setPairMinLiquidity(address tokenA, address tokenB, uint128 minLiq) external onlyOwner {
        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        bytes32 pairKey = keccak256(abi.encodePacked(token0, token1));
        pairMinLiquidityOverride[pairKey] = minLiq;
        emit PairMinLiquiditySet(token0, token1, minLiq);
    }

    // ============ CORE: getBestPool ============

    /// @notice The pinned pool; with pinnedOnly an unpinned pair has no pool at all.
    function getBestPool(address tokenIn, address tokenOut) public view returns (address pool) {
        (address token0, address token1) = tokenIn < tokenOut ? (tokenIn, tokenOut) : (tokenOut, tokenIn);
        pool = pairPoolOverride[keccak256(abi.encodePacked(token0, token1))];
        if (pool != address(0) || pinnedOnly) return pool;
        return discoverBestPool(tokenIn, tokenOut);
    }

    /// @notice Permissionless ranking by in-range liquidity() across factories x fee tiers. Ignores pins and
    ///         pinnedOnly; cheap to game, so it only prices pairs while pinnedOnly is off.
    function discoverBestPool(address tokenIn, address tokenOut) public view returns (address best) {
        (address token0, address token1) = tokenIn < tokenOut ? (tokenIn, tokenOut) : (tokenOut, tokenIn);
        bytes32 pairKey = keccak256(abi.encodePacked(token0, token1));

        uint128 liqFloor = pairMinLiquidityOverride[pairKey];
        if (liqFloor == 0) liqFloor = minLiquidity;

        uint16 minCard = minObservationCardinality;
        uint128 bestLiq;

        address[] memory factoriesArr = _factories.values();
        uint24[] memory _feeTiers = feeTierPreference;
        uint256 factoriesLen = factoriesArr.length;
        uint256 feeTiersLen = _feeTiers.length;

        for (uint256 f; f < factoriesLen;) {
            IUniswapV3Factory factory = IUniswapV3Factory(factoriesArr[f]);
            for (uint256 t; t < feeTiersLen;) {
                address candidate = factory.getPool(token0, token1, _feeTiers[t]);
                if (candidate != address(0)) {
                    IUniswapV3Pool poolContract = IUniswapV3Pool(candidate);
                    (, , , uint16 cardinality, , , ) = poolContract.slot0();
                    if (cardinality >= minCard) {
                        uint128 liquidity = poolContract.liquidity();
                        if (liquidity >= liqFloor && liquidity > bestLiq) {
                            bestLiq = liquidity;
                            best = candidate;
                        }
                    }
                }
                unchecked { ++t; }
            }
            unchecked { ++f; }
        }
    }

    function isTWAPAvailable(address tokenIn, address tokenOut) external view returns (bool) {
        address pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) return false;
        // cardinality does not imply span ≥ twapPeriod; fast blocks make observe() revert OLD
        return _observationSpanCovers(IUniswapV3Pool(pool), twapPeriod);
    }

    /// @dev True when observe([period, 0]) will not revert "OLD".
    function _observationSpanCovers(IUniswapV3Pool pool, uint32 period) internal view returns (bool) {
        (, , uint16 index, uint16 cardinality, , , ) = pool.slot0();
        if (cardinality < 2) return false;
        (uint32 oldestTs, , , bool initialized) = pool.observations((uint256(index) + 1) % cardinality);
        if (!initialized) {
            // buffer not fully wrapped yet — the oldest observation is slot 0
            (oldestTs, , , ) = pool.observations(0);
        }
        return block.timestamp >= uint256(oldestTs) + period;
    }

    // ============ PRICE FUNCTIONS ============

    function getTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256 price) {
        address pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) revert PoolNotFound();
        price = _computeTWAPPrice(IUniswapV3Pool(pool), tokenIn, tokenOut);
    }

    /// @notice Non-reverting getTWAPPrice; returns 0 when unavailable.
    function tryGetTWAPPrice(address tokenIn, address tokenOut)
        external
        view
        returns (uint256 price)
    {
        address pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) return 0;

        IUniswapV3Pool p = IUniswapV3Pool(pool);
        (, , , uint16 cardinality, , , ) = p.slot0();
        if (cardinality < 2) return 0;

        // try/catch needs an external call — self-call swallows OLD/zero-price reverts to 0
        try this.computeTWAPPriceExternal(pool, tokenIn, tokenOut) returns (uint256 p_) {
            price = p_;
        } catch {
            price = 0;
        }
    }

    /// @notice pool != 0 with price 0 means configured-but-broken, not unpriced.
    function tryGetTWAPPriceWithPool(address tokenIn, address tokenOut)
        external
        view
        returns (uint256 price, address pool)
    {
        pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) return (0, address(0));

        (, , , uint16 cardinality, , , ) = IUniswapV3Pool(pool).slot0();
        if (cardinality < 2) return (0, pool);

        try this.computeTWAPPriceExternal(pool, tokenIn, tokenOut) returns (uint256 p) {
            price = p;
        } catch {
            price = 0;
        }
    }

    /// @dev Self-call target for tryGetTWAPPrice's try/catch.
    function computeTWAPPriceExternal(address pool, address tokenIn, address tokenOut)
        external
        view
        returns (uint256)
    {
        return _computeTWAPPrice(IUniswapV3Pool(pool), tokenIn, tokenOut);
    }

    function getSpotPrice(address tokenIn, address tokenOut) external view returns (uint256 price) {
        address pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) revert PoolNotFound();
        (uint160 sqrtPriceX96Spot, , , , , , ) = IUniswapV3Pool(pool).slot0();
        price = _priceFromSqrtX96(sqrtPriceX96Spot, tokenIn, tokenOut);
    }

    function _computeTWAPPrice(IUniswapV3Pool pool, address tokenIn, address tokenOut)
        internal view
        returns (uint256)
    {
        uint160 sqrtPriceX96TWAP = _getSqrtPriceX96TWAP(pool);
        return _priceFromSqrtX96(sqrtPriceX96TWAP, tokenIn, tokenOut);
    }

    function _priceFromSqrtX96(uint160 sqrtPriceX96, address tokenIn, address tokenOut)
        internal view
        returns (uint256 price)
    {
        (address token0, ) = tokenIn < tokenOut ? (tokenIn, tokenOut) : (tokenOut, tokenIn);
        uint256 unitIn = 10 ** IERC20Metadata(tokenIn).decimals();

        if (uint256(sqrtPriceX96) >= (1 << 128)) {
            uint256 priceX128 = FullMath.mulDiv(uint256(sqrtPriceX96), uint256(sqrtPriceX96), 1 << 64);
            price = tokenIn == token0
                ? FullMath.mulDiv(priceX128, unitIn, 1 << 128)
                : FullMath.mulDiv(1 << 128, unitIn, priceX128);
        } else {
            uint256 priceX192 = uint256(sqrtPriceX96) * uint256(sqrtPriceX96);
            price = tokenIn == token0
                ? FullMath.mulDiv(priceX192, unitIn, uint256(1) << 192)
                : FullMath.mulDiv(uint256(1) << 192, unitIn, priceX192);
        }
        if (price == 0) revert InvalidPrice();
    }

    function validateSpotVsTWAP(address tokenIn, address tokenOut) external view {
        address pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) revert PoolNotFound();

        IUniswapV3Pool poolContract = IUniswapV3Pool(pool);
        (uint160 sqrtPriceX96Spot, , , uint16 cardinality, , , ) = poolContract.slot0();
        if (cardinality < 2) revert TWAPNotAvailable();

        uint160 sqrtPriceX96TWAP = _getSqrtPriceX96TWAP(poolContract);
        if (_calculateDeviationPpm(sqrtPriceX96Spot, sqrtPriceX96TWAP) > maxDeviationPpm) {
            revert TWAPDeviationTooHigh();
        }
    }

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

        (uint160 sqrtPriceX96Spot, , , uint16 cardinality, , , ) = poolContract.slot0();
        uint160 sqrtPriceX96TWAP;

        if (cardinality >= 2) {
            sqrtPriceX96TWAP = _getSqrtPriceX96TWAP(poolContract);
            if (_calculateDeviationPpm(sqrtPriceX96Spot, sqrtPriceX96TWAP) > maxDeviationPpm) {
                revert TWAPDeviationTooHigh();
            }
        } else {
            sqrtPriceX96TWAP = sqrtPriceX96Spot;
        }

        if (maxSlippagePpm > PPM_DENOMINATOR) maxSlippagePpm = PPM_DENOMINATOR;
        uint256 twapPrice = _priceFromSqrtX96(sqrtPriceX96TWAP, tokenIn, tokenOut);
        uint256 unitIn = 10 ** IERC20Metadata(tokenIn).decimals();
        uint256 expectedOut = FullMath.mulDiv(amountIn, twapPrice, unitIn);
        uint256 minAcceptable = FullMath.mulDiv(expectedOut, PPM_DENOMINATOR - maxSlippagePpm, PPM_DENOMINATOR);

        if (amountOut < minAcceptable) revert TWAPDeviationTooHigh();
    }

    // ============ VIEW HELPERS ============

    function checkDeviation(address tokenIn, address tokenOut) external view returns (
        uint160 spotSqrtPrice,
        uint160 twapSqrtPrice,
        uint256 deviationPpm,
        bool isWithinLimit
    ) {
        address pool = getBestPool(tokenIn, tokenOut);
        if (pool == address(0)) return (0, 0, 0, false);

        IUniswapV3Pool poolContract = IUniswapV3Pool(pool);
        uint16 cardinality;
        (spotSqrtPrice, , , cardinality, , , ) = poolContract.slot0();
        if (cardinality < 2) return (spotSqrtPrice, 0, 0, false);

        twapSqrtPrice = _getSqrtPriceX96TWAP(poolContract);
        deviationPpm = _calculateDeviationPpm(spotSqrtPrice, twapSqrtPrice);
        isWithinLimit = deviationPpm <= maxDeviationPpm;
    }

    function sqrtPriceX96ToPrice(uint160 sqrtPriceX96) external pure returns (uint256 price) {
        uint256 priceX192 = uint256(sqrtPriceX96) * uint256(sqrtPriceX96);
        price = FullMath.mulDiv(priceX192, 1e18, uint256(1) << 192);
    }

    // ============ INTERNAL ============

    function _getSqrtPriceX96TWAP(IUniswapV3Pool pool) internal view returns (uint160) {
        uint32[] memory secondsAgos = new uint32[](2);
        secondsAgos[0] = twapPeriod;
        secondsAgos[1] = 0;

        (int56[] memory tickCumulatives, ) = pool.observe(secondsAgos);
        int56 delta = tickCumulatives[1] - tickCumulatives[0];
        int24 meanTick = int24(delta / int56(uint56(twapPeriod)));
        if (delta < 0 && (delta % int56(uint56(twapPeriod)) != 0)) {
            meanTick--;
        }
        return TickMath.getSqrtRatioAtTick(meanTick);
    }

    function _calculateDeviationPpm(uint160 sqrtPrice1, uint160 sqrtPrice2) internal pure returns (uint256) {
        uint256 price1 = FullMath.mulDiv(uint256(sqrtPrice1), uint256(sqrtPrice1), 1 << 96);
        uint256 price2 = FullMath.mulDiv(uint256(sqrtPrice2), uint256(sqrtPrice2), 1 << 96);

        (uint256 larger, uint256 smaller) = price1 > price2 ? (price1, price2) : (price2, price1);
        return FullMath.mulDiv(larger - smaller, PPM_DENOMINATOR, larger);
    }
}
