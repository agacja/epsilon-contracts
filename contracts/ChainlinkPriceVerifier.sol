// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {FullMath} from "v3-core/libraries/FullMath.sol";
import {IERC20Metadata} from "openzeppelin-contracts/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {IChainlinkAggregator} from "./interfaces/IChainlinkAggregator.sol";

interface IEpsilonTWAPOracle {
    function isTWAPAvailable(address tokenIn, address tokenOut) external view returns (bool);
    function getTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256);
    function tryGetTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256);
    function tryGetTWAPPriceWithPool(address tokenIn, address tokenOut) external view returns (uint256 price, address pool);
    function validateSwapOutput(address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut, uint256 maxSlippagePpm) external view;
    function validateSpotVsTWAP(address tokenIn, address tokenOut) external view;
}

interface IEpsilonOracleComposer {
    function getDerivedPrice(address tokenIn, address tokenOut) external view returns (uint256 price, address intermediate);
    function derivedPriceSlippagePpmBonus() external view returns (uint32);
}

/// @title  ChainlinkPriceVerifier
/// @notice Chainlink-backed drop-in for EpsilonPriceVerifier (same external ABI).
/// @dev decIn/decOut args are router-committed decimals pinned at registration;
///      the no-decimals overloads read live decimals and are tooling-only.
contract ChainlinkPriceVerifier is Ownable {

    // PPM (1e6) denominator — matches EpsilonRouter (1 bps = 100 ppm).
    uint256 private constant PPM_DENOMINATOR = 1_000_000;
    uint256 private constant PRICE_SCALE = 1e18; // internal normalised USD scale

    address public router;

    IEpsilonTWAPOracle public twapOracle;
    IEpsilonOracleComposer public oracleComposer;

    /// @notice Master switch (default OFF): off = no direct feeds, fall through to TWAP/composed.
    bool public chainlinkEnabled;

    /// @notice Chainlink USD aggregator per token (address(0) = no direct feed).
    mapping(address => address) public chainlinkFeeds;

    /// @notice Per-feed max staleness (s); 0 = default. Equity feeds idle over weekends.
    mapping(address => uint32) public feedMaxStaleness;

    /// @notice Oracle preference per pair (true = prefer TWAP, false = prefer Chainlink).
    mapping(bytes32 => bool) public pairPrefersTWAP;

    uint32 public maxSlippagePpm = 30_000; // 300 bps
    uint32 public defaultMaxStaleness = 86400; // 24h — TODO tighten per feed

    /// @notice L2 Sequencer Uptime Feed; address(0) = gate disabled; the Base deployment explicitly configures its feed.
    address public sequencerUptimeFeed;
    uint256 public sequencerGracePeriod = 3600; // 1h after sequencer restart

    // ============ EVENTS ============
    event RouterSet(address indexed router);
    event TWAPOracleSet(address indexed oracle);
    event OracleComposerSet(address indexed composer);
    event ChainlinkEnabledSet(bool enabled);
    event ChainlinkFeedSet(address indexed token, address indexed aggregator);
    event FeedMaxStalenessSet(address indexed token, uint32 seconds_);
    event MaxSlippageSet(uint32 ppm);
    event DefaultMaxStalenessSet(uint32 seconds_);
    event SequencerUptimeFeedSet(address indexed feed, uint256 gracePeriod);
    event PairOraclePreferenceSet(address indexed tokenA, address indexed tokenB, bool preferTWAP);

    // ============ ERRORS ============
    error FeedNotSet();
    error InvalidPrice();
    error SlippageTooHigh();
    error AddressZero();
    error NoOracleAvailable();
    error PriceStale();
    error MaxSlippageTooHigh();
    error LengthMismatch();
    error FeedDecimalsTooHigh();
    error SequencerDown();       // PORT: new — Arbitrum-family sequencer gate
    error GracePeriodNotOver();  // PORT: new
    error OracleDegraded();      // a configured source exists but is unreadable right now

    constructor() {
        _initializeOwner(msg.sender);
    }

    // ============ ADMIN ============

    function setRouter(address _router) external onlyOwner {
        if (_router == address(0)) revert AddressZero();
        router = _router;
        emit RouterSet(_router);
    }

    function setTWAPOracle(address _twapOracle) external onlyOwner {
        twapOracle = IEpsilonTWAPOracle(_twapOracle);
        emit TWAPOracleSet(_twapOracle);
    }

    function setOracleComposer(address _composer) external onlyOwner {
        oracleComposer = IEpsilonOracleComposer(_composer);
        emit OracleComposerSet(_composer);
    }

    /// @notice Master on/off switch for the Chainlink direct path (default OFF).
    function setChainlinkEnabled(bool enabled) external onlyOwner {
        chainlinkEnabled = enabled;
        emit ChainlinkEnabledSet(enabled);
    }

    function setChainlinkFeed(address token, address aggregator) external onlyOwner {
        chainlinkFeeds[token] = aggregator;
        emit ChainlinkFeedSet(token, aggregator);
    }

    function setChainlinkFeeds(address[] calldata tokens, address[] calldata aggregators) external onlyOwner {
        if (tokens.length != aggregators.length) revert LengthMismatch();
        for (uint256 i = 0; i < tokens.length; i++) {
            chainlinkFeeds[tokens[i]] = aggregators[i];
            emit ChainlinkFeedSet(tokens[i], aggregators[i]);
        }
    }

    function setFeedMaxStaleness(address token, uint32 seconds_) external onlyOwner {
        feedMaxStaleness[token] = seconds_;
        emit FeedMaxStalenessSet(token, seconds_);
    }

    function setMaxSlippage(uint32 _maxSlippagePpm) external onlyOwner {
        if (_maxSlippagePpm > 100_000) revert MaxSlippageTooHigh();
        maxSlippagePpm = _maxSlippagePpm;
        emit MaxSlippageSet(_maxSlippagePpm);
    }

    function setDefaultMaxStaleness(uint32 _seconds) external onlyOwner {
        defaultMaxStaleness = _seconds;
        emit DefaultMaxStalenessSet(_seconds);
    }

    function setSequencerUptimeFeed(address _feed, uint256 _gracePeriod) external onlyOwner {
        sequencerUptimeFeed = _feed;
        sequencerGracePeriod = _gracePeriod;
        emit SequencerUptimeFeedSet(_feed, _gracePeriod);
    }

    function setPairOraclePreference(address tokenA, address tokenB, bool preferTWAP) external onlyOwner {
        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        bytes32 pairKey = keccak256(abi.encodePacked(token0, token1));
        pairPrefersTWAP[pairKey] = preferTWAP;
        emit PairOraclePreferenceSet(token0, token1, preferTWAP);
    }

    // ============ SEQUENCER GATE ============

    function _requireSequencerUp() internal view {
        address feed = sequencerUptimeFeed;
        if (feed == address(0)) return; // disabled only when governance explicitly leaves the gate unset
        (, int256 answer, uint256 startedAt, , ) = IChainlinkAggregator(feed).latestRoundData();
        if (answer != 0) revert SequencerDown(); // 1 = down, 0 = up
        // startedAt == 0 = round not populated; would otherwise read as up-and-past-grace
        if (startedAt == 0) revert SequencerDown();
        if (startedAt > block.timestamp || block.timestamp - startedAt <= sequencerGracePeriod) revert GracePeriodNotOver();
    }

    // ============ CHAINLINK READS ============

    /// @return price18 USD price of one whole `token`, normalised to 1e18.
    function _chainlinkUsdPrice18(address token) internal view returns (uint256 price18) {
        address agg = chainlinkFeeds[token];
        if (agg == address(0)) revert FeedNotSet();

        _requireSequencerUp();

        (, int256 answer, , uint256 updatedAt, ) = IChainlinkAggregator(agg).latestRoundData();
        if (answer <= 0) revert InvalidPrice();
        if (updatedAt == 0) revert InvalidPrice();

        uint32 staleness = feedMaxStaleness[token];
        if (staleness == 0) staleness = defaultMaxStaleness;
        if (block.timestamp > updatedAt + staleness) revert PriceStale();

        uint8 feedDecimals = IChainlinkAggregator(agg).decimals();
        if (feedDecimals > 18) revert FeedDecimalsTooHigh();

        // normalise to 1e18 so mixed 8-dec USD and 18-dec rate feeds ratio safely
        price18 = uint256(answer) * (10 ** (18 - feedDecimals));
    }

    // ============ ORACLE SELECTION ============

    function _getPairKey(address tokenIn, address tokenOut) internal pure returns (bytes32) {
        (address token0, address token1) = tokenIn < tokenOut ? (tokenIn, tokenOut) : (tokenOut, tokenIn);
        return keccak256(abi.encodePacked(token0, token1));
    }

    function _hasChainlinkFeed(address tokenIn, address tokenOut) internal view returns (bool) {
        if (!chainlinkEnabled) return false;
        return chainlinkFeeds[tokenIn] != address(0) && chainlinkFeeds[tokenOut] != address(0);
    }

    function _hasTWAPOracle(address tokenIn, address tokenOut) internal view returns (bool) {
        if (address(twapOracle) == address(0)) return false;
        try twapOracle.isTWAPAvailable(tokenIn, tokenOut) returns (bool available) {
            return available;
        } catch {
            return false;
        }
    }

    function _selectOracle(address tokenIn, address tokenOut) internal view returns (bool useChainlink, bool useTWAP) {
        bool hasChainlink = _hasChainlinkFeed(tokenIn, tokenOut);
        bool prefersTWAP = pairPrefersTWAP[_getPairKey(tokenIn, tokenOut)];
        // skip the ~30k-gas TWAP availability sweep when Chainlink wins anyway
        if (hasChainlink && !prefersTWAP) return (true, false);
        if (_hasTWAPOracle(tokenIn, tokenOut)) return (false, true);
        if (hasChainlink) return (true, false);
        return (false, false);
    }

    // ============ PRICE ============

    /// @dev degraded: pair HAS a configured source that is unreadable right now
    ///      — distinct from unconfigured, which returns (0, false).
    function _resolvePriceDetailed(address tokenIn, address tokenOut, uint8 decimalsOut)
        internal
        view
        returns (uint256 price, bool direct, address intermediate, bool degraded)
    {
        bool hasChainlink = _hasChainlinkFeed(tokenIn, tokenOut);
        bool prefersTWAP = pairPrefersTWAP[_getPairKey(tokenIn, tokenOut)];

        if (hasChainlink && !prefersTWAP) {
            return (_getChainlinkPriceInternal(tokenIn, tokenOut, decimalsOut), true, address(0), false);
        }
        if (address(twapOracle) != address(0)) {
            // pool != 0 with price 0 = configured-but-broken, not unpriced
            (uint256 twapPrice, address pool) = twapOracle.tryGetTWAPPriceWithPool(tokenIn, tokenOut);
            if (twapPrice > 0) return (twapPrice, true, address(0), false);
            if (pool != address(0)) degraded = true;
        }
        // TWAP-preferred but unavailable: Chainlink still beats the composed path
        if (hasChainlink) {
            return (_getChainlinkPriceInternal(tokenIn, tokenOut, decimalsOut), true, address(0), false);
        }
        if (address(oracleComposer) != address(0)) {
            (price, intermediate) = oracleComposer.getDerivedPrice(tokenIn, tokenOut);
            if (price > 0) return (price, false, intermediate, false);
        }
        return (0, false, address(0), degraded);
    }

    /// @notice Settlement price read; decOut is router-committed. 0 = no oracle path.
    function getPrice(address tokenIn, address tokenOut, uint8 /*decIn*/, uint8 decOut) external view returns (uint256 price) {
        return _getPrice(tokenIn, tokenOut, decOut);
    }

    /// @notice Tooling overload (live decimals); never on the settlement path.
    function getPrice(address tokenIn, address tokenOut) external view returns (uint256 price) {
        return _getPrice(tokenIn, tokenOut, IERC20Metadata(tokenOut).decimals());
    }

    function _getPrice(address tokenIn, address tokenOut, uint8 decimalsOut) internal view returns (uint256 price) {
        _requireSequencerUp();
        bool degraded;
        (price, , , degraded) = _resolvePriceDetailed(tokenIn, tokenOut, decimalsOut);
        // fail closed: returning 0 would downgrade a broken pair to quote-bounded fills
        if (degraded) revert OracleDegraded();
    }

    function _getChainlinkPriceInternal(address tokenIn, address tokenOut, uint8 decimalsOut) internal view returns (uint256 price) {
        uint256 pIn18 = _chainlinkUsdPrice18(tokenIn);
        uint256 pOut18 = _chainlinkUsdPrice18(tokenOut);
        if (pIn18 == 0 || pOut18 == 0) revert InvalidPrice();

        // price = (USD/tokenIn) / (USD/tokenOut) * 10^decOut; 1e18 scales cancel
        price = FullMath.mulDiv(pIn18, 10 ** decimalsOut, pOut18);
    }

    /// @notice Settlement swap validation; committed decimals, reverts SlippageTooHigh.
    function validateSwap(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 maxSlippageOverride,
        bool isStopLoss,
        uint8 decIn,
        uint8 decOut
    ) external view {
        _validateSwap(tokenIn, tokenOut, amountIn, amountOut, maxSlippageOverride, isStopLoss, decIn, decOut);
    }

    /// @notice Tooling overload (live decimals); never on the settlement path.
    function validateSwap(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 maxSlippageOverride,
        bool isStopLoss
    ) external view {
        _validateSwap(
            tokenIn, tokenOut, amountIn, amountOut, maxSlippageOverride, isStopLoss,
            IERC20Metadata(tokenIn).decimals(), IERC20Metadata(tokenOut).decimals()
        );
    }

    function _validateSwap(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 maxSlippageOverride,
        bool isStopLoss,
        uint8 decIn,
        uint8 decOut
    ) internal view {
        _requireSequencerUp();
        uint256 maxSlippage = maxSlippageOverride > 0 ? maxSlippageOverride : maxSlippagePpm;
        if (isStopLoss) maxSlippage = maxSlippage * 2;

        (bool useChainlink, bool useTWAP) = _selectOracle(tokenIn, tokenOut);

        if (useTWAP) {
            twapOracle.validateSwapOutput(tokenIn, tokenOut, amountIn, amountOut, maxSlippage);
            return;
        }
        if (useChainlink) {
            _validateWithChainlink(tokenIn, tokenOut, amountIn, amountOut, maxSlippage, decIn, decOut);
            return;
        }

        if (address(oracleComposer) != address(0)) {
            (uint256 derivedPrice, ) = oracleComposer.getDerivedPrice(tokenIn, tokenOut);
            if (derivedPrice > 0) {
                uint32 bonus = oracleComposer.derivedPriceSlippagePpmBonus();
                uint256 effectiveSlippage = maxSlippage + bonus;
                if (effectiveSlippage > PPM_DENOMINATOR) effectiveSlippage = PPM_DENOMINATOR;

                uint256 unitIn = 10 ** uint256(decIn);
                uint256 expectedOut = FullMath.mulDiv(amountIn, derivedPrice, unitIn);
                uint256 minAcceptable = FullMath.mulDiv(expectedOut, PPM_DENOMINATOR - effectiveSlippage, PPM_DENOMINATOR);
                if (amountOut < minAcceptable) revert SlippageTooHigh();
                return;
            }
        }

        // no oracle path: fail open (V1 policy); front door gated by indexer preflight
        return;
    }

    function _validateWithChainlink(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 maxSlippage,
        uint8 decimalsIn,
        uint8 decimalsOut
    ) internal view {
        uint256 pIn18 = _chainlinkUsdPrice18(tokenIn);
        uint256 pOut18 = _chainlinkUsdPrice18(tokenOut);
        if (pIn18 == 0 || pOut18 == 0) revert InvalidPrice();

        uint256 expectedOut;
        if (decimalsOut >= decimalsIn) {
            uint256 decimalAdjustment = 10 ** (decimalsOut - decimalsIn);
            expectedOut = FullMath.mulDiv(amountIn * decimalAdjustment, pIn18, pOut18);
        } else {
            uint256 decimalAdjustment = 10 ** (decimalsIn - decimalsOut);
            expectedOut = FullMath.mulDiv(amountIn, pIn18, pOut18 * decimalAdjustment);
        }

        uint256 minAcceptable = FullMath.mulDiv(expectedOut, PPM_DENOMINATOR - maxSlippage, PPM_DENOMINATOR);
        if (amountOut < minAcceptable) revert SlippageTooHigh();
    }

    // ============ VIEW HELPERS ============

    function getOracleForPair(address tokenIn, address tokenOut) external view returns (
        bool hasRedstone, // PORT: name kept for ABI compat — now "hasChainlink"
        bool hasTWAP,
        bool willUseRedstone,
        bool willUseTWAP
    ) {
        hasRedstone = _hasChainlinkFeed(tokenIn, tokenOut);
        hasTWAP = _hasTWAPOracle(tokenIn, tokenOut);
        (willUseRedstone, willUseTWAP) = _selectOracle(tokenIn, tokenOut);
    }

    /// @notice 0=none, 1=Chainlink direct, 2=TWAP direct, 3=composed.
    function getOracleSource(address tokenIn, address tokenOut)
        external
        view
        returns (uint8 source, address intermediate)
    {
        (bool useChainlink, bool useTWAP) = _selectOracle(tokenIn, tokenOut);
        if (useChainlink) return (1, address(0));
        if (useTWAP) return (2, address(0));
        if (address(oracleComposer) != address(0)) {
            (uint256 p, address inter) = oracleComposer.getDerivedPrice(tokenIn, tokenOut);
            if (p > 0) return (3, inter);
        }
        return (0, address(0));
    }
}
