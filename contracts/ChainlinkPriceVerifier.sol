// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {FullMath} from "v3-core/libraries/FullMath.sol";
import {IERC20Metadata} from "openzeppelin-contracts/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {IChainlinkAggregator} from "./interfaces/IChainlinkAggregator.sol";
import {PriceLib} from "./libraries/PriceLib.sol";

interface IEpsilonTWAPOracle {
    function isTWAPAvailable(address tokenIn, address tokenOut) external view returns (bool);
    function getTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256);
    function tryGetTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256);
    function tryGetTWAPPriceWithPool(address tokenIn, address tokenOut) external view returns (uint256 price, address pool);
    function validateSpotVsTWAP(address tokenIn, address tokenOut) external view;
}

interface IEpsilonOracleComposer {
    function getDerivedPrice(address tokenIn, address tokenOut) external view returns (uint256 price, address intermediate);
    function getDerivedPriceStatus(address tokenIn, address tokenOut) external view returns (uint256 price, address intermediate, bool degraded);
    function derivedPriceSlippagePpmBonus() external view returns (uint32);
    function getDerivedQuote(address tokenIn, address tokenOut, uint256 amountIn, uint8 decIn, uint8 decOut, bool roundUp)
        external view returns (uint256 amountOut, address intermediate);
}

/// @title  ChainlinkPriceVerifier
/// @notice Chainlink-backed drop-in for EpsilonPriceVerifier (same external ABI).
/// @dev A price is 18-decimal and carries no token decimals (PriceLib). The decIn/decOut args are the
///      router-committed decimals pinned at registration: they turn a price into amounts in the settlement
///      checks. The no-decimals overloads read live decimals and are tooling-only.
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

    /// @notice Pair must resolve to a price: a zero (unpriced) result reverts instead of filling quote-bounded.
    mapping(bytes32 => bool) public pairMustBePriced;

    // A floor only: under a minute every read would be stale. No ceiling: a 24/5 equity feed pauses 48-55h over a
    // weekend and longer over a holiday (81.6h over Labor Day 2026), so the owner sets each feed's limit.
    uint32 internal constant MIN_STALENESS = 60;
    uint256 internal constant MIN_SEQUENCER_GRACE = 300;
    uint256 internal constant MAX_SEQUENCER_GRACE = 86_400;
    uint256 internal constant PROBE_GAS = 300_000; // a mistyped address must fail cheaply, not burn the transaction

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
    event PairMustBePricedSet(address indexed token0, address indexed token1, bool required);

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
    error RequiredPairUnpriced(); // a must-be-priced pair has no source right now
    error InvalidStaleness();
    error InvalidGracePeriod();
    error InvalidSequencerFeed();
    error InvalidPair();
    error InvalidFeed();
    error InvalidOracle();
    error TWAPDeviationTooHigh(); // the TWAP oracle's selector, which the keeper's revert decoder already knows

    constructor() {
        _initializeOwner(msg.sender);
    }

    // ============ ADMIN ============

    function setRouter(address _router) external onlyOwner {
        if (_router == address(0)) revert AddressZero();
        router = _router;
        emit RouterSet(_router);
    }

    /// @dev address(0) disables the TWAP path; anything else must answer the availability probe.
    function setTWAPOracle(address _twapOracle) external onlyOwner {
        if (
            _twapOracle != address(0)
                && !_answers(_twapOracle, abi.encodeCall(IEpsilonTWAPOracle.isTWAPAvailable, (address(1), address(2))), PROBE_GAS, 1)
        ) revert InvalidOracle();
        twapOracle = IEpsilonTWAPOracle(_twapOracle);
        emit TWAPOracleSet(_twapOracle);
    }

    /// @dev address(0) disables composition; anything else must answer the bonus and status probes.
    function setOracleComposer(address _composer) external onlyOwner {
        if (
            _composer != address(0)
                && (
                    !_answers(_composer, abi.encodeCall(IEpsilonOracleComposer.derivedPriceSlippagePpmBonus, ()), PROBE_GAS, 1)
                        || !_answers(
                            _composer, abi.encodeCall(IEpsilonOracleComposer.getDerivedPriceStatus, (address(1), address(2))), PROBE_GAS, 3
                        )
                        || !_answers(
                            _composer, abi.encodeCall(IEpsilonOracleComposer.getDerivedQuote, (address(1), address(2), 1, 18, 18, false)), PROBE_GAS, 2
                        )
                )
        ) revert InvalidOracle();
        oracleComposer = IEpsilonOracleComposer(_composer);
        emit OracleComposerSet(_composer);
    }

    /// @dev A pointer needs code and a complete answer (one ABI word per return value) to a representative call.
    function _answers(address target, bytes memory callData, uint256 gasCap, uint256 words) private view returns (bool ok) {
        if (target.code.length == 0) return false;
        bytes memory ret;
        (ok, ret) = target.staticcall{gas: gasCap}(callData);
        return ok && ret.length == words * 32;
    }

    /// @notice Master on/off switch for the Chainlink direct path (default OFF).
    function setChainlinkEnabled(bool enabled) external onlyOwner {
        chainlinkEnabled = enabled;
        emit ChainlinkEnabledSet(enabled);
    }

    /// @dev A non-zero aggregator is probed (decimals, positive fresh answer) against the token's effective max
    ///      age, so set the age first. address(0) removes the feed; flagged pairs then revert instead of downgrading.
    function setChainlinkFeed(address token, address aggregator) external onlyOwner {
        _setFeed(token, aggregator);
    }

    function setChainlinkFeeds(address[] calldata tokens, address[] calldata aggregators) external onlyOwner {
        if (tokens.length != aggregators.length) revert LengthMismatch();
        uint256 n = tokens.length;
        for (uint256 i; i < n; ++i) _setFeed(tokens[i], aggregators[i]);
    }

    function _setFeed(address token, address aggregator) internal {
        if (token == address(0)) revert AddressZero();
        if (aggregator != address(0)) {
            if (aggregator.code.length == 0) revert InvalidFeed();
            int256 answer;
            uint256 updatedAt;
            uint8 feedDecimals;
            try IChainlinkAggregator(aggregator).latestRoundData{gas: PROBE_GAS}() returns (uint80, int256 a, uint256, uint256 u, uint80) {
                (answer, updatedAt) = (a, u);
            } catch {
                revert InvalidFeed();
            }
            try IChainlinkAggregator(aggregator).decimals{gas: PROBE_GAS}() returns (uint8 d) {
                feedDecimals = d;
            } catch {
                revert InvalidFeed();
            }
            if (answer <= 0 || updatedAt == 0 || updatedAt > block.timestamp) revert InvalidPrice();
            if (feedDecimals > 18) revert FeedDecimalsTooHigh();
            uint32 staleness = feedMaxStaleness[token];
            if (staleness == 0) staleness = defaultMaxStaleness;
            if (block.timestamp > updatedAt + staleness) revert PriceStale();
        }
        chainlinkFeeds[token] = aggregator;
        emit ChainlinkFeedSet(token, aggregator);
    }

    function setFeedMaxStaleness(address token, uint32 seconds_) external onlyOwner {
        if (token == address(0)) revert AddressZero();
        if (seconds_ < MIN_STALENESS) revert InvalidStaleness();
        feedMaxStaleness[token] = seconds_;
        emit FeedMaxStalenessSet(token, seconds_);
    }

    function setMaxSlippage(uint32 _maxSlippagePpm) external onlyOwner {
        if (_maxSlippagePpm > 100_000) revert MaxSlippageTooHigh();
        maxSlippagePpm = _maxSlippagePpm;
        emit MaxSlippageSet(_maxSlippagePpm);
    }

    function setDefaultMaxStaleness(uint32 _seconds) external onlyOwner {
        if (_seconds < MIN_STALENESS) revert InvalidStaleness();
        defaultMaxStaleness = _seconds;
        emit DefaultMaxStalenessSet(_seconds);
    }

    /// @dev A non-zero feed is required and probed; the gate is disabled only by disableSequencerGate().
    function setSequencerUptimeFeed(address _feed, uint256 _gracePeriod) external onlyOwner {
        if (_feed == address(0) || _feed.code.length == 0) revert InvalidSequencerFeed();
        if (_gracePeriod < MIN_SEQUENCER_GRACE || _gracePeriod > MAX_SEQUENCER_GRACE) revert InvalidGracePeriod();
        try IChainlinkAggregator(_feed).latestRoundData{gas: PROBE_GAS}() returns (uint80, int256 answer, uint256 startedAt, uint256, uint80) {
            if ((answer != 0 && answer != 1) || startedAt == 0 || startedAt > block.timestamp) revert InvalidSequencerFeed();
        } catch {
            revert InvalidSequencerFeed();
        }
        sequencerUptimeFeed = _feed;
        sequencerGracePeriod = _gracePeriod;
        emit SequencerUptimeFeedSet(_feed, _gracePeriod);
    }

    function disableSequencerGate() external onlyOwner {
        sequencerUptimeFeed = address(0);
        emit SequencerUptimeFeedSet(address(0), sequencerGracePeriod);
    }

    function setPairMustBePriced(address tokenA, address tokenB, bool required) external onlyOwner {
        if (tokenA == tokenB || tokenA == address(0) || tokenB == address(0)) revert InvalidPair();
        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        pairMustBePriced[keccak256(abi.encodePacked(token0, token1))] = required;
        emit PairMustBePricedSet(token0, token1, required);
    }

    function setPairOraclePreference(address tokenA, address tokenB, bool preferTWAP) external onlyOwner {
        if (tokenA == tokenB || tokenA == address(0) || tokenB == address(0)) revert InvalidPair();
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
        if (updatedAt == 0 || updatedAt > block.timestamp) revert InvalidPrice();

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

    /// @notice Amount-aware composed TWAP quote, or intermediate=0 when a direct source wins.
    /// @dev The quote the settlement check of a composed pair uses, for tooling: the amount through both legs.
    function getComposedQuote(address tokenIn, address tokenOut, uint256 amountIn, uint8 decIn, uint8 decOut, bool roundUp)
        external view returns (uint256 amountOut, address intermediate)
    {
        _requireSequencerUp();
        (bool chainlink, bool twap) = _selectOracle(tokenIn, tokenOut);
        if (chainlink || twap || address(oracleComposer) == address(0)) return (0, address(0));
        return oracleComposer.getDerivedQuote(tokenIn, tokenOut, amountIn, decIn, decOut, roundUp);
    }

    /// @dev degraded: pair HAS a configured source that is unreadable right now
    ///      — distinct from unconfigured, which returns (0, false).
    function _resolvePriceDetailed(address tokenIn, address tokenOut, bool settlement)
        internal
        view
        returns (uint256 price, bool direct, address intermediate, bool degraded)
    {
        bool hasChainlink = _hasChainlinkFeed(tokenIn, tokenOut);
        bool prefersTWAP = pairPrefersTWAP[_getPairKey(tokenIn, tokenOut)];

        if (hasChainlink && !prefersTWAP) {
            price = _getChainlinkPriceInternal(tokenIn, tokenOut);
            // both feeds answered: a price that rounds to zero is a priced pair, not an unpriced one
            return (price, true, address(0), price == 0);
        }
        if (address(twapOracle) != address(0)) {
            // pool != 0 with price 0 = configured-but-broken, not unpriced
            (uint256 twapPrice, address pool) = twapOracle.tryGetTWAPPriceWithPool(tokenIn, tokenOut);
            if (twapPrice > 0) {
                // a settlement read runs before a fill's routes: after them the spot carries the fill's own
                // price impact. Tooling reads never compare it, or a small swap would blind every view and script.
                if (settlement) twapOracle.validateSpotVsTWAP(tokenIn, tokenOut);
                return (twapPrice, true, address(0), false);
            }
            if (pool != address(0)) degraded = true;
        }
        // TWAP-preferred but unavailable: Chainlink still beats the composed path
        if (hasChainlink) {
            price = _getChainlinkPriceInternal(tokenIn, tokenOut);
            return (price, true, address(0), price == 0);
        }
        if (address(oracleComposer) != address(0)) {
            bool composedDegraded;
            (price, intermediate, composedDegraded) = oracleComposer.getDerivedPriceStatus(tokenIn, tokenOut);
            if (price > 0) return (price, false, intermediate, false);
            if (composedDegraded) degraded = true;
        }
        return (0, false, address(0), degraded);
    }

    /// @notice Settlement price read, in PriceLib's unit (18 decimals, no token decimals in it, so the two committed
    ///         decimals the router passes are not needed). 0 = no oracle path. The only read that checks a TWAP
    ///         pair's spot against its TWAP.
    function getPrice(address tokenIn, address tokenOut, uint8 /*decIn*/, uint8 /*decOut*/) external view returns (uint256 price) {
        return _getPrice(tokenIn, tokenOut, true);
    }

    /// @notice Tooling overload: the same price, without the spot-against-TWAP check; never on the settlement path.
    function getPrice(address tokenIn, address tokenOut) external view returns (uint256 price) {
        return _getPrice(tokenIn, tokenOut, false);
    }

    function _getPrice(address tokenIn, address tokenOut, bool settlement) internal view returns (uint256 price) {
        _requireSequencerUp();
        bool degraded;
        (price, , , degraded) = _resolvePriceDetailed(tokenIn, tokenOut, settlement);
        // fail closed: returning 0 would downgrade a broken pair to quote-bounded fills
        if (degraded) revert OracleDegraded();
        if (price == 0 && pairMustBePriced[_getPairKey(tokenIn, tokenOut)]) revert RequiredPairUnpriced();
    }

    function _getChainlinkPriceInternal(address tokenIn, address tokenOut) internal view returns (uint256 price) {
        uint256 pIn18 = _chainlinkUsdPrice18(tokenIn);
        uint256 pOut18 = _chainlinkUsdPrice18(tokenOut);
        if (pIn18 == 0 || pOut18 == 0) revert InvalidPrice();

        // price = (USD per tokenIn) / (USD per tokenOut), with 18 decimals: no token decimals involved
        price = FullMath.mulDiv(pIn18, PriceLib.PRICE_UNIT, pOut18);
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
        if (maxSlippage > PPM_DENOMINATOR) maxSlippage = PPM_DENOMINATOR;

        (bool useChainlink, bool useTWAP) = _selectOracle(tokenIn, tokenOut);

        if (useTWAP) {
            // output bound only: the spot check ran in the settlement price read, on the state before the routes
            uint256 expectedOut = PriceLib.toAmount(amountIn, twapOracle.getTWAPPrice(tokenIn, tokenOut), decIn, decOut, false);
            if (amountOut < FullMath.mulDiv(expectedOut, PPM_DENOMINATOR - maxSlippage, PPM_DENOMINATOR)) {
                revert TWAPDeviationTooHigh();
            }
            return;
        }
        if (useChainlink) {
            _validateWithChainlink(tokenIn, tokenOut, amountIn, amountOut, maxSlippage, decIn, decOut);
            return;
        }

        if (address(oracleComposer) != address(0)) {
            (uint256 expectedOut, address intermediate) = oracleComposer.getDerivedQuote(tokenIn, tokenOut, amountIn, decIn, decOut, true);
            if (intermediate != address(0)) {
                uint32 bonus = oracleComposer.derivedPriceSlippagePpmBonus();
                uint256 effectiveSlippage = maxSlippage + bonus;
                if (effectiveSlippage > PPM_DENOMINATOR) effectiveSlippage = PPM_DENOMINATOR;

                uint256 minAcceptable = FullMath.mulDivRoundingUp(expectedOut, PPM_DENOMINATOR - effectiveSlippage, PPM_DENOMINATOR);
                if (amountOut < minAcceptable) revert SlippageTooHigh();
                return;
            }
        }

        // no oracle path: unflagged pairs fail open (front door gated by indexer preflight)
        if (pairMustBePriced[_getPairKey(tokenIn, tokenOut)]) revert RequiredPairUnpriced();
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

    function mustBePriced(address tokenA, address tokenB) external view returns (bool) {
        return pairMustBePriced[_getPairKey(tokenA, tokenB)];
    }

    /// @return aggregator address(0) when no feed; maxAge effective max staleness in seconds (0 without a feed).
    function feedConfig(address token) external view returns (address aggregator, uint32 maxAge) {
        aggregator = chainlinkFeeds[token];
        if (aggregator == address(0)) return (address(0), 0);
        maxAge = feedMaxStaleness[token];
        if (maxAge == 0) maxAge = defaultMaxStaleness;
    }

    /// @return state 0 up or gate disabled, 1 down/unreadable, 2 recovering; resumeAt first second prices are served (state 2).
    function sequencerStatus() external view returns (uint8 state, uint256 startedAt, uint256 resumeAt) {
        address feed = sequencerUptimeFeed;
        if (feed == address(0)) return (0, 0, 0);
        int256 answer;
        try IChainlinkAggregator(feed).latestRoundData() returns (uint80, int256 a, uint256 s, uint256, uint80) {
            answer = a;
            startedAt = s;
        } catch {
            return (1, 0, 0);
        }
        if (answer != 0 || startedAt == 0) return (1, startedAt, 0);
        if (startedAt > block.timestamp || block.timestamp - startedAt <= sequencerGracePeriod) {
            return (2, startedAt, startedAt + sequencerGracePeriod + 1);
        }
        return (0, startedAt, 0);
    }

    function getOracleForPair(address tokenIn, address tokenOut) external view returns (
        bool hasChainlink,
        bool hasTWAP,
        bool willUseChainlink,
        bool willUseTWAP
    ) {
        hasChainlink = _hasChainlinkFeed(tokenIn, tokenOut);
        hasTWAP = _hasTWAPOracle(tokenIn, tokenOut);
        (willUseChainlink, willUseTWAP) = _selectOracle(tokenIn, tokenOut);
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
