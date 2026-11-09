// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {PrimaryProdDataServiceConsumerBase} from "redstone-oracles-monorepo/packages/evm-connector/contracts/data-services/PrimaryProdDataServiceConsumerBase.sol";
import {FullMath} from "v3-core/libraries/FullMath.sol";
import {IERC20Metadata} from "openzeppelin-contracts/contracts/token/ERC20/extensions/IERC20Metadata.sol";

interface IEpsilonTWAPOracle {
    function isTWAPAvailable(address tokenIn, address tokenOut) external view returns (bool);
    function getTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256);
    function validateSwapOutput(address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut, uint256 maxSlippagePpm) external view;
    function validateSpotVsTWAP(address tokenIn, address tokenOut) external view;
}

/// @dev Optional composed-price dependency; verifier falls back when unset.
interface IEpsilonOracleComposer {
    function getDerivedPrice(address tokenIn, address tokenOut) external view returns (uint256 price, address intermediate);
    function derivedPriceSlippagePpmBonus() external view returns (uint32);
}

contract EpsilonPriceVerifier is PrimaryProdDataServiceConsumerBase, Ownable {
    
    // PPM (1e6) denominator — matches EpsilonRouter (1 bps = 100 ppm).
    uint256 private constant PPM_DENOMINATOR = 1_000_000;
    
    address public router;
    
    /// @notice TWAP oracle for fallback
    IEpsilonTWAPOracle public twapOracle;

    /// @notice Optional composition adapter; zero = disabled.
    IEpsilonOracleComposer public oracleComposer;

    /// @notice Redstone feed IDs per token
    mapping(address => bytes32) public redstoneFeedIds;
    
    /// @notice Oracle preference per pair (true = prefer TWAP, false = prefer Redstone)
    mapping(bytes32 => bool) public pairPrefersTWAP;
    
    // Default settings
    uint32 public maxSlippagePpm = 30_000; // 300 bps
    uint32 public maxPriceStaleness = 120;

    // Legacy Redstone verifier retained for regression tests; v7 deploys ChainlinkPriceVerifier
    address public pendingTokenIn;
    address public pendingTokenOut;
    uint256 public pendingAmountIn;
    uint256 public pendingAmountOut;
    uint256 public pendingMaxSlippageOverride;
    bool public pendingIsStopLoss;
    bool public pendingSkipValidation;
    
    // ============ EVENTS ============
    event RouterSet(address indexed router);
    event TWAPOracleSet(address indexed oracle);
    event OracleComposerSet(address indexed composer);
    event FeedIdSet(address indexed token, bytes32 feedId);
    event MaxSlippageSet(uint32 ppm);
    event MaxPriceStalenessSet(uint32 seconds_);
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

    constructor() {
        _initializeOwner(msg.sender);
    }
    
    function getUniqueSignersThreshold() public pure override returns (uint8) {
        return 3;
    }
    
    modifier onlyRouter() {
        if (msg.sender != router) revert Unauthorized();
        _;
    }
    
    // ============ ADMIN FUNCTIONS ============
    
    function setRouter(address _router) external onlyOwner {
        if (_router == address(0)) revert AddressZero();
        router = _router;
        emit RouterSet(_router);
    }
    
    function setTWAPOracle(address _twapOracle) external onlyOwner {
        twapOracle = IEpsilonTWAPOracle(_twapOracle);
        emit TWAPOracleSet(_twapOracle);
    }

    /// @notice address(0) disables composition.
    function setOracleComposer(address _composer) external onlyOwner {
        oracleComposer = IEpsilonOracleComposer(_composer);
        emit OracleComposerSet(_composer);
    }
    
    function setRedstoneFeedId(address token, bytes32 feedId) external onlyOwner {
        redstoneFeedIds[token] = feedId;
        emit FeedIdSet(token, feedId);
    }
    
    function setRedstoneFeedIds(address[] calldata tokens, bytes32[] calldata feedIds) external onlyOwner {
        if (tokens.length != feedIds.length) revert LengthMismatch();
        for (uint256 i = 0; i < tokens.length; i++) {
            redstoneFeedIds[tokens[i]] = feedIds[i];
            emit FeedIdSet(tokens[i], feedIds[i]);
        }
    }

    function setMaxSlippage(uint32 _maxSlippagePpm) external onlyOwner {
        if (_maxSlippagePpm > 100_000) revert MaxSlippageTooHigh();
        maxSlippagePpm = _maxSlippagePpm;
        emit MaxSlippageSet(_maxSlippagePpm);
    }
    
    function setMaxPriceStaleness(uint32 _seconds) external onlyOwner {
        maxPriceStaleness = _seconds;
        emit MaxPriceStalenessSet(_seconds);
    }
    
    function setPairOraclePreference(address tokenA, address tokenB, bool preferTWAP) external onlyOwner {
        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        bytes32 pairKey = keccak256(abi.encodePacked(token0, token1));
        pairPrefersTWAP[pairKey] = preferTWAP;
        emit PairOraclePreferenceSet(token0, token1, preferTWAP);
    }
    
    // ============ CONTEXT SETTERS ============
    
    function setPriceContext(address tokenIn, address tokenOut) external onlyRouter {
        pendingTokenIn = tokenIn;
        pendingTokenOut = tokenOut;
        pendingSkipValidation = false;
    }
    
    function setSwapValidationContext(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 maxSlippageOverride,
        bool isStopLoss
    ) external onlyRouter {
        pendingTokenIn = tokenIn;
        pendingTokenOut = tokenOut;
        pendingAmountIn = amountIn;
        pendingAmountOut = amountOut;
        pendingMaxSlippageOverride = maxSlippageOverride;
        pendingIsStopLoss = isStopLoss;
        pendingSkipValidation = false;
    }
    
    /// @notice Set context to skip all validation (for trusted keeper)
    function setSkipValidationContext() external onlyRouter {
        pendingSkipValidation = true;
    }
    
    // ============ ORACLE SELECTION ============
    
    function _getPairKey(address tokenIn, address tokenOut) internal pure returns (bytes32) {
        (address token0, address token1) = tokenIn < tokenOut ? (tokenIn, tokenOut) : (tokenOut, tokenIn);
        return keccak256(abi.encodePacked(token0, token1));
    }
    
    function _hasRedstoneFeed(address tokenIn, address tokenOut) internal view returns (bool) {
        return redstoneFeedIds[tokenIn] != bytes32(0) && redstoneFeedIds[tokenOut] != bytes32(0);
    }
    
    function _hasTWAPOracle(address tokenIn, address tokenOut) internal view returns (bool) {
        if (address(twapOracle) == address(0)) return false;
        try twapOracle.isTWAPAvailable(tokenIn, tokenOut) returns (bool available) {
            return available;
        } catch {
            return false;
        }
    }
    
    function _selectOracle(address tokenIn, address tokenOut) internal view returns (bool useRedstone, bool useTWAP) {
        bool hasRedstone = _hasRedstoneFeed(tokenIn, tokenOut);
        bool hasTWAP = _hasTWAPOracle(tokenIn, tokenOut);
        
        if (!hasRedstone && !hasTWAP) {
            return (false, false); // No oracle available
        }
        
        bytes32 pairKey = _getPairKey(tokenIn, tokenOut);
        bool prefersTWAP = pairPrefersTWAP[pairKey];
        
        if (prefersTWAP) {
            if (hasTWAP) return (false, true);
            if (hasRedstone) return (true, false);
        } else {
            if (hasRedstone) return (true, false);
            if (hasTWAP) return (false, true);
        }
        
        return (false, false);
    }
    
    // ============ PRICE FUNCTIONS ============

    /// @return price tokenOut per 1 tokenIn (smallest units); 0 if no path.
    function _resolvePrice(address tokenIn, address tokenOut)
        internal
        view
        returns (uint256 price, bool direct, address intermediate)
    {
        (bool useRedstone, bool useTWAP) = _selectOracle(tokenIn, tokenOut);

        if (useRedstone) {
            return (_getRedstonePriceInternal(tokenIn, tokenOut), true, address(0));
        }
        if (useTWAP) {
            return (twapOracle.getTWAPPrice(tokenIn, tokenOut), true, address(0));
        }
        if (address(oracleComposer) != address(0)) {
            (price, intermediate) = oracleComposer.getDerivedPrice(tokenIn, tokenOut);
            if (price > 0) return (price, false, intermediate);
        }
        return (0, false, address(0));
    }

    function getRedstonePrice() external view returns (uint256 price) {
        (price, , ) = _resolvePrice(pendingTokenIn, pendingTokenOut);
        if (price == 0) revert NoOracleAvailable();
    }
    
    function _getRedstonePriceInternal(address tokenIn, address tokenOut) internal view returns (uint256 price) {
        bytes32 feedIn = redstoneFeedIds[tokenIn];
        bytes32 feedOut = redstoneFeedIds[tokenOut];

        if (feedIn == bytes32(0)) revert FeedNotSet();
        if (feedOut == bytes32(0)) revert FeedNotSet();

        bytes32[] memory feedIds = new bytes32[](2);
        feedIds[0] = feedIn;
        feedIds[1] = feedOut;

        (uint256[] memory values, uint256 timestamp) = getOracleNumericValuesAndTimestampFromTxMsg(feedIds);

        // RedStone timestamps are in milliseconds
        if (block.timestamp > (timestamp / 1000) + maxPriceStaleness) revert PriceStale();

        uint256 priceIn = values[0];
        uint256 priceOut = values[1];

        if (priceIn == 0 || priceOut == 0) revert InvalidPrice();

        uint8 decimalsOut = IERC20Metadata(tokenOut).decimals();

        price = FullMath.mulDiv(priceIn, 10 ** decimalsOut, priceOut);
    }
    
    function validateSwapOutput() external view {
        if (pendingSkipValidation) {
            return;
        }

        address tokenIn = pendingTokenIn;
        address tokenOut = pendingTokenOut;
        uint256 amountIn = pendingAmountIn;
        uint256 amountOut = pendingAmountOut;
        uint256 maxSlippageOverride = pendingMaxSlippageOverride;
        bool isStopLoss = pendingIsStopLoss;

        uint256 maxSlippage = maxSlippageOverride > 0 ? maxSlippageOverride : maxSlippagePpm;
        if (isStopLoss) maxSlippage = maxSlippage * 2;

        (bool useRedstone, bool useTWAP) = _selectOracle(tokenIn, tokenOut);

        if (useTWAP) {
            twapOracle.validateSwapOutput(tokenIn, tokenOut, amountIn, amountOut, maxSlippage);
            return;
        }
        if (useRedstone) {
            _validateWithRedstone(tokenIn, tokenOut, amountIn, amountOut, maxSlippage);
            return;
        }

        if (address(oracleComposer) != address(0)) {
            (uint256 derivedPrice, ) = oracleComposer.getDerivedPrice(tokenIn, tokenOut);
            if (derivedPrice > 0) {
                // two-hop noise compounds; widen the tolerance
                uint32 bonus = oracleComposer.derivedPriceSlippagePpmBonus();
                uint256 effectiveSlippage = maxSlippage + bonus;
                if (effectiveSlippage > PPM_DENOMINATOR) effectiveSlippage = PPM_DENOMINATOR;

                uint256 unitIn = 10 ** IERC20Metadata(tokenIn).decimals();
                uint256 expectedOut = FullMath.mulDiv(amountIn, derivedPrice, unitIn);
                uint256 minAcceptable = FullMath.mulDiv(expectedOut, PPM_DENOMINATOR - effectiveSlippage, PPM_DENOMINATOR);
                if (amountOut < minAcceptable) revert SlippageTooHigh();
                return;
            }
        }

        // no oracle path: fail open (V1 policy); front door gated by indexer preflight
        return;
    }
    
    function _validateWithRedstone(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 maxSlippage
    ) internal view {
        bytes32 feedIn = redstoneFeedIds[tokenIn];
        bytes32 feedOut = redstoneFeedIds[tokenOut];

        bytes32[] memory feedIds = new bytes32[](2);
        feedIds[0] = feedIn;
        feedIds[1] = feedOut;

        (uint256[] memory values, uint256 timestamp) = getOracleNumericValuesAndTimestampFromTxMsg(feedIds);

        // RedStone timestamps are in milliseconds
        if (block.timestamp > (timestamp / 1000) + maxPriceStaleness) revert PriceStale();

        uint256 priceIn = values[0];
        uint256 priceOut = values[1];

        if (priceIn == 0 || priceOut == 0) revert InvalidPrice();

        uint8 decimalsIn = IERC20Metadata(tokenIn).decimals();
        uint8 decimalsOut = IERC20Metadata(tokenOut).decimals();
        
        uint256 expectedOut;
        if (decimalsOut >= decimalsIn) {
            uint256 decimalAdjustment = 10 ** (decimalsOut - decimalsIn);
            expectedOut = FullMath.mulDiv(
                amountIn * decimalAdjustment,
                priceIn,
                priceOut
            );
        } else {
            uint256 decimalAdjustment = 10 ** (decimalsIn - decimalsOut);
            expectedOut = FullMath.mulDiv(
                amountIn,
                priceIn,
                priceOut * decimalAdjustment
            );
        }
        
        uint256 minAcceptable = FullMath.mulDiv(expectedOut, PPM_DENOMINATOR - maxSlippage, PPM_DENOMINATOR);
        
        if (amountOut < minAcceptable) revert SlippageTooHigh();
    }
    
    // ============ VIEW HELPERS ============
    
    /// @notice Check which oracle will be used for a pair
    function getOracleForPair(address tokenIn, address tokenOut) external view returns (
        bool hasRedstone,
        bool hasTWAP,
        bool willUseRedstone,
        bool willUseTWAP
    ) {
        hasRedstone = _hasRedstoneFeed(tokenIn, tokenOut);
        hasTWAP = _hasTWAPOracle(tokenIn, tokenOut);
        (willUseRedstone, willUseTWAP) = _selectOracle(tokenIn, tokenOut);
    }
    
    function getTokenUsdPrice() external view returns (uint256) {
        address token = pendingTokenIn;
        bytes32 feedId = redstoneFeedIds[token];
        if (feedId == bytes32(0)) revert FeedNotSet();

        bytes32[] memory feedIds = new bytes32[](1);
        feedIds[0] = feedId;

        (uint256[] memory values, uint256 timestamp) = getOracleNumericValuesAndTimestampFromTxMsg(feedIds);

        // RedStone timestamps are in milliseconds
        if (block.timestamp > (timestamp / 1000) + maxPriceStaleness) revert PriceStale();

        return values[0];
    }
    
    function checkTriggerPrice(uint256 triggerPrice) external view returns (bool triggered) {
        if (triggerPrice == 0) return true;

        address tokenIn = pendingTokenIn;
        address tokenOut = pendingTokenOut;
        bool isStopLoss = pendingIsStopLoss;

        (uint256 currentPrice, , ) = _resolvePrice(tokenIn, tokenOut);

        // no oracle: fail open (V1 policy); indexer preflight is the front door
        if (currentPrice == 0) return true;

        triggered = isStopLoss ? currentPrice <= triggerPrice : currentPrice >= triggerPrice;
    }

    // ============ VIEW HELPER FOR ORACLE COMPOSITION ============

    /// @notice 0=none, 1=Redstone direct, 2=TWAP direct, 3=composed.
    function getOracleSource(address tokenIn, address tokenOut)
        external
        view
        returns (uint8 source, address intermediate)
    {
        (bool useRedstone, bool useTWAP) = _selectOracle(tokenIn, tokenOut);
        if (useRedstone) return (1, address(0));
        if (useTWAP) return (2, address(0));
        if (address(oracleComposer) != address(0)) {
            (uint256 p, address inter) = oracleComposer.getDerivedPrice(tokenIn, tokenOut);
            if (p > 0) return (3, inter);
        }
        return (0, address(0));
    }
}