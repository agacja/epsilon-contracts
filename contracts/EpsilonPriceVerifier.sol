// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable} from "solady/auth/Ownable.sol";
import {PrimaryProdDataServiceConsumerBase} from "redstone-oracles-monorepo/packages/evm-connector/contracts/data-services/PrimaryProdDataServiceConsumerBase.sol";
import {FullMath} from "v3-core/libraries/FullMath.sol";
import {IERC20Metadata} from "openzeppelin-contracts/contracts/token/ERC20/extensions/IERC20Metadata.sol";

interface IEpsilonTWAPOracle {
    function isTWAPAvailable(address tokenIn, address tokenOut) external view returns (bool);
    function getTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256);
    function validateSwapOutput(address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut, uint256 maxSlippageBps) external view;
    function validateSpotVsTWAP(address tokenIn, address tokenOut) external view;
}

contract EpsilonPriceVerifier is PrimaryProdDataServiceConsumerBase, Ownable {
    
    uint256 private constant BPS_DENOMINATOR = 10000;
    
    address public router;
    
    /// @notice TWAP oracle for fallback
    IEpsilonTWAPOracle public twapOracle;
    
    /// @notice Redstone feed IDs per token
    mapping(address => bytes32) public redstoneFeedIds;
    
    /// @notice Oracle preference per pair (true = prefer TWAP, false = prefer Redstone)
    mapping(bytes32 => bool) public pairPrefersTWAP;
    
    // Default settings
    uint16 public maxSlippageBps = 300;
    uint32 public maxPriceStaleness = 120;
    
    // Pending validation context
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
    event FeedIdSet(address indexed token, bytes32 feedId);
    event MaxSlippageSet(uint16 bps);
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

    function setMaxSlippage(uint16 _maxSlippageBps) external onlyOwner {
        if (_maxSlippageBps > 1000) revert MaxSlippageTooHigh();
        maxSlippageBps = _maxSlippageBps;
        emit MaxSlippageSet(_maxSlippageBps);
    }
    
    function setMaxPriceStaleness(uint32 _seconds) external onlyOwner {
        maxPriceStaleness = _seconds;
        emit MaxPriceStalenessSet(_seconds);
    }
    
    /// @notice Set oracle preference for a specific pair
    /// @param tokenA First token
    /// @param tokenB Second token  
    /// @param preferTWAP True to prefer TWAP, false to prefer Redstone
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
    
    /// @notice Determine which oracle to use for a pair
    /// @return useRedstone True if should use Redstone
    /// @return useTWAP True if should use TWAP
    function _selectOracle(address tokenIn, address tokenOut) internal view returns (bool useRedstone, bool useTWAP) {
        bool hasRedstone = _hasRedstoneFeed(tokenIn, tokenOut);
        bool hasTWAP = _hasTWAPOracle(tokenIn, tokenOut);
        
        if (!hasRedstone && !hasTWAP) {
            return (false, false); // No oracle available
        }
        
        bytes32 pairKey = _getPairKey(tokenIn, tokenOut);
        bool prefersTWAP = pairPrefersTWAP[pairKey];
        
        if (prefersTWAP) {
            // Prefer TWAP, fallback to Redstone
            if (hasTWAP) return (false, true);
            if (hasRedstone) return (true, false);
        } else {
            // Prefer Redstone, fallback to TWAP
            if (hasRedstone) return (true, false);
            if (hasTWAP) return (false, true);
        }
        
        return (false, false);
    }
    
    // ============ PRICE FUNCTIONS ============

    function getRedstonePrice() external view returns (uint256 price) {
        address tokenIn = pendingTokenIn;
        address tokenOut = pendingTokenOut;
        
        (bool useRedstone, bool useTWAP) = _selectOracle(tokenIn, tokenOut);
        
        if (useRedstone) {
            return _getRedstonePriceInternal(tokenIn, tokenOut);
        } else if (useTWAP) {
            return twapOracle.getTWAPPrice(tokenIn, tokenOut);
        } else {
            revert NoOracleAvailable();
        }
    }
    
    function _getRedstonePriceInternal(address tokenIn, address tokenOut) internal view returns (uint256 price) {
        bytes32 feedIn = redstoneFeedIds[tokenIn];
        bytes32 feedOut = redstoneFeedIds[tokenOut];

        if (feedIn == bytes32(0)) revert FeedNotSet();
        if (feedOut == bytes32(0)) revert FeedNotSet();

        // Get both prices with timestamps in single call for gas efficiency
        bytes32[] memory feedIds = new bytes32[](2);
        feedIds[0] = feedIn;
        feedIds[1] = feedOut;

        (uint256[] memory values, uint256 timestamp) = getOracleNumericValuesAndTimestampFromTxMsg(feedIds);

        // Validate price freshness (Redstone timestamps are in milliseconds)
        if (block.timestamp > (timestamp / 1000) + maxPriceStaleness) revert PriceStale();

        uint256 priceIn = values[0];
        uint256 priceOut = values[1];

        if (priceIn == 0 || priceOut == 0) revert InvalidPrice();

        uint8 decimalsOut = IERC20Metadata(tokenOut).decimals();

        price = FullMath.mulDiv(priceIn, 10 ** decimalsOut, priceOut);
    }
    
    function validateSwapOutput() external view {
        // Full bypass for trusted keeper
        if (pendingSkipValidation) {
            return;
        }
        
        address tokenIn = pendingTokenIn;
        address tokenOut = pendingTokenOut;
        uint256 amountIn = pendingAmountIn;
        uint256 amountOut = pendingAmountOut;
        uint256 maxSlippageOverride = pendingMaxSlippageOverride;
        bool isStopLoss = pendingIsStopLoss;
        
        (bool useRedstone, bool useTWAP) = _selectOracle(tokenIn, tokenOut);
        
        // No oracle configured - skip validation
        if (!useRedstone && !useTWAP) {
            return;
        }
        
        uint256 maxSlippage = maxSlippageOverride > 0 ? maxSlippageOverride : maxSlippageBps;
        if (isStopLoss) maxSlippage = maxSlippage * 2;
        
        if (useTWAP) {
            // Use TWAP oracle for validation
            twapOracle.validateSwapOutput(tokenIn, tokenOut, amountIn, amountOut, maxSlippage);
        } else {
            // Use Redstone for validation
            _validateWithRedstone(tokenIn, tokenOut, amountIn, amountOut, maxSlippage);
        }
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

        // Get both prices with timestamps in single call
        bytes32[] memory feedIds = new bytes32[](2);
        feedIds[0] = feedIn;
        feedIds[1] = feedOut;

        (uint256[] memory values, uint256 timestamp) = getOracleNumericValuesAndTimestampFromTxMsg(feedIds);

        // Validate price freshness (Redstone timestamps are in milliseconds)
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
        
        uint256 minAcceptable = FullMath.mulDiv(expectedOut, BPS_DENOMINATOR - maxSlippage, BPS_DENOMINATOR);
        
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

        // Get price with timestamp
        bytes32[] memory feedIds = new bytes32[](1);
        feedIds[0] = feedId;

        (uint256[] memory values, uint256 timestamp) = getOracleNumericValuesAndTimestampFromTxMsg(feedIds);

        // Validate price freshness (Redstone timestamps are in milliseconds)
        if (block.timestamp > (timestamp / 1000) + maxPriceStaleness) revert PriceStale();

        return values[0];
    }
    
    function checkTriggerPrice(uint256 triggerPrice) external view returns (bool triggered) {
        if (triggerPrice == 0) return true;
        
        address tokenIn = pendingTokenIn;
        address tokenOut = pendingTokenOut;
        bool isStopLoss = pendingIsStopLoss;
        
        (bool useRedstone, bool useTWAP) = _selectOracle(tokenIn, tokenOut);
        
        // No oracle - allow execution
        if (!useRedstone && !useTWAP) return true;
        
        uint256 currentPrice;
        if (useTWAP) {
            currentPrice = twapOracle.getTWAPPrice(tokenIn, tokenOut);
        } else {
            currentPrice = _getRedstonePriceInternal(tokenIn, tokenOut);
        }
        
        if (currentPrice == 0) return false;
        
        triggered = isStopLoss ? currentPrice <= triggerPrice : currentPrice >= triggerPrice;
    }
}