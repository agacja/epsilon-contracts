// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/**
 * @title MakerTraits
 * @notice Gas-optimized packed order parameters in a single uint256
 * @dev Bit layout (256 bits total):
 * 
 * Bits   0-39  (40 bits): nonce                  - Order nonce for cancellation
 * Bits  40-79  (40 bits): deadline               - Expiry timestamp (0 = no expiry)
 * Bits  80-119 (40 bits): maxSlippageBps         - Max slippage (0-10000 basis points)
 * Bits 120-223 (104 bits): Reserved
 * 
 * Bits 224-255 (32 bits): FLAGS
 *   Bit 224: useBitInvalidator        - Use bit invalidator vs remaining
 *   Bit 225: isStopLoss               - Is stop loss (vs take profit)
 *   Bit 226: isTrailing               - Is trailing stop order
 *   Bit 227: allowMultipleFills       - Allow multiple fills (DCA)
 *   Bit 228: trustKeeper              - Trust the keeper (skip TWAP check)
 *   Bit 229: takeFeesInTokenIn        - Take fees in input token (default: fees in output)
 *   Bit 230: surplusEnabled           - Enable surplus capture (positive slippage sharing)
 *   Bit 231: hasPostHook              - Order has a post-execution hook
 *   Bit 232: unwrapWeth               - Unwrap WETH output to native ETH before paying receiver
 *   Bits 233-255: Reserved for future use
 */

type MakerTraits is uint256;

library TraitsLib {
    using TraitsLib for MakerTraits;

    error InvalidTraitsCombination();

    /* ========== CONSTANTS ========== */
    
    uint256 private constant NONCE_MASK = 0xFFFFFFFFFF; // 40 bits
    uint256 private constant DEADLINE_MASK = 0xFFFFFFFFFF; // 40 bits
    uint256 private constant MAX_SLIPPAGE_MASK = 0xFFFFFFFFFF; // 40 bits
    
    uint256 private constant NONCE_OFFSET = 0;
    uint256 private constant DEADLINE_OFFSET = 40;
    uint256 private constant MAX_SLIPPAGE_OFFSET = 80;
    
    uint256 private constant FLAG_USE_BIT_INVALIDATOR = 1 << 224;
    uint256 private constant FLAG_IS_STOP_LOSS = 1 << 225;
    uint256 private constant FLAG_IS_TRAILING = 1 << 226;
    uint256 private constant FLAG_ALLOW_MULTIPLE_FILLS = 1 << 227;
    uint256 private constant FLAG_TRUST_KEEPER = 1 << 228;
    uint256 private constant FLAG_TAKE_FEES_IN_INPUT = 1 << 229;
    uint256 private constant FLAG_SURPLUS_ENABLED = 1 << 230;
    uint256 private constant FLAG_HAS_POST_HOOK = 1 << 231;
    uint256 private constant FLAG_UNWRAP_WETH = 1 << 232;

    /* ========== GETTERS ========== */

    function nonce(MakerTraits self) internal pure returns (uint256) {
        return (MakerTraits.unwrap(self) >> NONCE_OFFSET) & NONCE_MASK;
    }

    function deadline(MakerTraits self) internal pure returns (uint256) {
        return (MakerTraits.unwrap(self) >> DEADLINE_OFFSET) & DEADLINE_MASK;
    }

    function maxSlippageBps(MakerTraits self) internal pure returns (uint256) {
        return (MakerTraits.unwrap(self) >> MAX_SLIPPAGE_OFFSET) & MAX_SLIPPAGE_MASK;
    }

    /* ========== FLAG CHECKS ========== */

    function useBitInvalidator(MakerTraits self) internal pure returns (bool) {
        return MakerTraits.unwrap(self) & FLAG_USE_BIT_INVALIDATOR != 0;
    }

    function isStopLoss(MakerTraits self) internal pure returns (bool) {
        return MakerTraits.unwrap(self) & FLAG_IS_STOP_LOSS != 0;
    }

    function isTrailing(MakerTraits self) internal pure returns (bool) {
        return MakerTraits.unwrap(self) & FLAG_IS_TRAILING != 0;
    }

    function allowMultipleFills(MakerTraits self) internal pure returns (bool) {
        return MakerTraits.unwrap(self) & FLAG_ALLOW_MULTIPLE_FILLS != 0;
    }

    function trustKeeper(MakerTraits self) internal pure returns (bool) {
        return MakerTraits.unwrap(self) & FLAG_TRUST_KEEPER != 0;
    }

    function takeFeesInTokenIn(MakerTraits self) internal pure returns (bool) {
        return MakerTraits.unwrap(self) & FLAG_TAKE_FEES_IN_INPUT != 0;
    }

    function surplusEnabled(MakerTraits self) internal pure returns (bool) {
        return MakerTraits.unwrap(self) & FLAG_SURPLUS_ENABLED != 0;
    }

    function hasPostHook(MakerTraits self) internal pure returns (bool) {
        return MakerTraits.unwrap(self) & FLAG_HAS_POST_HOOK != 0;
    }

    /// @notice If set, the router unwraps WETH proceeds to native ETH before
    /// delivering to the receiver. Only meaningful when order.tokenOut == WETH.
    function unwrapWeth(MakerTraits self) internal pure returns (bool) {
        return MakerTraits.unwrap(self) & FLAG_UNWRAP_WETH != 0;
    }

    /* ========== VALIDATION ========== */

    function isExpired(MakerTraits self) internal view returns (bool) {
        uint256 deadlineValue = self.deadline();
        return deadlineValue != 0 && block.timestamp > deadlineValue;
    }

    function validate(MakerTraits self) internal pure {
        if (self.useBitInvalidator() && self.allowMultipleFills()) revert InvalidTraitsCombination();
        if (self.isTrailing() && !self.useBitInvalidator()) revert InvalidTraitsCombination();
        if (self.isStopLoss() && self.maxSlippageBps() > 5000) revert InvalidTraitsCombination();
    }

    /* ========== BUILDER FUNCTIONS ========== */

    /**
     * @notice Create traits for a regular limit order (take profit / stop loss)
     */
    function buildLimitOrder(
        uint256 _nonce,
        uint256 _deadline,
        uint256 _maxSlippageBps,
        bool _isStopLoss,
        bool _trustKeeper
    ) internal pure returns (MakerTraits) {
        uint256 packed = (_nonce & NONCE_MASK) << NONCE_OFFSET
            | (_deadline & DEADLINE_MASK) << DEADLINE_OFFSET
            | (_maxSlippageBps & MAX_SLIPPAGE_MASK) << MAX_SLIPPAGE_OFFSET
            | FLAG_USE_BIT_INVALIDATOR;
        
        if (_isStopLoss) {
            packed |= FLAG_IS_STOP_LOSS;
        }
        
        if (_trustKeeper) {
            packed |= FLAG_TRUST_KEEPER;
        }
        
        return MakerTraits.wrap(packed);
    }

    /**
     * @notice Create traits for a DCA order
     */
    function buildDCAOrder(
        uint256 _nonce,
        uint256 _deadline,
        uint256 _maxSlippageBps,
        bool _trustKeeper
    ) internal pure returns (MakerTraits) {
        uint256 packed = (_nonce & NONCE_MASK) << NONCE_OFFSET
            | (_deadline & DEADLINE_MASK) << DEADLINE_OFFSET
            | (_maxSlippageBps & MAX_SLIPPAGE_MASK) << MAX_SLIPPAGE_OFFSET
            | FLAG_ALLOW_MULTIPLE_FILLS;
        
        if (_trustKeeper) {
            packed |= FLAG_TRUST_KEEPER;
        }
        
        return MakerTraits.wrap(packed);
    }

    /**
     * @notice Create traits for a trailing stop order
     */
    function buildTrailingStop(
        uint256 _nonce,
        uint256 _deadline,
        uint256 _maxSlippageBps,
        bool _trustKeeper
    ) internal pure returns (MakerTraits) {
        uint256 packed = (_nonce & NONCE_MASK) << NONCE_OFFSET
            | (_deadline & DEADLINE_MASK) << DEADLINE_OFFSET
            | (_maxSlippageBps & MAX_SLIPPAGE_MASK) << MAX_SLIPPAGE_OFFSET
            | FLAG_IS_TRAILING
            | FLAG_USE_BIT_INVALIDATOR;
        
        if (_trustKeeper) {
            packed |= FLAG_TRUST_KEEPER;
        }
        
        return MakerTraits.wrap(packed);
    }

    /**
     * @notice Create traits for a one-click trade (immediate execution)
     */
    function buildOneClick(
        uint256 _nonce,
        uint256 _maxSlippageBps,
        bool _trustKeeper
    ) internal pure returns (MakerTraits) {
        uint256 packed = (_nonce & NONCE_MASK) << NONCE_OFFSET
            | (_maxSlippageBps & MAX_SLIPPAGE_MASK) << MAX_SLIPPAGE_OFFSET
            | FLAG_USE_BIT_INVALIDATOR;
        
        if (_trustKeeper) {
            packed |= FLAG_TRUST_KEEPER;
        }
        
        return MakerTraits.wrap(packed);
    }

    /**
     * @notice Create custom traits with full control
     */
    function buildCustom(
        uint256 _nonce,
        uint256 _deadline,
        uint256 _maxSlippageBps,
        bool _useBitInvalidator,
        bool _isStopLoss,
        bool _isTrailing,
        bool _allowMultipleFills,
        bool _trustKeeper,
        bool _takeFeesInTokenIn,
        bool _surplusEnabled,
        bool _hasPostHook,
        bool _unwrapWeth
    ) internal pure returns (MakerTraits) {
        uint256 packed = (_nonce & NONCE_MASK) << NONCE_OFFSET
            | (_deadline & DEADLINE_MASK) << DEADLINE_OFFSET
            | (_maxSlippageBps & MAX_SLIPPAGE_MASK) << MAX_SLIPPAGE_OFFSET;

        if (_useBitInvalidator) packed |= FLAG_USE_BIT_INVALIDATOR;
        if (_isStopLoss) packed |= FLAG_IS_STOP_LOSS;
        if (_isTrailing) packed |= FLAG_IS_TRAILING;
        if (_allowMultipleFills) packed |= FLAG_ALLOW_MULTIPLE_FILLS;
        if (_trustKeeper) packed |= FLAG_TRUST_KEEPER;
        if (_takeFeesInTokenIn) packed |= FLAG_TAKE_FEES_IN_INPUT;
        if (_surplusEnabled) packed |= FLAG_SURPLUS_ENABLED;
        if (_hasPostHook) packed |= FLAG_HAS_POST_HOOK;
        if (_unwrapWeth) packed |= FLAG_UNWRAP_WETH;

        return MakerTraits.wrap(packed);
    }

    /* ========== UNWRAP ========== */

    function unwrap(MakerTraits self) internal pure returns (uint256) {
        return MakerTraits.unwrap(self);
    }
}
