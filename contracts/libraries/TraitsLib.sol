// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title MakerTraits
/// @notice Order parameters packed in one uint256; bit layout defined by the constants below.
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
    uint256 private constant FLAG_STRICT_TRIGGER_FLOOR = 1 << 233;

    /* ========== GETTERS ========== */

    function nonce(MakerTraits self) internal pure returns (uint256) {
        return (MakerTraits.unwrap(self) >> NONCE_OFFSET) & NONCE_MASK;
    }

    function deadline(MakerTraits self) internal pure returns (uint256) {
        return (MakerTraits.unwrap(self) >> DEADLINE_OFFSET) & DEADLINE_MASK;
    }

    function maxSlippagePpm(MakerTraits self) internal pure returns (uint256) {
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

    /// @notice Unwrap WETH proceeds to native ETH; only meaningful when tokenOut == WETH.
    function unwrapWeth(MakerTraits self) internal pure returns (bool) {
        return MakerTraits.unwrap(self) & FLAG_UNWRAP_WETH != 0;
    }

    /// @notice Stop-LIMIT: signed floor binds even on oracle fills; no-op for non-stops.
    function strictTriggerFloor(MakerTraits self) internal pure returns (bool) {
        return MakerTraits.unwrap(self) & FLAG_STRICT_TRIGGER_FLOOR != 0;
    }

    /* ========== VALIDATION ========== */

    function isExpired(MakerTraits self) internal view returns (bool) {
        uint256 deadlineValue = self.deadline();
        return deadlineValue != 0 && block.timestamp > deadlineValue;
    }

    function validate(MakerTraits self) internal pure {
        if (self.useBitInvalidator() && self.allowMultipleFills()) revert InvalidTraitsCombination();
        if (self.isTrailing() && !self.useBitInvalidator()) revert InvalidTraitsCombination();
        if ((self.isStopLoss() || self.isTrailing()) && self.maxSlippagePpm() > 500_000) revert InvalidTraitsCombination();
    }

    /* ========== BUILDER FUNCTIONS ========== */

    function buildLimitOrder(
        uint256 _nonce,
        uint256 _deadline,
        uint256 _maxSlippagePpm,
        bool _isStopLoss,
        bool _trustKeeper
    ) internal pure returns (MakerTraits) {
        uint256 packed = (_nonce & NONCE_MASK) << NONCE_OFFSET
            | (_deadline & DEADLINE_MASK) << DEADLINE_OFFSET
            | (_maxSlippagePpm & MAX_SLIPPAGE_MASK) << MAX_SLIPPAGE_OFFSET
            | FLAG_USE_BIT_INVALIDATOR;
        
        if (_isStopLoss) {
            packed |= FLAG_IS_STOP_LOSS;
        }
        
        if (_trustKeeper) {
            packed |= FLAG_TRUST_KEEPER;
        }

        return MakerTraits.wrap(packed);
    }

    function buildLimitOrder(
        uint256 _nonce,
        uint256 _deadline,
        uint256 _maxSlippagePpm,
        bool _isStopLoss,
        bool _trustKeeper,
        bool _strictTriggerFloor
    ) internal pure returns (MakerTraits) {
        uint256 packed = MakerTraits.unwrap(
            buildLimitOrder(_nonce, _deadline, _maxSlippagePpm, _isStopLoss, _trustKeeper)
        );

        if (_strictTriggerFloor) {
            packed |= FLAG_STRICT_TRIGGER_FLOOR;
        }

        return MakerTraits.wrap(packed);
    }

    function buildDCAOrder(
        uint256 _nonce,
        uint256 _deadline,
        uint256 _maxSlippagePpm,
        bool _trustKeeper
    ) internal pure returns (MakerTraits) {
        uint256 packed = (_nonce & NONCE_MASK) << NONCE_OFFSET
            | (_deadline & DEADLINE_MASK) << DEADLINE_OFFSET
            | (_maxSlippagePpm & MAX_SLIPPAGE_MASK) << MAX_SLIPPAGE_OFFSET
            | FLAG_ALLOW_MULTIPLE_FILLS;
        
        if (_trustKeeper) {
            packed |= FLAG_TRUST_KEEPER;
        }
        
        return MakerTraits.wrap(packed);
    }

    function buildTrailingStop(
        uint256 _nonce,
        uint256 _deadline,
        uint256 _maxSlippagePpm,
        bool _trustKeeper
    ) internal pure returns (MakerTraits) {
        uint256 packed = (_nonce & NONCE_MASK) << NONCE_OFFSET
            | (_deadline & DEADLINE_MASK) << DEADLINE_OFFSET
            | (_maxSlippagePpm & MAX_SLIPPAGE_MASK) << MAX_SLIPPAGE_OFFSET
            | FLAG_IS_TRAILING
            | FLAG_USE_BIT_INVALIDATOR;
        
        if (_trustKeeper) {
            packed |= FLAG_TRUST_KEEPER;
        }

        return MakerTraits.wrap(packed);
    }

    function buildTrailingStop(
        uint256 _nonce,
        uint256 _deadline,
        uint256 _maxSlippagePpm,
        bool _trustKeeper,
        bool _strictTriggerFloor
    ) internal pure returns (MakerTraits) {
        uint256 packed = MakerTraits.unwrap(
            buildTrailingStop(_nonce, _deadline, _maxSlippagePpm, _trustKeeper)
        );

        if (_strictTriggerFloor) {
            packed |= FLAG_STRICT_TRIGGER_FLOOR;
        }

        return MakerTraits.wrap(packed);
    }

    function buildOneClick(
        uint256 _nonce,
        uint256 _maxSlippagePpm,
        bool _trustKeeper
    ) internal pure returns (MakerTraits) {
        uint256 packed = (_nonce & NONCE_MASK) << NONCE_OFFSET
            | (_maxSlippagePpm & MAX_SLIPPAGE_MASK) << MAX_SLIPPAGE_OFFSET
            | FLAG_USE_BIT_INVALIDATOR;
        
        if (_trustKeeper) {
            packed |= FLAG_TRUST_KEEPER;
        }
        
        return MakerTraits.wrap(packed);
    }

    function buildCustom(
        uint256 _nonce,
        uint256 _deadline,
        uint256 _maxSlippagePpm,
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
            | (_maxSlippagePpm & MAX_SLIPPAGE_MASK) << MAX_SLIPPAGE_OFFSET;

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
