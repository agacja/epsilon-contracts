// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {FullMath} from "v3-core/libraries/FullMath.sol";
import {IERC20Metadata} from "openzeppelin-contracts/contracts/token/ERC20/extensions/IERC20Metadata.sol";

interface IEpsilonTWAPOracle {
    /// @dev Non-reverting variant. Returns 0 when the price is unavailable.
    function tryGetTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256 price);
}

/// @title EpsilonOracleComposer
/// @notice Derives a price for tokenIn ↔ tokenOut by composing two TWAP reads
///         through an intermediate token (e.g. WETH, USDC).
/// @dev intermediates are immutable slots set at deploy time.
///      Add a new intermediate by deploying a new composer + swapping it on the
///      verifier via setOracleComposer
///      Hot path is three `if` checks against immutable addresses; the immutable
///      reads cost zero gas (they're inlined into bytecode at deploy).
contract EpsilonOracleComposer is Ownable {

    uint256 private constant BPS_DENOMINATOR = 10000;

    /// @notice The TWAP oracle composer reads from. Owner-mutable so the
    ///         composer can follow a TWAP oracle migration without a full
    ///         composer redeploy.
    IEpsilonTWAPOracle public twapOracle;

    /// @notice Three intermediate slots. address(0) = unused slot.
    /// @dev Immutable for gas efficiency. The hot composition path reads these
    ///      directly from bytecode (zero SLOAD cost). To change the set of
    ///      intermediates, deploy a new composer.
    address public immutable intermediate0;
    address public immutable intermediate1;
    address public immutable intermediate2;

    /// @dev Decimals snapshot for each intermediate, also immutable. Avoids the
    ///      external IERC20Metadata.decimals() call on every fillOrder.
    uint8 private immutable _decimals0;
    uint8 private immutable _decimals1;
    uint8 private immutable _decimals2;

    /// @notice Per-pair pinned intermediate. When set, only this intermediate is
    ///         tried for the pair (skips iteration). Lets the owner lock specific
    ///         routes for high-value pairs even if it differs from the global
    ///         preference order.
    mapping(bytes32 => address) public pairIntermediateOverride;

    /// @notice Extra slippage tolerance applied when validating a composed
    ///         (multi-hop) price. Compensates for compound oracle error across
    ///         two hops. Read by the verifier; cap 5%.
    uint16 public derivedPriceSlippageBpsBonus = 50;

    // ---------------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------------
    event TWAPOracleSet(address indexed twapOracle);
    event PairIntermediateOverrideSet(address indexed token0, address indexed token1, address indexed intermediate);
    event DerivedPriceSlippageBonusSet(uint16 bps);

    // ---------------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------------
    error ZeroAddress();
    error InvalidSlippageBonus();
    error UnsupportedIntermediate();

    // ---------------------------------------------------------------------------
    // Constructor — pass intermediates positionally. Use address(0) for unused slots.
    // ---------------------------------------------------------------------------
    constructor(address _twapOracle, address _intermediate0, address _intermediate1, address _intermediate2) {
        _initializeOwner(msg.sender);
        if (_twapOracle == address(0)) revert ZeroAddress();
        twapOracle = IEpsilonTWAPOracle(_twapOracle);
        emit TWAPOracleSet(_twapOracle);

        intermediate0 = _intermediate0;
        intermediate1 = _intermediate1;
        intermediate2 = _intermediate2;

        // Snapshot decimals at deploy. Slot 0 means "unused" (kept consistent
        // with intermediate0 == address(0)).
        _decimals0 = _intermediate0 == address(0) ? 0 : IERC20Metadata(_intermediate0).decimals();
        _decimals1 = _intermediate1 == address(0) ? 0 : IERC20Metadata(_intermediate1).decimals();
        _decimals2 = _intermediate2 == address(0) ? 0 : IERC20Metadata(_intermediate2).decimals();
    }

    // ============================================================================
    // OWNER MANAGEMENT
    // ============================================================================

    function setTWAPOracle(address _twapOracle) external onlyOwner {
        if (_twapOracle == address(0)) revert ZeroAddress();
        twapOracle = IEpsilonTWAPOracle(_twapOracle);
        emit TWAPOracleSet(_twapOracle);
    }

    function setPairIntermediateOverride(address tokenA, address tokenB, address intermediate) external onlyOwner {
        // Pinned intermediate must be one of the immutable slots so the cached
        // decimals stay correct on the hot path. Setting address(0) clears the override.
        if (intermediate != address(0) &&
            intermediate != intermediate0 &&
            intermediate != intermediate1 &&
            intermediate != intermediate2) {
            revert UnsupportedIntermediate();
        }
        (address t0, address t1) = _sortTokens(tokenA, tokenB);
        bytes32 key = keccak256(abi.encodePacked(t0, t1));
        pairIntermediateOverride[key] = intermediate;
        emit PairIntermediateOverrideSet(t0, t1, intermediate);
    }

    function setDerivedPriceSlippageBonus(uint16 bps) external onlyOwner {
        if (bps > 500) revert InvalidSlippageBonus(); // cap at 5%
        derivedPriceSlippageBpsBonus = bps;
        emit DerivedPriceSlippageBonusSet(bps);
    }

    // ============================================================================
    // CORE — derived price discovery
    // ============================================================================

    /// @notice Compute a derived price for tokenIn → tokenOut via an intermediate.
    /// @return price tokenOut per 1 tokenIn (in tokenOut's smallest unit).
    ///         Returns 0 if no composition path is available.
    /// @return intermediate The intermediate token used. address(0) if no path.
    function getDerivedPrice(address tokenIn, address tokenOut)
        external
        view
        returns (uint256 price, address intermediate)
    {
        if (tokenIn == tokenOut) return (0, address(0));

        // Per-pair pinned override: try only this intermediate.
        (address t0, address t1) = _sortTokens(tokenIn, tokenOut);
        address pinned = pairIntermediateOverride[keccak256(abi.encodePacked(t0, t1))];
        if (pinned != address(0)) {
            if (pinned == tokenIn || pinned == tokenOut) return (0, address(0));
            uint8 d = _decimalsFor(pinned);
            uint256 p = _compose(tokenIn, pinned, tokenOut, d);
            return p > 0 ? (p, pinned) : (uint256(0), address(0));
        }

        // Try each immutable slot in order. Immutable reads cost no SLOAD.
        if (intermediate0 != address(0) && intermediate0 != tokenIn && intermediate0 != tokenOut) {
            uint256 p = _compose(tokenIn, intermediate0, tokenOut, _decimals0);
            if (p > 0) return (p, intermediate0);
        }
        if (intermediate1 != address(0) && intermediate1 != tokenIn && intermediate1 != tokenOut) {
            uint256 p = _compose(tokenIn, intermediate1, tokenOut, _decimals1);
            if (p > 0) return (p, intermediate1);
        }
        if (intermediate2 != address(0) && intermediate2 != tokenIn && intermediate2 != tokenOut) {
            uint256 p = _compose(tokenIn, intermediate2, tokenOut, _decimals2);
            if (p > 0) return (p, intermediate2);
        }
        return (0, address(0));
    }

    /// @notice Inspector for which intermediate would be chosen, without
    ///         actually computing the price. Used by off-chain tooling.
    function preferredIntermediate(address tokenIn, address tokenOut) external view returns (address) {
        ( , address inter) = this.getDerivedPrice(tokenIn, tokenOut);
        return inter;
    }

    // ============================================================================
    // INTERNAL
    // ============================================================================

    /// @dev Single hop attempt. Two non-reverting TWAP reads + a multiplication.
    ///      Total cost: 2 STATICCALLs + math. ~25-40K gas per attempt depending
    ///      on whether the TWAP oracle hits its observe() cache.
    function _compose(address tokenIn, address intermediate, address tokenOut, uint8 interDecimals)
        internal
        view
        returns (uint256)
    {
        IEpsilonTWAPOracle oracle = twapOracle;

        uint256 pAtoMid = oracle.tryGetTWAPPrice(tokenIn, intermediate);
        if (pAtoMid == 0) return 0;

        uint256 pMidToB = oracle.tryGetTWAPPrice(intermediate, tokenOut);
        if (pMidToB == 0) return 0;

        // Composition: (intermediate per 1 tokenIn) × (tokenOut per 1 intermediate)
        //             ÷ unit(intermediate) = tokenOut per 1 tokenIn
        return FullMath.mulDiv(pAtoMid, pMidToB, 10 ** interDecimals);
    }

    /// @dev Cached decimals lookup for one of the three immutable slots.
    ///      Only called on the pinned-override path so it doesn't need to be
    ///      maximally fast. Reverts implicitly with UnsupportedIntermediate
    ///      semantics: returns 0 if the address isn't a registered slot, which
    ///      makes `_compose` return 0 (no path).
    function _decimalsFor(address inter) internal view returns (uint8) {
        if (inter == intermediate0) return _decimals0;
        if (inter == intermediate1) return _decimals1;
        if (inter == intermediate2) return _decimals2;
        return 0;
    }

    function _sortTokens(address a, address b) internal pure returns (address, address) {
        return a < b ? (a, b) : (b, a);
    }
}
