// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {FullMath} from "v3-core/libraries/FullMath.sol";
import {PriceLib} from "./libraries/PriceLib.sol";
import {IERC20Metadata} from "openzeppelin-contracts/contracts/token/ERC20/extensions/IERC20Metadata.sol";

interface IEpsilonTWAPOracle {
    /// @dev Non-reverting variant. Returns 0 when the price is unavailable.
    function tryGetTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256 price);
    function tryGetTWAPPriceWithPool(address tokenIn, address tokenOut) external view returns (uint256 price, address pool);
}

/// @title EpsilonOracleComposer
/// @notice Derives a pair price by composing two TWAP reads through an intermediate.
/// @dev Intermediates are immutable; changing the set means deploying a new composer.
contract EpsilonOracleComposer is Ownable {

    // PPM (1e6) denominator — matches EpsilonRouter (1 bps = 100 ppm).
    uint256 private constant PPM_DENOMINATOR = 1_000_000;

    uint256 private constant PROBE_GAS = 300_000;

    /// @notice Owner-mutable so the composer can follow a TWAP oracle migration.
    IEpsilonTWAPOracle public twapOracle;

    /// @notice Three intermediate slots. address(0) = unused slot.
    address public immutable intermediate0;
    address public immutable intermediate1;
    address public immutable intermediate2;

    /// @dev Decimals pinned at deploy; avoids external decimals() on the hot path.
    uint8 private immutable _decimals0;
    uint8 private immutable _decimals1;
    uint8 private immutable _decimals2;

    /// @notice Per-pair pinned intermediate; when set, only it is tried.
    mapping(bytes32 => address) public pairIntermediateOverride;

    /// @notice Extra slippage for composed prices (two-hop error compounds); cap 5%.
    uint32 public derivedPriceSlippagePpmBonus = 5_000; // 50 bps

    // Events
    event TWAPOracleSet(address indexed twapOracle);
    event PairIntermediateOverrideSet(address indexed token0, address indexed token1, address indexed intermediate);
    event DerivedPriceSlippageBonusSet(uint32 ppm);

    // Errors
    error ZeroAddress();
    error InvalidSlippageBonus();
    error UnsupportedIntermediate();
    error InvalidOracle();

    constructor(address _twapOracle, address _intermediate0, address _intermediate1, address _intermediate2) {
        _initializeOwner(msg.sender);
        if (_twapOracle == address(0)) revert ZeroAddress();
        twapOracle = IEpsilonTWAPOracle(_twapOracle);
        emit TWAPOracleSet(_twapOracle);

        intermediate0 = _intermediate0;
        intermediate1 = _intermediate1;
        intermediate2 = _intermediate2;

        _decimals0 = _intermediate0 == address(0) ? 0 : IERC20Metadata(_intermediate0).decimals();
        _decimals1 = _intermediate1 == address(0) ? 0 : IERC20Metadata(_intermediate1).decimals();
        _decimals2 = _intermediate2 == address(0) ? 0 : IERC20Metadata(_intermediate2).decimals();
    }

    // ============ OWNER MANAGEMENT ============

    function setTWAPOracle(address _twapOracle) external onlyOwner {
        if (_twapOracle == address(0)) revert ZeroAddress();
        if (!_answers(_twapOracle)) revert InvalidOracle();
        twapOracle = IEpsilonTWAPOracle(_twapOracle);
        emit TWAPOracleSet(_twapOracle);
    }

    /// @dev The new oracle needs code and a complete answer to a representative read.
    function _answers(address target) private view returns (bool ok) {
        if (target.code.length == 0) return false;
        bytes memory ret;
        (ok, ret) = target.staticcall{gas: PROBE_GAS}(abi.encodeCall(IEpsilonTWAPOracle.tryGetTWAPPrice, (address(1), address(2))));
        return ok && ret.length == 32;
    }

    function setPairIntermediateOverride(address tokenA, address tokenB, address intermediate) external onlyOwner {
        // must be an immutable slot so cached decimals stay correct; address(0) clears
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

    function setDerivedPriceSlippageBonus(uint32 ppm) external onlyOwner {
        if (ppm > 50_000) revert InvalidSlippageBonus(); // cap at 5%
        derivedPriceSlippagePpmBonus = ppm;
        emit DerivedPriceSlippageBonusSet(ppm);
    }

    // ============ CORE ============

    /// @notice Value of one whole tokenIn in tokenOut, 18 decimals (PriceLib); (0, address(0)) when no path.
    function getDerivedPrice(address tokenIn, address tokenOut)
        external
        view
        returns (uint256 price, address intermediate)
    {
        (price, intermediate,,) = _derive(tokenIn, tokenOut);
    }

    function _derive(address tokenIn, address tokenOut)
        internal view returns (uint256 price, address intermediate, uint256 first, uint256 second)
    {
        if (tokenIn == tokenOut) return (0, address(0), 0, 0);

        (address t0, address t1) = _sortTokens(tokenIn, tokenOut);
        address pinned = pairIntermediateOverride[keccak256(abi.encodePacked(t0, t1))];
        if (pinned != address(0)) {
            if (pinned == tokenIn || pinned == tokenOut) return (0, address(0), 0, 0);
            (price, first, second) = _compose(tokenIn, pinned, tokenOut);
            return (price, price > 0 ? pinned : address(0), first, second);
        }

        if (intermediate0 != address(0) && intermediate0 != tokenIn && intermediate0 != tokenOut) {
            (price, first, second) = _compose(tokenIn, intermediate0, tokenOut);
            if (price > 0) return (price, intermediate0, first, second);
        }
        if (intermediate1 != address(0) && intermediate1 != tokenIn && intermediate1 != tokenOut) {
            (price, first, second) = _compose(tokenIn, intermediate1, tokenOut);
            if (price > 0) return (price, intermediate1, first, second);
        }
        if (intermediate2 != address(0) && intermediate2 != tokenIn && intermediate2 != tokenOut) {
            (price, first, second) = _compose(tokenIn, intermediate2, tokenOut);
            if (price > 0) return (price, intermediate2, first, second);
        }
        return (0, address(0), 0, 0);
    }

    /// @notice getDerivedPrice plus `degraded`: no path priced, but a leg's pool exists and cannot be read now.
    function getDerivedPriceStatus(address tokenIn, address tokenOut)
        external
        view
        returns (uint256 price, address intermediate, bool degraded)
    {
        (price, intermediate) = this.getDerivedPrice(tokenIn, tokenOut);
        if (price != 0) return (price, intermediate, false);
        if (tokenIn == tokenOut) return (0, address(0), false);
        (address t0, address t1) = _sortTokens(tokenIn, tokenOut);
        address pinned = pairIntermediateOverride[keccak256(abi.encodePacked(t0, t1))];
        if (pinned != address(0)) {
            if (pinned == tokenIn || pinned == tokenOut) return (0, address(0), false);
            return (0, address(0), _legBroken(tokenIn, pinned, tokenOut));
        }
        address[3] memory mids = [intermediate0, intermediate1, intermediate2];
        for (uint256 i; i < 3; ++i) {
            address m = mids[i];
            if (m != address(0) && m != tokenIn && m != tokenOut && _legBroken(tokenIn, m, tokenOut)) return (0, address(0), true);
        }
    }

    /// @dev A route through `mid` that exists and gave no price: a leg whose pool exists but prices 0 right now
    ///      (configured-but-broken), or two legs that both price while their product rounds to zero (under
    ///      1e-18). Neither is an unpriced pair. Called only once the derived price came out 0.
    function _legBroken(address tokenIn, address mid, address tokenOut) internal view returns (bool) {
        (uint256 p1, address pool1) = twapOracle.tryGetTWAPPriceWithPool(tokenIn, mid);
        if (p1 == 0) return pool1 != address(0);
        (uint256 p2, address pool2) = twapOracle.tryGetTWAPPriceWithPool(mid, tokenOut);
        return p2 != 0 || pool2 != address(0);
    }

    /// @notice Off-chain inspector for the chosen intermediate.
    function preferredIntermediate(address tokenIn, address tokenOut) external view returns (address) {
        ( , address inter) = this.getDerivedPrice(tokenIn, tokenOut);
        return inter;
    }

    /// @notice Quote the actual input amount through the same path as getDerivedPrice.
    /// @dev The amount is carried through both legs, in the intermediate's base units between them, so each
    /// rounding goes the caller's way (up for a settlement floor) instead of being baked into one product.
    /// The intermediate identifies a priced path even when a dust amount rounds to zero.
    /// decIn and decOut are committed by the caller, as in the verifier's settlement entry points.
    function getDerivedQuote(address tokenIn, address tokenOut, uint256 amountIn, uint8 decIn, uint8 decOut, bool roundUp)
        external view returns (uint256 amountOut, address intermediate)
    {
        uint256 first;
        uint256 second;
        (, intermediate, first, second) = _derive(tokenIn, tokenOut);
        if (intermediate == address(0)) return (0, address(0));
        uint256 decMid = _decimalsFor(intermediate);
        uint256 amountMid = PriceLib.toAmount(amountIn, first, decIn, decMid, roundUp);
        amountOut = PriceLib.toAmount(amountMid, second, decMid, decOut, roundUp);
    }

    // ============ INTERNAL ============

    function _compose(address tokenIn, address intermediate, address tokenOut)
        internal
        view
        returns (uint256 price, uint256 first, uint256 second)
    {
        IEpsilonTWAPOracle oracle = twapOracle;
        first = oracle.tryGetTWAPPrice(tokenIn, intermediate);
        if (first == 0) return (0, 0, 0);
        second = oracle.tryGetTWAPPrice(intermediate, tokenOut);
        if (second == 0) return (0, 0, 0);

        // both legs are 18-decimal prices (PriceLib), so their product is one too: no token decimals involved
        price = FullMath.mulDiv(first, second, PriceLib.PRICE_UNIT);
    }

    /// @dev Decimals of a registered intermediate, pinned at deploy. An override can only name a registered one.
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
