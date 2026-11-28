// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EIP712} from "solady/utils/EIP712.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ReentrancyGuardTransient as ReentrancyGuard} from "solady/utils/ReentrancyGuardTransient.sol";
import {Ownable} from "solady/auth/Ownable.sol";
import {InvalidationLib} from "./libraries/InvalidationLib.sol";
import {RemainingInvalidatorLib, RemainingInvalidator} from "./libraries/RemainingInvalidatorLib.sol";
import {TraitsLib, MakerTraits} from "./libraries/TraitsLib.sol";
import {OracleLib} from "./libraries/OracleLib.sol";
import {Order} from "./OrderTypes.sol";
import {FullMath} from "v3-core/libraries/FullMath.sol";

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes memory signature) external view returns (bytes4 magicValue);
}

interface IWETH {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address) external view returns (uint256);
}

interface IPermit2 {
    struct TokenPermissions { address token; uint256 amount; }
    struct PermitTransferFrom { TokenPermissions permitted; uint256 nonce; uint256 deadline; }
    struct SignatureTransferDetails { address to; uint256 requestedAmount; }
    function permitTransferFrom(PermitTransferFrom calldata permit, SignatureTransferDetails calldata transferDetails, address owner, bytes calldata signature) external;
}

interface IERC20Metadata {
    function decimals() external view returns (uint8);
}

interface IPostExecutionHook {
    function postExecutionHook(bytes32 orderHash, address maker, address tokenIn, address tokenOut, uint256 amountIn, uint256 grossAmountOut, uint256 netAmountOut, uint256 surplusCaptured) external;
}

abstract contract EpsilonRouterBase is EIP712, ReentrancyGuard, Ownable {
    // ───────────────────────── Using-for ─────────────────────────

    using SafeTransferLib for address;
    using InvalidationLib for InvalidationLib.Data;
    using RemainingInvalidatorLib for RemainingInvalidator;
    using TraitsLib for MakerTraits;

    // ───────────────────────── Structs ─────────────────────────

    struct SwapRoutes {
        address[] targets;
        bytes[] callDatas;
        uint256[] amounts;
    }

    struct OrderData {
        uint256 slot1;
        uint256 slot2;
        uint128 totalAmountIn;
        uint32 flexibilityPpm;
        bool exists;
        bool shortCircuit;
        bool triggerReached;
    }

    struct DcaExecutionParams {
        uint128 intervalSeconds;
        uint128 totalExecutions;
        uint128 totalAmountIn;
        uint32 flexibilityPpm;
        bool shortCircuit;
        SwapRoutes routes;
    }

    struct TrailingExecutionParams {
        uint32 trailPpm;
        address designatedKeeper;
        SwapRoutes routes;
    }

    struct TrailingInitParams {
        uint32 trailPpm;
        address designatedKeeper;
    }

    // ──────────────────── Constants / immutables ────────────────────

    bytes32 internal constant ORDER_TYPEHASH = keccak256("Order(uint256 salt,address maker,address receiver,address tokenIn,address tokenOut,uint256 amountIn,uint256 triggerPrice,uint256 triggerAmountOut,uint256 makerTraits,address referrer,uint32 referralFeePpm)");
    uint256 internal constant PPM_DENOMINATOR = 1_000_000;
    uint256 internal constant MAX_EFFECTIVE_SLIPPAGE_PPM = 900_000;
    uint256 internal constant TRAIL_PPM_OFFSET = 128;
    uint256 internal constant TRAIL_PPM_MASK = 0xFFFFFF;
    uint256 internal constant TRAIL_INITIALIZED_BIT = 152;
    bytes4 internal constant ERC1271_MAGIC_VALUE = 0x1626ba7e;
    uint256 internal constant MAX_TOKEN_DECIMALS = 36;
    uint256 internal constant MIN_FULL_FILL_PPM = 980_000;
    /// @dev A scalar price under this has fewer than four significant digits; the stop trigger of a composed
    ///      pair then uses its amount-aware quote.
    uint256 internal constant COARSE_PRICE_BELOW = 1_000;
    /// @dev A scalar price under this truncates more than 1 ppm: surplus is then measured against the
    ///      amount-aware quote, or not taken when the pair has none.
    uint256 internal constant SURPLUS_SCALAR_MIN = 1_000_000;

    IPermit2 public immutable PERMIT2;
    IWETH public immutable WETH;

    // ──────────────────── State variables ────────────────────
    // NOTE: declaration order below is the storage layout — do not reorder.

    mapping(address => InvalidationLib.Data) internal _bitInvalidator;
    mapping(address => mapping(bytes32 => RemainingInvalidator)) internal _remainingInvalidator;
    mapping(bytes32 => OrderData) public orderData;
    mapping(bytes32 => address) internal _orderCreator;

    mapping(bytes32 => address) public designatedKeeper;

    address public feeCollector;

    uint32 public protocolFeePpm = 100_000;
    uint32 public maxKeeperFeePpm = 50_000;
    uint32 public maxReferralFeePpm = 10_000;
    uint32 public matchingFeePpm = 100_000;
    uint32 public triggerTolerancePpm = 3_000;
    uint32 public globalDefaultSlippagePpm = 30_000;
    address public priceVerifier;
    bool internal _paused;
    bool public globalSurplusEnabled;
    uint32 internal surplusSplitPpm = 500_000;

    address public manager;
    address[] public fallbackOracles;
    uint256 public minExecutionValue = 1e15;

    address public aggregationFeeCollector;

    uint32 public maxTotalFeePpm = 20_000;
    /// @dev swap() floor, in ppm, on the fee legs paid to aggregationFeeCollector; 0 = off. Packed with the
    ///      collector and the total cap, which swap() reads anyway.
    uint32 public minSwapFeePpm;
    uint32 public directSwapSurplusSplitPpm;

    mapping(address => bool) public allowedTargets;
    mapping(address => bool) public globalKeepers;
    mapping(address => bool) public trustedKeepers;
    mapping(address => bool) public authorizedMatchers;


    uint32 transient _currentKeeperFeePpm;
    address transient _currentKeeperRecipient;

    mapping(bytes32 => address) public orderPostHook;
    uint256 public postHookGasLimit = 500_000;
    mapping(bytes32 => uint32) internal pairDefaultSlippagePpm;
    /// @dev Stored as decimals+1; 0 = never observed.
    mapping(address => uint8) internal _decimalsPlus1;
    mapping(address => uint256) public minExecutionAmount;

    // ───────────────────────── Events ─────────────────────────

    event OrderRegistered(bytes32 indexed orderHash, address indexed maker);
    event FallbackOraclesSet(uint256 count);
    event PostHookGasLimitSet(uint256 gasLimit);
    event TriggerToleranceSet(uint32 ppm);
    event PairDefaultSlippageSet(address indexed tokenA, address indexed tokenB, uint32 ppm);
    event GlobalDefaultSlippageSet(uint32 ppm);
    event OrderFilled(
        bytes32 indexed orderHash,
        address indexed maker,
        address indexed keeper,
        uint256 amountIn,
        uint256 amountOut,
        uint256 remainingAmount
    );
    event OrderCancelled(bytes32 indexed orderHash);
    event BitInvalidatorUpdated(address indexed maker, uint256 slot, uint256 invalidator);
    event TrailingStopUpdated(bytes32 indexed orderHash, uint256 newMark);
    event EmergencyWithdrawal(address indexed token, address indexed to, uint256 amount);
    event Paused(address account);
    event Unpaused(address account);
    event PriceVerifierSet(address indexed verifier);
    event DesignatedKeeperSet(bytes32 indexed orderHash, address indexed keeper);
    event Swapped(address indexed user, address indexed tokenIn, address indexed tokenOut, uint256 amountIn, uint256 amountOut, address referrer, uint256 referralFee, uint256 aggregationFee, address feeToken);
    event SurplusCaptured(bytes32 indexed orderHash, address indexed token, uint256 surplusAmount, uint256 protocolShare, uint256 userShare);
    event PostHookExecuted(bytes32 indexed orderHash, address indexed hookAddress, bool success);
    event PostHookSet(bytes32 indexed orderHash, address indexed hookAddress);
    event GlobalSurplusToggled(bool enabled);
    event MatcherAuthorized(address indexed matcher, bool allowed);
    event ManagerSet(address indexed manager);
    event AggregationFeeCollectorSet(address indexed collector);
    event MaxTotalFeePpmSet(uint32 ppm);
    event MinExecutionAmountSet(address indexed token, uint256 amount);
    event MinSwapFeePpmSet(uint32 ppm);
    /// @dev For the setters without an event of their own. key is the setter's selector, left-aligned; subject the
    ///      address the value is set for (zero when there is none); a flag is 1 or 0.
    event ConfigUpdated(bytes32 indexed key, address indexed subject, uint256 value);

    // ───────────────────────── Errors ─────────────────────────

    error BadSignature();
    error OrderExpired();
    error OrderNotReady();
    error InvalidKeeper();
    error InvalidAmount();
    error InvalidParams();
    error NotInitialized();
    error LengthMismatch();
    error NotDcaOrder();
    error NotTrailingOrder();
    error InvalidTrailPercent();
    error DcaCompleted();
    error OrderCancelledOrFilled();
    error IntervalNotPassed();
    error NotTrailingStop();
    error PriceTooHigh();
    error TargetNotAllowed();
    error SwapFailed();
    error FeeTooHigh();
    error InvalidatedOrder();
    error ReferralFeeTooHigh();
    error ReentrancyDetected();
    error ZeroAddress();
    error ExecutionTooSmall();
    error DcaAmountMismatch();
    error SwapWithZeroAmount();
    error SameToken();
    error ContractPaused();
    error AlreadyRegistered();
    error NotDesignatedKeeper();
    error ETHTransferFailed();
    error OnlyWethReceiver();
    error InvalidMsgValue();
    error TrustedExecutionNotAllowed();
    error InsufficientOutput();
    error SurplusSplitTooHigh();
    error MatchAmountTooLarge();
    error StrictFloorUnmatchable();
    error NotAuthorizedMatcher();
    error NotOwnerOrManager();
    error EmptyRoutes();
    error RouteAmountMismatch();
    error TotalFeeTooHigh();
    error UnsupportedDecimals();
    error DecimalsNotObserved();
    error SwapFeeTooLow();
    error OrderTypeUnmatchable();
    error FloorRequired();
    error FullFillRequired();
    error PostHookGasTooLow();

    modifier onlyOwnerOrManager() {
        if (msg.sender != owner() && msg.sender != manager) revert NotOwnerOrManager();
        _;
    }

    modifier whenNotPaused() {
        if (_paused) revert ContractPaused();
        _;
    }

    constructor(address _feeCollector, address _permit2, address _priceVerifier, address _weth) {
        _initializeOwner(msg.sender);
        feeCollector = _feeCollector;
        PERMIT2 = IPermit2(_permit2);
        priceVerifier = _priceVerifier;
        WETH = IWETH(_weth);
    }

    receive() external payable {
        if (msg.sender != address(WETH)) revert OnlyWethReceiver();
    }

    /// @dev Base supports transient storage; Solady's default keeps the lock in a persistent slot off mainnet.
    function _useTransientReentrancyGuardOnlyOnMainnet() internal pure override returns (bool) {
        return false;
    }

    function _domainNameAndVersion() internal pure override returns (string memory name, string memory version) {
        name = "EpsilonRouter";
        version = "7";
    }

    function hashOrder(Order calldata order) public view returns (bytes32) {
        return _hashTypedData(keccak256(abi.encode(ORDER_TYPEHASH, order.salt, order.maker, order.receiver, order.tokenIn, order.tokenOut, order.amountIn, order.triggerPrice, order.triggerAmountOut, MakerTraits.unwrap(order.makerTraits), order.referrer, order.referralFeePpm)));
    }

    function _validateKeeper(bytes32 orderHash) internal view {
        address keeper = designatedKeeper[orderHash];

        if (keeper != address(0)) {
            if (msg.sender != keeper) revert NotDesignatedKeeper();
        } else {
            if (!globalKeepers[msg.sender]) revert InvalidKeeper();
        }
    }

    function _shouldSkipValidation(Order calldata order, bytes32 orderHash) internal view returns (bool) {
        if (!order.makerTraits.trustKeeper()) return false;

        address keeper = designatedKeeper[orderHash];
        return keeper != address(0) && msg.sender == keeper && trustedKeepers[msg.sender];
    }

    modifier onlyAuthorizedMatcher() {
        if (!authorizedMatchers[msg.sender]) revert NotAuthorizedMatcher();
        _;
    }

    function _checkMatcherStrictFloor(Order calldata order) internal pure {
        if (!order.makerTraits.strictTriggerFloor()) return;
        if (
            order.triggerAmountOut == 0
                || order.makerTraits.isStopLoss()
                || order.makerTraits.isTrailing()
        ) revert StrictFloorUnmatchable();
    }

    function _checkMatcherEligible(Order calldata order, bytes32 orderHash, address keeperRecipient, uint256 fillAmount)
        internal
        view
    {
        MakerTraits traits = order.makerTraits;
        // a matched leg pays the receiver in WETH and cannot unwrap it
        if (
            traits.isStopLoss() || traits.isTrailing() || traits.allowMultipleFills() || traits.hasPostHook()
                || (traits.unwrapWeth() && order.tokenOut == address(WETH))
        ) {
            revert OrderTypeUnmatchable();
        }
        address designated = designatedKeeper[orderHash];
        if (designated != address(0) && designated != keeperRecipient) revert NotDesignatedKeeper();
        // a bit-invalidator order is spent by any fill and the rest is forfeited: a pull may leave at most the 2% the keeper tolerated
        if (traits.useBitInvalidator() && fillAmount * PPM_DENOMINATOR < order.amountIn * MIN_FULL_FILL_PPM) {
            revert FullFillRequired();
        }
    }

    function _matcherDistribute(
        address token,
        address from,
        address to,
        uint256 amount,
        address referrer,
        uint32 referralFeePpm,
        address keeperRecipient
    ) internal returns (uint256 netAmount) {
        if (referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        token.safeTransferFrom(from, address(this), amount);
        uint256 pFee; uint256 kFee; uint256 rFee;
        uint32 kFeePpm = _currentKeeperFeePpm;
        uint32 rPpm = referrer == address(0) ? 0 : referralFeePpm;
        unchecked {
            kFee = (amount * kFeePpm) / PPM_DENOMINATOR;
            rFee = (amount * rPpm) / PPM_DENOMINATOR;
            pFee = ((kFee + rFee) * matchingFeePpm) / PPM_DENOMINATOR;
        }
        if (pFee > 0) token.safeTransfer(feeCollector, pFee);
        if (kFee > 0) token.safeTransfer(keeperRecipient, kFee);
        if (rFee > 0 && referrer != address(0)) token.safeTransfer(referrer, rFee);
        unchecked { netAmount = amount - pFee - kFee - rFee; }
        token.safeTransfer(to, netAmount);
    }

    function _verifySignature(address maker, bytes32 orderHash, bytes calldata signature) internal view {
        if (signature.length == 65) {
            bytes32 r; bytes32 s; uint8 v;
            assembly { r := calldataload(signature.offset) s := calldataload(add(signature.offset, 0x20)) v := byte(0, calldataload(add(signature.offset, 0x40))) }
            address signer = ECDSA.tryRecover(orderHash, v, r, s);
            if (signer == maker && signer != address(0)) return;
        }
        try IERC1271(maker).isValidSignature(orderHash, signature) returns (bytes4 magicValue) { if (magicValue == ERC1271_MAGIC_VALUE) return; } catch {}
        revert BadSignature();
    }

    function _registerBase(Order calldata order, address _keeper) internal returns (bytes32 orderHash) {
        if (msg.sender != order.maker) revert Unauthorized();
        _validateOrderParams(order);
        orderHash = hashOrder(order);
        if (orderData[orderHash].exists) revert AlreadyRegistered();
        orderData[orderHash].exists = true;
        _orderCreator[orderHash] = order.maker;
        if (_keeper != address(0)) { designatedKeeper[orderHash] = _keeper; emit DesignatedKeeperSet(orderHash, _keeper); }
        emit OrderRegistered(orderHash, order.maker);
    }

    function _decimalsOf(address token) internal view returns (uint256) {
        return IERC20Metadata(token).decimals();
    }

    function _decimalsCommitted(address token) internal view returns (uint256) {
        uint8 d = _decimalsPlus1[token];
        if (d == 0) revert DecimalsNotObserved();
        return uint256(d) - 1;
    }

    function _decimalsCached(address token) internal returns (uint256) {
        uint8 d = _decimalsPlus1[token];
        if (d != 0) return uint256(d) - 1;
        uint256 live = _decimalsOf(token);
        if (live > MAX_TOKEN_DECIMALS) revert UnsupportedDecimals();
        _decimalsPlus1[token] = uint8(live + 1);
        return live;
    }

    function _decimalsView(address token) internal view returns (uint256) {
        uint8 d = _decimalsPlus1[token];
        return d != 0 ? uint256(d) - 1 : _decimalsOf(token);
    }

    function _ceilDiv(uint256 a, uint256 b) internal pure returns (uint256) {
        return a == 0 ? 0 : (a - 1) / b + 1;
    }

    function _checkExecutionSize(address token, uint256 amountIn) internal {
        uint256 dec = _decimalsCached(token);
        if (!_meetsExecutionFloor(token, amountIn, dec)) revert ExecutionTooSmall();
    }

    function _meetsExecutionFloor(address token, uint256 amount, uint256 dec) internal view returns (bool) {
        uint256 floor = minExecutionAmount[token];
        if (floor != 0) return amount >= floor;

        uint256 normalizedAmount;
        if (dec <= 18) {
            normalizedAmount = amount * (10 ** (18 - dec));
        } else if (dec - 18 <= 77) {
            normalizedAmount = amount / (10 ** (dec - 18));
        }
        return normalizedAmount >= minExecutionValue;
    }

    function _checkMatcherFillSize(address token, uint256 fillAmount, uint256 remaining) internal view {
        uint256 dec = _decimalsCommitted(token);
        if (_meetsExecutionFloor(token, fillAmount, dec)) return;
        if (fillAmount == remaining) return; // completion fill
        if (!_meetsExecutionFloor(token, remaining, dec)) return; // dust remainder
        revert ExecutionTooSmall();
    }

    function _validateOrderParams(Order calldata order) internal {
        _checkExecutionSize(order.tokenIn, order.amountIn);
        if (order.referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        if (order.referralFeePpm > 0 && order.referrer == address(0)) revert ZeroAddress();
        if (order.maker == address(0) || order.tokenIn == address(0) || order.tokenOut == address(0)) revert ZeroAddress();
        if (order.tokenIn == order.tokenOut) revert SameToken();

        _decimalsCached(order.tokenOut);
        order.makerTraits.validate();
    }

    function _checkRemainingMakingAmount(Order calldata order, bytes32 orderHash) internal view returns (uint256) {
        uint256 rem = _remainingInvalidator[order.maker][orderHash].remaining(order.amountIn);
        return order.makerTraits.useBitInvalidator() ? order.amountIn : rem;
    }

    function _invalidateOrder(Order calldata order, bytes32 orderHash, uint256 remainingMakingAmount, uint256 makingAmount, address maker) internal {
        if (order.makerTraits.useBitInvalidator()) _bitInvalidator[maker].checkAndInvalidate(order.makerTraits.nonce());
        else _remainingInvalidator[maker][orderHash] = RemainingInvalidatorLib.remains(remainingMakingAmount, makingAmount);
    }

    function _pairKey(address tokenA, address tokenB) internal pure returns (bytes32) {
        (address lo, address hi) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        return keccak256(abi.encodePacked(lo, hi));
    }

    function _effectiveSlippage(Order calldata order) internal view returns (uint256) {
        uint256 ppm = _rawSlippage(order);
        return ppm > PPM_DENOMINATOR ? PPM_DENOMINATOR : ppm;
    }

    function _rawSlippage(Order calldata order) internal view returns (uint256) {
        uint256 makerPpm = order.makerTraits.maxSlippagePpm();
        if (makerPpm != 0) return makerPpm;
        uint32 pairPpm = pairDefaultSlippagePpm[_pairKey(order.tokenIn, order.tokenOut)];
        if (pairPpm != 0) return pairPpm;
        return globalDefaultSlippagePpm;
    }

    function _isOrderReady(Order calldata order, uint256 currentPrice) internal view returns (bool) {
        if (order.triggerPrice == 0) return true;
        uint256 band = FullMath.mulDiv(order.triggerPrice, triggerTolerancePpm, PPM_DENOMINATOR);
        if (order.makerTraits.isStopLoss()) {
            uint256 stopPrice = _stopReference(order, currentPrice);
            unchecked { return stopPrice <= order.triggerPrice || stopPrice - order.triggerPrice <= band; }
        } else {
            unchecked { return currentPrice >= order.triggerPrice - band; }
        }
    }

    /// @dev Price a stop-side trigger is compared with. A coarse scalar reads up to one whole unit under the
    ///      real price (4.7 as 4) and would trigger early, so a composed pair uses its quote for one whole
    ///      tokenIn, rounded up. Other sources and an unreadable quote keep the scalar.
    function _stopReference(Order calldata order, uint256 currentPrice) internal view returns (uint256) {
        if (currentPrice >= COARSE_PRICE_BELOW) return currentPrice;
        uint8 decIn = uint8(_decimalsCommitted(order.tokenIn));
        (uint256 roundedUp, bool available) =
            OracleLib.composedQuote(priceVerifier, order.tokenIn, order.tokenOut, 10 ** uint256(decIn), decIn, true);
        return available ? roundedUp : currentPrice;
    }

    function _orderPairDecimals(Order calldata order) internal returns (uint8 decIn, uint8 decOut) {
        decIn = uint8(_decimalsCached(order.tokenIn));
        decOut = uint8(_decimalsCached(order.tokenOut));
    }

    function _oraclePrice(Order calldata order) internal returns (uint256 price) {
        (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
        bool degraded;
        (price, degraded) = OracleLib.getPriceWithFallback(priceVerifier, fallbackOracles, order.tokenIn, order.tokenOut, decIn, decOut);
        if (degraded) revert OracleLib.NoOracleAvailable();
    }

    function _enforceQuoteBoundedTrigger(Order calldata order, uint256 currentPrice, uint256 grossIn, uint256 amountOut, uint256 maxSlippage) internal pure {
        if (order.amountIn == 0) return;
        if (order.triggerAmountOut == 0) {
            // no signed floor: fail closed on strict flag or oracle-less trigger
            if (order.makerTraits.strictTriggerFloor()) revert InsufficientOutput();
            if (currentPrice == 0 && order.triggerPrice != 0) revert InsufficientOutput();
            return; // oracle validation / route minOut govern
        }
        if (order.makerTraits.isStopLoss() || order.makerTraits.isTrailing()) {
            // priced stops are stop-MARKET unless bit 233 opts into stop-LIMIT
            if (currentPrice != 0 && !order.makerTraits.strictTriggerFloor()) return;
            if (order.makerTraits.isStopLoss()) maxSlippage = maxSlippage * 2;
        }
        // cap below 100% or the required floor collapses to 0
        if (maxSlippage > MAX_EFFECTIVE_SLIPPAGE_PPM) maxSlippage = MAX_EFFECTIVE_SLIPPAGE_PPM;

        // required = ceil(ceil(grossIn × triggerAmountOut / amountIn) × (PPM−slip) / PPM)
        uint256 perSlice = FullMath.mulDivRoundingUp(grossIn, order.triggerAmountOut, order.amountIn);
        uint256 required = FullMath.mulDivRoundingUp(perSlice, PPM_DENOMINATOR - maxSlippage, PPM_DENOMINATOR);
        if (amountOut < required) revert InsufficientOutput();
    }

    function _calculateDcaAmount(OrderData storage data, uint128 executionsCompleted, uint128 totalExecutions) internal view returns (uint256) {
        uint256 totalAmountIn = data.totalAmountIn;
        uint256 baseAmount;

        unchecked {
            baseAmount = totalAmountIn / totalExecutions;
        }

        uint32 flexibilityPpm = data.flexibilityPpm;
        uint256 variation;
        if (flexibilityPpm > 0) {
            unchecked {
                variation = (baseAmount * flexibilityPpm) / PPM_DENOMINATOR;
            }
        }

        unchecked {
            if (executionsCompleted + 1 == totalExecutions) {
                uint256 n = executionsCompleted;
                uint256 alreadyFilled = n * baseAmount + ((n + 1) >> 1) * variation;
                if (baseAmount > variation) {
                    alreadyFilled -= (n >> 1) * variation;
                }
                return totalAmountIn > alreadyFilled ? totalAmountIn - alreadyFilled : 0;
            }
        }

        if (flexibilityPpm > 0) {
            unchecked {
                return executionsCompleted % 2 == 0
                    ? baseAmount + variation
                    : (baseAmount > variation ? baseAmount - variation : baseAmount);
            }
        }
        return baseAmount;
    }

    function _orderReferralPpm(Order calldata order) internal pure returns (uint32) {
        return order.referrer == address(0) ? 0 : order.referralFeePpm;
    }

    function _feeAdjustedAmount(Order calldata order, uint256 makingAmount) internal view returns (uint256 amountToSwap) {
        if (!order.makerTraits.takeFeesInTokenIn()) return makingAmount;
        // must mirror _distributeFees exactly or residue strands in the router
        (uint256 kf, uint256 rf, uint256 pf) =
            _feeComponents(makingAmount, _currentKeeperFeePpm, _orderReferralPpm(order));
        unchecked { amountToSwap = makingAmount - kf - rf - pf; }
    }

    function _executeSwapRoutes(
        Order calldata order,
        SwapRoutes calldata r,
        uint256 makingAmount,
        uint256 amountToSwap
    ) internal returns (uint256 amountOut) {
        uint256 n = r.targets.length;
        if (n == 0) revert EmptyRoutes();
        if (n != r.callDatas.length || n != r.amounts.length) revert LengthMismatch();

        uint256 sum;
        for (uint256 i; i < n; ++i) {
            if (!allowedTargets[r.targets[i]]) revert TargetNotAllowed();
            sum += r.amounts[i];
        }
        if (sum != amountToSwap) revert RouteAmountMismatch();
        order.tokenIn.safeTransferFrom(order.maker, address(this), makingAmount);

        uint256 balanceBefore = order.tokenOut.balanceOf(address(this));
        for (uint256 i; i < n; ++i) {
            address target = r.targets[i];
            uint256 amt = r.amounts[i];
            order.tokenIn.safeApprove(target, amt);
            (bool success,) = target.call(r.callDatas[i]);
            if (!success) revert SwapFailed();
            order.tokenIn.safeApprove(target, 0);
        }

        unchecked { amountOut = order.tokenOut.balanceOf(address(this)) - balanceBefore; }
        if (amountOut == 0) revert InvalidAmount();
    }

    function _finalizeFill(Order calldata order, bytes32 orderHash, address maker, uint256 makingAmount, uint256 amountOut, uint256 oraclePrice, uint256 swapAmt) internal {
        uint256 afterFees = _distributeFees(order, makingAmount, amountOut);
        (uint256 adjustedAmountOut, uint256 surplusCaptured) = _captureSurplus(order, makingAmount, swapAmt, afterFees, orderHash, oraclePrice);
        _sendToUser(order, adjustedAmountOut);
        _tryPostHook(order.makerTraits.hasPostHook(), orderHash, maker, order.tokenIn, order.tokenOut, makingAmount, amountOut, adjustedAmountOut, surplusCaptured);
    }

    function _feeComponents(uint256 amount, uint32 kFeePpm, uint32 rPpm)
        internal
        view
        returns (uint256 keeperFee, uint256 referralFee, uint256 protocolFee)
    {
        unchecked {
            keeperFee = (amount * kFeePpm) / PPM_DENOMINATOR;
            referralFee = (amount * rPpm) / PPM_DENOMINATOR;
            protocolFee = ((keeperFee + referralFee) * protocolFeePpm) / PPM_DENOMINATOR;
        }
    }

    function _directSwapFees(uint256 amount, uint32 rPpm, uint32 aPpm)
        internal
        view
        returns (uint256 referralFee, uint256 protocolFee, uint256 aggregationFee)
    {
        unchecked {
            referralFee = (amount * rPpm) / PPM_DENOMINATOR;
            aggregationFee = (amount * aPpm) / PPM_DENOMINATOR;
            protocolFee = (aggregationFee * protocolFeePpm) / PPM_DENOMINATOR;
        }
    }

    /// @dev Only legs paid to aggregationFeeCollector count: the aggregation leg, and the referral
    /// leg when its recipient is that same address. The collector itself is exempt (FeeVault conversions).
    function _checkSwapFeeFloor(address referrer, uint32 rPpm, uint32 aPpm) internal view {
        uint256 floorPpm = minSwapFeePpm;
        if (floorPpm == 0) return;
        address collector = aggregationFeeCollector;
        if (collector == address(0)) revert SwapFeeTooLow();
        if (msg.sender == collector) return;
        uint256 paidPpm = aPpm;
        if (referrer == collector) paidPpm += rPpm;
        if (paidPpm < floorPpm) revert SwapFeeTooLow();
    }

    function _distributeFees(Order calldata order, uint256 makingAmount, uint256 amountOut) internal returns (uint256 afterFees) {
        bool feesInTokenIn = order.makerTraits.takeFeesInTokenIn();
        uint256 amount = feesInTokenIn ? makingAmount : amountOut;

        (uint256 keeperFee, uint256 referralFee, uint256 protocolFee) =
            _feeComponents(amount, _currentKeeperFeePpm, _orderReferralPpm(order));

        address feeToken = feesInTokenIn ? order.tokenIn : order.tokenOut;

        address keeperAddr = _currentKeeperRecipient != address(0) ? _currentKeeperRecipient : msg.sender;
        if (protocolFee > 0) feeToken.safeTransfer(feeCollector, protocolFee);
        if (keeperFee > 0) feeToken.safeTransfer(keeperAddr, keeperFee);
        if (referralFee > 0 && order.referrer != address(0)) feeToken.safeTransfer(order.referrer, referralFee);

        if (feesInTokenIn) {
            afterFees = amountOut;
        } else {
            unchecked { afterFees = amountOut - protocolFee - keeperFee - referralFee; }
        }
    }

    function _sendETH(address to, uint256 amount) internal {
        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert ETHTransferFailed();
    }

    function _unwrapAndSendETH(address to, uint256 amount) internal {
        WETH.withdraw(amount);
        _sendETH(to, amount);
    }

    function _sendToUser(Order calldata order, uint256 amount) internal {
        address receiver = order.receiver != address(0) ? order.receiver : order.maker;
        if (order.tokenOut == address(WETH) && order.makerTraits.unwrapWeth()) {
            _unwrapAndSendETH(receiver, amount);
        } else {
            order.tokenOut.safeTransfer(receiver, amount);
        }
    }

    function _captureSurplus(Order calldata order, uint256 makingAmount, uint256 amountToSwap, uint256 amountOut, bytes32 orderHash, uint256 oraclePrice) internal returns (uint256 adjustedAmountOut, uint256 surplusProtocolShare) {
        if ((!order.makerTraits.surplusEnabled() && !globalSurplusEnabled) || oraclePrice == 0) {
            return (amountOut, 0);
        }
        // skip, never revert: capture is optional and bad decimals would fake surplus
        if (_decimalsPlus1[order.tokenIn] == 0) {
            return (amountOut, 0);
        }
        uint256 expectedOut = (amountToSwap * oraclePrice) / (10 ** _decimalsCommitted(order.tokenIn));
        if (oraclePrice < SURPLUS_SCALAR_MIN) {
            bool available;
            (expectedOut, available) = OracleLib.composedQuote(
                priceVerifier, order.tokenIn, order.tokenOut, amountToSwap, uint8(_decimalsCommitted(order.tokenIn)), true
            );
            if (!available) return (amountOut, 0);
        }
        if (order.triggerAmountOut != 0 && order.amountIn != 0) {
            uint256 floorOut = FullMath.mulDivRoundingUp(makingAmount, order.triggerAmountOut, order.amountIn);
            if (floorOut > expectedOut) expectedOut = floorOut;
        }
        if (amountOut <= expectedOut) {
            return (amountOut, 0);
        }
        uint256 surplus;
        unchecked {
            surplus = amountOut - expectedOut;
            surplusProtocolShare = (surplus * surplusSplitPpm) / PPM_DENOMINATOR;
            adjustedAmountOut = amountOut - surplusProtocolShare;
        }
        if (surplusProtocolShare > 0) {
            order.tokenOut.safeTransfer(feeCollector, surplusProtocolShare);
        }
        emit SurplusCaptured(orderHash, order.tokenOut, surplus, surplusProtocolShare, surplus - surplusProtocolShare);
    }

    function _captureSwapSurplus(address tokenOut, uint256 amountOut, uint256 expectedAmountOut, uint256 minAmountOut)
        internal
        returns (uint256)
    {
        uint256 split = directSwapSurplusSplitPpm;
        if (split == 0 || expectedAmountOut == 0 || expectedAmountOut < minAmountOut || amountOut <= expectedAmountOut) {
            return amountOut;
        }
        unchecked {
            uint256 surplus = amountOut - expectedAmountOut;
            uint256 protocolShare = FullMath.mulDiv(surplus, split, PPM_DENOMINATOR);
            if (protocolShare == 0) return amountOut;
            address collector = feeCollector;
            bool sent;
            assembly ("memory-safe") {
                mstore(0x14, collector)
                mstore(0x34, protocolShare)
                mstore(0x00, 0xa9059cbb000000000000000000000000)
                sent := call(gas(), tokenOut, 0, 0x10, 0x44, 0x00, 0x20)
                if iszero(and(eq(mload(0x00), 1), sent)) {
                    sent := lt(or(iszero(extcodesize(tokenOut)), returndatasize()), sent)
                }
                mstore(0x34, 0)
            }
            if (!sent) return amountOut;
            emit SurplusCaptured(bytes32(0), tokenOut, surplus, protocolShare, surplus - protocolShare);
            return amountOut - protocolShare;
        }
    }

    function _checkReentrancy(Order calldata order, bytes32 orderHash, address maker) internal view {
        uint256 rem = _checkRemainingMakingAmount(order, orderHash);
        if (rem == order.amountIn && !order.makerTraits.useBitInvalidator() && !_remainingInvalidator[maker][orderHash].isNewOrder()) revert ReentrancyDetected();
    }

    function _validateMatchSig(address maker, bytes32 hash, bytes calldata sig) internal view {
        if (!orderData[hash].exists && sig.length > 0) _verifySignature(maker, hash, sig);
        else if (!orderData[hash].exists) revert BadSignature();
    }

    function _tryPostHook(bool hasHook, bytes32 orderHash, address maker, address tokenIn, address tokenOut, uint256 amountIn, uint256 grossAmountOut, uint256 netAmountOut, uint256 surplusCaptured) internal {
        if (!hasHook) return;
        address hook = orderPostHook[orderHash];
        if (hook == address(0)) return;
        // the call below reverts outside its try when the hook has no code
        if (hook.code.length == 0) { emit PostHookExecuted(orderHash, hook, false); return; }
        // a call forwards at most 63/64 of the gas left: short of this the hook would run with less than its limit
        if (gasleft() < postHookGasLimit + postHookGasLimit / 63 + 10_000) revert PostHookGasTooLow();
        try IPostExecutionHook(hook).postExecutionHook{gas: postHookGasLimit}(orderHash, maker, tokenIn, tokenOut, amountIn, grossAmountOut, netAmountOut, surplusCaptured) {
            emit PostHookExecuted(orderHash, hook, true);
        } catch {
            emit PostHookExecuted(orderHash, hook, false);
        }
    }

    function _executeTrustedSwaps(address tokenIn, address[] calldata targets, bytes[] calldata callDatas, uint256 amountIn) internal {
        if (!allowedTargets[targets[0]]) revert TargetNotAllowed();
        tokenIn.safeApprove(targets[0], amountIn);
        (bool success,) = targets[0].call(callDatas[0]);
        if (!success) revert SwapFailed();
        tokenIn.safeApprove(targets[0], 0);

        uint256 len = targets.length;
        for (uint256 i = 1; i < len; ++i) {
            if (!allowedTargets[targets[i]]) revert TargetNotAllowed();
            (bool s,) = targets[i].call(callDatas[i]);
            if (!s) revert SwapFailed();
        }
    }

    function DOMAIN_SEPARATOR() external view returns(bytes32) { return _domainSeparator(); }
}
