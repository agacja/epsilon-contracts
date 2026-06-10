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

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes memory signature) external view returns (bytes4 magicValue);
}

/// @dev Minimal WETH9 interface.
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

interface IEpsilonPriceVerifier {
    function setPriceContext(address tokenIn, address tokenOut) external;
    function setSwapValidationContext(address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut, uint256 maxSlippageOverride, bool isStopLoss) external;
    function setSkipValidationContext() external;
    function getRedstonePrice() external view returns (uint256);
    function validateSwapOutput() external view;
}

interface IERC20Metadata {
    function decimals() external view returns (uint8);
}

interface IPostExecutionHook {
    function postExecutionHook(bytes32 orderHash, address maker, address tokenIn, address tokenOut, uint256 amountIn, uint256 grossAmountOut, uint256 netAmountOut, uint256 surplusCaptured) external;
}

contract EpsilonRouter is EIP712, ReentrancyGuard, Ownable {
    using SafeTransferLib for address;
    using InvalidationLib for InvalidationLib.Data;
    using RemainingInvalidatorLib for RemainingInvalidator;
    using TraitsLib for MakerTraits;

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
    error NotAuthorizedMatcher();
    error NotOwnerOrManager();
    error EmptyRoutes();
    error RouteAmountMismatch();

    struct SwapRoutes {
        address[] targets;
        bytes[] callDatas;
        uint256[] amounts;
    }

    struct OrderData {
        uint256 slot1;
        uint256 slot2;
        uint128 totalAmountIn;
        uint16 flexibilityBps;
        bool exists;
        bool shortCircuit;
        bool triggerReached;
    }

    struct DcaExecutionParams {
        uint128 intervalSeconds;
        uint128 totalExecutions;
        uint128 totalAmountIn;
        uint16 flexibilityBps;
        bool shortCircuit;
        SwapRoutes routes;
    }

    struct TrailingExecutionParams {
        uint16 trailPercent;
        address designatedKeeper;
        SwapRoutes routes;
    }

    struct TrailingInitParams {
        uint16 trailPercent;
        address designatedKeeper;
    }

    mapping(address => InvalidationLib.Data) private _bitInvalidator;
    mapping(address => mapping(bytes32 => RemainingInvalidator)) private _remainingInvalidator;
    mapping(bytes32 => OrderData) public orderData;
    mapping(bytes32 => address) private _orderCreator;

    mapping(bytes32 => address) public designatedKeeper;

    IPermit2 public immutable PERMIT2;
    address public priceVerifier;
    address public feeCollector;
    address public manager;
    address[] public fallbackOracles;

    uint16 public protocolFeeBps = 10;
    uint16 public maxKeeperFeeBps = 500;  // 5% cap — keeper cannot pass more than this
    uint16 public maxReferralFeeBps = 100;
    uint256 public minExecutionValue = 1e18; // ~$1 equivalent, normalized to 18 decimals

    bool private _paused;

    mapping(address => bool) public allowedTargets;
    mapping(address => bool) public globalKeepers;
    mapping(address => bool) public trustedKeepers;
    mapping(address => bool) public authorizedMatchers;

    uint16 transient _currentKeeperFeeBps;
    address transient _currentKeeperRecipient;

    uint16 internal surplusSplitBps = 5000;
    bool public globalSurplusEnabled;
    mapping(bytes32 => address) public orderPostHook;
    uint16 public matchingFeeBps = 5;

    uint256 public postHookGasLimit = 500_000;
    uint16 public triggerToleranceBps = 30;
    mapping(bytes32 => uint16) internal pairDefaultSlippageBps;
    uint16 public globalDefaultSlippageBps = 300;

    bytes32 private constant ORDER_TYPEHASH = keccak256("Order(uint256 salt,address maker,address receiver,address tokenIn,address tokenOut,uint256 amountIn,uint256 triggerPrice,uint256 makerTraits,address referrer,uint16 referralFeeBps)");
    uint256 private constant BPS_DENOMINATOR = 10000;
    uint256 private constant TRAIL_PERCENT_OFFSET = 128;
    uint256 private constant TRAIL_INITIALIZED_BIT = 144;
    bytes4 private constant ERC1271_MAGIC_VALUE = 0x1626ba7e;

    event OrderRegistered(bytes32 indexed orderHash, address indexed maker);
    event FallbackOraclesSet(uint256 count);
    event PostHookGasLimitSet(uint256 gasLimit);
    event TriggerToleranceSet(uint16 bps);
    event PairDefaultSlippageSet(address indexed tokenA, address indexed tokenB, uint16 bps);
    event GlobalDefaultSlippageSet(uint16 bps);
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
    event Swapped(address indexed user, address indexed tokenIn, address indexed tokenOut, uint256 amountIn, uint256 amountOut);
    event SurplusCaptured(bytes32 indexed orderHash, address indexed token, uint256 surplusAmount, uint256 protocolShare, uint256 userShare);
    event PostHookExecuted(bytes32 indexed orderHash, address indexed hookAddress, bool success);
    event PostHookSet(bytes32 indexed orderHash, address indexed hookAddress);
    event GlobalSurplusToggled(bool enabled);
    event MatcherAuthorized(address indexed matcher, bool allowed);
    event ManagerSet(address indexed manager);

    modifier onlyOwnerOrManager() {
        if (msg.sender != owner() && msg.sender != manager) revert NotOwnerOrManager();
        _;
    }

    modifier whenNotPaused() {
        if (_paused) revert ContractPaused();
        _;
    }

    /// @notice Canonical wrapped-native token. Used for native-ETH input on
    /// swap() and for the unwrap-on-output path. Immutable; passing zero
    /// permanently disables both ETH paths.
    IWETH public immutable WETH;

    constructor(address _feeCollector, address _permit2, address _priceVerifier, address _weth) {
        _initializeOwner(msg.sender);
        feeCollector = _feeCollector;
        PERMIT2 = IPermit2(_permit2);
        priceVerifier = _priceVerifier;
        WETH = IWETH(_weth);
    }

    /// @notice Accept native ETH only when WETH.withdraw forwards it back to
    /// the router. Any other sender is rejected.
    receive() external payable {
        if (msg.sender != address(WETH)) revert OnlyWethReceiver();
    }

    function _domainNameAndVersion() internal pure override returns (string memory name, string memory version) {
        name = "EpsilonRouter";
        version = "6";
    }

    function hashOrder(Order calldata order) public view returns (bytes32) {
        return _hashTypedData(keccak256(abi.encode(ORDER_TYPEHASH, order.salt, order.maker, order.receiver, order.tokenIn, order.tokenOut, order.amountIn, order.triggerPrice, MakerTraits.unwrap(order.makerTraits), order.referrer, order.referralFeeBps)));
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

    function registerOrder(Order calldata order, address _designatedKeeper) external returns (bytes32 orderHash) {
        orderHash = _registerBase(order, _designatedKeeper);
    }

    function setOrderPostHook(Order calldata order, address hook) external {
        bytes32 orderHash = hashOrder(order);
        if (msg.sender != order.maker) revert InvalidKeeper();
        if (!order.makerTraits.hasPostHook()) revert InvalidParams();
        orderPostHook[orderHash] = hook;
        emit PostHookSet(orderHash, hook);
    }

    function registerDcaOrder(
        Order calldata order, 
        uint128 intervalSeconds, 
        uint128 totalExecutions, 
        uint128 totalAmountIn, 
        uint16 flexibilityBps, 
        bool shortCircuit,
        address _designatedKeeper
    ) external returns (bytes32 orderHash) {
        _validateOrderParams(order);
        if (!order.makerTraits.allowMultipleFills()) revert NotDcaOrder();
        if (intervalSeconds == 0 || totalExecutions == 0) revert InvalidParams();
        if (flexibilityBps > 2000) revert InvalidParams();
        
        uint256 baseAmount;
        unchecked {
            baseAmount = totalAmountIn / totalExecutions;
        }
        if (baseAmount != order.amountIn) revert DcaAmountMismatch();
        
        orderHash = _registerBase(order, _designatedKeeper);
        OrderData storage data = orderData[orderHash];
        unchecked { data.slot1 = (uint256(totalExecutions) << 128) | uint256(intervalSeconds); }
        data.totalAmountIn = totalAmountIn;
        data.flexibilityBps = flexibilityBps;
        data.shortCircuit = shortCircuit;
    }

    function registerTrailingStopOrder(Order calldata order, uint16 trailPercent, address _designatedKeeper) external returns (bytes32 orderHash) {
        if (!order.makerTraits.isTrailing()) revert NotTrailingOrder();
        if (trailPercent == 0 || trailPercent > 10000) revert InvalidTrailPercent();
        if (_designatedKeeper == address(0)) revert ZeroAddress();
        orderHash = _registerBase(order, _designatedKeeper);
        unchecked { orderData[orderHash].slot1 = uint256(trailPercent) << TRAIL_PERCENT_OFFSET; }
    }
    function setOrderDesignatedKeeper(Order calldata order, address newKeeper) external {
        bytes32 orderHash = hashOrder(order);
        if (!orderData[orderHash].exists) revert InvalidatedOrder();
        if (msg.sender != order.maker) revert Unauthorized();
        
        designatedKeeper[orderHash] = newKeeper;
        emit DesignatedKeeperSet(orderHash, newKeeper);
    }

    function fillOrder(
        Order calldata order,
        bytes calldata signature,
        SwapRoutes calldata routes,
        uint16 keeperFeeBps
    ) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeeBps > maxKeeperFeeBps) revert FeeTooHigh();
        _currentKeeperFeeBps = keeperFeeBps;
        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;

        _validateMatchSig(maker, orderHash, signature);
        _checkReentrancy(order, orderHash, maker);

        _validateKeeper(orderHash);
        if (order.makerTraits.allowMultipleFills()) revert NotDcaOrder();
        if (order.makerTraits.isTrailing()) revert NotTrailingOrder();
        if (order.makerTraits.isExpired()) revert OrderExpired();

        uint256 currentPrice = OracleLib.getPriceWithFallback(priceVerifier, fallbackOracles, order.tokenIn, order.tokenOut);
        if (!_isOrderReady(order, currentPrice)) revert OrderNotReady();

        uint256 makingAmount = order.makerTraits.useBitInvalidator()
            ? order.amountIn
            : _checkRemainingMakingAmount(order, orderHash);
        if (makingAmount == 0) revert SwapWithZeroAmount();
        _invalidateOrder(order, orderHash, makingAmount, makingAmount, maker);
        amountOut = _executeSwapRoutes(order, routes, makingAmount);
        uint256 validationInput = _feeAdjustedAmount(order, makingAmount);

        bool skipValidation = _shouldSkipValidation(order, orderHash);
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, validationInput, amountOut, _effectiveSlippage(order), order.makerTraits.isStopLoss(), skipValidation);

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice);
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
    }

    function executeDcaOrder(Order calldata order, bytes calldata signature, DcaExecutionParams calldata params, uint16 keeperFeeBps) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeeBps > maxKeeperFeeBps) revert FeeTooHigh();
        _currentKeeperFeeBps = keeperFeeBps;
        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;
        OrderData storage data = orderData[orderHash];
        
        if (data.slot2 == 0 && !data.exists) {
            if (order.makerTraits.useBitInvalidator()) {
                if (_bitInvalidator[maker].checkSlot(order.makerTraits.nonce() >> 8) & (1 << (order.makerTraits.nonce() & 0xff)) != 0) revert OrderCancelledOrFilled();
            } else {
                if (!_remainingInvalidator[maker][orderHash].isNewOrder()) revert OrderCancelledOrFilled();
            }
            _validateOrderParams(order);
            _verifySignature(maker, orderHash, signature);
            if (!order.makerTraits.allowMultipleFills()) revert NotDcaOrder();
            if (params.intervalSeconds == 0 || params.totalExecutions == 0) revert InvalidParams();
            if (params.flexibilityBps > 2000) revert InvalidParams();
            
            uint256 baseAmount;
            unchecked {
                baseAmount = params.totalAmountIn / params.totalExecutions;
            }
            if (baseAmount != order.amountIn) revert DcaAmountMismatch();
            
            unchecked {
                data.slot1 = (uint256(params.totalExecutions) << 128) | uint256(params.intervalSeconds);
            }
            data.exists = true;
            _orderCreator[orderHash] = maker;
            data.totalAmountIn = params.totalAmountIn;
            data.flexibilityBps = params.flexibilityBps;
            data.shortCircuit = params.shortCircuit;
        }
        
        uint256 slot1 = data.slot1;
        uint256 slot2 = data.slot2;
        uint128 storedIntervalSeconds = uint128(slot1);
        uint128 storedTotalExecutions;
        uint128 executionsCompleted;
        uint128 lastExecutionTime;
        
        unchecked {
            storedTotalExecutions = uint128(slot1 >> 128);
            executionsCompleted = uint128(slot2);
            lastExecutionTime = uint128(slot2 >> 128);
        }
        
        if (storedIntervalSeconds == 0 || storedTotalExecutions == 0) revert InvalidParams();
        if (executionsCompleted >= storedTotalExecutions) revert DcaCompleted();
        
        _validateKeeper(orderHash);
        if (order.makerTraits.isExpired()) revert OrderExpired();
        
        unchecked { 
            if (lastExecutionTime > 0 && block.timestamp < lastExecutionTime + storedIntervalSeconds) revert IntervalNotPassed(); 
        }
        
        uint256 currentPrice = OracleLib.getPriceWithFallback(priceVerifier, fallbackOracles, order.tokenIn, order.tokenOut);
        
        if (order.triggerPrice > 0 && !data.triggerReached) {
            if (!_isOrderReady(order, currentPrice)) revert OrderNotReady();
            if (data.shortCircuit) data.triggerReached = true;
        }
        
        uint256 makingAmount = _calculateDcaAmount(data, executionsCompleted, storedTotalExecutions);
        if (makingAmount == 0) revert SwapWithZeroAmount();
        amountOut = _executeSwapRoutes(order, params.routes, makingAmount);
        uint256 validationInput = _feeAdjustedAmount(order, makingAmount);

        bool skipValidation = _shouldSkipValidation(order, orderHash);
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, validationInput, amountOut, _effectiveSlippage(order), order.makerTraits.isStopLoss(), skipValidation);

        unchecked {
            data.slot2 = (uint256(block.timestamp) << 128) | uint256(executionsCompleted + 1);
        }
        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice);

        unchecked {
            uint256 remaining = storedTotalExecutions - (executionsCompleted + 1);
            emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, remaining);
            if (remaining == 0) {
                _invalidateOrder(order, orderHash, 0, order.amountIn, maker);
                delete orderData[orderHash];
                delete _orderCreator[orderHash];
            }
        }
    }

    function executeTrailingStop(Order calldata order, bytes calldata signature, TrailingExecutionParams calldata params, uint16 keeperFeeBps) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeeBps > maxKeeperFeeBps) revert FeeTooHigh();
        _currentKeeperFeeBps = keeperFeeBps;
        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;
        OrderData storage data = orderData[orderHash];

        if (!data.exists) revert NotInitialized();
        address keeper = designatedKeeper[orderHash];

        uint256 slot1 = data.slot1;

        unchecked {
            if ((slot1 & (uint256(1) << TRAIL_INITIALIZED_BIT)) == 0) revert NotInitialized();
        }
        _checkReentrancy(order, orderHash, maker);
        if (order.makerTraits.trustKeeper()) {
            if (msg.sender != keeper) revert NotDesignatedKeeper();
            if (!trustedKeepers[msg.sender]) revert InvalidKeeper();
        } else {
            if (!globalKeepers[msg.sender]) revert InvalidKeeper();
        }
        
        if (order.makerTraits.isExpired()) revert OrderExpired();
        
        uint256 currentPrice = OracleLib.getPriceWithFallback(priceVerifier, fallbackOracles, order.tokenIn, order.tokenOut);
        
        uint128 highWaterMark = uint128(slot1);
        uint16 storedTrailPercent;
        uint256 triggerPrice;
        
        unchecked {
            storedTrailPercent = uint16((slot1 >> TRAIL_PERCENT_OFFSET) & 0xFFFF);
            triggerPrice = (uint256(highWaterMark) * (BPS_DENOMINATOR - storedTrailPercent)) / BPS_DENOMINATOR;
        }
            uint256 trailBand = (triggerPrice * triggerToleranceBps) / BPS_DENOMINATOR;
        if (currentPrice > triggerPrice + trailBand) revert OrderNotReady();
        
        uint256 makingAmount = order.amountIn;
        if (makingAmount == 0) revert SwapWithZeroAmount();
        _invalidateOrder(order, orderHash, order.amountIn, makingAmount, maker);
        amountOut = _executeSwapRoutes(order, params.routes, makingAmount);
        uint256 validationInput = _feeAdjustedAmount(order, makingAmount);

        bool skipValidation = _shouldSkipValidation(order, orderHash);
        uint256 maxSlippage = _effectiveSlippage(order);
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, validationInput, amountOut, maxSlippage, true, skipValidation);

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice);
        delete orderData[orderHash];
        delete designatedKeeper[orderHash];
        delete orderPostHook[orderHash];
        delete _orderCreator[orderHash];
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
    }

    function updateTrailingStopHighWaterMark(
        Order calldata order, bytes calldata signature, TrailingInitParams calldata initParams
    ) external whenNotPaused {
        bytes32 orderHash = hashOrder(order);
        OrderData storage data = orderData[orderHash];
        if (!data.exists) {
            _verifySignature(order.maker, orderHash, signature);
            _validateOrderParams(order);
            if (!order.makerTraits.isTrailing()) revert NotTrailingOrder();
            if (initParams.trailPercent == 0 || initParams.trailPercent > 10000) revert InvalidTrailPercent();
            if (initParams.designatedKeeper == address(0)) revert ZeroAddress();
            unchecked { data.slot1 = uint256(initParams.trailPercent) << TRAIL_PERCENT_OFFSET; }
            data.exists = true;
            _orderCreator[orderHash] = order.maker;
            designatedKeeper[orderHash] = initParams.designatedKeeper;
            emit OrderRegistered(orderHash, order.maker);
            emit DesignatedKeeperSet(orderHash, initParams.designatedKeeper);
        }
        address keeper = designatedKeeper[orderHash];
        if (order.makerTraits.trustKeeper()) {
            if (msg.sender != keeper && msg.sender != order.maker) revert Unauthorized();
            if (msg.sender == keeper && !trustedKeepers[msg.sender]) revert InvalidKeeper();
        } else {
            if (!globalKeepers[msg.sender] && msg.sender != order.maker) revert Unauthorized();
        }
        uint16 tp; bool init; uint128 hwm;
        unchecked { tp = uint16((data.slot1 >> TRAIL_PERCENT_OFFSET) & 0xFFFF); init = (data.slot1 & (uint256(1) << TRAIL_INITIALIZED_BIT)) != 0; hwm = uint128(data.slot1); }
        if (tp == 0) revert NotTrailingStop();
        uint256 currentPrice = OracleLib.getPriceWithFallback(priceVerifier, fallbackOracles, order.tokenIn, order.tokenOut);
        if (!init || currentPrice > hwm) {
            unchecked { data.slot1 = currentPrice | (uint256(tp) << TRAIL_PERCENT_OFFSET) | (uint256(1) << TRAIL_INITIALIZED_BIT); }
            emit TrailingStopUpdated(orderHash, currentPrice);
        }
    }

    function executeTrusted(Order calldata order, bytes calldata signature, address[] calldata targets, bytes[] calldata callDatas, uint16 keeperFeeBps) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeeBps > maxKeeperFeeBps) revert FeeTooHigh();
        _currentKeeperFeeBps = keeperFeeBps;
        if (!trustedKeepers[msg.sender]) revert InvalidKeeper();
        if (!order.makerTraits.trustKeeper()) revert TrustedExecutionNotAllowed();
        if (order.makerTraits.allowMultipleFills()) revert NotDcaOrder();
        if (order.makerTraits.isTrailing()) revert NotTrailingOrder();
        if (targets.length != callDatas.length) revert LengthMismatch();

        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;

        _validateOrderParams(order);
        _validateMatchSig(maker, orderHash, signature);
        _checkReentrancy(order, orderHash, maker);
        if (order.makerTraits.isExpired()) revert OrderExpired();

        uint256 makingAmount = order.makerTraits.useBitInvalidator()
            ? order.amountIn
            : _checkRemainingMakingAmount(order, orderHash);
        if (makingAmount == 0) revert SwapWithZeroAmount();

        uint256 amountToSwap;
        unchecked {
            amountToSwap = order.makerTraits.takeFeesInTokenIn()
                ? makingAmount - ((makingAmount * (protocolFeeBps + _currentKeeperFeeBps + order.referralFeeBps)) / BPS_DENOMINATOR)
                : makingAmount;
        }

        _invalidateOrder(order, orderHash, makingAmount, makingAmount, maker);
        order.tokenIn.safeTransferFrom(maker, address(this), makingAmount);
        uint256 balanceBefore = order.tokenOut.balanceOf(address(this));
        _executeTrustedSwaps(order.tokenIn, targets, callDatas, amountToSwap);
        unchecked {
            amountOut = order.tokenOut.balanceOf(address(this)) - balanceBefore;
        }
        if (amountOut == 0) revert InvalidAmount();

        uint256 maxSlippage = _effectiveSlippage(order);

        if (order.triggerPrice > 0) {
            uint256 expectedOut = (amountToSwap * order.triggerPrice) / (10 ** _decimalsOf(order.tokenIn));
            uint256 minOutput = (expectedOut * (BPS_DENOMINATOR - maxSlippage)) / BPS_DENOMINATOR;
            if (amountOut < minOutput) revert InsufficientOutput();
        }
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, amountToSwap, amountOut, maxSlippage, order.makerTraits.isStopLoss(), true);

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, 0);
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
    }

    function swap(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 expectedAmountOut,
        uint256 minAmountOut,
        bool unwrapOut,
        SwapRoutes calldata routes,
        IPermit2.PermitTransferFrom calldata permit,
        bytes calldata signature
    ) external payable nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (amountIn == 0) revert SwapWithZeroAmount();
        uint256 n = routes.targets.length;
        if (n == 0) revert EmptyRoutes();
        if (n != routes.callDatas.length || n != routes.amounts.length) revert LengthMismatch();

        uint256 fee; uint256 amountToSwap;
        unchecked { fee = (amountIn * protocolFeeBps) / BPS_DENOMINATOR; amountToSwap = amountIn - fee; }
        uint256 sum;
        for (uint256 i; i < n;) {
            if (!allowedTargets[routes.targets[i]]) revert TargetNotAllowed();
            sum += routes.amounts[i];
            unchecked { ++i; }
        }
        if (sum != amountToSwap) revert RouteAmountMismatch();

        if (msg.value > 0) {
            if (tokenIn != address(WETH)) revert InvalidMsgValue();
            if (msg.value < amountIn) revert InvalidMsgValue();
            if (msg.value > amountIn) {
                unchecked { _sendETH(msg.sender, msg.value - amountIn); }
            }
            WETH.deposit{value: amountIn}();
        } else if (signature.length > 0) {
            if (permit.permitted.token != tokenIn || permit.permitted.amount != amountIn) revert InvalidParams();
            PERMIT2.permitTransferFrom(
                permit,
                IPermit2.SignatureTransferDetails({to: address(this), requestedAmount: amountIn}),
                msg.sender,
                signature
            );
        } else {
            tokenIn.safeTransferFrom(msg.sender, address(this), amountIn);
        }

        if (fee > 0) tokenIn.safeTransfer(feeCollector, fee);

        uint256 balBefore = tokenOut.balanceOf(address(this));
        for (uint256 i; i < n;) {
            address target = routes.targets[i];
            tokenIn.safeApprove(target, routes.amounts[i]);
            (bool ok,) = target.call(routes.callDatas[i]);
            if (!ok) revert SwapFailed();
            tokenIn.safeApprove(target, 0);
            unchecked { ++i; }
        }

        unchecked { amountOut = tokenOut.balanceOf(address(this)) - balBefore; }
        if (amountOut < minAmountOut) revert InsufficientOutput();

        if (unwrapOut && tokenOut == address(WETH)) {
            _unwrapAndSendETH(msg.sender, amountOut);
        } else {
            tokenOut.safeTransfer(msg.sender, amountOut);
        }
        emit Swapped(msg.sender, tokenIn, tokenOut, amountIn, amountOut);
    }

    modifier onlyAuthorizedMatcher() {
        if (!authorizedMatchers[msg.sender]) revert NotAuthorizedMatcher();
        _;
    }

    function matcherPullLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 fillAmount,
        address recipient,
        address keeperRecipient,
        uint16 keeperFeeBps
    ) external nonReentrant whenNotPaused onlyAuthorizedMatcher returns (uint256 netToRecipient, uint256 oraclePrice) {
        if (keeperFeeBps > maxKeeperFeeBps) revert FeeTooHigh();
        _currentKeeperFeeBps = keeperFeeBps;
        if (fillAmount == 0) revert SwapWithZeroAmount();
        _validateOrderParams(order);
        bytes32 orderHash = hashOrder(order);
        _validateMatchSig(order.maker, orderHash, signature);
        if (order.makerTraits.isExpired()) revert OrderExpired();

        uint256 remaining = _checkRemainingMakingAmount(order, orderHash);
        if (fillAmount > remaining) revert MatchAmountTooLarge();

        oraclePrice = OracleLib.getPriceWithFallback(priceVerifier, fallbackOracles, order.tokenIn, order.tokenOut);
        if (order.triggerPrice != 0 && !_isOrderReady(order, oraclePrice)) revert OrderNotReady();

        _invalidateOrder(order, orderHash, remaining, fillAmount, order.maker);
        netToRecipient = _matcherDistribute(order.tokenIn, order.maker, recipient, fillAmount, order.referrer, order.referralFeeBps, keeperRecipient);
    }

    function matcherExecuteHybridLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 ringAmount,
        uint256 overflowAmount,
        address recipient,
        address keeperRecipient,
        SwapRoutes calldata overflowRoutes,
        uint16 keeperFeeBps
    ) external nonReentrant whenNotPaused onlyAuthorizedMatcher returns (uint256 ringNet, uint256 overflowOut, uint256 oraclePrice) {
        if (keeperFeeBps > maxKeeperFeeBps) revert FeeTooHigh();
        _currentKeeperFeeBps = keeperFeeBps;
        if (ringAmount == 0) revert SwapWithZeroAmount();
        bytes32 orderHash = hashOrder(order);
        _validateMatchSig(order.maker, orderHash, signature);
        if (order.makerTraits.isExpired()) revert OrderExpired();

        uint256 totalFill = ringAmount + overflowAmount;
        uint256 remaining = _checkRemainingMakingAmount(order, orderHash);
        if (totalFill > remaining) revert MatchAmountTooLarge();

        oraclePrice = OracleLib.getPriceWithFallback(priceVerifier, fallbackOracles, order.tokenIn, order.tokenOut);
        if (order.triggerPrice != 0 && !_isOrderReady(order, oraclePrice)) revert OrderNotReady();

        _invalidateOrder(order, orderHash, remaining, totalFill, order.maker);

        ringNet = _matcherDistribute(order.tokenIn, order.maker, recipient, ringAmount, order.referrer, order.referralFeeBps, keeperRecipient);

        _currentKeeperRecipient = keeperRecipient;
        if (overflowAmount > 0) {
            overflowOut = _executeSwapRoutes(order, overflowRoutes, overflowAmount);
            uint256 overflowValidation = _feeAdjustedAmount(order, overflowAmount);
            bool skipValidation = _shouldSkipValidation(order, orderHash);
            OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, overflowValidation, overflowOut, _effectiveSlippage(order), order.makerTraits.isStopLoss(), skipValidation);
            _finalizeFill(order, orderHash, order.maker, overflowAmount, overflowOut, oraclePrice);
            emit OrderFilled(orderHash, order.maker, keeperRecipient, overflowAmount, overflowOut, 0);
        }
    }

    function _matcherDistribute(
        address token,
        address from,
        address to,
        uint256 amount,
        address referrer,
        uint16 referralFeeBps,
        address keeperRecipient
    ) private returns (uint256 netAmount) {
        if (referralFeeBps > maxReferralFeeBps) revert ReferralFeeTooHigh();
        token.safeTransferFrom(from, address(this), amount);
        uint256 pFee; uint256 kFee; uint256 rFee;
        uint16 kFeeBps = _currentKeeperFeeBps;
        unchecked {
            pFee = (amount * matchingFeeBps) / BPS_DENOMINATOR;
            kFee = (amount * kFeeBps) / BPS_DENOMINATOR;
            rFee = (amount * referralFeeBps) / BPS_DENOMINATOR;
        }
        if (pFee > 0) token.safeTransfer(feeCollector, pFee);
        if (kFee > 0) token.safeTransfer(keeperRecipient, kFee);
        if (rFee > 0 && referrer != address(0)) token.safeTransfer(referrer, rFee);
        unchecked { netAmount = amount - pFee - kFee - rFee; }
        token.safeTransfer(to, netAmount);
    }

    function cancelOrder(MakerTraits makerTraits, bytes32 orderHash) public {
        if (makerTraits.useBitInvalidator()) { 
            uint256 inv;
            unchecked {
                inv = _bitInvalidator[msg.sender].massInvalidate(makerTraits.nonce(), 0); 
            }
            emit BitInvalidatorUpdated(msg.sender, makerTraits.nonce() >> 8, inv); 
        }
        else {
            _remainingInvalidator[msg.sender][orderHash] = RemainingInvalidatorLib.fullyFilled();
        }
        if (_orderCreator[orderHash] == msg.sender) {
            emit OrderCancelled(orderHash);
            delete orderData[orderHash];
            delete designatedKeeper[orderHash];
            delete orderPostHook[orderHash];
            delete _orderCreator[orderHash];
        }
    }

    function cancelOrders(MakerTraits[] calldata mt, bytes32[] calldata oh) external {
        if (mt.length != oh.length) revert LengthMismatch();
        for (uint256 i; i < mt.length;) { cancelOrder(mt[i], oh[i]); unchecked { ++i; } }
    }

    function _verifySignature(address maker, bytes32 orderHash, bytes calldata signature) internal view {
        if (signature.length == 65) {
            bytes32 r; bytes32 s; uint8 v;
            assembly { r := calldataload(signature.offset) s := calldataload(add(signature.offset, 0x20)) v := byte(0, calldataload(add(signature.offset, 0x40))) }
            address signer = ECDSA.recover(orderHash, v, r, s);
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

    function _validateOrderParams(Order calldata order) private view {
        uint256 normalizedAmount = order.amountIn * (10 ** (18 - _decimalsOf(order.tokenIn)));
        if (normalizedAmount < minExecutionValue) revert ExecutionTooSmall();
        if (order.referralFeeBps > maxReferralFeeBps) revert ReferralFeeTooHigh();
        if (order.referralFeeBps > 0 && order.referrer == address(0)) revert ZeroAddress();
        if (order.maker == address(0) || order.tokenIn == address(0) || order.tokenOut == address(0)) revert ZeroAddress();
        if (order.tokenIn == order.tokenOut) revert SameToken();
        order.makerTraits.validate();
    }

    function _checkRemainingMakingAmount(Order calldata order, bytes32 orderHash) private view returns (uint256) {
        return order.makerTraits.useBitInvalidator() ? order.amountIn : _remainingInvalidator[order.maker][orderHash].remaining(order.amountIn);
    }

    function _invalidateOrder(Order calldata order, bytes32 orderHash, uint256 remainingMakingAmount, uint256 makingAmount, address maker) private {
        if (order.makerTraits.useBitInvalidator()) _bitInvalidator[maker].checkAndInvalidate(order.makerTraits.nonce());
        else _remainingInvalidator[maker][orderHash] = RemainingInvalidatorLib.remains(remainingMakingAmount, makingAmount);
    }

    function _pairKey(address tokenA, address tokenB) internal pure returns (bytes32) {
        (address lo, address hi) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        return keccak256(abi.encodePacked(lo, hi));
    }

    ///      helper only adds fallback tiers when the maker left it 0.
    function _effectiveSlippage(Order calldata order) internal view returns (uint256) {
        uint256 makerBps = order.makerTraits.maxSlippageBps();
        if (makerBps != 0) return makerBps;
        uint16 pairBps = pairDefaultSlippageBps[_pairKey(order.tokenIn, order.tokenOut)];
        if (pairBps != 0) return pairBps;
        return globalDefaultSlippageBps;
    }

    function _isOrderReady(Order calldata order, uint256 currentPrice) internal view returns (bool) {
        if (order.triggerPrice == 0) return true;
        uint256 band = (order.triggerPrice * triggerToleranceBps) / BPS_DENOMINATOR;
        if (order.makerTraits.isStopLoss()) {
            return currentPrice <= order.triggerPrice + band;
        } else {
            return currentPrice + band >= order.triggerPrice;
        }
    }

    function _calculateDcaAmount(OrderData storage data, uint128 executionsCompleted, uint128 totalExecutions) internal view returns (uint256) {
        uint256 totalAmountIn = data.totalAmountIn;
        uint256 baseAmount;

        unchecked {
            baseAmount = totalAmountIn / totalExecutions;
        }

        uint16 flexibilityBps = data.flexibilityBps;
        uint256 variation;
        if (flexibilityBps > 0) {
            unchecked {
                variation = (baseAmount * flexibilityBps) / BPS_DENOMINATOR;
            }
        }

        unchecked {
            if (executionsCompleted + 1 == totalExecutions) {
                uint256 alreadyFilled = 0;
                for (uint128 i = 0; i < executionsCompleted; i++) {
                    if (flexibilityBps > 0) {
                        alreadyFilled += i % 2 == 0
                            ? baseAmount + variation
                            : (baseAmount > variation ? baseAmount - variation : baseAmount);
                    } else {
                        alreadyFilled += baseAmount;
                    }
                }
                return totalAmountIn > alreadyFilled ? totalAmountIn - alreadyFilled : 0;
            }
        }

        if (flexibilityBps > 0) {
            unchecked {
                return executionsCompleted % 2 == 0
                    ? baseAmount + variation
                    : (baseAmount > variation ? baseAmount - variation : baseAmount);
            }
        }
        return baseAmount;
    }

    function _feeAdjustedAmount(Order calldata order, uint256 makingAmount) internal view returns (uint256 amountToSwap) {
        unchecked {
            amountToSwap = order.makerTraits.takeFeesInTokenIn()
                ? makingAmount - ((makingAmount * (protocolFeeBps + _currentKeeperFeeBps + order.referralFeeBps)) / BPS_DENOMINATOR)
                : makingAmount;
        }
    }

    function _executeSwapRoutes(
        Order calldata order,
        SwapRoutes calldata r,
        uint256 makingAmount
    ) internal returns (uint256 amountOut) {
        uint256 n = r.targets.length;
        if (n == 0) revert EmptyRoutes();
        if (n != r.callDatas.length || n != r.amounts.length) revert LengthMismatch();

        uint256 amountToSwap = _feeAdjustedAmount(order, makingAmount);
        uint256 sum;
        for (uint256 i; i < n;) {
            if (!allowedTargets[r.targets[i]]) revert TargetNotAllowed();
            sum += r.amounts[i];
            unchecked { ++i; }
        }
        if (sum != amountToSwap) revert RouteAmountMismatch();
        order.tokenIn.safeTransferFrom(order.maker, address(this), makingAmount);

        uint256 balanceBefore = order.tokenOut.balanceOf(address(this));
        for (uint256 i; i < n;) {
            address target = r.targets[i];
            uint256 amt = r.amounts[i];
            order.tokenIn.safeApprove(target, amt);
            (bool success,) = target.call(r.callDatas[i]);
            if (!success) revert SwapFailed();
            order.tokenIn.safeApprove(target, 0);
            unchecked { ++i; }
        }

        unchecked { amountOut = order.tokenOut.balanceOf(address(this)) - balanceBefore; }
        if (amountOut == 0) revert InvalidAmount();
    }

    function _finalizeFill(Order calldata order, bytes32 orderHash, address maker, uint256 makingAmount, uint256 amountOut, uint256 oraclePrice) internal {
        uint256 swapAmt = _feeAdjustedAmount(order, makingAmount);
        uint256 afterFees = _distributeFees(order, makingAmount, amountOut);
        (uint256 adjustedAmountOut, uint256 surplusCaptured) = _captureSurplus(order, swapAmt, afterFees, orderHash, oraclePrice);
        _sendToUser(order, adjustedAmountOut);
        _tryPostHook(orderHash, maker, order.tokenIn, order.tokenOut, makingAmount, amountOut, adjustedAmountOut, surplusCaptured);
    }

    function _distributeFees(Order calldata order, uint256 makingAmount, uint256 amountOut) internal returns (uint256 afterFees) {
        uint256 amount = order.makerTraits.takeFeesInTokenIn() ? makingAmount : amountOut;

        uint256 protocolFee;
        uint256 keeperFee;
        uint256 referralFee;
        uint16 kFeeBps = _currentKeeperFeeBps;

        unchecked {
            protocolFee = (amount * protocolFeeBps) / BPS_DENOMINATOR;
            keeperFee = (amount * kFeeBps) / BPS_DENOMINATOR;
            referralFee = (amount * order.referralFeeBps) / BPS_DENOMINATOR;
        }

        address feeToken = order.makerTraits.takeFeesInTokenIn() ? order.tokenIn : order.tokenOut;

        address keeperAddr = _currentKeeperRecipient != address(0) ? _currentKeeperRecipient : msg.sender;
        if (protocolFee > 0) feeToken.safeTransfer(feeCollector, protocolFee);
        if (keeperFee > 0) feeToken.safeTransfer(keeperAddr, keeperFee);
        if (referralFee > 0 && order.referrer != address(0)) feeToken.safeTransfer(order.referrer, referralFee);

        if (order.makerTraits.takeFeesInTokenIn()) {
            afterFees = amountOut;
        } else {
            afterFees = amountOut - protocolFee - keeperFee - referralFee;
        }
    }

    /// @notice Forward native ETH to `to`, reverting on failure. Shared by the
    /// swap refund/unwrap paths and the order unwrap path so the call+check
    /// sequence exists once (smaller bytecode). All callers are nonReentrant.
    function _sendETH(address to, uint256 amount) private {
        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert ETHTransferFailed();
    }

    /// @notice Unwrap WETH to native ETH, then forward it to `to`.
    function _unwrapAndSendETH(address to, uint256 amount) private {
        WETH.withdraw(amount);
        _sendETH(to, amount);
    }

    /// @notice Pay the order's proceeds to the receiver. If tokenOut is WETH
    /// and the maker requested unwrap, withdraw to native ETH and forward;
    /// otherwise transfer the ERC20.
    function _sendToUser(Order calldata order, uint256 amount) internal {
        address receiver = order.receiver != address(0) ? order.receiver : order.maker;
        if (order.tokenOut == address(WETH) && order.makerTraits.unwrapWeth()) {
            _unwrapAndSendETH(receiver, amount);
        } else {
            order.tokenOut.safeTransfer(receiver, amount);
        }
    }

    function _captureSurplus(Order calldata order, uint256 amountToSwap, uint256 amountOut, bytes32 orderHash, uint256 oraclePrice) internal returns (uint256 adjustedAmountOut, uint256 surplusProtocolShare) {
        if ((!order.makerTraits.surplusEnabled() && !globalSurplusEnabled) || oraclePrice == 0) {
            return (amountOut, 0);
        }
        uint256 expectedOut = (amountToSwap * oraclePrice) / (10 ** _decimalsOf(order.tokenIn));
        if (amountOut <= expectedOut) {
            return (amountOut, 0);
        }
        uint256 surplus;
        unchecked {
            surplus = amountOut - expectedOut;
            surplusProtocolShare = (surplus * surplusSplitBps) / BPS_DENOMINATOR;
            adjustedAmountOut = amountOut - surplusProtocolShare;
        }
        if (surplusProtocolShare > 0) {
            order.tokenOut.safeTransfer(feeCollector, surplusProtocolShare);
        }
        emit SurplusCaptured(orderHash, order.tokenOut, surplus, surplusProtocolShare, surplus - surplusProtocolShare);
    }

    function _checkReentrancy(Order calldata order, bytes32 orderHash, address maker) private view {
        uint256 rem = _checkRemainingMakingAmount(order, orderHash);
        if (rem == order.amountIn && !order.makerTraits.useBitInvalidator() && !_remainingInvalidator[maker][orderHash].isNewOrder()) revert ReentrancyDetected();
    }

    function _validateMatchSig(address maker, bytes32 hash, bytes calldata sig) private view {
        if (!orderData[hash].exists && sig.length > 0) _verifySignature(maker, hash, sig);
        else if (!orderData[hash].exists) revert BadSignature();
    }

    function _tryPostHook(bytes32 orderHash, address maker, address tokenIn, address tokenOut, uint256 amountIn, uint256 grossAmountOut, uint256 netAmountOut, uint256 surplusCaptured) internal {
        address hook = orderPostHook[orderHash];
        if (hook == address(0)) return;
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
        for (uint256 i = 1; i < len;) {
            if (!allowedTargets[targets[i]]) revert TargetNotAllowed();
            (bool s,) = targets[i].call(callDatas[i]);
            if (!s) revert SwapFailed();
            unchecked { ++i; }
        }
    }

    function pause() external onlyOwnerOrManager { _paused = true; emit Paused(msg.sender); }
    function unpause() external onlyOwnerOrManager { _paused = false; emit Unpaused(msg.sender); }
    function setPriceVerifier(address _priceVerifier) external onlyOwnerOrManager { if (_priceVerifier == address(0)) revert ZeroAddress(); priceVerifier = _priceVerifier; emit PriceVerifierSet(_priceVerifier); }

    function setManager(address _manager) external onlyOwner {
        manager = _manager;
        emit ManagerSet(_manager);
    }

    function setFallbackOracles(address[] calldata adapters) external onlyOwnerOrManager {
        delete fallbackOracles;
        uint256 n = adapters.length;
        for (uint256 i; i < n;) {
            if (adapters[i] == address(0)) revert ZeroAddress();
            fallbackOracles.push(adapters[i]);
            unchecked { ++i; }
        }
        emit FallbackOraclesSet(n);
    }

    function setPostHookGasLimit(uint256 gasLimit) external onlyOwnerOrManager {
        if (gasLimit < 50_000 || gasLimit > 5_000_000) revert InvalidParams();
        postHookGasLimit = gasLimit;
        emit PostHookGasLimitSet(gasLimit);
    }

    function setTriggerToleranceBps(uint16 bps) external onlyOwnerOrManager {
        if (bps > 1000) revert InvalidParams();
        triggerToleranceBps = bps;
        emit TriggerToleranceSet(bps);
    }

    /// same value covers both (tokenA,tokenB) and (tokenB,tokenA).
    function setPairDefaultSlippageBps(address tokenA, address tokenB, uint16 bps) external onlyOwnerOrManager {
        if (tokenA == address(0) || tokenB == address(0)) revert ZeroAddress();
        if (bps > 1000) revert InvalidParams();
        pairDefaultSlippageBps[_pairKey(tokenA, tokenB)] = bps;
        emit PairDefaultSlippageSet(tokenA, tokenB, bps);
    }

    function setGlobalDefaultSlippageBps(uint16 bps) external onlyOwnerOrManager {
        if (bps > 1000) revert InvalidParams();
        globalDefaultSlippageBps = bps;
        emit GlobalDefaultSlippageSet(bps);
    }
    function setAllowedTarget(address target, bool allowed) external onlyOwnerOrManager { allowedTargets[target] = allowed; }
    function setGlobalKeeper(address keeper, bool status) external onlyOwnerOrManager { globalKeepers[keeper] = status; }
    function setTrustedKeeper(address keeper, bool status) external onlyOwnerOrManager { trustedKeepers[keeper] = status; }
    function setAuthorizedMatcher(address matcher, bool allowed) external onlyOwnerOrManager { authorizedMatchers[matcher] = allowed; emit MatcherAuthorized(matcher, allowed); }
    function setProtocolFee(uint16 feeBps, address collector) external onlyOwnerOrManager {
        if (feeBps > 1000) revert FeeTooHigh();
        protocolFeeBps = feeBps;
        feeCollector = collector;
    }
    function setMaxKeeperFee(uint16 maxBps) external onlyOwnerOrManager {
        if (maxBps > 1000) revert FeeTooHigh();
        maxKeeperFeeBps = maxBps;
    }
    function setMaxReferralFee(uint16 feeBps) external onlyOwnerOrManager { if (feeBps > 1000) revert FeeTooHigh(); maxReferralFeeBps = feeBps; }
    function setMinExecutionValue(uint256 value) external onlyOwnerOrManager { minExecutionValue = value; }
    // _directSwapSplitBps is accepted (and bounds-checked) for ABI compatibility
    // with existing callers, but direct-swap surplus capture is not implemented,
    // so it is intentionally not stored. Wire it up here if that feature lands.
    function setSurplusSplit(uint16 _orderSplitBps, uint16 _directSwapSplitBps) external onlyOwnerOrManager { if (_orderSplitBps > BPS_DENOMINATOR || _directSwapSplitBps > BPS_DENOMINATOR) revert SurplusSplitTooHigh(); surplusSplitBps = _orderSplitBps; }
    function setGlobalSurplusEnabled(bool _enabled) external onlyOwnerOrManager { globalSurplusEnabled = _enabled; emit GlobalSurplusToggled(_enabled); }
    function setMatchingFee(uint16 _matchingFeeBps) external onlyOwnerOrManager { if (_matchingFeeBps > 100) revert FeeTooHigh(); matchingFeeBps = _matchingFeeBps; }
    function emergencyWithdraw(address token, address to, uint256 amount) external onlyOwnerOrManager { if (to == address(0)) revert ZeroAddress(); token.safeTransfer(to, amount); emit EmergencyWithdrawal(token, to, amount); }

    function DOMAIN_SEPARATOR() external view returns(bytes32) { return _domainSeparator(); }
    function bitInvalidatorForOrder(address maker, uint256 slot) external view returns (uint256) { return _bitInvalidator[maker].checkSlot(slot); }
    function remainingInvalidatorForOrder(address maker, bytes32 orderHash) external view returns (uint256) { return _remainingInvalidator[maker][orderHash].remainingSafe(0); }
    function rawRemainingInvalidatorForOrder(address maker, bytes32 orderHash) external view returns (uint256) { return RemainingInvalidator.unwrap(_remainingInvalidator[maker][orderHash]); }
    function isPaused() external view returns (bool) { return _paused; }
}
