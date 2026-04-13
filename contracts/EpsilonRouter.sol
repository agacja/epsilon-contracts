// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {EIP712} from "solady/utils/EIP712.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ReentrancyGuard} from "solady/utils/ReentrancyGuard.sol";
import {Ownable} from "solady/auth/Ownable.sol";
import {BitInvalidatorLib} from "./libraries/BitInvalidatorLib.sol";
import {RemainingInvalidatorLib, RemainingInvalidator} from "./libraries/RemainingInvalidatorLib.sol";
import {MakerTraitsLib, MakerTraits} from "./libraries/MakerTraitsLib.sol";
import {Order} from "./OrderTypes.sol";

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes memory signature) external view returns (bytes4 magicValue);
}

interface IPermit2 {
    struct PermitTransferFrom { address token; uint256 amount; }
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
    function postExecutionHook(bytes32 orderHash, address maker, address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut, uint256 surplusCaptured) external;
}

contract EpsilonRouter is EIP712, ReentrancyGuard, Ownable {
    using SafeTransferLib for address;
    using BitInvalidatorLib for BitInvalidatorLib.Data;
    using RemainingInvalidatorLib for RemainingInvalidator;
    using MakerTraitsLib for MakerTraits;

    /// @notice  split one amountToSwap across N DEX targets in parallel.
    /// @dev sum(amounts) MUST equal the caller's fee-adjusted amountToSwap. Each target is
    ///      whitelisted independently. All outputs go to tokenOut and are summed via balance delta.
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

    mapping(address => BitInvalidatorLib.Data) private _bitInvalidator;
    mapping(address => mapping(bytes32 => RemainingInvalidator)) private _remainingInvalidator;
    mapping(bytes32 => OrderData) public orderData;
    mapping(bytes32 => address) private _orderCreator;

    mapping(bytes32 => address) public designatedKeeper;

    IPermit2 public immutable PERMIT2;
    address public priceVerifier;
    address public feeCollector;

    uint16 public protocolFeeBps = 10;
    uint16 public keeperFeeBps = 5;
    uint16 public maxReferralFeeBps = 100;
    uint256 public minExecutionValue = 100e6;

    bool private _paused;

    mapping(address => bool) public allowedTargets;
    mapping(address => bool) public globalKeepers;
    mapping(address => bool) public trustedKeepers;
    mapping(address => bool) public authorizedMatchers;

    uint16 public surplusSplitBps = 5000;
    uint16 public directSwapSurplusSplitBps = 5000;
    bool public globalSurplusEnabled;
    mapping(bytes32 => address) public orderPostHook;
    uint16 public matchingFeeBps = 5;


    bytes32 private constant ORDER_TYPEHASH = keccak256("Order(uint256 salt,address maker,address receiver,address tokenIn,address tokenOut,uint256 amountIn,uint256 triggerPrice,uint256 makerTraits,address referrer,uint16 referralFeeBps)");
    uint256 private constant BPS_DENOMINATOR = 10000;
    uint256 private constant TRAIL_PERCENT_OFFSET = 128;
    uint256 private constant TRAIL_INITIALIZED_BIT = 144;
    bytes4 private constant ERC1271_MAGIC_VALUE = 0x1626ba7e;

    bytes4 private constant GET_REDSTONE_PRICE_SELECTOR = 0x36d2aa99;
    bytes4 private constant VALIDATE_SWAP_OUTPUT_SELECTOR = 0xc5ecfbd7;

    event OrderRegistered(bytes32 indexed orderHash, address indexed maker);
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
    error TrustedExecutionNotAllowed();
    error InsufficientOutput();
    error SurplusSplitTooHigh();
    error MatchAmountTooLarge();
    error NotAuthorizedMatcher();
    error EmptyRoutes();
    error RouteAmountMismatch();


    modifier whenNotPaused() {
        if (_paused) revert ContractPaused();
        _;
    }

    constructor(address _feeCollector, address _permit2, address _priceVerifier) {
        _initializeOwner(msg.sender);
        feeCollector = _feeCollector;
        PERMIT2 = IPermit2(_permit2);
        priceVerifier = _priceVerifier;
    }

    function _domainNameAndVersion() internal pure override returns (string memory name, string memory version) {
        name = "EpsilonRouter";
        version = "6";
    }

    function hashOrder(Order calldata order) public view returns (bytes32) {
        return _hashTypedData(keccak256(abi.encode(ORDER_TYPEHASH, order.salt, order.maker, order.receiver, order.tokenIn, order.tokenOut, order.amountIn, order.triggerPrice, MakerTraits.unwrap(order.makerTraits), order.referrer, order.referralFeeBps)));
    }

    // ============ KEEPER VALIDATION ============

    /// @notice Check if caller is authorized keeper for this order
    function _validateKeeper(bytes32 orderHash) internal view {
        address keeper = designatedKeeper[orderHash];
        
        if (keeper != address(0)) {
        
            if (msg.sender != keeper) revert NotDesignatedKeeper();
        } else {
            if (!globalKeepers[msg.sender]) revert InvalidKeeper();
        }
    }
    
    /// @notice Check if validation should be skipped (trustKeeper + designated keeper)
    function _shouldSkipValidation(Order calldata order, bytes32 orderHash) internal view returns (bool) {
        if (!order.makerTraits.trustKeeper()) return false;
        
        address keeper = designatedKeeper[orderHash];
        // Only skip if trustKeeper is set AND caller is the designated keeper
        return keeper != address(0) && msg.sender == keeper;
    }

    // ============ REDSTONE FORWARDING ============

    function _forwardRedstoneCall(bytes4 selector, address verifier) internal returns (uint256 result) {
        assembly {
            let originalMemPtr := mload(0x40)
            let ptr := originalMemPtr
            mstore(ptr, selector)
            let calldataLen := calldatasize()
            calldatacopy(add(ptr, 0x04), 0x04, sub(calldataLen, 0x04))
            let success := staticcall(gas(), verifier, ptr, calldataLen, ptr, 0x20)
            if iszero(success) { returndatacopy(0, 0, returndatasize()) revert(0, returndatasize()) }
            result := mload(ptr)
            mstore(0x40, originalMemPtr)
        }
    }

    function _getRedstonePrice(address tokenIn, address tokenOut) internal returns (uint256 price) {
        address verifier = priceVerifier;
        if (verifier == address(0)) return 0;
        IEpsilonPriceVerifier(verifier).setPriceContext(tokenIn, tokenOut);
        price = _forwardRedstoneCall(GET_REDSTONE_PRICE_SELECTOR, verifier);
        if (price > type(uint128).max) revert PriceTooHigh();
    }

    function _validateSwapOutput(
        address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut,
        uint256 maxSlippageOverride, bool isStopLoss, bool skipValidation
    ) internal {
        address verifier = priceVerifier;
        if (verifier == address(0)) return;
        if (skipValidation) { IEpsilonPriceVerifier(verifier).setSkipValidationContext(); }
        else { IEpsilonPriceVerifier(verifier).setSwapValidationContext(tokenIn, tokenOut, amountIn, amountOut, maxSlippageOverride, isStopLoss); }
        _forwardRedstoneCall(VALIDATE_SWAP_OUTPUT_SELECTOR, verifier);
    }

    // ============ Registration ============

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
        
        // Safe: totalAmountIn and totalExecutions are uint128, division cannot overflow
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
    
    /// @notice Maker can update designated keeper
    function setOrderDesignatedKeeper(Order calldata order, address newKeeper) external {
        bytes32 orderHash = hashOrder(order);
        if (!orderData[orderHash].exists) revert InvalidatedOrder();
        if (msg.sender != order.maker) revert Unauthorized();
        
        designatedKeeper[orderHash] = newKeeper;
        emit DesignatedKeeperSet(orderHash, newKeeper);
    }

    // ============ Execution ============

    function fillOrder(
        Order calldata order,
        bytes calldata signature,
        SwapRoutes calldata routes
    ) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;

        _validateMatchSig(maker, orderHash, signature);
        _checkReentrancy(order, orderHash, maker);

        _validateKeeper(orderHash);
        if (order.makerTraits.isExpired()) revert OrderExpired();

        uint256 currentPrice = _getRedstonePrice(order.tokenIn, order.tokenOut);
        if (!_isOrderReady(order, currentPrice)) revert OrderNotReady();

        uint256 makingAmount = order.makerTraits.useBitInvalidator()
            ? order.amountIn
            : _checkRemainingMakingAmount(order, orderHash);
        if (makingAmount == 0) revert SwapWithZeroAmount();
        _invalidateOrder(order, orderHash, makingAmount, makingAmount, maker);
        amountOut = _executeSwapRoutes(order, routes, makingAmount);

        bool skipValidation = _shouldSkipValidation(order, orderHash);
        _validateSwapOutput(order.tokenIn, order.tokenOut, makingAmount, amountOut, 0, order.makerTraits.isStopLoss(), skipValidation);

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice);
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
    }

    function executeDcaOrder(Order calldata order, bytes calldata signature, DcaExecutionParams calldata params) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;
        OrderData storage data = orderData[orderHash];
        
        if (data.slot2 == 0 && !data.exists) {
            _verifySignature(maker, orderHash, signature);
            if (!order.makerTraits.allowMultipleFills()) revert NotDcaOrder();
            if (params.intervalSeconds == 0 || params.totalExecutions == 0) revert InvalidParams();
            if (params.flexibilityBps > 2000) revert InvalidParams();
            
            // Safe: uint128 division cannot overflow
            uint256 baseAmount;
            unchecked {
                baseAmount = params.totalAmountIn / params.totalExecutions;
            }
            if (baseAmount != order.amountIn) revert DcaAmountMismatch();
            
            // Safe: bit packing with bounded uint128 values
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
        
        // Safe: bit unpacking operations
        unchecked {
            storedTotalExecutions = uint128(slot1 >> 128);
            executionsCompleted = uint128(slot2);
            lastExecutionTime = uint128(slot2 >> 128);
        }
        
        if (storedIntervalSeconds == 0 || storedTotalExecutions == 0) revert InvalidParams();
        if (executionsCompleted >= storedTotalExecutions) revert DcaCompleted();
        
        _validateKeeper(orderHash);
        if (order.makerTraits.isExpired()) revert OrderExpired();
        
        // Safe: timestamp addition with reasonable interval values cannot overflow
        unchecked { 
            if (lastExecutionTime > 0 && block.timestamp < lastExecutionTime + storedIntervalSeconds) revert IntervalNotPassed(); 
        }
        
        uint256 currentPrice = _getRedstonePrice(order.tokenIn, order.tokenOut);
        
        if (order.triggerPrice > 0 && !data.triggerReached) {
            bool triggerMet = order.makerTraits.isStopLoss() ? currentPrice <= order.triggerPrice : currentPrice >= order.triggerPrice;
            if (!triggerMet) revert OrderNotReady();
            if (data.shortCircuit) data.triggerReached = true;
        }
        
        uint256 makingAmount = _calculateDcaAmount(data, executionsCompleted, storedTotalExecutions);
        if (makingAmount == 0) revert SwapWithZeroAmount();
        amountOut = _executeSwapRoutes(order, params.routes, makingAmount);

        bool skipValidation = _shouldSkipValidation(order, orderHash);
        _validateSwapOutput(order.tokenIn, order.tokenOut, makingAmount, amountOut, 0, order.makerTraits.isStopLoss(), skipValidation);

        // Safe: executionsCompleted < storedTotalExecutions checked above, timestamp fits in uint128
        unchecked {
            data.slot2 = (uint256(block.timestamp) << 128) | uint256(executionsCompleted + 1);
        }
        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice);

        // Safe: executionsCompleted + 1 cannot overflow due to prior check, subtraction safe
        unchecked {
            uint256 remaining = storedTotalExecutions - (executionsCompleted + 1);
            emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, remaining);
            if (executionsCompleted + 1 >= storedTotalExecutions) { delete orderData[orderHash]; delete _orderCreator[orderHash]; }
        }
    }

    function executeTrailingStop(Order calldata order, bytes calldata signature, TrailingExecutionParams calldata params) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;
        OrderData storage data = orderData[orderHash];
        
        if (!data.exists) {
            _verifySignature(maker, orderHash, signature);
            if (!order.makerTraits.isTrailing()) revert NotTrailingOrder();
            if (params.trailPercent == 0 || params.trailPercent > 10000) revert InvalidTrailPercent();
            if (params.designatedKeeper == address(0)) revert ZeroAddress();
            
            // Safe: uint16 shifted by 128 cannot overflow
            unchecked {
                data.slot1 = uint256(params.trailPercent) << TRAIL_PERCENT_OFFSET;
            }
            data.exists = true;
            _orderCreator[orderHash] = maker;
            designatedKeeper[orderHash] = params.designatedKeeper;
        }

        uint256 slot1 = data.slot1;
        
        // Safe: bit check operation
        unchecked {
            if ((slot1 & (uint256(1) << TRAIL_INITIALIZED_BIT)) == 0) revert NotInitialized();
        }
        
        _checkReentrancy(order, orderHash, maker);
        // Trailing stop must use designated keeper
        address keeper = designatedKeeper[orderHash];
        if (keeper == address(0) || msg.sender != keeper) revert NotDesignatedKeeper();
        
        if (order.makerTraits.isExpired()) revert OrderExpired();
        
        uint256 currentPrice = _getRedstonePrice(order.tokenIn, order.tokenOut);
        
        uint128 highWaterMark = uint128(slot1);
        uint16 storedTrailPercent;
        uint256 triggerPrice;
        
        // Safe: bit extraction and percentage calculation with bounded values
        unchecked {
            storedTrailPercent = uint16((slot1 >> TRAIL_PERCENT_OFFSET) & 0xFFFF);
            // highWaterMark <= type(uint128).max, storedTrailPercent <= 10000
            // multiplication fits in uint256, division is safe
            triggerPrice = (uint256(highWaterMark) * (BPS_DENOMINATOR - storedTrailPercent)) / BPS_DENOMINATOR;
        }
        if (currentPrice > triggerPrice) revert OrderNotReady();
        
        uint256 makingAmount = order.amountIn;
        if (makingAmount == 0) revert SwapWithZeroAmount();
        _invalidateOrder(order, orderHash, order.amountIn, makingAmount, maker);
        amountOut = _executeSwapRoutes(order, params.routes, makingAmount);

        bool skipValidation = _shouldSkipValidation(order, orderHash);
        _validateSwapOutput(order.tokenIn, order.tokenOut, makingAmount, amountOut, 0, true, skipValidation);

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice);
        delete orderData[orderHash];
        delete designatedKeeper[orderHash];
        delete orderPostHook[orderHash];
        delete _orderCreator[orderHash];
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
    }

    /// @notice Update trailing stop high water mark - supports signature-based auto-registration
    /// @param order The order struct
    /// @param signature Maker's signature (required if order not registered, empty if already registered)
    /// @param initParams Trail percent and designated keeper (only used if registering new order)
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
        if (msg.sender != keeper && msg.sender != order.maker) revert Unauthorized();
        uint16 tp; bool init; uint128 hwm;
        unchecked { tp = uint16((data.slot1 >> TRAIL_PERCENT_OFFSET) & 0xFFFF); init = (data.slot1 & (uint256(1) << TRAIL_INITIALIZED_BIT)) != 0; hwm = uint128(data.slot1); }
        if (tp == 0) revert NotTrailingStop();
        uint256 currentPrice = _getRedstonePrice(order.tokenIn, order.tokenOut);
        if (!init || currentPrice > hwm) {
            unchecked { data.slot1 = currentPrice | (uint256(tp) << TRAIL_PERCENT_OFFSET) | (uint256(1) << TRAIL_INITIALIZED_BIT); }
            emit TrailingStopUpdated(orderHash, currentPrice);
        }
    }

    function executeTrusted(Order calldata order, bytes calldata signature, address[] calldata targets, bytes[] calldata callDatas) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (!trustedKeepers[msg.sender]) revert InvalidKeeper();
        if (!order.makerTraits.trustKeeper()) revert TrustedExecutionNotAllowed();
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
        // Safe: BPS values are bounded (max ~2000 total), multiplication/division safe
        unchecked {
            amountToSwap = order.makerTraits.takeFeesInTokenIn()
                ? makingAmount - ((makingAmount * (protocolFeeBps + keeperFeeBps + order.referralFeeBps)) / BPS_DENOMINATOR)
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

        // Enforce minimum output based on maker's slippage tolerance
        // Even for trusted execution
        if (order.triggerPrice > 0) {
            uint256 maxSlippage = order.makerTraits.maxSlippageBps();
            if (maxSlippage == 0) maxSlippage = 500; // Default 5% if not set
            // Calculate minimum acceptable output: amountIn * triggerPrice * (1 - slippage)
            // triggerPrice uses same scaling as oracle: tokenOut per tokenIn scaled by 10^decimalsIn
            uint256 expectedOut = (amountToSwap * order.triggerPrice) / (10 ** IERC20Metadata(order.tokenIn).decimals());
            uint256 minOutput = (expectedOut * (BPS_DENOMINATOR - maxSlippage)) / BPS_DENOMINATOR;
            if (amountOut < minOutput) revert InsufficientOutput();
        }

        // Trusted keepers skip oracle validation but minimum output is still enforced above
        _validateSwapOutput(order.tokenIn, order.tokenOut, amountToSwap, amountOut, 0, order.makerTraits.isStopLoss(), true);

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, 0);
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
    }



    /// @notice Instant aggregator-style swap: splits amountIn across N DEX routes in parallel.
    /// @dev sum(routes.amounts) must equal amountIn - protocolFee.
    function swap(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 minAmountOut,
        SwapRoutes calldata routes
    ) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (amountIn == 0) revert SwapWithZeroAmount();
        uint256 n = routes.targets.length;
        if (n == 0) revert EmptyRoutes();
        if (n != routes.callDatas.length || n != routes.amounts.length) revert LengthMismatch();

        uint256 fee; uint256 amountToSwap;
        unchecked { fee = (amountIn * protocolFeeBps) / BPS_DENOMINATOR; amountToSwap = amountIn - fee; }

        // Phase 1: validate whitelist + sum
        uint256 sum;
        for (uint256 i; i < n;) {
            if (!allowedTargets[routes.targets[i]]) revert TargetNotAllowed();
            sum += routes.amounts[i];
            unchecked { ++i; }
        }
        if (sum != amountToSwap) revert RouteAmountMismatch();

        // Phase 2: pull, fee, execute
        tokenIn.safeTransferFrom(msg.sender, address(this), amountIn);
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

        if (directSwapSurplusSplitBps > 0 && amountOut > minAmountOut) {
            uint256 surplus; uint256 protocolShare;
            unchecked {
                surplus = amountOut - minAmountOut;
                protocolShare = (surplus * directSwapSurplusSplitBps) / BPS_DENOMINATOR;
                amountOut = amountOut - protocolShare;
            }
            if (protocolShare > 0) tokenOut.safeTransfer(feeCollector, protocolShare);
            emit SurplusCaptured(bytes32(0), tokenOut, surplus, protocolShare, surplus - protocolShare);
        }

        tokenOut.safeTransfer(msg.sender, amountOut);
        emit Swapped(msg.sender, tokenIn, tokenOut, amountIn, amountOut);
    }

    // ============ Matcher Primitives ============
    // Privileged entry points for whitelisted matcher modules.
    // A matcher can invalidate + pull funds + distribute fees for a maker-signed order,
    // but ONLY within the bounds of the signature the maker already authorized.

    modifier onlyAuthorizedMatcher() {
        if (!authorizedMatchers[msg.sender]) revert NotAuthorizedMatcher();
        _;
    }

    /// @notice Execute a single P2P match leg: validate, invalidate, pull + distribute + transfer net.
    /// @dev Callable only by a whitelisted matcher module. Uses matching fee schedule.
    function matcherPullLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 fillAmount,
        address recipient,
        address keeperRecipient
    ) external nonReentrant whenNotPaused onlyAuthorizedMatcher returns (uint256 netToRecipient, uint256 oraclePrice) {
        if (fillAmount == 0) revert SwapWithZeroAmount();
        bytes32 orderHash = hashOrder(order);
        _validateMatchSig(order.maker, orderHash, signature);
        if (order.makerTraits.isExpired()) revert OrderExpired();

        uint256 remaining = _checkRemainingMakingAmount(order, orderHash);
        if (fillAmount > remaining) revert MatchAmountTooLarge();

        oraclePrice = _getRedstonePrice(order.tokenIn, order.tokenOut);
        if (oraclePrice == 0) revert OrderNotReady();
        if (order.triggerPrice != 0 && !_isOrderReady(order, oraclePrice)) revert OrderNotReady();

        _invalidateOrder(order, orderHash, remaining, fillAmount, order.maker);
        netToRecipient = _matcherDistribute(order.tokenIn, order.maker, recipient, fillAmount, order.referrer, order.referralFeeBps, keeperRecipient);
    }

    /// @notice Execute a hybrid ring leg: ring P2P + DEX overflow, invalidated atomically.
    function matcherExecuteHybridLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 ringAmount,
        uint256 overflowAmount,
        address recipient,
        address keeperRecipient,
        SwapRoutes calldata overflowRoutes
    ) external nonReentrant whenNotPaused onlyAuthorizedMatcher returns (uint256 ringNet, uint256 overflowOut, uint256 oraclePrice) {
        if (ringAmount == 0) revert SwapWithZeroAmount();
        bytes32 orderHash = hashOrder(order);
        _validateMatchSig(order.maker, orderHash, signature);
        if (order.makerTraits.isExpired()) revert OrderExpired();

        uint256 totalFill = ringAmount + overflowAmount;
        uint256 remaining = _checkRemainingMakingAmount(order, orderHash);
        if (totalFill > remaining) revert MatchAmountTooLarge();

        oraclePrice = _getRedstonePrice(order.tokenIn, order.tokenOut);
        if (oraclePrice == 0) revert OrderNotReady();
        if (order.triggerPrice != 0 && !_isOrderReady(order, oraclePrice)) revert OrderNotReady();

        _invalidateOrder(order, orderHash, remaining, totalFill, order.maker);

        ringNet = _matcherDistribute(order.tokenIn, order.maker, recipient, ringAmount, order.referrer, order.referralFeeBps, keeperRecipient);

        if (overflowAmount > 0) {
            overflowOut = _executeSwapRoutes(order, overflowRoutes, overflowAmount);
            bool skipValidation = _shouldSkipValidation(order, orderHash);
            _validateSwapOutput(order.tokenIn, order.tokenOut, overflowAmount, overflowOut, 0, order.makerTraits.isStopLoss(), skipValidation);
            _finalizeFill(order, orderHash, order.maker, overflowAmount, overflowOut, oraclePrice);
            emit OrderFilled(orderHash, order.maker, keeperRecipient, overflowAmount, overflowOut, 0);
        }
    }

    /// @dev Internal: pulls amount from maker, distributes match fees, transfers net to recipient.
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
        unchecked {
            pFee = (amount * matchingFeeBps) / BPS_DENOMINATOR;
            kFee = (amount * keeperFeeBps) / BPS_DENOMINATOR;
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
            // Safe: nonce bit operations
            uint256 inv;
            unchecked {
                inv = _bitInvalidator[msg.sender].massInvalidate(makerTraits.nonce(), 0); 
            }
            emit BitInvalidatorUpdated(msg.sender, makerTraits.nonce() >> 8, inv); 
        }
        else { 
            _remainingInvalidator[msg.sender][orderHash] = RemainingInvalidatorLib.fullyFilled(); 
            emit OrderCancelled(orderHash); 
        }
        // Only delete metadata if caller is the order creator (prevents griefing)
        if (_orderCreator[orderHash] == msg.sender) {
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

    // ============ Internal ============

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
        _validateOrderParams(order);
        orderHash = hashOrder(order);
        if (orderData[orderHash].exists) revert AlreadyRegistered();
        orderData[orderHash].exists = true;
        _orderCreator[orderHash] = order.maker;
        if (_keeper != address(0)) { designatedKeeper[orderHash] = _keeper; emit DesignatedKeeperSet(orderHash, _keeper); }
        emit OrderRegistered(orderHash, order.maker);
    }

    function _validateOrderParams(Order calldata order) private view {
        if (order.amountIn < minExecutionValue) revert ExecutionTooSmall();
        if (order.referralFeeBps > maxReferralFeeBps) revert ReferralFeeTooHigh();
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

    function _isOrderReady(Order calldata order, uint256 currentPrice) internal pure returns (bool) {
        if (order.triggerPrice == 0) return true;
        return order.makerTraits.isStopLoss() ? currentPrice <= order.triggerPrice : currentPrice >= order.triggerPrice;
    }

    function _calculateDcaAmount(OrderData storage data, uint128 executionsCompleted, uint128 totalExecutions) internal view returns (uint256) {
        uint256 totalAmountIn = data.totalAmountIn;
        uint256 baseAmount;
        
        // Safe: division cannot overflow
        unchecked {
            baseAmount = totalAmountIn / totalExecutions;
        }
        unchecked {
            if (executionsCompleted + 1 == totalExecutions) {
                // Return remainder for last execution
                return totalAmountIn - (baseAmount * executionsCompleted);
            }
        }
        
        uint16 flexibilityBps = data.flexibilityBps;
        if (flexibilityBps > 0) { 
            uint256 variation;

            unchecked {
                variation = (baseAmount * flexibilityBps) / BPS_DENOMINATOR; 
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
                ? makingAmount - ((makingAmount * (protocolFeeBps + keeperFeeBps + order.referralFeeBps)) / BPS_DENOMINATOR)
                : makingAmount;
        }
    }

    /// @dev Aggregator-style parallel swap: validates routes, pulls tokenIn once, executes each
    ///      route with its own slice of tokenIn, sums tokenOut via balance delta.
    ///      Pre-validates sum + whitelist before any state change (checks-effects-interactions).
    function _executeSwapRoutes(
        Order calldata order,
        SwapRoutes calldata r,
        uint256 makingAmount
    ) internal returns (uint256 amountOut) {
        uint256 n = r.targets.length;
        if (n == 0) revert EmptyRoutes();
        if (n != r.callDatas.length || n != r.amounts.length) revert LengthMismatch();

        uint256 amountToSwap = _feeAdjustedAmount(order, makingAmount);

        // Phase 1: validate whitelist + sum (pure reads, no mutation)
        uint256 sum;
        for (uint256 i; i < n;) {
            if (!allowedTargets[r.targets[i]]) revert TargetNotAllowed();
            sum += r.amounts[i];
            unchecked { ++i; }
        }
        if (sum != amountToSwap) revert RouteAmountMismatch();

        // Phase 2: pull maker funds once + execute each route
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
        (uint256 adjustedAmountOut, uint256 surplusCaptured) = _captureSurplus(order, swapAmt, amountOut, orderHash, oraclePrice);
        _distributeFees(order, makingAmount, amountOut, adjustedAmountOut);
        _tryPostHook(orderHash, maker, order.tokenIn, order.tokenOut, makingAmount, amountOut, surplusCaptured);
    }

    function _distributeFees(Order calldata order, uint256 makingAmount, uint256 amountOut, uint256 adjustedAmountOut) internal {
        uint256 amount = order.makerTraits.takeFeesInTokenIn() ? makingAmount : adjustedAmountOut;

        uint256 protocolFee;
        uint256 keeperFee;
        uint256 referralFee;
        uint256 userAmount;

        // Safe: BPS values are bounded (protocolFeeBps <= 1000, keeperFeeBps <= 1000, referralFeeBps <= 1000)
        // Total fees <= 3000 BPS = 30%, so userAmount is always positive
        unchecked {
            protocolFee = (amount * protocolFeeBps) / BPS_DENOMINATOR;
            keeperFee = (amount * keeperFeeBps) / BPS_DENOMINATOR;
            referralFee = (amount * order.referralFeeBps) / BPS_DENOMINATOR;
            userAmount = amount - protocolFee - keeperFee - referralFee;
        }

        address feeToken = order.makerTraits.takeFeesInTokenIn() ? order.tokenIn : order.tokenOut;
        address receiver = order.receiver != address(0) ? order.receiver : order.maker;

        if (protocolFee > 0) feeToken.safeTransfer(feeCollector, protocolFee);
        if (keeperFee > 0) feeToken.safeTransfer(msg.sender, keeperFee);
        if (referralFee > 0 && order.referrer != address(0)) feeToken.safeTransfer(order.referrer, referralFee);
        order.tokenOut.safeTransfer(receiver, order.makerTraits.takeFeesInTokenIn() ? adjustedAmountOut : userAmount);
    }

    function _captureSurplus(Order calldata order, uint256 amountToSwap, uint256 amountOut, bytes32 orderHash, uint256 oraclePrice) internal returns (uint256 adjustedAmountOut, uint256 surplusProtocolShare) {
        if ((!order.makerTraits.surplusEnabled() && !globalSurplusEnabled) || oraclePrice == 0) {
            return (amountOut, 0);
        }
        // Oracle-based expected output (tamper-proof, not controlled by maker)
        // oraclePrice = (priceIn * 10^decimalsOut) / priceOut (from Redstone verifier)
        // expectedOut = amountToSwap * oraclePrice / 10^decimalsIn
        uint8 decimalsIn = IERC20Metadata(order.tokenIn).decimals();
        uint256 expectedOut = (amountToSwap * oraclePrice) / (10 ** decimalsIn);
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

    function _tryPostHook(bytes32 orderHash, address maker, address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut, uint256 surplusCaptured) internal {
        address hook = orderPostHook[orderHash];
        if (hook == address(0)) return;
        try IPostExecutionHook(hook).postExecutionHook{gas: 100_000}(orderHash, maker, tokenIn, tokenOut, amountIn, amountOut, surplusCaptured) {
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
        // Safe: i bounded by array length, starts at 1
        for (uint256 i = 1; i < len;) {
            if (!allowedTargets[targets[i]]) revert TargetNotAllowed();
            (bool s,) = targets[i].call(callDatas[i]);
            if (!s) revert SwapFailed();
            unchecked { ++i; }
        }
    }

    // ============ Admin ============

    function pause() external onlyOwner { _paused = true; emit Paused(msg.sender); }
    function unpause() external onlyOwner { _paused = false; emit Unpaused(msg.sender); }
    function setPriceVerifier(address _priceVerifier) external onlyOwner { if (_priceVerifier == address(0)) revert ZeroAddress(); priceVerifier = _priceVerifier; emit PriceVerifierSet(_priceVerifier); }
    function setAllowedTarget(address target, bool allowed) external onlyOwner { allowedTargets[target] = allowed; }
    function setGlobalKeeper(address keeper, bool status) external onlyOwner { globalKeepers[keeper] = status; }
    function setTrustedKeeper(address keeper, bool status) external onlyOwner { trustedKeepers[keeper] = status; }
    function setAuthorizedMatcher(address matcher, bool allowed) external onlyOwner { authorizedMatchers[matcher] = allowed; emit MatcherAuthorized(matcher, allowed); }
    function setProtocolFee(uint16 feeBps, uint16 _keeperFeeBps, address collector) external onlyOwner { if (feeBps > 1000 || _keeperFeeBps > 1000) revert FeeTooHigh(); protocolFeeBps = feeBps; keeperFeeBps = _keeperFeeBps; feeCollector = collector; }
    function setMaxReferralFee(uint16 feeBps) external onlyOwner { if (feeBps > 1000) revert FeeTooHigh(); maxReferralFeeBps = feeBps; }
    function setMinExecutionValue(uint256 value) external onlyOwner { minExecutionValue = value; }
    function setSurplusSplit(uint16 _orderSplitBps, uint16 _directSwapSplitBps) external onlyOwner { if (_orderSplitBps > BPS_DENOMINATOR || _directSwapSplitBps > BPS_DENOMINATOR) revert SurplusSplitTooHigh(); surplusSplitBps = _orderSplitBps; directSwapSurplusSplitBps = _directSwapSplitBps; }
    function setGlobalSurplusEnabled(bool _enabled) external onlyOwner { globalSurplusEnabled = _enabled; emit GlobalSurplusToggled(_enabled); }
    function setMatchingFee(uint16 _matchingFeeBps) external onlyOwner { if (_matchingFeeBps > 100) revert FeeTooHigh(); matchingFeeBps = _matchingFeeBps; }
    function emergencyWithdraw(address token, address to, uint256 amount) external onlyOwner { if (to == address(0)) revert ZeroAddress(); token.safeTransfer(to, amount); emit EmergencyWithdrawal(token, to, amount); }

    // ============ View ============

    function DOMAIN_SEPARATOR() external view returns(bytes32) { return _domainSeparator(); }
    function bitInvalidatorForOrder(address maker, uint256 slot) external view returns (uint256) { return _bitInvalidator[maker].checkSlot(slot); }
    function remainingInvalidatorForOrder(address maker, bytes32 orderHash) external view returns (uint256) { return _remainingInvalidator[maker][orderHash].remainingSafe(0); }
    function rawRemainingInvalidatorForOrder(address maker, bytes32 orderHash) external view returns (uint256) { return RemainingInvalidator.unwrap(_remainingInvalidator[maker][orderHash]); }
    function isPaused() external view returns (bool) { return _paused; }
}
