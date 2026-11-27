// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EpsilonRouterBase, IPermit2, IWETH} from "./EpsilonRouterBase.sol";
import {Order} from "./OrderTypes.sol";
import {MakerTraits, TraitsLib} from "./libraries/TraitsLib.sol";
import {RemainingInvalidatorLib, RemainingInvalidator} from "./libraries/RemainingInvalidatorLib.sol";
import {InvalidationLib} from "./libraries/InvalidationLib.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {OracleLib} from "./libraries/OracleLib.sol";
import {FullMath} from "v3-core/libraries/FullMath.sol";
import {EpsilonRouterExecution} from "./EpsilonRouterExecution.sol";

contract EpsilonRouter is EpsilonRouterBase {
    using SafeTransferLib for address;
    using InvalidationLib for InvalidationLib.Data;
    using RemainingInvalidatorLib for RemainingInvalidator;
    using TraitsLib for MakerTraits;
    address public immutable executionModule;
    constructor(address feeCollector_, address permit2_, address verifier_, address weth_)
        EpsilonRouterBase(feeCollector_, permit2_, verifier_, weth_)
    {
        executionModule = address(new EpsilonRouterExecution(feeCollector_, permit2_, verifier_, weth_));
    }

    function _emitConfig(address subject, uint256 value) private {
        emit ConfigUpdated(msg.sig, subject, value);
    }

    function _delegateExecution() private {
        address target = executionModule;
        assembly ("memory-safe") {
            let p := mload(0x40)
            calldatacopy(p, 0, calldatasize())
            let ok := delegatecall(gas(), target, p, calldatasize(), 0, 0)
            returndatacopy(p, 0, returndatasize())
            if iszero(ok) { revert(p, returndatasize()) }
            return(p, returndatasize())
        }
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
        uint32 flexibilityPpm,
        bool shortCircuit,
        address _designatedKeeper
    ) external returns (bytes32 orderHash) {
        _validateOrderParams(order);
        if (!order.makerTraits.allowMultipleFills()) revert NotDcaOrder();
        // bound protects packed slot1 union with trailing layout
        if (intervalSeconds == 0 || totalExecutions == 0 || totalExecutions >= (1 << 24)) revert InvalidParams();
        if (flexibilityPpm > 200_000) revert InvalidParams();

        uint256 baseAmount;
        unchecked {
            baseAmount = totalAmountIn / totalExecutions;
        }
        if (baseAmount != order.amountIn) revert DcaAmountMismatch();

        orderHash = _registerBase(order, _designatedKeeper);
        OrderData storage data = orderData[orderHash];
        unchecked { data.slot1 = (uint256(totalExecutions) << 128) | uint256(intervalSeconds); }
        data.totalAmountIn = totalAmountIn;
        data.flexibilityPpm = flexibilityPpm;
        data.shortCircuit = shortCircuit;
    }

    function registerTrailingStopOrder(Order calldata order, uint32 trailPpm, address _designatedKeeper) external returns (bytes32 orderHash) {
        if (!order.makerTraits.isTrailing()) revert NotTrailingOrder();
        if (trailPpm == 0 || trailPpm > PPM_DENOMINATOR) revert InvalidTrailPercent();
        if (_designatedKeeper == address(0)) revert ZeroAddress();
        orderHash = _registerBase(order, _designatedKeeper);
        unchecked { orderData[orderHash].slot1 = uint256(trailPpm) << TRAIL_PPM_OFFSET; }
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
        uint32 keeperFeePpm
    ) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        if (order.referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0); // reset before the msg.sender-fallback read (multi-leg txs)
        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;

        _validateMatchSig(maker, orderHash, signature);
        _checkReentrancy(order, orderHash, maker);

        _validateKeeper(orderHash);
        if (order.makerTraits.allowMultipleFills()) revert NotDcaOrder();
        if (order.makerTraits.isTrailing()) revert NotTrailingOrder();
        if (order.makerTraits.isExpired()) revert OrderExpired();
        _checkExecutionSize(order.tokenIn, order.amountIn);

        uint256 currentPrice = _oraclePrice(order);
        if (currentPrice > 0) {
            if (!_isOrderReady(order, currentPrice)) revert OrderNotReady();
        }

        uint256 makingAmount = order.makerTraits.useBitInvalidator()
            ? order.amountIn
            : _checkRemainingMakingAmount(order, orderHash);
        if (makingAmount == 0) revert SwapWithZeroAmount();
        _invalidateOrder(order, orderHash, makingAmount, makingAmount, maker);
        uint256 validationInput = _feeAdjustedAmount(order, makingAmount);
        amountOut = _executeSwapRoutes(order, routes, makingAmount, validationInput);

        bool skipValidation = currentPrice == 0 || _shouldSkipValidation(order, orderHash);
        uint256 maxSlippage = _effectiveSlippage(order);
        (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, validationInput, amountOut, skipValidation ? 0 : maxSlippage, order.makerTraits.isStopLoss(), skipValidation, decIn, decOut);
        _enforceQuoteBoundedTrigger(order, currentPrice, makingAmount, amountOut, maxSlippage);

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice, validationInput);
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
    }

    function executeDcaOrder(Order calldata order, bytes calldata signature, DcaExecutionParams calldata params, uint32 keeperFeePpm) external returns (uint256 amountOut) {
        _delegateExecution();
    }

    function executeTrailingStop(Order calldata order, bytes calldata signature, TrailingExecutionParams calldata params, uint32 keeperFeePpm) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        if (order.referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0);
        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;
        OrderData storage data = orderData[orderHash];

        if (!data.exists) revert NotInitialized();

        if (!order.makerTraits.isTrailing()) revert NotTrailingOrder();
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

        uint256 currentPrice = _oraclePrice(order);

        uint128 highWaterMark = uint128(slot1);
        uint32 storedTrailPpm;
        uint256 triggerPrice;

        unchecked {
            storedTrailPpm = uint32((slot1 >> TRAIL_PPM_OFFSET) & TRAIL_PPM_MASK);
            triggerPrice = (uint256(highWaterMark) * (PPM_DENOMINATOR - storedTrailPpm)) / PPM_DENOMINATOR;
        }
            uint256 trailBand = (triggerPrice * triggerTolerancePpm) / PPM_DENOMINATOR;
        if (currentPrice > 0) {
            if (_stopReference(order, currentPrice) > triggerPrice + trailBand) revert OrderNotReady();
        }

        uint256 makingAmount = order.amountIn;
        if (makingAmount == 0) revert SwapWithZeroAmount();
        _invalidateOrder(order, orderHash, order.amountIn, makingAmount, maker);
        uint256 validationInput = _feeAdjustedAmount(order, makingAmount);
        amountOut = _executeSwapRoutes(order, params.routes, makingAmount, validationInput);

        bool skipValidation = _shouldSkipValidation(order, orderHash);
        (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, validationInput, amountOut, skipValidation ? 0 : _effectiveSlippage(order), true, skipValidation, decIn, decOut);

        _enforceQuoteBoundedTrigger(order, currentPrice, makingAmount, amountOut, _effectiveSlippage(order));
        if (currentPrice == 0) {
            uint256 expectedOut = (validationInput * triggerPrice) / (10 ** _decimalsCommitted(order.tokenIn));
            uint256 minOutput = (expectedOut * (PPM_DENOMINATOR - _effectiveSlippage(order))) / PPM_DENOMINATOR;
            if (amountOut < minOutput) revert InsufficientOutput();
        }

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice, validationInput);
        delete orderData[orderHash];
        delete designatedKeeper[orderHash];
        delete orderPostHook[orderHash];
        delete _orderCreator[orderHash];
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
    }

    function updateTrailingStopHighWaterMark(
        Order calldata order, bytes calldata signature, TrailingInitParams calldata initParams, uint256 attestedPrice
    ) external whenNotPaused {
        bytes32 orderHash = hashOrder(order);
        OrderData storage data = orderData[orderHash];
        if (!data.exists) {
            _verifySignature(order.maker, orderHash, signature);
            _validateOrderParams(order);
            if (!order.makerTraits.isTrailing()) revert NotTrailingOrder();
            if (initParams.trailPpm == 0 || initParams.trailPpm > PPM_DENOMINATOR) revert InvalidTrailPercent();
            if (initParams.designatedKeeper == address(0)) revert ZeroAddress();
            unchecked { data.slot1 = uint256(initParams.trailPpm) << TRAIL_PPM_OFFSET; }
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

        if (!order.makerTraits.isTrailing()) revert NotTrailingOrder();
        uint32 tp; bool init; uint128 hwm;
        unchecked { tp = uint32((data.slot1 >> TRAIL_PPM_OFFSET) & TRAIL_PPM_MASK); init = (data.slot1 & (uint256(1) << TRAIL_INITIALIZED_BIT)) != 0; hwm = uint128(data.slot1); }
        if (tp == 0) revert NotTrailingStop();
        uint256 currentPrice = _oraclePrice(order);
        if (currentPrice == 0) {
            if (msg.sender != keeper && !trustedKeepers[msg.sender] && msg.sender != order.maker) revert Unauthorized();
            currentPrice = attestedPrice;
        }
        if (currentPrice == 0) revert OracleLib.NoOracleAvailable();

        if (currentPrice > type(uint128).max) revert PriceTooHigh();
        if (!init || currentPrice > hwm) {
            unchecked { data.slot1 = currentPrice | (uint256(tp) << TRAIL_PPM_OFFSET) | (uint256(1) << TRAIL_INITIALIZED_BIT); }
            emit TrailingStopUpdated(orderHash, currentPrice);
        }
    }

    function executeTrusted(Order calldata order, bytes calldata signature, address[] calldata targets, bytes[] calldata callDatas, uint32 keeperFeePpm) external returns (uint256 amountOut) {
        _delegateExecution();
    }

    function swap(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 expectedAmountOut,
        uint256 minAmountOut,
        bool unwrapOut,
        address referrer,
        uint32 referralFeePpm,
        uint32 aggregationFeePpm,
        bool takeFeesInTokenIn,
        SwapRoutes calldata routes,
        IPermit2.PermitTransferFrom calldata permit,
        bytes calldata signature
    ) external payable returns (uint256 amountOut) {
        _delegateExecution();
    }

    function matcherPullLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 fillAmount,
        address recipient,
        address keeperRecipient,
        uint32 keeperFeePpm
    ) external returns (uint256 netToRecipient, uint256 oraclePrice) {
        _delegateExecution();
    }

    function matcherExecuteHybridLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 ringAmount,
        uint256 overflowAmount,
        address recipient,
        address keeperRecipient,
        SwapRoutes calldata overflowRoutes,
        uint32 keeperFeePpm
    ) external returns (uint256 ringNet, uint256 overflowOut, uint256 oraclePrice) {
        _delegateExecution();
    }

    /// @notice Least a matcher must pay the maker's receiver for a fill of `fillAmount`: the signed floor pro rata,
    /// less the maker's slippage. The arithmetic of `_enforceQuoteBoundedTrigger`, applied to the net amount.
    function matcherFloorOut(Order calldata order, uint256 fillAmount) external view returns (uint256 required) {
        if (order.triggerAmountOut == 0) revert FloorRequired();
        uint256 slippage = _effectiveSlippage(order);
        if (slippage > MAX_EFFECTIVE_SLIPPAGE_PPM) slippage = MAX_EFFECTIVE_SLIPPAGE_PPM;
        uint256 perSlice = FullMath.mulDivRoundingUp(fillAmount, order.triggerAmountOut, order.amountIn);
        required = FullMath.mulDivRoundingUp(perSlice, PPM_DENOMINATOR - slippage, PPM_DENOMINATOR);
    }

    function cancelOrder(MakerTraits makerTraits, bytes32 orderHash) public {
        if (makerTraits.useBitInvalidator()) {
            uint256 inv;
            unchecked {
                inv = _bitInvalidator[msg.sender].massInvalidate(makerTraits.nonce(), 0);
            }
            emit BitInvalidatorUpdated(msg.sender, makerTraits.nonce() >> 8, inv);
        }
        _remainingInvalidator[msg.sender][orderHash] = RemainingInvalidatorLib.fullyFilled();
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
        for (uint256 i; i < mt.length; ++i) { cancelOrder(mt[i], oh[i]); }
    }

    function committedDecimals(address token) external view returns (uint8 dec, bool observed) {
        uint8 d = _decimalsPlus1[token];
        if (d == 0) return (0, false);
        unchecked { return (d - 1, true); }
    }

    function setMinExecutionAmount(address token, uint256 amount) external onlyOwnerOrManager {
        if (token == address(0)) revert ZeroAddress();
        minExecutionAmount[token] = amount;
        emit MinExecutionAmountSet(token, amount);
    }

    function setMinExecutionAmounts(address[] calldata tokens, uint256[] calldata amounts) external onlyOwnerOrManager {
        if (tokens.length != amounts.length) revert LengthMismatch();
        for (uint256 i; i < tokens.length; ++i) {
            if (tokens[i] == address(0)) revert ZeroAddress();
            minExecutionAmount[tokens[i]] = amounts[i];
            emit MinExecutionAmountSet(tokens[i], amounts[i]);
        }
    }

    function effectiveMinExecutionAmount(address token) external view returns (uint256) {
        uint256 floor = minExecutionAmount[token];
        if (floor != 0) return floor;
        uint256 dec = _decimalsView(token);
        // Invert the normalization: amountIn >= minExecutionValue / 10^(18-dec)
        if (dec <= 18) return _ceilDiv(minExecutionValue, 10 ** (18 - dec));

        uint256 up = dec - 18;
        if (up > 77) return type(uint256).max;
        uint256 scale = 10 ** up;
        if (minExecutionValue > type(uint256).max / scale) return type(uint256).max;
        return minExecutionValue * scale;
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
        for (uint256 i; i < n; ++i) {
            if (adapters[i] == address(0)) revert ZeroAddress();
            fallbackOracles.push(adapters[i]);
        }
        emit FallbackOraclesSet(n);
    }

    function setPostHookGasLimit(uint256 gasLimit) external onlyOwnerOrManager {
        if (gasLimit < 50_000 || gasLimit > 5_000_000) revert InvalidParams();
        postHookGasLimit = gasLimit;
        emit PostHookGasLimitSet(gasLimit);
    }

    function setTriggerTolerancePpm(uint32 ppm) external onlyOwnerOrManager {
        if (ppm > 100_000) revert InvalidParams();
        triggerTolerancePpm = ppm;
        emit TriggerToleranceSet(ppm);
    }

    function setPairDefaultSlippagePpm(address tokenA, address tokenB, uint32 ppm) external onlyOwnerOrManager {
        if (tokenA == address(0) || tokenB == address(0)) revert ZeroAddress();
        if (ppm > 100_000) revert InvalidParams();
        pairDefaultSlippagePpm[_pairKey(tokenA, tokenB)] = ppm;
        emit PairDefaultSlippageSet(tokenA, tokenB, ppm);
    }

    function setGlobalDefaultSlippagePpm(uint32 ppm) external onlyOwnerOrManager {
        if (ppm > 100_000) revert InvalidParams();
        globalDefaultSlippagePpm = ppm;
        emit GlobalDefaultSlippageSet(ppm);
    }

    /// @dev A token on the list would let any swap() route call transferFrom as the router, and a route through
    ///      Permit2 would spend a signature made out to it. A target that answers balanceOf is taken for a token.
    function setAllowedTarget(address target, bool allowed) external onlyOwnerOrManager {
        if (allowed) {
            if (target.code.length == 0 || target == address(PERMIT2)) revert TargetNotAllowed();
            (bool ok, bytes memory ret) = target.staticcall(abi.encodeWithSignature("balanceOf(address)", address(this)));
            if (ok && ret.length >= 32) revert TargetNotAllowed();
        }
        allowedTargets[target] = allowed;
        _emitConfig(target, allowed ? 1 : 0);
    }

    function setGlobalKeeper(address keeper, bool status) external onlyOwnerOrManager {
        globalKeepers[keeper] = status;
        _emitConfig(keeper, status ? 1 : 0);
    }

    function setTrustedKeeper(address keeper, bool status) external onlyOwnerOrManager {
        trustedKeepers[keeper] = status;
        _emitConfig(keeper, status ? 1 : 0);
    }

    function setAuthorizedMatcher(address matcher, bool allowed) external onlyOwnerOrManager { authorizedMatchers[matcher] = allowed; emit MatcherAuthorized(matcher, allowed); }

    function setProtocolFee(uint32 feePpm, address collector) external onlyOwnerOrManager {
        if (feePpm > PPM_DENOMINATOR) revert FeeTooHigh();
        protocolFeePpm = feePpm;
        feeCollector = collector;
        _emitConfig(collector, feePpm);
    }

    function setMaxKeeperFee(uint32 maxPpm) external onlyOwnerOrManager {
        if (maxPpm > 100_000) revert FeeTooHigh();
        maxKeeperFeePpm = maxPpm;
        _emitConfig(address(0), maxPpm);
    }

    function setMaxReferralFee(uint32 feePpm) external onlyOwnerOrManager {
        if (feePpm > 100_000) revert FeeTooHigh();
        maxReferralFeePpm = feePpm;
        _emitConfig(address(0), feePpm);
    }

    function setAggregationFeeCollector(address collector) external onlyOwnerOrManager { aggregationFeeCollector = collector; emit AggregationFeeCollectorSet(collector); }

    function setMaxTotalFeePpm(uint32 ppm) external onlyOwnerOrManager { if (ppm > 100_000) revert FeeTooHigh(); maxTotalFeePpm = ppm; emit MaxTotalFeePpmSet(ppm); }

    function setMinSwapFeePpm(uint32 ppm) external onlyOwnerOrManager {
        if (ppm > maxTotalFeePpm) revert FeeTooHigh();
        if (ppm != 0 && aggregationFeeCollector == address(0)) revert ZeroAddress();
        minSwapFeePpm = ppm;
        emit MinSwapFeePpmSet(ppm);
    }

    function setMinExecutionValue(uint256 value) external onlyOwnerOrManager {
        minExecutionValue = value;
        _emitConfig(address(0), value);
    }

    function setSurplusSplit(uint32 _orderSplitPpm, uint32 _directSwapSplitPpm) external onlyOwnerOrManager {
        if (_orderSplitPpm > PPM_DENOMINATOR || _directSwapSplitPpm > PPM_DENOMINATOR) revert SurplusSplitTooHigh();
        surplusSplitPpm = _orderSplitPpm;
        directSwapSurplusSplitPpm = _directSwapSplitPpm;
        _emitConfig(address(0), _orderSplitPpm);
        emit ConfigUpdated(this.directSwapSurplusSplitPpm.selector, address(0), _directSwapSplitPpm);
    }

    function setGlobalSurplusEnabled(bool _enabled) external onlyOwnerOrManager { globalSurplusEnabled = _enabled; emit GlobalSurplusToggled(_enabled); }

    function setMatchingFee(uint32 _matchingFeePpm) external onlyOwnerOrManager {
        if (_matchingFeePpm > PPM_DENOMINATOR) revert FeeTooHigh();
        matchingFeePpm = _matchingFeePpm;
        _emitConfig(address(0), _matchingFeePpm);
    }

    function emergencyWithdraw(address token, address to, uint256 amount) external onlyOwnerOrManager { if (to == address(0)) revert ZeroAddress(); token.safeTransfer(to, amount); emit EmergencyWithdrawal(token, to, amount); }

    function bitInvalidatorForOrder(address maker, uint256 slot) external view returns (uint256) { return _bitInvalidator[maker].checkSlot(slot); }

    function remainingInvalidatorForOrder(address maker, bytes32 orderHash) external view returns (uint256) { return _remainingInvalidator[maker][orderHash].remainingSafe(0); }

    function rawRemainingInvalidatorForOrder(address maker, bytes32 orderHash) external view returns (uint256) { return RemainingInvalidator.unwrap(_remainingInvalidator[maker][orderHash]); }

    function isPaused() external view returns (bool) { return _paused; }
}
