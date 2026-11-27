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

// Fixed implementation, created once by the router. It shares the router's
// storage layout and cannot be upgraded or used as a standalone execution entry.
contract EpsilonRouterExecution is EpsilonRouterBase {
    address private immutable implementationAddress = address(this);
    error DelegateCallOnly();
    modifier onlyDelegateCall() {
        if (address(this) == implementationAddress) revert DelegateCallOnly();
        _;
    }

    using SafeTransferLib for address;
    using InvalidationLib for InvalidationLib.Data;
    using RemainingInvalidatorLib for RemainingInvalidator;
    using TraitsLib for MakerTraits;
    constructor(address feeCollector_, address permit2_, address verifier_, address weth_)
        EpsilonRouterBase(feeCollector_, permit2_, verifier_, weth_)
    {}

    function executeDcaOrder(Order calldata order, bytes calldata signature, DcaExecutionParams calldata params, uint32 keeperFeePpm) external onlyDelegateCall nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        if (order.referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0); // reset before the msg.sender-fallback read (multi-leg txs)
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
            if (params.intervalSeconds == 0 || params.totalExecutions == 0 || params.totalExecutions >= (1 << 24)) revert InvalidParams();
            if (params.flexibilityPpm > 200_000) revert InvalidParams();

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
            data.flexibilityPpm = params.flexibilityPpm;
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
            if (lastExecutionTime > 0 && block.timestamp < uint256(lastExecutionTime) + storedIntervalSeconds) revert IntervalNotPassed();
        }

        uint256 currentPrice = _oraclePrice(order);
        bool triggerLatched = data.triggerReached;
        if (order.triggerPrice > 0 && !triggerLatched && currentPrice > 0) {
            if (!_isOrderReady(order, currentPrice)) revert OrderNotReady();
            if (data.shortCircuit) data.triggerReached = true;
        }

        uint256 makingAmount = _calculateDcaAmount(data, executionsCompleted, storedTotalExecutions);
        if (makingAmount == 0) revert SwapWithZeroAmount();
        uint256 validationInput = _feeAdjustedAmount(order, makingAmount);
        amountOut = _executeSwapRoutes(order, params.routes, makingAmount, validationInput);

        bool skipValidation = currentPrice == 0 || _shouldSkipValidation(order, orderHash);
        uint256 maxSlippage = _effectiveSlippage(order);
        (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, validationInput, amountOut, skipValidation ? 0 : maxSlippage, order.makerTraits.isStopLoss(), skipValidation, decIn, decOut);

        _enforceQuoteBoundedTrigger(order, currentPrice, makingAmount, amountOut, maxSlippage);
        if (!triggerLatched) {
            if (currentPrice == 0 && order.triggerPrice > 0 && order.triggerAmountOut > 0 && data.shortCircuit) {
                data.triggerReached = true;
            }
        }

        unchecked {
            data.slot2 = (uint256(block.timestamp) << 128) | uint256(executionsCompleted + 1);
        }
        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice, validationInput);

        unchecked {
            uint256 remaining = storedTotalExecutions - (executionsCompleted + 1);
            emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, remaining);
            if (remaining == 0) {
                _invalidateOrder(order, orderHash, order.amountIn, order.amountIn, maker);
                delete orderData[orderHash];
                delete designatedKeeper[orderHash];
                delete orderPostHook[orderHash];
                delete _orderCreator[orderHash];
            }
        }
    }

    function executeTrusted(Order calldata order, bytes calldata signature, address[] calldata targets, bytes[] calldata callDatas, uint32 keeperFeePpm) external onlyDelegateCall nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0);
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

        uint256 amountToSwap = _feeAdjustedAmount(order, makingAmount);

        _invalidateOrder(order, orderHash, makingAmount, makingAmount, maker);
        order.tokenIn.safeTransferFrom(maker, address(this), makingAmount);
        uint256 balanceBefore = order.tokenOut.balanceOf(address(this));
        _executeTrustedSwaps(order.tokenIn, targets, callDatas, amountToSwap);
        unchecked {
            amountOut = order.tokenOut.balanceOf(address(this)) - balanceBefore;
        }
        if (amountOut == 0) revert InvalidAmount();
        uint256 maxSlippage = _effectiveSlippage(order);
        _enforceQuoteBoundedTrigger(order, 0, makingAmount, amountOut, maxSlippage);
        (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, amountToSwap, amountOut, maxSlippage, order.makerTraits.isStopLoss(), true, decIn, decOut);

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, 0, amountToSwap);
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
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
    ) external payable onlyDelegateCall nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (amountIn == 0) revert SwapWithZeroAmount();
        if (tokenIn == tokenOut) revert SameToken();
        if (referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        if (uint256(referralFeePpm) + aggregationFeePpm > maxTotalFeePpm) revert TotalFeeTooHigh();
        uint256 n = routes.targets.length;
        if (n == 0) revert EmptyRoutes();
        if (n != routes.callDatas.length || n != routes.amounts.length) revert LengthMismatch();

        uint32 rPpm = referrer == address(0) ? 0 : referralFeePpm;
        uint32 aPpm = aggregationFeeCollector == address(0) ? 0 : aggregationFeePpm;
        _checkSwapFeeFloor(referrer, rPpm, aPpm);
        uint256 referralFee; uint256 protocolFee; uint256 aggregationFee; uint256 amountToSwap;
        if (takeFeesInTokenIn) {
            (referralFee, protocolFee, aggregationFee) = _directSwapFees(amountIn, rPpm, aPpm);
            unchecked { amountToSwap = amountIn - referralFee - protocolFee - aggregationFee; }
        } else {
            amountToSwap = amountIn;
        }
        uint256 sum;
        for (uint256 i; i < n; ++i) {
            if (!allowedTargets[routes.targets[i]]) revert TargetNotAllowed();
            sum += routes.amounts[i];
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
        if (takeFeesInTokenIn) {
            if (protocolFee > 0) tokenIn.safeTransfer(feeCollector, protocolFee);
            if (referralFee > 0) tokenIn.safeTransfer(referrer, referralFee);
            if (aggregationFee > 0) tokenIn.safeTransfer(aggregationFeeCollector, aggregationFee);
        }

        uint256 balBefore = tokenOut.balanceOf(address(this));
        for (uint256 i; i < n; ++i) {
            address target = routes.targets[i];
            tokenIn.safeApprove(target, routes.amounts[i]);
            (bool ok,) = target.call(routes.callDatas[i]);
            if (!ok) revert SwapFailed();
            tokenIn.safeApprove(target, 0);
        }
        uint256 grossOut;
        unchecked { grossOut = tokenOut.balanceOf(address(this)) - balBefore; }
        if (grossOut == 0) revert InvalidAmount();
        if (takeFeesInTokenIn) {
            amountOut = grossOut;
        } else {
            (referralFee, protocolFee, aggregationFee) = _directSwapFees(grossOut, rPpm, aPpm);
            if (protocolFee > 0) tokenOut.safeTransfer(feeCollector, protocolFee);
            if (referralFee > 0) tokenOut.safeTransfer(referrer, referralFee);
            if (aggregationFee > 0) tokenOut.safeTransfer(aggregationFeeCollector, aggregationFee);
            unchecked { amountOut = grossOut - referralFee - protocolFee - aggregationFee; }
        }
        amountOut = _captureSwapSurplus(tokenOut, amountOut, expectedAmountOut, minAmountOut);
        if (amountOut < minAmountOut) revert InsufficientOutput();
        if (unwrapOut && tokenOut == address(WETH)) {
            _unwrapAndSendETH(msg.sender, amountOut);
        } else {
            tokenOut.safeTransfer(msg.sender, amountOut);
        }
        emit Swapped(msg.sender, tokenIn, tokenOut, amountIn, amountOut, referrer, referralFee, aggregationFee, takeFeesInTokenIn ? tokenIn : tokenOut);
    }

    function matcherPullLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 fillAmount,
        address recipient,
        address keeperRecipient,
        uint32 keeperFeePpm
    ) external onlyDelegateCall nonReentrant whenNotPaused onlyAuthorizedMatcher returns (uint256 netToRecipient, uint256 oraclePrice) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0);
        if (fillAmount == 0) revert SwapWithZeroAmount();
        _validateOrderParams(order);
        _checkMatcherStrictFloor(order); // bit-233 stop orders fail CLOSED — the leg cannot enforce their floor
        bytes32 orderHash = hashOrder(order);
        _validateMatchSig(order.maker, orderHash, signature);
        if (order.makerTraits.isExpired()) revert OrderExpired();

        uint256 remaining = _checkRemainingMakingAmount(order, orderHash);
        if (fillAmount > remaining) revert MatchAmountTooLarge();
        _checkMatcherFillSize(order.tokenIn, fillAmount, remaining);
        _checkMatcherEligible(order, orderHash, keeperRecipient, fillAmount);
        oraclePrice = _oraclePrice(order);
        if (order.triggerPrice != 0) {
            if (oraclePrice == 0) revert OrderNotReady();
            if (!_isOrderReady(order, oraclePrice)) revert OrderNotReady();
        }

        _invalidateOrder(order, orderHash, remaining, fillAmount, order.maker);
        netToRecipient = _matcherDistribute(order.tokenIn, order.maker, recipient, fillAmount, order.referrer, order.referralFeePpm, keeperRecipient);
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
    ) external onlyDelegateCall nonReentrant whenNotPaused onlyAuthorizedMatcher returns (uint256 ringNet, uint256 overflowOut, uint256 oraclePrice) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0);
        if (ringAmount == 0) revert SwapWithZeroAmount();
        _validateOrderParams(order);
        _checkMatcherStrictFloor(order);
        bytes32 orderHash = hashOrder(order);
        _validateMatchSig(order.maker, orderHash, signature);
        if (order.makerTraits.isExpired()) revert OrderExpired();
        uint256 totalFill = ringAmount + overflowAmount;
        uint256 remaining = _checkRemainingMakingAmount(order, orderHash);
        if (totalFill > remaining) revert MatchAmountTooLarge();
        _checkMatcherFillSize(order.tokenIn, totalFill, remaining);
        _checkMatcherEligible(order, orderHash, keeperRecipient, totalFill);
        oraclePrice = _oraclePrice(order);
        if (order.triggerPrice != 0) {
            if (oraclePrice == 0) revert OrderNotReady();
            if (!_isOrderReady(order, oraclePrice)) revert OrderNotReady();
        }
        _invalidateOrder(order, orderHash, remaining, totalFill, order.maker);
        ringNet = _matcherDistribute(order.tokenIn, order.maker, recipient, ringAmount, order.referrer, order.referralFeePpm, keeperRecipient);
        _currentKeeperRecipient = keeperRecipient;
        if (overflowAmount > 0) {
            uint256 overflowValidation = _feeAdjustedAmount(order, overflowAmount);
            overflowOut = _executeSwapRoutes(order, overflowRoutes, overflowAmount, overflowValidation);
            bool skipValidation = _shouldSkipValidation(order, orderHash);
            (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
            OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, overflowValidation, overflowOut, skipValidation ? 0 : _effectiveSlippage(order), order.makerTraits.isStopLoss(), skipValidation, decIn, decOut);
            _enforceQuoteBoundedTrigger(order, oraclePrice, overflowAmount, overflowOut, _effectiveSlippage(order));
            _finalizeFill(order, orderHash, order.maker, overflowAmount, overflowOut, oraclePrice, overflowValidation);
            emit OrderFilled(orderHash, order.maker, keeperRecipient, overflowAmount, overflowOut, 0);
        }
    }
}
