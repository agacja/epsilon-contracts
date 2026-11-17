// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {TraitsLib, MakerTraits} from "./libraries/TraitsLib.sol";
import {Order} from "./OrderTypes.sol";

interface IERC20Metadata {
    function decimals() external view returns (uint8);
}

/// @notice Aggregator-style swap routes — mirrors EpsilonRouterBase.SwapRoutes
struct SwapRoutes {
    address[] targets;
    bytes[] callDatas;
    uint256[] amounts;
}

interface IEpsilonRouter {
    function hashOrder(Order calldata order) external view returns (bytes32);
    function globalKeepers(address keeper) external view returns (bool);
    function matchingFeePpm() external view returns (uint32);
    function maxKeeperFeePpm() external view returns (uint32);
    function matcherFloorOut(Order calldata order, uint256 fillAmount) external view returns (uint256 required);

    function matcherPullLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 fillAmount,
        address recipient,
        address keeperRecipient,
        uint32 keeperFeePpm
    ) external returns (uint256 netToRecipient, uint256 oraclePrice);

    function matcherExecuteHybridLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 ringAmount,
        uint256 overflowAmount,
        address recipient,
        address keeperRecipient,
        SwapRoutes calldata overflowRoutes,
        uint32 keeperFeePpm
    ) external returns (uint256 ringNet, uint256 overflowOut, uint256 oraclePrice);
}

/// @title EpsilonMatcher
/// @notice CoW-style P2P matching; must be allowlisted via router.setAuthorizedMatcher.
/// @dev Router owns invalidation, signatures, oracle readiness, order-type eligibility and fee distribution.
/// The matcher is the only party that sees both amounts, so it enforces what each maker receives, net of the
/// counter leg's keeper, referral and protocol fees: at least the signed floor (pro rata for a partial fill, within
/// the maker's slippage) and, in a pair, the maker's slippage against the oracle clearing price. A pair clears only
/// at an integer oracle price of at least MIN_CLEARING_PRICE, so truncating it loses at most 1 ppm; a ring leg is
/// measured against its own-direction price, which must be at least MIN_RING_LEG_PRICE.
contract EpsilonMatcher {
    using TraitsLib for MakerTraits;

    IEpsilonRouter public immutable ROUTER;

    // PPM (1e6) denominator — must match EpsilonRouter.PPM_DENOMINATOR.
    uint256 private constant PPM_DENOMINATOR = 1_000_000;

    // Smallest integer oracle price a pair may clear at: truncating the price loses at most 1 / price (1 ppm here).
    uint256 private constant MIN_CLEARING_PRICE = 1_000_000;

    // Smallest own-direction integer oracle price of a ring leg; equals the router's COARSE_PRICE_BELOW.
    uint256 private constant MIN_RING_LEG_PRICE = 1_000;

    /// @notice Per-leg DEX overflow routing. Empty `routes.targets` = no overflow for this leg.
    struct OverflowRoute {
        SwapRoutes routes;
    }

    struct HybridRingParams {
        bytes[] signatures;
        uint256[] ringAmounts;
        OverflowRoute[] overflows;
    }

    event OrdersMatched(
        bytes32 indexed sellOrderHash,
        bytes32 indexed buyOrderHash,
        address indexed keeper,
        uint256 amountA,
        uint256 amountB,
        uint256 clearingPrice
    );
    event RingMatched(bytes32 indexed ringId, address indexed keeper, uint256 numOrders);
    /// @dev One per maker leg, emitted before OrdersMatched. amountIn is pulled from the maker and the three fees are
    /// charged on it, in tokenIn; amountOut is the counter leg's gross pull, what the maker is owed before that leg's fees.
    event MatchedFill(
        bytes32 indexed orderHash,
        address indexed maker,
        address indexed keeper,
        uint256 amountIn,
        uint256 amountOut,
        uint256 keeperFee,
        uint256 referralFee,
        uint256 protocolFee
    );

    error NotKeeper();
    error SwapWithZeroAmount();
    error OrdersNotOpposite();
    error LengthMismatch();
    error RingTooSmall();
    error RingNotClosed();
    error RingPriceUnfair();
    error InvalidAmount();
    error DuplicateOrder();
    error InsufficientOutput();
    error PairPriceUnfair();
    error PricePrecisionTooLow();

    modifier onlyKeeper() {
        if (!ROUTER.globalKeepers(msg.sender)) revert NotKeeper();
        _;
    }

    constructor(address router) {
        ROUTER = IEpsilonRouter(router);
    }

    function _ringFairnessCheck(
        Order[] calldata orders,
        bytes32[] memory hashes,
        uint256[] calldata amounts,
        uint256[] memory outputAmounts,
        uint32 keeperFeePpm,
        uint256 n
    ) private {
        uint256 _matchingFeePpm = ROUTER.matchingFeePpm();
        for (uint256 i; i < n;) {
            uint256 next = (i + 1) % n;
            // mirrors _matcherDistribute: VAT is matchingFeePpm OF (keeper+referral) fees
            uint256 rPpm = orders[next].referrer == address(0) ? 0 : orders[next].referralFeePpm;
            uint256 netReceived;
            uint256 totalFeePpm;
            unchecked {
                uint256 kFee = (amounts[next] * keeperFeePpm) / PPM_DENOMINATOR;
                uint256 rFee = (amounts[next] * rPpm) / PPM_DENOMINATOR;
                uint256 pFee = ((kFee + rFee) * _matchingFeePpm) / PPM_DENOMINATOR;
                netReceived = amounts[next] - kFee - rFee - pFee;
                // ceil the VAT term: flooring fails a fair ring by the fractional ppm
                totalFeePpm = keeperFeePpm + rPpm
                    + ((keeperFeePpm + rPpm) * _matchingFeePpm + PPM_DENOMINATOR - 1) / PPM_DENOMINATOR;
            }
            uint256 maxSlippage = orders[i].makerTraits.maxSlippagePpm();
            if (maxSlippage == 0) maxSlippage = totalFeePpm;
            // >=100% = accept anything; also keeps the unchecked subtraction from wrapping
            if (maxSlippage < PPM_DENOMINATOR) {
                uint256 minAcceptable;
                unchecked { minAcceptable = (outputAmounts[i] * (PPM_DENOMINATOR - maxSlippage)) / PPM_DENOMINATOR; }
                if (netReceived < minAcceptable) revert RingPriceUnfair();
            }
            _enforceFloorAndEmit(orders[i], hashes[i], amounts[i], amounts[next], netReceived, keeperFeePpm);
            emit OrdersMatched(hashes[i], hashes[next], msg.sender, amounts[i], amounts[next], 0);
            unchecked { ++i; }
        }
    }

    function _legFees(Order calldata order, uint256 amount, uint32 keeperFeePpm)
        private
        view
        returns (uint256 kFee, uint256 rFee, uint256 pFee)
    {
        uint256 rPpm = order.referrer == address(0) ? 0 : order.referralFeePpm;
        uint256 matchingFee = ROUTER.matchingFeePpm();
        unchecked {
            kFee = (amount * keeperFeePpm) / PPM_DENOMINATOR;
            rFee = (amount * rPpm) / PPM_DENOMINATOR;
            pFee = ((kFee + rFee) * matchingFee) / PPM_DENOMINATOR;
        }
    }

    function _enforceFloorAndEmit(
        Order calldata order,
        bytes32 orderHash,
        uint256 fill,
        uint256 grossOut,
        uint256 netReceived,
        uint32 keeperFeePpm
    ) private {
        if (netReceived < ROUTER.matcherFloorOut(order, fill)) revert InsufficientOutput();
        (uint256 kFee, uint256 rFee, uint256 pFee) = _legFees(order, fill, keeperFeePpm);
        emit MatchedFill(orderHash, order.maker, msg.sender, fill, grossOut, kFee, rFee, pFee);
    }

    function _settleMaker(
        Order calldata order,
        Order calldata counter,
        uint256 fill,
        uint256 counterFill,
        uint32 keeperFeePpm
    ) private {
        (uint256 kFee, uint256 rFee, uint256 pFee) = _legFees(counter, counterFill, keeperFeePpm);
        uint256 netReceived;
        unchecked { netReceived = counterFill - kFee - rFee - pFee; }
        uint256 maxSlippage = order.makerTraits.maxSlippagePpm();
        if (maxSlippage == 0) maxSlippage = _legFeePpm(counter, keeperFeePpm);
        if (maxSlippage < PPM_DENOMINATOR) {
            uint256 minAcceptable;
            unchecked { minAcceptable = (counterFill * (PPM_DENOMINATOR - maxSlippage)) / PPM_DENOMINATOR; }
            if (netReceived < minAcceptable) revert PairPriceUnfair();
        }
        _enforceFloorAndEmit(order, ROUTER.hashOrder(order), fill, counterFill, netReceived, keeperFeePpm);
    }

    function _legFeePpm(Order calldata counter, uint32 keeperFeePpm) private view returns (uint256 totalFeePpm) {
        uint256 rPpm = counter.referrer == address(0) ? 0 : counter.referralFeePpm;
        uint256 matchingFee = ROUTER.matchingFeePpm();
        unchecked {
            totalFeePpm = keeperFeePpm + rPpm + ((keeperFeePpm + rPpm) * matchingFee + PPM_DENOMINATOR - 1) / PPM_DENOMINATOR;
        }
    }

    function _settlePair(
        Order calldata sellOrder,
        Order calldata buyOrder,
        uint256 amountA,
        uint256 amountB,
        uint256 oraclePrice,
        uint32 keeperFeePpm
    ) private {
        if (oraclePrice < MIN_CLEARING_PRICE) revert PricePrecisionTooLow();
        _settleMaker(sellOrder, buyOrder, amountA, amountB, keeperFeePpm);
        _settleMaker(buyOrder, sellOrder, amountB, amountA, keeperFeePpm);
    }

    function _callMatcherPullLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 fillAmount,
        address recipient,
        address keeperRecipient,
        uint32 keeperFeePpm
    ) private returns (uint256 netToRecipient, uint256 oraclePrice) {
        bytes memory encoded = abi.encodeCall(
            IEpsilonRouter.matcherPullLeg,
            (order, signature, fillAmount, recipient, keeperRecipient, keeperFeePpm)
        );
        bytes memory result = _routerCall(encoded);
        (netToRecipient, oraclePrice) = abi.decode(result, (uint256, uint256));
    }

    function _callMatcherExecuteHybridLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 ringAmount,
        uint256 overflowAmount,
        address recipient,
        address keeperRecipient,
        SwapRoutes calldata overflowRoutes,
        uint32 keeperFeePpm
    ) private returns (uint256 ringNet, uint256 overflowOut, uint256 oraclePrice) {
        bytes memory encoded = abi.encodeCall(
            IEpsilonRouter.matcherExecuteHybridLeg,
            (order, signature, ringAmount, overflowAmount, recipient, keeperRecipient, overflowRoutes, keeperFeePpm)
        );
        bytes memory result = _routerCall(encoded);
        (ringNet, overflowOut, oraclePrice) = abi.decode(result, (uint256, uint256, uint256));
    }

    function _routerCall(bytes memory encoded) private returns (bytes memory) {
        (bool ok, bytes memory result) = address(ROUTER).call(encoded);
        if (!ok) {
            assembly {
                revert(add(result, 0x20), mload(result))
            }
        }
        return result;
    }

    /// @notice Match two opposing orders at the oracle clearing price (no DEX needed)
    function matchOrders(
        Order calldata sellOrder,
        bytes calldata sellSig,
        Order calldata buyOrder,
        bytes calldata buySig,
        uint256 matchAmountA,
        uint32 keeperFeePpm
    ) external onlyKeeper returns (uint256 amountB) {
        if (matchAmountA == 0) revert SwapWithZeroAmount();
        if (sellOrder.tokenIn != buyOrder.tokenOut || sellOrder.tokenOut != buyOrder.tokenIn) revert OrdersNotOpposite();

        address buyRecv = buyOrder.receiver != address(0) ? buyOrder.receiver : buyOrder.maker;
        address sellRecv = sellOrder.receiver != address(0) ? sellOrder.receiver : sellOrder.maker;

        (, uint256 oraclePrice) = _callMatcherPullLeg(sellOrder, sellSig, matchAmountA, buyRecv, msg.sender, keeperFeePpm);

        amountB = (matchAmountA * oraclePrice) / (10 ** IERC20Metadata(sellOrder.tokenIn).decimals());
        if (amountB == 0) revert InvalidAmount();

        _callMatcherPullLeg(buyOrder, buySig, amountB, sellRecv, msg.sender, keeperFeePpm);

        _settlePair(sellOrder, buyOrder, matchAmountA, amountB, oraclePrice, keeperFeePpm);
        emit OrdersMatched(ROUTER.hashOrder(sellOrder), ROUTER.hashOrder(buyOrder), msg.sender, matchAmountA, amountB, oraclePrice);
    }

    /// @notice Match one sell order against multiple buy orders in a single TX
    function batchMatchOrders(
        Order calldata sellOrder,
        bytes calldata sellSig,
        Order[] calldata buyOrders,
        bytes[] calldata buySigs,
        uint256[] calldata matchAmounts,
        uint32 keeperFeePpm
    ) external onlyKeeper {
        uint256 len = buyOrders.length;
        if (len == 0 || len != buySigs.length || len != matchAmounts.length) revert LengthMismatch();

        _batchMatchInner(sellOrder, sellSig, buyOrders, buySigs, matchAmounts, keeperFeePpm);
    }

    function _batchMatchInner(
        Order calldata sellOrder,
        bytes calldata sellSig,
        Order[] calldata buyOrders,
        bytes[] calldata buySigs,
        uint256[] calldata matchAmounts,
        uint32 keeperFeePpm
    ) private {
        for (uint256 i; i < buyOrders.length;) {
            _batchMatchLeg(sellOrder, sellSig, buyOrders[i], buySigs[i], matchAmounts[i], keeperFeePpm);
            unchecked { ++i; }
        }
    }

    function _batchMatchLeg(
        Order calldata sellOrder,
        bytes calldata sellSig,
        Order calldata buy,
        bytes calldata buySig,
        uint256 amtA,
        uint32 keeperFeePpm
    ) private {
        if (amtA == 0) revert SwapWithZeroAmount();
        if (sellOrder.tokenIn != buy.tokenOut || sellOrder.tokenOut != buy.tokenIn) revert OrdersNotOpposite();

        address buyRecv = buy.receiver != address(0) ? buy.receiver : buy.maker;
        address sellRecv = sellOrder.receiver != address(0) ? sellOrder.receiver : sellOrder.maker;

        (, uint256 oraclePrice) = _callMatcherPullLeg(sellOrder, sellSig, amtA, buyRecv, msg.sender, keeperFeePpm);

        uint256 amtB = (amtA * oraclePrice) / (10 ** IERC20Metadata(sellOrder.tokenIn).decimals());
        if (amtB == 0) revert InvalidAmount();

        _callMatcherPullLeg(buy, buySig, amtB, sellRecv, msg.sender, keeperFeePpm);

        _settlePair(sellOrder, buy, amtA, amtB, oraclePrice, keeperFeePpm);
        emit OrdersMatched(ROUTER.hashOrder(sellOrder), ROUTER.hashOrder(buy), msg.sender, amtA, amtB, oraclePrice);
    }

    /// @notice Match N orders forming a ring: orders[i].tokenOut == orders[i+1].tokenIn, last wraps
    function matchRingOrders(
        Order[] calldata orders,
        bytes[] calldata signatures,
        uint256[] calldata amounts,
        uint32 keeperFeePpm
    ) external onlyKeeper {
        uint256 n = orders.length;
        if (n < 3 || n > 10) revert RingTooSmall();
        if (signatures.length != n || amounts.length != n) revert LengthMismatch();

        bytes32[] memory hashes = new bytes32[](n);
        uint256[] memory outputAmounts = new uint256[](n);
        uint256[] memory oraclePrices = new uint256[](n);

        // Loop 1: ring closure check + hash computation + duplicate detection
        for (uint256 i; i < n;) {
            if (orders[i].tokenOut != orders[(i + 1) % n].tokenIn) revert RingNotClosed();
            if (amounts[i] == 0) revert SwapWithZeroAmount();
            hashes[i] = ROUTER.hashOrder(orders[i]);
            for (uint256 j; j < i;) {
                if (hashes[j] == hashes[i]) revert DuplicateOrder();
                unchecked { ++j; }
            }
            unchecked { ++i; }
        }

        // Loop 2: pull each leg via router primitive. Router enforces sig/expiry/oracle/invalidation.
        for (uint256 i; i < n;) {
            uint256 prev = (i + n - 1) % n;
            address prevReceiver = orders[prev].receiver != address(0) ? orders[prev].receiver : orders[prev].maker;
            (, uint256 oraclePrice) = _callMatcherPullLeg(orders[i], signatures[i], amounts[i], prevReceiver, msg.sender, keeperFeePpm);
            if (oraclePrice < MIN_RING_LEG_PRICE) revert PricePrecisionTooLow();
            oraclePrices[i] = oraclePrice;

            uint256 decimalsIn = 10 ** IERC20Metadata(orders[i].tokenIn).decimals();
            outputAmounts[i] = (amounts[i] * oraclePrice) / decimalsIn;
            if (outputAmounts[i] == 0) revert InvalidAmount();

            unchecked { ++i; }
        }

        // Loop 3: ring fairness check per leg
        _ringFairnessCheck(orders, hashes, amounts, outputAmounts, keeperFeePpm, n);

        emit RingMatched(keccak256(abi.encodePacked(hashes)), msg.sender, n);
    }

    /// @notice Hybrid ring settlement: P2P at bottleneck flow + per-leg DEX overflow for excess
    function matchRingOrdersHybrid(
        Order[] calldata orders,
        HybridRingParams calldata p,
        uint32 keeperFeePpm
    ) external onlyKeeper {
        uint256 n = orders.length;
        if (n < 3 || n > 10) revert RingTooSmall();
        if (p.signatures.length != n || p.ringAmounts.length != n || p.overflows.length != n) revert LengthMismatch();

        bytes32[] memory hashes = new bytes32[](n);
        uint256[] memory outputAmounts = new uint256[](n);

        // Loop 1: closure + duplicate detection
        for (uint256 i; i < n;) {
            if (orders[i].tokenOut != orders[(i + 1) % n].tokenIn) revert RingNotClosed();
            if (p.ringAmounts[i] == 0) revert SwapWithZeroAmount();
            hashes[i] = ROUTER.hashOrder(orders[i]);
            for (uint256 j; j < i;) {
                if (hashes[j] == hashes[i]) revert DuplicateOrder();
                unchecked { ++j; }
            }
            unchecked { ++i; }
        }

        // Loop 2: execute each leg atomically (ring portion + optional overflow)
        for (uint256 i; i < n;) {
            uint256 prev = (i + n - 1) % n;
            address prevReceiver = orders[prev].receiver != address(0) ? orders[prev].receiver : orders[prev].maker;

            uint256 overflowAmount = 0;
            if (p.overflows[i].routes.targets.length > 0) {
                unchecked { overflowAmount = orders[i].amountIn - p.ringAmounts[i]; }
            }

            (, , uint256 oraclePrice) = _callMatcherExecuteHybridLeg(
                orders[i],
                p.signatures[i],
                p.ringAmounts[i],
                overflowAmount,
                prevReceiver,
                msg.sender,
                p.overflows[i].routes,
                keeperFeePpm
            );
            if (oraclePrice < MIN_RING_LEG_PRICE) revert PricePrecisionTooLow();

            uint256 decimalsIn = 10 ** IERC20Metadata(orders[i].tokenIn).decimals();
            outputAmounts[i] = (p.ringAmounts[i] * oraclePrice) / decimalsIn;
            if (outputAmounts[i] == 0) revert InvalidAmount();

            unchecked { ++i; }
        }

        // Loop 3: ring fairness check per leg
        _ringFairnessCheck(orders, hashes, p.ringAmounts, outputAmounts, keeperFeePpm, n);

        emit RingMatched(keccak256(abi.encodePacked(hashes)), msg.sender, n);
    }
}
