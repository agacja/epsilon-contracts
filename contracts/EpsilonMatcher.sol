// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {TraitsLib, MakerTraits} from "./libraries/TraitsLib.sol";
import {Order} from "./OrderTypes.sol";
import {ProxyConnector} from "redstone-core/ProxyConnector.sol";

interface IERC20Metadata {
    function decimals() external view returns (uint8);
}

/// @notice Aggregator-style swap routes — mirrors EpsilonRouter.SwapRoutes
struct SwapRoutes {
    address[] targets;
    bytes[] callDatas;
    uint256[] amounts;
}

interface IEpsilonRouter {
    function hashOrder(Order calldata order) external view returns (bytes32);
    function globalKeepers(address keeper) external view returns (bool);
    function matchingFeeBps() external view returns (uint16);
    function maxKeeperFeeBps() external view returns (uint16);

    function matcherPullLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 fillAmount,
        address recipient,
        address keeperRecipient,
        uint16 keeperFeeBps
    ) external returns (uint256 netToRecipient, uint256 oraclePrice);

    function matcherExecuteHybridLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 ringAmount,
        uint256 overflowAmount,
        address recipient,
        address keeperRecipient,
        SwapRoutes calldata overflowRoutes,
        uint16 keeperFeeBps
    ) external returns (uint256 ringNet, uint256 overflowOut, uint256 oraclePrice);
}

/// @title EpsilonMatcher
/// @notice Standalone CoW-style P2P matching module for Epsilon orders.
/// @dev Must be whitelisted on the router via `setAuthorizedMatcher` before it can move maker funds.
///      The router still owns invalidation, signature verification, oracle readiness,
///      and fee distribution — this contract only orchestrates pairing/ring logic.
contract EpsilonMatcher is ProxyConnector {
    using TraitsLib for MakerTraits;

    IEpsilonRouter public immutable ROUTER;

    uint256 private constant BPS_DENOMINATOR = 10000;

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

    error NotKeeper();
    error SwapWithZeroAmount();
    error OrdersNotOpposite();
    error LengthMismatch();
    error RingTooSmall();
    error RingNotClosed();
    error RingPriceUnfair();
    error InvalidAmount();
    error DuplicateOrder();

    modifier onlyKeeper() {
        if (!ROUTER.globalKeepers(msg.sender)) revert NotKeeper();
        _;
    }

    constructor(address router) {
        ROUTER = IEpsilonRouter(router);
    }

    /// @dev Calls router.matcherPullLeg, forwarding Redstone payload suffix from this contract's msg.data
    function _callMatcherPullLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 fillAmount,
        address recipient,
        address keeperRecipient,
        uint16 keeperFeeBps
    ) private returns (uint256 netToRecipient, uint256 oraclePrice) {
        bytes memory encoded = abi.encodeCall(
            IEpsilonRouter.matcherPullLeg,
            (order, signature, fillAmount, recipient, keeperRecipient, keeperFeeBps)
        );
        bytes memory result = proxyCalldata(address(ROUTER), encoded, false);
        (netToRecipient, oraclePrice) = abi.decode(result, (uint256, uint256));
    }

    /// @dev Calls router.matcherExecuteHybridLeg with Redstone payload forwarding
    function _callMatcherExecuteHybridLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 ringAmount,
        uint256 overflowAmount,
        address recipient,
        address keeperRecipient,
        SwapRoutes calldata overflowRoutes,
        uint16 keeperFeeBps
    ) private returns (uint256 ringNet, uint256 overflowOut, uint256 oraclePrice) {
        bytes memory encoded = abi.encodeCall(
            IEpsilonRouter.matcherExecuteHybridLeg,
            (order, signature, ringAmount, overflowAmount, recipient, keeperRecipient, overflowRoutes, keeperFeeBps)
        );
        bytes memory result = proxyCalldata(address(ROUTER), encoded, false);
        (ringNet, overflowOut, oraclePrice) = abi.decode(result, (uint256, uint256, uint256));
    }

    /// @notice Match two opposing orders at the oracle clearing price (no DEX needed)
    function matchOrders(
        Order calldata sellOrder,
        bytes calldata sellSig,
        Order calldata buyOrder,
        bytes calldata buySig,
        uint256 matchAmountA,
        uint16 keeperFeeBps
    ) external onlyKeeper returns (uint256 amountB) {
        if (matchAmountA == 0) revert SwapWithZeroAmount();
        if (sellOrder.tokenIn != buyOrder.tokenOut || sellOrder.tokenOut != buyOrder.tokenIn) revert OrdersNotOpposite();

        bytes32 sellHash = ROUTER.hashOrder(sellOrder);
        bytes32 buyHash = ROUTER.hashOrder(buyOrder);

        address buyRecv = buyOrder.receiver != address(0) ? buyOrder.receiver : buyOrder.maker;
        address sellRecv = sellOrder.receiver != address(0) ? sellOrder.receiver : sellOrder.maker;

        // Leg 1: pull tokenA from sell.maker, deliver net to buyer
        (, uint256 oraclePrice) = _callMatcherPullLeg(sellOrder, sellSig, matchAmountA, buyRecv, msg.sender, keeperFeeBps);

        // Compute amount of tokenB owed to seller at oracle clearing price
        uint256 sellDec = 10 ** IERC20Metadata(sellOrder.tokenIn).decimals();
        amountB = (matchAmountA * oraclePrice) / sellDec;
        if (amountB == 0) revert InvalidAmount();

        // Leg 2: pull tokenB from buy.maker, deliver net to seller
        _callMatcherPullLeg(buyOrder, buySig, amountB, sellRecv, msg.sender, keeperFeeBps);

        emit OrdersMatched(sellHash, buyHash, msg.sender, matchAmountA, amountB, oraclePrice);
    }

    /// @notice Match one sell order against multiple buy orders in a single TX
    function batchMatchOrders(
        Order calldata sellOrder,
        bytes calldata sellSig,
        Order[] calldata buyOrders,
        bytes[] calldata buySigs,
        uint256[] calldata matchAmounts,
        uint16 keeperFeeBps
    ) external onlyKeeper {
        uint256 len = buyOrders.length;
        if (len == 0 || len != buySigs.length || len != matchAmounts.length) revert LengthMismatch();

        _batchMatchInner(sellOrder, sellSig, buyOrders, buySigs, matchAmounts, keeperFeeBps);
    }

    function _batchMatchInner(
        Order calldata sellOrder,
        bytes calldata sellSig,
        Order[] calldata buyOrders,
        bytes[] calldata buySigs,
        uint256[] calldata matchAmounts,
        uint16 keeperFeeBps
    ) private {
        bytes32 sellHash = ROUTER.hashOrder(sellOrder);
        address sellRecv = sellOrder.receiver != address(0) ? sellOrder.receiver : sellOrder.maker;
        uint256 sellDec = 10 ** IERC20Metadata(sellOrder.tokenIn).decimals();

        for (uint256 i; i < buyOrders.length;) {
            uint256 amtA = matchAmounts[i];
            if (amtA == 0) revert SwapWithZeroAmount();

            Order calldata buy = buyOrders[i];
            if (sellOrder.tokenIn != buy.tokenOut || sellOrder.tokenOut != buy.tokenIn) revert OrdersNotOpposite();

            address buyRecv = buy.receiver != address(0) ? buy.receiver : buy.maker;

            (, uint256 oraclePrice) = _callMatcherPullLeg(sellOrder, sellSig, amtA, buyRecv, msg.sender, keeperFeeBps);

            uint256 amtB = (amtA * oraclePrice) / sellDec;
            if (amtB == 0) revert InvalidAmount();

            _callMatcherPullLeg(buy, buySigs[i], amtB, sellRecv, msg.sender, keeperFeeBps);

            emit OrdersMatched(sellHash, ROUTER.hashOrder(buy), msg.sender, amtA, amtB, oraclePrice);
            unchecked { ++i; }
        }
    }

    /// @notice Match N orders forming a ring: orders[i].tokenOut == orders[i+1].tokenIn, last wraps
    /// @dev Pure P2P settlement at oracle price, per-leg slippage enforced via ring fairness check.
    function matchRingOrders(
        Order[] calldata orders,
        bytes[] calldata signatures,
        uint256[] calldata amounts,
        uint16 keeperFeeBps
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
        // Each leg sends its tokenIn to the PREVIOUS ring member's receiver (the one that wants it).
        for (uint256 i; i < n;) {
            uint256 prev = (i + n - 1) % n;
            address prevReceiver = orders[prev].receiver != address(0) ? orders[prev].receiver : orders[prev].maker;
            (, uint256 oraclePrice) = _callMatcherPullLeg(orders[i], signatures[i], amounts[i], prevReceiver, msg.sender, keeperFeeBps);
            oraclePrices[i] = oraclePrice;

            uint256 decimalsIn = 10 ** IERC20Metadata(orders[i].tokenIn).decimals();
            outputAmounts[i] = (amounts[i] * oraclePrice) / decimalsIn;
            if (outputAmounts[i] == 0) revert InvalidAmount();

            unchecked { ++i; }
        }

        // Loop 3: ring fairness (each leg must receive net-of-fees >= oracle-fair output minus slippage)
        uint256 _matchingFeeBps = ROUTER.matchingFeeBps();
        uint256 _keeperFeeBps = keeperFeeBps;
        for (uint256 i; i < n;) {
            uint256 next = (i + 1) % n;
            uint256 totalFeeBps = _matchingFeeBps + _keeperFeeBps + orders[next].referralFeeBps;
            uint256 netReceived;
            unchecked { netReceived = amounts[next] - (amounts[next] * totalFeeBps) / BPS_DENOMINATOR; }
            uint256 maxSlippage = orders[i].makerTraits.maxSlippageBps();
            if (maxSlippage == 0) maxSlippage = totalFeeBps;
            uint256 minAcceptable;
            unchecked { minAcceptable = (outputAmounts[i] * (BPS_DENOMINATOR - maxSlippage)) / BPS_DENOMINATOR; }
            if (netReceived < minAcceptable) revert RingPriceUnfair();

            emit OrdersMatched(hashes[i], hashes[next], msg.sender, amounts[i], amounts[next], 0);
            unchecked { ++i; }
        }

        emit RingMatched(keccak256(abi.encodePacked(hashes)), msg.sender, n);
    }

    /// @notice Hybrid ring settlement: P2P at bottleneck flow + per-leg DEX overflow for excess
    function matchRingOrdersHybrid(
        Order[] calldata orders,
        HybridRingParams calldata p,
        uint16 keeperFeeBps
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
                keeperFeeBps
            );

            uint256 decimalsIn = 10 ** IERC20Metadata(orders[i].tokenIn).decimals();
            outputAmounts[i] = (p.ringAmounts[i] * oraclePrice) / decimalsIn;
            if (outputAmounts[i] == 0) revert InvalidAmount();

            unchecked { ++i; }
        }

        // Loop 3: ring fairness + events
        uint256 _matchingFeeBps = ROUTER.matchingFeeBps();
        uint256 _keeperFeeBps = keeperFeeBps;
        for (uint256 i; i < n;) {
            uint256 next = (i + 1) % n;
            uint256 totalFeeBps = _matchingFeeBps + _keeperFeeBps + orders[next].referralFeeBps;
            uint256 netReceived;
            unchecked { netReceived = p.ringAmounts[next] - (p.ringAmounts[next] * totalFeeBps) / BPS_DENOMINATOR; }
            uint256 maxSlippage = orders[i].makerTraits.maxSlippageBps();
            if (maxSlippage == 0) maxSlippage = totalFeeBps;
            uint256 minAcceptable;
            unchecked { minAcceptable = (outputAmounts[i] * (BPS_DENOMINATOR - maxSlippage)) / BPS_DENOMINATOR; }
            if (netReceived < minAcceptable) revert RingPriceUnfair();

            emit OrdersMatched(hashes[i], hashes[next], msg.sender, p.ringAmounts[i], p.ringAmounts[next], 0);
            unchecked { ++i; }
        }

        emit RingMatched(keccak256(abi.encodePacked(hashes)), msg.sender, n);
    }
}
