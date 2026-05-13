// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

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
    error SlippageExceeded();
    error DuplicateOrder();

    modifier onlyKeeper() {
        if (!ROUTER.globalKeepers(msg.sender)) revert NotKeeper();
        _;
    }

    constructor(address router) {
        ROUTER = IEpsilonRouter(router);
    }

    /// @dev Calls router.matcherPullLeg, forwarding Redstone payload suffix from this contract's msg.data
    function _ringFairnessCheck(
        Order[] calldata orders,
        bytes32[] memory hashes,
        uint256[] calldata amounts,
        uint256[] memory outputAmounts,
        uint16 keeperFeeBps,
        uint256 n
    ) private {
        uint256 _matchingFeeBps = ROUTER.matchingFeeBps();
        for (uint256 i; i < n;) {
            uint256 next = (i + 1) % n;
            uint256 totalFeeBps = _matchingFeeBps + keeperFeeBps + orders[next].referralFeeBps;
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
    }

    function _checkMatchSlippage(uint256 netReceived, uint256 grossAmount, uint256 makerSlippage, uint16 keeperFeeBps) private view {
        if (makerSlippage == 0) makerSlippage = keeperFeeBps + ROUTER.matchingFeeBps();
        uint256 minAcceptable;
        unchecked { minAcceptable = (grossAmount * (BPS_DENOMINATOR - makerSlippage)) / BPS_DENOMINATOR; }
        if (netReceived < minAcceptable) revert SlippageExceeded();
    }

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

        address buyRecv = buyOrder.receiver != address(0) ? buyOrder.receiver : buyOrder.maker;
        address sellRecv = sellOrder.receiver != address(0) ? sellOrder.receiver : sellOrder.maker;

        (uint256 sellNet, uint256 oraclePrice) = _callMatcherPullLeg(sellOrder, sellSig, matchAmountA, buyRecv, msg.sender, keeperFeeBps);
        _checkMatchSlippage(sellNet, matchAmountA, sellOrder.makerTraits.maxSlippageBps(), keeperFeeBps);

        amountB = (matchAmountA * oraclePrice) / (10 ** IERC20Metadata(sellOrder.tokenIn).decimals());
        if (amountB == 0) revert InvalidAmount();

        (uint256 buyNet,) = _callMatcherPullLeg(buyOrder, buySig, amountB, sellRecv, msg.sender, keeperFeeBps);
        _checkMatchSlippage(buyNet, amountB, buyOrder.makerTraits.maxSlippageBps(), keeperFeeBps);

        emit OrdersMatched(ROUTER.hashOrder(sellOrder), ROUTER.hashOrder(buyOrder), msg.sender, matchAmountA, amountB, oraclePrice);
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
        for (uint256 i; i < buyOrders.length;) {
            _batchMatchLeg(sellOrder, sellSig, buyOrders[i], buySigs[i], matchAmounts[i], keeperFeeBps);
            unchecked { ++i; }
        }
    }

    function _batchMatchLeg(
        Order calldata sellOrder,
        bytes calldata sellSig,
        Order calldata buy,
        bytes calldata buySig,
        uint256 amtA,
        uint16 keeperFeeBps
    ) private {
        if (amtA == 0) revert SwapWithZeroAmount();
        if (sellOrder.tokenIn != buy.tokenOut || sellOrder.tokenOut != buy.tokenIn) revert OrdersNotOpposite();

        address buyRecv = buy.receiver != address(0) ? buy.receiver : buy.maker;
        address sellRecv = sellOrder.receiver != address(0) ? sellOrder.receiver : sellOrder.maker;

        (uint256 sellNet, uint256 oraclePrice) = _callMatcherPullLeg(sellOrder, sellSig, amtA, buyRecv, msg.sender, keeperFeeBps);
        _checkMatchSlippage(sellNet, amtA, sellOrder.makerTraits.maxSlippageBps(), keeperFeeBps);

        uint256 amtB = (amtA * oraclePrice) / (10 ** IERC20Metadata(sellOrder.tokenIn).decimals());
        if (amtB == 0) revert InvalidAmount();

        (uint256 buyNet,) = _callMatcherPullLeg(buy, buySig, amtB, sellRecv, msg.sender, keeperFeeBps);
        _checkMatchSlippage(buyNet, amtB, buy.makerTraits.maxSlippageBps(), keeperFeeBps);

        emit OrdersMatched(ROUTER.hashOrder(sellOrder), ROUTER.hashOrder(buy), msg.sender, amtA, amtB, oraclePrice);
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

        // Loop 3: ring fairness check per leg
        _ringFairnessCheck(orders, hashes, amounts, outputAmounts, keeperFeeBps, n);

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

        // Loop 3: ring fairness check per leg
        _ringFairnessCheck(orders, hashes, p.ringAmounts, outputAmounts, keeperFeeBps, n);

        emit RingMatched(keccak256(abi.encodePacked(hashes)), msg.sender, n);
    }
}
