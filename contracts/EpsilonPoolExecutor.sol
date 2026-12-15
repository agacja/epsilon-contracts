// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ReentrancyGuardTransient} from "solady/utils/ReentrancyGuardTransient.sol";

interface IEpsilonPair {
    function getReserves() external view returns (uint256 reserve0, uint256 reserve1, uint256 blockTimestampLast);
    function swap(uint256 amount0Out, uint256 amount1Out, address to, bytes calldata data) external;
    function getAmountOut(uint256 amountIn, address tokenIn) external view returns (uint256);
}

interface IEpsilonConcentratedPool {
    function swap(address recipient, bool zeroForOne, int256 amountSpecified, uint160 sqrtPriceLimitX96, bytes calldata data)
        external
        returns (int256 amount0, int256 amount1);
}

interface IEpsilonV4Manager {
    struct PoolKey {
        address currency0;
        address currency1;
        uint24 fee;
        int24 tickSpacing;
        address hooks;
    }

    struct SwapParams {
        bool zeroForOne;
        int256 amountSpecified;
        uint160 sqrtPriceLimitX96;
    }

    function unlock(bytes calldata data) external returns (bytes memory);
    function swap(PoolKey memory key, SwapParams memory params, bytes calldata hookData) external returns (int256 delta);
    function sync(address currency) external;
    function settle() external payable returns (uint256);
    function take(address currency, address to, uint256 amount) external;
}

interface IEpsilonWrappedNative {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
}

contract EpsilonPoolExecutor is ReentrancyGuardTransient {
    using SafeTransferLib for address;

    uint8 public constant KIND_PAIR = 0;
    uint8 public constant KIND_QUOTING_PAIR = 1;
    uint8 public constant KIND_CONCENTRATED = 2;
    uint8 public constant KIND_V4 = 3;

    uint8 public constant NATIVE_IN = 1;
    uint8 public constant NATIVE_OUT = 2;

    struct Hop {
        address pool;
        address tokenOut;
        uint8 kind;
        uint24 fee;
        int24 tickSpacing;
        address hooks;
        uint8 native;
    }

    error ZeroAmountIn();
    error AmountTooLarge();
    error NoHops();
    error SameToken();
    error UnknownHopKind();
    error InsufficientOutput();
    error PartialSwap();
    error UnexpectedCallback();
    error HookDataLength();

    uint256 private constant PPM = 1_000_000;
    uint256 private constant PLAIN_RUN_OFFSET = 0xa0;
    uint160 private constant MIN_SQRT_RATIO = 4295128739;
    uint160 private constant MAX_SQRT_RATIO = 1461446703485210103287273052203988822378723970342;

    uint256 private constant POOL_SLOT = 0xd614dac1882ba1be28259bcf21b6860dbed01081aea2663515d8c982f65da7b7;
    uint256 private constant TOKEN_SLOT = 0x103626998a619832573ff27526d014089dc0b68595e69644c698354d2289afed;
    uint256 private constant OWED_SLOT = 0x0af1bca33196ef3123b9fe42abe0afa7a65964150971e1f5ca5bd2b899fe702e;
    uint256 private constant PAYER_SLOT = 0x54fdf2daa65abaae4e8c1be70de7c74c63a0f2ae91f3283bd7fa68bb3107f8e1;
    uint256 private constant MANAGER_SLOT = 0xab809090f042886d5608ba35edf92c9351676959867ea96f20ef567b34b8e892;
    uint256 private constant REQUEST_SLOT = 0xa5225cf3e6638870befc6bc70a70864562b221464e21a1a9e58e905a39ef59a2;

    function swapExactIn(address tokenIn, uint256 amountIn, Hop[] calldata hops, uint256 minAmountOut)
        external
        nonReentrant
        returns (uint256 amountOut)
    {
        bytes[] calldata none;
        assembly ("memory-safe") {
            none.offset := 0
            none.length := 0
        }
        amountOut = _swapExactIn(tokenIn, amountIn, hops, none, minAmountOut);
    }

    function swapExactInWithHookData(
        address tokenIn,
        uint256 amountIn,
        Hop[] calldata hops,
        bytes[] calldata hookData,
        uint256 minAmountOut
    ) external nonReentrant returns (uint256 amountOut) {
        if (hookData.length != hops.length) revert HookDataLength();
        amountOut = _swapExactIn(tokenIn, amountIn, hops, hookData, minAmountOut);
    }

    function _swapExactIn(
        address tokenIn,
        uint256 amountIn,
        Hop[] calldata hops,
        bytes[] calldata hookData,
        uint256 minAmountOut
    ) private returns (uint256 amountOut) {
        uint256 n = hops.length;
        if (amountIn == 0) revert ZeroAmountIn();
        if (n == 0) revert NoHops();
        address tokenOut;
        unchecked {
            tokenOut = hops[n - 1].tokenOut;
        }
        if (tokenOut == tokenIn) revert SameToken();

        uint256 balanceBefore = SafeTransferLib.balanceOf(tokenOut, msg.sender);
        if (hops[0].kind < KIND_CONCENTRATED) tokenIn.safeTransferFrom(msg.sender, hops[0].pool, amountIn);

        address token = tokenIn;
        uint256 held;
        for (uint256 i; i < n;) {
            Hop calldata hop = hops[i];
            uint256 kind = hop.kind;
            address output = hop.tokenOut;

            uint256 next;
            unchecked {
                next = i + 1;
                if (kind == KIND_V4) {
                    while (next != n && _sameUnlock(hops[next - 1], hops[next])) ++next;
                    output = hops[next - 1].tokenOut;
                }
            }
            if (output == token) revert SameToken();

            address to = msg.sender;
            uint256 heldNext;
            if (next != n) {
                Hop calldata paid = hops[next];
                if (paid.kind < KIND_CONCENTRATED) {
                    to = paid.pool;
                } else {
                    to = address(this);
                    heldNext = SafeTransferLib.balanceOf(output, address(this));
                }
            }

            if (kind < KIND_CONCENTRATED) {
                _swapPair(hop.pool, kind, hop.fee, token, output, to);
            } else {
                address payer = msg.sender;
                uint256 amount = amountIn;
                if (i != 0) {
                    payer = address(this);
                    amount = SafeTransferLib.balanceOf(token, address(this)) - held;
                }
                if (kind == KIND_CONCENTRATED) _swapConcentrated(hop.pool, token, output, to, payer, amount);
                else if (kind == KIND_V4) _swapV4(hops[i:next], hookData, i, token, to, payer, amount);
                else revert UnknownHopKind();
            }

            token = output;
            held = heldNext;
            i = next;
        }

        amountOut = SafeTransferLib.balanceOf(tokenOut, msg.sender) - balanceBefore;
        if (amountOut == 0 || amountOut < minAmountOut) revert InsufficientOutput();
    }

    function sweep(address token, address to) external nonReentrant returns (uint256 amount) {
        if (token == address(0)) {
            amount = address(this).balance;
            to.safeTransferETH(amount);
        } else {
            amount = token.safeTransferAll(to);
        }
    }

    function _swapPair(address pair, uint256 kind, uint256 feePpm, address tokenIn, address tokenOut, address to) private {
        bool zeroForOne = tokenIn < tokenOut;
        (uint256 reserve0, uint256 reserve1,) = IEpsilonPair(pair).getReserves();
        (uint256 reserveIn, uint256 reserveOut) = zeroForOne ? (reserve0, reserve1) : (reserve1, reserve0);
        uint256 input = SafeTransferLib.balanceOf(tokenIn, pair) - reserveIn;

        uint256 out;
        if (kind == KIND_PAIR) {
            uint256 net = input * (PPM - feePpm);
            out = (net * reserveOut) / (reserveIn * PPM + net);
        } else {
            out = IEpsilonPair(pair).getAmountOut(input, tokenIn);
        }
        IEpsilonPair(pair).swap(zeroForOne ? 0 : out, zeroForOne ? out : 0, to, "");
    }

    function _swapConcentrated(address pool, address tokenIn, address tokenOut, address to, address payer, uint256 amount)
        private
    {
        if (amount == 0) revert ZeroAmountIn();
        if (amount > uint256(type(int256).max)) revert AmountTooLarge();
        bool zeroForOne = tokenIn < tokenOut;

        uint256 limit = zeroForOne ? MIN_SQRT_RATIO + 1 : MAX_SQRT_RATIO - 1;
        bytes4 selector = IEpsilonConcentratedPool.swap.selector;
        uint256 uncollected;
        assembly ("memory-safe") {
            tstore(POOL_SLOT, pool)
            tstore(TOKEN_SLOT, tokenIn)
            tstore(OWED_SLOT, amount)
            tstore(PAYER_SLOT, payer)
            let m := mload(0x40)
            mstore(m, selector)
            mstore(add(m, 0x04), to)
            mstore(add(m, 0x24), zeroForOne)
            mstore(add(m, 0x44), amount)
            mstore(add(m, 0x64), limit)
            mstore(add(m, 0x84), 0xa0)
            mstore(add(m, 0xa4), 0)
            if iszero(call(gas(), pool, 0, m, 0xc4, 0x00, 0x00)) {
                returndatacopy(m, 0, returndatasize())
                revert(m, returndatasize())
            }
            if lt(returndatasize(), 0x40) { revert(0x00, 0x00) }
            uncollected := tload(OWED_SLOT)
            tstore(POOL_SLOT, 0)
        }
        if (uncollected != 0) revert PartialSwap();
    }

    fallback() external {
        address pool;
        address token;
        address payer;
        uint256 owed;
        assembly ("memory-safe") {
            pool := tload(POOL_SLOT)
            token := tload(TOKEN_SLOT)
            owed := tload(OWED_SLOT)
            payer := tload(PAYER_SLOT)
        }
        if (msg.sender != pool || pool == address(0) || msg.data.length < 68) revert UnexpectedCallback();
        int256 amount0Delta;
        int256 amount1Delta;
        assembly ("memory-safe") {
            amount0Delta := calldataload(4)
            amount1Delta := calldataload(36)
        }
        int256 delta = amount0Delta > 0 ? amount0Delta : amount1Delta;
        if (delta <= 0) return;
        uint256 pay = uint256(delta);
        if (pay > owed) revert UnexpectedCallback();
        unchecked {
            owed -= pay;
        }
        assembly ("memory-safe") {
            tstore(OWED_SLOT, owed)
        }
        if (payer == address(this)) token.safeTransfer(msg.sender, pay);
        else token.safeTransferFrom(payer, msg.sender, pay);
    }

    function _sameUnlock(Hop calldata hop, Hop calldata next) private pure returns (bool) {
        return next.kind == KIND_V4 && next.pool == hop.pool
            && ((hop.native & NATIVE_OUT) != 0) == ((next.native & NATIVE_IN) != 0);
    }

    function _swapV4(
        Hop[] calldata run,
        bytes[] calldata hookData,
        uint256 first,
        address tokenIn,
        address to,
        address payer,
        uint256 amount
    ) private {
        if (amount == 0) revert ZeroAmountIn();
        if (amount > uint256(uint128(type(int128).max))) revert AmountTooLarge();
        address manager = run[0].pool;
        if (hookData.length != 0) {
            bytes memory request = abi.encode(tokenIn, amount, payer, to, run, hookData, first);
            bytes32 digest = keccak256(request);
            assembly ("memory-safe") {
                tstore(MANAGER_SLOT, manager)
                tstore(REQUEST_SLOT, digest)
            }
            IEpsilonV4Manager(manager).unlock(request);
        } else {
            bytes4 selector = IEpsilonV4Manager.unlock.selector;
            assembly ("memory-safe") {
                let m := mload(0x40)
                let body := mul(run.length, 0xe0)
                let size := add(0xc0, body)
                mstore(m, selector)
                mstore(add(m, 0x04), 0x20)
                mstore(add(m, 0x24), size)
                mstore(add(m, 0x44), tokenIn)
                mstore(add(m, 0x64), amount)
                mstore(add(m, 0x84), payer)
                mstore(add(m, 0xa4), to)
                mstore(add(m, 0xc4), 0xa0)
                mstore(add(m, 0xe4), run.length)
                calldatacopy(add(m, 0x104), run.offset, body)
                tstore(MANAGER_SLOT, manager)
                tstore(REQUEST_SLOT, keccak256(add(m, 0x44), size))
                if iszero(call(gas(), manager, 0, m, add(0x44, size), 0x00, 0x00)) {
                    returndatacopy(m, 0, returndatasize())
                    revert(m, returndatasize())
                }
            }
        }
        bytes32 unanswered;
        assembly ("memory-safe") {
            unanswered := tload(REQUEST_SLOT)
            tstore(MANAGER_SLOT, 0)
        }
        if (unanswered != bytes32(0)) revert UnexpectedCallback();
    }

    function unlockCallback(bytes calldata request) external returns (bytes memory) {
        address manager;
        bytes32 digest;
        assembly ("memory-safe") {
            manager := tload(MANAGER_SLOT)
            digest := tload(REQUEST_SLOT)
        }
        if (msg.sender != manager || manager == address(0) || keccak256(request) != digest) revert UnexpectedCallback();
        assembly ("memory-safe") {
            tstore(REQUEST_SLOT, 0)
        }
        address tokenIn;
        uint256 amount;
        address payer;
        address to;
        Hop[] calldata run;
        bytes[] calldata hookData;
        uint256 first;
        assembly ("memory-safe") {
            tokenIn := calldataload(request.offset)
            amount := calldataload(add(request.offset, 0x20))
            payer := calldataload(add(request.offset, 0x40))
            to := calldataload(add(request.offset, 0x60))
            let r := add(request.offset, calldataload(add(request.offset, 0x80)))
            run.offset := add(r, 0x20)
            run.length := calldataload(r)
            hookData.offset := 0
            hookData.length := 0
            if iszero(eq(calldataload(add(request.offset, 0x80)), PLAIN_RUN_OFFSET)) {
                let at := add(request.offset, calldataload(add(request.offset, 0xa0)))
                hookData.offset := add(at, 0x20)
                hookData.length := calldataload(at)
                first := calldataload(add(request.offset, 0xc0))
            }
        }

        bool nativeIn = (run[0].native & NATIVE_IN) != 0;
        address currency = nativeIn ? address(0) : tokenIn;
        uint256 flowing = amount;
        uint256 count = run.length;
        for (uint256 k; k < count; ++k) {
            Hop calldata hop = run[k];
            address next = (hop.native & NATIVE_OUT) != 0 ? address(0) : hop.tokenOut;
            if (next == currency) revert SameToken();
            bool zeroForOne = currency < next;
            bytes calldata data;
            assembly ("memory-safe") {
                data.offset := 0
                data.length := 0
            }
            if (hookData.length != 0) data = hookData[first + k];
            int256 delta = _managerSwap(
                manager, zeroForOne ? currency : next, zeroForOne ? next : currency, hop, zeroForOne, flowing, data
            );
            (int256 spent, int256 got) =
                zeroForOne ? (delta >> 128, int256(int128(delta))) : (int256(int128(delta)), delta >> 128);
            if (spent != -int256(flowing)) revert PartialSwap();
            if (got <= 0) revert InsufficientOutput();
            flowing = uint256(got);
            currency = next;
        }

        IEpsilonV4Manager(manager).sync(nativeIn ? address(0) : tokenIn);
        if (nativeIn) {
            if (payer != address(this)) tokenIn.safeTransferFrom(payer, address(this), amount);
            IEpsilonWrappedNative(tokenIn).withdraw(amount);
            IEpsilonV4Manager(manager).settle{value: amount}();
        } else {
            if (payer == address(this)) tokenIn.safeTransfer(manager, amount);
            else tokenIn.safeTransferFrom(payer, manager, amount);
            IEpsilonV4Manager(manager).settle();
        }

        if (currency == address(0)) {
            address wrapped;
            unchecked {
                wrapped = run[count - 1].tokenOut;
            }
            IEpsilonV4Manager(manager).take(address(0), address(this), flowing);
            IEpsilonWrappedNative(wrapped).deposit{value: flowing}();
            if (to != address(this)) wrapped.safeTransfer(to, flowing);
        } else {
            IEpsilonV4Manager(manager).take(currency, to, flowing);
        }
        return "";
    }

    function _managerSwap(
        address manager,
        address currency0,
        address currency1,
        Hop calldata hop,
        bool zeroForOne,
        uint256 flowing,
        bytes calldata data
    ) private returns (int256 delta) {
        uint256 fee = hop.fee;
        int256 tickSpacing = hop.tickSpacing;
        address hooks = hop.hooks;
        uint256 limit = zeroForOne ? MIN_SQRT_RATIO + 1 : MAX_SQRT_RATIO - 1;
        bytes4 selector = IEpsilonV4Manager.swap.selector;
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, selector)
            mstore(add(m, 0x04), currency0)
            mstore(add(m, 0x24), currency1)
            mstore(add(m, 0x44), fee)
            mstore(add(m, 0x64), tickSpacing)
            mstore(add(m, 0x84), hooks)
            mstore(add(m, 0xa4), zeroForOne)
            mstore(add(m, 0xc4), sub(0, flowing))
            mstore(add(m, 0xe4), limit)
            mstore(add(m, 0x104), 0x120)
            mstore(add(m, 0x124), data.length)
            calldatacopy(add(m, 0x144), data.offset, data.length)
            if iszero(call(gas(), manager, 0, m, add(0x144, data.length), 0x00, 0x20)) {
                returndatacopy(m, 0, returndatasize())
                revert(m, returndatasize())
            }
            if lt(returndatasize(), 0x20) { revert(0, 0) }
            delta := mload(0x00)
        }
    }

    receive() external payable {
        address manager;
        assembly ("memory-safe") {
            manager := tload(MANAGER_SLOT)
        }
        if (manager == address(0)) revert UnexpectedCallback();
    }

    function _useTransientReentrancyGuardOnlyOnMainnet() internal pure override returns (bool) {
        return false;
    }
}
