// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ReentrancyGuardTransient} from "solady/utils/ReentrancyGuardTransient.sol";

/// @dev A constant-product pair, and a Solidly pair, which also prices its own swap.
interface IEpsilonPair {
    function getReserves() external view returns (uint256 reserve0, uint256 reserve1, uint256 blockTimestampLast);
    function swap(uint256 amount0Out, uint256 amount1Out, address to, bytes calldata data) external;
    function getAmountOut(uint256 amountIn, address tokenIn) external view returns (uint256);
}

/// @dev A concentrated-liquidity pool: Uniswap v3 and its forks share this signature and differ in the
///      name of the callback that collects the input.
interface IEpsilonConcentratedPool {
    function swap(address recipient, bool zeroForOne, int256 amountSpecified, uint160 sqrtPriceLimitX96, bytes calldata data)
        external
        returns (int256 amount0, int256 amount1);
}

/// @title  EpsilonPoolExecutor
/// @notice Swaps an exact input along a path of pools that may belong to different venues, calling the
///         pools themselves: one EpsilonRouter leg can cross from one venue into another.
/// @dev    Allowlisted as an ordinary swap target. It has no owner, no configuration and no immutables, so
///         the same bytecode serves every chain. It holds no funds and no approvals at rest: it spends
///         what the caller approved for this call and pays the output to the caller. Pools are called
///         with fixed selectors and empty data only; nothing here calls an address with calldata the
///         caller chose.
contract EpsilonPoolExecutor is ReentrancyGuardTransient {
    using SafeTransferLib for address;

    /// @dev Constant-product pair whose fee comes with the hop (Uniswap v2 and forks).
    uint8 public constant KIND_PAIR = 0;
    /// @dev Pair that prices its own swap with getAmountOut (Solidly: stable and volatile).
    uint8 public constant KIND_QUOTING_PAIR = 1;
    /// @dev Concentrated-liquidity pool that collects its input in a swap callback.
    uint8 public constant KIND_CONCENTRATED = 2;

    struct Hop {
        address pool;
        address tokenOut;
        uint8 kind;
        // KIND_PAIR: the pair's swap fee in parts per million. Too low a fee fails the pair's own check.
        uint24 feePpm;
    }

    error ZeroAmountIn();
    error AmountTooLarge();
    error NoHops();
    error SameToken();
    error UnknownHopKind();
    error InsufficientOutput();
    error PartialSwap();
    error UnexpectedCallback();

    uint256 private constant PPM = 1_000_000;
    uint160 private constant MIN_SQRT_RATIO = 4295128739;
    uint160 private constant MAX_SQRT_RATIO = 1461446703485210103287273052203988822378723970342;

    // Transient: the concentrated pool whose swap is running, the token it is owed, how much of the hop's
    // input it has not collected yet and who pays it: the caller for the first hop, this contract after.
    // keccak256("EpsilonPoolExecutor.pool" / ".token" / ".owed" / ".payer") - 1.
    uint256 private constant POOL_SLOT = 0xd614dac1882ba1be28259bcf21b6860dbed01081aea2663515d8c982f65da7b7;
    uint256 private constant TOKEN_SLOT = 0x103626998a619832573ff27526d014089dc0b68595e69644c698354d2289afed;
    uint256 private constant OWED_SLOT = 0x0af1bca33196ef3123b9fe42abe0afa7a65964150971e1f5ca5bd2b899fe702e;
    uint256 private constant PAYER_SLOT = 0x54fdf2daa65abaae4e8c1be70de7c74c63a0f2ae91f3283bd7fa68bb3107f8e1;

    /// @notice Pulls `amountIn` of `tokenIn` from the caller, swaps it hop by hop and pays the last hop's
    ///         output to the caller. Reverts unless the caller receives at least `minAmountOut`.
    /// @dev    Each hop spends what the previous one produced, measured by balance, so tokens that take
    ///         a fee on transfer route correctly. Tokens take the shortest way: the caller pays the
    ///         first pool directly, a hop pays the next pair directly, the last hop pays the caller.
    ///         Tokens someone sent to this contract are never part of a swap: they could push another
    ///         caller's input past what a pool can take. A pair is swapped the way its own router does
    ///         it, on its balance over its reserves, which is the only rule that holds for tokens that
    ///         trade or sync through their pair while they are being transferred.
    function swapExactIn(address tokenIn, uint256 amountIn, Hop[] calldata hops, uint256 minAmountOut)
        external
        nonReentrant
        returns (uint256 amountOut)
    {
        uint256 n = hops.length;
        if (amountIn == 0) revert ZeroAmountIn();
        if (n == 0) revert NoHops();
        address tokenOut = hops[n - 1].tokenOut;
        if (tokenOut == tokenIn) revert SameToken();

        uint256 balanceBefore = SafeTransferLib.balanceOf(tokenOut, msg.sender);
        // A concentrated pool collects its input in the callback: as the first hop, from the caller.
        if (hops[0].kind != KIND_CONCENTRATED) tokenIn.safeTransferFrom(msg.sender, hops[0].pool, amountIn);

        address token = tokenIn;
        // What this contract held of `token` before the previous hop paid its output here.
        uint256 held;
        for (uint256 i; i < n; ++i) {
            Hop calldata hop = hops[i];
            if (hop.tokenOut == token) revert SameToken();

            address to = msg.sender;
            uint256 heldNext;
            if (i + 1 != n) {
                Hop calldata next = hops[i + 1];
                if (next.kind == KIND_CONCENTRATED) {
                    to = address(this);
                    heldNext = SafeTransferLib.balanceOf(hop.tokenOut, address(this));
                } else {
                    to = next.pool;
                }
            }

            if (hop.kind != KIND_CONCENTRATED) {
                _swapPair(hop, token, to);
            } else if (i == 0) {
                _swapConcentrated(hop.pool, token, hop.tokenOut, to, msg.sender, amountIn);
            } else {
                _swapConcentrated(
                    hop.pool, token, hop.tokenOut, to, address(this), SafeTransferLib.balanceOf(token, address(this)) - held
                );
            }
            token = hop.tokenOut;
            held = heldNext;
        }

        amountOut = SafeTransferLib.balanceOf(tokenOut, msg.sender) - balanceBefore;
        if (amountOut == 0 || amountOut < minAmountOut) revert InsufficientOutput();
    }

    /// @dev The input is the pair's balance over its reserve, read after the tokens arrived: what the pair
    ///      itself will count, whatever the token did to the pair during the transfer.
    function _swapPair(Hop calldata hop, address tokenIn, address to) private {
        bool zeroForOne = tokenIn < hop.tokenOut;
        (uint256 reserve0, uint256 reserve1,) = IEpsilonPair(hop.pool).getReserves();
        (uint256 reserveIn, uint256 reserveOut) = zeroForOne ? (reserve0, reserve1) : (reserve1, reserve0);
        uint256 input = SafeTransferLib.balanceOf(tokenIn, hop.pool) - reserveIn;

        uint256 out;
        if (hop.kind == KIND_PAIR) {
            uint256 net = input * (PPM - hop.feePpm);
            out = (net * reserveOut) / (reserveIn * PPM + net);
        } else if (hop.kind == KIND_QUOTING_PAIR) {
            out = IEpsilonPair(hop.pool).getAmountOut(input, tokenIn);
        } else {
            revert UnknownHopKind();
        }
        IEpsilonPair(hop.pool).swap(zeroForOne ? 0 : out, zeroForOne ? out : 0, to, "");
    }

    /// @notice Sends this contract's whole balance of `token` to `to`.
    /// @dev    No swap leaves anything here, so a balance was sent by someone: by mistake, or to fill up
    ///         a token that limits what one address may hold, which would block that token as an
    ///         intermediate. Anyone may take it. The lock keeps this out of a running swap, the only
    ///         time a caller's tokens are here.
    function sweep(address token, address to) external nonReentrant returns (uint256 amount) {
        amount = token.safeTransferAll(to);
    }

    function _swapConcentrated(address pool, address tokenIn, address tokenOut, address to, address payer, uint256 amount)
        private
    {
        if (amount == 0) revert ZeroAmountIn();
        if (amount > uint256(type(int256).max)) revert AmountTooLarge();
        bool zeroForOne = tokenIn < tokenOut;

        assembly ("memory-safe") {
            tstore(POOL_SLOT, pool)
            tstore(TOKEN_SLOT, tokenIn)
            tstore(OWED_SLOT, amount)
            tstore(PAYER_SLOT, payer)
        }
        IEpsilonConcentratedPool(pool).swap(
            to, zeroForOne, int256(amount), zeroForOne ? MIN_SQRT_RATIO + 1 : MAX_SQRT_RATIO - 1, ""
        );
        uint256 uncollected;
        assembly ("memory-safe") {
            uncollected := tload(OWED_SLOT)
            tstore(POOL_SLOT, 0)
            tstore(TOKEN_SLOT, 0)
            tstore(OWED_SLOT, 0)
            tstore(PAYER_SLOT, 0)
        }
        // A pool that ran out of liquidity takes part of the input. The rest must not stay here, nor
        // with a router that has already taken the whole amount from its user.
        if (uncollected != 0) revert PartialSwap();
    }

    /// @dev The swap callback of every concentrated-liquidity venue: the name differs per venue
    ///      (uniswapV3SwapCallback, pancakeV3SwapCallback, ...), the arguments
    ///      (int256 amount0Delta, int256 amount1Delta, bytes data) do not. Only the pool whose swap is
    ///      running is answered, with the token of that hop and no more than the hop's input, taken from
    ///      the caller of swapExactIn for the first hop and from this contract's balance after it.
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

    /// @dev The chains this runs on support transient storage; Solady's default keeps the lock in a
    ///      persistent slot off mainnet.
    function _useTransientReentrancyGuardOnlyOnMainnet() internal pure override returns (bool) {
        return false;
    }
}
