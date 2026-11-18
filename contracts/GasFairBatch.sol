// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title  GasFairBatch
/// @notice Runs a batch of calls with a gas budget per call, so that no call can starve the calls after it.
/// @dev Never deployed: a reader places this runtime code at an address with an eth_call state override and
///      calls it where it would call Multicall3. Multicall3's allowFailure isolates a revert, not gas: a sub-call
///      that burns what it was given leaves a 64th of the remainder to every sub-call after it.
contract GasFairBatch {
    struct Call {
        address target;
        bytes data;
    }

    struct Result {
        bool success;
        bytes returnData;
    }

    error ReturnCapTooLarge();

    /// @dev Most that one attempt costs this contract outside the callee and outside the per-word cost of its
    ///      result: about 1,300 gas of bookkeeping and two cold account accesses of 2,600 (EIP-2929; the code an
    ///      EIP-7702 account delegates to is the second), rounded up.
    uint256 private constant ATTEMPT_GAS = 8_000;
    /// @dev Most that a loop iteration costs when its call already has an answer.
    uint256 private constant LOOP_GAS = 250;
    /// @dev Leaving the loops and returning, and the rounding of the reserve.
    uint256 private constant FINISH_GAS = 600;
    /// @dev No gas limit pays for a larger copy, and below it the reserve arithmetic cannot overflow.
    uint256 private constant MAX_RETURN_BYTES = type(uint32).max;

    /// @notice Calls every `calls[i]` with its own gas budget and returns one result per call, in order.
    /// @dev First pass: call i of n gets min(firstPassGas, spare / (n - i)), where spare is the gas left, less the
    ///      64th the EVM withholds from any call, less the reserve (`_reserve`). Whatever the other calls do,
    ///      spare / (n - i) never falls as i advances, so every call receives at least
    ///      min(firstPassGas, spare / n as it stood before the first call).
    ///
    ///      A call that fails having used at least 15/16 of its budget is taken to have run out of gas: an
    ///      out-of-gas up to four calls below it leaves at most 1 - (63/64)^4 < 1/16 of the budget unspent.
    ///      With `secondPassGas` nonzero such a call is retried once, after every call has had its first
    ///      attempt, with min(secondPassGas, spare / retries left). A call the first pass could not give any
    ///      gas to counts as out of gas.
    ///
    ///      `success` is false also when the return data is longer than `maxReturnBytes`; `returnData` is then
    ///      its first `maxReturnBytes` bytes. Sub-calls are plain calls because v3 quoters are not view; they
    ///      share state within the batch as they do in Multicall3.
    function run(Call[] calldata calls, uint256 firstPassGas, uint256 secondPassGas, uint256 maxReturnBytes)
        external
        returns (Result[] memory)
    {
        if (maxReturnBytes > MAX_RETURN_BYTES) revert ReturnCapTooLarge();
        uint256 n = calls.length;
        uint256 input;
        uint256 head;
        // The calldata is copied once, so the input of a sub-call costs nothing per attempt. The answer is built
        // behind it in its ABI encoding: offset, length, n element offsets, then the elements. Memory is fresh,
        // so every element offset starts at zero, which marks a call without an answer.
        assembly ("memory-safe") {
            input := mload(0x40)
            calldatacopy(input, 0, calldatasize())
            let out := add(input, and(add(calldatasize(), 0x1f), not(0x1f)))
            head := add(out, 0x40)
            let tail := add(head, shl(5, n))
            // Pays for the element offsets now: the reserve takes memory to reach the free pointer already.
            mstore(sub(tail, 0x20), 0)
            mstore(out, 0x20)
            mstore(add(out, 0x20), n)
            mstore(0x40, tail)
        }

        unchecked {
            uint256 resultWords = 3 + (maxReturnBytes + 31) / 32;
            // `left` calls run in this pass, this one included; `heavy` calls wait for the second pass.
            uint256 left = n;
            uint256 gasCap = firstPassGas;
            uint256 retry = secondPassGas == 0 ? 0 : 1;
            uint256 heavy;
            while (true) {
                for (uint256 i; i < n; ++i) {
                    uint256 answered;
                    assembly ("memory-safe") {
                        answered := mload(add(head, shl(5, i)))
                    }
                    if (answered != 0) continue;

                    Call calldata c = calls[i];
                    address target = c.target;
                    bytes calldata data = c.data;
                    uint256 budget;
                    {
                        uint256 spare = gasleft();
                        spare -= spare >> 6;
                        // Every call left may be attempted again when there is a second pass.
                        uint256 reserve =
                            _reserve(n - i + retry * n, left * (1 + retry) + heavy, left + heavy, resultWords);
                        if (spare > reserve) {
                            budget = (spare - reserve) / left;
                            if (budget > gasCap) budget = gasCap;
                        }
                    }
                    assembly ("memory-safe") {
                        let ok := 0
                        let size := 0
                        let again := retry
                        if budget {
                            let before := gas()
                            ok := call(budget, target, 0, add(input, data.offset), data.length, 0, 0)
                            again := and(again, lt(ok, iszero(lt(sub(before, gas()), sub(budget, shr(4, budget))))))
                            size := returndatasize()
                            if gt(size, maxReturnBytes) {
                                size := maxReturnBytes
                                ok := 0
                            }
                        }
                        switch again
                        case 0 {
                            let tail := mload(0x40)
                            mstore(add(head, shl(5, i)), sub(tail, head))
                            mstore(tail, ok)
                            mstore(add(tail, 0x20), 0x40)
                            mstore(add(tail, 0x40), size)
                            // Memory past the free pointer was never written, so the padding is zero.
                            returndatacopy(add(tail, 0x60), 0, size)
                            mstore(0x40, add(add(tail, 0x60), and(add(size, 0x1f), not(0x1f))))
                        }
                        default { heavy := add(heavy, 1) }
                    }
                    --left;
                }
                if (heavy == 0) break;
                left = heavy;
                heavy = 0;
                gasCap = secondPassGas;
                retry = 0;
            }
        }

        assembly ("memory-safe") {
            let out := sub(head, 0x40)
            return(out, sub(mload(0x40), out))
        }
    }

    /// @dev Upper bound on the gas this contract still spends outside callees: `iterations` loop iterations,
    ///      `attempts` of them calling, and `results` elements of at most `resultWords` words appended to memory
    ///      (3 gas a word to copy, 3 a word plus words^2 / 512 to grow). Each iteration, attempt and element
    ///      takes out of the bound at least what it cost, which is why a call's share never falls.
    function _reserve(uint256 iterations, uint256 attempts, uint256 results, uint256 resultWords)
        private
        pure
        returns (uint256 reserve)
    {
        uint256 size;
        assembly ("memory-safe") {
            size := shr(5, mload(0x40))
        }
        unchecked {
            uint256 growth = results * resultWords;
            reserve = iterations * LOOP_GAS + attempts * ATTEMPT_GAS + growth * 6
                + growth * (growth + 2 * size) / 512 + FINISH_GAS;
        }
    }
}
