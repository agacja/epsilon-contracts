// SPDX-License-Identifier: MIT
pragma solidity =0.8.24;

import {Ownable} from "solady/auth/Ownable.sol";

error LengthMismatch();

interface IEpsilonRouterAdmin {
    function pause() external;
    function unpause() external;
    function emergencyWithdraw(address token, address to, uint256 amount) external;
    function setPriceVerifier(address verifier) external;
    function setFallbackOracles(address[] calldata adapters) external;
    function setPostHookGasLimit(uint256 gasLimit) external;
    function setTriggerToleranceBps(uint16 bps) external;
    function setPairDefaultSlippageBps(address tokenA, address tokenB, uint16 bps) external;
    function setGlobalDefaultSlippageBps(uint16 bps) external;
    function setAllowedTarget(address target, bool allowed) external;
    function setGlobalKeeper(address keeper, bool status) external;
    function setTrustedKeeper(address keeper, bool status) external;
    function setAuthorizedMatcher(address matcher, bool allowed) external;
    function setProtocolFee(uint16 feeBps, uint16 keeperFeeBps, address collector) external;
    function setMaxReferralFee(uint16 feeBps) external;
    function setMinExecutionValue(uint256 value) external;
    function setSurplusSplit(uint16 orderSplitBps, uint16 directSwapSplitBps) external;
    function setGlobalSurplusEnabled(bool enabled) external;
    function setMatchingFee(uint16 matchingFeeBps) external;
}


contract EpsilonManager is Ownable {
    IEpsilonRouterAdmin public immutable router;

    constructor(address _router, address _owner) {
        router = IEpsilonRouterAdmin(_router);
        _initializeOwner(_owner);
    }

    // ============ Pause ============

    function pause() external onlyOwner { router.pause(); }
    function unpause() external onlyOwner { router.unpause(); }

    // ============ Oracles ============

    function setPriceVerifier(address verifier) external onlyOwner {
        router.setPriceVerifier(verifier);
    }

    function setFallbackOracles(address[] calldata adapters) external onlyOwner {
        router.setFallbackOracles(adapters);
    }

    // ============ Execution tuning ============

    function setPostHookGasLimit(uint256 gasLimit) external onlyOwner {
        router.setPostHookGasLimit(gasLimit);
    }

    function setTriggerToleranceBps(uint16 bps) external onlyOwner {
        router.setTriggerToleranceBps(bps);
    }

    function setGlobalDefaultSlippageBps(uint16 bps) external onlyOwner {
        router.setGlobalDefaultSlippageBps(bps);
    }

    function setPairDefaultSlippageBps(address tokenA, address tokenB, uint16 bps) external onlyOwner {
        router.setPairDefaultSlippageBps(tokenA, tokenB, bps);
    }

    /// @notice Batch per-pair slippage defaults in a single tx.
    function setPairDefaultSlippageBpsBatch(
        address[] calldata tokensA,
        address[] calldata tokensB,
        uint16[] calldata bps
    ) external onlyOwner {
        uint256 n = tokensA.length;
        if (tokensB.length != n || bps.length != n) revert LengthMismatch();
        for (uint256 i; i < n; ) {
            router.setPairDefaultSlippageBps(tokensA[i], tokensB[i], bps[i]);
            unchecked { ++i; }
        }
    }

    // ============ Allowlists ============

    function setAllowedTarget(address target, bool allowed) external onlyOwner {
        router.setAllowedTarget(target, allowed);
    }

    /// @notice Batch-toggle allowed DEX targets. Useful when onboarding a
    /// new aggregator / rotating compromised ones.
    function setAllowedTargetBatch(address[] calldata targets, bool[] calldata allowed) external onlyOwner {
        uint256 n = targets.length;
        if (allowed.length != n) revert LengthMismatch();
        for (uint256 i; i < n; ) {
            router.setAllowedTarget(targets[i], allowed[i]);
            unchecked { ++i; }
        }
    }

    function setGlobalKeeper(address keeper, bool status) external onlyOwner {
        router.setGlobalKeeper(keeper, status);
    }

    function setTrustedKeeper(address keeper, bool status) external onlyOwner {
        router.setTrustedKeeper(keeper, status);
    }

    function setGlobalKeeperBatch(address[] calldata keepers, bool[] calldata status) external onlyOwner {
        uint256 n = keepers.length;
        if (status.length != n) revert LengthMismatch();
        for (uint256 i; i < n; ) {
            router.setGlobalKeeper(keepers[i], status[i]);
            unchecked { ++i; }
        }
    }

    function setTrustedKeeperBatch(address[] calldata keepers, bool[] calldata status) external onlyOwner {
        uint256 n = keepers.length;
        if (status.length != n) revert LengthMismatch();
        for (uint256 i; i < n; ) {
            router.setTrustedKeeper(keepers[i], status[i]);
            unchecked { ++i; }
        }
    }

    function setAuthorizedMatcher(address matcher, bool allowed) external onlyOwner {
        router.setAuthorizedMatcher(matcher, allowed);
    }

    function setAuthorizedMatcherBatch(address[] calldata matchers, bool[] calldata allowed) external onlyOwner {
        uint256 n = matchers.length;
        if (allowed.length != n) revert LengthMismatch();
        for (uint256 i; i < n; ) {
            router.setAuthorizedMatcher(matchers[i], allowed[i]);
            unchecked { ++i; }
        }
    }

    // ============ Fees / surplus ============

    function setProtocolFee(uint16 feeBps, uint16 keeperFeeBps, address collector) external onlyOwner {
        router.setProtocolFee(feeBps, keeperFeeBps, collector);
    }

    function setMaxReferralFee(uint16 feeBps) external onlyOwner {
        router.setMaxReferralFee(feeBps);
    }

    function setMinExecutionValue(uint256 value) external onlyOwner {
        router.setMinExecutionValue(value);
    }

    function setSurplusSplit(uint16 orderSplitBps, uint16 directSwapSplitBps) external onlyOwner {
        router.setSurplusSplit(orderSplitBps, directSwapSplitBps);
    }

    function setGlobalSurplusEnabled(bool enabled) external onlyOwner {
        router.setGlobalSurplusEnabled(enabled);
    }

    function setMatchingFee(uint16 matchingFeeBps) external onlyOwner {
        router.setMatchingFee(matchingFeeBps);
    }

    // ============ Emergency ============


    function emergencyWithdraw(address token, address to, uint256 amount) external onlyOwner {
        router.emergencyWithdraw(token, to, amount);
    }
}
