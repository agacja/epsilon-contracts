// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";

error LengthMismatch();

interface IEpsilonRouterAdmin {
    function pause() external;
    function unpause() external;
    function emergencyWithdraw(address token, address to, uint256 amount) external;
    function setPriceVerifier(address verifier) external;
    function setFallbackOracles(address[] calldata adapters) external;
    function setPostHookGasLimit(uint256 gasLimit) external;
    function setTriggerTolerancePpm(uint32 ppm) external;
    function setPairDefaultSlippagePpm(address tokenA, address tokenB, uint32 ppm) external;
    function setGlobalDefaultSlippagePpm(uint32 ppm) external;
    function setAllowedTarget(address target, bool allowed) external;
    function setGlobalKeeper(address keeper, bool status) external;
    function setTrustedKeeper(address keeper, bool status) external;
    function setAuthorizedMatcher(address matcher, bool allowed) external;
    function setProtocolFee(uint32 feePpm, address collector) external;
    function setMaxReferralFee(uint32 feePpm) external;
    function setMinExecutionValue(uint256 value) external;
    function setSurplusSplit(uint32 orderSplitPpm, uint32 directSwapSplitPpm) external;
    function setGlobalSurplusEnabled(bool enabled) external;
    function setMatchingFee(uint32 matchingFeePpm) external;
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

    function setTriggerTolerancePpm(uint32 ppm) external onlyOwner {
        router.setTriggerTolerancePpm(ppm);
    }

    function setGlobalDefaultSlippagePpm(uint32 ppm) external onlyOwner {
        router.setGlobalDefaultSlippagePpm(ppm);
    }

    function setPairDefaultSlippagePpm(address tokenA, address tokenB, uint32 ppm) external onlyOwner {
        router.setPairDefaultSlippagePpm(tokenA, tokenB, ppm);
    }

    function setPairDefaultSlippagePpmBatch(
        address[] calldata tokensA,
        address[] calldata tokensB,
        uint32[] calldata ppm
    ) external onlyOwner {
        uint256 n = tokensA.length;
        if (tokensB.length != n || ppm.length != n) revert LengthMismatch();
        for (uint256 i; i < n; ) {
            router.setPairDefaultSlippagePpm(tokensA[i], tokensB[i], ppm[i]);
            unchecked { ++i; }
        }
    }

    // ============ Allowlists ============

    function setAllowedTarget(address target, bool allowed) external onlyOwner {
        router.setAllowedTarget(target, allowed);
    }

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

    function setProtocolFee(uint32 feePpm, address collector) external onlyOwner {
        router.setProtocolFee(feePpm, collector);
    }

    function setMaxReferralFee(uint32 feePpm) external onlyOwner {
        router.setMaxReferralFee(feePpm);
    }

    function setMinExecutionValue(uint256 value) external onlyOwner {
        router.setMinExecutionValue(value);
    }

    function setSurplusSplit(uint32 orderSplitPpm, uint32 directSwapSplitPpm) external onlyOwner {
        router.setSurplusSplit(orderSplitPpm, directSwapSplitPpm);
    }

    function setGlobalSurplusEnabled(bool enabled) external onlyOwner {
        router.setGlobalSurplusEnabled(enabled);
    }

    function setMatchingFee(uint32 matchingFeePpm) external onlyOwner {
        router.setMatchingFee(matchingFeePpm);
    }

    function emergencyWithdraw(address token, address to, uint256 amount) external onlyOwner {
        router.emergencyWithdraw(token, to, amount);
    }
}
