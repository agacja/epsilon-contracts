// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ReentrancyGuardTransient as ReentrancyGuard} from "solady/utils/ReentrancyGuardTransient.sol";
import {MerkleProofLib} from "solady/utils/MerkleProofLib.sol";
import {SafeCastLib} from "solady/utils/SafeCastLib.sol";

/// @notice Merkle-claim USDG distributor for the referral program.
/// Leaf layout MUST match platform-go/cmd/platform/merkle.go:
///   keccak256(abi.encode(uint256 epochId, address account, uint8 kind, uint256 usdgAmount))
/// Anyone may execute a claim; funds always go to the leaf's account.
contract RewardsDistributor is Ownable, ReentrancyGuard {
    using SafeTransferLib for address;

    error NotRootPoster();
    error InvalidRoot();
    error InvalidDeadline();
    error RootAlreadyClaimable();
    error RootNotVoidable();
    error RootNotPosted();
    error NotYetClaimable();
    error ClaimWindowClosed();
    error ClaimWindowStillOpen();
    error NoClaimDeadline();
    error AlreadyClaimed();
    error InvalidProof();
    error ZeroAddress();
    error ContractPaused();
    error EpochOverdrawn();
    error AlreadyRecovered();
    error RenounceDisabled();
    error ZeroAmount();

    struct Epoch {
        bytes32 merkleRoot;
        uint64 postedAt;
        uint64 claimDeadline; // 0 = no deadline
        /// @dev postedAt + rootDelay snapshotted at postRoot; checks never read live rootDelay.
        uint64 claimableAt;
        /// @dev One-shot guard for recoverExpired (packs into the slot above).
        bool recovered;
        /// @dev Funding commitment (Σ leaf amounts); claims capped at it.
        uint256 total;
        /// @dev Running Σ of successfully claimed amounts (cap accounting).
        uint256 claimedTotal;
        /// @dev Attributed via fund(), net of claims; recoverExpired returns exactly this.
        uint256 funded;
    }

    struct ClaimInput {
        uint256 epochId;
        address account;
        uint8 kind;
        uint256 usdgAmount;
        bytes32[] proof;
    }

    /// @notice The single payout token (chain-canonical stable; Base v7 uses USDC).
    address public immutable USDG;

    mapping(uint256 epochId => Epoch) public epochs;
    mapping(uint256 epochId => mapping(bytes32 leaf => bool)) public claimed;

    /// @notice Platform ops key allowed to post roots (rotatable).
    address public rootPoster;
    /// @notice Timelock before a posted root becomes claimable (disputes window).
    uint256 public rootDelay;
    /// @notice Where expired unclaimed funds are recovered to (FeeVault or treasury).
    address public recoveryAddress;
    /// @notice Σ outstanding funded; sweepSurplus may move only balance - reserved.
    uint256 public reserved;
    bool private _paused;

    event RootPosted(uint256 indexed epochId, bytes32 root, uint64 postedAt, uint64 claimDeadline);
    event RootVoided(uint256 indexed epochId);
    event Claimed(uint256 indexed epochId, address indexed account, uint8 kind, uint256 usdgAmount);
    event ExpiredRecovered(uint256 indexed epochId, uint256 usdgAmount);
    event RootPosterSet(address indexed poster);
    event RootDelaySet(uint256 delay);
    event RecoveryAddressSet(address indexed recovery);
    event Funded(uint256 indexed epochId, address indexed from, uint256 usdgAmount);
    event SurplusSwept(uint256 usdgAmount);
    event Paused(address account);
    event Unpaused(address account);

    modifier whenNotPaused() {
        if (_paused) revert ContractPaused();
        _;
    }

    modifier onlyRootPoster() {
        if (msg.sender != rootPoster) revert NotRootPoster();
        _;
    }

    constructor(address usdg, address _rootPoster, uint256 _rootDelay, address _recoveryAddress) {
        if (usdg == address(0)) revert ZeroAddress();
        _initializeOwner(msg.sender);
        USDG = usdg;
        rootPoster = _rootPoster;
        rootDelay = _rootDelay;
        recoveryAddress = _recoveryAddress;
    }

    // ============================================================
    // ROOT LIFECYCLE
    // ============================================================

    /// @notice Post or, within the delay window, correct an epoch root; then immutable.
    function postRoot(uint256 epochId, bytes32 root, uint64 claimDeadline, uint256 totalUsdg)
        external
        onlyRootPoster
    {
        if (root == bytes32(0)) revert InvalidRoot();
        Epoch storage e = epochs[epochId];
        if (e.merkleRoot != bytes32(0) && block.timestamp >= e.claimableAt) {
            revert RootAlreadyClaimable();
        }
        // replacement gets a fresh window; nothing claimed yet, so replacing total is sound
        uint64 claimableAt = SafeCastLib.toUint64(block.timestamp + rootDelay);
        if (claimDeadline != 0 && claimDeadline <= claimableAt) revert InvalidDeadline();
        e.merkleRoot = root;
        e.postedAt = uint64(block.timestamp);
        e.claimDeadline = claimDeadline;
        e.claimableAt = claimableAt;
        e.total = totalUsdg;
        emit RootPosted(epochId, root, uint64(block.timestamp), claimDeadline);
    }

    /// @notice Void a root before it becomes claimable; funding released to surplus.
    function voidRoot(uint256 epochId) external onlyOwner {
        Epoch storage e = epochs[epochId];
        if (e.merkleRoot == bytes32(0)) revert RootNotPosted();
        if (block.timestamp >= e.claimableAt) revert RootNotVoidable();
        reserved -= e.funded;
        delete epochs[epochId];
        emit RootVoided(epochId);
    }

    // ============================================================
    // FUNDING
    // ============================================================

    /// @notice Attribute USDG to an epoch (permissionless; pulled from the caller).
    function fund(uint256 epochId, uint256 usdgAmount) external nonReentrant {
        if (usdgAmount == 0) revert ZeroAmount();
        Epoch storage e = epochs[epochId];
        // root must exist so a fat-fingered epochId cannot strand attribution
        if (e.merkleRoot == bytes32(0)) revert RootNotPosted();
        USDG.safeTransferFrom(msg.sender, address(this), usdgAmount);
        e.funded += usdgAmount;
        reserved += usdgAmount;
        emit Funded(epochId, msg.sender, usdgAmount);
    }

    // ============================================================
    // CLAIMS
    // ============================================================

    function claim(uint256 epochId, address account, uint8 kind, uint256 usdgAmount, bytes32[] calldata proof)
        external
        nonReentrant
        whenNotPaused
    {
        _claim(epochId, account, kind, usdgAmount, proof);
    }

    /// @notice Batch claim across epochs and kinds (one root per entry).
    function claimMany(ClaimInput[] calldata inputs) external nonReentrant whenNotPaused {
        uint256 n = inputs.length;
        for (uint256 i; i < n;) {
            _claim(inputs[i].epochId, inputs[i].account, inputs[i].kind, inputs[i].usdgAmount, inputs[i].proof);
            unchecked { ++i; }
        }
    }

    function _claim(uint256 epochId, address account, uint8 kind, uint256 usdgAmount, bytes32[] calldata proof)
        private
    {
        Epoch storage e = epochs[epochId];
        bytes32 root = e.merkleRoot;
        if (root == bytes32(0)) revert RootNotPosted();
        if (block.timestamp < e.claimableAt) revert NotYetClaimable();
        uint64 deadline = e.claimDeadline;
        if (deadline != 0 && block.timestamp > deadline) revert ClaimWindowClosed();

        bytes32 leaf = keccak256(abi.encode(epochId, account, kind, usdgAmount));
        if (claimed[epochId][leaf]) revert AlreadyClaimed();
        if (!MerkleProofLib.verifyCalldata(proof, root, leaf)) revert InvalidProof();

        // per-epoch solvency: Σ claims ≤ total, so no claiming other epochs' backing
        uint256 newClaimedTotal = e.claimedTotal + usdgAmount;
        if (newClaimedTotal > e.total) revert EpochOverdrawn();
        e.claimedTotal = newClaimedTotal;

        // claims consume the epoch's own funded first, keeping funded/reserved exact
        uint256 fromFunded = usdgAmount > e.funded ? e.funded : usdgAmount;
        if (fromFunded > 0) {
            unchecked {
                e.funded -= fromFunded;
                reserved -= fromFunded;
            }
        }

        claimed[epochId][leaf] = true;
        if (usdgAmount > 0) USDG.safeTransfer(account, usdgAmount);
        emit Claimed(epochId, account, kind, usdgAmount);
    }

    // ============================================================
    // EXPIRY RECOVERY
    // ============================================================

    /// @notice One-shot after deadline: returns remaining funded, NOT total - claimedTotal.
    function recoverExpired(uint256 epochId) external onlyOwner nonReentrant returns (uint256 amount) {
        Epoch storage e = epochs[epochId];
        if (e.merkleRoot == bytes32(0)) revert RootNotPosted();
        uint64 deadline = e.claimDeadline;
        if (deadline == 0) revert NoClaimDeadline();
        if (block.timestamp <= deadline) revert ClaimWindowStillOpen();
        if (e.recovered) revert AlreadyRecovered();
        if (recoveryAddress == address(0)) revert ZeroAddress();
        e.recovered = true;
        amount = e.funded;
        if (amount > 0) {
            e.funded = 0;
            reserved -= amount;
            USDG.safeTransfer(recoveryAddress, amount);
        }
        emit ExpiredRecovered(epochId, amount);
    }

    /// @notice Move only unattributed USDG (balance beyond reserved) to recovery.
    function sweepSurplus() external onlyOwner nonReentrant returns (uint256 amount) {
        if (recoveryAddress == address(0)) revert ZeroAddress();
        uint256 bal = USDG.balanceOf(address(this));
        uint256 res = reserved;
        amount = bal > res ? bal - res : 0;
        if (amount > 0) USDG.safeTransfer(recoveryAddress, amount);
        emit SurplusSwept(amount);
    }

    // ============================================================
    // ADMIN
    // ============================================================

    function setRootPoster(address poster) external onlyOwner {
        if (poster == address(0)) revert ZeroAddress();
        rootPoster = poster;
        emit RootPosterSet(poster);
    }

    function setRootDelay(uint256 delay) external onlyOwner {
        rootDelay = delay;
        emit RootDelaySet(delay);
    }

    function setRecoveryAddress(address recovery) external onlyOwner {
        if (recovery == address(0)) revert ZeroAddress();
        recoveryAddress = recovery;
        emit RecoveryAddressSet(recovery);
    }

    function pause() external onlyOwner {
        _paused = true;
        emit Paused(msg.sender);
    }

    function unpause() external onlyOwner {
        _paused = false;
        emit Unpaused(msg.sender);
    }

    function isPaused() external view returns (bool) {
        return _paused;
    }

    /// @notice Disabled: an ownerless distributor could never unpause or recover.
    function renounceOwnership() public payable override {
        revert RenounceDisabled();
    }
}
