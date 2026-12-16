# Threat model & risk report: OpenZeppelin/openzeppelin-contracts/contracts

**Score 92/100 (A)** · High 0 · Medium 1 · Low 33 · Info 106

Source: https://github.com/OpenZeppelin/openzeppelin-contracts @ a322d8739b · 264 files · 44540 LOC · 195 contracts · generated 2026-12-16 by threatscope 0.1.0

## Category scores

| Category | Score | Penalty / cap |
|---|---|---|
| Access control | 100 | 0 / 30 |
| External calls & reentrancy | 83 | 4.3 / 25 |
| Signatures & randomness | 98 | 0.3 / 15 |
| Logic & arithmetic | 94 | 0.6 / 10 |
| Centralization | 82 | 1.8 / 10 |
| Code hygiene | 88 | 1.2 / 10 |

## What's at risk

| Asset | Exposure | Entry points by gate |
|---|---|---|
| Native ETH held by the contracts | public | privileged: 21, permissionless: 1, pre-authorized: 13, signature: 1, caller-scoped: 1, asset-owner: 2 |
| Tokens in custody (ERC20/721/1155 held by the contract) | public | asset-owner: 20, privileged: 3, caller-scoped: 27, permissionless: 1 |
| Token ledger: balances, allowances, supply, ownership | user-scoped | asset-owner: 30, caller-scoped: 30, privileged: 9, signature: 1, pre-authorized: 2 |
| Ownership and role assignments | user-scoped | privileged: 29, caller-scoped: 20, asset-owner: 30, pre-authorized: 30, signature: 3 |
| Implementation / upgrade pointer | privileged | privileged: 3, deferred: 1 |
| Proposals, votes and delegated voting power | user-scoped | privileged: 8, pre-authorized: 30, caller-scoped: 3 |
| Pause switch / system liveness | privileged | privileged: 2 |
| Security-relevant configuration (fees, limits, oracles, delays) | user-scoped | privileged: 23, pre-authorized: 2, caller-scoped: 1 |
| Nonces and signature state | signature | privileged: 1, pre-authorized: 30, signature: 3 |

## Actors

- **Anyone (incl. attacker contracts / MEV searchers)** (untrusted, 70 entry points): Can call every permissionless entry point, in any order, atomically with flash-loaned capital.
- **Users acting on their own positions** (untrusted, 259 entry points): Gated by msg.sender, ownership or allowance.
- **Role: owner** (trusted, 10 entry points): Privileged; compromise or misuse affects every user.
- **Role: (unnamed gate)** (trusted, 10 entry points): Privileged; compromise or misuse affects every user.
- **Role: DEFAULT_ADMIN_ROLE** (trusted, 4 entry points): Privileged; compromise or misuse affects every user.
- **Role: getRoleAdmin(role)** (trusted, 4 entry points): Privileged; compromise or misuse affects every user.
- **Role: authorized** (trusted, 10 entry points): Privileged; compromise or misuse affects every user.
- **Role: entryPointOrSelf** (trusted, 3 entry points): Privileged; compromise or misuse affects every user.
- **Role: MODULE_TYPE_EXECUTOR** (trusted, 1 entry points): Privileged; compromise or misuse affects every user.
- **Role: entryPoint** (trusted, 7 entry points): Privileged; compromise or misuse affects every user.
- **Role: _erc7821AuthorizedExecutor** (trusted, 1 entry points): Privileged; compromise or misuse affects every user.
- **Role: this** (trusted, 1 entry points): Privileged; compromise or misuse affects every user.
- **Role: _isAuthorizedGateway** (trusted, 8 entry points): Privileged; compromise or misuse affects every user.
- **Role: PROPOSER_ROLE** (trusted, 2 entry points): Privileged; compromise or misuse affects every user.
- **Role: CANCELLER_ROLE** (trusted, 1 entry points): Privileged; compromise or misuse affects every user.
- **Role: EXECUTOR_ROLE** (trusted, 2 entry points): Privileged; compromise or misuse affects every user.
- **Role: governance** (trusted, 26 entry points): Privileged; compromise or misuse affects every user.
- **Role: tokenBridge** (trusted, 2 entry points): Privileged; compromise or misuse affects every user.
- **Role: admin** (trusted, 20 entry points): Privileged; compromise or misuse affects every user.
- **Off-chain signers / relayers** (semi-trusted, 3 entry points): Authority comes from signatures, not msg.sender.
- **Inheriting contract's chosen authority** (deferred, 1 entry points): Access control is delegated to a virtual hook that the deploying team must implement.
- **Trusted forwarder** (trusted, 0 entry points): Can set _msgSender() to any address for forwarded calls.

## Trust boundaries

- **Token contracts (transfer/approve)**: 4 call sites, e.g. BridgeERC721._onSend (contracts/crosschain/bridges/BridgeERC721.sol:54); BridgeERC721._onReceive (contracts/crosschain/bridges/BridgeERC721.sol:60)
- **Receiver hooks (onERC*Received, callbacks)**: 5 call sites, e.g. ERC1155Utils.checkOnERC1155BatchReceived (contracts/token/ERC1155/utils/ERC1155Utils.sol:69); ERC1155Utils.checkOnERC1155Received (contracts/token/ERC1155/utils/ERC1155Utils.sol:34)
- **Arbitrary targets (low-level call)**: 9 call sites, e.g. LowLevelCall.callNoReturn (contracts/utils/LowLevelCall.sol:20); ERC7579Utils._call (contracts/account/utils/draft-ERC7579Utils.sol:282)
- **delegatecall**: 3 call sites, e.g. LowLevelCall.delegatecallNoReturn (contracts/utils/LowLevelCall.sol:75); ERC7579Utils._delegatecall (contracts/account/utils/draft-ERC7579Utils.sol:295)
- **Other external contracts**: 78 call sites, e.g. AccessManager.consumeScheduledOp (contracts/access/manager/AccessManager.sol:546); AccessManager.updateAuthority (contracts/access/manager/AccessManager.sol:583)

## Threats (STRIDE)

| # | Category | Threat | Actor | Residual | Related |
|---|---|---|---|---|---|
| T1 | Tampering | Logic replaced through an upgrade | Upgrade authority | Low |  |
| T2 | Elevation of privilege | Initializer front-run or re-run | Anyone | Low |  |
| T3 | Elevation of privilege | Compromised or malicious privileged key | owner, (unnamed gate), DEFAULT_ADMIN_ROLE, getRoleAdmin(role), authorized, entryPointOrSelf, MODULE_TYPE_EXECUTOR, entryPoint, _erc7821AuthorizedExecutor, this, _isAuthorizedGateway, PROPOSER_ROLE, CANCELLER_ROLE, EXECUTOR_ROLE, governance, tokenBridge, admin | Low | TS-004, TS-031, TS-037, TS-038, TS-040, TS-041, TS-042, TS-043, TS-044, TS-045, TS-049, TS-050, TS-051, TS-052, TS-053, TS-054, TS-056, TS-057, TS-058, TS-059, TS-060, TS-061, TS-062, TS-063, TS-064, TS-065, TS-068, TS-069, TS-071, TS-072, TS-077, TS-082, TS-087, TS-088, TS-091, TS-093, TS-094, TS-100 |
| T4 | Elevation of privilege | Role-admin chain escalation | DEFAULT_ADMIN_ROLE holder | Low |  |
| T5 | Tampering | Re-entrant callback observes or mutates stale state | Malicious token / receiver contract | Medium | TS-001, TS-007, TS-008, TS-009, TS-012, TS-015, TS-016, TS-017, TS-018, TS-019, TS-020, TS-021, TS-023, TS-024, TS-025, TS-030, TS-032, TS-033, TS-034 |
| T6 | Tampering | Confused deputy via arbitrary call / delegatecall | Caller of execute-style functions | Low | TS-011, TS-047, TS-067, TS-073, TS-074, TS-078, TS-086, TS-122 |
| T7 | Spoofing | Sender spoofing through the trusted forwarder | Trusted forwarder / relayer | Medium |  |
| T8 | Spoofing | Signature replay or forgery | Anyone holding a signature | Medium | TS-006, TS-010 |
| T9 | Tampering | Share-price inflation (first-depositor) attack | Front-running depositor | Low |  |
| T10 | Tampering | Governance capture | Large or flash-borrowed voting power | Medium |  |
| T11 | Denial of service | Freeze by pauser or gas-bound loops | Pauser role / anyone growing arrays | Medium | TS-026, TS-027, TS-028, TS-029 |
| T12 | Repudiation | Privileged changes without events | Privileged roles | Low | TS-013, TS-022 |
| T13 | Information disclosure | Public mempool exposes pending actions (MEV) | Searchers / validators | Low |  |
| T14 | Tampering | msg.value reuse in batched calls | Anyone | Low |  |

## Findings

### TS-001 [Medium / Medium confidence] State written after an external call (checks-effects-interactions)

`contracts/token/ERC20/extensions/ERC20FlashMint.sol:117` · ERC20FlashMint.flashLoan · reached from ERC20FlashMint.flashLoan (asset-owner)

`receiver.onFlashLoan(...)` hands control to another contract, and `_allowances[owner][spender]` is written afterwards (contracts/token/ERC20/ERC20.sol:296) with no reentrancy guard on `flashLoan`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-002 [Low / Low confidence] Address parameter stored without zero-address check

`contracts/access/extensions/AccessControlDefaultAdminRules.sol:186` · AccessControlDefaultAdminRules.beginDefaultAdminTransfer · reached from AccessControlDefaultAdminRules.beginDefaultAdminTransfer (privileged)

`beginDefaultAdminTransfer(newAdmin)` writes `_pendingDefaultAdmin` with no check against address(0).

**Recommendation:** Reject address(0) for roles, recipients and dependencies.

### TS-003 [Low / Low confidence] Address parameter stored without zero-address check

`contracts/access/extensions/AccessControlDefaultAdminRules.sol:87` · AccessControlDefaultAdminRules.revokeRole · reached from AccessControlDefaultAdminRules.revokeRole (privileged)

`revokeRole(account)` writes `_currentDefaultAdmin` with no check against address(0).

**Recommendation:** Reject address(0) for roles, recipients and dependencies.

### TS-004 [Low / High confidence] 13 privileged entry points

`contracts/access/manager/AccessManager.sol:67` · AccessManager.- · reached from AccessManager.labelRole, AccessManager.grantRole, AccessManager.revokeRole, AccessManager.setRoleAdmin, AccessManager.setRoleGuardian +8

Trusted roles: **authorized** → labelRole, grantRole, revokeRole, setRoleAdmin, setRoleGuardian, setGrantDelay, setTargetFunctionRole, setTargetAdminDelay…; **(unnamed)** → schedule, execute, cancel. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-005 [Low / Low confidence] Address parameter stored without zero-address check

`contracts/access/Ownable2Step.sol:43` · Ownable2Step.transferOwnership · reached from Ownable2Step.transferOwnership (privileged)

`transferOwnership(newOwner)` writes `_pendingOwner` with no check against address(0).

**Recommendation:** Reject address(0) for roles, recipients and dependencies.

### TS-006 [Low / Low confidence] Signature verified without nonce or deadline

`contracts/account/Account.sol:73` · Account.validateUserOp · reached from Account.validateUserOp (privileged), AccountERC7579.validateUserOp (privileged), AccountERC7579Hooked.validateUserOp (privileged)

`validateUserOp` authorizes with a signature but no nonce, used-hash set or expiry appears on its path. The same signature may be replayed (also across chains/forks if the digest lacks chainid).

**Recommendation:** Bind signatures to a nonce, a deadline and an EIP-712 domain (chainId + verifyingContract).

### TS-007 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/account/extensions/draft-AccountERC7579.sol:266` · AccountERC7579._installModule · reached from AccountERC7579.installModule (privileged)

`ERC7579Utils.ERC7579UnsupportedModuleType(...)` hands control to another contract, and `set._positions[value]` is written afterwards (contracts/utils/structs/EnumerableSet.sol:80) with no reentrancy guard on `installModule`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-008 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/account/extensions/draft-AccountERC7579.sol:307` · AccountERC7579._uninstallModule · reached from AccountERC7579.uninstallModule (privileged)

`ERC7579Utils.ERC7579UnsupportedModuleType(...)` hands control to another contract, and `set._positions[lastValue]` is written afterwards (contracts/utils/structs/EnumerableSet.sol:147) with no reentrancy guard on `uninstallModule`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-009 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/account/extensions/draft-AccountERC7579Hooked.sol:37` · AccountERC7579Hooked.withHook · reached from AccountERC7579Hooked.installModule (privileged), AccountERC7579Hooked.uninstallModule (privileged)

`IERC7579Hook(hook_).preCheck(...)` hands control to another contract, and `_hook` is written afterwards (contracts/account/extensions/draft-AccountERC7579Hooked.sol:77) with no reentrancy guard on `installModule`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-010 [Low / Low confidence] Signature verified without nonce or deadline

`contracts/account/paymaster/Paymaster.sol:90` · Paymaster.validatePaymasterUserOp · reached from PaymasterSigner.validatePaymasterUserOp (privileged)

`validatePaymasterUserOp` authorizes with a signature but no nonce, used-hash set or expiry appears on its path. The same signature may be replayed (also across chains/forks if the digest lacks chainid).

**Recommendation:** Bind signatures to a nonce, a deadline and an EIP-712 domain (chainId + verifyingContract).

### TS-011 [Low / Low confidence] delegatecall to a caller-influenced address

`contracts/account/utils/draft-ERC7579Utils.sol:295` · ERC7579Utils._delegatecall · reached from AccountERC7579.execute (privileged), AccountERC7579.executeFromExecutor (privileged), AccountERC7579Hooked.execute (privileged), AccountERC7579Hooked.executeFromExecutor (privileged), CrosschainRemoteExecutor.receiveMessage (privileged)

`(target == address(0) ? address(this) : target)` is delegatecalled; the callee runs with this contract's storage and balance. Reached from `execute` (gate: privileged).

**Recommendation:** Restrict delegatecall targets to trusted, immutable code (self, a fixed implementation slot) and keep the gate on every path.

### TS-012 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/crosschain/CrosschainRemoteExecutor.sol:65` · CrosschainRemoteExecutor._setup · reached from CrosschainRemoteExecutor.reconfigure (privileged)

`IERC7786GatewaySource(gateway_).supportsAttribute(...)` hands control to another contract, and `_gateway` is written afterwards (contracts/crosschain/CrosschainRemoteExecutor.sol:74) with no reentrancy guard on `reconfigure`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-013 [Low / Medium confidence] Privileged state change emits no event

`contracts/governance/extensions/GovernorCrosschain.sol:18` · GovernorCrosschain.relayCrosschain · reached from GovernorCrosschain.relayCrosschain (privileged)

`relayCrosschain` changes deque without an event; off-chain monitoring cannot see admin actions.

**Recommendation:** Emit an event with old and new values.

### TS-014 [Low / Low confidence] Address parameter stored without zero-address check

`contracts/governance/extensions/GovernorProposalGuardian.sol:30` · GovernorProposalGuardian.setProposalGuardian · reached from GovernorProposalGuardian.setProposalGuardian (privileged)

`setProposalGuardian(newProposalGuardian)` writes `_proposalGuardian` with no check against address(0).

**Recommendation:** Reject address(0) for roles, recipients and dependencies.

### TS-015 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/governance/extensions/GovernorTimelockAccess.sol:237` · GovernorTimelockAccess._queueOperations · reached from GovernorTimelockAccess.queue (pre-authorized)

`_manager.schedule(...)` hands control to another contract, and `plan.managerData[bucket][subindex]` is written afterwards (contracts/governance/extensions/GovernorTimelockAccess.sol:333) with no reentrancy guard on `queue`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-016 [Low / Medium confidence] State written after an external call (checks-effects-interactions)

`contracts/governance/extensions/GovernorTimelockAccess.sol:263` · GovernorTimelockAccess._executeOperations · reached from GovernorTimelockAccess.execute (pre-authorized)

`_manager.execute(...)` hands control to another contract, and `deque._begin` is written afterwards (contracts/utils/structs/DoubleEndedQueue.sol:261) with no reentrancy guard on `execute`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-017 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/governance/extensions/GovernorTimelockCompound.sol:50` · GovernorTimelockCompound.state · reached from GovernorTimelockCompound.propose (pre-authorized), GovernorTimelockCompound.queue (pre-authorized), GovernorTimelockCompound.execute (pre-authorized), GovernorTimelockCompound.cancel (pre-authorized)

`_timelock.GRACE_PERIOD(...)` hands control to another contract, and `proposal.proposer` is written afterwards (contracts/governance/Governor.sol:319) with no reentrancy guard on `propose`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-018 [Low / Medium confidence] State written after an external call (checks-effects-interactions)

`contracts/governance/extensions/GovernorTimelockControl.sol:105` · GovernorTimelockControl._executeOperations · reached from GovernorTimelockControl.execute (pre-authorized)

`_timelock.executeBatch(...)` hands control to another contract, and `_timelockIds[proposalId]` is written afterwards (contracts/governance/extensions/GovernorTimelockControl.sol:107) with no reentrancy guard on `execute`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-019 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/governance/extensions/GovernorTimelockControl.sol:128` · GovernorTimelockControl._cancel · reached from GovernorTimelockControl.cancel (pre-authorized)

`_timelock.cancel(...)` hands control to another contract, and `_timelockIds[proposalId]` is written afterwards (contracts/governance/extensions/GovernorTimelockControl.sol:130) with no reentrancy guard on `cancel`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-020 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/governance/extensions/GovernorTimelockControl.sol:88` · GovernorTimelockControl._queueOperations · reached from GovernorTimelockControl.queue (pre-authorized)

`_timelock.scheduleBatch(...)` hands control to another contract, and `_proposals[proposalId].etaSeconds` is written afterwards (contracts/governance/Governor.sol:355) with no reentrancy guard on `queue`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-021 [Low / Medium confidence] State written after an external call (checks-effects-interactions)

`contracts/governance/Governor.sol:441` · Governor._executeOperations · reached from Governor.execute (pre-authorized), GovernorCountingFractional.execute (pre-authorized), GovernorCountingOverridable.execute (pre-authorized), GovernorCountingSimple.execute (pre-authorized), GovernorCrosschain.execute (pre-authorized) +10

`targets[i].call(...)` hands control to another contract, and `deque._begin` is written afterwards (contracts/utils/structs/DoubleEndedQueue.sol:261) with no reentrancy guard on `execute`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-022 [Low / Medium confidence] Privileged state change emits no event

`contracts/governance/Governor.sol:654` · Governor.relay · reached from Governor.relay (privileged), GovernorCountingFractional.relay (privileged), GovernorCountingOverridable.relay (privileged), GovernorCountingSimple.relay (privileged), GovernorCrosschain.relay (privileged) +13

`relay` changes deque without an event; off-chain monitoring cannot see admin actions.

**Recommendation:** Emit an event with old and new values.

### TS-023 [Low / Medium confidence] State written after an external call (checks-effects-interactions)

`contracts/governance/TimelockController.sol:411` · TimelockController._execute · reached from TimelockController.execute (privileged), TimelockController.executeBatch (privileged)

`target.call(...)` hands control to another contract, and `_timestamps[id]` is written afterwards (contracts/governance/TimelockController.sol:434) with no reentrancy guard on `execute`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-024 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/token/ERC20/extensions/ERC7540.sol:463` · ERC7540.deposit · reached from ERC7540.deposit (caller-scoped), ERC7540AdminDeposit.deposit (caller-scoped), ERC7540AdminRedeem.deposit (caller-scoped), ERC7540DelayDeposit.deposit (caller-scoped), ERC7540DelayRedeem.deposit (caller-scoped) +4

`ERC4626.ERC4626UnexpectedNativeValue(...)` hands control to another contract, and `_totalSupply` is written afterwards (contracts/token/ERC20/ERC20.sol:195) with no reentrancy guard on `deposit`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-025 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/token/ERC20/extensions/ERC7540.sol:503` · ERC7540.mint · reached from ERC7540.mint (caller-scoped), ERC7540AdminDeposit.mint (caller-scoped), ERC7540AdminRedeem.mint (caller-scoped), ERC7540DelayDeposit.mint (caller-scoped), ERC7540DelayRedeem.mint (caller-scoped) +4

`ERC4626.ERC4626UnexpectedNativeValue(...)` hands control to another contract, and `_totalSupply` is written afterwards (contracts/token/ERC20/ERC20.sol:195) with no reentrancy guard on `mint`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-026 [Low / Low confidence] Loop bound by a growable storage array on a public path

`contracts/token/ERC20/extensions/ERC7540EpochDeposit.sol:160` · ERC7540EpochDeposit._asyncMaxDeposit · reached from ERC7540EpochDeposit.deposit (caller-scoped)

Iterates `i < queue.length()`. If anyone can grow the array, gas cost grows until the function can no longer execute (DoS).

**Recommendation:** Bound the array, paginate, or switch to pull-based accounting.

### TS-027 [Low / Low confidence] Loop bound by a growable storage array on a public path

`contracts/token/ERC20/extensions/ERC7540EpochDeposit.sol:172` · ERC7540EpochDeposit._asyncMaxMint · reached from ERC7540EpochDeposit.mint (caller-scoped)

Iterates `i < queue.length()`. If anyone can grow the array, gas cost grows until the function can no longer execute (DoS).

**Recommendation:** Bound the array, paginate, or switch to pull-based accounting.

### TS-028 [Low / Low confidence] Loop bound by a growable storage array on a public path

`contracts/token/ERC20/extensions/ERC7540EpochRedeem.sol:159` · ERC7540EpochRedeem._asyncMaxWithdraw · reached from ERC7540EpochRedeem.withdraw (asset-owner)

Iterates `i < queue.length()`. If anyone can grow the array, gas cost grows until the function can no longer execute (DoS).

**Recommendation:** Bound the array, paginate, or switch to pull-based accounting.

### TS-029 [Low / Low confidence] Loop bound by a growable storage array on a public path

`contracts/token/ERC20/extensions/ERC7540EpochRedeem.sol:171` · ERC7540EpochRedeem._asyncMaxRedeem · reached from ERC7540EpochRedeem.withdraw (asset-owner)

Iterates `i < queue.length()`. If anyone can grow the array, gas cost grows until the function can no longer execute (DoS).

**Recommendation:** Bound the array, paginate, or switch to pull-based accounting.

### TS-030 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/token/ERC20/utils/SafeERC20.sol:233` · SafeERC20._safeTransferFrom · reached from ERC20Wrapper.depositFor (caller-scoped), ERC4626.deposit (caller-scoped), ERC4626.mint (caller-scoped), ERC7540.requestDeposit (caller-scoped), ERC7540.deposit (caller-scoped) +25

`<assembly>.call(...)` hands control to another contract, and `_totalSupply` is written afterwards (contracts/token/ERC20/ERC20.sol:195) with no reentrancy guard on `depositFor`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-031 [Low / High confidence] 20 privileged entry points

`contracts/token/ERC3643/ERC3643.sol:107` · ERC3643.- · reached from ERC3643.setName, ERC3643.setSymbol, ERC3643.setOnchainID, ERC3643.pause, ERC3643.unpause +15

Trusted roles: **admin** → setName, setSymbol, setOnchainID, pause, unpause, setAddressFrozen, freezePartialTokens, unfreezePartialTokens…. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-032 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/token/ERC3643/ERC3643.sol:281` · ERC3643.recoveryAddress · reached from ERC3643.recoveryAddress (privileged)

`identityRegistry().identity(...)` hands control to another contract, and `_frozenTokens[account]` is written afterwards (contracts/token/ERC3643/ERC3643.sol:401) with no reentrancy guard on `recoveryAddress`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-033 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/token/ERC3643/ERC3643.sol:538` · ERC3643._update · reached from ERC3643.mint (privileged), ERC3643.burn (privileged), ERC3643.batchTransfer (caller-scoped), ERC3643.batchMint (privileged), ERC3643.batchBurn (privileged) +2

`compliance_.canTransfer(...)` hands control to another contract, and `_totalSupply` is written afterwards (contracts/token/ERC20/ERC20.sol:195) with no reentrancy guard on `mint`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-034 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`contracts/token/ERC721/extensions/ERC721Wrapper.sol:39` · ERC721Wrapper.depositFor · reached from ERC721Wrapper.depositFor (asset-owner)

`underlying().transferFrom(...)` hands control to another contract, and `_tokenApprovals[tokenId]` is written afterwards (contracts/token/ERC721/ERC721.sol:401) with no reentrancy guard on `depositFor`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-035 [Info / High confidence] Floating pragma in 264 files

`contracts/access/AccessControl.sol:1` · -.-

e.g. `pragma solidity ^0.8.20`. Fine for reusable libraries; deployable contracts should pin the audited compiler.

**Recommendation:** Pin the compiler for deployments.

### TS-036 [Info / High confidence] Logic depends on block.timestamp/number

`contracts/access/extensions/AccessControlDefaultAdminRules.sol:362` · AccessControlDefaultAdminRules._hasSchedulePassed

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.

### TS-037 [Info / High confidence] 8 privileged entry points

`contracts/access/extensions/AccessControlDefaultAdminRules.sol:41` · AccessControlDefaultAdminRules.- · reached from AccessControlDefaultAdminRules.grantRole, AccessControlDefaultAdminRules.revokeRole, AccessControlDefaultAdminRules.renounceRole, AccessControlDefaultAdminRules.beginDefaultAdminTransfer, AccessControlDefaultAdminRules.cancelDefaultAdminTransfer +3

Trusted roles: **(unnamed)** → grantRole, revokeRole, renounceRole, acceptDefaultAdminTransfer; **DEFAULT_ADMIN_ROLE** → beginDefaultAdminTransfer, cancelDefaultAdminTransfer, changeDefaultAdminDelay, rollbackDefaultAdminDelay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-038 [Info / High confidence] 3 privileged entry points

`contracts/access/extensions/AccessControlEnumerable.sol:14` · AccessControlEnumerable.- · reached from AccessControlEnumerable.grantRole, AccessControlEnumerable.revokeRole, AccessControlEnumerable.renounceRole

Trusted roles: **getRoleAdmin(role)** → grantRole, revokeRole; **(unnamed)** → renounceRole. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-039 [Info / High confidence] Inline assembly in 1 function

`contracts/access/manager/AuthorityUtils.sol:14` · AuthorityUtils.canCallWithDelay

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-040 [Info / High confidence] 2 privileged entry points

`contracts/access/Ownable2Step.sol:25` · Ownable2Step.- · reached from Ownable2Step.transferOwnership, Ownable2Step.renounceOwnership

Trusted roles: **owner** → transferOwnership, renounceOwnership. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-041 [Info / High confidence] 5 privileged entry points

`contracts/account/extensions/draft-AccountERC7579Hooked.sol:22` · AccountERC7579Hooked.- · reached from AccountERC7579Hooked.installModule, AccountERC7579Hooked.uninstallModule, AccountERC7579Hooked.execute, AccountERC7579Hooked.executeFromExecutor, AccountERC7579Hooked.validateUserOp

Trusted roles: **entryPointOrSelf** → installModule, uninstallModule, execute; **MODULE_TYPE_EXECUTOR** → executeFromExecutor; **entryPoint** → validateUserOp. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-042 [Info / High confidence] 1 privileged entry point

`contracts/account/extensions/draft-ERC7821.sol:17` · ERC7821.- · reached from ERC7821.execute

Trusted roles: **_erc7821AuthorizedExecutor** → execute. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-043 [Info / High confidence] 2 privileged entry points

`contracts/account/paymaster/extensions/PaymasterERC20Guarantor.sol:30` · PaymasterERC20Guarantor.- · reached from PaymasterERC20Guarantor.validatePaymasterUserOp, PaymasterERC20Guarantor.postOp

Trusted roles: **entryPoint** → validatePaymasterUserOp, postOp. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-044 [Info / High confidence] 2 privileged entry points

`contracts/account/paymaster/extensions/PaymasterERC721Owner.sol:28` · PaymasterERC721Owner.- · reached from PaymasterERC721Owner.validatePaymasterUserOp, PaymasterERC721Owner.postOp

Trusted roles: **entryPoint** → validatePaymasterUserOp, postOp. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-045 [Info / High confidence] 2 privileged entry points

`contracts/account/paymaster/extensions/PaymasterSigner.sol:23` · PaymasterSigner.- · reached from PaymasterSigner.validatePaymasterUserOp, PaymasterSigner.postOp

Trusted roles: **entryPoint** → validatePaymasterUserOp, postOp. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-046 [Info / High confidence] Inline assembly in 1 function

`contracts/account/utils/draft-ERC7579Utils.sol:178` · ERC7579Utils.decodeBatch

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-047 [Info / Low confidence] Low-level call to a caller-supplied target

`contracts/account/utils/draft-ERC7579Utils.sol:282` · ERC7579Utils._call · reached from AccountERC7579.execute (privileged), AccountERC7579.executeFromExecutor (privileged), AccountERC7579Hooked.execute (privileged), AccountERC7579Hooked.executeFromExecutor (privileged), ERC7821.execute (privileged) +1

`(target == address(0) ? address(this) : target).call(...)` uses a target derived from a parameter. Reached from `execute` with gate **privileged** (modifier onlyEntryPointOrSelf). If the contract holds approvals or assets, an arbitrary call can drain them (confused deputy).

**Recommendation:** Allow-list targets/selectors, block calls to tokens the contract holds approvals for, or keep this path behind an explicit gate.

### TS-048 [Info / High confidence] Inline assembly in 1 function

`contracts/account/utils/EIP7702Utils.sol:17` · EIP7702Utils.fetchDelegate

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-049 [Info / High confidence] 1 privileged entry point

`contracts/crosschain/bridges/BridgeERC1155.sol:17` · BridgeERC1155.- · reached from BridgeERC1155.receiveMessage

Trusted roles: **_isAuthorizedGateway** → receiveMessage. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-050 [Info / High confidence] 1 privileged entry point

`contracts/crosschain/bridges/BridgeERC20.sol:19` · BridgeERC20.- · reached from BridgeERC20.receiveMessage

Trusted roles: **_isAuthorizedGateway** → receiveMessage. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-051 [Info / High confidence] 1 privileged entry point

`contracts/crosschain/bridges/BridgeERC721.sol:15` · BridgeERC721.- · reached from BridgeERC721.receiveMessage

Trusted roles: **_isAuthorizedGateway** → receiveMessage. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-052 [Info / High confidence] 1 privileged entry point

`contracts/crosschain/bridges/BridgeERC7802.sol:13` · BridgeERC7802.- · reached from BridgeERC7802.receiveMessage

Trusted roles: **_isAuthorizedGateway** → receiveMessage. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-053 [Info / High confidence] 2 privileged entry points

`contracts/crosschain/CrosschainRemoteExecutor.sol:19` · CrosschainRemoteExecutor.- · reached from CrosschainRemoteExecutor.reconfigure, CrosschainRemoteExecutor.receiveMessage

Trusted roles: **this** → reconfigure; **_isAuthorizedGateway** → receiveMessage. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-054 [Info / High confidence] 2 privileged entry points

`contracts/finance/VestingWalletCliff.sol:14` · VestingWalletCliff.- · reached from VestingWalletCliff.renounceOwnership, VestingWalletCliff.transferOwnership

Trusted roles: **owner** → renounceOwnership, transferOwnership. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-055 [Info / High confidence] Inline assembly in 1 function

`contracts/governance/extensions/GovernorCountingFractional.sol:129` · GovernorCountingFractional._countVote

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-056 [Info / High confidence] 1 privileged entry point

`contracts/governance/extensions/GovernorCountingFractional.sol:34` · GovernorCountingFractional.- · reached from GovernorCountingFractional.relay

Trusted roles: **governance** → relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-057 [Info / High confidence] 1 privileged entry point

`contracts/governance/extensions/GovernorCountingOverridable.sol:20` · GovernorCountingOverridable.- · reached from GovernorCountingOverridable.relay

Trusted roles: **governance** → relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-058 [Info / High confidence] 1 privileged entry point

`contracts/governance/extensions/GovernorCountingSimple.sol:11` · GovernorCountingSimple.- · reached from GovernorCountingSimple.relay

Trusted roles: **governance** → relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-059 [Info / High confidence] 2 privileged entry points

`contracts/governance/extensions/GovernorCrosschain.sol:11` · GovernorCrosschain.- · reached from GovernorCrosschain.relayCrosschain, GovernorCrosschain.relay

Trusted roles: **governance** → relayCrosschain, relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-060 [Info / High confidence] 1 privileged entry point

`contracts/governance/extensions/GovernorNoncesKeyed.sol:17` · GovernorNoncesKeyed.- · reached from GovernorNoncesKeyed.relay

Trusted roles: **governance** → relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-061 [Info / High confidence] 2 privileged entry points

`contracts/governance/extensions/GovernorPreventLateQuorum.sol:21` · GovernorPreventLateQuorum.- · reached from GovernorPreventLateQuorum.setLateQuorumVoteExtension, GovernorPreventLateQuorum.relay

Trusted roles: **governance** → setLateQuorumVoteExtension, relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-062 [Info / High confidence] 2 privileged entry points

`contracts/governance/extensions/GovernorProposalGuardian.sol:13` · GovernorProposalGuardian.- · reached from GovernorProposalGuardian.setProposalGuardian, GovernorProposalGuardian.relay

Trusted roles: **governance** → setProposalGuardian, relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-063 [Info / High confidence] 1 privileged entry point

`contracts/governance/extensions/GovernorSequentialProposalId.sol:12` · GovernorSequentialProposalId.- · reached from GovernorSequentialProposalId.relay

Trusted roles: **governance** → relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-064 [Info / High confidence] 4 privileged entry points

`contracts/governance/extensions/GovernorSettings.sol:11` · GovernorSettings.- · reached from GovernorSettings.setVotingDelay, GovernorSettings.setVotingPeriod, GovernorSettings.setProposalThreshold, GovernorSettings.relay

Trusted roles: **governance** → setVotingDelay, setVotingPeriod, setProposalThreshold, relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-065 [Info / High confidence] 1 privileged entry point

`contracts/governance/extensions/GovernorStorage.sol:17` · GovernorStorage.- · reached from GovernorStorage.relay

Trusted roles: **governance** → relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-066 [Info / High confidence] Logic depends on block.timestamp/number

`contracts/governance/extensions/GovernorTimelockAccess.sol:256` · GovernorTimelockAccess._executeOperations

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.

### TS-067 [Info / Low confidence] Low-level call to a caller-supplied target

`contracts/governance/extensions/GovernorTimelockAccess.sol:269` · GovernorTimelockAccess._executeOperations · reached from GovernorTimelockAccess.execute (pre-authorized)

`targets[i].call(...)` uses a target derived from a parameter. Reached from `execute` with gate **pre-authorized** (state-machine / commitment check via _validateStateBitmap()). If the contract holds approvals or assets, an arbitrary call can drain them (confused deputy).

**Recommendation:** Allow-list targets/selectors, block calls to tokens the contract holds approvals for, or keep this path behind an explicit gate.

### TS-068 [Info / High confidence] 3 privileged entry points

`contracts/governance/extensions/GovernorTimelockAccess.sol:42` · GovernorTimelockAccess.- · reached from GovernorTimelockAccess.setBaseDelaySeconds, GovernorTimelockAccess.setAccessManagerIgnored, GovernorTimelockAccess.relay

Trusted roles: **governance** → setBaseDelaySeconds, setAccessManagerIgnored, relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-069 [Info / High confidence] 2 privileged entry points

`contracts/governance/extensions/GovernorTimelockCompound.sol:27` · GovernorTimelockCompound.- · reached from GovernorTimelockCompound.updateTimelock, GovernorTimelockCompound.relay

Trusted roles: **governance** → updateTimelock, relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-070 [Info / High confidence] Logic depends on block.timestamp/number

`contracts/governance/extensions/GovernorTimelockCompound.sol:50` · GovernorTimelockCompound.state

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.

### TS-071 [Info / High confidence] 2 privileged entry points

`contracts/governance/extensions/GovernorTimelockControl.sol:24` · GovernorTimelockControl.- · reached from GovernorTimelockControl.updateTimelock, GovernorTimelockControl.relay

Trusted roles: **governance** → updateTimelock, relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-072 [Info / High confidence] 3 privileged entry points

`contracts/governance/extensions/GovernorVotesSuperQuorumFraction.sol:18` · GovernorVotesSuperQuorumFraction.- · reached from GovernorVotesSuperQuorumFraction.updateSuperQuorumNumerator, GovernorVotesSuperQuorumFraction.updateQuorumNumerator, GovernorVotesSuperQuorumFraction.relay

Trusted roles: **governance** → updateSuperQuorumNumerator, updateQuorumNumerator, relay. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-073 [Info / Low confidence] Low-level call to a caller-supplied target

`contracts/governance/Governor.sol:441` · Governor._executeOperations · reached from Governor.execute (pre-authorized), GovernorCountingFractional.execute (pre-authorized), GovernorCountingOverridable.execute (pre-authorized), GovernorCountingSimple.execute (pre-authorized), GovernorCrosschain.execute (pre-authorized) +10

`targets[i].call(...)` uses a target derived from a parameter. Reached from `execute` with gate **pre-authorized** (state-machine / commitment check via _validateStateBitmap()). If the contract holds approvals or assets, an arbitrary call can drain them (confused deputy).

**Recommendation:** Allow-list targets/selectors, block calls to tokens the contract holds approvals for, or keep this path behind an explicit gate.

### TS-074 [Info / Medium confidence] Low-level call to a caller-supplied target

`contracts/governance/Governor.sol:655` · Governor.relay · reached from Governor.relay (privileged), GovernorCountingFractional.relay (privileged), GovernorCountingOverridable.relay (privileged), GovernorCountingSimple.relay (privileged), GovernorCrosschain.relay (privileged) +13

`target.call(...)` uses a target derived from a parameter. Reached from `relay` with gate **privileged** (modifier onlyGovernance). If the contract holds approvals or assets, an arbitrary call can drain them (confused deputy).

**Recommendation:** Allow-list targets/selectors, block calls to tokens the contract holds approvals for, or keep this path behind an explicit gate.

### TS-075 [Info / High confidence] Inline assembly in 1 function

`contracts/governance/Governor.sol:806` · Governor._unsafeReadBytesOffset

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-076 [Info / High confidence] Logic depends on block.timestamp/number

`contracts/governance/TimelockController.sol:211` · TimelockController.getOperationState

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.

### TS-077 [Info / High confidence] 8 privileged entry points

`contracts/governance/TimelockController.sol:24` · TimelockController.- · reached from TimelockController.schedule, TimelockController.scheduleBatch, TimelockController.cancel, TimelockController.execute, TimelockController.executeBatch +3

Trusted roles: **PROPOSER_ROLE** → schedule, scheduleBatch; **CANCELLER_ROLE** → cancel; **EXECUTOR_ROLE** → execute, executeBatch; **getRoleAdmin(role)** → grantRole, revokeRole; **(unnamed)** → renounceRole. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-078 [Info / Low confidence] Low-level call to a caller-supplied target

`contracts/governance/TimelockController.sol:411` · TimelockController._execute · reached from TimelockController.execute (privileged), TimelockController.executeBatch (privileged)

`target.call(...)` uses a target derived from a parameter. Reached from `execute` with gate **privileged** (modifier onlyRoleOrOpenRole(EXECUTOR_ROLE)). If the contract holds approvals or assets, an arbitrary call can drain them (confused deputy).

**Recommendation:** Allow-list targets/selectors, block calls to tokens the contract holds approvals for, or keep this path behind an explicit gate.

### TS-079 [Info / High confidence] Logic depends on block.timestamp/number

`contracts/governance/utils/Votes.sol:145` · Votes.delegateBySig

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.

### TS-080 [Info / High confidence] Logic depends on block.timestamp/number

`contracts/metatx/ERC2771Forwarder.sol:209` · ERC2771Forwarder._validate

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.

### TS-081 [Info / High confidence] Inline assembly in 3 functions

`contracts/metatx/ERC2771Forwarder.sol:257` · ERC2771Forwarder._execute, _isTrustedByTarget, _checkForwardedGas

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-082 [Info / High confidence] 3 privileged entry points

`contracts/proxy/beacon/UpgradeableBeacon.sol:15` · UpgradeableBeacon.- · reached from UpgradeableBeacon.upgradeTo, UpgradeableBeacon.renounceOwnership, UpgradeableBeacon.transferOwnership

Trusted roles: **owner** → upgradeTo, renounceOwnership, transferOwnership. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-083 [Info / High confidence] Inline assembly in 5 functions

`contracts/proxy/Clones.sol:48` · Clones.clone, cloneDeterministic, predictDeterministicAddress, cloneWithImmutableArgs, fetchCloneArgs

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-084 [Info / High confidence] Inline assembly in 3 functions

`contracts/proxy/ERC1967/ERC1967Clones.sol:111` · ERC1967Clones.clone, cloneDeterministic, _getCloneHash

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-085 [Info / High confidence] Inline assembly in 1 function

`contracts/proxy/Proxy.sol:22` · Proxy._delegate

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-086 [Info / Low confidence] delegatecall in reachable code

`contracts/proxy/Proxy.sol:23` · Proxy._delegate · reached from ERC1967Proxy.fallback (permissionless), Proxy.fallback (permissionless), BeaconProxy.fallback (permissionless), TransparentUpgradeableProxy.fallback (privileged)

`<assembly>` is delegatecalled; the callee runs with this contract's storage and balance. Reached from `fallback` (gate: permissionless).

**Recommendation:** Restrict delegatecall targets to trusted, immutable code (self, a fixed implementation slot) and keep the gate on every path.

### TS-087 [Info / High confidence] 3 privileged entry points

`contracts/proxy/transparent/ProxyAdmin.sol:13` · ProxyAdmin.- · reached from ProxyAdmin.upgradeAndCall, ProxyAdmin.renounceOwnership, ProxyAdmin.transferOwnership

Trusted roles: **owner** → upgradeAndCall, renounceOwnership, transferOwnership. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-088 [Info / High confidence] 1 privileged entry point

`contracts/proxy/transparent/TransparentUpgradeableProxy.sol:62` · TransparentUpgradeableProxy.- · reached from TransparentUpgradeableProxy.fallback

Trusted roles: **(unnamed)** → fallback. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-089 [Info / High confidence] Inline assembly in 1 function

`contracts/proxy/utils/Initializable.sol:232` · Initializable._getInitializableStorage

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-090 [Info / High confidence] Inline assembly in 1 function

`contracts/token/ERC1155/ERC1155.sol:372` · ERC1155._asSingletonArrays

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-091 [Info / High confidence] 1 privileged entry point

`contracts/token/ERC1155/extensions/ERC1155Crosschain.sol:17` · ERC1155Crosschain.- · reached from ERC1155Crosschain.receiveMessage

Trusted roles: **_isAuthorizedGateway** → receiveMessage. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-092 [Info / High confidence] Inline assembly in 2 functions

`contracts/token/ERC1155/utils/ERC1155Utils.sol:25` · ERC1155Utils.checkOnERC1155Received, checkOnERC1155BatchReceived

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-093 [Info / High confidence] 2 privileged entry points

`contracts/token/ERC20/extensions/draft-ERC20Bridgeable.sol:14` · ERC20Bridgeable.- · reached from ERC20Bridgeable.crosschainMint, ERC20Bridgeable.crosschainBurn

Trusted roles: **tokenBridge** → crosschainMint, crosschainBurn. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-094 [Info / High confidence] 1 privileged entry point

`contracts/token/ERC20/extensions/ERC20Crosschain.sol:23` · ERC20Crosschain.- · reached from ERC20Crosschain.receiveMessage

Trusted roles: **_isAuthorizedGateway** → receiveMessage. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-095 [Info / High confidence] Logic depends on block.timestamp/number

`contracts/token/ERC20/extensions/ERC20Permit.sol:52` · ERC20Permit.permit

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.

### TS-096 [Info / High confidence] Inline assembly in 1 function

`contracts/token/ERC20/extensions/ERC7540EpochDeposit.sol:120` · ERC7540EpochDeposit.depositEpochs

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-097 [Info / High confidence] Inline assembly in 1 function

`contracts/token/ERC20/extensions/ERC7540EpochRedeem.sol:119` · ERC7540EpochRedeem.redeemEpochs

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-098 [Info / High confidence] Inline assembly in 2 functions

`contracts/token/ERC20/utils/ERC1363Utils.sol:36` · ERC1363Utils.checkOnERC1363TransferReceived, checkOnERC1363ApprovalReceived

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-099 [Info / High confidence] Inline assembly in 4 functions

`contracts/token/ERC20/utils/SafeERC20.sol:169` · SafeERC20.tryGetDecimals, _safeTransfer, _safeTransferFrom, _safeApprove

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-100 [Info / High confidence] 1 privileged entry point

`contracts/token/ERC721/extensions/ERC721Crosschain.sol:17` · ERC721Crosschain.- · reached from ERC721Crosschain.receiveMessage

Trusted roles: **_isAuthorizedGateway** → receiveMessage. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-101 [Info / High confidence] Inline assembly in 1 function

`contracts/token/ERC721/utils/ERC721Utils.sol:25` · ERC721Utils.checkOnERC721Received

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-102 [Info / High confidence] Inline assembly in 31 functions

`contracts/utils/Arrays.sol:154` · Arrays._begin, _mload, _swap, _castToUint256Array, _castToUint256Array, _castToUint256Comp

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-103 [Info / High confidence] Inline assembly in 3 functions

`contracts/utils/Base58.sol:59` · Base58._encode, _tryDecode, _emptyBytesMemory

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-104 [Info / High confidence] Inline assembly in 3 functions

`contracts/utils/Base64.sol:66` · Base64._encode, _tryDecode, _emptyBytesMemory

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-105 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/Blockhash.sol:41` · Blockhash._historyStorageCall

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-106 [Info / High confidence] Inline assembly in 6 functions

`contracts/utils/Bytes.sol:86` · Bytes.slice, splice, replace, concat, toNibbles, _unsafeReadBytesOffset

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-107 [Info / High confidence] Inline assembly in 9 functions

`contracts/utils/Calldata.sol:13` · Calldata.emptyString, emptyBytes, emptyAddressArray, emptyBooleanArray, emptyBytes32Array, emptyUint256Array

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-108 [Info / High confidence] Inline assembly in 2 functions

`contracts/utils/Create2.sol:38` · Create2.deploy, computeAddress

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-109 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/Create3.sol:125` · Create3._computeCreateAddress

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-110 [Info / High confidence] Inline assembly in 4 functions

`contracts/utils/cryptography/ECDSA.sol:61` · ECDSA.tryRecover, tryRecoverCalldata, parse, parseCalldata

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-111 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/cryptography/Hashes.sol:24` · Hashes.efficientKeccak256

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-112 [Info / High confidence] Inline assembly in 5 functions

`contracts/utils/cryptography/MessageHashUtils.sol:35` · MessageHashUtils.toEthSignedMessageHash, toDataWithIntendedValidatorHash, toTypedDataHash, toDomainSeparator, toDomainTypeHash

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-113 [Info / High confidence] Inline assembly in 5 functions

`contracts/utils/cryptography/P256.sol:117` · P256._rip7212, isValidPublicKey, _affineFromJacobian, _jAdd, _jDouble

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-114 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/cryptography/RSA.sol:157` · RSA._unsafeReadBytes32

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-115 [Info / High confidence] Inline assembly in 2 functions

`contracts/utils/cryptography/SignatureChecker.sol:64` · SignatureChecker.isValidERC1271SignatureNow, isValidERC1271SignatureNowCalldata

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-116 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/cryptography/signers/MultiSignerERC7913.sol:273` · MultiSignerERC7913._tryDecodeMultisignatureCalldata

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-117 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/cryptography/TrieProof.sol:247` · TrieProof._emptyBytesMemory

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-118 [Info / High confidence] Inline assembly in 2 functions

`contracts/utils/cryptography/WebAuthn.sol:132` · WebAuthn._validateExpectedTypeHash, tryDecodeAuth

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-119 [Info / High confidence] Inline assembly in 3 functions

`contracts/utils/draft-InteroperableAddress.sol:362` · InteroperableAddress._readBytes2, _readBytes2Calldata, _emptyBytesMemory

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-120 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/introspection/ERC165Checker.sol:126` · ERC165Checker._trySupportsInterface

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-121 [Info / High confidence] Inline assembly in 10 functions

`contracts/utils/LowLevelCall.sol:19` · LowLevelCall.callNoReturn, callReturn64Bytes, staticcallNoReturn, staticcallReturn64Bytes, delegatecallNoReturn, delegatecallReturn64Bytes

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-122 [Info / Low confidence] delegatecall in reachable code

`contracts/utils/LowLevelCall.sol:75` · LowLevelCall.delegatecallNoReturn · reached from AccessManager.multicall (caller-scoped), TransparentUpgradeableProxy.fallback (privileged), UUPSUpgradeable.upgradeToAndCall (deferred), Multicall.multicall (caller-scoped)

`<assembly>` is delegatecalled; the callee runs with this contract's storage and balance. Reached from `multicall` (gate: caller-scoped).

**Recommendation:** Restrict delegatecall targets to trusted, immutable code (self, a fixed implementation slot) and keep the gate on every path.

### TS-123 [Info / High confidence] Inline assembly in 10 functions

`contracts/utils/math/Math.sol:25` · Math.add512, mul512, tryMul, tryDiv, tryMod, mulDiv

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-124 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/math/SafeCast.sol:1157` · SafeCast.toUint

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-125 [Info / High confidence] Inline assembly in 10 functions

`contracts/utils/Memory.sol:24` · Memory.getFreeMemoryPointer, unsafeSetFreeMemoryPointer, asSlice, length, load, toBytes

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-126 [Info / High confidence] Inline assembly in 212 functions

`contracts/utils/Packing.sol:39` · Packing.pack_1_1, pack_2_2, pack_2_4, pack_2_6, pack_2_8, pack_2_10

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-127 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/Panic.sol:50` · Panic.panic

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-128 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/RateLimiter.sol:338` · RateLimiter.reset

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-129 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/RelayedCall.sol:63` · RelayedCall.getRelayer

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-130 [Info / High confidence] Inline assembly in 6 functions

`contracts/utils/RLP.sol:144` · RLP.encode, encode, encode, encode, _encode, readList

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-131 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/ShortStrings.sol:63` · ShortStrings.toString

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-132 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/SimulateCall.sol:55` · SimulateCall.getSimulator

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-133 [Info / High confidence] Inline assembly in 9 functions

`contracts/utils/SlotDerivation.sol:45` · SlotDerivation.erc7201Slot, deriveArray, deriveMapping, deriveMapping, deriveMapping, deriveMapping

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-134 [Info / High confidence] Inline assembly in 9 functions

`contracts/utils/StorageSlot.sol:66` · StorageSlot.getAddressSlot, getBooleanSlot, getBytes32Slot, getUint256Slot, getInt256Slot, getStringSlot

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-135 [Info / High confidence] Inline assembly in 5 functions

`contracts/utils/Strings.sol:42` · Strings.toString, toChecksumHexString, escapeJSON, _unsafeReadBytesOffset, _unsafeWriteBytesOffset

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-136 [Info / High confidence] Inline assembly in 3 functions

`contracts/utils/structs/Accumulators.sol:100` · Accumulators.flatten, _asPtr, _asAccumulatorEntry

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-137 [Info / High confidence] Inline assembly in 4 functions

`contracts/utils/structs/Checkpoints.sol:227` · Checkpoints._unsafeAccess, _unsafeAccess, _unsafeAccess, _unsafeAccess

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-138 [Info / High confidence] Inline assembly in 18 functions

`contracts/utils/structs/EnumerableMap.sol:366` · EnumerableMap.keys, keys, keys, keys, keys, keys

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-139 [Info / High confidence] Inline assembly in 8 functions

`contracts/utils/structs/EnumerableSet.sol:344` · EnumerableSet.values, values, values, values, values, values

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-140 [Info / High confidence] Inline assembly in 20 functions

`contracts/utils/TransientSlot.sol:181` · TransientSlot.tload, tload, tstore, tstore, tload, tload

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.


## Method

100 minus per-category penalties. Each finding costs severity weight (High 12, Medium 5, Low 1.5, Info 0) × confidence (High 1, Medium 0.7, Low 0.4); Medium/Low penalties are divided by a size factor √(LOC/3000) (min 1). Each category is capped so one noisy detector cannot dominate. Centralization averages, over contracts with privileged functions, 0.4 per privileged entry point + 1 per value-moving/upgrade power (capped at 10), reduced 40% when a timelock is in scope.

Static, path-insensitive analysis of parsed source (no compilation). Gates are inferred from modifiers, require/if checks and known auth helpers along the flattened call tree; branches are not distinguished. Findings are leads for a reviewer, not verified vulnerabilities: confidence says how much to trust each one.