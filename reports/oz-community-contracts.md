# Threat model & risk report: OpenZeppelin/openzeppelin-community-contracts/contracts

**Score 97/100 (A)** · High 0 · Medium 0 · Low 2 · Info 17

Source: https://github.com/OpenZeppelin/openzeppelin-community-contracts @ c8af6e6ef0 · 38 files · 5522 LOC · 35 contracts · generated 2026-12-16 by threatscope 0.1.0

## Category scores

| Category | Score | Penalty / cap |
|---|---|---|
| Access control | 100 | 0 / 30 |
| External calls & reentrancy | 100 | 0 / 25 |
| Signatures & randomness | 100 | 0 / 15 |
| Logic & arithmetic | 100 | 0 / 10 |
| Centralization | 77 | 2.3 / 10 |
| Code hygiene | 92 | 0.8 / 10 |

## What's at risk

| Asset | Exposure | Entry points by gate |
|---|---|---|
| Native ETH held by the contracts | privileged | privileged: 4 |
| Tokens in custody (ERC20/721/1155 held by the contract) | user-scoped | caller-scoped: 2, asset-owner: 2 |
| Token ledger: balances, allowances, supply, ownership | public | caller-scoped: 8, asset-owner: 14, permissionless: 2 |
| Ownership and role assignments | user-scoped | privileged: 10, asset-owner: 14 |
| Proposals, votes and delegated voting power | privileged | privileged: 5 |
| Pause switch / system liveness | privileged | privileged: 2 |
| Security-relevant configuration (fees, limits, oracles, delays) | user-scoped | privileged: 6, asset-owner: 1, caller-scoped: 13, pre-authorized: 3, signature: 1 |
| Nonces and signature state | user-scoped | caller-scoped: 1 |

## Actors

- **Anyone (incl. attacker contracts / MEV searchers)** (untrusted, 16 entry points): Can call every permissionless entry point, in any order, atomically with flash-loaned capital.
- **Users acting on their own positions** (untrusted, 49 entry points): Gated by msg.sender, ownership or allowance.
- **Role: getGroupAdmins(group)** (trusted, 2 entry points): Privileged; compromise or misuse affects every user.
- **Role: ADMIN_MASK** (trusted, 2 entry points): Privileged; compromise or misuse affects every user.
- **Role: _erc7821AuthorizedExecutor** (trusted, 1 entry points): Privileged; compromise or misuse affects every user.
- **Role: (unnamed gate)** (trusted, 8 entry points): Privileged; compromise or misuse affects every user.
- **Role: owner** (trusted, 17 entry points): Privileged; compromise or misuse affects every user.
- **Role: wormholeRelayer** (trusted, 1 entry points): Privileged; compromise or misuse affects every user.
- **Role: EXECUTOR_ROLE** (trusted, 2 entry points): Privileged; compromise or misuse affects every user.
- **Role: getRoleAdmin(role)** (trusted, 2 entry points): Privileged; compromise or misuse affects every user.
- **Role: custodian** (trusted, 1 entry points): Privileged; compromise or misuse affects every user.
- **Off-chain signers / relayers** (semi-trusted, 2 entry points): Authority comes from signatures, not msg.sender.

## Trust boundaries

- **Arbitrary targets (low-level call)**: 6 call sites, e.g. ERC7579Utils._call (lib/@openzeppelin-contracts/contracts/account/utils/draft-ERC7579Utils.sol:282); LowLevelCall.callReturn64Bytes (lib/@openzeppelin-contracts/contracts/utils/LowLevelCall.sol:43)
- **delegatecall**: 2 call sites, e.g. Proxy._delegate (lib/@openzeppelin-contracts/contracts/proxy/Proxy.sol:23); OnTokenTransferAdapter.onTokenTransfer (contracts/token/OnTokenTransferAdapter.sol:20)
- **Other external contracts**: 11 call sites, e.g. SignerAccessManaged._isAuthorizedMember (contracts/utils/cryptography/signers/SignerAccessManaged.sol:55); ERC7821.execute (lib/@openzeppelin-contracts/contracts/account/extensions/draft-ERC7821.sol:31)

## Threats (STRIDE)

| # | Category | Threat | Actor | Residual | Related |
|---|---|---|---|---|---|
| T1 | Tampering | Logic replaced through an upgrade | Upgrade authority | Low |  |
| T2 | Elevation of privilege | Compromised or malicious privileged key | getGroupAdmins(group), ADMIN_MASK, _erc7821AuthorizedExecutor, (unnamed gate), owner, wormholeRelayer, EXECUTOR_ROLE, getRoleAdmin(role), custodian | Low | TS-001, TS-004, TS-006, TS-008, TS-009, TS-010, TS-011, TS-012, TS-014, TS-015, TS-016 |
| T3 | Elevation of privilege | Role-admin chain escalation | DEFAULT_ADMIN_ROLE holder | Low |  |
| T4 | Tampering | Confused deputy via arbitrary call / delegatecall | Caller of execute-style functions | Low | TS-017 |
| T5 | Spoofing | Signature replay or forgery | Anyone holding a signature | Low |  |
| T6 | Tampering | Share-price inflation (first-depositor) attack | Front-running depositor | Low |  |
| T7 | Denial of service | Freeze by pauser or gas-bound loops | Pauser role / anyone growing arrays | Low |  |
| T8 | Repudiation | Privileged changes without events | Privileged roles | Low | TS-002 |
| T9 | Information disclosure | Public mempool exposes pending actions (MEV) | Searchers / validators | Low |  |

## Findings

### TS-001 [Low / High confidence] 9 privileged entry points

`contracts/crosschain/ERC7786OpenBridge.sol:17` · ERC7786OpenBridge.- · reached from ERC7786OpenBridge.addGateway, ERC7786OpenBridge.removeGateway, ERC7786OpenBridge.setThreshold, ERC7786OpenBridge.registerRemoteBridge, ERC7786OpenBridge.pause +4

Trusted roles: **owner** → addGateway, removeGateway, setThreshold, registerRemoteBridge, pause, unpause, sweep, renounceOwnership…. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-002 [Low / Medium confidence] Privileged state change emits no event

`contracts/crosschain/wormhole/WormholeGatewayAdapter.sol:279` · WormholeGatewayAdapter.receiveWormholeMessages · reached from WormholeGatewayAdapter.receiveWormholeMessages (privileged)

`receiveWormholeMessages` changes bitmap without an event; off-chain monitoring cannot see admin actions.

**Recommendation:** Emit an event with old and new values.

### TS-003 [Info / High confidence] Floating pragma in 38 files

`contracts/access/manager/AccessManagerLight.sol:1` · -.-

e.g. `pragma solidity ^0.8.20`. Fine for reusable libraries; deployable contracts should pin the audited compiler.

**Recommendation:** Pin the compiler for deployments.

### TS-004 [Info / High confidence] 4 privileged entry points

`contracts/access/manager/AccessManagerLight.sol:19` · AccessManagerLight.- · reached from AccessManagerLight.addGroup, AccessManagerLight.remGroup, AccessManagerLight.setGroupAdmins, AccessManagerLight.setRequirements

Trusted roles: **getGroupAdmins(group)** → addGroup, remGroup; **ADMIN_MASK** → setGroupAdmins, setRequirements. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-005 [Info / High confidence] Logic depends on block.timestamp/number

`contracts/account/modules/ERC7579DelayedExecutor.sol:124` · ERC7579DelayedExecutor.state

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.

### TS-006 [Info / High confidence] 1 privileged entry point

`contracts/account/modules/ERC7579MultisigConfirmation.sol:19` · ERC7579MultisigConfirmation.- · reached from ERC7579MultisigConfirmation.onInstall

Trusted roles: **(unnamed)** → onInstall. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-007 [Info / High confidence] Logic depends on block.timestamp/number

`contracts/account/modules/ERC7579MultisigConfirmation.sol:56` · ERC7579MultisigConfirmation._addSigners

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.

### TS-008 [Info / High confidence] 1 privileged entry point

`contracts/account/modules/ERC7579MultisigStorage.sol:18` · ERC7579MultisigStorage.- · reached from ERC7579MultisigStorage.onInstall

Trusted roles: **(unnamed)** → onInstall. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-009 [Info / High confidence] 1 privileged entry point

`contracts/account/modules/ERC7579MultisigWeighted.sol:26` · ERC7579MultisigWeighted.- · reached from ERC7579MultisigWeighted.onInstall

Trusted roles: **(unnamed)** → onInstall. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-010 [Info / High confidence] 1 privileged entry point

`contracts/account/modules/ERC7579Signature.sol:20` · ERC7579Signature.- · reached from ERC7579Signature.onInstall

Trusted roles: **(unnamed)** → onInstall. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-011 [Info / High confidence] 1 privileged entry point

`contracts/account/RoleAccount.sol:31` · RoleAccount.- · reached from RoleAccount.execute

Trusted roles: **_erc7821AuthorizedExecutor** → execute. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-012 [Info / High confidence] 4 privileged entry points

`contracts/crosschain/axelar/AxelarGatewayAdapter.sol:25` · AxelarGatewayAdapter.- · reached from AxelarGatewayAdapter.registerChainEquivalence, AxelarGatewayAdapter.registerRemoteGateway, AxelarGatewayAdapter.renounceOwnership, AxelarGatewayAdapter.transferOwnership

Trusted roles: **owner** → registerChainEquivalence, registerRemoteGateway, renounceOwnership, transferOwnership. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-013 [Info / High confidence] Inline assembly in 1 function

`contracts/crosschain/utils/ERC7786Attributes.sol:10` · ERC7786Attributes.tryDecodeRequestRelay

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-014 [Info / High confidence] 6 privileged entry points

`contracts/crosschain/wormhole/WormholeGatewayAdapter.sol:21` · WormholeGatewayAdapter.- · reached from WormholeGatewayAdapter.registerChainEquivalence, WormholeGatewayAdapter.registerRemoteGateway, WormholeGatewayAdapter.registerRemoteGateway, WormholeGatewayAdapter.receiveWormholeMessages, WormholeGatewayAdapter.renounceOwnership +1

Trusted roles: **owner** → registerChainEquivalence, registerRemoteGateway, renounceOwnership, transferOwnership; **wormholeRelayer** → receiveWormholeMessages. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-015 [Info / High confidence] 8 privileged entry points

`contracts/governance/TimelockControllerEnumerable.sol:8` · TimelockControllerEnumerable.- · reached from TimelockControllerEnumerable.schedule, TimelockControllerEnumerable.scheduleBatch, TimelockControllerEnumerable.cancel, TimelockControllerEnumerable.execute, TimelockControllerEnumerable.executeBatch +3

Trusted roles: **(unnamed)** → schedule, scheduleBatch, cancel, renounceRole; **EXECUTOR_ROLE** → execute, executeBatch; **getRoleAdmin(role)** → grantRole, revokeRole. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-016 [Info / High confidence] 1 privileged entry point

`contracts/token/ERC20/extensions/ERC20Custodian.sol:22` · ERC20Custodian.- · reached from ERC20Custodian.freeze

Trusted roles: **custodian** → freeze. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-017 [Info / Medium confidence] delegatecall in reachable code

`contracts/token/OnTokenTransferAdapter.sol:20` · OnTokenTransferAdapter.onTokenTransfer · reached from OnTokenTransferAdapter.onTokenTransfer (permissionless)

`address(this)` is delegatecalled; the callee runs with this contract's storage and balance. Reached from `onTokenTransfer` (gate: permissionless).

**Recommendation:** Restrict delegatecall targets to trusted, immutable code (self, a fixed implementation slot) and keep the gate on every path.

### TS-018 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/cryptography/ZKEmailUtils.sol:137` · ZKEmailUtils.tryDecodeEmailProof

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-019 [Info / High confidence] Inline assembly in 1 function

`contracts/utils/structs/EnumerableSetExtended.sol:151` · EnumerableSetExtended.clear

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.


## Method

100 minus per-category penalties. Each finding costs severity weight (High 12, Medium 5, Low 1.5, Info 0) × confidence (High 1, Medium 0.7, Low 0.4); Medium/Low penalties are divided by a size factor √(LOC/3000) (min 1). Each category is capped so one noisy detector cannot dominate. Centralization averages, over contracts with privileged functions, 0.4 per privileged entry point + 1 per value-moving/upgrade power (capped at 10), reduced 40% when a timelock is in scope.

Static, path-insensitive analysis of parsed source (no compilation). Gates are inferred from modifiers, require/if checks and known auth helpers along the flattened call tree; branches are not distinguished. Findings are leads for a reviewer, not verified vulnerabilities: confidence says how much to trust each one.