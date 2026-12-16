# Threat model & risk report: OpenZeppelin/uniswap-hooks/src

**Score 99/100 (A)** · High 0 · Medium 0 · Low 2 · Info 2

Source: https://github.com/OpenZeppelin/uniswap-hooks @ b5f10574f9 · 19 files · 5062 LOC · 19 contracts · generated 2026-12-16 by threatscope 0.1.0

## Category scores

| Category | Score | Penalty / cap |
|---|---|---|
| Access control | 100 | 0 / 30 |
| External calls & reentrancy | 96 | 0.9 / 25 |
| Signatures & randomness | 100 | 0 / 15 |
| Logic & arithmetic | 100 | 0 / 10 |
| Centralization | 100 | 0 / 10 |
| Code hygiene | 100 | 0 / 10 |

## What's at risk

| Asset | Exposure | Entry points by gate |
|---|---|---|
| Native ETH held by the contracts | user-scoped | caller-scoped: 2 |
| Tokens in custody (ERC20/721/1155 held by the contract) | user-scoped | trusted-caller: 5, caller-scoped: 4 |
| Token ledger: balances, allowances, supply, ownership | user-scoped | caller-scoped: 4, asset-owner: 2 |
| Ownership and role assignments | user-scoped | trusted-caller: 1, asset-owner: 2 |
| Proposals, votes and delegated voting power | privileged | trusted-caller: 2 |
| Security-relevant configuration (fees, limits, oracles, delays) | privileged | trusted-caller: 5 |

## Actors

- **Anyone (incl. attacker contracts / MEV searchers)** (untrusted, 5 entry points): Can call every permissionless entry point, in any order, atomically with flash-loaned capital.
- **Users acting on their own positions** (untrusted, 11 entry points): Gated by msg.sender, ownership or allowance.
- **Trusted protocol caller (PoolManager)** (trusted contract, 102 entry points): Callbacks restricted to a specific protocol contract; safety depends on that contract and on what users can make it call.

## Trust boundaries

- **Arbitrary targets (low-level call)**: 5 call sites, e.g. SafeERC20._safeTransferFrom (lib/openzeppelin-contracts/contracts/token/ERC20/utils/SafeERC20.sol:221); SafeERC20._safeTransfer (lib/openzeppelin-contracts/contracts/token/ERC20/utils/SafeERC20.sol:179)
- **Other external contracts**: 57 call sites, e.g. CurrencySettler.take (src/utils/CurrencySettler.sol:88); CurrencySettler.settle (src/utils/CurrencySettler.sol:55)

## Threats (STRIDE)

| # | Category | Threat | Actor | Residual | Related |
|---|---|---|---|---|---|
| T1 | Tampering | Re-entrant callback observes or mutates stale state | Malicious token / receiver contract | Low | TS-001, TS-002 |
| T2 | Information disclosure | Public mempool exposes pending actions (MEV) | Searchers / validators | Low |  |

## Findings

### TS-001 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`src/general/LimitOrderHook.sol:482` · LimitOrderHook._handlePlaceCallback · reached from LimitOrderHook.unlockCallback (trusted-caller)

`poolManager.modifyLiquidity(...)` hands control to another contract, and `orderInfo.accFee0PerLiqX128` is written afterwards (src/general/LimitOrderHook.sol:725) with no reentrancy guard on `unlockCallback`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-002 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`src/general/LiquidityPenaltyHook.sol:207` · LiquidityPenaltyHook._takeFeesToHook · reached from LiquidityPenaltyHook.afterAddLiquidity (trusted-caller)

`feeDelta.amount0(...)` hands control to another contract, and `_lastAddedLiquidityBlock[poolId][positionKey]` is written afterwards (src/general/LiquidityPenaltyHook.sol:196) with no reentrancy guard on `afterAddLiquidity`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-003 [Info / High confidence] Floating pragma in 19 files

`src/base/BaseAsyncSwap.sol:1` · -.-

e.g. `pragma solidity ^0.8.26`. Fine for reusable libraries; deployable contracts should pin the audited compiler.

**Recommendation:** Pin the compiler for deployments.

### TS-004 [Info / High confidence] Logic depends on block.timestamp/number

`src/base/BaseCustomAccounting.sol:121` · BaseCustomAccounting.ensure

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.


## Method

100 minus per-category penalties. Each finding costs severity weight (High 12, Medium 5, Low 1.5, Info 0) × confidence (High 1, Medium 0.7, Low 0.4); Medium/Low penalties are divided by a size factor √(LOC/3000) (min 1). Each category is capped so one noisy detector cannot dominate. Centralization averages, over contracts with privileged functions, 0.4 per privileged entry point + 1 per value-moving/upgrade power (capped at 10), reduced 40% when a timelock is in scope.

Static, path-insensitive analysis of parsed source (no compilation). Gates are inferred from modifiers, require/if checks and known auth helpers along the flattened call tree; branches are not distinguished. Findings are leads for a reviewer, not verified vulnerabilities: confidence says how much to trust each one.