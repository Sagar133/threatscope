# Threat model & risk report: MiniSettler (this repo)

**Score 95/100 (A)** · High 0 · Medium 2 · Low 2 · Info 3

Source: ../src · 5 files · 629 LOC · 2 contracts · generated 2026-12-16 by threatscope 0.1.0

## Category scores

| Category | Score | Penalty / cap |
|---|---|---|
| Access control | 91 | 2.6 / 30 |
| External calls & reentrancy | 90 | 2.6 / 25 |
| Signatures & randomness | 100 | 0 / 15 |
| Logic & arithmetic | 100 | 0 / 10 |
| Centralization | 100 | 0 / 10 |
| Code hygiene | 100 | 0 / 10 |

## What's at risk

| Asset | Exposure | Entry points by gate |
|---|---|---|
| Tokens in custody (ERC20/721/1155 held by the contract) | user-scoped | caller-scoped: 1, asset-owner: 1 |

## Actors

- **Anyone (incl. attacker contracts / MEV searchers)** (untrusted, 1 entry points): Can call every permissionless entry point, in any order, atomically with flash-loaned capital.
- **Users acting on their own positions** (untrusted, 2 entry points): Gated by msg.sender, ownership or allowance.

## Trust boundaries

- **Token contracts (transfer/approve)**: 3 call sites, e.g. MiniSettler._basic (MiniSettler.sol:317); MiniSettler._settle (MiniSettler.sol:169)
- **Arbitrary targets (low-level call)**: 2 call sites, e.g. MiniSettler._setOperatorAndCall (MiniSettler.sol:276); MiniSettler._basic (MiniSettler.sol:319)
- **Other external contracts**: 7 call sites, e.g. MiniSettler._dispatch (MiniSettler.sol:120); MiniSettler._dispatch (MiniSettler.sol:118)

## Threats (STRIDE)

| # | Category | Threat | Actor | Residual | Related |
|---|---|---|---|---|---|
| T1 | Tampering | Re-entrant callback observes or mutates stale state | Malicious token / receiver contract | Low | TS-003 |
| T2 | Tampering | Confused deputy via arbitrary call / delegatecall | Caller of execute-style functions | Medium | TS-001, TS-004 |
| T3 | Information disclosure | Public mempool exposes pending actions (MEV) | Searchers / validators | Low |  |

## Findings

### TS-001 [Medium / Low confidence] Low-level call to a caller-supplied target

`MiniSettler.sol:276` · MiniSettler._setOperatorAndCall · reached from MiniSettler.execute (caller-scoped)

`target.call(...)` uses a target derived from a parameter. Reached from `execute` with gate **caller-scoped**. If the contract holds approvals or assets, an arbitrary call can drain them (confused deputy).

**Recommendation:** Allow-list targets/selectors, block calls to tokens the contract holds approvals for, or keep this path behind an explicit gate.

### TS-002 [Medium / Low confidence] Contract accepts ETH but has no way to send it out

`MiniSettler.sol:89` · MiniSettler.receive · reached from MiniSettler.receive, MiniSettler.execute

Payable entry points exist but no path transfers ETH or delegatecalls; ETH sent here may be stuck.

**Recommendation:** Add a withdrawal path or drop `payable`.

### TS-003 [Low / Low confidence] State written after an external call (checks-effects-interactions)

`MiniSettler.sol:120` · MiniSettler._dispatch · reached from MiniSettler.execute (caller-scoped)

`ISignatureTransfer.SignatureTransferDetails(...)` hands control to another contract, and `_expectedCaller` is written afterwards (MiniSettler.sol:272) with no reentrancy guard on `execute`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-004 [Low / Low confidence] Low-level call to a caller-supplied target (deny-list check present)

`MiniSettler.sol:319` · MiniSettler._basic · reached from MiniSettler.execute (caller-scoped)

`target.call(...)` uses a target derived from a parameter. Reached from `execute` with gate **caller-scoped**. If the contract holds approvals or assets, an arbitrary call can drain them (confused deputy).

**Recommendation:** Allow-list targets/selectors, block calls to tokens the contract holds approvals for, or keep this path behind an explicit gate.

### TS-005 [Info / High confidence] Floating pragma in 5 files

`IMiniSettlerActions.sol:1` · -.-

e.g. `pragma solidity ^0.8.28`. Fine for reusable libraries; deployable contracts should pin the audited compiler.

**Recommendation:** Pin the compiler for deployments.

### TS-006 [Info / High confidence] Inline assembly in 11 functions

`math/MulDiv.sol:33` · MulDiv.mul512, mulDiv, crtHigh, sub512, lowestBit, shiftDown512

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-007 [Info / High confidence] Inline assembly in 5 functions

`MiniSettler.sol:268` · MiniSettler._setOperatorAndCall, _basic, _firstToken, _lastToken, _hopAt

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.


## Method

100 minus per-category penalties. Each finding costs severity weight (High 12, Medium 5, Low 1.5, Info 0) × confidence (High 1, Medium 0.7, Low 0.4); Medium/Low penalties are divided by a size factor √(LOC/3000) (min 1). Each category is capped so one noisy detector cannot dominate. Centralization averages, over contracts with privileged functions, 0.4 per privileged entry point + 1 per value-moving/upgrade power (capped at 10), reduced 40% when a timelock is in scope.

Static, path-insensitive analysis of parsed source (no compilation). Gates are inferred from modifiers, require/if checks and known auth helpers along the flattened call tree; branches are not distinguished. Findings are leads for a reviewer, not verified vulnerabilities: confidence says how much to trust each one.