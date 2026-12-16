# Threat model & risk report: ENSToken @ 1:0xC18360217D8F7Ab5e7c516566761Ea12Ce7F9D72

**Score 95/100 (A)** · High 0 · Medium 0 · Low 0 · Info 4

Source: verified contract 0xC18360217D8F7Ab5e7c516566761Ea12Ce7F9D72 on chain 1 (sourcify) · 2 files · 183 LOC · 2 contracts · generated 2026-12-16 by threatscope 0.1.0

## Category scores

| Category | Score | Penalty / cap |
|---|---|---|
| Access control | 100 | 0 / 30 |
| External calls & reentrancy | 100 | 0 / 25 |
| Signatures & randomness | 100 | 0 / 15 |
| Logic & arithmetic | 100 | 0 / 10 |
| Centralization | 50 | 5 / 10 |
| Code hygiene | 100 | 0 / 10 |

## What's at risk

| Asset | Exposure | Entry points by gate |
|---|---|---|
| Token ledger: balances, allowances, supply, ownership | user-scoped | pre-authorized: 1, privileged: 2, signature: 1, caller-scoped: 1, asset-owner: 4 |
| Ownership and role assignments | user-scoped | privileged: 2, signature: 1, asset-owner: 4 |
| Proposals, votes and delegated voting power | user-scoped | pre-authorized: 1, privileged: 2, caller-scoped: 2, signature: 1, asset-owner: 1 |

## Actors

- **Anyone (incl. attacker contracts / MEV searchers)** (untrusted, 0 entry points): Can call every permissionless entry point, in any order, atomically with flash-loaned capital.
- **Users acting on their own positions** (untrusted, 6 entry points): Gated by msg.sender, ownership or allowance.
- **Role: owner** (trusted, 5 entry points): Privileged; compromise or misuse affects every user.
- **Off-chain signers / relayers** (semi-trusted, 2 entry points): Authority comes from signatures, not msg.sender.

## Trust boundaries


## Threats (STRIDE)

| # | Category | Threat | Actor | Residual | Related |
|---|---|---|---|---|---|
| T1 | Elevation of privilege | Compromised or malicious privileged key | owner | Low | TS-003 |
| T2 | Spoofing | Signature replay or forgery | Anyone holding a signature | Low |  |

## Findings

### TS-001 [Info / High confidence] Floating pragma in 2 files

`contract/contracts/ENSToken.sol:1` · -.-

e.g. `pragma solidity ^0.8.2`. Fine for reusable libraries; deployable contracts should pin the audited compiler.

**Recommendation:** Pin the compiler for deployments.

### TS-002 [Info / High confidence] Logic depends on block.timestamp/number

`contract/contracts/ENSToken.sol:107` · ENSToken.mint

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.

### TS-003 [Info / High confidence] 5 privileged entry points

`contract/contracts/ENSToken.sol:19` · ENSToken.- · reached from ENSToken.sweep, ENSToken.setMerkleRoot, ENSToken.mint, ENSToken.renounceOwnership, ENSToken.transferOwnership

Trusted roles: **owner** → sweep, setMerkleRoot, mint, renounceOwnership, transferOwnership. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-004 [Info / High confidence] Logic depends on block.timestamp/number

`contract/contracts/ENSToken.sol:77` · ENSToken.sweep

Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.

**Recommendation:** Make sure tolerances are much larger than possible skew.


## Method

100 minus per-category penalties. Each finding costs severity weight (High 12, Medium 5, Low 1.5, Info 0) × confidence (High 1, Medium 0.7, Low 0.4); Medium/Low penalties are divided by a size factor √(LOC/3000) (min 1). Each category is capped so one noisy detector cannot dominate. Centralization averages, over contracts with privileged functions, 0.4 per privileged entry point + 1 per value-moving/upgrade power (capped at 10), reduced 40% when a timelock is in scope.

Static, path-insensitive analysis of parsed source (no compilation). Gates are inferred from modifiers, require/if checks and known auth helpers along the flattened call tree; branches are not distinguished. Findings are leads for a reviewer, not verified vulnerabilities: confidence says how much to trust each one.