# Threat model & risk report: ENSGovernor @ 1:0x323A76393544d5ecca80cd6ef2A560C6a395b7E3

**Score 99/100 (A)** · High 0 · Medium 0 · Low 0 · Info 2

Source: verified contract 0x323A76393544d5ecca80cd6ef2A560C6a395b7E3 on chain 1 (sourcify) · 1 files · 104 LOC · 1 contracts · generated 2026-12-16 by threatscope 0.1.0

## Category scores

| Category | Score | Penalty / cap |
|---|---|---|
| Access control | 100 | 0 / 30 |
| External calls & reentrancy | 100 | 0 / 25 |
| Signatures & randomness | 100 | 0 / 15 |
| Logic & arithmetic | 100 | 0 / 10 |
| Centralization | 92 | 0.8 / 10 |
| Code hygiene | 100 | 0 / 10 |

## What's at risk

| Asset | Exposure | Entry points by gate |
|---|---|---|
| Proposals, votes and delegated voting power | user-scoped | pre-authorized: 2, caller-scoped: 2, signature: 1 |
| Security-relevant configuration (fees, limits, oracles, delays) | privileged | privileged: 1 |

## Actors

- **Anyone (incl. attacker contracts / MEV searchers)** (untrusted, 0 entry points): Can call every permissionless entry point, in any order, atomically with flash-loaned capital.
- **Users acting on their own positions** (untrusted, 2 entry points): Gated by msg.sender, ownership or allowance.
- **Role: governance** (trusted, 2 entry points): Privileged; compromise or misuse affects every user.
- **Off-chain signers / relayers** (semi-trusted, 1 entry points): Authority comes from signatures, not msg.sender.

## Trust boundaries

- **Other external contracts**: 7 call sites, e.g. GovernorVotes.getVotes (contract/@openzeppelin/contracts/governance/extensions/GovernorVotes.sol:25); GovernorVotesQuorumFraction.quorum (contract/@openzeppelin/contracts/governance/extensions/GovernorVotesQuorumFraction.sol:31)

## Threats (STRIDE)

| # | Category | Threat | Actor | Residual | Related |
|---|---|---|---|---|---|
| T1 | Elevation of privilege | Compromised or malicious privileged key | governance | Low | TS-002 |
| T2 | Spoofing | Signature replay or forgery | Anyone holding a signature | Low |  |
| T3 | Tampering | Governance capture | Large or flash-borrowed voting power | Medium |  |

## Findings

### TS-001 [Info / High confidence] Floating pragma in 1 file

`contract/contracts/ENSGovernor.sol:1` · -.-

e.g. `pragma solidity ^0.8.2`. Fine for reusable libraries; deployable contracts should pin the audited compiler.

**Recommendation:** Pin the compiler for deployments.

### TS-002 [Info / High confidence] 2 privileged entry points

`contract/contracts/ENSGovernor.sol:11` · ENSGovernor.- · reached from ENSGovernor.updateTimelock, ENSGovernor.updateQuorumNumerator

Trusted roles: **governance** → updateTimelock, updateQuorumNumerator. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.


## Method

100 minus per-category penalties. Each finding costs severity weight (High 12, Medium 5, Low 1.5, Info 0) × confidence (High 1, Medium 0.7, Low 0.4); Medium/Low penalties are divided by a size factor √(LOC/3000) (min 1). Each category is capped so one noisy detector cannot dominate. Centralization averages, over contracts with privileged functions, 0.4 per privileged entry point + 1 per value-moving/upgrade power (capped at 10), reduced 40% when a timelock is in scope.

Static, path-insensitive analysis of parsed source (no compilation). Gates are inferred from modifiers, require/if checks and known auth helpers along the flattened call tree; branches are not distinguished. Findings are leads for a reviewer, not verified vulnerabilities: confidence says how much to trust each one.