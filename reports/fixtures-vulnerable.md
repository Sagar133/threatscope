# Threat model & risk report: Planted-bug fixtures

**Score 25/100 (F)** · High 5 · Medium 11 · Low 6 · Info 4

Source: test/fixtures/vulnerable · 1 files · 185 LOC · 15 contracts · generated 2026-12-16 by threatscope 0.1.0

## Category scores

| Category | Score | Penalty / cap |
|---|---|---|
| Access control | 0 | 30 / 30 |
| External calls & reentrancy | 0 | 25 / 25 |
| Signatures & randomness | 56 | 6.5 / 15 |
| Logic & arithmetic | 0 | 10 / 10 |
| Centralization | 91 | 0.9 / 10 |
| Code hygiene | 73 | 2.7 / 10 |

## What's at risk

| Asset | Exposure | Entry points by gate |
|---|---|---|
| Native ETH held by the contracts | public | caller-scoped: 1, permissionless: 1 |
| Tokens in custody (ERC20/721/1155 held by the contract) | public | signature: 1, permissionless: 1 |
| Token ledger: balances, allowances, supply, ownership | user-scoped | caller-scoped: 2 |
| Ownership and role assignments | public | permissionless: 1 |
| Implementation / upgrade pointer | privileged | privileged: 1 |
| Security-relevant configuration (fees, limits, oracles, delays) | privileged | privileged: 1 |

## Actors

- **Anyone (incl. attacker contracts / MEV searchers)** (untrusted, 7 entry points): Can call every permissionless entry point, in any order, atomically with flash-loaned capital.
- **Users acting on their own positions** (untrusted, 6 entry points): Gated by msg.sender, ownership or allowance.
- **Role: (unnamed gate)** (trusted, 1 entry points): Privileged; compromise or misuse affects every user.
- **Role: owner** (trusted, 1 entry points): Privileged; compromise or misuse affects every user.
- **Off-chain signers / relayers** (semi-trusted, 1 entry points): Authority comes from signatures, not msg.sender.

## Trust boundaries

- **Token contracts (transfer/approve)**: 2 call sites, e.g. Airdrop.claim (Vulnerable.sol:103); Payout.pay (Vulnerable.sol:134)
- **Arbitrary targets (low-level call)**: 2 call sites, e.g. ReentrantBank.withdraw (Vulnerable.sol:25); Executor.exec (Vulnerable.sol:43)
- **delegatecall**: 2 call sites, e.g. DelegateRunner.run (Vulnerable.sol:52); UUPSUpgradeable._upgradeToAndCallUUPS (Vulnerable.sol:84)
- **Oracles**: 1 call sites, e.g. PricedMinter.buy (Vulnerable.sol:113)

## Threats (STRIDE)

| # | Category | Threat | Actor | Residual | Related |
|---|---|---|---|---|---|
| T1 | Tampering | Logic replaced through an upgrade | Upgrade authority | High | TS-005 |
| T2 | Elevation of privilege | Compromised or malicious privileged key | (unnamed gate), owner | Low | TS-024, TS-026 |
| T3 | Tampering | Re-entrant callback observes or mutates stale state | Malicious token / receiver contract | Medium | TS-013 |
| T4 | Tampering | Confused deputy via arbitrary call / delegatecall | Caller of execute-style functions | High | TS-003, TS-004, TS-022 |
| T5 | Spoofing | Signature replay or forgery | Anyone holding a signature | Medium | TS-016, TS-017 |
| T6 | Tampering | Oracle manipulation or stale price | Market manipulator / oracle failure | Medium | TS-007 |
| T7 | Denial of service | Gas-bound loops | Anyone growing arrays | Medium | TS-018 |
| T8 | Repudiation | Privileged changes without events | Privileged roles | Low | TS-019, TS-021 |
| T9 | Information disclosure | Public mempool exposes pending actions (MEV) | Searchers / validators | Low |  |

## Findings

### TS-001 [High / Medium confidence] msg.value read inside a loop

`Vulnerable.sol:124` · BatchBuyer.buyMany · reached from BatchBuyer.buyMany (permissionless)

The same msg.value is credited on every iteration, so one payment can be counted many times.

**Recommendation:** Track the remaining value explicitly and require the total to match msg.value.

### TS-002 [High / Medium confidence] Initializer callable by anyone, more than once

`Vulnerable.sol:35` · OpenInit.initialize · reached from OpenInit.initialize (permissionless)

`initialize` has no `initializer` / access gate. Whoever calls it first (or again) sets the privileged configuration.

**Recommendation:** Use OpenZeppelin `initializer`, and call `_disableInitializers()` in the implementation constructor.

### TS-003 [High / Medium confidence] Low-level call to a caller-supplied target

`Vulnerable.sol:43` · Executor.exec · reached from Executor.exec (permissionless)

`target.call(...)` uses a target derived from a parameter. Reached from `exec` with gate **permissionless**. If the contract holds approvals or assets, an arbitrary call can drain them (confused deputy).

**Recommendation:** Allow-list targets/selectors, block calls to tokens the contract holds approvals for, or keep this path behind an explicit gate.

### TS-004 [High / Medium confidence] delegatecall to a caller-influenced address

`Vulnerable.sol:52` · DelegateRunner.run · reached from DelegateRunner.run (permissionless)

`impl` is delegatecalled; the callee runs with this contract's storage and balance. Reached from `run` (gate: permissionless).

**Recommendation:** Restrict delegatecall targets to trusted, immutable code (self, a fixed implementation slot) and keep the gate on every path.

### TS-005 [High / Medium confidence] _authorizeUpgrade does not restrict the caller

`Vulnerable.sol:91` · OpenUpgrade._authorizeUpgrade · reached from OpenUpgrade.upgradeToAndCall (privileged)

`upgradeToAndCall` relies on `_authorizeUpgrade`, whose implementation has no access check: anyone can replace the logic and take every asset.

**Recommendation:** Add `onlyOwner` / `onlyRole(UPGRADER_ROLE)` (or a timelock) to `_authorizeUpgrade`.

### TS-006 [Medium / Low confidence] Contract accepts ETH but has no way to send it out

`Vulnerable.sol:112` · PricedMinter.buy · reached from PricedMinter.buy

Payable entry points exist but no path transfers ETH or delegatecalls; ETH sent here may be stuck.

**Recommendation:** Add a withdrawal path or drop `payable`.

### TS-007 [Medium / Medium confidence] Chainlink price used without freshness check

`Vulnerable.sol:113` · PricedMinter.buy · reached from PricedMinter.buy (caller-scoped)

`latestRoundData()` result is consumed without validating `updatedAt` / round completeness / answer > 0.

**Recommendation:** Reject stale or non-positive answers; consider an L2 sequencer uptime check.

### TS-008 [Medium / Low confidence] Contract accepts ETH but has no way to send it out

`Vulnerable.sol:122` · BatchBuyer.buyMany · reached from BatchBuyer.buyMany

Payable entry points exist but no path transfers ETH or delegatecalls; ETH sent here may be stuck.

**Recommendation:** Add a withdrawal path or drop `payable`.

### TS-009 [Medium / Medium confidence] ERC20 return value not checked

`Vulnerable.sol:134` · Payout.pay · reached from Payout.pay (permissionless)

`token.transfer(...)` ignores the returned bool. Tokens that return false instead of reverting (or return nothing, like USDT) break accounting.

**Recommendation:** Use SafeERC20 (safeTransfer / safeTransferFrom / forceApprove).

### TS-010 [Medium / Low confidence] Contract accepts ETH but has no way to send it out

`Vulnerable.sol:142` · Piggy.save · reached from Piggy.save

Payable entry points exist but no path transfers ETH or delegatecalls; ETH sent here may be stuck.

**Recommendation:** Add a withdrawal path or drop `payable`.

### TS-011 [Medium / Medium confidence] On-chain randomness from block values

`Vulnerable.sol:178` · Lottery.draw

block.prevrandao / difficulty can be biased by proposers and is known before inclusion.

**Recommendation:** Use a VRF or commit-reveal.

### TS-012 [Medium / High confidence] selfdestruct present

`Vulnerable.sol:182` · Lottery.kill

selfdestruct can remove code or force-send ETH; post-Cancun it only sends ETH except in the creation transaction.

**Recommendation:** Remove it, or gate and document it.

### TS-013 [Medium / Medium confidence] State written after an external call (checks-effects-interactions)

`Vulnerable.sol:25` · ReentrantBank.withdraw · reached from ReentrantBank.withdraw (caller-scoped)

`msg.sender.call(...)` hands control to another contract, and `balances[msg.sender]` is written afterwards (Vulnerable.sol:27) with no reentrancy guard on `withdraw`. A malicious callee can re-enter while state is stale.

**Recommendation:** Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.

### TS-014 [Medium / High confidence] Return value of low-level call ignored

`Vulnerable.sol:43` · Executor.exec · reached from Executor.exec (permissionless)

`target.call` can fail silently; execution continues as if it succeeded.

**Recommendation:** Check the boolean result (or use Address.sendValue / functionCall).

### TS-015 [Medium / High confidence] tx.origin used for authorization

`Vulnerable.sol:63` · OriginWallet.pay

Comparing tx.origin lets any contract the victim calls act on their behalf (phishing).

**Recommendation:** Use msg.sender.

### TS-016 [Medium / Low confidence] Signature verified without nonce or deadline

`Vulnerable.sol:99` · Airdrop.claim · reached from Airdrop.claim (signature)

`claim` authorizes with a signature but no nonce, used-hash set or expiry appears on its path. The same signature may be replayed (also across chains/forks if the digest lacks chainid).

**Recommendation:** Bind signatures to a nonce, a deadline and an EIP-712 domain (chainId + verifyingContract).

### TS-017 [Low / Medium confidence] ecrecover without zero-address / malleability handling

`Vulnerable.sol:101` · Airdrop.claim

ecrecover returns address(0) for invalid signatures and accepts malleable high-s values.

**Recommendation:** Use OpenZeppelin ECDSA.recover.

### TS-018 [Low / Low confidence] Loop bound by a growable storage array on a public path

`Vulnerable.sol:154` · Registry.join · reached from Registry.join (caller-scoped)

Iterates `i < members.length`. If anyone can grow the array, gas cost grows until the function can no longer execute (DoS).

**Recommendation:** Bound the array, paginate, or switch to pull-based accounting.

### TS-019 [Low / Medium confidence] Privileged state change emits no event

`Vulnerable.sol:170` · Treasury.setTreasury · reached from Treasury.setTreasury (privileged)

`setTreasury` changes treasury without an event; off-chain monitoring cannot see admin actions.

**Recommendation:** Emit an event with old and new values.

### TS-020 [Low / Low confidence] Address parameter stored without zero-address check

`Vulnerable.sol:170` · Treasury.setTreasury · reached from Treasury.setTreasury (privileged)

`setTreasury(newTreasury)` writes `treasury` with no check against address(0).

**Recommendation:** Reject address(0) for roles, recipients and dependencies.

### TS-021 [Low / Medium confidence] Privileged state change emits no event

`Vulnerable.sol:72` · UUPSUpgradeable.upgradeToAndCall · reached from OpenUpgrade.upgradeToAndCall (privileged)

`upgradeToAndCall` changes <assembly sstore> without an event; off-chain monitoring cannot see admin actions.

**Recommendation:** Emit an event with old and new values.

### TS-022 [Low / Low confidence] delegatecall to a caller-influenced address

`Vulnerable.sol:84` · UUPSUpgradeable._upgradeToAndCallUUPS · reached from UUPSUpgradeable.upgradeToAndCall (deferred), OpenUpgrade.upgradeToAndCall (privileged)

`impl` is delegatecalled; the callee runs with this contract's storage and balance. Reached from `upgradeToAndCall` (gate: deferred).

**Recommendation:** Restrict delegatecall targets to trusted, immutable code (self, a fixed implementation slot) and keep the gate on every path.

### TS-023 [Info / High confidence] Floating pragma in 1 file

`Vulnerable.sol:1` · -.-

e.g. `pragma solidity ^0.8.20`. Fine for reusable libraries; deployable contracts should pin the audited compiler.

**Recommendation:** Pin the compiler for deployments.

### TS-024 [Info / High confidence] 1 privileged entry point

`Vulnerable.sol:161` · Treasury.- · reached from Treasury.setTreasury

Trusted roles: **owner** → setTreasury. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.

### TS-025 [Info / High confidence] Inline assembly in 1 function

`Vulnerable.sol:79` · UUPSUpgradeable._upgradeToAndCallUUPS

Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.

**Recommendation:** Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.

### TS-026 [Info / High confidence] 1 privileged entry point

`Vulnerable.sol:90` · OpenUpgrade.- · reached from OpenUpgrade.upgradeToAndCall

Trusted roles: **(unnamed)** → upgradeToAndCall. Compromise of these keys is a single point of failure.

**Recommendation:** Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.


## Method

100 minus per-category penalties. Each finding costs severity weight (High 12, Medium 5, Low 1.5, Info 0) × confidence (High 1, Medium 0.7, Low 0.4); Medium/Low penalties are divided by a size factor √(LOC/3000) (min 1). Each category is capped so one noisy detector cannot dominate. Centralization averages, over contracts with privileged functions, 0.4 per privileged entry point + 1 per value-moving/upgrade power (capped at 10), reduced 40% when a timelock is in scope.

Static, path-insensitive analysis of parsed source (no compilation). Gates are inferred from modifiers, require/if checks and known auth helpers along the flattened call tree; branches are not distinguished. Findings are leads for a reviewer, not verified vulnerabilities: confidence says how much to trust each one.