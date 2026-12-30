# Euler, March 2023: the function that skipped the health check

- Date: 13 March 2023
- Loss: about $197M, later recovered
- Class: Missing solvency check
- Chain: Ethereum

## Summary

Euler V1 let users give their deposit tokens to the protocol's reserves. Doing so lowered their collateral but not their debt, and the function never checked that the account was still solvent. An account could make itself insolvent on purpose, then be liquidated at a discount by its own partner contract.

## What the chain shows

The DAI transaction is [0xc310a0af…](https://etherscan.io/tx/0xc310a0affe2169d1f6feec1c63dbc7f7c62a887fa48795d327d4d2da2d6b111d), block 16817996. Its events show:

| Step | Amount |
|---|---|
| Flash loan | 30,000,000 DAI |
| Deposited into Euler | 20,000,000 DAI |
| Collateral donated to reserves | 100,000,000 eDAI |
| Withdrawn after the self-liquidation | 38,904,507 DAI |
| Flash loan repaid | 30,027,000 DAI |

Euler held 8,904,507.35 DAI in the block before and 0 after. This was one of several pools hit.

## The code

From the verified `EToken` module at [0xbb0D4bb6…](https://etherscan.io/address/0xbb0D4bb654a21054aF95456a3B29c63e8D1F4c0a), the end of a transfer and the end of a donation:

```solidity
// transferFrom
transferBalance(assetStorage, assetCache, proxyAddr, from, to, amount);
checkLiquidity(from);

// donateToReserves
assetStorage.users[account].balance = encodeAmount(newBalance);
assetStorage.reserveBalance = assetCache.reserveBalance = encodeSmallAmount(assetCache.reserveBalance + amount);
// no checkLiquidity(account)
```

The fix is one line: call `checkLiquidity(account)` before returning.

## The invariant that broke

**No action by an account may leave that account insolvent.** Only price moves and interest should do that.

Read alone, a donation looks harmless, since the user is giving money away. It stands out only when you list every function that lowers collateral and ask which ones check health. An invariant test that calls every entry point on an account with debt is well suited to finding it.

## What I would check in a review

1. List every write to a collateral or debt balance. Does each path end in a health check?
2. Does the invariant suite include new and minor functions, not just deposit and borrow?
3. Can one party be both the borrower and the liquidator, and does that ever pay?
4. Does the liquidation discount grow with insolvency, and is it capped?

threatscope does not detect this class of bug. It has no notion of solvency, which is a limit of pattern-based tools worth stating plainly.

## Not verified

The total loss and the recovery are Euler's figures. I traced only the DAI transaction.

## Sources

- [Euler Labs: the exploit and recovery](https://www.euler.finance/blog/war-peace-behind-the-scenes-of-eulers-240m-exploit-recovery)
