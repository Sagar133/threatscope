# Nomad, August 2022: when zero was a valid proof

- Date: 1 August 2022
- Loss: about $190M (widely reported)
- Class: Initialization, default values
- Chain: Moonbeam to Ethereum

## Summary

Nomad's bridge looked up which Merkle root had proven a message. For a message nobody had proven, the lookup returned zero, Solidity's default. Zero had been marked as an accepted root, so every unproven message passed.

## What the chain shows

At block 15259100, just before the first large withdrawal, I called the bridge's Replica contract, `0x5d94309e5a0090b165fa4181519701637b6daeba`:

| Call | Result |
|---|---|
| `confirmAt(0x00…00)` | 1 |
| `acceptableRoot(0x00…00)` | true |

In the next block, [0xa5fe9d04…](https://etherscan.io/tx/0xa5fe9d044e4f3e5aa5bc4c0709333cd2190cba0f4e7f16bcf73f49f83e4a5460) called `process` directly and received 100 WBTC.

## The code

From the verified `Replica` source, shortened:

```solidity
// initialize: pre-approve the committed root
confirmAt[_committedRoot] = 1;

// process: messages[hash] is zero for a message never proven
require(acceptableRoot(messages[_messageHash]), "!proven");

// acceptableRoot
uint256 _time = confirmAt[_root];
if (_time == 0) return false;
return block.timestamp >= _time;
```

Each part is reasonable alone. Pre-approving the current root is how a new Replica starts. Passing zero as that root is natural for a new deployment. Together they made "never proven" mean "proven".

## The invariant that broke

**A message that was never proven must never be processed.** It is a one-line property. A test that sends random unproven messages to a contract initialized with the real deployment values would have failed at once.

The "real deployment values" part matters. The code was unsafe only with a zero root, so tests using a made-up root would pass.

## What I would check in a review

1. For each mapping used in a check: what does the default value mean, and can it pass?
2. Do tests run against the actual initializer arguments and a fork of the deployed state?
3. Does `initialize` reject zero for values that must exist?
4. Can the bridge be paused quickly? Once public, this could be copied by anyone.

threatscope flags unprotected initializers, but not this one. The initializer was protected; its argument was the problem.

## Not verified

The total loss is the widely reported figure. I checked the state before the first withdrawal and that one transaction, not the hundreds that followed.

## Sources

- [Replica source on Sourcify](https://repo.sourcify.dev/1/0xB92336759618F55bd0F8313bd843604592E27bd8)
