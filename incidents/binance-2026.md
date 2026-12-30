# Binance, October 2026: one delegation, one wallet, $1.6B of USDT in a transaction

- Date: 29 October 2026
- Loss: about $6.34B across ten chains (Binance's figure, as reported)
- Class: Signing path, EIP-7702 delegation
- Chain: Ethereum (this analysis)

## Summary

Most of this theft was ordinary signed transfers. The Ethereum part was different: a hot wallet signed EIP-7702 authorizations that handed its code to an attacker's contract. From then on the attacker could move funds without asking the signer again. This analysis covers only that wallet, `0x28c6c06298d514db089934071355e5743bf21d60`, because that is what I could check on-chain.

## What the chain shows

| Block | Evidence | What happened |
|---|---|---|
| 26300752 | nonce 18914808, 167,445.44 ETH, no code | Normal hot wallet, processing withdrawals |
| 26300753 | [0xad99264d…](https://etherscan.io/tx/0xad99264d5532ae0dd04b2004eebda05f25657e70dacb764f7ac8d4ccd051298b) | A type-4 transaction with 50 authorizations. The wallet's code becomes `0xef0100` followed by `0x63e842b054bd624a465454d533c33f573e9c6fae` |
| 26300770 | [0x53bd38b8…](https://etherscan.io/tx/0x53bd38b816c23e74134786c29a8c18d792777998a3b9326047b583100e88e2f3) | One call moves 63 different tokens, including 1,615,409,498.97 USDT, to `0x5227f603c1ee34ce3c06efe6477003bdfccb2f8c` |
| 26300778 | 0.9997 ETH left | The ETH balance is gone too |
| 26301896 | [0xafbf94c9…](https://etherscan.io/tx/0xafbf94c92a8d749988411669fa14d4f8866d9b4420b4ebd299f28e958dac7209) | The wallet delegates to the zero address, which clears its code |

The delegation landed at 20:20:59 UTC and was cleared at 00:10:35 UTC, 3 hours and 49 minutes later.

## Why 50 authorizations

An EIP-7702 authorization is valid only if its nonce equals the account's nonce when it is processed. A busy hot wallet's nonce moves every few seconds, so a single authorization would probably be stale on arrival. The list covered nonces 18914775 to 18914824. The wallet was inside that range, so one matched.

That is also the best detection signal in this case. I know of no normal withdrawal that needs a run of authorizations over consecutive nonces.

## Root cause

EIP-7702 behaved as specified. The failure was a signer that would sign a delegation for a treasury wallet. Reports of Binance's initial findings describe a compromised engineer's machine and a stolen deployment token used to reach an internal signing service, with no evidence that a private key leaked.

Pausing withdrawals does not undo a delegation. It lives in account state until the account signs a new one.

## What I would check in a review

1. Does the signer decode what it signs, and refuse type-4 authorizations by default?
2. Do approvals sit at the signer, or only in the withdrawal workflow in front of it?
3. Is there a rehearsed way to clear a delegation in minutes?
4. Does monitoring alert when a treasury account's code changes from empty?

This is close to a bug I fixed in Tether's wallet kit, where an [EIP-7702 wallet could sign a user operation as plain typed data](https://github.com/tetherto/wdk-wallet-evm-7702-gasless/pull/107) and skip its fee and paymaster checks. The scale is very different, but the question is the same: does the signer know what it is signing?

## Not verified

I did not check the other nine chains, the total loss, or the off-chain intrusion. Those come from the sources below. I could not open Binance's own report, so its findings are cited second-hand.

## Sources

- [Stingrai: timeline and summary of Binance's initial report](https://www.stingrai.io/blog/binance-hack-october-2026)
- [Phoenix Security: signing path and EIP-7702 analysis](https://phoenix.security/binance-hack-devops-laptop-hot-wallet-signer-eip-7702/)
- [TRM Labs: 2026 totals and attribution](https://www.trmlabs.com/resources/blog/a-record-year-for-crypto-hacks-with-nearly-usd-9-billion-stolen)
