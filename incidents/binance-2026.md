# Binance, October 2026: one delegation, one wallet, $1.6B of USDT in a transaction

- Date: 29 October 2026
- Loss: about $6.34B across several networks (Binance's figure)
- Class: Signing path, EIP-7702 delegation
- Chain: Ethereum (this analysis)

## Summary

On Ethereum, a Binance hot wallet signed EIP-7702 authorizations that handed its code to an attacker's contract. From then on the attacker could move funds without asking the signer again, and did so four times. This analysis covers only that wallet, `0x28c6c06298d514db089934071355e5743bf21d60`, because that is what I could check on-chain.

## What the chain shows

| Block | Evidence | What happened |
|---|---|---|
| 26300752 | nonce 18914808, 167,445.44 ETH, no code | Normal hot wallet, processing withdrawals |
| 26300753 | [0xad99264d…](https://etherscan.io/tx/0xad99264d5532ae0dd04b2004eebda05f25657e70dacb764f7ac8d4ccd051298b) | A type-4 transaction with 50 authorizations. The wallet's code becomes `0xef0100` followed by `0x63e842b054bd624a465454d533c33f573e9c6fae` |
| 26300770 | [0x53bd38b8…](https://etherscan.io/tx/0x53bd38b816c23e74134786c29a8c18d792777998a3b9326047b583100e88e2f3) | One call moves 63 different tokens, including 1,615,409,498.97 USDT, and 167,464.25 ETH to `0x5227f603c1ee34ce3c06efe6477003bdfccb2f8c`. Exactly 1 ETH is left |
| 26300968 | [0x31c4c9fe…](https://etherscan.io/tx/0x31c4c9fe287d54fb9d3b79980477a8c793a11f774b98d0a9a92de1dad888a91d) | Second sweep: 23 tokens, including 3,917,639.77 USDT |
| 26301167 | [0x55ba4dab…](https://etherscan.io/tx/0x55ba4dabc41b468e580751373ad31acdee6f5ba398682df2c93e5a8340870556) | Third sweep: 14 tokens, including 200,397,771.82 USDT |
| 26301444 | [0x4a4aed83…](https://etherscan.io/tx/0x4a4aed833556814c16fe176fc8abc70ce124eadc73da3bcdf42a67ef44f9ad6b) | Fourth sweep: 122 tokens |
| 26301896 | [0xafbf94c9…](https://etherscan.io/tx/0xafbf94c92a8d749988411669fa14d4f8866d9b4420b4ebd299f28e958dac7209) | The wallet delegates to the zero address, which clears its code |

The delegation landed at 20:20:59 UTC and was cleared at 00:10:35 UTC, 3 hours and 49 minutes later.

The first sweep left the wallet with no USDT, so the 204 million USDT taken later arrived after it. The wallet was still being funded while the attacker controlled it.

## Why 50 authorizations

An EIP-7702 authorization is valid only if its nonce equals the account's nonce when it is processed. A busy hot wallet's nonce moves every few seconds, so a single authorization would probably be stale on arrival. The list covered nonces 18914775 to 18914824. The wallet sent one transaction of its own five places earlier in the same block, which moved its nonce from 18914808 to 18914809. The list was not in order, and its 16th entry was for 18914809, so that one matched.

That is also the best detection signal in this case. I know of no normal withdrawal that needs a run of authorizations over consecutive nonces.

## Root cause

EIP-7702 behaved as specified. The failure was a signer that would sign a delegation for a treasury wallet.

Binance's initial report describes a months-long intrusion. One engineer ran a malicious coding assignment from a fake recruiter. The attacker then reached two other engineers, found a token that could deploy containers, and used stolen credentials to reach an internal wallet signing service, outside the normal withdrawal process.

Suspending withdrawals did not cancel the delegation, because it lives in account state. Binance says the wallet used multi-party computation, so there was no single key to revoke it with, and clearing it needed a special procedure.

## What I would check in a review

1. Does the signer decode what it signs, and refuse type-4 authorizations by default?
2. Do approvals sit at the signer, or only in the withdrawal workflow in front of it?
3. Is there a rehearsed way to clear a delegation in minutes?
4. Does monitoring alert when a treasury account's code changes from empty?

This is close to a bug I fixed in Tether's wallet kit, where an [EIP-7702 wallet could sign a user operation as plain typed data](https://github.com/tetherto/wdk-wallet-evm-7702-gasless/pull/107) and skip its fee and paymaster checks. The scale is very different, but the question is the same: does the signer know what it is signing?

## Not verified

I did not check the other networks, the total loss, or the off-chain intrusion. Those come from Binance's report of 3 November 2026, which it calls initial. I found no reliable split between what was taken through this delegation and what left as ordinary signed transfers.

## Corrections

1 January 2027: an earlier version said most of the theft was ordinary signed transfers, which I could not support. It also listed one sweep instead of four, and did not say that the ETH left in the first one.

## Sources

- [Binance: initial findings and response update, 3 November 2026](https://www.binance.com/en/blog/community/3229153443759566763)
- [EIP-7702 specification](https://eips.ethereum.org/EIPS/eip-7702)
- [Stingrai: timeline and summary of Binance's initial report](https://www.stingrai.io/blog/binance-hack-october-2026)
- [Phoenix Security: signing path and EIP-7702 analysis](https://phoenix.security/binance-hack-devops-laptop-hot-wallet-signer-eip-7702/)
- [TRM Labs: 2026 totals and attribution](https://www.trmlabs.com/resources/blog/a-record-year-for-crypto-hacks-with-nearly-usd-9-billion-stolen)
