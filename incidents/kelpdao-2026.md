# KelpDAO, April 2026: the message that was never sent

- Date: 18 April 2026
- Loss: 116,500 rsETH, about $292M
- Class: Bridge verification, single verifier
- Chain: Unichain to Ethereum

## Summary

KelpDAO's bridge adapter on Ethereum released 116,500 rsETH for a message that its source chain has no record of sending. The route trusted one verifier. When that verifier attested to a false message, nothing else could disagree.

## What the chain shows

| Block | Evidence | What happened |
|---|---|---|
| 24908275 | [0xfe575668…](https://etherscan.io/tx/0xfe575668f895e10f8496fca3bb928fa53bebbea3e1de567d61bcd12d935f0d6f) | The verifier attests to nonce 308 |
| 24908283 | [0x68eb14e2…](https://etherscan.io/tx/0x68eb14e2d0ea9eca0f6277b6e4242c898a08d83a9ffe322dd875e69112e3b564) | The verification is committed |
| 24908285 | [0x1ae232da…](https://etherscan.io/tx/0x1ae232da212c45f35c1525f851e4c41d529bf18af862d9ce9fd40bf709db4222) | The message is delivered. The adapter falls from 116,723.52 to 223.52 rsETH |
| 24908522 | [0xa1495d12…](https://etherscan.io/tx/0xa1495d12abdd7369bb92ecfc0cbdbdc2a7f631604f783abc1e985f3e682e25fc) | Kelp freezes the recipient |
| 24908539 | [0x8509533a…](https://etherscan.io/tx/0x8509533aed1c9257242b44447daf4fc5d0c562972f366c98cea92dc531783e53) | A second delivery, nonce 309, reverts |

The freeze landed 17 blocks before the second delivery.

## The invariant that broke

For a lock-and-release bridge: **tokens released on the destination must never exceed tokens debited at the source.** Banteg's investigation found Ethereum had accepted inbound nonce 308 while the Unichain endpoint still reported outbound nonce 307, with no matching burn.

Anyone could have checked that from two public RPC endpoints. The contracts could not, because each side sees only its own chain.

## Root cause

LayerZero says attackers compromised RPC nodes that its verifier relied on, and blames Kelp's 1-of-1 verifier setup. Kelp says that setup was not a choice made against guidance. Both can be true: the verifier was fed false data, and the configuration meant one false answer was enough.

## What I would check in a review

1. How many independent verifiers must agree, and do they share RPC providers?
2. Is there a rate limit on releases? This one took 99.8% of the adapter's balance.
3. Does a monitor compare nonces and supply on both chains, and can it pause the route?
4. Are default settings recorded as a risk that someone accepted?

## Not verified

I checked the Ethereum transactions and balances. The Unichain nonce and the 1-of-1 configuration are from Banteg's write-up, and the RPC compromise is LayerZero's account.

## Sources

- [Banteg: path investigation](https://gist.github.com/banteg/705d0284513b74ad20f61d90f5b5de62)
- [CoinDesk: LayerZero's account](https://www.coindesk.com/tech/2026/04/20/layerzero-blames-kelp-s-setup-for-usd290-million-exploit-attributes-it-to-north-korea-s-lazarus)
- [CoinDesk: Kelp's response](https://www.coindesk.com/tech/2026/04/20/kelp-dao-claims-layerzero-s-default-settings-are-what-actually-caused-the-usd290-million-disaster)
