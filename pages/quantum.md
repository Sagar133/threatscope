# What is happening with the quantum threat to blockchains

- Updated: 30 December 2026
- Today: No publicly known machine can break wallet keys
- Changed in December: AI labs reported weaknesses in some current cryptography
- Status: Most large chains are still migrating

## The short version

Blockchains prove ownership with elliptic-curve signatures. A large enough quantum computer could work out a private key from its public key, and most active accounts have already published theirs.

No publicly known machine can do this today. But the estimated size of that machine fell sharply in 2026, and in December a second worry appeared: AI systems finding weaknesses in current cryptography. The replacement signatures exist. Moving everyone to them is the hard part.

## Your public key is already public

An Ethereum address is a hash of a public key, so an address that has never signed anything keeps its key hidden. The first signature reveals it for good, because anyone can recover the key from it.

I checked this on the exchange wallet from my [Binance analysis](https://sagarbehara.com/threatscope/hacks/binance-2026.html). From one ordinary transaction, [0xc4623abb…](https://etherscan.io/tx/0xc4623abb9b156680f6ced71db4d1a17c211053a64787e356b133a576f069aa58), I recovered this public key:

```
04e4a5e5e20ac3557ba7a89697db3a0e1f2276b57710284ffbee92705c70bdac03
3aecbca53c20a0b375162092a007ce503117c851e68d4bd5eb0cf986a783efd2
```

It hashes to the sender, `0x28c6c06298d514db089934071355e5743bf21d60`. You can do the same for any address with [my key exposure demo](https://sagar133.github.io/quantum-signing-threat/).

Bitcoin has the same problem. BIP-361 says more than 34% of all bitcoin had a revealed public key as of 1 March 2026.

## How big a machine?

| Estimate | Machine | Time | What to know |
|---|---|---|---|
| Google, March 2026 | Fewer than 500,000 physical qubits | Minutes | Google published a zero-knowledge proof of the result, not the circuits |
| IonQ, September 2026 | 19,397 physical qubits | 25.7 days per attempt | From a company that sells quantum computers |
| Khattar and others, 8 December 2026 | Up to 13 networked machines, primed in advance | About 21 seconds | First estimate its authors say brings attacks on in-flight transactions to Ethereum |

These numbers can't be compared directly, because each assumes different hardware and error correction. A [paper from 28 December](https://arxiv.org/abs/2612.44965) recosted 20 circuits under one model. It found Google's figure needs leaner assumptions than its own default, and that the 21-second attack needs about 7.3 million physical qubits. If every machine had to run without a fault, that attack would succeed about 4% of the time.

When? One [forecast](https://arxiv.org/abs/2606.14484) gives about a one-in-six chance by 2035 and about 60% by 2050. It was published in June, before the December news.

## What changed in December

**Confirmed**

- On 2 December the NSA told owners of national security systems to speed up their move to post-quantum cryptography.
- Anthropic and OpenAI then said their researchers had separately found weaknesses in "some of the cryptography that protects the internet". They called it not an immediate threat, and said NIST's post-quantum standards are not affected.

**Reported, not confirmed**

- The New York Times, citing unnamed sources, said the weakness is in elliptic-curve cryptography. Some of its sources said the attack runs on ordinary computers.

**Not known**

- Whether secp256k1, the curve behind Bitcoin and Ethereum accounts, is affected at all. No official statement has named a curve.

This matters for planning. If a weakness doesn't need a quantum computer, then counting qubits is the wrong clock.

## Where the chains stand

| Chain | Status on 30 December 2026 |
|---|---|
| Algorand | Native Falcon accounts live on mainnet since August 2026 |
| Aptos | Opt-in SLH-DSA accounts live on mainnet since 21 December 2026 |
| Solana | Targets February 2027 for post-quantum protection of assets |
| Ethereum | Validator change (PQ Orbit) planned for the Izar fork, opt-in accounts (EIP-8141) for Bogotá. Both are drafts with no confirmed mainnet date |
| Bitcoin | BIP-360 and BIP-361 are drafts. No signature scheme chosen |

Live support is not the same as migration. On every chain here with new account types, owners have to opt in.

## Why migration is hard

**Size.** I built a [smart account that signs with ML-DSA-65](https://github.com/Sagar133/0x#post-quantum-account-x-layer) and simulated the same swap on a live X Layer node:

| Account | Gas | Calldata |
|---|---|---|
| Ordinary wallet, ECDSA | 190,541 | 740 bytes |
| ML-DSA-65 account | 332,655 | 6,372 bytes |

Checking the signature is cheap. Carrying it is not: the key and signature take 5,261 bytes.

**The old key can survive.** Adding a post-quantum signer does not remove the first one. An account upgraded through EIP-7702 is still controlled by its original ECDSA key.

**Lost coins can't migrate.** BIP-361 proposes restricting old signatures about five years after activation. Without a rule like that, whoever builds the machine first could take exposed coins. With it, some owners could lose access. That is a governance question, not a cryptography one.

## What a reviewer should check

1. After migration, can the old ECDSA key still move funds, change signers or approve tokens?
2. Can the signature scheme be replaced again? New schemes may turn out weak too.
3. What happens on a chain without the verification precompile? A call to an empty address succeeds and returns nothing. My account treats that as an invalid signature.
4. Which other parts still rely on elliptic curves: permits, multisig owners, bridge verifiers, oracle signers, admin keys?
5. Does the signed message include the account address and chain ID, so it can't be replayed elsewhere?

## What holders can do now

- Don't rush. Ethereum's own guidance says most holders don't need to move ETH today.
- Treat any unexpected message about "quantum migration" as a scam. You never need to share a seed phrase.
- Watch for post-quantum options in your wallet's own app.

## Not verified

I did not reproduce the resource estimates. I haven't seen the AI labs' findings, which are unpublished, and I read their statement and the NSA's through news coverage. The Aptos and Solana entries come from secondary reports. My gas figures are simulations, and my account is unaudited study code.

This page was drafted with Claude, which is made by Anthropic, one of the two labs mentioned above.

## Sources

- [Google: disclosing quantum vulnerabilities responsibly](https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/)
- [Khattar and others: attacks within block times](https://arxiv.org/abs/2612.13694)
- [Cost audit of 20 circuits](https://arxiv.org/abs/2612.44965)
- [Quantum Horizon forecast](https://arxiv.org/abs/2606.14484)
- [IonQ estimate](https://thequantuminsider.com/2026/09/08/ionq-estimates-20000-qubit-machine-could-break-bitcoin-secp256k1-26-days/)
- [NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [Unchained: the AI findings and what is unconfirmed](https://unchainedcrypto.com/anthropic-and-openais-encryption-finding-involves-elliptic-curves-new-york-times-reports/)
- [Ethereum post-quantum plan](https://pq.ethereum.org/plan/) and [FAQ](https://pq.ethereum.org/faq/)
- [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) and [BIP-361](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki)
- [Algorand roadmap](https://algorand.co/blog/algorand-post-quantum-cryptography-roadmap)
- [Aptos mainnet vote](https://coinmarketcap.com/academy/article/aptos-governance-post-quantum-signatures-mainnet)
- [Helius: Solana's plan](https://www.helius.dev/blog/solana-quantum-readiness)
