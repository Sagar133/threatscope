# Bybit, February 2025: a transfer that rewrote the wallet

- Date: 21 February 2025
- Loss: about $1.5B (FBI)
- Class: Blind signing, delegatecall, storage collision
- Chain: Ethereum

## Summary

Bybit's signers approved what looked like a routine transfer from a Safe multisig. They had signed a `delegatecall` to a contract whose `transfer` function wrote to storage slot 0. In a Safe proxy, slot 0 holds the implementation address. One transaction replaced the wallet's code; the next ones emptied it.

## What the chain shows

| Block | Evidence | What happened |
|---|---|---|
| 21895237 | slot 0 = `0x34cfac646f301356faa8b21e94227e3583fe3f5f` | The Safe's normal implementation |
| 21895238 | [0x46deef0f…](https://etherscan.io/tx/0x46deef0f52e3a983b67abf4714448a41dd7ffd6d32d32da69d62081c68ad7882) | `execTransaction` with `operation = 1` (delegatecall). Slot 0 becomes `0xbdd077f651ebe7f7b3ce16fe5f2b025be2969516` |
| 21895250 | 401,346.77 ETH | Balance just before the ETH left |
| 21895251 | [0xb61413c4…](https://etherscan.io/tx/0xb61413c495fdad6114a7aa863a00b2e3c28945979a10885b12b30316ea9f072c) | The new implementation sends the ETH to `0x47666fab8bd0ac7003bce3f5c3585383f09486e2`. Balance: 0 |

## Reading the calldata

Three fields in the first transaction give it away:

- `to` is `0x96221423681a6d52e184d440a8efcebb105c7242`, not a token.
- `operation` is 1. A plain token transfer is a call, which is 0.
- The inner data starts with `0xa9059cbb`, the ERC-20 `transfer` selector. Its amount is 0 and its recipient is the new implementation.

The selector made the data look familiar. Under delegatecall, though, the code runs against the Safe's own storage, so writing "the recipient" to slot 0 replaced the implementation.

## Root cause

The Safe contracts did what they were told. NCC Group's analysis shows that JavaScript injected into the Safe web interface swapped the transaction before signing, then put the original back on screen. The multisig had several signers but only one source of truth, and that source was compromised.

## What I would check in a review

1. Can the wallet delegatecall any address, or is there a guard with an allowlist?
2. Do signers compare the Safe transaction hash on a second device, using separate software?
3. Does monitoring simulate the queued transaction and flag any change to slot 0?
4. In any proxy: which code paths can delegatecall, and what can that code write?

## Not verified

The interface compromise is NCC Group's finding and the attribution is the FBI's. I checked the on-chain part only, and only the ETH, not the staked-ETH tokens taken alongside it.

## Sources

- [NCC Group: in-depth technical analysis](https://www.nccgroup.com/research-blog/in-depth-technical-analysis-of-the-bybit-hack/)
- [FBI public service announcement](https://www.ic3.gov/PSA/2025/PSA250226)
