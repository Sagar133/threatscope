# threatscope

**Read it: https://sagar133.github.io/threatscope/**

How the biggest blockchain hacks worked, traced through their transactions, plus a first-pass
security scanner for Solidity.

## Hack analyses

| Hack | Reported loss | What broke |
|---|---|---|
| [Binance, October 2026](incidents/binance-2026.md) | about $6.34B | A signer authorized an EIP-7702 delegation |
| [KelpDAO, April 2026](incidents/kelpdao-2026.md) | about $292M | One bridge verifier, one false message |
| [Bybit, February 2025](incidents/bybit-2025.md) | about $1.5B | A blind-signed delegatecall replaced the wallet's code |
| [Euler, March 2023](incidents/euler-2023.md) | about $197M, recovered | A function skipped the solvency check |
| [Nomad, August 2022](incidents/nomad-2022.md) | about $190M | Zero was accepted as a proven root |

Each one lists the transactions, the chain state before and after, the rule that broke, what to check
in a review, and what I did not verify. Re-check the on-chain figures against an archive node:

```bash
RPC_URL=https://your-archive-node npm run verify:incidents
```

The analyses were researched and drafted with AI assistance. To add one, copy the structure of a file
in `incidents/`; to add a post, edit `incidents/writing.json`. There is no exploit code here.

## Quantum threat

[What is happening with the quantum threat to blockchains](pages/quantum.md): what is confirmed, what is
only reported, where each chain stands and what a reviewer should check. Updated 30 December 2026.

## EIP-7702 check

[Paste a wallet address](https://sagar133.github.io/threatscope/#delegation) to see whether it delegates its code to a contract,
on 12 networks. For each delegation it shows the type-4 transaction that removes it, as a Foundry command to run in your own
terminal. The page never connects to a wallet or asks for a key or signature.

## The scanner

**[Try it in your browser](https://sagar133.github.io/threatscope/#audit)** — paste a contract, a GitHub URL
or a verified contract address and get the report in seconds. Pasted code is analyzed in the
browser and never uploaded.

> **A first check, not an audit.** threatscope is a free, open-source static analyzer
> ([MIT license](LICENSE)). Use it to find leads early, then have the code reviewed by people. It
> does not replace a manual review or a professional audit.

Point it at a public GitHub repo or a verified contract address. It pulls the Solidity, builds an
inheritance-aware model of every contract, and writes a report with:

- **What's at risk**: assets (ETH, tokens in custody, the token ledger, roles, the upgrade pointer,
  governance state, configuration) and which entry points can touch each one, split by who is
  allowed to call them.
- **Threat model**: actors, trust boundaries (every external call site by kind) and STRIDE threats,
  each with the mitigations the tool could see in the code and a residual rating.
- **Function flow**: an interactive call graph per contract, from entry points through internal
  functions, `super` chains, libraries and unimplemented virtual hooks to the external calls they
  end in. Click a node to see its gate, its state writes and the paths through it.
- **Findings** with severity, confidence, the entry points that reach them and the gate on each,
  plus a **0–100 score** with per-category breakdown.

Output is one self-contained HTML page per target, plus Markdown and JSON.

```bash
npm install
node src/cli.mjs https://github.com/OpenZeppelin/openzeppelin-contracts/tree/master/contracts
node src/cli.mjs https://etherscan.io/address/0xC18360217D8F7Ab5e7c516566761Ea12Ce7F9D72
node src/cli.mjs 1:0x323A76393544d5ecca80cd6ef2A560C6a395b7E3 --name ens-governor
node src/cli.mjs ./contracts --label "My protocol"
```

Targets: `github.com/<owner>/<repo>[/tree/<ref>/<path>]`, `/blob/` URLs for a single file, explorer
URLs (Etherscan family), `[chainId:]0xaddress`, or a local directory. Verified sources come from
Sourcify, or from Etherscan v2 when `ETHERSCAN_API_KEY` is set. Proxies are followed to their
implementation. Fetched code is parsed only, never compiled or run.

### In the browser

The [web page](https://sagar133.github.io/threatscope/) runs the same engine in a Web Worker, with
three inputs:

- **Paste code** or upload `.sol` files. Imports from `@openzeppelin/contracts` (v5.7.0, falling
  back to v4.9.6 for older paths), `@openzeppelin/contracts-upgradeable`, Solady and Solmate are
  fetched from GitHub so inherited gates resolve. Other imports are listed as missing.
- **GitHub repository**: a repo, folder or file URL, read through the GitHub API (up to 600 files;
  anonymous visitors get 60 API requests an hour, and a scan uses three).
- **Verified contract**: an address, `chainId:0x…` or explorer link, from Sourcify, following proxies.

`npm run build` writes the site to `dist/` (esbuild bundle plus the example reports); GitHub Actions
publishes it on every push to `main`.

## Results

Run on 2026-12-16. **Browse the reports: https://sagar133.github.io/threatscope/#examples** (source in [`reports/`](reports/)).

| Target | Commit / source | LOC | Score | H / M / L | Medium+ residual threats |
|---|---|---|---|---|---|
| OpenZeppelin/openzeppelin-contracts `contracts/` | `a322d873` | 44,540 | 92 A | 0 / 1 / 33 | reentrant callbacks, ERC-2771 spoofing, signature replay, governance capture, pauser freeze |
| OpenZeppelin/openzeppelin-community-contracts `contracts/` | `c8af6e6e` | 5,522 | 97 A | 0 / 0 / 2 | none |
| OpenZeppelin/uniswap-hooks `src/` | `b5f10574` | 5,062 | 99 A | 0 / 0 / 2 | none |
| ENS token (verified, mainnet) | Sourcify | 183 | 95 A | 0 / 0 / 0 | none |
| ENS governor (verified, mainnet) | Sourcify | 104 | 99 A | 0 / 0 / 0 | governance capture |
| MiniSettler (my [0x settlement study](https://github.com/Sagar133/0x)) | local | 629 | 95 A | 0 / 2 / 2 | confused deputy via `BASIC` |
| Planted-bug fixtures | `test/fixtures/vulnerable` | 185 | 25 F | 5 / 11 / 6 | six threats |

What the OpenZeppelin runs surfaced, after triage:

- **ERC20FlashMint.flashLoan** (Medium): the ERC-3156 receiver callback runs before allowance is
  spent and the loan is burned. This is the standard's design and the burn is checked, but it is
  the one place in the library where a hostile callee gets control mid-update.
- **ERC4626 / ERC20Wrapper deposits** (Low): `SafeERC20.safeTransferFrom` runs before `_mint`. The
  library documents this ordering (reentrant ERC-777-style tokens are the risk).
- **Governor / TimelockController execution** (Low, gate `pre-authorized`): arbitrary calls with
  writes after them, reachable only after a vote or a scheduled operation. The tool reports them as
  intended behaviour rather than as open arbitrary calls.
- **ERC7540 async vault** (Low): deposit/mint paths with external calls before writes. The
  `unbounded-loop` leads in `ERC7540EpochDeposit/Redeem` are **false positives**: the loop runs over
  a per-owner queue capped by `_depositRequestQueueLimit` (32), which the detector cannot see.
- In uniswap-hooks, every hook callback is classified as **trusted protocol caller** (PoolManager),
  not as an admin power, so it does not count towards centralization.

On the planted-bug fixtures all 18 bug classes are found at the expected severity, and the safe
twins of the same contracts have no High or Medium finding (`npm test`).

## How it works

```
fetch ──▶ parse ──▶ model ──▶ linearize & resolve ──▶ flatten entry points ──▶ gates ──▶ detectors ──▶ threat model ──▶ score ──▶ report
```

1. **Fetch** (`src/fetch.mjs`): shallow `git clone` (submodules fetched on demand for
   dependencies), or Sourcify / Etherscan source sets. Tests, mocks and scripts are excluded.
2. **Model** (`src/parse.mjs`): `@solidity-parser/parser` in tolerant mode, so repos need not
   compile. Each function body becomes an ordered list of ops: internal/super/library/external/
   low-level calls, state writes (including through `storage` pointers and ERC-7201 namespaced
   structs), checks, emits, loops, assembly. Dependency files are parsed only when an in-scope
   contract names something they define.
3. **Resolve** (`src/analyze.mjs`): C3 linearization in Solidity's right-to-left order, virtual
   dispatch to the most-derived implementation, `super` chains, `using for` (including
   `using … global`), free functions, and modifiers.
4. **Flatten**: each public/external entry point is expanded into the full sequence of operations
   it performs, in order, through every internal call.
5. **Gate**: who can reach the entry point, inferred from modifiers (checked against the
   modifier's body, so `onlyValidPools` is not mistaken for auth), `msg.sender` comparisons, auth
   helpers (`_checkOwner`, `_checkRole`, `canCall`…), signatures, Merkle proofs, proposal/schedule
   state, and unimplemented hooks such as `_authorizeUpgrade`. Levels: `permissionless`,
   `caller-scoped`, `asset-owner`, `signature`, `pre-authorized`, `trusted-caller`, `deferred`,
   `init-only`, `privileged`.
6. **Detect**: severity depends on the gate of the entry points that reach the code, so the same
   low-level call is High when anyone can reach it and Info behind a timelock.

| Detector | Looks for |
|---|---|
| `reentrancy-cei` | state write after an external call on a path with no reentrancy guard |
| `arbitrary-call` / `delegatecall` | call or delegatecall to a parameter-derived target (confused deputy) |
| `unchecked-lowlevel`, `unsafe-erc20` | ignored return values (ERC721/1155 `transferFrom` excluded by type) |
| `unprotected-initializer`, `implementation-initializable`, `open-upgrade` | initialization and UUPS upgrade authorization |
| `tx-origin`, `selfdestruct`, `weak-randomness`, `raw-ecrecover` | classic primitives |
| `signature-replay` | signature checks with no nonce, deadline or used-hash set on the path |
| `msgvalue-loop`, `unbounded-loop`, `stale-oracle`, `divide-before-multiply`, `timestamp` | logic and DoS |
| `locked-ether`, `missing-event`, `missing-zero-check`, `centralization`, `inline-assembly`, `floating-pragma` | operational hygiene |

**Score**: 100 minus per-category penalties. Each finding costs its severity weight (High 12,
Medium 5, Low 1.5, Info 0) times confidence (1 / 0.7 / 0.4). Medium and Low penalties are divided
by √(LOC/3000) so large libraries are not penalised for size; Highs always count in full. Each
category has a cap, so one noisy detector cannot sink a codebase. Centralization averages
privileged power per contract and is reduced when a timelock is in scope.

## AI triage (optional)

`--ai` sends the non-Info findings, the code of the functions they point at and the threat summary
to Claude (`claude-opus-5-5`, structured output) for a verdict on each finding (true positive,
false positive, by design, needs context), an adjusted severity, up to five additional threats the
heuristics cannot see, and an executive summary. Results appear next to each finding in the report.
The static score is not changed, so runs stay reproducible. It needs Anthropic credentials
(`ant auth login`, or `ANTHROPIC_API_KEY`) and costs API usage per run; it has not been run for
the reports in this folder.

## Limitations

- Path-insensitive: branches are not distinguished, so a check on one branch counts for all.
- No data-flow beyond "this target/argument comes from a parameter of the same function".
- Gates are inferred heuristically; unknown custom auth schemes can read as `permissionless`.
- Findings are leads for a reviewer, not verified vulnerabilities.

## Layout

```
src/cli.mjs       command-line entry point
src/fetch.mjs     GitHub / Sourcify / Etherscan acquisition (Node)
src/parse.mjs     parsing and per-function op lists (no filesystem: Node and browser)
src/model.mjs     reads files from disk into parse.mjs
src/pipeline.mjs  model -> analysis -> threat model -> score -> report object
src/analyze.mjs   linearization, resolution, flattening, gates, detectors
src/threat.mjs    features, assets, actors, boundaries, STRIDE, scoring
src/report.mjs    call graphs, Markdown, HTML
src/ai.mjs        optional Claude triage
src/index.mjs     reports/index.html
web/              browser page, Web Worker, browser-side GitHub / Sourcify / import fetching
scripts/          site build (dist/), incident pages and the on-chain fact checker
pages/            the quantum threat page
incidents/        hack analyses and the list of posts
test/             planted-bug fixtures, safe twins, node:test suite
```

`npm test` runs the fixture suite. `npm run demo` regenerates every report in `reports/`.
`npm run build` builds the web page into `dist/`.

## License

[MIT](LICENSE). Provided as is, without warranty; results are a first check, not a security audit.
