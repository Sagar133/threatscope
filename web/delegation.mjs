// EIP-7702 delegation check: read an account's code on each network and say who it delegates to.
// Read-only. Nothing here signs, connects a wallet or handles a key.
export const ZERO = "0x0000000000000000000000000000000000000000";
const net = (id, name, pub, drpc, explorer) => ({ id, name, rpc: [`https://${pub}-rpc.publicnode.com`, `https://${drpc}.drpc.org`], explorer: `https://${explorer}` });
export const NETWORKS = [
  net(1, "Ethereum", "ethereum", "eth", "etherscan.io"),
  net(8453, "Base", "base", "base", "basescan.org"),
  net(42161, "Arbitrum One", "arbitrum-one", "arbitrum", "arbiscan.io"),
  net(10, "OP Mainnet", "optimism", "optimism", "optimistic.etherscan.io"),
  net(56, "BNB Chain", "bsc", "bsc", "bscscan.com"),
  net(137, "Polygon", "polygon-bor", "polygon", "polygonscan.com"),
  net(130, "Unichain", "unichain", "unichain", "uniscan.xyz"),
  net(100, "Gnosis", "gnosis", "gnosis", "gnosisscan.io"),
  net(59144, "Linea", "linea", "linea", "lineascan.build"),
  net(534352, "Scroll", "scroll", "scroll", "scrollscan.com"),
  net(80094, "Berachain", "berachain", "berachain", "berascan.com"),
  net(11155111, "Sepolia (testnet)", "ethereum-sepolia", "sepolia", "sepolia.etherscan.io"),
];

/** The first address in the text (plain or inside an explorer link), or null. A transaction hash is not an address. */
export function findAddress(text) {
  const m = String(text).match(/(?<![0-9a-z])0x[0-9a-f]{40}(?![0-9a-z])/i);
  return m ? m[0] : null;
}

/** What an account's code means: "none", "delegated" (with the target) or "contract". */
export function readCode(code) {
  if (typeof code !== "string" || !/^0x([0-9a-f]{2})*$/i.test(code)) throw new Error("unexpected answer from the node");
  if (code === "0x") return { kind: "none" };
  const m = code.match(/^0xef0100([0-9a-f]{40})$/i);
  return m ? { kind: "delegated", target: "0x" + m[1].toLowerCase() } : { kind: "contract" };
}

/** Check one network, trying the second node if the first fails. A failure is reported, never read as "none". */
export async function checkNetwork(n, address, fetchFn = fetch) {
  let why;
  for (const url of n.rpc) {
    try {
      const body = [["eth_chainId", []], ["eth_getCode", [address, "latest"]], ["eth_getTransactionCount", [address, "latest"]]].map(([method, params], id) => ({ jsonrpc: "2.0", id, method, params }));
      const res = await fetchFn(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(9000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const list = await res.json();
      const get = (id) => { const r = Array.isArray(list) && list.find((x) => x.id === id); if (!r || typeof r.result !== "string") throw new Error("the node returned an error"); return r.result; };
      if (Number(get(0)) !== n.id) throw new Error("the node is on another network");
      return { net: n, ...readCode(get(1)), nonce: Number(get(2)) };
    } catch (e) { why = e.name === "TimeoutError" ? "no answer in time" : e.message; }
  }
  return { net: n, kind: "error", why };
}

/** Foundry commands for the type-4 transaction that clears a delegation. `cast` asks for the key itself. */
export function revokeCommands(n, address, nonce) {
  if (!/^0x[0-9a-f]{40}$/i.test(address) || !Number.isSafeInteger(nonce)) throw new Error("bad input");
  const rpc = n.rpc[0];
  return {
    self: `cast send ${address} --auth ${ZERO} --from ${address} --rpc-url ${rpc} --interactive`,
    sign: `cast wallet sign-auth ${ZERO} --chain ${n.id} --nonce ${nonce} --rpc-url ${rpc} --interactive`,
    send: `cast send ${address} --auth SIGNED_AUTHORIZATION --rpc-url ${rpc} --interactive`,
    verify: `cast code ${address} --rpc-url ${rpc}`,
  };
}
