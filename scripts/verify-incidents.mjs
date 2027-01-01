// Re-check the on-chain facts quoted in incidents/*.md. Read-only.
// Needs an archive node: RPC_URL=... npm run verify:incidents
const RPC = process.env.RPC_URL || "https://eth.drpc.org";
const pad = (a) => a.replace(/^0x/, "").toLowerCase().padStart(64, "0");
const hex = (n) => "0x" + n.toString(16);
async function rpc(method, params) {
  let last;
  for (let i = 0; i < 5; i++) {
    try {
      const r = await fetch(RPC, { method: "POST", signal: AbortSignal.timeout(12000), headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
      const j = await r.json();
      if (j.result != null) return j.result;
      last = JSON.stringify(j.error ?? j);
    } catch (e) { last = e.message; }
    await new Promise((f) => setTimeout(f, 600 * (i + 1)));
  }
  throw new Error(`${method}: ${last}`);
}
const call = (to, data, b) => rpc("eth_call", [{ to, data }, hex(b)]);
const units = (h, d) => (Number(BigInt(h)) / 10 ** d).toFixed(2);
const tokenBal = async (t, who, b, d) => units(await call(t, "0x70a08231" + pad(who), b), d);
const ethBal = async (a, b) => units(await rpc("eth_getBalance", [a, hex(b)]), 18);
const mined = async (h) => { const r = await rpc("eth_getTransactionReceipt", [h]); return `${Number(r.blockNumber)}:${Number(r.status)}`; };
const sent = async (h, token, to, d) => {
  const r = await rpc("eth_getTransactionReceipt", [h]);
  return units("0x" + r.logs.filter((l) => l.address === token && l.topics[0].startsWith("0xddf252ad") && l.topics[2].endsWith(to.slice(2))).reduce((s, l) => s + BigInt(l.data), 0n).toString(16), d);
};
const BIN = "0x28c6c06298d514db089934071355e5743bf21d60", SAFE = "0x1db92e2eebc8e0c075a02bea49a2935bcd2dfcf4";
const DAI = "0x6b175474e89094c44da98b954eedeac495271d0f", EULER = "0x27182842e098f60e3d576794a5bffb0777e025d3";
const RSETH = "0xa1290d69c65a6fe4df752f95823fae25cb99e5a7", KELP = "0x85d456b2dff1fd8245387c0bfb64dfb700e98ef3";
const REPLICA = "0x5d94309e5a0090b165fa4181519701637b6daeba";
const tx = {
  delegate: "0xad99264d5532ae0dd04b2004eebda05f25657e70dacb764f7ac8d4ccd051298b", sweep: "0x53bd38b816c23e74134786c29a8c18d792777998a3b9326047b583100e88e2f3", revoke: "0xafbf94c92a8d749988411669fa14d4f8866d9b4420b4ebd299f28e958dac7209",
};
const checks = [
  ["binance delegation mined", () => mined(tx.delegate), "26300753:1"],
  ["binance authorizations", async () => { const a = (await rpc("eth_getTransactionByHash", [tx.delegate])).authorizationList.map((x) => Number(x.nonce)); return `${a.length}:${Math.min(...a)}-${Math.max(...a)}`; }, "50:18914775-18914824"],
  ["binance nonce before", async () => String(Number(await rpc("eth_getTransactionCount", [BIN, hex(26300752)]))), "18914808"],
  ["binance code before", () => rpc("eth_getCode", [BIN, hex(26300752)]), "0x"],
  ["binance code after", () => rpc("eth_getCode", [BIN, hex(26300753)]), "0xef010063e842b054bd624a465454d533c33f573e9c6fae"],
  ["binance code cleared", () => rpc("eth_getCode", [BIN, hex(26301896)]), "0x"],
  ["binance revocation mined", () => mined(tx.revoke), "26301896:1"],
  ["binance USDT swept", () => sent(tx.sweep, "0xdac17f958d2ee523a2206206994597c13d831ec7", "0x5227f603c1ee34ce3c06efe6477003bdfccb2f8c", 6), "1615409498.97"],
  ["binance ETH before", () => ethBal(BIN, 26300752), "167445.44"],
  ["binance ETH before sweep", () => ethBal(BIN, 26300769), "167465.25"],
  ["binance ETH after sweep", () => ethBal(BIN, 26300770), "1.00"],
  ["binance USDT after sweep", () => tokenBal("0xdac17f958d2ee523a2206206994597c13d831ec7", BIN, 26300770, 6), "0.00"],
  ["binance matched authorization", async () => String((await rpc("eth_getTransactionByHash", [tx.delegate])).authorizationList.findIndex((x) => Number(x.nonce) === 18914809) + 1), "16"],
  ["binance second sweep", () => sweep("0x31c4c9fe287d54fb9d3b79980477a8c793a11f774b98d0a9a92de1dad888a91d"), "23:3917639.77"],
  ["binance third sweep", () => sweep("0x55ba4dabc41b468e580751373ad31acdee6f5ba398682df2c93e5a8340870556"), "14:200397771.82"],
  ["binance fourth sweep", () => sweep("0x4a4aed833556814c16fe176fc8abc70ce124eadc73da3bcdf42a67ef44f9ad6b"), "122:0.00"],
  ["bybit slot 0 before", async () => (await rpc("eth_getStorageAt", [SAFE, "0x0", hex(21895237)])).slice(-40), "34cfac646f301356faa8b21e94227e3583fe3f5f"],
  ["bybit slot 0 after", async () => (await rpc("eth_getStorageAt", [SAFE, "0x0", hex(21895238)])).slice(-40), "bdd077f651ebe7f7b3ce16fe5f2b025be2969516"],
  ["bybit ETH before", () => ethBal(SAFE, 21895250), "401346.77"],
  ["bybit ETH after", () => ethBal(SAFE, 21895251), "0.00"],
  ["kelp delivery mined", () => mined("0x1ae232da212c45f35c1525f851e4c41d529bf18af862d9ce9fd40bf709db4222"), "24908285:1"],
  ["kelp adapter before", () => tokenBal(RSETH, KELP, 24908284, 18), "116723.52"],
  ["kelp adapter after", () => tokenBal(RSETH, KELP, 24908285, 18), "223.52"],
  ["kelp second delivery reverted", () => mined("0x8509533aed1c9257242b44447daf4fc5d0c562972f366c98cea92dc531783e53"), "24908539:0"],
  ["euler DAI before", () => tokenBal(DAI, EULER, 16817995, 18), "8904507.35"],
  ["euler DAI after", () => tokenBal(DAI, EULER, 16817996, 18), "0.00"],
  ["nomad confirmAt(0)", async () => String(Number(await call(REPLICA, "0x71bfb7b8" + pad("0"), 15259100))), "1"],
  ["nomad WBTC released", () => sent("0xa5fe9d044e4f3e5aa5bc4c0709333cd2190cba0f4e7f16bcf73f49f83e4a5460", "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599", "0xa8c83b1b30291a3a1a118058b5445cc83041cd9d", 8), "100.00"],
];
// Distinct tokens sent from the Binance wallet, and the USDT among them.
async function sweep(h) {
  const out = (await rpc("eth_getTransactionReceipt", [h])).logs.filter((l) => l.topics[0].startsWith("0xddf252ad") && l.topics[1]?.endsWith(BIN.slice(2)));
  const usdt = out.filter((l) => l.address === "0xdac17f958d2ee523a2206206994597c13d831ec7").reduce((s, l) => s + BigInt(l.data), 0n);
  return `${new Set(out.map((l) => l.address)).size}:${units("0x" + usdt.toString(16), 6)}`;
}
let bad = 0;
const queue = [...checks];
await Promise.all(Array.from({ length: 4 }, async () => {
  for (let c; (c = queue.shift()); ) {
    const [name, fn, want] = c;
    let got; try { got = await fn(); } catch (e) { got = "error: " + e.message; }
    if (got !== want) bad++;
    console.log(`${got === want ? "ok  " : "FAIL"} ${name}: ${got}${got === want ? "" : ` (expected ${want})`}`);
  }
}));
console.log(`${checks.length - bad}/${checks.length} facts confirmed`);
process.exit(bad ? 1 : 0);
