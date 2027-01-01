import { test } from "node:test";
import assert from "node:assert/strict";
import { NETWORKS, checkNetwork, findAddress, readCode, revokeCommands } from "../web/delegation.mjs";
const A = "0x28c6c06298d514db089934071355e5743bf21d60", T = "63e842b054bd624a465454d533c33f573e9c6fae";
const reply = (chain, code, nonce = "0x5") => ({ ok: true, json: async () => [{ id: 2, result: nonce }, { id: 0, result: chain }, { id: 1, result: code }] });

test("reads delegation, contract and empty code", () => {
  assert.deepEqual(readCode("0xef0100" + T), { kind: "delegated", target: "0x" + T });
  assert.equal(readCode("0x").kind, "none");
  assert.equal(readCode("0x6080").kind, "contract");
  assert.equal(readCode("0xef0100" + T + "00").kind, "contract");
  assert.throws(() => readCode(null));
  assert.throws(() => readCode("error"));
});
test("finds an address in a link, and rejects transaction hashes and short input", () => {
  assert.equal(findAddress(`https://etherscan.io/address/${A}#code`), A);
  assert.equal(findAddress("0x" + "ab".repeat(32)), null);
  assert.equal(findAddress("0x1234"), null);
});
test("uses the second node when the first fails or is on another network", async () => {
  const seen = [];
  const r = await checkNetwork(NETWORKS[0], A, async (u) => { seen.push(u); return seen.length === 1 ? reply("0x2105", "0x") : reply("0x1", "0xef0100" + T); });
  assert.equal(seen.length, 2);
  assert.equal(r.kind, "delegated");
  assert.equal(r.nonce, 5);
});
test("a failed check is never reported as no delegation", async () => {
  for (const f of [async () => { throw new Error("down"); }, async () => ({ ok: false, status: 429 }), async () => ({ ok: true, json: async () => ({ error: {} }) }), async () => ({ ok: true, json: async () => [{ id: 0, result: "0x1" }, { id: 1, error: {} }] })])
    assert.equal((await checkNetwork(NETWORKS[0], A, f)).kind, "error");
});
test("commands never contain a key and reject anything that is not an address", () => {
  const c = revokeCommands(NETWORKS[1], A, 7);
  assert.match(c.self, /--auth 0x0{40} /);
  assert.match(c.sign, /--chain 8453 --nonce 7 /);
  for (const v of Object.values(c)) assert.doesNotMatch(v, /private-key|[;$`|&]/);
  assert.throws(() => revokeCommands(NETWORKS[1], A + "; rm", 7));
  assert.throws(() => revokeCommands(NETWORKS[1], A, NaN));
});
