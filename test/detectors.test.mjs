// Ground-truth checks: every planted bug is found, and the safe twin stays clean.
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { listSol } from "../src/fetch.mjs";
import { loadProject } from "../src/model.mjs";
import { analyze } from "../src/analyze.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const run = (dir) => {
  const root = path.join(here, "fixtures", dir);
  return analyze(loadProject(listSol(root), root));
};

const vuln = run("vulnerable");
const has = (detector, contract, minSeverity) => {
  const order = ["High", "Medium", "Low", "Info"];
  return vuln.findings.some((f) => f.detector === detector && (f.contract === contract || f.contexts.includes(contract)) && (!minSeverity || order.indexOf(f.severity) <= order.indexOf(minSeverity)));
};

const expected = [
  ["reentrancy-cei", "ReentrantBank", "Medium"],
  ["unprotected-initializer", "OpenInit", "High"],
  ["arbitrary-call", "Executor", "High"],
  ["unchecked-lowlevel", "Executor", "Medium"],
  ["delegatecall", "DelegateRunner", "High"],
  ["tx-origin", "OriginWallet", "Medium"],
  ["open-upgrade", "OpenUpgrade", "High"],
  ["signature-replay", "Airdrop", "Medium"],
  ["raw-ecrecover", "Airdrop", "Low"],
  ["stale-oracle", "PricedMinter", "Medium"],
  ["msgvalue-loop", "BatchBuyer", "High"],
  ["unsafe-erc20", "Payout", "Medium"],
  ["locked-ether", "Piggy", "Medium"],
  ["unbounded-loop", "Registry", "Low"],
  ["missing-event", "Treasury", "Low"],
  ["missing-zero-check", "Treasury", "Low"],
  ["weak-randomness", "Lottery", "Medium"],
  ["selfdestruct", "Lottery", "Medium"],
];

for (const [detector, contract, sev] of expected) {
  test(`${detector} fires on ${contract} at ${sev} or worse`, () => {
    assert.ok(has(detector, contract, sev), `missing ${detector} on ${contract}; got ${vuln.findings.filter((f) => f.contract === contract).map((f) => `${f.detector}/${f.severity}`).join(", ")}`);
  });
}

test("gates are classified", () => {
  const gate = (c, fn) => vuln.results.find((r) => r.contract.name === c).entries.find((e) => e.decl.name === fn).gate.level;
  assert.equal(gate("Treasury", "setTreasury"), "privileged");
  assert.equal(gate("Executor", "exec"), "permissionless");
  assert.equal(gate("ReentrantBank", "withdraw"), "caller-scoped");
  assert.equal(gate("Airdrop", "claim"), "signature");
});

test("safe twins have no High or Medium findings", () => {
  const safe = run("safe");
  const bad = safe.findings.filter((f) => f.severity === "High" || f.severity === "Medium");
  assert.deepEqual(bad.map((f) => `${f.detector}@${f.location}`), []);
});
