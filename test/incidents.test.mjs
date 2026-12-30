import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import { loadIncidents, parsePage, markdown, incidentPage, articlePage } from "../scripts/incidents.mjs";
const all = loadIncidents(fileURLToPath(new URL("../incidents", import.meta.url)));
test("every incident has sources, limits and full-length transaction links", () => {
  assert.ok(all.length >= 5);
  for (const i of all) {
    assert.match(i.body, /## Sources/, i.slug);
    assert.match(i.body, /## Not verified/, i.slug);
    const tx = [...i.body.matchAll(/etherscan\.io\/tx\/(\w+)/g)];
    assert.ok(tx.length, i.slug);
    for (const [, h] of tx) assert.match(h, /^0x[0-9a-f]{64}$/, i.slug);
    assert.doesNotMatch(incidentPage(i, ""), /\*\*|\]\(http|undefined/, i.slug);
  }
});
test("markdown escapes HTML and rejects non-https links", () => {
  assert.equal(markdown("<b>x</b>"), "<p>&lt;b&gt;x&lt;/b&gt;</p>");
  assert.doesNotMatch(markdown("[x](javascript:alert(1))"), /<a /);
});
test("quantum page renders cleanly, is dated and states its limits", () => {
  const q = parsePage("quantum.md", fs.readFileSync(new URL("../pages/quantum.md", import.meta.url), "utf8"));
  assert.ok(!Number.isNaN(Date.parse(q.meta.Updated)));
  assert.match(q.body, /## Not verified/);
  assert.match(q.body, /Reported, not confirmed/);
  assert.doesNotMatch(articlePage(q, "", { up: "./", url: "quantum.html", source: "x", description: "d" }), /\*\*|\]\(http|undefined/);
});
