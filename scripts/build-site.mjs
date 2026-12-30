// Build the GitHub Pages site into dist/: the in-browser audit page, its
// bundled analyzer (a Web Worker), and the example reports re-rendered from JSON.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { renderHtml } from "../src/report.mjs";
import { loadIncidents, parsePage, incidentRow, incidentPage, articlePage, writingRow } from "./incidents.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const out = path.join(root, "dist");
const reportsDir = path.join(root, "reports");
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(path.join(out, "assets"), { recursive: true });

const common = { bundle: true, minify: true, platform: "browser", target: "es2022", loader: { ".sol": "text" }, logLevel: "warning", legalComments: "linked" };
await build({ ...common, entryPoints: [path.join(root, "web/worker.mjs")], outfile: path.join(out, "assets/worker.js"), format: "iife" });
await build({ ...common, entryPoints: [path.join(root, "web/main.mjs")], outfile: path.join(out, "assets/main.js"), format: "esm" });

// example reports: keep their URLs (/<name>.html) stable, re-render with the current template
const esc = (x) => String(x ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const rows = [];
for (const f of fs.readdirSync(reportsDir).filter((f) => f.endsWith(".json"))) {
  const name = f.replace(/\.json$/, "");
  const r = JSON.parse(fs.readFileSync(path.join(reportsDir, f), "utf8"));
  fs.copyFileSync(path.join(reportsDir, f), path.join(out, f));
  if (fs.existsSync(path.join(reportsDir, name + ".md"))) fs.copyFileSync(path.join(reportsDir, name + ".md"), path.join(out, name + ".md"));
  fs.writeFileSync(path.join(out, name + ".html"), renderHtml(r));
  rows.push({ name, r });
}
rows.sort((a, b) => (a.r.target.kind === "local") - (b.r.target.kind === "local") || b.r.stats.loc - a.r.stats.loc);
const srcText = (t) => t.kind === "github" ? `${t.url.replace("https://github.com/", "")} @ ${t.commit.slice(0, 8)}` : t.kind === "verified" ? `verified ${t.address.slice(0, 10)}… on chain ${t.chainId}` : "local directory";
const exampleRows = rows.map(({ name, r }) => {
  const s = r.scores;
  const title = r.target.kind === "github" ? r.target.label : r.target.contractName || r.target.label;
  return `<a class="row" href="${esc(name)}.html">
  <b class="sc g${esc(s.grade)}">${s.overall}</b>
  <span class="nm"><strong>${esc(title)}</strong><small>${esc(srcText(r.target))} · ${r.stats.loc.toLocaleString()} lines · ${r.stats.contracts} contracts</small></span>
  <span class="sev"><i class="H">${s.counts.High}</i><i class="M">${s.counts.Medium}</i><i class="L">${s.counts.Low}</i></span>
</a>`;
}).join("\n");

const tpl = fs.readFileSync(path.join(root, "web/index.html"), "utf8");
const incidents = loadIncidents(path.join(root, "incidents"));
const writing = JSON.parse(fs.readFileSync(path.join(root, "incidents/writing.json"), "utf8")).sort((a, b) => b.date.localeCompare(a.date));
const css = tpl.match(/<style>([\s\S]*?)<\/style>/)[1];
const quantum = parsePage("quantum.md", fs.readFileSync(path.join(root, "pages/quantum.md"), "utf8"));
fs.writeFileSync(path.join(out, "quantum.html"), articlePage(quantum, css, { up: "./", url: "quantum.html", source: "pages/quantum.md", description: "What is confirmed, what is only reported and what is unknown, with each major chain's status and what a reviewer should check." }));
fs.mkdirSync(path.join(out, "hacks"));
for (const i of incidents) fs.writeFileSync(path.join(out, "hacks", i.slug + ".html"), incidentPage(i, css));
fs.writeFileSync(path.join(out, "index.html"), tpl.replace("<!--HACKCOUNT-->", String(incidents.length)).replace("<!--HACKS-->", () => incidents.map(incidentRow).join("\n")).replace("<!--WRITING-->", () => writing.map(writingRow).join("")).replace("<!--EXAMPLES-->", exampleRows).replace("<!--COUNT-->", String(rows.length)));
fs.copyFileSync(path.join(root, "LICENSE"), path.join(out, "LICENSE.txt"));
const kb = (f) => (fs.statSync(path.join(out, f)).size / 1024).toFixed(0) + " KB";
console.log(`dist: index.html, assets/main.js ${kb("assets/main.js")}, assets/worker.js ${kb("assets/worker.js")}, ${rows.length} reports, ${incidents.length} hack analyses`);
