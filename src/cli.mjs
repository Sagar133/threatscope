#!/usr/bin/env node
// threatscope: threat model + call-flow + risk score for Solidity code.
//
//   node src/cli.mjs <github-url | explorer-url | [chainId:]0xaddress | local-dir> [options]
//
// Options:
//   --out <dir>       output directory (default ./reports)
//   --chain <id>      chain id for bare addresses (default 1)
//   --name <slug>     report file name
//   --label <text>    display name (useful for local directories)
//   --ai              add a Claude triage pass (needs Anthropic credentials)
//   --json            also print the JSON summary to stdout

import fs from "node:fs";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { classifyTarget, acquire, listSol } from "./fetch.mjs";
import { loadProject } from "./model.mjs";
import { analyze } from "./analyze.mjs";
import { buildThreatModel, score } from "./threat.mjs";
import { renderHtml, renderMarkdown, buildGraphs } from "./report.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const projectDir = path.resolve(here, "..");

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const k = a.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--") && ["out", "chain", "name", "focus", "label"].includes(k)) {
        args[k] = next;
        i++;
      } else args[k] = true;
    } else args._.push(a);
  }
  return args;
}

export async function run(input, opts = {}) {
  const t0 = Date.now();
  const target = classifyTarget(input, opts.chain);
  const cacheDir = path.join(projectDir, ".cache");
  const src = await acquire(target, cacheDir);
  if (!src.files.length) throw new Error(`No Solidity files found for ${input}`);

  // dependencies (only parsed on demand to resolve inheritance / libraries)
  let depFiles = [];
  if (target.kind === "github") depFiles = collectDeps(src.root);
  const depMarker = (f) => /\/(@openzeppelin|@uniswap|@chainlink|solmate|solady|forge-std|node_modules|lib)\//.test(f);
  const isDep = target.kind === "verified" ? depMarker : () => false;

  const model = loadProject(src.files, src.root, depFiles, isDep);
  const analysis = analyze(model, opts);
  const threat = buildThreatModel(model, analysis, src);
  const scores = score(analysis, threat, model.loc);
  const graphs = buildGraphs(model, analysis, src);
  let ai = null;
  if (opts.ai) {
    const { aiTriage } = await import("./ai.mjs");
    ai = await aiTriage({ model, analysis, threat, scores, src });
  }
  const report = {
    tool: { name: "threatscope", version: "0.1.0" },
    generatedAt: new Date().toISOString(),
    target: { input, label: src.label, ...src.meta },
    stats: {
      files: model.files.length,
      depFilesResolved: model.depFiles.length,
      loc: model.loc,
      contracts: analysis.results.length,
      leafContracts: analysis.results.filter((r) => r.leaf && !r.isLibrary).length,
      libraries: analysis.results.filter((r) => r.isLibrary).length,
      entryPoints: analysis.results.filter((r) => r.leaf).reduce((n, r) => n + r.entries.filter((e) => !e.isView).length, 0),
      parseErrors: model.errors,
      unresolvedBases: analysis.missingBases,
      seconds: (Date.now() - t0) / 1000,
    },
    scores,
    threat,
    findings: analysis.findings.map(stripFinding),
    graphs,
    ai,
  };
  return report;
}

function collectDeps(root) {
  const out = [];
  for (const d of ["lib", "node_modules/@openzeppelin", "node_modules/@uniswap", "dependencies"]) {
    const p = path.join(root, d);
    if (fs.existsSync(p)) out.push(...listSol(p));
  }
  // a shallow clone has empty submodule dirs: fetch them (depth 1, non-recursive) once
  if (!out.length && fs.existsSync(path.join(root, ".gitmodules"))) {
    try {
      execFileSync("git", ["-C", root, "submodule", "update", "--init", "--depth", "1"], { stdio: "ignore", timeout: 240000, env: { ...process.env, GIT_TERMINAL_PROMPT: "0" } });
      return collectDepsNoFetch(root);
    } catch {
      return out;
    }
  }
  return out;
}
function collectDepsNoFetch(root) {
  const out = [];
  for (const d of ["lib", "dependencies"]) {
    const p = path.join(root, d);
    if (fs.existsSync(p)) out.push(...listSol(p));
  }
  return out;
}

function stripFinding(f) {
  const { originId, ...rest } = f;
  return rest;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = parseArgs(process.argv.slice(2));
  if (!args._.length) {
    console.error("usage: threatscope <github-url | explorer-url | [chainId:]0xaddr | dir> [--out dir] [--chain id] [--name slug] [--ai]");
    process.exit(2);
  }
  const outDir = path.resolve(args.out || path.join(projectDir, "reports"));
  fs.mkdirSync(outDir, { recursive: true });
  for (const input of args._) {
    try {
      const report = await run(input, { chain: args.chain, ai: !!args.ai });
      if (args.label) report.target.label = args.label;
      const slug = args.name || report.target.label.replace(/[^\w.-]+/g, "_").replace(/_+/g, "_").slice(0, 80);
      fs.writeFileSync(path.join(outDir, `${slug}.json`), JSON.stringify(report, null, 2));
      fs.writeFileSync(path.join(outDir, `${slug}.md`), renderMarkdown(report));
      fs.writeFileSync(path.join(outDir, `${slug}.html`), renderHtml(report));
      const s = report.scores;
      console.log(`${report.target.label}: score ${s.overall}/100 (${s.grade})  findings H${s.counts.High} M${s.counts.Medium} L${s.counts.Low} I${s.counts.Info}  ${report.stats.files} files, ${report.stats.loc} LOC, ${report.stats.seconds}s  -> ${path.join(outDir, slug)}.html`);
      if (args.json) console.log(JSON.stringify({ scores: report.scores, findings: report.findings.length }, null, 2));
    } catch (e) {
      console.error(`${input}: ${e.stack || e}`);
      process.exitCode = 1;
    }
  }
}
