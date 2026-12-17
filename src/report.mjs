// Report rendering: function-flow graphs (data), Markdown and a self-contained HTML page.

const MAX_GRAPH_CONTRACTS = 60;
const MAX_NODES = 90;

export function buildGraphs(model, analysis, src) {
  const { fnId } = analysis;
  const findingsByOrigin = new Map();
  for (const f of analysis.findings) {
    if (!f.originId) continue;
    (findingsByOrigin.get(f.originId) || findingsByOrigin.set(f.originId, []).get(f.originId)).push({ id: f.id, severity: f.severity });
  }
  const candidates = analysis.results
    .filter((r) => r.leaf && !r.isLibrary && r.entries.some((e) => !e.isView))
    .sort((a, b) => score(b) - score(a))
    .slice(0, MAX_GRAPH_CONTRACTS);
  function score(r) {
    const fs = r.entries.reduce((n, e) => n + (findingsByOrigin.get(fnId(e.fn))?.length || 0), 0);
    return (r.concrete ? 1000 : 0) + fs * 10 + r.entries.length;
  }

  const graphs = [];
  for (const r of candidates) {
    const nodes = new Map();
    const edges = [];
    const edgeKeys = new Set();
    const addNode = (id, data) => {
      if (!nodes.has(id)) {
        if (nodes.size >= MAX_NODES) return false;
        nodes.set(id, { id, ...data });
      }
      return true;
    };
    const addEdge = (from, to, kind) => {
      const k = `${from}>${to}`;
      if (edgeKeys.has(k) || from === to) return;
      edgeKeys.add(k);
      edges.push({ from, to, kind });
    };
    const describe = (fn) => {
      const writes = [...new Set(fn.ops.filter((o) => o.k === "write" && (r.stateSet.has(o.root) || fn.storagePtrs.has(o.root) || o.root === "<assembly sstore>")).map((o) => o.root))];
      const ext = fn.ops.filter((o) => o.k === "call" && (o.kind === "lowlevel" || (o.kind === "external" && !o.maybeLibrary))).length;
      return {
        label: `${fn.contract === r.contract.name ? "" : fn.contract + "."}${fn.name}`,
        contract: fn.contract,
        file: fn.file,
        line: fn.line,
        visibility: fn.visibility,
        mutability: fn.mutability,
        modifiers: (fn.modifiers || []).map((m) => m.name),
        writes: writes.slice(0, 8),
        emits: [...new Set(fn.ops.filter((o) => o.k === "emit").map((o) => o.name))].slice(0, 6),
        assembly: !!fn.flags.assembly,
        implemented: fn.implemented,
        external: ext,
        findings: findingsByOrigin.get(fnId(fn)) || [],
      };
    };
    const queue = [];
    for (const e of r.entries.filter((x) => !x.isView)) {
      const id = fnId(e.fn);
      if (!addNode(id, { kind: "entry", gate: e.gate.level, roles: e.gate.roles, evidence: e.gate.evidence, payable: e.payable, guard: e.gate.reentrancyGuard, ...describe(e.fn), label: e.decl.name })) break;
      queue.push({ fn: e.fn, depth: 0 });
    }
    const visited = new Set();
    while (queue.length) {
      const { fn, depth } = queue.shift();
      const id = fnId(fn);
      if (visited.has(id) || depth > 6) continue;
      visited.add(id);
      const mods = (fn.modifiers || []).map((m) => findModifier(model, r.lin, m.name)).filter(Boolean);
      for (const holder of [...mods, fn]) {
        for (const op of holder.ops) {
          if (op.k !== "call") continue;
          if (op.kind === "lowlevel" || (op.kind === "external")) {
            const lib = resolveLibrary(model, r, op, holder);
            if (lib) {
              const lid = fnId(lib);
              if (addNode(lid, { kind: "library", ...describe(lib) })) {
                addEdge(id, lid, "library");
                queue.push({ fn: lib, depth: depth + 1 });
              }
              continue;
            }
            const sinkKind = op.kind === "lowlevel" ? (op.lowlevel === "delegatecall" ? "delegatecall" : op.lowlevel === "staticcall" ? "staticcall" : "call") : /^(onERC|onFlash|tokensReceived|isValidSignature)/.test(op.member) ? "hook" : /^(transfer|transferFrom|safeTransfer|safeTransferFrom|approve|forceApprove|mint|burn)$/.test(op.member) ? "token" : "external";
            if (sinkKind === "staticcall") continue;
            const tgt = (op.target || "?").replace(/\s+/g, " ").slice(0, 28);
            const sid = `sink:${sinkKind}:${tgt}.${op.member || op.lowlevel}`;
            if (addNode(sid, { kind: "sink", sink: sinkKind, label: `${tgt}.${op.member || op.lowlevel}()`, value: !!op.value, fromParam: !!op.targetFromParam, file: holder.file, line: op.line, findings: [] })) addEdge(id, sid, sinkKind);
            continue;
          }
          const res = resolveInternal(model, r, op, holder, analysis);
          if (!res) continue;
          const cid = fnId(res);
          if (addNode(cid, { kind: res.implemented ? "internal" : "hook", ...describe(res) })) {
            addEdge(id, cid, op.kind);
            if (res.implemented) queue.push({ fn: res, depth: depth + 1 });
          }
        }
      }
    }
    graphs.push({
      contract: r.contract.name,
      file: r.contract.file,
      abstract: r.contract.abstract,
      concrete: r.concrete,
      inherits: r.lin.slice(1),
      truncated: nodes.size >= MAX_NODES,
      nodes: [...nodes.values()],
      edges,
    });
  }
  return graphs;
}

function findModifier(model, lin, name) {
  for (const n of lin) {
    const c = model.contracts.get(n);
    if (c?.modifiers.has(name)) return c.modifiers.get(name);
  }
  return null;
}
function resolveInternal(model, r, op, origin) {
  const lin = r.lin;
  if (op.kind === "internal" && model.contracts.has(op.name)) return null;
  const originC = model.contracts.get(origin.contract);
  if (originC?.kind === "library") {
    const f = originC.functions.find((x) => x.name === op.name);
    if (f) return f;
  }
  let start = 0;
  if (op.kind === "super") start = lin.indexOf(origin.contract) + 1;
  if (op.kind === "self") return null;
  let fallback = null;
  for (let i = start; i < lin.length; i++) {
    const c = model.contracts.get(lin[i]);
    if (!c) continue;
    for (const f of c.functions) {
      if (f.name !== op.name) continue;
      if (op.argc != null && f.params.length !== op.argc) continue;
      if (f.implemented) return f;
      fallback ||= f;
    }
  }
  if (fallback) return fallback;
  for (const c of model.contracts.values()) if (c.isFree) {
    const f = c.functions.find((x) => x.name === op.name);
    if (f) return f;
  }
  return null;
}
function resolveLibrary(model, r, op, origin) {
  if (op.kind !== "external") return null;
  if (op.maybeLibrary && model.contracts.get(op.maybeLibrary)?.kind === "library") {
    const lib = model.contracts.get(op.maybeLibrary);
    return lib.functions.find((x) => x.name === op.member && x.params.length === op.argc) || lib.functions.find((x) => x.name === op.member) || null;
  }
  const libs = new Set();
  const scope = model.contracts.get(origin.contract)?.kind === "library" ? [origin.contract] : r.lin;
  for (const n of scope) for (const u of model.contracts.get(n)?.using || []) if (u.library) libs.add(u.library);
  if (model.contracts.get(origin.contract)?.kind === "library") libs.add(origin.contract);
  for (const ln of libs) {
    const f = model.contracts.get(ln)?.functions.find((x) => x.name === op.member && x.params.length === op.argc + 1);
    if (f) return f;
  }
  return null;
}

// ---------------- Markdown ----------------
export function renderMarkdown(rep) {
  const s = rep.scores;
  const L = [];
  L.push(`# Threat model & risk report: ${rep.target.label}`, "");
  L.push(`**Score ${s.overall}/100 (${s.grade})** · High ${s.counts.High} · Medium ${s.counts.Medium} · Low ${s.counts.Low} · Info ${s.counts.Info}`, "");
  L.push(`Source: ${sourceLine(rep)} · ${rep.stats.files} files · ${rep.stats.loc} LOC · ${rep.stats.contracts} contracts · generated ${rep.generatedAt.slice(0, 10)} by threatscope ${rep.tool.version}`, "");
  L.push("## Category scores", "", "| Category | Score | Penalty / cap |", "|---|---|---|");
  for (const c of s.categories) L.push(`| ${c.label} | ${c.score} | ${c.penalty} / ${c.cap} |`);
  L.push("", "## What's at risk", "", "| Asset | Exposure | Entry points by gate |", "|---|---|---|");
  for (const a of rep.threat.assets) L.push(`| ${a.name} | ${a.exposure} | ${Object.entries(a.byGate).map(([g, v]) => `${g}: ${v.length}`).join(", ")} |`);
  L.push("", "## Actors", "");
  for (const a of rep.threat.actors) L.push(`- **${a.name}** (${a.trust}, ${a.entryPoints} entry points): ${a.note}`);
  L.push("", "## Trust boundaries", "");
  for (const b of rep.threat.boundaries) L.push(`- **${b.name}**: ${b.sites} call sites, e.g. ${b.examples.slice(0, 2).join("; ")}`);
  L.push("", "## Threats (STRIDE)", "", "| # | Category | Threat | Actor | Residual | Related |", "|---|---|---|---|---|---|");
  rep.threat.threats.forEach((t, i) => L.push(`| T${i + 1} | ${t.stride} | ${t.title} | ${t.actor} | ${t.residual} | ${t.related.join(", ")} |`));
  L.push("", "## Findings", "");
  for (const f of rep.findings) {
    L.push(`### ${f.id} [${f.severity} / ${f.confidence} confidence] ${f.title}`, "");
    L.push(`\`${f.location}\` · ${f.contract}.${f.function}${f.entryPoints.length ? ` · reached from ${f.entryPoints.slice(0, 5).map((e) => `${e}${f.entryGates?.[e] ? ` (${f.entryGates[e]})` : ""}`).join(", ")}${f.entryPoints.length > 5 ? ` +${f.entryPoints.length - 5}` : ""}` : ""}`, "");
    L.push(f.description, "", `**Recommendation:** ${f.recommendation}`, "");
  }
  if (rep.ai) {
    L.push("## AI triage (Claude)", "", rep.ai.summary || "", "");
    for (const t of rep.ai.triage || []) L.push(`- ${t.id}: **${t.verdict}** — ${t.rationale}`);
    for (const t of rep.ai.additionalThreats || []) L.push(`- (new) **${t.title}** [${t.severity}]: ${t.description}`);
  }
  L.push("", "## Method", "", s.method, "", LIMITATIONS);
  return L.join("\n");
}

const LIMITATIONS = "Static, path-insensitive analysis of parsed source (no compilation). Gates are inferred from modifiers, require/if checks and known auth helpers along the flattened call tree; branches are not distinguished. Findings are leads for a reviewer, not verified vulnerabilities: confidence says how much to trust each one.";

function sourceLine(rep) {
  const t = rep.target;
  if (t.kind === "github") return `${t.url} @ ${t.commit?.slice(0, 10)}`;
  if (t.kind === "verified") return `verified contract ${t.address} on chain ${t.chainId} (${t.source})${t.implementation ? `, proxy → implementation ${t.implementation}` : ""}`;
  return t.input;
}

// ---------------- HTML ----------------
export function renderHtml(rep) {
  const data = JSON.stringify(rep).replace(/</g, "\\u003c").replace(/[\u2028\u2029]/g, " ");
  const title = `Threat model: ${rep.target.label.split("/").slice(0, 2).join("/")}`.slice(0, 70);
  const esc = (x) => String(x).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<meta name="claude:search" content="A smart contract security report produced by a static analysis tool. It shows an overall risk score, a threat model with assets, actors and STRIDE threats, an interactive function call-flow graph per contract and a filterable list of findings. Similar to an audit report or a Slither summary.">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter+Tight:wght@600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400&display=swap" rel="stylesheet">
<style>
:root{color-scheme:light dark;--bg:light-dark(#ffffff,#0c1412);--ink:light-dark(#0f1a17,#e9f1ee);--mute:light-dark(#5a6b66,#9bb0aa);--line:light-dark(#dfe7e4,#22302c);--soft:light-dark(#f3f7f5,#121d1a);--g:#00463c;--lime:#e6f5c8;--coral:#ff6f59;--amber:light-dark(#b86e00,#f2b04a);--blue:light-dark(#2457c5,#7fa6ff);--ok:light-dark(#11805f,#5fd3a7)}
:root[data-theme=light]{color-scheme:light}:root[data-theme=dark]{color-scheme:dark}
*{box-sizing:border-box;min-width:0}
html{scroll-padding-top:64px}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 Inter,system-ui,sans-serif;overflow-x:clip}
h1,h2,h3{font-family:"Inter Tight",Inter,sans-serif;line-height:1.08;margin:0}
h1{font-size:clamp(28px,4.4vw,46px);font-weight:700}
h2{font-size:clamp(24px,3vw,32px);font-weight:700;margin-bottom:6px}
h3{font-size:18px;font-weight:600}
p{margin:.4em 0}
a{color:inherit}
code,.mono{font-family:"JetBrains Mono",ui-monospace,monospace;font-size:.86em}
code{overflow-wrap:anywhere;background:var(--soft);padding:1px 5px;border-radius:4px}
.band{padding-block:clamp(28px,4vw,56px);padding-inline:max(5vw,16px)}
.wrap{max-width:1240px;margin:0 auto}
.hero{background:var(--g);color:#fff}
.hero .wrap{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:clamp(20px,4vw,56px);align-items:center}
.hero .src{color:var(--lime);font-size:14px;margin-top:10px;overflow-wrap:anywhere}
.hero .src a{color:var(--lime)}
.lede{font-size:18px;max-width:62ch;margin-top:14px;color:#e8f3ee}
.figs{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:1px;background:rgba(255,255,255,.18);margin-top:26px;border-top:1px solid rgba(255,255,255,.25)}
.figs div{background:var(--g);padding:12px 12px 4px 0}
.figs b{display:block;font:700 30px/1 "Inter Tight",sans-serif}
.figs span{font-size:13px;color:#cfe3db}
.gauge{display:grid;gap:14px}
.dial{display:flex;align-items:flex-end;gap:16px}
.dial b{font:700 clamp(84px,12vw,140px)/.85 "Inter Tight",sans-serif;letter-spacing:-.03em}
.dial i{font-style:normal;font:700 34px/1 "Inter Tight";background:var(--lime);color:var(--g);padding:6px 14px;border-radius:6px;margin-bottom:8px}
.dial small{display:block;font-size:14px;color:#cfe3db;margin-bottom:8px}
.cat{display:grid;grid-template-columns:minmax(0,11em) minmax(0,1fr) 2.6em;gap:10px;align-items:center;font-size:14px}
.cat .bar{height:10px;background:rgba(255,255,255,.16);border-radius:5px;overflow:hidden}
.cat .bar i{display:block;height:100%;background:var(--lime);border-radius:5px}
.cat .bar i.lo{background:var(--coral)}
.cat em{font-style:normal;text-align:right;font-variant-numeric:tabular-nums}
nav.scroll{position:sticky;top:0;z-index:5;background:var(--bg);border-bottom:1px solid var(--line);display:flex;gap:4px;padding:0 max(5vw,16px);white-space:nowrap}
nav.scroll a{flex:none;text-decoration:none;padding:12px 10px;font-weight:500;font-size:15px;color:var(--mute)}
nav.scroll a:hover,nav.scroll a:focus-visible{color:var(--ink)}
.scroll{overflow-x:auto}
.sub{color:var(--mute);max-width:70ch;margin-bottom:22px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr));gap:28px}
table{border-collapse:collapse;width:100%;font-size:15px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-weight:600;font-size:13px;color:var(--mute)}
.pill{display:inline-block;font-size:12.5px;font-weight:600;padding:1px 8px;border-radius:99px;white-space:nowrap}
.High,.r-High{background:var(--coral);color:#2a0700}
.Medium,.r-Medium{background:light-dark(#ffd9a8,#6b4210);color:light-dark(#5a3000,#ffe1b8)}
.Low,.r-Low{background:light-dark(#e6f5c8,#2b3d18);color:light-dark(#2f4a00,#dff0bf)}
.Info{background:var(--soft);color:var(--mute);border:1px solid var(--line)}
.g-permissionless{background:var(--coral);color:#2a0700}
.g-caller-scoped,.g-asset-owner{background:light-dark(#d6e4ff,#1d2c52);color:light-dark(#173a85,#c9d8ff)}
.g-privileged{background:light-dark(#00463c,#1a6b5c);color:#fff}
.g-trusted-caller{background:light-dark(#cfeee6,#174a40);color:light-dark(#0b4034,#d2f5ec)}
.g-signature,.g-pre-authorized{background:light-dark(#efe1ff,#3b2556);color:light-dark(#4b1d86,#e7d4ff)}
.g-deferred,.g-init-only{background:light-dark(#fff1c2,#4d3d08);color:light-dark(#5c4500,#ffe9a3)}
.stride{display:grid;gap:10px}
.threat{display:grid;grid-template-columns:7.5em minmax(0,1fr) auto;gap:14px;padding:14px 0;border-top:1px solid var(--line)}
.threat .k{font-size:13px;color:var(--mute);font-weight:600}
.threat p{color:var(--mute);font-size:15px}
.assets{display:grid;gap:8px}
.asset{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.1fr);gap:12px;align-items:center;padding:10px 0;border-top:1px solid var(--line)}
.stack3{display:flex;height:14px;border-radius:7px;overflow:hidden;background:var(--soft)}
.stack3 i{display:block;height:100%}
.legend{display:flex;flex-wrap:wrap;gap:6px 12px;font-size:13px;color:var(--mute);margin:8px 0 14px}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend i{width:10px;height:10px;border-radius:3px;display:inline-block}
.flow{display:grid;grid-template-columns:minmax(0,1fr) minmax(260px,330px);gap:18px;align-items:start}
.graphbox{border:1px solid var(--line);border-radius:10px;background:var(--soft);overflow:auto;max-height:78vh}
.graphbox svg{display:block}
.panel{border:1px solid var(--line);border-radius:10px;padding:16px;position:sticky;top:60px;font-size:14.5px}
.panel h3{margin-bottom:6px;overflow-wrap:anywhere}
.panel dl{display:grid;grid-template-columns:auto minmax(0,1fr);gap:4px 12px;margin:10px 0}
.panel dt{color:var(--mute)}
.panel dd{margin:0;overflow-wrap:anywhere}
select,input{font:16px Inter,sans-serif;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);min-height:44px}
button{font:600 14px Inter,sans-serif;padding:0 14px;min-height:40px;border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--ink);cursor:pointer}
button[aria-pressed=true]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
:focus-visible{outline:3px solid var(--blue);outline-offset:2px}
.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:14px}
.find{border-top:1px solid var(--line)}
.find summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:4.6em 5.6em minmax(0,1fr) auto;gap:12px;align-items:baseline;padding:13px 0}
.find summary::-webkit-details-marker{display:none}
.find .loc{font-size:13px;color:var(--mute);overflow-wrap:anywhere}
.find .body{padding:0 0 18px calc(4.6em + 12px);max-width:92ch}
.find .meta{font-size:13.5px;color:var(--mute);margin-top:8px}
.ai{border-left:4px solid var(--blue);padding:4px 0 4px 14px;margin-top:10px;font-size:15px}
.note{font-size:13.5px;color:var(--mute)}
footer{background:var(--g);color:#cfe3db;font-size:14px}
footer a{color:var(--lime)}
@media(max-width:860px){.hero .wrap,.flow{grid-template-columns:minmax(0,1fr)}.panel{position:static}.threat{grid-template-columns:minmax(0,1fr)}.find summary{grid-template-columns:4.2em minmax(0,1fr)}.find summary .loc,.find summary .conf{grid-column:2}.find .body{padding-left:0}.asset{grid-template-columns:minmax(0,1fr)}}
@media(max-width:600px){table{font-size:13px}.stack thead{display:none}.stack tr{display:grid;padding-block:10px}.stack td{display:flow-root;border:0;padding:3px 0;padding-inline-start:8em;text-align:start}.stack td::before{content:attr(data-l);float:inline-start;width:7.5em;margin-inline-start:-8em;white-space:normal;color:var(--mute)}.stack td:empty{display:none}}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
</style>
<script>new MutationObserver(()=>{for(const c of document.querySelectorAll('.stack td:not([data-l])')){let i=0,p=c;while(p=p.previousElementSibling)i+=p.colSpan;c.dataset.l=c.closest('table').rows[0].cells[i]?.textContent||''}}).observe(document,{childList:true,subtree:true})</script>
</head>
<body>
<header class="band hero"><div class="wrap">
  <div>
    <h1 id="headline">Threat model</h1>
    <div class="src" id="src"></div>
    <p class="lede" id="lede"></p>
    <div class="figs" id="figs"></div>
  </div>
  <div class="gauge">
    <div class="dial"><b id="score">–</b><div><small>overall score</small><i id="grade">–</i></div></div>
    <div id="cats"></div>
  </div>
</div></header>
<nav class="scroll" aria-label="Sections"><a href="#risk">What's at risk</a><a href="#threats">Threats</a><a href="#flow">Function flow</a><a href="#findings">Findings</a><a href="#contracts">Contracts</a><a href="#method">Method</a></nav>

<section class="band" id="risk"><div class="wrap">
  <h2>What's at risk, and who can reach it</h2>
  <p class="sub">Each asset lists the state-changing entry points that write or move it, split by the gate that protects them. Coral means anyone can call it.</p>
  <div class="legend" id="gateLegend"></div>
  <div class="grid2">
    <div class="assets" id="assets"></div>
    <div>
      <h3>Actors</h3>
      <table class="stack"><thead><tr><th>Actor</th><th>Trust</th><th>Entry points</th></tr></thead><tbody id="actors"></tbody></table>
      <h3 style="margin-top:24px">Trust boundaries</h3>
      <table class="stack"><thead><tr><th>Boundary</th><th>Call sites</th><th>Example</th></tr></thead><tbody id="bounds"></tbody></table>
    </div>
  </div>
</div></section>

<section class="band" id="threats" style="background:var(--soft)"><div class="wrap">
  <h2>Threats</h2>
  <p class="sub">Generated from detected features and findings, grouped by STRIDE. Residual risk accounts for mitigations the tool could see in the code.</p>
  <div class="stride" id="threatList"></div>
</div></section>

<section class="band" id="flow"><div class="wrap">
  <h2>Function flow</h2>
  <p class="sub">Entry points on the left, the internal functions they reach in the middle, external calls on the right. Click a node to see its gate, state writes and findings; the paths through it light up.</p>
  <div class="controls">
    <label for="cpick" class="note">Contract</label>
    <select id="cpick"></select>
    <span class="note" id="cinfo"></span>
  </div>
  <div class="legend" id="nodeLegend"></div>
  <div class="flow">
    <div class="graphbox" id="gbox"><svg id="graph" role="img" aria-label="Function call graph"></svg></div>
    <aside class="panel" id="panel"><h3>Select a node</h3><p class="note">Entry points are coloured by their gate. Nodes with a red ring carry findings.</p></aside>
  </div>
</div></section>

<section class="band" id="findings" style="background:var(--soft)"><div class="wrap">
  <h2 id="fhead">Findings</h2>
  <p class="sub">Leads for a reviewer, ranked by severity. Confidence says how much to trust the detector; the gate column shows who can reach the code.</p>
  <div class="controls" id="sevButtons"></div>
  <div class="controls"><input id="q" type="search" placeholder="Filter by contract, function or detector" aria-label="Filter findings" style="flex:1 1 280px"></div>
  <div id="flist"></div>
</div></section>

<section class="band" id="contracts"><div class="wrap">
  <h2>Contracts</h2>
  <p class="sub">Leaf contracts (not inherited by anything else in scope), with their state-changing entry points by gate.</p>
  <div class="scroll"><table class="stack"><thead><tr><th>Contract</th><th>Type</th><th>Entry points</th><th>Gates</th><th>Inherits</th></tr></thead><tbody id="ctable"></tbody></table></div>
</div></section>

<footer class="band" id="method"><div class="wrap">
  <h2 style="color:#fff">Method</h2>
  <p id="methodText" style="max-width:80ch"></p>
  <p style="max-width:80ch">${esc(LIMITATIONS)}</p>
  <p id="gen"></p>
  <p>threatscope is an independent, open-source tool (<a href="https://github.com/Sagar133/threatscope">MIT license</a>). Treat this report as a first check before a manual review or a professional audit, not as a replacement for one. Reports on third-party code are automated leads, not audits, and are not endorsed by the code's authors.</p>
</div></footer>

<script type="application/json" id="data">${data}</script>
<script>
{
const R = JSON.parse(document.getElementById("data").textContent);
const $ = (id) => document.getElementById(id);
const esc = (x) => String(x ?? "").replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]);
const md = (x) => esc(x).replace(/\`([^\`]+)\`/g, "<code>$1</code>").replace(/\\*\\*([^*]+)\\*\\*/g, "<b>$1</b>");
const GATES = ["permissionless","caller-scoped","asset-owner","signature","pre-authorized","trusted-caller","deferred","init-only","privileged"];
const GATE_LABEL = {"permissionless":"anyone","caller-scoped":"caller's own state","asset-owner":"asset owner / approved","signature":"signature","pre-authorized":"vote / schedule / allow-list","trusted-caller":"trusted protocol contract","deferred":"deferred to hook","init-only":"initializer","privileged":"privileged role"};
const GATE_COLOR = {"permissionless":"var(--coral)","caller-scoped":"#7d9cf0","asset-owner":"#a6bdf5","signature":"#b78ee8","pre-authorized":"#d4b8f5","trusted-caller":"#6fb7a6","deferred":"#e8c247","init-only":"#f1dc8b","privileged":"#00463c"};
const t = R.target, s = R.scores;

// links to source
const srcUrl = (loc) => {
  if (!loc) return null;
  const [file, line] = loc.split(":");
  if (t.kind === "github" && t.commit) return t.url + "/blob/" + t.commit + "/" + file.split("/").map(encodeURIComponent).join("/") + (line ? "#L" + line : "");
  return null;
};
const locLink = (loc) => { const u = srcUrl(loc); return u ? '<a href="' + esc(u) + '">' + esc(loc) + "</a>" : esc(loc); };

// ---- hero ----
const weakest = [...s.categories].sort((a,b)=>a.score-b.score)[0];
const name = t.kind === "github" ? t.label.split("/").slice(0,2).join("/") : (t.contractName || t.label);
const sevText = s.counts.High ? s.counts.High + " high-severity lead" + (s.counts.High>1?"s":"") : s.counts.Medium ? "no high-severity leads, " + s.counts.Medium + " medium" : "no high or medium leads";
$("headline").textContent = name + " scores " + s.overall + "/100 with " + sevText;
$("src").innerHTML = t.kind === "github" ? '<a href="' + esc(t.url) + '">' + esc(t.url.replace("https://","")) + "</a> · " + esc(t.ref) + " @ <span class=mono>" + esc((t.commit||"").slice(0,10)) + "</span>" : t.kind === "verified" ? "Verified contract <span class=mono>" + esc(t.address) + "</span> · chain " + esc(t.chainId) + " · via " + esc(t.source) + (t.implementation ? " · proxy → <span class=mono>" + esc(t.implementation) + "</span>" : "") : esc(t.input);
$("lede").innerHTML = "Weakest area: <b>" + esc(weakest.label.toLowerCase()) + "</b> (" + weakest.score + "/100). " + esc(R.threat.threats.filter(x=>x.residual!=="Low").length) + " of " + R.threat.threats.length + " modelled threats keep medium or high residual risk. " + (R.stats.unresolvedBases.length ? "Some base contracts were outside the fetched code (" + esc(R.stats.unresolvedBases.slice(0,4).join(", ")) + (R.stats.unresolvedBases.length>4?"…":"") + "), so their gates are unknown." : "All inherited contracts resolved.");
const priv = R.threat.actors.filter(a=>a.trust==="trusted").reduce((n,a)=>n+a.entryPoints,0);
const open = (R.threat.actors.find(a=>a.name.startsWith("Anyone"))||{}).entryPoints||0;
$("figs").innerHTML = [[s.counts.High,"high"],[s.counts.Medium,"medium"],[s.counts.Low,"low"],[open,"open entry points"],[priv,"privileged entry points"],[R.stats.loc.toLocaleString(),"lines of Solidity"]].map(([v,l])=>"<div><b>"+esc(v)+"</b><span>"+esc(l)+"</span></div>").join("");
$("score").textContent = s.overall; $("grade").textContent = s.grade;
$("cats").innerHTML = s.categories.map(c=>'<div class="cat"><span>'+esc(c.label)+'</span><div class="bar"><i class="'+(c.score<60?"lo":"")+'" style="width:'+Math.max(2,c.score)+'%"></i></div><em>'+c.score+"</em></div>").join("");

// ---- assets / actors / boundaries ----
$("gateLegend").innerHTML = GATES.map(g=>'<span><i style="background:'+GATE_COLOR[g]+'"></i>'+esc(GATE_LABEL[g])+"</span>").join("");
$("assets").innerHTML = R.threat.assets.length ? R.threat.assets.map(a=>{
  const tot = Object.values(a.byGate).reduce((n,v)=>n+v.length,0);
  const segs = GATES.filter(g=>a.byGate[g]).map(g=>'<i title="'+esc(GATE_LABEL[g]+": "+a.byGate[g].length)+'" style="width:'+(a.byGate[g].length/tot*100)+'%;background:'+GATE_COLOR[g]+'"></i>').join("");
  const openList = (a.byGate.permissionless||[]).slice(0,3);
  return '<div class="asset"><div><b>'+esc(a.name)+'</b><div class="note">'+tot+" entry point"+(tot>1?"s":"")+(openList.length?" · open: "+openList.map(x=>"<code>"+esc(x)+"</code>").join(", "):"")+'</div></div><div class="stack3">'+segs+"</div></div>";
}).join("") : '<p class="note">No assets detected on state-changing paths.</p>';
$("actors").innerHTML = R.threat.actors.map(a=>"<tr><td><b>"+esc(a.name)+'</b><div class="note">'+esc(a.note)+"</div></td><td>"+esc(a.trust)+"</td><td>"+esc(a.entryPoints)+"</td></tr>").join("");
$("bounds").innerHTML = R.threat.boundaries.map(b=>"<tr><td>"+esc(b.name)+"</td><td>"+b.sites+'</td><td class="note">'+esc(b.examples[0]||"")+"</td></tr>").join("") || '<tr><td colspan=3 class="note">No external calls on state-changing paths.</td></tr>';

// ---- threats ----
const rank = {High:0,Medium:1,Low:2};
$("threatList").innerHTML = [...R.threat.threats].sort((a,b)=>rank[a.residual]-rank[b.residual]).map(x=>
  '<div class="threat"><div class="k">'+esc(x.stride)+'</div><div><h3>'+esc(x.title)+'</h3><p><b>Actor:</b> '+esc(x.actor)+" · <b>Asset:</b> "+esc(x.asset)+"</p><p>"+esc(x.vector)+"</p>"+(x.mitigations.length?'<p><b>Seen in code:</b> '+esc(x.mitigations.join("; "))+"</p>":"")+(x.related.length?'<p><b>Findings:</b> '+x.related.slice(0,8).map(id=>'<a href="#'+esc(id)+'">'+esc(id)+"</a>").join(", ")+(x.related.length>8?" …":"")+"</p>":"")+'</div><div><span class="pill r-'+esc(x.residual)+'">'+esc(x.residual)+" residual</span></div></div>").join("") || '<p class="note">No threats generated.</p>';

// ---- graph ----
const NODE_COLORS = {internal:"var(--bg)",library:"light-dark(#eef3ff,#16203a)",hook:"light-dark(#fff6d6,#3a300c)"};
const SINK_COLORS = {call:"var(--coral)",delegatecall:"var(--coral)",hook:"#e8c247",token:"#7d9cf0",external:"#9aa9a4"};
$("nodeLegend").innerHTML = [["Entry (colour = gate)","var(--g)"],["Internal","var(--line)"],["Library","#7d9cf0"],["Virtual hook (no body)","#e8c247"],["External call / transfer","#9aa9a4"],["Low-level call / delegatecall","var(--coral)"]].map(([l,c])=>'<span><i style="background:'+c+'"></i>'+esc(l)+"</span>").join("");
const graphs = R.graphs || [];
$("cpick").innerHTML = graphs.map((g,i)=>'<option value="'+i+'">'+esc(g.contract)+(g.abstract?" (abstract)":"")+" · "+g.nodes.filter(n=>n.kind==="entry").length+" entry</option>").join("");
let G = null, sel = null;
function layout(g){
  const byId = new Map(g.nodes.map(n=>[n.id,n]));
  const out = new Map(), inn = new Map();
  g.edges.forEach(e=>{(out.get(e.from)||out.set(e.from,[]).get(e.from)).push(e.to);(inn.get(e.to)||inn.set(e.to,[]).get(e.to)).push(e.from);});
  const depth = new Map();
  const entries = g.nodes.filter(n=>n.kind==="entry");
  const q = entries.map(n=>[n.id,0]);
  entries.forEach(n=>depth.set(n.id,0));
  while(q.length){const [id,d]=q.shift();for(const to of out.get(id)||[]){const nd=byId.get(to);if(!nd||nd.kind==="entry")continue;if((depth.get(to)??-1)<d+1&&d+1<8){depth.set(to,d+1);q.push([to,d+1]);}}}
  const maxInner = Math.max(0,...g.nodes.filter(n=>n.kind!=="sink").map(n=>depth.get(n.id)||0));
  g.nodes.forEach(n=>{ if(n.kind==="sink") depth.set(n.id,maxInner+1); else if(!depth.has(n.id)) depth.set(n.id,1); });
  const cols = [];
  g.nodes.forEach(n=>{const d=depth.get(n.id);(cols[d]||(cols[d]=[])).push(n);});
  // barycentre ordering
  const pos = new Map();
  cols.forEach((c,ci)=>{ if(!c) return; if(ci>0) c.sort((a,b)=>bary(a)-bary(b)); c.forEach((n,i)=>pos.set(n.id,i)); });
  function bary(n){const p=(inn.get(n.id)||[]).map(x=>pos.get(x)).filter(x=>x!=null);return p.length?p.reduce((a,b)=>a+b,0)/p.length:999;}
  const W=196,H=34,GX=70,GY=12;
  const colH = cols.map(c=>c?c.length*(H+GY):0); const maxH=Math.max(...colH,H);
  cols.forEach((c,ci)=>{ if(!c) return; const off=(maxH-colH[ci])/2; c.forEach((n,i)=>{n.x=16+ci*(W+GX);n.y=16+off+i*(H+GY);n.w=W;n.h=H;}); });
  return {W:32+cols.length*(W+GX)-GX,H:maxH+32,out,inn,byId};
}
function trunc(s,n){return s.length>n?s.slice(0,n-1)+"…":s;}
function draw(){
  const g = graphs[+$("cpick").value]; if(!g){$("graph").outerHTML='<p class="note" style="padding:16px">No state-changing entry points to draw.</p>';return;}
  G = {g, ...layout(g)}; sel=null;
  $("cinfo").textContent = g.nodes.length+" nodes, "+g.edges.length+" edges"+(g.truncated?" (truncated)":"")+" · "+g.file;
  const svg = $("graph"); svg.setAttribute("width",G.W); svg.setAttribute("height",G.H); svg.setAttribute("viewBox","0 0 "+G.W+" "+G.H);
  const edges = g.edges.map((e,i)=>{const a=G.byId.get(e.from),b=G.byId.get(e.to);if(!a||!b)return"";const x1=a.x+a.w,y1=a.y+a.h/2,x2=b.x,y2=b.y+b.h/2;const back=x2<=x1;const d=back?"M"+x1+","+y1+" C"+(x1+40)+","+(y1-40)+" "+(x2-40)+","+(y2-40)+" "+x2+","+y2:"M"+x1+","+y1+" C"+(x1+35)+","+y1+" "+(x2-35)+","+y2+" "+x2+","+y2;return '<path data-e="'+i+'" d="'+d+'" fill="none" stroke="var(--mute)" stroke-opacity=".35" stroke-width="1.2"/>';}).join("");
  const nodes = g.nodes.map((n,i)=>{
    let fill="var(--bg)",stroke="var(--line)",ink="var(--ink)";
    if(n.kind==="entry"){fill=GATE_COLOR[n.gate]||"var(--g)";ink=(n.gate==="privileged")?"#fff":"#10201b";stroke=fill;}
    else if(n.kind==="sink"){fill="var(--bg)";stroke=SINK_COLORS[n.sink]||"#999";}
    else if(n.kind==="library"){fill="light-dark(#eef3ff,#16203a)";stroke="#7d9cf0";}
    else if(n.kind==="hook"){fill="light-dark(#fff6d6,#3a300c)";stroke="#e8c247";}
    const ring = n.findings&&n.findings.length ? '<rect x="'+(n.x-3)+'" y="'+(n.y-3)+'" width="'+(n.w+6)+'" height="'+(n.h+6)+'" rx="9" fill="none" stroke="var(--coral)" stroke-width="2"/>' : "";
    const badge = n.findings&&n.findings.length ? '<text x="'+(n.x+n.w-8)+'" y="'+(n.y+n.h/2+4)+'" text-anchor="end" font-size="11" font-weight="700" fill="'+ink+'">'+n.findings.length+"!</text>" : "";
    return '<g data-n="'+i+'" tabindex="0" role="button" aria-label="'+esc(n.label)+'" style="cursor:pointer">'+ring+'<rect x="'+n.x+'" y="'+n.y+'" width="'+n.w+'" height="'+n.h+'" rx="7" fill="'+fill+'" stroke="'+stroke+'" stroke-width="'+(n.kind==="sink"?2:1.2)+'"/><text x="'+(n.x+10)+'" y="'+(n.y+n.h/2+4.5)+'" font-size="12.5" font-family="JetBrains Mono,monospace" fill="'+ink+'">'+esc(trunc(n.label,n.findings&&n.findings.length?22:25))+"</text>"+badge+"</g>";
  }).join("");
  svg.innerHTML = edges + nodes;
  svg.querySelectorAll("g[data-n]").forEach(el=>{const n=g.nodes[+el.dataset.n];el.addEventListener("click",()=>pick(n));el.addEventListener("keydown",ev=>{if(ev.key==="Enter"||ev.key===" "){ev.preventDefault();pick(n);}});});
  const first = g.nodes.find(n=>n.findings&&n.findings.length) || g.nodes.find(n=>n.kind==="entry"&&n.gate==="permissionless") || g.nodes[0];
  if(first) pick(first);
}
function reach(id, map){const seen=new Set([id]);const st=[id];while(st.length){const x=st.pop();for(const y of map.get(x)||[]) if(!seen.has(y)){seen.add(y);st.push(y);}}return seen;}
function pick(n){
  sel=n; const down=reach(n.id,G.out), up=reach(n.id,G.inn); const on=new Set([...down,...up]);
  const svg=$("graph");
  svg.querySelectorAll("g[data-n]").forEach(el=>{const m=G.g.nodes[+el.dataset.n];el.style.opacity=on.has(m.id)?1:.25;});
  svg.querySelectorAll("path[data-e]").forEach(el=>{const e=G.g.edges[+el.dataset.e];const lit=(down.has(e.from)&&down.has(e.to))||(up.has(e.from)&&up.has(e.to));el.setAttribute("stroke",lit?"var(--ink)":"var(--mute)");el.setAttribute("stroke-opacity",lit?.85:.15);el.setAttribute("stroke-width",lit?1.8:1.1);});
  const entriesUp=[...up].map(id=>G.byId.get(id)).filter(x=>x&&x.kind==="entry");
  const rows=[];
  if(n.kind==="entry") rows.push(["Gate",'<span class="pill g-'+esc(n.gate)+'">'+esc(GATE_LABEL[n.gate]||n.gate)+"</span>"+(n.roles&&n.roles.length?" "+n.roles.map(r=>"<code>"+esc(r)+"</code>").join(" "):"")]);
  if(n.evidence&&n.evidence.length) rows.push(["Evidence",n.evidence.map(esc).join("<br>")]);
  if(n.kind==="sink") rows.push(["Call",esc(n.sink)+(n.value?" with ETH":"")+(n.fromParam?" · target from parameter":"")]);
  if(n.modifiers&&n.modifiers.length) rows.push(["Modifiers",n.modifiers.map(m=>"<code>"+esc(m)+"</code>").join(" ")]);
  if(n.kind==="entry"&&n.guard) rows.push(["Reentrancy","guarded"]);
  if(n.writes&&n.writes.length) rows.push(["Writes",n.writes.map(w=>"<code>"+esc(w)+"</code>").join(" ")]);
  if(n.emits&&n.emits.length) rows.push(["Emits",n.emits.map(esc).join(", ")]);
  if(n.assembly) rows.push(["Assembly","yes"]);
  if(n.kind==="hook") rows.push(["Body","none here: virtual, implemented by the inheriting contract"]);
  if(n.kind!=="entry"&&entriesUp.length) rows.push(["Reached from",entriesUp.slice(0,8).map(e=>'<span class="pill g-'+esc(e.gate)+'">'+esc(e.label)+"</span>").join(" ")+(entriesUp.length>8?" …":"")]);
  if(n.file) rows.push(["Source",locLink(n.file+":"+n.line)]);
  if(n.findings&&n.findings.length) rows.push(["Findings",n.findings.map(f=>'<a href="#'+esc(f.id)+'"><span class="pill '+esc(f.severity)+'">'+esc(f.id)+"</span></a>").join(" ")]);
  $("panel").innerHTML="<h3>"+esc(n.label)+'</h3><div class="note">'+esc(n.kind==="sink"?"external call":n.kind)+(n.contract?" · "+esc(n.contract):"")+"</div><dl>"+rows.map(([k,v])=>"<dt>"+k+"</dt><dd>"+v+"</dd>").join("")+"</dl>";
}
$("cpick").addEventListener("change",draw);

// ---- findings ----
const SEVS=["High","Medium","Low","Info"]; const on=new Set(["High","Medium","Low"]);
$("fhead").textContent = R.findings.length + " findings";
$("sevButtons").innerHTML = SEVS.map(sv=>'<button type="button" data-s="'+sv+'" aria-pressed="'+on.has(sv)+'">'+sv+" · "+s.counts[sv]+"</button>").join("");
$("sevButtons").querySelectorAll("button").forEach(b=>b.addEventListener("click",()=>{const sv=b.dataset.s;on.has(sv)?on.delete(sv):on.add(sv);b.setAttribute("aria-pressed",on.has(sv));renderF();}));
$("q").addEventListener("input",renderF);
const aiById = new Map(((R.ai&&R.ai.triage)||[]).map(x=>[x.id,x]));
function renderF(){
  const q=$("q").value.toLowerCase();
  const list=R.findings.filter(f=>on.has(f.severity)&&(!q||(f.title+" "+f.detector+" "+f.contract+" "+f.function+" "+f.location+" "+f.entryPoints.join(" ")).toLowerCase().includes(q)));
  $("flist").innerHTML = list.slice(0,400).map(f=>{
    const gates=Object.entries(f.entryGates||{});
    const reach = f.entryPoints.length ? "Reached from "+f.entryPoints.slice(0,6).map(e=>{const g=(f.entryGates||{})[e];return g?'<span class="pill g-'+esc(g)+'" title="'+esc(GATE_LABEL[g]||g)+'">'+esc(e)+"</span>":"<code>"+esc(e)+"</code>";}).join(" ")+(f.entryPoints.length>6?" +"+(f.entryPoints.length-6)+" more":"") : "";
    const ai=aiById.get(f.id);
    return '<details class="find" id="'+esc(f.id)+'"><summary><span class="pill '+esc(f.severity)+'">'+esc(f.severity)+'</span><span class="note conf">'+esc(f.confidence)+' conf.</span><span><b>'+md(f.title)+'</b><div class="loc">'+esc(f.id)+" · "+esc(f.contract)+"."+esc(f.function)+'</div></span><span class="loc">'+locLink(f.location)+'</span></summary><div class="body"><p>'+md(f.description)+"</p><p><b>Recommendation:</b> "+md(f.recommendation)+'</p><div class="meta">'+reach+'</div><div class="meta">Detector <code>'+esc(f.detector)+"</code> · category "+esc(f.category)+"</div>"+(ai?'<div class="ai"><b>Claude triage: '+esc(ai.verdict)+"</b> — "+esc(ai.rationale)+"</div>":"")+"</div></details>";
  }).join("") + (list.length>400?'<p class="note">Showing 400 of '+list.length+".</p>":"") || '<p class="note">No findings match.</p>';
}
window.addEventListener("hashchange",()=>{const el=document.getElementById(location.hash.slice(1));if(el&&el.tagName==="DETAILS"){if(!on.has(el.querySelector(".pill").textContent)){}el.open=true;}});

// ---- contracts ----
$("ctable").innerHTML = R.threat.overview.slice(0,200).map(c=>{
  const tot=Object.values(c.gates).reduce((a,b)=>a+b,0)||1;
  const bar='<div class="stack3" style="min-width:120px">'+GATES.filter(g=>c.gates[g]).map(g=>'<i title="'+esc(GATE_LABEL[g]+": "+c.gates[g])+'" style="width:'+(c.gates[g]/tot*100)+'%;background:'+GATE_COLOR[g]+'"></i>').join("")+"</div>";
  return "<tr><td><b>"+esc(c.name)+'</b><div class="note">'+locLink(c.file+":1")+"</div></td><td>"+(c.abstract?"abstract":"concrete")+"</td><td>"+c.entryPoints+" <span class=note>(+"+c.views+" views)</span></td><td>"+bar+'</td><td class="note">'+esc(c.inherits.slice(0,5).join(", "))+(c.inherits.length>5?"…":"")+"</td></tr>";
}).join("");

$("methodText").textContent = s.method;
$("gen").innerHTML = "Generated "+esc(R.generatedAt.slice(0,16).replace("T"," "))+" UTC by threatscope "+esc(R.tool.version)+" · "+esc(R.stats.files)+" files, "+esc(R.stats.contracts)+" contracts in "+esc(R.stats.seconds)+"s"+(R.stats.depFilesResolved?" · "+esc(R.stats.depFilesResolved)+" dependency files parsed for resolution":"")+(R.ai?" · AI triage by "+esc(R.ai.model):"")+".";

renderF();
draw();
if(location.hash){const el=document.getElementById(location.hash.slice(1));if(el&&el.tagName==="DETAILS")el.open=true;}
}
</script>
</body>
</html>`;
}
