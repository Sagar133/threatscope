// Render incidents/*.md (a small, fixed Markdown subset) to pages and list rows.
import fs from "node:fs";
import path from "node:path";

export const esc = (x) => String(x ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const inline = (s) => s.split(/(`[^`]+`)/).map((p) => p.startsWith("`") ? `<code>${esc(p.slice(1, -1))}</code>`
  : esc(p).replace(/\[([^\]]+)\]\((https:\/\/[^)\s]+)\)/g, '<a href="$2">$1</a>').replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")).join("");

export function markdown(md) {
  return md.trim().split(/(```[\s\S]*?```)/).map((part) => {
    if (part.startsWith("```")) return `<pre><code>${esc(part.replace(/^```\w*\n/, "").replace(/\n?```$/, ""))}</code></pre>`;
    return part.split(/\n{2,}/).filter((b) => b.trim()).map((b) => {
      const lines = b.trim().split("\n");
      const h = lines[0].match(/^(#{2,3}) (.*)/);
      if (h) return `<h${h[1].length}>${inline(h[2])}</h${h[1].length}>`;
      if (lines[0].startsWith("|")) {
        const cells = (l) => l.replace(/^\||\|$/g, "").split("|").map((c) => inline(c.trim()));
        return `<div class="tw" tabindex="0"><table><thead><tr>${cells(lines[0]).map((c) => `<th scope="col">${c}</th>`).join("")}</tr></thead><tbody>${lines.slice(2).map((l) => `<tr>${cells(l).map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
      }
      if (lines.every((l) => /^- /.test(l))) return `<ul>${lines.map((l) => `<li>${inline(l.slice(2))}</li>`).join("")}</ul>`;
      if (lines.every((l) => /^\d+\. /.test(l))) return `<ol>${lines.map((l) => `<li>${inline(l.replace(/^\d+\. /, ""))}</li>`).join("")}</ol>`;
      return `<p>${inline(lines.join(" "))}</p>`;
    }).join("\n");
  }).join("\n");
}

export function loadIncidents(dir) {
  return fs.readdirSync(dir).filter((f) => f.endsWith(".md")).map((f) => {
    const src = fs.readFileSync(path.join(dir, f), "utf8");
    const m = src.match(/^# (.+)\n\n((?:- .+\n)+)\n([\s\S]+)$/);
    if (!m) throw new Error(`${f}: expected a title followed by a facts list`);
    const facts = m[2].trim().split("\n").map((l) => { const i = l.indexOf(": "); return [l.slice(2, i), l.slice(i + 2)]; });
    const meta = Object.fromEntries(facts);
    if (!meta.Date || !meta.Loss || !meta.Class || Number.isNaN(Date.parse(meta.Date))) throw new Error(`${f}: needs a valid Date, Loss and Class`);
    return { slug: f.replace(/\.md$/, ""), title: m[1], facts, meta, body: m[3] };
  }).sort((a, b) => Date.parse(b.meta.Date) - Date.parse(a.meta.Date));
}

export const incidentRow = (i) => `<a class="hack" href="hacks/${i.slug}.html"><span><strong>${esc(i.title)}</strong><small>${esc(i.meta.Date)} · ${esc(i.meta.Class)}</small></span><b>${esc(i.meta.Loss)}</b></a>`;
export const writingRow = (w) => {
  if (!/^https:\/\//.test(w.url)) throw new Error("writing.json: bad url " + w.url);
  return `<li><a href="${esc(w.url)}">${esc(w.title)}</a> <small>${esc(w.where)}, ${esc(w.date)}</small></li>`;
};

export function incidentPage(i, css) {
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(i.title)} | threatscope</title><meta name="description" content="${esc(i.meta.Class)}. An analysis with transaction hashes and before-and-after chain state.">
<link href="https://fonts.googleapis.com/css2?family=Inter+Tight:wght@600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400&display=swap" rel="stylesheet">
<style>${css}</style></head><body>
<header class="band"><div class="wrap"><div class="top"><a class="brand" style="color:#fff;text-decoration:none" href="../#hacks">threatscope</a><span class="links"><a href="../#hacks">All analyses</a><a href="https://github.com/Sagar133/threatscope/blob/main/incidents/${i.slug}.md">Source</a></span></div>
<h1 class="long">${esc(i.title)}</h1><dl class="facts">${i.facts.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join("")}</dl></div></header>
<main class="band"><article class="wrap prose">${markdown(i.body)}</article></main>
<footer class="band"><div class="wrap">By <a href="https://sagarbehara.com/security/">Sagar Behara</a>, researched and drafted with AI assistance. The on-chain figures can be re-checked with <code>npm run verify:incidents</code>. Corrections: <a href="https://github.com/Sagar133/threatscope/issues">open an issue</a>.</div></footer>
</body></html>`;
}
