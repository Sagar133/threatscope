import vulnerable from "../test/fixtures/vulnerable/Vulnerable.sol";
import rewardToken from "./examples/RewardToken.sol";
import "./delegation-ui.mjs";

const $ = (id) => document.getElementById(id);
const esc = (x) => String(x ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

// ---------- tabs (hash-addressable) ----------
const TABS = ["hacks", "audit", "delegation", "examples", "how"];
function showTab(name, focus) {
  if (!TABS.includes(name)) name = "hacks";
  for (const t of TABS) {
    const on = t === name;
    $("tab-" + t).setAttribute("aria-selected", on);
    $("tab-" + t).tabIndex = on ? 0 : -1;
    $("panel-" + t).hidden = !on;
  }
  if (focus) $("tab-" + name).focus();
}
document.querySelectorAll("[role=tab]").forEach((b, i, all) => {
  b.addEventListener("click", () => { history.replaceState(null, "", "#" + b.dataset.tab); showTab(b.dataset.tab); });
  b.addEventListener("keydown", (e) => {
    const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!d) return;
    const next = all[(i + d + all.length) % all.length];
    history.replaceState(null, "", "#" + next.dataset.tab);
    showTab(next.dataset.tab, true);
  });
});
addEventListener("hashchange", () => showTab(location.hash.slice(1)));
showTab(location.hash.slice(1));

// ---------- source choice ----------
let mode = "paste";
document.querySelectorAll("input[name=mode]").forEach((r) => r.addEventListener("change", () => {
  mode = r.value;
  for (const m of ["paste", "github", "verified"]) $("src-" + m).hidden = m !== mode;
}));

// ---------- paste / upload ----------
let uploaded = null; // [{name, src}] when files were chosen
const code = $("code");
const setUploaded = (files) => {
  uploaded = files;
  $("files").innerHTML = files ? files.map((f) => `<span class="chip">${esc(f.name)}</span>`).join("") + ` <button type="button" class="link" id="clearFiles">Clear</button>` : "";
  if (files) $("clearFiles").onclick = () => { setUploaded(null); $("upload").value = ""; };
  code.disabled = !!files;
  code.placeholder = files ? "Using the uploaded files. Clear them to paste instead." : code.dataset.placeholder;
};
code.dataset.placeholder = code.placeholder;
$("upload").addEventListener("change", async (e) => {
  const list = [...e.target.files].filter((f) => f.name.endsWith(".sol"));
  if (!list.length) return setUploaded(null);
  setUploaded(await Promise.all(list.map(async (f) => ({ name: f.webkitRelativePath || f.name, src: await f.text() }))));
});
$("exVuln").onclick = () => { setUploaded(null); code.value = vulnerable; code.focus(); };
$("exToken").onclick = () => { setUploaded(null); code.value = rewardToken; code.focus(); };

// ---------- run ----------
let worker = null;
let lastUrl = null;
$("form").addEventListener("submit", (e) => {
  e.preventDefault();
  const msg = { mode };
  if (mode === "paste") {
    const names = [...code.value.matchAll(/^\s*contract\s+(\w+)/gm)].map((m) => m[1]);
    const files = uploaded || (code.value.trim() ? [{ name: (names.length === 1 ? names[0] : "Pasted") + ".sol", src: code.value }] : null);
    if (!files) return fail("Paste some Solidity first, or upload .sol files.");
    if (files.reduce((n, f) => n + f.src.length, 0) > 3_000_000) return fail("That is more than 3 MB of code. Use the CLI for large codebases.");
    msg.files = files;
  } else if (mode === "github") {
    msg.url = $("gh").value.trim();
    if (!msg.url) return fail("Enter a GitHub URL.");
  } else {
    msg.address = $("addr").value.trim();
    msg.chainId = Number($("chain").value) || null;
    if (!msg.address) return fail("Enter a contract address.");
  }
  if (worker) worker.terminate();
  worker = new Worker(new URL("./assets/worker.js", location.href));
  $("run").disabled = true;
  $("result").hidden = true;
  status("Starting…");
  worker.onmessage = ({ data }) => {
    if (data.type === "progress") return status(data.message);
    $("run").disabled = false;
    if (data.type === "error") return fail(data.message);
    status("");
    show(data.report, data.html);
  };
  worker.onerror = (e) => { $("run").disabled = false; fail("The analyzer stopped: " + (e.message || "unknown error")); };
  worker.postMessage(msg);
});

function status(text) {
  $("status").className = "status";
  $("status").textContent = text;
}
function fail(text) {
  $("status").className = "status err";
  $("status").textContent = text;
}

function show(r, html) {
  const s = r.scores;
  if (lastUrl) URL.revokeObjectURL(lastUrl);
  lastUrl = URL.createObjectURL(new Blob([html], { type: "text/html" }));
  const slug = (r.target.contractName || r.target.label).replace(/[^\w.-]+/g, "_").slice(0, 60);
  const notes = [];
  if (r.stats.missingImports?.length) notes.push(`${r.stats.missingImports.length} import${r.stats.missingImports.length > 1 ? "s" : ""} could not be fetched (${esc(r.stats.missingImports.slice(0, 3).join(", "))}${r.stats.missingImports.length > 3 ? "…" : ""}), so checks inherited from ${r.stats.missingImports.length > 1 ? "them" : "it"} are unknown.`);
  if (r.stats.parseErrors.length) notes.push(`${r.stats.parseErrors.length} file${r.stats.parseErrors.length > 1 ? "s" : ""} did not parse: ${esc(r.stats.parseErrors[0].error)}`);
  if (r.target.truncated) notes.push("GitHub returned a partial file list for this large repository; some files may be missing.");
  $("summary").innerHTML = `
    <b class="sc g${esc(s.grade)}">${s.overall}</b>
    <div><strong>${esc(r.target.label)}</strong>
      <small>Grade ${esc(s.grade)} · ${r.stats.files} file${r.stats.files > 1 ? "s" : ""} · ${r.stats.loc.toLocaleString()} lines · ${r.stats.contracts} contract${r.stats.contracts > 1 ? "s" : ""} · ${r.stats.seconds.toFixed(1)} s</small>
      <span class="sev"><i class="H">${s.counts.High} high</i><i class="M">${s.counts.Medium} medium</i><i class="L">${s.counts.Low} low</i></span>
      ${notes.map((n) => `<p class="note">${n}</p>`).join("")}
    </div>
    <div class="acts">
      <a class="btn" href="${lastUrl}" target="_blank" rel="noopener">Open full report</a>
      <a class="btn ghost" href="${lastUrl}" download="${esc(slug)}.html">Download HTML</a>
      <a class="btn ghost" href="${URL.createObjectURL(new Blob([JSON.stringify(r, null, 2)], { type: "application/json" }))}" download="${esc(slug)}.json">Download JSON</a>
    </div>`;
  $("frame").srcdoc = html;
  $("result").hidden = false;
  $("result").scrollIntoView({ behavior: "smooth", block: "start" });
}
