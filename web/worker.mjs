// Runs the whole audit off the main thread: gather sources, parse, analyze, render.
import { loadSources } from "../src/parse.mjs";
import { buildReport } from "../src/pipeline.mjs";
import { renderHtml } from "../src/report.mjs";
import { fromPaste, fromGithub, fromVerified } from "./sources.mjs";

const progress = (message) => self.postMessage({ type: "progress", message });

self.onmessage = async ({ data }) => {
  const t0 = Date.now();
  try {
    const got =
      data.mode === "github" ? await fromGithub(data.url, progress)
      : data.mode === "verified" ? await fromVerified(data.address, data.chainId, progress)
      : await fromPaste(data.files, progress);
    progress(`Analyzing ${got.units.length} file${got.units.length === 1 ? "" : "s"}…`);
    await new Promise((r) => setTimeout(r));
    const model = loadSources(got.units, got.deps);
    if (!model.contracts.size) throw new Error("No Solidity contract, library or interface found. Paste the full source file, including the pragma and contract declaration.");
    const { report } = buildReport(model, { input: got.input, label: got.label, meta: got.meta, t0 });
    report.stats.missingImports = got.missing;
    self.postMessage({ type: "done", report, html: renderHtml(report) });
  } catch (e) {
    self.postMessage({ type: "error", message: String(e?.message || e) });
  }
};
