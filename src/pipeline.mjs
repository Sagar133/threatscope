// Model -> analysis -> threat model -> score -> report object.
// No filesystem or network access: shared by the CLI and the web page.
import { analyze } from "./analyze.mjs";
import { buildThreatModel, score } from "./threat.mjs";
import { buildGraphs } from "./report.mjs";

export const VERSION = "0.1.0";

export function buildReport(model, { input, label, meta = {}, src = {}, opts = {}, t0 = Date.now() } = {}) {
  const analysis = analyze(model, opts);
  const threat = buildThreatModel(model, analysis, src);
  const scores = score(analysis, threat, model.loc);
  const graphs = buildGraphs(model, analysis, src);
  const report = {
    tool: { name: "threatscope", version: VERSION },
    generatedAt: new Date().toISOString(),
    target: { input, label, ...meta },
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
    findings: analysis.findings.map(({ originId, ...rest }) => rest),
    graphs,
    ai: null,
  };
  return { report, analysis, threat, scores };
}
