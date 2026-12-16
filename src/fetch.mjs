// Source acquisition: public GitHub repos (whole repo, subtree or single file)
// and verified contracts (Sourcify, or Etherscan v2 when ETHERSCAN_API_KEY is set).
//
// Fetched code is treated as data only: it is parsed, never compiled or executed.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const EXCLUDED_DIRS = new Set([
  "test", "tests", "mock", "mocks", "script", "scripts", "lib", "node_modules",
  "certora", "fv", "echidna", "halmos", "out", "cache", "artifacts", ".git",
  "broadcast", "fuzzing", "invariants", "audits", "docs", "example", "examples",
]);

const EXPLORER_CHAINS = {
  "etherscan.io": 1, "sepolia.etherscan.io": 11155111, "holesky.etherscan.io": 17000,
  "basescan.org": 8453, "arbiscan.io": 42161, "optimistic.etherscan.io": 10,
  "polygonscan.com": 137, "bscscan.com": 56, "snowtrace.io": 43114,
  "gnosisscan.io": 100, "lineascan.build": 59144, "scrollscan.com": 534352,
};

export function classifyTarget(input, chainOverride) {
  const s = input.trim();
  let m = s.match(/^https?:\/\/github\.com\/([^/]+)\/([^/#?]+)(?:\/(tree|blob)\/([^/]+)(?:\/(.*))?)?/);
  if (m) {
    return { kind: "github", owner: m[1], repo: m[2].replace(/\.git$/, ""), ref: m[4] || null, subpath: m[5] || "", single: m[3] === "blob" };
  }
  m = s.match(/^https?:\/\/([a-z.]+)\/(?:address|token)\/(0x[0-9a-fA-F]{40})/);
  if (m) {
    const chainId = chainOverride || EXPLORER_CHAINS[m[1]];
    if (!chainId) throw new Error(`Unknown explorer host ${m[1]}; pass --chain <id>`);
    return { kind: "verified", chainId: Number(chainId), address: m[2] };
  }
  m = s.match(/^(?:(\d+):)?(0x[0-9a-fA-F]{40})$/);
  if (m) return { kind: "verified", chainId: Number(m[1] || chainOverride || 1), address: m[2] };
  if (fs.existsSync(s)) return { kind: "local", dir: path.resolve(s) };
  throw new Error(`Cannot interpret target: ${input}`);
}

export async function acquire(target, cacheDir) {
  fs.mkdirSync(cacheDir, { recursive: true });
  if (target.kind === "github") return acquireGithub(target, cacheDir);
  if (target.kind === "verified") return acquireVerified(target, cacheDir);
  return { label: path.basename(target.dir), root: target.dir, files: listSol(target.dir), meta: { kind: "local" } };
}

function acquireGithub(t, cacheDir) {
  const slug = `${t.owner}__${t.repo}__${(t.ref || "HEAD").replace(/[^\w.-]/g, "_")}`;
  const dir = path.join(cacheDir, slug);
  if (!fs.existsSync(path.join(dir, ".git"))) {
    const args = ["clone", "--depth", "1", "--quiet"];
    if (t.ref) args.push("--branch", t.ref);
    args.push(`https://github.com/${t.owner}/${t.repo}.git`, dir);
    execFileSync("git", args, { stdio: ["ignore", "ignore", "pipe"], env: { ...process.env, GIT_TERMINAL_PROMPT: "0" } });
  }
  const commit = execFileSync("git", ["-C", dir, "rev-parse", "HEAD"]).toString().trim();
  const scanRoot = path.join(dir, t.subpath || "");
  if (!scanRoot.startsWith(dir)) throw new Error("Path escapes repository");
  const files = t.single ? [scanRoot] : listSol(scanRoot);
  return {
    label: `${t.owner}/${t.repo}${t.subpath ? "/" + t.subpath : ""}`,
    root: dir,
    files,
    meta: { kind: "github", url: `https://github.com/${t.owner}/${t.repo}`, ref: t.ref || "default branch", commit },
  };
}

export function listSol(root) {
  const out = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.isSymbolicLink()) continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) {
        if (!EXCLUDED_DIRS.has(e.name.toLowerCase()) && !e.name.startsWith(".")) walk(p);
      } else if (e.name.endsWith(".sol") && !/\.(t|s)\.sol$/.test(e.name) && !/^(Mock|Test)/.test(e.name)) {
        out.push(p);
      }
    }
  };
  if (fs.statSync(root).isFile()) return [root];
  walk(root);
  return out.sort();
}

async function getJson(url) {
  const res = await fetch(url, { headers: { "user-agent": "threatscope/0.1" } });
  if (!res.ok) throw new Error(`${url.replace(/apikey=[^&]+/, "apikey=***")} -> HTTP ${res.status}`);
  return res.json();
}

async function acquireVerified(t, cacheDir) {
  const dir = path.join(cacheDir, `verified__${t.chainId}__${t.address.toLowerCase()}`);
  const loaded = process.env.ETHERSCAN_API_KEY
    ? await fromEtherscan(t.chainId, t.address)
    : await fromSourcify(t.chainId, t.address);

  // Follow a proxy to its implementation, so the logic contract is what gets analyzed.
  let impl = null;
  if (loaded.implementation && loaded.implementation.toLowerCase() !== t.address.toLowerCase()) {
    try {
      impl = process.env.ETHERSCAN_API_KEY
        ? await fromEtherscan(t.chainId, loaded.implementation)
        : await fromSourcify(t.chainId, loaded.implementation);
    } catch (e) {
      impl = null;
    }
  }

  const written = [];
  const writeSet = (set, prefix) => {
    for (const [rel, content] of Object.entries(set.sources)) {
      const safe = rel.replace(/^(\.\.\/|\/)+/g, "").replace(/\.\.\//g, "");
      const p = path.join(dir, prefix, safe);
      if (!p.startsWith(dir)) continue;
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, content);
      written.push(p);
    }
  };
  writeSet(loaded, impl ? "proxy" : "contract");
  if (impl) writeSet(impl, "implementation");

  const main = impl || loaded;
  return {
    label: `${main.name || "contract"} @ ${t.chainId}:${t.address}`,
    root: dir,
    files: written.filter((f) => f.endsWith(".sol") && !/\/(test|mocks?)\//i.test(f)),
    meta: {
      kind: "verified", chainId: t.chainId, address: t.address, source: loaded.source,
      contractName: main.name, compiler: main.compiler, implementation: impl ? loaded.implementation : null,
      proxyName: impl ? loaded.name : null,
    },
    focusContracts: [main.name, impl ? loaded.name : null].filter(Boolean),
  };
}

async function fromSourcify(chainId, address) {
  const url = `https://sourcify.dev/server/v2/contract/${chainId}/${address}?fields=sources,compilation,proxyResolution`;
  const j = await getJson(url);
  const sources = {};
  for (const [k, v] of Object.entries(j.sources || {})) sources[k] = v.content;
  const impls = j.proxyResolution?.implementations || [];
  return {
    source: "sourcify",
    name: j.compilation?.name,
    compiler: j.compilation?.compilerVersion,
    sources,
    implementation: j.proxyResolution?.isProxy && impls[0] ? impls[0].address : null,
  };
}

async function fromEtherscan(chainId, address) {
  const url = `https://api.etherscan.io/v2/api?chainid=${chainId}&module=contract&action=getsourcecode&address=${address}&apikey=${process.env.ETHERSCAN_API_KEY}`;
  const j = await getJson(url);
  const r = j.result?.[0];
  if (!r || !r.SourceCode) throw new Error(`Contract ${address} is not verified on chain ${chainId}`);
  let sources = {};
  let code = r.SourceCode.trim();
  if (code.startsWith("{{")) code = code.slice(1, -1);
  if (code.startsWith("{")) {
    const parsed = JSON.parse(code);
    for (const [k, v] of Object.entries(parsed.sources || parsed)) sources[k] = v.content;
  } else {
    sources[`${r.ContractName}.sol`] = code;
  }
  return {
    source: "etherscan",
    name: r.ContractName,
    compiler: r.CompilerVersion,
    sources,
    implementation: r.Proxy === "1" && r.Implementation ? r.Implementation : null,
  };
}
