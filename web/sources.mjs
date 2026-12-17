// Gather Solidity sources in the browser: pasted/uploaded code, a public GitHub
// repo, or a contract verified on Sourcify. Imports from common libraries are
// fetched from GitHub so inherited checks and library calls resolve.
// Fetched and pasted code is data only: it is parsed, never compiled or run.

const OZ = "v5.7.0";
const OZ_FALLBACK = "v4.9.6"; // pre-5.0 import paths (security/, utils/Counters, ...)
const LIBS = [
  { re: /^@openzeppelin\/contracts-upgradeable\//, repo: "OpenZeppelin/openzeppelin-contracts-upgradeable", dir: "contracts/" },
  { re: /^@openzeppelin\/contracts\//, repo: "OpenZeppelin/openzeppelin-contracts", dir: "contracts/" },
  { re: /^solady\/(?:src\/)?/, repo: "Vectorized/solady", ref: "main", dir: "src/" },
  { re: /^solmate\/(?:src\/)?/, repo: "transmissions11/solmate", ref: "main", dir: "src/" },
];
const EXCLUDED_DIRS = new Set([
  "test", "tests", "mock", "mocks", "script", "scripts", "lib", "node_modules",
  "certora", "fv", "echidna", "halmos", "out", "cache", "artifacts",
  "broadcast", "fuzzing", "invariants", "audits", "docs", "example", "examples",
]);
const EXPLORER_CHAINS = {
  "etherscan.io": 1, "sepolia.etherscan.io": 11155111, "holesky.etherscan.io": 17000,
  "basescan.org": 8453, "arbiscan.io": 42161, "optimistic.etherscan.io": 10,
  "polygonscan.com": 137, "bscscan.com": 56, "snowtrace.io": 43114,
  "gnosisscan.io": 100, "lineascan.build": 59144, "scrollscan.com": 534352,
};
const MAX_FILES = 600;
const MAX_IMPORTS = 400;

const IMPORT_RE = /^\s*import\s+(?:[^"';]*?\bfrom\s+)?["']([^"']+)["']/gm;
const importsOf = (src) => [...src.replace(/\/\*[\s\S]*?\*\//g, "").matchAll(IMPORT_RE)].map((m) => m[1]);

function normalize(p) {
  const out = [];
  for (const part of p.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return out.join("/");
}
const dirname = (p) => p.split("/").slice(0, -1).join("/");

async function text(url) {
  const res = await fetch(url);
  if (!res.ok) throw Object.assign(new Error(`${url} -> HTTP ${res.status}`), { status: res.status });
  return res.text();
}
async function json(url) {
  const res = await fetch(url, { headers: { accept: "application/json" } });
  if (!res.ok) {
    const remaining = res.headers.get("x-ratelimit-remaining");
    if (res.status === 403 && remaining === "0") throw new Error("GitHub's API limit for anonymous visitors (60 requests an hour) is used up. Try again later, or paste the code instead.");
    if (res.status === 404) throw new Error(`Not found: ${url.replace(/\?.*/, "")}. Is the repository public and the path right?`);
    throw new Error(`${url.replace(/\?.*/, "")} -> HTTP ${res.status}`);
  }
  return res.json();
}

async function pool(items, n, fn) {
  const out = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) {
      const k = i++;
      out[k] = await fn(items[k], k);
    }
  }));
  return out;
}

// Follow imports from `units`, fetching what a resolver can find.
// `resolveLocal(path)` returns a fetch function for repo-internal paths, or null.
async function followImports(units, { resolveLocal = () => null, progress = () => {} } = {}) {
  const have = new Map(units.map((u) => [u.file, u]));
  const deps = [];
  const missing = new Set();
  const libVersion = new Map();
  let queue = units.map((u) => u.file);
  while (queue.length && deps.length < MAX_IMPORTS) {
    const wanted = new Map();
    for (const file of queue) {
      for (const imp of importsOf(have.get(file).src)) {
        const logical = imp.startsWith(".") ? normalize(dirname(file) + "/" + imp) : normalize(imp);
        if (!have.has(logical) && !wanted.has(logical)) wanted.set(logical, file);
      }
    }
    const list = [...wanted.keys()].slice(0, MAX_IMPORTS - deps.length);
    progress(`Fetching ${list.length} imported file${list.length === 1 ? "" : "s"}…`);
    const got = await pool(list, 12, async (logical) => {
      const lib = LIBS.find((l) => l.re.test(logical));
      try {
        if (lib) {
          const rest = logical.replace(lib.re, "");
          const refs = lib.ref ? [lib.ref] : libVersion.has(lib.repo) ? [libVersion.get(lib.repo)] : [OZ, OZ_FALLBACK];
          for (const ref of refs) {
            try {
              const src = await text(`https://raw.githubusercontent.com/${lib.repo}/${ref}/${lib.dir}${rest}`);
              if (!lib.ref) libVersion.set(lib.repo, ref);
              return { file: logical, src };
            } catch (e) {
              if (e.status !== 404) throw e;
            }
          }
          return null;
        }
        const local = resolveLocal(logical);
        return local ? { file: local.file, src: await local.fetch() } : null;
      } catch {
        return null;
      }
    });
    queue = [];
    got.forEach((u, i) => {
      if (!u) return missing.add(list[i]);
      if (have.has(u.file)) return;
      have.set(u.file, u);
      // an import of `x.sol` may resolve to a differently-named local path; record both
      if (u.file !== list[i]) have.set(list[i], u);
      deps.push(u);
      queue.push(u.file);
    });
  }
  return { deps, missing: [...missing], libVersions: Object.fromEntries(libVersion) };
}

// ---------------- pasted / uploaded code ----------------
export async function fromPaste(files, progress) {
  const units = files.map((f) => ({ file: normalize(f.name) || "Contract.sol", src: f.src }));
  const names = units.map((u) => u.file);
  const { deps, missing, libVersions } = await followImports(units, { progress });
  // name the report after the contract when there is one; several contracts make it "Pasted code"
  const found = units.flatMap((u) => [...u.src.matchAll(/^\s*contract\s+([A-Za-z_$][\w$]*)/gm)].map((m) => m[1]));
  const main = found.length === 1 ? found[0] : null;
  return {
    units, deps, missing,
    input: names.length === 1 ? names[0] : `${names.length} files`,
    label: main ? `${main} (pasted code)` : "Pasted code",
    meta: { kind: "pasted", contractName: main || null, libVersions },
  };
}

// ---------------- GitHub ----------------
export function parseGithub(s) {
  const m = s.trim().match(/^https?:\/\/github\.com\/([^/]+)\/([^/#?]+)(?:\/(tree|blob)\/([^/]+)(?:\/(.*?))?)?\/?(?:[#?].*)?$/);
  if (!m) return null;
  return { owner: m[1], repo: m[2].replace(/\.git$/, ""), ref: m[4] || null, subpath: (m[5] || "").replace(/\/$/, ""), single: m[3] === "blob" };
}

export async function fromGithub(url, progress) {
  const t = parseGithub(url);
  if (!t) throw new Error("Use a github.com URL, for example https://github.com/OpenZeppelin/openzeppelin-contracts/tree/master/contracts");
  const api = `https://api.github.com/repos/${t.owner}/${t.repo}`;
  progress("Reading the repository on GitHub…");
  const ref = t.ref || (await json(api)).default_branch;
  const commit = (await json(`${api}/commits/${encodeURIComponent(ref)}`)).sha;
  const tree = await json(`${api}/git/trees/${commit}?recursive=1`);
  const paths = new Set(tree.tree.filter((e) => e.type === "blob" && e.path.endsWith(".sol")).map((e) => e.path));
  const raw = (p) => () => text(`https://raw.githubusercontent.com/${t.owner}/${t.repo}/${commit}/${p.split("/").map(encodeURIComponent).join("/")}`);

  const prefix = t.subpath ? t.subpath + "/" : "";
  let inScope;
  if (t.single) {
    if (!paths.has(t.subpath)) throw new Error(`${t.subpath} is not a Solidity file in that repository`);
    inScope = [t.subpath];
  } else {
    inScope = [...paths].filter((p) => {
      if (!p.startsWith(prefix)) return false;
      const parts = p.slice(prefix.length).split("/");
      const base = parts.pop();
      if (parts.some((d) => EXCLUDED_DIRS.has(d.toLowerCase()) || d.startsWith("."))) return false;
      return !/\.(t|s)\.sol$/.test(base) && !/^(Mock|Test)/.test(base);
    }).sort();
  }
  if (!inScope.length) throw new Error("No Solidity files found at that path (tests, mocks, scripts and lib/ are skipped).");
  if (inScope.length > MAX_FILES) throw new Error(`That path has ${inScope.length} Solidity files; the web version handles up to ${MAX_FILES}. Point the URL at a subfolder, or run the CLI.`);

  progress(`Downloading ${inScope.length} Solidity file${inScope.length === 1 ? "" : "s"}…`);
  const units = await pool(inScope, 16, async (p) => ({ file: p, src: await raw(p)() }));

  // repo-internal imports: exact path, a lib/ checkout, or a unique suffix match (remappings)
  const all = [...paths];
  const resolveLocal = (logical) => {
    let hit = paths.has(logical) ? logical : null;
    if (!hit) {
      const tails = all.filter((p) => p.endsWith("/" + logical));
      if (tails.length === 1) hit = tails[0];
    }
    return hit ? { file: hit, fetch: raw(hit) } : null;
  };
  const { deps, missing, libVersions } = await followImports(units, { resolveLocal, progress });
  return {
    units, deps, missing,
    input: url.trim(),
    label: `${t.owner}/${t.repo}${t.subpath ? "/" + t.subpath : ""}`,
    meta: { kind: "github", url: `https://github.com/${t.owner}/${t.repo}`, ref: t.ref || "default branch", commit, truncated: !!tree.truncated, libVersions },
  };
}

// ---------------- verified contracts (Sourcify) ----------------
export function parseAddress(s, chainOverride) {
  s = s.trim();
  let m = s.match(/^https?:\/\/([a-z.]+)\/(?:address|token)\/(0x[0-9a-fA-F]{40})/);
  if (m) {
    const chainId = chainOverride || EXPLORER_CHAINS[m[1]];
    if (!chainId) throw new Error(`Unknown explorer ${m[1]}: pick the chain from the list instead`);
    return { chainId: Number(chainId), address: m[2] };
  }
  m = s.match(/^(?:(\d+):)?(0x[0-9a-fA-F]{40})$/);
  if (m) return { chainId: Number(m[1] || chainOverride || 1), address: m[2] };
  return null;
}

async function sourcify(chainId, address) {
  const res = await fetch(`https://sourcify.dev/server/v2/contract/${chainId}/${address}?fields=sources,compilation,proxyResolution`);
  if (res.status === 404) throw new Error(`${address} has no verified source on Sourcify for chain ${chainId}. Paste the code instead.`);
  if (!res.ok) throw new Error(`Sourcify -> HTTP ${res.status}`);
  const j = await res.json();
  const sources = {};
  for (const [k, v] of Object.entries(j.sources || {})) sources[k] = v.content;
  const impls = j.proxyResolution?.implementations || [];
  return { name: j.compilation?.name, compiler: j.compilation?.compilerVersion, sources, implementation: j.proxyResolution?.isProxy && impls[0] ? impls[0].address : null };
}

export async function fromVerified(input, chainOverride, progress) {
  const t = parseAddress(input, chainOverride);
  if (!t) throw new Error("Enter an address (0x…), chainId:0x…, or an explorer link such as https://etherscan.io/address/0x…");
  progress(`Fetching verified source from Sourcify (chain ${t.chainId})…`);
  const loaded = await sourcify(t.chainId, t.address);
  let impl = null;
  if (loaded.implementation && loaded.implementation.toLowerCase() !== t.address.toLowerCase()) {
    progress("Proxy found: fetching the implementation…");
    try { impl = await sourcify(t.chainId, loaded.implementation); } catch { impl = null; }
  }
  const depMarker = /\/(@openzeppelin|@uniswap|@chainlink|solmate|solady|forge-std|node_modules|lib)\//;
  const units = [];
  const add = (set, prefix) => {
    for (const [rel, src] of Object.entries(set.sources)) {
      const file = `${prefix}/${normalize(rel)}`;
      if (!file.endsWith(".sol") || /\/(test|mocks?)\//i.test(file)) continue;
      units.push({ file, src, dep: depMarker.test("/" + file) });
    }
  };
  add(loaded, impl ? "proxy" : "contract");
  if (impl) add(impl, "implementation");
  const main = impl || loaded;
  return {
    units, deps: [], missing: [],
    input: `${t.chainId}:${t.address}`,
    label: `${main.name || "contract"} @ ${t.chainId}:${t.address}`,
    meta: { kind: "verified", chainId: t.chainId, address: t.address, source: "sourcify", contractName: main.name, compiler: main.compiler, implementation: impl ? loaded.implementation : null, proxyName: impl ? loaded.name : null },
  };
}
