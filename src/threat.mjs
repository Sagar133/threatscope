// Threat model (actors, assets, trust boundaries, STRIDE threats) and scoring.

const has = (lin, ...names) => names.some((n) => lin.includes(n));

export function detectFeatures(analysis) {
  const f = {};
  for (const r of analysis.results) {
    const lin = r.lin;
    const fnames = new Set(r.entries.map((e) => e.decl.name));
    const set = (k) => (f[k] ||= []).push(r.contract.name);
    if (has(lin, "ERC20", "ERC20Upgradeable") || (fnames.has("transferFrom") && fnames.has("approve") && fnames.has("allowance"))) set("ERC20");
    if (has(lin, "ERC721", "ERC721Upgradeable") || fnames.has("safeTransferFrom") && fnames.has("ownerOf")) set("ERC721");
    if (has(lin, "ERC1155", "ERC1155Upgradeable") || fnames.has("safeBatchTransferFrom")) set("ERC1155");
    if (has(lin, "ERC4626", "ERC4626Upgradeable") || (fnames.has("deposit") && fnames.has("redeem") && fnames.has("convertToShares"))) set("ERC4626");
    if (has(lin, "Governor", "GovernorUpgradeable") || fnames.has("propose") && fnames.has("castVote")) set("Governor");
    if (has(lin, "TimelockController", "TimelockControllerUpgradeable") || fnames.has("scheduleBatch")) set("Timelock");
    if (has(lin, "AccessControl", "AccessControlUpgradeable", "AccessControlDefaultAdminRules", "AccessControlEnumerable")) set("AccessControl");
    if (has(lin, "AccessManager", "AccessManaged") || fnames.has("setTargetFunctionRole")) set("AccessManager");
    if (has(lin, "Ownable", "OwnableUpgradeable", "Ownable2Step", "Ownable2StepUpgradeable")) set("Ownable");
    if (has(lin, "UUPSUpgradeable") || fnames.has("upgradeToAndCall")) set("Upgradeable (UUPS)");
    if (has(lin, "TransparentUpgradeableProxy", "ProxyAdmin", "BeaconProxy", "UpgradeableBeacon", "ERC1967Proxy", "Proxy")) set("Proxy");
    if (has(lin, "Initializable")) set("Initializable");
    if (has(lin, "Pausable", "PausableUpgradeable", "ERC20Pausable", "ERC721Pausable", "ERC1155Pausable")) set("Pausable");
    if (has(lin, "ReentrancyGuard", "ReentrancyGuardTransient", "ReentrancyGuardUpgradeable")) set("ReentrancyGuard");
    if (has(lin, "EIP712", "EIP712Upgradeable")) set("EIP712");
    if (has(lin, "Nonces", "NoncesUpgradeable", "NoncesKeyed")) set("Nonces");
    if (has(lin, "ERC2771Context", "ERC2771ContextUpgradeable")) set("ERC2771 (meta-tx)");
    if (has(lin, "ERC2771Forwarder")) set("Forwarder");
    if (has(lin, "Multicall", "MulticallUpgradeable") || fnames.has("multicall")) set("Multicall");
    if (has(lin, "ERC20Permit", "ERC20PermitUpgradeable") || fnames.has("permit")) set("Permit");
    if (has(lin, "Votes", "ERC20Votes", "ERC721Votes", "VotesUpgradeable")) set("Votes");
    if (fnames.has("validateUserOp") || has(lin, "Account", "AccountERC7579")) set("Account abstraction (4337)");
    if (has(lin, "BaseHook") || fnames.has("beforeSwap") || fnames.has("afterSwap")) set("Uniswap v4 hook");
    if (fnames.has("flashLoan") || has(lin, "ERC20FlashMint", "ERC3156FlashLender")) set("Flash loans");
    if (r.entries.some((e) => e.trace.some((o) => o.member === "latestRoundData" || o.member === "latestAnswer"))) set("Chainlink oracle");
    if (r.entries.some((e) => e.payable)) set("Accepts ETH");
  }
  for (const k of Object.keys(f)) f[k] = [...new Set(f[k])];
  return f;
}

const ASSET_RULES = [
  { id: "eth", name: "Native ETH held by the contracts", test: (o) => o.k === "call" && ((o.kind === "lowlevel" && o.value) || /^(sendValue|functionCallWithValue)$/.test(o.name || o.member || "")) },
  { id: "custody", name: "Tokens in custody (ERC20/721/1155 held by the contract)", test: (o) => o.k === "call" && o.kind === "external" && /^(transfer|transferFrom|safeTransfer|safeTransferFrom|safeBatchTransferFrom|forceApprove|approve|safeIncreaseAllowance)$/.test(o.member) && o.argc >= 2 },
  { id: "ledger", name: "Token ledger: balances, allowances, supply, ownership", test: (o) => o.k === "write" && /balance|allowance|approv|supply|_owners|shares|operator/i.test(o.path) },
  { id: "roles", name: "Ownership and role assignments", test: (o) => o.k === "write" && /role|owner|admin|pendingOwner|guardian|_members|authority/i.test(o.path) },
  { id: "upgrade", name: "Implementation / upgrade pointer", test: (o) => (o.k === "call" && /^(upgradeToAndCall|_upgradeToAndCallUUPS|_setImplementation|_setBeacon|upgradeBeaconToAndCall)$/.test(o.name || o.member || "")) },
  { id: "governance", name: "Proposals, votes and delegated voting power", test: (o) => o.k === "write" && /proposal|vote|checkpoint|delegat|_queue|timestamps/i.test(o.path) },
  { id: "liveness", name: "Pause switch / system liveness", test: (o) => o.k === "write" && /paus/i.test(o.path) },
  { id: "config", name: "Security-relevant configuration (fees, limits, oracles, delays)", test: (o) => o.k === "write" && /fee|oracle|treasury|delay|threshold|quorum|cap|limit|rate|price|forwarder|signer|whitelist|allowlist|blocklist|target|schedule|minDelay|expir/i.test(o.path) },
  { id: "nonces", name: "Nonces and signature state", test: (o) => o.k === "write" && /nonce|usedHash|_used/i.test(o.path) },
];

export function buildThreatModel(model, analysis, src) {
  const features = detectFeatures(analysis);
  const leaves = analysis.results.filter((r) => r.leaf && !r.isLibrary);
  const allEntries = leaves.flatMap((r) => r.entries.filter((e) => !e.isView).map((e) => ({ ...e, ctx: r.contract.name })));

  // --- assets and who can touch them ---
  const assets = [];
  for (const rule of ASSET_RULES) {
    const touching = allEntries.filter((e) => e.trace.some(rule.test));
    if (!touching.length) continue;
    const byGate = {};
    for (const e of touching) (byGate[e.gate.level] ||= new Set()).add(`${e.ctx}.${e.decl.name}`);
    assets.push({
      id: rule.id,
      name: rule.name,
      entryPoints: touching.length,
      byGate: Object.fromEntries(Object.entries(byGate).map(([k, v]) => [k, [...v].slice(0, 30)])),
      exposure: byGate.permissionless ? "public" : byGate["caller-scoped"] || byGate["asset-owner"] ? "user-scoped" : byGate.signature ? "signature" : "privileged",
    });
  }

  // --- actors ---
  const actors = [];
  const gates = {};
  for (const e of allEntries) (gates[e.gate.level] ||= []).push(`${e.ctx}.${e.decl.name}`);
  actors.push({ name: "Anyone (incl. attacker contracts / MEV searchers)", trust: "untrusted", entryPoints: (gates.permissionless || []).length, note: "Can call every permissionless entry point, in any order, atomically with flash-loaned capital." });
  if (gates["caller-scoped"] || gates["asset-owner"]) actors.push({ name: "Users acting on their own positions", trust: "untrusted", entryPoints: (gates["caller-scoped"] || []).length + (gates["asset-owner"] || []).length, note: "Gated by msg.sender, ownership or allowance." });
  const roleMap = {};
  for (const e of allEntries.filter((x) => x.gate.level === "privileged")) for (const role of e.gate.roles.length ? e.gate.roles : ["(unnamed gate)"]) (roleMap[role] ||= new Set()).add(`${e.ctx}.${e.decl.name}`);
  for (const [role, fns] of Object.entries(roleMap)) actors.push({ name: `Role: ${role}`, trust: "trusted", entryPoints: fns.size, functions: [...fns].slice(0, 20), note: "Privileged; compromise or misuse affects every user." });
  if (gates["trusted-caller"]) {
    const names = [...new Set(allEntries.filter((e) => e.gate.level === "trusted-caller").flatMap((e) => e.gate.roles))];
    actors.push({ name: `Trusted protocol caller (${names.slice(0, 3).join(", ")})`, trust: "trusted contract", entryPoints: gates["trusted-caller"].length, functions: gates["trusted-caller"].slice(0, 12), note: "Callbacks restricted to a specific protocol contract; safety depends on that contract and on what users can make it call." });
  }
  if (gates.signature) actors.push({ name: "Off-chain signers / relayers", trust: "semi-trusted", entryPoints: gates.signature.length, functions: gates.signature.slice(0, 12), note: "Authority comes from signatures, not msg.sender." });
  if (gates.deferred) actors.push({ name: "Inheriting contract's chosen authority", trust: "deferred", entryPoints: gates.deferred.length, functions: gates.deferred.slice(0, 12), note: "Access control is delegated to a virtual hook that the deploying team must implement." });
  if (gates["init-only"]) actors.push({ name: "Deployer / initializer", trust: "trusted once", entryPoints: gates["init-only"].length, functions: gates["init-only"].slice(0, 12), note: "Initialization front-running is the risk window." });
  if (features["ERC2771 (meta-tx)"]) actors.push({ name: "Trusted forwarder", trust: "trusted", entryPoints: 0, note: "Can set _msgSender() to any address for forwarded calls." });

  // --- trust boundaries (external call sites) ---
  const boundaryKinds = {
    "Token contracts (transfer/approve)": (o) => o.k === "call" && o.kind === "external" && /^(transfer|transferFrom|safeTransfer|safeTransferFrom|approve|forceApprove|permit)$/.test(o.member) && !o.resolved,
    "Receiver hooks (onERC*Received, callbacks)": (o) => o.k === "call" && o.kind === "external" && /^(onERC721Received|onERC1155Received|onERC1155BatchReceived|onFlashLoan|tokensReceived|onTransferReceived|isValidSignature)$/.test(o.member),
    "Arbitrary targets (low-level call)": (o) => o.k === "call" && o.kind === "lowlevel" && o.lowlevel === "call",
    "delegatecall": (o) => o.k === "call" && o.kind === "lowlevel" && o.lowlevel === "delegatecall",
    "Oracles": (o) => o.k === "call" && /^(latestRoundData|latestAnswer|getPrice|consult|observe)$/.test(o.member || ""),
    "Other external contracts": (o) => o.k === "call" && o.kind === "external" && !o.resolved && !/^(transfer|transferFrom|safeTransfer|safeTransferFrom|approve|forceApprove|permit|onERC721Received|onERC1155Received|onERC1155BatchReceived|onFlashLoan|isValidSignature|latestRoundData)$/.test(o.member),
  };
  const boundaries = [];
  for (const [name, test] of Object.entries(boundaryKinds)) {
    const sites = new Map();
    for (const e of allEntries) for (const o of e.trace) if (test(o)) sites.set(`${o.origin.file}:${o.line}`, `${o.origin.contract}.${o.origin.name}`);
    if (sites.size) boundaries.push({ name, sites: sites.size, examples: [...sites.entries()].slice(0, 6).map(([loc, fn]) => `${fn} (${loc})`) });
  }

  // --- STRIDE threats ---
  const findings = analysis.findings;
  const fIds = (det) => findings.filter((f) => det.includes(f.detector)).map((f) => f.id);
  const threats = [];
  const T = (stride, title, actor, asset, vector, mitigations, residual, related = []) => threats.push({ stride, title, actor, asset, vector, mitigations, residual, related });
  const present = (k) => !!features[k];

  if (present("Upgradeable (UUPS)") || present("Proxy")) {
    const open = fIds(["open-upgrade"]);
    T("Tampering", "Logic replaced through an upgrade", "Upgrade authority", "All assets; implementation pointer",
      "Authorised upgrader (or anyone, if the hook is open) points the proxy at malicious code.",
      [present("Timelock") ? "Timelock present in scope" : null, "upgrade gated by _authorizeUpgrade / ProxyAdmin"].filter(Boolean),
      open.length ? "High" : present("Timelock") ? "Low" : "Medium", open);
  }
  if (present("Initializable")) {
    const rel = fIds(["unprotected-initializer", "implementation-initializable"]);
    T("Elevation of privilege", "Initializer front-run or re-run", "Anyone", "Ownership and role assignments",
      "Attacker initializes the proxy (between deploy and init) or the bare implementation, and becomes owner.",
      ["initializer / reinitializer modifiers", "_disableInitializers in constructors (check per contract)"], rel.length ? "High" : "Low", rel);
  }
  if (Object.keys(roleMap).length) {
    const powerful = allEntries.filter((e) => e.gate.level === "privileged" && /mint|upgrade|withdraw|sweep|rescue|setFee|setOracle|grantRole|transferOwnership|execute|pause|burn|setDelay|updateDelay|cancel/i.test(e.decl.name));
    T("Elevation of privilege", "Compromised or malicious privileged key", Object.keys(roleMap).join(", "), "Configuration, ledger, custody",
      `Privileged functions such as ${[...new Set(powerful.map((e) => e.decl.name))].slice(0, 6).join(", ") || "role-gated setters"} can change rules or move value.`,
      [present("Timelock") ? "Timelock in scope" : null, present("AccessControl") ? "role separation (AccessControl)" : null, present("AccessManager") ? "AccessManager (delays per function)" : null, present("Ownable") ? "Ownable" : null].filter(Boolean),
      powerful.length > 3 && !present("Timelock") ? "Medium" : "Low", fIds(["centralization"]));
  }
  if (present("AccessControl")) {
    T("Elevation of privilege", "Role-admin chain escalation", "DEFAULT_ADMIN_ROLE holder", "Ownership and role assignments",
      "The admin of a role can grant it to anyone; DEFAULT_ADMIN_ROLE administers itself by default.",
      [analysis.results.some((r) => r.lin.includes("AccessControlDefaultAdminRules")) ? "AccessControlDefaultAdminRules (2-step, delayed admin transfer)" : "role admins configurable via _setRoleAdmin"], "Low");
  }
  if (findings.some((f) => f.detector === "reentrancy-cei") || boundaries.some((b) => /hooks/.test(b.name))) {
    T("Tampering", "Re-entrant callback observes or mutates stale state", "Malicious token / receiver contract", "Ledger and custody",
      "An external call (token hook, receiver check, ETH send) re-enters before state is final; read-only reentrancy can also mislead integrators reading views.",
      [present("ReentrancyGuard") ? "ReentrancyGuard used in scope" : null, "CEI ordering on most paths"].filter(Boolean),
      findings.some((f) => f.detector === "reentrancy-cei" && f.severity !== "Low") ? "Medium" : "Low", fIds(["reentrancy-cei"]));
  }
  if (findings.some((f) => ["arbitrary-call", "delegatecall"].includes(f.detector))) {
    const rel = fIds(["arbitrary-call", "delegatecall"]);
    const worst = findings.filter((f) => rel.includes(f.id)).some((f) => f.severity === "High") ? "High" : findings.filter((f) => rel.includes(f.id)).some((f) => f.severity === "Medium") ? "Medium" : "Low";
    T("Tampering", "Confused deputy via arbitrary call / delegatecall", "Caller of execute-style functions", "Custody, approvals granted to the contract",
      "Caller-chosen target + calldata executes with this contract's identity (and storage for delegatecall).",
      ["gating on the reaching entry points (see findings for each gate)"], worst, rel);
  }
  if (present("ERC2771 (meta-tx)") || present("Forwarder")) {
    T("Spoofing", "Sender spoofing through the trusted forwarder", "Trusted forwarder / relayer", "Anything gated by _msgSender()",
      "A compromised or misconfigured forwarder appends any address; combining ERC2771 with Multicall has caused real exploits (address spoofing via delegatecall).",
      [present("Multicall") ? "Multicall present: verify the ERC2771-aware context suffix handling" : "no Multicall in scope"], present("Multicall") ? "Medium" : "Low");
  }
  if (present("Permit") || allEntries.some((e) => e.gate.signature)) {
    T("Spoofing", "Signature replay or forgery", "Anyone holding a signature", "Nonces and signature state, ledger",
      "Signature reused (same chain, other chain, other contract) or permit front-run to grief a dependent transaction.",
      [present("EIP712") ? "EIP-712 domain separator (chainId, verifyingContract)" : null, present("Nonces") ? "Nonces" : null, "ECDSA library (malleability checks)"].filter(Boolean),
      fIds(["signature-replay", "raw-ecrecover"]).length ? "Medium" : "Low", fIds(["signature-replay", "raw-ecrecover"]));
  }
  if (present("ERC4626")) {
    T("Tampering", "Share-price inflation (first-depositor) attack", "Front-running depositor", "Tokens in custody",
      "Donate assets to the vault right before a victim deposit so their shares round down to ~0.",
      [Object.values(model.sources).some((t) => /_decimalsOffset/.test(t)) ? "virtual shares / _decimalsOffset present" : "check for virtual shares or dead shares"], "Low");
  }
  if (present("Governor")) {
    T("Tampering", "Governance capture", "Large or flash-borrowed voting power", "Proposals and votes; everything the timelock controls",
      "Acquire votes cheaply (borrow, bribe, low quorum) and pass a malicious proposal.",
      ["snapshot-based voting (checkpoints)", present("Timelock") ? "timelock execution delay" : null, "proposal threshold & quorum (configurable)"].filter(Boolean), "Medium");
  }
  if (present("Chainlink oracle")) {
    T("Tampering", "Oracle manipulation or stale price", "Market manipulator / oracle failure", "Custody, ledger",
      "Bad price feeds valuation, liquidation or minting.", [], fIds(["stale-oracle"]).length ? "Medium" : "Low", fIds(["stale-oracle"]));
  }
  if (findings.some((f) => f.detector === "unbounded-loop") || present("Pausable")) {
    T("Denial of service", present("Pausable") ? "Freeze by pauser or gas-bound loops" : "Gas-bound loops", present("Pausable") ? "Pauser role / anyone growing arrays" : "Anyone growing arrays", "System liveness",
      "Operations become impossible: admin pause, or unbounded iteration exceeding the block gas limit.",
      present("Pausable") ? ["pause is privileged"] : [], fIds(["unbounded-loop"]).length ? "Medium" : "Low", fIds(["unbounded-loop"]));
  }
  const missingEvents = fIds(["missing-event"]);
  if (missingEvents.length) {
    T("Repudiation", "Privileged changes without events", "Privileged roles", "Configuration", "Admin actions cannot be monitored or alerted on.", [], "Low", missingEvents);
  }
  if (allEntries.some((e) => e.gate.level === "permissionless" && e.payable) || present("ERC4626") || present("Uniswap v4 hook") || present("Flash loans")) {
    T("Information disclosure", "Public mempool exposes pending actions (MEV)", "Searchers / validators", "User value in flight",
      "Pending deposits, swaps and liquidations are visible and can be sandwiched or back-run.",
      ["slippage / min-out parameters where provided"], "Low");
  }
  if (present("Multicall") && allEntries.some((e) => e.payable)) {
    T("Tampering", "msg.value reuse in batched calls", "Anyone", "Native ETH", "Multicall delegatecalls payable functions, re-using one msg.value.", [], fIds(["msgvalue-loop"]).length ? "High" : "Low", fIds(["msgvalue-loop"]));
  }

  // --- architecture summary ---
  const overview = leaves
    .map((r) => ({
      name: r.contract.name,
      file: r.contract.file,
      abstract: r.contract.abstract,
      inherits: r.lin.slice(1, 12),
      entryPoints: r.entries.filter((e) => !e.isView).length,
      views: r.entries.filter((e) => e.isView).length,
      gates: r.entries.filter((e) => !e.isView).reduce((m, e) => ((m[e.gate.level] = (m[e.gate.level] || 0) + 1), m), {}),
    }))
    .sort((a, b) => b.entryPoints - a.entryPoints);

  return { features, assets, actors, boundaries, threats, overview };
}

// ---------- scoring ----------
const WEIGHT = { High: 12, Medium: 5, Low: 1.5, Info: 0 };
const CONF = { High: 1, Medium: 0.7, Low: 0.4 };
const CATEGORIES = {
  access: { label: "Access control", cap: 30 },
  external: { label: "External calls & reentrancy", cap: 25 },
  signature: { label: "Signatures & randomness", cap: 15 },
  logic: { label: "Logic & arithmetic", cap: 10 },
  centralization: { label: "Centralization", cap: 10 },
  hygiene: { label: "Code hygiene", cap: 10 },
};

export function score(analysis, threat, loc = 1000) {
  const counts = { High: 0, Medium: 0, Low: 0, Info: 0 };
  const penalty = Object.fromEntries(Object.keys(CATEGORIES).map((k) => [k, 0]));
  // Medium/Low findings are normalised by code size so a 40k-line library is not
  // punished for having more code; High findings always count in full.
  const sizeFactor = Math.max(1, Math.sqrt(loc / 3000));
  for (const f of analysis.findings) {
    counts[f.severity]++;
    const w = WEIGHT[f.severity] * CONF[f.confidence];
    penalty[f.category] = (penalty[f.category] || 0) + (f.severity === "High" ? w : w / sizeFactor);
  }
  // centralization: average over leaf contracts that have privileged functions
  const perContract = analysis.results.filter((r) => r.leaf && !r.isLibrary).map((r) => {
    const priv = r.entries.filter((e) => e.gate.level === "privileged" && !e.isView);
    const powerful = priv.filter((e) => /mint|upgrade|withdraw|sweep|rescue|execute|setImplementation|transferOwnership|grantRole|burn/i.test(e.decl.name)).length;
    return priv.length ? Math.min(10, priv.length * 0.4 + powerful * 1.0) : null;
  }).filter((x) => x !== null);
  if (perContract.length) penalty.centralization += (perContract.reduce((a, b) => a + b, 0) / perContract.length) * (threat.features.Timelock ? 0.6 : 1);

  const categories = Object.entries(CATEGORIES).map(([k, v]) => {
    const p = Math.min(v.cap, penalty[k] || 0);
    return { id: k, label: v.label, penalty: +p.toFixed(1), cap: v.cap, score: Math.round(100 - (p / v.cap) * 100) };
  });
  const overall = Math.max(0, Math.round(100 - categories.reduce((s, c) => s + c.penalty, 0)));
  const grade = overall >= 90 ? "A" : overall >= 80 ? "B" : overall >= 70 ? "C" : overall >= 60 ? "D" : "F";
  const residual = threat.threats.reduce((m, t) => ((m[t.residual] = (m[t.residual] || 0) + 1), m), {});
  return {
    overall, grade, counts, categories, residualThreats: residual,
    sizeFactor: +sizeFactor.toFixed(2),
    method: "100 minus per-category penalties. Each finding costs severity weight (High 12, Medium 5, Low 1.5, Info 0) × confidence (High 1, Medium 0.7, Low 0.4); Medium/Low penalties are divided by a size factor √(LOC/3000) (min 1). Each category is capped so one noisy detector cannot dominate. Centralization averages, over contracts with privileged functions, 0.4 per privileged entry point + 1 per value-moving/upgrade power (capped at 10), reduced 40% when a timelock is in scope.",
  };
}
