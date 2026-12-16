// Semantic layer: C3 linearization, call resolution (virtual dispatch, super,
// libraries and `using for`), entry points, access gates, flattened execution
// sequences, and the detectors that produce findings.

const AUTH_MOD = /^(only[A-Z_]\w*|auth|requiresAuth|restricted|authorized|isAuthorized|ownerOnly|onlyOwnerOrRole|onlyRoleOrOpenRole|onlyAuthorized)$/;
const NOT_AUTH_MOD = /^(onlyProxy|onlyDelegateCall|notDelegated|onlyInitializing|onlyCallback|onlyPoolManager|onlyValidRange|onlyEOA)$/;
const INIT_MOD = /^(initializer|reinitializer|onlyInitializing)$/;
const REENTRANCY_MOD = /^(nonReentrant\w*|noReentrancy|lock|lockReentrancy|reentrancyGuard|nonReentrantView)$/i;
const TRUSTED_MOD = /^only(PoolManager|Vault|Router|Bridge|Gateway|Messenger|Endpoint|Mailbox|Pool|Factory|Hook|Relayer|Portal|Inbox|Outbox|Controller)$/;
const TRUSTED_SENDER = /poolManager|\bvault\b|router|bridge|gateway|messenger|endpoint|mailbox|\bpool\b|factory|portal|inbox/i;
const PAUSE_MOD = /^(whenNotPaused|whenPaused|notPaused)$/;
const AUTH_CALL = /^(_check(Owner|Role|Roles|Auth|Admin|Governance|Sender|Caller|OnlyOwner|ProxyAdmin|Permission|CanCall)|_onlyOwner|_onlyRole|_authorizeUpgrade|_authorize\w*|_requireAuth\w*|_requireOwner|_requireRole|_checkCanCall|canCall|_canCallExtended|_canCallSelf|_executeCheck|_onlyGovernance|_checkGovernor|_requireCallerIsOwner|_checkExecutor|_checkProposer)$/;
const ASSET_AUTH_CALL = /^(_checkAuthorized|_isAuthorized|_spendAllowance|_requireOwned|isApprovedForAll|_checkOnERC721Received|_approve|_useAllowance)$/;
const SIG_CALL = /^(ecrecover|recover|tryRecover|isValidSignatureNow|isValidERC1271SignatureNow|_validateSignature|_isValidSignature|isValidSignature|verify|_verify|_rawSignatureValidation|_signatureIsValid)$/;
const PREAUTH_CALL = /^(hashProposal|getProposalId|_validateStateBitmap|hashOperation|hashOperationBatch|_hashOperation|isOperationReady|_consumeScheduledOp|consumeScheduledOp|_checkSchedule|_beforeExecute|_validateUserOp|_useCheckedNonce)$/;
const AUTHZ_PREDICATE = /authori[sz]ed|trusted|allowed|module|gateway|forwarder|operator|role|admin|owner|executor|relayer|entrypoint|guardian|controller/i;
const NONCE_RE = /claimed|_setClaimed|nonce|_useNonce|_useCheckedNonce|usedHash|usedSignature|_used|deadline|expir|validUntil|validAfter/i;
const VIEW_MEMBERS = /^(balanceOf|allowance|decimals|totalSupply|name|symbol|ownerOf|getApproved|isApprovedForAll|supportsInterface|latestRoundData|latestAnswer|getReserves|slot0|asset|convertTo\w+|preview\w+|max\w+|get\w+|is\w+|has\w+|quote\w*|price\w*|nonces|DOMAIN_SEPARATOR|eip712Domain|clock|CLOCK_MODE|tokenURI|uri|royaltyInfo|implementation|proxiableUUID|owner|isValidSignature|onERC\w+Received)$/;
const TOKEN_MOVE = /^(transfer|transferFrom|safeTransfer|safeTransferFrom|safeBatchTransferFrom|sendValue|safeIncreaseAllowance|safeDecreaseAllowance|forceApprove|approve|mint|burn|withdraw|deposit|redeem)$/;
const HOOK_MEMBERS = /^(onERC721Received|onERC1155Received|onERC1155BatchReceived|tokensReceived|onTransferReceived|onApprovalReceived|onFlashLoan|uniswapV3SwapCallback|unlockCallback)$/;
const SENSITIVE_STATE = /owner|admin|implementation|role|paus|fee|oracle|treasury|govern|minter|signer|beacon|guardian|operator|whitelist|allowlist|blacklist|blocklist|delay|threshold|quorum|cap|limit|rate|price|forwarder|manager|authority|executor|proposer/i;

export function analyze(model, opts = {}) {
  const { contracts } = model;
  const linCache = new Map();

  const linearize = (name, stack = []) => {
    if (linCache.has(name)) return linCache.get(name);
    const c = contracts.get(name);
    if (!c || stack.includes(name)) return [name];
    const bases = c.bases.slice().reverse(); // Solidity: right-most base is most derived
    const seqs = bases.map((b) => linearize(b, [...stack, name]).slice()).concat([bases.slice()]);
    const out = [name];
    while (seqs.some((s) => s.length)) {
      let pick = null;
      for (const s of seqs) {
        if (!s.length) continue;
        const cand = s[0];
        if (!seqs.some((o) => o.indexOf(cand) > 0)) {
          pick = cand;
          break;
        }
      }
      if (!pick) {
        // inconsistent hierarchy (or missing bases): fall back to DFS order
        for (const s of seqs) for (const x of s) if (!out.includes(x)) out.push(x);
        break;
      }
      out.push(pick);
      for (const s of seqs) if (s[0] === pick) s.shift();
    }
    linCache.set(name, out);
    return out;
  };

  const missingBases = new Set();
  for (const c of contracts.values()) for (const b of c.bases) if (!contracts.has(b)) missingBases.add(b);

  // ---------- call resolution ----------
  const findInLin = (lin, name, argc, startIdx = 0) => {
    let fallback = null;
    for (let i = startIdx; i < lin.length; i++) {
      const c = contracts.get(lin[i]);
      if (!c) continue;
      for (const f of c.functions) {
        if (f.name !== name) continue;
        if (argc != null && f.params.length !== argc) {
          fallback ||= f;
          continue;
        }
        if (f.implemented) return f;
        fallback ||= f; // unimplemented virtual hook; keep looking for an implementation further up
      }
    }
    return fallback;
  };

  const usingFor = (lin) => {
    const libs = new Set(model.globalUsing || []);
    for (const n of lin) {
      const c = contracts.get(n);
      if (!c) continue;
      for (const u of c.using) if (u.library) libs.add(u.library);
    }
    return libs;
  };

  const resolveOp = (op, origin, ctxLin) => {
    // Returns { fn, kind } or null
    if (op.kind === "internal") {
      if (contracts.has(op.name)) return null; // type cast / struct ctor
      const originC = contracts.get(origin.contract);
      if (originC?.kind === "library") {
        const f = originC.functions.find((x) => x.name === op.name && x.params.length === op.argc) || originC.functions.find((x) => x.name === op.name);
        if (f) return { fn: f, kind: "internal" };
      }
      const f = findInLin(ctxLin, op.name, op.argc);
      if (f) return { fn: f, kind: "internal" };
      // free function
      for (const c of contracts.values()) if (c.isFree) {
        const g = c.functions.find((x) => x.name === op.name);
        if (g) return { fn: g, kind: "internal" };
      }
      return null;
    }
    if (op.kind === "super") {
      const idx = ctxLin.indexOf(origin.contract);
      const f = findInLin(ctxLin, op.name, op.argc, idx + 1);
      return f ? { fn: f, kind: "super" } : null;
    }
    if (op.kind === "self") {
      const f = findInLin(ctxLin, op.name, null);
      return f ? { fn: f, kind: "self" } : null;
    }
    if (op.kind === "external") {
      // Library.fn(...)
      if (op.maybeLibrary && contracts.get(op.maybeLibrary)?.kind === "library") {
        const lib = contracts.get(op.maybeLibrary);
        const f = lib.functions.find((x) => x.name === op.member && x.params.length === op.argc) || lib.functions.find((x) => x.name === op.member);
        if (f) return { fn: f, kind: "library" };
      }
      // value.fn(...) via `using L for T`
      const originC = contracts.get(origin.contract);
      const libs = usingFor(originC?.kind === "library" ? [origin.contract] : ctxLin);
      if (originC?.kind === "library") libs.add(origin.contract);
      for (const ln of libs) {
        const lib = contracts.get(ln);
        if (!lib) continue;
        const f = lib.functions.find((x) => x.name === op.member && x.params.length === op.argc + 1) || null;
        if (f) return { fn: f, kind: "library" };
      }
      return null;
    }
    return null;
  };

  const fnId = (f) => `${f.contract}.${f.signature}`;

  // Flatten a function into its ordered execution trace, expanding internal calls and modifiers.
  const memo = new Map();
  const flatten = (f, ctxLin, ctxState, depth = 0, seen = new Set()) => {
    const id = fnId(f);
    if (depth > 10 || seen.has(id)) return [];
    const mkey = `${ctxLin[0]}|${id}`;
    if (memo.has(mkey)) return memo.get(mkey);
    const out = [];
    const nextSeen = new Set(seen).add(id);
    const pushOps = (fn, isMod) => {
      for (const op of fn.ops) {
        if (out.length > 4000) return;
        const tagged = { ...op, origin: fn };
        if (op.k === "write") {
          tagged.isState = ctxState.has(op.root) || fn.storagePtrs.has(op.root) || op.root === "<assembly sstore>";
          if (!tagged.isState) continue;
        }
        if (op.k === "call" && (op.kind === "internal" || op.kind === "super" || op.kind === "external" || op.kind === "self")) {
          const r = resolveOp(op, fn, ctxLin);
          tagged.resolved = r ? r.fn : null;
          tagged.resolvedKind = r ? r.kind : op.kind;
          out.push(tagged);
          if (r && r.kind !== "self" && r.fn.implemented) {
            for (const x of flatten(r.fn, ctxLin, ctxState, depth + 1, nextSeen)) out.push(x);
          }
          continue;
        }
        out.push(tagged);
      }
    };
    // modifiers (their bodies run around the function body; model them as running first)
    for (const m of f.modifiers || []) {
      const def = findModifier(ctxLin, m.name);
      if (def) pushOps(def, true);
    }
    pushOps(f, false);
    memo.set(mkey, out);
    return out;
  };

  const findModifier = (lin, name) => {
    for (const n of lin) {
      const c = contracts.get(n);
      if (c?.modifiers.has(name)) return c.modifiers.get(name);
    }
    return null;
  };

  // ---------- per-contract analysis ----------
  const results = [];
  for (const c of contracts.values()) {
    if (c.dep || c.kind === "interface" || c.isFree) continue;
    const lin = linearize(c.name);
    const stateVars = new Map();
    for (const n of lin) {
      const cc = contracts.get(n);
      if (!cc) continue;
      for (const v of cc.stateVars) if (!stateVars.has(v.name)) stateVars.set(v.name, { ...v, contract: n });
    }
    const stateSet = new Set([...stateVars.keys()].filter((k) => !stateVars.get(k).constant && !stateVars.get(k).immutable));

    // Effective function set: most-derived definition per signature.
    const effective = new Map();
    for (const n of lin) {
      const cc = contracts.get(n);
      if (!cc) continue;
      for (const f of cc.functions) {
        const key = f.kind === "constructor" ? `${n}.constructor` : f.signature;
        if (!effective.has(key)) effective.set(key, f);
        else if (!effective.get(key).implemented && f.implemented && f.kind !== "constructor") {
          // keep most-derived declaration, but note that implementation lives upstream
        }
      }
    }
    const fns = [...effective.values()];
    const isLibrary = c.kind === "library";
    const entries = isLibrary
      ? []
      : fns.filter((f) => (f.visibility === "external" || f.visibility === "public" || f.kind === "receive" || f.kind === "fallback") && f.kind !== "constructor" && f.kind !== "modifier");
    const ctor = c.functions.find((f) => f.kind === "constructor");

    const entryInfo = [];
    for (const f of entries) {
      const impl = f.implemented ? f : findInLin(lin, f.name, f.params.length) || f;
      const isView = f.mutability === "view" || f.mutability === "pure";
      const trace = flatten(impl, lin, stateSet);
      const gate = classifyGate(impl, trace, lin, findModifier, resolveOp, findInLin);
      entryInfo.push({ fn: impl, decl: f, isView, trace, gate, payable: f.mutability === "payable" || f.kind === "receive" });
    }
    results.push({ model, contract: c, lin, stateVars, stateSet, entries: entryInfo, ctor, isLibrary, concrete: !c.abstract && !isLibrary && c.kind === "contract", ctorTrace: ctor ? flatten(ctor, lin, stateSet) : [] });
  }

  // Which in-scope contracts are "leaves" (not inherited by any other in-scope contract)?
  const inherited = new Set();
  for (const r of results) for (const b of r.lin.slice(1)) inherited.add(b);
  for (const r of results) r.leaf = !inherited.has(r.contract.name);

  const findings = runDetectors(results, model, { fnId });
  return { results, findings, missingBases: [...missingBases].filter((b) => !contracts.has(b)), fnId, linearize };
}

// ---------- access gates ----------
function classifyGate(f, trace, lin, findModifier, resolveOp, findInLin) {
  const evidence = [];
  const roles = new Set();
  let level = null;
  const mods = (f.modifiers || []).map((m) => m.name);
  const flags = { trustedCaller: null, preAuthorized: null, reentrancyGuard: false, pausable: false, init: false, signature: false, assetScoped: false, callerScoped: false, deferredHook: null };

  for (const m of f.modifiers || []) {
    if (REENTRANCY_MOD.test(m.name)) flags.reentrancyGuard = true;
    if (PAUSE_MOD.test(m.name)) flags.pausable = true;
    if (INIT_MOD.test(m.name)) {
      flags.init = true;
      evidence.push(`modifier ${m.name}`);
    }
    if (TRUSTED_MOD.test(m.name)) {
      flags.trustedCaller = m.name.replace(/^only/, "");
      evidence.push(`modifier ${m.name}`);
      continue;
    }
    if (AUTH_MOD.test(m.name) && !NOT_AUTH_MOD.test(m.name)) {
      const def = findModifier(lin, m.name);
      if (def && !modifierChecksCaller(def, lin, resolveOp)) continue; // e.g. onlyValidPools: input validation, not auth
      level = "privileged";
      evidence.push(`modifier ${m.name}${m.args.length ? `(${m.args.join(", ")})` : ""}`);
      if (/owner/i.test(m.name)) roles.add("owner");
      else if (m.args.length) roles.add(m.args[0]);
      else roles.add(m.name.replace(/^only/, "").replace(/^./, (x) => x.toLowerCase()) || m.name);
    }
  }
  const senderRe = /msg\.sender|_msgSender\(\)/;
  for (const op of trace) {
    if (op.k === "call") {
      const name = op.name || op.member;
      if (/^_nonReentrantBefore$|^_reentrancyGuardEntered$|^_lock$/.test(name || "")) flags.reentrancyGuard = true;
      if (/^_requireNotPaused$|^_requirePaused$/.test(name || "")) flags.pausable = true;
      if (name && AUTH_CALL.test(name)) {
        if (op.resolved && !op.resolved.implemented) {
          flags.deferredHook = flags.deferredHook || `${op.resolved.contract}.${op.resolved.name}`;
        } else {
          level = "privileged";
          evidence.push(`${name}() at ${op.origin.file}:${op.line}`);
        }
        if (/Owner/.test(name)) roles.add("owner");
      }
      if (name && ASSET_AUTH_CALL.test(name)) flags.assetScoped = true;
      if (name && PREAUTH_CALL.test(name)) flags.preAuthorized = name;
      const merkle = (op.maybeLibrary === "MerkleProof" || op.resolved?.contract === "MerkleProof") && /verify|processProof/i.test(name || "");
      if (merkle) flags.preAuthorized = flags.preAuthorized || "MerkleProof.verify (allow-list)";
      else if (name && SIG_CALL.test(name)) flags.signature = true;
      if (name === "hasRole" || name === "_checkRole" || name === "onlyRole") {
        level = "privileged";
      }
    }
    if (op.k === "check") {
      const cond = op.cond || "";
      if (/hasRole\(\s*([\w.]+)/.test(cond) && senderRe.test(cond)) {
        level = "privileged";
        roles.add(cond.match(/hasRole\(\s*([\w.]+)/)[1]);
        evidence.push(`require(${cond.slice(0, 80)})`);
      } else if (senderRe.test(cond) && !/==|!=/.test(cond) && /([A-Za-z_]\w*)\s*\([^)]*(msg\.sender|_msgSender\(\))/.test(cond)) {
        const pred = cond.match(/([A-Za-z_]\w*)\s*\([^)]*(msg\.sender|_msgSender\(\))/)[1];
        if (AUTHZ_PREDICATE.test(pred) && !ASSET_AUTH_CALL.test(pred)) {
          level = level || "privileged";
          roles.add(pred);
          evidence.push(`require(${cond.slice(0, 80)})`);
        } else flags.assetScoped = true;
      } else if (senderRe.test(cond) && /==|!=/.test(cond)) {
        const other = cond.replace(/msg\.sender|_msgSender\(\)/g, "").replace(/[!=<>()&|\s]/g, " ");
        if (TRUSTED_SENDER.test(other) && !/owner|admin|gov/i.test(other)) {
          flags.trustedCaller = flags.trustedCaller || (other.match(TRUSTED_SENDER) || ["caller"])[0];
          evidence.push(`check ${cond.slice(0, 80)} (${op.origin.file}:${op.line})`);
        } else if (/owner|admin|gov|guardian|operator|minter|role|authority|controller|keeper|manager|executor|timelock|entryPoint|forwarder|relayer|signer|self|\bthis\b/i.test(other)) {
          level = level || "privileged";
          evidence.push(`check ${cond.slice(0, 80)} (${op.origin.file}:${op.line})`);
          const m = other.match(/\b(owner|admin|\w*gov\w*|guardian|operator|minter|\w*authority|controller|keeper|manager|executor|timelock|\w*forwarder|entryPoint|bridge|messenger|gateway|this)\b/i);
          if (m) roles.add(m[1]);
        } else {
          flags.assetScoped = true;
        }
      }
      if (/isValidSignature|ecrecover|recover\(/.test(cond)) flags.signature = true;
    }
  }
  if (f.flags.ecrecover || trace.some((o) => o.origin?.flags?.ecrecover)) flags.signature = true;
  if (!level && trace.some((o) => o.k === "check" && senderRe.test(o.cond))) flags.assetScoped = true;
  if (!level && (f.flags.msgSender || trace.some((o) => o.origin?.flags?.msgSender))) flags.callerScoped = true;

  if (!level && flags.trustedCaller) {
    level = "trusted-caller";
    roles.add(flags.trustedCaller);
  }
  if (!level) {
    if (flags.deferredHook) level = "deferred";
    else if (flags.init) level = "init-only";
    else if (flags.preAuthorized) {
      level = "pre-authorized";
      evidence.push(`state-machine / commitment check via ${flags.preAuthorized}()`);
    }
    else if (flags.signature) level = "signature";
    else if (flags.assetScoped) level = "asset-owner";
    else if (flags.callerScoped) level = "caller-scoped";
    else level = "permissionless";
  }
  return { level, evidence: [...new Set(evidence)].slice(0, 6), roles: [...roles], ...flags, modifiers: mods };
}

function modifierChecksCaller(def, lin, resolveOp, depth = 0) {
  if (def.flags.msgSender || def.flags.txOrigin) return true;
  for (const op of def.ops) {
    if (op.k !== "call") continue;
    const nm = op.name || op.member || "";
    if (AUTH_CALL.test(nm) || /^(hasRole|_checkRole|_checkOwner|_msgSender|owner|canCall)$/.test(nm)) return true;
    if (depth < 2 && (op.kind === "internal" || op.kind === "super")) {
      const r = resolveOp(op, def, lin);
      if (r?.fn && r.fn.implemented && modifierChecksCaller(r.fn, lin, resolveOp, depth + 1)) return true;
    }
  }
  return false;
}

// ---------- detectors ----------
// Best-effort static type of a call's receiver, to tell ERC721/1155 transferFrom (no return value) from ERC20.
function receiverType(op, r) {
  if (op.baseIsCast && r.model.contracts.has(op.baseIsCast)) return op.baseIsCast;
  const t = (op.target || "").trim();
  const id = t.match(/^([A-Za-z_$][\w$]*)(\(\))?$/);
  if (!id) return "";
  const name = id[1];
  if (id[2]) {
    for (const n of r.lin) {
      const f = r.model.contracts.get(n)?.functions.find((x) => x.name === name && x.returns?.length);
      if (f) return f.returns[0];
    }
    return "";
  }
  const p = op.origin.params.find((x) => x.name === name);
  if (p) return p.type;
  const sv = r.stateVars.get(name);
  return sv ? sv.type : "";
}
function isNftTarget(op, r) {
  return /721|1155|NFT/i.test(receiverType(op, r) + " " + (op.target || ""));
}

const SEV_ORDER = { High: 0, Medium: 1, Low: 2, Info: 3 };

function runDetectors(results, model, { fnId }) {
  const out = new Map(); // dedupe key -> finding
  let curGate = null;
  const add = (f) => {
    const key = `${f.detector}|${f.originId}|${f.line}`;
    const ex = out.get(key);
    if (curGate && f.entryPoints?.length) {
      f.entryGates = Object.fromEntries(f.entryPoints.map((e) => [e, curGate]));
    }
    if (ex) {
      Object.assign((ex.entryGates ||= {}), f.entryGates || {});
      for (const e of f.entryPoints || []) if (!ex.entryPoints.includes(e)) ex.entryPoints.push(e);
      for (const c of f.contexts || []) if (!ex.contexts.includes(c)) ex.contexts.push(c);
      // escalate to the worst gate seen
      if (SEV_ORDER[f.severity] < SEV_ORDER[ex.severity]) Object.assign(ex, { severity: f.severity, gateNote: f.gateNote });
      return;
    }
    out.set(key, { entryPoints: [], contexts: [], ...f });
  };
  const loc = (fn, line) => `${fn.file}:${line ?? fn.line}`;
  const isDepFn = (fn) => model.contracts.get(fn.contract)?.dep;

  for (const r of results) {
    const cname = r.contract.name;
    for (const e of r.entries) {
      const ep = `${cname}.${e.decl.name}`;
      const gate = e.gate.level;
      curGate = gate;
      const open = gate === "permissionless" || gate === "caller-scoped" || gate === "asset-owner";

      // 1. Reentrancy / CEI
      if (!e.isView && !e.gate.reentrancyGuard) {
        const t = e.trace;
        for (let i = 0; i < t.length; i++) {
          const op = t[i];
          const isInteraction = op.k === "call" && ((op.kind === "lowlevel" && op.lowlevel !== "staticcall" && op.lowlevel !== "transfer" && op.lowlevel !== "send") || (op.kind === "external" && !op.resolved && !VIEW_MEMBERS.test(op.member)));
          if (!isInteraction) continue;
          const laterWrite = t.slice(i + 1).find((o) => o.k === "write" && o.isState);
          if (!laterWrite) continue;
          if (isDepFn(op.origin) && isDepFn(laterWrite.origin)) continue;
          const hook = op.kind === "external" && HOOK_MEMBERS.test(op.member);
          const valueOrCallback = op.value || hook || op.targetFromParam;
          add({
            detector: "reentrancy-cei", category: "external",
            title: "State written after an external call (checks-effects-interactions)",
            severity: open && valueOrCallback ? "Medium" : "Low",
            confidence: hook || op.value ? "Medium" : "Low",
            contract: op.origin.contract, function: op.origin.name, originId: fnId(op.origin), line: op.line, location: loc(op.origin, op.line),
            entryPoints: [ep], contexts: [cname],
            description: `\`${(op.target || "").slice(0, 40)}.${op.member || op.lowlevel}(...)\` hands control to another contract, and \`${laterWrite.path}\` is written afterwards (${loc(laterWrite.origin, laterWrite.line)}) with no reentrancy guard on \`${e.decl.name}\`. A malicious callee can re-enter while state is stale.`,
            recommendation: "Move the state update before the interaction, or add a reentrancy guard. If the callee is trusted (e.g. a known token), document the assumption.",
          });
          break;
        }
      }

      // 2. Calls/delegatecalls with caller-supplied targets
      for (const op of e.trace) {
        if (op.k !== "call" || op.kind !== "lowlevel") continue;
        if (op.lowlevel === "delegatecall" || op.lowlevel === "callcode") {
          const userTarget = op.targetFromParam;
          add({
            detector: "delegatecall", category: "external",
            title: userTarget ? "delegatecall to a caller-influenced address" : "delegatecall in reachable code",
            severity: userTarget && open ? "High" : userTarget ? "Low" : "Info",
            confidence: op.origin === e.fn ? "Medium" : "Low",
            contract: op.origin.contract, function: op.origin.name, originId: fnId(op.origin), line: op.line, location: loc(op.origin, op.line),
            entryPoints: [ep], contexts: [cname], gateNote: gate,
            description: `\`${op.target}\` is delegatecalled; the callee runs with this contract's storage and balance. Reached from \`${e.decl.name}\` (gate: ${gate}).`,
            recommendation: "Restrict delegatecall targets to trusted, immutable code (self, a fixed implementation slot) and keep the gate on every path.",
          });
        } else if ((op.lowlevel === "call") && op.targetFromParam && !op.asm) {
          const tvar = (op.target.match(/[A-Za-z_$][\w$]*/) || [""])[0];
          const restricted = tvar && op.origin.checks.some((c) => new RegExp(`\\b${tvar.replace(/\$/g, "\\$")}\\b`).test(c.cond) && /==|!=|allowed|whitelist|isContract|code\.length/.test(c.cond));
          let sev = gate === "permissionless" ? "High" : open ? "Medium" : "Info";
          if (restricted && sev !== "Info") sev = sev === "High" ? "Medium" : "Low";
          add({
            detector: "arbitrary-call", category: "access",
            title: restricted ? "Low-level call to a caller-supplied target (deny-list check present)" : "Low-level call to a caller-supplied target",
            severity: sev,
            confidence: op.origin === e.fn ? "Medium" : "Low",
            contract: op.origin.contract, function: op.origin.name, originId: fnId(op.origin), line: op.line, location: loc(op.origin, op.line),
            entryPoints: [ep], contexts: [cname], gateNote: gate,
            description: `\`${op.target}.call(...)\` uses a target derived from a parameter. Reached from \`${e.decl.name}\` with gate **${gate}**${e.gate.evidence.length ? ` (${e.gate.evidence[0]})` : ""}. If the contract holds approvals or assets, an arbitrary call can drain them (confused deputy).`,
            recommendation: "Allow-list targets/selectors, block calls to tokens the contract holds approvals for, or keep this path behind an explicit gate.",
          });
        }
        if ((op.lowlevel === "call" || op.lowlevel === "send" || op.lowlevel === "delegatecall") && op.retUnused && !op.asm) {
          add({
            detector: "unchecked-lowlevel", category: "external",
            title: "Return value of low-level call ignored",
            severity: "Medium", confidence: "High",
            contract: op.origin.contract, function: op.origin.name, originId: fnId(op.origin), line: op.line, location: loc(op.origin, op.line),
            entryPoints: [ep], contexts: [cname],
            description: `\`${op.target}.${op.lowlevel}\` can fail silently; execution continues as if it succeeded.`,
            recommendation: "Check the boolean result (or use Address.sendValue / functionCall).",
          });
        }
      }

      // 3. Unsafe ERC20 calls
      for (const op of e.trace) {
        if (op.k === "call" && op.kind === "external" && !op.resolved && /^(transfer|transferFrom|approve)$/.test(op.member) && op.retUnused && (op.argc === 2 || op.argc === 3) && !isNftTarget(op, r)) {
          add({
            detector: "unsafe-erc20", category: "external",
            title: "ERC20 return value not checked",
            severity: "Medium", confidence: "Medium",
            contract: op.origin.contract, function: op.origin.name, originId: fnId(op.origin), line: op.line, location: loc(op.origin, op.line),
            entryPoints: [ep], contexts: [cname],
            description: `\`${op.target}.${op.member}(...)\` ignores the returned bool. Tokens that return false instead of reverting (or return nothing, like USDT) break accounting.`,
            recommendation: "Use SafeERC20 (safeTransfer / safeTransferFrom / forceApprove).",
          });
        }
      }

      // 4. Unprotected initializer
      if (/^(initialize|init|__init\w*|setup|initialise)\w*$/i.test(e.decl.name) && !e.isView && (gate === "permissionless" || gate === "caller-scoped")) {
        add({
          detector: "unprotected-initializer", category: "access",
          title: "Initializer callable by anyone, more than once",
          severity: "High", confidence: "Medium",
          contract: e.fn.contract, function: e.fn.name, originId: fnId(e.fn), line: e.fn.line, location: loc(e.fn),
          entryPoints: [ep], contexts: [cname],
          description: `\`${e.decl.name}\` has no \`initializer\` / access gate. Whoever calls it first (or again) sets the privileged configuration.`,
          recommendation: "Use OpenZeppelin `initializer`, and call `_disableInitializers()` in the implementation constructor.",
        });
      }

      // 5. Upgrade authorization
      if (/^(upgradeTo|upgradeToAndCall)$/.test(e.decl.name)) {
        const authFn = e.trace.find((o) => o.k === "call" && o.name === "_authorizeUpgrade");
        const impl = authFn?.resolved;
        if (impl && impl.implemented) {
          const hasGate = (impl.modifiers || []).some((m) => AUTH_MOD.test(m.name)) || impl.ops.some((o) => (o.k === "call" && AUTH_CALL.test(o.name || o.member || "") && o.name !== "_authorizeUpgrade") || (o.k === "check" && /msg\.sender|_msgSender/.test(o.cond)));
          if (!hasGate) {
            add({
              detector: "open-upgrade", category: "access",
              title: "_authorizeUpgrade does not restrict the caller",
              severity: "High", confidence: "Medium",
              contract: impl.contract, function: impl.name, originId: fnId(impl), line: impl.line, location: loc(impl),
              entryPoints: [ep], contexts: [cname],
              description: "`upgradeToAndCall` relies on `_authorizeUpgrade`, whose implementation has no access check: anyone can replace the logic and take every asset.",
              recommendation: "Add `onlyOwner` / `onlyRole(UPGRADER_ROLE)` (or a timelock) to `_authorizeUpgrade`.",
            });
          }
        }
      }

      // 6. msg.value inside a loop / multicall
      for (const op of e.trace) {
        if (op.origin?.flags?.msgValueInLoop && e.payable) {
          add({
            detector: "msgvalue-loop", category: "logic",
            title: "msg.value read inside a loop",
            severity: "High", confidence: "Medium",
            contract: op.origin.contract, function: op.origin.name, originId: fnId(op.origin), line: op.origin.flags.msgValueInLoop[0], location: loc(op.origin, op.origin.flags.msgValueInLoop[0]),
            entryPoints: [ep], contexts: [cname],
            description: "The same msg.value is credited on every iteration, so one payment can be counted many times.",
            recommendation: "Track the remaining value explicitly and require the total to match msg.value.",
          });
          break;
        }
      }

      // 7. Signature replay
      if (e.gate.signature && !e.isView) {
        const txt = e.trace.map((o) => `${o.name || ""} ${o.member || ""} ${o.cond || ""} ${o.path || ""} ${o.root || ""}`).join(" ") + " " + e.fn.src;
        const usedSet = e.trace.some((o) => o.k === "write" && o.isState && /\[\s*(hash|digest|sigHash|signature|structHash|messageHash|_hash|id)\s*\]/i.test(o.path));
        if (!NONCE_RE.test(txt) && !usedSet) {
          add({
            detector: "signature-replay", category: "signature",
            title: "Signature verified without nonce or deadline",
            // once used, a signature is public on-chain: anyone can resubmit it
            severity: gate === "privileged" || gate === "trusted-caller" ? "Low" : "Medium", confidence: "Low",
            contract: e.fn.contract, function: e.fn.name, originId: fnId(e.fn), line: e.fn.line, location: loc(e.fn),
            entryPoints: [ep], contexts: [cname],
            description: `\`${e.decl.name}\` authorizes with a signature but no nonce, used-hash set or expiry appears on its path. The same signature may be replayed (also across chains/forks if the digest lacks chainid).`,
            recommendation: "Bind signatures to a nonce, a deadline and an EIP-712 domain (chainId + verifyingContract).",
          });
        }
      }

      // 8. Unbounded loops over storage on open paths
      if (open && !e.isView) {
        for (const op of e.trace) {
          const fn = op.origin;
          if (!fn?.loops?.length || fn._loopChecked?.has(cname)) continue;
          (fn._loopChecked ||= new Set()).add(cname);
          for (const l of fn.loops) {
            const m = l.cond.match(/([\w$]+)(?:\.[\w$]+)*\.length/);
            if (m && (r.stateSet.has(m[1]) || fn.storagePtrs.has(m[1]))) {
              add({
                detector: "unbounded-loop", category: "logic",
                title: "Loop bound by a growable storage array on a public path",
                severity: "Low", confidence: "Low",
                contract: fn.contract, function: fn.name, originId: fnId(fn), line: l.line, location: loc(fn, l.line),
                entryPoints: [ep], contexts: [cname],
                description: `Iterates \`${l.cond}\`. If anyone can grow the array, gas cost grows until the function can no longer execute (DoS).`,
                recommendation: "Bound the array, paginate, or switch to pull-based accounting.",
              });
            }
          }
        }
      }

      // 9. Oracle freshness
      for (const op of e.trace) {
        if (op.k === "call" && op.member === "latestRoundData") {
          const src = op.origin.src;
          if (!/updatedAt|answeredInRound|stale|heartbeat/i.test(src)) {
            add({
              detector: "stale-oracle", category: "logic",
              title: "Chainlink price used without freshness check",
              severity: "Medium", confidence: "Medium",
              contract: op.origin.contract, function: op.origin.name, originId: fnId(op.origin), line: op.line, location: loc(op.origin, op.line),
              entryPoints: [ep], contexts: [cname],
              description: "`latestRoundData()` result is consumed without validating `updatedAt` / round completeness / answer > 0.",
              recommendation: "Reject stale or non-positive answers; consider an L2 sequencer uptime check.",
            });
          }
        }
      }

      // 10. Privileged state change without event
      if (e.gate.level === "privileged" && !e.isView) {
        const writes = e.trace.filter((o) => o.k === "write" && o.isState);
        const emits = e.trace.some((o) => o.k === "emit");
        if (writes.length && !emits) {
          add({
            detector: "missing-event", category: "hygiene",
            title: "Privileged state change emits no event",
            severity: "Low", confidence: "Medium",
            contract: e.fn.contract, function: e.fn.name, originId: fnId(e.fn), line: e.fn.line, location: loc(e.fn),
            entryPoints: [ep], contexts: [cname],
            description: `\`${e.decl.name}\` changes ${[...new Set(writes.map((w) => w.root))].slice(0, 4).join(", ")} without an event; off-chain monitoring cannot see admin actions.`,
            recommendation: "Emit an event with old and new values.",
          });
        }
        // missing zero-address check on address setters
        const addrParams = e.fn.params.filter((p) => p.type === "address");
        if (addrParams.length && writes.length && !/address\(0\)|== *0x0|!= *0x0|_checkNonZero|ZeroAddress|code\.length/i.test(e.trace.map((o) => o.cond || "").join(" ") + e.fn.src)) {
          // only direct pointer assignments (owner = x), not mapping entries (roles[x] = ...)
          const sensitive = writes.find((w) => SENSITIVE_STATE.test(w.path) && !w.path.includes("["));
          if (sensitive) {
            add({
              detector: "missing-zero-check", category: "hygiene",
              title: "Address parameter stored without zero-address check",
              severity: "Low", confidence: "Low",
              contract: e.fn.contract, function: e.fn.name, originId: fnId(e.fn), line: e.fn.line, location: loc(e.fn),
              entryPoints: [ep], contexts: [cname],
              description: `\`${e.decl.name}(${addrParams.map((p) => p.name).join(", ")})\` writes \`${sensitive.root}\` with no check against address(0).`,
              recommendation: "Reject address(0) for roles, recipients and dependencies.",
            });
          }
        }
      }
    }

    curGate = null;
    // ---- contract-level detectors ----
    const c = r.contract;
    const allFns = [...c.functions, ...c.modifiers.values()];
    for (const fn of allFns) {
      const fl = fn.flags;
      if (fl.txOriginCompare) add(mk("tx-origin", "access", "tx.origin used for authorization", "Medium", "High", fn, fl.txOriginCompare[0], "Comparing tx.origin lets any contract the victim calls act on their behalf (phishing).", "Use msg.sender."));
      if (fl.selfdestruct) add(mk("selfdestruct", "access", "selfdestruct present", "Medium", "High", fn, fl.selfdestruct[0], "selfdestruct can remove code or force-send ETH; post-Cancun it only sends ETH except in the creation transaction.", "Remove it, or gate and document it."));
      if (fl.weakRandomness) add(mk("weak-randomness", "signature", "On-chain randomness from block values", "Medium", "Medium", fn, fl.weakRandomness[0], "block.prevrandao / difficulty can be biased by proposers and is known before inclusion.", "Use a VRF or commit-reveal."));
      if (fl.ecrecover && !/address\(0\)/.test(fn.src)) add(mk("raw-ecrecover", "signature", "ecrecover without zero-address / malleability handling", "Low", "Medium", fn, fl.ecrecover[0], "ecrecover returns address(0) for invalid signatures and accepts malleable high-s values.", "Use OpenZeppelin ECDSA.recover."));
      if (fl.divBeforeMul) add(mk("divide-before-multiply", "logic", "Division before multiplication", "Low", "Medium", fn, fl.divBeforeMul[0], "Integer division truncates before the multiplication, losing precision.", "Multiply first, or use Math.mulDiv."));
      if (fl.timeCompare && !c.dep) add(mk("timestamp", "logic", "Logic depends on block.timestamp/number", "Info", "High", fn, fl.timeCompare[0], "Validators can skew timestamps by a few seconds; fine for coarse deadlines, not for sub-minute windows or randomness.", "Make sure tolerances are much larger than possible skew."));
    }

    // locked ether
    if (r.concrete && r.entries.some((e) => e.payable)) {
      const sendsEth = r.entries.some((e) => e.trace.some((o) => o.k === "call" && ((o.kind === "lowlevel" && (o.value || o.lowlevel === "delegatecall")) || (o.kind === "external" && o.value) || /sendValue|functionCallWithValue|_executeOperations|_execute\b/.test(o.name || o.member || ""))));
      if (!sendsEth) {
        const pe = r.entries.find((e) => e.payable);
        add({
          detector: "locked-ether", category: "external",
          title: "Contract accepts ETH but has no way to send it out",
          severity: "Medium", confidence: "Low",
          contract: c.name, function: pe.decl.name, originId: `${c.name}.locked`, line: pe.fn.line, location: loc(pe.fn),
          entryPoints: r.entries.filter((e) => e.payable).map((e) => `${c.name}.${e.decl.name}`), contexts: [c.name],
          description: "Payable entry points exist but no path transfers ETH or delegatecalls; ETH sent here may be stuck.",
          recommendation: "Add a withdrawal path or drop `payable`.",
        });
      }
    }

    // initializer hygiene for upgradeable concrete contracts
    if (r.concrete && r.lin.includes("Initializable") && r.entries.some((e) => e.gate.init)) {
      const ctorDisables = r.ctorTrace.some((o) => o.k === "call" && o.name === "_disableInitializers");
      if (!ctorDisables) {
        add({
          detector: "implementation-initializable", category: "access",
          title: "Implementation contract can be initialized by anyone",
          severity: "Medium", confidence: "Medium",
          contract: c.name, function: "constructor", originId: `${c.name}.ctor`, line: c.line, location: `${c.file}:${c.line}`,
          entryPoints: [], contexts: [c.name],
          description: "The logic contract does not call `_disableInitializers()` in its constructor, so anyone can initialize the implementation itself and become its owner.",
          recommendation: "Add `constructor() { _disableInitializers(); }`.",
        });
      }
    }

    // inline assembly (review pointer)
    const asmFns = allFns.filter((f) => f.flags.assembly);
    if (asmFns.length) {
      add({
        detector: "inline-assembly", category: "hygiene",
        title: `Inline assembly in ${asmFns.length} function${asmFns.length > 1 ? "s" : ""}`,
        severity: "Info", confidence: "High",
        contract: c.name, function: asmFns.map((f) => f.name).slice(0, 6).join(", "), originId: `${c.name}.asm`, line: asmFns[0].line, location: `${c.file}:${asmFns[0].line}`,
        entryPoints: [], contexts: [c.name],
        description: "Assembly bypasses Solidity's safety checks (memory safety, overflow, types). Each block needs manual review against the invariants it assumes.",
        recommendation: "Annotate memory-safe blocks, document invariants, and cover them with differential fuzzing against a Solidity reference.",
      });
    }
  }

  // centralization summary per leaf contract
  for (const r of results.filter((x) => x.leaf && !x.isLibrary)) {
    const priv = r.entries.filter((e) => e.gate.level === "privileged" && !e.isView);
    if (priv.length >= 1) {
      const byRole = {};
      for (const e of priv) for (const role of e.gate.roles.length ? e.gate.roles : ["(unnamed)"]) (byRole[role] ||= []).push(e.decl.name);
      add({
        detector: "centralization", category: "centralization",
        title: `${priv.length} privileged entry point${priv.length > 1 ? "s" : ""}`,
        severity: priv.length > 8 ? "Low" : "Info", confidence: "High",
        contract: r.contract.name, function: "-", originId: `${r.contract.name}.central`, line: r.contract.line, location: `${r.contract.file}:${r.contract.line}`,
        entryPoints: priv.map((e) => `${r.contract.name}.${e.decl.name}`), contexts: [r.contract.name],
        description: `Trusted roles: ${Object.entries(byRole).map(([k, v]) => `**${k}** → ${[...new Set(v)].slice(0, 8).join(", ")}${v.length > 8 ? "…" : ""}`).join("; ")}. Compromise of these keys is a single point of failure.`,
        recommendation: "Hold privileged roles in a multisig behind a timelock; split roles by blast radius; document them for users.",
      });
    }
  }

  // floating pragma (one summary finding)
  const floating = model.pragmas.filter((p) => model.files.includes(p.file) && /[\^>~<]/.test(p.value));
  if (floating.length) {
    add({
      detector: "floating-pragma", category: "hygiene",
      title: `Floating pragma in ${floating.length} file${floating.length > 1 ? "s" : ""}`,
      severity: "Info", confidence: "High",
      contract: "-", function: "-", originId: "pragma", line: 1, location: floating[0].file + ":1",
      entryPoints: [], contexts: [],
      description: `e.g. \`pragma solidity ${floating[0].value}\`. Fine for reusable libraries; deployable contracts should pin the audited compiler.`,
      recommendation: "Pin the compiler for deployments.",
    });
  }

  // Drop findings whose origin is a dependency contract and that only surface via dep code.
  return [...out.values()]
    .filter((f) => !(model.contracts.get(f.contract)?.dep))
    .sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.location.localeCompare(b.location))
    .map((f, i) => ({ id: `TS-${String(i + 1).padStart(3, "0")}`, ...f }));

  function mk(detector, category, title, severity, confidence, fn, line, description, recommendation) {
    return { detector, category, title, severity, confidence, contract: fn.contract, function: fn.name, originId: fnId(fn), line, location: loc(fn, line), entryPoints: [], contexts: [fn.contract], description, recommendation };
  }
}
