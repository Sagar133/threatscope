// Parse Solidity sources into a flat model: contracts, state, modifiers and
// functions, with an ordered list of "ops" per function body (calls, state
// writes, emits, checks) that the analyzer stitches into call graphs.

import parser from "@solidity-parser/parser";

const BUILTIN_FNS = new Set([
  "require", "assert", "revert", "keccak256", "sha256", "ripemd160", "ecrecover", "addmod", "mulmod",
  "selfdestruct", "suicide", "blockhash", "gasleft", "type", "abi", "payable", "address", "this",
]);
const NON_CALL_MEMBERS = new Set([
  "push", "pop", "length", "concat", "encode", "encodePacked", "encodeWithSelector", "encodeWithSignature",
  "encodeCall", "decode", "selector", "interfaceId", "creationCode", "runtimeCode", "min", "max", "wrap", "unwrap",
  "code", "codehash", "balance", "slot", "offset",
]);
const GLOBAL_OBJECTS = new Set(["abi", "msg", "block", "tx", "bytes", "string", "type", "Math", "SafeCast"]);
const LOWLEVEL = new Set(["call", "delegatecall", "staticcall", "transfer", "send"]);

// `units` ({file, src, dep}) are in scope (findings + score) unless dep is set.
// `depUnits` ({file, src}) are only parsed when an in-scope contract references
// a name they define (base contract, library), so inheritance and library calls
// resolve without auditing dependencies. No filesystem access: runs in Node
// and in the browser.
export function loadSources(units, depUnits = []) {
  const parsed = [];
  const errors = [];
  const parseUnit = (u, dep) => {
    try {
      const ast = parser.parse(u.src, { loc: true, range: true, tolerant: true });
      if (!ast?.children) throw new Error("no Solidity source units found");
      parsed.push({ file: u.file, src: u.src, ast, dep: dep || !!u.dep });
    } catch (e) {
      errors.push({ file: u.file, error: String(e.message || e).slice(0, 200) });
    }
  };
  for (const u of units) parseUnit(u, false);

  if (depUnits.length) {
    const defIndex = new Map();
    const defRe = /^\s*(?:abstract\s+contract|contract|library|interface)\s+([A-Za-z_$][\w$]*)/gm;
    for (const d of depUnits) {
      let m;
      defRe.lastIndex = 0;
      while ((m = defRe.exec(d.src))) if (!defIndex.has(m[1])) defIndex.set(m[1], d);
    }
    const loaded = new Set(units.map((u) => u.file));
    for (let round = 0; round < 12; round++) {
      const defined = new Set();
      const wanted = new Set();
      for (const u of parsed) {
        for (const n of u.ast.children) {
          if (n.type === "ContractDefinition") {
            defined.add(n.name);
            n.baseContracts.forEach((b) => wanted.add(b.baseName.namePath));
            n.subNodes.forEach((s) => s.type === "UsingForDeclaration" && s.libraryName && wanted.add(s.libraryName));
          }
          if (n.type === "UsingForDeclaration" && n.libraryName) wanted.add(n.libraryName);
        }
        // library names called directly, e.g. SafeERC20.safeTransfer / ECDSA.recover
        for (const m of u.src.matchAll(/\b([A-Z][A-Za-z0-9_]*)\.[a-z_]\w*\s*\(/g)) wanted.add(m[1]);
      }
      const toLoad = [...wanted].filter((n) => !defined.has(n) && defIndex.has(n)).map((n) => defIndex.get(n)).filter((d) => !loaded.has(d.file));
      if (!toLoad.length) break;
      for (const d of new Set(toLoad)) {
        loaded.add(d.file);
        parseUnit(d, true);
      }
    }
  }
  return buildModel(parsed, errors);
}

function buildModel(units, errors) {
  const contracts = new Map(); // name -> contract (first definition wins; duplicates recorded)
  const duplicates = [];
  const fileUsing = new Map();
  const pragmas = [];
  let loc = 0;

  for (const u of units) {
    if (!u.dep) loc += u.src.split("\n").length;
    const fileLevelUsing = [];
    for (const node of u.ast.children) {
      if (node.type === "PragmaDirective" && node.name === "solidity" && !u.dep) pragmas.push({ file: u.file, value: node.value });
      if (node.type === "UsingForDeclaration") fileLevelUsing.push(usingOf(node));
    }
    fileUsing.set(u.file, fileLevelUsing);
    for (const node of u.ast.children) {
      if (node.type !== "ContractDefinition") continue;
      const c = buildContract(node, u, fileLevelUsing);
      if (contracts.has(c.name)) duplicates.push({ name: c.name, file: u.file });
      else contracts.set(c.name, c);
    }
    // free functions at file level
    const free = u.ast.children.filter((n) => n.type === "FunctionDefinition");
    if (free.length) {
      const name = `__free_${u.file.split("/").pop().replace(/\.sol$/, "")}`;
      const c = { name, kind: "library", abstract: false, file: u.file, bases: [], stateVars: [], modifiers: new Map(), functions: [], events: [], errors: [], using: [], line: 1, isFree: true, dep: !!u.dep };
      for (const f of free) c.functions.push(buildFunction(f, c, u));
      contracts.set(name, c);
    }
  }
  const globalUsing = new Set();
  for (const list of fileUsing.values()) for (const u of list) if (u.global && u.library) globalUsing.add(u.library);
  return { globalUsing, contracts, duplicates, errors, pragmas, loc, files: units.filter((u) => !u.dep).map((u) => u.file), depFiles: units.filter((u) => u.dep).map((u) => u.file), sources: Object.fromEntries(units.map((u) => [u.file, u.src])) };
}

function usingOf(node) {
  const t = node.typeName ? (node.typeName.namePath || node.typeName.name || "*") : "*";
  return { library: node.libraryName || null, functions: (node.functions || []), type: t, global: !!node.isGlobal };
}

function buildContract(node, u, fileLevelUsing) {
  const c = {
    name: node.name,
    kind: node.kind, // contract | interface | library | abstract
    abstract: node.kind === "abstract",
    file: u.file,
    line: node.loc.start.line,
    bases: node.baseContracts.map((b) => b.baseName.namePath),
    stateVars: [],
    modifiers: new Map(),
    functions: [],
    events: [],
    errors: [],
    using: [...fileLevelUsing],
    dep: !!u.dep,
  };
  if (c.kind === "abstract") c.kind = "contract";
  for (const sub of node.subNodes) {
    switch (sub.type) {
      case "StateVariableDeclaration":
        for (const v of sub.variables) {
          c.stateVars.push({
            name: v.name,
            type: typeText(v.typeName),
            visibility: v.visibility,
            constant: !!v.isDeclaredConst,
            immutable: !!v.isImmutable,
            line: v.loc?.start.line,
            init: sub.initialValue ? text(u.src, sub.initialValue) : null,
          });
        }
        break;
      case "UsingForDeclaration":
        c.using.push(usingOf(sub));
        break;
      case "ModifierDefinition":
        c.modifiers.set(sub.name, buildFunction(sub, c, u, true));
        break;
      case "FunctionDefinition":
        c.functions.push(buildFunction(sub, c, u));
        break;
      case "EventDefinition":
        c.events.push(sub.name);
        break;
      case "CustomErrorDefinition":
        c.errors.push(sub.name);
        break;
      default:
        break;
    }
  }
  return c;
}

function typeText(t) {
  if (!t) return "?";
  switch (t.type) {
    case "ElementaryTypeName": return t.name;
    case "UserDefinedTypeName": return t.namePath;
    case "Mapping": return `mapping(${typeText(t.keyType)}=>${typeText(t.valueType)})`;
    case "ArrayTypeName": return `${typeText(t.baseTypeName)}[]`;
    case "FunctionTypeName": return "function";
    default: return t.type;
  }
}

function text(src, node) {
  if (!node || !node.range) return "";
  return src.slice(node.range[0], node.range[1] + 1);
}

function buildFunction(node, c, u, isModifier = false) {
  const params = (node.parameters || []).map((p) => ({ name: p.name, type: typeText(p.typeName) }));
  let kind = "function";
  if (isModifier) kind = "modifier";
  else if (node.isConstructor) kind = "constructor";
  else if (node.isReceiveEther) kind = "receive";
  else if (node.isFallback) kind = "fallback";
  const name = isModifier ? node.name : node.isConstructor ? "constructor" : node.isReceiveEther ? "receive" : node.isFallback ? "fallback" : node.name;
  const f = {
    contract: c.name,
    name,
    kind,
    file: u.file,
    line: node.loc.start.line,
    endLine: node.loc.end.line,
    visibility: isModifier ? "internal" : node.visibility === "default" ? "public" : node.visibility,
    mutability: node.stateMutability || "nonpayable",
    virtual: !!node.isVirtual,
    override: !!node.override,
    implemented: !!node.body,
    params,
    returns: (node.returnParameters || []).map((p) => typeText(p.typeName)),
    modifiers: (node.modifiers || []).map((m) => ({ name: m.name, args: (m.arguments || []).map((a) => text(u.src, a)) })),
    signature: `${name}(${params.map((p) => p.type).join(",")})`,
    ops: [],
    flags: {},
    loops: [],
    checks: [],
    storagePtrs: new Set(),
    locals: new Set(),
    src: node.body ? text(u.src, node).slice(0, 6000) : text(u.src, node),
  };
  for (const p of node.parameters || []) if (p.storageLocation === "storage" && p.name) f.storagePtrs.add(p.name);
  if (node.body) analyzeBody(node.body, f, u.src);
  return f;
}

// Walk a function body and record ordered facts.
function analyzeBody(body, f, src) {
  const paramNames = new Set(f.params.map((p) => p.name).filter(Boolean));
  const end = (n) => (n.range ? n.range[1] : 0);
  const addFlag = (k, line) => {
    (f.flags[k] ||= []).push(line);
  };
  const loopStack = [];

  const rootIdent = (n) => {
    let cur = n;
    while (cur) {
      if (cur.type === "Identifier") return cur.name;
      if (cur.type === "IndexAccess") cur = cur.base;
      else if (cur.type === "MemberAccess") cur = cur.expression;
      else if (cur.type === "IndexRangeAccess") cur = cur.base;
      else if (cur.type === "TupleExpression") return null;
      else return null;
    }
    return null;
  };
  const mentionsParam = (n) => {
    if (!n) return false;
    let found = false;
    visit(n, (x) => {
      if (x.type === "Identifier" && paramNames.has(x.name)) found = true;
    });
    return found;
  };
  const recordWrite = (lhs, node) => {
    if (lhs.type === "TupleExpression") {
      for (const c of lhs.components || []) if (c) recordWrite(c, node);
      return;
    }
    const root = rootIdent(lhs);
    if (!root) return;
    f.ops.push({ k: "write", root, path: text(src, lhs).slice(0, 80), pos: end(node), line: node.loc.start.line, viaParam: false });
  };

  const walk = (n, parent) => {
    if (!n || typeof n !== "object") return;
    if (Array.isArray(n)) {
      for (const x of n) walk(x, parent);
      return;
    }
    switch (n.type) {
      case "VariableDeclarationStatement": {
        for (const v of n.variables || []) {
          if (!v) continue;
          f.locals.add(v.name);
          if (v.storageLocation === "storage") f.storagePtrs.add(v.name);
        }
        walk(n.initialValue, n);
        return;
      }
      case "ForStatement":
      case "WhileStatement":
      case "DoWhileStatement": {
        const cond = n.conditionExpression || n.condition;
        const condText = text(src, cond);
        f.loops.push({ line: n.loc.start.line, cond: condText });
        loopStack.push(n);
        walk(n.initExpression, n);
        walk(cond, n);
        walk(n.loopExpression, n);
        walk(n.body, n);
        loopStack.pop();
        return;
      }
      case "UncheckedStatement":
        addFlag("unchecked", n.loc.start.line);
        break;
      case "InlineAssemblyStatement": {
        addFlag("assembly", n.loc.start.line);
        const asm = text(src, n);
        if (/\bsstore\s*\(/.test(asm)) f.ops.push({ k: "write", root: "<assembly sstore>", path: "sstore", pos: end(n), line: n.loc.start.line });
        if (/\b(call|delegatecall|callcode|staticcall)\s*\(/.test(asm)) {
          const m = asm.match(/\b(delegatecall|callcode|call|staticcall)\s*\(/);
          f.ops.push({ k: "call", kind: "lowlevel", lowlevel: m[1], asm: true, target: "<assembly>", pos: end(n), line: n.loc.start.line, targetFromParam: false, inLoop: loopStack.length > 0 });
        }
        if (/\bselfdestruct\s*\(/.test(asm)) addFlag("selfdestruct", n.loc.start.line);
        if (/\btstore\s*\(/.test(asm)) addFlag("transient", n.loc.start.line);
        if (/\b(create2?)\s*\(/.test(asm)) addFlag("create", n.loc.start.line);
        return;
      }
      case "EmitStatement": {
        const ev = n.eventCall?.expression;
        f.ops.push({ k: "emit", name: ev?.name || ev?.memberName || "?", pos: end(n), line: n.loc.start.line });
        walk(n.eventCall?.arguments, n);
        return;
      }
      case "RevertStatement":
        addFlag("revert", n.loc.start.line);
        walk(n.revertCall?.arguments, n);
        return;
      case "IfStatement": {
        const cond = text(src, n.condition);
        const tb = text(src, n.trueBody);
        const kind = /\brevert\b|require\(/.test(tb) && tb.length < 400 ? "if-revert" : "branch";
        f.checks.push({ line: n.loc.start.line, cond, kind });
        f.ops.push({ k: "check", cond, kind, pos: n.range[0], line: n.loc.start.line });
        break;
      }
      case "BinaryOperation": {
        if (/^(=|\+=|-=|\*=|\/=|%=|\|=|&=|\^=|<<=|>>=)$/.test(n.operator)) {
          walk(n.right, n);
          walk(n.left, n);
          recordWrite(n.left, n);
          return;
        }
        if (n.operator === "*" && n.left?.type === "BinaryOperation" && n.left.operator === "/") addFlag("divBeforeMul", n.loc.start.line);
        if (/^[<>]=?$|^==$|^!=$/.test(n.operator)) {
          const t = text(src, n);
          if (/block\.timestamp|block\.number/.test(t)) addFlag("timeCompare", n.loc.start.line);
          if (/tx\.origin/.test(t)) addFlag("txOriginCompare", n.loc.start.line);
        }
        break;
      }
      case "UnaryOperation": {
        if (["++", "--", "delete"].includes(n.operator)) {
          walk(n.subExpression, n);
          recordWrite(n.subExpression, n);
          return;
        }
        break;
      }
      case "MemberAccess": {
        if (n.expression?.type === "Identifier") {
          const o = n.expression.name;
          if (o === "msg" && n.memberName === "sender") addFlag("msgSender", n.loc.start.line);
          if (o === "msg" && n.memberName === "value") {
            addFlag("msgValue", n.loc.start.line);
            if (loopStack.length) addFlag("msgValueInLoop", n.loc.start.line);
          }
          if (o === "tx" && n.memberName === "origin") addFlag("txOrigin", n.loc.start.line);
          if (o === "block" && n.memberName === "timestamp") addFlag("timestamp", n.loc.start.line);
          if (o === "block" && (n.memberName === "prevrandao" || n.memberName === "difficulty")) addFlag("weakRandomness", n.loc.start.line);
        }
        break;
      }
      case "FunctionCall": {
        handleCall(n, parent);
        return;
      }
      default:
        break;
    }
    for (const key of Object.keys(n)) {
      if (key === "loc" || key === "range" || key === "type") continue;
      const v = n[key];
      if (v && typeof v === "object") walk(v, n);
    }
  };

  const handleCall = (n, parent) => {
    let callee = n.expression;
    let hasValue = false;
    let hasGas = false;
    if (callee?.type === "NameValueExpression") {
      const names = callee.arguments?.names || [];
      hasValue = names.includes("value");
      hasGas = names.includes("gas");
      walk(callee.arguments, n);
      callee = callee.expression;
    }
    // arguments first (they are evaluated before the call completes)
    walk(n.arguments, n);
    const line = n.loc.start.line;
    const pos = end(n);
    const retUnused = parent?.type === "ExpressionStatement";
    const inLoop = loopStack.length > 0;

    if (callee?.type === "Identifier") {
      const nm = callee.name;
      if (nm === "require" || nm === "assert") {
        const cond = text(src, n.arguments?.[0]);
        f.checks.push({ line, cond, kind: nm });
        f.ops.push({ k: "check", cond, kind: nm, pos, line });
        return;
      }
      if (nm === "ecrecover") addFlag("ecrecover", line);
      if (nm === "selfdestruct" || nm === "suicide") addFlag("selfdestruct", line);
      if (nm === "_msgSender") addFlag("msgSender", line);
      if (BUILTIN_FNS.has(nm)) return;
      // Could be an internal call, a type cast like IERC20(x), or a struct constructor.
      f.ops.push({ k: "call", kind: "internal", name: nm, argc: (n.arguments || []).length, pos, line, inLoop });
      return;
    }
    if (callee?.type === "MemberAccess") {
      const member = callee.memberName;
      const base = callee.expression;
      walk(base, n);
      if (base?.type === "Identifier" && base.name === "super") {
        f.ops.push({ k: "call", kind: "super", name: member, argc: (n.arguments || []).length, pos, line, inLoop });
        return;
      }
      if (base?.type === "Identifier" && base.name === "this") {
        f.ops.push({ k: "call", kind: "self", name: member, pos, line, inLoop, retUnused });
        return;
      }
      if (base?.type === "Identifier" && GLOBAL_OBJECTS.has(base.name) && base.name !== "Math" && base.name !== "SafeCast") return;
      if (base?.type === "ElementaryTypeName" || (base?.type === "FunctionCall" && base.expression?.type === "Identifier" && base.expression.name === "type")) return;
      if (NON_CALL_MEMBERS.has(member)) return;
      if (LOWLEVEL.has(member)) {
        const targetText = text(src, base);
        // `x.transfer(a, b)` with two args is an ERC20 call, not an ETH transfer.
        const argc = (n.arguments || []).length;
        if ((member === "transfer" && argc !== 1) || (member === "send" && argc !== 1)) {
          f.ops.push({ k: "call", kind: "external", member, target: targetText, value: hasValue, pos, line, inLoop, retUnused, targetFromParam: mentionsParam(base), maybeLibrary: base?.type === "Identifier" ? base.name : null, argc });
          return;
        }
        f.ops.push({
          k: "call", kind: "lowlevel", lowlevel: member, target: targetText, value: hasValue || member === "transfer" || member === "send",
          gas: hasGas, pos, line, inLoop, retUnused, targetFromParam: mentionsParam(base), dataFromParam: mentionsParam(n.arguments?.[0]),
        });
        return;
      }
      const targetText = text(src, base);
      f.ops.push({
        k: "call", kind: "external", member, target: targetText, value: hasValue, pos, line, inLoop, retUnused,
        targetFromParam: mentionsParam(base), maybeLibrary: base?.type === "Identifier" ? base.name : null,
        baseIsCast: base?.type === "FunctionCall" && base.expression?.type === "Identifier" ? base.expression.name : null,
        argc: (n.arguments || []).length,
      });
      return;
    }
    // e.g. new Contract(...) or calls on returned function types
    if (callee?.type === "NewExpression") {
      addFlag("create", line);
      return;
    }
    walk(callee, n);
  };

  walk(body, null);
  f.ops.sort((a, b) => a.pos - b.pos);
}

function visit(n, fn) {
  if (!n || typeof n !== "object") return;
  if (Array.isArray(n)) return n.forEach((x) => visit(x, fn));
  if (n.type) fn(n);
  for (const k of Object.keys(n)) if (k !== "loc" && k !== "range") visit(n[k], fn);
}
