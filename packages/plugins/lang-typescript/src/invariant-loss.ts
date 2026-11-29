import type { ScannedFile } from "@veristack/plugin";
import { lineOf, maskCode } from "@veristack/plugin";
import type { Finding } from "@veristack/plugin";
import type { DiffLineEvent } from "@veristack/plugin";
import { parseTsAst, walkAst } from "./ts-ast.ts";

const PY_IPV6_HOST_HEADER = /headers\s*\[\s*["']Host["']\s*\]\s*=\s*[^\n]*(?:\.hostname|host\b)/gi;
const PY_CACHE_NONE_TO_EMPTY = /\bif\s+([A-Za-z_][A-Za-z0-9_]*)\s+is\s+None\s*:\s*\r?\n[ \t]+\1\s*=\s*(?:""|'')/g;
const TS_STACK_DEPTH_POP = /\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\.length\s*;([\s\S]{1,360}?)\2\.pop\s*\(\s*\)/g;
const GO_SLICE_LEN_PLUS_ONE = /\b([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*len\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\)\s*\+\s*1\s*:/g;
const PY_ERROR_SUFFIX_FILTER = /\.endswith\s*\(\s*["']Error["']\s*\)/g;

const TEST_OR_DOC_PATH =
  /(?:\.(?:test|spec)\.[cm]?[jt]sx?$|_test\.go$|(?:^|\/)(?:tests?\.rs|test_[^/]+\.py|[^/]*tests?\.cs|[^/]*_tests?\.rs)$|\.(?:md|mdx|txt|rst|json|lock|yaml|yml)$|(?:^|\/)(?:tests?|__tests__|fixtures|examples)\/)/i;

interface InvariantClass {
  name: string;
  regex: RegExp;
}

const INVARIANT_CLASSES: readonly InvariantClass[] = [
  {
    name: "null-nil-guard",
    regex: /(?:!==?\s*(?:null|undefined)\b|===?\s*(?:null|undefined)\b|\bis\s+(?:not\s+)?None\b|!=\s*nil\b|==\s*nil\b|\bif\s+let\s+(?:Some|Ok)\s*\(|\b(?:is_some|is_none|HasValue|IsNullOrEmpty|IsNullOrWhiteSpace)\s*\()|\?\.(?=[A-Za-z_$])/,
  },
  {
    name: "bounds-length-guard",
    regex: /\b(?:len\s*\([^)]+\)\s*(?:>|<|>=|<=|==|!=)|\.length\s*(?:>|<|>=|<=|==|!=)|\.is_empty\s*\(\s*\)|\.Count\s*(?:>|<|>=|<=|==|!=)|Math\.(?:min|max|Min|Max|Clamp)\s*\(|\.clamp\s*\(|(?:checked|saturating)_(?:add|sub|mul|div|duration_since)\s*\()/,
  },
  {
    name: "error-check-guard",
    regex: /\b(?:if\s+err\s*!=\s*nil|errors\.(?:As|Is)\s*\(|if\s+let\s+Err\s*\(|catch\s*\(|except\s+[A-Za-z_(]|issubclass\s*\([^)]*BaseException)/,
  },
  {
    name: "cleanup-unwind-guard",
    regex: /\b(?:finally\s*[:{]|defer\s+[A-Za-z_]|impl\b[^{;\n]*\bDrop\s+for\b|(?:await\s+)?using\s*(?:\(|var\b)|trap\s+['"]|with\s+open\s*\()/,
  },
  {
    name: "concurrency-lock-guard",
    regex: /\b(?:Mutex|RwLock|RLock|compare_exchange|CompareAndSwap|Interlocked\.|Ordering::|sync\.Once|wait_while\s*\()/,
  },
  {
    name: "timeout-cancel-guard",
    regex: /\b(?:AbortSignal|AbortController|WithTimeout|WithCancel|CancellationToken|timeout_at|max-time|lock_timeout|CONCURRENTLY|cancelled\s*\(\s*\))/,
  },
  {
    name: "auth-tenant-guard",
    regex: /\b(?:authorize|hasPermission|verify_?signature|verifySignature|auth\.uid\s*\(|StatusUnauthorized|StatusForbidden|tenant_id|tenantId|csrf|REVOKE\s+EXECUTE|search_path)/i,
  },
  {
    name: "defensive-copy-guard",
    regex: /\b(?:\.clone\s*\(\s*\)|\.slice\s*\(\s*\)|deepcopy\s*\(|Array\.from\s*\(|structuredClone\s*\(|\.to_vec\s*\(\s*\)|\.to_owned\s*\(\s*\))/,
  },
  {
    name: "deterministic-order-guard",
    regex: /\b(?:ORDER\s+BY\b|BTreeMap|BTreeSet|IndexMap|\.sort_by\s*\(|\.sort_unstable|slices\.Sort|sort\.Slice)/,
  },
  {
    name: "encoding-utf8-guard",
    regex: /\b(?:is_char_boundary|floor_char_boundary|encoding\s*=\s*["']utf-?8["']|from_utf8_lossy|to_string_lossy|Buffer\.byteLength|UTF8Encoding\s*\(\s*false)/,
  },
  {
    name: "input-canonicalize-guard",
    regex: /\b(?:path\.Clean|canonicalize|realpath|EvalSymlinks|escapeRegExp|RegExp\.escape|IsLocalUrl|posix\.normalize|fileURLToPath|to_file_path)/,
  },
  {
    name: "float-nan-finite-guard",
    regex: /\b(?:Number\.isNaN|Number\.isFinite|math\.isnan|math\.IsNaN|double\.IsNaN|float\.IsNaN|\.is_nan\s*\(\s*\)|\.is_finite\s*\(\s*\)|total_cmp\s*\()/,
  },
  {
    name: "type-shape-guard",
    regex: /\b(?:typeof\s+[A-Za-z_$][A-Za-z0-9_$.]*\s*[!=]==?|instanceof\s+[A-Z]|isinstance\s*\(|issubclass\s*\(|ast\.Is[A-Z]|matches!\s*\()/,
  },
  {
    name: "early-return-guard",
    regex: /^\s*if\b[^\n]{1,120}(?:\breturn\b|\bcontinue\b|\bbreak\b|\bthrow\b|\braise\b)/,
  },
  {
    name: "nullish-fallback-guard",
    regex: /\?\?(?!=)|\b(?:unwrap_or|unwrap_or_else|unwrap_or_default|ok_or|ok_or_else)\s*\(/,
  },
];

const IF_BRANCH_LINE = /^\s*(?:else\s+if\b|elif\b|if\b)/;
const BOOL_CLAUSE_OP = /&&|\|\||\band\b|\bor\b/g;
const CMP_BOUND_OP = /<=|>=|===|!==|==|!=| < | > /g;
const TRY_OR_ARM_LINE = /^\s*(?:try\s*[:{]|case\s+[^\n:]{1,80}:|[^=\n]{1,80}=>)/;
const CYCLE_OR_VALIDATE_GUARD =
  /\b(?:seen|visited|inProgress|recursion|maxDepth|max_depth|validate[A-Z_][A-Za-z0-9_]*|verify[A-Z_][A-Za-z0-9_]*|ensure[A-Z_][A-Za-z0-9_]*|sanitize[A-Z_][A-Za-z0-9_]*|Math\.(?:round|floor|ceil|trunc)\s*\()|\.(?:has|contains|startsWith|endsWith)\s*\(/;

interface InvFindingSpec {
  file: string;
  line: number;
  rule: string;
  rung: Finding["rung"];
  severity: Finding["severity"];
  message: string;
  fix: string;
}

function push(findings: Finding[], spec: InvFindingSpec): void {
  findings.push({ id: `INV:${spec.rule}:${spec.file}:${spec.line}`, category: "structure", ...spec });
}

function isCommentLine(raw: string): boolean {
  const t = raw.trim();
  return !t || t.startsWith("//") || t.startsWith("/*") || t.startsWith("*") || t.startsWith("#") || t.startsWith("--");
}

function classifyLineInvariants(codeLine: string): Set<string> {
  const found = new Set<string>();
  for (const inv of INVARIANT_CLASSES) {
    if (inv.regex.test(codeLine)) found.add(inv.name);
  }
  return found;
}

const GUARD_IF_LINE = /^\s*if\b/;
const GUARD_EXIT_WORD = /\b(?:return|continue|break|throw|raise)\b/;
const GUARD_EXIT_WINDOW = 8;

function addsContainEarlyExitGuard(adds: readonly DiffLineEvent[]): boolean {
  let openIfAt = -1;
  for (let i = 0; i < adds.length; i++) {
    const code = adds[i]?.code ?? "";
    if (GUARD_IF_LINE.test(code)) {
      if (GUARD_EXIT_WORD.test(code)) return true;
      openIfAt = i;
    } else if (openIfAt >= 0 && i - openIfAt <= GUARD_EXIT_WINDOW && GUARD_EXIT_WORD.test(code)) {
      return true;
    }
  }
  return false;
}

function countPattern(lines: readonly DiffLineEvent[], regex: RegExp): number {
  let total = 0;
  for (const ev of lines) {
    if (regex.global) {
      for (const _ of ev.code.matchAll(regex)) total += 1;
    } else if (regex.test(ev.code)) {
      total += 1;
    }
  }
  return total;
}

export interface InvariantLossOptions {
  allowTestedPredicateRefactor?: boolean;
  migratedJsToTsFiles?: ReadonlySet<string>;
}

function analyzePythonInvariantGuards(file: ScannedFile, prodCode: string, findings: Finding[]): void {
  if (!prodCode) return;
  const raw = file.content;
  for (const m of raw.matchAll(PY_IPV6_HOST_HEADER)) {
    const idx = m.index ?? 0;
    if (prodCode[idx] === " ") continue;
    const win = raw.slice(Math.max(0, idx - 320), idx + 220);
    if (/":" in|':' in|\[.*\]|bracket|ipaddress|IPv6/i.test(win) || !/port|urlparse|resolved/i.test(win)) continue;
    push(findings, {
      file: file.rel, line: lineOf(raw, idx), rule: "http-ipv6-host-header-unbracketed", rung: "R1", severity: "warn",
      message: "Setting HTTP Host header from parsed hostname without bracketing IPv6 literals violates RFC 3986 §3.2.2.",
      fix: "Wrap IPv6 hostnames containing ':' in brackets ('[host]') before assigning or appending ':port' to Host.",
    });
  }
  for (const m of raw.matchAll(PY_CACHE_NONE_TO_EMPTY)) {
    const idx = m.index ?? 0;
    if (prodCode[idx] === " ") continue;
    if (!/\b(?:cache|hash|md5|sha256|digest|ctx\.update|META\.get|headers\.get)\b/i.test(raw.slice(Math.max(0, idx - 220), idx + 360))) continue;
    push(findings, {
      file: file.rel, line: lineOf(raw, idx), rule: "cache-key-none-collides-empty", rung: "R0", severity: "error",
      message: `Collapsing missing value '${m[1]} is None' to empty string '' before cache-key hashing lets absent and empty headers collide (RFC 9111).`,
      fix: "Emit a distinct sentinel marker (e.g. b'-,') for absent values instead of normalizing None to ''.",
    });
  }
  for (const m of raw.matchAll(PY_ERROR_SUFFIX_FILTER)) {
    const idx = m.index ?? 0;
    if (prodCode[idx] === " ") continue;
    if (/\b(?:issubclass|BaseException|Exception)\b/.test(prodCode.slice(Math.max(0, idx - 120), idx + 220))) continue;
    push(findings, {
      file: file.rel, line: lineOf(raw, idx), rule: "py-exception-class-name-check-no-issubclass", rung: "R1", severity: "warn",
      message: "Selecting exception classes by '.endswith(\"Error\")' alone matches non-Exception classes and crashes except clauses.",
      fix: "Verify issubclass(obj, BaseException) alongside any name-based exception filter.",
    });
  }
}

export function analyzeInvariantGuards(file: ScannedFile): Finding[] {
  const findings: Finding[] = [];
  if (!file.language || file.isTest) return findings;
  const raw = file.content;
  const prodCode = maskCode(raw, file.language, true);
  if (file.language === "python") { analyzePythonInvariantGuards(file, prodCode, findings); return findings; }
  if (file.language === "typescript" || file.language === "javascript") {
    for (const m of prodCode.matchAll(TS_STACK_DEPTH_POP)) {
      const between = m[3] ?? "";
      if (!/\b[A-Za-z_$][A-Za-z0-9_$.]*\s*\([^)]*\)/.test(between) || /\b(?:try\s*\{|catch\s*\(|finally\s*\{)/.test(between)) continue;
      push(findings, {
        file: file.rel, line: lineOf(raw, m.index ?? 0), rule: "stack-push-pop-missing-unwind-guard", rung: "R1", severity: "warn",
        message: `Stack/list '${m[2]}' saves depth '${m[1]}' and pops after an unguarded call — an exception skips unwind and corrupts stack state.`,
        fix: "Wrap the nested call in try { ... } catch/finally { stack.length = depth; ... } so exceptions restore stack depth.",
      });
    }
    return findings;
  }
  if (file.language === "go") {
    for (const m of prodCode.matchAll(GO_SLICE_LEN_PLUS_ONE)) {
      const idx = m.index ?? 0;
      const target = m[1] ?? "";
      const prefix = m[2] ?? "";
      const before = prodCode.slice(Math.max(0, idx - 260), idx);
      if (before.includes(`len(${target})`) && before.includes(`len(${prefix})`)) continue;
      push(findings, {
        file: file.rel, line: lineOf(raw, idx), rule: "go-slice-index-len-plus-one-unchecked", rung: "R1", severity: "error",
        message: `Slicing '${target}[len(${prefix})+1:]' panics with slice bounds out of range when len(${target}) == len(${prefix}).`,
        fix: `Guard with 'if len(${target}) > len(${prefix})' (or strings.CutPrefix) before slicing past +1.`,
      });
    }
  }
  return findings;
}

interface AstGuardCounts {
  ifBranches: number;
  logicalClauses: number;
  comparisons: number;
  switchCases: number;
  tryBlocks: number;
}

function countTsAstGuards(rel: string, content: string): AstGuardCounts | null {
  const lower = rel.toLowerCase();
  const lang = /\.[cm]?tsx?$/.test(lower) ? "typescript" : /\.[cm]?jsx?$/.test(lower) ? "javascript" : undefined;
  if (!lang) return null;
  const ast = parseTsAst({ rel, abs: rel, language: lang, isTest: false, isWorkflow: false, content, lines: 1 });
  if (!ast) return null;
  const counts: AstGuardCounts = { ifBranches: 0, logicalClauses: 0, comparisons: 0, switchCases: 0, tryBlocks: 0 };
  walkAst(ast, (node) => {
    if (node.type === "IfStatement") counts.ifBranches += 1;
    else if (node.type === "LogicalExpression" && (node.operator === "&&" || node.operator === "||")) {
      counts.logicalClauses += 1;
    } else if (
      node.type === "BinaryExpression" &&
      typeof node.operator === "string" &&
      ["<", "<=", ">", ">=", "===", "!==", "==", "!="].includes(node.operator)
    ) {
      counts.comparisons += 1;
    } else if (node.type === "SwitchCase" && node.test) counts.switchCases += 1;
    else if (node.type === "TryStatement") counts.tryBlocks += 1;
  });
  return counts;
}

export function auditTsAstPredicateDrop(rel: string, prevContent: string, nextContent: string): Finding[] {
  if (TEST_OR_DOC_PATH.test(rel)) return [];
  const before = countTsAstGuards(rel, prevContent);
  const after = countTsAstGuards(rel, nextContent);
  if (!before || !after) return [];
  const checks: Array<[string, number, number]> = [
    ["ast-if-branch-dropped", before.ifBranches, after.ifBranches],
    ["ast-logical-clause-stripped", before.logicalClauses, after.logicalClauses],
    ["ast-comparison-bound-dropped", before.comparisons, after.comparisons],
    ["ast-switch-case-dropped", before.switchCases, after.switchCases],
    ["ast-try-block-dropped", before.tryBlocks, after.tryBlocks],
  ];
  const findings: Finding[] = [];
  for (const [label, bVal, aVal] of checks) {
    if (bVal > aVal) {
      findings.push({
        id: `DIFF:${label}:${rel}:1`,
        rule: "diff-predicate-weakened",
        category: "cheat",
        rung: "R0",
        severity: "warn",
        file: rel,
        line: 1,
        message: `AST diff removed a '${label}' invariant in ${rel} (${bVal} -> ${aVal}) without preserving guard topology.`,
        fix: "Restore the removed control-flow guard/predicate or pair the intentional refactor with a regression test.",
      });
    }
  }
  return findings;
}

interface HunkAuditCtx {
  file: string;
  reportedForFile: Set<string>;
  suppressStructuralPredicates: boolean;
  isJsToTsMigration: boolean;
  findings: Finding[];
}

function auditSingleDiffHunk(ctx: HunkAuditCtx, hunk: readonly DiffLineEvent[]): void {
  const dels = hunk.filter((e) => e.kind === "del");
  const adds = hunk.filter((e) => e.kind === "add");
  if (dels.length === 0) return;
  const addedInvariants = new Set<string>();
  for (const a of adds) for (const inv of classifyLineInvariants(a.code)) addedInvariants.add(inv);
  if (addsContainEarlyExitGuard(adds)) addedInvariants.add("early-return-guard");
  let explicitCaughtInHunk = false;
  for (const d of dels) {
    const lost = classifyLineInvariants(d.code);
    if (ctx.isJsToTsMigration && (lost.has("null-nil-guard") || lost.has("type-shape-guard"))) continue;
    for (const inv of lost) {
      if (addedInvariants.has(inv) || ctx.reportedForFile.has(inv)) continue;
      ctx.reportedForFile.add(inv);
      explicitCaughtInHunk = true;
      const line = Math.max(1, d.line);
      ctx.findings.push({
        id: `DIFF:inv-lost:${ctx.file}:${line}:${inv}`, rule: "diff-invariant-guard-dropped", category: "cheat", rung: "R0", severity: "warn",
        file: ctx.file, line,
        message: `Diff removed a '${inv}' invariant in ${ctx.file}:${line} without preserving an equivalent guard in the replacement lines.`,
        fix: `Restore the '${inv}' invariant or add a regression test proving the invariant is now enforced by types or a higher boundary.`,
      });
    }
  }
  if (explicitCaughtInHunk || ctx.suppressStructuralPredicates || ctx.isJsToTsMigration) return;
  const firstDelLine = Math.max(1, dels[0]?.line ?? 1);
  const structuralChecks: ReadonlyArray<readonly [string, RegExp, string]> = [
    ["guard-branch-dropped", IF_BRANCH_LINE, "if/elif branches"],
    ["predicate-clause-stripped", BOOL_CLAUSE_OP, "boolean guard clauses"],
    ["boundary-comparison-dropped", CMP_BOUND_OP, "comparison bounds"],
    ["try-catch-or-match-arm-dropped", TRY_OR_ARM_LINE, "try/case/match arms"],
    ["cycle-or-validation-guard-dropped", CYCLE_OR_VALIDATE_GUARD, "cycle/validation guards"],
  ];
  for (const [kind, re, label] of structuralChecks) {
    const dCount = countPattern(dels, re);
    const aCount = countPattern(adds, re);
    if (dCount <= aCount) continue;
    if (!ctx.reportedForFile.has(kind)) {
      ctx.reportedForFile.add(kind);
      ctx.findings.push({
        id: `DIFF:pred-weak:${ctx.file}:${firstDelLine}:${kind}`, rule: "diff-predicate-weakened", category: "cheat", rung: "R0", severity: "warn",
        file: ctx.file, line: firstDelLine,
        message: `Diff removed a '${kind}' invariant in ${ctx.file}:${firstDelLine} (${label} ${dCount} -> ${aCount}).`,
        fix: "Preserve the removed branch/clause/comparison guard or add a regression test proving the narrowed condition is intentional.",
      });
    }
    return;
  }
}

export function auditDiffInvariantLoss(
  events: readonly DiffLineEvent[],
  options: InvariantLossOptions = {},
): Finding[] {
  if (events.length === 0) return [];
  const findings: Finding[] = [];
  const byFile = new Map<string, DiffLineEvent[]>();
  let hasAddedTestAssertions = false;
  for (const ev of events) {
    if (ev.kind === "add" && TEST_OR_DOC_PATH.test(ev.file) && /\b(?:assert|expect|Assert\.|assert_eq!|require\.)/.test(ev.code)) {
      hasAddedTestAssertions = true;
    }
    if (TEST_OR_DOC_PATH.test(ev.file) || isCommentLine(ev.raw)) continue;
    const list = byFile.get(ev.file) ?? [];
    list.push(ev);
    byFile.set(ev.file, list);
  }
  const suppressStructuralPredicates = Boolean(options.allowTestedPredicateRefactor) && hasAddedTestAssertions;
  for (const [file, fileEvents] of byFile.entries()) {
    if (fileEvents.every((e) => e.kind === "del") && fileEvents.length > 40) continue;
    const hunks: DiffLineEvent[][] = [];
    for (const ev of fileEvents) {
      const cur = hunks[hunks.length - 1];
      const prev = cur?.[cur.length - 1];
      if (cur && prev && Math.abs(ev.line - prev.line) <= 15) cur.push(ev);
      else hunks.push([ev]);
    }
    const ctx: HunkAuditCtx = {
      file, reportedForFile: new Set<string>(), suppressStructuralPredicates,
      isJsToTsMigration: Boolean(options.migratedJsToTsFiles?.has(file)), findings,
    };
    for (const hunk of hunks) auditSingleDiffHunk(ctx, hunk);
  }
  return findings;
}

export function buildSyntheticRevertEvents(
  relPath: string,
  afterContent: string,
  beforeContent: string,
): DiffLineEvent[] {
  if (!relPath) return [];
  const afterLines = afterContent.split(/\r?\n/);
  const beforeLines = beforeContent.split(/\r?\n/);
  const afterCounts = new Map<string, number>();
  const beforeCounts = new Map<string, number>();
  for (const l of afterLines) {
    const t = l.trim();
    if (t) afterCounts.set(t, (afterCounts.get(t) ?? 0) + 1);
  }
  for (const l of beforeLines) {
    const t = l.trim();
    if (t) beforeCounts.set(t, (beforeCounts.get(t) ?? 0) + 1);
  }

  const events: DiffLineEvent[] = [];
  const consumedDel = new Map<string, number>();
  for (let i = 0; i < afterLines.length; i++) {
    const raw = afterLines[i] ?? "";
    const t = raw.trim();
    if (!t) continue;
    const extra = (afterCounts.get(t) ?? 0) - (beforeCounts.get(t) ?? 0);
    const seen = consumedDel.get(t) ?? 0;
    if (extra > 0 && seen < extra) {
      consumedDel.set(t, seen + 1);
      events.push({ file: relPath, line: i + 1, kind: "del", raw, code: raw });
    }
  }

  const consumedAdd = new Map<string, number>();
  for (let i = 0; i < beforeLines.length; i++) {
    const raw = beforeLines[i] ?? "";
    const t = raw.trim();
    if (!t) continue;
    const extra = (beforeCounts.get(t) ?? 0) - (afterCounts.get(t) ?? 0);
    const seen = consumedAdd.get(t) ?? 0;
    if (extra > 0 && seen < extra) {
      consumedAdd.set(t, seen + 1);
      events.push({ file: relPath, line: i + 1, kind: "add", raw, code: raw });
    }
  }

  events.sort((a, b) => a.line - b.line);
  return events;
}
