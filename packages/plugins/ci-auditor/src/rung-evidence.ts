import path from "node:path";
import type { ScannedFile } from "@veristack/plugin";

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stripJsonc(text: string): string {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const ch = text[i] ?? "";
    if (ch === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (ch === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
    } else if (ch === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end < 0 ? text.length : end + 2;
    } else {
      out += ch;
      i++;
    }
  }
  return out.replace(/,(\s*[}\]])/g, "$1");
}

function parseJsonc(text: string): JsonRecord | undefined {
  try {
    const parsed: unknown = JSON.parse(stripJsonc(text));
    return isRecord(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function toDir(rel: string): string {
  const dir = path.posix.dirname(rel);
  return dir === "." ? "" : dir;
}

function resolveConfigRef(baseDir: string, ref: string, byRel: ReadonlyMap<string, ScannedFile>): string | undefined {
  const joined = path.posix.normalize(baseDir ? `${baseDir}/${ref}` : ref);
  if (joined.startsWith("..")) return undefined;
  const clean = joined === "." ? "" : joined.replace(/\/$/, "");
  const candidates = clean.endsWith(".json") ? [clean] : [`${clean}.json`, clean ? `${clean}/tsconfig.json` : "tsconfig.json"];
  return candidates.find((c) => byRel.has(c));
}

function typeCheckProjects(command: string): string[] | undefined {
  const tokens = command.trim().split(/\s+/);
  const out: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i] ?? "";
    if (tok === "-p" || tok === "--project") {
      if (tokens[i + 1]) out.push(tokens[i + 1] ?? "");
      i++;
    } else if (tok === "-b" || tok === "--build") {
      while (tokens[i + 1] && !(tokens[i + 1] ?? "").startsWith("-")) out.push(tokens[++i] ?? "");
    }
  }
  return out.length > 0 ? out : undefined;
}

function scriptConfigRefs(name: string, body: string): string[] {
  const segments = body.split(/&&|\|\||[;|]/).filter((seg) => /(?:^|[\s/])(?:tsc|tsgo)(?:\s|$)/.test(seg));
  if (segments.length === 0 && /typecheck/i.test(name)) segments.push("");
  return segments.flatMap((seg) => typeCheckProjects(seg) ?? ["tsconfig.json"]);
}

function commandRoots(files: readonly ScannedFile[], byRel: ReadonlyMap<string, ScannedFile>): string[] {
  const roots: string[] = [];
  for (const file of files) {
    if (path.posix.basename(file.rel).toLowerCase() !== "package.json") continue;
    const scripts = parseJsonc(file.content)?.scripts;
    if (!isRecord(scripts)) continue;
    const dir = toDir(file.rel);
    const refs = Object.entries(scripts).flatMap(([name, body]) => (typeof body === "string" ? scriptConfigRefs(name, body) : []));
    for (const ref of refs) {
      const hit = resolveConfigRef(dir, ref, byRel);
      if (hit) roots.push(hit);
    }
  }
  return roots;
}

function effectiveOptions(rel: string, byRel: ReadonlyMap<string, ScannedFile>, seen: Set<string>): JsonRecord {
  const file = byRel.get(rel);
  const doc = file ? parseJsonc(file.content) : undefined;
  if (!doc || seen.has(rel)) return {};
  seen.add(rel);
  const bases = (Array.isArray(doc.extends) ? doc.extends : [doc.extends]).filter((e): e is string => typeof e === "string" && e.startsWith("."));
  let merged: JsonRecord = {};
  for (const base of bases) {
    const baseRel = resolveConfigRef(toDir(rel), base, byRel);
    if (baseRel) merged = { ...merged, ...effectiveOptions(baseRel, byRel, seen) };
  }
  return isRecord(doc.compilerOptions) ? { ...merged, ...doc.compilerOptions } : merged;
}

function collectReachedRoots(roots: readonly string[], byRel: ReadonlyMap<string, ScannedFile>): Array<{ rel: string; solutionOnly: boolean }> {
  const out: Array<{ rel: string; solutionOnly: boolean }> = [];
  const seen = new Set<string>();
  const queue = [...roots];
  for (let head = 0; head < queue.length; head++) {
    const rel = queue[head] ?? "";
    if (seen.has(rel)) continue;
    seen.add(rel);
    const doc = parseJsonc(byRel.get(rel)?.content ?? "");
    const refs = Array.isArray(doc?.references) ? doc.references : [];
    for (const ref of refs) {
      const refPath = isRecord(ref) && typeof ref.path === "string" ? ref.path : undefined;
      const hit = refPath ? resolveConfigRef(toDir(rel), refPath, byRel) : undefined;
      if (hit) queue.push(hit);
    }
    out.push({ rel, solutionOnly: refs.length > 0 && Array.isArray(doc?.files) && doc.files.length === 0 });
  }
  return out;
}

export function hasStrictReachedTsconfigs(hostFiles: readonly ScannedFile[]): boolean {
  const tsconfigs = hostFiles.filter((f) => /^tsconfig(?:\.[^/]+)?\.json$/i.test(path.posix.basename(f.rel)));
  if (tsconfigs.length === 0) return false;
  const byRel = new Map(tsconfigs.map((f) => [f.rel.replace(/\\/g, "/"), f]));
  const fromCommands = commandRoots(hostFiles, byRel);
  const roots = fromCommands.length > 0 ? fromCommands : [...byRel.keys()].filter((rel) => path.posix.basename(rel).toLowerCase() === "tsconfig.json");
  const judged = collectReachedRoots(roots, byRel).filter((r) => !r.solutionOnly).map((r) => effectiveOptions(r.rel, byRel, new Set()));
  if (!judged.some((opts) => opts.strict === true)) return false;
  return !judged.some((opts) => opts.strict === false || opts.strictNullChecks === false || opts.noImplicitAny === false);
}

function skipString(text: string, start: number): number {
  const quote = text[start];
  let i = start + 1;
  while (i < text.length && text[i] !== quote) i += text[i] === "\\" ? 2 : 1;
  return i;
}

function matchBraceBody(text: string, open: number): string | undefined {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'" || ch === "`") i = skipString(text, i);
    else if (ch === "{") depth++;
    else if (ch === "}" && --depth === 0) return text.slice(open + 1, i);
  }
  return undefined;
}

const MSW_CALLBACK_HEAD = /onUnhandledRequest\s*(?::\s*(?:async\s+)?(?:function\b[\w$\s]*)?)?\([^()]*\)\s*(?:=>\s*)?\{|onUnhandledRequest\s*:\s*(?:async\s+)?[\w$]+\s*=>\s*\{/g;

export function hasFailClosedMsw(text: string): boolean {
  if (/onUnhandledRequest\s*:\s*["']error["']/.test(text)) return true;
  for (const m of text.matchAll(MSW_CALLBACK_HEAD)) {
    const body = matchBraceBody(text, (m.index ?? 0) + m[0].length - 1);
    if (body !== undefined && /\bthrow\b/.test(body)) return true;
  }
  return false;
}

const FIRESTORE_EMULATOR_RE = /\bFIRESTORE_EMULATOR_HOST\b|@firebase\/rules-unit-testing|\binitializeTestEnvironment\b/;
const MIGRATION_IMPORT_RE = /^\s*(?:import\b[^\n]*?\bfrom\s*|import\s*|[^\n]*\brequire\s*\(\s*)["'][^"'\n]*migrat[^"'\n]*["']/im;

export function hasEmulatorMigrationTest(hostTestFiles: readonly ScannedFile[], scriptAndCiText: string): boolean {
  const runsUnderEmulator = /\bfirebase\s+emulators:exec\b[^\n]*\btest/i.test(scriptAndCiText);
  return hostTestFiles.some((f) => MIGRATION_IMPORT_RE.test(f.content) && (runsUnderEmulator || FIRESTORE_EMULATOR_RE.test(f.content)));
}
