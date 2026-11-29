import fs from "node:fs";
import path from "node:path";
import { readJsonInput, runGitClean, UsageError } from "@veristack/plugin";
import { didYouMean, suggestClosest } from "./suggest.ts";
import { BOOL_FLAGS, VALUE_FLAGS, type CommandSpec, type PositionalSpec, type ValueKind } from "./spec.ts";

export interface InvocationContext {
  readonly cmd: string;
  readonly cwd: string;
  readonly requiresGit: boolean;
  readonly example: string;
}

function stripWrappingQuotes(tok: string): string {
  if (tok.length >= 2 && (tok[0] === "'" || tok[0] === '"') && tok[tok.length - 1] === tok[0]) return tok.slice(1, -1);
  return tok;
}

function isValueFlag(name: string, spec: CommandSpec | null): boolean {
  if (VALUE_FLAGS.has(name)) return true;
  const kind = spec?.flags.get(name);
  return kind !== undefined && kind !== null;
}

function flagKind(name: string, spec: CommandSpec | null): ValueKind {
  return VALUE_FLAGS.get(name) ?? spec?.flags.get(name) ?? { type: "text" };
}

export function normalizeArgv(argv: readonly string[], spec: CommandSpec | null = null): string[] {
  const out: string[] = [];
  let passthrough = false;
  for (const raw of argv) {
    const line = raw.replace(/[\r\n]+$/, "");
    if (passthrough) { out.push(line); continue; }
    const tok = stripWrappingQuotes(line);
    if (tok === "--") { passthrough = true; out.push(tok); continue; }
    const eq = tok.indexOf("=");
    if (tok.startsWith("--") && eq > 2) {
      const name = tok.slice(0, eq);
      const value = stripWrappingQuotes(tok.slice(eq + 1));
      if (BOOL_FLAGS.has(name) || spec?.flags.get(name) === null) {
        throw new UsageError(`Flag ${name} does not take a value (got '${tok}').`, `Drop '=${value}' and pass just ${name}.`);
      }
      if (isValueFlag(name, spec)) { out.push(name, value); continue; }
    }
    out.push(tok);
  }
  return out;
}

function resolveUserPath(raw: string, cwd: string): { abs: string; arg: string } {
  const abs = path.resolve(cwd, raw);
  if (fs.existsSync(abs) || path.sep === "\\" || !raw.includes("\\")) return { abs, arg: raw };
  const posix = raw.replace(/\\/g, "/");
  const alt = path.resolve(cwd, posix);
  return fs.existsSync(alt) ? { abs: alt, arg: posix } : { abs, arg: raw };
}

function missingPathHint(raw: string, want: "directory" | "file", ctx: InvocationContext): string {
  if (/^[A-Za-z]:[\\/]/.test(raw) && path.sep === "/") {
    return `'${raw}' is a Windows drive path but this shell is POSIX; use a POSIX path (e.g. /mnt/c/... in WSL) or run vstack from PowerShell.`;
  }
  const base = path.dirname(path.resolve(ctx.cwd, raw));
  let near = "";
  try {
    const entries = fs.readdirSync(base, { withFileTypes: true })
      .filter((e) => (want === "directory" ? e.isDirectory() : e.isFile()))
      .map((e) => e.name);
    const hit = suggestClosest(path.basename(raw), entries);
    if (hit) near = ` Did you mean '${path.join(path.dirname(raw), hit)}'?`;
  } catch { near = ""; }
  return `${near ? `${near.trim()} ` : ""}Paths resolve from ${ctx.cwd}. Example: ${ctx.example}`;
}

function checkPath(raw: string, want: "directory" | "file", what: string, ctx: InvocationContext): { abs: string; arg: string } {
  if (raw.trim() === "") throw new UsageError(`${what} is an empty string.`, `Pass a real path, e.g. ${ctx.example}`);
  const resolved = resolveUserPath(raw, ctx.cwd);
  let stat: fs.Stats;
  try {
    stat = fs.statSync(resolved.abs);
  } catch {
    throw new UsageError(`${what} not found: ${raw}`, missingPathHint(raw, want, ctx));
  }
  if (want === "directory" && !stat.isDirectory()) {
    throw new UsageError(`Expected a directory, but '${raw}' is a file.`, `Scan the containing directory (vstack ${ctx.cmd} ${path.dirname(raw) || "."}) or check one file with 'vstack check-file ${raw}'.`);
  }
  if (want === "file" && stat.isDirectory()) {
    throw new UsageError(`Expected a file, but '${raw}' is a directory.`, `Pass a file inside it. Example: ${ctx.example}`);
  }
  return resolved;
}

function checkValue(flag: string, value: string, kind: ValueKind, ctx: InvocationContext): string {
  const bad = (expected: string, hint?: string): never => {
    throw new UsageError(`Invalid value for ${flag}: '${value}' (expected ${expected}).`, hint ?? `Example: ${ctx.example}`);
  };
  switch (kind.type) {
    case "int":
      if (!/^\d+$/.test(value) || Number(value) < 1) bad("a positive whole number", `e.g. ${flag} 10`);
      return value;
    case "number":
      if (!Number.isFinite(Number(value)) || value.trim() === "" || Number(value) <= 0) bad("a positive number", `e.g. ${flag} 1.5`);
      return value;
    case "fraction":
      if (!Number.isFinite(Number(value)) || value.trim() === "" || Number(value) < 0 || Number(value) > 1) bad("a number between 0 and 1", `e.g. ${flag} 0.8`);
      return value;
    case "enum": {
      const parts = kind.list ? value.split(",").map((p) => p.trim()) : [value];
      for (const part of parts) {
        if (!kind.choices.includes(part)) {
          bad(`${kind.list ? "a comma-separated list of " : "one of "}${kind.choices.join(" | ")}`, `${didYouMean(part, kind.choices).trim() || `Use one of: ${kind.choices.join(", ")}.`} e.g. ${flag} ${kind.choices[0]}`);
        }
      }
      return value;
    }
    case "file":
      return checkPath(value, "file", `File for ${flag}`, ctx).arg;
    case "dir":
      return checkPath(value, "directory", `Directory for ${flag}`, ctx).arg;
    default:
      if (value.trim() === "") bad("a non-empty value");
      return value;
  }
}

function checkPositional(pos: PositionalSpec, value: string, ctx: InvocationContext): string {
  const kind = pos.kind;
  if (kind.type === "dir") return checkPath(value, "directory", "Directory", ctx).arg;
  if (kind.type === "file") {
    const resolved = checkPath(value, "file", "File", ctx);
    if (kind.json) readJsonInput(resolved.abs, "JSON input");
    return resolved.arg;
  }
  if (kind.type === "enum" && !kind.choices.includes(value)) {
    throw new UsageError(
      `Invalid argument '${value}' (expected ${kind.choices.join(" | ")}).${didYouMean(value, kind.choices)}`,
      `Example: ${ctx.example}`,
    );
  }
  if (kind.type === "text" && value.trim() === "") throw new UsageError(`Argument ${pos.label} is empty.`, `Example: ${ctx.example}`);
  return value;
}

function checkGit(repoDir: string, refs: readonly (readonly [string, string])[], ctx: InvocationContext): void {
  if (!ctx.requiresGit && refs.length === 0) return;
  if (runGitClean(repoDir, ["rev-parse", "--is-inside-work-tree"]).status !== 0) {
    throw new UsageError(
      `vstack ${ctx.cmd} needs a git repository, but ${repoDir} is not inside one.`,
      "Run it from your repo checkout, or initialise one: git init && git add -A && git commit -m 'initial commit'",
    );
  }
  for (const [flag, ref] of refs) {
    if (runGitClean(repoDir, ["rev-parse", "--verify", "--quiet", `${ref}^{commit}`]).status === 0) continue;
    const listed = runGitClean(repoDir, ["for-each-ref", "--format=%(refname:short)", "refs/heads", "refs/remotes", "refs/tags"]);
    const known = listed.status === 0 ? listed.stdout.split(/\r?\n/).filter(Boolean) : [];
    const remote = /^([^/]+)\/(.+)$/.exec(ref);
    const fetchHint = remote ? `If it exists upstream, fetch it first: git fetch ${remote[1]} ${remote[2]}` : "Use a branch, tag, or commit such as HEAD~1.";
    throw new UsageError(`Unknown git ref for ${flag}: '${ref}'.${didYouMean(ref, [...known, "HEAD", "HEAD~1"])}`, fetchHint);
  }
  if (refs.length === 0 && runGitClean(repoDir, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]).status !== 0) {
    throw new UsageError(`vstack ${ctx.cmd} needs at least one commit to diff against, but ${repoDir} has none yet.`, "Make a first commit: git add -A && git commit -m 'initial commit'");
  }
}

function unknownFlagError(tok: string, spec: CommandSpec | null, ctx: InvocationContext): UsageError {
  const local = spec ? [...spec.flags.keys()] : [];
  const hit = suggestClosest(tok, local) ?? suggestClosest(tok, [...VALUE_FLAGS.keys(), ...BOOL_FLAGS]);
  const mean = hit ? ` Did you mean '${hit}'?` : "";
  return new UsageError(`Unknown flag: ${tok}.${mean}`, `Run 'vstack ${ctx.cmd} --help' to see its flags. Example: ${ctx.example}`);
}

export function validateInvocation(spec: CommandSpec | null, argv: readonly string[], ctx: InvocationContext): string[] {
  const tokens = normalizeArgv(argv, spec);
  const seen = new Set<string>();
  const positionalIdx: number[] = [];
  const refs: Array<readonly [string, string]> = [];
  let passthrough = false;
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i] ?? "";
    if (passthrough) { positionalIdx.push(i); continue; }
    if (tok === "--") { passthrough = true; continue; }
    if (!tok.startsWith("-") || tok === "-") { positionalIdx.push(i); continue; }
    const known = BOOL_FLAGS.has(tok) || isValueFlag(tok, spec) || spec?.flags.has(tok) === true;
    if (!known) throw unknownFlagError(tok, spec, ctx);
    seen.add(tok);
    if (!isValueFlag(tok, spec)) continue;
    const value = tokens[i + 1];
    if (value === undefined || value.startsWith("--")) {
      const sample = flagKind(tok, spec);
      const shape = sample.type === "enum" ? sample.choices.join("|") : sample.type === "text" ? "<value>" : `<${sample.type}>`;
      throw new UsageError(`Flag ${tok} needs a value${value ? ` (got the flag '${value}' instead)` : ""}.`, `Pass it as '${tok} ${shape}'. Example: ${ctx.example}`);
    }
    const kind = flagKind(tok, spec);
    if (kind.type === "ref") refs.push([tok, value]);
    tokens[i + 1] = checkValue(tok, value, kind, ctx);
    i += 1;
  }
  if (!spec) return tokens;
  for (const group of spec.exclusiveGroups) {
    const used = group.filter((f) => seen.has(f));
    if (used.length > 1) throw new UsageError(`Flags ${used.join(" and ")} cannot be combined.`, `Pick one of ${group.join(" | ")}.`);
  }
  for (const flag of spec.requiredFlags) {
    if (!seen.has(flag)) throw new UsageError(`vstack ${ctx.cmd} requires ${flag}.`, `Example: ${ctx.example}`);
  }
  let repoDir = ctx.cwd;
  let slot = 0;
  for (const idx of positionalIdx) {
    const pos = spec.positionals[slot];
    if (pos?.kind.type === "rest") break;
    if (!pos) {
      throw new UsageError(`Unexpected extra argument: '${tokens[idx] ?? ""}'.`, `Drop it, or quote values that contain spaces. Example: ${ctx.example}`);
    }
    tokens[idx] = checkPositional(pos, tokens[idx] ?? "", ctx);
    if (pos.kind.type === "dir") repoDir = path.resolve(ctx.cwd, tokens[idx] ?? ".");
    slot += 1;
  }
  const missing = spec.positionals.slice(slot).find((p) => p.required);
  if (missing && missing.kind.type !== "rest") {
    throw new UsageError(`vstack ${ctx.cmd} requires ${missing.label}.`, `Example: ${ctx.example}`);
  }
  checkGit(repoDir, refs, ctx);
  return tokens;
}
