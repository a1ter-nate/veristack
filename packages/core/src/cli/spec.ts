export type ValueKind =
  | { readonly type: "text" }
  | { readonly type: "ref" }
  | { readonly type: "int" }
  | { readonly type: "number" }
  | { readonly type: "fraction" }
  | { readonly type: "file" }
  | { readonly type: "dir" }
  | { readonly type: "enum"; readonly choices: readonly string[]; readonly list?: boolean };

export type PositionalKind =
  | { readonly type: "dir" }
  | { readonly type: "file"; readonly json: boolean }
  | { readonly type: "enum"; readonly choices: readonly string[] }
  | { readonly type: "text" }
  | { readonly type: "rest" };

export interface PositionalSpec {
  readonly label: string;
  readonly required: boolean;
  readonly kind: PositionalKind;
}

export interface CommandSpec {
  readonly name: string;
  readonly usage: string;
  readonly positionals: readonly PositionalSpec[];
  readonly flags: ReadonlyMap<string, ValueKind | null>;
  readonly requiredFlags: readonly string[];
  readonly exclusiveGroups: readonly (readonly string[])[];
}

const TEXT: ValueKind = { type: "text" };

export const VALUE_FLAGS: ReadonlyMap<string, ValueKind> = new Map<string, ValueKind>([
  ["--base", { type: "ref" }], ["--ratchet-base", { type: "ref" }],
  ["--max", { type: "int" }], ["--max-lines", { type: "int" }], ["--max-dirs", { type: "int" }],
  ["--max-doc-lines", { type: "int" }], ["--max-mutants", { type: "int" }],
  ["--max-crap", { type: "number" }], ["--max-time-exp", { type: "number" }], ["--max-space-exp", { type: "number" }],
  ["--min-kill-rate", { type: "fraction" }],
  ["--tier", { type: "enum", choices: ["immediate", "all"] }],
  ["--kind", { type: "enum", choices: ["fp", "fn", "crash", "bug"] }],
  ["--harness", { type: "enum", choices: ["claude", "codex", "cursor", "copilot", "grok"], list: true }],
  ["--coverage", { type: "file" }], ["--config", { type: "file" }], ["--corroborate", { type: "file" }],
  ["--corpus", { type: "dir" }], ["--replay", { type: "dir" }],
  ["--provider", TEXT], ["--endpoint", TEXT], ["--model", TEXT], ["--image", TEXT], ["--command", TEXT],
  ["--input", TEXT], ["--test-cmd", TEXT], ["--ratchet", TEXT], ["--disable", TEXT], ["--baseline", TEXT],
  ["--targets", TEXT], ["--plugin", TEXT], ["--disable-plugin", TEXT], ["--rule", TEXT], ["--file", TEXT],
  ["--reason", TEXT], ["--out", TEXT], ["--protocols", TEXT],
]);

export const BOOL_FLAGS: ReadonlySet<string> = new Set([
  "--json", "--md", "--strict", "--fail", "--allow-missing-rungs", "--update-ratchet",
  "--fail-on-poor-coverage", "--fail-on-errors", "--fail-on-cheats", "--force", "--no-hooks",
  "--dry-run", "--verify", "--update", "--check-github", "--emit-requests", "-h", "--help", "-V", "--version",
  "--anonymize", "--submit", "--url", "--no-rerun", "--local", "--flush", "--clear",
]);

function splitTopLevel(usage: string): string[] {
  const items: string[] = [];
  let depth = 0;
  let cur = "";
  let angle = false;
  let quote = false;
  for (const ch of usage) {
    if (ch === '"' && depth === 0) quote = !quote;
    if (ch === "<") angle = true;
    if (ch === ">") angle = false;
    if (!angle && !quote && (ch === "[" || ch === "(")) depth += 1;
    if (!angle && !quote && (ch === "]" || ch === ")")) depth -= 1;
    if (depth === 0 && !angle && !quote && /\s/.test(ch)) {
      if (cur) items.push(cur);
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur) items.push(cur);
  return items.filter((it) => !it.startsWith("("));
}

function expandChoices(raw: string): string[] {
  const out: string[] = [];
  for (const part of raw.split("|")) {
    const range = /^([A-Za-z]+)(\d+)\.\.\1?(\d+)$/.exec(part);
    if (range) {
      for (let n = Number(range[2]); n <= Number(range[3]); n++) out.push(`${range[1]}${n}`);
    } else if (part) {
      out.push(part);
    }
  }
  return out;
}

function inferPlaceholderKind(placeholder: string): ValueKind | null {
  if (placeholder === "...") return TEXT;
  if (/^[a-z0-9-]+(\|[a-z0-9-]+)+$/.test(placeholder)) return { type: "enum", choices: placeholder.split("|") };
  const inner = placeholder.replace(/^<|>$/g, "");
  if (inner === "n") return { type: "int" };
  if (inner === "num") return { type: "number" };
  if (inner === "0..1") return { type: "fraction" };
  return placeholder.startsWith("<") ? TEXT : null;
}

function positionalFor(raw: string, required: boolean): PositionalSpec {
  const label = raw.replace(/^"|"$/g, "");
  const inner = label.replace(/^[<[]|[>\]]$/g, "");
  if (inner === "...") return { label, required: false, kind: { type: "rest" } };
  if (inner === "dir") return { label, required, kind: { type: "dir" } };
  if (inner === "file" || inner.endsWith(".json")) return { label, required, kind: { type: "file", json: inner.endsWith(".json") } };
  if (inner.includes("|")) return { label, required, kind: { type: "enum", choices: expandChoices(inner) } };
  if (raw.startsWith("[")) return { label, required, kind: { type: "enum", choices: [inner] } };
  return { label, required, kind: { type: "text" } };
}

function collectFlags(text: string, into: Map<string, ValueKind | null>): string[] {
  const names: string[] = [];
  for (const m of text.matchAll(/(--[a-z][a-z0-9-]*)(?:\s+(<[^>]+>|[a-z0-9-]+(?:\|[a-z0-9-]+)+|\.\.\.))?/g)) {
    const name = m[1] ?? "";
    const placeholder = m[2];
    names.push(name);
    const known = VALUE_FLAGS.get(name);
    into.set(name, known ?? (placeholder ? inferPlaceholderKind(placeholder) : null));
  }
  return names;
}

export function parseUsage(name: string, usage: string): CommandSpec {
  if (!name.trim()) throw new Error("parseUsage requires a command name.");
  if (typeof usage !== "string") throw new Error(`Command '${name}' usage must be a string.`);
  const items = splitTopLevel(usage.replace(/^\s*vstack\s+\S+\s*/, ""));
  const flags = new Map<string, ValueKind | null>();
  const positionals: PositionalSpec[] = [];
  const requiredFlags: string[] = [];
  const exclusiveGroups: string[][] = [];
  for (let i = 0; i < items.length; i++) {
    const item = items[i] ?? "";
    if (item.startsWith("--")) {
      const next = items[i + 1];
      const hasValue = next !== undefined && (next.startsWith("<") || next === "..." || /^[a-z0-9-]+(\|[a-z0-9-]+)+$/.test(next));
      requiredFlags.push(...collectFlags(hasValue ? `${item} ${next}` : item, flags));
      if (hasValue) i += 1;
      continue;
    }
    if (item.startsWith("[")) {
      const inner = item.slice(1, -1).trim();
      if (inner.startsWith("--")) {
        const alts = inner.split(/\s\|\s/);
        const groupNames = alts.map((alt) => collectFlags(alt, flags)[0]).filter((n): n is string => Boolean(n));
        if (alts.length > 1) exclusiveGroups.push(groupNames);
        continue;
      }
      positionals.push(positionalFor(item, false));
      continue;
    }
    positionals.push(positionalFor(item, true));
  }
  return { name, usage, positionals, flags, requiredFlags, exclusiveGroups };
}
