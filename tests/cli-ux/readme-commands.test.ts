import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { getDefaultHostSync } from "@veristack/core";
import { CORE_COMMANDS } from "../../packages/core/src/cli/help.ts";
import { BOOL_FLAGS, parseUsage, VALUE_FLAGS } from "../../packages/core/src/cli/spec.ts";
import { makeFixtureRepo, repoRoot, runAll, STACK_TRACE } from "./harness.ts";

interface Snippet {
  readonly line: number;
  readonly argv: string[];
  readonly runnable: boolean;
}

const INVOCATION = /^(?:(?:npx|bunx|pnpm\s+exec)\s+)?(?:(?:node|bun)\s+bin\/vstack\.mjs|vstack|veristack)(?:\s+(.*))?$/;

function tokenize(cmdline: string): string[] {
  return [...cmdline.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? m[3] ?? "");
}

function toSnippet(text: string, line: number, runnable: boolean): Snippet | null {
  const m = INVOCATION.exec(text.replace(/\s+#.*$/, "").trim());
  return m ? { line, argv: tokenize(m[1] ?? "").map((t) => (t === "<command>" ? "scan" : t)), runnable } : null;
}

function extractReadmeSnippets(markdown: string): Snippet[] {
  const out: Snippet[] = [];
  let fenced = false;
  markdown.split(/\r?\n/).forEach((text, idx) => {
    if (text.startsWith("```")) { fenced = !fenced; return; }
    if (fenced) {
      const s = toSnippet(text, idx + 1, true);
      if (s) out.push(s);
      return;
    }
    for (const span of text.matchAll(/`([^`]+)`/g)) {
      const s = toSnippet(span[1] ?? "", idx + 1, false);
      if (s) out.push(s);
    }
  });
  return out;
}

const README = fs.readFileSync(path.join(repoRoot, "README.md"), "utf8");
const SNIPPETS = extractReadmeSnippets(README);
const DOCS = new Map<string, string>([
  ...CORE_COMMANDS.map((c) => [c.name, c.usage] as const),
  ...getDefaultHostSync().registries.commands().map((c) => [c.name, c.usage ?? `vstack ${c.name}`] as const),
]);

test("README extraction finds every documented vstack invocation, fenced and inline", () => {
  assert.ok(SNIPPETS.filter((s) => s.runnable).length >= 6, JSON.stringify(SNIPPETS));
  assert.ok(SNIPPETS.filter((s) => !s.runnable).length >= 15, JSON.stringify(SNIPPETS));
  assert.ok(SNIPPETS.some((s) => s.argv.join(" ") === "diff-cheats . --base origin/main --fail"));
  assert.ok(SNIPPETS.some((s) => s.argv.join(" ") === "scan ." && !s.runnable), "inline `node bin/vstack.mjs scan .` must be extracted");
});

test("README snippets only name real commands and flags that command accepts", () => {
  for (const s of SNIPPETS) {
    const [cmd, ...rest] = s.argv;
    if (cmd === undefined || cmd === "--help" || cmd === "-h" || cmd === "--version" || cmd === "-V") continue;
    if (cmd === "help") {
      assert.ok(rest.every((t) => DOCS.has(t)), `README.md:${s.line} asks for help on an unknown command: ${rest.join(" ")}`);
      continue;
    }
    const usage = DOCS.get(cmd);
    assert.ok(usage, `README.md:${s.line} names unknown command 'vstack ${cmd}'`);
    const spec = parseUsage(cmd, usage);
    for (const tok of rest.filter((t) => t.startsWith("-"))) {
      assert.ok(spec.flags.has(tok) || VALUE_FLAGS.has(tok) || BOOL_FLAGS.has(tok), `README.md:${s.line} uses flag ${tok} that 'vstack ${cmd}' does not accept`);
    }
  }
});

test("README fenced commands run on a fresh synthetic repo and inline ones show valid help", async () => {
  const fx = makeFixtureRepo({ withOrigin: true });
  try {
    const env = { HOME: fx.home, USERPROFILE: fx.home, XDG_CONFIG_HOME: path.join(fx.home, ".config"), CI: "" };
    const runnable = SNIPPETS.filter((s) => s.runnable).map((s) => s.argv);
    const helpOnly = [...new Set(SNIPPETS.filter((s) => !s.runnable).map((s) => s.argv.slice(0, s.argv[0] === "help" ? 2 : 1).join(" ") || "--help"))]
      .map((c) => c.split(" "))
      .map((argv) => (argv[0]?.startsWith("-") || argv[0] === "help" ? argv : [...argv, "--help"]));
    const ran = await runAll(runnable, fx.dir, 3, env);
    for (const r of ran) {
      const where = `README command 'vstack ${r.args.join(" ")}' -> ${r.status}\n${r.stdout.slice(0, 1500)}\n${r.stderr.slice(0, 1500)}`;
      assert.ok(r.status === 0 || r.status === 1, where);
      assert.doesNotMatch(r.stderr, /^Hint: /m, where);
      assert.doesNotMatch(r.stdout + r.stderr, STACK_TRACE, where);
      assert.doesNotMatch(r.stderr, /vstack error:/, where);
    }
    const helps = await runAll(helpOnly, fx.dir, 6, env);
    for (const r of helps) {
      assert.equal(r.status, 0, `README help 'vstack ${r.args.join(" ")}' -> ${r.status}\n${r.stderr}`);
      assert.ok(r.stdout.trim().length > 0);
    }
  } finally {
    fx.cleanup();
  }
});
