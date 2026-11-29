import assert from "node:assert/strict";
import { test } from "node:test";
import { getDefaultHostSync } from "@veristack/core";
import { isUsageError } from "@veristack/plugin";
import { CORE_COMMANDS, type CommandDoc } from "../../packages/core/src/cli/help.ts";
import { BOOL_FLAGS, parseUsage, VALUE_FLAGS } from "../../packages/core/src/cli/spec.ts";
import { validateInvocation } from "../../packages/core/src/cli/validate.ts";
import { makeFixtureRepo, runAll, STACK_TRACE, type CliRun } from "./harness.ts";

const SEED = 0x5eed_c11;
const IN_PROCESS_CASES = 900;
const SPAWNED_CASES = 30;

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const DOCS: CommandDoc[] = [
  ...CORE_COMMANDS,
  ...getDefaultHostSync().registries.commands().map((c) => ({
    name: c.name,
    usage: c.usage ?? `vstack ${c.name}`,
    examples: c.examples ?? [],
    requiresGit: c.requiresGit === true,
    core: false,
  })),
];

const PATHS = [".", "src", "src/math.ts", "missing-dir", "src\\math.ts", ".\\src", "C:\\repo", "'src'", "samples.json", "bad.json", "src/math.ts\r", "..", "", "a b", "metrics.json"];
const VALUES = ["", "abc", "-5", "0", "1.5", "0.5", "10", "immediate", "all", "claude,bogus", "claude", "HEAD", "origin/nope", "fp", "x=y", "'HEAD'"];
const ALL_FLAGS = [...VALUE_FLAGS.keys(), ...BOOL_FLAGS].filter((f) => f !== "--help" && f !== "-h");

function mutate(rand: () => number, word: string): string {
  if (word.length < 2) return `${word}x`;
  const i = Math.floor(rand() * word.length);
  const ops = [
    () => word.slice(0, i) + word.slice(i + 1),
    () => word.slice(0, i) + (word[i + 1] ?? "") + (word[i] ?? "") + word.slice(i + 2),
    () => `${word.slice(0, i)}z${word.slice(i)}`,
    () => word.toUpperCase(),
  ];
  return (ops[Math.floor(rand() * ops.length)] ?? ops[0])?.() ?? word;
}

function pick<T>(rand: () => number, xs: readonly T[]): T {
  const v = xs[Math.floor(rand() * xs.length)];
  if (v === undefined) throw new Error("pick from empty pool");
  return v;
}

function genArgs(rand: () => number, doc: CommandDoc): string[] {
  const spec = parseUsage(doc.name, doc.usage);
  const own = [...spec.flags.keys()];
  const out: string[] = [];
  const n = Math.floor(rand() * 5);
  for (let k = 0; k < n; k++) {
    const r = rand();
    if (r < 0.3) out.push(pick(rand, PATHS));
    else if (r < 0.55 && own.length > 0) {
      const f = pick(rand, own);
      out.push(f);
      if (spec.flags.get(f) && rand() < 0.8) out.push(pick(rand, VALUES));
    } else if (r < 0.7) out.push(pick(rand, ALL_FLAGS));
    else if (r < 0.8) out.push(mutate(rand, pick(rand, own.length > 0 ? own : ALL_FLAGS)));
    else if (r < 0.9) out.push(`${pick(rand, ALL_FLAGS)}=${pick(rand, VALUES)}`);
    else out.push(pick(rand, VALUES));
  }
  return out;
}

test(`fuzz: ${IN_PROCESS_CASES} seeded subcommand x flag x path cases through the validation seam never crash`, () => {
  const fx = makeFixtureRepo({ withOrigin: false });
  try {
    const rand = mulberry32(SEED);
    let rejected = 0;
    for (let i = 0; i < IN_PROCESS_CASES; i++) {
      const doc = pick(rand, DOCS);
      const argv = genArgs(rand, doc);
      const ctx = { cmd: doc.name, cwd: fx.dir, requiresGit: doc.requiresGit, example: doc.examples[0] ?? `vstack ${doc.name}` };
      try {
        const out = validateInvocation(parseUsage(doc.name, doc.usage), argv, ctx);
        assert.ok(Array.isArray(out));
      } catch (err) {
        const where = `case #${i}: vstack ${doc.name} ${JSON.stringify(argv)} -> ${String(err)}`;
        assert.ok(isUsageError(err), where);
        assert.ok(err.message.length > 0, where);
        assert.ok((err.hint ?? "").trim().length > 0, `rejection without an actionable hint: ${where}`);
        rejected += 1;
      }
    }
    assert.ok(rejected > IN_PROCESS_CASES / 4 && rejected < IN_PROCESS_CASES, `fuzzer should exercise both paths (rejected ${rejected})`);
  } finally {
    fx.cleanup();
  }
});

test(`fuzz: ${SPAWNED_CASES} seeded end-to-end invocations exit 0|1|2 with no stack traces and a Hint on every rejection`, async () => {
  const fx = makeFixtureRepo({ withOrigin: false });
  try {
    const rand = mulberry32(SEED ^ 0xabcdef);
    const names = DOCS.map((d) => d.name);
    const cases: string[][] = [];
    while (cases.length < SPAWNED_CASES) {
      const r = rand();
      if (r < 0.25) {
        const typo = mutate(rand, pick(rand, names));
        if (!names.includes(typo)) cases.push([typo, ...genArgs(rand, pick(rand, DOCS))]);
        continue;
      }
      const doc = pick(rand, DOCS);
      const argv = genArgs(rand, doc);
      const ctx = { cmd: doc.name, cwd: fx.dir, requiresGit: doc.requiresGit, example: doc.name };
      try {
        validateInvocation(parseUsage(doc.name, doc.usage), argv, ctx);
        if (r < 0.35) cases.push([doc.name, ...argv, "--help"]);
      } catch {
        cases.push([doc.name, ...argv]);
      }
    }
    const runs = await runAll(cases, fx.dir, 6, { HOME: fx.home, USERPROFILE: fx.home });
    const known = new Set(names);
    for (const run of runs as CliRun[]) {
      const where = `vstack ${JSON.stringify(run.args)} -> ${run.status}\n${run.stdout.slice(0, 800)}\n${run.stderr.slice(0, 800)}`;
      assert.ok(run.status === 0 || run.status === 1 || run.status === 2, where);
      assert.doesNotMatch(run.stdout + run.stderr, STACK_TRACE, where);
      assert.doesNotMatch(run.stderr, /vstack error:/, where);
      if (run.status === 2) assert.match(run.stderr, /^Hint: \S/m, where);
      if (!known.has(run.args[0] ?? "")) assert.equal(run.status, 2, where);
    }
  } finally {
    fx.cleanup();
  }
});
