import assert from "node:assert/strict";
import { test } from "node:test";
import { getDefaultHostSync } from "@veristack/core";
import { CORE_COMMANDS } from "../../packages/core/src/cli/help.ts";
import { makeFixtureRepo, runAll, STACK_TRACE, type CliRun } from "./harness.ts";

const COMMAND_NAMES = [...CORE_COMMANDS.map((c) => c.name), ...getDefaultHostSync().registries.commands().map((c) => c.name)];

function show(r: CliRun): string {
  return `vstack ${r.args.join(" ")} -> ${r.status}\n${r.stdout}\n${r.stderr}`;
}

function assertUsageError(r: CliRun, message: RegExp, hint?: RegExp): void {
  assert.equal(r.status, 2, show(r));
  assert.match(r.stderr, message, show(r));
  assert.match(r.stderr, /^Hint: \S/m, show(r));
  if (hint) assert.match(r.stderr, hint, show(r));
  assert.doesNotMatch(r.stderr, STACK_TRACE, show(r));
  assert.doesNotMatch(r.stderr, /False positive or tool bug\? Run: vstack report --kind crash/, show(r));
}

test("help: vstack, --help, -h, help, help <cmd>, and <cmd> --help|-h all exit 0 with copy-pasteable examples", async () => {
  const fx = makeFixtureRepo({ withOrigin: false });
  try {
    const top = await runAll([[], ["--help"], ["-h"], ["help"]], fx.dir);
    for (const r of top) {
      assert.equal(r.status, 0, show(r));
      assert.match(r.stdout, /^Examples:\n {2}vstack scan \./m, show(r));
      assert.match(r.stdout, /Exit codes: 0 = pass \| 1 = .* \| 2 = usage error/, show(r));
    }
    const perCommand = await runAll(COMMAND_NAMES.flatMap((name) => [[name, "--help"], [name, "-h"], ["help", name]]), fx.dir, 8);
    for (const r of perCommand) {
      const name = r.args[0] === "help" ? r.args[1] : r.args[0];
      assert.equal(r.status, 0, show(r));
      assert.match(r.stdout, new RegExp(`^Usage: vstack ${name}\\b`, "m"), show(r));
      assert.match(r.stdout, new RegExp(`^Examples:\\n {2}vstack ${name}\\b`, "m"), show(r));
      assert.equal(r.stderr, "", show(r));
    }
  } finally {
    fx.cleanup();
  }
});

test("typos: unknown commands, flags, help topics, and enum values say 'Did you mean' and exit 2", async () => {
  const fx = makeFixtureRepo({ withOrigin: false });
  try {
    const [cmd, flag, topic, version, rung, sub, tier] = await runAll(
      [["scna", "."], ["scan", ".", "--strcit"], ["help", "no-coments"], ["--verison"], ["run-rung", "r2"], ["plugins", "lst"], ["check-file", "src/math.ts", "--tier", "immedate"]],
      fx.dir,
    );
    assertUsageError(cmd as CliRun, /Unknown command 'scna'\. Did you mean 'scan'\?/);
    assertUsageError(flag as CliRun, /Unknown flag: --strcit\. Did you mean '--strict'\?/);
    assertUsageError(topic as CliRun, /Did you mean 'no-comments'\?/);
    assertUsageError(version as CliRun, /Did you mean '--version'\?/);
    assertUsageError(rung as CliRun, /Did you mean 'R2'\?/);
    assertUsageError(sub as CliRun, /Did you mean 'list'\?/);
    assertUsageError(tier as CliRun, /Invalid value for --tier/, /Did you mean 'immediate'/);
  } finally {
    fx.cleanup();
  }
});

test("flags and paths are validated before any scan runs, instead of silently scanning nothing", async () => {
  const fx = makeFixtureRepo({ withOrigin: false });
  try {
    const runs = await runAll(
      [
        ["scan", "does-not-exist"], ["no-comments", "does-not-exist"], ["state-machines", "does-not-exist"], ["scan", "src/math.ts"],
        ["scan", ".", "--ratchet"], ["scan", ".", "--json=1"], ["scan", ".", "--json", "--md"], ["review-brief", ".", "--max-lines", "-5"],
        ["big-o", "samples.json", "--max-time-exp"], ["check-file", "src/math.ts", "--max-lines", "abc"], ["scan", ".", "--config", "missing.json"],
        ["scan", ".", "extra-arg"], ["scan", ".", "--disable-plugin", "--json"],
      ],
      fx.dir,
    );
    const expected: RegExp[] = [
      /Directory not found: does-not-exist/, /Directory not found/, /Directory not found/, /Expected a directory, but 'src\/math\.ts' is a file/,
      /--ratchet needs a value/, /--json does not take a value/, /--json and --md cannot be combined/, /positive whole number/,
      /--max-time-exp needs a value/, /Invalid value for --max-lines: 'abc'/, /File for --config not found/,
      /Unexpected extra argument: 'extra-arg'/, /--disable-plugin needs a value \(got the flag '--json' instead\)/,
    ];
    runs.forEach((r, i) => assertUsageError(r, expected[i] ?? /./));
  } finally {
    fx.cleanup();
  }
});

test("missing inputs and bad files are usage errors with an example, never 'tool bug' crashes", async () => {
  const fx = makeFixtureRepo({ withOrigin: false });
  try {
    const runs = await runAll(
      [["big-o"], ["big-o", "nofile.json"], ["big-o", "bad.json"], ["spc", "samples.json"], ["mcdc"], ["mcdc", "a ||"], ["check-file"], ["canary", "."], ["crap", "."], ["hook"], ["circuit"]],
      fx.dir,
    );
    const expected: RegExp[] = [
      /requires <samples\.json>/, /File not found: nofile\.json/, /Invalid JSON in .*bad\.json/, /not an SPC metrics document/, /requires <boolean expression>/,
      /Cannot parse boolean expression/, /requires <file>/, /requires --test-cmd/, /requires --coverage/, /requires <post-edit\|pre-edit\|stop>/, /requires <list\|run>/,
    ];
    runs.forEach((r, i) => assertUsageError(r, expected[i] ?? /./, /vstack /));
  } finally {
    fx.cleanup();
  }
});

test("uninitialised repos and git preconditions point at the next command to run", async () => {
  const fx = makeFixtureRepo({ withOrigin: false });
  try {
    const [rung, verify, ref, plugin, disable] = await runAll(
      [["run-rung", "R2"], ["verify", "."], ["diff-cheats", ".", "--base", "origin/main"], ["--plugin", "./no-such-plugin.ts", "scan", "."], ["--disable-plugin", "veristack.plugin.no-coments", "scan", "."]],
      fx.dir,
    );
    assertUsageError(rung as CliRun, /Missing \.verification\/rungs\.json manifest/, /vstack init \./);
    assert.ok(verify?.status === 1 || verify?.status === 2, show(verify as CliRun));
    assert.doesNotMatch(verify?.stderr ?? "", STACK_TRACE);
    assertUsageError(ref as CliRun, /Unknown git ref for --base: 'origin\/main'/, /git fetch origin main/);
    assertUsageError(plugin as CliRun, /Could not load plugin '\.\/no-such-plugin\.ts'/);
    assertUsageError(disable as CliRun, /Unknown plugin id for --disable-plugin/, /vstack plugins/);
  } finally {
    fx.cleanup();
  }
});

test("Windows invocations: backslash paths, CRLF-terminated args, and literal quotes run like their POSIX forms", async () => {
  const fx = makeFixtureRepo({ withOrigin: false });
  try {
    const [backslash, crlf, quoted, eqQuoted, posix] = await runAll(
      [["check-file", ".\\src\\math.ts", "--json"], ["check-file", "src/math.ts\r", "--json\r"], ["mcdc", "'a || b'", "--json"], ["review-brief", ".", "--base='HEAD'", "--json"], ["check-file", "src/math.ts", "--json"]],
      fx.dir,
    );
    for (const r of [backslash, crlf, posix] as CliRun[]) {
      assert.equal(r.status, 0, show(r));
      assert.match(JSON.parse(r.stdout).file ?? r.stdout, /src\/math\.ts|math\.ts/, show(r));
    }
    assert.equal(quoted?.status, 0, show(quoted as CliRun));
    assert.equal(JSON.parse(quoted?.stdout ?? "{}").expression, "a || b");
    assert.equal(eqQuoted?.status, 0, show(eqQuoted as CliRun));
  } finally {
    fx.cleanup();
  }
});
