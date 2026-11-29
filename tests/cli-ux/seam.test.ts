import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { isUsageError, readJsonInput, UsageError } from "@veristack/plugin";
import { parseUsage } from "../../packages/core/src/cli/spec.ts";
import { didYouMean, suggestClosest } from "../../packages/core/src/cli/suggest.ts";
import { normalizeArgv, validateInvocation, type InvocationContext } from "../../packages/core/src/cli/validate.ts";

function withDir(fn: (dir: string) => void): void {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "vstack-seam-")));
  try {
    fs.mkdirSync(path.join(dir, "sub", "inner"), { recursive: true });
    fs.writeFileSync(path.join(dir, "sub", "inner", "a.ts"), "export const a = 1;\n");
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function ctx(cwd: string, cmd = "scan"): InvocationContext {
  return { cmd, cwd, requiresGit: false, example: `vstack ${cmd} .` };
}

function usageErrorOf(fn: () => unknown): UsageError {
  try {
    fn();
  } catch (err) {
    assert.ok(isUsageError(err), `expected UsageError, got ${String(err)}`);
    return err;
  }
  assert.fail("expected a UsageError");
}

const SCAN = parseUsage("scan", "vstack scan [dir] [--json | --md] [--strict] [--ratchet <file>] [--allow-missing-rungs]  (exits 1 on gaps)");
const CHECK_FILE = parseUsage("check-file", "vstack check-file <file> [--tier immediate|all] [--max-lines <n>] [--json] [--fail]");
const RUN_RUNG = parseUsage("run-rung", "vstack run-rung [R0..R8|all] [dir] [--json]");
const CANARY = parseUsage("canary", "vstack canary [dir] --test-cmd <cmd> [--min-kill-rate <0..1>] [--json]");

test("parseUsage: positionals, enum ranges, required flags, exclusive groups, and trailing notes", () => {
  assert.deepEqual(SCAN.positionals.map((p) => [p.label, p.required, p.kind.type]), [["[dir]", false, "dir"]]);
  assert.deepEqual(SCAN.exclusiveGroups, [["--json", "--md"]]);
  assert.equal(SCAN.flags.get("--strict"), null);
  assert.deepEqual(RUN_RUNG.positionals[0]?.kind, { type: "enum", choices: ["R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "all"] });
  assert.deepEqual(CANARY.requiredFlags, ["--test-cmd"]);
  assert.deepEqual(CHECK_FILE.flags.get("--tier"), { type: "enum", choices: ["immediate", "all"] });
  const mcdc = parseUsage("mcdc", 'vstack mcdc "<boolean expression>" [--json]');
  assert.deepEqual(mcdc.positionals.map((p) => [p.required, p.kind.type]), [[true, "text"]]);
});

test("suggest: typos of commands, flags, and enum values resolve to the closest candidate", () => {
  assert.equal(suggestClosest("scna", ["scan", "verify", "init"]), "scan");
  assert.equal(suggestClosest("--strcit", ["--strict", "--json"]), "--strict");
  assert.equal(suggestClosest("immedate", ["immediate", "all"]), "immediate");
  assert.equal(suggestClosest("diff", ["diff-cheats", "doctor"]), "diff-cheats");
  assert.equal(suggestClosest("zzzzzz", ["scan", "init"]), undefined);
  assert.equal(suggestClosest("-5", ["-h", "-V"]), undefined);
  assert.equal(didYouMean("lst", ["list"]), " Did you mean 'list'?");
});

test("normalizeArgv: CRLF line endings, cmd.exe/PowerShell literal quotes, and --flag=value split at one seam", () => {
  assert.deepEqual(normalizeArgv(["scan\r", ".\r\n", "--strict\r"]), ["scan", ".", "--strict"]);
  assert.deepEqual(normalizeArgv(["mcdc", "'a || b'"]), ["mcdc", "a || b"]);
  assert.deepEqual(normalizeArgv(["diff-cheats", "--base='origin/main'"]), ["diff-cheats", "--base", "origin/main"]);
  assert.deepEqual(normalizeArgv(["diff-cheats", '--base="HEAD~1"']), ["diff-cheats", "--base", "HEAD~1"]);
  assert.deepEqual(normalizeArgv(["canary", "--", "'kept'"]), ["canary", "--", "'kept'"]);
  const boolErr = usageErrorOf(() => normalizeArgv(["scan", "--json=1"]));
  assert.match(boolErr.message, /--json does not take a value/);
  assert.match(boolErr.hint ?? "", /pass just --json/);
});

test("validateInvocation: missing, malformed, and out-of-range flag values are rejected with a concrete hint", () => withDir((dir) => {
  const missing = usageErrorOf(() => validateInvocation(SCAN, ["--ratchet"], ctx(dir)));
  assert.match(missing.message, /--ratchet needs a value/);
  const swallowed = usageErrorOf(() => validateInvocation(SCAN, ["--ratchet", "--strict"], ctx(dir)));
  assert.match(swallowed.message, /got the flag '--strict' instead/);
  const tier = usageErrorOf(() => validateInvocation(CHECK_FILE, ["sub/inner/a.ts", "--tier", "immedate"], ctx(dir, "check-file")));
  assert.match(tier.hint ?? "", /Did you mean 'immediate'/);
  const lines = usageErrorOf(() => validateInvocation(CHECK_FILE, ["sub/inner/a.ts", "--max-lines", "-5"], ctx(dir, "check-file")));
  assert.match(lines.message, /positive whole number/);
  const rate = usageErrorOf(() => validateInvocation(CANARY, ["--test-cmd", "bun test", "--min-kill-rate", "1.5"], ctx(dir, "canary")));
  assert.match(rate.message, /between 0 and 1/);
  const required = usageErrorOf(() => validateInvocation(CANARY, ["."], ctx(dir, "canary")));
  assert.match(required.message, /requires --test-cmd/);
  const unknown = usageErrorOf(() => validateInvocation(SCAN, ["--strcit"], ctx(dir)));
  assert.match(unknown.message, /Unknown flag: --strcit\. Did you mean '--strict'\?/);
  const both = usageErrorOf(() => validateInvocation(SCAN, ["--json", "--md"], ctx(dir)));
  assert.match(both.message, /--json and --md cannot be combined/);
}));

test("validateInvocation: paths are checked before scanning (missing, file-vs-dir, extra args, Windows drive)", () => withDir((dir) => {
  const missing = usageErrorOf(() => validateInvocation(SCAN, ["sub/innr"], ctx(dir)));
  assert.match(missing.message, /Directory not found: sub\/innr/);
  assert.match(missing.hint ?? "", /Did you mean 'sub\/inner'/);
  const fileAsDir = usageErrorOf(() => validateInvocation(SCAN, ["sub/inner/a.ts"], ctx(dir)));
  assert.match(fileAsDir.hint ?? "", /vstack check-file sub\/inner\/a\.ts/);
  const dirAsFile = usageErrorOf(() => validateInvocation(CHECK_FILE, ["sub"], ctx(dir, "check-file")));
  assert.match(dirAsFile.message, /Expected a file, but 'sub' is a directory/);
  const extra = usageErrorOf(() => validateInvocation(SCAN, [".", "extra"], ctx(dir)));
  assert.match(extra.message, /Unexpected extra argument: 'extra'/);
  const required = usageErrorOf(() => validateInvocation(CHECK_FILE, [], ctx(dir, "check-file")));
  assert.match(required.message, /requires <file>/);
  if (path.sep === "/") {
    const drive = usageErrorOf(() => validateInvocation(SCAN, ["C:\\repo"], ctx(dir)));
    assert.match(drive.hint ?? "", /Windows drive path/);
  }
}));

test("validateInvocation: Windows backslash paths resolve to the same directory on every platform", () => withDir((dir) => {
  const out = validateInvocation(SCAN, ["sub\\inner", "--strict"], ctx(dir));
  assert.ok(fs.statSync(path.resolve(dir, out[0] ?? "")).isDirectory(), `resolved ${out[0]}`);
  const file = validateInvocation(CHECK_FILE, [".\\sub\\inner\\a.ts"], ctx(dir, "check-file"));
  assert.ok(fs.statSync(path.resolve(dir, file[0] ?? "")).isFile());
}));

test("validateInvocation: enum positionals reject typos with a suggestion, and valid argv passes through untouched", () => withDir((dir) => {
  const rung = usageErrorOf(() => validateInvocation(RUN_RUNG, ["r2"], ctx(dir, "run-rung")));
  assert.match(rung.message, /Invalid argument 'r2'.*Did you mean 'R2'/);
  assert.deepEqual(validateInvocation(RUN_RUNG, ["R2", ".", "--json"], ctx(dir, "run-rung")), ["R2", ".", "--json"]);
  assert.deepEqual(validateInvocation(SCAN, ["--json"], ctx(dir)), ["--json"]);
}));

test("validateInvocation: git preconditions name the missing repo, commit, or ref with the command that fixes it", () => withDir((dir) => {
  const gitCtx: InvocationContext = { cmd: "diff-cheats", cwd: dir, requiresGit: true, example: "vstack diff-cheats ." };
  const spec = parseUsage("diff-cheats", "vstack diff-cheats [dir] [--base <ref>] [--json] [--fail]");
  const noRepo = usageErrorOf(() => validateInvocation(spec, ["."], gitCtx));
  assert.match(noRepo.message, /not inside one/);
  assert.match(noRepo.hint ?? "", /git init/);
  assert.equal(spawnSync("git", ["init", "-q", dir]).status, 0);
  const noCommit = usageErrorOf(() => validateInvocation(spec, ["."], gitCtx));
  assert.match(noCommit.hint ?? "", /git add -A && git commit/);
  const badRef = usageErrorOf(() => validateInvocation(spec, [".", "--base", "origin/mian"], gitCtx));
  assert.match(badRef.message, /Unknown git ref for --base: 'origin\/mian'/);
  assert.match(badRef.hint ?? "", /git fetch origin mian/);
}));

test("readJsonInput: CRLF, UTF-8 BOM and UTF-16LE (PowerShell 5 '>' redirection) all parse; bad JSON names file and line", () => withDir((dir) => {
  const crlf = path.join(dir, "crlf.json");
  fs.writeFileSync(crlf, '{\r\n  "samples": [1, 2]\r\n}\r\n');
  assert.deepEqual(readJsonInput(crlf), { samples: [1, 2] });
  const bom = path.join(dir, "bom.json");
  fs.writeFileSync(bom, `\uFEFF{"a":1}`);
  assert.deepEqual(readJsonInput(bom), { a: 1 });
  const utf16 = path.join(dir, "utf16.json");
  fs.writeFileSync(utf16, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('{"b":2}\r\n', "utf16le")]));
  assert.deepEqual(readJsonInput(utf16), { b: 2 });
  const bad = path.join(dir, "bad.json");
  fs.writeFileSync(bad, '{\n  "a": 1,\n}\n');
  const err = usageErrorOf(() => readJsonInput(bad, "Samples file"));
  assert.match(err.message, /Invalid JSON in .*bad\.json/);
  assert.match(err.hint ?? "", /trailing commas/);
  assert.match(usageErrorOf(() => readJsonInput(path.join(dir, "nope.json"), "Samples file")).message, /Samples file not found/);
}));
