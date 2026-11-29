import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const cliPath = path.join(repoRoot, "src", "cli.ts");
const GIT_ID = ["-c", "user.email=t@example.com", "-c", "user.name=t"];

export interface CliRun {
  readonly args: readonly string[];
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

export const STACK_TRACE = /^\s+at\s.+:\d+:\d+\)?$/m;

export function runVstack(args: readonly string[], cwd: string, env: NodeJS.ProcessEnv = {}): Promise<CliRun> {
  return new Promise((resolve) => {
    const child = spawn("bun", [cliPath, ...args], { cwd, env: { ...process.env, NO_COLOR: "1", ...env } });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => { stdout += d.toString("utf8"); });
    child.stderr.on("data", (d: Buffer) => { stderr += d.toString("utf8"); });
    child.stdin.end();
    child.on("close", (status) => resolve({ args, status, stdout, stderr }));
  });
}

export async function runAll(cases: readonly (readonly string[])[], cwd: string, width = 6, env: NodeJS.ProcessEnv = {}): Promise<CliRun[]> {
  const out: CliRun[] = Array.from({ length: cases.length }, (_, i) => ({ args: cases[i] ?? [], status: null, stdout: "", stderr: "" }));
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < cases.length) {
      const idx = next++;
      out[idx] = await runVstack(cases[idx] ?? [], cwd, env);
    }
  };
  await Promise.all(Array.from({ length: Math.min(width, cases.length) }, worker));
  return out;
}

function git(dir: string, args: readonly string[]): void {
  const res = spawnSync("git", [...GIT_ID, "-C", dir, ...args], { encoding: "utf8" });
  if (res.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${res.stderr}`);
}

export function makeFixtureRepo(opts: { withOrigin: boolean }): { dir: string; home: string; cleanup: () => void } {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "vstack-newcomer-")));
  const dir = path.join(base, "repo");
  const home = path.join(base, "home");
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.mkdirSync(home);
  fs.writeFileSync(path.join(dir, "package.json"), '{ "name": "newcomer-fixture", "version": "1.0.0", "type": "module" }\n');
  fs.writeFileSync(path.join(dir, "src", "math.ts"), "export function add(a: number, b: number): number {\n  // adds two numbers\n  return a + b;\n}\n");
  fs.writeFileSync(path.join(dir, "samples.json"), '{\r\n  "samples": [{ "n": 10, "timeMs": 1 }, { "n": 100, "timeMs": 10 }, { "n": 1000, "timeMs": 100 }]\r\n}\r\n');
  fs.writeFileSync(path.join(dir, "metrics.json"), '{ "metric": "p95_ms", "upperSpecLimit": 250, "values": [120, 130, 125, 128, 122] }\n');
  fs.writeFileSync(path.join(dir, "traces.json"), '{ "samples": [{ "fn": "add", "args": [1, 2], "result": 3 }] }\n');
  fs.writeFileSync(path.join(dir, "bad.json"), '{ "samples": [1, 2,] }\n');
  git(dir, ["init", "-q", "-b", "main"]);
  git(dir, ["add", "-A"]);
  git(dir, ["commit", "-q", "-m", "initial commit"]);
  if (opts.withOrigin) {
    const remote = path.join(base, "origin.git");
    git(base, ["init", "-q", "--bare", remote]);
    git(dir, ["remote", "add", "origin", remote]);
    git(dir, ["push", "-q", "origin", "main"]);
  }
  return { dir, home, cleanup: () => fs.rmSync(base, { recursive: true, force: true }) };
}
