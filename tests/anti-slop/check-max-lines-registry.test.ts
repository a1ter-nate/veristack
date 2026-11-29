import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../scripts/check-max-lines.mjs");
const GIT_ID = ["-c", "user.email=t@example.com", "-c", "user.name=t"];

function runCap(files: Record<string, string>): { status: number | null; out: string } {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "vstack-maxlines-")));
  try {
    for (const [rel, body] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), body);
    }
    spawnSync("git", ["-C", dir, "init", "-q"]);
    spawnSync("git", ["-C", dir, ...GIT_ID, "add", "."]);
    const res = spawnSync("node", [SCRIPT, "--dir", dir], { encoding: "utf8" });
    return { status: res.status, out: `${res.stdout}${res.stderr}` };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const big = Array.from({ length: 600 }, (_, i) => `line ${i}`).join("\n");

test("check-max-lines skips the generated featlock registry", () => {
  const res = runCap({ "features/registry.sql": big, "src/ok.ts": "export {};\n" });
  assert.equal(res.status, 0, res.out);
});

test("check-max-lines still fails hand-written files over the cap", () => {
  const res = runCap({ "features/registry.sql": big, "src/big.ts": big, "features/notes.sql": big });
  assert.equal(res.status, 1, res.out);
  assert.match(res.out, /src\/big\.ts/);
  assert.match(res.out, /features\/notes\.sql/);
  assert.doesNotMatch(res.out, /registry\.sql/);
});
