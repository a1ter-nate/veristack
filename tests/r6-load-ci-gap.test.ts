import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { scanRepo } from "@veristack/core";

const NOT_RUN = /no CI workflow runs them/;
const NO_SUITE = /Add comparable perf\/Big-O\/load benchmark/;

function r6Gaps(files: Record<string, string>): string[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vstack-r6-"));
  try {
    for (const [rel, body] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), body);
    }
    const rung = scanRepo(dir).rungs.find((r) => r.rung === "R6");
    return (rung?.gaps ?? []).map(String);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const base = {
  "package.json": JSON.stringify({ name: "svc", scripts: { test: "bun test" } }),
  "src/index.ts": "export function add(a: number, b: number): number { return a + b; }\n",
  "tests/index.test.ts": "import { test, expect } from \"bun:test\";\nimport { add } from \"../src/index\";\ntest(\"add\", () => { expect(add(1, 2)).toBe(3); });\n",
};
const loadSuite = { "tests/load/smoke.ts": "import http from \"k6/http\";\nexport default function () { http.get(\"http://127.0.0.1:8080/health\"); }\n" };
const ciWithout = { ".github/workflows/ci.yml": "on: [pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: bun test\n" };
const ciWith = { ".github/workflows/ci.yml": "on: [pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: bun test\n      - run: k6 run tests/load/smoke.ts\n" };

test("R6 names the real fix when load suites exist but no CI workflow runs them", () => {
  const gaps = r6Gaps({ ...base, ...loadSuite, ...ciWithout });
  assert.ok(gaps.some((g) => NOT_RUN.test(g)), JSON.stringify(gaps));
  assert.equal(gaps.some((g) => NO_SUITE.test(g)), false);
});

test("R6 keeps the no-load-suite gap when there is no suite, and drops the CI gap when CI runs the suite", () => {
  const none = r6Gaps({ ...base, ...ciWithout });
  assert.ok(none.some((g) => NO_SUITE.test(g)), JSON.stringify(none));
  assert.equal(none.some((g) => NOT_RUN.test(g)), false);
  const ran = r6Gaps({ ...base, ...loadSuite, ...ciWith });
  assert.equal(ran.some((g) => NOT_RUN.test(g) || NO_SUITE.test(g)), false, JSON.stringify(ran));
});
