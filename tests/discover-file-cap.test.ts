import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { discoverRepo, scanRepo } from "@veristack/core";
import type { RungStatus, ScanReport } from "@veristack/plugin";

const OVER_CAP = 12_100;
const MSW_GAP = "Set MSW onUnhandledRequest: 'error'";
const MIGRATION_GAP = "Verify DB migrations against seeded old-schema rows";
const CODEOWNERS_GAP = "Lock workflow, .verification/, and CODEOWNERS surfaces in CODEOWNERS";

interface FixtureShape {
  readonly fillerDir: string | null;
  readonly fillerCount: number;
  readonly codeowners: boolean;
  readonly strictMsw: boolean;
  readonly migrationTest: boolean;
}

function writeFile(root: string, rel: string, content: string): void {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content);
}

function writeFiller(root: string, dir: string | null, count: number): void {
  const perDir = 100;
  for (let i = 0; i < count; i++) {
    const bucket = dir === null ? "" : path.join(dir, `chunk-${String(Math.floor(i / perDir)).padStart(4, "0")}`);
    const abs = path.join(root, bucket);
    if (i % perDir === 0) fs.mkdirSync(abs, { recursive: true });
    fs.writeFileSync(path.join(abs, `blob-${String(i).padStart(5, "0")}.dat`), "x");
  }
}

function buildRepo(root: string, shape: FixtureShape): void {
  writeFile(root, "package.json", JSON.stringify({
    name: "widget-shop", type: "module",
    dependencies: { react: "18.3.1", express: "4.19.2", pg: "8.11.0" },
    devDependencies: { msw: "2.3.0", "@testing-library/react": "16.0.0" },
  }));
  writeFile(root, ".verification/rungs.json", JSON.stringify({ schemaVersion: 1, archetype: "fullstack", rungs: { R2: { command: "bun test", required: true } } }));
  writeFile(root, ".github/workflows/ci.yml", "name: ci\non: [pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: bun test\n");
  if (shape.codeowners) writeFile(root, ".github/CODEOWNERS", "* @widget-shop/maintainers\n");
  writeFile(root, "src/server.ts", "import express from \"express\";\nexport const app = express();\n");
  writeFile(root, "src/view.tsx", "export function View(): string { return \"ok\"; }\n");
  const listen = shape.strictMsw ? "server.listen({ onUnhandledRequest: \"error\" });" : "server.listen();";
  writeFile(root, "web/src/network.test.ts", `import { setupServer } from "msw/node";\nimport { test, expect } from "bun:test";\nconst server = setupServer();\n${listen}\ntest("boots", () => { expect(1).toBe(1); });\n`);
  if (shape.migrationTest) writeFile(root, "web/src/migration-harness.test.ts", "import { test, expect } from \"bun:test\";\ntest(\"migrates seeded rows\", () => { expect([1].length).toBe(1); });\n");
  if (shape.fillerCount > 0) writeFiller(root, shape.fillerDir, shape.fillerCount);
}

function withRepo(shape: FixtureShape, fn: (root: string) => void): void {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vstack-filecap-"));
  try {
    buildRepo(root, shape);
    fn(root);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function rung(report: ScanReport, id: RungStatus["rung"]): RungStatus {
  const found = report.rungs.find((r) => r.rung === id);
  assert.ok(found, `rung ${id} missing from report`);
  return found;
}

function hasUnmarkedGap(status: RungStatus, prefix: string): boolean {
  return status.gaps.some((g) => g.startsWith(prefix));
}

function hasNotSearchedNote(status: RungStatus, needle: string): boolean {
  return status.gaps.some((g) => g.includes(needle) && /not-searched/i.test(g) && /file-cap/i.test(g));
}

const OVER_CAP_FULL: FixtureShape = { fillerDir: "aa-filler", fillerCount: OVER_CAP, codeowners: true, strictMsw: true, migrationTest: true };

test("file cap: signals under directories past the cap are not reported as R0/R3/R4 gaps", () => {
  withRepo(OVER_CAP_FULL, (root) => {
    const report = scanRepo(root);
    const r0 = rung(report, "R0");
    const r3 = rung(report, "R3");
    const r4 = rung(report, "R4");
    assert.equal(hasUnmarkedGap(r0, CODEOWNERS_GAP), false, `R0 gaps: ${JSON.stringify(r0.gaps)}`);
    assert.equal(hasUnmarkedGap(r3, MSW_GAP), false, `R3 gaps: ${JSON.stringify(r3.gaps)}`);
    assert.equal(hasUnmarkedGap(r4, MIGRATION_GAP), false, `R4 gaps: ${JSON.stringify(r4.gaps)}`);
    assert.equal(hasNotSearchedNote(r3, MSW_GAP), true, `R3 gaps: ${JSON.stringify(r3.gaps)}`);
    assert.equal(hasNotSearchedNote(r4, MIGRATION_GAP), true, `R4 gaps: ${JSON.stringify(r4.gaps)}`);
    assert.equal(r4.checks.some((c) => c.id === "r4-migrations"), false, `R4 checks: ${JSON.stringify(r4.checks.map((c) => c.id))}`);
  });
});

test("file cap: skipped roots are listed in scopeExclusions with a file-cap detail", () => {
  withRepo(OVER_CAP_FULL, (root) => {
    const repo = discoverRepo(root);
    const capped = repo.scopeExclusions.filter((e) => e.reason === "truncated" && /file-cap/i.test(e.detail ?? ""));
    const paths = capped.map((e) => e.path);
    assert.ok(paths.includes("web"), `scopeExclusions: ${JSON.stringify(repo.scopeExclusions)}`);
    assert.ok(paths.includes("src"), `scopeExclusions: ${JSON.stringify(repo.scopeExclusions)}`);
    assert.equal(paths.some((p) => p.startsWith(".github") || p.startsWith(".verification")), false);
    assert.ok(repo.allRelPaths.includes(".github/CODEOWNERS"));
    assert.ok(repo.allRelPaths.includes(".verification/rungs.json"));
  });
});

test("file cap: root config and CI directories are walked even when the root alone exceeds the cap", () => {
  withRepo({ ...OVER_CAP_FULL, fillerDir: null }, (root) => {
    const repo = discoverRepo(root);
    assert.ok(repo.allRelPaths.includes(".github/CODEOWNERS"), "CODEOWNERS under .github must be walked despite the cap");
    assert.ok(repo.allRelPaths.includes(".github/workflows/ci.yml"));
    assert.ok(repo.allRelPaths.includes(".verification/rungs.json"));
    const r0 = rung(scanRepo(root), "R0");
    assert.equal(r0.gaps.some((g) => g.includes("CODEOWNERS")), false, `R0 gaps: ${JSON.stringify(r0.gaps)}`);
  });
});

test("file cap true positive: an over-cap repo whose fully walked .github lacks CODEOWNERS still reports the R0 gap", () => {
  withRepo({ ...OVER_CAP_FULL, codeowners: false }, (root) => {
    const r0 = rung(scanRepo(root), "R0");
    assert.equal(hasUnmarkedGap(r0, CODEOWNERS_GAP), true, `R0 gaps: ${JSON.stringify(r0.gaps)}`);
  });
});

test("file cap true positive: an under-cap repo lacking CODEOWNERS, strict MSW and a migration test reports all three gaps", () => {
  withRepo({ fillerDir: "aa-filler", fillerCount: 50, codeowners: false, strictMsw: false, migrationTest: false }, (root) => {
    const report = scanRepo(root);
    assert.equal(report.scopeExclusions.some((e) => e.reason === "truncated"), false);
    const r0 = rung(report, "R0");
    const r3 = rung(report, "R3");
    const r4 = rung(report, "R4");
    assert.equal(hasUnmarkedGap(r0, CODEOWNERS_GAP), true, `R0 gaps: ${JSON.stringify(r0.gaps)}`);
    assert.equal(hasUnmarkedGap(r3, MSW_GAP), true, `R3 gaps: ${JSON.stringify(r3.gaps)}`);
    assert.equal(hasUnmarkedGap(r4, MIGRATION_GAP), true, `R4 gaps: ${JSON.stringify(r4.gaps)}`);
    assert.equal([...r0.gaps, ...r3.gaps, ...r4.gaps].some((g) => /not-searched/i.test(g)), false);
  });
});

test("file cap: a root priority directory larger than the cap still stops at the hard ceiling", () => {
  withRepo({ fillerDir: "ci", fillerCount: 14_100, codeowners: true, strictMsw: true, migrationTest: true }, (root) => {
    const repo = discoverRepo(root);
    assert.ok(repo.allRelPaths.length <= 14_000 + 100, `walked ${repo.allRelPaths.length} paths`);
    assert.ok(
      repo.scopeExclusions.some((e) => e.reason === "truncated" && /hard ceiling/i.test(e.detail ?? "")),
      `scopeExclusions: ${JSON.stringify(repo.scopeExclusions.slice(0, 5))}`,
    );
    assert.ok(repo.allRelPaths.includes(".github/workflows/ci.yml"));
  });
});
