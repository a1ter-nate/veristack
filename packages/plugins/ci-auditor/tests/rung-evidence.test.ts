import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { scanRepo } from "@veristack/core";

type Rung = ReturnType<typeof scanRepo>["rungs"][number];

const STRICT_GAP = "Enable strict compiler mode for every host language (strict: true / Nullable enable / mypy)";
const MSW_GAP = "Set MSW onUnhandledRequest: 'error' (strict-msw)";
const MIGRATION_GAP = "Verify DB migrations against seeded old-schema rows";

function scanRung(files: Record<string, string>, rung: string): Rung {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vstack-rung-evidence-"));
  try {
    for (const [rel, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), content);
    }
    const found = scanRepo(dir).rungs.find((r) => r.rung === rung);
    assert.ok(found, `rung ${rung} missing`);
    return found;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function checkPassed(rung: Rung, id: string): boolean | undefined {
  return rung.checks.find((c) => c.id === id)?.passed;
}

const STRICT_TSCONFIG = JSON.stringify({ compilerOptions: { strict: true, noEmit: true } });
const ARCH_TSCONFIG = JSON.stringify({ compilerOptions: { noResolve: true, noEmit: true, strict: false }, include: ["src"] });
const TS_SRC = { "src/app.ts": "export const answer = 42;\n" };

function pkg(scripts: Record<string, string>, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({ name: "fixture", private: true, scripts, ...extra });
}

const r1Cases: Array<{ name: string; files: Record<string, string>; strict: boolean }> = [
  {
    name: "unreferenced archunit tsconfig beside a type-checked strict tsconfig",
    files: { ...TS_SRC, "package.json": pkg({ typecheck: "tsc -p tsconfig.json --noEmit" }), "tsconfig.json": STRICT_TSCONFIG, "tsconfig.archunit.json": ARCH_TSCONFIG },
    strict: true,
  },
  {
    name: "default tsconfig reached by bare tsc while archunit config stays unreferenced",
    files: { ...TS_SRC, "package.json": pkg({ check: "tsc --noEmit && bun test" }), "tsconfig.json": STRICT_TSCONFIG, "tsconfig.archunit.json": ARCH_TSCONFIG },
    strict: true,
  },
  {
    name: "repo without scripts falls back to tsconfig.json files only",
    files: { ...TS_SRC, "package.json": pkg({}), "tsconfig.json": STRICT_TSCONFIG, "tsconfig.archunit.json": ARCH_TSCONFIG },
    strict: true,
  },
  {
    name: "solution references and relative extends carry strictness from a base config",
    files: {
      ...TS_SRC,
      "package.json": pkg({ typecheck: "tsgo -b" }),
      "tsconfig.json": JSON.stringify({ files: [], references: [{ path: "./packages/app" }] }),
      "tsconfig.base.json": `{\n  // shared\n  "compilerOptions": { "strict": true, },\n}\n`,
      "packages/app/tsconfig.json": JSON.stringify({ extends: "../../tsconfig.base.json", include: ["src"] }),
      "packages/app/src/index.ts": "export const x = 1;\n",
      "tsconfig.archunit.json": ARCH_TSCONFIG,
    },
    strict: true,
  },
  {
    name: "type-checked tsconfig.json with noImplicitAny false stays a gap",
    files: { ...TS_SRC, "package.json": pkg({ typecheck: "tsc -p tsconfig.json" }), "tsconfig.json": JSON.stringify({ compilerOptions: { strict: true, noImplicitAny: false, checkJs: true } }) },
    strict: false,
  },
  {
    name: "no-script fallback still flags tsconfig.json with noImplicitAny false",
    files: { ...TS_SRC, "tsconfig.json": JSON.stringify({ compilerOptions: { strict: true, noImplicitAny: false } }), "tsconfig.archunit.json": STRICT_TSCONFIG },
    strict: false,
  },
  {
    name: "TypeScript repo with no tsconfig at all stays a gap",
    files: { ...TS_SRC, "package.json": pkg({ typecheck: "tsc --noEmit" }) },
    strict: false,
  },
  {
    name: "non-strict config reached through --project stays a gap",
    files: { ...TS_SRC, "package.json": pkg({ "typecheck:build": "tsc --project tsconfig.build.json" }), "tsconfig.json": STRICT_TSCONFIG, "tsconfig.build.json": JSON.stringify({ compilerOptions: { strict: false } }) },
    strict: false,
  },
  {
    name: "non-strict base reached through extends stays a gap",
    files: { ...TS_SRC, "package.json": pkg({ typecheck: "tsc -p ." }), "tsconfig.json": JSON.stringify({ extends: "./tsconfig.base", compilerOptions: { strict: true } }), "tsconfig.base.json": JSON.stringify({ compilerOptions: { strictNullChecks: false } }) },
    strict: false,
  },
];

for (const c of r1Cases) {
  test(`R1 strict types: ${c.name}`, () => {
    const r1 = scanRung(c.files, "R1");
    assert.equal(checkPassed(r1, "r1-types"), c.strict);
    assert.equal(r1.gaps.includes(STRICT_GAP), !c.strict);
  });
}

const UI_PKG = pkg({ test: "vitest run" }, { dependencies: { react: "^19.0.0" }, devDependencies: { "@testing-library/react": "^16.0.0", msw: "^2.0.0", vitest: "^3.0.0" } });

function mswRepo(listenArgs: string, tail = ""): Record<string, string> {
  return {
    "package.json": UI_PKG,
    "src/App.tsx": "export function App() { return <main>hi</main>; }\n",
    "tests/app.test.tsx": [
      'import { render } from "@testing-library/react";',
      'import { setupServer } from "msw/node";',
      'import { test, beforeAll } from "vitest";',
      'import { App } from "../src/App.tsx";',
      "const server = setupServer();",
      `beforeAll(() => server.listen(${listenArgs}));`,
      'test("renders", () => { render(<App />); });',
      tail,
    ].join("\n"),
  };
}

const r3Cases: Array<{ name: string; listen: string; tail?: string; strict: boolean }> = [
  { name: "string error", listen: '{ onUnhandledRequest: "error" }', strict: true },
  { name: "method callback that throws", listen: "{\n  onUnhandledRequest(req) {\n    throw new Error(`unhandled ${req.method} ${req.url}`);\n  },\n}", strict: true },
  { name: "arrow callback that prints and throws", listen: "{ onUnhandledRequest: (r, print) => { print.error(); if (r.url) { throw new Error(\"no handler\"); } } }", strict: true },
  { name: "function expression callback that throws", listen: "{ onUnhandledRequest: function fail(req) { throw new Error(\"unhandled\"); } }", strict: true },
  { name: "string warn", listen: '{ onUnhandledRequest: "warn" }', strict: false },
  { name: "string bypass", listen: "{ onUnhandledRequest: 'bypass' }", strict: false },
  { name: "callback that only logs", listen: "{ onUnhandledRequest(req) { console.warn(\"unhandled\", req.url); } }", tail: 'function other() { throw new Error("elsewhere"); }', strict: false },
  { name: "arrow callback that only prints a warning", listen: "{ onUnhandledRequest: (r, print) => { print.warning(); } }", tail: 'test("t", () => { throw new Error("x"); });', strict: false },
];

for (const c of r3Cases) {
  test(`R3 strict MSW: ${c.name}`, () => {
    const r3 = scanRung(mswRepo(c.listen, c.tail), "R3");
    assert.equal(r3.gaps.includes(MSW_GAP), !c.strict);
  });
}

const FIRESTORE_PKG = (scripts: Record<string, string>): string =>
  pkg(scripts, { dependencies: { express: "^5.0.0", "@google-cloud/firestore": "^7.0.0" }, devDependencies: { "@firebase/rules-unit-testing": "^4.0.0" } });

const FIRESTORE_SRC = {
  "src/db.ts": 'import { Firestore } from "@google-cloud/firestore";\nexport const db = new Firestore();\n',
  "src/migrations/backfill-owner.ts": 'import { db } from "../db.ts";\nexport async function backfillOwner(): Promise<number> { const snap = await db.collection("docs").get(); return snap.size; }\n',
};

function migrationTest(body: string[]): string {
  return ['import { test, expect } from "bun:test";', 'import { backfillOwner } from "../../src/migrations/backfill-owner.ts";', ...body, 'test("backfills", async () => { expect(await backfillOwner()).toBeGreaterThanOrEqual(0); });'].join("\n");
}

const r4Cases: Array<{ name: string; files: Record<string, string>; migrations: boolean }> = [
  {
    name: "migration test seeded through FIRESTORE_EMULATOR_HOST",
    files: { ...FIRESTORE_SRC, "package.json": FIRESTORE_PKG({ test: "bun test" }), "tests/integration/backfill-owner.int.test.ts": migrationTest(['const host = process.env.FIRESTORE_EMULATOR_HOST ?? "127.0.0.1:8080";', "if (!host) throw new Error(\"emulator\");"]) },
    migrations: true,
  },
  {
    name: "migration test seeded through initializeTestEnvironment",
    files: { ...FIRESTORE_SRC, "package.json": FIRESTORE_PKG({ test: "bun test" }), "tests/integration/owner-backfill.int.test.ts": migrationTest(['import { initializeTestEnvironment } from "@firebase/rules-unit-testing";', 'const envReady = initializeTestEnvironment({ projectId: "demo-fixture" });']) },
    migrations: true,
  },
  {
    name: "migration test run under firebase emulators:exec",
    files: { ...FIRESTORE_SRC, "package.json": FIRESTORE_PKG({ "test:int": "firebase emulators:exec --only firestore \"bun test tests/integration\"" }), "tests/integration/owner-backfill.int.test.ts": migrationTest([]) },
    migrations: true,
  },
  {
    name: "Firestore project with migration scripts and no migration test",
    files: { ...FIRESTORE_SRC, "package.json": FIRESTORE_PKG({ test: "bun test" }), "tests/db.test.ts": 'import { test, expect } from "bun:test";\nimport { db } from "../src/db.ts";\ntest("db", () => { expect(db).toBeDefined(); });\n' },
    migrations: false,
  },
  {
    name: "migration test on an in-memory fake without an emulator",
    files: { ...FIRESTORE_SRC, "package.json": FIRESTORE_PKG({ test: "bun test" }), "tests/integration/owner-backfill.int.test.ts": migrationTest(["const fake = new Map<string, unknown>();"]) },
    migrations: false,
  },
  {
    name: "emulator test that does not import a migration module",
    files: { ...FIRESTORE_SRC, "package.json": FIRESTORE_PKG({ test: "bun test" }), "tests/integration/db.int.test.ts": 'import { test, expect } from "bun:test";\nimport { db } from "../../src/db.ts";\nconst host = process.env.FIRESTORE_EMULATOR_HOST;\ntest("db", () => { expect(db && host !== "").toBe(true); });\n' },
    migrations: false,
  },
];

for (const c of r4Cases) {
  test(`R4 migrations: ${c.name}`, () => {
    const r4 = scanRung(c.files, "R4");
    assert.equal(checkPassed(r4, "r4-migrations"), c.migrations);
    assert.equal(r4.gaps.includes(MIGRATION_GAP), !c.migrations);
  });
}
