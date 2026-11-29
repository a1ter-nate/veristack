import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { scanRepo } from "@veristack/core";

function withRepo(files: Record<string, string>, run: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vstack-zd-redos-"));
  try {
    for (const [rel, body] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), body);
    }
    run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function stringArrayThen(count: number, tail: string): string {
  const items = Array.from({ length: count }, (_, i) => `  "field${i}",`);
  return ["const FIELDS = [", ...items, `  ${tail}`, "];", "export { FIELDS };", ""].join("\n");
}

test("literal-const collection stays linear on string arrays followed by a spread or mixed-quote element", () => {
  const tails = ["...OTHER_FIELDS,", "extraField,", "\"it's\" + suffix,", "fieldFor(1),", "`tmpl`,", "42,"];
  withRepo(
    Object.fromEntries(tails.map((tail, i) => [`src/fields${i}.ts`, stringArrayThen(24, tail)])),
    (dir) => {
      const started = performance.now();
      scanRepo(dir);
      const elapsed = Math.round(performance.now() - started);
      assert.ok(elapsed < 1500, `scan of ${tails.length} files took ${elapsed}ms`);
    },
  );
});

test("literal string-array constants still make joined RegExp templates safe while dynamic input still fires", () => {
  withRepo(
    {
      "src/safe.ts": [
        "const KEYWORDS = [",
        "  \"alpha\",",
        "  'beta' ,",
        "  \"gamma\"",
        "];",
        "export const keywordPattern = new RegExp(`^(?:${KEYWORDS.join(\"|\")})$`);",
        "",
      ].join("\n"),
      "src/unsafe.ts": [
        "export function buildPattern(userInput: string): RegExp {",
        "  return new RegExp(`^${userInput}$`);",
        "}",
        "",
      ].join("\n"),
    },
    (dir) => {
      const hits = scanRepo(dir).findings.filter((f) => f.rule === "regex-empty-alternation-or-unescaped");
      assert.deepEqual(hits.map((f) => f.file), ["src/unsafe.ts"]);
    },
  );
});
