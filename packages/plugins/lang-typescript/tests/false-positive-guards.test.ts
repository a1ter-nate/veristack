import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { scanRepo } from "@veristack/core";
import type { Finding } from "@veristack/plugin";

function scanFiles(files: Record<string, string>): Finding[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vstack-fp-guards-"));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, "utf8");
    }
    return scanRepo(dir).findings;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function ruleHits(findings: Finding[], rule: string, file: string): Finding[] {
  return findings.filter((f) => f.rule === rule && f.file === file);
}

test("test-no-test-in-loop skips RegExp.test loops in helper modules that import no test framework", () => {
  const findings = scanFiles({
    "tests/regexp-test-in-loop.mjs": [
      "export function externalHosts(sites) {",
      "  const external = [];",
      "  for (const site of sites) {",
      "    if (!/widget/i.test(site.host)) external.push(site.host);",
      "  }",
      "  return external;",
      "}",
    ].join("\n"),
  });
  assert.deepEqual(ruleHits(findings, "test-no-test-in-loop", "tests/regexp-test-in-loop.mjs"), []);
});

test("test-no-test-in-loop skips local test() predicates in helper modules that import no test framework", () => {
  const findings = scanFiles({
    "tests/widget-hosts.ts": [
      "const test = (host: string, pattern: RegExp): boolean => pattern.test(host);",
      "export function widgetHosts(hosts: string[]): string[] {",
      "  const out: string[] = [];",
      "  for (const host of hosts) {",
      "    if (test(host, /widget/i)) out.push(host);",
      "  }",
      "  return out;",
      "}",
    ].join("\n"),
  });
  assert.deepEqual(ruleHits(findings, "test-no-test-in-loop", "tests/widget-hosts.ts"), []);
});

test("test-no-test-in-loop ignores member .test() calls inside loops of a vitest file", () => {
  const findings = scanFiles({
    "tests/hosts.test.ts": [
      'import { expect, it } from "vitest";',
      'it("filters hosts", () => {',
      '  for (const host of ["a.widget.dev", "b.widget.dev"]) {',
      "    expect(/widget/i.test(host)).toBe(true);",
      "  }",
      "});",
    ].join("\n"),
  });
  assert.deepEqual(ruleHits(findings, "test-no-test-in-loop", "tests/hosts.test.ts"), []);
});

test("test-no-test-in-loop still fires on test() registered in a loop of a vitest file", () => {
  const findings = scanFiles({
    "tests/looped.test.ts": [
      'import { expect, test } from "vitest";',
      "for (const n of [1, 2]) {",
      '  test("case", () => { expect(n).toBe(n); });',
      "}",
    ].join("\n"),
  });
  assert.equal(ruleHits(findings, "test-no-test-in-loop", "tests/looped.test.ts").length, 1);
});

test("test-no-frame-waits skips Playwright page.evaluate render barriers", () => {
  const findings = scanFiles({
    "tests/e2e/visual.ts": [
      'import type { Page } from "@playwright/test";',
      "",
      "export async function waitForRenderedFrame(page: Page): Promise<void> {",
      "  await page.evaluate(",
      "    () =>",
      "      new Promise<void>((resolve) => {",
      "        requestAnimationFrame(() => requestAnimationFrame(() => resolve()));",
      "      }),",
      "  );",
      "}",
    ].join("\n"),
  });
  assert.deepEqual(ruleHits(findings, "test-no-frame-waits", "tests/e2e/visual.ts"), []);
});

test("test-no-frame-waits reports once per line and gives Playwright fix text in Playwright files", () => {
  const findings = scanFiles({
    "tests/e2e/anim.spec.ts": [
      'import { expect, test } from "@playwright/test";',
      'test("menu opens", async ({ page }) => {',
      '  await page.click("#menu");',
      "  requestAnimationFrame(() => requestAnimationFrame(() => {}));",
      '  await expect(page.locator("#panel")).toBeVisible();',
      "});",
    ].join("\n"),
  });
  const hits = ruleHits(findings, "test-no-frame-waits", "tests/e2e/anim.spec.ts");
  assert.equal(hits.length, 1);
  assert.match(hits[0]?.fix ?? "", /expect\.poll/);
  assert.match(hits[0]?.fix ?? "", /animations: "disabled"/);
  assert.match(hits[0]?.fix ?? "", /document\.fonts\.ready/);
  assert.doesNotMatch(hits[0]?.fix ?? "", /expect\.element/);
});

test("test-no-frame-waits still fires on rAF and transitionend timing waits in browser tests", () => {
  const findings = scanFiles({
    "tests/browser/drawer.test.ts": [
      'import { expect, it } from "vitest";',
      'it("drawer slides", async () => {',
      '  const el = document.createElement("div");',
      "  await new Promise((r) => requestAnimationFrame(r));",
      '  el.addEventListener("transitionend", () => {});',
      "  expect(el).toBeTruthy();",
      "});",
    ].join("\n"),
  });
  const hits = ruleHits(findings, "test-no-frame-waits", "tests/browser/drawer.test.ts");
  assert.deepEqual(hits.map((f) => f.line), [4, 5]);
  assert.match(hits[0]?.fix ?? "", /expect\.element/);
});

test("sec-sensitive-file-default-umask ignores design-token generators", () => {
  const findings = scanFiles({
    "scripts/generate-tokens.mjs": [
      'import fs from "node:fs";',
      'const css = fs.readFileSync("tokens.css", "utf8");',
      'fs.writeFileSync("tokens.generated.ts", css);',
    ].join("\n"),
    "src/design-tokens/build.ts": [
      'import fs from "node:fs";',
      'export function emit(css: string): void { fs.writeFileSync("design-tokens.css", css); }',
    ].join("\n"),
  });
  assert.deepEqual(findings.filter((f) => f.rule === "sec-sensitive-file-default-umask"), []);
});

test("sec-sensitive-file-default-umask fires on credential writes without a mode and with a loose mode", () => {
  const findings = scanFiles({
    "src/config/save.ts": [
      'import fs from "node:fs";',
      'import os from "node:os";',
      'import path from "node:path";',
      "export function save(json: string): void {",
      "  const home = os.homedir();",
      '  fs.writeFileSync(path.join(home, ".config/app/credentials.json"), json);',
      "}",
    ].join("\n"),
    "src/session-store.ts": [
      'import fs from "node:fs";',
      'export function persist(p: string, s: string): void { fs.writeFileSync(p, s, { mode: 0o644 }); }',
    ].join("\n"),
  });
  assert.equal(ruleHits(findings, "sec-sensitive-file-default-umask", "src/config/save.ts").length, 1);
  assert.equal(ruleHits(findings, "sec-sensitive-file-default-umask", "src/session-store.ts").length, 1);
});

test("sec-sensitive-file-default-umask accepts an explicit owner-only mode", () => {
  const findings = scanFiles({
    "src/session-store.ts": [
      'import fs from "node:fs";',
      'export function persist(p: string, s: string): void { fs.writeFileSync(p, s, { mode: 0o600 }); }',
      'export function persistRo(p: string, s: string): void { fs.writeFileSync(p, s, { mode: 0o400 }); }',
    ].join("\n"),
  });
  assert.deepEqual(ruleHits(findings, "sec-sensitive-file-default-umask", "src/session-store.ts"), []);
});
