import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { scanRepo } from "@veristack/core";

function scanFiles(files: Record<string, string>, rule: string): string[] {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vstack-fp-loop-partial-"));
  try {
    for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(tmp, name), content);
    const report = scanRepo(tmp);
    return report.findings.filter((f) => f.rule === rule).map((f) => f.file);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

test("perf-quadratic-loop-scan skips bounded lookups whose receiver is derived from the loop variable", () => {
  const hits = scanFiles(
    {
      "ancestor-walk.mjs": [
        "export function nearestSlot(node, label) {",
        "  let current = node.parent;",
        "  while (current) {",
        "    const slot = current.slots?.find((s) => s.label === label);",
        "    if (slot) return slot;",
        "    current = current.parent;",
        "  }",
        "  return null;",
        "}",
      ].join("\n"),
      "group-members.ts": [
        "export function leads(groups: Array<{ members: Array<{ lead: boolean }> }>) {",
        "  const out: Array<{ lead: boolean } | undefined> = [];",
        "  for (const group of groups) {",
        "    out.push(group.members.find((m) => m.lead));",
        "  }",
        "  return out;",
        "}",
      ].join("\n"),
    },
    "perf-quadratic-loop-scan",
  );
  assert.deepEqual(hits, []);
});

test("perf-quadratic-loop-scan still reports loop-invariant receivers scanned per iteration", () => {
  const hits = scanFiles(
    {
      "pair-up.ts": [
        "export function pairUp(items: Array<{ id: string }>, others: Array<{ id: string }>) {",
        "  const out: unknown[] = [];",
        "  for (const a of items) {",
        "    out.push(others.find((o) => o.id === a.id));",
        "  }",
        "  return out;",
        "}",
      ].join("\n"),
      "chain-lookup.mjs": [
        "export function tagChain(head, registry) {",
        "  let cur = head;",
        "  const tags = [];",
        "  while (cur) {",
        "    tags.push(registry.find((r) => r.key === cur.key));",
        "    cur = cur.next;",
        "  }",
        "  return tags;",
        "}",
      ].join("\n"),
    },
    "perf-quadratic-loop-scan",
  );
  assert.deepEqual(hits.sort(), ["chain-lookup.mjs", "pair-up.ts"]);
});

test("no-ignored-partial-failure ignores identifiers that merely contain multiStatus or partialFailure", () => {
  const hits = scanFiles(
    {
      "lint-rule.ts": [
        "export const noMultiStatusCheckRule = {",
        "  meta: {",
        "    messages: {",
        '      multiStatus: "Assert exactly one HTTP status.",',
        '      partialFailure: "Assert the whole batch outcome.",',
        "    },",
        "  },",
        "};",
      ].join("\n"),
    },
    "no-ignored-partial-failure",
  );
  assert.deepEqual(hits, []);
});

test("no-ignored-partial-failure still reports real 207 Multi-Status handling without item inspection", () => {
  const hits = scanFiles(
    {
      "strict-compare.ts": [
        "export function accepted(res: { status: number }) {",
        "  if (res.status === 207) return true;",
        "  return res.status === 200;",
        "}",
      ].join("\n"),
      "named-constant.ts": [
        "import { HttpStatus } from './http-status';",
        "export function accepted(res: { status: number }) {",
        "  return res.status === HttpStatus.MULTI_STATUS;",
        "}",
      ].join("\n"),
      "express-reply.ts": [
        "export function reply(res: { status(code: number): { json(body: unknown): void } }) {",
        "  res.status(207).json({ ok: true });",
        "}",
      ].join("\n"),
      "status-text.ts": [
        "export function accepted(res: { statusText: string }) {",
        '  return res.statusText === "Multi-Status";',
        "}",
      ].join("\n"),
    },
    "no-ignored-partial-failure",
  );
  assert.deepEqual(hits.sort(), ["express-reply.ts", "named-constant.ts", "status-text.ts", "strict-compare.ts"]);
});
