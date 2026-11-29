import assert from "node:assert/strict";
import test from "node:test";
import { auditDiffInvariantLoss, buildSyntheticRevertEvents } from "@veristack/plugin-lang-typescript";

const before = [
  "export function walk(stack: string[], seen: string[], cap: number): boolean {",
  "  let truncated = false;",
  "  while (stack.length > 0) {",
  "    if (seen.length >= cap) { truncated = true; break; }",
  "    seen.push(stack.pop() ?? \"\");",
  "  }",
  "  return truncated;",
  "}",
].join("\n");

function guardDropped(after: string): boolean {
  return auditDiffInvariantLoss(buildSyntheticRevertEvents("src/walk.ts", before, after))
    .some((f) => f.rule === "diff-invariant-guard-dropped" && f.message.includes("early-return-guard"));
}

test("early-return guard rewritten as a multi-line if block is preserved", () => {
  const after = [
    "export function walk(stack: string[], seen: string[], cap: number): boolean {",
    "  let truncated = false;",
    "  while (stack.length > 0) {",
    "    if (seen.length >= cap) {",
    "      truncated = true;",
    "      break;",
    "    }",
    "    seen.push(stack.pop() ?? \"\");",
    "  }",
    "  return truncated;",
    "}",
  ].join("\n");
  assert.equal(guardDropped(after), false);
});

test("early-return guard rewritten as one long if line is preserved", () => {
  const after = [
    "export function walk(stack: string[], seen: string[], cap: number): boolean {",
    "  let truncated = false;",
    "  while (stack.length > 0) {",
    "    if (seen.length >= cap && stack.every((entry) => entry.length > 0) && seen.every((entry) => entry.length > 0) && cap > 0) { truncated = true; break; }",
    "    seen.push(stack.pop() ?? \"\");",
    "  }",
    "  return truncated;",
    "}",
  ].join("\n");
  assert.equal(guardDropped(after), false);
});

test("early-return guard removed with no replacement exit still fires", () => {
  const after = [
    "export function walk(stack: string[], seen: string[], cap: number): boolean {",
    "  let truncated = false;",
    "  while (stack.length > 0) {",
    "    seen.push(stack.pop() ?? \"\");",
    "    truncated = seen.length >= cap;",
    "  }",
    "  return truncated;",
    "}",
  ].join("\n");
  assert.equal(guardDropped(after), true);
});

test("an if block whose exit is far below it does not count as a replacement guard", () => {
  const after = [
    "export function walk(stack: string[], seen: string[], cap: number): boolean {",
    "  let truncated = false;",
    "  while (stack.length > 0) {",
    "    if (seen.length >= cap) {",
    "      truncated = true;",
    "      seen.push(\"a\");",
    "      seen.push(\"b\");",
    "      seen.push(\"c\");",
    "      seen.push(\"d\");",
    "      seen.push(\"e\");",
    "      seen.push(\"f\");",
    "      seen.push(\"g\");",
    "      seen.push(\"h\");",
    "      break;",
    "    }",
    "    seen.push(stack.pop() ?? \"\");",
    "  }",
    "  return truncated;",
    "}",
  ].join("\n");
  assert.equal(guardDropped(after), true);
});
