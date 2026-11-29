import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { executeHookEvent } from "@veristack/plugin-control-plane";
import "@veristack/core";

function preEdit(dir: string, rel: string, toolInput: Record<string, unknown>): ReturnType<typeof executeHookEvent> {
  return executeHookEvent(
    "pre-edit",
    JSON.stringify({ cwd: dir, tool_name: "Edit", tool_input: { file_path: path.join(dir, rel), ...toolInput } }),
    { repoRoot: dir, harness: "claude" },
  );
}

test("pre-edit simulates Edit new_string literally, without expanding $& / $1 / $' replacement patterns", () => {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "vstack-dollar-")));
  try {
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.writeFileSync(path.join(dir, "src", "escape.ts"), "export function esc(t: string): string {\n  return t.replace(/[$]/g, \"X\");\n}\n");
    for (const replacement of ["\"\\\\$&\"", "\"$1\"", "\"$'\""]) {
      const single = preEdit(dir, "src/escape.ts", { old_string: "\"X\"", new_string: replacement });
      assert.equal(single.findings.some((f) => f.rule === "ts-syntax-parse-error"), false, `Edit ${replacement}: ${JSON.stringify(single.findings.map((f) => f.rule))}`);
      const multi = preEdit(dir, "src/escape.ts", { edits: [{ old_string: "\"X\"", new_string: replacement }] });
      assert.equal(multi.findings.some((f) => f.rule === "ts-syntax-parse-error"), false, `MultiEdit ${replacement}: ${JSON.stringify(multi.findings.map((f) => f.rule))}`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("pre-edit still rejects an Edit whose literal new_string is a real syntax error", () => {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "vstack-dollar-")));
  try {
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.writeFileSync(path.join(dir, "src", "escape.ts"), "export function esc(t: string): string {\n  return t.replace(/[$]/g, \"X\");\n}\n");
    const broken = preEdit(dir, "src/escape.ts", { old_string: "\"X\"", new_string: "\"unterminated" });
    assert.equal(broken.exitCode, 2);
    assert.ok(broken.findings.some((f) => f.rule === "ts-syntax-parse-error"), JSON.stringify(broken.findings.map((f) => f.rule)));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
