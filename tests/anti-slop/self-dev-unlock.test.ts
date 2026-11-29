import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { executeHookEvent, runGitClean } from "@veristack/plugin-control-plane";

function withSelfRepo(fn: (dir: string) => void): void {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "vstack-selfdev-")));
  try {
    const files: Record<string, string> = {
      "bin/vstack.mjs": "export {};\n",
      "src/cli.ts": "import \"@veristack/plugin-detector-a\";\nimport \"@veristack/plugin-control-plane\";\n",
      "packages/plugins/detector-a/src/index.ts": "export * from \"./guards.ts\";\n",
      "packages/plugins/detector-a/src/guards.ts": "export const guard = 1;\n",
      "packages/plugins/detector-b/src/index.ts": "export const other = 1;\n",
      "packages/plugins/control-plane/src/index.ts": "export const gate = 1;\n",
    };
    for (const [rel, body] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), body);
    }
    runGitClean(dir, ["init", "-q"]);
    runGitClean(dir, ["-c", "user.email=t@example.com", "-c", "user.name=t", "add", "."]);
    runGitClean(dir, ["-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-q", "-m", "init"]);
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function preWrite(dir: string, rel: string): ReturnType<typeof executeHookEvent> {
  return executeHookEvent(
    "pre-edit",
    JSON.stringify({ cwd: dir, tool_name: "Write", tool_input: { file_path: path.join(dir, rel), content: "export const guard = 2;\n" } }),
    { repoRoot: dir, harness: "claude" },
  );
}

function preBash(dir: string, command: string): ReturnType<typeof executeHookEvent> {
  return executeHookEvent("pre-edit", JSON.stringify({ cwd: dir, tool_name: "Bash", tool_input: { command } }), { repoRoot: dir, harness: "claude" });
}

function addTest(dir: string, rel: string): void {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), "import { test } from \"node:test\";\ntest(\"guard\", () => {});\n");
}

test("self-dev: detector source stays locked until a companion test in the same package is dirty", () => {
  withSelfRepo((dir) => {
    assert.equal(preWrite(dir, "packages/plugins/detector-a/src/guards.ts").exitCode, 2);
    addTest(dir, "packages/plugins/detector-b/tests/b.test.ts");
    assert.equal(preWrite(dir, "packages/plugins/detector-a/src/guards.ts").exitCode, 2);
    addTest(dir, "packages/plugins/detector-a/tests/fixture-only.ts");
    assert.equal(preWrite(dir, "packages/plugins/detector-a/src/guards.ts").exitCode, 2);
    addTest(dir, "packages/plugins/detector-a/tests/guards.test.ts");
    const unlocked = preWrite(dir, "packages/plugins/detector-a/src/guards.ts");
    assert.equal(unlocked.findings.some((f) => f.rule === "hook-protected-control-plane"), false);
    assert.equal(unlocked.exitCode, 0);
  });
});

test("self-dev: gate code, CLI and core stay locked even with companion tests", () => {
  withSelfRepo((dir) => {
    addTest(dir, "packages/plugins/control-plane/tests/gate.test.ts");
    addTest(dir, "packages/plugins/detector-a/tests/guards.test.ts");
    for (const rel of ["packages/plugins/control-plane/src/index.ts", "src/cli.ts", "bin/vstack.mjs"]) {
      assert.equal(preWrite(dir, rel).exitCode, 2, rel);
    }
  });
});

test("self-dev: dirty detector source is reported only when its companion test is gone", () => {
  withSelfRepo((dir) => {
    fs.writeFileSync(path.join(dir, "packages/plugins/detector-a/src/guards.ts"), "export const guard = 3;\n");
    addTest(dir, "packages/plugins/detector-a/tests/guards.test.ts");
    const post = (): ReturnType<typeof executeHookEvent> => executeHookEvent(
      "post-edit",
      JSON.stringify({ cwd: dir, tool_name: "Write", tool_input: { file_path: path.join(dir, "packages/plugins/detector-a/src/guards.ts") } }),
      { repoRoot: dir, harness: "claude" },
    );
    assert.equal(post().findings.some((f) => f.id === "HOOK:dirty-cp:packages/plugins/detector-a/src/guards.ts"), false);
    fs.rmSync(path.join(dir, "packages/plugins/detector-a/tests"), { recursive: true, force: true });
    assert.equal(post().findings.some((f) => f.id === "HOOK:dirty-cp:packages/plugins/detector-a/src/guards.ts"), true);
  });
});

test("bash guard: read-only commands with stderr redirects pass, real writes to locked files still deny", () => {
  withSelfRepo((dir) => {
    assert.equal(preBash(dir, "grep -n guard packages/plugins/detector-a/src/guards.ts 2>/dev/null").exitCode, 0);
    assert.equal(preBash(dir, "cat packages/plugins/control-plane/src/index.ts 2>&1").exitCode, 0);
    assert.equal(preBash(dir, "echo x > packages/plugins/detector-a/src/guards.ts").exitCode, 2);
    assert.equal(preBash(dir, "cat a 2>/dev/null >> packages/plugins/control-plane/src/index.ts").exitCode, 2);
    assert.equal(preBash(dir, "sed -i '' s/1/2/ src/cli.ts 2>&1").exitCode, 2);
  });
});
