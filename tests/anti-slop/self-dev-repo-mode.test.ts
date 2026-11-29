import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { executeHookEvent, runGitClean } from "@veristack/plugin-control-plane";

const GIT_ID = ["-c", "user.email=t@example.com", "-c", "user.name=t"];

function withRepo(opts: { selfSource: boolean; marker: "committed" | "uncommitted" | "none" }, fn: (dir: string) => void): void {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "vstack-selfmode-")));
  try {
    const files: Record<string, string> = {
      "packages/core/src/index.ts": "export const core = 1;\n",
      "scripts/check.mjs": "export {};\n",
      "package.json": "{\"name\":\"fixture\"}\n",
    };
    if (opts.selfSource) {
      files["bin/vstack.mjs"] = "export {};\n";
      files["src/cli.ts"] = "import \"@veristack/core\";\n";
      files["packages/plugins/control-plane/src/runtime.ts"] = "export const gate = 1;\n";
    }
    if (opts.marker === "committed") files[".verification/self-dev.json"] = "{\"selfDev\":true}\n";
    for (const [rel, body] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), body);
    }
    runGitClean(dir, ["init", "-q"]);
    runGitClean(dir, [...GIT_ID, "add", "."]);
    runGitClean(dir, [...GIT_ID, "commit", "-q", "-m", "init"]);
    if (opts.marker === "uncommitted") {
      fs.mkdirSync(path.join(dir, ".verification"), { recursive: true });
      fs.writeFileSync(path.join(dir, ".verification/self-dev.json"), "{\"selfDev\":true}\n");
    }
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function preWrite(dir: string, rel: string): ReturnType<typeof executeHookEvent> {
  return executeHookEvent(
    "pre-edit",
    JSON.stringify({ cwd: dir, tool_name: "Write", tool_input: { file_path: path.join(dir, rel), content: "export const changed = 2;\n" } }),
    { repoRoot: dir, harness: "claude" },
  );
}

function preBash(dir: string, command: string): ReturnType<typeof executeHookEvent> {
  return executeHookEvent("pre-edit", JSON.stringify({ cwd: dir, tool_name: "Bash", tool_input: { command } }), { repoRoot: dir, harness: "claude" });
}

const LOCKED_PATHS = ["packages/plugins/control-plane/src/runtime.ts", "packages/core/src/index.ts", "scripts/check.mjs", "package.json"];

test("self-dev repo mode: a committed marker in the veristack source repo lifts the edit lock", () => {
  withRepo({ selfSource: true, marker: "committed" }, (dir) => {
    for (const rel of LOCKED_PATHS) {
      const res = preWrite(dir, rel);
      assert.equal(res.findings.some((f) => f.rule === "hook-protected-control-plane"), false, rel);
    }
    assert.equal(preBash(dir, "git checkout -- scripts/check.mjs").exitCode, 0);
    assert.equal(preBash(dir, "git apply /tmp/fix.patch && git restore --staged package.json").exitCode, 0);
    assert.equal(preBash(dir, "sed -i '' 's/1/2/' packages/core/src/index.ts 2>/dev/null").exitCode, 0);
  });
});

test("self-dev repo mode: git remote, hook-config and --no-verify tampering stay blocked", () => {
  withRepo({ selfSource: true, marker: "committed" }, (dir) => {
    assert.equal(preBash(dir, "git remote set-url origin https://example.invalid/x.git").exitCode, 2);
    assert.equal(preBash(dir, "git config core.hooksPath /dev/null").exitCode, 2);
    assert.equal(preBash(dir, "git commit --no-verify -m x").exitCode, 2);
    assert.equal(preBash(dir, "git checkout main && git remote remove origin").exitCode, 2);
    assert.equal(preWrite(dir, ".git/config").exitCode, 2);
  });
});

test("self-dev repo mode: an uncommitted marker does not lift the lock", () => {
  withRepo({ selfSource: true, marker: "uncommitted" }, (dir) => {
    for (const rel of LOCKED_PATHS) assert.equal(preWrite(dir, rel).exitCode, 2, rel);
    assert.equal(preBash(dir, "git checkout -- scripts/check.mjs").exitCode, 2);
  });
});

test("self-dev repo mode: a committed marker in a consumer repo does not lift the lock", () => {
  withRepo({ selfSource: false, marker: "committed" }, (dir) => {
    for (const rel of ["packages/core/src/index.ts", "scripts/check.mjs", "package.json"]) assert.equal(preWrite(dir, rel).exitCode, 2, rel);
    assert.equal(preBash(dir, "git checkout -- scripts/check.mjs").exitCode, 2);
  });
});

test("self-dev repo mode: VSTACK_SELF_DEV=0 restores the full lock even with a committed marker", () => {
  withRepo({ selfSource: true, marker: "committed" }, (dir) => {
    const prev = process.env.VSTACK_SELF_DEV;
    process.env.VSTACK_SELF_DEV = "0";
    try {
      for (const rel of LOCKED_PATHS) assert.equal(preWrite(dir, rel).exitCode, 2, rel);
      assert.equal(preBash(dir, "git checkout -- scripts/check.mjs").exitCode, 2);
    } finally {
      if (prev === undefined) delete process.env.VSTACK_SELF_DEV;
      else process.env.VSTACK_SELF_DEV = prev;
    }
  });
});
