import assert from "node:assert/strict";
import { test } from "node:test";
import { auditExtendedCiRules } from "@veristack/plugin-ci-auditor";

function workflow(content: string): Parameters<typeof auditExtendedCiRules>[0] {
  return { rel: ".github/workflows/ci.yml", abs: "/tmp/ci.yml", isTest: false, isWorkflow: true, lines: content.split("\n").length, content };
}

test("ci-unpinned-action-ref stays fast on whitespace-heavy workflows", () => {
  const content = `jobs:\n  build:\n    steps:\n${"      \n".repeat(3000)}      - run: echo ok\n`;
  const started = performance.now();
  auditExtendedCiRules(workflow(content));
  const elapsed = Math.round(performance.now() - started);
  assert.ok(elapsed < 500, `audit took ${elapsed}ms`);
});

test("ci-unpinned-action-ref reports the uses: line itself, not a blank line above it", () => {
  const content = ["jobs:", "  build:", "    steps:", "", "", "      - uses: example-org/build-action@main", "      -   uses:   example-org/other@HEAD", "        uses: example-org/pinned@v4"].join("\n");
  const hits = auditExtendedCiRules(workflow(content)).filter((f) => f.rule === "ci-unpinned-action-ref");
  assert.deepEqual(hits.map((f) => f.line), [6, 7]);
});
