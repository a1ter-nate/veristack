import assert from "node:assert/strict";
import test from "node:test";
import { measureEmpiricalBigO } from "@veristack/plugin-zero-defect";

function busyCpu(ms: number): void {
  const start = process.cpuUsage();
  for (;;) {
    const used = process.cpuUsage(start);
    if ((used.user + used.system) / 1000 >= ms) return;
  }
}

const scales = [20_000, 40_000, 80_000, 160_000];
const largest = scales[scales.length - 1] ?? 0;

function linearWork(input: { n: number; trial: number }): number {
  let acc = 0;
  for (let i = 0; i < input.n * 20; i++) acc = (acc + i) | 0;
  if (input.n === largest && input.trial >= 1 && input.trial <= 4) busyCpu(40);
  return acc;
}

test("live Big-O stays O(n) when most trials at the largest scale hit a CPU stall", () => {
  const { samples, result } = measureEmpiricalBigO((n, trial) => ({ n, trial }), linearWork, scales, { repeats: 7, maxTimeExponent: 1.5 });
  assert.equal(result.passed, true, JSON.stringify({ samples, result }));
});

test("live Big-O still flags genuinely quadratic work", () => {
  const quadratic = (input: { n: number }): number => {
    let acc = 0;
    for (let i = 0; i < input.n; i++) for (let j = 0; j < input.n; j++) acc = (acc + j) | 0;
    return acc;
  };
  const { samples, result } = measureEmpiricalBigO((n) => ({ n }), quadratic, [500, 1000, 2000, 4000], { repeats: 3, maxTimeExponent: 1.5 });
  assert.equal(result.passed, false, JSON.stringify({ samples, result }));
});
