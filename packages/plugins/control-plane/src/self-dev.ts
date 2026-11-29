import fs from "node:fs";
import path from "node:path";
import { runGitClean } from "./config-audit.ts";

const DETECTOR_SOURCE = /^packages\/plugins\/([a-z0-9][a-z0-9-]*)\/src\/.+\.[cm]?[jt]s$/i;
const LOCKED_PACKAGES = new Set(["control-plane"]);
const SELF_DEV_MARKER = ".verification/self-dev.json";
const SELF_SOURCE = ["bin/vstack.mjs", "src/cli.ts", "packages/plugins/control-plane/src/runtime.ts"];
const ROUTINE_GIT = /\bgit(?:\s+-C\s+\S+)*\s+(?:apply|checkout|restore|reset|switch(?!\s+--orphan))\b/gi;
const selfDevCache = new Map<string, boolean>();

function detectorPackageOf(rel: string): string | null {
  const m = DETECTOR_SOURCE.exec(rel.replace(/\\/g, "/"));
  const pkg = m?.[1]?.toLowerCase();
  return pkg && !LOCKED_PACKAGES.has(pkg) ? pkg : null;
}

function hasCompanionTest(pkg: string, dirtyRels: readonly string[]): boolean {
  const prefix = `packages/plugins/${pkg}/tests/`;
  return dirtyRels.some((r) => {
    const low = r.replace(/\\/g, "/").toLowerCase();
    return low.startsWith(prefix) && /\.test\.[cm]?[jt]s$/.test(low);
  });
}

export function isUnlockedDetector(rel: string, dirtyRels: readonly string[]): boolean {
  const pkg = detectorPackageOf(rel);
  return pkg !== null && hasCompanionTest(pkg, dirtyRels);
}

function committedMarkerEnabled(repoRoot: string): boolean {
  const shown = runGitClean(repoRoot, ["show", `HEAD:${SELF_DEV_MARKER}`]);
  if (shown.status !== 0) return false;
  try {
    return (JSON.parse(shown.stdout) as { selfDev?: unknown }).selfDev === true;
  } catch {
    return false;
  }
}

let forcedOffDepth = 0;

export function withSelfDevDisabled<T>(fn: () => T): T {
  forcedOffDepth += 1;
  try {
    return fn();
  } finally {
    forcedOffDepth -= 1;
  }
}

function isSelfDevRepo(repoRoot: string): boolean {
  if (forcedOffDepth > 0 || process.env.VSTACK_SELF_DEV === "0") return false;
  const cached = selfDevCache.get(repoRoot);
  if (cached !== undefined) return cached;
  const ok = SELF_SOURCE.every((rel) => fs.existsSync(path.join(repoRoot, rel))) && committedMarkerEnabled(repoRoot);
  selfDevCache.set(repoRoot, ok);
  return ok;
}

export function isSelfDevEditable(repoRoot: string, rel: string): boolean {
  return isSelfDevRepo(repoRoot) && !/^\.git(?:\/|$)/i.test(rel);
}

export function withoutSelfDevGit(cmd: string, repoRoot: string): string {
  return isSelfDevRepo(repoRoot) ? cmd.replace(ROUTINE_GIT, " ") : cmd;
}

export function stripHarmlessRedirects(cmd: string): string {
  return cmd.replace(/\d*>&\s*\d+/g, " ").replace(/\d*>>?\s*\/dev\/null(?![\w/.-])/g, " ");
}
