const DETECTOR_SOURCE = /^packages\/plugins\/([a-z0-9][a-z0-9-]*)\/src\/.+\.[cm]?[jt]s$/i;
const LOCKED_PACKAGES = new Set(["control-plane"]);

export function detectorPackageOf(rel: string): string | null {
  const m = DETECTOR_SOURCE.exec(rel.replace(/\\/g, "/"));
  const pkg = m?.[1]?.toLowerCase();
  return pkg && !LOCKED_PACKAGES.has(pkg) ? pkg : null;
}

export function hasCompanionTest(pkg: string, dirtyRels: readonly string[]): boolean {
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

export function stripHarmlessRedirects(cmd: string): string {
  return cmd.replace(/\d*>&\s*\d+/g, " ").replace(/\d*>>?\s*\/dev\/null(?![\w/.-])/g, " ");
}
