function editDistance(a: string, b: string): number {
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0] ?? 0;
    prev[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const up = prev[j] ?? 0;
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      const swapped = i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1];
      prev[j] = Math.min(up + 1, (prev[j - 1] ?? 0) + 1, diag + (swapped ? 0 : cost));
      diag = up;
    }
  }
  return prev[b.length] ?? 0;
}

export function suggestClosest(input: string, candidates: Iterable<string>): string | undefined {
  const needle = input.toLowerCase();
  if (needle.replace(/^-+/, "").length < 2) return undefined;
  let best: string | undefined;
  let bestScore = Number.POSITIVE_INFINITY;
  for (const cand of candidates) {
    const hay = cand.toLowerCase();
    if (hay === needle) return cand;
    const bare = hay.replace(/^-+/, "");
    const bareNeedle = needle.replace(/^-+/, "");
    const dist = Math.min(editDistance(needle, hay), editDistance(bareNeedle, bare));
    const limit = Math.max(1, Math.min(3, Math.floor(bare.length / 3)));
    const prefixHit = bareNeedle.length >= 3 && bare.startsWith(bareNeedle);
    const score = prefixHit ? 0.5 : dist;
    if ((prefixHit || dist <= limit) && score < bestScore) {
      best = cand;
      bestScore = score;
    }
  }
  return best;
}

export function didYouMean(input: string, candidates: Iterable<string>): string {
  const hit = suggestClosest(input, candidates);
  return hit && hit !== input ? ` Did you mean '${hit}'?` : "";
}
