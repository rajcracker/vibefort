import type { Category, Finding, Severity } from "./types.js";

export const WEIGHTS: Record<Category, number> = { security: 35, tests: 20, data: 20, deployment: 15, performance: 10 };
export const LABELS: Record<Category, string> = { security: "Security", tests: "Tests", data: "Data safety", deployment: "Deployment", performance: "Performance" };
const PENALTY: Record<Severity, number> = { critical: 30, high: 20, medium: 10, low: 4 };
/** Categories vibefort can measure so far. Performance needs Lighthouse (not built yet). */
const MEASURABLE: Category[] = ["security", "tests", "data", "deployment"];

export interface Score {
  overall: number;
  categories: Record<Category, number | null>;
  counts: Record<Severity, number>;
}

/** `applicable` drops categories that don't apply to the app (e.g. data safety for a static site). */
export function score(findings: Finding[], applicable: Category[] = MEASURABLE): Score {
  const MEASURED = MEASURABLE.filter((c) => applicable.includes(c));
  const categories = {} as Record<Category, number | null>;
  for (const c of Object.keys(WEIGHTS) as Category[]) {
    if (!MEASURED.includes(c)) { categories[c] = null; continue; }
    const penalty = categoryPenalty(findings.filter((f) => f.category === c));
    categories[c] = Math.max(0, 100 - penalty);
  }
  const totalWeight = MEASURED.reduce((s, c) => s + WEIGHTS[c], 0);
  const overall = Math.round(MEASURED.reduce((s, c) => s + (categories[c] as number) * WEIGHTS[c], 0) / totalWeight);
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  return { overall, categories, counts };
}

/**
 * Repeats of the same issue type count less: the first is full price, each further one 30%, capped at 2x.
 * 40 vulnerable dependencies shouldn't read as 40 unrelated problems.
 */
function categoryPenalty(findings: Finding[]): number {
  const byId = new Map<string, Finding[]>();
  for (const f of findings) byId.set(f.id.split(":")[0], [...(byId.get(f.id.split(":")[0]) ?? []), f]);
  let total = 0;
  for (const group of byId.values()) {
    const sorted = group.map((f) => PENALTY[f.severity]).sort((a, b) => b - a);
    const raw = sorted[0] + sorted.slice(1).reduce((s, p) => s + p * 0.3, 0);
    total += Math.min(raw, sorted[0] * 2);
  }
  return total;
}
