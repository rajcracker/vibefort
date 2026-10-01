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
    const penalty = findings.filter((f) => f.category === c).reduce((s, f) => s + PENALTY[f.severity], 0);
    categories[c] = Math.max(0, 100 - penalty);
  }
  const totalWeight = MEASURED.reduce((s, c) => s + WEIGHTS[c], 0);
  const overall = Math.round(MEASURED.reduce((s, c) => s + (categories[c] as number) * WEIGHTS[c], 0) / totalWeight);
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  return { overall, categories, counts };
}
