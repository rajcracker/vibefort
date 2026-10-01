import { LABELS } from "./score.js";
import type { ScanResult } from "./scan.js";
import type { Category } from "./types.js";

export function toMarkdown(r: ScanResult, name = r.root.split("/").pop() ?? "app"): string {
  const { score: s } = r;
  const lines = [
    `# ${name} — Vibefort Scan`,
    `${r.scannedAt.slice(0, 10)}`,
    "",
    "## Summary",
    `**Overall score: ${s.overall}/100.** ${s.counts.critical} critical, ${s.counts.high} high, ${s.counts.medium} medium, ${s.counts.low} low.`,
    "",
    "## Scores",
    ...(Object.keys(LABELS) as Category[]).map((c) => `- ${LABELS[c]}: ${s.categories[c] ?? "not measured yet"}`),
    "",
    "## Issues",
  ];
  if (!r.findings.length) lines.push("No issues found.");
  for (const f of r.findings) {
    lines.push(`### [${f.severity.toUpperCase()}] ${f.title}`);
    if (f.file) lines.push(`\`${f.file}${f.line ? `:${f.line}` : ""}\``);
    lines.push(`- **Why it matters:** ${f.why}`, `- **Fix:** ${f.fix}`, "");
  }
  lines.push("## Scanners");
  for (const sc of r.scanners) lines.push(`- ${sc.name}: ${sc.status}${sc.note ? ` (${sc.note})` : ""}`);
  return lines.join("\n") + "\n";
}

export function toTerminal(r: ScanResult): string {
  const { score: s } = r;
  const out = [`\nVibefort Scan — ${r.root}`, `Score: ${s.overall}/100  (${s.counts.critical} critical, ${s.counts.high} high, ${s.counts.medium} medium, ${s.counts.low} low)\n`];
  for (const c of Object.keys(LABELS) as Category[]) out.push(`  ${LABELS[c].padEnd(12)} ${s.categories[c] ?? "n/a"}`);
  out.push("");
  for (const f of r.findings) out.push(`  [${f.severity.toUpperCase().padEnd(8)}] ${f.title}${f.file ? `  (${f.file}${f.line ? `:${f.line}` : ""})` : ""}`);
  const skipped = r.scanners.filter((x) => x.status !== "ran");
  if (skipped.length) out.push("", ...skipped.map((x) => `  ${x.name}: ${x.status}${x.note ? ` — ${x.note}` : ""}`));
  return out.join("\n") + "\n";
}
