import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Finding, ScannerRun, Severity } from "./types.js";

function has(bin: string): boolean {
  return spawnSync(bin, ["--version"], { stdio: "ignore" }).status !== null;
}

function skipped(name: string, note: string): ScannerRun {
  return { name, status: "skipped", note, findings: [] };
}

export function runGitleaks(root: string): ScannerRun {
  const name = "gitleaks";
  if (!has("gitleaks")) return skipped(name, "not installed (brew install gitleaks)");
  const report = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "vibefort-")), "gitleaks.json");
  spawnSync("gitleaks", ["detect", "--source", root, "--report-format", "json", "--report-path", report, "--no-banner"], { encoding: "utf8" });
  try {
    const leaks = JSON.parse(fs.readFileSync(report, "utf8") || "[]") as any[];
    return { name, status: "ran", findings: leaks.map((l) => ({
      id: "gitleaks-secret",
      category: "security" as const,
      severity: "critical" as const,
      title: `Secret in git history: ${l.Description ?? l.RuleID}`,
      why: "Secrets committed to git stay readable in history even after the file is edited.",
      fix: "Rotate the key. History cleanup (git filter-repo) is optional; rotation is what protects you.",
      file: l.File,
      line: l.StartLine,
    })) };
  } catch (e) {
    return { name, status: "failed", note: String(e), findings: [] };
  }
}

/** Rules that fire on harmless seed data (a bcrypt hash is not a secret). */
const NOISY_SEMGREP_RULES = /detected-bcrypt-hash/;

function shorten(s: string, max = 110): string {
  return s.length <= max ? s : s.slice(0, max - 1).trimEnd() + "…";
}

export function runSemgrep(root: string): ScannerRun {
  const name = "semgrep";
  if (!has("semgrep")) return skipped(name, "not installed (brew install semgrep)");
  const r = spawnSync("semgrep", ["scan", "--config", "auto", "--json", "--quiet", root], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  try {
    const json = JSON.parse(r.stdout);
    const sev: Record<string, Severity> = { ERROR: "high", WARNING: "medium", INFO: "low" };
    return { name, status: "ran", findings: (json.results ?? []).filter((x: any) => !NOISY_SEMGREP_RULES.test(x.check_id)).map((x: any) => ({
      id: `semgrep:${x.check_id}`,
      category: "security" as const,
      severity: sev[x.extra?.severity] ?? "low",
      title: shorten(x.extra?.message?.split("\n")[0] ?? x.check_id),
      why: "Insecure code pattern detected by static analysis.",
      fix: x.extra?.fix ?? "See the rule documentation for remediation.",
      file: path.relative(root, x.path),
      line: x.start?.line,
    })) };
  } catch (e) {
    return { name, status: "failed", note: String(e), findings: [] };
  }
}

export function runNpmAudit(root: string): ScannerRun {
  const name = "npm audit";
  if (!fs.existsSync(path.join(root, "package-lock.json"))) return skipped(name, "no package-lock.json");
  const r = spawnSync("npm", ["audit", "--omit=dev", "--json"], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  try {
    return { name, status: "ran", findings: parseNpmAudit(JSON.parse(r.stdout)) };
  } catch (e) {
    return { name, status: "failed", note: String(e), findings: [] };
  }
}

function advisoryTitle(v: any): string | undefined {
  const via = (v.via ?? []).find((x: any) => typeof x === "object" && x.title);
  return via?.title;
}

export function parseNpmAudit(json: any): Finding[] {
  const sev: Record<string, Severity> = { critical: "critical", high: "high", moderate: "medium", low: "low" };
  return Object.values<any>(json.vulnerabilities ?? {}).map((v) => ({
    id: "vulnerable-dependency",
    category: "security" as const,
    severity: sev[v.severity] ?? "low",
    title: `Vulnerable dependency: ${v.name} (${v.severity})${advisoryTitle(v) ? ` — ${advisoryTitle(v)}` : ""}`,
    why: "A package with a known vulnerability is in your production dependencies.",
    fix: v.fixAvailable ? "Run npm audit fix or upgrade the package." : "No automatic fix; replace or patch the package.",
    file: "package.json",
  }));
}

export function runOsv(root: string): ScannerRun {
  const name = "osv-scanner";
  if (!has("osv-scanner")) return skipped(name, "not installed (brew install osv-scanner)");
  const r = spawnSync("osv-scanner", ["scan", "source", "--format", "json", "-r", root], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  try {
    const json = JSON.parse(r.stdout || "{}");
    const findings: Finding[] = [];
    for (const res of json.results ?? [])
      for (const pkg of res.packages ?? []) {
        if (!pkg.vulnerabilities?.length) continue;
        const devOnly = (pkg.dependency_groups ?? []).length > 0 && (pkg.dependency_groups as string[]).every((g) => g === "dev");
        const sev = devOnly ? "low" : pkg.groups?.some((g: any) => Number(g.max_severity) >= 9) ? "critical" : pkg.groups?.some((g: any) => Number(g.max_severity) >= 7) ? "high" : "medium";
        findings.push({
          id: "osv-vulnerable-package",
          category: "security",
          severity: sev,
          title: `${pkg.package.name}@${pkg.package.version}${devOnly ? " (dev only)" : ""}: ${pkg.vulnerabilities.length} known vulnerabilities (${pkg.vulnerabilities.slice(0, 3).map((v: any) => v.id).join(", ")})`,
          why: "A dependency has published security advisories.",
          fix: "Upgrade to a patched version.",
          file: path.relative(root, res.source?.path ?? "") || undefined,
        });
      }
    return { name, status: "ran", findings };
  } catch (e) {
    return { name, status: "failed", note: String(e), findings: [] };
  }
}

export function runExternalScanners(root: string): ScannerRun[] {
  return [runGitleaks(root), runSemgrep(root), runNpmAudit(root), runOsv(root)];
}
