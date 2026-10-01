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

export function runSemgrep(root: string): ScannerRun {
  const name = "semgrep";
  if (!has("semgrep")) return skipped(name, "not installed (brew install semgrep)");
  const r = spawnSync("semgrep", ["scan", "--config", "auto", "--json", "--quiet", root], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  try {
    const json = JSON.parse(r.stdout);
    const sev: Record<string, Severity> = { ERROR: "high", WARNING: "medium", INFO: "low" };
    return { name, status: "ran", findings: (json.results ?? []).map((x: any) => ({
      id: `semgrep:${x.check_id}`,
      category: "security" as const,
      severity: sev[x.extra?.severity] ?? "low",
      title: x.extra?.message?.split("\n")[0] ?? x.check_id,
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

export function parseNpmAudit(json: any): Finding[] {
  const sev: Record<string, Severity> = { critical: "critical", high: "high", moderate: "medium", low: "low" };
  return Object.values<any>(json.vulnerabilities ?? {}).map((v) => ({
    id: "vulnerable-dependency",
    category: "security" as const,
    severity: sev[v.severity] ?? "low",
    title: `Vulnerable dependency: ${v.name} (${v.severity})`,
    why: "A package with a known vulnerability is in your production dependencies.",
    fix: v.fixAvailable ? "Run npm audit fix or upgrade the package." : "No automatic fix; replace or patch the package.",
    file: "package.json",
  }));
}

export function runExternalScanners(root: string): ScannerRun[] {
  return [runGitleaks(root), runSemgrep(root), runNpmAudit(root)];
}
