import fs from "node:fs";
import path from "node:path";
import { CUSTOM_CHECKS } from "./checks/index.js";
import { runExternalScanners } from "./scanners.js";
import { allDeps } from "./checks/util.js";
import { score, type Score } from "./score.js";
import type { Category, Finding, ScannerRun } from "./types.js";
import { gitTracked, readPackageJson, walk } from "./walk.js";

export interface ScanResult {
  root: string;
  scannedAt: string;
  score: Score;
  findings: Finding[];
  scanners: ScannerRun[];
}

const ORDER = { critical: 0, high: 1, medium: 2, low: 3 } as const;

export function scan(target: string, opts: { external?: boolean } = {}): ScanResult {
  const root = path.resolve(target);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) throw new Error(`Not a directory: ${target}`);
  const ctx = { root, files: walk(root), pkg: readPackageJson(root), tracked: gitTracked(root) };
  const custom: ScannerRun = { name: "vibefort checks", status: "ran", findings: CUSTOM_CHECKS.flatMap((c) => c(ctx)) };
  const scanners = [custom, ...(opts.external === false ? [] : runExternalScanners(root))];
  const findings = dedupe(dedupeAdvisories(scanners.flatMap((s) => s.findings))).sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
  const applicable: Category[] = ["security", "tests", "deployment", ...(usesDatabase(ctx) ? (["data"] as Category[]) : [])];
  return { root, scannedAt: new Date().toISOString(), score: score(findings, applicable), findings, scanners };
}

const DB_DEPS = ["@supabase/supabase-js", "firebase", "firebase-admin", "@prisma/client", "prisma", "drizzle-orm", "mongoose", "mongodb", "pg", "mysql2", "@neondatabase/serverless", "@libsql/client", "typeorm", "sequelize"];

function usesDatabase(ctx: { files: { rel: string }[]; pkg: Record<string, any> | null }): boolean {
  const deps = allDeps(ctx.pkg);
  return DB_DEPS.some((d) => deps.has(d)) || ctx.files.some((f) => /(^|\/)supabase\/|\.sql$|(^|\/)prisma\/schema\.prisma$/.test(f.rel));
}

/** npm audit and osv-scanner often report the same package; keep the npm audit one (it carries the advisory title). */
export function dedupeAdvisories(findings: Finding[]): Finding[] {
  const audited = new Set(findings.filter((f) => f.id === "vulnerable-dependency").map((f) => /dependency: (\S+)/.exec(f.title)?.[1]));
  return findings.filter((f) => f.id !== "osv-vulnerable-package" || !audited.has(/^(@?[^@\s]+)@/.exec(f.title)?.[1]));
}

/** The same issue reported twice at the same place (e.g. a secret present in several commits). */
export function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  return findings.filter((f) => {
    const key = `${f.id}|${f.title}|${f.file}|${f.line}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
