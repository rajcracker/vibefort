import fs from "node:fs";
import path from "node:path";
import { CUSTOM_CHECKS } from "./checks/index.js";
import { runExternalScanners } from "./scanners.js";
import { score, type Score } from "./score.js";
import type { Finding, ScannerRun } from "./types.js";
import { readPackageJson, walk } from "./walk.js";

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
  const ctx = { root, files: walk(root), pkg: readPackageJson(root) };
  const custom: ScannerRun = { name: "vibefort checks", status: "ran", findings: CUSTOM_CHECKS.flatMap((c) => c(ctx)) };
  const scanners = [custom, ...(opts.external === false ? [] : runExternalScanners(root))];
  const findings = scanners.flatMap((s) => s.findings).sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
  return { root, scannedAt: new Date().toISOString(), score: score(findings), findings, scanners };
}
