import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import type { SourceFile } from "./types.js";

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", ".vercel", ".turbo", "coverage", "audit"]);
const TEXT_EXT = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".json", ".sql", ".prisma", ".yml", ".yaml", ".toml", ".md", ".html", ".env", ""]);
const MAX_BYTES = 1_000_000;

export function walk(root: string): SourceFile[] {
  const out: SourceFile[] = [];
  const visit = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) visit(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name);
      const isEnv = entry.name === ".env" || entry.name.startsWith(".env.");
      if (!isEnv && !TEXT_EXT.has(ext)) continue;
      if (fs.statSync(abs).size > MAX_BYTES) continue;
      out.push({
        rel: path.relative(root, abs).split(path.sep).join("/"),
        abs,
        content: fs.readFileSync(abs, "utf8"),
      });
    }
  };
  visit(root);
  return out;
}

export function readPackageJson(root: string): Record<string, any> | null {
  try {
    return JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
  } catch {
    return null;
  }
}

export function gitTracked(root: string): Set<string> | null {
  const r = spawnSync("git", ["-C", root, "ls-files", "-z"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (r.status !== 0) return null;
  return new Set(r.stdout.split("\0").filter(Boolean));
}
