import type { SourceFile } from "../types.js";

const SERVER_PATH = /(^|\/)(supabase\/functions|api|server|functions|scripts|migrations|test|tests|__tests__)\//;
const SERVER_FILE = /(route|server|middleware)\.(t|j)sx?$|\.(test|spec)\.(t|j)sx?$|\.config\.(t|j)s$/;
const CODE_EXT = /\.(tsx?|jsx?|mjs|vue|svelte)$/;

/** Heuristic: code that ships to the browser. */
export function isClientCode(f: SourceFile, pkg: Record<string, any> | null = null): boolean {
  if (!CODE_EXT.test(f.rel)) return false;
  if (SERVER_PATH.test(f.rel) || SERVER_FILE.test(f.rel)) return false;
  const head = f.content.slice(0, 300);
  if (/^\s*['"]use server['"]/m.test(head) || /['"]server-only['"]/.test(f.content)) return false;
  if (allDeps(pkg).has("next")) {
    // Next.js runs components on the server by default: only code that opts in, or lives in a components/hooks folder, ships to the browser.
    return /^\s*['"]use client['"]/m.test(head) || /(^|\/)(components|hooks)\//.test(f.rel);
  }
  return true;
}

export function lineOf(content: string, index: number): number {
  return content.slice(0, index).split("\n").length;
}

export function allDeps(pkg: Record<string, any> | null): Set<string> {
  return new Set([...Object.keys(pkg?.dependencies ?? {}), ...Object.keys(pkg?.devDependencies ?? {})]);
}
