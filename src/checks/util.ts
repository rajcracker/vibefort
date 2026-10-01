import type { SourceFile } from "../types.js";

const SERVER_PATH = /(^|\/)(supabase\/functions|api|server|functions|scripts|migrations|test|tests|__tests__)\//;
const SERVER_FILE = /(route|server|middleware)\.(t|j)sx?$|\.(test|spec)\.(t|j)sx?$|\.config\.(t|j)s$/;
const CODE_EXT = /\.(tsx?|jsx?|mjs|vue|svelte)$/;

/** Heuristic: code that ships to the browser. */
export function isClientCode(f: SourceFile): boolean {
  if (!CODE_EXT.test(f.rel)) return false;
  if (SERVER_PATH.test(f.rel) || SERVER_FILE.test(f.rel)) return false;
  if (/^['"]use server['"]/m.test(f.content.slice(0, 200))) return false;
  return true;
}

export function lineOf(content: string, index: number): number {
  return content.slice(0, index).split("\n").length;
}

export function allDeps(pkg: Record<string, any> | null): Set<string> {
  return new Set([...Object.keys(pkg?.dependencies ?? {}), ...Object.keys(pkg?.devDependencies ?? {})]);
}
