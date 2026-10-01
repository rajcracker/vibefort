import type { Check, Finding } from "../types.js";
import { isClientCode, lineOf } from "./util.js";

export const serviceRoleInClient: Check = ({ files, pkg }) => {
  const out: Finding[] = [];
  for (const f of files.filter((x) => isClientCode(x, pkg))) {
    const m = /service[_-]role|SERVICE_?ROLE|serviceRoleKey/.exec(f.content);
    if (!m) continue;
    out.push({
      id: "service-role-in-client",
      category: "security",
      severity: "critical",
      title: "Supabase service-role key referenced in client-side code",
      why: "The service-role key bypasses all row-level security. If it ships to the browser, anyone can read and change every row.",
      fix: "Move this logic to a server-only context (Edge Function or route handler), then rotate the key.",
      file: f.rel,
      line: lineOf(f.content, m.index),
    });
  }
  return out;
};

export const publicEnvSecrets: Check = ({ files }) => {
  const out: Finding[] = [];
  const re = /\b((?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|OPENAI|ANTHROPIC)[A-Z0-9_]*)\b/g;
  for (const f of files) {
    if (!/\.(tsx?|jsx?|env.*|vue|svelte)$|(^|\/)\.env/.test(f.rel)) continue;
    if (/(^|\/)(tests?|__tests__)\/|\.(test|spec)\./.test(f.rel)) continue;
    for (const m of f.content.matchAll(re)) {
      out.push({
        id: "public-env-secret",
        category: "security",
        severity: "high",
        title: `Secret-looking variable with a browser-exposed prefix: ${m[1]}`,
        why: "Variables with NEXT_PUBLIC_, VITE_ or similar prefixes are bundled into the browser and visible to everyone.",
        fix: "Rename it without the public prefix and read it only on the server.",
        file: f.rel,
        line: lineOf(f.content, m.index!),
      });
    }
  }
  return out;
};

const SECRET_PATTERNS: [string, RegExp][] = [
  ["OpenAI/Anthropic-style API key", /\bsk-[A-Za-z0-9_-]{24,}\b/],
  ["Stripe live secret key", /\bsk_live_[A-Za-z0-9]{16,}\b/],
  ["AWS access key id", /\bAKIA[0-9A-Z]{16}\b/],
  ["Private key block", /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/],
];

export const hardcodedSecrets: Check = ({ files, tracked }) => {
  const out: Finding[] = [];
  for (const f of files) {
    // Untracked files (e.g. a git-ignored .env) never reach the repo; history is covered by gitleaks.
    if (tracked && !tracked.has(f.rel)) continue;
    if (/\.(md|lock)$/.test(f.rel) || /\.env\.example$/.test(f.rel)) continue;
    for (const [label, re] of SECRET_PATTERNS) {
      const m = re.exec(f.content);
      if (!m) continue;
      out.push({
        id: "hardcoded-secret",
        category: "security",
        severity: "critical",
        title: `Hardcoded secret: ${label}`,
        why: "Secrets in source are exposed to anyone with repo or browser access, and stay in git history.",
        fix: "Move it to an environment variable, rotate the key, then clean git history if needed.",
        file: f.rel,
        line: lineOf(f.content, m.index),
      });
    }
  }
  return out;
};

export const aiCallsFromBrowser: Check = ({ files, pkg }) => {
  const out: Finding[] = [];
  const re = /api\.openai\.com|api\.anthropic\.com|dangerouslyAllowBrowser/;
  for (const f of files.filter((x) => isClientCode(x, pkg))) {
    const m = re.exec(f.content);
    if (!m) continue;
    out.push({
      id: "ai-call-from-browser",
      category: "security",
      severity: "high",
      title: "AI provider API called directly from the browser",
      why: "The API key must be in the browser to do this, so anyone can steal it and run up your bill.",
      fix: "Proxy the call through a server endpoint with auth, input validation and rate limiting.",
      file: f.rel,
      line: lineOf(f.content, m.index),
    });
  }
  return out;
};

export const envFileCommitted: Check = ({ files, tracked }) => {
  const gitignore = files.find((f) => f.rel === ".gitignore")?.content ?? "";
  const ignoresEnv = /^\s*\.env(\*|\.\*)?\s*$/m.test(gitignore);
  return files
    .filter((f) => /(^|\/)\.env(\.[a-z]+)?$/.test(f.rel) && !/\.(example|sample|template)$/.test(f.rel))
    .filter((f) => (tracked ? tracked.has(f.rel) : !ignoresEnv) && /=\s*\S/.test(f.content))
    .map<Finding>((f) => ({
      id: "env-file-committed",
      category: "security",
      severity: "high",
      title: `Environment file with values is committed: ${f.rel}`,
      why: "Committed .env files leak credentials to everyone with repo access and persist in history.",
      fix: "Add .env to .gitignore, remove it from git (git rm --cached), and rotate every value in it.",
      file: f.rel,
    }));
};

/** Tables created in migrations that never enable RLS. */
export const missingRls: Check = ({ files }) => {
  const sqlFiles = files.filter((f) => /(^|\/)supabase\/migrations\/.*\.sql$/.test(f.rel));
  const allSql = sqlFiles.map((f) => f.content).join("\n");
  const out: Finding[] = [];
  const created = /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?"?([a-z_][a-z0-9_]*)"?/gi;
  const seen = new Set<string>();
  for (const f of sqlFiles) {
    for (const m of f.content.matchAll(created)) {
      const t = m[1].toLowerCase();
      if (seen.has(t)) continue;
      seen.add(t);
      const rls = new RegExp(`alter\\s+table\\s+(?:only\\s+)?(?:public\\.)?"?${t}"?\\s+enable\\s+row\\s+level\\s+security`, "i");
      if (rls.test(allSql)) continue;
      out.push({
        id: "table-without-rls",
        category: "security",
        severity: "critical",
        title: `Table "${t}" has no row-level security`,
        why: "With the public anon key, anyone can read and write this table through the Supabase API.",
        fix: `alter table public.${t} enable row level security; then add owner-only policies.`,
        file: f.rel,
        line: m.index === undefined ? undefined : f.content.slice(0, m.index).split("\n").length,
      });
    }
  }
  return out;
};
