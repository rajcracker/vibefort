import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parseNpmAudit } from "../src/scanners.js";
import { scan } from "../src/scan.js";

function makeApp(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vf-test-"));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), content);
  }
  return root;
}
const ids = (root: string) => scan(root, { external: false }).findings.map((f) => f.id);

describe("custom checks", () => {
  it("flags a typical insecure vibe-coded app", () => {
    const fakeKey = "sk-" + "a".repeat(40);
    const root = makeApp({
      "package.json": JSON.stringify({ scripts: { test: 'echo "Error: no test specified" && exit 1' }, dependencies: { "@supabase/supabase-js": "2" } }),
      "src/lib/supabase.ts": "const k = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY; // service_role",
      "src/ai.ts": `fetch("https://api.openai.com/v1/chat/completions", { headers: { Authorization: "Bearer ${fakeKey}" } })`,
      ".env": "VITE_SECRET=abc123",
      "supabase/migrations/001.sql": "create table public.projects (id uuid primary key);",
    });
    const found = ids(root);
    for (const id of ["service-role-in-client", "public-env-secret", "hardcoded-secret", "ai-call-from-browser", "env-file-committed", "table-without-rls", "no-test-files", "no-test-script", "no-ci", "no-error-tracking"])
      expect(found).toContain(id);
    const s = scan(root, { external: false }).score;
    expect(s.categories.security).toBe(0);
    expect(s.overall).toBeLessThan(60);
  });

  it("scores a healthy app high", () => {
    const root = makeApp({
      "package.json": JSON.stringify({ scripts: { test: "vitest run" }, dependencies: { "@sentry/react": "8", "@supabase/supabase-js": "2" } }),
      ".gitignore": ".env\n",
      ".github/workflows/ci.yml": "name: CI",
      "src/app.test.ts": "",
      "supabase/migrations/001.sql": "create table public.projects (id uuid);\nalter table public.projects enable row level security;",
    });
    const r = scan(root, { external: false });
    expect(r.findings).toEqual([]);
    expect(r.score.overall).toBe(100);
  });

  it("does not flag service-role use in server code", () => {
    const root = makeApp({
      "package.json": JSON.stringify({ scripts: { test: "vitest run" } }),
      "supabase/functions/admin/index.ts": "const k = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')",
      "app/api/admin/route.ts": "process.env.SUPABASE_SERVICE_ROLE_KEY",
    });
    expect(ids(root)).not.toContain("service-role-in-client");
  });

  it("ignores .env.example and non-git-ignored .env without values", () => {
    const root = makeApp({ ".env.example": "VITE_API_URL=\nSTRIPE_KEY=", "package.json": "{}" });
    expect(ids(root)).not.toContain("env-file-committed");
  });

  it("rejects a missing directory", () => {
    expect(() => scan("/definitely/not/here")).toThrow(/Not a directory/);
  });
});

describe("npm audit parsing", () => {
  it("maps severities", () => {
    const f = parseNpmAudit({ vulnerabilities: { foo: { name: "foo", severity: "moderate", fixAvailable: true } } });
    expect(f[0]).toMatchObject({ severity: "medium", category: "security" });
  });
});

import { dedupeAdvisories } from "../src/scan.js";
import type { Finding } from "../src/types.js";

describe("dedupeAdvisories", () => {
  const f = (id: string, title: string): Finding => ({ id, title, category: "security", severity: "high", why: "", fix: "" });
  it("drops osv findings already reported by npm audit, keeps others", () => {
    const out = dedupeAdvisories([
      f("vulnerable-dependency", "Vulnerable dependency: next (critical) — RCE"),
      f("osv-vulnerable-package", "next@16.3.3: 1 known vulnerabilities (X)"),
      f("osv-vulnerable-package", "@scope/pkg@1.0.0: 2 known vulnerabilities (Y)"),
    ]);
    expect(out.map((x) => x.title)).toEqual(["Vulnerable dependency: next (critical) — RCE", "@scope/pkg@1.0.0: 2 known vulnerabilities (Y)"]);
  });
});
