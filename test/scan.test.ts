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

import { execFileSync } from "node:child_process";
import { dedupe } from "../src/scan.js";
import { score } from "../src/score.js";

describe("false-positive fixes found on real repos", () => {
  const nextPkg = JSON.stringify({ scripts: { test: "vitest run" }, dependencies: { next: "15" } });
  const openai = 'fetch("https://api.openai.com/v1/embeddings")';

  it("Next.js: server lib code is not browser code, components and 'use client' files are", () => {
    const root = makeApp({ "package.json": nextPkg, "lib/embeddings.ts": openai, "components/Chat.tsx": openai, "app/widget.tsx": `"use client";\n${openai}` });
    const files = scan(root, { external: false }).findings.filter((f) => f.id === "ai-call-from-browser").map((f) => f.file).sort();
    expect(files).toEqual(["app/widget.tsx", "components/Chat.tsx"]);
  });

  it("git: ignored .env is not flagged, tracked .env with values is", () => {
    const secret = "sk-" + "b".repeat(40);
    const root = makeApp({ "package.json": nextPkg, ".gitignore": ".env\n", ".env": `KEY=${secret}`, ".env.production": `KEY=${secret}`, "src/a.ts": "" });
    execFileSync("git", ["init", "-q"], { cwd: root });
    execFileSync("git", ["add", "-f", ".gitignore", "package.json", ".env.production", "src/a.ts"], { cwd: root });
    const found = scan(root, { external: false }).findings;
    expect(found.filter((f) => f.id === "hardcoded-secret").map((f) => f.file)).toEqual([".env.production"]);
    expect(found.filter((f) => f.id === "env-file-committed").map((f) => f.file)).toEqual([".env.production"]);
  });

  it("Prisma without migrations is a data-safety finding and enables the data score", () => {
    const root = makeApp({ "package.json": JSON.stringify({ dependencies: { "@prisma/client": "6" } }), "prisma/schema.prisma": "datasource db { provider = \"postgresql\" }" });
    const r = scan(root, { external: false });
    expect(r.findings.map((f) => f.id)).toContain("no-migrations");
    expect(r.score.categories.data).toBe(80);
  });

  it("dedupe removes identical findings only", () => {
    const f = { id: "x", title: "t", category: "security" as const, severity: "high" as const, why: "", fix: "", file: "a", line: 1 };
    expect(dedupe([f, { ...f }, { ...f, line: 2 }])).toHaveLength(2);
  });

  it("many repeats of one issue type do not zero the score", () => {
    const mk = (i: number) => ({ id: "vulnerable-dependency", title: `d${i}`, category: "security" as const, severity: "high" as const, why: "", fix: "" });
    const s = score(Array.from({ length: 30 }, (_, i) => mk(i)));
    expect(s.categories.security).toBe(60); // capped at 2x a single high (20 * 2)
  });
});

describe("CI detection", () => {
  it.each([".gitea/workflows/ci.yml", ".github/workflows/ci.yaml", ".gitlab-ci.yml", ".circleci/config.yml", "Jenkinsfile"])("recognises %s", (ci) => {
    const root = makeApp({ "package.json": "{}", [ci]: "x" });
    expect(ids(root)).not.toContain("no-ci");
  });
});
