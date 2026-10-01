import type { Check, Finding } from "../types.js";
import { allDeps } from "./util.js";

export const noTests: Check = ({ files, pkg }) => {
  const hasTestFiles = files.some((f) => /\.(test|spec)\.(t|j)sx?$|(^|\/)(tests?|__tests__|e2e)\//.test(f.rel));
  const script = pkg?.scripts?.test;
  const realScript = typeof script === "string" && !/no test specified/.test(script);
  const out: Finding[] = [];
  if (!hasTestFiles)
    out.push({
      id: "no-test-files",
      category: "tests",
      severity: "high",
      title: "No test files found",
      why: "Without tests, every AI-generated change can silently break sign-up, login or payments.",
      fix: "Add Playwright tests for critical journeys and Vitest tests for business logic.",
    });
  if (!realScript)
    out.push({
      id: "no-test-script",
      category: "tests",
      severity: "medium",
      title: 'No "test" script in package.json',
      why: "CI and developers have no single command to run the safety net.",
      fix: 'Add "test": "vitest run" to package.json scripts.',
      file: "package.json",
    });
  return out;
};

const CI_FILES = /^\.(github|gitea|forgejo)\/workflows\/.*\.ya?ml$|^\.gitlab-ci\.ya?ml$|^\.circleci\/config\.yml$|^azure-pipelines\.ya?ml$|^bitbucket-pipelines\.yml$|^Jenkinsfile$/;

export const noCi: Check = ({ files }) => {
  const hasCi = files.some((f) => CI_FILES.test(f.rel));
  return hasCi
    ? []
    : [
        {
          id: "no-ci",
          category: "deployment",
          severity: "high",
          title: "No CI configuration found",
          why: "Nothing blocks a broken or insecure change from reaching production.",
          fix: "Add a GitHub Actions workflow running lint, type checks and tests on every push, and protect main.",
        } satisfies Finding,
      ];
};

const ERROR_TRACKERS = ["@sentry/react", "@sentry/nextjs", "@sentry/node", "@sentry/browser", "@sentry/vue", "@sentry/sveltekit", "@bugsnag/js", "@datadog/browser-rum", "logrocket", "posthog-js", "@highlight-run/next"];

export const noErrorTracking: Check = ({ pkg }) => {
  if (!pkg) return [];
  const deps = allDeps(pkg);
  return ERROR_TRACKERS.some((d) => deps.has(d))
    ? []
    : [
        {
          id: "no-error-tracking",
          category: "deployment",
          severity: "medium",
          title: "No error tracking package installed",
          why: "You only learn about production errors when users complain.",
          fix: "Install Sentry (npx @sentry/wizard@latest) and alert the founder on new errors.",
          file: "package.json",
        } satisfies Finding,
      ];
};

export const noMigrations: Check = ({ files }) => {
  const usesSupabase = files.some((f) => /supabase/i.test(f.rel)) || files.some((f) => /@supabase\/supabase-js/.test(f.content) && f.rel === "package.json");
  if (!usesSupabase) return [];
  const has = files.some((f) => /(^|\/)supabase\/migrations\/.*\.sql$/.test(f.rel));
  return has
    ? []
    : [
        {
          id: "no-migrations",
          category: "data",
          severity: "high",
          title: "No version-controlled Supabase migrations",
          why: "Schema changes made in the dashboard can't be reviewed, reproduced, or restored on a staging project.",
          fix: "Run `supabase db pull` to capture the live schema, and make all future changes through `supabase migration new`.",
        } satisfies Finding,
      ];
};

export const noPrismaMigrations: Check = ({ files }) => {
  if (!files.some((f) => /(^|\/)prisma\/schema\.prisma$/.test(f.rel))) return [];
  return files.some((f) => /(^|\/)prisma\/migrations\/.*\.sql$/.test(f.rel))
    ? []
    : [
        {
          id: "no-migrations",
          category: "data",
          severity: "high",
          title: "Prisma schema has no committed migrations",
          why: "Without migration history the database can't be rebuilt or restored on staging, and `db push` can silently drop data.",
          fix: "Baseline the live schema with `prisma migrate diff`/`migrate resolve`, then use `prisma migrate dev` for every change.",
          file: "prisma/schema.prisma",
        } satisfies Finding,
      ];
};
