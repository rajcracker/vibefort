<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/npm/vibefort@0.1.0/assets/logo-dark.png">
    <img alt="Vibefort" src="https://cdn.jsdelivr.net/npm/vibefort@0.1.0/assets/logo-light.png" width="360">
  </picture>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/vibefort"><strong>View on npm</strong></a> ·
  <a href="https://vibefort.netlify.app">Website</a> ·
  <a href="https://github.com/rajcracker/vibefort/releases/latest">Latest release</a> ·
  <a href="https://github.com/rajcracker/vibefort">GitHub</a>
</p>

Vibefort scans AI-built apps (Lovable, Bolt, Cursor, v0, Replit, Claude Code) for security, test, deployment and data-safety gaps, and produces a scored report card.

**Free for personal, non-commercial use.** For company projects, client work
or integration into a product, [request a commercial license](COMMERCIAL.md).

## Quick start

Open a terminal in your project folder with Node.js 18 or newer and npm installed.
Run the [Vibefort npm package](https://www.npmjs.com/package/vibefort) without a global install.

```bash
npx vibefort@latest scan .
```

The scan prints a score out of 100 and ranks findings by severity. To see
suggested fixes, save a report and open `audit/report.md`.

## More commands

```bash
npx vibefort scan ./my-app
npx vibefort scan ./my-app -o audit/          # also writes audit/results.json and audit/report.md
npx vibefort scan ./my-app --fail-under 85    # exit 1 below a score (for CI)
npx vibefort scan ./my-app --no-external      # built-in checks only
```

## What it checks

Built-in checks (no extra tools needed):

- Supabase service-role key in client code
- Secret-looking variables with browser-exposed prefixes (`NEXT_PUBLIC_`, `VITE_`)
- Hardcoded API keys and private keys
- AI provider calls made directly from the browser
- `.env` files with values that aren't git-ignored
- Supabase tables created in migrations without row-level security
- Missing tests, test script, CI workflow, error tracking, and migrations

If installed, it also runs **gitleaks**, **semgrep** and **npm audit**, and marks any missing tool as skipped.

Scores cover Security (35%), Tests (20%), Data safety (20%) and Deployment (15%). Performance (10%) is not measured yet; weights are renormalized until it is.

## Downloads and privacy

[![Monthly npm downloads](https://img.shields.io/npm/dm/vibefort)](https://www.npmjs.com/package/vibefort)

The counter includes repeat downloads. Vibefort sends no install or usage
telemetry. By default, no support ID is created. For support, you can generate
a random ID stored in your user profile at `~/.vibefort/install-id` and share
it yourself. It is shared across CLI versions on that profile.

```bash
vibefort install-id --create
vibefort install-id           # show the ID without creating one
vibefort install-id --delete
```

## Development

Use Node.js 24 for development. The packaged CLI supports Node.js 18 and later.

```bash
npm ci
npm run dev -- scan ./some-app
npm test
npm run build
npm run smoke
```

## Sponsor Vibefort

Want to help fund new checks and ongoing maintenance? Email
[realmind.in@gmail.com](mailto:realmind.in@gmail.com?subject=Sponsor%20Vibefort)
to discuss sponsoring Vibefort.

## License

The [Vibefort Non-Commercial License](LICENSE) allows personal use, private
changes and contributions. Redistribution and commercial use require written
permission. The [Vibefort name and artwork](TRADEMARK.md) are reserved.

See the [contribution guide](https://github.com/rajcracker/vibefort/blob/main/CONTRIBUTING.md)
before opening a pull request. Please [report vulnerabilities privately](https://github.com/rajcracker/vibefort/security/advisories/new).
