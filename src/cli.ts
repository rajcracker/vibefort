#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { Command } from "commander";
import { toMarkdown, toTerminal } from "./report.js";
import { scan } from "./scan.js";

const program = new Command();
program.name("vibefort").description("Fortify your vibe-coded app.").version("0.1.0");

program
  .command("scan")
  .description("Scan an app and produce a scored report card")
  .argument("[path]", "app directory", ".")
  .option("-o, --out <dir>", "write results.json and report.md to this directory")
  .option("--json", "print JSON to stdout")
  .option("--no-external", "skip gitleaks/semgrep/npm audit, run built-in checks only")
  .option("--fail-under <score>", "exit with code 1 if the score is below this value", parseInt)
  .action((target: string, opts: { out?: string; json?: boolean; external: boolean; failUnder?: number }) => {
    try {
      const result = scan(target, { external: opts.external });
      if (opts.out) {
        fs.mkdirSync(opts.out, { recursive: true });
        fs.writeFileSync(path.join(opts.out, "results.json"), JSON.stringify(result, null, 2));
        fs.writeFileSync(path.join(opts.out, "report.md"), toMarkdown(result));
      }
      process.stdout.write(opts.json ? JSON.stringify(result, null, 2) + "\n" : toTerminal(result));
      if (opts.failUnder !== undefined && result.score.overall < opts.failUnder) process.exitCode = 1;
    } catch (e) {
      console.error(`vibefort: ${(e as Error).message}`);
      process.exitCode = 2;
    }
  });

program.parse();
