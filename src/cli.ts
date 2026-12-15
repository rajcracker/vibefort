#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { homedir } from "node:os";
import { randomUUID } from "node:crypto";
import { createRequire } from "node:module";
import { Command } from "commander";
import { toMarkdown, toTerminal } from "./report.js";
import { scan } from "./scan.js";

const program = new Command();
const { version } = createRequire(import.meta.url)("../package.json");
program.name("vibefort").description("Fortify your vibe-coded app.").version(version);

program.command("install-id")
  .description("Show an optional local support ID. Nothing is sent to Vibefort.")
  .option("--create", "create a random ID for this user if absent")
  .option("--delete", "forget this user's ID")
  .action((opts: { create?: boolean; delete?: boolean }) => {
    const dir = path.join(homedir(), ".vibefort");
    const file = path.join(dir, "install-id");
    try {
      if (opts.create && opts.delete) throw new Error("Choose either --create or --delete.");
      if (opts.delete) {
        fs.rmSync(file, { force: true });
        console.log("No local support ID stored.");
        return;
      }
      if (opts.create && !fs.existsSync(file)) {
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        fs.writeFileSync(file, randomUUID() + "\n", { flag: "wx", mode: 0o600 });
      }
      if (!fs.existsSync(file)) {
        console.log("No local support ID. Run vibefort install-id --create to opt in.");
        return;
      }
      const id = fs.readFileSync(file, "utf8").trim();
      if (!/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/.test(id)) {
        throw new Error("Invalid support ID. Use --delete to remove it.");
      }
      console.log(id);
    } catch (error) {
      program.error((error as Error).message);
    }
  });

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
