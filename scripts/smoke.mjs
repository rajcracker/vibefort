import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "vibefort-smoke-"));
const pkg = JSON.parse(readFileSync("package.json", "utf8"));
function run(args, cwd = dir, expected = 0, env = process.env) {
  const result = spawnSync(process.execPath, args, { cwd, env, encoding: "utf8" });
  if (result.error) throw result.error;
  assert.equal(result.status, expected, result.stderr || result.stdout);
  return result.stdout.trim();
}

try {
  const [pack] = JSON.parse(run([process.env.npm_execpath, "pack", "--json",
    "--ignore-scripts", "--pack-destination", dir], process.cwd()));
  const files = pack.files.map(file => file.path);
  for (const file of ["LICENSE", "TRADEMARK.md", "COMMERCIAL.md", "dist/cli.js"]) {
    assert.ok(files.includes(file), file);
  }
  assert.ok(!files.some(file => /private\/|\.pdf$/i.test(file)));
  writeFileSync(join(dir, "package.json"), '{"name":"smoke","private":true}');
  run([process.env.npm_execpath, "install", "--ignore-scripts", "--no-fund",
    "--no-audit", "--prefer-offline", "./" + pack.filename]);
  const root = join(dir, "node_modules", "vibefort");
  const installed = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  assert.equal(installed.license, "SEE LICENSE IN LICENSE");
  const env = { ...process.env, USERPROFILE: dir, HOME: dir };
  const cli = (args, status) => run([join(root, installed.bin.vibefort), ...args], dir, status, env);
  assert.equal(cli(["--version"]), pkg.version);
  const scan = ["scan", ".", "--no-external", "--json"];
  const result = JSON.parse(cli([...scan, "-o", "audit"]));
  assert.ok(result.score.overall >= 0 && result.score.overall <= 100);
  assert.deepEqual(JSON.parse(readFileSync(join(dir, "audit/results.json"), "utf8")), result);
  assert.ok(readFileSync(join(dir, "audit/report.md"), "utf8").length);
  cli([...scan, "--fail-under", "0"]);
  cli([...scan, "--fail-under", "101"], 1);
  const idFile = join(dir, ".vibefort/install-id");
  assert.match(cli(["install-id"]), /No local/);
  assert.ok(!existsSync(idFile));
  const id = cli(["install-id", "--create"]);
  assert.match(id, /^[a-f0-9-]{36}$/);
  assert.equal(cli(["install-id", "--create"]), id);
  assert.equal(cli(["install-id"]), id);
  assert.ok(!cli(scan).includes(id));
  cli(["install-id", "--delete"]);
  assert.ok(!existsSync(idFile));
  console.log("Verified package installation, version, scans, reports, exit codes and local ID.");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
