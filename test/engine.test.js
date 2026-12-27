"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const engine = require("../src/index.js");
const CLI_PATH = path.resolve(__dirname, "..", "bin", "cli.js");

test("analyze detects all 11 vulnerabilities in VULNERABLE_SAMPLE and builds SARIF 2.1.0", () => {
  const report = engine.analyze(engine.VULNERABLE_SAMPLE);
  assert.equal(report.findings.length, 11);
  assert.equal(report.counts.CRITICAL, 6);
  assert.equal(report.counts.HIGH, 4);
  assert.equal(report.counts.MEDIUM, 1);
  assert.equal(report.grade, "BLOCKED");
  assert.equal(report.sarif.version, "2.1.0");
  assert.equal(report.sarif.runs[0].results.length, 11);
  assert.ok(report.patchedYaml.includes("permissions:"), "Patched YAML should include hardened permissions");
});

test("analyze scores HARDENED_SAMPLE with zero CRITICAL or HIGH findings", () => {
  const report = engine.analyze(engine.HARDENED_SAMPLE);
  assert.equal(report.counts.CRITICAL, 0);
  assert.equal(report.counts.HIGH, 0);
  assert.ok(report.score >= 90);
});

test("CLI --demo, --demo --json, --sarif, file input, and --fail-on gate work end-to-end", () => {
  const out = execFileSync(process.execPath, [CLI_PATH, "--demo"], { encoding: "utf8" });
  assert.match(out, /CRITICAL=6/);
  assert.match(out, /GHA-002/);

  const demoJson = JSON.parse(
    execFileSync(process.execPath, [CLI_PATH, "--demo", "--json"], { encoding: "utf8" })
  );
  assert.equal(demoJson.report.counts.CRITICAL, 6);

  const sarif = JSON.parse(
    execFileSync(process.execPath, [CLI_PATH, "--demo", "--sarif"], { encoding: "utf8" })
  );
  assert.equal(sarif.version, "2.1.0");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "gha-audit-test-"));
  const wfPath = path.join(tmpDir, "ci.yml");
  const safePath = path.join(tmpDir, "safe.yml");
  try {
    fs.writeFileSync(wfPath, engine.VULNERABLE_SAMPLE, "utf8");
    fs.writeFileSync(safePath, engine.HARDENED_SAMPLE, "utf8");

    const blocked = spawnSync(process.execPath, [CLI_PATH, wfPath, "--fail-on", "critical", "--json"], {
      encoding: "utf8"
    });
    assert.equal(blocked.status, 2, "--fail-on critical should exit with code 2 on vulnerable workflow");

    const cleanJson = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, safePath, "--fail-on", "high", "--json"], { encoding: "utf8" })
    );
    assert.equal(cleanJson.report.counts.CRITICAL, 0);
    assert.equal(cleanJson.report.counts.HIGH, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
