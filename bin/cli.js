#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const engine = require("../src/index.js");

const SEV_RANK = { CRITICAL: 3, HIGH: 2, MEDIUM: 1, PASS: 0 };

function printHelp() {
  console.log([
    "gha-workflow-security-audit — Offline GitHub Actions Security & SHA-Pinning Auditor",
    "",
    "Usage:",
    "  gha-workflow-security-audit --demo [--sarif] [--patched] [--json]",
    "  gha-workflow-security-audit <workflow.yml> [--sarif] [--patched] [--fail-on critical|high|medium] [--json]",
    "",
    "Options:",
    "  --demo                Audit bundled vulnerable GitHub Actions workflow sample",
    "  --sarif               Emit SARIF 2.1.0 report JSON to stdout",
    "  --patched             Emit hardened workflow YAML suggestion to stdout",
    "  --fail-on <severity>  Exit code 2 if any finding meets/exceeds critical, high, or medium",
    "  --json                Emit machine-readable JSON to stdout",
    "  -h, --help            Show this help message",
    "",
    "Browser UI ($0.00 USD) & Offline DevSecOps Pack ($29.00 USD - $89.00 USD):",
    "  https://tools.universomaoai.com/tools/gha-security-auditor/"
  ].join("\n"));
}

function parseArgs(argv) {
  const opts = { demo: false, json: false, sarif: false, patched: false, failOn: null, help: false, file: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--demo") opts.demo = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--sarif") opts.sarif = true;
    else if (a === "--patched") opts.patched = true;
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "--fail-on" && argv[i + 1]) opts.failOn = String(argv[++i]).toUpperCase();
    else if (!a.startsWith("-") && !opts.file) opts.file = a;
    else throw new Error("Unknown argument: " + a);
  }
  return opts;
}

function formatTable(label, report) {
  const c = report.counts;
  const lines = [
    "gha-workflow-security-audit — Workflow Audit (" + label + ")",
    "==============================================================================",
    "Workflow: " + report.workflowName +
      " | Score: " + report.score + "/100 (Grade " + report.grade + ")" +
      " | Jobs: " + report.jobsCount + " | Steps: " + report.stepsCount,
    "Findings: CRITICAL=" + c.CRITICAL + " HIGH=" + c.HIGH + " MEDIUM=" + c.MEDIUM,
    "",
    "Rule    | Severity | Line | Finding",
    "--------+----------+------+--------------------------------------------------"
  ];
  for (const f of report.findings) {
    lines.push(
      String(f.ruleId).padEnd(7) + " | " +
      String(f.severity).padEnd(8) + " | " +
      String(f.line || "-").padStart(4) + " | " +
      String(f.title).slice(0, 56)
    );
  }
  lines.push(
    "",
    "Browser UI ($0.00 USD) & Offline DevSecOps Pack ($29.00 USD - $89.00 USD):",
    "  https://tools.universomaoai.com/tools/gha-security-auditor/"
  );
  return lines.join("\n");
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || (!opts.demo && !opts.file)) {
    printHelp();
    process.exit(opts.help ? 0 : 1);
  }

  let label = "demo-vulnerable-workflow.yml";
  let yamlText = "";
  if (opts.demo) {
    yamlText = engine.VULNERABLE_SAMPLE;
  } else {
    const abs = path.resolve(opts.file);
    label = path.basename(abs);
    yamlText = fs.readFileSync(abs, "utf8");
  }

  const report = engine.analyze(yamlText);

  if (opts.sarif) {
    console.log(JSON.stringify(report.sarif, null, 2));
  } else if (opts.patched) {
    process.stdout.write(report.patchedYaml);
  } else if (opts.json) {
    console.log(JSON.stringify({ mode: opts.demo ? "demo" : "file", file: label, report }, null, 2));
  } else {
    console.log(formatTable(label, report));
  }

  if (opts.failOn && SEV_RANK[opts.failOn]) {
    const threshold = SEV_RANK[opts.failOn];
    const breached = report.findings.some((f) => (SEV_RANK[f.severity] || 0) >= threshold);
    if (breached) process.exit(2);
  }
}

try {
  main();
} catch (err) {
  console.error("Error:", err && err.message ? err.message : String(err));
  process.exit(1);
}
