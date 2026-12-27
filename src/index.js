/* L2D-05: Local GitHub Actions Workflow Security & SHA-Pinning Auditor
 * Pure-JS static YAML/workflow rule engine. Zero network calls (connect-src 'none').
 * Outputs findings, hardened least-privilege YAML patch preview, SARIF v2.1.0 JSON,
 * and printable CI/CD Security Review Sign-Off sheet.
 */
(function (root) {
  "use strict";

  var TOOL_VERSION = "1.0.0";
  var SHA40_RE = /^[0-9a-f]{40}$/i;
  var DOCKER_DIGEST_RE = /@sha256:[0-9a-f]{64}$/i;

  var UNTRUSTED_EXPR_LIST = [
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.head_commit.message",
    "github.event.commits",
    "github.event.pages",
    "github.head_ref"
  ];

  var UNTRUSTED_REF_RE = /(github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs\/pull\/)/i;
  var BROAD_WRITE_SCOPES = [
    "contents",
    "pull-requests",
    "issues",
    "actions",
    "packages",
    "id-token",
    "security-events",
    "deployments",
    "statuses",
    "checks"
  ];

  var RULES = [
    {
      id: "GHA-001",
      severity: "HIGH",
      title: "Mutable action tag (missing 40-char commit SHA pin)",
      penalty: 12,
      rationale: "Branch or major version tags (@v4, @main, @master) can be moved upstream if an action repository is compromised."
    },
    {
      id: "GHA-002",
      severity: "CRITICAL",
      title: "pull_request_target pwn-request checkout hazard",
      penalty: 30,
      rationale: "pull_request_target runs with base repository secrets and write token scope. Checking out untrusted fork head code allows arbitrary code execution."
    },
    {
      id: "GHA-003",
      severity: "HIGH",
      title: "Missing or overly broad GITHUB_TOKEN permissions",
      penalty: 16,
      rationale: "Without an explicit least-privilege permissions block, workflows may inherit broad write scopes beyond what jobs actually require."
    },
    {
      id: "GHA-004",
      severity: "CRITICAL",
      title: "Untrusted GitHub expression interpolation inside run:",
      penalty: 24,
      rationale: "Direct ${{ ... }} interpolation inside shell run scripts enables command injection from attacker-controlled PR titles, bodies, branch names, or issue text."
    },
    {
      id: "GHA-005",
      severity: "HIGH",
      title: "Unpinned docker:// container image tag",
      penalty: 12,
      rationale: "Container tags like :latest or unversioned tags are mutable and can silently pull compromised images without sha256 digest verification."
    },
    {
      id: "GHA-006",
      severity: "HIGH",
      title: "Unsafe secrets handling in run: script",
      penalty: 18,
      rationale: "Printing, echoing, or directly interpolating secrets inside shell commands risks leaking credentials in logs, process tables, or command arguments."
    },
    {
      id: "GHA-007",
      severity: "MEDIUM",
      title: "Missing timeout-minutes on job",
      penalty: 6,
      rationale: "Jobs without timeout-minutes fall back to the 360-minute runner limit, inflating CI spend and delaying incident detection when steps hang."
    }
  ];

  var RULE_MAP = {};
  RULES.forEach(function (r) { RULE_MAP[r.id] = r; });

  var VULNERABLE_SAMPLE = [
    "name: PR Preview CI",
    "",
    "on:",
    "  pull_request_target:",
    "    types: [opened, synchronize]",
    "",
    "permissions: write-all",
    "",
    "jobs:",
    "  validate-pr:",
    "    runs-on: ubuntu-latest",
    "    container:",
    "      image: node:latest",
    "    steps:",
    "      - name: Checkout PR head",
    "        uses: actions/checkout@v4",
    "        with:",
    "          ref: ${{ github.event.pull_request.head.sha }}",
    "",
    "      - name: Setup Node",
    "        uses: actions/setup-node@main",
    "        with:",
    "          node-version: 20",
    "",
    "      - name: Inspect PR title and deploy preview",
    "        run: |",
    "          echo \"Title: ${{ github.event.pull_request.title }}\"",
    "          echo \"Branch: ${{ github.head_ref }}\"",
    "          echo \"Token: ${{ secrets.PREVIEW_API_TOKEN }}\"",
    "          curl -sS \"https://ci.example.com/hook?token=${{ secrets.PREVIEW_API_TOKEN }}\"",
    "",
    "      - name: Run container scanner",
    "        uses: docker://ghcr.io/example/trivy-action:latest"
  ].join("\n");

  var HARDENED_SAMPLE = [
    "name: PR Preview CI (Hardened)",
    "",
    "on:",
    "  pull_request:",
    "    types: [opened, synchronize]",
    "",
    "permissions:",
    "  contents: read",
    "",
    "jobs:",
    "  validate-pr:",
    "    runs-on: ubuntu-latest",
    "    timeout-minutes: 15",
    "    container:",
    "      image: node@sha256:4a6b7c8d9e0f11223344556677889900aabbccddeeff00112233445566778899",
    "    steps:",
    "      - name: Checkout PR merge commit",
    "        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2",
    "",
    "      - name: Setup Node",
    "        uses: actions/setup-node@39370e3970a6d050c480ffad4ff0ed4d3fdee5af # v4.1.0",
    "        with:",
    "          node-version: 20",
    "",
    "      - name: Inspect PR title safely via env",
    "        env:",
    "          UNTRUSTED_PR_TITLE: ${{ github.event.pull_request.title }}",
    "          UNTRUSTED_HEAD_REF: ${{ github.head_ref }}",
    "          PREVIEW_API_TOKEN: ${{ secrets.PREVIEW_API_TOKEN }}",
    "        run: |",
    "          printf 'Title length: %s\\n' \"${#UNTRUSTED_PR_TITLE}\"",
    "          printf 'Branch length: %s\\n' \"${#UNTRUSTED_HEAD_REF}\"",
    "          printf 'Token configured: yes\\n'",
    "",
    "      - name: Run container scanner",
    "        uses: docker://ghcr.io/example/trivy-action@sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
  ].join("\n");

  function leadingSpaces(line) {
    var m = line.match(/^([ \t]*)/);
    if (!m) return 0;
    return m[1].replace(/\t/g, "  ").length;
  }

  function stripYamlComment(val) {
    var inSingle = false;
    var inDouble = false;
    for (var i = 0; i < val.length; i++) {
      var ch = val[i];
      if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === '"' && !inSingle && val[i - 1] !== "\\") inDouble = !inDouble;
      else if (ch === "#" && !inSingle && !inDouble) {
        if (i === 0 || /\s/.test(val[i - 1])) {
          return val.slice(0, i).trim();
        }
      }
    }
    return val.trim();
  }

  function unquote(s) {
    var t = String(s || "").trim();
    if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
      return t.slice(1, -1);
    }
    return t;
  }

  function parseWorkflow(yamlText) {
    var raw = String(yamlText || "").replace(/\r\n?/g, "\n");
    var lines = raw.split("\n");
    var workflowName = "workflow.yml";
    var hasPullRequestTarget = false;
    var pullRequestTargetLine = 0;
    var topPermissions = null;
    var topPermissionsLine = 0;
    var topPermissionsScopes = [];
    var jobs = [];

    var section = "";
    var currentJob = null;
    var currentJobIndent = -1;
    var inJobPermissions = false;
    var inSteps = false;
    var stepsIndent = -1;
    var currentStep = null;
    var stepIndent = -1;
    var inStepWith = false;
    var withIndent = -1;
    var inContainer = false;
    var containerIndent = -1;
    var inRunBlock = false;
    var runBlockIndent = -1;
    var inTopPermBlock = false;
    var topPermIndent = -1;
    var inOnBlock = false;
    var onIndent = -1;

    function pushStep() {
      if (currentJob && currentStep) {
        currentJob.steps.push(currentStep);
      }
      currentStep = null;
      inStepWith = false;
      inRunBlock = false;
    }

    function pushJob() {
      pushStep();
      if (currentJob) {
        jobs.push(currentJob);
      }
      currentJob = null;
      inJobPermissions = false;
      inSteps = false;
      inContainer = false;
    }

    for (var i = 0; i < lines.length; i++) {
      var lineNo = i + 1;
      var line = lines[i];
      var trimmed = line.trim();
      var indent = leadingSpaces(line);

      if (!trimmed || trimmed.startsWith("#")) {
        continue;
      }

      if (inRunBlock) {
        if (indent > runBlockIndent) {
          currentStep.runLines.push({ line: lineNo, text: line });
          continue;
        } else {
          inRunBlock = false;
        }
      }

      if (indent === 0) {
        var topMatch = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
        if (topMatch) {
          var key = topMatch[1];
          var val = stripYamlComment(topMatch[2]);
          if (section === "jobs") pushJob();
          section = key;
          inTopPermBlock = false;
          inOnBlock = false;

          if (key === "name" && val) {
            workflowName = unquote(val);
          } else if (key === "on") {
            if (val && /\bpull_request_target\b/.test(val)) {
              hasPullRequestTarget = true;
              pullRequestTargetLine = lineNo;
            } else if (!val) {
              inOnBlock = true;
              onIndent = indent;
            }
          } else if (key === "permissions") {
            topPermissionsLine = lineNo;
            if (val) {
              topPermissions = unquote(val);
            } else {
              topPermissions = "map";
              inTopPermBlock = true;
              topPermIndent = indent;
            }
          }
          continue;
        }
      }

      if (section === "on" && inOnBlock && indent > onIndent) {
        if (/^pull_request_target\b/.test(trimmed) || /-\s*pull_request_target\b/.test(trimmed)) {
          hasPullRequestTarget = true;
          pullRequestTargetLine = lineNo;
        }
        continue;
      }

      if (section === "permissions" && inTopPermBlock && indent > topPermIndent) {
        var pm = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
        if (pm) {
          topPermissionsScopes.push({ scope: pm[1], value: unquote(stripYamlComment(pm[2])), line: lineNo });
        }
        continue;
      }

      if (section === "jobs") {
        if (currentJob === null || (indent === 2 && /^[A-Za-z0-9_-]+\s*:/.test(trimmed))) {
          var jm = trimmed.match(/^([A-Za-z0-9_-]+)\s*:/);
          if (jm) {
            pushJob();
            currentJob = {
              id: jm[1],
              line: lineNo,
              indent: indent,
              hasTimeout: false,
              timeoutValue: null,
              permissions: null,
              permissionsLine: 0,
              permissionScopes: [],
              containerImages: [],
              steps: []
            };
            currentJobIndent = indent;
            continue;
          }
        }

        if (!currentJob) continue;

        if (inJobPermissions && indent <= currentJobIndent + 2 && !/^[a-z-]+\s*:\s*(read|write|none)\b/i.test(trimmed)) {
          inJobPermissions = false;
        }
        if (inContainer && indent <= containerIndent) {
          inContainer = false;
        }
        if (inSteps && indent <= stepsIndent && !trimmed.startsWith("-")) {
          pushStep();
          inSteps = false;
        }

        if (inJobPermissions && indent > currentJobIndent + 2) {
          var jpm = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
          if (jpm) {
            currentJob.permissionScopes.push({ scope: jpm[1], value: unquote(stripYamlComment(jpm[2])), line: lineNo });
          }
          continue;
        }

        if (inContainer && indent > containerIndent) {
          var im = trimmed.match(/^image\s*:\s*(.+)$/);
          if (im) {
            currentJob.containerImages.push({ image: unquote(stripYamlComment(im[1])), line: lineNo });
          }
          continue;
        }

        if (inSteps) {
          if (trimmed.startsWith("- ") || trimmed === "-") {
            if (!currentStep || indent <= stepIndent) {
              pushStep();
              stepIndent = indent;
              currentStep = {
                line: lineNo,
                name: "",
                uses: "",
                usesLine: 0,
                withRef: "",
                withRefLine: 0,
                runLines: [],
                runKeyLine: 0,
                runIndent: -1
              };
              inStepWith = false;
              var afterDash = trimmed.slice(1).trim();
              if (afterDash) {
                parseStepKeyVal(afterDash, lineNo, indent + 2, currentStep);
              }
              continue;
            }
          }
          if (currentStep) {
            if (inStepWith && indent <= withIndent) {
              inStepWith = false;
            }
            if (inStepWith && indent > withIndent) {
              var wm = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
              if (wm && wm[1] === "ref") {
                currentStep.withRef = unquote(stripYamlComment(wm[2]));
                currentStep.withRefLine = lineNo;
              }
              continue;
            }
            parseStepKeyVal(trimmed, lineNo, indent, currentStep);
            continue;
          }
        }

        if (indent > currentJobIndent) {
          var kv = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
          if (kv) {
            var jk = kv[1];
            var jv = stripYamlComment(kv[2]);
            if (jk === "timeout-minutes") {
              currentJob.hasTimeout = true;
              currentJob.timeoutValue = unquote(jv);
            } else if (jk === "permissions") {
              currentJob.permissionsLine = lineNo;
              if (jv) {
                currentJob.permissions = unquote(jv);
              } else {
                currentJob.permissions = "map";
                inJobPermissions = true;
              }
            } else if (jk === "container" || jk === "services") {
              if (jv && jk === "container") {
                currentJob.containerImages.push({ image: unquote(jv), line: lineNo });
              } else {
                inContainer = true;
                containerIndent = indent;
              }
            } else if (jk === "steps") {
              inSteps = true;
              stepsIndent = indent;
            }
          }
        }
      }
    }

    function parseStepKeyVal(text, lineNo, indent, step) {
      var m = text.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
      if (!m) return;
      var k = m[1];
      var v = stripYamlComment(m[2]);
      if (k === "name") {
        step.name = unquote(v);
      } else if (k === "uses") {
        step.uses = unquote(v);
        step.usesLine = lineNo;
      } else if (k === "with") {
        inStepWith = true;
        withIndent = indent;
      } else if (k === "run") {
        step.runKeyLine = lineNo;
        step.runIndent = indent;
        if (v === "|" || v === "|-" || v === "|+" || v === ">" || v === ">-" || v === ">+") {
          inRunBlock = true;
          runBlockIndent = indent;
        } else if (v) {
          step.runLines.push({ line: lineNo, text: unquote(v) });
        }
      }
    }

    pushJob();

    return {
      workflowName: workflowName,
      lineCount: lines.length,
      hasPullRequestTarget: hasPullRequestTarget,
      pullRequestTargetLine: pullRequestTargetLine,
      topPermissions: topPermissions,
      topPermissionsLine: topPermissionsLine,
      topPermissionsScopes: topPermissionsScopes,
      jobs: jobs,
      rawLines: lines
    };
  }

  function makeFinding(ruleId, overrides) {
    var base = RULE_MAP[ruleId];
    return {
      ruleId: ruleId,
      severity: overrides.severity || base.severity,
      title: overrides.title || base.title,
      line: overrides.line || 1,
      jobId: overrides.jobId || "",
      snippet: String(overrides.snippet || "").trim().slice(0, 140),
      rationale: overrides.rationale || base.rationale,
      remediation: overrides.remediation || "",
      penalty: typeof overrides.penalty === "number" ? overrides.penalty : base.penalty
    };
  }

  function analyze(yamlText) {
    var src = String(yamlText || "");
    var parsed = parseWorkflow(src);
    var findings = [];
    var checksPassed = 0;

    if (!src.trim()) {
      return {
        workflowName: "empty.yml",
        lineCount: 0,
        score: 0,
        grade: "EMPTY",
        counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, PASS: 0 },
        findings: [],
        patchedYaml: "",
        jobsCount: 0,
        stepsCount: 0,
        sarif: buildSarif("empty.yml", [], src)
      };
    }

    // Rule GHA-003: Permissions
    var hasTopPerm = parsed.topPermissions !== null;
    var hasPermIssue = false;

    if (!hasTopPerm) {
      var allJobsScoped = parsed.jobs.length > 0 && parsed.jobs.every(function (j) { return j.permissions !== null; });
      if (!allJobsScoped) {
        hasPermIssue = true;
        findings.push(makeFinding("GHA-003", {
          severity: "HIGH",
          line: 1,
          title: "Missing explicit top-level permissions: block",
          snippet: "permissions: (not declared)",
          remediation: "Add top-level `permissions: { contents: read }` and elevate individual scopes only on jobs that require writes."
        }));
      }
    } else if (parsed.topPermissions === "write-all") {
      hasPermIssue = true;
      findings.push(makeFinding("GHA-003", {
        severity: "CRITICAL",
        penalty: 24,
        line: parsed.topPermissionsLine,
        title: "Overly broad permissions: write-all",
        snippet: "permissions: write-all",
        remediation: "Replace `permissions: write-all` with `permissions:` followed by `contents: read`."
      }));
    } else {
      parsed.topPermissionsScopes.forEach(function (sc) {
        if (sc.value.toLowerCase() === "write" && BROAD_WRITE_SCOPES.indexOf(sc.scope) >= 0) {
          hasPermIssue = true;
          var crit = parsed.hasPullRequestTarget && sc.scope === "contents";
          findings.push(makeFinding("GHA-003", {
            severity: crit ? "CRITICAL" : "MEDIUM",
            penalty: crit ? 22 : 8,
            line: sc.line,
            title: "Broad write scope on GITHUB_TOKEN (" + sc.scope + ": write)",
            snippet: sc.scope + ": write",
            remediation: "Restrict `" + sc.scope + "` to `read` unless this workflow explicitly publishes or commits back to the repo."
          }));
        }
      });
    }

    parsed.jobs.forEach(function (job) {
      if (job.permissions === "write-all") {
        hasPermIssue = true;
        findings.push(makeFinding("GHA-003", {
          severity: "CRITICAL",
          penalty: 24,
          line: job.permissionsLine,
          jobId: job.id,
          title: "Job grants permissions: write-all",
          snippet: "permissions: write-all",
          remediation: "Set job permissions to least privilege (`contents: read`)."
        }));
      }
      job.permissionScopes.forEach(function (sc) {
        if (sc.value.toLowerCase() === "write" && BROAD_WRITE_SCOPES.indexOf(sc.scope) >= 0) {
          hasPermIssue = true;
          findings.push(makeFinding("GHA-003", {
            severity: "MEDIUM",
            penalty: 8,
            line: sc.line,
            jobId: job.id,
            title: "Job write scope (" + sc.scope + ": write)",
            snippet: sc.scope + ": write",
            remediation: "Confirm whether job `" + job.id + "` genuinely requires `" + sc.scope + ": write`."
          }));
        }
      });
    });

    if (!hasPermIssue && (hasTopPerm || parsed.jobs.length > 0)) {
      checksPassed++;
    }

    // Rule GHA-002: pull_request_target + untrusted checkout
    var prtCheckoutFound = false;
    var stepsCount = 0;
    var hasMutableAction = false;
    var hasUnpinnedDocker = false;
    var hasUntrustedInterp = false;
    var hasSecretLeak = false;
    var hasMissingTimeout = false;

    parsed.jobs.forEach(function (job) {
      // Rule GHA-007: timeout-minutes
      if (!job.hasTimeout) {
        hasMissingTimeout = true;
        findings.push(makeFinding("GHA-007", {
          severity: "MEDIUM",
          line: job.line,
          jobId: job.id,
          title: "Job `" + job.id + "` lacks timeout-minutes",
          snippet: job.id + ":",
          remediation: "Add `timeout-minutes: 15` (or an appropriate ceiling) under job `" + job.id + "`."
        }));
      }

      // Rule GHA-005: container images
      job.containerImages.forEach(function (ci) {
        if (!DOCKER_DIGEST_RE.test(ci.image)) {
          hasUnpinnedDocker = true;
          var isLatest = /:latest$/i.test(ci.image) || ci.image.indexOf(":") === -1;
          findings.push(makeFinding("GHA-005", {
            severity: isLatest ? "HIGH" : "MEDIUM",
            penalty: isLatest ? 12 : 7,
            line: ci.line,
            jobId: job.id,
            title: isLatest ? "Container image uses mutable :latest or untagged ref" : "Container image missing @sha256 digest pin",
            snippet: "image: " + ci.image,
            remediation: "Pin `" + ci.image + "` to an immutable `@sha256:<64-hex-digest>`."
          }));
        }
      });

      job.steps.forEach(function (step) {
        stepsCount++;

        // Rule GHA-001 & GHA-005 on uses:
        if (step.uses) {
          if (step.uses.indexOf("docker://") === 0) {
            if (!DOCKER_DIGEST_RE.test(step.uses)) {
              hasUnpinnedDocker = true;
              findings.push(makeFinding("GHA-005", {
                severity: "HIGH",
                line: step.usesLine,
                jobId: job.id,
                title: "docker:// action missing immutable @sha256 digest",
                snippet: "uses: " + step.uses,
                remediation: "Append `@sha256:<64-hex-digest>` to `" + step.uses.split(":")[0] + "` image reference."
              }));
            }
          } else if (step.uses.indexOf("./") !== 0 && step.uses.indexOf("../") !== 0) {
            var atIdx = step.uses.lastIndexOf("@");
            var ref = atIdx >= 0 ? step.uses.slice(atIdx + 1) : "";
            if (!SHA40_RE.test(ref)) {
              hasMutableAction = true;
              findings.push(makeFinding("GHA-001", {
                severity: /^(main|master|head|latest)$/i.test(ref) || !ref ? "HIGH" : "HIGH",
                line: step.usesLine,
                jobId: job.id,
                title: "Mutable action tag `" + (ref || "missing") + "` lacks 40-char commit SHA",
                snippet: "uses: " + step.uses,
                remediation: "Resolve the exact 40-char commit SHA for `" + step.uses + "` and pin it as `uses: owner/repo@<40-char-sha> # " + (ref || "tag") + "`."
              }));
            }
          }
        }

        // Rule GHA-002: pull_request_target + checkout of PR head
        if (parsed.hasPullRequestTarget && /actions\/checkout@/i.test(step.uses) && step.withRef && UNTRUSTED_REF_RE.test(step.withRef)) {
          prtCheckoutFound = true;
          findings.push(makeFinding("GHA-002", {
            severity: "CRITICAL",
            line: step.withRefLine || step.usesLine,
            jobId: job.id,
            title: "pull_request_target checks out untrusted PR head ref",
            snippet: "ref: " + step.withRef,
            remediation: "Switch trigger from `pull_request_target` to `pull_request` and remove explicit `ref:` checkout of fork head code."
          }));
        }

        // Rule GHA-004 & GHA-006 on run: lines
        step.runLines.forEach(function (rl) {
          var exprRe = /\$\{\{\s*([^}]+?)\s*\}\}/g;
          var em;
          while ((em = exprRe.exec(rl.text)) !== null) {
            var expr = em[1].trim();
            var matchedUntrusted = UNTRUSTED_EXPR_LIST.some(function (u) {
              return expr.indexOf(u) >= 0;
            });
            if (matchedUntrusted) {
              hasUntrustedInterp = true;
              findings.push(makeFinding("GHA-004", {
                severity: "CRITICAL",
                line: rl.line,
                jobId: job.id,
                title: "Untrusted expression `${{ " + expr + " }}` inside run:",
                snippet: rl.text.trim(),
                remediation: "Pass `${{ " + expr + " }}` via a step `env:` variable and reference it quoted as `\"$VAR_NAME\"` in shell."
              }));
            }
            if (/^secrets\./i.test(expr) || /\bsecrets\.[A-Za-z0-9_]+/i.test(expr)) {
              hasSecretLeak = true;
              var isEchoed = /\b(echo|printf|curl|wget)\b/i.test(rl.text);
              findings.push(makeFinding("GHA-006", {
                severity: isEchoed ? "CRITICAL" : "HIGH",
                penalty: isEchoed ? 22 : 14,
                line: rl.line,
                jobId: job.id,
                title: isEchoed ? "Secret interpolated directly in echo/curl command" : "Secret interpolated directly inside run: shell block",
                snippet: rl.text.trim(),
                remediation: "Bind `${{ " + expr + " }}` via step `env:` (never interpolate in `run:` or pass to `echo`, `printf`, or query strings)."
              }));
            }
          }

          if (/\b(echo|printf)\b.*\$[A-Z0-9_]*(TOKEN|SECRET|KEY|PASSWORD)\b/i.test(rl.text)) {
            hasSecretLeak = true;
            findings.push(makeFinding("GHA-006", {
              severity: "HIGH",
              line: rl.line,
              jobId: job.id,
              title: "Possible credential variable printed in workflow log",
              snippet: rl.text.trim(),
              remediation: "Remove commands that print token, secret, key, or password environment variables to runner logs."
            }));
          }
        });
      });
    });

    if (parsed.hasPullRequestTarget && !prtCheckoutFound) {
      findings.push(makeFinding("GHA-002", {
        severity: "HIGH",
        penalty: 16,
        line: parsed.pullRequestTargetLine,
        title: "pull_request_target trigger requires manual security review",
        snippet: "pull_request_target:",
        remediation: "Use `pull_request` unless you strictly need base-repo secrets without checking out or executing fork code."
      }));
    }

    if (!hasMutableAction) checksPassed++;
    if (!parsed.hasPullRequestTarget) checksPassed++;
    if (!hasUnpinnedDocker) checksPassed++;
    if (!hasUntrustedInterp) checksPassed++;
    if (!hasSecretLeak) checksPassed++;
    if (!hasMissingTimeout && parsed.jobs.length > 0) checksPassed++;

    var penaltySum = 0;
    findings.forEach(function (f) { penaltySum += f.penalty; });
    var score = Math.max(0, Math.min(100, 100 - penaltySum));

    var counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, PASS: checksPassed };
    findings.forEach(function (f) {
      if (counts[f.severity] !== undefined) counts[f.severity]++;
    });

    var grade = "HARDENED";
    if (counts.CRITICAL > 0) grade = "BLOCKED";
    else if (counts.HIGH > 0) grade = "NEEDS HARDENING";
    else if (counts.MEDIUM > 0) grade = "REVIEW";

    var patchedYaml = buildHardenedYaml(src, parsed);

    return {
      workflowName: parsed.workflowName,
      lineCount: parsed.lineCount,
      score: score,
      grade: grade,
      counts: counts,
      findings: findings,
      patchedYaml: patchedYaml,
      jobsCount: parsed.jobs.length,
      stepsCount: stepsCount,
      sarif: buildSarif(parsed.workflowName, findings, src)
    };
  }

  function toEnvName(expr) {
    var clean = expr.replace(/^github\.event\./i, "")
      .replace(/^github\./i, "")
      .replace(/^secrets\./i, "SECRET_")
      .replace(/[^A-Za-z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .toUpperCase();
    if (!clean) clean = "UNTRUSTED_INPUT";
    if (clean.indexOf("SECRET_") === 0) return clean;
    return "UNTRUSTED_" + clean;
  }

  function buildHardenedYaml(yamlText, parsed) {
    var lines = String(yamlText || "").replace(/\r\n?/g, "\n").split("\n");
    var out = [];
    var hasTopPerm = parsed.topPermissions !== null;
    var permInserted = false;
    var i = 0;

    while (i < lines.length) {
      var line = lines[i];
      var trimmed = line.trim();
      var indent = leadingSpaces(line);

      // Replace pull_request_target with pull_request + comment
      if (trimmed.indexOf("pull_request_target:") === 0) {
        out.push(line.replace("pull_request_target:", "pull_request:") + " # PATCHED GHA-002: switched from pull_request_target");
        i++;
        continue;
      }

      // Replace permissions: write-all with least-privilege map
      if (indent === 0 && /^permissions\s*:\s*write-all\b/i.test(trimmed)) {
        out.push("permissions: # PATCHED GHA-003: least-privilege default");
        out.push("  contents: read");
        permInserted = true;
        i++;
        continue;
      }

      // Insert permissions: contents: read right before jobs: if missing
      if (indent === 0 && /^jobs\s*:/.test(trimmed) && !hasTopPerm && !permInserted) {
        out.push("permissions: # PATCHED GHA-003: explicit least-privilege default");
        out.push("  contents: read");
        out.push("");
        permInserted = true;
      }

      // Job header -> inject timeout-minutes if missing
      if (indent === 2 && /^[A-Za-z0-9_-]+\s*:/.test(trimmed)) {
        var jMatch = trimmed.match(/^([A-Za-z0-9_-]+)\s*:/);
        var jobObj = null;
        if (jMatch) {
          for (var jj = 0; jj < parsed.jobs.length; jj++) {
            if (parsed.jobs[jj].id === jMatch[1]) {
              jobObj = parsed.jobs[jj];
              break;
            }
          }
        }
        out.push(line);
        if (jobObj && !jobObj.hasTimeout) {
          out.push("    timeout-minutes: 15 # PATCHED GHA-007");
        }
        i++;
        continue;
      }

      // Remove untrusted ref: under checkout when pull_request_target existed
      if (parsed.hasPullRequestTarget && /^ref\s*:\s*/.test(trimmed) && UNTRUSTED_REF_RE.test(trimmed)) {
        out.push(line.replace(/^(\s*)/, "$1# ") + " # REMOVED GHA-002: do not checkout untrusted PR head ref");
        i++;
        continue;
      }

      // Annotate unpinned container images
      if (/^image\s*:\s*/.test(trimmed)) {
        var imgVal = unquote(stripYamlComment(trimmed.replace(/^image\s*:\s*/, "")));
        if (imgVal && !DOCKER_DIGEST_RE.test(imgVal)) {
          out.push(line + " # PIN_DIGEST_REQUIRED GHA-005: append @sha256:<64-hex-digest>");
          i++;
          continue;
        }
      }

      // Annotate mutable actions and docker:// actions
      if (/^uses\s*:\s*/.test(trimmed)) {
        var usesVal = unquote(stripYamlComment(trimmed.replace(/^uses\s*:\s*/, "")));
        if (usesVal.indexOf("docker://") === 0 && !DOCKER_DIGEST_RE.test(usesVal)) {
          out.push(line + " # PIN_DIGEST_REQUIRED GHA-005: append @sha256:<64-hex-digest>");
          i++;
          continue;
        }
        if (usesVal && usesVal.indexOf("./") !== 0 && usesVal.indexOf("../") !== 0) {
          var at = usesVal.lastIndexOf("@");
          var ref = at >= 0 ? usesVal.slice(at + 1) : "";
          if (!SHA40_RE.test(ref)) {
            out.push(line + " # PIN_SHA_REQUIRED GHA-001: replace @" + (ref || "tag") + " with full 40-char commit SHA");
            i++;
            continue;
          }
        }
      }

      // Safe env-var binding for run: blocks containing untrusted expressions or secrets
      if (/^run\s*:\s*/.test(trimmed)) {
        var runIndent = indent;
        var runVal = stripYamlComment(trimmed.replace(/^run\s*:\s*/, ""));
        var isBlock = (runVal === "|" || runVal === "|-" || runVal === "|+" || runVal === ">" || runVal === ">-" || runVal === ">+");
        var blockLines = [];
        var j = i + 1;
        if (isBlock) {
          while (j < lines.length) {
            var bl = lines[j];
            if (bl.trim() === "" || leadingSpaces(bl) > runIndent) {
              blockLines.push(bl);
              j++;
            } else {
              break;
            }
          }
        } else {
          blockLines.push(runVal);
        }

        var envBindings = {};
        var rewriteExpr = function (sourceLine) {
          return sourceLine.replace(/\$\{\{\s*([^}]+?)\s*\}\}/g, function (full, rawExpr) {
            var expr = rawExpr.trim();
            var isUntrusted = UNTRUSTED_EXPR_LIST.some(function (u) { return expr.indexOf(u) >= 0; });
            var isSecret = /\bsecrets\.[A-Za-z0-9_]+/i.test(expr);
            if (isUntrusted || isSecret) {
              var ev = toEnvName(expr);
              envBindings[ev] = "${{ " + expr + " }}";
              return "$" + ev;
            }
            return full;
          });
        };

        var rewrittenBlock = blockLines.map(function (bl) {
          var next = rewriteExpr(bl);
          if (/\b(echo|printf)\b.*\$SECRET_/i.test(next) || /\bcurl\b.*\$SECRET_/i.test(next)) {
            next = next.replace(/^(\s*)/, "$1# REVIEW GHA-006 (avoid echoing/logging secrets): ");
          }
          return next;
        });

        var envKeys = Object.keys(envBindings);
        if (envKeys.length > 0) {
          var pad = new Array(runIndent + 1).join(" ");
          out.push(pad + "env: # PATCHED GHA-004 / GHA-006: safe env binding");
          envKeys.forEach(function (k) {
            out.push(pad + "  " + k + ": " + envBindings[k]);
          });
        }

        if (isBlock) {
          out.push(line);
          rewrittenBlock.forEach(function (rl) { out.push(rl); });
          i = j;
        } else {
          out.push(new Array(runIndent + 1).join(" ") + "run: " + rewrittenBlock[0]);
          i++;
        }
        continue;
      }

      out.push(line);
      i++;
    }

    return out.join("\n");
  }

  function sarifLevel(sev) {
    if (sev === "CRITICAL" || sev === "HIGH") return "error";
    if (sev === "MEDIUM") return "warning";
    return "note";
  }

  function buildSarif(workflowName, findings) {
    return {
      "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "L2D-05 Local GitHub Actions Security Auditor",
              version: TOOL_VERSION,
              rules: RULES.map(function (r) {
                return {
                  id: r.id,
                  name: r.title,
                  shortDescription: { text: r.title },
                  fullDescription: { text: r.rationale },
                  defaultConfiguration: { level: sarifLevel(r.severity) }
                };
              })
            }
          },
          results: findings.map(function (f) {
            return {
              ruleId: f.ruleId,
              level: sarifLevel(f.severity),
              message: { text: f.title + " — " + f.remediation },
              properties: { severity: f.severity, jobId: f.jobId || null },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: workflowName || ".github/workflows/ci.yml" },
                    region: { startLine: f.line || 1 }
                  }
                }
              ]
            };
          })
        }
      ]
    };
  }

  function computeHashHex(text, cb) {
    if (typeof crypto !== "undefined" && crypto.subtle && typeof TextEncoder !== "undefined") {
      try {
        crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then(function (buf) {
          var bytes = new Uint8Array(buf);
          var hex = "";
          for (var i = 0; i < bytes.length; i++) {
            hex += bytes[i].toString(16).padStart(2, "0");
          }
          cb(hex);
        }, function () { cb(fallbackDigest(text)); });
        return;
      } catch (_e) { /* fall through */ }
    }
    cb(fallbackDigest(text));
  }

  function fallbackDigest(str) {
    var h1 = 0xdeadbeef ^ str.length;
    var h2 = 0x41c6ce57 ^ str.length;
    for (var i = 0; i < str.length; i++) {
      var ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (h2 >>> 0).toString(16).padStart(8, "0") + (h1 >>> 0).toString(16).padStart(8, "0") + "-local-fnv";
  }

  var api = {
    TOOL_VERSION: TOOL_VERSION,
    RULES: RULES,
    VULNERABLE_SAMPLE: VULNERABLE_SAMPLE,
    HARDENED_SAMPLE: HARDENED_SAMPLE,
    analyze: analyze
  };

  root.GHAAuditor = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;

})(typeof globalThis !== "undefined" ? globalThis : this);
