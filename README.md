# gha-workflow-security-audit

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-informational.svg)
![Network: Offline](https://img.shields.io/badge/network-offline%20local-black.svg)

Zero-dependency Node.js CLI and pure-JavaScript security auditor for GitHub Actions workflow YAML files. Detects mutable action tag references lacking 40-char commit SHA pinning (`GHA-001`), dangerous `pull_request_target` untrusted head checkouts (`GHA-002`), overly broad `permissions: write-all` grants (`GHA-003`), untrusted `${{ github.event.* }}` shell script injections (`GHA-004`), unpinned container/Docker digests (`GHA-005`), direct secret echoing (`GHA-006`), and missing `timeout-minutes` (`GHA-007`). Emits SARIF 2.1.0 reports and hardened YAML patches offline.

- **Interactive Browser Auditor (`$0.00 USD`):** [Local GitHub Actions Security & SHA-Pinning Auditor](https://tools.universomaoai.com/tools/gha-security-auditor/)

## Quickstart

```bash
git clone https://github.com/maicolortz/gha-workflow-security-audit.git
cd gha-workflow-security-audit
node --test

# Audit bundled vulnerable workflow demo
node bin/cli.js --demo

# Export SARIF 2.1.0 for GitHub Code Scanning or hardened YAML suggestions
node bin/cli.js --demo --sarif > gha-audit.sarif
node bin/cli.js --demo --patched > hardened-ci.yml

# Gate pull requests in CI (exits code 2 on CRITICAL or HIGH findings)
node bin/cli.js .github/workflows/ci.yml --fail-on high --json
```

## Worked Output (`node bin/cli.js --demo` — `PR Preview CI`, Score `0/100`, Grade `BLOCKED`)

| Rule ID | Severity | Line | Finding Detected |
| :--- | :--- | ---: | :--- |
| `GHA-003` | `CRITICAL` | `7` | Overly broad `permissions: write-all` |
| `GHA-002` | `CRITICAL` | `18` | `pull_request_target` checks out untrusted PR head ref |
| `GHA-004` | `CRITICAL` | `27` | Untrusted `${{ github.event.pull_request.title }}` inside `run:` |
| `GHA-004` | `CRITICAL` | `28` | Untrusted `${{ github.head_ref }}` inside `run:` |
| `GHA-006` | `CRITICAL` | `29` | Secret interpolated directly in `echo`/`curl` command |
| `GHA-006` | `CRITICAL` | `30` | Secret interpolated directly in `echo`/`curl` command |
| `GHA-005` | `HIGH` | `13` | Container image uses mutable `:latest` or untagged ref |
| `GHA-001` | `HIGH` | `16` | Mutable action tag `v4` lacks 40-char commit SHA |
| `GHA-001` | `HIGH` | `21` | Mutable action tag `main` lacks 40-char commit SHA |
| `GHA-005` | `HIGH` | `33` | `docker://` action missing immutable `@sha256` digest |
| `GHA-007` | `MEDIUM` | `10` | Job `validate-pr` lacks `timeout-minutes` |

- Summary: `11` total findings (`CRITICAL=6`, `HIGH=4`, `MEDIUM=1`) on vulnerable sample; `0` CRITICAL/HIGH on hardened sample.

## Programmatic Node.js API

```javascript
const gha = require("./src/index.js");

const report = gha.analyze(gha.VULNERABLE_SAMPLE);
console.log({ grade: report.grade, counts: report.counts, sarifVersion: report.sarif.version });
```

## Browser Tool & Offline Pack (Explicit USD)

| Edition | Pricing (One-Time USD) | Included Capabilities |
| :--- | :--- | :--- |
| **MIT Open-Source CLI (`this repo`)** | `$0.00 USD` | 7 static security rules (`GHA-001`–`GHA-007`), SARIF 2.1.0 export, patched YAML output, `--fail-on` CI gate |
| **Local Browser Auditor** | `$0.00 USD` | Paste-and-audit YAML analyzer with side-by-side hardened diff (`connect-src 'none'`) |
| **Offline DevSecOps Pack** | `$29.00 USD` – `$89.00 USD` | Air-gapped multi-repo scanning kit, pre-commit hook templates, and security policy guides |

- Launch the browser auditor or inspect Offline Packs: [https://tools.universomaoai.com/tools/gha-security-auditor/](https://tools.universomaoai.com/tools/gha-security-auditor/)

## License

MIT License. See [LICENSE](./LICENSE).
