# RepoAUDT Mac

**English** | [日本語](README.ja.md)

RepoAUDT Mac is a native macOS app for inspecting GitHub repositories, visualizing their architecture, and reviewing security and code-quality findings. **AUDT** stands for **Audit**.

Enter a GitHub repository URL or `owner/repo`, analyze the code, and inspect findings alongside architecture and sequence diagrams. Private repositories require access through your local GitHub / Git credentials. Findings and suggested fixes require review; zero findings do not establish that a repository is safe.

When a scheduled and a manual commit check overlap in the app, both use the same active check. Checking updates counts all monitored repositories. Re-auditing counts only changed repositories. Each counter shows the current position in that phase. Monitor notifications use RepoAUDT Mac even when the window is closed. Completed re-audits refresh the workspace at startup and on status polling, independently of notification permissions.

The dashboard and full log share All, Commits and Re-audits filters. Commits are deduplicated by repository and SHA within retained history. Re-audits show individual attempts. Missing commit dates and failure reasons are marked unknown. A warning identifies saved results that differ from the last observed head. Git fetch has a 15-minute timeout.

During a batch audit, click the progress count in the toolbar to see the live log and estimated time. Monitoring and batch analysis share an audit already running for the same repository.

Commit monitoring records each commit returned by GitHub comparison (latest 200 events overall). Only the head is audited against the previous audit. Hover for commit, detection and completion times or open Full Log. Legacy rows show recording time. Monitoring runs on schedule or on demand, not by webhook.

Batch summaries separate audited, skipped and failed repositories. An unconfirmed run does not generate a success notification. Failed diagnostic runs retain the previous saved results.

## Features

- **Client report kit (01 + 02):** From the selected repository’s audit toolbar, open **Evidence & reports** to review finding evidence, verify remediation, and open the report kit. Edit and locally save a customer report from one saved audit pinned to a full commit SHA. Keep scanner candidates, human review decisions, internal P0–P3 priority, and customer severity separate; add evidence IDs, impact, remediation, completion criteria, owner, and due date. Export a clearly marked review PDF, or a delivery copy only after required fields and the pre-delivery checklist are complete. No new scan or AI request is made, and raw evidence and secret values are excluded.

- **Repository workspace:** saved-repository dashboard with customizable sections, **Analyze All** split button (fast incremental scan or **Force Full Re-analysis**), non-blocking background repository/organization addition with live progress (active repository, count, and ETA across all screens), unified **Architecture & Flows** view (`Components` | `Diagram` | `Execution Flow`) with interactive step-by-step walkthroughs on both architecture diagrams and execution flows, header timestamps (analysis updated, last commit, last push), search, and repository sorting including **Highest risk score**.
- **Code audits:** static-analysis findings prioritized across P0–P3 with deterministic per-tier IDs (`P0-01`, `P1-01`, `P2-01`, ...) sorted by CISA KEV → Confidence → Severity → EPSS, dependency vulnerability checks, automatic deduplication & merging between AI audit findings and OSV / GitHub Actions static findings, Web/supply-chain config checks (`dangerouslyAllowSVG`, CORS wildcard + credentials, suspicious npm lifecycle hooks, committed keystores/sourcemaps), evidence, affected components, and remediation suggestions. Copy English-first / Japanese-second batch fix requests and save reports for review.
- **Live threat intelligence correlation:** fetches **CISA KEV** (with automatic fallback to the official `cisagov/kev-data` GitHub mirror) and **GitHub Security Advisories (Critical)** feeds, warns if any feed source is unavailable, and correlates threats against saved repositories' detected stacks, files (`Dockerfile`, `nginx.conf`, `composer.json`, `package.json`, `*.tf`, Kubernetes Ingress), and known CVEs. Automatically refreshes on **Analyze All**, via **Fetch Live**, and is included in copied batch audit reports.
- **Remediation request tracker:** tracks Slack and GitHub Issue remediation requests per finding with elapsed days, `All` / `Unrequested` / `Requested` filters, automatic resolution on re-scan, and one-click GitHub Issue creation via `gh issue create`.
- **Runtime inventory and security updates:** list repository-declared images, runtime pins and compatibility settings. Upstream lookups cover PHP, nginx, Node.js, Go and PostgreSQL. Findings link to the official advisory or security release and show the documented fixed version when available.
- **Multi-scanner integration:** combines **Gitleaks** (working tree and Git commit history), **TruffleHog** (offline `--no-verification`), **Trivy** (SCA & IaC), **Semgrep**, **Hadolint** (Dockerfile), **Ruff**, and **zizmor**. Secret findings are redacted in source previews and reports, with CLI status, Homebrew/PyPI update checks, and one-click upgrades shown in **Runtime & Update**.
- **Authorization evidence:** for supported GitHub-pinned Python HTTP handlers, findings trace the request entry, authorization boundary, input and privileged operation. The finding includes redacted recorded snippets, exact source links and a statically checked defensive patch. Recorded evidence remains available independently of live GitHub comparison.
- **Current source and history:** open a finding to see its audited and current source lines with commit links, the default branch's latest commit, the repository's last push, and the file's last change. Live evidence uses authenticated GitHub CLI access.
- **Audit chat:** modern chat UI accessible from the sidebar or any finding, with a dynamic model selector listing all available **Antigravity CLI** models and configured providers. Each question checks GitHub and sends the question, recent messages, and comparison metadata to the selected AI.
- **Native navigation:** a macOS sidebar and toolbar, optional detail inspector, and Japanese / English switching, aligned with NetworkPNTR Mac and NetworkISPR Mac.
- **Consistent colors:** light and dark appearances share semantic roles. Blue identifies actions and selection, red marks serious findings or failures, amber indicates caution, and green denotes confirmed success. Labels and symbols accompany severity colors.
- **Cloud & CLI AI (optional):** supports **None (Static Analysis Only)** mode (all 7 CLI scanners + OSV + threat feed run with zero AI calls), plus auto-saved settings, live readiness indicators, and connection tests for **Antigravity CLI (Gemini)** (`brew install --cask antigravity-cli`, with live model discovery), GitHub Copilot SDK, OpenAI, Claude, Gemini (API key), Groq, and Local LLM. Includes optional **Second-Opinion AI Cross-Check** to verify findings in parallel with two independent models while indicating whether redacted real source code was inspected.
- **Local LLM:** connect to a loopback OpenAI-compatible API using its base URL and model identifier. An API key is optional.
- **MCP server:** seven tools for repository listings, architecture, security reports, repository analysis, snippet scanning, CycloneDX SBOM export, and SARIF export, available over stdio or local HTTP.
- **MCP client:** connect to stdio or HTTP servers, inspect tool schemas, enter JSON arguments, and explicitly run tools.

## Requirements

- Apple Silicon Mac running macOS 14 or later; the build script currently targets `arm64`.
- Xcode Command Line Tools with `swiftc`.
- Python 3, installed at `/opt/homebrew/bin/python3`, `/usr/local/bin/python3`, or `/usr/bin/python3`.
- Git and appropriate GitHub credentials for repositories you want to analyze. The analyzer can use local `gh` / Git authentication.
- Internet access for GitHub, vulnerability lookups, and cloud AI when those features are used. Local inference requires a separately running compatible model server.

## Build and install

```bash
./build.sh --install
```

The app is installed at `/Applications/RepoAUDT Mac.app`.

To build a bundle in the repository without installing it:

```bash
./build.sh --no-install
```

## Optional local scanners

```bash
brew install zizmor ruff gitleaks trufflehog trivy semgrep hadolint
```

Run **Re-scan** to include installed CLI scanner results in a saved audit. You can verify installation status for all seven scanners in **Runtime & Updates**. zizmor checks up to 25 local workflow files offline without receiving any GitHub token. When any optional CLI is missing, times out, or fails to parse an input, built-in checks continue to run and scan status is recorded in the audit and MCP reports.

Gitleaks scans both tracked working-tree snapshots and Git commit history, and TruffleHog runs in offline mode (`--no-verification`) with deduplication against HEAD findings. Hadolint audits `Dockerfile` definitions, Trivy covers SCA & IaC, and Semgrep & Ruff analyze source code.

## Getting started

1. Open RepoAUDT Mac and choose **Add Repository**.
2. Enter a GitHub URL or `owner/repo`, then start analysis.
3. Select a repository and open **Audit Results**, **Architecture & Flows** (`Components` | `Diagram` | `Execution Flow`), or **AI Chat** from the sidebar. Open details when needed.
4. Configure a provider in **AI Connections** to use AI analysis. For local inference, enter the base URL and the exact model identifier exposed by your server, then save and test.
5. Open **MCP** to copy the app's server configuration or configure an external server as a client. Review tool arguments before running a tool.

Saved analysis belongs to the recorded commit and can become outdated. Run analysis again to inspect newer code.

## Runtime patch coverage

Open **Component inventory and security updates** after re-scanning. The report includes Dockerfile and YAML images, version files, toolchain declarations and known compatibility fields. Vendor-unmapped images, unresolved tags and feed failures have separate statuses. The scan reads up to 200 declaration files and records up to 300 entries. It checks up to 16 pins per supported product, and shows the first 15 matching advisories per pin in the audit view. The structured MCP audit report contains the match list for checked pins.

PHP checks the latest 50 public php-src advisories and the upstream unsupported-branches page. nginx and PostgreSQL use official product advisories. Node.js and Go report their own branch's security releases. When a PHP advisory names affected functions, the app looks for those names in up to 120 PHP files. Results indicate possible source locations, with reachability and deployed versions unverified. Package-manager backports, base-image contents, and arbitrary dynamically resolved versions require separate evidence.

For official Docker images, the inventory can resolve simple numeric `ARG` defaults declared before the first `FROM`. It records the argument and image declaration lines and checks the default against the official feed. A build-time override can change the version. Unresolved expressions and digest-pinned images keep their existing unresolved status.

## Source revision

A GitHub repository URL resolves to the default branch's current commit. You can also specify `/tree/<branch>` or `/commit/<full-sha>`. Encode slashes in branch names as `%2F`. The audit checks out the verified commit and tree in an isolated temporary directory. The MCP audit report includes the source revision. Explicit local paths are recorded as local working-tree scans. Background refresh applies to single-repository default-branch scans. Explicit commit and branch scans remain pinned. A branch scan compares against that branch. GitHub diagnostics report local credential availability and API connectivity separately. Use **Verify diff locally** in a supported authorization finding to compare the same static rule before and after applying the recorded patch in a disposable directory.

In a supported authorization finding, enter the full SHA of a descendant commit and select **Check commit locally** to rerun the original rule on the same file. The matching local checkout must contain both commits. The result identifies both revisions and reflects local Git objects.

If the GitHub diagnostic finds a local credential but the API connection fails only inside RepoAUDT Mac, inspect outbound rules for the app and the GitHub CLI (`gh`) it launches. An app-specific rule can block connections to `github.com` even when `gh` works from a terminal. Recorded audit evidence is still available on supported findings, and the UI marks the current GitHub source as unavailable until a live read succeeds.

When the GitHub CLI can supply its local credential but its HTTP requests fail, quit RepoAUDT Mac and launch it with `open --env REPOAUDT_GITHUB_TRANSPORT=rest -a "/Applications/RepoAUDT Mac.app"`. This launch uses the same credential for read-only REST requests to GitHub and independently verifies the Git checkout when scanning.

In a finding that has a suggested command, select **Copy command** and review it in your own Terminal. The old embedded shell endpoint returns HTTP 410.

## Verification and current scope

For supported commit-pinned authorization findings, open **Private disclosure draft** to review or edit a draft and copy it. The repository's **Security policy** link opens separately so you can identify the maintainers' private channel. The draft is local to the current view.

```bash
node --test tests/ui/test_disclosure_draft.js
python3 tests/e2e/run_all_tests.py
python3 -m unittest discover -s tests/connections -v
python3 -m unittest discover -s tests/ui -v
python3 -m unittest discover -s tests/audit -v
python3 -m unittest discover -s tests/audit-tools -v
python3 -m unittest discover -s tests/source-scanners -v
python3 -m unittest discover -s tests/runtime-patches -v
python3 -m unittest discover -s tests/source-revision -v
python3 -m unittest discover -s tests/authorization -v
python3 -m unittest discover -s tests/recorded-source -v
python3 -m unittest discover -s tests/github-transport -v
python3 -m unittest discover -s tests/diff-verification -v
```

The verification run passed 197 existing tests, 8 connection tests, 3 palette tests, 5 audit evidence tests, 4 workflow-audit tests, 5 source-scanner tests, 6 runtime-patch tests, 5 source-revision tests, 5 authorization-evidence tests, 3 recorded-source tests, 4 GitHub transport tests, and 4 diff-verification tests. The palette tests cover 46 foreground/background pairs across light and dark themes, each with a contrast ratio of at least 4.5:1. This is token-level verification, not an accessibility certification of every screen.

Local LLM requests were verified with a mock HTTP server; a live Ollama / LM Studio model was not tested. MCP tool discovery and snippet scanning were also checked in the installed app. The complete PR submission, progress tracking, and fix-verification workflow remains outside this delivery's completed scope.

## Design and implementation notes

The following implementation documents are currently in Japanese:

- [UI requirements](docs/ui-redesign/requirements.md)
- [UI design](docs/ui-redesign/design.md)
- [Color roles, references, and contrast checks](docs/ui-redesign/colors.md)
- [Verification record](docs/ui-redesign/verification.md)
- [Local diff verification](docs/diff-verification/design.md)
- [Recorded-source design](docs/recorded-source/design.md)
- [Authorization evidence](docs/authorization-evidence/design.md)
- [Commit-pinned source](docs/commit-pinned-audit/design.md)
- [Runtime patch design](docs/runtime-patches/design.md)
- [Source scanner selection and scope](docs/source-scanners/design.md)
- [Audit tool evaluation and design](docs/audit-tools/design.md)
- [Audit evidence design](docs/audit-evidence/design.md) and [incident review](docs/audit-evidence/incident.md)

When features, setup instructions, or verification scope change, update both this English README and [the Japanese README](README.ja.md) together.

### Dashboard evidence
The standard dashboard compares the last observed HEAD with the saved audit SHA. Expand a status to inspect revisions and timestamps. Incomplete evidence holds the gate at UNKNOWN unless BLOCK or WARN takes precedence. PASS means the configured criteria were met for the saved assessment. Tool execution and finding counts are independent.

Use Cards to hide charts without losing their order. Priority comparisons use the preceding saved snapshot or the last snapshot at or before the selected cutoff. Reappearance requires three comparable snapshots within retained history. Absence on a scan does not establish remediation, deployment or key revocation.

### Security News
The app server checks public feeds about hourly while running, independently of commit monitoring. It catches up at startup when due. Sources include Openwall, Security Measures Lab, JPCERT/CC, JVN, Ubuntu, Debian, AWS, Google Security Blog, CISA KEV and GitHub Critical. Each source retains up to 150 entries locally. Coverage depends on publisher feeds and successful retrieval does not guarantee fresh publications.

Single-CVE items are grouped. Saved product names and CVEs provide review leads. New covers 24 hours by publication time (midnight UTC for dates alone). Patches includes Ubuntu and Debian notices and patched GitHub versions. Handling an article never resolves findings. Optional Japanese summaries send only public titles, excerpts, source names, CVEs and fix details to a configured API or local model.

The standard dashboard combines operations and priority totals. Select a P0–P3 card to open the corresponding findings.

### Advisory checks without a commit
While running, the app rechecks hourly and in the background on Check now and Analyze All. New scan data may take a minute plus processing time. The original audit timestamp remains unchanged.
Local Git objects for the audited SHA can supply package-lock.json (v2/v3) and composer.lock pins. Saved SCA evidence and supported vendor runtime feeds also contribute. GitHub reviewed advisories (100 recently updated, critical feed, first six related CVEs, up to 1,500 retained) require matching ecosystem, package and supported numeric three-part version comparisons. News alone cannot set priority. New findings are grouped into a Mac notification subject to preferences. Coverage is limited. Verify deployment and applicability independently.
If local objects needed for inventory are missing, RepoAUDT fetches the audited SHA from GitHub in a temporary directory. It verifies the commit and tree before reading dependencies and leaves the working branch untouched. Failed downloads retry on the next refresh without substituting HEAD.
Click the related count on a security article to see matching repositories and terms. Matches alone do not establish impact.

### Article review and local models
Open the original article via the heading, source or CVE. Expand with the arrow for on-device AI review hints on supported Macs. Reviewed package coordinates and versions take precedence over product-position or CVE clues. AI suggestions do not change findings.

Under AI connections choose Local LLM for either role. Start default Ollama, download and select a model. CPU, memory and storage estimates are guidelines, not performance guarantees. Updating or deleting shared models affects other apps. Selected models are protected. Confirm to upgrade Homebrew Ollama, or follow the official download link for other installations.

Open Related for version evidence, affected ranges, patched versions, and priority from corresponding audit findings. Unknowns remain pending. Outside range opens excluded comparisons. Recheck compares current advisories with saved evidence. Open audit navigates to the repository audit.

### Automatic scanner upgrades
Enable Automatically update scanners in Runtime & Updates (off by default). While RepoAUDT runs, it checks initially and every 24 hours. Only installed, unpinned Homebrew Gitleaks, TruffleHog, Trivy, YARA, Semgrep, Ruff, zizmor, actionlint and Hadolint are targeted. Changes affect shared tools and necessary dependencies. Updates defer during audits and retry failures after one hour. Disabling leaves the current upgrade running to completion.
