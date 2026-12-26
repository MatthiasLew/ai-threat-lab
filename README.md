# AI Threat Lab

Read-only security assessments, optional AI explanations with budget controls, local training
exercises and separately approved fictional email delivery.

The intended workflow is **target → relevant checks → evidence → possible impact → remediation**. Local training rehearsals record selected practice actions using synthetic data. The same Python services can power a separate GUI; optional provider adapters have offline tests.

## Agent CLI and local MCP

`ai-threat-lab agent` exposes compact, noninteractive security evidence for coding agents.
`ai-threat-lab agent mcp serve --root /absolute/approved/project` serves the same
operations over local STDIO. It reuses the existing analyzers and verified bundles,
works offline and expands one finding only on request. Scans create local artifacts.
See [Agent Mode](docs/AGENT_MODE.md), [MCP setup](docs/MCP_SERVER.md) and
[AI Dev workflow](docs/AGENT_INTEGRATION.md) for bounds, permissions and examples.

## Console workflow

[M3 offline release candidate checklist](docs/M3_OFFLINE_RELEASE_CHECKLIST.md)

Use `scanner doctor` to check Bandit availability and `scanner plan` to
validate a local candidate. [Bandit planning and execution status](docs/M3_BANDIT_PLANNING.md)

Import a saved SARIF report with `review-sarif`. Add `--structured` for
versioned external observations with producer, rule and provenance fields.
[SARIF import and supported producer examples](docs/SARIF_IMPORT.md)

[One approved fictional call](docs/FICTIONAL_CALLS.md) supports exact preview, durable
submission, bounded foreground monitoring and remote stop with a fixed disclosed announcement.

[Saved Office package review](docs/OFFICE_REVIEW.md) checks bounded XML declarations
for macro/embedded-object markers and external relationships without opening active content.

Approved fictional video scripts can use the [stock-avatar lifecycle](docs/STOCK_AVATAR.md):
exact preview, durable job, explicit download and a new plan requiring media approval.

[Saved SARIF results](docs/SARIF_IMPORT.md) from external static analyzers can feed
the same summaries and AI previews, retaining producer failures and unverified status.

Program files can optionally use [existing SHA-256 reputation](docs/FILE_REPUTATION.md),
with an exact local preview and explicit hash sharing. File bytes are not uploaded.

Passive website review can reuse an [explicitly scoped saved session](docs/SAVED_SITE_SESSION.md)
while keeping private page URLs separate from evidence prepared for AI.

Dependency inventory includes [Composer and NuGet locks](docs/COMPOSER_NUGET.md),
using the same local/GitHub collection, optional OSV lookup and saved-report workflows.

Approved fictional voice scripts can produce [stock-voice WAV assets](docs/SPEECH_TRAINING.md)
through an optional speech adapter, with exact previews and persistent request outcomes.

Ordinary email scans include [attachment structure review](docs/ATTACHMENT_REVIEW.md):
bounded MIME decoding and PE/ELF/ZIP checks without extracting or launching attachments.

Fictional email plans can use [authenticated SMTP delivery](docs/SMTP_TRAINING.md)
after exact preview confirmation and account configuration. Local rehearsals remain local.

Website workflows now include [bounded same-host navigation](docs/SITE_REVIEW.md)
and [offline browser HAR response review](docs/HAR_REVIEW.md), including saved responses
from authenticated sessions without replaying requests or sharing account credentials.

Prepared tools collect evidence; optional AI interprets it and explains what to
review. It does not generate attack code or execute tools.

### Interactive User Menu & PDF Reports (Stage 5, 5.1, 5.2 & 5.3)

Run `ai-threat-lab` with no arguments in a terminal to launch the interactive text menu:

```bash
ai-threat-lab                       # Guided terminal workflow; auto-loads saved language preference
ai-threat-lab menu                  # Explicit command to open interactive menu
ai-threat-lab menu --select-language # Force language selection prompt at launch
ai-threat-lab menu --lang pl        # Launch menu directly in Polish (or 'en' for English)
```

The interactive interface provides:
- **9-Choice Target Selection**: Local project directory, single file, GitHub repository, HTTPS website, mail domain, email message (.eml), Gmail account, security logs, or custom inputs.
- **Scan Profiles**: Choose between **Szybki / Fast** (up to 100 files), **Standardowy / Standard** (up to 1,000 files), **Rozszerzony / Extended** (up to 5,000 files), or **Niestandardowy / Custom** (up to 10,000 files).
- **Explicit Network Consent Gates**: Remote scans (GitHub, websites, DNS, Gmail) explicitly disclose the exact target host and request purpose before prompting for consent.
- **PDF Reports**: Dedicated cover page, project identity extraction, scope disclaimer, Audit Scope & Methodology section (with multi-technology detection), explicitly labeled current-source context when requested, human-grouped limitations, and deterministic Recommended Next Steps.
- **Windows Path Handling**: Safely normalizes Windows paths pasted with quotes from File Explorer.

Or run standard commands with full PDF report export support:

```bash
ai-threat-lab scan path/to/project --profile standard --output-dir results/run-01 --progress
ai-threat-lab report-export results/run-01 --format pdf --lang pl --output audit_report.pdf
ai-threat-lab brief results/run-01 --language pl
ai-threat-lab ai-prepare results/run-01 --ai-config examples/ai-budget.json --language pl --structured --split --output preview.json
ai-threat-lab setup-check --ai-config examples/ai-budget.json
```

See [PDF Reports](docs/PDF_REPORTS.md) and [i18n Architecture](docs/I18N_SYSTEM.md) for details.

Audit progress is a versioned service event stream. `scan --progress` writes JSON
events to stderr and keeps the result JSON on stdout. The bilingual menu displays
stages and offers verified history, finding details, comparison, exports and
offline diagnostics. Python clients can request cooperative cancellation without
a terminal; see [GUI API handoff](docs/GUI_API_HANDOFF.md). Cancellation is checked
between modules and before publication, not an immediate in-module timeout.

The stabilization plan and remaining limits are in
[implementation TODO](docs/IMPLEMENTATION_TODO.md),
[engine plan](docs/SECURITY_ENGINE_PLAN.md) and
[validation plan](docs/SECURITY_VALIDATION_PLAN.md).

These commands need no AI account. Saved single/batch results can feed optional
reference-validated AI advice after explicit sharing and budget configuration.
See [Quick Start](docs/QUICK_START.md), [the complete console workflow](docs/CONSOLE_WORKFLOW.md),
and [GUI API Handoff](docs/GUI_API_HANDOFF.md) for packets, estimates, structured Python APIs, as well as [Gemini API Adapter](docs/GEMINI_API_ADAPTER.md), [Performance Report](docs/PERFORMANCE_REPORT.md), and [Real Project Validation](docs/REAL_PROJECT_VALIDATION.md), [PDF Reports](docs/PDF_REPORTS.md), and [i18n Architecture](docs/I18N_SYSTEM.md)
for setup and limitations.

### Desktop application

On Windows, run these commands from the repository root to install the desktop
dependencies into the local virtual environment and launch the app.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[desktop]"
.\.venv\Scripts\python.exe -m ai_threat_lab_desktop
```

Use `.\.venv\Scripts\python.exe -m ai_threat_lab` for the terminal menu in the
same environment. The desktop audit form supports all nine menu choices.
GitHub, HTTPS, mail DNS and Gmail show their destinations and disclosures before
requesting one-time consent. Gmail uses the existing `GMAIL_ACCESS_TOKEN` setup.
Security-log routing accepts `.auth.jsonl` and `.ssh.jsonl` exports.
Advanced audit options include the report language, baseline comparison, nested
dependency inventory, and explicitly approved OSV queries with optional SQLite caching.

The Tools tab runs fixed offline diagnostics for version, installation, and local setup.
A successful setup check does not validate provider accounts or readiness.

For local AI configuration diagnostics, copy `examples/ai-budget.json` outside the
repository, edit the model, rates, and budget limits, and run
`ai-threat-lab setup-check --ai-config <local-file>`. This check reads no credential
and contacts no provider. The JSON contains settings only. For any separately
authorized provider use, supply your own key through the OS environment
(`OPENAI_API_KEY` or `GEMINI_API_KEY`) and keep it out of the JSON and repository.
Budget limits are application-side controls, not provider billing guarantees.

The desktop generates reports locally. **Wyjaśnij raport…** in Results can optionally
explain supported static HTML findings from a verified single report. Use
**Ustawienia wyjaśnień** to choose a provider and reviewed model ID, and enter your
account's rates and local limits. Each provider has its own configuration file.
The app previews the exact destination and request body before asking for a temporary
key and explicit consent for one request. **Przykład wyjaśnienia offline** opens a
static example without a provider or API key.
[Desktop settings and supported models](docs/UNIVERSITY_HANDOFF_PL.md#wyjaśnienia-raportów)

In **Zapisana wiadomość e-mail**, use **Zapisz testową wiadomość .eml** to create a neutral
local sample with reserved `example.invalid` addresses. Click **Uruchom audyt** to inspect it offline.
Select two verified single scans in History to compare them. See the
[Polish demonstration guide](docs/UNIVERSITY_HANDOFF_PL.md) for the walkthrough and limits.

The desktop acceptance tests exercise the real local services and child processes.
With the `desktop` and `dev` extras installed, set
`THREAT_LAB_DESKTOP_LIVE_PUBLIC=1` before running
`python -m pytest -q tests/test_desktop_acceptance.py` to include the public
HTTPS, DNS, GitHub and OSV checks.

## Current source version — 0.41.4 (unreleased)

The offline release candidate includes the guided PL/EN audit, reports and history, Agent Mode, nine STDIO MCP tools and saved SARIF import. Use scanner import bandit for a completed saved report. Production scanner run returns exit 2. See the [offline release audit](docs/OFFLINE_RELEASE_AUDIT_0_41_4.md) for tested scope and remaining gates.

Dependencies: [inventory, OSV and cache offline acceptance](docs/DEPENDENCIES_OFFLINE_ACCEPTANCE.md).

Gmail settings: [read-only scope and offline acceptance](docs/GMAIL_AUDIT.md).

Mail-domain DNS: [collection, failures, usage and offline acceptance](docs/MAIL_DOMAIN_AUDIT.md).

Passive HTTPS: [single-response collection and body failure handling](docs/WEBSITE_AUDIT.md).

GitHub collection: [usage, snapshot guarantees and bounds](docs/GITHUB_COLLECTION.md).

CLI installation and diagnostics: [Linux, Windows and offline wheel guide](docs/CLI_INSTALLATION.md).

Current completion criteria: [stable offline CLI scope and release gates](docs/OFFLINE_RELEASE_CRITERIA.md).

Implemented: offline multi-target batches with verified combined reports, one-command scoped scans with integrity-checked report bundles and observation comparison, bounded read-only GitHub retrieval/review with shared-commit root/opt-in nested dependency inventory, passive HTTPS HSTS/CSP/cookie/header observations, basic SPF/DMARC and supplied-selector DKIM observations, authenticated Gmail forwarding/filter checks, selected root/src Python package, relative-import and literal importlib linking, local Python (fourteen AST rule families including bounded Flask-to-shell/SQLite flows with branch joins, one-pass loops and bounded same-file calls and selected SQLite connection contexts, text/JSON/SARIF export)/secret/manifest, literal Dockerfile/workflow and structured Kubernetes JSON review, pinned Python/npm/Cargo and Go checksum-record dependency inventory and opt-in OSV matches, combined JSON/HTML remediation reports, bounded PE/ELF header and flag observations, ZIP path/metadata review, bounded normalized and selected saved OpenSSH journal authentication-event patterns, saved HTML/form/resource and exported-mail header/link/form/attachment-metadata observations, approved local text-training sessions with durable actions/cancellation, a local signed-claim journal with replay checks and provenance-separated reports, offline training workflows, and an OpenAI Responses explanation adapter with persistent cost controls.

Remote collection is explicit through `audit --network --allow-host ...`; default commands stay offline. All assessment results remain partial. Integrations are fixture-tested, not live-account validated. Fictional SMTP delivery, stock speech, stock-avatar video and one fixed training call have separate adapters and confirmation workflows. Live conversation, background call management, observed participant telemetry, active exploitation and comprehensive dependency/binary analysis are not implemented. A key alone does not provide these features.

Local multi-target workflow: [batch scans](docs/BATCH_SCANS.md).

Signed training claims: [offline journal and adapter boundary](docs/SIGNED_TRAINING_EVENTS.md).

Saved login events: [offline authentication patterns](docs/AUTHENTICATION_LOGS.md).

Saved pages and forms: [offline HTML review](docs/HTML_REVIEW.md).

Archives: [ZIP metadata review without extraction](docs/ARCHIVE_REVIEW.md).

Saved HTTP responses: [offline header review](docs/HTTP_HEADERS.md).

Kubernetes deployment files: [offline JSON review](docs/KUBERNETES.md).

Cross-file project checks: [selected Python modules and packages](docs/PYTHON_PROJECT_FLOW.md).

Selected input-to-operation paths: [bounded Python flow analysis](docs/PYTHON_FLOW.md).

Python web code: [HTML escaping and JWT signature-option review](docs/CODE_REVIEW.md).

Go projects: [offline checksum-record inventory](docs/GO.md).

New offline checks: [Rust lockfiles](docs/CARGO.md) and [exported mail](docs/MAIL_REVIEW.md).

Start with [live setup and capability limits](docs/LIVE_SETUP.md), [AI cost controls](docs/API_COSTS.md), and the [capability matrix](docs/INTEGRATIONS.md).

## Offline acceptance kit

```bash
ai-threat-lab readiness
ai-threat-lab offline-demo --output-dir demo-results/run-01
```

Open the generated `index.html` for synthetic before/after scans and all three local training channels. Approved exercise packs can also be exported as inert email previews, voice scripts and video storyboards. No API, message sending, call or media generation occurs. [Offline walkthrough](docs/OFFLINE_ACCEPTANCE.md), [configuration rules](docs/CONFIGURATION_CHECKS.md) and [complete delivery/gap matrix](docs/DELIVERY_STATUS.md).

## Quick start

Requires Python 3.12 or later. No runtime dependencies, AI API, GPU, or network are needed after installation.

```bash
python -m venv .venv
```

Activate with `.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` on Linux/macOS, then:

```bash
python -m pip install -e ".[dev]"
python -m ai_threat_lab scenarios
python -m ai_threat_lab interactive
python -m ai_threat_lab analyze voice_deepfake --proposed callback --proposed independent_approval
python -m ai_threat_lab analyze voice_deepfake --proposed callback --format json --output analysis.json
```

The installed `ai-threat-lab` entrypoint accepts the same arguments. Exports create a new file and refuse to overwrite existing reports. See the [user guide](docs/USER_GUIDE.md) for all options and expected results.

## One-command scans and comparison

```bash
ai-threat-lab scan path/to/project --output-dir scan-results/run-01
ai-threat-lab scan-check scan-results/run-01
# GitHub source and root lockfiles from the same commit:
ai-threat-lab scan https://github.com/owner/repository --network --allow-host github.com --output-dir scan-results/github-01
# Run again after reviewing or changing the same target:
ai-threat-lab scan path/to/project --output-dir scan-results/run-02 --baseline scan-results/run-01
ai-threat-lab scan-compare scan-results/run-01 scan-results/run-02
```

The bundle includes source observations, an automatic root dependency inventory, module status, JSON/HTML reports and a hash manifest. Online dependency checks additionally require `--network --share-packages`. Remote targets require `--network --allow-host EXACT_HOST`. No model call occurs. Failures remain explicit; disappearance is labeled **no longer observed**, never automatically **fixed**. [Scan workflow and limits](docs/SCAN_WORKFLOW.md).

For monorepos, add `--recursive-dependencies` to `scan` or `audit-deps` to inventory supported manifests in bounded subdirectories, preserving subproject origins. Root-only remains the default. [Monorepo rules and limits](docs/MONOREPOS.md).

## Read-only audits and optional AI

```bash
ai-threat-lab audit path/to/project --output assessment.json
ai-threat-lab audit https://github.com/owner/repository --network --allow-host github.com
ai-threat-lab audit https://your-domain.example --network --allow-host your-domain.example
ai-threat-lab audit mail-domain:your-domain.example --network --allow-host your-domain.example --dkim-selector actual-selector
# Estimate only: no key or API call. Replace the example model/prices before live use.
ai-threat-lab ai-explain assessment.json --ai-config examples/ai-budget.json --ledger costs.sqlite --dry-run
ai-threat-lab api-costs --ledger costs.sqlite
```

API costs are reduced by local checks first, deduplicated minimal evidence, explicit output limits and optional exact-match caching. Atomic SQLite reservations enforce a local daily budget and request count; uncertain calls retain reservations and are never automatically retried. Example prices are synthetic. See [API_COSTS.md](docs/API_COSTS.md) before transmitting evidence.

Local program-file paths now receive bounded PE/ELF header and flag observations, ZIP path/metadata review, with malformed structures explicitly marked unchecked. No binary is executed. [Binary scope, checks and limitations](docs/BINARY_AUDIT.md).

## Dependency advisories and combined reports

```bash
# Offline pinned-version inventory; no installation or API call:
ai-threat-lab audit-deps path/to/project --output inventory.json
# Explicitly share package names/versions with OSV, without using an AI model:
ai-threat-lab audit-deps path/to/project --network --share-packages --advisory-cache advisories.sqlite --output dependencies.json
ai-threat-lab audit-report assessment.json dependencies.json --output combined.json
ai-threat-lab audit-report assessment.json dependencies.json --format html --output report.html
```

Supported inputs are `requirements*.txt` with exact pins, npm `package-lock.json` versions 2/3, `uv.lock` and `poetry.lock`. Only the specified directory's supported manifests are read; no recursive dependency installation or resolution occurs. OSV findings are advisory/version matches, not proof of exploitability. HTML works offline and contains no scripts or external assets. [Dependency and report guide](docs/DEPENDENCIES_AND_REPORTS.md).

## Complete offline campaign workflow

```bash
python -m ai_threat_lab --config examples/providers.json doctor
python -m ai_threat_lab campaign-example voice_training --output request.json
python -m ai_threat_lab campaign-prepare request.json --output plan.json
# Review plan.json before recording approval:
python -m ai_threat_lab campaign-approve plan.json --reviewer "Reviewer" --output approval.json
python -m ai_threat_lab campaign-simulate plan.json --approval approval.json --ledger attempts.sqlite --output result.json
```

This simulates only; it cannot send messages or place calls. Reusing the same plan and ledger is rejected. See [provider development](docs/PROVIDER_DEVELOPMENT.md) for API adapter contracts and [testing](docs/TESTING.md) for the full validation strategy.

## Local interactive training

Use the approved plan/approval files from the workflow above:

```bash
ai-threat-lab training-start plan.json --approval approval.json --participant-id trainee-01 --ledger training.sqlite --output session.json
# Copy session_id from session.json; enter only numbered menu selections:
ai-threat-lab training-run SESSION_ID --ledger training.sqlite
ai-threat-lab training-report --ledger training.sqlite --format html --output training-report.html
# Permanently revoke this local plan; copy plan_digest from session.json:
ai-threat-lab training-cancel --plan-digest PLAN_DIGEST --ledger training.sqlite
```

This is a **local text rehearsal** for email, voice or video scenarios. It never sends, calls, opens links, loads media or records raw responses. The SQLite session survives restarts and enforces preview approval, scope expiry, action replay protection and cancellation. Reports describe operator-selected actions, not measured employee behavior or proven identity verification. See [training lab guide](docs/TRAINING_LAB.md).

## Assessment and training demos

```bash
python -m ai_threat_lab assess path/to/project
python -m ai_threat_lab assess path/to/export.eml
python -m ai_threat_lab assess https://example.invalid
python -m ai_threat_lab campaigns
python -m ai_threat_lab campaign-demo voice_training
python -m ai_threat_lab campaign-report examples/training-events.json
```

Local checks report candidates and unchecked areas. Remote targets without adapters return `not_configured`, never a security guarantee. Training demos use fictional identities and synthetic information; no messages or calls are sent.

See [assessment](docs/ASSESSMENT.md), [campaign scenarios](docs/CAMPAIGNS.md), and [integration contracts](docs/INTEGRATIONS.md).

## Educational risk modules

The catalog also includes **brute force**, **credential stuffing**, and **security flaws in AI-generated code**. These describe fictional risks and defenses; no passwords are generated or attempted.

A separate local Python reviewer finds selected risky constructs:

```bash
python -m ai_threat_lab review-code path/to/example.py --format json
```

It never executes or uploads the source. Findings require human review. See [SARIF export](docs/SARIF.md), [code review](docs/CODE_REVIEW.md) and [catalog extension guide](docs/EXTENDING_SCENARIOS.md).

## Educational risk workflow

1. Select a social-engineering, authentication-threat, or code-security scenario.
2. Configure a fictional target, its access level, and organizational context.
3. Review campaign stages, warning signs, and potential consequences.
4. Inspect an explained likelihood and impact assessment.
5. Select applicable defenses and compare baseline and residual risk.
6. Export the analysis as TXT or JSON.

The educational risk module uses predefined scenarios and deterministic rules. It does not require an AI API, GPU, or online service. AI is the subject of the analysis; live content generation is not an MVP requirement.

## Technology

| Component | Choice |
| --- | --- |
| Shared engine | Python 3.12+ |
| Domain models | Typed dataclasses |
| First interface | CLI using argparse and interactive prompts |
| Desktop interface | PySide6 Essentials, available as the optional `desktop` extra |
| Scenario catalog | Versioned JSON |
| Initial exports | TXT and JSON |
| Verification | pytest |

## Core design principle

The CLI and desktop app call the same application service. The desktop app uses
the public Python API for audit plans, progress, saved results, and report exports.


## Risk assessment

The initial educational matrix uses **risk = likelihood × impact**, with each input rated from 1 to 5.

| Score | Label |
| --- | --- |
| 1–4 | Low |
| 5–9 | Moderate |
| 10–14 | High |
| 15–19 | Very high |
| 20–25 | Critical |

Scores are illustrative ordinal assessments, not measured probabilities, financial forecasts, or certified security conclusions. Control adjustments must be scenario-specific and explained. The project will not present invented effectiveness percentages as evidence.

## Documentation

- [Documentation index](docs/README.md)
- [Ready for controlled API testing](docs/READY_FOR_API_TESTING.md)
- [Design diagrams](docs/DIAGRAMS.md)
- [Planned user guide](docs/USER_GUIDE.md)

- [Project scope and requirements](docs/PROJECT_PLAN.md)
- [Implementation roadmap](docs/ROADMAP.md)
- [Architecture and proposed service contract](docs/ARCHITECTURE.md)
- [Scenario catalog](docs/SCENARIOS.md)
- [Risk model and limitations](docs/RISK_MODEL.md)
- [GUI handoff](docs/GUI_HANDOFF.md)
- [Development and acceptance checks](docs/DEVELOPMENT.md)

## Educational boundaries

Training demos and risk simulation consist of local fictional narratives and rule-based assessments. Actual local source/mail checks have explicitly limited coverage. It does not send phishing messages, collect credentials, impersonate real people, clone voices, generate deceptive videos, or attack external systems. Potential losses will be described qualitatively unless the user supplies explicitly fictional amounts.

Local event imports also support historical receipt queries and combined rehearsal/event cancellation. See [local training control](docs/LOCAL_TRAINING_CONTROL.md) for commands and SQLite prerequisites.

Selected saved OpenSSH journal exports now work through `review-ssh-journal` and explicit `.ssh.jsonl` scans. See [SSH journal review](docs/SSH_JOURNAL_REVIEW.md) for export instructions, supported messages and privacy/collection limits.

The AI explanation/cost module is **offline complete within its [acceptance contract](docs/AI_OFFLINE_ACCEPTANCE.md)**: reservations, budget limits, cache cleanup, unknown outcomes, reconciliation and output safety are fixture-tested. Actual model/account/prices and live billing/output validation remain deferred. See [API_COSTS.md](docs/API_COSTS.md).

Reports and local history are **offline complete within the [reporting acceptance contract](docs/REPORTS_OFFLINE_ACCEPTANCE.md)**. Use `history-list HISTORY_ROOT` for a verified JSON/HTML catalog and `report-export SAVED_RUN --format html --output NEW_FILE` to export saved single/batch evidence without rescanning. See [local history](docs/LOCAL_REPORT_HISTORY.md).

For a saved observation, select it in the desktop results and choose **Notatka recenzenta…**. Save or reopen a separate review note JSON, or export that note alone as PDF. The CLI provides the same local workflow via `review-note`. Notes are not model input or proof of a fix; they do not change findings or priorities.

### Report and AI boundaries

Saved PDF exports do not reopen source paths from report contents. Explicitly supplied
local context is confined to the chosen root, redacted for known credential patterns
and labeled as current, not a verified scan snapshot. Secret findings omit context.
AI attachments require a valid advisory schema and matching evidence digest.

The menu asks for an explicit AI configuration and packet selection before showing
the outgoing evidence and cost. It reuses that configuration for the call and shares
a local budget journal across audits. This is not a provider-enforced account cap.
See [documentation](docs/README.md) for current guides and validation boundaries.
