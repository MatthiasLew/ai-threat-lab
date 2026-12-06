# Documentation

Start with [Quick start](QUICK_START.md), then [current capabilities and limits](DELIVERY_STATUS.md).
The CLI and optional PySide6 desktop app use the same audit and reporting services.
See the [Windows demonstration and handoff (Polish)](UNIVERSITY_HANDOFF_PL.md) and the
[repository review map](REPOSITORY_REVIEW_2026-12-06.md).
Dated milestone and release audit records describe their original baseline. For present scope,
see [current capabilities](DELIVERY_STATUS.md) and [offline acceptance](OFFLINE_RELEASE_CRITERIA.md).

| Task | Guide |
| --- | --- |
| Install and run | [Installation](CLI_INSTALLATION.md), [quick start](QUICK_START.md) |
| Scan, verify and compare | [Scan workflow](SCAN_WORKFLOW.md), [local history](LOCAL_REPORT_HISTORY.md) |
| Console and evidence | [Console workflow](CONSOLE_WORKFLOW.md), [PDF reports](PDF_REPORTS.md) |
| Configure AI | [API acceptance](READY_FOR_API_TESTING.md), [costs](API_COSTS.md), [Gemini](GEMINI_API_ADAPTER.md) |
| Source and dependencies | [Python rules](CODE_REVIEW.md), [dependencies](DEPENDENCIES_AND_REPORTS.md), [SARIF import](SARIF_IMPORT.md) |
| Websites | [Passive HTTPS](WEBSITE_AUDIT.md), [navigation](SITE_REVIEW.md), [saved sessions](SAVED_SITE_SESSION.md), [HAR](HAR_REVIEW.md) |
| Email and files | [Gmail](GMAIL_AUDIT.md), [DNS](MAIL_DOMAIN_AUDIT.md), [attachments](ATTACHMENT_REVIEW.md), [Office](OFFICE_REVIEW.md), [reputation](FILE_REPUTATION.md) |
| Training | [Local exercises](TRAINING_LAB.md), [SMTP](SMTP_TRAINING.md), [speech](SPEECH_TRAINING.md), [avatars](STOCK_AVATAR.md), [calls](FICTIONAL_CALLS.md) |
| Develop and verify | [Architecture](ARCHITECTURE.md), [GUI API](GUI_API_HANDOFF.md), [tests](TESTING.md), [implementation workflow](IMPLEMENTATION_PLAN.md) |
| Engine / CLI stabilization | [Report](SECURITY_ENGINE_REPORT.md), [TODO](IMPLEMENTATION_TODO.md), [engine](SECURITY_ENGINE_PLAN.md), [CLI](CLI_MODERNIZATION_PLAN.md), [Agent](AGENT_MODE_PLAN.md), [validation](SECURITY_VALIDATION_PLAN.md) |
| Evaluate quality | [Real-project protocol](REAL_PROJECT_VALIDATION.md), [performance protocol](PERFORMANCE_REPORT.md) |

Use `ai-threat-lab --version` for the installed version and `COMMAND --help` for the
exact argument contract. Keys belong outside source control. No account, live
provider acceptance or release publication follows from passing local tests.

Agent interfaces: [CLI contract](AGENT_MODE.md), [local MCP](MCP_SERVER.md), [AI Dev workflow](AGENT_INTEGRATION.md).
