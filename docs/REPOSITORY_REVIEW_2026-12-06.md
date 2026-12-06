# Przegląd repozytorium — 6 grudnia 2026

Baza `2bbb01329d1fcdcc6b3c7ba4f396090f804ef7d9`. Mapa obejmuje 128 modułów Pythona w `src/` i 145 dokumentów Markdown w `docs/` z tej bazy. Grupy odzwierciedlają główną odpowiedzialność plików. Zasoby w `src/ai_threat_lab/data/`, skrypty, testy i artefakty benchmarków wspierają te podsystemy.

## Ścieżki przejrzane szczegółowo

| Ścieżka | Wynik |
| --- | --- |
| Start | `pyproject.toml` rejestruje launcher, a `ai_threat_lab_desktop.__main__` uruchamia Qt. Na Lenovo uruchomiono zainstalowany EXE poza ekranem oraz sprawdzono zainstalowany punkt wejścia na lokalnej próbce. |
| Audyt | `targets.py` i `app.py` przygotowują plan przez `gui_api`. Zgoda jest osobna dla operacji zdalnych. Interfejs odróżnia niezbadaną treść HTTP, błędy modułów i ukończoną kontrolę bez ustaleń. |
| Historia i raporty | `local_history`, `scan_bundle` i `evidence` sprawdzają pakiet przed wyświetleniem lub eksportem. Regresje obejmują odczyt po usunięciu źródła, eksport PDF i porównanie. Brak pola języka w pakiecie uzasadnia opisanie obecnego zachowania zamiast zmiany schematu. |
| Lokalny e-mail | Przycisk zapisuje stały tekst, respektuje anulowanie i chroni istniejący plik. Regresje obejmują analizę poprawnej, uszkodzonej oraz zbyt dużej wiadomości na syntetycznych danych. |
| Narzędzia | Osobna zakładka dopuszcza wybrane lokalne polecenia diagnostyczne. Wynik diagnostyki nie stanowi walidacji kont dostawców. |

Na Lenovo 95 testów offline przeszło. Pominięto cztery testy publicznych integracji oraz dwa przypadki zależne od obsługi dowiązań i nazw POSIX. Ruff przeszedł. Lokalny build bez izolacji zbudował pakiety sdist i wheel 0.41.4. Sprawdzono 16 nowych lokalnych odnośników. Pozostałe podsystemy zmapowano z kodu i dokumentacji. Przegląd nie obejmował rzeczywistych kont, płatnych modeli, dostawców szkoleniowych, publicznych audytów ani uruchomienia skanera produkcyjnego. Nie stanowi certyfikacji bezpieczeństwa.

CI dla scalanych zmian: [#37](https://github.com/MatthiasLew/ai-threat-lab/actions/runs/47664439405) i [#36](https://github.com/MatthiasLew/ai-threat-lab/actions/runs/47665343129). [Audyt wydania 0.41.4](OFFLINE_RELEASE_AUDIT_0_41_4.md) i dokumenty etapów M2–M4 opisują własne historyczne wersje.

## Mapa podsystemów

### Desktop i kontrakt GUI

**Moduły** — `gui_api`, `desktop/__init__`, `desktop/__main__`, `desktop/app`, `desktop/pages`, `desktop/targets`, `desktop/tools_page`, `desktop/widgets`, `desktop/windows_theme`.

**Dokumenty z bazy** — `GUI_API_HANDOFF.md`, `GUI_HANDOFF.md`.

### CLI, instalacja, integracja i diagnostyka

**Moduły** — `__init__`, `__main__`, `_version`, `agent_cli`, `agent_fs`, `agent_mcp`, `agent_protocol`, `agent_resources`, `agent_service`, `agent_worker`, `audit_console`, `cli`, `console`, `console_workflows`, `installation`, `integration_cli`, `interactive_menu`, `offline_cli`, `path_utils`, `readiness`, `setup_check`, `setup_profiles`, `tool_plan`, `workbench_cli`.

**Dokumenty z bazy** — `AGENT_INTEGRATION.md`, `AGENT_MODE.md`, `AGENT_MODE_PLAN.md`, `CLI_INSTALLATION.md`, `CLI_MODERNIZATION_PLAN.md`, `CLI_OFFLINE_ACCEPTANCE.md`, `CONSOLE_COMPLETION.md`, `CONSOLE_WORKFLOW.md`, `DEVELOPMENT.md`, `EXTENDING_SCENARIOS.md`, `INTEGRATIONS.md`, `LIVE_SETUP.md`, `MCP_SERVER.md`, `QUICK_START.md`, `USER_GUIDE.md`.

### Ocena, skanowanie i analiza kodu

**Moduły** — `acceptance_samples`, `additional_locks`, `analyzer`, `assessment`, `batch_scan`, `catalog`, `code_review`, `code_snippet`, `config_review`, `dependencies`, `dependency_paths`, `go_inventory`, `kubernetes_review`, `local_inventory`, `models`, `python_call_binding`, `python_flow`, `python_import_calls`, `python_module_index`, `python_project_flow`, `python_sqlite_context`, `python_web_patterns`, `risk`, `scan_cli`, `scan_engine`, `scan_lifecycle`, `workflows`.

**Dokumenty z bazy** — `ASSESSMENT.md`, `BATCH_SCANS.md`, `CARGO.md`, `CODE_REVIEW.md`, `COMPOSER_NUGET.md`, `CONFIGURATION_CHECKS.md`, `DEPENDENCIES_AND_REPORTS.md`, `DEPENDENCIES_OFFLINE_ACCEPTANCE.md`, `GO.md`, `KUBERNETES.md`, `MONOREPOS.md`, `PYTHON_FLOW.md`, `PYTHON_PROJECT_FLOW.md`, `RISK_MODEL.md`, `SCAN_WORKFLOW.md`, `SCENARIOS.md`.

### Pasywne kontrole i analiza plików

**Moduły** — `archive_review`, `attachment_review`, `auth_log_review`, `binary_audit`, `binary_samples`, `file_reputation`, `har_review`, `header_review`, `html_review`, `http_client`, `mail_review`, `office_review`, `remote_audit`, `reputation_cli`, `session_http`, `site_review`, `ssh_journal_review`.

**Dokumenty z bazy** — `ARCHIVE_REVIEW.md`, `ATTACHMENT_REVIEW.md`, `AUTHENTICATION_LOGS.md`, `BINARY_AUDIT.md`, `FILE_REPUTATION.md`, `GITHUB_COLLECTION.md`, `GITHUB_OFFLINE_ACCEPTANCE.md`, `GMAIL_AUDIT.md`, `HAR_REVIEW.md`, `HTML_REVIEW.md`, `HTTP_HEADERS.md`, `MAIL_DOMAIN_AUDIT.md`, `MAIL_REVIEW.md`, `OFFICE_REVIEW.md`, `SAVED_SITE_SESSION.md`, `SITE_REVIEW.md`, `SSH_JOURNAL_REVIEW.md`, `WEBSITE_AUDIT.md`, `WEBSITE_OFFLINE_ACCEPTANCE.md`.

### Wyniki, historia i eksport

**Moduły** — `audit_report`, `contracts`, `evidence`, `finding_details`, `i18n`, `local_history`, `pdf_report`, `pdf_writer`, `report_io`, `reports`, `sarif`, `sarif_review`, `scan_bundle`.

**Dokumenty z bazy** — `I18N_SYSTEM.md`, `LOCAL_REPORT_HISTORY.md`, `PDF_REPORTS.md`, `REPORTS_OFFLINE_ACCEPTANCE.md`, `SARIF.md`, `SARIF_IMPORT.md`.

### AI i budżety

**Moduły** — `ai_costs`, `ai_review`, `gemini_adapter`, `providers`, `review_packets`.

**Dokumenty z bazy** — `AI_OFFLINE_ACCEPTANCE.md`, `API_COSTS.md`, `GEMINI_API_ADAPTER.md`, `PROVIDER_DEVELOPMENT.md`, `READY_FOR_API_TESTING.md`.

### Ćwiczenia i integracje szkoleniowe

**Moduły** — `avatar_cli`, `avatar_jobs`, `avatar_training`, `call_cli`, `call_jobs`, `call_training`, `call_watch`, `campaign_cli`, `campaigns`, `delivery_cli`, `delivery_ledger`, `dispatch_journal`, `exercise_export`, `local_training_control`, `smtp_training`, `speech_cli`, `speech_training`, `training_cli`, `training_events`, `training_events_cli`, `training_lab`, `voice_exercise`.

**Dokumenty z bazy** — `CAMPAIGNS.md`, `FICTIONAL_CALLS.md`, `LOCAL_TRAINING_CONTROL.md`, `SIGNED_TRAINING_EVENTS.md`, `SMTP_TRAINING.md`, `SPEECH_TRAINING.md`, `STOCK_AVATAR.md`, `TRAINING_LAB.md`.

### Skaner zewnętrzny i izolacja

**Moduły** — `bandit_runtime_review`, `bandit_wheel_tree`, `scanner_approval`, `scanner_cli`, `scanner_objects`, `scanner_owner_ipc`, `scanner_owner_review`, `scanner_plan`, `scanner_report`, `scanner_sandbox`, `scanner_staging`.

**Dokumenty z bazy** — `M4_14_OWNER_IPC.md`, `M4_3_AUTHORIZATION_API.md`, `M4_SECURITY_MODEL.md`, `M4_WINDOWS_APPCONTAINER.md`.

### Stan, architektura i weryfikacja

**Dokumenty z bazy** — `ARCHITECTURE.md`, `DELIVERY_STATUS.md`, `DIAGRAMS.md`, `IMPLEMENTATION_PLAN.md`, `IMPLEMENTATION_TODO.md`, `M2_ACCEPTANCE.md`, `M2_ASYNC_MCP.md`, `M2_BENCHMARK_METHOD.md`, `M2_CLOSURE_PLAN.md`, `M2_CLOSURE_REPORT.md`, `M2_FINAL_GATE.md`, `M2_FINAL_REPORT.md`, `M2_IMPLEMENTATION_PLAN.md`, `M2_PR12_REVIEW.md`, `M3_ACCEPTANCE.md`, `M3_BANDIT_PLANNING.md`, `M3_COMPLETION_REPORT.md`, `M3_FINAL_REPORT.md`, `M3_IMPLEMENTATION_PLAN.md`, `M3_INTEGRATIONS.md`, `M3_OFFLINE_RELEASE_CHECKLIST.md`, `M3_TODO.md`, `M4_10_ACCEPTANCE.md`, `M4_10_IMPLEMENTATION_PLAN.md`, `M4_10_RUNTIME_MANIFEST.md`, `M4_11_ACCEPTANCE.md`, `M4_11_IMPLEMENTATION_PLAN.md`, `M4_11_RUNTIME_EVIDENCE.md`, `M4_12_ACCEPTANCE.md`, `M4_12_IMPLEMENTATION_PLAN.md`, `M4_12_IO_EVIDENCE.md`, `M4_12_RECOVERY_EVIDENCE.md`, `M4_13_ACCEPTANCE.md`, `M4_13_BANDIT_E2E_EVIDENCE.md`, `M4_13_IMPLEMENTATION_PLAN.md`, `M4_14_ACCEPTANCE.md`, `M4_14_IMPLEMENTATION_PLAN.md`, `M4_14_SECURITY_EVIDENCE.md`, `M4_15_ACCEPTANCE.md`, `M4_15_END_TO_END_EVIDENCE.md`, `M4_15_FINAL_INTEGRATION_AUDIT.md`, `M4_15_IMPLEMENTATION_PLAN.md`, `M4_3_ACCEPTANCE.md`, `M4_3_IMPLEMENTATION_PLAN.md`, `M4_4_IMPLEMENTATION_PLAN.md`, `M4_5_IMPLEMENTATION_PLAN.md`, `M4_6_IMPLEMENTATION_PLAN.md`, `M4_7_IMPLEMENTATION_PLAN.md`, `M4_8_IMPLEMENTATION_PLAN.md`, `M4_9_ACCEPTANCE.md`, `M4_9_IMPLEMENTATION_PLAN.md`, `M4_9_RUNTIME_MANIFEST.md`, `M4_ACCEPTANCE.md`, `M4_IMPLEMENTATION_PLAN.md`, `M4_PROGRESS_REPORT.md`, `M4_ROADMAP.md`, `M4_TODO.md`, `OFFLINE_ACCEPTANCE.md`, `OFFLINE_RELEASE_AUDIT_0_41_4.md`, `OFFLINE_RELEASE_CRITERIA.md`, `PERFORMANCE_REPORT.md`, `PROJECT_PLAN.md`, `PROJECT_STATUS_REVIEW.md`, `README.md`, `REAL_PROJECT_VALIDATION.md`, `ROADMAP.md`, `SECURITY_ENGINE_PLAN.md`, `SECURITY_ENGINE_REPORT.md`, `SECURITY_VALIDATION_PLAN.md`, `TESTING.md`.
