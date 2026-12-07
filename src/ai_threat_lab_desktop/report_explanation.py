"""Opt-in OpenAI explanations for a small, verified local report projection."""

import ctypes
import hashlib
import json
import os
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from ai_threat_lab.ai_costs import AIConfig, CostLedger, OpenAIResponses, compact_evidence, money
from ai_threat_lab.ai_review import (
    TEXT_FORMAT,
    review_instructions,
    review_service,
    validate_review,
)
from ai_threat_lab.dependency_paths import linked
from ai_threat_lab.http_client import PublicHTTPS
from ai_threat_lab.local_history import load_saved_run
from ai_threat_lab.models import ValidationError
from ai_threat_lab.providers import ProviderError
from ai_threat_lab.report_io import read_regular, report_read_budget
from ai_threat_lab.scan_bundle import document

RULES = frozenset({
    "html_external_script_without_integrity",
    "html_mixed_active_content",
    "html_password_form_cross_origin",
    "html_password_form_get",
    "html_password_form_http",
})
MODEL = "gpt-4.1-mini-2025-04-14"
PRIORITIES = ("P1", "P2", "P3")
MAX_FINDINGS = 100


def require_local_path(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise ValidationError("Wybierz zapis na lokalnym dysku.")
    if os.name == "nt" and (
        not re.fullmatch(r"[A-Za-z]:", path.drive)
        or ctypes.windll.kernel32.GetDriveTypeW(path.anchor) != 3
    ):
        raise ValidationError("Wybierz zapis na lokalnym dysku.")
    if any(linked(entry) for entry in (path, *path.parents)):
        raise ValidationError("Ścieżka nie może zawierać dowiązań.")


def minimized_report(run_dir: Path) -> dict:
    require_local_path(run_dir)
    with report_read_budget(32 * 1024 * 1024):
        saved = load_saved_run(run_dir)
    if saved["kind"] != "scan":
        raise ValidationError("Wybierz zweryfikowany raport pojedynczego audytu.")
    if saved["failed_components"]:
        raise ValidationError("Raport zawiera błędy wykonania modułów.")
    rows = saved["report"]["findings"]
    if len(rows) > MAX_FINDINGS:
        raise ValidationError("Raport przekracza limit ustaleń dla wyjaśnienia.")
    counts = Counter()
    for row in rows:
        rule, priority = row["check"], row["triage_priority"]
        if rule not in RULES or priority not in PRIORITIES:
            raise ValidationError("Raport zawiera reguły poza zakresem wyjaśnienia.")
        counts[rule, priority] += 1
    if not counts:
        raise ValidationError("Raport nie zawiera ustaleń do wyjaśnienia.")
    return {
        "findings": [
            {
                "check": rule,
                "status": "candidate",
                "evidence": f"priority={priority}; count={count}",
                "recommendation": "Explain the rule and suggest defensive verification.",
                "evidence_id": hashlib.sha256(f"{rule}:{priority}".encode()).hexdigest(),
            }
            for (rule, priority), count in sorted(counts.items())
        ]
    }


@dataclass(frozen=True)
class PreparedExplanation:
    config: AIConfig
    ledger_path: Path
    prompt: str
    payload: bytes
    estimate: str

    def send(self, key: str) -> str:
        if not valid_key(key):
            raise ValidationError("Wpisz poprawny format klucza osobistego OpenAI.")
        require_local_path(self.ledger_path)
        evidence = json.loads(self.prompt)
        provider = OpenAIResponses(
            PublicHTTPS({"api.openai.com"}, max_requests=1),
            text_format=TEXT_FORMAT,
            api_key=key,
        )
        if provider.request_body(
            self.config.model, review_instructions("pl"), self.prompt,
            self.config.max_output_tokens,
        ) != self.payload:
            raise ValidationError("Podgląd żądania stracił ważność.")
        service, evidence = review_service(
            self.config, CostLedger(self.ledger_path), provider, evidence, language="pl",
        )
        result = service.explain(evidence)
        if "text" not in result or key in result["text"]:
            raise ProviderError("Wyjaśnienie nie przeszło walidacji.")
        expected = {row["evidence_id"] for row in evidence["findings"]}
        review = validate_review(result["text"], expected)
        observations = {row["evidence_id"]: row for row in review["observations"]}
        sections = [review["summary"]]
        for finding in evidence["findings"]:
            row = observations[finding["evidence_id"]]
            sections.append("\n".join((
                finding["check"], row["explanation"], row["what_to_review"],
                row["suggested_remediation"],
            )))
        sections.append(review["uncertainty"])
        explanation = "\n\n".join(sections)
        if key in explanation:
            raise ProviderError("Wyjaśnienie nie przeszło walidacji.")
        return explanation


def valid_key(key: str) -> bool:
    return bool(re.fullmatch(r"sk-[A-Za-z0-9_-]{16,253}", key))


class ExplanationConfigMissing(ValidationError):
    """An eligible report can continue through first-time local setup."""


def explanation_config_path() -> Path:
    return Path.home() / ".ai-threat-lab" / "report-explanation.json"


def validate_explanation_config(raw: dict) -> AIConfig:
    required = {"daily_budget_usd", "max_input_bytes", "max_output_tokens"}
    if not required.issubset(raw):
        raise ValidationError("Konfiguracja musi określać budżet i limity wejścia oraz wyjścia.")
    config = AIConfig.from_document(raw)
    if config.model != MODEL or config.cache_ttl_seconds != 0:
        raise ValidationError(f"Wybierz model {MODEL} i wyłącz zapisywanie odpowiedzi w cache.")
    return config


def load_explanation_config(path: Path) -> AIConfig:
    require_local_path(path)
    try:
        path.lstat()
    except FileNotFoundError:
        raise ExplanationConfigMissing("Brak lokalnej konfiguracji wyjaśnień.") from None
    except OSError:
        raise ValidationError("Nie można odczytać lokalnej konfiguracji wyjaśnień.") from None
    try:
        return validate_explanation_config(document(read_regular(path, 8192)))
    except (OSError, ValueError):
        raise ValidationError(
            "Sprawdź istniejący plik .ai-threat-lab/report-explanation.json. "
            "Popraw go zgodnie z instrukcją. Aplikacja zachowała plik."
        ) from None


def save_explanation_config(config: AIConfig) -> None:
    path = explanation_config_path()
    require_local_path(path)
    try:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        require_local_path(path)
        # Publish a complete file atomically under a name that must be absent.
        with TemporaryDirectory(dir=path.parent) as directory:
            staged = Path(directory) / path.name
            staged.write_text(
                json.dumps({"schema_version": 1, **asdict(config)}, indent=2) + "\n",
                encoding="utf-8",
            )
            require_local_path(path)
            if os.name == "nt":
                staged.rename(path)
            else:
                os.link(staged, path)
    except FileExistsError:
        raise ValidationError(
            "Plik konfiguracji już istnieje. Zamknij to okno i ponów próbę."
        ) from None
    except OSError:
        raise ValidationError("Nie można zapisać lokalnej konfiguracji wyjaśnień.") from None


def prepare_explanation(run_dir: Path) -> PreparedExplanation:
    evidence = minimized_report(run_dir)
    config_path = explanation_config_path()
    config = load_explanation_config(config_path)
    settings = config_path.parent
    provider = OpenAIResponses(None, text_format=TEXT_FORMAT)
    service, evidence = review_service(config, None, provider, evidence, language="pl")
    prompt = compact_evidence(evidence, config.max_input_bytes)
    estimate = service.explain(evidence, dry_run=True)["reserved_usd"]
    if money(estimate) > money(config.daily_budget_usd):
        raise ValidationError("Szacowany koszt przekracza lokalny budżet dzienny.")
    payload = provider.request_body(
        config.model, service.instructions, prompt, config.max_output_tokens,
    )
    return PreparedExplanation(
        config, settings / "report-explanation.sqlite", prompt, payload, estimate,
    )
