"""Opt-in provider explanations for a small, verified local report projection."""

import ctypes
import hashlib
import json
import os
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from ai_threat_lab.ai_costs import (
    AIConfig,
    BudgetedAI,
    CostLedger,
    OpenAIResponses,
    compact_evidence,
    money,
)
from ai_threat_lab.ai_review import (
    TEXT_FORMAT,
    review_instructions,
    review_service,
    validate_review,
)
from ai_threat_lab.dependency_paths import linked
from ai_threat_lab.gemini_adapter import (
    GEMINI_ENDPOINT_TEMPLATE,
    GEMINI_HOST,
    GEMINI_RESPONSE_SCHEMA,
    GeminiGenerateContent,
    gemini_review_service,
)
from ai_threat_lab.http_client import PublicHTTPS
from ai_threat_lab.local_history import load_saved_run
from ai_threat_lab.models import ValidationError
from ai_threat_lab.providers import ProviderError
from ai_threat_lab.report_io import read_regular, report_read_budget
from ai_threat_lab.scan_bundle import document

from .claude_explanation import CLAUDE_ENDPOINT, CLAUDE_FORMAT, CLAUDE_HOST, ClaudeMessages
from .explanation_diagnostics import (
    ExplanationDiagnostics,
    ExplanationFailure,
    ObservedLedger,
    ObservedTransport,
)

RULES = frozenset({
    "html_external_script_without_integrity",
    "html_mixed_active_content",
    "html_password_form_cross_origin",
    "html_password_form_get",
    "html_password_form_http",
})
MODEL = "gpt-4.1-mini-2025-04-14"
PROVIDERS = {
    "openai": "OpenAI",
    "gemini": "Google Gemini Developer API",
    "anthropic": "Anthropic Claude",
}
MODELS = {
    "openai": (MODEL, "gpt-5.4-mini"),
    "gemini": ("gemini-3.5-flash-lite", "gemini-3.6-flash"),
    "anthropic": ("claude-haiku-5-5", "claude-sonnet-4-6"),
}
SETTINGS_FILENAMES = {
    "openai": "report-explanation.json",
    "gemini": "report-explanation-gemini.json",
    "anthropic": "report-explanation-claude.json",
}
OPENAI_HOST = "api.openai.com"
OPENAI_ENDPOINT = "https://api.openai.com/v1/responses"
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
    provider: str

    @property
    def destination(self) -> str:
        return provider_destination(self.provider, self.config.model)

    def send(self, key: str) -> str:
        facts = ExplanationDiagnostics(provider=self.provider, model=self.config.model)
        try:
            return self._send(key, facts)
        except ProviderError as error:
            if facts.reservation == "recorded" and error.category == "MAX_OUTPUT_TOKENS":
                facts.category = "response_limit"
            raise ExplanationFailure(facts) from None
        except Exception:
            raise ExplanationFailure(facts) from None

    def _send(self, key: str, facts: ExplanationDiagnostics) -> str:
        if not valid_key(key, self.provider):
            facts.category = "configuration"
            raise ValidationError("Wpisz klucz API wybranego dostawcy.")
        evidence = json.loads(self.prompt)
        adapter = explanation_adapter(self.provider, key, diagnostics=facts)
        if (
            key.encode() in self.payload
            or key in self.destination
            or adapter.request_body(
                self.config.model, review_instructions("pl"), self.prompt,
                self.config.max_output_tokens,
            ) != self.payload
        ):
            facts.category = "configuration"
            raise ValidationError("Podgląd żądania stracił ważność.")
        facts.stage, facts.category = "reservation", "ledger"
        require_local_path(self.ledger_path)
        ledger = ObservedLedger(CostLedger(self.ledger_path), facts)
        service, evidence = explanation_service(
            self.provider, self.config, ledger, adapter, evidence,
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


def valid_key(key: str, provider: str = "openai") -> bool:
    if provider == "openai":
        return not key.startswith("sk-ant-") and bool(
            re.fullmatch(r"sk-[A-Za-z0-9_-]{16,253}", key)
        )
    if provider == "gemini":
        # Auth keys and legacy keys may have different prefixes. Accept only safe
        # header characters and explicitly exclude OpenAI/Anthropic-style keys.
        return not key.startswith("sk-") and bool(re.fullmatch(r"[A-Za-z0-9._~+/=-]{16,256}", key))
    if provider == "anthropic":
        return bool(re.fullmatch(r"sk-ant-api[A-Za-z0-9_-]{12,246}", key))
    return False


def validate_provider(provider: str) -> None:
    if not isinstance(provider, str) or provider not in PROVIDERS:
        raise ValidationError("Wybierz obsługiwanego dostawcę wyjaśnień.")


def provider_destination(provider: str, model: str) -> str:
    validate_provider(provider)
    if model not in MODELS[provider]:
        raise ValidationError("Wybierz obsługiwany model tego dostawcy.")
    if provider == "openai":
        return OPENAI_ENDPOINT
    if provider == "anthropic":
        return CLAUDE_ENDPOINT
    return GEMINI_ENDPOINT_TEMPLATE.format(model=model)


def explanation_adapter(
    provider: str, key: str | None = None, *, diagnostics: ExplanationDiagnostics | None = None,
):
    validate_provider(provider)
    host = {"openai": OPENAI_HOST, "anthropic": CLAUDE_HOST, "gemini": GEMINI_HOST}[provider]
    client = PublicHTTPS({host}, max_requests=1) if key is not None else None
    if client is not None and diagnostics is not None:
        client = ObservedTransport(client, diagnostics)
    if provider == "openai":
        return OpenAIResponses(client, text_format=TEXT_FORMAT, api_key=key)
    if provider == "anthropic":
        return ClaudeMessages(client, key)
    return GeminiGenerateContent(
        client, response_schema=GEMINI_RESPONSE_SCHEMA, api_key=key, thinking_level="MINIMAL",
    )


def explanation_service(provider: str, config, ledger, adapter, evidence):
    if provider == "openai":
        return review_service(config, ledger, adapter, evidence, language="pl")
    if provider == "gemini":
        return gemini_review_service(config, ledger, adapter, evidence, language="pl")
    instructions = review_instructions("pl")
    prompt = compact_evidence(evidence, config.max_input_bytes)
    expected = {row["evidence_id"] for row in evidence["findings"]}
    payload = adapter.request_body(config.model, instructions, prompt, config.max_output_tokens)
    framing = len(payload) - len((instructions + prompt).encode())
    return BudgetedAI(
        config, ledger, adapter, instructions=instructions,
        response_validator=lambda text: validate_review(text, expected),
        extra_input_bytes=framing,
        response_contract=json.dumps(CLAUDE_FORMAT, sort_keys=True),
        language="pl",
    ), evidence


class ExplanationConfigMissing(ValidationError):
    """An eligible report can continue through first-time local setup."""


class ExplanationProviderRequired(ValidationError):
    """Multiple local settings exist, so the user must choose a destination."""

    def __init__(self, providers: tuple[str, ...]):
        super().__init__("Wybierz dostawcę wyjaśnienia.")
        self.providers = providers


def explanation_config_path(provider: str = "openai") -> Path:
    validate_provider(provider)
    return Path.home() / ".ai-threat-lab" / SETTINGS_FILENAMES[provider]


def validate_explanation_config(raw: dict, provider: str = "openai") -> AIConfig:
    validate_provider(provider)
    required = {"daily_budget_usd", "max_input_bytes", "max_output_tokens"}
    if not required.issubset(raw):
        raise ValidationError("Konfiguracja musi określać budżet i limity wejścia oraz wyjścia.")
    config = AIConfig.from_document(raw)
    provider_destination(provider, config.model)
    if config.cache_ttl_seconds != 0:
        raise ValidationError("Ustaw cache_ttl_seconds na 0.")
    return config


def configuration_exists(path: Path) -> bool:
    require_local_path(path)
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        raise ValidationError("Nie można odczytać lokalnej konfiguracji wyjaśnień.") from None


def load_explanation_config(provider: str) -> tuple[AIConfig, bytes]:
    path = explanation_config_path(provider)
    if not configuration_exists(path):
        raise ExplanationConfigMissing("Brak lokalnej konfiguracji wyjaśnień.")
    try:
        contents = read_regular(path, 8192)
        return validate_explanation_config(document(contents), provider), contents
    except (OSError, ValueError):
        raise ValidationError(
            f"Sprawdź istniejący plik {path.name}. "
            "Popraw go zgodnie z instrukcją. Aplikacja zachowała plik."
        ) from None


def save_explanation_config(
    config: AIConfig, provider: str, *, previous: bytes | None = None,
) -> None:
    path = explanation_config_path(provider)
    require_local_path(path)
    try:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        require_local_path(path)
        with TemporaryDirectory(dir=path.parent) as directory:
            staged = Path(directory) / path.name
            staged.write_text(
                json.dumps({"schema_version": 1, **asdict(config)}, indent=2) + "\n",
                encoding="utf-8",
            )
            require_local_path(path)
            # Serialize edits from this app. A stale dialog cannot overwrite newer settings.
            lock = path.with_suffix(".lock")
            lock.mkdir()
            try:
                if previous is not None:
                    _, current = load_explanation_config(provider)
                    if current != previous:
                        raise ValidationError("Ustawienia zmieniły się. Otwórz formularz ponownie.")
                    staged.replace(path)
                elif os.name == "nt":
                    staged.rename(path)
                else:
                    os.link(staged, path)
            finally:
                lock.rmdir()
    except FileExistsError:
        raise ValidationError(
            "Konfiguracja już istnieje lub jest zapisywana. Otwórz ustawienia ponownie."
        ) from None
    except OSError:
        raise ValidationError("Nie można zapisać lokalnej konfiguracji wyjaśnień.") from None


def prepare_explanation(run_dir: Path, provider: str | None = None) -> PreparedExplanation:
    facts = ExplanationDiagnostics(provider=provider, stage="report")
    try:
        return _prepare_explanation(run_dir, facts)
    except ExplanationConfigMissing:
        if provider is None:
            raise
        facts.category = "configuration"
        raise ExplanationFailure(facts) from None
    except (ExplanationProviderRequired, ExplanationFailure):
        raise
    except ValidationError:
        facts.category = facts.stage if facts.stage in ("report", "configuration") else "input"
        raise ExplanationFailure(facts) from None
    except Exception:
        raise ExplanationFailure(facts) from None


def _prepare_explanation(run_dir: Path, facts: ExplanationDiagnostics) -> PreparedExplanation:
    evidence = minimized_report(run_dir)
    facts.stage = "configuration"
    provider = facts.provider
    if provider is None:
        saved = tuple(
            item for item in PROVIDERS if configuration_exists(explanation_config_path(item))
        )
        if not saved:
            raise ExplanationConfigMissing("Brak lokalnej konfiguracji wyjaśnień.")
        if len(saved) > 1:
            raise ExplanationProviderRequired(saved)
        provider = saved[0]
    facts.provider = provider
    config, _ = load_explanation_config(provider)
    facts.model = config.model
    settings = explanation_config_path(provider).parent
    facts.stage = "preparation"
    adapter = explanation_adapter(provider)
    service, evidence = explanation_service(provider, config, None, adapter, evidence)
    prompt = compact_evidence(evidence, config.max_input_bytes)
    estimate = service.explain(evidence, dry_run=True)["reserved_usd"]
    if money(estimate) > money(config.daily_budget_usd):
        facts.category = "budget"
        raise ExplanationFailure(facts)
    payload = adapter.request_body(
        config.model, service.instructions, prompt, config.max_output_tokens,
    )
    return PreparedExplanation(
        config, settings / "report-explanation.sqlite", prompt, payload, estimate, provider,
    )
