"""Record only structured facts for one desktop explanation attempt."""

from dataclasses import dataclass

from ai_threat_lab.ai_costs import CostBudgetExceeded, CostReservationPending
from ai_threat_lab.http_client import HTTPTransportError
from ai_threat_lab.models import ValidationError


@dataclass
class ExplanationDiagnostics:
    provider: str | None = None
    model: str | None = None
    stage: str = "preparation"
    category: str = "unknown"
    request: str = "none"
    status: int | None = None
    reservation: str | None = "none"

    def observe_response(self, status):
        self.stage = "response"
        self.request = "received"
        self.status = status if type(status) is int and 100 <= status <= 599 else None
        if self.status in (401, 403):
            self.category = "auth"
        elif self.status == 429:
            self.category = "rate"
        elif self.status in (400, 404, 405, 413, 415, 422):
            self.category = "rejection"
        elif self.status in (408, 504):
            self.category = "timeout"
        elif self.status is not None and 300 <= self.status <= 399:
            self.category = "redirect"
        elif self.status is not None and 500 <= self.status <= 599:
            self.category = "server"
        elif self.status == 200:
            # Used only if the prepared explanation cannot consume the successful HTTP response.
            self.category = "malformed"


class ExplanationFailure(ValidationError):
    def __init__(self, diagnostics: ExplanationDiagnostics):
        super().__init__("Nie uzyskano wyjaśnienia.")
        self.diagnostics = diagnostics


class ObservedTransport:
    def __init__(self, client, diagnostics: ExplanationDiagnostics):
        self.client = client
        self.diagnostics = diagnostics

    def request(self, *args, **kwargs):
        facts = self.diagnostics
        facts.stage = "transport"
        facts.category = "unknown"
        facts.request = "attempted"
        try:
            response = self.client.request(*args, **kwargs)
        except HTTPTransportError as error:
            if error.status is not None:
                facts.observe_response(error.status)
            if not error.attempted:
                facts.request = "none"
            if facts.category in ("unknown", "malformed"):
                facts.category = error.kind
            raise
        except TimeoutError:
            facts.category = "timeout"
            raise
        except ConnectionError:
            facts.category = "connection"
            raise
        facts.observe_response(response.status)
        return response


class ObservedLedger:
    def __init__(self, ledger, diagnostics: ExplanationDiagnostics):
        self.ledger = ledger
        self.diagnostics = diagnostics

    def reserve(self, *args, **kwargs):
        facts = self.diagnostics
        facts.stage = "reservation"
        facts.category = "ledger"
        facts.reservation = None
        try:
            identifier, cached = self.ledger.reserve(*args, **kwargs)
        except CostBudgetExceeded:
            facts.category = "budget"
            facts.reservation = "none"
            raise
        except CostReservationPending:
            facts.category = "pending"
            facts.reservation = "previous"
            raise
        facts.reservation = "held" if cached is None else "none"
        facts.category = "unknown"
        return identifier, cached

    def complete(self, *args, **kwargs):
        facts = self.diagnostics
        facts.reservation = None
        try:
            self.ledger.complete(*args, **kwargs)
        except Exception:
            facts.stage = "receipt"
            facts.category = "ledger_write"
            raise
        facts.reservation = "recorded"
