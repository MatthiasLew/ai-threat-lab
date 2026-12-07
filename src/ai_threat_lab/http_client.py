"""Bounded HTTPS with exact host scope, pinned public DNS addresses and no redirects."""

import http.client
import ipaddress
import json
import re
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

from ._version import __version__
from .models import ValidationError
from .providers import ProviderError


class HTTPTransportError(ProviderError):
    """Safe transport facts available even if no response body can be returned."""

    def __init__(self, message, *, kind, attempted=True, status=None):
        super().__init__(message)
        self.kind = kind
        self.attempted = attempted
        self.status = status


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    header_items: tuple[tuple[str, str], ...] = ()
    body_status: str = "complete"

    def document(self) -> dict:
        if self.body_status != "complete":
            raise ProviderError("Provider response body is incomplete")
        try:
            result = json.loads(self.body)
            if not isinstance(result, dict):
                raise ValueError
            # Bound structure independently of interpreter-specific JSON recursion limits.
            # Keep iterator frames rather than duplicating a broad response into a worklist.
            stack = [(iter(result.values()), 1)]
            while stack:
                children, depth = stack[-1]
                try:
                    value = next(children)
                except StopIteration:
                    stack.pop()
                    continue
                if isinstance(value, (dict, list)):
                    if depth >= 64:
                        raise ValueError
                    nested = value.values() if isinstance(value, dict) else value
                    stack.append((iter(nested), depth + 1))
            return result
        except (ValueError, UnicodeError, RecursionError):
            raise ProviderError("Provider returned invalid JSON") from None


def public_address(host: str) -> str:
    try:
        addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ips = [str(item[4][0]) for item in addresses]
        if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips):
            raise ValueError
        return ips[0]
    except (OSError, ValueError):
        raise HTTPTransportError(
            "Target DNS is unavailable or resolves outside public address space",
            kind="connection", attempted=False,
        ) from None


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, address: str, timeout: float):
        super().__init__(host, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        # The TLS name remains the original host; the connection uses the validated IP.
        raw = socket.create_connection((self.address, 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class PublicHTTPS:
    def __init__(
        self,
        allowed_hosts,
        *,
        max_bytes=1024 * 1024,
        max_requests=110,
        timeout=15,
        allow_partial_body=False,
    ):
        if (
            type(max_bytes) is not int
            or not 1 <= max_bytes <= 8 * 1024 * 1024
            or type(max_requests) is not int
            or not 1 <= max_requests <= 200
        ):
            raise ValidationError("Invalid HTTP size or request limit")
        if type(timeout) not in (int, float) or not 0 < timeout <= 120:
            raise ValidationError("HTTP timeout must be between 0 and 120 seconds")
        if type(allow_partial_body) is not bool:
            raise ValidationError("Partial response selection must be boolean")
        self.allow_partial_body = allow_partial_body
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts)
        self.max_bytes, self.max_requests, self.timeout = max_bytes, max_requests, timeout
        self.requests = 0

    def request(self, url, *, method="GET", headers=None, body=None) -> HttpResponse:
        try:
            parsed = urlsplit(url)
            port = parsed.port
        except ValueError:
            raise ValidationError("Malformed HTTPS URL") from None
        if (
            parsed.scheme != "https"
            or parsed.hostname not in self.allowed_hosts
            or port not in (None, 443)
            or parsed.username
            or parsed.password
            or parsed.fragment
            or re.search(r"[\x00-\x20\x7f]", url)
            or method not in ("GET", "POST", "PUT")
        ):
            raise ValidationError("HTTPS request is outside exact approved host scope")
        if self.allow_partial_body and method != "GET":
            raise ValidationError("Partial response collection is restricted to GET")
        endpoints = {
            ("api.openai.com", "/v1/responses"),
            ("api.anthropic.com", "/v1/messages"),
            ("api.osv.dev", "/v1/querybatch"),
        }
        endpoints.update(
            (f"{region}.tts.speech.microsoft.com", "/cognitiveservices/v1")
            for region in ("eastus", "westeurope", "northeurope")
        )
        call_route = parsed.hostname == "api.twilio.com" and re.fullmatch(
            r"/2010-04-01/Accounts/AC[a-fA-F0-9]{32}/Calls(?:/CA[a-fA-F0-9]{32})?\.json",
            parsed.path,
        )
        gemini_route = parsed.hostname == "generativelanguage.googleapis.com" and bool(
            re.fullmatch(
                r"/v1beta/models/[A-Za-z0-9][A-Za-z0-9._-]{0,127}:generateContent",
                parsed.path,
            )
        )
        if method == "POST" and (
            (
                (parsed.hostname, parsed.path) not in endpoints
                and not call_route
                and not gemini_route
            )
            or parsed.query
        ):
            raise ValidationError("POST is restricted to supported provider routes")
        if method == "PUT" and not (
            re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cognitiveservices\.azure\.com",
                parsed.hostname,
            )
            and re.fullmatch(r"/avatar/batchsyntheses/[a-f0-9]{64}", parsed.path)
            and parsed.query == "api-version=2024-08-01"
        ):
            raise ValidationError("PUT is restricted to an exact stock-avatar job endpoint")
        if self.requests >= self.max_requests:
            raise ProviderError("HTTP request budget exhausted")
        address = public_address(parsed.hostname)
        self.requests += 1
        connection = _PinnedHTTPS(parsed.hostname, address, self.timeout)
        status = None
        try:
            connection.request(
                method,
                parsed.path + ("?" + parsed.query if parsed.query else ""),
                body=body,
                headers={"User-Agent": f"AI-Threat-Lab/{__version__}", **(headers or {})},
            )
            response = connection.getresponse()
            status = response.status
            items = tuple((key.lower(), value) for key, value in response.getheaders())
            data, body_status = self._read_body(response)
            return HttpResponse(status, dict(items), data, items, body_status)
        except ssl.SSLError as exc:
            raise HTTPTransportError(
                f"HTTPS TLS error ({type(exc).__name__})", kind="connection", status=status,
            ) from None
        except (TimeoutError, socket.timeout) as exc:
            raise HTTPTransportError(
                f"HTTPS request timed out ({type(exc).__name__})", kind="timeout", status=status,
            ) from None
        except (
            ConnectionError,
            ConnectionResetError,
            ConnectionRefusedError,
            BrokenPipeError,
        ) as exc:
            raise HTTPTransportError(
                f"HTTPS connection error ({type(exc).__name__})", kind="connection", status=status,
            ) from None
        except (OSError, http.client.HTTPException) as exc:
            raise HTTPTransportError(
                f"HTTPS request failed ({type(exc).__name__}); no automatic retry was performed",
                kind="malformed" if isinstance(exc, http.client.HTTPException) else "connection",
                status=status,
            ) from None
        finally:
            connection.close()

    def _read_body(self, response):
        remaining = getattr(response, "length", None)
        if self.allow_partial_body and type(remaining) is int and remaining > self.max_bytes:
            return b"", "size_limit"
        try:
            data = response.read(self.max_bytes + 1)
        except (OSError, http.client.HTTPException):
            if not self.allow_partial_body:
                raise
            return b"", "read_error"
        if len(data) > self.max_bytes:
            if not self.allow_partial_body:
                raise HTTPTransportError(
                    "Provider response exceeded the size limit",
                    kind="malformed", status=response.status,
                )
            return b"", "size_limit"
        # Bounded HTTPResponse.read(amt) can return short without IncompleteRead.
        if getattr(response, "length", None) not in (None, 0):
            if not self.allow_partial_body:
                raise HTTPTransportError(
                    "Provider response body is incomplete",
                    kind="malformed", status=response.status,
                )
            return b"", "read_error"
        return data, "complete"


def get_document(client, url, headers=None) -> dict:
    response = client.request(url, headers=headers)
    if response.status != 200:
        raise ProviderError(f"Read-only provider returned HTTP {response.status}")
    return response.document()
