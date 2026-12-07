"""Text-only Claude Messages transport for the desktop explanation consent flow."""

import json

from ai_threat_lab.ai_costs import integer
from ai_threat_lab.ai_review import SCHEMA
from ai_threat_lab.providers import ProviderError

CLAUDE_HOST = "api.anthropic.com"
CLAUDE_ENDPOINT = f"https://{CLAUDE_HOST}/v1/messages"
CLAUDE_VERSION = "2026-10-21"
CLAUDE_FORMAT = {"type": "json_schema", "schema": SCHEMA}


class ClaudeMessages:
    PROVIDER_ID = "anthropic"

    def __init__(self, client, key):
        self.client = client
        self._key = key

    def request_body(self, model, instructions, prompt, max_output_tokens) -> bytes:
        return json.dumps({
            "model": model,
            "system": instructions,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": max_output_tokens,
            "thinking": {"type": "disabled"},
            "output_config": {"effort": "low", "format": CLAUDE_FORMAT},
            "service_tier": "standard_only",
            "tools": [],
        }).encode()

    def respond(self, model, instructions, prompt, max_output_tokens):
        try:
            response = self.client.request(
                CLAUDE_ENDPOINT, method="POST",
                headers={
                    "x-api-key": self._key,
                    "anthropic-version": CLAUDE_VERSION,
                    "Content-Type": "application/json",
                },
                body=self.request_body(model, instructions, prompt, max_output_tokens),
            )
            if response.status != 200:
                raise ValueError
            data = response.document()
            if data.get("role") != "assistant" or data.get("type") != "message":
                raise ValueError
            usage = data["usage"]
            inputs = integer(usage["input_tokens"], 0, 10**9, "input_tokens")
            outputs = integer(usage["output_tokens"], 0, 10**9, "output_tokens")
            cached = optional_count(usage, "cache_read_input_tokens")
            writes = optional_count(usage, "cache_creation_input_tokens")
            tools = usage.get("server_tool_use")
            if tools is None:
                tools = {}
            details = usage.get("output_tokens_details")
            thoughts = 0 if details is None else optional_count(details, "thinking_tokens")
            if (
                thoughts > outputs
                or writes
                or any(type(count) is not int or count != 0 for count in tools.values())
            ):
                raise ValueError
            parts = data["content"]
            if (
                data.get("stop_reason") != "end_turn"
                or not isinstance(parts, list)
                or not parts
                or any(part.get("type") != "text" for part in parts)
            ):
                # We can still record a coherent usage receipt. The shared
                # response validator rejects this empty structured review.
                return "{}", inputs + cached, outputs
            text = "".join(part["text"] for part in parts)
            if self._key in text:
                text = "{}"
            return text, inputs + cached, outputs
        except Exception:
            # A transport error or untrusted receipt may contain credentials.
            raise ProviderError("Report explanation provider request failed") from None


def optional_count(usage, name):
    value = usage.get(name)
    return 0 if value is None else integer(value, 0, 10**9, name)
