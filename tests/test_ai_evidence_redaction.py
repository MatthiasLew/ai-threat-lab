"""Packing report text must remove recognized secret markers in every retained field."""

import json
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from ai_threat_lab.ai_costs import AIConfig, BudgetedAI, CostLedger, compact_evidence


class EvidenceRedactionTests(TestCase):
    def test_all_retained_text_fields_are_redacted_without_mutating_report(self):
        marker = "-----BEGIN PRIVATE KEY-----"  # Synthetic delimiter, not a key.
        body = {
            "target_kind": f"kind {marker}",
            "status": f"status {marker}",
            "not_checked": [f"limitation {marker}"],
            "findings": [{
                "check": f"check {marker}",
                "status": f"finding status {marker}",
                "evidence": f"evidence {marker}",
                "recommendation": f"remediation {marker}",
                "evidence_id": "a" * 64,
            }],
            "raw": "not included",
        }
        original = deepcopy(body)
        packed = compact_evidence(body, 12000)
        self.assertNotIn(marker, packed)
        self.assertEqual(packed.count("[REDACTED_SECRET]"), 7)
        self.assertEqual(json.loads(packed)["findings"][0]["evidence_id"], "a" * 64)
        self.assertNotIn("raw", json.loads(packed))
        self.assertEqual(body, original)


    def test_redacted_prompt_and_cache_do_not_depend_on_recognized_marker(self):
        class Provider:
            def __init__(self):
                self.prompts = []

            def respond(self, model, instructions, prompt, maximum):
                self.prompts.append(prompt)
                return "Synthetic defensive explanation.", 100, 20

        def document(marker):
            return {
                "target_kind": "local_project",
                "status": "partial",
                "not_checked": [f"Limitation: {marker}"],
                "findings": [{
                    "check": "fixture",
                    "status": "candidate",
                    "evidence": "Sample",
                    "recommendation": f"Review {marker}",
                    "evidence_id": "b" * 64,
                }],
            }

        def never_connect(*args, **kwargs):
            raise AssertionError("Unexpected network access in offline test")

        first = document("-----BEGIN RSA PRIVATE KEY-----")
        second = document("-----BEGIN EC PRIVATE KEY-----")
        with TemporaryDirectory() as folder, patch(
            "socket.socket.connect", never_connect
        ), patch("socket.getaddrinfo", never_connect):
            provider = Provider()
            ai = BudgetedAI(
                AIConfig("fixture-model", "2", "8", cache_ttl_seconds=60),
                CostLedger(Path(folder) / "costs.sqlite"),
                provider,
                clock=lambda: 1000,
            )
            self.assertEqual(ai.explain(first, dry_run=True), ai.explain(second, dry_run=True))
            self.assertEqual(provider.prompts, [])
            self.assertEqual(ai.explain(first)["status"], "generated")
            self.assertEqual(ai.explain(second)["status"], "cached")
            self.assertEqual(len(provider.prompts), 1)
            self.assertNotIn("PRIVATE KEY", provider.prompts[0])
