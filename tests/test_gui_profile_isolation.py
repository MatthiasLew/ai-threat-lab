"""Profile settings returned to GUI callers must be independent."""

from unittest import TestCase
from unittest.mock import patch

from ai_threat_lab import scan_engine
from ai_threat_lab.gui_api import get_scan_profile, get_scan_profiles


class GuiProfileIsolationTests(TestCase):
    def test_profile_catalog_calls_do_not_share_edits(self) -> None:
        profiles = {"fast": {"max_files": 100, "name_en": "Fast"}}
        with patch.object(scan_engine, "SCAN_PROFILES", profiles):
            first = get_scan_profiles()
            second = get_scan_profiles()
            first["fast"].update(max_files=101, name_en="Edited")
            self.assertEqual(second["fast"], {"max_files": 100, "name_en": "Fast"})
            self.assertEqual(get_scan_profiles()["fast"]["name_en"], "Fast")
            self.assertEqual(get_scan_profile("fast")["max_files"], 100)
            self.assertEqual(scan_engine.get_scan_profile("fast")["max_files"], 100)

    def test_profile_catalog_copies_nested_metadata(self) -> None:
        profiles = {"fast": {"metadata": {"labels": ["Original"]}}}
        with patch.object(scan_engine, "SCAN_PROFILES", profiles):
            first = get_scan_profiles()
            first["fast"]["metadata"]["labels"].append("Edited")
            self.assertEqual(get_scan_profiles()["fast"]["metadata"]["labels"], ["Original"])
