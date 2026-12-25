"""Testes da descoberta contínua de executáveis e capacidades."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.discovery import compare_executable_catalog, discover_available_tools, discover_executable_catalog


class TestCapabilityDiscovery(unittest.TestCase):
    def test_only_installed_supported_capabilities_are_discovered(self):
        paths = {"curl": "/usr/bin/curl", "whatweb": None, "nmap": "/usr/bin/nmap", "nikto": None}
        with patch("tools.discovery.shutil.which", side_effect=lambda name: paths[name]):
            available = discover_available_tools()
        self.assertEqual(set(available), {"http_head", "nmap"})
        self.assertEqual(available["http_head"]["executable"], "/usr/bin/curl")
        self.assertEqual(available["nmap"]["risk"], "medium")

    def test_empty_path_returns_no_capabilities(self):
        with patch("tools.discovery.shutil.which", return_value=None):
            self.assertEqual(discover_available_tools(), {})

    def test_discovers_new_executable_without_running_it(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "new-security-tool"
            executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            executable.chmod(0o755)
            catalog = discover_executable_catalog(directory)
        self.assertIn("new-security-tool", catalog)
        self.assertEqual(catalog["new-security-tool"]["status"], "discovered")
        self.assertEqual(catalog["new-security-tool"]["capability"], "")

    def test_ignores_non_executable_files_and_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "plain-file").write_text("data", encoding="utf-8")
            Path(directory, "subdir").mkdir()
            self.assertEqual(discover_executable_catalog(directory), {})

    def test_path_precedence_keeps_first_executable(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            for directory in (first, second):
                item = Path(directory) / "same-tool"
                item.write_text("#!/bin/sh\n", encoding="utf-8")
                item.chmod(0o755)
            catalog = discover_executable_catalog(os.pathsep.join((first, second)))
        self.assertEqual(catalog["same-tool"]["path"], str(Path(first) / "same-tool"))

    def test_catalog_fingerprint_detects_in_place_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "mutable-tool"
            executable.write_text("#!/bin/sh\\necho one\\n", encoding="utf-8")
            executable.chmod(0o755)
            before = discover_executable_catalog(directory)
            executable.write_text("#!/bin/sh\\necho replacement with different size\\n", encoding="utf-8")
            after = discover_executable_catalog(directory)
        self.assertEqual(compare_executable_catalog(before, after)["changed"], ["mutable-tool"])

    def test_catalog_diff_reports_added_removed_and_changed(self):
        previous = {"stable": {"path": "/a/stable"}, "removed": {"path": "/a/removed"},
                    "changed": {"path": "/a/old"}}
        current = {"stable": {"path": "/a/stable"}, "added": {"path": "/b/added"},
                   "changed": {"path": "/b/new"}}
        self.assertEqual(compare_executable_catalog(previous, current),
                         {"added": ["added"], "removed": ["removed"], "changed": ["changed"]})


if __name__ == "__main__":
    unittest.main()
