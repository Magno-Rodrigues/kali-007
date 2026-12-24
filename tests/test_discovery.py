"""Testes da descoberta dinâmica de capacidades instaladas."""

import unittest
from unittest.mock import patch

from tools.discovery import discover_available_tools


class TestCapabilityDiscovery(unittest.TestCase):
    def test_only_installed_supported_capabilities_are_discovered(self):
        paths = {
            "curl": "/usr/bin/curl",
            "whatweb": None,
            "nmap": "/usr/bin/nmap",
            "nikto": None,
        }

        with patch("tools.discovery.shutil.which", side_effect=lambda name: paths[name]):
            available = discover_available_tools()

        self.assertEqual(set(available), {"http_head", "nmap"})
        self.assertEqual(available["http_head"]["executable"], "/usr/bin/curl")
        self.assertEqual(available["nmap"]["risk"], "medium")

    def test_empty_path_returns_no_capabilities(self):
        with patch("tools.discovery.shutil.which", return_value=None):
            self.assertEqual(discover_available_tools(), {})


if __name__ == "__main__":
    unittest.main()
