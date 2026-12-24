"""Testes do registro fechado e da construção segura de comandos."""

import unittest
from unittest.mock import patch

from tools.registry import build_command, ollama_tool_definitions


class TestCommandRegistry(unittest.TestCase):
    """Confere allowlist, escopo e ausência de shell arbitrária."""
    def test_http_head_builds_fixed_argv(self):
        with patch("tools.registry.shutil.which", return_value="/usr/bin/curl"):
            command, target, risk = build_command(
                "http_head", {"target": "http://192.168.56.102/"},
                ("192.168.56.102",),
            )
        self.assertEqual(command[0], "/usr/bin/curl")
        self.assertIn("--head", command)
        self.assertEqual(target, "http://192.168.56.102/")
        self.assertEqual(risk.value, "low")

    def test_unknown_tool_is_rejected(self):
        with self.assertRaises(ValueError):
            build_command("shell", {"target": "192.168.56.102"}, ("192.168.56.102",))

    def test_out_of_scope_target_is_rejected(self):
        with self.assertRaises(ValueError):
            build_command("nmap", {"target": "192.168.56.103"}, ("192.168.56.102",))

    def test_extra_arguments_cannot_change_command(self):
        with patch("tools.registry.shutil.which", return_value="/usr/bin/nmap"):
            command, _, _ = build_command(
                "nmap", {"target": "192.168.56.102", "flags": "--script vuln; id"},
                ("192.168.56.102",),
            )
        self.assertNotIn("--script", command)
        self.assertNotIn("id", command)

    def test_tool_schema_exposes_optional_burp_selection(self):
        definition = ollama_tool_definitions()[0]["function"]
        properties = definition["parameters"]["properties"]

        self.assertIn("use_burp", properties)
        self.assertEqual(properties["use_burp"]["type"], "boolean")
        self.assertEqual(
            definition["parameters"]["required"],
            ["tool", "target"],
        )

    def test_model_schema_contains_only_discovered_capabilities(self):
        definition = ollama_tool_definitions(["http_head", "nmap"])[0]["function"]
        properties = definition["parameters"]["properties"]

        self.assertEqual(properties["tool"]["enum"], ["http_head", "nmap"])

    def test_empty_discovery_exposes_no_execution_tool(self):
        self.assertEqual(ollama_tool_definitions([]), [])

    def test_missing_tool_is_reported(self):
        with patch("tools.registry.shutil.which", return_value=None):
            with self.assertRaises(FileNotFoundError):
                build_command("whatweb", {"target": "192.168.56.102"},
                              ("192.168.56.102",))


if __name__ == "__main__":
    unittest.main()
