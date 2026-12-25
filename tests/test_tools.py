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

    def test_specialized_tool_accepts_engagement_target_without_legacy_allowlist(self):
        from security.engagement import EngagementScope

        scope = EngagementScope.from_dict({
            "engagement_id": "ENG-001",
            "client": "Cliente",
            "authorization_reference": "OS-001",
            "targets": [{
                "host": "app.example.org",
                "protocols": ["tcp"],
                "ports": [80, 443],
            }],
        })
        with patch("tools.registry.shutil.which", return_value="/usr/bin/curl"):
            command, target, _ = build_command(
                "http_head", {"target": "https://app.example.org/"},
                (), engagement_scope=scope,
            )
        self.assertEqual(target, "https://app.example.org/")
        self.assertEqual(command[0], "/usr/bin/curl")

    def test_extra_arguments_cannot_change_command(self):
        with patch("tools.registry.shutil.which", return_value="/usr/bin/nmap"):
            command, _, _ = build_command(
                "nmap", {"target": "192.168.56.102", "flags": "--script vuln; id"},
                ("192.168.56.102",),
            )
        self.assertNotIn("--script", command)
        self.assertNotIn("id", command)

    def test_tool_schema_exposes_optional_burp_selection(self):
        definition = next(item["function"] for item in ollama_tool_definitions() if item["function"]["name"] == "run_security_tool")
        properties = definition["parameters"]["properties"]

        self.assertIn("use_burp", properties)
        self.assertEqual(properties["use_burp"]["type"], "boolean")
        self.assertEqual(
            definition["parameters"]["required"],
            ["tool", "target"],
        )

    def test_model_schema_contains_only_discovered_capabilities(self):
        definition = next(item["function"] for item in ollama_tool_definitions(["http_head", "nmap"]) if item["function"]["name"] == "run_security_tool")
        properties = definition["parameters"]["properties"]

        self.assertEqual(properties["tool"]["enum"], ["http_head", "nmap"])

    def test_dynamic_schema_exposes_discovered_executables_for_execution(self):
        definitions = ollama_tool_definitions(
            ["http_head"],
            discovered_executables=["sqlmap", "burpsuite"],
        )
        dynamic = next(
            item["function"] for item in definitions
            if item["function"]["name"] == "run_discovered_tool"
        )
        properties = dynamic["parameters"]["properties"]
        self.assertEqual(properties["name"]["enum"], ["burpsuite", "sqlmap"])
        self.assertEqual(properties["arguments"]["type"], "array")
        self.assertEqual(
            dynamic["parameters"]["required"],
            ["name", "target", "arguments"],
        )

    def test_empty_discovery_exposes_no_execution_tool(self):
        self.assertEqual(
            [item["function"]["name"] for item in ollama_tool_definitions([], internet_enabled=False)],
            ["search_local_documentation"],
        )

    def test_missing_tool_is_reported(self):
        with patch("tools.registry.shutil.which", return_value=None):
            with self.assertRaises(FileNotFoundError):
                build_command("whatweb", {"target": "192.168.56.102"},
                              ("192.168.56.102",))

    def test_web_research_tools_are_exposed_without_local_tools(self):
        definitions = ollama_tool_definitions([], internet_enabled=True)
        names = [item["function"]["name"] for item in definitions]
        self.assertEqual(names, ["search_local_documentation", "web_search", "web_fetch"])

    def test_web_research_tools_can_be_disabled(self):
        definitions = ollama_tool_definitions(["http_head"], internet_enabled=False)
        self.assertEqual([item["function"]["name"] for item in definitions],
                         ["search_local_documentation", "run_security_tool"])


if __name__ == "__main__":
    unittest.main()
