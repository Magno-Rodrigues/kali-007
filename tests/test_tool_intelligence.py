"""Testes da inteligência local de ferramentas sem execução de binários."""
import gzip
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tools.intelligence import inspect_local_tool


class TestToolIntelligence(unittest.TestCase):
    def setUp(self):
        self.info = {
            "path": "/usr/bin/example-tool",
            "real_path": "/usr/bin/example-tool",
            "fingerprint": "1:2:3:4:5",
            "capability": "",
            "status": "discovered",
        }

    @patch("tools.intelligence._read_man_page", return_value=(None, None))
    @patch("tools.intelligence.subprocess.run")
    def test_bulk_inventory_reads_all_package_metadata_without_running_tools(self, run, read_man):
        from tools.intelligence import inspect_local_tool_inventory
        catalog = {
            "example-tool": {**self.info},
            "second-tool": {
                "path": "/usr/bin/second-tool",
                "real_path": "/usr/bin/second-tool",
                "fingerprint": "6:7:8:9:10",
                "capability": "",
                "status": "discovered",
            },
        }
        run.side_effect = [
            Mock(returncode=0, stdout=(
                "example-package: /usr/bin/example-tool\n"
                "example-package: /usr/bin/second-tool\n"
            ), stderr=""),
            Mock(returncode=0, stdout="example-package\t1.2.3-4\tnetwork scanner for security auditing\n", stderr=""),
        ]
        result = inspect_local_tool_inventory(catalog, man_roots=(), dpkg_query_path="/usr/bin/dpkg-query")
        self.assertEqual(set(result), {"example-tool", "second-tool"})
        self.assertEqual(result["example-tool"]["package"], "example-package")
        self.assertEqual(result["second-tool"]["version"], "1.2.3-4")
        self.assertEqual(result["example-tool"]["package_description"], "network scanner for security auditing")
        self.assertEqual(result["example-tool"]["security_relevance"]["classification"], "pentest_relevante")
        self.assertFalse(result["example-tool"]["execution_performed"])
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[0].args[0][1:3], ["-S", "--"])
        self.assertEqual(run.call_args_list[1].args[0][1], "-W")
        self.assertTrue(all(call.kwargs["shell"] is False for call in run.call_args_list))
        self.assertEqual(read_man.call_count, 2)
    @patch("tools.intelligence._read_man_page", return_value=(None, None))
    @patch("tools.intelligence._trusted_dpkg_query", return_value=None)
    def test_bulk_inventory_accepts_valid_posix_names_without_man_page_lookup(self, trusted_query, read_man):
        from tools.intelligence import inspect_local_tool_inventory
        unusual = {
            "path": "/usr/bin/[",
            "real_path": "/usr/bin/[",
            "fingerprint": "1:2:3:4:5",
            "capability": "",
            "status": "discovered",
        }
        catalog = {
            "[": unusual,
            "tool with spaces": {
                "path": "/opt/tools/tool with spaces",
                "real_path": "/opt/tools/tool with spaces",
                "fingerprint": "2:3:4:5:6",
                "capability": "",
                "status": "discovered",
            },
        }
        result = inspect_local_tool_inventory(catalog, man_roots=())
        self.assertEqual(set(result), {"[", "tool with spaces"})
        self.assertFalse(result["["]["execution_performed"])
        self.assertFalse(result["tool with spaces"]["execution_performed"])
        self.assertEqual(result["["]["sources"], [])
        self.assertEqual(read_man.call_count, 2)
        trusted_query.assert_called_once_with()

    @patch("tools.intelligence._trusted_dpkg_query", return_value=None)
    @patch("tools.intelligence.subprocess.run")
    def test_never_executes_discovered_binary(self, run, trusted_query):
        result = inspect_local_tool("example-tool", self.info, man_roots=())
        self.assertFalse(result["execution_performed"])
        self.assertEqual(result["help_status"], "not_executed_untrusted_binary")
        run.assert_not_called()

    @patch("tools.intelligence.subprocess.run")
    def test_reads_package_owner_and_version_using_dpkg_query(self, run):
        run.side_effect = [
            Mock(returncode=0, stdout="example-package: /usr/bin/example-tool\n", stderr=""),
            Mock(returncode=0, stdout="example-package\t1.2.3-4\tExample utility description\n", stderr=""),
        ]
        result = inspect_local_tool("example-tool", self.info, man_roots=(), dpkg_query_path="/usr/bin/dpkg-query")
        self.assertEqual(result["package"], "example-package")
        self.assertEqual(result["version"], "1.2.3-4")
        self.assertEqual(result["package_description"], "Example utility description")
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            self.assertFalse(call.kwargs["shell"])
            self.assertEqual(call.kwargs["cwd"], "/")
            self.assertIn("timeout", call.kwargs)
        self.assertTrue(all(call.args[0][0] == "/usr/bin/dpkg-query" for call in run.call_args_list))

    @patch("tools.intelligence._trusted_dpkg_query", return_value=None)
    def test_reads_plain_man_page_without_running_man_or_pager(self, trusted_query):
        with tempfile.TemporaryDirectory() as directory:
            man_dir = Path(directory) / "man1"
            man_dir.mkdir()
            page = man_dir / "example-tool.1"
            page.write_text(".SH NAME\nexample-tool - sample utility\n.SH OPTIONS\n.B --safe\n", encoding="utf-8")
            result = inspect_local_tool("example-tool", self.info, man_roots=(directory,))
        self.assertEqual(result["man_page_source"], "local_man_page")
        self.assertIn("example-tool - sample utility", result["man_page_excerpt"])
        self.assertIn("--safe", result["documented_options"])
        self.assertIn("OPTIONS", result["documented_sections"])
        self.assertFalse(result["execution_performed"])

    @patch("tools.intelligence._trusted_dpkg_query", return_value=None)
    def test_reads_compressed_man_page(self, trusted_query):
        with tempfile.TemporaryDirectory() as directory:
            man_dir = Path(directory) / "man8"
            man_dir.mkdir()
            page = man_dir / "example-tool.8.gz"
            with gzip.open(page, "wb") as stream:
                stream.write(b".SH NAME\nexample-tool - admin utility\n")
            result = inspect_local_tool("example-tool", self.info, man_roots=(directory,))
        self.assertIn("admin utility", result["man_page_excerpt"])

    def test_rejects_unsafe_names_and_unvalidated_paths(self):
        with self.assertRaises(ValueError):
            inspect_local_tool("../evil", self.info)
        invalid = {**self.info, "real_path": "relative/tool"}
        with self.assertRaises(ValueError):
            inspect_local_tool("example-tool", invalid)

    @patch("tools.intelligence.subprocess.run", side_effect=__import__("subprocess").TimeoutExpired("dpkg-query", 4))
    def test_package_query_timeout_is_handled(self, run):
        result = inspect_local_tool("example-tool", self.info, man_roots=(), dpkg_query_path="/usr/bin/dpkg-query")
        self.assertEqual(result["sources"], [])
        self.assertFalse(result["execution_performed"])
