"""Testes do executor genérico de ferramentas descobertas na Kali."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from config.settings import load_settings
from tools.executor import ToolExecutor


class TestDiscoveredToolExecutor(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.configuration = load_settings(
            config_path=Path(self.temp_dir.name) / "missing.toml",
            environ={},
            overrides={
                "audit_directory": Path(self.temp_dir.name),
                "allowed_targets": ("192.0.2.10",),
            },
        )
        self.executor = ToolExecutor(self.configuration)
        self.executable = Path(self.temp_dir.name) / "scanner"
        self.executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.executable.chmod(0o755)
        self.info = self._executable_info()

    def _executable_info(self):
        metadata = os.stat(self.executable)
        fingerprint = ":".join(str(value) for value in (
            metadata.st_dev, metadata.st_ino, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_mode,
        ))
        return {"real_path": str(self.executable), "fingerprint": fingerprint}

    @patch("tools.executor.subprocess.run")
    def test_executes_discovered_tool_with_target_placeholder(self, run):
        run.return_value = SimpleNamespace(
            returncode=0, stdout="scan complete", stderr=""
        )

        result = self.executor.execute_discovered_tool(
            "scanner", ["--verbose", "-u", "{target}"],
            "https://192.0.2.10/", self.info,
        )

        self.assertEqual(
            result.command,
            (str(self.executable), "--verbose", "-u", "https://192.0.2.10/"),
        )
        self.assertEqual(result.stdout, "scan complete")
        self.assertFalse(result.timed_out)
        self.assertFalse(run.call_args.kwargs["shell"])
        run.assert_called_once()

    @patch("tools.executor.subprocess.run")
    def test_appends_target_when_placeholder_is_absent(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout="", stderr="")

        result = self.executor.execute_discovered_tool(
            "scanner", ["--version"], "192.0.2.10", self.info
        )

        self.assertEqual(result.command[-2:], ("--version", "192.0.2.10"))

    @patch("tools.executor.subprocess.run")
    def test_timeout_preserves_partial_output(self, run):
        run.side_effect = subprocess.TimeoutExpired(
            cmd=[str(self.executable)], timeout=10,
            output=b"partial", stderr=b"working",
        )

        result = self.executor.execute_discovered_tool(
            "scanner", [], "192.0.2.10", self.info
        )

        self.assertTrue(result.timed_out)
        self.assertIsNone(result.return_code)
        self.assertEqual(result.stdout, "partial")
        self.assertEqual(result.stderr, "working")

    @patch("tools.executor.subprocess.run")
    def test_changed_executable_fingerprint_is_rejected(self, run):
        self.executable.write_text("#!/bin/sh\necho changed\n", encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "identidade"):
            self.executor.execute_discovered_tool(
                "scanner", [], "192.0.2.10", self.info
            )

        run.assert_not_called()

    @patch("tools.executor.subprocess.run")
    def test_invalid_argument_types_and_null_bytes_are_rejected(self, run):
        for arguments in (["--flag", 3], ["--value=bad\\x00value"]):
            with self.subTest(arguments=arguments):
                with self.assertRaises(ValueError):
                    self.executor.execute_discovered_tool(
                        "scanner", arguments, "192.0.2.10", self.info
                    )
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
