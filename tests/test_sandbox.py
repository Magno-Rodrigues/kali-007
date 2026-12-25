"""Testes do sandbox para sondas documentais de executáveis desconhecidos."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tools.sandbox import (
    SandboxUnavailableError,
    build_probe_command,
    probe_local_tool,
)


class TestSandboxedToolProbe(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.executable = Path(self.temp_dir.name) / "new-tool"
        self.executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.executable.chmod(0o755)
        info = self.executable.stat()
        self.catalog_entry = {
            "real_path": str(self.executable),
            "fingerprint": ":".join(str(value) for value in (
                info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_mode
            )),
        }

    def test_only_documentation_probes_are_allowed(self):
        with self.assertRaises(ValueError):
            build_probe_command(self.catalog_entry, "--output=/tmp/result", "/usr/bin/bwrap")

    def test_executable_fingerprint_is_revalidated(self):
        self.executable.write_text("#!/bin/sh\necho changed\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "identidade do executável mudou"):
            build_probe_command(self.catalog_entry, "--help", "/usr/bin/bwrap")

    @patch("tools.sandbox._trusted_bwrap", return_value="/usr/bin/bwrap")
    def test_command_unshares_network_and_mounts_filesystem_read_only(self, trusted):
        command = build_probe_command(self.catalog_entry, "--help")
        self.assertEqual(command[0], "/usr/bin/bwrap")
        self.assertIn("--unshare-all", command)
        self.assertIn("--ro-bind", command)
        self.assertIn("--tmpfs", command)
        self.assertEqual(command[-2:], [str(self.executable), "--help"])

    @patch("tools.sandbox.shutil.which", return_value=None)
    def test_missing_sandbox_fails_closed(self, which):
        with self.assertRaises(SandboxUnavailableError):
            build_probe_command(self.catalog_entry, "--version")

    @patch("tools.sandbox._trusted_bwrap", return_value="/usr/bin/bwrap")
    @patch("tools.sandbox.subprocess.run")
    def test_probe_uses_no_shell_minimal_environment_and_output_limit(self, run, trusted):
        run.return_value = Mock(returncode=0, stdout="x" * 100, stderr="warning")
        result = probe_local_tool(
            self.catalog_entry, "--version", max_output_chars=20
        )
        self.assertEqual(result.return_code, 0)
        self.assertEqual(result.stdout, "x" * 20)
        self.assertFalse(result.timed_out)
        self.assertFalse(run.call_args.kwargs["shell"])
        self.assertEqual(run.call_args.kwargs["env"], {})
        self.assertEqual(run.call_args.kwargs["cwd"], "/")
        self.assertIn("--unshare-all", run.call_args.args[0])

    @patch("tools.sandbox._trusted_bwrap", return_value="/usr/bin/bwrap")
    @patch("tools.sandbox.subprocess.run")
    def test_probe_timeout_returns_partial_output(self, run, trusted):
        import subprocess
        run.side_effect = subprocess.TimeoutExpired(
            cmd=["/usr/bin/bwrap"], timeout=8,
            output=b"partial help", stderr=b"timeout",
        )
        result = probe_local_tool(self.catalog_entry, "--help")
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.return_code)
        self.assertEqual(result.stdout, "partial help")
        self.assertEqual(result.stderr, "timeout")


if __name__ == "__main__":
    unittest.main()
