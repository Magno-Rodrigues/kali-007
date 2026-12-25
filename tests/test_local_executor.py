"""Testes do executor genérico local isolado."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.local_executor import (
    _calculate_nproc_soft_limit,
    _validate_arguments,
    build_local_command,
    execute_local_task,
)


class TestLocalExecutor(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.workspace = str(Path(self.temp_dir.name) / "workspace")
        Path(self.workspace).mkdir()
        self.executable = Path(self.temp_dir.name) / "task"
        self.executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.executable.chmod(0o755)
        info = self.executable.stat()
        self.catalog_entry = {
            "real_path": str(self.executable),
            "fingerprint": ":".join(str(value) for value in (
                info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_mode
            )),
        }

    def test_arguments_are_structured_and_bounded(self):
        with self.assertRaises(ValueError):
            _validate_arguments("echo hello")
        with self.assertRaises(ValueError):
            _validate_arguments(["valid", "\x00invalid"])
        with self.assertRaises(ValueError):
            _validate_arguments(["x" * 4097])
        with self.assertRaises(ValueError):
            _validate_arguments(["x"] * 129)

    def test_command_disables_network_and_limits_writable_filesystem(self):
        with patch("tools.local_executor._trusted_bwrap", return_value="/usr/bin/bwrap"):
            command = build_local_command(
                self.catalog_entry, ["--input", "file.txt"], self.workspace
            )
        self.assertIn("--unshare-all", command)
        self.assertIn("--cap-drop", command)
        self.assertIn("ALL", command)
        self.assertIn("--ro-bind", command)
        self.assertIn("--bind", command)
        self.assertNotIn("--dir", command)
        self.assertIn("/tmp", command)
        self.assertIn("--chdir", command)
        self.assertEqual(command[command.index("--bind") + 2], "/tmp")
        self.assertNotIn("--tmpfs", command)
        self.assertNotIn("/workspace", command)
        self.assertEqual(command.count("--bind"), 1)
        self.assertIn(self.workspace, command)
        self.assertEqual(command[-3:], [str(self.executable), "--input", "file.txt"])

    def test_executable_identity_is_revalidated(self):
        self.executable.write_text("#!/bin/sh\necho replaced\n", encoding="utf-8")
        with patch("tools.local_executor._trusted_bwrap", return_value="/usr/bin/bwrap"):
            with self.assertRaisesRegex(ValueError, "identidade do executável mudou"):
                build_local_command(self.catalog_entry, [], self.workspace)

    def test_workspace_must_be_real_and_owned_directory(self):
        link = str(Path(self.temp_dir.name) / "workspace-link")
        os.symlink(self.workspace, link)
        with patch("tools.local_executor._trusted_bwrap", return_value="/usr/bin/bwrap"):
            with self.assertRaisesRegex(ValueError, "sem symlink"):
                build_local_command(self.catalog_entry, [], link)

    @patch("tools.local_executor._trusted_bwrap", return_value="/usr/bin/bwrap")
    @patch("tools.local_executor.subprocess.Popen")
    def test_execution_uses_no_shell_and_resource_limits(self, popen, trusted):
        process = popen.return_value
        process.wait.return_value = 0
        process.returncode = 0
        with patch("tools.local_executor.tempfile.TemporaryFile") as temporary_file:
            out_file = temporary_file.return_value.__enter__.return_value
            err_file = temporary_file.return_value.__enter__.return_value
            out_file.tell.return_value = 0
            err_file.tell.return_value = 0
            result = execute_local_task(
                self.catalog_entry, ["--help"], self.workspace,
                timeout_seconds=3, max_output_chars=100,
            )
        self.assertEqual(result.return_code, 0)
        self.assertFalse(result.timed_out)
        self.assertFalse(popen.call_args.kwargs["shell"])
        self.assertEqual(popen.call_args.kwargs["env"], {})
        self.assertIsNotNone(popen.call_args.kwargs["preexec_fn"])

    def test_nproc_limit_accounts_for_existing_uid_tasks(self):
        self.assertEqual(
            _calculate_nproc_soft_limit(258, 128, 31497),
            389,
        )


    def test_nproc_limit_reserves_exact_additional_child_capacity(self):
        for max_processes, expected in ((1, 262), (2, 263), (3, 264), (4, 265), (6, 267)):
            with self.subTest(max_processes=max_processes):
                self.assertEqual(
                    _calculate_nproc_soft_limit(258, max_processes, 31497),
                    expected,
                )

    def test_nproc_limit_fails_when_inherited_hard_limit_is_insufficient(self):
        with self.assertRaisesRegex(ValueError, "RLIMIT_NPROC herdado"):
            _calculate_nproc_soft_limit(258, 128, 300)

    def test_invalid_resource_limits_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "timeout_seconds"):
            execute_local_task(
                self.catalog_entry, [], self.workspace, timeout_seconds=0
            )


if __name__ == "__main__":
    unittest.main()
