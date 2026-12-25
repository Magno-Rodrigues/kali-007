"""Testes de execução controlada e medição de duração das ferramentas."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from config.settings import load_settings
from tools.executor import ToolExecutor


class TestToolExecutor(unittest.TestCase):
    """Confere captura de saída, timeout e duração observada do processo."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.settings = load_settings(
            config_path=Path(self.temp_dir.name) / "missing.toml",
            environ={},
            overrides={
                "audit_directory": Path(self.temp_dir.name),
                "allowed_targets": ("192.168.56.102",),
            },
        )
        self.executor = ToolExecutor(self.settings)

    @patch("tools.executor.build_command")
    @patch("tools.executor.subprocess.run")
    @patch("tools.executor.time.perf_counter", side_effect=[10.0, 10.75])
    def test_success_returns_real_duration_and_captured_output(self, clock, run, build):
        build.return_value = (
            ["/usr/bin/curl", "--head"], "192.168.56.102", None
        )
        run.return_value = SimpleNamespace(
            returncode=0, stdout="HTTP/1.1 200 OK", stderr=""
        )

        result = self.executor.execute(
            "http_head", {"target": "192.168.56.102"}
        )

        self.assertEqual(result.return_code, 0)
        self.assertEqual(result.stdout, "HTTP/1.1 200 OK")
        self.assertEqual(result.duration_seconds, 0.75)
        self.assertFalse(result.timed_out)
        run.assert_called_once()
        self.assertFalse(run.call_args.kwargs["shell"])

    @patch("tools.executor.build_command")
    @patch("tools.executor.subprocess.run")
    def test_enabled_burp_is_started_and_proxy_is_passed_to_http_tool(self, run, build):
        settings = load_settings(
            config_path=Path(self.temp_dir.name) / "missing.toml",
            environ={},
            overrides={
                "audit_directory": Path(self.temp_dir.name),
                "allowed_targets": ("192.168.56.102",),
                "burp_enabled": True,
            },
        )
        executor = ToolExecutor(settings)
        build.side_effect = [
            (["/usr/bin/curl", "--head"], "192.168.56.102", None),
            (["/usr/bin/curl", "--proxy", "http://127.0.0.1:8080"], "192.168.56.102", None),
        ]
        run.return_value = SimpleNamespace(returncode=0, stdout="HTTP/1.1 200 OK", stderr="")

        with patch.object(executor.burp, "ensure_running") as ensure:
            result = executor.execute("http_head", {"target": "192.168.56.102"}, use_burp=True)

        ensure.assert_called_once()
        self.assertEqual(build.call_count, 2)
        self.assertEqual(build.call_args.kwargs["proxy_url"], "http://127.0.0.1:8080")
        self.assertIn("--proxy", result.command)
        self.assertFalse(run.call_args.kwargs["shell"])

    @patch("tools.executor.build_command")
    @patch("tools.executor.subprocess.run")
    def test_enabled_burp_is_not_used_without_model_selection(self, run, build):
        settings = load_settings(
            config_path=Path(self.temp_dir.name) / "missing.toml",
            environ={},
            overrides={
                "audit_directory": Path(self.temp_dir.name),
                "allowed_targets": ("192.168.56.102",),
                "burp_enabled": True,
            },
        )
        executor = ToolExecutor(settings)
        build.return_value = (["/usr/bin/curl", "--head"], "192.168.56.102", None)
        run.return_value = SimpleNamespace(returncode=0, stdout="HTTP/1.1 200 OK", stderr="")

        with patch.object(executor.burp, "ensure_running") as ensure:
            result = executor.execute("http_head", {"target": "192.168.56.102"})

        ensure.assert_not_called()
        build.assert_called_once_with(
            "http_head", {"target": "192.168.56.102"}, settings.allowed_targets,
            engagement_scope=settings.engagement_scope,
        )
        self.assertNotIn("--proxy", result.command)
        run.assert_called_once()

    @patch("tools.executor.build_command")
    @patch("tools.executor.subprocess.run")
    def test_burp_start_failure_never_falls_back_to_direct_connection(self, run, build):
        settings = load_settings(
            config_path=Path(self.temp_dir.name) / "missing.toml",
            environ={},
            overrides={
                "audit_directory": Path(self.temp_dir.name),
                "allowed_targets": ("192.168.56.102",),
                "burp_enabled": True,
            },
        )
        executor = ToolExecutor(settings)
        with patch.object(executor.burp, "ensure_running", side_effect=OSError("proxy unavailable")):
            with self.assertRaisesRegex(OSError, "proxy unavailable"):
                executor.execute("http_head", {"target": "192.168.56.102"}, use_burp=True)
        run.assert_not_called()
        build.assert_called_once()

    @patch("tools.executor.build_command")
    @patch("tools.executor.subprocess.run")
    @patch("tools.executor.time.perf_counter", side_effect=[20.0, 23.5])
    def test_timeout_returns_partial_output_and_elapsed_duration(self, clock, run, build):
        build.return_value = (
            ["/usr/bin/nikto", "-host"], "192.168.56.102", None
        )
        run.side_effect = subprocess.TimeoutExpired(
            cmd=["/usr/bin/nikto"], timeout=300,
            output=b"partial result", stderr=b"still running",
        )

        result = self.executor.execute(
            "nikto", {"target": "192.168.56.102"}
        )

        self.assertTrue(result.timed_out)
        self.assertIsNone(result.return_code)
        self.assertEqual(result.stdout, "partial result")
        self.assertEqual(result.stderr, "still running")
        self.assertEqual(result.duration_seconds, 3.5)


if __name__ == "__main__":
    unittest.main()
