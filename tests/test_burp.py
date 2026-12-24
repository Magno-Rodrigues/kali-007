"""Testes do ciclo de vida controlado do Burp Proxy local."""

import unittest
from unittest.mock import MagicMock, Mock, patch

from integrations.burp import BurpProxyError, BurpProxyManager


class TestBurpProxyManager(unittest.TestCase):
    """Verifica detecção, inicialização e falhas do listener."""

    @patch("integrations.burp.socket.create_connection")
    @patch("integrations.burp.shutil.which", return_value="/usr/bin/burpsuite")
    @patch("integrations.burp.subprocess.Popen")
    def test_discovery_reports_existing_listener_without_starting_process(self, popen, which, connect):
        connect.return_value = MagicMock()
        manager = BurpProxyManager(enabled=True)

        status = manager.discover_status()

        self.assertEqual(status["state"], "listener_ready")
        self.assertTrue(status["enabled"])
        self.assertEqual(status["executable"], "/usr/bin/burpsuite")
        self.assertTrue(status["listener_ready"])
        popen.assert_not_called()

    @patch("integrations.burp.socket.create_connection", side_effect=OSError("closed"))
    @patch("integrations.burp.shutil.which", return_value="/usr/bin/burpsuite")
    @patch("integrations.burp.subprocess.Popen")
    def test_discovery_reports_installed_burp_without_starting_it(self, popen, which, connect):
        manager = BurpProxyManager(enabled=True)

        status = manager.discover_status()

        self.assertEqual(status["state"], "installed_not_running")
        self.assertEqual(status["executable"], "/usr/bin/burpsuite")
        self.assertFalse(status["listener_ready"])
        popen.assert_not_called()

    @patch("integrations.burp.socket.create_connection", side_effect=OSError("closed"))
    @patch("integrations.burp.shutil.which", return_value=None)
    def test_discovery_reports_missing_burp_without_starting_process(self, which, connect):
        manager = BurpProxyManager(enabled=True)

        status = manager.discover_status()

        self.assertEqual(status["state"], "not_found")
        self.assertIsNone(status["executable"])
        self.assertFalse(status["listener_ready"])

    def test_disabled_manager_does_not_start_process(self):
        manager = BurpProxyManager(enabled=False)

        with patch("integrations.burp.subprocess.Popen") as popen:
            result = manager.ensure_running()

        self.assertEqual(result["state"], "disabled")
        popen.assert_not_called()

    @patch("integrations.burp.socket.create_connection")
    def test_existing_listener_is_reused(self, connect):
        connect.return_value = MagicMock()
        manager = BurpProxyManager(enabled=True)

        with patch("integrations.burp.subprocess.Popen") as popen:
            result = manager.ensure_running()

        self.assertEqual(result["state"], "ready")
        self.assertEqual(result["source"], "existing")
        popen.assert_not_called()

    @patch("integrations.burp.time.sleep")
    @patch("integrations.burp.time.monotonic", side_effect=[0, 0.1, 0.2])
    @patch("integrations.burp.socket.create_connection")
    @patch("integrations.burp.shutil.which", return_value="/usr/bin/burpsuite")
    @patch("integrations.burp.subprocess.Popen")
    def test_agent_starts_burp_and_waits_for_listener(
        self, popen, which, connect, monotonic, sleep
    ):
        process = Mock()
        process.pid = 1234
        process.poll.return_value = None
        popen.return_value = process
        connect.side_effect = [OSError("not ready"), MagicMock(), MagicMock()]
        manager = BurpProxyManager(enabled=True, startup_timeout=2)

        result = manager.ensure_running()

        self.assertEqual(result["state"], "ready")
        self.assertEqual(result["source"], "started_by_agent")
        self.assertEqual(result["pid"], 1234)
        popen.assert_called_once()
        self.assertEqual(popen.call_args.args[0], ["/usr/bin/burpsuite"])
        self.assertFalse(popen.call_args.kwargs["shell"])
        self.assertTrue(popen.call_args.kwargs["start_new_session"])

    @patch("integrations.burp.socket.create_connection", side_effect=OSError("closed"))
    @patch("integrations.burp.shutil.which", return_value=None)
    def test_missing_burp_fails_closed(self, which, connect):
        manager = BurpProxyManager(enabled=True)

        with self.assertRaisesRegex(BurpProxyError, "não foi encontrado"):
            manager.ensure_running()

    @patch("integrations.burp.time.sleep")
    @patch("integrations.burp.time.monotonic", side_effect=[0, 2])
    @patch("integrations.burp.socket.create_connection", side_effect=OSError("closed"))
    @patch("integrations.burp.shutil.which", return_value="/usr/bin/burpsuite")
    @patch("integrations.burp.subprocess.Popen")
    def test_startup_timeout_is_reported_without_killing_process(
        self, popen, which, connect, monotonic, sleep
    ):
        process = Mock()
        process.pid = 1234
        process.poll.return_value = None
        popen.return_value = process
        manager = BurpProxyManager(enabled=True, startup_timeout=1)

        with self.assertRaisesRegex(BurpProxyError, "não ficou disponível"):
            manager.ensure_running()

        process.terminate.assert_not_called()
        process.kill.assert_not_called()


if __name__ == "__main__":
    unittest.main()
