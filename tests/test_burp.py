"""Testes do ciclo de vida controlado do Burp Proxy local."""

import subprocess
import unittest
from unittest.mock import Mock, patch

from integrations.burp import BurpProxyError, BurpProxyManager


class TestBurpProxyManager(unittest.TestCase):
    """Verifica detecção, inicialização e falhas do listener."""

    def test_disabled_manager_does_not_start_process(self):
        manager = BurpProxyManager(enabled=False)

        with patch("integrations.burp.subprocess.Popen") as popen:
            result = manager.ensure_running()

        self.assertEqual(result["state"], "disabled")
        popen.assert_not_called()

    @patch("integrations.burp.socket.create_connection")
    def test_existing_listener_is_reused(self, connect):
        connect.return_value.__enter__ = Mock()
        connect.return_value.__exit__ = Mock(return_value=False)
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
        connect.side_effect = [OSError("not ready"), Mock(), Mock()]
        connect.side_effect[1].__enter__ = Mock()
        connect.side_effect[1].__exit__ = Mock(return_value=False)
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
