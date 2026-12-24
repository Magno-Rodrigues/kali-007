"""Testes de construção segura dos argumentos para uso do Burp Proxy."""

import unittest
from unittest.mock import patch

from tools.registry import build_command


class TestBurpProxyArguments(unittest.TestCase):
    """Confere que cada cliente HTTP recebe o proxy sem shell."""

    def setUp(self):
        self.allowed = ("192.168.56.102",)
        self.proxy = "http://127.0.0.1:8080"

    @patch("tools.registry.shutil.which", side_effect=lambda name: f"/usr/bin/{name}")
    def test_curl_uses_configured_proxy(self, which):
        command, target, risk = build_command(
            "http_head", {"target": "192.168.56.102"},
            self.allowed, proxy_url=self.proxy,
        )
        self.assertEqual(command[1:5], ["--proxy", self.proxy, "--noproxy", ""])
        self.assertEqual(target, "192.168.56.102")

    @patch("tools.registry.shutil.which", side_effect=lambda name: f"/usr/bin/{name}")
    def test_whatweb_uses_configured_proxy(self, which):
        command, _, _ = build_command(
            "whatweb", {"target": "192.168.56.102"},
            self.allowed, proxy_url=self.proxy,
        )
        self.assertEqual(command[1:3], ["--proxy", "127.0.0.1:8080"])

    @patch("tools.registry.shutil.which", side_effect=lambda name: f"/usr/bin/{name}")
    def test_nikto_uses_configured_proxy(self, which):
        command, _, _ = build_command(
            "nikto", {"target": "192.168.56.102"},
            self.allowed, proxy_url=self.proxy,
        )
        self.assertEqual(command[-2:], ["-useproxy", self.proxy])

    def test_proxy_must_be_loopback_http(self):
        with patch("tools.registry.shutil.which") as which:
            with self.assertRaisesRegex(ValueError, "127.0.0.1"):
                build_command(
                    "http_head", {"target": "192.168.56.102"},
                    self.allowed, proxy_url="http://0.0.0.0:8080",
                )
        which.assert_not_called()

    def test_proxy_does_not_expand_target_scope(self):
        with patch("tools.registry.shutil.which") as which:
            with self.assertRaisesRegex(ValueError, "escopo autorizado"):
                build_command(
                    "http_head", {"target": "192.168.56.103"},
                    self.allowed, proxy_url=self.proxy,
                )
        which.assert_not_called()


if __name__ == "__main__":
    unittest.main()
