"""Testes da autorização local e da allowlist de alvos."""

import unittest

from config.settings import OperationMode
from security.policy import RiskLevel, authorize_operation, target_is_allowed


class TestScope(unittest.TestCase):
    """Garante correspondência exata, CIDR e rejeição de alvos externos."""
    def test_exact_ip_is_allowed(self):
        self.assertTrue(target_is_allowed("http://192.168.56.102/path", ("192.168.56.102",)))

    def test_cidr_is_allowed(self):
        self.assertTrue(target_is_allowed("192.168.56.102", ("192.168.56.0/24",)))

    def test_external_target_is_rejected(self):
        self.assertFalse(target_is_allowed("192.168.56.103", ("192.168.56.102",)))

    def test_domain_suffix_is_not_substring_match(self):
        self.assertFalse(target_is_allowed("evil-example.com", ("example.com",)))


class TestAuthorization(unittest.TestCase):
    """Valida os modos e níveis de risco."""
    def test_manual_requires_approval(self):
        result = authorize_operation(OperationMode.MANUAL, RiskLevel.LOW,
                                     "192.168.56.102", ("192.168.56.102",))
        self.assertFalse(result.allowed)
        self.assertTrue(result.requires_approval)

    def test_manual_accepts_explicit_approval(self):
        result = authorize_operation(OperationMode.MANUAL, RiskLevel.MEDIUM,
                                     "192.168.56.102", ("192.168.56.102",), approved=True)
        self.assertTrue(result.allowed)

    def test_auto_safe_blocks_medium_risk(self):
        result = authorize_operation(OperationMode.AUTO_SAFE, RiskLevel.MEDIUM,
                                     "192.168.56.102", ("192.168.56.102",))
        self.assertFalse(result.allowed)

    def test_auto_allows_medium_risk_in_scope(self):
        result = authorize_operation(OperationMode.AUTO, RiskLevel.MEDIUM,
                                     "192.168.56.102", ("192.168.56.102",))
        self.assertTrue(result.allowed)

    def test_max_autonomy_does_not_bypass_scope(self):
        result = authorize_operation(OperationMode.MAX_AUTONOMY, RiskLevel.LOW,
                                     "192.168.56.103", ("192.168.56.102",))
        self.assertFalse(result.allowed)


if __name__ == "__main__":
    unittest.main()
