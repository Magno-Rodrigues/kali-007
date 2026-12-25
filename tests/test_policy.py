"""Testes da autorização local e da allowlist de alvos."""

import unittest

from config.settings import OperationMode
from security.engagement import EngagementScope
from security.policy import (
    RiskLevel,
    authorize_engagement_operation,
    authorize_operation,
    target_is_allowed,
)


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

    def test_engagement_host_is_allowed_without_legacy_allowlist(self):
        scope = EngagementScope.from_dict({
            "engagement_id": "ENG-001",
            "client": "Cliente",
            "authorization_reference": "OS-001",
            "targets": [{
                "host": "example.com",
                "protocols": ["tcp"],
                "ports": [80, 443],
            }],
        })
        self.assertTrue(target_is_allowed("https://app.example.com/login", (), scope))
        self.assertFalse(target_is_allowed("https://example.net/", (), scope))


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




class TestEngagementAuthorization(unittest.TestCase):
    """Valida autorização por destino, protocolo e porta do engagement."""

    def setUp(self):
        self.scope = EngagementScope.from_dict({
            "engagement_id": "ENG-001",
            "client": "Cliente",
            "authorization_reference": "OS-001",
            "targets": [{
                "host": "198.51.100.10",
                "protocols": ["tcp"],
                "ports": [80, 443],
            }],
        })

    def test_auto_authorizes_endpoint_inside_engagement(self):
        result = authorize_engagement_operation(
            OperationMode.AUTO, RiskLevel.MEDIUM,
            "198.51.100.10", "tcp", 443, self.scope,
        )
        self.assertTrue(result.allowed)

    def test_rejects_port_outside_engagement(self):
        result = authorize_engagement_operation(
            OperationMode.MAX_AUTONOMY, RiskLevel.LOW,
            "198.51.100.10", "tcp", 22, self.scope,
        )
        self.assertFalse(result.allowed)

    def test_rejects_protocol_outside_engagement(self):
        result = authorize_engagement_operation(
            OperationMode.MAX_AUTONOMY, RiskLevel.LOW,
            "198.51.100.10", "udp", 443, self.scope,
        )
        self.assertFalse(result.allowed)

    def test_missing_engagement_fails_closed(self):
        result = authorize_engagement_operation(
            OperationMode.MAX_AUTONOMY, RiskLevel.LOW,
            "198.51.100.10", "tcp", 443, None,
        )
        self.assertFalse(result.allowed)

    def test_manual_mode_still_requires_explicit_approval(self):
        pending = authorize_engagement_operation(
            OperationMode.MANUAL, RiskLevel.LOW,
            "198.51.100.10", "tcp", 443, self.scope,
        )
        approved = authorize_engagement_operation(
            OperationMode.MANUAL, RiskLevel.LOW,
            "198.51.100.10", "tcp", 443, self.scope, approved=True,
        )
        self.assertFalse(pending.allowed)
        self.assertTrue(pending.requires_approval)
        self.assertTrue(approved.allowed)

    def test_auto_safe_preserves_risk_policy_after_scope_check(self):
        result = authorize_engagement_operation(
            OperationMode.AUTO_SAFE, RiskLevel.MEDIUM,
            "198.51.100.10", "tcp", 443, self.scope,
        )
        self.assertFalse(result.allowed)


if __name__ == "__main__":
    unittest.main()
