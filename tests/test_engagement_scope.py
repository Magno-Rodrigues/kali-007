"""Testes do modelo imutável de escopo de engagements."""

import pytest

from security.engagement import EngagementScope, EngagementScopeError


def _scope(targets):
    return EngagementScope.from_dict({
        "engagement_id": "ENG-2026-001",
        "client": "Cliente de teste",
        "authorization_reference": "OS-1234",
        "targets": targets,
    })


def test_allows_exact_ip_with_explicit_protocol_and_port():
    scope = _scope([{
        "host": "192.0.2.10",
        "protocols": ["tcp"],
        "ports": [80, 443, "8000-8010"],
    }])
    assert scope.allows_endpoint("192.0.2.10", "tcp", 443)
    assert scope.allows_endpoint("192.0.2.10", "tcp", 8005)
    assert not scope.allows_endpoint("192.0.2.10", "tcp", 22)
    assert not scope.allows_endpoint("192.0.2.10", "udp", 443)


def test_allows_ip_inside_cidr_and_rejects_neighbor_network():
    scope = _scope([{
        "host": "192.0.2.0/28",
        "protocols": ["tcp"],
        "ports": [443],
    }])
    assert scope.allows_endpoint("192.0.2.14", "tcp", 443)
    assert not scope.allows_endpoint("192.0.2.16", "tcp", 443)


def test_domain_matches_subdomain_on_label_boundary():
    scope = _scope([{
        "host": "example.test",
        "protocols": ["tcp"],
        "ports": [80, 443],
    }])
    assert scope.allows_endpoint("example.test", "tcp", 443)
    assert scope.allows_endpoint("api.example.test", "tcp", 443)
    assert not scope.allows_endpoint("notexample.test", "tcp", 443)
    assert not scope.allows_endpoint("example.test.attacker.invalid", "tcp", 443)


def test_url_target_uses_its_hostname_for_scope_match():
    scope = _scope([{
        "host": "example.test",
        "protocols": ["tcp"],
        "ports": [443],
    }])
    assert scope.allows_endpoint("https://api.example.test/path", "tcp", 443)


@pytest.mark.parametrize("payload", [
    {},
    {"engagement_id": "x", "client": "y", "authorization_reference": "z", "targets": []},
    {"engagement_id": "x", "client": "y", "authorization_reference": "z",
     "targets": [{"host": "example.test", "protocols": ["icmp"], "ports": [443]}]},
    {"engagement_id": "x", "client": "y", "authorization_reference": "z",
     "targets": [{"host": "example.test", "protocols": ["tcp"], "ports": []}]},
    {"engagement_id": "x", "client": "y", "authorization_reference": "z",
     "targets": [{"host": "example.test", "protocols": ["tcp"], "ports": [0]}]},
])
def test_rejects_invalid_or_incomplete_profiles(payload):
    with pytest.raises(EngagementScopeError):
        EngagementScope.from_dict(payload)


def test_rejects_ambiguous_credentials_and_invalid_host_inputs():
    scope = _scope([{
        "host": "example.test",
        "protocols": ["tcp"],
        "ports": [443],
    }])
    assert not scope.allows_endpoint("https://user:pass@example.test", "tcp", 443)
    assert not scope.allows_endpoint("", "tcp", 443)
    assert not scope.allows_endpoint("example.test", "icmp", 443)


def test_scope_snapshot_is_immutable():
    scope = _scope([{
        "host": "example.test",
        "protocols": ["tcp"],
        "ports": [443],
    }])
    with pytest.raises((AttributeError, TypeError)):
        scope.engagement_id = "CHANGED"
    with pytest.raises(AttributeError):
        scope.targets[0].value = "other.test"


def test_url_scheme_and_explicit_port_must_match_effective_endpoint():
    scope = _scope([{
        "host": "example.test",
        "protocols": ["tcp"],
        "ports": [80, 443, 8080],
    }])
    assert not scope.allows_endpoint("https://example.test", "tcp", 80)
    assert not scope.allows_endpoint("http://example.test:8080", "tcp", 80)
    assert not scope.allows_endpoint("https://example.test", "udp", 443)
    assert scope.allows_endpoint("http://example.test:8080", "tcp", 8080)
