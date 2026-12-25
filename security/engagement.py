"""Modelos imutáveis para escopo de engagements de segurança.

Este módulo valida o perfil fornecido pelo operador. Não resolve DNS,
não abre sockets e não concede autorização de execução por si só.
"""

from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlsplit


class EngagementScopeError(ValueError):
    """Perfil de engagement inválido ou insuficiente."""


@dataclass(frozen=True, slots=True)
class PortRange:
    """Intervalo inclusivo de portas TCP/UDP."""
    first: int
    last: int

    def contains(self, port: int) -> bool:
        return self.first <= port <= self.last


@dataclass(frozen=True, slots=True)
class EngagementTarget:
    """Regra de destino com protocolos e portas explicitamente autorizados."""
    value: str
    kind: str
    protocols: frozenset[str]
    ports: tuple[PortRange, ...]

    def matches_host(self, host: str) -> bool:
        normalized = _normalize_host(host)
        if self.kind == "domain":
            return normalized == self.value or normalized.endswith("." + self.value)
        address = _parse_ip(normalized)
        if address is not None:
            if self.kind == "ip":
                return address == ipaddress.ip_address(self.value)
            return address in ipaddress.ip_network(self.value, strict=False)
        return False

    def allows_endpoint(self, host: str, protocol: str, port: int) -> bool:
        return (
            self.matches_host(host)
            and protocol in self.protocols
            and any(item.contains(port) for item in self.ports)
        )


@dataclass(frozen=True, slots=True)
class EngagementScope:
    """Snapshot imutável do escopo autorizado de um engagement."""
    engagement_id: str
    client: str
    authorization_reference: str
    targets: tuple[EngagementTarget, ...]

    @classmethod
    def from_dict(cls, payload: dict) -> "EngagementScope":
        """Valida e congela um perfil estruturado fornecido pela aplicação."""
        if not isinstance(payload, dict):
            raise EngagementScopeError("O perfil do engagement deve ser um objeto.")
        required = {"engagement_id", "client", "authorization_reference", "targets"}
        if set(payload) != required:
            missing = sorted(required - set(payload))
            unknown = sorted(set(payload) - required)
            raise EngagementScopeError(
                f"Campos do engagement inválidos; ausentes={missing}, desconhecidos={unknown}."
            )
        for field in ("engagement_id", "client", "authorization_reference"):
            value = payload[field]
            if not isinstance(value, str) or not value.strip():
                raise EngagementScopeError(f"O campo '{field}' deve ser texto não vazio.")
        raw_targets = payload["targets"]
        if not isinstance(raw_targets, list) or not raw_targets:
            raise EngagementScopeError("O engagement precisa conter ao menos um destino.")
        targets = tuple(_parse_target(item) for item in raw_targets)
        keys = [(item.kind, item.value, item.protocols, item.ports) for item in targets]
        if len(keys) != len(set(keys)):
            raise EngagementScopeError("O escopo contém regras de destino duplicadas.")
        return cls(
            engagement_id=payload["engagement_id"].strip(),
            client=payload["client"].strip(),
            authorization_reference=payload["authorization_reference"].strip(),
            targets=targets,
        )

    def allows_endpoint(self, host: str, protocol: str, port: int) -> bool:
        """Retorna se host, protocolo e porta correspondem a uma regra explícita."""
        if not isinstance(protocol, str) or protocol.lower() not in {"tcp", "udp"}:
            return False
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            return False
        try:
            normalized = _host_from_target(host, protocol.lower(), port)
        except (TypeError, ValueError):
            return False
        normalized_protocol = protocol.lower()
        return any(
            target.allows_endpoint(normalized, normalized_protocol, port)
            for target in self.targets
        )


def _normalize_host(host: str) -> str:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("Host vazio.")
    candidate = host.strip().rstrip(".").lower()
    try:
        return candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Nome DNS inválido.") from exc


def _parse_ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _host_from_target(value: str, protocol: str, port: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Destino vazio.")
    candidate = value.strip()
    parsed = urlsplit(candidate if "://" in candidate else f"//{candidate}")
    if parsed.username or parsed.password or not parsed.hostname:
        raise ValueError("Destino contém host inválido ou credenciais.")
    if parsed.scheme:
        if parsed.scheme not in {"http", "https"} or protocol != "tcp":
            raise ValueError("Esquema de URL incompatível com o protocolo.")
        expected_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if expected_port != port:
            raise ValueError("A porta efetiva não corresponde à URL informada.")
    elif parsed.port is not None and parsed.port != port:
        raise ValueError("A porta efetiva não corresponde ao destino informado.")
    return _normalize_host(parsed.hostname)


def _parse_target(payload: dict) -> EngagementTarget:
    if not isinstance(payload, dict) or set(payload) != {"host", "protocols", "ports"}:
        raise EngagementScopeError(
            "Cada destino deve conter exatamente host, protocols e ports."
        )
    raw_host = payload["host"]
    if not isinstance(raw_host, str) or not raw_host.strip():
        raise EngagementScopeError("O host do destino deve ser texto não vazio.")
    host = _normalize_host(raw_host)
    address = _parse_ip(host)
    if address is not None:
        kind = "ip"
        normalized_value = str(address)
    else:
        try:
            network = ipaddress.ip_network(host, strict=False)
        except ValueError:
            if "/" in host or not _valid_domain(host):
                raise EngagementScopeError(f"Host, IP ou rede inválida: {raw_host}.")
            kind = "domain"
            normalized_value = host
        else:
            kind = "network"
            normalized_value = str(network)

    raw_protocols = payload["protocols"]
    if (
        not isinstance(raw_protocols, list)
        or not raw_protocols
        or any(not isinstance(item, str) for item in raw_protocols)
    ):
        raise EngagementScopeError("Informe ao menos um protocolo em protocols.")
    protocols = frozenset(item.lower() for item in raw_protocols)
    if not protocols <= {"tcp", "udp"}:
        raise EngagementScopeError("Os protocolos permitidos são tcp e udp.")
    if len(protocols) != len(raw_protocols):
        raise EngagementScopeError("A lista de protocolos contém duplicatas.")

    raw_ports = payload["ports"]
    if not isinstance(raw_ports, list) or not raw_ports:
        raise EngagementScopeError("Informe portas ou intervalos explícitos em ports.")
    ports = tuple(_parse_port_range(item) for item in raw_ports)
    ordered = sorted(ports, key=lambda item: (item.first, item.last))
    for previous, current in zip(ordered, ordered[1:]):
        if current.first <= previous.last:
            raise EngagementScopeError("Os intervalos de portas se sobrepõem.")
    return EngagementTarget(normalized_value, kind, protocols, ports)


def _parse_port_range(value) -> PortRange:
    if isinstance(value, bool):
        raise EngagementScopeError("Porta inválida.")
    if isinstance(value, int):
        first = last = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,5}-[0-9]{1,5}", value):
        first_text, last_text = value.split("-", 1)
        first, last = int(first_text), int(last_text)
    else:
        raise EngagementScopeError("Porta deve ser inteiro ou intervalo 'inicial-final'.")
    if not 1 <= first <= last <= 65535:
        raise EngagementScopeError("Porta ou intervalo fora de 1..65535.")
    return PortRange(first, last)


def _valid_domain(host: str) -> bool:
    if len(host) > 253:
        return False
    labels = host.split(".")
    return len(labels) >= 2 and all(
        label
        and len(label) <= 63
        and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    )
