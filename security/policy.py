"""Implementa a decisão local de autorização e a validação de escopo.

Este módulo não consulta o modelo. O resultado da política é a autoridade
para permitir ou negar uma operação dentro das regras configuradas.
"""

import ipaddress

from enum import StrEnum
from urllib.parse import urlsplit

from config.settings import OperationMode
from security.engagement import EngagementScope


class RiskLevel(StrEnum):
    """Classificação operacional usada pela política local."""
    LOW = "low"
    MEDIUM = "medium"


class PolicyDecision:
    """Resultado explícito de uma avaliação de autorização."""
    def __init__(self, allowed: bool, reason: str, requires_approval: bool = False):
        self.allowed = allowed
        self.reason = reason
        self.requires_approval = requires_approval


def extract_host(target: str) -> str:
    """Extrai o host de uma URL ou entrada simples."""
    if not isinstance(target, str) or not target.strip():
        raise ValueError("O alvo deve ser informado.")
    parsed = urlsplit(target.strip() if "://" in target else f"//{target.strip()}")
    if parsed.username or parsed.password or not parsed.hostname:
        raise ValueError("O alvo contém host inválido ou credenciais.")
    return parsed.hostname.rstrip(".").lower()


def target_is_allowed(
    target: str,
    allowed_targets: tuple[str, ...],
    engagement_scope: EngagementScope | None = None,
) -> bool:
    """Verifica se o host pertence à allowlist legada ou ao engagement ativo.

Endereços IP são comparados com IPs ou redes CIDR. Nomes são comparados
por igualdade ou limite de subdomínio. Quando há um engagement configurado,
suas regras de host também são consideradas.
"""
    host = extract_host(target)
    if engagement_scope is not None and any(
        item.matches_host(host) for item in engagement_scope.targets
    ):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    for entry in allowed_targets:
        try:
            network = ipaddress.ip_network(entry, strict=False)
            if address is not None and address in network:
                return True
        except ValueError:
            domain = entry.lower().rstrip(".")
            if host == domain or host.endswith("." + domain):
                return True
    return False


def authorize_operation(mode: OperationMode, risk: RiskLevel, target: str,
                        allowed_targets: tuple[str, ...],
                        approved: bool | None = None,
                        engagement_scope: EngagementScope | None = None) -> PolicyDecision:
    """Aplica primeiro o escopo e depois a regra do modo operacional.

Alvos fora do escopo são negados em todos os modos. No modo manual, o
valor approved precisa refletir uma confirmação explícita do operador.
A autonomia não altera a allowlist nem habilita ferramentas adicionais.
"""
    try:
        in_scope = target_is_allowed(target, allowed_targets, engagement_scope)
    except ValueError as exc:
        return PolicyDecision(False, str(exc))
    if not in_scope:
        return PolicyDecision(False, "Alvo fora do escopo autorizado.")
    if mode == OperationMode.MANUAL:
        if approved is True:
            return PolicyDecision(True, "Operação aprovada pelo usuário.")
        if approved is False:
            return PolicyDecision(False, "Operação recusada pelo usuário.")
        return PolicyDecision(False, "Aprovação manual necessária.", True)
    if mode == OperationMode.AUTO_SAFE:
        if risk == RiskLevel.LOW:
            return PolicyDecision(True, "Operação de baixo risco autorizada.")
        return PolicyDecision(False, "auto_safe bloqueia operações de risco médio.")
    if mode in {OperationMode.AUTO, OperationMode.MAX_AUTONOMY}:
        return PolicyDecision(True, "Operação autorizada dentro do escopo.")
    return PolicyDecision(False, "Modo operacional não reconhecido.")

def authorize_engagement_operation(
    mode: OperationMode,
    risk: RiskLevel,
    target: str,
    protocol: str,
    port: int,
    engagement_scope: EngagementScope | None,
    approved: bool | None = None,
) -> PolicyDecision:
    """Autoriza endpoint usando o perfil imutável de um engagement.

    Esta decisão é uma validação de aplicação. Não substitui enforcement
    de egress no sistema operacional nem comprova o destino real do socket.
    """
    if engagement_scope is None:
        return PolicyDecision(False, "Nenhum engagement ativo foi configurado.")
    if not engagement_scope.allows_endpoint(target, protocol, port):
        return PolicyDecision(
            False,
            "Destino, protocolo ou porta fora do escopo do engagement ativo.",
        )
    if mode == OperationMode.MANUAL:
        if approved is True:
            return PolicyDecision(True, "Operação aprovada pelo usuário dentro do engagement.")
        if approved is False:
            return PolicyDecision(False, "Operação recusada pelo usuário.")
        return PolicyDecision(False, "Aprovação manual necessária.", True)
    if mode == OperationMode.AUTO_SAFE:
        if risk == RiskLevel.LOW:
            return PolicyDecision(True, "Endpoint de baixo risco autorizado no engagement.")
        return PolicyDecision(False, "auto_safe bloqueia operações de risco médio.")
    if mode in {OperationMode.AUTO, OperationMode.MAX_AUTONOMY}:
        return PolicyDecision(True, "Endpoint autorizado no engagement ativo.")
    return PolicyDecision(False, "Modo operacional não reconhecido.")

