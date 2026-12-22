"""
Configurações centrais do agente kali-007.

Este módulo concentra os parâmetros utilizados pelos diferentes
componentes do agente, evitando configurações duplicadas no projeto.

As configurações são mantidas independentes da lógica de execução
para facilitar manutenção, testes e futuras alterações.
"""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


# Diretório raiz do projeto, calculado a partir da localização deste arquivo.
PROJECT_ROOT = Path(__file__).resolve().parent.parent


class OperationMode(StrEnum):
    """
    Define os quatro níveis de autonomia disponíveis para o agente.

    O modo MANUAL é o padrão. Os demais modos serão implementados
    respeitando os controles independentes de autorização e segurança.
    """

    MANUAL = "manual"             # Solicita aprovação antes de cada operação.
    AUTO_SAFE = "auto_safe"       # Executa automaticamente operações de baixo risco.
    AUTO = "auto"                 # Permite maior autonomia dentro dos limites definidos.
    MAX_AUTONOMY = "max_autonomy" # Máxima autonomia permitida pelo escopo autorizado.


@dataclass(frozen=True, slots=True)
class Settings:
    """
    Reúne as configurações utilizadas durante a execução do agente.

    frozen=True impede alterações acidentais após a inicialização.
    slots=True reduz o uso de memória da instância.
    """

    # Endereço do serviço Ollama disponível no Ubuntu Host.
    ollama_base_url: str = "http://192.168.56.1:11435"

    # Modelo local utilizado para planejamento e interpretação.
    ollama_model: str = "qwen2.5:3b"

    # Tempo máximo de espera por uma resposta do modelo, em segundos.
    ollama_timeout_seconds: int = 120

    # Modo operacional utilizado quando nenhum modo for informado.
    # O padrão conservador evita execuções automáticas inesperadas.
    default_mode: OperationMode = OperationMode.MANUAL

    # Diretório destinado aos registros de auditoria do agente.
    audit_directory: Path = PROJECT_ROOT / "audit" / "logs"

    # Tempo máximo permitido para a execução de uma operação individual.
    max_command_timeout_seconds: int = 300

    # Limite de etapas que podem compor um único plano de execução.
    max_plan_steps: int = 20


# Instância única das configurações padrão, compartilhada pelos módulos.
settings = Settings()
