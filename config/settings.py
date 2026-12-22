"""
Gerenciamento centralizado das configurações do kali-007.

Este módulo carrega as configurações da aplicação, aplica a precedência
definida na ADR 0001 e valida os valores antes de disponibilizá-los.

Ordem de precedência:
1. Valores padrão da aplicação.
2. Arquivo TOML.
3. Variáveis de ambiente.
4. Sobrescritas explícitas durante a execução.

Os demais módulos devem consumir a instância central de Settings,
evitando configurações duplicadas pelo projeto.
"""

import os
import tomllib

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit


# Diretório raiz do projeto, calculado a partir deste arquivo.
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Arquivo TOML utilizado quando nenhum caminho alternativo for informado.
DEFAULT_CONFIG_FILE = PROJECT_ROOT / "config" / "settings.toml"


class OperationMode(StrEnum):
    """
    Define os quatro níveis de autonomia disponíveis para o agente.

    A seleção do modo não substitui os mecanismos independentes
    de autorização e segurança.
    """

    MANUAL = "manual"
    AUTO_SAFE = "auto_safe"
    AUTO = "auto"
    MAX_AUTONOMY = "max_autonomy"


@dataclass(frozen=True, slots=True)
class Settings:
    """
    Representa as configurações consolidadas da aplicação.

    A imutabilidade evita alterações acidentais após a inicialização.
    Para utilizar outros valores, carregue uma nova instância.
    """

    ollama_base_url: str
    ollama_model: str
    ollama_timeout_seconds: int
    default_mode: OperationMode
    audit_directory: Path
    max_command_timeout_seconds: int
    max_plan_steps: int


# Valores padrão utilizados quando uma configuração não é informada.
# Estes valores são a única fonte de padrões dentro do código Python.
DEFAULT_VALUES = {
    "ollama_base_url": "http://192.168.56.1:11435",
    "ollama_model": "qwen2.5:3b",
    "ollama_timeout_seconds": 120,
    "default_mode": OperationMode.MANUAL,
    "audit_directory": PROJECT_ROOT / "audit" / "logs",
    "max_command_timeout_seconds": 300,
    "max_plan_steps": 20,
}

# Mapeamento entre variáveis de ambiente e campos da configuração.
ENVIRONMENT_VARIABLES = {
    "KALI_OLLAMA_BASE_URL": "ollama_base_url",
    "KALI_OLLAMA_MODEL": "ollama_model",
    "KALI_OLLAMA_TIMEOUT_SECONDS": "ollama_timeout_seconds",
    "KALI_AGENT_DEFAULT_MODE": "default_mode",
    "KALI_AUDIT_DIRECTORY": "audit_directory",
    "KALI_MAX_COMMAND_TIMEOUT_SECONDS": "max_command_timeout_seconds",
    "KALI_MAX_PLAN_STEPS": "max_plan_steps",
}

# Correspondência entre as seções do TOML e os campos internos.
TOML_MAPPING = {
    "ollama": {
        "base_url": "ollama_base_url",
        "model": "ollama_model",
        "timeout_seconds": "ollama_timeout_seconds",
    },
    "agent": {
        "default_mode": "default_mode",
    },
    "execution": {
        "max_command_timeout_seconds": "max_command_timeout_seconds",
        "max_plan_steps": "max_plan_steps",
    },
    "audit": {
        "directory": "audit_directory",
    },
}


class ConfigurationError(ValueError):
    """Representa erros encontrados no carregamento das configurações."""


def _load_toml(config_path: Path) -> dict:
    """
    Carrega o arquivo TOML e converte suas seções em campos internos.

    Arquivos inexistentes são tratados como ausência de configurações,
    permitindo que a aplicação utilize os valores padrão.
    """

    if not config_path.exists():
        return {}

    try:
        with config_path.open("rb") as config_file:
            data = tomllib.load(config_file)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigurationError(
            f"Não foi possível carregar o arquivo TOML: {exc}"
        ) from exc

    result = {}

    # Rejeita seções desconhecidas para evitar erros silenciosos de digitação.
    unknown_sections = set(data) - set(TOML_MAPPING)
    if unknown_sections:
        raise ConfigurationError(
            f"Seções TOML desconhecidas: {sorted(unknown_sections)}"
        )

    for section, values in data.items():
        if not isinstance(values, dict):
            raise ConfigurationError(
                f"A seção '{section}' deve conter uma tabela TOML."
            )

        allowed_keys = TOML_MAPPING[section]
        unknown_keys = set(values) - set(allowed_keys)

        if unknown_keys:
            raise ConfigurationError(
                f"Parâmetros desconhecidos na seção '{section}': "
                f"{sorted(unknown_keys)}"
            )

        for key, value in values.items():
            result[allowed_keys[key]] = value

    return result


def _parse_environment_value(field: str, value: str):
    """
    Converte valores de variáveis de ambiente para seus tipos esperados.

    A conversão explícita evita que números sejam tratados como strings
    e que configurações inválidas passem despercebidas.
    """

    integer_fields = {
        "ollama_timeout_seconds",
        "max_command_timeout_seconds",
        "max_plan_steps",
    }

    if field in integer_fields:
        try:
            return int(value)
        except ValueError as exc:
            raise ConfigurationError(
                f"A variável de ambiente de '{field}' deve conter um inteiro."
            ) from exc

    if field == "default_mode":
        try:
            return OperationMode(value)
        except ValueError as exc:
            raise ConfigurationError(
                f"Modo operacional inválido: '{value}'."
            ) from exc

    return value


def _validate_settings(values: dict) -> Settings:
    """
    Valida todos os parâmetros antes de criar a configuração final.

    A validação interrompe a inicialização quando encontra valores
    inconsistentes, evitando operações com configurações inesperadas.
    """

    url = values["ollama_base_url"]

    if not isinstance(url, str) or not url.strip():
        raise ConfigurationError("A URL do Ollama não pode estar vazia.")

    try:
        parsed_url = urlsplit(url)
        valid_url = (
            parsed_url.scheme in {"http", "https"}
            and bool(parsed_url.hostname)
            and parsed_url.port != 0
        )
    except ValueError:
        valid_url = False

    if not valid_url:
        raise ConfigurationError(f"URL do Ollama inválida: '{url}'.")

    if not isinstance(values["ollama_model"], str):
        raise ConfigurationError("O nome do modelo deve ser uma string.")

    if not values["ollama_model"].strip():
        raise ConfigurationError("O nome do modelo não pode estar vazio.")

    if not isinstance(values["default_mode"], OperationMode):
        try:
            values["default_mode"] = OperationMode(values["default_mode"])
        except (ValueError, TypeError) as exc:
            raise ConfigurationError(
                "O modo operacional informado não é válido."
            ) from exc

    integer_fields = (
        "ollama_timeout_seconds",
        "max_command_timeout_seconds",
        "max_plan_steps",
    )

    for field in integer_fields:
        value = values[field]

        # bool é uma subclasse de int em Python, mas não é aceito aqui.
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigurationError(
                f"A configuração '{field}' deve ser um número inteiro."
            )

        if value <= 0:
            raise ConfigurationError(
                f"A configuração '{field}' deve ser maior que zero."
            )

    audit_directory = values["audit_directory"]

    if not isinstance(audit_directory, (str, Path)):
        raise ConfigurationError(
            "O diretório de auditoria deve ser um caminho válido."
        )

    audit_directory = Path(audit_directory)

    if not audit_directory.is_absolute():
        audit_directory = PROJECT_ROOT / audit_directory

    return Settings(
        ollama_base_url=url.rstrip("/"),
        ollama_model=values["ollama_model"],
        ollama_timeout_seconds=values["ollama_timeout_seconds"],
        default_mode=values["default_mode"],
        audit_directory=audit_directory.resolve(),
        max_command_timeout_seconds=values["max_command_timeout_seconds"],
        max_plan_steps=values["max_plan_steps"],
    )


def load_settings(
    config_path: Path | str = DEFAULT_CONFIG_FILE,
    environ: dict | None = None,
    overrides: dict | None = None,
) -> Settings:
    """
    Carrega e consolida as configurações da aplicação.

    Args:
        config_path: Caminho alternativo para o arquivo TOML.
        environ: Variáveis de ambiente. Permite isolamento nos testes.
        overrides: Sobrescritas explícitas usando os nomes dos campos
            internos de Settings.

    Returns:
        Uma instância imutável de Settings com os valores validados.

    Raises:
        ConfigurationError: Quando algum parâmetro é inválido.
    """

    # Começa pelos valores padrão da aplicação.
    values = DEFAULT_VALUES.copy()

    # Aplica os valores definidos no arquivo TOML.
    values.update(_load_toml(Path(config_path)))

    # Permite injetar variáveis de ambiente nos testes sem modificar
    # o ambiente real do processo.
    environment = os.environ if environ is None else environ

    for variable, field in ENVIRONMENT_VARIABLES.items():
        if variable in environment:
            values[field] = _parse_environment_value(
                field,
                environment[variable],
            )

    # Parâmetros explícitos têm a maior precedência.
    if overrides:
        unknown_fields = set(overrides) - set(DEFAULT_VALUES)

        if unknown_fields:
            raise ConfigurationError(
                f"Sobrescritas desconhecidas: {sorted(unknown_fields)}"
            )

        values.update(overrides)

    return _validate_settings(values)


# Instância padrão compartilhada pelos módulos da aplicação.
settings = load_settings()
