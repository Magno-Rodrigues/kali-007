"""Carregamento, validação e consolidação da configuração do caramelo.

Precedência: valores padrão, arquivo TOML, variáveis de ambiente e
sobrescritas explícitas fornecidas ao carregador. O modelo não controla
essas fontes nem pode alterar a configuração durante uma operação.
"""
import os
import tomllib
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit

from security.engagement import EngagementScope, EngagementScopeError

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_FILE = PROJECT_ROOT / "config" / "settings.toml"


class OperationMode(StrEnum):
    """Níveis de autonomia operacional do agente."""
    MANUAL = "manual"
    AUTO_SAFE = "auto_safe"
    AUTO = "auto"
    MAX_AUTONOMY = "max_autonomy"


@dataclass(frozen=True, slots=True)
class Settings:
    """Configuração consolidada, validada e imutável."""
    ollama_base_url: str
    ollama_model: str
    ollama_timeout_seconds: int
    ollama_think: bool
    default_mode: OperationMode
    audit_directory: Path
    max_command_timeout_seconds: int
    max_plan_steps: int
    max_output_chars: int
    max_input_chars: int
    max_turns: int
    max_history_turns: int
    allowed_targets: tuple[str, ...]
    internet_enabled: bool
    burp_enabled: bool
    burp_host: str
    burp_port: int
    burp_startup_timeout_seconds: int
    tavily_api_key: str | None = field(default=None, repr=False)
    web_search_provider: str = "auto"
    searxng_url: str | None = None
    engagement_scope: EngagementScope | None = None


DEFAULT_VALUES = {
    "ollama_base_url": "http://192.168.56.1:11435",
    "ollama_model": "qwen2.5:3b",
    "ollama_timeout_seconds": 300,
    "ollama_think": False,
    "default_mode": OperationMode.MAX_AUTONOMY,
    "audit_directory": PROJECT_ROOT / "audit" / "logs",
    "max_command_timeout_seconds": 300,
    "max_plan_steps": 20,
    "max_output_chars": 20000,
    "max_input_chars": 100000,
    "max_turns": 32,
    "max_history_turns": 6,
    "allowed_targets": ("192.168.56.102",),
    "internet_enabled": True,
    "burp_enabled": False,
    "burp_host": "127.0.0.1",
    "burp_port": 8080,
    "burp_startup_timeout_seconds": 60,
    "tavily_api_key": None,
    "web_search_provider": "auto",
    "searxng_url": None,
}
ENVIRONMENT_VARIABLES = {
    "KALI_OLLAMA_BASE_URL": "ollama_base_url",
    "KALI_OLLAMA_MODEL": "ollama_model",
    "KALI_OLLAMA_TIMEOUT_SECONDS": "ollama_timeout_seconds",
    "KALI_OLLAMA_THINK": "ollama_think",
    "KALI_AGENT_DEFAULT_MODE": "default_mode",
    "KALI_AUDIT_DIRECTORY": "audit_directory",
    "KALI_MAX_COMMAND_TIMEOUT_SECONDS": "max_command_timeout_seconds",
    "KALI_MAX_PLAN_STEPS": "max_plan_steps",
    "KALI_MAX_OUTPUT_CHARS": "max_output_chars",
    "KALI_MAX_INPUT_CHARS": "max_input_chars",
    "KALI_AGENT_MAX_TURNS": "max_turns",
    "KALI_AGENT_MAX_HISTORY_TURNS": "max_history_turns",
    "KALI_INTERNET_ENABLED": "internet_enabled",
    "TAVILY_API_KEY": "tavily_api_key",
    "KALI_WEB_SEARCH_PROVIDER": "web_search_provider",
    "SEARXNG_URL": "searxng_url",
    "KALI_BURP_ENABLED": "burp_enabled",
    "KALI_BURP_HOST": "burp_host",
    "KALI_BURP_PORT": "burp_port",
    "KALI_BURP_STARTUP_TIMEOUT_SECONDS": "burp_startup_timeout_seconds",
}
TOML_MAPPING = {
    "ollama": {
        "base_url": "ollama_base_url",
        "model": "ollama_model",
        "timeout_seconds": "ollama_timeout_seconds",
        "think": "ollama_think",
    },
    "agent": {"default_mode": "default_mode", "max_turns": "max_turns", "max_history_turns": "max_history_turns", "max_input_chars": "max_input_chars"},
    "execution": {"max_command_timeout_seconds": "max_command_timeout_seconds", "max_plan_steps": "max_plan_steps", "max_output_chars": "max_output_chars"},
    "audit": {"directory": "audit_directory"},
    "scope": {"allowed_targets": "allowed_targets"},
    "internet": {"enabled": "internet_enabled", "provider": "web_search_provider", "searxng_url": "searxng_url"},
    "burp": {"enabled": "burp_enabled", "host": "burp_host", "port": "burp_port", "startup_timeout_seconds": "burp_startup_timeout_seconds"},
    "engagement": {
        "engagement_id": "engagement_id",
        "client": "engagement_client",
        "authorization_reference": "engagement_authorization_reference",
        "targets": "engagement_targets",
    },
}


class ConfigurationError(ValueError):
    """Erro de carregamento ou validação de configuração."""


def _load_toml(config_path: Path) -> dict:
    """Carrega TOML; arquivo ausente permite utilizar os padrões."""
    try:
        with config_path.open("rb") as stream:
            data = tomllib.load(stream)
    except FileNotFoundError:
        return {}
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigurationError(f"Não foi possível carregar o TOML: {exc}") from exc
    unknown_sections = set(data) - set(TOML_MAPPING)
    if unknown_sections:
        raise ConfigurationError(f"Seções TOML desconhecidas: {sorted(unknown_sections)}")
    result = {}
    for section, values in data.items():
        if not isinstance(values, dict):
            raise ConfigurationError(f"A seção '{section}' deve ser uma tabela TOML.")
        mapping = TOML_MAPPING[section]
        unknown = set(values) - set(mapping)
        if unknown:
            raise ConfigurationError(f"Parâmetros desconhecidos em '{section}': {sorted(unknown)}")
        result.update({mapping[key]: value for key, value in values.items()})
    return result


def _parse_environment_value(field: str, value: str):
    """Converte tipos provenientes de variáveis de ambiente."""
    if not isinstance(value, str):
        raise ConfigurationError(f"O valor de ambiente de '{field}' deve ser texto.")
    if field in {"ollama_think", "internet_enabled", "burp_enabled"}:
        normalized = value.strip().lower()
        if normalized not in {"true", "false", "1", "0", "yes", "no"}:
            raise ConfigurationError(f"A configuração '{field}' deve ser booleana.")
        return normalized in {"true", "1", "yes"}
    integer_fields = {"ollama_timeout_seconds", "max_command_timeout_seconds", "max_plan_steps", "max_output_chars", "max_input_chars", "max_turns", "max_history_turns", "burp_port", "burp_startup_timeout_seconds"}
    if field in integer_fields:
        try:
            return int(value)
        except ValueError as exc:
            raise ConfigurationError(f"A configuração '{field}' deve ser inteira.") from exc
    if field == "default_mode":
        try:
            return OperationMode(value)
        except ValueError as exc:
            raise ConfigurationError(f"Modo operacional inválido: '{value}'.") from exc
    return value


def _validate_settings(values: dict) -> Settings:
    """Valida a configuração consolidada antes de disponibilizá-la ao runtime.

Além dos tipos e limites numéricos, valida endpoint, modo, diretório de
logs e lista de alvos. Falhas são interrompidas com ConfigurationError para
que a aplicação não opere com parâmetros inválidos silenciosamente.
"""
    url = values["ollama_base_url"]
    if not isinstance(url, str) or not url.strip():
        raise ConfigurationError("A URL do Ollama não pode estar vazia.")
    try:
        parsed = urlsplit(url)
        valid = (parsed.scheme in {"http", "https"} and bool(parsed.hostname)
                 and parsed.port != 0 and parsed.username is None and parsed.password is None
                 and not parsed.query and not parsed.fragment and parsed.path in {"", "/"})
    except ValueError:
        valid = False
    if not valid:
        raise ConfigurationError("URL do Ollama inválida; informe apenas esquema, host e porta.")
    model = values["ollama_model"]
    if not isinstance(model, str) or not model.strip():
        raise ConfigurationError("O nome do modelo deve ser uma string não vazia.")
    if not isinstance(values["ollama_think"], bool):
        raise ConfigurationError("A configuração 'ollama_think' deve ser booleana.")
    if not isinstance(values["internet_enabled"], bool):
        raise ConfigurationError("A configuração internet_enabled deve ser booleana.")
    if not isinstance(values["burp_enabled"], bool):
        raise ConfigurationError("A configuração 'burp_enabled' deve ser booleana.")
    api_key = values.get("tavily_api_key")
    if api_key is not None and (not isinstance(api_key, str) or not api_key.strip()):
        raise ConfigurationError("A configuração 'tavily_api_key' deve ser uma chave não vazia ou None.")
    if isinstance(api_key, str):
        api_key = api_key.strip()
    provider = values.get("web_search_provider")
    if not isinstance(provider, str) or provider.strip().lower() not in {
        "auto", "tavily", "duckduckgo_html", "searxng"
    }:
        raise ConfigurationError(
            "O provedor web deve ser auto, tavily, duckduckgo_html ou searxng."
        )
    provider = provider.strip().lower()
    searxng_url = values.get("searxng_url")
    if searxng_url is not None:
        if not isinstance(searxng_url, str) or not searxng_url.strip():
            raise ConfigurationError("A URL do SearXNG deve ser uma URL base não vazia ou None.")
        searxng_url = searxng_url.strip().rstrip("/")
        try:
            parsed_searxng = urlsplit(searxng_url)
            valid_searxng = (
                parsed_searxng.scheme in {"http", "https"}
                and bool(parsed_searxng.hostname)
                and parsed_searxng.username is None
                and parsed_searxng.password is None
                and not parsed_searxng.query
                and not parsed_searxng.fragment
                and parsed_searxng.path in {"", "/"}
                and parsed_searxng.port != 0
            )
        except ValueError:
            valid_searxng = False
        if not valid_searxng:
            raise ConfigurationError(
                "SEARXNG_URL deve conter somente esquema, host e porta, sem credenciais, caminho, query ou fragmento."
            )
    if provider == "tavily" and not api_key:
        raise ConfigurationError("O provedor Tavily exige TAVILY_API_KEY.")
    if provider == "searxng" and not searxng_url:
        raise ConfigurationError("O provedor SearXNG exige SEARXNG_URL.")
    if not isinstance(values["burp_host"], str) or values["burp_host"] not in {"127.0.0.1"}:
        raise ConfigurationError("O listener Burp deve permanecer vinculado ao loopback.")
    try:
        mode = OperationMode(values["default_mode"])
    except (ValueError, TypeError) as exc:
        raise ConfigurationError("O modo operacional informado não é válido.") from exc
    for field in ("ollama_timeout_seconds", "max_command_timeout_seconds", "max_plan_steps", "max_output_chars", "max_input_chars", "max_turns", "max_history_turns", "burp_port", "burp_startup_timeout_seconds"):
        value = values[field]
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ConfigurationError(f"A configuração '{field}' deve ser um inteiro positivo.")
    if values["burp_port"] > 65535:
        raise ConfigurationError("A porta do Burp deve estar entre 1 e 65535.")
    audit = values["audit_directory"]
    if not isinstance(audit, (str, Path)) or not str(audit).strip():
        raise ConfigurationError("O diretório de auditoria não pode ser vazio.")
    audit = Path(audit)
    if not audit.is_absolute():
        audit = PROJECT_ROOT / audit
    engagement_scope = None
    engagement_fields = (
        "engagement_id", "engagement_client",
        "engagement_authorization_reference", "engagement_targets",
    )
    supplied_engagement_fields = [
        field for field in engagement_fields if field in values and values[field] is not None
    ]
    targets = values["allowed_targets"]
    if not isinstance(targets, (list, tuple)) or (not targets and not supplied_engagement_fields):
        raise ConfigurationError(
            "Configure [scope].allowed_targets ou um perfil completo em [engagement]."
        )
    normalized = []
    for target in targets:
        if not isinstance(target, str) or not target.strip() or any(ch.isspace() for ch in target):
            raise ConfigurationError("Cada alvo autorizado deve ser host, IP ou rede válida.")
        normalized.append(target.strip())
    if len(set(normalized)) != len(normalized):
        raise ConfigurationError("A lista de alvos autorizados contém duplicatas.")
    if supplied_engagement_fields:
        if len(supplied_engagement_fields) != len(engagement_fields):
            missing = sorted(set(engagement_fields) - set(supplied_engagement_fields))
            raise ConfigurationError(
                f"Perfil de engagement incompleto; campos ausentes: {missing}."
            )
        try:
            engagement_scope = EngagementScope.from_dict({
                "engagement_id": values["engagement_id"],
                "client": values["engagement_client"],
                "authorization_reference": values["engagement_authorization_reference"],
                "targets": values["engagement_targets"],
            })
        except EngagementScopeError as exc:
            raise ConfigurationError(f"Perfil de engagement inválido: {exc}") from exc

    return Settings(url.rstrip("/"), model.strip(), values["ollama_timeout_seconds"],
                    values["ollama_think"], mode, audit.resolve(),
                    values["max_command_timeout_seconds"], values["max_plan_steps"],
                    values["max_output_chars"], values["max_input_chars"], values["max_turns"],
                    values["max_history_turns"], tuple(normalized),
                    values["internet_enabled"], values["burp_enabled"], values["burp_host"],
                    values["burp_port"], values["burp_startup_timeout_seconds"], api_key,
                    provider, searxng_url, engagement_scope)


def load_settings(config_path: Path | str = DEFAULT_CONFIG_FILE, environ: dict | None = None,
                  overrides: dict | None = None) -> Settings:
    """Aplica a precedência da ADR 0001; overrides não podem vir do modelo."""
    try:
        path = Path(config_path)
    except TypeError as exc:
        raise ConfigurationError("O caminho do TOML é inválido.") from exc
    values = DEFAULT_VALUES.copy()
    values.update(_load_toml(path))
    environment = os.environ if environ is None else environ
    for variable, field in ENVIRONMENT_VARIABLES.items():
        if variable in environment:
            values[field] = _parse_environment_value(field, environment[variable])
    if overrides is not None:
        if not isinstance(overrides, dict):
            raise ConfigurationError("As sobrescritas devem ser um dicionário.")
        unknown = set(overrides) - set(DEFAULT_VALUES)
        if unknown:
            raise ConfigurationError(f"Sobreposições desconhecidas: {sorted(unknown)}")
        values.update(overrides)
    return _validate_settings(values)


# Instância padrão compartilhada pelos módulos.
settings = load_settings()
