"""Executa ferramentas especializadas e executáveis descobertos na Kali.

O executor recebe um nome de ferramenta e argumentos validados; a
construção de argv permanece centralizada no registro de ferramentas.
"""

import os
import subprocess
import time
from dataclasses import dataclass

from integrations.burp import BurpProxyManager

from config.settings import Settings
from tools.registry import build_command


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    """Resultado observável de uma execução real."""
    command: tuple[str, ...]
    return_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float


class ToolExecutor:
    """Executa operações registradas sem shell arbitrária."""
    def __init__(self, configuration: Settings):
        self.configuration = configuration
        self.burp = BurpProxyManager(
            host=configuration.burp_host,
            port=configuration.burp_port,
            startup_timeout=configuration.burp_startup_timeout_seconds,
            enabled=configuration.burp_enabled,
        )

    def execute(self, tool_name: str, arguments: dict,
                use_burp: bool = False) -> ExecutionResult:
        """Constrói argv localmente e executa sem interpretador de shell.

O modelo pode solicitar o proxy por operação, mas a configuração local
determina se essa capacidade está disponível. O padrão é conexão direta.
O timeout e o tamanho máximo de stdout/stderr vêm da configuração.
"""
        if not isinstance(use_burp, bool):
            raise ValueError("A seleção use_burp deve ser booleana.")
        proxy_url = None
        if use_burp:
            if not self.configuration.burp_enabled:
                raise ValueError("A integração Burp não está habilitada na configuração local.")
            # Validar ferramenta e escopo antes de iniciar qualquer processo auxiliar.
            build_command(tool_name, arguments, self.configuration.allowed_targets,
                          engagement_scope=self.configuration.engagement_scope)
            self.burp.ensure_running()
            proxy_url = f"http://{self.configuration.burp_host}:{self.configuration.burp_port}"
        if proxy_url is None:
            command, _, _ = build_command(
                tool_name, arguments, self.configuration.allowed_targets,
                engagement_scope=self.configuration.engagement_scope,
            )
        else:
            command, _, _ = build_command(
                tool_name, arguments, self.configuration.allowed_targets,
                proxy_url=proxy_url,
                engagement_scope=self.configuration.engagement_scope,
            )
        started = time.perf_counter()
        try:
            result = subprocess.run(
                command, shell=False, capture_output=True, text=True, errors="replace",
                timeout=self.configuration.max_command_timeout_seconds, check=False,
            )
            return ExecutionResult(
                tuple(command), result.returncode,
                result.stdout[-self.configuration.max_output_chars:],
                result.stderr[-self.configuration.max_output_chars:], False,
                time.perf_counter() - started,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", errors="replace")
            return ExecutionResult(
                tuple(command), None,
                stdout[-self.configuration.max_output_chars:],
                stderr[-self.configuration.max_output_chars:], True,
                time.perf_counter() - started,
            )

    def execute_discovered_tool(
        self,
        name: str,
        arguments: list[str],
        target: str,
        executable_info: dict[str, str],
    ) -> ExecutionResult:
        """Executa um binário descoberto na Kali com argv estruturado e rede nativa.

        O alvo é substituído em cada marcador {target}; se nenhum marcador
        existir, é acrescentado ao final dos argumentos. Nenhum shell é usado.
        """
        if not isinstance(name, str) or not name:
            raise ValueError("Nome de ferramenta inválido.")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("O alvo da operação é obrigatório.")
        if not isinstance(arguments, list) or any(
            not isinstance(item, str) or "\x00" in item for item in arguments
        ):
            raise ValueError("Os argumentos devem ser uma lista de strings válidas.")
        if not isinstance(executable_info, dict):
            raise ValueError("Metadados do executável inválidos.")
        real_path = executable_info.get("real_path")
        expected_fingerprint = executable_info.get("fingerprint")
        if not isinstance(real_path, str) or not os.path.isabs(real_path):
            raise ValueError("Caminho real do executável não validado.")
        try:
            metadata = os.stat(real_path)
        except OSError as exc:
            raise FileNotFoundError(f"Executável '{name}' não está mais disponível.") from exc
        actual_fingerprint = ":".join(str(value) for value in (
            metadata.st_dev, metadata.st_ino, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_mode,
        ))
        if (
            not os.path.isfile(real_path)
            or not os.access(real_path, os.X_OK)
            or actual_fingerprint != expected_fingerprint
        ):
            raise ValueError(f"A identidade do executável '{name}' mudou desde a descoberta.")
        has_target_marker = any("{target}" in item for item in arguments)
        command = [real_path, *[
            item.replace("{target}", target) for item in arguments
        ]]
        if not has_target_marker:
            command.append(target)

        started = time.perf_counter()
        try:
            result = subprocess.run(
                command, shell=False, capture_output=True, text=True,
                errors="replace",
                timeout=self.configuration.max_command_timeout_seconds,
                check=False,
            )
            return ExecutionResult(
                tuple(command), result.returncode,
                result.stdout[-self.configuration.max_output_chars:],
                result.stderr[-self.configuration.max_output_chars:],
                False, time.perf_counter() - started,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", errors="replace")
            return ExecutionResult(
                tuple(command), None,
                stdout[-self.configuration.max_output_chars:],
                stderr[-self.configuration.max_output_chars:],
                True, time.perf_counter() - started,
            )
