"""Executor de processos com timeout e saída limitada."""

import subprocess
from dataclasses import dataclass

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


class ToolExecutor:
    """Executa operações registradas sem shell arbitrária."""
    def __init__(self, configuration: Settings):
        self.configuration = configuration

    def execute(self, tool_name: str, arguments: dict) -> ExecutionResult:
        """Executa sem shell e limita duração e volume de saída."""
        command, _, _ = build_command(tool_name, arguments, self.configuration.allowed_targets)
        try:
            result = subprocess.run(
                command, shell=False, capture_output=True, text=True, errors="replace",
                timeout=self.configuration.max_command_timeout_seconds, check=False,
            )
            return ExecutionResult(
                tuple(command), result.returncode,
                result.stdout[-self.configuration.max_output_chars:],
                result.stderr[-self.configuration.max_output_chars:], False,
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
            )
