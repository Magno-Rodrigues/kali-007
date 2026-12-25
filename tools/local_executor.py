"""Execução genérica de tarefas locais em sandbox Bubblewrap.

O executor aceita somente argv estruturado, revalida o executável descoberto
e executa sem rede em um filesystem de host somente leitura. O único ponto
gravável é um workspace explícito fornecido pela aplicação.
"""

import os
import resource
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from tools.sandbox import SandboxUnavailableError, _fingerprint, _trusted_bwrap


@dataclass(frozen=True, slots=True)
class LocalExecutionResult:
    """Resultado observável de uma tarefa local isolada."""

    executable: str
    return_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float
    workspace: str


def _validate_executable(executable_info: dict) -> str:
    if not isinstance(executable_info, dict):
        raise ValueError("Metadados do executável inválidos.")
    executable = executable_info.get("real_path")
    fingerprint = executable_info.get("fingerprint")
    if not isinstance(executable, str) or not os.path.isabs(executable):
        raise ValueError("O caminho real do executável deve ser absoluto.")
    real_path = os.path.realpath(executable)
    if real_path != executable or not os.path.isfile(real_path) or not os.access(real_path, os.X_OK):
        raise ValueError("O executável descoberto mudou ou não está disponível.")
    if not isinstance(fingerprint, str) or _fingerprint(real_path) != fingerprint:
        raise ValueError("A identidade do executável mudou desde a descoberta.")
    return real_path


def _validate_arguments(arguments: Sequence[str]) -> list[str]:
    if isinstance(arguments, (str, bytes)) or not isinstance(arguments, (list, tuple)):
        raise ValueError("Argumentos devem ser uma lista estruturada de strings.")
    if len(arguments) > 128:
        raise ValueError("Quantidade de argumentos excede o limite de 128.")
    normalized = []
    for argument in arguments:
        if not isinstance(argument, str) or "\x00" in argument:
            raise ValueError("Cada argumento deve ser texto válido sem byte NUL.")
        if len(argument) > 4096:
            raise ValueError("Um argumento excede o limite de 4096 caracteres.")
        normalized.append(argument)
    return normalized


def _resource_limiter(cpu_seconds: int, memory_bytes: int, max_processes: int,
                      max_open_files: int, max_file_bytes: int):
    """Cria preexec_fn com limites POSIX aplicados antes do exec do bwrap."""
    def apply_limits():
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
        resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
        resource.setrlimit(resource.RLIMIT_NPROC, (max_processes, max_processes))
        resource.setrlimit(resource.RLIMIT_NOFILE, (max_open_files, max_open_files))
        resource.setrlimit(resource.RLIMIT_FSIZE, (max_file_bytes, max_file_bytes))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return apply_limits


def build_local_command(executable_info: dict, arguments: Sequence[str],
                        workspace: str, bwrap_path: str | None = None) -> list[str]:
    """Constrói argv sem shell, sem rede e com um único workspace gravável."""
    executable = _validate_executable(executable_info)
    normalized = _validate_arguments(arguments)
    if not isinstance(workspace, str) or not os.path.isabs(workspace):
        raise ValueError("O workspace deve ser um diretório absoluto explícito.")
    workspace_path = os.path.realpath(workspace)
    if workspace_path != workspace or not os.path.isdir(workspace_path):
        raise ValueError("O workspace deve existir como diretório real, sem symlink.")
    workspace_stat = os.stat(workspace_path)
    if not stat.S_ISDIR(workspace_stat.st_mode) or workspace_stat.st_uid != os.getuid():
        raise ValueError("O workspace deve ser um diretório pertencente ao usuário executor.")
    bwrap = _trusted_bwrap(bwrap_path)
    return [
        bwrap,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop", "ALL",
        "--ro-bind", "/", "/",
        "--tmpfs", "/tmp",
        "--tmpfs", "/home",
        "--tmpfs", "/root",
        "--tmpfs", "/run",
        "--tmpfs", "/var/tmp",
        "--tmpfs", "/mnt",
        "--tmpfs", "/media",
        "--tmpfs", "/var/log",
        "--tmpfs", "/var/cache",
        "--tmpfs", "/var/lib",
        "--tmpfs", "/etc/ssh",
        "--ro-bind", "/dev/null", "/etc/shadow",
        "--ro-bind", "/dev/null", "/etc/gshadow",
        "--dev", "/dev",
        "--proc", "/proc",
        "--bind", workspace_path, "/workspace",
        "--chdir", "/workspace",
        "--clearenv",
        "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "--setenv", "HOME", "/workspace",
        "--",
        executable,
        *normalized,
    ]


def execute_local_task(executable_info: dict, arguments: Sequence[str], workspace: str,
                       *, timeout_seconds: int = 30, max_output_chars: int = 20000,
                       cpu_seconds: int = 25, memory_bytes: int = 512 * 1024 * 1024,
                       max_processes: int = 32, max_open_files: int = 64,
                       max_file_bytes: int = 64 * 1024 * 1024,
                       bwrap_path: str | None = None) -> LocalExecutionResult:
    """Executa tarefa local com limites POSIX, sandbox sem rede e timeout."""
    limits = {
        "timeout_seconds": timeout_seconds,
        "max_output_chars": max_output_chars,
        "cpu_seconds": cpu_seconds,
        "memory_bytes": memory_bytes,
        "max_processes": max_processes,
        "max_open_files": max_open_files,
        "max_file_bytes": max_file_bytes,
    }
    for name, value in limits.items():
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Limite inválido: {name}.")
    command = build_local_command(executable_info, arguments, workspace, bwrap_path)
    started = time.perf_counter()
    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        process = subprocess.Popen(
            command, shell=False, cwd="/", env={}, stdin=subprocess.DEVNULL,
            stdout=stdout_file, stderr=stderr_file,
            start_new_session=True,
            preexec_fn=_resource_limiter(
                cpu_seconds, memory_bytes, max_processes, max_open_files, max_file_bytes
            ),
        )
        timed_out = False
        try:
            process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        def read_tail(stream):
            stream.flush()
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - max_output_chars))
            return stream.read().decode("utf-8", errors="replace")
        return LocalExecutionResult(
            executable=executable_info["real_path"],
            return_code=None if timed_out else process.returncode,
            stdout=read_tail(stdout_file),
            stderr=read_tail(stderr_file),
            timed_out=timed_out,
            duration_seconds=time.perf_counter() - started,
            workspace="/workspace",
        )
