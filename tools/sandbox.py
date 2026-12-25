"""Sonda executáveis desconhecidos em sandbox local sem acesso à rede.

Este módulo só permite consultas documentais (--help e --version). Não é um
executor genérico de operações e não aceita argumentos arbitrários do modelo.
"""

import os
import shutil
import stat
import subprocess
from dataclasses import dataclass


class SandboxUnavailableError(RuntimeError):
    """O isolamento necessário não está disponível ou não é confiável."""


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """Resultado observado de uma consulta documental isolada."""

    executable: str
    probe: str
    return_code: int | None
    stdout: str
    stderr: str
    timed_out: bool


def _trusted_bwrap(path: str | None = None) -> str:
    candidate = path or shutil.which("bwrap")
    if not candidate:
        raise SandboxUnavailableError("bubblewrap (bwrap) não está instalado.")
    real_path = os.path.realpath(candidate)
    try:
        info = os.stat(real_path)
    except OSError as exc:
        raise SandboxUnavailableError(f"Não foi possível validar bwrap: {exc}") from exc
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        or not os.access(real_path, os.X_OK)
    ):
        raise SandboxUnavailableError("O executável bwrap não atende aos requisitos de confiança.")
    return real_path


def _fingerprint(path: str) -> str:
    info = os.stat(path)
    return ":".join(
        str(value)
        for value in (
            info.st_dev, info.st_ino, info.st_size,
            info.st_mtime_ns, info.st_mode,
        )
    )


def build_probe_command(
    executable_info: dict,
    probe: str,
    bwrap_path: str | None = None,
) -> list[str]:
    """Constrói argv fixo para uma consulta documental sem rede e FS gravável."""
    if probe not in {"--help", "--version"}:
        raise ValueError("Consulta documental deve ser --help ou --version.")
    if not isinstance(executable_info, dict):
        raise ValueError("Metadados do executável inválidos.")
    executable = executable_info.get("real_path")
    expected_fingerprint = executable_info.get("fingerprint")
    if not isinstance(executable, str) or not os.path.isabs(executable):
        raise ValueError("O caminho real do executável deve ser absoluto.")
    real_path = os.path.realpath(executable)
    if real_path != executable or not os.path.isfile(real_path) or not os.access(real_path, os.X_OK):
        raise ValueError("O executável descoberto mudou ou não está disponível.")
    if not isinstance(expected_fingerprint, str) or _fingerprint(real_path) != expected_fingerprint:
        raise ValueError("A identidade do executável mudou desde a descoberta.")
    bwrap = _trusted_bwrap(bwrap_path)
    return [
        bwrap,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--ro-bind", "/", "/",
        "--tmpfs", "/tmp",
        "--tmpfs", "/home",
        "--tmpfs", "/root",
        "--tmpfs", "/run",
        "--dev", "/dev",
        "--proc", "/proc",
        "--chdir", "/tmp",
        "--clearenv",
        "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "--setenv", "HOME", "/tmp",
        "--",
        real_path,
        probe,
    ]


def probe_local_tool(
    executable_info: dict,
    probe: str,
    *,
    timeout_seconds: int = 8,
    max_output_chars: int = 8000,
    bwrap_path: str | None = None,
) -> ProbeResult:
    """Executa somente --help/--version em sandbox sem rede e com FS read-only."""
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or timeout_seconds <= 0:
        raise ValueError("Timeout inválido.")
    if isinstance(max_output_chars, bool) or not isinstance(max_output_chars, int) or max_output_chars <= 0:
        raise ValueError("Limite de saída inválido.")
    command = build_probe_command(executable_info, probe, bwrap_path)
    try:
        result = subprocess.run(
            command,
            shell=False,
            cwd="/",
            env={},
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
        return ProbeResult(
            executable=executable_info["real_path"],
            probe=probe,
            return_code=result.returncode,
            stdout=result.stdout[-max_output_chars:],
            stderr=result.stderr[-max_output_chars:],
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        return ProbeResult(
            executable=executable_info["real_path"],
            probe=probe,
            return_code=None,
            stdout=stdout[-max_output_chars:],
            stderr=stderr[-max_output_chars:],
            timed_out=True,
        )
