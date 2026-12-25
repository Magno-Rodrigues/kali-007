"""Descoberta contínua de executáveis e capacidades com adaptadores conhecidos.

Encontrar um binário no PATH registra disponibilidade, mas não concede
permissão por si só. O runtime expõe executáveis descobertos para seleção
autônoma via executor genérico, além das capacidades com adaptadores
especializados. A autorização de cada chamada continua no runtime/política.
"""
import os
import shutil

from tools.registry import TOOL_SPECS

EXECUTABLES = {
    "http_head": "curl",
    "whatweb": "whatweb",
    "nmap": "nmap",
    "nikto": "nikto",
}


def discover_executable_catalog(path_value: str | None = None) -> dict[str, dict[str, str]]:
    """Enumera executáveis do PATH sem iniciá-los e preserva a precedência do PATH."""
    search_path = os.environ.get("PATH", "") if path_value is None else path_value
    catalog: dict[str, dict[str, str]] = {}
    for directory in search_path.split(os.pathsep):
        if not directory:
            continue
        try:
            entries = os.scandir(directory)
        except OSError:
            continue
        with entries:
            for entry in entries:
                if entry.name in catalog:
                    continue
                try:
                    if not entry.is_file(follow_symlinks=True):
                        continue
                    candidate = os.path.abspath(entry.path)
                    if not os.access(candidate, os.X_OK):
                        continue
                    real_path = os.path.realpath(candidate)
                    if not os.path.isfile(real_path) or not os.access(real_path, os.X_OK):
                        continue
                    file_stat = os.stat(real_path)
                except OSError:
                    continue
                capability = next((key for key, value in EXECUTABLES.items() if value == entry.name), "")
                catalog[entry.name] = {
                    "path": candidate,
                    "real_path": real_path,
                    "fingerprint": ":".join(str(value) for value in (file_stat.st_dev, file_stat.st_ino, file_stat.st_size, file_stat.st_mtime_ns, file_stat.st_mode)),
                    "capability": capability,
                    "status": "supported" if capability in TOOL_SPECS else "discovered",
                }
    return dict(sorted(catalog.items()))


def compare_executable_catalog(previous: dict[str, dict[str, str]],
                               current: dict[str, dict[str, str]]) -> dict[str, list[str]]:
    """Retorna nomes adicionados, removidos ou alterados."""
    old, new = set(previous), set(current)
    return {
        "added": sorted(new - old),
        "removed": sorted(old - new),
        "changed": sorted(name for name in old & new if previous[name] != current[name]),
    }


def discover_available_tools() -> dict[str, dict[str, str]]:
    """Retorna somente capacidades com adaptador cujo executável está no PATH."""
    available = {}
    for capability, spec in TOOL_SPECS.items():
        executable = shutil.which(EXECUTABLES[capability])
        if executable:
            available[capability] = {
                "description": spec.description,
                "risk": spec.risk.value,
                "executable": os.path.realpath(executable),
            }
    return available
