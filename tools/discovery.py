"""Descoberta local de capacidades com adaptadores de execução conhecidos.

A presença de um binário no PATH é apenas evidência de disponibilidade.
Somente capacidades com adaptador e política no registro podem ser expostas
ao modelo ou executadas.
"""

import shutil

from tools.registry import TOOL_SPECS


EXECUTABLES = {
    "http_head": "curl",
    "whatweb": "whatweb",
    "nmap": "nmap",
    "nikto": "nikto",
}


def discover_available_tools() -> dict[str, dict[str, str]]:
    """Retorna capacidades suportadas cujo executável existe no PATH local."""
    available = {}
    for capability, spec in TOOL_SPECS.items():
        executable = shutil.which(EXECUTABLES[capability])
        if executable:
            available[capability] = {
                "description": spec.description,
                "risk": spec.risk.value,
                "executable": executable,
            }
    return available
