"""Ponto de entrada da aplicação CLI."""

import sys

from agent.cli import run_cli
from config.settings import ConfigurationError, settings


def main() -> int:
    """Valida configuração e inicia a interface conversacional."""
    try:
        run_cli(settings)
    except ConfigurationError as exc:
        print(f"Erro de configuração: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
