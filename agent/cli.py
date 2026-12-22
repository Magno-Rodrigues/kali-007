"""Interface TUI do kali-007 no terminal.

A apresentação usa apenas sequências ANSI e a biblioteca padrão. A CLI
trata comandos de sessão; autorização e execução continuam no runtime.
"""

import os
import re
import sys

from agent.runtime import AgentRuntime
from config.settings import OperationMode, Settings
from security.policy import target_is_allowed


RED = "\\033[31m"
DIM_RED = "\\033[2;31m"
MUTED = "\\033[90m"
WHITE = "\\033[97m"
RESET = "\\033[0m"


HELP_TEXT = """
Comandos:
  /help          Exibe esta ajuda.
  /mode          Mostra o modo atual.
  /mode MODO     manual, auto_safe, auto ou max_autonomy.
  /models        Lista e permite trocar o modelo Ollama.
  /model NOME    Seleciona um modelo disponível no Ollama.
  /target        Mostra o alvo selecionado.
  /target ALVO   Seleciona um alvo dentro do escopo autorizado.
  /scope         Mostra os alvos autorizados.
  /status        Mostra o estado da sessão.
  /exit          Encerra a sessão.
""".strip()


def _paint(enabled: bool, color: str, value: str) -> str:
    """Aplica cor somente em terminais interativos."""
    return f"{color}{value}{RESET}" if enabled else value


def _header(mode: OperationMode, model: str, target: str, color: bool) -> None:
    """Exibe uma linha compacta com o estado operacional atual."""
    brand = _paint(color, RED, "◆ kali-007")
    mode_text = _paint(color, WHITE, mode.value)
    model_text = _paint(color, WHITE, model)
    target_text = _paint(color, WHITE, target or "não selecionado")
    print(f"\\n{brand}  {MUTED if color else ''}│ modo: {mode_text} │ modelo: {model_text} │ alvo: {target_text}{RESET if color else ''}")
    print(_paint(color, MUTED, "─" * 76))
    print(_paint(color, MUTED, "Agente de segurança ofensiva com execução controlada."))
    print(_paint(color, MUTED, "Digite /help para comandos.\\n"))


def _select_model(runtime: AgentRuntime, color: bool) -> str | None:
    """Lista modelos instalados no Ollama e aplica a escolha do operador."""
    try:
        models = runtime.client.list_models()
    except Exception as exc:
        print(f"Não foi possível consultar os modelos do Ollama: {exc}")
        return None
    if not models:
        print("O Ollama não informou modelos instalados.")
        return None
    print("\\nModelos disponíveis:")
    for index, name in enumerate(models, 1):
        marker = " (atual)" if name == runtime.client.model else ""
        print(f"  {index}. {name}{marker}")
    try:
        choice = input("Selecione o número (Enter cancela): ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    if not choice:
        return None
    if choice.isdigit() and 1 <= int(choice) <= len(models):
        return models[int(choice) - 1]
    if choice in models:
        return choice
    print("Seleção inválida. Nenhuma alteração foi feita.")
    return None


def run_cli(configuration: Settings) -> None:
    """Executa o ciclo da TUI, sem substituir controles do runtime."""
    runtime = AgentRuntime(configuration)
    mode = configuration.default_mode
    active_target = ""
    color = sys.stdout.isatty() and os.getenv("NO_COLOR") is None
    _header(mode, runtime.client.model, active_target, color)

    while True:
        try:
            prompt = _paint(color, RED, "❯ kali-007> ")
            user_input = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print("\\nEncerrando sessão.")
            break
        if not user_input:
            continue
        if user_input == "/exit":
            print("Sessão encerrada.")
            break
        if user_input == "/help":
            print(HELP_TEXT)
            continue
        if user_input == "/scope":
            print("Alvos autorizados: " + ", ".join(configuration.allowed_targets))
            continue
        if user_input == "/status":
            _header(mode, runtime.client.model, active_target, color)
            continue
        if user_input == "/target":
            print(f"Alvo selecionado: {active_target or 'não selecionado'}")
            print("Alvos autorizados: " + ", ".join(configuration.allowed_targets))
            continue
        if user_input.startswith("/target "):
            candidate = user_input.partition(" ")[2].strip()
            try:
                allowed = target_is_allowed(candidate, configuration.allowed_targets)
            except ValueError:
                allowed = False
            if not allowed:
                print("Alvo recusado: endereço fora do escopo autorizado ou inválido.")
                continue
            active_target = candidate
            runtime.audit.record("session_target_selected", target=active_target)
            print(f"Alvo da sessão definido: {active_target}")
            _header(mode, runtime.client.model, active_target, color)
            continue
        if user_input == "/mode":
            print(f"Modo atual: {mode.value}")
            continue
        if user_input.startswith("/mode "):
            try:
                mode = OperationMode(user_input.partition(" ")[2].strip())
                runtime.set_mode(mode)
                print(f"Modo alterado para: {mode.value}")
                _header(mode, runtime.client.model, active_target, color)
            except ValueError:
                print("Modo inválido. Use manual, auto_safe, auto ou max_autonomy.")
            continue
        if user_input == "/models":
            selected = _select_model(runtime, color)
            if selected:
                runtime.client.model = selected
                runtime.audit.record("model_changed", model=selected)
                print(f"Modelo alterado para: {selected}")
                _header(mode, runtime.client.model, active_target, color)
            continue
        if user_input.startswith("/model "):
            requested = user_input.partition(" ")[2].strip()
            try:
                models = runtime.client.list_models()
            except Exception as exc:
                print(f"Não foi possível consultar os modelos do Ollama: {exc}")
                continue
            if requested not in models:
                print("Modelo não encontrado entre os modelos instalados. Use /models.")
                continue
            runtime.client.model = requested
            runtime.audit.record("model_changed", model=requested)
            print(f"Modelo alterado para: {requested}")
            _header(mode, runtime.client.model, active_target, color)
            continue
        if user_input.startswith("/"):
            print("Comando desconhecido. Digite /help.")
            continue
        try:
            request = user_input
            if active_target and not re.search(
                r"(?<![\\w.])(?:\\d{1,3}\\.){3}\\d{1,3}(?!\\d|\\.\\d)", request
            ):
                request = f"{request}\\nAlvo selecionado pelo operador para esta sessão: {active_target}."
            answer = runtime.handle_message(request)
            if answer:
                print(f"\\n{answer}\\n")
        except Exception as exc:
            print(f"Não foi possível concluir a solicitação: {exc}")
