"""Interface conversacional do caramelo para terminal.

A interface segue um fluxo de sessão compacto: mascote ASCII, estado do
modelo, conversa contínua e blocos de ferramenta. Não requer dependências
gráficas; autorização e execução permanecem no runtime.
"""

import os
import sys
import time

from agent.runtime import AgentRuntime
from config.settings import OperationMode, Settings
from security.policy import target_is_allowed


CYAN = "\033[36m"
LIGHT_CYAN = "\033[96m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
MUTED = "\033[90m"
WHITE = "\033[97m"
RESET = "\033[0m"


HELP_TEXT = """
Comandos:
  /help          Exibe esta ajuda.
  /about         Apresenta a identidade e as capacidades do Caramelo.
  /mode          Mostra o modo atual.
  /mode MODO     manual, auto_safe, auto ou max_autonomy.
  /models        Lista e permite trocar o modelo Ollama.
  /model NOME    Seleciona um modelo disponível no Ollama.
  /target        Mostra o alvo selecionado.
  /target ALVO   Seleciona um alvo dentro do escopo autorizado.
  /scope         Mostra os alvos autorizados.
  /status        Mostra o estado da sessão.
  /exit          Encerra a sessão.

Entrada de prompts:
  Enter          Envia a solicitação.
  Colar texto    Preserva quebras de linha e parágrafos (multilinha).
  Ctrl+C         Cancela a solicitação em edição.
  Ctrl+D         Encerra a entrada/fecha a sessão.
""".strip()


def _paint(enabled: bool, color: str, value: str) -> str:
    """Aplica cor somente em terminais interativos."""
    return f"{color}{value}{RESET}" if enabled else value

def _scope_target_labels(configuration: Settings) -> tuple[str, ...]:
    """Lista alvos da allowlist legada e do engagement ativo."""
    targets = list(configuration.allowed_targets)
    if configuration.engagement_scope is not None:
        targets.extend(item.value for item in configuration.engagement_scope.targets)
    return tuple(dict.fromkeys(targets))


def _show_session(mode: OperationMode, model: str, color: bool) -> None:
    """Exibe a identidade ASCII do caramelo e os metadados da sessão."""
    logo = (
        "⠀⠀⢀⣤⣤⣤⡀⠀⠀⢀⣠⣤⣤⡀⠀⣠⣤⣤⣤⣤⣤⡄⣠⣤⣤⣤⣤⣤⣤⣤",
        "⠀⣴⣿⠟⠀⣿⣧⠀⣰⣿⡟⠁⣸⣿⡰⠿⠁⠀⢀⣿⣿⢃⣉⣉⣉⠉⠉⠀⠀⠀",
        "⣸⣿⡟⠀⢠⣿⡿⢰⣿⡿⠀⠀⣿⣿⠃⠀⠀⣰⣿⡿⠁⠘⢀⡜⠁⠀⠀⠀⠀⠀",
        "⣿⡿⠀⢀⣿⣿⠇⢸⣿⠁⠀⣼⣿⠏⠀⢠⣾⣿⠋⠈⠉⠉⠉⠀⠀⠀⠀⠀⠀⠀",
        "⠹⣧⣤⣿⠿⠃⠀⠘⣿⣠⣾⡿⠋⠀⢠⣿⡿⠁⠀⠀⠀⠀",
    )
    print()
    for line in logo:
        print(f"  {_paint(color, LIGHT_CYAN, line)}")
    print(
        f"  {_paint(color, GREEN, '●')} {_paint(color, WHITE, 'new session')} "
        f"{_paint(color, MUTED, '· ollama')} {_paint(color, GREEN, model)}"
    )
    print(
        f"  {_paint(color, CYAN, 'caramelo')} "
        f"{_paint(color, MUTED, '· mode')} {_paint(color, WHITE, mode.value)}"
    )
    print(
        f"  {_paint(color, GREEN, '✓')} "
        f"{_paint(color, MUTED, 'caramelo is ready')}"
    )
    print(f"  {_paint(color, MUTED, 'Digite /help para ver os comandos disponíveis.')}")
    print()


def _select_model(runtime: AgentRuntime) -> str | None:
    """Lista modelos instalados no Ollama e permite a escolha do operador."""
    try:
        models = runtime.client.list_models()
    except Exception as exc:
        print(_paint(True, YELLOW, f"Não foi possível consultar os modelos do Ollama: {exc}"))
        return None
    if not models:
        print("O Ollama não informou modelos instalados.")
        return None
    print("\nModelos disponíveis:")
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


def _enable_bracketed_paste() -> None:
    """Habilita colagem multilinha como um único buffer no Readline."""
    try:
        import readline
        readline.parse_and_bind("set enable-bracketed-paste on")
    except (ImportError, AttributeError):
        # Terminais sem Readline continuam aceitando entrada de uma linha.
        pass


def _read_multiline_prompt(read_line=None, write_line=print) -> str | None:
    """Lê uma solicitação; Enter envia e colagem multilinha preserva parágrafos.

    O Readline em modo bracketed-paste recebe o texto colado como um único
    buffer, inclusive suas quebras de linha. Assim, Enter mantém seu
    comportamento convencional de envio, sem sentinelas como :send.
    """
    reader = input if read_line is None else read_line
    try:
        return reader("> ").strip()
    except KeyboardInterrupt:
        write_line("\\n  Entrada cancelada.")
        return None



def run_cli(configuration: Settings) -> None:
    """Executa a sessão interativa com cabeçalho e conversa contínua."""
    runtime = AgentRuntime(configuration)
    mode = configuration.default_mode
    active_target = ""
    color = sys.stdout.isatty() and os.getenv("NO_COLOR") is None
    _show_session(mode, runtime.client.model, color)
    _enable_bracketed_paste()

    while True:
        try:
            user_input = _read_multiline_prompt()
            if user_input is None or not user_input.strip():
                continue
            user_input = user_input.strip()
        except (EOFError, KeyboardInterrupt):
            print("\nEncerrando sessão.")
            break
        if not user_input:
            continue
        if user_input == "/exit":
            print(_paint(color, MUTED, "Session ended."))
            break
        if user_input == "/help":
            print(HELP_TEXT)
            continue
        if user_input == "/about":
            print(runtime.handle_message("Quem é você?"))
            continue
        if user_input == "/scope":
            print("Alvos autorizados: " + ", ".join(_scope_target_labels(configuration)))
            continue
        if user_input == "/status":
            _show_session(mode, runtime.client.model, color)
            continue
        if user_input == "/target":
            print(f"Alvo selecionado: {active_target or 'não selecionado'}")
            print("Alvos autorizados: " + ", ".join(_scope_target_labels(configuration)))
            continue
        if user_input.startswith("/target "):
            candidate = user_input.partition(" ")[2].strip()
            try:
                allowed = target_is_allowed(candidate, configuration.allowed_targets, configuration.engagement_scope)
            except ValueError:
                allowed = False
            if not allowed:
                print(_paint(color, YELLOW, "Alvo recusado: endereço fora do escopo autorizado ou inválido."))
                continue
            active_target = candidate
            runtime.audit.record("session_target_selected", target=active_target)
            print(_paint(color, GREEN, f"Alvo da sessão definido: {active_target}"))
            _show_session(mode, runtime.client.model, color)
            continue
        if user_input == "/mode":
            print(f"Modo atual: {mode.value}")
            continue
        if user_input.startswith("/mode "):
            try:
                mode = OperationMode(user_input.partition(" ")[2].strip())
                runtime.set_mode(mode)
                print(f"Modo alterado para: {mode.value}")
                _show_session(mode, runtime.client.model, color)
            except ValueError:
                print("Modo inválido. Use manual, auto_safe, auto ou max_autonomy.")
            continue
        if user_input == "/models":
            selected = _select_model(runtime)
            if selected:
                runtime.client.model = selected
                runtime.audit.record("model_changed", model=selected)
                print(_paint(color, GREEN, f"Modelo alterado para: {selected}"))
                _show_session(mode, runtime.client.model, color)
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
            print(_paint(color, GREEN, f"Modelo alterado para: {requested}"))
            _show_session(mode, runtime.client.model, color)
            continue
        if user_input.startswith("/"):
            print("Comando desconhecido. Digite /help.")
            continue

        request = user_input
        if active_target and active_target not in request:
            request = f"{request}\nAlvo selecionado pelo operador para esta sessão: {active_target}."
        started = time.perf_counter()
        print(_paint(color, MUTED, "◌ working..."))
        try:
            answer = runtime.handle_message(request)
            elapsed = time.perf_counter() - started
            if answer:
                print(f"\n{answer}")
            print(_paint(color, MUTED, f"\n◷ {elapsed:.2f}s"))
        except Exception as exc:
            print(_paint(color, YELLOW, f"Não foi possível concluir a solicitação: {exc}"))
