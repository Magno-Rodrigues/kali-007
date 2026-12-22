"""Interface conversacional do kali-007 no terminal.

A CLI trata comandos de sessão e encaminha mensagens operacionais ao
runtime. A interface não executa ferramentas diretamente nem substitui a
política de autorização.
"""

from agent.runtime import AgentRuntime
from config.settings import OperationMode, Settings


HELP_TEXT = """
Comandos:
  /help       Exibe esta ajuda.
  /mode       Mostra o modo atual.
  /mode MODO  manual, auto_safe, auto ou max_autonomy.
  /scope      Mostra os alvos autorizados.
  /exit       Encerra a sessão.
""".strip()


def run_cli(configuration: Settings) -> None:
    """Executa o ciclo de leitura, tratamento de comandos e resposta.

Comandos iniciados por barra são tratados localmente. Mensagens comuns
são encaminhadas ao runtime, que mantém o histórico e controla as chamadas
de ferramentas e a auditoria da sessão.
"""

    runtime = AgentRuntime(configuration)
    mode = configuration.default_mode
    print(f"\nkali-007 | modo={mode.value} | modelo={configuration.ollama_model}")
    print("Digite /help para ajuda ou /exit para sair.\n")
    while True:
        try:
            user_input = input("kali-007> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nEncerrando sessão.")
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
        if user_input == "/mode":
            print(f"Modo atual: {mode.value}")
            continue
        if user_input.startswith("/mode "):
            try:
                mode = OperationMode(user_input.partition(" ")[2].strip())
                runtime.set_mode(mode)
                print(f"Modo alterado para: {mode.value}")
            except ValueError:
                print("Modo inválido. Use manual, auto_safe, auto ou max_autonomy.")
            continue
        if user_input.startswith("/"):
            print("Comando desconhecido. Digite /help.")
            continue
        try:
            answer = runtime.handle_message(user_input)
            if answer:
                print(f"\n{answer}\n")
        except Exception as exc:
            print(f"Não foi possível concluir a solicitação: {exc}")
