"""Cliente HTTP mínimo para a API nativa de chat do Ollama.

Este módulo transporta mensagens e definições de ferramentas. Não decide
se uma operação é autorizada; essa responsabilidade pertence ao runtime e
à política local.
"""

import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class OllamaError(RuntimeError):
    """Erro de comunicação ou resposta inválida do Ollama."""


class OllamaClient:
    """Envia histórico e schemas de ferramentas ao endpoint /api/chat."""

    def __init__(self, base_url: str, model: str, timeout_seconds: int):
        self.endpoint = f"{base_url.rstrip('/')}/api/chat"
        self.model = model
        self.timeout_seconds = timeout_seconds

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        """Envia uma rodada de chat e valida a estrutura básica da resposta.

A resposta do modelo é devolvida ao runtime como dado não confiável. A
validação de chamadas estruturadas e a autorização acontecem fora deste
cliente, antes de qualquer execução de ferramenta.
"""

        payload = {"model": self.model, "messages": messages, "tools": tools, "stream": False}
        request = Request(
            self.endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                data = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            detail = exc.read(2048).decode("utf-8", errors="replace")
            raise OllamaError(f"Ollama respondeu HTTP {exc.code}: {detail}") from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise OllamaError(f"Não foi possível conectar ao Ollama: {exc}") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OllamaError("O Ollama retornou uma resposta inválida.") from exc
        message = data.get("message")
        if not isinstance(message, dict):
            raise OllamaError("A resposta do Ollama não contém uma mensagem válida.")
        return message
