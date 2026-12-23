"""Cliente HTTP mínimo para a API nativa do Ollama.

O cliente transporta mensagens e consulta metadados de modelos. Não decide
se uma operação é autorizada; essa responsabilidade pertence ao runtime
e à política local.
"""

import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class OllamaError(RuntimeError):
    """Erro de comunicação ou resposta inválida do Ollama."""


class OllamaClient:
    """Envia histórico ao endpoint /api/chat e consulta /api/tags."""

    def __init__(self, base_url: str, model: str, timeout_seconds: int,
                 think: bool = False):
        self.base_url = base_url.rstrip("/")
        self.endpoint = f"{self.base_url}/api/chat"
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.think = think

    def list_models(self) -> list[str]:
        """Retorna os nomes dos modelos instalados informados pelo Ollama."""
        request = Request(f"{self.base_url}/api/tags", method="GET")
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                data = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            detail = exc.read(2048).decode("utf-8", errors="replace")
            raise OllamaError(f"Ollama respondeu HTTP {exc.code}: {detail}") from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise OllamaError(f"Não foi possível conectar ao Ollama: {exc}") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OllamaError("O Ollama retornou uma lista de modelos inválida.") from exc
        models = data.get("models") if isinstance(data, dict) else None
        if not isinstance(models, list):
            raise OllamaError("A resposta do Ollama não contém uma lista de modelos válida.")
        names = []
        for item in models:
            if isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"].strip():
                names.append(item["name"].strip())
        return sorted(set(names))

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        """Envia uma rodada de chat e valida a estrutura básica da resposta.

        A resposta do modelo é devolvida ao runtime como dado não confiável.
        A validação de chamadas estruturadas e a autorização acontecem fora
        deste cliente, antes de qualquer execução de ferramenta.
        """
        payload = {
            "model": self.model,
            "messages": messages,
            "tools": tools,
            "think": self.think,
            "stream": False,
        }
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
