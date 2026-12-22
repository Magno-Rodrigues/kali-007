"""Persistência de eventos de auditoria em arquivos JSON Lines.

Cada sessão recebe um arquivo próprio. O logger acrescenta registros sem
reescrever linhas anteriores e serializa um evento por linha para facilitar
leitura, filtragem e processamento automatizado.
"""

import json
import os
import threading

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


class AuditLogger:
    """Cria o arquivo da sessão e registra o início da trilha de auditoria.

O modo 0600 restringe as permissões solicitadas na criação em sistemas
POSIX. Isso não torna o arquivo imutável nem protege contra adulteração por
um usuário que já tenha permissão de escrita no diretório ou no arquivo.
"""

    def __init__(self, directory: Path):
        self.session_id = str(uuid4())
        self.path = directory / f"session-{self.session_id}.jsonl"
        self._lock = threading.Lock()
        directory.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(self.path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.close(descriptor)
        self.record("session_started", session_id=self.session_id)

    def record(self, event_type: str, **details) -> None:
        """Acrescenta um evento JSON independente ao final do arquivo da sessão.

O timestamp é gerado em UTC. O lock evita intercalação de gravações entre
threads deste processo; não coordena processos distintos nem substitui
mecanismos de armazenamento imutável ou sincronização durável em disco.
"""
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": self.session_id,
            "event_type": event_type,
            **details,
        }
        serialized = json.dumps(event, ensure_ascii=False, default=str)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(serialized + "\n")
