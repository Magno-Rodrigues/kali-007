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

Em sistemas POSIX, o diretório da sessão é restringido a 0700 e os arquivos
são criados com 0600. O diretório pai não pode permitir escrita por grupo ou
outros, para impedir remoção ou substituição da pasta de logs. Essas medidas
não tornam os registros imutáveis nem protegem contra adulteração pelo
proprietário ou por processos executados com os mesmos privilégios.
"""

    def __init__(self, directory: Path):
        self.session_id = str(uuid4())
        self.path = directory / f"session-{self.session_id}.jsonl"
        self._lock = threading.Lock()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            # O diretório da sessão precisa ser privado. O diretório pai não pode
            # permitir que grupo/outros removam ou substituam a pasta de logs.
            parent_mode = directory.parent.stat().st_mode & 0o777
            if parent_mode & 0o022:
                raise PermissionError(
                    "O diretório pai da auditoria permite escrita por grupo/outros; "
                    "restrinja suas permissões antes de iniciar o agente."
                )
            os.chmod(directory, 0o700)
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
