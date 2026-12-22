"""Auditoria append-only em JSON Lines."""

import json
import os
import threading

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


class AuditLogger:
    """Persiste eventos com sessão, timestamp UTC e arquivo de permissão restrita."""

    def __init__(self, directory: Path):
        self.session_id = str(uuid4())
        self.path = directory / f"session-{self.session_id}.jsonl"
        self._lock = threading.Lock()
        directory.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(self.path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.close(descriptor)
        self.record("session_started", session_id=self.session_id)

    def record(self, event_type: str, **details) -> None:
        """Acrescenta um evento sem reescrever registros anteriores."""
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
