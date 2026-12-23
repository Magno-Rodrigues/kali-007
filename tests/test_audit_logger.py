"""Testes da persistência JSONL e do envelope de auditoria."""

import json
import os
import tempfile
import unittest
from uuid import UUID
from pathlib import Path

from audit.logger import AuditLogger


class TestAuditLogger(unittest.TestCase):
    """Verifica criação, formato, acréscimo e permissões dos registros."""

    def test_creates_session_file_and_records_session_started(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory) / "logs"
            logger = AuditLogger(directory)

            self.assertTrue(logger.path.is_file())
            self.assertEqual(logger.path.parent, directory)
            events = [json.loads(line) for line in logger.path.read_text(encoding="utf-8").splitlines()]

            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["event_type"], "session_started")
            self.assertEqual(events[0]["session_id"], logger.session_id)
            self.assertEqual(str(UUID(events[0]["session_id"])), logger.session_id)
            self.assertIn("timestamp", events[0])

    def test_record_appends_independent_json_lines(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            logger = AuditLogger(Path(temporary_directory) / "logs")
            logger.record("authorization_decision", allowed=False, reason="Recusada")
            logger.record("execution_completed", return_code=0, stdout="resultado")

            lines = logger.path.read_text(encoding="utf-8").splitlines()
            events = [json.loads(line) for line in lines]

            self.assertEqual(len(events), 3)
            self.assertEqual(
                [event["event_type"] for event in events],
                ["session_started", "authorization_decision", "execution_completed"],
            )
            self.assertFalse(events[1]["allowed"])
            self.assertEqual(events[2]["stdout"], "resultado")
            self.assertTrue(all(event["session_id"] == logger.session_id for event in events))

    def test_record_serializes_non_json_values_as_text(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            logger = AuditLogger(Path(temporary_directory) / "logs")
            logger.record("diagnostic", path=Path("/tmp/example"))

            events = [json.loads(line) for line in logger.path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(events[-1]["path"], "/tmp/example")

    @unittest.skipUnless(os.name == "posix", "Permissões POSIX não se aplicam neste sistema.")
    def test_session_directory_and_file_have_restricted_permissions(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory) / "logs"
            directory.mkdir(mode=0o775)
            os.chmod(directory, 0o775)
            logger = AuditLogger(directory)
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            self.assertEqual(logger.path.stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(os.name == "posix", "Permissões POSIX não se aplicam neste sistema.")
    def test_rejects_parent_directory_writable_by_group_or_others(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            parent = Path(temporary_directory) / "audit"
            parent.mkdir()
            os.chmod(parent, 0o775)
            directory = parent / "logs"
            try:
                with self.assertRaisesRegex(PermissionError, "diretório pai da auditoria"):
                    AuditLogger(directory)
            finally:
                os.chmod(parent, 0o700)


if __name__ == "__main__":
    unittest.main()
