"""Testes do ciclo do agente, autorização e encadeamento de ferramentas."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent.runtime import AgentRuntime
from config.settings import OperationMode, load_settings


class TestAgentRuntime(unittest.TestCase):
    """Valida a integração entre modelo, política, executor e auditoria."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.settings = load_settings(
            config_path=Path(self.temp_dir.name) / "missing.toml",
            environ={},
            overrides={"audit_directory": Path(self.temp_dir.name),
                       "allowed_targets": ("192.168.56.102",),
                       "default_mode": OperationMode.AUTO_SAFE},
        )
        self.runtime = AgentRuntime(self.settings)
        self.runtime.client = Mock()
        self.runtime.executor = Mock()
        self.runtime.audit = Mock()

    def _call(self, tool="http_head", target="192.168.56.102"):
        return {"function": {"name": "run_security_tool",
                             "arguments": {"tool": tool, "target": target}}}

    @patch("agent.runtime.build_command")
    def test_out_of_scope_target_is_rejected_before_manual_prompt(self, build):
        build.side_effect = ValueError("Alvo fora do escopo.")
        self.runtime.set_mode(OperationMode.MANUAL)
        with patch("builtins.input") as prompt:
            result = self.runtime._execute_tool_call(self._call(target="192.168.56.103"))
        self.assertTrue(result["blocked"])
        prompt.assert_not_called()
        self.runtime.executor.execute.assert_not_called()

    @patch("agent.runtime.build_command")
    def test_approved_operation_executes_and_returns_observed_result(self, build):
        from security.policy import RiskLevel
        build.return_value = (["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW)
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--head"), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK", stderr="")
        result = self.runtime._execute_tool_call(self._call())
        self.assertTrue(result["ok"])
        self.assertEqual(result["stdout"], "HTTP/1.1 200 OK")
        self.runtime.executor.execute.assert_called_once()

    def test_multiple_tool_calls_execute_only_first(self):
        self.runtime.client.chat.side_effect = [
            {"role": "assistant", "content": "", "tool_calls": [
                self._call(), self._call(tool="whatweb")
            ]},
            {"role": "assistant", "content": "Análise concluída."},
        ]
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl",), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK", stderr="")
        with patch("agent.runtime.build_command") as build:
            from security.policy import RiskLevel
            build.return_value = (["/usr/bin/curl"], "192.168.56.102", RiskLevel.LOW)
            answer = self.runtime.handle_message("Faça reconhecimento do alvo autorizado.")
        self.assertEqual(answer, "Análise concluída.")
        self.runtime.executor.execute.assert_called_once()
        self.assertEqual(self.runtime.client.chat.call_count, 2)
        tool_messages = [m for m in self.runtime.messages if m.get("role") == "tool"]
        self.assertEqual(len(tool_messages), 2)
        first_tool_result = __import__("json").loads(tool_messages[0]["content"])
        self.assertEqual(first_tool_result["stdout"], "HTTP/1.1 200 OK")
        second_round_messages = self.runtime.client.chat.call_args_list[1].args[0]
        self.assertEqual(second_round_messages[-2]["role"], "tool")
        self.assertEqual(__import__("json").loads(second_round_messages[-2]["content"])["stdout"],
                         "HTTP/1.1 200 OK")
        received_events = [call.kwargs for call in self.runtime.audit.record.call_args_list
                           if call.args and call.args[0] == "tool_call_received"]
        self.assertEqual(len(received_events), 2)
        self.assertTrue(received_events[0]["accepted_for_execution"])
        self.assertFalse(received_events[1]["accepted_for_execution"])
        self.assertEqual(received_events[1]["arguments"]["tool"], "whatweb")

    def test_history_keeps_system_prompt_and_latest_complete_user_turns(self):
        self.runtime.messages = [{"role": "system", "content": "system"}]
        for index in range(self.settings.max_history_turns + 2):
            self.runtime.messages.extend([
                {"role": "user", "content": f"request-{index}"},
                {"role": "assistant", "content": f"answer-{index}"},
            ])
        self.runtime._trim_history()
        self.assertEqual(self.runtime.messages[0]["role"], "system")
        retained = [m["content"] for m in self.runtime.messages if m["role"] == "user"]
        self.assertEqual(len(retained), self.settings.max_history_turns)
        self.assertEqual(retained[0], "request-2")

    def test_unknown_function_is_rejected_without_execution(self):
        result = self.runtime._execute_tool_call(
            {"function": {"name": "shell", "arguments": {"command": "id"}}}
        )
        self.assertFalse(result["ok"])
        self.runtime.executor.execute.assert_not_called()

    def test_malformed_arguments_are_rejected_without_execution(self):
        result = self.runtime._execute_tool_call(
            {"function": {"name": "run_security_tool", "arguments": "{invalid"}}
        )
        self.assertFalse(result["ok"])
        self.runtime.executor.execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
