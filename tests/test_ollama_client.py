"""Testes do protocolo HTTP nativo do cliente Ollama."""

import json
import unittest
from unittest.mock import Mock, patch

from llm.ollama_client import OllamaClient, OllamaError


class TestOllamaClient(unittest.TestCase):
    """Confere serialização do histórico e validação da resposta."""

    def setUp(self):
        self.client = OllamaClient("http://127.0.0.1:11434", "qwen2.5:3b", 30)

    @patch("llm.ollama_client.urlopen")
    def test_chat_sends_complete_assistant_and_tool_history(self, urlopen):
        messages = [
            {"role": "system", "content": "system"},
            {"role": "user", "content": "inspect target"},
            {"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": "run_security_tool",
                              "arguments": {"tool": "http_head", "target": "192.168.56.102"}}}
            ]},
            {"role": "tool", "tool_name": "run_security_tool",
             "content": '{"ok": true, "stdout": "HTTP/1.1 200 OK"}'},
        ]
        tools = [{"type": "function", "function": {"name": "run_security_tool"}}]
        response = Mock()
        response.read.return_value = json.dumps({
            "message": {"role": "assistant", "content": "Host respondeu."}
        }).encode("utf-8")
        context = Mock()
        context.__enter__ = Mock(return_value=response)
        context.__exit__ = Mock(return_value=False)
        urlopen.return_value = context

        result = self.client.chat(messages, tools)

        request = urlopen.call_args.args[0]
        payload = json.loads(request.data.decode("utf-8"))
        self.assertEqual(request.full_url, "http://127.0.0.1:11434/api/chat")
        self.assertEqual(payload["messages"], messages)
        self.assertEqual(payload["tools"], tools)
        self.assertFalse(payload["stream"])
        self.assertEqual(result["content"], "Host respondeu.")

    @patch("llm.ollama_client.urlopen")
    def test_chat_rejects_response_without_message_object(self, urlopen):
        response = Mock()
        response.read.return_value = b'{"done": true}'
        context = Mock()
        context.__enter__ = Mock(return_value=response)
        context.__exit__ = Mock(return_value=False)
        urlopen.return_value = context

        with self.assertRaises(OllamaError):
            self.client.chat([], [])

    @patch("llm.ollama_client.urlopen")
    def test_chat_rejects_non_object_message(self, urlopen):
        response = Mock()
        response.read.return_value = b'{"message": "invalid"}'
        context = Mock()
        context.__enter__ = Mock(return_value=response)
        context.__exit__ = Mock(return_value=False)
        urlopen.return_value = context

        with self.assertRaises(OllamaError):
            self.client.chat([], [])


if __name__ == "__main__":
    unittest.main()
