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
        self.assertFalse(payload["think"])
        self.assertFalse(payload["stream"])
        self.assertEqual(result["content"], "Host respondeu.")

    @patch("llm.ollama_client.urlopen")
    def test_chat_captures_safe_response_diagnostics(self, urlopen):
        response = Mock()
        response.read.return_value = json.dumps({
            "model": "qwen2.5:3b",
            "done": True,
            "done_reason": "stop",
            "prompt_eval_count": 2048,
            "eval_count": 0,
            "total_duration": 1200000000,
            "message": {
                "role": "assistant",
                "content": "",
                "thinking": "internal reasoning",
            },
        }).encode("utf-8")
        context = Mock()
        context.__enter__ = Mock(return_value=response)
        context.__exit__ = Mock(return_value=False)
        urlopen.return_value = context

        result = self.client.chat([], [])

        self.assertEqual(result["content"], "")
        self.assertNotIn("last_response_metadata", result)
        self.assertEqual(self.client.last_response_metadata["response"]["done_reason"], "stop")
        self.assertEqual(self.client.last_response_metadata["response"]["eval_count"], 0)
        self.assertEqual(self.client.last_response_metadata["message"]["content_chars"], 0)
        self.assertEqual(self.client.last_response_metadata["message"]["thinking_chars"], 18)
        self.assertTrue(self.client.last_response_metadata["message"]["has_thinking"])
        self.assertNotIn("internal reasoning", json.dumps(self.client.last_response_metadata))

    @patch("llm.ollama_client.urlopen")
    def test_chat_can_enable_thinking_explicitly(self, urlopen):
        client = OllamaClient("http://127.0.0.1:11434", "qwen3:8b", 30, think=True)
        response = Mock()
        response.read.return_value = json.dumps({
            "message": {"role": "assistant", "content": "Resposta."}
        }).encode("utf-8")
        context = Mock()
        context.__enter__ = Mock(return_value=response)
        context.__exit__ = Mock(return_value=False)
        urlopen.return_value = context

        client.chat([], [])

        payload = json.loads(urlopen.call_args.args[0].data.decode("utf-8"))
        self.assertTrue(payload["think"])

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

    @patch("llm.ollama_client.urlopen")
    def test_list_models_returns_sorted_unique_names(self, urlopen):
        response = Mock()
        response.read.return_value = json.dumps({
            "models": [
                {"name": "qwen3:8b"},
                {"name": "qwen2.5:3b"},
                {"name": "qwen3:8b"},
                {"name": ""},
                {"name": 123},
            ]
        }).encode("utf-8")
        context = Mock()
        context.__enter__ = Mock(return_value=response)
        context.__exit__ = Mock(return_value=False)
        urlopen.return_value = context

        result = self.client.list_models()

        self.assertEqual(result, ["qwen2.5:3b", "qwen3:8b"])
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:11434/api/tags")
        self.assertEqual(request.get_method(), "GET")

    @patch("llm.ollama_client.urlopen")
    def test_list_models_rejects_invalid_response(self, urlopen):
        response = Mock()
        response.read.return_value = b'{"models": "invalid"}'
        context = Mock()
        context.__enter__ = Mock(return_value=response)
        context.__exit__ = Mock(return_value=False)
        urlopen.return_value = context

        with self.assertRaises(OllamaError):
            self.client.list_models()


if __name__ == "__main__":
    unittest.main()
