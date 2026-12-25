"""Testes da entrada de solicitações da CLI."""
import unittest

from types import SimpleNamespace

from agent.cli import _read_multiline_prompt, _scope_target_labels
from security.engagement import EngagementScope


class TestScopeTargetLabels(unittest.TestCase):
    def test_lists_engagement_targets_when_legacy_allowlist_is_empty(self):
        scope = EngagementScope.from_dict({
            "engagement_id": "ENG-CLI",
            "client": "Cliente",
            "authorization_reference": "OS-CLI",
            "targets": [{
                "host": "app.example.org",
                "protocols": ["tcp"],
                "ports": [80, 443],
            }],
        })
        configuration = SimpleNamespace(
            allowed_targets=(),
            engagement_scope=scope,
        )
        self.assertEqual(_scope_target_labels(configuration), ("app.example.org",))


class TestMultilinePrompt(unittest.TestCase):
    def test_enter_submits_single_line_prompt(self):
        prompts = []
        result = _read_multiline_prompt(
            read_line=lambda prompt: (prompts.append(prompt), "Verifique o escopo.")[1],
            write_line=lambda message: None,
        )
        self.assertEqual(result, "Verifique o escopo.")
        self.assertEqual(prompts, ["> "])

    def test_preserves_multiline_paste_as_one_submission(self):
        pasted_text = (
            "Analise este cenário.\\n\\n"
            "1. Preserve a estrutura.\\n"
            "2. Não execute ferramentas."
        )
        result = _read_multiline_prompt(
            read_line=lambda prompt: pasted_text,
            write_line=lambda message: None,
        )
        self.assertEqual(result, pasted_text)

    def test_ctrl_c_cancels_prompt(self):
        def read_line(prompt):
            raise KeyboardInterrupt
        result = _read_multiline_prompt(read_line=read_line, write_line=lambda message: None)
        self.assertIsNone(result)

    def test_ctrl_d_without_content_propagates_eof(self):
        with self.assertRaises(EOFError):
            _read_multiline_prompt(
                read_line=lambda prompt: (_ for _ in ()).throw(EOFError()),
                write_line=lambda message: None,
            )


if __name__ == "__main__":
    unittest.main()
