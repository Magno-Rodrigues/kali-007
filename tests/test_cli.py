"""Testes do compositor de entrada multilinha da CLI."""
import unittest

from agent.cli import _read_multiline_prompt


class TestMultilinePrompt(unittest.TestCase):
    def test_preserves_lines_and_blank_paragraphs_until_send(self):
        values = iter(["Investigue o alvo.", "", "Restrições: não executar ações destrutivas.", ":send"])
        prompts = []
        result = _read_multiline_prompt(
            read_line=lambda prompt: (prompts.append(prompt), next(values))[1],
            write_line=lambda message: None,
        )
        self.assertEqual(result, "Investigue o alvo.\n\nRestrições: não executar ações destrutivas.")
        self.assertEqual(prompts, ["> ", "... ", "... ", "... "])

    def test_ctrl_d_finishes_nonempty_prompt(self):
        values = iter(["Primeira linha", "Segunda linha"])
        def read_line(prompt):
            try:
                return next(values)
            except StopIteration:
                raise EOFError
        result = _read_multiline_prompt(read_line=read_line, write_line=lambda message: None)
        self.assertEqual(result, "Primeira linha\nSegunda linha")

    def test_ctrl_c_cancels_prompt(self):
        def read_line(prompt):
            raise KeyboardInterrupt
        result = _read_multiline_prompt(read_line=read_line, write_line=lambda message: None)
        self.assertIsNone(result)

    def test_explicit_cancel_discards_prompt(self):
        values = iter(["Texto que não deve ser enviado", ":cancel"])
        result = _read_multiline_prompt(
            read_line=lambda prompt: next(values),
            write_line=lambda message: None,
        )
        self.assertIsNone(result)

    def test_ctrl_d_without_content_propagates_eof(self):
        with self.assertRaises(EOFError):
            _read_multiline_prompt(
                read_line=lambda prompt: (_ for _ in ()).throw(EOFError()),
                write_line=lambda message: None,
            )


if __name__ == "__main__":
    unittest.main()
